//! Arbitrary sequences of sources and repairs into one FEC decoder, `volto::FecDecoder`.
//!
//! The input is records, each a header byte and a body. Bit 0 of the header chooses the kind:
//!
//! * 0, a source: a big-endian `u16` offset, a `u16` length and that many bytes.
//! * 1, a repair: a `u16` offset of its window's first source, a byte of the window's size, an
//!   index byte, a `u16` length and that many bytes of symbol.
//!
//! A record cut short by the end of the input takes the bytes that are left. A sequence number is
//! `BASE` plus the offset, modulo the 25-bit sequence space, so a run crosses the wrap. The span of
//! offsets is far below half the space, so which of two sequence numbers is later never depends on
//! how far the window has moved, and a sequence number that left the window never returns.
//!
//! Oracles beyond "no panic": a recovered datagram is 1 to 1500 bytes long, and no sequence number
//! is recovered twice or after its source arrived. The size, the index and every length are the
//! fuzzer's, so garbage repairs reach the elimination and the check of a recovered symbol.
//!
//! The same records also reach the receive path of the socket layer, `volto::quic::FecReceiving`,
//! each as one datagram framed for the layer's one flow. A record the layer cannot frame (a body
//! too short to end in a nonce, a size of 0 or above 64, an index of 32 or more) goes in as its raw
//! bytes, which carry no trailer. Bit 1 of the header sends any record raw. The oracle: the layer
//! hands up a raw datagram unchanged, a framed source without its trailer, no framed repair, and
//! then exactly what a second decoder fed only the framed records recovers, in its order.

#![no_main]

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use volto::FecDecoder;
use volto::quic::FecReceiving;

/// The size of the 25-bit sequence space.
const SPACE: u32 = 1 << 25;

/// Offsets 0 to 65535 from here cross the wrap of the sequence number in the middle.
const BASE: u32 = SPACE - (1 << 15);

/// The longest datagram the decoder takes, its `MAX_DATAGRAM`.
const MAX_DATAGRAM: usize = 1500;

fuzz_target!(|data: &[u8]| {
    let mut decoder = FecDecoder::default();
    let mut mirror = FecDecoder::default();
    let mut layer = FecReceiving::new();
    let mut seen = HashSet::new();
    let mut input = data;
    while let Some((&header, rest)) = input.split_first() {
        input = rest;
        let seq = (BASE + u32::from(u16(&mut input))) % SPACE;
        let raw = header & 2 != 0;
        let recovered = if header & 1 == 0 {
            let datagram = bytes(&mut input);
            if (1..=MAX_DATAGRAM).contains(&datagram.len()) {
                seen.insert(seq);
            }
            let mut expected = vec![datagram.to_vec()];
            let mut wire = datagram.to_vec();
            if !raw && datagram.len() >= FecReceiving::NONCE_LEN {
                wire = layer.source(seq, datagram);
                expected.extend(mirror.source(seq, datagram).map(|(_, d)| d.to_vec()));
            }
            assert_eq!(through(&mut layer, wire), up(expected));
            decoder.source(seq, datagram).collect::<Vec<_>>()
        } else {
            let size = byte(&mut input);
            let index = byte(&mut input);
            let symbol = bytes(&mut input);
            let frames = !raw
                && symbol.len() >= FecReceiving::REPAIR_MIN
                && (1..=64).contains(&size)
                && index < 32;
            let (mut wire, mut expected) = (symbol.to_vec(), vec![symbol.to_vec()]);
            if frames {
                wire = layer.repair(seq, size, index, symbol);
                expected = mirror
                    .repair(seq, size, index, symbol)
                    .map(|(_, d)| d.to_vec())
                    .collect();
            }
            assert_eq!(through(&mut layer, wire), up(expected));
            decoder.repair(seq, size, index, symbol).collect::<Vec<_>>()
        };
        for (seq, datagram) in recovered {
            assert!(
                (1..=MAX_DATAGRAM).contains(&datagram.len()),
                "{seq}: {} bytes",
                datagram.len()
            );
            assert!(
                seen.insert(seq),
                "{seq} recovered twice or after it arrived"
            );
        }
    }
});

/// What the layer hands up for `wire`, received as one datagram.
fn through(layer: &mut FecReceiving, mut wire: Vec<u8>) -> Vec<Vec<u8>> {
    let stride = wire.len().max(1);
    layer.receive(&mut wire, stride)
}

/// What goes up for `expected`: an empty datagram is no datagram.
fn up(expected: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    expected.into_iter().filter(|d| !d.is_empty()).collect()
}

fn byte(input: &mut &[u8]) -> u8 {
    let Some((&first, rest)) = input.split_first() else {
        return 0;
    };
    *input = rest;
    first
}

fn u16(input: &mut &[u8]) -> u16 {
    u16::from_be_bytes([byte(input), byte(input)])
}

/// A `u16` length and that many bytes, or the bytes that are left.
fn bytes<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let len = usize::from(u16(input)).min(input.len());
    let (taken, rest) = input.split_at(len);
    *input = rest;
    taken
}
