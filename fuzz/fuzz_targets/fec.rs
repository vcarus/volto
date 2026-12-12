//! Arbitrary sequences of sources and repairs into one FEC decoder, `volto::FecDecoder`.
//!
//! The input is records, each a header byte and a body. Bit 0 of the header chooses the kind:
//!
//! * 0, a source: a big-endian `u16` offset, a `u16` length and that many bytes.
//! * 1, a repair: a `u16` offset of the block's first source, a k byte, an index byte, a `u16`
//!   length and that many bytes of symbol.
//!
//! A record cut short by the end of the input takes the bytes that are left. A sequence number is
//! `BASE` plus the offset, modulo the 25-bit sequence space, so a run crosses the wrap. The span of
//! offsets is far below half the space, so which of two sequence numbers is later never depends on
//! how far the window has moved, and a sequence number that left the window never returns.
//!
//! Oracles beyond "no panic": a recovered datagram is 1 to 1500 bytes long, and no sequence number
//! is recovered twice or after its source arrived.

#![no_main]

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use volto::FecDecoder;

/// The size of the 25-bit sequence space.
const SPACE: u32 = 1 << 25;

/// Offsets 0 to 65535 from here cross the wrap of the sequence number in the middle.
const BASE: u32 = SPACE - (1 << 15);

/// The longest datagram the decoder takes, its `MAX_DATAGRAM`.
const MAX_DATAGRAM: usize = 1500;

fuzz_target!(|data: &[u8]| {
    let mut decoder = FecDecoder::default();
    let mut seen = HashSet::new();
    let mut input = data;
    while let Some((&header, rest)) = input.split_first() {
        input = rest;
        let seq = (BASE + u32::from(u16(&mut input))) % SPACE;
        let recovered = if header & 1 == 0 {
            let datagram = bytes(&mut input);
            if (1..=MAX_DATAGRAM).contains(&datagram.len()) {
                seen.insert(seq);
            }
            decoder.source(seq, datagram).collect::<Vec<_>>()
        } else {
            let k = byte(&mut input);
            let index = byte(&mut input);
            let symbol = bytes(&mut input);
            decoder.repair(seq, k, index, symbol).collect::<Vec<_>>()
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
