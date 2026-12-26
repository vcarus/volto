//! Arbitrary sequences of sources and repairs into one FEC decoder, `volto::FecDecoder`, and the
//! socket layer's receive path, `volto::quic::FecReceiving`.
//!
//! The first byte selects a caller receive buffer size and a batch size (1 to 4 datagrams per
//! `receive_batch` call). The rest is records, each a header byte and a body. Bit 0 of the header
//! chooses the kind:
//!
//! * 0, a source: a big-endian `u16` offset, a `u16` length and that many bytes.
//! * 1, a repair: a `u16` offset of its window's first source, a byte of the window's size, an
//!   index byte, a `u16` length and that many bytes of symbol.
//!
//! Bit 1 sends the record raw (unframed). Bit 2 flips a bit in the 6-byte trailer check of a
//! framed datagram so `verify` rejects it on the registered flow. A record cut short by the end of
//! the input takes the bytes that are left. A sequence number is `BASE` plus the offset, modulo the
//! 25-bit sequence space, so a run crosses the wrap.
//!
//! Oracles beyond "no panic": a recovered datagram is 1 to 1500 bytes long, and no sequence number
//! is recovered twice or after its source arrived. For the socket layer, every batch must match
//! `Protected::poll_recv` on both paths: in-place receive when `buf_len == SLOT`, and inner-socket
//! `SLOT` clipping plus `hand_up` clipping on unframed datagrams and dropping on oversized framed
//! sources when `buf_len < SLOT`, with left-to-right `Queue::deliver` backfill into empty batch
//! slots (repairs and dropped framed sources) and dropping any recovered datagram longer than the
//! caller buffer.
//!
//! When bit 7 of byte 0 is set, the target runs a second Encoder-to-Decoder GF(2^8) round-trip
//! differential mode (`FecEncoder` -> fuzzed burst/quiet repair generation -> fuzzed drop masks ->
//! `FecDecoder`), keeping bit-7-clear seeds unchanged for the receive-layer wire parser.

#![no_main]

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use volto::quic::FecReceiving;
use volto::{FecDecoder, FecEncoder};

/// The size of the 25-bit sequence space.
const SPACE: u32 = 1 << 25;

/// Mask of the 25-bit sequence space (`(1 << 25) - 1`).
const SEQ_MASK: u32 = SPACE - 1;

/// Offsets 0 to 65535 from here cross the wrap of the sequence number in the middle.
const BASE: u32 = SPACE - (1 << 15);

/// The longest datagram the decoder takes, its `MAX_DATAGRAM`.
const MAX_DATAGRAM: usize = FecReceiving::MAX_DATAGRAM;

/// Caller buffer sizes exercised across both receive paths and `Queue::deliver`: `SLOT` exercises
/// the in-place fast path, while the smaller sizes (including quinn's typical 1472- and 1422-byte
/// buffers and a small 64-byte buffer) exercise the scratch path, clipping, and drops.
const BUF_LENS: [usize; 6] = [FecReceiving::SLOT, MAX_DATAGRAM, 1472, 1422, 1200, 64];

struct Batch {
    wires: Vec<Vec<u8>>,
    slots: Vec<Option<Vec<u8>>>,
    recovered: VecDeque<Vec<u8>>,
}

impl Batch {
    fn new() -> Self {
        Self {
            wires: Vec::new(),
            slots: Vec::new(),
            recovered: VecDeque::new(),
        }
    }

    fn queue_recovered(&mut self, datagram: Vec<u8>) {
        if self.recovered.len() == FecReceiving::RECOVERED {
            self.recovered.pop_front();
        }
        self.recovered.push_back(datagram);
    }

    fn flush(&mut self, layer: &mut FecReceiving, buf_len: usize) {
        if self.wires.is_empty() {
            return;
        }
        let refs: Vec<&[u8]> = self.wires.iter().map(Vec::as_slice).collect();
        let actual = layer.receive_batch(&refs, buf_len);

        // Model `Queue::deliver` left-to-right backfill into empty batch slots, dropping any
        // recovered datagram that does not fit in `buf_len`.
        for slot in &mut self.slots {
            if slot.is_some() {
                continue;
            }
            while let Some(next) = self.recovered.pop_front() {
                if next.len() <= buf_len {
                    *slot = Some(next);
                    break;
                }
            }
        }
        let mut expected: Vec<Vec<u8>> = self.slots.drain(..).flatten().collect();
        while let Some(next) = self.recovered.pop_front() {
            if next.len() <= buf_len && !next.is_empty() {
                expected.push(next);
            }
        }
        assert_eq!(actual, expected);
        self.wires.clear();
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&config, mut input)) = data.split_first() else {
        return;
    };
    if config & 0x80 != 0 {
        fuzz_encoder_decoder_roundtrip(config, input);
        return;
    }
    let buf_len = BUF_LENS[usize::from(config) % BUF_LENS.len()];
    let batch_size = 1 + usize::from(config >> 4) % 4;

    let mut decoder = FecDecoder::default();
    let mut mirror = FecDecoder::default();
    let mut layer = FecReceiving::new();
    let mut batch = Batch::new();
    let mut seen = HashSet::new();

    while let Some((&header, rest)) = input.split_first() {
        input = rest;
        let seq = (BASE + u32::from(u16(&mut input))) % SPACE;
        let raw = header & 2 != 0;
        let corrupt = header & 4 != 0;

        let recovered = if header & 1 == 0 {
            let datagram = bytes(&mut input);
            if (1..=MAX_DATAGRAM).contains(&datagram.len()) {
                seen.insert(seq);
            }
            let can_frame = !raw && datagram.len() >= FecReceiving::NONCE_LEN;
            let mut wire = if can_frame {
                layer.source(seq, datagram)
            } else {
                datagram.to_vec()
            };
            let accepted = can_frame && wire.len() <= FecReceiving::SLOT && !corrupt;
            if can_frame && corrupt {
                corrupt_check(&mut wire, header);
            }
            let slot = if accepted {
                for (_, rec) in mirror.source(seq, datagram) {
                    batch.queue_recovered(rec.to_vec());
                }
                (datagram.len() <= buf_len && !datagram.is_empty()).then(|| datagram.to_vec())
            } else {
                unframed_slot(&wire, buf_len)
            };
            batch.wires.push(wire);
            batch.slots.push(slot);
            decoder.source(seq, datagram).collect::<Vec<_>>()
        } else {
            let size = byte(&mut input);
            let index = byte(&mut input);
            let symbol = bytes(&mut input);
            let can_frame = !raw
                && symbol.len() >= FecReceiving::REPAIR_MIN
                && (1..=64).contains(&size)
                && index < 32;
            let mut wire = if can_frame {
                layer.repair(seq, size, index, symbol)
            } else {
                symbol.to_vec()
            };
            let accepted = can_frame && wire.len() <= FecReceiving::SLOT && !corrupt;
            if can_frame && corrupt {
                corrupt_check(&mut wire, header);
            }
            let slot = if accepted {
                for (_, rec) in mirror.repair(seq, size, index, symbol) {
                    batch.queue_recovered(rec.to_vec());
                }
                None
            } else {
                unframed_slot(&wire, buf_len)
            };
            batch.wires.push(wire);
            batch.slots.push(slot);
            decoder.repair(seq, size, index, symbol).collect::<Vec<_>>()
        };

        if batch.wires.len() >= batch_size {
            batch.flush(&mut layer, buf_len);
        }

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
    batch.flush(&mut layer, buf_len);
});

/// Flips one bit in the 6-byte check at the end of a framed datagram so `read` still resolves the
/// registered flow number while `verify` deterministically rejects the trailer.
fn corrupt_check(wire: &mut [u8], header: u8) {
    let offset = usize::from(header >> 3) % 6;
    let at = wire.len() - 1 - offset;
    wire[at] ^= 1 << ((header >> 5) & 7);
}

/// What `hand_up` leaves in a caller buffer of `buf_len` bytes for an unframed datagram clipped to
/// `SLOT`.
fn unframed_slot(wire: &[u8], buf_len: usize) -> Option<Vec<u8>> {
    let len = wire.len().min(FecReceiving::SLOT).min(buf_len);
    (len > 0).then(|| wire[..len].to_vec())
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

fn u32(input: &mut &[u8]) -> u32 {
    u32::from_be_bytes([byte(input), byte(input), byte(input), byte(input)])
}

/// Differential round-trip oracle: feeds `1..=24` fuzzed source payloads (`1..=128` bytes each)
/// across 1 or 2 bursts (optionally straddling 25-bit `SEQ_MASK` wraparound) into `FecEncoder`,
/// drops a fuzzer-chosen subset of source and repair packets, feeds surviving packets into
/// `FecDecoder`, and verifies byte-exact recovery with zero invented or duplicate sequences.
fn fuzz_encoder_decoder_roundtrip(config: u8, mut input: &[u8]) {
    let near_wrap = config & 0x01 != 0;
    let multi_burst = config & 0x02 != 0;
    let include_quiet = config & 0x04 != 0;

    let raw_seq = u32(&mut input);
    let start_seq = if near_wrap {
        SPACE.wrapping_sub(12).wrapping_add(raw_seq % 24) & SEQ_MASK
    } else {
        raw_seq & SEQ_MASK
    };

    let source_count = 1 + usize::from(byte(&mut input)) % 24;
    let planned_first = 1 + byte(&mut input) % 32;
    let planned_second = 1 + byte(&mut input) % 32;
    let age = Duration::from_millis(u64::from(byte(&mut input)));
    let source_drop_mask = u32(&mut input);
    let repair_drop_mask = u32(&mut input);
    let split_byte = byte(&mut input);

    let mut payloads: Vec<(u32, Vec<u8>)> = Vec::with_capacity(source_count);
    let mut originals: HashMap<u32, Vec<u8>> = HashMap::with_capacity(source_count);
    for i in 0..source_count {
        let len = 1 + usize::from(byte(&mut input)) % 128;
        let mut payload = Vec::with_capacity(len);
        let avail = input.len().min(len);
        payload.extend_from_slice(&input[..avail]);
        input = &input[avail..];
        while payload.len() < len {
            let fill =
                u8::try_from(i).expect("<= 24") ^ u8::try_from(payload.len()).expect("<= 128");
            payload.push(fill);
        }
        let seq = start_seq.wrapping_add(u32::try_from(i).expect("<= 24")) & SEQ_MASK;
        originals.insert(seq, payload.clone());
        payloads.push((seq, payload));
    }

    let split_at = if multi_burst && source_count >= 2 {
        1 + usize::from(split_byte) % (source_count - 1)
    } else {
        source_count
    };

    let mut encoder = FecEncoder::default();
    let mut now = Instant::now();
    let mut all_repairs: Vec<(u32, u8, u8, Vec<u8>)> = Vec::new();

    // First (or sole) burst.
    encoder.open(planned_first);
    for (seq, payload) in &payloads[..split_at] {
        now += Duration::from_millis(1);
        encoder.push(*seq, payload, now);
    }
    all_repairs.extend(encoder.close_and_collect(now, age, include_quiet));

    // Optional second burst covering a sliding window over the first burst.
    if split_at < source_count {
        encoder.open(planned_second);
        for (seq, payload) in &payloads[split_at..] {
            now += Duration::from_millis(1);
            encoder.push(*seq, payload, now);
        }
        all_repairs.extend(encoder.close_and_collect(now, age, include_quiet));
    }

    let mut decoder = FecDecoder::default();
    let mut accounted: HashSet<u32> = HashSet::with_capacity(source_count);
    let mut dropped_sources = 0usize;
    let mut dropped_repairs = 0usize;

    let check_recovered = |recovered: Vec<(u32, Vec<u8>)>,
                           originals: &HashMap<u32, Vec<u8>>,
                           accounted: &mut HashSet<u32>| {
        for (seq, payload) in recovered {
            let expected = originals
                .get(&seq)
                .expect("decoder must never invent an unencoded sequence number");
            assert_eq!(
                &payload, expected,
                "recovered payload for seq {seq} must match encoded source byte-for-byte"
            );
            assert!(
                accounted.insert(seq),
                "seq {seq} must never be recovered twice or after direct delivery"
            );
        }
    };

    for (i, (seq, payload)) in payloads.iter().enumerate() {
        if (source_drop_mask >> i) & 1 != 0 {
            dropped_sources += 1;
            continue;
        }
        assert!(accounted.insert(*seq), "duplicate source seq {seq}");
        let recovered: Vec<(u32, Vec<u8>)> = decoder
            .source(*seq, payload)
            .map(|(s, d)| (s, d.to_vec()))
            .collect();
        check_recovered(recovered, &originals, &mut accounted);
    }

    for (i, (first, size, index, symbol)) in all_repairs.iter().enumerate() {
        let bit = i % 32;
        if (repair_drop_mask >> bit) & 1 != 0 {
            dropped_repairs += 1;
            continue;
        }
        let recovered: Vec<(u32, Vec<u8>)> = decoder
            .repair(*first, *size, *index, symbol)
            .map(|(s, d)| (s, d.to_vec()))
            .collect();
        check_recovered(recovered, &originals, &mut accounted);
    }

    // In an isolated single-window burst with 0 drops, or 1 drop with all repairs surviving, every
    // encoded source must be accounted for (either delivered directly or recovered).
    let single_window = split_at == source_count;
    if single_window
        && (dropped_sources == 0
            || (dropped_sources == 1 && !all_repairs.is_empty() && dropped_repairs == 0))
    {
        assert_eq!(
            accounted.len(),
            source_count,
            "single-window burst with {dropped_sources} drop(s) and {} surviving repairs must account for all {source_count} sources",
            all_repairs.len()
        );
    }
}
