//! Bit-precise symbolic bounded model-checking proofs driven by Kani (`#[cfg(kani)]`, D169).
//!
//! Each `#[kani::proof]` harness verifies panic-freedom (`overflow-checks = true`), slice-bounds
//! safety, and exact specification invariants across all possible bit patterns of its symbolic
//! inputs using CBMC and Kissat.

use bytes::Bytes;

use crate::datagram::{
    self, CONTEXT_ID_UDP_PAYLOAD, DecodeError, MAX_QUARTER_STREAM_ID, UDP_PAYLOAD_PREFIX_MAX,
    put_udp_payload_prefix, quarter_stream_id, udp_payload_prefix_len,
};
use crate::fec::{self, PendingWindow, SEQ_BITS, SEQ_MASK};
use crate::gate::hold::alike::expand;
use crate::gate::initial::{InitialHeader, fragment_range, words, zero_run};
use crate::hello::MAX_INITIAL_FLIGHT;
use crate::quic::unauthenticated::{
    BudgetTrip, Received, UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR,
    UNAUTHENTICATED_RECEIVE_TOTAL, budget_trip,
};
use crate::varint::{
    TypeLength, VARINT_MAX, VARINT_MAX_LEN, peek_varint, put_varint, take_from, varint_len,
    varint_len_of_first,
};

/// Proves over all 2^62 valid QUIC varint values that canonical encoding never panics, writes
/// exactly `varint_len(v)` bytes (`1..=8`), and `peek_varint` recovers `(v, varint_len(v))`.
#[kani::proof]
#[kani::unwind(10)]
fn proof_varint_canonical_roundtrip() {
    let value: u64 = kani::any();
    kani::assume(value <= VARINT_MAX);

    let mut encoded = [0u8; VARINT_MAX_LEN];
    let expected_len = varint_len(value);
    assert!((1..=VARINT_MAX_LEN).contains(&expected_len));

    let mut cursor = &mut encoded[..expected_len];
    put_varint(&mut cursor, value);
    assert!(cursor.is_empty());

    let decoded = peek_varint(&encoded[..expected_len]);
    assert_eq!(decoded, Some((value, expected_len)));
}

/// Proves over all 2^64 8-byte bit patterns and lengths `0..=8` that `peek_varint` is total
/// (never panics or overflows), succeeds iff enough bytes are present for the 2-bit length prefix,
/// and always yields a value `<= VARINT_MAX`.
#[kani::proof]
#[kani::unwind(10)]
fn proof_varint_peek_totality() {
    let raw: [u8; VARINT_MAX_LEN] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= VARINT_MAX_LEN);

    let slice = &raw[..len];
    match peek_varint(slice) {
        None => {
            assert!(len == 0 || len < varint_len_of_first(raw[0]));
        }
        Some((value, used)) => {
            assert!(len > 0);
            assert_eq!(used, varint_len_of_first(raw[0]));
            assert!(used <= len);
            assert!(value <= VARINT_MAX);
        }
    }
}

/// Proves over all 2^128 `(remaining: u64, chunk_len: usize)` pairs that `take_from` never
/// underflows or overflows, never reads past `chunk_len`, and conserves `take + left == remaining`.
#[kani::proof]
fn proof_take_from_conservation() {
    let remaining: u64 = kani::any();
    let chunk_len: usize = kani::any();

    let (take, left) = take_from(remaining, chunk_len);
    assert!(take <= chunk_len);
    assert_eq!(
        u128::from(u64::try_from(take).unwrap()) + u128::from(left),
        u128::from(remaining)
    );
}

/// Proves that `TypeLength::take` produces the exact same decoded `(type, length)` and remaining
/// byte count whether a 4-byte stream arrives in one piece or split at any byte boundary `0..=len`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_type_length_chunk_split_equivalence() {
    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    let cut: usize = kani::any();
    kani::assume(len <= 4 && cut <= len);

    let base = Bytes::from_owner(raw);

    let mut whole_tl = TypeLength::default();
    let mut whole_chunk = base.slice(..len);
    let whole_out = whole_tl.take(&mut whole_chunk);

    let mut split_tl = TypeLength::default();
    let mut first = base.slice(..cut);
    let mut second = base.slice(cut..len);
    let split_out = split_tl
        .take(&mut first)
        .or_else(|| split_tl.take(&mut second));

    assert_eq!(whole_out, split_out);
    assert_eq!(whole_tl.held(), split_tl.held());
    assert!(split_tl.held() < 2 * VARINT_MAX_LEN);
    assert_eq!(whole_chunk.len(), first.len() + second.len());
}

/// Proves over the entire 32-bit Initial packet-number domain and all 4 wire widths (`1..=4` bytes)
/// that RFC 9000 Appendix A.3 `expand` never overflows, always preserves the low `8 * length` bits,
/// and reconstructs every packet number strictly inside `(expected - hwin)..=(expected + hwin)`.
#[kani::proof]
fn proof_packet_number_expand_exactness_and_totality() {
    let length: usize = kani::any();
    kani::assume((1..=4).contains(&length));

    let win = 1u64 << (8 * length);
    let hwin = win / 2;
    let mask = win - 1;

    let expected: u64 = kani::any();
    kani::assume(expected <= u64::from(u32::MAX) + 1);

    let truncated: u64 = kani::any();
    kani::assume(truncated <= mask);

    let expanded = expand(truncated, length, expected);
    assert_eq!(expanded & mask, truncated);

    let actual: u64 = kani::any();
    kani::assume(actual <= u64::from(u32::MAX) + 1);
    let above_low = expected.checked_sub(hwin).is_none_or(|low| actual > low);
    let within_high = actual <= expected + hwin;
    kani::assume(above_low && within_high);

    assert_eq!(expand(actual & mask, length, expected), actual);
}

/// Proves over all 2^128 `(offset: u64, len: usize)` inputs that `fragment_range` never overflows
/// and accepts iff `offset + len <= MAX_INITIAL_FLIGHT`.
#[kani::proof]
fn proof_fragment_range_no_overflow() {
    let offset: u64 = kani::any();
    let len: usize = kani::any();

    let exact_end = u128::from(offset) + u128::from(u64::try_from(len).unwrap());
    let limit = u128::from(u64::try_from(MAX_INITIAL_FLIGHT).unwrap());

    match fragment_range(offset, len) {
        Ok(range) => {
            assert!(exact_end <= limit);
            assert!(range.start <= range.end);
            assert!(range.end <= MAX_INITIAL_FLIGHT);
            assert_eq!(u128::from(u64::try_from(range.end).unwrap()), exact_end);
        }
        Err(_) => {
            assert!(exact_end > limit);
        }
    }
}

/// Proves over all `0 <= start < end <= 192` (spanning up to three 64-bit bitmap words) that
/// `gate::initial::words` never shifts by `>= 64` and sets bit `(i % 64)` of word `(i / 64)` iff
/// `start <= i < end`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_bitmap_words_exact_partition() {
    let start: usize = kani::any();
    let end: usize = kani::any();
    kani::assume(start < end && end <= 192);

    let mut bitmap = [0u64; 3];
    for (word, range, bits) in words(start, end) {
        assert!(word < 3);
        assert!(range.start < range.end);
        assert_eq!(bitmap[word] & bits, 0, "words must be disjoint");
        bitmap[word] |= bits;
    }

    let probe: usize = kani::any();
    kani::assume(probe < 192);
    let is_set = (bitmap[probe / 64] & (1u64 << (probe % 64))) != 0;
    assert_eq!(is_set, start <= probe && probe < end);
}

/// Proves over arbitrary symbolic 16-byte buffers that `InitialHeader::parse_long` never panics
/// or overflows and only returns slice ranges strictly inside `datagram`.
#[kani::proof]
#[kani::unwind(10)]
fn proof_initial_header_parse_in_bounds() {
    let raw: [u8; 16] = kani::any();
    let len: usize = kani::any();
    let has_token: bool = kani::any();
    kani::assume(len <= 16);

    if let Some(hdr) = InitialHeader::parse_long(&raw[..len], has_token) {
        assert!(hdr.dcid.start <= hdr.dcid.end && hdr.dcid.end <= len);
        assert!(hdr.scid.start <= hdr.scid.end && hdr.scid.end <= len);
        assert!(hdr.token.start <= hdr.token.end && hdr.token.end <= len);
        assert!(hdr.packet_number_offset <= hdr.packet_end);
        assert!(hdr.packet_end <= len);
    }
}

/// Proves over all 2^192 `(bytes, datagrams, frames)` triples that `Received::count` is total and
/// monotonically non-decreasing, and that no connection at or below `UNAUTHENTICATED_RECEIVE_FLOOR`
/// is ever tripped by `UNAUTHENTICATED_RECEIVE_TOTAL`.
#[kani::proof]
fn proof_unauthenticated_count_monotonic_and_floor_immune() {
    let r1 = Received {
        bytes: kani::any(),
        datagrams: kani::any(),
        frames: kani::any(),
    };
    let r2 = Received {
        bytes: kani::any(),
        datagrams: kani::any(),
        frames: kani::any(),
    };
    kani::assume(r1.bytes <= r2.bytes && r1.datagrams <= r2.datagrams && r1.frames <= r2.frames);
    assert!(r1.count() <= r2.count());

    let received: u64 = kani::any();
    let total: u64 = kani::any();
    if received <= UNAUTHENTICATED_RECEIVE_FLOOR {
        assert_eq!(budget_trip(received, total), None);
    } else if received > UNAUTHENTICATED_RECEIVE_BUDGET {
        assert_eq!(budget_trip(received, total), Some(BudgetTrip::Connection));
    } else if total > UNAUTHENTICATED_RECEIVE_TOTAL {
        assert_eq!(budget_trip(received, total), Some(BudgetTrip::Total));
    } else {
        assert_eq!(budget_trip(received, total), None);
    }
}

/// Proves over all symbolic `(quarter_stream_id, context_id)` varints and 2-byte payloads that
/// `quarter_stream_id`, `put_udp_payload_prefix`, and `datagram::decode` round-trip identically
/// for valid Quarter Stream IDs (`<= 2^60 - 1`) and fail with `QuarterStreamIdTooLarge` whenever
/// `quarter_stream_id > 2^60 - 1`, without invoking `BytesMut` pointer-tagged vector growth.
#[kani::proof]
#[kani::unwind(10)]
fn proof_http_datagram_roundtrip_and_qsid_bound() {
    let stream_id: u64 = kani::any();
    kani::assume(stream_id <= VARINT_MAX);
    assert!(quarter_stream_id(stream_id) <= MAX_QUARTER_STREAM_ID);

    let qsid: u64 = kani::any();
    let cid: u64 = kani::any();
    let payload: [u8; 2] = kani::any();
    kani::assume(qsid <= VARINT_MAX && cid <= VARINT_MAX);

    let qsid_len = varint_len(qsid);
    let cid_len = varint_len(cid);
    let total_len = qsid_len + cid_len + payload.len();
    let mut wire = [0u8; 18];
    {
        let mut cursor = &mut wire[..qsid_len + cid_len];
        put_varint(&mut cursor, qsid);
        put_varint(&mut cursor, cid);
        assert!(cursor.is_empty());
    }
    wire[qsid_len + cid_len..total_len].copy_from_slice(&payload);
    let frozen = Bytes::from_owner(wire).slice(..total_len);

    if qsid <= MAX_QUARTER_STREAM_ID {
        let decoded = datagram::decode(frozen).expect("valid qsid must decode");
        assert_eq!(decoded.quarter_stream_id, qsid);
        assert_eq!(decoded.context_id, cid);
        assert_eq!(&decoded.payload[..], &payload[..]);

        if cid == CONTEXT_ID_UDP_PAYLOAD {
            let prefix_len = udp_payload_prefix_len(qsid);
            assert!(prefix_len <= UDP_PAYLOAD_PREFIX_MAX);
            assert_eq!(prefix_len, qsid_len + 1);
            let mut prefix = [0u8; UDP_PAYLOAD_PREFIX_MAX];
            put_udp_payload_prefix(&mut &mut prefix[..prefix_len], qsid);
            assert_eq!(&prefix[..prefix_len], &wire[..prefix_len]);
        }
    } else {
        assert_eq!(
            datagram::decode(frozen),
            Err(DecodeError::QuarterStreamIdTooLarge(qsid))
        );
    }
}

/// Proves over all symbolic 20-byte pre-authentication payload buffers (`0..=20`, spanning zero,
/// one, and two 8-byte word chunks plus tail bytes) that `gate::initial::zero_run` never panics
/// and returns the exact length of the leading zero prefix.
#[kani::proof]
#[kani::unwind(10)]
fn proof_zero_run_chunked_padding_equivalence() {
    let raw: [u8; 20] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 20);

    let slice = &raw[..len];
    let run = zero_run(slice);
    assert!(run <= len);

    if run < len {
        assert_ne!(slice[run], 0);
    }
    if run > 0 {
        let idx: usize = kani::any();
        kani::assume(idx < run);
        assert_eq!(slice[idx], 0);
    }
}

/// Proves over all symbolic 25-bit FEC sequence numbers and 32-bit deltas that `fec::{add, sub,
/// distance, is_after}` form an overflow-free modular ring with irreflexive, strictly asymmetric
/// half-space ordering across wrap-around boundaries.
#[kani::proof]
fn proof_fec_sequence_ring_laws() {
    let seq: u32 = kani::any();
    let other: u32 = kani::any();
    let delta: u32 = kani::any();
    kani::assume(seq <= SEQ_MASK && other <= SEQ_MASK);

    let advanced = fec::add(seq, delta);
    assert!(advanced <= SEQ_MASK);
    assert_eq!(fec::sub(advanced, delta), seq);
    assert_eq!(fec::distance(seq, advanced), delta & SEQ_MASK);

    assert!(!fec::is_after(seq, seq));
    assert!(!(fec::is_after(seq, other) && fec::is_after(other, seq)));

    let step: u32 = kani::any();
    kani::assume((1..1 << (SEQ_BITS - 1)).contains(&step));
    let ahead = fec::add(seq, step);
    assert!(fec::is_after(ahead, seq));
    assert!(!fec::is_after(seq, ahead));
    assert_eq!(fec::distance(seq, ahead), step);
}

/// Proves over symbolic 25-bit FEC sequence triples (`first`, `second` within 4 steps of `first`,
/// and `third` up to 1,000,000 steps after `first`, covering duplicates, `< 64` reordering,
/// `64`-slot boundary retirement, large skips, and wrap-around across `SEQ_MASK -> 0` with at most
/// 5 pending slots retired in the loop) that `PendingWindow::record` never panics or shifts
/// `>= 64`, preserves pending bitmap invariants, and conserves
/// `settled.0 + settled.1 + pending.known == distance(first, highest) + 1` (D169).
#[kani::proof]
#[kani::unwind(7)]
fn proof_fec_fates_arrived_bitmask_and_batch_invariants() {
    let first: u32 = kani::any();
    let second: u32 = kani::any();
    let third: u32 = kani::any();
    kani::assume(first <= SEQ_MASK && second <= SEQ_MASK && third <= SEQ_MASK);

    let d2 = fec::distance(first, second);
    let d3 = fec::distance(first, third);
    kani::assume(d2 <= 4 && d3 <= 1_000_000);

    let mut window = PendingWindow::default();
    window.record_symbolic(first);
    window.assert_invariants();
    assert!(window.high_bits_clear());

    window.record_symbolic(second);
    window.assert_invariants();
    assert!(window.high_bits_clear());

    window.record_symbolic(third);
    window.assert_invariants();
    assert!(window.high_bits_clear());

    let (arrived, lost) = window.settled();
    assert_eq!(
        arrived + lost + u64::from(window.known()),
        u64::from(d2.max(d3)) + 1
    );
}
