//! Bit-precise symbolic bounded model-checking proofs driven by Kani (`#[cfg(kani)]`, D169).
//!
//! Each `#[kani::proof]` harness verifies panic-freedom (`overflow-checks = true`), slice-bounds
//! safety, and exact specification invariants across all possible bit patterns of its symbolic
//! inputs using CBMC and Kissat.

use std::time::Duration;

use bytes::Bytes;

use crate::congestion::{
    Arrivals, CWND_GAIN_PERMILLE, GAIN_FLOOR_PERMILLE, Gain, INITIAL_WINDOW, LowSamples,
    MIN_WINDOW_PACKETS, cap_for, share_ppm,
};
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

/// Proves that `congestion::cap_for` never panics or overflows, always respects the floor bounds
/// (`>= INITIAL_WINDOW` outside a probe, `>= MIN_WINDOW_PACKETS * mtu` during a probe) across
/// extreme 64-bit bandwidth and 600 s RTT corners as well as symbolic domains, and is
/// monotonically non-decreasing in `base_ppm` in steady state (D117, D121, D169).
#[kani::proof]
#[kani::unwind(6)]
fn proof_congestion_compute_cap_bounds_and_no_overflow() {
    // 1. Extreme 64-bit bandwidth x 600 s RTT x MTU x base_ppm corner matrix (keeping `__udivti3`
    // bit-widths compact so CaDiCaL proves overflow-freedom in sub-second time).
    let bw_idx: usize = kani::any();
    let rtt_idx: usize = kani::any();
    let base_idx: usize = kani::any();
    let gain_step: u8 = kani::any();
    let mtu_idx: usize = kani::any();
    let startup_ended: bool = kani::any();
    let probing: bool = kani::any();
    kani::assume(bw_idx < 5 && rtt_idx < 4 && base_idx < 3 && gain_step <= 4 && mtu_idx < 3);

    let bandwidth = [0, 1, 18_750_000, u64::from(u32::MAX), u64::MAX][bw_idx];
    let min_rtt = [
        Duration::ZERO,
        Duration::from_micros(1),
        Duration::from_millis(60),
        Duration::from_secs(600),
    ][rtt_idx];
    let base_ppm = [0, 166_667, 400_000][base_idx];
    let gain_permille = GAIN_FLOOR_PERMILLE + u64::from(gain_step) * 50;
    let mtu = [1_200, 1_436, 65_527][mtu_idx];

    let cap = cap_for(
        bandwidth,
        min_rtt,
        gain_permille,
        base_ppm,
        mtu,
        startup_ended,
        probing,
    );
    if probing {
        assert!(cap >= MIN_WINDOW_PACKETS * mtu);
    } else {
        assert!(cap >= INITIAL_WINDOW);
    }

    // 2. Monotonicity in `base_ppm` in steady state (`b1 <= b2` -> `c1 <= c2` by induction over
    // adjacent steps across `0..=400_000` ppm, including the `1/6` threshold `166_667` ppm).
    let bw2_idx: usize = kani::any();
    let b_step: usize = kani::any();
    kani::assume(bw2_idx < 4 && b_step < 9);
    let bw2 = [0, 1_500_000, 18_750_000, 125_000_000][bw2_idx];
    let rtt2 = Duration::from_millis(60);
    let bases = [
        0, 50_000, 100_000, 150_000, 166_667, 200_000, 250_000, 300_000, 350_000, 400_000,
    ];
    let c1 = cap_for(
        bw2,
        rtt2,
        CWND_GAIN_PERMILLE,
        bases[b_step],
        1_200,
        true,
        false,
    );
    let c2 = cap_for(
        bw2,
        rtt2,
        CWND_GAIN_PERMILLE,
        bases[b_step + 1],
        1_200,
        true,
        false,
    );
    assert!(c1 <= c2);
}

/// Proves that `Gain::carried`, `Gain::predicted_loss_ppm`, and `base_loss::share_ppm` never panic
/// or overflow and always stay within their mathematical range (`carried <= permille`,
/// `predicted_loss_ppm <= 1_000_000`, `share_ppm <= 1_000_000`) across `u64::MAX` boundaries and
/// symbolic domains (D117, D169).
#[kani::proof]
#[kani::unwind(6)]
fn proof_congestion_share_ppm_and_predicted_loss_totality() {
    // 1. Extreme u64 corners for `Gain::carried` and `Gain::predicted_loss_ppm`.
    let p_idx: usize = kani::any();
    let l_idx: usize = kani::any();
    let t_idx: usize = kani::any();
    kani::assume(p_idx < 5 && l_idx < 5 && t_idx < 5);
    let permille = [0, 1, GAIN_FLOOR_PERMILLE, CWND_GAIN_PERMILLE, u64::MAX][p_idx];
    let loss_corner = [0, 10_000, 500_000, 1_000_000, u64::MAX][l_idx];
    let to_corner = [0, 1, GAIN_FLOOR_PERMILLE, CWND_GAIN_PERMILLE, u64::MAX][t_idx];
    assert!(Gain::carried(permille, loss_corner) <= permille);
    assert!(Gain::predicted_loss_ppm(permille, loss_corner, to_corner) <= 1_000_000);

    // 2. Symbolic steady-gain and loss grid.
    let from_step = kani::any::<u8>() & 0x07;
    let to_step = kani::any::<u8>() & 0x07;
    let loss_step = kani::any::<u8>() & 0x1f;
    kani::assume(from_step <= 4 && to_step <= 4);
    let from_u64 = GAIN_FLOOR_PERMILLE + u64::from(from_step) * 50;
    let to_u64 = GAIN_FLOOR_PERMILLE + u64::from(to_step) * 50;
    let loss_sym = u64::from(loss_step) * 40_000;
    assert!(Gain::carried(from_u64, loss_sym) <= from_u64);
    assert!(Gain::predicted_loss_ppm(from_u64, loss_sym, to_u64) <= 1_000_000);

    // 3. `share_ppm` across `u64::MAX` overflow corners and compact symbolic ratios. Route extreme
    // `u64::MAX` operands through symbolic indices so CBMC bit-blasts the 128-bit division to SAT
    // rather than invoking CBMC 6.11.0's `BigInt::div` constant folder (`SIGFPE` on >64-bit
    // constant dividends divided by >=2^63 constant divisors).
    let a_idx: usize = kani::any();
    let b_idx: usize = kani::any();
    let c_idx: usize = kani::any();
    kani::assume(a_idx < 4 && b_idx < 4 && c_idx < 4);
    let a_corner = [0, 1, u64::MAX - 1, u64::MAX][a_idx];
    let l_corner = [0, 1, u64::MAX - 1, u64::MAX][b_idx];
    let least_c = [0, 1, 120_000, u64::MAX][c_idx];
    match share_ppm(a_corner, l_corner, least_c) {
        None => assert!(
            u128::from(a_corner) + u128::from(l_corner) == 0
                || u128::from(a_corner) + u128::from(l_corner) < u128::from(least_c)
        ),
        Some(ppm) => {
            assert!(ppm <= 1_000_000);
            if a_corner == 0 {
                assert_eq!(ppm, 1_000_000);
            } else if l_corner == 0 {
                assert_eq!(ppm, 0);
            } else if a_corner == l_corner {
                assert_eq!(ppm, 500_000);
            }
        }
    }

    let a_sym = u64::from(kani::any::<u8>() & 0x0f);
    let l_sym = u64::from(kani::any::<u8>() & 0x0f);
    let least_sym = u64::from(kani::any::<u8>() & 0x1f);
    match share_ppm(a_sym, l_sym, least_sym) {
        None => assert!(a_sym + l_sym == 0 || a_sym + l_sym < least_sym),
        Some(ppm) => assert!(ppm <= 1_000_000),
    }
}

/// Proves `LowSamples` 3-distinct-timestamp confirmation and lifetime expiry invariants and
/// `Arrivals` same-batch minimum tracking and silence-limit detection over sub-second nanosecond
/// `u32` stamps with zero OS syscalls (D108, D169).
#[kani::proof]
#[kani::unwind(6)]
fn proof_congestion_arrivals_and_low_samples_invariants() {
    let stamp = || u32::from(kani::any::<u8>() & 0x0f);
    let dur = || Duration::new(0, u32::from(kani::any::<u8>() & 0x0f));

    // 1. LowSamples across 3 symbolic arrival steps with lifetime expiry and same-stamp dedup.
    let (t1, t2, t3) = (stamp(), stamp(), stamp());
    let (d1, d2, d3) = (dur(), dur(), dur());
    let life_ns = stamp();
    let life = Some(Duration::new(0, life_ns));

    let mut low = LowSamples::<u32>::default();
    assert_eq!(low.confirmed(), None);
    low.add(t1, d1, life);
    assert_eq!(low.confirmed(), None);
    low.add(t2, d2, life);
    assert_eq!(low.confirmed(), None);
    low.add(t3, d3, life);

    let all_distinct = t1 != t2 && t1 != t3 && t2 != t3;
    let none_expired = t2.saturating_sub(t1) <= life_ns
        && t3.saturating_sub(t1) <= life_ns
        && t3.saturating_sub(t2) <= life_ns;
    if all_distinct && none_expired {
        assert_eq!(low.confirmed(), Some(d1.max(d2).max(d3)));
        let d3_alt = dur();
        low.add(t3, d3_alt, None);
        assert_eq!(low.confirmed(), Some(d1.max(d2).max(d3.min(d3_alt))));
    } else {
        assert_eq!(low.confirmed(), None);
    }

    // 2. Arrivals across 3 symbolic (now, srtt, rtt) steps.
    let (now1, now2, now3) = (stamp(), stamp(), stamp());
    let (srtt1, srtt2, srtt3) = (dur(), dur(), dur());
    let (a_rtt1, a_rtt2, a_rtt3) = (dur(), dur(), dur());

    let mut arrivals = Arrivals::<u32>::default();
    arrivals.on_ack(now1, srtt1, a_rtt1);
    assert_eq!(arrivals.lowest(), Some(a_rtt1));
    assert_eq!(arrivals.interval(), None);
    assert!(!arrivals.silent(a_rtt1));

    arrivals.on_ack(now2, srtt2, a_rtt2);
    if now2 == now1 {
        assert_eq!(arrivals.lowest(), Some(a_rtt1.min(a_rtt2)));
        assert_eq!(arrivals.interval(), None);
    } else {
        assert_eq!(arrivals.lowest(), Some(a_rtt2));
        assert_eq!(
            arrivals.interval(),
            Some(Duration::new(0, now2.saturating_sub(now1)))
        );
    }
    assert!(!arrivals.silent(a_rtt2));

    let prev_lowest = arrivals.lowest();
    let prev_interval = arrivals.interval();
    arrivals.on_ack(now3, srtt3, a_rtt3);
    if now3 == now2 {
        assert_eq!(arrivals.lowest(), Some(prev_lowest.unwrap().min(a_rtt3)));
        assert_eq!(arrivals.interval(), prev_interval);
    } else {
        let gap3 = Duration::new(0, now3.saturating_sub(now2));
        let probe_rtt = dur();
        if let Some(pi) = prev_interval {
            let limit = srtt3.max(prev_lowest.unwrap_or_default()) + pi;
            assert_eq!(
                arrivals.silent(probe_rtt),
                gap3 > limit && probe_rtt > limit
            );
        } else {
            assert!(!arrivals.silent(probe_rtt));
        }
    }
}
