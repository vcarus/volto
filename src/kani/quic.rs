use crate::gate::hold::alike::expand;
use crate::gate::initial::{InitialHeader, fragment_range, words, zero_run};
use crate::hello::MAX_INITIAL_FLIGHT;
use crate::quic::unauthenticated::{
    BudgetTrip, Received, UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR,
    UNAUTHENTICATED_RECEIVE_TOTAL, budget_trip,
};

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
