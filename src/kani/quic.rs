use std::io::IoSliceMut;

use crate::config::keep_alive_valid;
use crate::gate::hold::alike::expand;
use crate::gate::initial::{InitialHeader, fragment_range, words, zero_run};
use crate::hello::MAX_INITIAL_FLIGHT;
use crate::quic::obfuscation::mask::{
    Header as MaskHeader, IV_LEN as MASK_IV_LEN, header as mask_header, is_long as mask_is_long,
    past_head as mask_past_head, split as mask_split,
};
use crate::quic::unauthenticated::{
    BudgetTrip, Received, UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR,
    UNAUTHENTICATED_RECEIVE_TOTAL, budget_trip,
};
use crate::quic::{FD_HEADROOM, Held, fd_budget};
use crate::quicapi::udp::RecvMeta;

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

/// Exact number of datagrams `Held::hand_up` emits from one receive slot of `entry <= 8` bytes,
/// capped at `5` so callers can bound total datagrams without symbolic division.
fn unbatch_slot_datagrams(len: usize, stride: usize, entry: usize) -> usize {
    let eff = len.min(entry);
    if eff == 0 || stride == 0 || stride >= eff {
        1
    } else if stride * 2 >= eff {
        2
    } else if stride * 3 >= eff {
        3
    } else if stride * 4 >= eff {
        4
    } else {
        5
    }
}

/// Proves over compact `Held<2>` states (`entry <= 8`, `filled <= 2`, symbolic `len` and `stride`
/// across `0..=12` including `stride == 0`, `len > entry`, and `stride > len`, and symbolic caller
/// buffer sizes `0..=8`) that `Held::hand_up` never panics or slices out of bounds, drains
/// `holds() == false` in `<= 4` calls when `room >= 1`, sets every output
/// `meta.stride == meta.len <= caller_buf_len`, and preserves exact prefix bytes in arrival order
/// (D169).
#[kani::proof]
#[kani::unwind(8)]
fn proof_unbatch_hand_up_in_bounds() {
    let raw: [u8; 16] = kani::any();
    let entry: usize = kani::any();
    kani::assume(entry <= 8);
    let filled: usize = kani::any();
    kani::assume(filled <= 2);

    let len0: usize = kani::any();
    let stride0: usize = kani::any();
    let len1: usize = kani::any();
    let stride1: usize = kani::any();
    kani::assume(len0 <= 12 && stride0 <= 12 && len1 <= 12 && stride1 <= 12);

    let mut total_datagrams = 0usize;
    if filled >= 1 {
        total_datagrams += unbatch_slot_datagrams(len0, stride0, entry);
    }
    if filled >= 2 {
        total_datagrams += unbatch_slot_datagrams(len1, stride1, entry);
    }
    // Bound total emitted datagrams to 4 so a 4-call drain loop with `room >= 1` always reaches
    // `holds() == false` within `#[kani::unwind(8)]`.
    kani::assume(total_datagrams <= 4);

    let mut in_metas = [RecvMeta::default(); 2];
    in_metas[0].len = len0;
    in_metas[0].stride = stride0;
    in_metas[1].len = len1;
    in_metas[1].stride = stride1;

    // Concrete 16-byte buffer capacity avoids symbolic-capacity allocation branches in CBMC;
    // `Held::hand_up` reads only `0..2 * entry` (`<= 16`).
    let mut held = Held::<2>::from_received_for_kani(raw.to_vec(), entry, in_metas, filled);

    let room: usize = kani::any();
    kani::assume((1..=2).contains(&room));
    let cap0: usize = kani::any();
    let cap1: usize = kani::any();
    kani::assume(cap0 <= 8 && cap1 <= 8);

    // Reference cursor tracking the exact next `(slot, offset)` in `raw` in arrival order.
    let mut exp_slot = 0usize;
    let mut exp_off = 0usize;
    let mut total_handed = 0usize;

    for _ in 0..4 {
        let mut s0 = [0u8; 8];
        let mut s1 = [0u8; 8];
        let mut out_metas = [RecvMeta::default(); 2];
        let handed = {
            let mut out_bufs = [
                IoSliceMut::new(&mut s0[..cap0]),
                IoSliceMut::new(&mut s1[..cap1]),
            ];
            held.hand_up_for_kani(&mut out_bufs[..room], &mut out_metas[..room])
        };
        assert!(handed <= room);
        total_handed += handed;

        for i in 0..handed {
            assert!(exp_slot < filled);
            let m = in_metas[exp_slot];
            let start = exp_slot * entry;
            let eff = m.len.min(entry);
            let rest_start = start + exp_off.min(eff);
            let rest_len = eff - exp_off.min(eff);
            let dlen = if m.stride == 0 {
                rest_len
            } else {
                m.stride.min(rest_len)
            };
            exp_off += dlen;
            if exp_off >= eff {
                exp_slot += 1;
                exp_off = 0;
            }

            let (out_buf, cap) = if i == 0 {
                (&s0[..cap0], cap0)
            } else {
                (&s1[..cap1], cap1)
            };
            let expected_len = dlen.min(cap);
            assert_eq!(out_metas[i].len, expected_len);
            assert_eq!(out_metas[i].stride, out_metas[i].len);
            assert!(out_metas[i].len <= cap);
            if expected_len > 0 {
                let probe: usize = kani::any();
                kani::assume(probe < expected_len);
                assert_eq!(out_buf[probe], raw[rest_start + probe]);
            }
        }
    }

    assert!(!held.holds_for_kani());
    assert_eq!(exp_slot, filled);
    assert_eq!(total_handed, total_datagrams);
}

/// Proves over all 2^128 `(keep_alive_interval, max_idle_timeout)` pairs that `keep_alive_valid`
/// never panics or overflows and returns `true` iff `keep_alive_interval == 0` or
/// `2 * keep_alive_interval < max_idle_timeout` in exact arithmetic (D86, D169).
#[kani::proof]
fn proof_keep_alive_no_overflow() {
    let keep_alive_interval: u64 = kani::any();
    let max_idle_timeout: u64 = kani::any();

    let valid = keep_alive_valid(keep_alive_interval, max_idle_timeout);
    let expected = keep_alive_interval == 0
        || (u128::from(keep_alive_interval) * 2 < u128::from(max_idle_timeout));
    assert_eq!(valid, expected);
}

/// Proves over all 2^64 `(max_connections, max_targets_per_conn)` pairs that `fd_budget` never
/// panics or overflows and equals `max(max_connections, 1) * max_targets_per_conn + FD_HEADROOM`
/// in exact arithmetic (D169).
#[kani::proof]
fn proof_fd_budget_no_overflow() {
    let max_connections: u32 = kani::any();
    let max_targets_per_conn: u32 = kani::any();

    let budget = fd_budget(max_connections, max_targets_per_conn);
    let exact = u128::from(max_connections.max(1)) * u128::from(max_targets_per_conn)
        + u128::from(FD_HEADROOM);
    assert_eq!(u128::from(budget), exact);
}

/// Proves over all symbolic 32-byte datagram slices (`len <= 32`) and 16-byte IVs with zero heap
/// allocation, zero dynamic slice `memcmp` loops, and zero symbolic division that
/// `obfuscation::mask::{split, is_long, past_head, header}` are panic-free and match their exact
/// wire specifications (D142, D169).
#[kani::proof]
#[kani::unwind(18)]
fn proof_obfuscation_mask_header_and_split_in_bounds() {
    let raw: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 32);
    let iv: [u8; MASK_IV_LEN] = kani::any();

    // 1. `is_long` checks the high bit of byte 0 iff non-empty.
    assert_eq!(mask_is_long(&raw[..len]), len > 0 && (raw[0] & 0x80) != 0);

    // 2. `past_head` adds 2 to the 128-bit big-endian IV modulo 2^128.
    assert_eq!(
        mask_past_head(iv),
        u128::from_be_bytes(iv).wrapping_add(2).to_be_bytes()
    );

    // 3. `split` returns None iff len <= IV_LEN; otherwise partitions body and 16-byte tail.
    // Probe one symbolic index rather than calling slice `PartialEq` (`memcmp`) over a symbolic
    // offset, keeping CBMC completely loop-free.
    let mut buf = raw;
    match mask_split(&mut buf[..len]) {
        None => assert!(len <= MASK_IV_LEN),
        Some((body, tail)) => {
            assert!(len > MASK_IV_LEN);
            assert_eq!(body.len(), len - MASK_IV_LEN);
            let idx: usize = kani::any();
            kani::assume(idx < MASK_IV_LEN);
            assert_eq!(tail[idx], raw[len - MASK_IV_LEN + idx]);
        }
    }

    // 4. `header` extracts Some(8-byte cid) iff Short with len >= 9 or LongV1 with version == 1,
    // dcid_len == 8, and len >= 14.
    let got = mask_header(&raw[..len]);
    let cid_idx: usize = kani::any();
    kani::assume(cid_idx < 8);
    if len == 0 {
        assert!(got.is_none());
    } else if (raw[0] & 0x80) == 0 {
        let (kind, cid) = got.expect("non-empty short header");
        assert_eq!(kind, MaskHeader::Short);
        if len >= 9 {
            let cid = cid.expect("short header >= 9 bytes has 8-byte cid");
            assert_eq!(cid.len(), 8);
            assert_eq!(cid[cid_idx], raw[1 + cid_idx]);
        } else {
            assert!(cid.is_none());
        }
    } else {
        let is_v1 = len >= 5 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 && raw[4] == 1;
        if !is_v1 {
            assert!(got.is_none());
        } else {
            let (kind, cid) = got.expect("v1 long header");
            assert_eq!(kind, MaskHeader::LongV1);
            if len >= 14 && raw[5] == 8 {
                let cid = cid.expect("v1 long header with dcid_len == 8 and len >= 14");
                assert_eq!(cid.len(), 8);
                assert_eq!(cid[cid_idx], raw[6 + cid_idx]);
            } else {
                assert!(cid.is_none());
            }
        }
    }
}
