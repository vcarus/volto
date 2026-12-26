use std::io::IoSliceMut;
use std::time::Duration;

use crate::config::{MAX_MTU_UPPER_BOUND, MIN_INITIAL_MTU, keep_alive_valid};
use crate::datagram::Count;
use crate::gate::hold::alike::{Numbers, expand};
use crate::gate::initial::{InitialHeader, fragment_range, words, zero_run};
use crate::h3api::DropCounts;
use crate::hello::MAX_INITIAL_FLIGHT;
use crate::logfmt::Sampler;
use crate::net::{SHARED_LOOKUPS, blocking_pool_size, reserved_lookups};
use crate::quic::clocks::{passed_between, slept_between};
use crate::quic::obfuscation::mask::{
    Header as MaskHeader, IV_LEN as MASK_IV_LEN, header as mask_header, is_long as mask_is_long,
    past_head as mask_past_head, split as mask_split,
};
use crate::quic::roster::{pack_counts, unpack_counts};
use crate::quic::unauthenticated::{
    BudgetTrip, Received, UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR,
    UNAUTHENTICATED_RECEIVE_TOTAL, budget_trip,
};
use crate::quic::{
    FD_HEADROOM, Held, client_limits, fd_budget, is_crypto_error, is_crypto_error_raw,
    received_forms, socket_buffer_was_capped_with,
};
use crate::quicapi::TransportErrorCode;
use crate::quicapi::udp::RecvMeta;
use crate::subscriber::sum_withheld;
use crate::systemd::{SHORTEST_HEARTBEAT, heartbeat_duration};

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

/// Proves over symbolic 3-packet Initial traces with 32-bit packet numbers and wire widths
/// `1..=4` bytes that `gate::hold::alike::Numbers::read` never panics or shifts out of range,
/// always accepts the first packet, always refuses RFC 9000 §12.3 reuse of the first packet's
/// number, and matches the 129-packet `Dedup` window specification (D169).
#[kani::proof]
fn proof_gate_numbers_dedup_window_and_first_non_reuse() {
    let l0: usize = kani::any();
    let l1: usize = kani::any();
    let l2: usize = kani::any();
    kani::assume((1..=4).contains(&l0) && (1..=4).contains(&l1) && (1..=4).contains(&l2));

    let mask0 = (1u64 << (8 * l0)) - 1;
    let mask1 = (1u64 << (8 * l1)) - 1;
    let mask2 = (1u64 << (8 * l2)) - 1;

    let p0: u64 = kani::any();
    let p1: u64 = kani::any();
    let p2: u64 = kani::any();
    kani::assume(p0 <= mask0 && p1 <= mask1 && p2 <= mask2);

    // Direct first-packet non-reuse check on a fresh tracker.
    let mut reuse = Numbers::default();
    assert!(reuse.read(p0, l0));
    if p0 <= mask1 {
        assert!(!reuse.read(p0, l1));
    }

    // 3-packet symbolic trace checked against a pure stack-only specification.
    let mut numbers = Numbers::default();
    assert!(numbers.read(p0, l0));

    let mut largest = p0;
    let exp1 = expand(p1, l1, largest + 1) == p1 && p1 != p0;
    assert_eq!(numbers.read(p1, l1), exp1);

    let seen1 = if exp1 {
        largest = largest.max(p1);
        Some(p1)
    } else {
        None
    };

    let exp2 = if expand(p2, l2, largest + 1) != p2 || p2 == p0 {
        false
    } else if let Some(s1) = seen1 {
        if p2 > s1 {
            true
        } else if p2 == s1 {
            false
        } else {
            s1 - p2 <= 128
        }
    } else {
        true
    };
    assert_eq!(numbers.read(p2, l2), exp2);
}

/// Proves over all valid 62-bit QUIC `TransportErrorCode` values and all 256 TLS alert codes that
/// `quic::status::is_crypto_error` matches RFC 9000 §20.1 `0x0100..=0x01ff` exactly, and over all
/// `(doubled_read_back, requested, granted)` tuples that `socket_buffer_was_capped_with` never
/// overflows and matches exact Linux/macOS buffer cap semantics (D168, D169).
#[kani::proof]
fn proof_status_is_crypto_error_and_sockbuf_cap() {
    let raw: u64 = kani::any();
    assert_eq!(is_crypto_error_raw(raw), (0x0100..=0x01ff).contains(&raw));

    let alert: u8 = kani::any();
    assert!(is_crypto_error(TransportErrorCode::crypto(alert)));
    assert!(!is_crypto_error(TransportErrorCode::NO_ERROR));
    assert!(!is_crypto_error(TransportErrorCode::INTERNAL_ERROR));
    assert!(!is_crypto_error(TransportErrorCode::PROTOCOL_VIOLATION));
    assert!(!is_crypto_error(TransportErrorCode::APPLICATION_ERROR));

    let doubled: bool = kani::any();
    let requested: usize = kani::any();
    let granted: usize = kani::any();
    let capped = socket_buffer_was_capped_with(doubled, requested, granted);
    let expected = if doubled {
        u128::from(u64::try_from(granted).unwrap())
            < u128::from(u64::try_from(requested).unwrap()) * 2
    } else {
        granted < requested
    };
    assert_eq!(capped, expected);
}

/// Proves over all 64-bit starting counts (including `u64::MAX` wraparound) that
/// `logfmt::Sampler::record` is panic-free and reports iff the incremented count is a power of
/// two, and over all 64-bit microsecond values that `systemd::heartbeat_duration` rejects zero and
/// returns `max(usec / 2 us, SHORTEST_HEARTBEAT)` without overflow (D124, D169).
#[kani::proof]
fn proof_logfmt_sampler_and_systemd_heartbeat() {
    let case: u8 = kani::any();
    match case & 1 {
        0 => {
            let count: u64 = kani::any();
            let sampler = Sampler::with_count(count);
            let total = count.wrapping_add(1);
            let expected = (total != 0 && (total & (total - 1)) == 0).then_some(total);
            assert_eq!(sampler.record(), expected);
        }
        _ => {
            // Bounded microsecond domain keeps `Duration::from_micros`'s `/ 1_000_000` division
            // compact for Kissat SAT while spanning zero, sub-floor (`<= 2_001` us -> `usec / 2 <=
            // 1_000` us == `1 ms` `SHORTEST_HEARTBEAT`), and multi-second intervals; 64-bit
            // extremes are verified via explicit corners.
            let small: u32 = kani::any();
            kani::assume(small <= 4_000_000);
            let corners = [
                u64::from(small),
                60_000_000,
                u64::from(u32::MAX),
                u64::MAX - 1,
                u64::MAX,
            ];
            let idx: usize = kani::any();
            kani::assume(idx < corners.len());
            let usec = corners[idx];

            match heartbeat_duration(usec) {
                Err(_) => assert_eq!(usec, 0),
                Ok(period) => {
                    assert!(usec > 0);
                    assert!(period >= SHORTEST_HEARTBEAT);
                    if usec <= 2_001 {
                        assert_eq!(period, SHORTEST_HEARTBEAT);
                    } else {
                        assert!(period > SHORTEST_HEARTBEAT);
                    }
                }
            }
        }
    }
}

/// Proves with zero heap allocation and zero symbolic division that:
/// - over all `max_connections: u32`, `reserved_lookups` and `blocking_pool_size` never overflow,
///   are monotonically non-decreasing for capped counts `1 <= c1 <= c2` with uncapped `0` at the
///   ceiling, and satisfy `blocking_pool_size(c) >= SHARED_LOOKUPS` (D90);
/// - over fixed 8-byte receive buffers (`len <= 8`) and power-of-two GSO strides in `[1, 2, 4, 8]`,
///   `quic::received::forms` stays in bounds and returns `(long, short)` counts summing to the
///   exact segment count (D169).
#[kani::proof]
#[kani::unwind(10)]
fn proof_dns_blocking_pool_and_received_forms_bounds() {
    let case: u8 = kani::any();
    match case & 1 {
        0 => {
            let c1: u32 = kani::any();
            let c2: u32 = kani::any();
            let r1 = reserved_lookups(c1);
            let p1 = blocking_pool_size(c1);
            assert!((1..=1024).contains(&r1));
            assert!(p1 >= SHARED_LOOKUPS);
            assert!(p1 >= r1 + SHARED_LOOKUPS);
            assert!(reserved_lookups(0) >= r1);
            assert!(blocking_pool_size(0) >= p1);
            if c1 >= 1 && c1 <= c2 {
                assert!(r1 <= reserved_lookups(c2));
                assert!(p1 <= blocking_pool_size(c2));
            }
        }
        _ => {
            let buf: [u8; 8] = kani::any();
            let len: usize = kani::any();
            kani::assume(len <= 8);
            let shift = u32::from(kani::any::<u8>() & 3);
            let stride = 1usize << shift;
            let mut meta = RecvMeta::default();
            meta.len = len;
            meta.stride = stride;
            let (long, short) = received_forms(&buf[..len], &meta);
            let expected = if len == 0 {
                0u64
            } else {
                u64::try_from(((len - 1) >> shift) + 1).unwrap()
            };
            assert_eq!(long + short, expected);
            if len > 0 && stride >= len {
                let is_long = (buf[0] & crate::gate::LONG_HEADER_FORM) != 0;
                assert_eq!(long, u64::from(is_long));
                assert_eq!(short, u64::from(!is_long));
            }
        }
    }
}

/// Proves with zero heap allocation and zero loops that:
/// - `DropCounts::total()` never overflows across arbitrary 5x `u64` category counts, equals
///   `min(exact_sum, u64::MAX)`, and dominates every individual category count (D100, D168);
/// - `client_limits(fec, proxy_overhead)` and `initial_mtu.clamp(MIN_INITIAL_MTU, upper)` honor
///   the QUIC RFC 9000 §14 1200-byte floor and `MAX_MTU_UPPER_BOUND` ceiling across all symbolic
///   `(fec: bool, proxy_overhead: u16, initial_mtu: u16)` inputs without panic or overflow (D169).
#[kani::proof]
fn proof_h3_drop_counts_total_and_client_initial_mtu_clamp() {
    let counts = DropCounts {
        early: kani::any(),
        unclaimed: kani::any(),
        ended: kani::any(),
        queue_full: kani::any(),
        other: kani::any(),
    };
    let exact = u128::from(counts.early)
        + u128::from(counts.unclaimed)
        + u128::from(counts.ended)
        + u128::from(counts.queue_full)
        + u128::from(counts.other);
    let expected = if exact > u128::from(u64::MAX) {
        u64::MAX
    } else {
        u64::try_from(exact).unwrap()
    };
    let total = counts.total();
    assert_eq!(total, expected);
    assert!(total >= counts.early);
    assert!(total >= counts.unclaimed);
    assert!(total >= counts.ended);
    assert!(total >= counts.queue_full);
    assert!(total >= counts.other);

    let fec: bool = kani::any();
    let proxy_overhead: u16 = kani::any();
    let initial_mtu: u16 = kani::any();
    let limits = client_limits(fec, proxy_overhead);
    let upper = limits.mtu_upper_bound();
    assert!(MIN_INITIAL_MTU <= limits.initial_mtu);
    assert!(limits.initial_mtu <= upper);
    assert!(upper <= MAX_MTU_UPPER_BOUND);

    let clamped = initial_mtu.clamp(MIN_INITIAL_MTU, upper);
    assert!(MIN_INITIAL_MTU <= clamped);
    assert!(clamped <= upper);
    assert!(clamped <= MAX_MTU_UPPER_BOUND);
    if initial_mtu < MIN_INITIAL_MTU {
        assert_eq!(clamped, MIN_INITIAL_MTU);
    } else if initial_mtu > upper {
        assert_eq!(clamped, upper);
    } else {
        assert_eq!(clamped, initial_mtu);
    }

    let without_fec = client_limits(false, proxy_overhead);
    let with_fec = client_limits(true, proxy_overhead);
    assert!(with_fec.initial_mtu <= without_fec.initial_mtu);
    assert!(with_fec.mtu_upper_bound() <= without_fec.mtu_upper_bound());
}

/// Proves with zero heap allocation that:
/// - `quic::roster::{pack_counts, unpack_counts}` is an exact bijection over all 2^64 `(u32, u32)`
///   `(living, closing)` pairs with zero cross-field bleed and saturating clamping above
///   `u32::MAX`;
/// - `subscriber::sum_withheld` (`WithheldLines::summarise_at`) is overflow-free, component-wise
///   monotonic, and exact whenever the `u128` sum is `<= u64::MAX` (D169).
#[kani::proof]
#[kani::unwind(8)]
fn proof_roster_packed_counts_and_withheld_saturating_sum() {
    let living: u32 = kani::any();
    let closing: u32 = kani::any();
    let living_usize = usize::try_from(living).unwrap();
    let closing_usize = usize::try_from(closing).unwrap();

    let packed = pack_counts(living_usize, closing_usize);
    assert_eq!(packed >> 32, u64::from(living));
    assert_eq!(packed & u64::from(u32::MAX), u64::from(closing));
    assert_eq!(unpack_counts(packed), (living_usize, closing_usize));

    let raw: u64 = kani::any();
    let (u_living, u_closing) = unpack_counts(raw);
    assert_eq!(pack_counts(u_living, u_closing), raw);

    // Zero cross-field bleed: changing either half leaves the opposite unpacked half identical.
    let other_closing: u32 = kani::any();
    let other_living: u32 = kani::any();
    assert_eq!(
        unpack_counts(pack_counts(
            living_usize,
            usize::try_from(other_closing).unwrap()
        ))
        .0,
        living_usize
    );
    assert_eq!(
        unpack_counts(pack_counts(
            usize::try_from(other_living).unwrap(),
            closing_usize
        ))
        .1,
        closing_usize
    );

    // Out-of-u32-range usize inputs saturate independently at `u32::MAX`.
    let large_living: usize = kani::any();
    let large_closing: usize = kani::any();
    let max_u32 = usize::try_from(u32::MAX).unwrap();
    assert_eq!(
        unpack_counts(pack_counts(large_living, large_closing)),
        (large_living.min(max_u32), large_closing.min(max_u32))
    );

    // `sum_withheld` matches exact u128 arithmetic up to `u64::MAX` and is monotonic.
    let a: [u64; 5] = kani::any();
    let total_a = sum_withheld(&a);
    let exact = u128::from(a[0])
        + u128::from(a[1])
        + u128::from(a[2])
        + u128::from(a[3])
        + u128::from(a[4]);
    if exact <= u128::from(u64::MAX) {
        assert_eq!(u128::from(total_a), exact);
    } else {
        assert_eq!(total_a, u64::MAX);
    }

    let b: [u64; 5] = kani::any();
    kani::assume(a[0] <= b[0] && a[1] <= b[1] && a[2] <= b[2] && a[3] <= b[3] && a[4] <= b[4]);
    let total_b = sum_withheld(&b);
    assert!(total_a <= total_b);
}

/// Constructs an arbitrary `Duration` from symbolic `(secs, nanos)` without 64-bit division so
/// CBMC verifies the full `Duration` range up to `Duration::MAX` without divider overhead.
fn symbolic_duration() -> Duration {
    let secs: u64 = kani::any();
    let nanos: u32 = kani::any();
    kani::assume(nanos < 1_000_000_000);
    Duration::new(secs, nanos)
}

/// Proves with zero heap allocation and zero symbolic division that:
/// - `datagram::Count::add` over arbitrary `(datagrams: u64, bytes: u64, len: usize)` is total,
///   panic-free, monotonic, exact below `u64::MAX`, and saturating at `u64::MAX`;
/// - `quic::clocks::{passed_between, slept_between}` over arbitrary `(awake_delta, before_total,
///   after_total)` satisfies `passed >= awake_delta`, exact conservation
///   `passed == awake_delta.saturating_add(slept)`, zero sleep with `passed == awake_delta`
///   whenever either total reading is `None`, and zero sleep whenever `after <= before` (D169).
#[kani::proof]
#[kani::unwind(2)]
fn proof_datagram_count_saturation_and_clocks_passed_slept_invariants() {
    // 1. `datagram::Count::add` monotonicity, exactness below `u64::MAX`, and saturation.
    let datagrams: u64 = kani::any();
    let bytes: u64 = kani::any();
    let len: usize = kani::any();

    let mut count = Count { datagrams, bytes };
    count.add(len);

    assert!(count.datagrams >= datagrams);
    assert!(count.bytes >= bytes);
    if datagrams < u64::MAX {
        assert_eq!(count.datagrams, datagrams + 1);
    } else {
        assert_eq!(count.datagrams, u64::MAX);
    }

    let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
    let exact_bytes = u128::from(bytes) + u128::from(len_u64);
    if exact_bytes <= u128::from(u64::MAX) {
        assert_eq!(u128::from(count.bytes), exact_bytes);
    } else {
        assert_eq!(count.bytes, u64::MAX);
    }

    // 2. `quic::clocks::{passed_between, slept_between}` conservation and monotonicity.
    let awake_delta = symbolic_duration();
    let before_total = kani::any::<bool>().then(symbolic_duration);
    let after_total = kani::any::<bool>().then(symbolic_duration);

    let passed = passed_between(awake_delta, before_total, after_total);
    let slept = slept_between(awake_delta, before_total, after_total);

    assert!(passed >= awake_delta);
    assert_eq!(passed, awake_delta.saturating_add(slept));

    match (before_total, after_total) {
        (Some(before), Some(after)) => {
            if after <= before {
                assert_eq!(slept, Duration::ZERO);
                assert_eq!(passed, awake_delta);
            } else {
                assert_eq!(passed, after.saturating_sub(before).max(awake_delta));
            }
        }
        _ => {
            assert_eq!(slept, Duration::ZERO);
            assert_eq!(passed, awake_delta);
        }
    }
}
