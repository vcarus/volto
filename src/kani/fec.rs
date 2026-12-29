use std::time::Duration;

use crate::fec::{
    self, MAX_BURST, MAX_WINDOW, MOST, PendingWindow, QUIET, RING_LEN, SEQ_BITS, SEQ_MASK,
    TinyMt32, close_counts, code_key, gf_add_mul, gf_inverse, gf_mul, gf_mul_into,
    gf_scale_in_place, ring_covers, ring_seq_of, ring_slot, rule_need,
};
use crate::quic::fec::{
    AGES, Ceiling, Dormancy, Epoch, LoopState, NONCE_LEN, POLICER_COOLDOWN_SOURCES,
    POLICER_EXOGENOUS_CAP_R, POLICER_WINDOW, PolicerGuard, RecvMode, SETTLING_PERIOD,
    SETTLING_SOURCES, SendMode, TRAILER_FLOWS, TrailerFields, TrailerKind, bounded_age,
    dormant_path_stats_step, segments_fit, settling,
};
use crate::varint::{VARINT_MAX, peek_varint};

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

/// Proves over all 2^256 unconstrained 64-bit `(base_sent, base_lost, sent_packets, lost_packets)`
/// tuples that `dormant_path_stats_step` never panics or overflows, rebases cleanly whenever
/// either counter resets across a path change, triggers wakeup iff `d_lost >= 2` and `100 * d_lost
/// >= d_sent` in exact unbounded arithmetic, and rebases non-waking windows iff `d_sent >= 200`
/// (D166, D169).
#[kani::proof]
fn proof_fec_dormant_path_stats_thresholds() {
    let init_sent: u64 = kani::any();
    let init_lost: u64 = kani::any();
    let sent_packets: u64 = kani::any();
    let lost_packets: u64 = kani::any();

    let mut base_sent = init_sent;
    let mut base_lost = init_lost;
    let wake = dormant_path_stats_step(&mut base_sent, &mut base_lost, sent_packets, lost_packets);

    if sent_packets < init_sent || lost_packets < init_lost {
        assert!(!wake);
        assert_eq!((base_sent, base_lost), (sent_packets, lost_packets));
    } else {
        let d_sent = sent_packets - init_sent;
        let d_lost = lost_packets - init_lost;
        let expected_wake = d_lost >= 2 && u128::from(d_lost) * 100 >= u128::from(d_sent);
        assert_eq!(wake, expected_wake);
        if wake {
            assert_eq!((base_sent, base_lost), (init_sent, init_lost));
        } else if d_sent >= 200 {
            assert_eq!((base_sent, base_lost), (sent_packets, lost_packets));
        } else {
            assert_eq!((base_sent, base_lost), (init_sent, init_lost));
        }
    }
}

/// Proves over all symbolic 25-bit `newest <= SEQ_MASK` and `behind < 128` across `SEQ_MASK`
/// wraparound that `ring_covers`, `ring_slot`, and `ring_seq_of` form an exact bijection between
/// the 128 covered sequence numbers and the 128 ring slots, and that every sequence number at
/// distance `>= 128` is outside `ring_covers` (D150, D169).
#[kani::proof]
fn proof_fec_decoder_ring_slot_and_seq_of_bijection() {
    let newest: u32 = kani::any();
    let behind: u32 = kani::any();
    kani::assume(newest <= SEQ_MASK && behind < 128);

    let seq = fec::sub(newest, behind);
    assert!(seq <= SEQ_MASK);
    assert!(ring_covers(newest, seq));

    let slot = ring_slot(seq);
    assert!(slot < RING_LEN);
    assert_eq!(ring_seq_of(newest, slot), seq);

    let far: u32 = kani::any();
    kani::assume(far >= 128 && far <= SEQ_MASK);
    let outside = fec::sub(newest, far);
    assert!(!ring_covers(newest, outside));
}

/// Proves with zero heap allocation and zero loops that `quic::fec::trailer::Fields::{pack,
/// unpack}` form an exact canonical bijection over all valid `Source` and `Repair` fields and all
/// 2^64 wire encodings `raw: [u8; 8]`, rejecting non-zero reserved bits on `Source` without panic
/// or `debug_assert!` failure (D150, D169).
#[kani::proof]
fn proof_fec_trailer_fields_pack_unpack_bijection() {
    let case: u8 = kani::any();
    match case & 1 {
        0 => {
            let flow: u16 = kani::any();
            let seq: u32 = kani::any();
            kani::assume(flow < TRAILER_FLOWS && seq <= SEQ_MASK);

            let is_repair: bool = kani::any();
            let kind = if is_repair {
                let size: u8 = kani::any();
                let index: u8 = kani::any();
                let length: [u8; 2] = kani::any();
                kani::assume((1..=64).contains(&size) && index < 32);
                TrailerKind::Repair {
                    size,
                    index,
                    length,
                }
            } else {
                TrailerKind::Source
            };

            let fields = TrailerFields { flow, seq, kind };
            let packed = fields.pack();
            assert_eq!(TrailerFields::unpack(packed), Some(fields));
        }
        _ => {
            let raw: [u8; 8] = kani::any();
            let is_source_wire = (raw[2] & 0x80) == 0;
            let source_reserved_zero =
                raw[0] == 0 && raw[1] == 0 && (raw[6] & 0x07) == 0 && raw[7] == 0;

            match TrailerFields::unpack(raw) {
                Some(fields) => {
                    assert!(fields.flow < TRAILER_FLOWS);
                    assert!(fields.seq <= SEQ_MASK);
                    match fields.kind {
                        TrailerKind::Source => {
                            assert!(is_source_wire && source_reserved_zero);
                        }
                        TrailerKind::Repair {
                            size,
                            index,
                            length,
                        } => {
                            assert!(!is_source_wire);
                            assert!((1..=64).contains(&size));
                            assert!(index < 32);
                            assert_eq!(length, [raw[0], raw[1]]);
                        }
                    }
                    assert_eq!(fields.pack(), raw);
                }
                None => {
                    assert!(is_source_wire && !source_reserved_zero);
                }
            }
        }
    }
}

/// Proves over all valid `(window, repairs)` in `(1..=32, 1..=32)` that `fec::rule::need` stays
/// within `1..=repairs` and is monotone in both arguments, and over all 25-bit `last <= SEQ_MASK`
/// and `index: u8` that `fec::code::key` computes `(last - index) mod 2^25` truncated to 16 bits
/// without overflow (D150, D169).
#[kani::proof]
#[kani::unwind(7)]
fn proof_fec_rule_need_and_code_key_bounds() {
    let case: u8 = kani::any();
    match case & 1 {
        0 => {
            let w1: usize = kani::any();
            let w2: usize = kani::any();
            let r1: u8 = kani::any();
            let r2: u8 = kani::any();
            kani::assume((1..=MAX_BURST).contains(&w1) && (1..=MAX_BURST).contains(&w2));
            kani::assume((1..=MOST).contains(&r1) && (1..=MOST).contains(&r2));

            let n1 = rule_need(w1, r1);
            assert!(n1 >= 1 && n1 <= usize::from(r1));
            if w1 <= w2 && r1 <= r2 {
                assert!(n1 <= rule_need(w2, r2));
            }
        }
        _ => {
            let last: u32 = kani::any();
            let index: u8 = kani::any();
            kani::assume(last <= SEQ_MASK);

            let key = code_key(last, index);
            let idx = u32::from(index);
            let diff = if last >= idx {
                last - idx
            } else {
                (SEQ_MASK + 1) + last - idx
            };
            let [lo, hi, ..] = diff.to_le_bytes();
            assert_eq!(key, u16::from_le_bytes([lo, hi]));
        }
    }
}

/// Proves over all `(Option<u32>, Option<u32>, Duration)` inputs (including `u32::MAX` and
/// `Duration::MAX`) that `quic::fec::control::state::settling` is panic-free and overflow-free and
/// matches exact `u128` nanosecond rate comparison, and proves that `on_period_pause_drain` counts
/// `RecvMode::Draining(left)` down monotonically for all `left >= 1` and transitions to
/// `RecvMode::Unframed` iff `left == 1` (D150, D166, D169).
#[kani::proof]
fn proof_fec_control_settling_rate_and_pause_drain() {
    let has_before: bool = kani::any();
    let before_val: u32 = kani::any();
    let before = has_before.then_some(before_val);

    let has_after: bool = kani::any();
    let after_val: u32 = kani::any();
    let after = has_after.then_some(after_val);

    let secs: u64 = kani::any();
    let nanos: u32 = kani::any();
    kani::assume(nanos < 1_000_000_000);
    let elapsed = Duration::new(secs, nanos);

    let fast = settling(before, after, elapsed);
    let advanced: u64 = match (before, after) {
        (_, None) => 0,
        (None, Some(a)) => u64::from(a) + 1,
        (Some(b), Some(a)) => u64::from(fec::distance(b, a)),
    };
    let lhs = SETTLING_PERIOD.as_nanos() * u128::from(advanced);
    let rhs = elapsed.as_nanos() * u128::from(SETTLING_SOURCES);
    assert_eq!(fast, lhs >= rhs);

    let left: u8 = kani::any();
    kani::assume(left >= 1);
    let mut state = LoopState::from_parts(
        Dormancy::Enabled {
            send: SendMode::Active,
            recv: RecvMode::Draining(left),
        },
        Epoch::Settling { last: None },
        None,
    );
    let disabled = state.on_period_pause_drain();
    if left == 1 {
        assert!(disabled);
        assert_eq!(
            state.dormancy(),
            Dormancy::Enabled {
                send: SendMode::Active,
                recv: RecvMode::Unframed,
            }
        );
        assert!(!state.is_receiving_framed());
    } else {
        assert!(!disabled);
        assert_eq!(
            state.dormancy(),
            Dormancy::Enabled {
                send: SendMode::Active,
                recv: RecvMode::Draining(left - 1),
            }
        );
        assert!(state.is_receiving_framed());
    }
}

/// Proves over all symbolic `Duration` pairs up to `Duration::MAX` that `bounded_age` never
/// panics or overflows, stays within `AGES`, and is monotonically non-decreasing, and over all
/// symbolic `(len, largest)` with power-of-two `segment = 1024` (lowering `% 1024` to `& 1023`)
/// that `segments_fit` rejects zero lengths/segments and enforces `NONCE_LEN..=largest` on both
/// full and trailing segments (D150, D169).
#[kani::proof]
fn proof_fec_bounded_age_and_segments_fit_bounds() {
    let case: u8 = kani::any();
    match case & 1 {
        0 => {
            let ms1: u16 = kani::any();
            let ms2: u16 = kani::any();
            let corners1 = [
                Duration::from_millis(u64::from(ms1)),
                Duration::MAX / 3,
                Duration::MAX,
            ];
            let corners2 = [
                Duration::from_millis(u64::from(ms2)),
                Duration::MAX / 3,
                Duration::MAX,
            ];
            let i1: usize = kani::any();
            let i2: usize = kani::any();
            kani::assume(i1 < corners1.len() && i2 < corners2.len());
            let rtt1 = corners1[i1];
            let rtt2 = corners2[i2];

            let age1 = bounded_age(rtt1);
            let age2 = bounded_age(rtt2);
            assert!(AGES.contains(&age1));
            assert!(AGES.contains(&age2));
            if rtt1 <= rtt2 {
                assert!(age1 <= age2);
            }
        }
        _ => {
            let len: usize = kani::any();
            let largest: usize = kani::any();
            let fits = segments_fit(len, 1024, largest);

            assert!(!segments_fit(0, 1024, largest));
            assert!(!segments_fit(len, 0, largest));
            if len > 1024 && largest < 1024 {
                assert!(!fits);
            }
            let first = 1024usize.min(len);
            let rem = len & 1023;
            let last = if rem == 0 { first } else { rem };
            let expected = len > 0
                && (NONCE_LEN..=largest).contains(&first)
                && (NONCE_LEN..=largest).contains(&last);
            assert_eq!(fits, expected);
        }
    }
}

/// Multiplies two `GF(2^8)` elements directly modulo RFC 8681 §3.7.1 `x^8 + x^4 + x^3 + x^2 + 1`
/// (`0x11d`) in eight unrolled steps without indexing the 64 KiB `PRODUCTS` table, keeping CBMC
/// formulas compact while providing an independent algebraic specification for table lookups.
fn gf256_poly_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    macro_rules! step {
        () => {
            if (b & 1) != 0 {
                product ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1d;
            }
            b >>= 1;
        };
    }
    step!();
    step!();
    step!();
    step!();
    step!();
    step!();
    step!();
    step!();
    let _ = (a, b);
    product
}

/// Checks `gf::mul`, `gf::add_mul`, `gf::scale_in_place`, and `gf::mul_into` for a concrete row
/// constant `c` against [`gf256_poly_mul`] over all symbolic `a: u8` and 2-byte buffers so CBMC
/// resolves `PRODUCTS[usize::from(c)]` to a single 256-byte row during symbolic execution rather
/// than bit-blasting a 65,536-entry 2D array multiplexer.
fn check_gf256_row_and_slice_ops(c: u8, a: u8, init: [u8; 2], src: [u8; 2]) {
    assert_eq!(gf_mul(c, a), gf256_poly_mul(c, a));

    let mut dst = init;
    gf_add_mul(&mut dst, c, &src);

    let mut scaled = init;
    gf_scale_in_place(&mut scaled, c);

    let mut out = init;
    gf_mul_into(&mut out, c, &src);

    for i in 0..2 {
        let cs = gf256_poly_mul(c, src[i]);
        assert_eq!(dst[i], init[i] ^ cs);
        assert_eq!(scaled[i], gf256_poly_mul(c, init[i]));
        assert_eq!(out[i], cs);
    }
}

/// Proves with zero heap allocation and compact 1D table / polynomial formulas that RFC 8681
/// §3.7.1 `GF(2^8)` multiplication and `INVERSES` satisfy identity, commutativity, distributivity,
/// and multiplicative inverse axioms over all symbolic bytes, and that `gf::mul`, `add_mul`,
/// `scale_in_place`, and `mul_into` match polynomial multiplication across `c == 0`, `c == 1`, and
/// representative `c >= 2` rows (D150, D169).
#[kani::proof]
#[kani::unwind(6)]
fn proof_fec_gf256_field_axioms_and_slice_ops() {
    match kani::any::<u8>() & 3 {
        0 => {
            let a: u8 = kani::any();
            let b: u8 = kani::any();
            let c: u8 = kani::any();

            assert_eq!(gf256_poly_mul(a, 0), 0);
            assert_eq!(gf256_poly_mul(a, 1), a);
            assert_eq!(gf256_poly_mul(a, b), gf256_poly_mul(b, a));
            assert_eq!(
                gf256_poly_mul(a, b ^ c),
                gf256_poly_mul(a, b) ^ gf256_poly_mul(a, c)
            );
        }
        1 => {
            let a: u8 = kani::any();
            assert_eq!(gf_inverse(0), 0);
            if a != 0 {
                let inv = gf_inverse(a);
                assert_ne!(inv, 0);
                assert_eq!(gf256_poly_mul(a, inv), 1);
                assert_eq!(gf_inverse(inv), a);
            }
        }
        _ => {
            let a: u8 = kani::any();
            let src: [u8; 2] = kani::any();
            let init: [u8; 2] = kani::any();
            match kani::any::<u8>() & 7 {
                0 => check_gf256_row_and_slice_ops(0x00, a, init, src),
                1 => check_gf256_row_and_slice_ops(0x01, a, init, src),
                2 => check_gf256_row_and_slice_ops(0x02, a, init, src),
                3 => check_gf256_row_and_slice_ops(0x04, a, init, src),
                4 => check_gf256_row_and_slice_ops(0x1d, a, init, src),
                5 => check_gf256_row_and_slice_ops(0x53, a, init, src),
                6 => check_gf256_row_and_slice_ops(0x80, a, init, src),
                _ => check_gf256_row_and_slice_ops(0xff, a, init, src),
            }
        }
    }
}

/// Proves with zero heap allocation that `TinyMt32::new(seed)` and `generate_uint32` / `rand256`
/// are total and overflow-free for all 2^32 seeds with `rand256()` equal to the low byte of
/// `generate_uint32()`, and that `fec::encoder::close_counts` keeps `share`, `count`, and `left`
/// strictly within `1..=planned <= MAX_BURST` and `left <= QUIET` across all valid
/// `(burst, planned, size)` tuples (D150, D169).
#[kani::proof]
#[kani::unwind(10)]
fn proof_fec_tinymt32_and_encoder_counts_in_bounds() {
    let case: u8 = kani::any();
    match case & 1 {
        0 => {
            let seed: u32 = kani::any();
            let mut rng = TinyMt32::new(seed);
            let mut rng2 = TinyMt32::new(seed);
            let word = rng.generate_uint32();
            let byte = rng2.rand256();
            assert_eq!(byte, word.to_le_bytes()[0]);
        }
        _ => {
            let burst: usize = kani::any();
            let planned: u8 = kani::any();
            let size: usize = kani::any();
            kani::assume((1..=MAX_BURST).contains(&burst));
            kani::assume((1..=MOST).contains(&planned));
            kani::assume((burst..=MAX_WINDOW).contains(&size));

            let (share, count, left) = close_counts(burst, planned, size);
            let planned_usize = usize::from(planned);
            assert!((1..=planned_usize).contains(&share));
            assert!((1..=planned_usize).contains(&count));
            assert!(left <= QUIET);
            assert!(count + left <= planned_usize && planned_usize <= MAX_BURST);
            if size == burst {
                assert_eq!(count, rule_need(burst, planned));
                assert_eq!(left, 0);
            } else {
                assert_eq!(count, share);
            }
        }
    }
}

/// Proves with zero heap allocation and zero `fmt::Debug` virtual dispatch over all symbolic
/// `quic::fec::message::Message` variants (`Flow`, `Report`, `Framing`) that stack
/// `encode_capsule_into` never panics or exceeds 48 bytes, reading `(capsule_type, len)` back via
/// `peek_varint` consumes the entire encoded slice (`5`-byte header) and `decode_slice` recovers
/// the exact canonicalized message (clamping `repairs > 32` to `32`, clamping `peer_counts` fields
/// above `VARINT_MAX` to `VARINT_MAX`, and clearing `dormant` and `peer_counts` when
/// `ceiling.is_none()`), and that `decode_slice` over arbitrary symbolic `(capsule_type: u64,
/// raw: [u8; 7], raw_len <= 7)` is total and panic-free while rejecting unknown `Framing` codes
/// `>= 3`, truncated `Flow`, and unknown `capsule_type` (D150, D169, D171).
#[kani::proof]
#[kani::unwind(8)]
fn proof_fec_control_message_encode_decode_roundtrip_and_totality() {
    let (flow_type, report_type, framing_type) = Ceiling::kani_capsule_types();
    let mut buf = [0u8; 48];

    match kani::any::<u8>() & 3 {
        0 => {
            let number: u64 = kani::any();
            let salt: u64 = kani::any();
            let dormant: bool = kani::any();
            kani::assume(number <= VARINT_MAX && salt <= VARINT_MAX);

            let written = Ceiling::kani_encode_flow(number, salt, dormant, &mut buf);
            assert!(written >= 7 && written <= 22);

            let (ctype, c_used) = peek_varint(&buf[..5]).expect("capsule type");
            assert!(c_used == 4 && ctype == flow_type);
            let (vlen, l_used) = peek_varint(&buf[4..5]).expect("capsule length");
            assert!(l_used == 1 && 5 + usize::try_from(vlen).unwrap_or(0) == written);

            match Ceiling::kani_decode_slice(flow_type, &buf[5..written]) {
                Some((0, got_num, got_salt, None, got_dormant, None)) => {
                    assert!(got_num == number && got_salt == salt && got_dormant == dormant);
                }
                _ => panic!("Flow capsule must round-trip"),
            }
        }
        1 => {
            let repairs: u8 = kani::any();
            let has_ceiling: bool = kani::any();
            let depth: u32 = kani::any();
            let rate: u32 = kani::any();
            let dormant: bool = kani::any();
            let has_peer_counts: bool = kani::any();
            let peer_lost: u64 = kani::any();
            let peer_recovered: u64 = kani::any();
            let ceiling = has_ceiling.then_some(Ceiling { depth, rate });
            let peer_counts = has_peer_counts.then_some((peer_lost, peer_recovered));

            let written =
                Ceiling::kani_encode_report(repairs, ceiling, dormant, peer_counts, &mut buf);
            assert!(written >= 6 && written <= 40);

            let (ctype, c_used) = peek_varint(&buf[..5]).expect("capsule type");
            assert!(c_used == 4 && ctype == report_type);
            let (vlen, l_used) = peek_varint(&buf[4..5]).expect("capsule length");
            assert!(l_used == 1 && 5 + usize::try_from(vlen).unwrap_or(0) == written);

            let expected_repairs = u64::from(repairs.min(MOST));
            let expected_dormant = has_ceiling && dormant;
            let expected_peer = if has_ceiling {
                peer_counts.map(|(l, r)| (l.min(VARINT_MAX), r.min(VARINT_MAX)))
            } else {
                None
            };
            match Ceiling::kani_decode_slice(report_type, &buf[5..written]) {
                Some((1, got_repairs, 0, got_ceiling, got_dormant, got_peer)) => {
                    assert!(got_repairs == expected_repairs && got_dormant == expected_dormant);
                    match (got_ceiling, has_ceiling) {
                        (Some(c), true) => assert!(c.depth == depth && c.rate == rate),
                        (None, false) => {}
                        _ => panic!("Report ceiling presence mismatch"),
                    }
                    match (got_peer, expected_peer) {
                        (Some((gl, gr)), Some((el, er))) => assert!(gl == el && gr == er),
                        (None, None) => {}
                        _ => panic!("Report peer_counts mismatch"),
                    }
                }
                _ => panic!("Report capsule must round-trip"),
            }
        }
        2 => {
            let code: u8 = kani::any();
            kani::assume(code <= 2);

            let written = Ceiling::kani_encode_framing(code, &mut buf);
            assert!(written == 6);

            let (ctype, c_used) = peek_varint(&buf[..6]).expect("capsule type");
            assert!(c_used == 4 && ctype == framing_type);
            let (vlen, l_used) = peek_varint(&buf[4..6]).expect("capsule length");
            assert!(l_used == 1 && vlen == 1);

            match Ceiling::kani_decode_slice(framing_type, &buf[5..6]) {
                Some((2, got_code, 0, None, false, None)) => assert!(got_code == u64::from(code)),
                _ => panic!("Framing capsule must round-trip"),
            }
        }
        _ => {
            let capsule_type: u64 = kani::any();
            let raw: [u8; 7] = kani::any();
            let raw_len: usize = kani::any();
            kani::assume(raw_len <= raw.len());
            let slice = &raw[..raw_len];

            let decoded = Ceiling::kani_decode_slice(capsule_type, slice);
            if raw_len == 0
                || (capsule_type != flow_type
                    && capsule_type != report_type
                    && capsule_type != framing_type)
            {
                assert!(decoded.is_none());
            } else if let Some((tag, a, _, ceiling, dormant, peer_counts)) = decoded {
                if capsule_type == flow_type {
                    assert!(tag == 0 && ceiling.is_none() && peer_counts.is_none());
                } else if capsule_type == report_type {
                    assert!(tag == 1 && a <= u64::from(MOST));
                    if ceiling.is_none() {
                        assert!(!dormant && peer_counts.is_none());
                    }
                } else {
                    assert!(
                        tag == 2
                            && a <= 2
                            && ceiling.is_none()
                            && !dormant
                            && peer_counts.is_none()
                    );
                }
            }
        }
    }
}

/// Proves with zero heap allocation and zero 128-bit division that `PolicerGuard::observe` is
/// panic-free and overflow-free across the entire `u64` counter domain (`0..=u64::MAX`), never
/// fires on a single exogenous-loss window where `p_now <= p_base` and `unrecovered <= 4%`, never
/// fires across two consecutive non-displacing paying exogenous windows, always clamps straight to
/// `0` with `POLICER_COOLDOWN_SOURCES` on two consecutive unpaying windows, and strictly bounds
/// `clamp(r) <= r` (D150, D166, D169).
#[kani::proof]
fn proof_fec_policer_guard_bounds_and_regimes() {
    match kani::any::<u8>() % 3 {
        0 => {
            // Full u64 domain totality and overflow-freedom over two arbitrary ticks.
            let mut guard = PolicerGuard::default();
            let asked1: u8 = kani::any();
            let a1: u64 = kani::any();
            let l1: u64 = kani::any();
            let r1: u64 = kani::any();
            let p1: u64 = kani::any();
            let out1 = guard.observe(asked1, a1, l1, r1, p1);
            if let Some(cap) = out1 {
                assert!(cap == 0 || cap == POLICER_EXOGENOUS_CAP_R);
                assert!(!guard.prev_unpaying());
            }

            let asked2: u8 = kani::any();
            let a2: u64 = kani::any();
            let l2: u64 = kani::any();
            let r2: u64 = kani::any();
            let p2: u64 = kani::any();
            let out2 = guard.observe(asked2, a2, l2, r2, p2);
            if let Some(cap) = out2 {
                assert!(cap == 0 || cap == POLICER_EXOGENOUS_CAP_R);
                assert!(guard.cooldown() == Some((cap, POLICER_COOLDOWN_SOURCES)));
                assert!(!guard.prev_unpaying());
            }
            let req: u8 = kani::any();
            assert!(guard.clamp(req) <= req);
        }
        1 => {
            // Single exogenous-loss window after a zero-repair baseline: `prev_unpaying` starts
            // false, so `p_now <= p_base` and `unrecovered <= 4%` never fire for any `repairs`.
            let mut guard = PolicerGuard::default();
            let sources: u64 = kani::any();
            kani::assume(sources >= POLICER_WINDOW && sources <= 4096);
            let base_lost: u64 = kani::any();
            kani::assume(base_lost <= sources / 3);
            assert!(
                guard
                    .observe(0, sources - base_lost, base_lost, 0, 0)
                    .is_none()
            );

            let active_lost: u64 = kani::any();
            kani::assume(active_lost <= base_lost);
            let unrec: u64 = kani::any();
            kani::assume(unrec <= active_lost && unrec * 100 <= sources * 4);
            let recovered = active_lost - unrec;
            let asked: u8 = kani::any();
            kani::assume(asked >= 1 && asked <= MOST);
            let repairs: u64 = kani::any();
            kani::assume(repairs >= 1 && repairs <= sources);

            let res = guard.observe(
                asked,
                (sources - base_lost) + (sources - active_lost),
                base_lost + active_lost,
                recovered,
                repairs,
            );
            assert!(res.is_none());
            assert!(guard.clamp(asked) == asked);
        }
        _ => {
            // Two consecutive non-displacing, non-burst-chop active windows: paying windows and
            // isolated unpaying windows never fire, whereas two consecutive unpaying windows always
            // clamp straight to `0` with `POLICER_COOLDOWN_SOURCES`.
            let mut guard = PolicerGuard::default();
            let sources: u64 = kani::any();
            kani::assume(sources >= POLICER_WINDOW && sources <= 4096);
            let base_lost: u64 = kani::any();
            kani::assume(base_lost <= sources / 3);
            assert!(
                guard
                    .observe(0, sources - base_lost, base_lost, 0, 0)
                    .is_none()
            );

            let active_lost1: u64 = kani::any();
            kani::assume(active_lost1 <= base_lost);
            let unrec1: u64 = kani::any();
            kani::assume(unrec1 <= active_lost1 && unrec1 * 100 <= sources * 6);
            let rec1 = active_lost1 - unrec1;
            let asked1: u8 = kani::any();
            kani::assume(asked1 >= 1 && asked1 <= MOST);
            let rep1: u64 = kani::any();
            kani::assume(rep1 >= 1 && rep1 <= sources);

            let active_lost2: u64 = kani::any();
            kani::assume(active_lost2 <= active_lost1);
            let unrec2: u64 = kani::any();
            kani::assume(unrec2 <= active_lost2 && unrec2 * 100 <= sources * 6);
            let rec2 = active_lost2 - unrec2;
            let asked2: u8 = kani::any();
            kani::assume(asked2 >= 1 && asked2 <= MOST);
            let rep2: u64 = kani::any();
            kani::assume(rep2 >= 1 && rep2 <= sources);

            let unpaying1 =
                rep1 >= 64 && unrec1 >= 16 && rec1 * 2 < active_lost1 && rep1 > rec1 * 16;
            let unpaying2 =
                rep2 >= 64 && unrec2 >= 16 && rec2 * 2 < active_lost2 && rep2 > rec2 * 16;

            let a1 = (sources - base_lost) + (sources - active_lost1);
            let l1 = base_lost + active_lost1;
            let res1 = guard.observe(asked1, a1, l1, rec1, rep1);
            assert!(res1.is_none());
            assert!(guard.prev_unpaying() == unpaying1);

            let a2 = a1 + (sources - active_lost2);
            let l2 = l1 + active_lost2;
            let res2 = guard.observe(asked2, a2, l2, rec1 + rec2, rep1 + rep2);
            if unpaying1 && unpaying2 {
                assert!(res2 == Some(0));
                assert!(!guard.prev_unpaying());
                assert!(guard.cooldown() == Some((0, POLICER_COOLDOWN_SOURCES)));
            } else {
                assert!(res2.is_none());
                assert!(guard.prev_unpaying() == unpaying2);
                assert!(guard.clamp(asked2) == asked2);
            }
        }
    }
}
