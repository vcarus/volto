use crate::fec::{
    self, PendingWindow, RING_LEN, SEQ_BITS, SEQ_MASK, ring_covers, ring_seq_of, ring_slot,
};
use crate::quic::fec::dormant_path_stats_step;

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
