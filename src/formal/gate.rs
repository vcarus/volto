use std::collections::{BTreeSet, VecDeque};

use super::peer;
use crate::gate::hold::alike::{Numbers, expand};
use crate::gate::initial::{Refused, Stream};
use crate::gate::replay::Replay;

// ---------------------------------------------------------------------------
// 3. Numbers packet-number expansion & duplicate-window parity
// ---------------------------------------------------------------------------

/// Exhaustively verifies [`Numbers`] over all `11^4 = 14,641` 4-step packet sequences drawn from
/// boundary packet numbers (`0, 1, 2, 127, 128, 129, 130, 255, 256, 257`) and wire widths (`1, 2`
/// bytes) against a pure set-theoretic specification of `PacketNumber::expand` plus the 129-packet
/// `Dedup` window and RFC 9000 §12.3 first-packet non-reuse.
#[test]
fn model_check_hold_packet_numbers_parity() {
    const CANDIDATES: [(u64, usize); 11] = [
        (0, 1),
        (1, 1),
        (2, 1),
        (127, 1),
        (128, 1),
        (129, 1),
        (130, 1),
        (255, 1),
        (129, 2),
        (256, 2),
        (257, 2),
    ];

    #[derive(Clone, Default)]
    struct Spec {
        first: Option<u64>,
        largest: u64,
        next: u64,
        recorded: BTreeSet<u64>,
    }

    impl Spec {
        fn step(&mut self, truncated: u64, len: usize) -> bool {
            let Some(first) = self.first else {
                self.first = Some(truncated);
                self.largest = truncated;
                return true;
            };
            if expand(truncated, len, self.largest + 1) != truncated || truncated == first {
                return false;
            }
            let dup = if truncated >= self.next {
                self.recorded.insert(truncated);
                self.next = truncated + 1;
                false
            } else if self.next - 1 - truncated >= 129 {
                true
            } else {
                !self.recorded.insert(truncated)
            };
            if dup {
                return false;
            }
            self.largest = self.largest.max(truncated);
            true
        }
    }

    let mut sequences = 0usize;
    for &(p1, l1) in &CANDIDATES {
        for &(p2, l2) in &CANDIDATES {
            for &(p3, l3) in &CANDIDATES {
                for &(p4, l4) in &CANDIDATES {
                    let mut real = Numbers::default();
                    let mut spec = Spec::default();
                    for (p, l) in [(p1, l1), (p2, l2), (p3, l3), (p4, l4)] {
                        assert_eq!(
                            real.read(p, l),
                            spec.step(p, l),
                            "mismatch on sequence [({p1},{l1}), ({p2},{l2}), ({p3},{l3}), ({p4},{l4})]"
                        );
                    }
                    sequences += 1;
                }
            }
        }
    }
    assert_eq!(sequences, 11 * 11 * 11 * 11);
}

// ---------------------------------------------------------------------------
// 4. CRYPTO Stream multi-word bitmap reassembly & conflict transactionality
// ---------------------------------------------------------------------------

/// Exhaustively verifies [`Stream::insert`] across all 24 arrival permutations of overlapping and
/// multi-word fragments spanning three 64-bit bitmap words (`0..150`, crossing byte 64 and byte
/// 128), plus single-byte conflict injections at every arrived position:
/// - arrival order never changes `contiguous()` or final `footprint()`;
/// - a conflicting fragment at any byte position returns `Err(Refused::Conflict)` and leaves
///   `contiguous()` and `footprint()` untouched.
#[test]
fn model_check_crypto_stream_multiword_permutations_and_conflict_atomicity() {
    let message: Vec<u8> = (0u8..150)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    let frags: [(u64, &[u8]); 4] = [
        (0, &message[0..65]),
        (60, &message[60..129]),
        (120, &message[120..150]),
        (30, &message[30..96]),
    ];
    let perms = [
        [0, 1, 2, 3],
        [0, 1, 3, 2],
        [0, 2, 1, 3],
        [0, 2, 3, 1],
        [0, 3, 1, 2],
        [0, 3, 2, 1],
        [1, 0, 2, 3],
        [1, 0, 3, 2],
        [1, 2, 0, 3],
        [1, 2, 3, 0],
        [1, 3, 0, 2],
        [1, 3, 2, 0],
        [2, 0, 1, 3],
        [2, 0, 3, 1],
        [2, 1, 0, 3],
        [2, 1, 3, 0],
        [2, 3, 0, 1],
        [2, 3, 1, 0],
        [3, 0, 1, 2],
        [3, 0, 2, 1],
        [3, 1, 0, 2],
        [3, 1, 2, 0],
        [3, 2, 0, 1],
        [3, 2, 1, 0],
    ];

    for order in perms {
        let mut stream = Stream::default();
        for (step, &idx) in order.iter().enumerate() {
            let (off, slice) = frags[idx];
            assert_eq!(stream.insert(off, slice), Ok(()));

            if step == 1 {
                let snap_contig = stream.contiguous().to_vec();
                let snap_foot = stream.footprint();
                let mut poisoned = slice.to_vec();
                let mid = poisoned.len() / 2;
                poisoned[mid] ^= 0xff;
                assert_eq!(stream.insert(off, &poisoned), Err(Refused::Conflict));
                assert_eq!(stream.contiguous(), snap_contig.as_slice());
                assert_eq!(stream.footprint(), snap_foot);
            }
        }
        assert_eq!(stream.contiguous(), message.as_slice());
    }

    // Verify conflict rollback at every arrived byte position 0..150 against a gapped stream where
    // even bytes have arrived and odd bytes have not.
    let mut gapped = Stream::default();
    for pos in (0usize..150).step_by(2) {
        assert_eq!(
            gapped.insert(u64::try_from(pos).unwrap(), &[message[pos]]),
            Ok(())
        );
    }
    let before_contig = gapped.contiguous().to_vec();
    let before_foot = gapped.footprint();
    for pos in (0usize..150).step_by(2) {
        let start = pos.saturating_sub(1);
        let end = (pos + 2).min(150);
        let mut bad = message[start..end].to_vec();
        bad[pos - start] ^= 0x01;
        assert_eq!(
            gapped.insert(u64::try_from(start).unwrap(), &bad),
            Err(Refused::Conflict),
            "conflict at arrived byte {pos} must be refused"
        );
        assert_eq!(gapped.contiguous(), before_contig.as_slice());
        assert_eq!(gapped.footprint(), before_foot);
    }
}

// ---------------------------------------------------------------------------
// 5. ECH Replay two-generation rotation & anti-replay invariants (D115, D169)
// ---------------------------------------------------------------------------

/// Exhaustively explores 100% of reachable states of [`Replay`] with `generation = 2`, 5 distinct
/// `enc` byte strings (enough to fill both generations and trigger a second rotation that evicts
/// `previous`), and 2 distinct source addresses via BFS, replaying every reachable trace and every
/// outgoing `admit` transition directly against [`Replay::with_generation_for_tests`]:
/// - total stored tags never exceed `2 * generation`;
/// - same-address retransmission of a tag in `current` or `previous` is always admitted, and a
///   hit in `previous` never promotes the tag into `current`;
/// - cross-address replay of a tag in `current` or `previous` is always rejected without mutating
///   either generation;
/// - rotating when `current` reaches `generation` moves `current` to `previous` and evicts the
///   older `previous` generation so evicted tags become admissible again.
#[test]
fn model_check_ech_replay_two_generation_rotation() {
    const GEN: usize = 2;
    const ENCS: [&[u8]; 5] = [b"enc-0", b"enc-1", b"enc-2", b"enc-3", b"enc-4"];
    let peers = [peer(1), peer(2)];

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Slot {
        Absent,
        Current(u8),
        Previous(u8),
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Spec {
        slots: [Slot; 5],
    }

    impl Spec {
        fn initial() -> Self {
            Self {
                slots: [Slot::Absent; 5],
            }
        }

        fn counts(&self) -> (usize, usize) {
            let mut cur = 0;
            let mut prev = 0;
            for slot in self.slots {
                match slot {
                    Slot::Absent => {}
                    Slot::Current(_) => cur += 1,
                    Slot::Previous(_) => prev += 1,
                }
            }
            (cur, prev)
        }

        fn step(&self, enc: usize, who: u8) -> (Self, bool, bool, bool, bool) {
            let mut next = *self;
            let (cur_before, prev_before) = self.counts();
            match self.slots[enc] {
                Slot::Current(owner) => (next, owner == who, false, false, false),
                Slot::Previous(owner) => {
                    // Hit in previous must not promote into current or mutate either map.
                    (next, owner == who, owner == who, false, false)
                }
                Slot::Absent => {
                    let mut rotated = false;
                    let mut evicted = false;
                    if cur_before >= GEN {
                        rotated = true;
                        evicted = prev_before > 0;
                        for slot in &mut next.slots {
                            *slot = match *slot {
                                Slot::Current(owner) => Slot::Previous(owner),
                                Slot::Previous(_) | Slot::Absent => Slot::Absent,
                            };
                        }
                    }
                    next.slots[enc] = Slot::Current(who);
                    (next, true, false, rotated, evicted)
                }
            }
        }
    }

    let mut seen: BTreeSet<Spec> = BTreeSet::new();
    let mut queue: VecDeque<(Spec, Vec<(usize, u8)>)> = VecDeque::new();
    let init = Spec::initial();
    seen.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    let mut saw_prev_hit = false;
    let mut saw_cross_reject = false;
    let mut saw_rotation = false;
    let mut saw_eviction = false;

    while let Some((state, trace)) = queue.pop_front() {
        for (enc, &enc_bytes) in ENCS.iter().enumerate() {
            for who in 0..2u8 {
                let (next, expected_admit, prev_hit, rotated, evicted) = state.step(enc, who);
                let (exp_cur, exp_prev) = next.counts();
                assert!(exp_cur <= GEN && exp_prev <= GEN);
                assert!(exp_cur + exp_prev <= 2 * GEN);

                let mut replay = Replay::with_generation_for_tests(GEN);
                for &(t_enc, t_who) in &trace {
                    let _ = replay.admit(ENCS[t_enc], peers[usize::from(t_who)]);
                }
                let before_lens = replay.generation_lens_for_tests();
                assert_eq!(before_lens, state.counts());

                let admitted = replay.admit(enc_bytes, peers[usize::from(who)]);
                let after_lens = replay.generation_lens_for_tests();

                assert_eq!(
                    admitted, expected_admit,
                    "admit mismatch at trace {trace:?} + ({enc}, {who})"
                );
                assert_eq!(
                    after_lens,
                    (exp_cur, exp_prev),
                    "generation lens mismatch at trace {trace:?} + ({enc}, {who})"
                );
                assert_eq!(replay.len(), exp_cur + exp_prev);
                assert!(replay.len() <= 2 * GEN);

                if prev_hit {
                    saw_prev_hit = true;
                    assert_eq!(
                        after_lens, before_lens,
                        "same-address previous hit must not promote into current"
                    );
                }
                if !expected_admit {
                    saw_cross_reject = true;
                    assert_eq!(
                        after_lens, before_lens,
                        "cross-address replay rejection must not mutate either generation"
                    );
                }
                if rotated {
                    saw_rotation = true;
                }
                if evicted {
                    saw_eviction = true;
                }

                transitions += 1;
                if seen.insert(next) {
                    let mut next_trace = trace.clone();
                    next_trace.push((enc, who));
                    queue.push_back((next, next_trace));
                }
            }
        }
    }

    assert!(seen.len() > 20, "expected rich reachable state space");
    assert_eq!(transitions, seen.len() * ENCS.len() * peers.len());
    assert!(
        saw_prev_hit && saw_cross_reject && saw_rotation && saw_eviction,
        "BFS must cover previous hits, cross-address rejections, rotations, and evictions"
    );
}
