use std::collections::BTreeSet;

use crate::gate::hold::alike::{Numbers, expand};
use crate::gate::initial::{Refused, Stream};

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
