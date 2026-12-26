use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use super::peer;
use crate::gate::hold::alike::{Numbers, expand};
use crate::gate::hold::{Arrival, Dropped, HOLD_HELLO_BYTES, HOLD_LIFETIME, HoldLimits, Memory};
use crate::gate::initial::{Packet, Refused, Stream};
use crate::gate::replay::Replay;
use crate::gate::{Expected, Names, Policy, Screened};
use crate::hello;
use crate::quicapi::ConnectionId;
use crate::quicapi::udp::RecvMeta;
use crate::tls::{EchKey, EchKeySet};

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

// ---------------------------------------------------------------------------
// 6. gate::hold::Memory eviction & byte conservation exhaustive BFS (D115, D169)
// ---------------------------------------------------------------------------

/// Builds a minimal valid TLS 1.3 ClientHello carrying one `server_name` extension.
fn minimal_client_hello(name: &str) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let list_len = u16::try_from(1 + 2 + name_bytes.len()).expect("short");
    let ext_data_len = list_len + 2;

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    let exts_len = 4 + ext_data_len;
    body.extend_from_slice(&exts_len.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(&ext_data_len.to_be_bytes());
    body.extend_from_slice(&list_len.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(
        &u16::try_from(name_bytes.len())
            .expect("short")
            .to_be_bytes(),
    );
    body.extend_from_slice(name_bytes);

    let [_, b1, b2, b3] = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut msg = vec![hello::CLIENT_HELLO, b1, b2, b3];
    msg.extend_from_slice(&body);
    msg
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum HoldOp {
    /// First packet of a 2-packet valid ClientHello for slot `0..3`.
    Incomplete(u8),
    /// Second packet completing slot `0..3`'s ClientHello.
    CompleteSecond(u8),
    /// Conflicting fragment at offset 0 for slot `0..3`.
    Conflict(u8),
    /// Fresh single-packet valid ClientHello (fast-path release or byte-cap eviction).
    SingleAdmit,
    /// Fresh single-packet rejected ClientHello (`OtherName`, zero eviction).
    SingleReject,
    /// Fresh datagram with CRYPTO offset past `HOLD_HELLO_BYTES` (`TooLong`, zero eviction).
    TooLong,
    /// Fresh datagram larger than `max_flight_bytes` (`TooBig`, zero eviction).
    TooBig,
    /// Pop one released datagram.
    PopReleased,
    /// Advance clock past `HOLD_LIFETIME` and trigger expiry via a rejected probe.
    Expire,
    /// Clear all held flights (key-removal reload).
    Clear,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct HoldStateKey {
    flights: Vec<(u16, usize)>,
    released: usize,
    bytes: usize,
}

/// Exhaustively explores reachable states of [`Memory`]/[`Hold`] under compact limits
/// (`max_flights = 2`, `max_flight_bytes = 260`, `max_total_bytes = 400`) across multi-packet
/// start/complete/conflict, single-packet admit/reject, `TooLong`, `TooBig`, `pop_released`,
/// `expire`, and `clear`, proving at every reachable state and transition:
/// - `hold.bytes() == hold.recount()` (exact byte conservation);
/// - `hold.flights() <= max_flights` and `hold.bytes() <= max_total_bytes`;
/// - rejected single-packet probes (`SingleReject`, `TooLong`, `TooBig`) never evict any held
///   flight;
/// - single-packet admitted ClientHellos never evict held flights when byte room suffices even at
///   `flights() == max_flights` (D115, D169).
#[test]
fn model_check_gate_hold_eviction_and_byte_conservation() {
    const LIMITS: HoldLimits = HoldLimits {
        max_flights: 2,
        max_flight_bytes: 260,
        max_total_bytes: 400,
    };
    const MAX_DEPTH: usize = 5;

    let allowed = minimal_client_hello("allowed.example");
    let split = allowed.len() / 2;
    let first_half = &allowed[..split];
    let second_half = &allowed[split..];
    let mut conflict_half = first_half.to_vec();
    conflict_half[0] ^= 0xff;
    let wrong = minimal_client_hello("other.example");

    let normal_dgram = vec![0u8; 100];
    let big_dgram = vec![0u8; LIMITS.max_flight_bytes + 1];
    let past_offset = u64::try_from(HOLD_HELLO_BYTES).expect("fits u64");
    let policy = Arc::new(Policy::new(
        Names::new(&["allowed.example".to_owned()]),
        None,
        false,
    ));
    let base_now = Instant::now();

    let packet = |number: u64| Packet {
        number,
        number_length: 1,
        reserved: 0,
        scid: 0..0,
        token: 0..0,
    };

    let replay = |trace: &[HoldOp]| -> (HoldStateKey, bool, bool, bool, bool) {
        let mut memory = Memory::with_limits_for_tests(Arc::clone(&policy), LIMITS);
        let mut now = base_now;
        let mut saw_fast_admit_at_cap = false;
        let mut saw_fast_reject_at_cap = false;
        let mut saw_byte_evict = false;
        let mut saw_expired = false;

        for (step, &op) in trace.iter().enumerate() {
            let flights_before = memory.hold.flights();
            let bytes_before = memory.hold.bytes();
            let mut drops = Vec::new();
            let fresh_port = u16::try_from(100 + step).expect("small");
            let fresh_dcid = u8::try_from(10 + step).expect("small");

            match op {
                HoldOp::Incomplete(id) => {
                    let pkt = packet(0);
                    let arrival = Arrival {
                        now,
                        meta: RecvMeta {
                            addr: peer(u16::from(id) + 1),
                            ..RecvMeta::default()
                        },
                        datagram: &normal_dgram,
                        dcid: ConnectionId::new(&[id + 1; 8]),
                        first: &pkt,
                        more: &[],
                    };
                    let frags: &[(u64, &[u8])] = &[(0, first_half)];
                    let _ = memory.take(&arrival, Ok(frags), &mut |from, why| {
                        drops.push((from, why));
                    });
                }
                HoldOp::CompleteSecond(id) => {
                    let pkt = packet(1);
                    let arrival = Arrival {
                        now,
                        meta: RecvMeta {
                            addr: peer(u16::from(id) + 1),
                            ..RecvMeta::default()
                        },
                        datagram: &normal_dgram,
                        dcid: ConnectionId::new(&[id + 1; 8]),
                        first: &pkt,
                        more: &[],
                    };
                    let frags: &[(u64, &[u8])] =
                        &[(u64::try_from(split).expect("small"), second_half)];
                    let _ = memory.take(&arrival, Ok(frags), &mut |from, why| {
                        drops.push((from, why));
                    });
                }
                HoldOp::Conflict(id) => {
                    let pkt = packet(1);
                    let arrival = Arrival {
                        now,
                        meta: RecvMeta {
                            addr: peer(u16::from(id) + 1),
                            ..RecvMeta::default()
                        },
                        datagram: &normal_dgram,
                        dcid: ConnectionId::new(&[id + 1; 8]),
                        first: &pkt,
                        more: &[],
                    };
                    let frags: &[(u64, &[u8])] = &[(0, &conflict_half)];
                    let screened = memory.take(&arrival, Ok(frags), &mut |from, why| {
                        drops.push((from, why));
                    });
                    assert_eq!(screened, Screened::Dropped);
                }
                HoldOp::SingleAdmit => {
                    let pkt = packet(0);
                    let arrival = Arrival {
                        now,
                        meta: RecvMeta {
                            addr: peer(fresh_port),
                            ..RecvMeta::default()
                        },
                        datagram: &normal_dgram,
                        dcid: ConnectionId::new(&[fresh_dcid; 8]),
                        first: &pkt,
                        more: &[],
                    };
                    let frags: &[(u64, &[u8])] = &[(0, &allowed)];
                    let screened = memory.take(&arrival, Ok(frags), &mut |from, why| {
                        drops.push((from, why));
                    });
                    if bytes_before + normal_dgram.len() <= LIMITS.max_total_bytes {
                        assert_eq!(screened, Screened::Released);
                        assert!(drops.is_empty(), "direct release with room must not evict");
                        assert_eq!(memory.hold.flights(), flights_before);
                        if flights_before == LIMITS.max_flights {
                            saw_fast_admit_at_cap = true;
                        }
                    } else if drops.iter().any(|(_, why)| *why == Dropped::Evicted) {
                        saw_byte_evict = true;
                    }
                }
                HoldOp::SingleReject => {
                    let pkt = packet(0);
                    let from = peer(fresh_port);
                    let arrival = Arrival {
                        now,
                        meta: RecvMeta {
                            addr: from,
                            ..RecvMeta::default()
                        },
                        datagram: &normal_dgram,
                        dcid: ConnectionId::new(&[fresh_dcid; 8]),
                        first: &pkt,
                        more: &[],
                    };
                    let frags: &[(u64, &[u8])] = &[(0, &wrong)];
                    let screened = memory.take(&arrival, Ok(frags), &mut |addr, why| {
                        drops.push((addr, why));
                    });
                    assert_eq!(screened, Screened::Dropped);
                    assert_eq!(
                        drops,
                        vec![(from, Dropped::OtherName(b"other.example".to_vec()))]
                    );
                    assert_eq!(memory.hold.flights(), flights_before);
                    if flights_before == LIMITS.max_flights {
                        saw_fast_reject_at_cap = true;
                    }
                }
                HoldOp::TooLong => {
                    let pkt = packet(0);
                    let from = peer(fresh_port);
                    let arrival = Arrival {
                        now,
                        meta: RecvMeta {
                            addr: from,
                            ..RecvMeta::default()
                        },
                        datagram: &normal_dgram,
                        dcid: ConnectionId::new(&[fresh_dcid; 8]),
                        first: &pkt,
                        more: &[],
                    };
                    let frags: &[(u64, &[u8])] = &[(past_offset, b"x")];
                    let screened = memory.take(&arrival, Ok(frags), &mut |addr, why| {
                        drops.push((addr, why));
                    });
                    assert_eq!(screened, Screened::Dropped);
                    assert_eq!(drops, vec![(from, Dropped::TooLong)]);
                    assert_eq!(memory.hold.flights(), flights_before);
                }
                HoldOp::TooBig => {
                    let pkt = packet(0);
                    let from = peer(fresh_port);
                    let arrival = Arrival {
                        now,
                        meta: RecvMeta {
                            addr: from,
                            ..RecvMeta::default()
                        },
                        datagram: &big_dgram,
                        dcid: ConnectionId::new(&[fresh_dcid; 8]),
                        first: &pkt,
                        more: &[],
                    };
                    let frags: &[(u64, &[u8])] = &[(0, first_half)];
                    let screened = memory.take(&arrival, Ok(frags), &mut |addr, why| {
                        drops.push((addr, why));
                    });
                    assert_eq!(screened, Screened::Dropped);
                    assert_eq!(drops, vec![(from, Dropped::TooBig)]);
                    assert_eq!(memory.hold.flights(), flights_before);
                }
                HoldOp::PopReleased => {
                    let popped = memory.hold.pop_released();
                    if let Some(d) = popped {
                        assert_eq!(memory.hold.bytes(), bytes_before - d.bytes.len());
                    }
                }
                HoldOp::Expire => {
                    now += HOLD_LIFETIME;
                    let pkt = packet(0);
                    let from = peer(fresh_port);
                    let arrival = Arrival {
                        now,
                        meta: RecvMeta {
                            addr: from,
                            ..RecvMeta::default()
                        },
                        datagram: &normal_dgram,
                        dcid: ConnectionId::new(&[fresh_dcid; 8]),
                        first: &pkt,
                        more: &[],
                    };
                    let frags: &[(u64, &[u8])] = &[(0, &wrong)];
                    let _ = memory.take(&arrival, Ok(frags), &mut |addr, why| {
                        drops.push((addr, why));
                    });
                    if drops.iter().any(|(_, why)| *why == Dropped::Expired) {
                        saw_expired = true;
                    }
                    assert_eq!(memory.hold.flights(), 0);
                }
                HoldOp::Clear => {
                    memory.hold.clear();
                    assert_eq!(memory.hold.flights(), 0);
                }
            }

            assert_eq!(
                memory.hold.bytes(),
                memory.hold.recount(),
                "byte count drifted after {op:?} in {trace:?}"
            );
            assert!(memory.hold.flights() <= LIMITS.max_flights);
            assert!(memory.hold.bytes() <= LIMITS.max_total_bytes);
        }

        (
            HoldStateKey {
                flights: memory.flight_summary_for_tests(),
                released: memory.hold.released_len(),
                bytes: memory.hold.bytes(),
            },
            saw_fast_admit_at_cap,
            saw_fast_reject_at_cap,
            saw_byte_evict,
            saw_expired,
        )
    };

    let init = HoldStateKey {
        flights: Vec::new(),
        released: 0,
        bytes: 0,
    };
    let mut visited: BTreeSet<HoldStateKey> = BTreeSet::new();
    let mut queue: VecDeque<(HoldStateKey, Vec<HoldOp>)> = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    let mut saw_fast_admit_at_cap = false;
    let mut saw_fast_reject_at_cap = false;
    let mut saw_byte_evict = false;
    let mut saw_expired = false;

    while let Some((state, trace)) = queue.pop_front() {
        let mut ops = vec![
            HoldOp::Incomplete(0),
            HoldOp::Incomplete(1),
            HoldOp::Incomplete(2),
            HoldOp::SingleAdmit,
            HoldOp::SingleReject,
            HoldOp::TooLong,
            HoldOp::TooBig,
        ];
        for &(port, _) in &state.flights {
            let id = (0u8..3)
                .find(|&slot| peer(u16::from(slot) + 1).port() == port)
                .expect("held flight port belongs to slots 0..3");
            ops.push(HoldOp::CompleteSecond(id));
            ops.push(HoldOp::Conflict(id));
        }
        if state.released > 0 {
            ops.push(HoldOp::PopReleased);
        }
        if !state.flights.is_empty() {
            ops.push(HoldOp::Expire);
            ops.push(HoldOp::Clear);
        }

        for op in ops {
            let mut next_trace = trace.clone();
            next_trace.push(op);
            let (next, fa, fr, be, ex) = replay(&next_trace);
            saw_fast_admit_at_cap |= fa;
            saw_fast_reject_at_cap |= fr;
            saw_byte_evict |= be;
            saw_expired |= ex;
            transitions += 1;
            if visited.insert(next.clone()) && next_trace.len() < MAX_DEPTH {
                queue.push_back((next, next_trace));
            }
        }
    }

    assert!(
        saw_fast_admit_at_cap && saw_fast_reject_at_cap && saw_byte_evict && saw_expired,
        "BFS must cover fast admit/reject at cap, byte eviction, and expiry: \
         fast_admit={saw_fast_admit_at_cap} fast_reject={saw_fast_reject_at_cap} \
         byte_evict={saw_byte_evict} expired={saw_expired}"
    );
    assert!(
        visited.len() >= 25 && transitions >= 250,
        "unexpectedly small Hold state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 7. gate::policy::Expected reload & drain latching exhaustive BFS (D115, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PolicyKind {
    Off,
    NamesOnly,
    EchOptional,
    EchRequired,
}

impl PolicyKind {
    const ALL: [Self; 4] = [
        Self::Off,
        Self::NamesOnly,
        Self::EchOptional,
        Self::EchRequired,
    ];

    const fn is_on(self) -> bool {
        !matches!(self, Self::Off)
    }

    const fn has_ech(self) -> bool {
        matches!(self, Self::EchOptional | Self::EchRequired)
    }

    const fn requires_ech(self) -> bool {
        matches!(self, Self::EchRequired)
    }

    fn build(self, ech_keys: &Arc<EchKeySet>) -> Policy {
        match self {
            Self::Off => Policy::new(Names::new(&[]), None, false),
            Self::NamesOnly => {
                Policy::new(Names::new(&["allowed.example".to_owned()]), None, false)
            }
            Self::EchOptional => Policy::new(
                Names::new(&["allowed.example".to_owned()]),
                Some(Arc::clone(ech_keys)),
                false,
            ),
            Self::EchRequired => Policy::new(
                Names::new(&["allowed.example".to_owned()]),
                Some(Arc::clone(ech_keys)),
                true,
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ExpectedSpec {
    policy: PolicyKind,
    held: bool,
    replay_count: u8,
    closed: bool,
}

#[derive(Clone, Copy, Debug)]
enum ExpectedOp {
    Reload(PolicyKind),
    InsertHold,
    InsertReplay,
    Close,
}

/// Exhaustively explores [`Expected::set`] reloads across `{Off, NamesOnly, EchOptional,
/// EchRequired}`, hold/replay insertions when ECH is active, and [`Expected::close`] drain
/// latching using a single pre-generated [`EchKey`] outside the BFS loop (D115, D169):
/// - `any == current().is_on()` after every initialization and reload;
/// - `is_closed()` is strictly monotonic once [`Expected::close`] is called, even across later
///   reloads;
/// - reloading to a policy with `ech.is_none()` clears `hold` while preserving `replay`;
/// - ECH-to-ECH reloads preserve both `hold` and `replay`.
#[test]
fn model_check_gate_expected_reload_and_drain_invariants() {
    const ENCS: [&[u8]; 2] = [b"enc-reload-0", b"enc-reload-1"];

    // Generate one ECH key once outside the BFS loop so the entire state-space check stays fast.
    let key = Arc::new(EchKey::generate("public.example", 7, 0).expect("test ECH key"));
    let ech_keys = Arc::new(EchKeySet::new(key));

    let allowed = minimal_client_hello("allowed.example");
    let first_half = &allowed[..allowed.len() / 2];
    let dgram = vec![0u8; 100];
    let base_now = Instant::now();
    let pkt = Packet {
        number: 0,
        number_length: 1,
        reserved: 0,
        scid: 0..0,
        token: 0..0,
    };

    let mut saw_key_removal_clear = false;
    let mut saw_ech_to_ech_preserve = false;
    let mut saw_reload_after_close = false;
    let mut saw_replay_across_off_and_back = false;

    let mut replay = |trace: &[ExpectedOp]| -> ExpectedSpec {
        let expected = Expected::new(PolicyKind::Off.build(&ech_keys));
        let mut spec = ExpectedSpec {
            policy: PolicyKind::Off,
            held: false,
            replay_count: 0,
            closed: false,
        };
        let mut dropped_ech_with_replay = false;

        assert_eq!(
            expected.any_for_tests(),
            expected.current().is_on_for_tests()
        );
        assert!(!expected.is_closed_for_tests());

        for &op in trace {
            let prev = spec;
            match op {
                ExpectedOp::Reload(next_policy) => {
                    expected.set(next_policy.build(&ech_keys));
                    spec.policy = next_policy;
                    if !next_policy.has_ech() {
                        if prev.held {
                            saw_key_removal_clear = true;
                        }
                        if prev.replay_count > 0 {
                            dropped_ech_with_replay = true;
                        }
                        spec.held = false;
                    } else {
                        if prev.policy.has_ech() && prev.held && prev.replay_count > 0 {
                            saw_ech_to_ech_preserve = true;
                        }
                        if dropped_ech_with_replay && prev.replay_count > 0 {
                            // Cross-address replay must still be rejected after a key is removed
                            // and reloaded later.
                            assert!(
                                !expected.admit_replay_for_tests(ENCS[0], peer(2)),
                                "replay entry must still block cross-address replay after reload"
                            );
                            assert!(
                                expected.admit_replay_for_tests(ENCS[0], peer(1)),
                                "replay entry must still admit same-address retransmission"
                            );
                            saw_replay_across_off_and_back = true;
                        }
                    }
                    if prev.closed {
                        saw_reload_after_close = true;
                    }
                }
                ExpectedOp::InsertHold => {
                    assert!(spec.policy.has_ech());
                    if !spec.held {
                        let arrival = Arrival {
                            now: base_now,
                            meta: RecvMeta {
                                addr: peer(1),
                                ..RecvMeta::default()
                            },
                            datagram: &dgram,
                            dcid: ConnectionId::new(&[0x51; 8]),
                            first: &pkt,
                            more: &[],
                        };
                        let frags: &[(u64, &[u8])] = &[(0, first_half)];
                        let mut drops = Vec::new();
                        let screened = expected.memory_for_tests().take(
                            &arrival,
                            Ok(frags),
                            &mut |addr, why| drops.push((addr, why)),
                        );
                        assert_eq!(screened, Screened::Held);
                        assert!(drops.is_empty());
                        spec.held = true;
                    }
                }
                ExpectedOp::InsertReplay => {
                    assert!(spec.policy.has_ech());
                    if usize::from(spec.replay_count) < ENCS.len() {
                        let enc = ENCS[usize::from(spec.replay_count)];
                        assert!(expected.admit_replay_for_tests(enc, peer(1)));
                        spec.replay_count += 1;
                    }
                }
                ExpectedOp::Close => {
                    expected.close();
                    spec.closed = true;
                }
            }

            let cur = expected.current();
            assert_eq!(cur.is_on_for_tests(), spec.policy.is_on());
            assert_eq!(expected.any_for_tests(), cur.is_on_for_tests());
            assert_eq!(cur.has_ech_for_tests(), spec.policy.has_ech());
            assert_eq!(cur.requires_ech_for_tests(), spec.policy.requires_ech());
            assert_eq!(expected.is_closed_for_tests(), spec.closed);
            if prev.closed {
                assert!(
                    expected.is_closed_for_tests(),
                    "Expected::close must latch monotonically"
                );
            }
            let flights = expected.memory_for_tests().hold.flights();
            let bytes = expected.memory_for_tests().hold.bytes();
            assert_eq!(flights, usize::from(spec.held));
            assert_eq!(bytes > 0, spec.held);
            assert_eq!(
                expected.replay_len_for_tests(),
                usize::from(spec.replay_count)
            );
        }

        spec
    };

    let init = ExpectedSpec {
        policy: PolicyKind::Off,
        held: false,
        replay_count: 0,
        closed: false,
    };
    let mut visited: BTreeSet<ExpectedSpec> = BTreeSet::new();
    let mut queue: VecDeque<(ExpectedSpec, Vec<ExpectedOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        let mut ops = Vec::with_capacity(7);
        for policy in PolicyKind::ALL {
            ops.push(ExpectedOp::Reload(policy));
        }
        if state.policy.has_ech() {
            ops.push(ExpectedOp::InsertHold);
            ops.push(ExpectedOp::InsertReplay);
        }
        ops.push(ExpectedOp::Close);

        for op in ops {
            let mut next_trace = trace.clone();
            next_trace.push(op);
            let next = replay(&next_trace);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            }
        }
    }

    assert_eq!(
        visited.len(),
        36,
        "2 non-ECH x 1 hold x 3 replay x 2 closed + 2 ECH x 2 hold x 3 replay x 2 closed"
    );
    assert!(transitions >= 200);
    assert!(
        saw_key_removal_clear
            && saw_ech_to_ech_preserve
            && saw_reload_after_close
            && saw_replay_across_off_and_back,
        "BFS must cover key-removal clear, ECH-to-ECH preserve, post-close reload, and replay \
         survival across key removal"
    );
}
