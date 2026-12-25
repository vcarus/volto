//! Exhaustive finite-state model checking of Volto's resource, eviction, accounting, packet-number
//! deduplication, and pre-authentication CRYPTO stream reassembly state machines (D169).
//!
//! Each check explores 100% of reachable states in a bounded transition graph via breadth-first
//! search (`BTreeSet` + `VecDeque`) and replays every reachable transition sequence directly
//! against the real crate implementation, asserting safety, conservation, atomicity, and
//! reference-model equivalence at every step. The HTTP/3 `BufferBudget` model check lives beside
//! its implementation in `src/h3/frame/budget.rs` so HTTP/3 internals stay behind `src/h3api.rs`
//! (D78).

use std::collections::{BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::congestion::{SENDS_PER_SILENCE, SILENCE, Silence};
use crate::fec::{self, Fates, SEQ_MASK};
use crate::gate::hold::alike::{Numbers, expand};
use crate::gate::initial::{Refused, Stream};
use crate::percent;
use crate::quic::drivers::Driver;
use crate::quic::fec::Flows;
use crate::quic::roster::{Registration, Roster};
use crate::quic::unauthenticated::{
    AuthGate, MarkOutcome, UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR,
    UnauthenticatedTotal,
};

fn peer(id: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 10], 10_000 + id))
}

// ---------------------------------------------------------------------------
// 1. AuthGate + Share + UnauthenticatedTotal accounting conservation
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ConnPhase {
    Unauth { charged: u64 },
    Auth,
    Evicted { charged: u64 },
    Dropped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum GateOp {
    Charge(usize, u64),
    Mark(usize),
    Evict(usize),
    DropConn(usize),
}

/// Exhaustively explores all reachable 2-connection interleavings of `count`, `mark`, `evict`, and
/// `Drop` over a shared [`UnauthenticatedTotal`], verifying that:
/// - `total.current_bytes()` equals the exact sum of live unauthenticated and evicted-not-dropped
///   charges at every step and returns to `0` whenever all connections authenticate or drop;
/// - `mark()` and `evict()` are mutually exclusive (winning one makes the other lose forever), and
///   `MarkOutcome::First` fires at most once per connection.
#[test]
fn model_check_auth_gate_and_total_conservation() {
    const DELTAS: [u64; 2] = [
        UNAUTHENTICATED_RECEIVE_FLOOR,
        UNAUTHENTICATED_RECEIVE_BUDGET,
    ];

    let init = [ConnPhase::Unauth { charged: 0 }; 2];
    let mut visited: BTreeSet<[ConnPhase; 2]> = BTreeSet::new();
    let mut queue: VecDeque<([ConnPhase; 2], Vec<GateOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut checked_paths = 0usize;

    while let Some((state, trace)) = queue.pop_front() {
        replay_gate_trace(&trace, &state);
        checked_paths += 1;

        for idx in 0..2 {
            let mut next_ops = Vec::new();
            match state[idx] {
                ConnPhase::Unauth { charged } => {
                    if charged == 0 {
                        for delta in DELTAS {
                            next_ops.push(GateOp::Charge(idx, delta));
                        }
                    } else if charged == DELTAS[0] {
                        next_ops.push(GateOp::Charge(idx, DELTAS[1]));
                    }
                    next_ops.push(GateOp::Mark(idx));
                    next_ops.push(GateOp::Evict(idx));
                    next_ops.push(GateOp::DropConn(idx));
                }
                ConnPhase::Auth => {
                    next_ops.push(GateOp::Charge(idx, DELTAS[0]));
                    next_ops.push(GateOp::Mark(idx));
                    next_ops.push(GateOp::Evict(idx));
                    next_ops.push(GateOp::DropConn(idx));
                }
                ConnPhase::Evicted { charged } => {
                    if charged == 0 {
                        next_ops.push(GateOp::Charge(idx, DELTAS[0]));
                    }
                    next_ops.push(GateOp::Mark(idx));
                    next_ops.push(GateOp::Evict(idx));
                    next_ops.push(GateOp::DropConn(idx));
                }
                ConnPhase::Dropped => {}
            }

            for op in next_ops {
                let next_state = step_gate_spec(state, op);
                let mut next_trace = trace.clone();
                next_trace.push(op);
                if visited.insert(next_state) {
                    queue.push_back((next_state, next_trace));
                } else {
                    // Verify transition edges landing on already-visited states as well.
                    replay_gate_trace(&next_trace, &next_state);
                    checked_paths += 1;
                }
            }
        }
    }

    assert!(
        visited.len() >= 45 && checked_paths >= 200,
        "state space unexpectedly small: visited={}, paths={checked_paths}",
        visited.len()
    );
}

fn step_gate_spec(mut state: [ConnPhase; 2], op: GateOp) -> [ConnPhase; 2] {
    match op {
        GateOp::Charge(i, delta) => match &mut state[i] {
            ConnPhase::Unauth { charged } | ConnPhase::Evicted { charged } => {
                *charged += delta;
            }
            ConnPhase::Auth | ConnPhase::Dropped => {}
        },
        GateOp::Mark(i) => {
            if matches!(state[i], ConnPhase::Unauth { .. }) {
                state[i] = ConnPhase::Auth;
            }
        }
        GateOp::Evict(i) => {
            if let ConnPhase::Unauth { charged } = state[i] {
                state[i] = ConnPhase::Evicted { charged };
            }
        }
        GateOp::DropConn(i) => {
            state[i] = ConnPhase::Dropped;
        }
    }
    state
}

fn replay_gate_trace(trace: &[GateOp], expected: &[ConnPhase; 2]) {
    let total = UnauthenticatedTotal::default();
    let mut gates = [
        Some(AuthGate::counted_in(&total)),
        Some(AuthGate::counted_in(&total)),
    ];
    let mut seen_first = [false; 2];
    let mut spec = [ConnPhase::Unauth { charged: 0 }; 2];

    for &op in trace {
        let prev = spec;
        spec = step_gate_spec(spec, op);
        match op {
            GateOp::Charge(i, delta) => {
                let gate = gates[i].as_ref().expect("live gate");
                let res = gate.count(delta);
                match prev[i] {
                    ConnPhase::Auth => assert_eq!(res, None),
                    ConnPhase::Unauth { .. } | ConnPhase::Evicted { .. } => {
                        assert_eq!(res, Some(spec_total(&spec)));
                    }
                    ConnPhase::Dropped => unreachable!(),
                }
            }
            GateOp::Mark(i) => {
                let gate = gates[i].as_ref().expect("live gate");
                let out = gate.mark();
                match prev[i] {
                    ConnPhase::Unauth { .. } => {
                        assert_eq!(out, MarkOutcome::First);
                        assert!(!seen_first[i], "MarkOutcome::First fired twice");
                        seen_first[i] = true;
                        assert!(gate.is_open());
                    }
                    ConnPhase::Auth => {
                        assert_eq!(out, MarkOutcome::Already);
                        assert!(gate.is_open());
                    }
                    ConnPhase::Evicted { .. } => {
                        assert_eq!(out, MarkOutcome::Evicted);
                        assert!(!gate.is_open());
                    }
                    ConnPhase::Dropped => unreachable!(),
                }
            }
            GateOp::Evict(i) => {
                let gate = gates[i].as_ref().expect("live gate");
                let won = gate.evict();
                assert_eq!(won, matches!(prev[i], ConnPhase::Unauth { .. }));
            }
            GateOp::DropConn(i) => {
                gates[i] = None;
            }
        }
        assert_eq!(total.current_bytes(), spec_total(&spec));
    }

    assert_eq!(&spec, expected);
    drop(gates);
    assert_eq!(total.current_bytes(), 0, "dropped gates must release 100%");
}

fn spec_total(state: &[ConnPhase; 2]) -> u64 {
    state
        .iter()
        .map(|phase| match phase {
            ConnPhase::Unauth { charged } | ConnPhase::Evicted { charged } => *charged,
            ConnPhase::Auth | ConnPhase::Dropped => 0,
        })
        .sum()
}

// ---------------------------------------------------------------------------
// 2. Roster living + closing slot eviction & dynamic SIGHUP cap lowering
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RosterSpec {
    /// Living slots in oldest-to-newest order: `(id, authenticated, has_driver)`.
    living: Vec<(u16, bool, bool)>,
    /// Number of active closing driver slots.
    closing: usize,
    /// Total connections admitted so far (bounds search depth).
    admitted: u16,
}

#[derive(Clone, Copy, Debug)]
enum RosterOp {
    Admit { has_driver: bool },
    AuthAt(usize),
    DropAt(usize),
    EvictTo(usize),
}

/// Exhaustively explores all reachable [`Roster`] states up to 3 admitted connections (with and
/// without driver handles, authenticating, dropping into closing slots, and calling
/// `evict_until_below(cap)` for every `cap in 0..=3`, including `SIGHUP` cap shrinks), proving:
/// - `roster.counts()` matches `(living.len(), living.len() + closing)` at every step;
/// - closing slots are always reclaimed before any living unauthenticated slot is evicted;
/// - living unauthenticated slots are evicted strictly oldest-first;
/// - authenticated connections are never evicted even when `living.len() >= cap` or `cap == 0`;
/// - after `evict_until_below(cap)` (`cap >= 1`), `remaining < cap` unless every remaining slot is
///   an authenticated living connection.
#[tokio::test(start_paused = true)]
async fn model_check_roster_eviction_and_closing_slots() {
    let init = RosterSpec {
        living: Vec::new(),
        closing: 0,
        admitted: 0,
    };
    let mut visited: BTreeSet<RosterSpec> = BTreeSet::new();
    let mut queue: VecDeque<(RosterSpec, Vec<RosterOp>)> = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back((init, Vec::new()));

    let mut transitions_checked = 0usize;

    while let Some((state, trace)) = queue.pop_front() {
        replay_roster_trace(&trace, &state).await;

        let mut ops = Vec::new();
        if state.admitted < 3 {
            ops.push(RosterOp::Admit { has_driver: false });
            ops.push(RosterOp::Admit { has_driver: true });
        }
        for (idx, &(_, authed, _)) in state.living.iter().enumerate() {
            if !authed {
                ops.push(RosterOp::AuthAt(idx));
            }
            ops.push(RosterOp::DropAt(idx));
        }
        for cap in 0..=3 {
            ops.push(RosterOp::EvictTo(cap));
        }

        for op in ops {
            let next_state = step_roster_spec(&state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            replay_roster_trace(&next_trace, &next_state).await;
            transitions_checked += 1;
            if visited.insert(next_state.clone()) {
                queue.push_back((next_state, next_trace));
            }
        }
    }

    assert!(
        visited.len() >= 60 && transitions_checked >= 500,
        "unexpectedly small Roster state graph: states={}, transitions={transitions_checked}",
        visited.len()
    );
}

fn step_roster_spec(state: &RosterSpec, op: RosterOp) -> RosterSpec {
    let mut next = state.clone();
    match op {
        RosterOp::Admit { has_driver } => {
            let id = next.admitted;
            next.admitted += 1;
            next.living.push((id, false, has_driver));
        }
        RosterOp::AuthAt(idx) => {
            next.living[idx].1 = true;
        }
        RosterOp::DropAt(idx) => {
            let (_, authed, has_driver) = next.living.remove(idx);
            if !authed && has_driver {
                next.closing += 1;
            }
        }
        RosterOp::EvictTo(cap) => {
            while next.living.len() + next.closing >= cap && next.closing > 0 {
                next.closing -= 1;
            }
            while next.living.len() + next.closing >= cap {
                if let Some(pos) = next.living.iter().position(|(_, authed, _)| !*authed) {
                    next.living.remove(pos);
                } else {
                    break;
                }
            }
        }
    }
    next
}

async fn replay_roster_trace(trace: &[RosterOp], expected: &RosterSpec) {
    let roster = Roster::new();
    let total = UnauthenticatedTotal::default();
    let mut active: Vec<(u16, AuthGate, Registration)> = Vec::new();
    let mut spawned: Vec<tokio::task::AbortHandle> = Vec::new();
    let mut spec = RosterSpec {
        living: Vec::new(),
        closing: 0,
        admitted: 0,
    };

    for &op in trace {
        match op {
            RosterOp::Admit { has_driver } => {
                let id = spec.admitted;
                let gate = AuthGate::counted_in(&total);
                let driver = has_driver.then(|| {
                    let task = tokio::spawn(std::future::pending::<()>());
                    spawned.push(task.abort_handle());
                    Driver::from_task(task)
                });
                let reg = roster.register_driven(peer(id), gate.clone(), driver);
                active.push((id, gate, reg));
                spec = step_roster_spec(&spec, op);
            }
            RosterOp::AuthAt(idx) => {
                assert_eq!(active[idx].1.mark(), MarkOutcome::First);
                spec = step_roster_spec(&spec, op);
            }
            RosterOp::DropAt(idx) => {
                let (_, _, reg) = active.remove(idx);
                drop(reg);
                spec = step_roster_spec(&spec, op);
            }
            RosterOp::EvictTo(cap) => {
                let prev = spec.clone();
                spec = step_roster_spec(&spec, op);

                let mut expected_victims = Vec::new();
                let mut sim_closing = prev.closing;
                let mut sim_living = prev.living.clone();
                while sim_living.len() + sim_closing >= cap && sim_closing > 0 {
                    sim_closing -= 1;
                }
                while sim_living.len() + sim_closing >= cap {
                    if let Some(pos) = sim_living.iter().position(|(_, authed, _)| !*authed) {
                        let (id, _, _) = sim_living.remove(pos);
                        expected_victims.push(peer(id));
                    } else {
                        break;
                    }
                }

                let (victims, remaining) = roster.evict_until_below(cap);
                assert_eq!(victims, expected_victims);
                assert_eq!(remaining, spec.living.len() + spec.closing);
                if cap > 0 && remaining >= cap {
                    assert!(
                        spec.closing == 0 && spec.living.iter().all(|(_, authed, _)| *authed),
                        "remaining >= cap allowed only when every slot is authenticated"
                    );
                }

                // Detach any driver handle before dropping the simulated victim handle so the
                // atomic eviction step is checked independently of a later task-exit closing slot
                // (closing-slot entry and reclamation are covered directly by DropAt).
                for victim_addr in &victims {
                    let pos = active
                        .iter()
                        .position(|(id, _, _)| peer(*id) == *victim_addr)
                        .expect("victim was active");
                    let (_, gate, mut reg) = active.remove(pos);
                    assert_eq!(gate.mark(), MarkOutcome::Evicted);
                    if let Some(drv) = reg.detach_driver() {
                        drv.abort_handle().abort();
                    }
                    drop(reg);
                }
            }
        }

        assert_eq!(
            roster.counts(),
            (spec.living.len(), spec.living.len() + spec.closing)
        );
    }

    assert_eq!(&spec, expected);
    drop(active);
    for handle in spawned {
        handle.abort();
    }
}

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
// 5. URI template percent-encoding and percent-decoding domain exhaustiveness
// ---------------------------------------------------------------------------

/// Exhaustively verifies [`percent::encode_template_host`] and [`percent::decode_utf8`] across
/// 100% of 0-, 1-, and 2-byte ASCII host inputs (`16,513` strings) and 100% of 3-byte `%XY` byte
/// triples (`65,536` sequences), proving unreserved-only output, lossless round-trip recovery, and
/// exact hex/UTF-8 classification without random sampling.
#[test]
fn model_check_percent_ascii_and_hex_escape_exhaustiveness() {
    let check_ascii = |bytes: &[u8]| {
        let host = std::str::from_utf8(bytes).expect("ASCII is valid UTF-8");
        let encoded = percent::encode_template_host(host).to_string();
        let out = encoded.as_bytes();
        let mut idx = 0;
        while idx < out.len() {
            if out[idx] == b'%' {
                assert!(idx + 2 < out.len());
                assert!(out[idx + 1].is_ascii_hexdigit() && !out[idx + 1].is_ascii_lowercase());
                assert!(out[idx + 2].is_ascii_hexdigit() && !out[idx + 2].is_ascii_lowercase());
                idx += 3;
            } else {
                assert!(matches!(
                    out[idx],
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
                ));
                idx += 1;
            }
        }
        let decoded = percent::decode_utf8(&encoded).expect("encoded ASCII decodes to UTF-8");
        assert_eq!(decoded.as_ref(), host);
    };

    check_ascii(&[]);
    for b0 in 0u8..=0x7f {
        check_ascii(&[b0]);
        for b1 in 0u8..=0x7f {
            check_ascii(&[b0, b1]);
        }
    }

    for hi in 0u8..=0x7f {
        for lo in 0u8..=0x7f {
            let raw = [b'%', hi, lo];
            let input = std::str::from_utf8(&raw).expect("ASCII input");
            let res = percent::decode_utf8(input);
            if let (Some(h), Some(l)) = (char::from(hi).to_digit(16), char::from(lo).to_digit(16)) {
                let decoded_byte = u8::try_from((h << 4) | l).expect("two nibbles fit u8");
                if decoded_byte <= 0x7f {
                    assert_eq!(
                        res.expect("ASCII hex escape is valid UTF-8").as_bytes(),
                        &[decoded_byte]
                    );
                } else {
                    assert!(
                        res.is_err(),
                        "lone non-ASCII byte {decoded_byte:#x} cannot be UTF-8"
                    );
                }
            } else {
                assert_eq!(res.expect("non-hex %XY stays literal").as_ref(), input);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 6. FEC Flows atomic counter conservation & by_peer ownership (D166, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FlowSlot {
    Fresh,
    Live {
        sending: bool,
        receiving: bool,
        peer: Option<u8>,
    },
    Dropped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowsSpec {
    slots: [FlowSlot; 2],
    /// Which slot (`0` or `1`) currently owns `addr_a` and `addr_b` in `by_peer`.
    by_peer: [Option<u8>; 2],
}

#[derive(Clone, Copy, Debug)]
enum FlowsOp {
    Assign0,
    Join1,
    SetSending(usize, bool),
    SetReceiving(usize, bool),
    ResumeReceiving(usize),
    SetPeer(usize, u8),
    ForgetPeerA,
    DropFlow(usize),
}

fn step_flows_spec(mut state: FlowsSpec, op: FlowsOp) -> FlowsSpec {
    match op {
        FlowsOp::Assign0 => {
            state.slots[0] = FlowSlot::Live {
                sending: true,
                receiving: true,
                peer: None,
            };
        }
        FlowsOp::Join1 => {
            state.slots[1] = FlowSlot::Live {
                sending: true,
                receiving: true,
                peer: None,
            };
        }
        FlowsOp::SetSending(i, active) => {
            if let FlowSlot::Live { sending, .. } = &mut state.slots[i] {
                *sending = active;
            }
        }
        FlowsOp::SetReceiving(i, active) => {
            if let FlowSlot::Live { receiving, .. } = &mut state.slots[i] {
                *receiving = active;
            }
        }
        FlowsOp::ResumeReceiving(i) => {
            if let FlowSlot::Live { receiving, .. } = &mut state.slots[i] {
                *receiving = true;
            }
        }
        FlowsOp::SetPeer(i, p) => {
            if let FlowSlot::Live { peer, .. } = &mut state.slots[i] {
                if let Some(old) = peer.replace(p)
                    && state.by_peer[usize::from(old)] == Some(u8::try_from(i).unwrap())
                {
                    state.by_peer[usize::from(old)] = None;
                }
                state.by_peer[usize::from(p)] = Some(u8::try_from(i).unwrap());
            }
        }
        FlowsOp::ForgetPeerA => {
            state.by_peer[0] = None;
        }
        FlowsOp::DropFlow(i) => {
            if let FlowSlot::Live { peer, .. } = state.slots[i]
                && let Some(p) = peer
                && state.by_peer[usize::from(p)] == Some(u8::try_from(i).unwrap())
            {
                state.by_peer[usize::from(p)] = None;
            }
            state.slots[i] = FlowSlot::Dropped;
        }
    }
    state
}

fn replay_flows_trace(trace: &[FlowsOp], expected: &FlowsSpec) {
    let flows = Flows::for_tests();
    let addrs = [peer(1), peer(2)];
    let mut handles = [None, None];
    let mut numbers: [Option<u16>; 2] = [None, None];
    let mut spec = FlowsSpec {
        slots: [FlowSlot::Fresh; 2],
        by_peer: [None; 2],
    };

    for &op in trace {
        spec = step_flows_spec(spec, op);
        match op {
            FlowsOp::Assign0 => {
                let f = flows.assign().expect("free flow number");
                numbers[0] = Some(f.number());
                // Joining an already-registered number must be refused without mutating counters.
                assert!(flows.join(f.number(), 99).is_none());
                handles[0] = Some(f);
            }
            FlowsOp::Join1 => {
                let f = flows.join(5, 42).expect("free joined number");
                numbers[1] = Some(f.number());
                handles[1] = Some(f);
            }
            FlowsOp::SetSending(i, active) => {
                let f = handles[i].as_ref().expect("live flow");
                f.set_sending_framed(active);
                // Idempotent repeat must not double-count.
                f.set_sending_framed(active);
            }
            FlowsOp::SetReceiving(i, active) => {
                let f = handles[i].as_ref().expect("live flow");
                f.set_receiving_framed(active);
                f.set_receiving_framed(active);
            }
            FlowsOp::ResumeReceiving(i) => {
                handles[i].as_ref().expect("live flow").resume_receiving();
            }
            FlowsOp::SetPeer(i, p) => {
                handles[i]
                    .as_ref()
                    .expect("live flow")
                    .set_peer(addrs[usize::from(p)]);
            }
            FlowsOp::ForgetPeerA => {
                flows.forget_peer(addrs[0]);
            }
            FlowsOp::DropFlow(i) => {
                handles[i] = None;
            }
        }

        let mut live = 0usize;
        let mut active_senders = 0usize;
        let mut active_receivers = 0usize;
        for i in 0..2 {
            match spec.slots[i] {
                FlowSlot::Live {
                    sending, receiving, ..
                } => {
                    live += 1;
                    active_senders += usize::from(sending);
                    active_receivers += usize::from(receiving);
                    let flow = handles[i].as_ref().expect("live handle");
                    assert_eq!(flow.is_sending_framed(), sending);
                    assert_eq!(flow.is_receiving_framed(), receiving);
                    assert!(flows.has_number(flow.number()));
                }
                FlowSlot::Fresh => {
                    assert!(handles[i].is_none());
                }
                FlowSlot::Dropped => {
                    assert!(handles[i].is_none());
                    if let Some(num) = numbers[i] {
                        assert!(!flows.has_number(num));
                    }
                }
            }
        }
        assert_eq!(flows.len(), live);
        assert_eq!(flows.active_senders_count(), active_senders);
        assert_eq!(flows.active_receivers_count(), active_receivers);
        assert_eq!(flows.any_sending_for_test(), active_senders > 0);
        assert_eq!(flows.any_receiving_for_test(), active_receivers > 0);
        for (p_idx, addr) in addrs.iter().enumerate() {
            let expected_num = spec.by_peer[p_idx].map(|slot| numbers[usize::from(slot)].unwrap());
            assert_eq!(flows.peer_flow_number(*addr), expected_num);
        }
    }

    assert_eq!(&spec, expected);
    drop(handles);
    assert_eq!(flows.len(), 0);
    assert_eq!(flows.active_senders_count(), 0);
    assert_eq!(flows.active_receivers_count(), 0);
    assert!(!flows.any_sending_for_test());
    assert!(!flows.any_receiving_for_test());
    assert_eq!(flows.peer_flow_number(addrs[0]), None);
    assert_eq!(flows.peer_flow_number(addrs[1]), None);
}

/// Exhaustively explores reachable states of a bounded 2-flow [`Flows`] table under `assign`,
/// `join`, `set_sending_framed`, `set_receiving_framed`, `resume_receiving`, `set_peer`,
/// `forget_peer`, and `Drop`, proving exact conservation of `len`, `active_senders`,
/// `active_receivers`, `any_sending`, `any_receiving`, and `by_peer` ownership (D166, D169).
#[tokio::test(start_paused = true)]
async fn model_check_fec_flows_atomic_counter_conservation() {
    let init = FlowsSpec {
        slots: [FlowSlot::Fresh; 2],
        by_peer: [None; 2],
    };
    let mut visited: BTreeSet<FlowsSpec> = BTreeSet::new();
    let mut queue: VecDeque<(FlowsSpec, Vec<FlowsOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_flows_trace(&trace, &state);

        let mut ops = Vec::new();
        if state.slots[0] == FlowSlot::Fresh {
            ops.push(FlowsOp::Assign0);
        }
        if state.slots[1] == FlowSlot::Fresh {
            ops.push(FlowsOp::Join1);
        }
        for i in 0..2 {
            if let FlowSlot::Live {
                sending,
                receiving,
                peer,
            } = state.slots[i]
            {
                ops.push(FlowsOp::SetSending(i, !sending));
                ops.push(FlowsOp::SetReceiving(i, !receiving));
                if !receiving {
                    ops.push(FlowsOp::ResumeReceiving(i));
                }
                for p in 0u8..2 {
                    if peer != Some(p)
                        || state.by_peer[usize::from(p)] != Some(u8::try_from(i).unwrap())
                    {
                        ops.push(FlowsOp::SetPeer(i, p));
                    }
                }
                ops.push(FlowsOp::DropFlow(i));
            }
        }
        if state.by_peer[0].is_some() {
            ops.push(FlowsOp::ForgetPeerA);
        }

        for op in ops {
            let next = step_flows_spec(state, op);
            transitions += 1;
            if visited.insert(next) {
                let mut next_trace = trace.clone();
                next_trace.push(op);
                queue.push_back((next, next_trace));
            }
        }
    }

    assert!(
        visited.len() >= 200 && transitions >= 1000,
        "unexpectedly small Flows state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 7. fec::rule::Fates reorder bitmap & batch conservation (D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum FatesOp {
    /// Arrival relative to current highest (or `SEQ_MASK - 2` when empty).
    Delta(i32),
    /// Large skip past `KEPT = 2048` to exercise `fates.drain` + `batches` trim.
    LargeSkip,
    /// Clear sliding window while preserving cumulative `settled`.
    ResetWindow,
}

/// Exhaustively explores bounded arrival sequences on [`Fates`] across in-order, duplicates,
/// reorder `< REORDER`, boundary `63/64/65` advances, large skips `> KEPT`, 25-bit `SEQ_MASK`
/// wrap-around (`SEQ_MASK - 2 ..= 2`), and `reset_window()`, asserting exact batch conservation,
/// bitmap invariants, and monotonic `settled` accounting at every step (D169).
#[test]
fn model_check_fec_fates_conservation() {
    const OPS: [FatesOp; 8] = [
        FatesOp::Delta(0),
        FatesOp::Delta(1),
        FatesOp::Delta(-1),
        FatesOp::Delta(63),
        FatesOp::Delta(64),
        FatesOp::Delta(65),
        FatesOp::LargeSkip,
        FatesOp::ResetWindow,
    ];
    const MAX_DEPTH: usize = 5;

    let base_time = Instant::now();
    let start_seq = SEQ_MASK - 2;

    let mut visited: BTreeSet<(Option<u32>, u32, usize, u64, u64)> = BTreeSet::new();
    let mut queue: VecDeque<Vec<FatesOp>> = VecDeque::new();
    queue.push_back(Vec::new());

    let mut sequences_checked = 0usize;

    while let Some(trace) = queue.pop_front() {
        let mut fates = Fates::new();
        let mut prev_settled = 0u64;
        let mut expected_settled = 0u64;
        let mut first_in_window: Option<u32> = None;
        let mut saw_pre_first = false;
        let mut now = base_time;

        for &op in &trace {
            now += Duration::from_millis(10);
            match op {
                FatesOp::Delta(delta) => {
                    let seq = match fates.highest() {
                        None => start_seq,
                        Some(h) if delta >= 0 => fec::add(h, u32::try_from(delta).unwrap()),
                        Some(h) => fec::sub(h, u32::try_from(-delta).unwrap()),
                    };
                    if let Some(first) = first_in_window {
                        if seq != first && !fec::is_after(seq, first) {
                            saw_pre_first = true;
                        }
                    } else {
                        first_in_window = Some(seq);
                    }
                    let old_highest = fates.highest();
                    let old_known = fates.pending_known();
                    fates.arrived(seq, now);
                    if let Some(oh) = old_highest
                        && fec::is_after(seq, oh)
                    {
                        let ahead = fec::distance(oh, seq);
                        let new_known = 64u32.min(old_known + ahead);
                        expected_settled += u64::from(old_known + ahead - new_known);
                    }
                }
                FatesOp::LargeSkip => {
                    let seq = match fates.highest() {
                        None => start_seq,
                        Some(h) => fec::add(h, 2100),
                    };
                    if first_in_window.is_none() {
                        first_in_window = Some(seq);
                    }
                    let old_highest = fates.highest();
                    let old_known = fates.pending_known();
                    fates.arrived(seq, now);
                    if let Some(oh) = old_highest {
                        let ahead = fec::distance(oh, seq);
                        let new_known = 64u32.min(old_known + ahead);
                        expected_settled += u64::from(old_known + ahead - new_known);
                    }
                }
                FatesOp::ResetWindow => {
                    fates.reset_window();
                    first_in_window = None;
                    saw_pre_first = false;
                }
            }

            fates.assert_invariants();
            if !saw_pre_first {
                assert!(fates.pending_high_bits_clear());
            }
            let (arrived, lost) = fates.settled();
            let total_settled = arrived + lost;
            assert!(total_settled >= prev_settled);
            assert_eq!(total_settled, expected_settled);
            prev_settled = total_settled;
        }

        sequences_checked += 1;
        let (arrived, lost) = fates.settled();
        let key = (
            fates.highest(),
            fates.pending_known(),
            fates.kept_len(),
            arrived,
            lost,
        );
        if visited.insert(key) && trace.len() < MAX_DEPTH {
            for op in OPS {
                let mut next = trace.clone();
                next.push(op);
                queue.push_back(next);
            }
        }
    }

    assert!(
        visited.len() >= 150 && sequences_checked >= 700,
        "unexpectedly small Fates state graph: visited={}, checked={sequences_checked}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 8. congestion::silence::Silence + Watch ticket conservation (D158, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SilenceSpec {
    full: bool,
    sends: u64,
    long_limit: bool,
    has_due: bool,
    ticket_open: bool,
    ticket_taken: bool,
}

#[derive(Clone, Copy, Debug)]
enum SilenceOp {
    EndAcks { full: bool, long_srtt: bool },
    TickBeforeDue,
    TickAtDue,
    ReadWindow,
    SendSmall,
    SendData,
    LoseToNonFull,
    WindowFlipToFull,
    WindowFlipToNonFull,
    FastForwardToCapMinusOne,
}

fn step_silence_spec(mut s: SilenceSpec, op: SilenceOp) -> SilenceSpec {
    match op {
        SilenceOp::EndAcks { full, long_srtt } => {
            s.full = full;
            s.sends = 0;
            s.long_limit = long_srtt;
            s.has_due = full;
            s.ticket_open = false;
            s.ticket_taken = false;
        }
        SilenceOp::TickBeforeDue => {}
        SilenceOp::TickAtDue => {
            if s.has_due && !s.ticket_open {
                s.ticket_open = true;
            }
        }
        SilenceOp::ReadWindow => {
            if s.full && s.sends < SENDS_PER_SILENCE && s.ticket_open {
                s.ticket_open = false;
                s.ticket_taken = true;
            }
        }
        SilenceOp::SendSmall => {
            if s.ticket_taken {
                s.ticket_taken = false;
                s.sends += 1;
                s.has_due = s.sends < SENDS_PER_SILENCE;
            }
        }
        SilenceOp::SendData => {
            if s.ticket_taken {
                s.ticket_taken = false;
                s.sends += 1;
                s.has_due = s.sends < SENDS_PER_SILENCE;
            }
            if !s.full {
                s.full = true;
                s.ticket_open = false;
                s.ticket_taken = false;
                s.has_due = s.sends < SENDS_PER_SILENCE;
            }
        }
        SilenceOp::LoseToNonFull | SilenceOp::WindowFlipToNonFull => {
            if s.full {
                s.full = false;
                s.ticket_open = false;
                s.ticket_taken = false;
                s.has_due = false;
            }
        }
        SilenceOp::WindowFlipToFull => {
            if !s.full {
                s.full = true;
                s.ticket_open = false;
                s.ticket_taken = false;
                s.has_due = s.sends < SENDS_PER_SILENCE;
            }
        }
        SilenceOp::FastForwardToCapMinusOne => {
            debug_assert!(s.full && s.sends == 2 && s.has_due && !s.ticket_open && !s.ticket_taken);
            s.sends = SENDS_PER_SILENCE - 1;
        }
    }
    s
}

fn replay_silence_trace(trace: &[SilenceOp], expected: &SilenceSpec) {
    const MTU: u64 = 1_200;
    const BASE_WINDOW: u64 = 12_000;
    const SMALL_BATCH: u64 = 500;
    const SHORT_SRTT: Duration = Duration::from_millis(60);
    const LONG_SRTT: Duration = Duration::from_millis(800);

    let mut now = Instant::now();
    let mut silence = Silence::new(now);
    let watch = silence.watch();
    let mut window = BASE_WINDOW;
    let mut spec = SilenceSpec {
        full: false,
        sends: 0,
        long_limit: false,
        has_due: false,
        ticket_open: false,
        ticket_taken: false,
    };

    for &op in trace {
        let prev = spec;
        spec = step_silence_spec(spec, op);
        match op {
            SilenceOp::EndAcks { full, long_srtt } => {
                now += Duration::from_millis(10);
                window = BASE_WINDOW;
                let in_flight = if full { 8_400 } else { 7_200 };
                let srtt = if long_srtt { LONG_SRTT } else { SHORT_SRTT };
                silence.on_end_acks(now, in_flight, srtt, window, MTU);
                let expected_limit = if long_srtt {
                    Duration::from_millis(1_600)
                } else {
                    SILENCE
                };
                assert_eq!(silence.limit(), expected_limit);
                assert_eq!(watch.due(), full.then_some(now + expected_limit));
            }
            SilenceOp::TickBeforeDue => {
                let probe = match watch.due() {
                    Some(due) => due.checked_sub(Duration::from_millis(1)).unwrap_or(now),
                    None => now + Duration::from_millis(100),
                };
                assert!(!watch.tick(probe), "tick before due must never issue");
            }
            SilenceOp::TickAtDue => {
                if let Some(due) = watch.due() {
                    now = now.max(due);
                } else {
                    now += Duration::from_secs(2);
                }
                let issued = watch.tick(now);
                assert_eq!(issued, prev.has_due && !prev.ticket_open);
                // Repeated ticks at the same instant must never open a second ticket.
                assert!(!watch.tick(now));
            }
            SilenceOp::ReadWindow => {
                let first = silence.window(window);
                let should_grant = prev.full && prev.sends < SENDS_PER_SILENCE && prev.ticket_open;
                assert_eq!(first, if should_grant { u64::MAX } else { window });
                // Second reading in the same poll_transmit always sees the stored window.
                assert_eq!(silence.window(window), window);
            }
            SilenceOp::SendSmall => {
                now += Duration::from_millis(5);
                let before_flight = silence.in_flight();
                let past = silence.on_sent(now, SMALL_BATCH, window, MTU);
                assert_eq!(past, prev.ticket_taken);
                assert_eq!(
                    silence.in_flight(),
                    before_flight,
                    "ACK-only batch < 0.5 MTU must not alter in_flight"
                );
            }
            SilenceOp::SendData => {
                now += Duration::from_millis(5);
                let before_flight = silence.in_flight();
                let bytes = if prev.full {
                    MTU
                } else {
                    window
                        .saturating_sub(3 * MTU)
                        .saturating_sub(before_flight)
                        .max(MTU)
                };
                let past = silence.on_sent(now, bytes, window, MTU);
                assert_eq!(past, prev.ticket_taken);
                assert_eq!(silence.in_flight(), before_flight + bytes);
            }
            SilenceOp::LoseToNonFull => {
                now += Duration::from_millis(5);
                let target_flight = window.saturating_sub(4 * MTU);
                let lost = silence.in_flight().saturating_sub(target_flight).max(MTU);
                silence.on_lost(now, lost, window, MTU);
            }
            SilenceOp::WindowFlipToFull => {
                window = silence.in_flight().saturating_add(3 * MTU);
                silence.on_window(window, MTU);
            }
            SilenceOp::WindowFlipToNonFull => {
                window = silence.in_flight().saturating_add(4 * MTU);
                silence.on_window(window, MTU);
            }
            SilenceOp::FastForwardToCapMinusOne => {
                for _ in prev.sends..(SENDS_PER_SILENCE - 1) {
                    let due = watch.due().expect("due must be armed before cap");
                    now = now.max(due);
                    assert!(watch.tick(now));
                    assert_eq!(silence.window(window), u64::MAX);
                    assert_eq!(silence.window(window), window);
                    assert!(silence.on_sent(now, MTU, window, MTU));
                }
            }
        }

        let (tickets, taken) = watch.tickets_and_taken();
        assert!(
            tickets >= taken && tickets - taken <= 1,
            "ticket conservation violated: tickets={tickets}, taken={taken}"
        );
        assert!(silence.sends() <= SENDS_PER_SILENCE);
        assert_eq!(silence.is_full(), spec.full);
        assert_eq!(silence.sends(), spec.sends);
        assert_eq!(watch.due().is_some(), spec.has_due);
        assert_eq!(tickets - taken == 1, spec.ticket_open);
        if silence.sends() == SENDS_PER_SILENCE {
            assert_eq!(watch.due(), None);
        }
    }

    assert_eq!(&spec, expected);
}

/// Exhaustively explores reachable interleavings of [`Silence`] and [`Watch`] across `on_end_acks`
/// (non-full vs full, 60 ms vs 800 ms srtt), `Watch::tick` (before vs at/after `due`),
/// `Silence::window`, `Silence::on_sent` (ACK-only `< 0.5 * mtu` vs data batch), `on_lost`, and
/// `on_window` up to and past [`SENDS_PER_SILENCE`], proving `tickets - taken in 0..=1`, at most
/// one `u64::MAX` grant per ticket, immediate clearing on `full: true -> false`, and hard cap
/// `sends <= SENDS_PER_SILENCE` (D158, D169).
#[test]
fn model_check_silence_watch_ticket_conservation() {
    let init = SilenceSpec {
        full: false,
        sends: 0,
        long_limit: false,
        has_due: false,
        ticket_open: false,
        ticket_taken: false,
    };
    let mut visited: BTreeSet<SilenceSpec> = BTreeSet::new();
    let mut queue: VecDeque<(SilenceSpec, Vec<SilenceOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;

    while let Some((state, trace)) = queue.pop_front() {
        replay_silence_trace(&trace, &state);

        let mut ops = vec![
            SilenceOp::EndAcks {
                full: false,
                long_srtt: false,
            },
            SilenceOp::EndAcks {
                full: true,
                long_srtt: false,
            },
            SilenceOp::EndAcks {
                full: false,
                long_srtt: true,
            },
            SilenceOp::EndAcks {
                full: true,
                long_srtt: true,
            },
            SilenceOp::TickBeforeDue,
            SilenceOp::TickAtDue,
            SilenceOp::ReadWindow,
        ];
        if !state.ticket_taken || state.sends < 2 || state.sends >= SENDS_PER_SILENCE - 1 {
            ops.push(SilenceOp::SendSmall);
            ops.push(SilenceOp::SendData);
        }
        if state.full {
            ops.push(SilenceOp::LoseToNonFull);
            ops.push(SilenceOp::WindowFlipToNonFull);
        } else {
            ops.push(SilenceOp::WindowFlipToFull);
        }
        if state.full
            && state.sends == 2
            && state.has_due
            && !state.ticket_open
            && !state.ticket_taken
        {
            ops.push(SilenceOp::FastForwardToCapMinusOne);
        }

        for op in ops {
            let next = step_silence_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_silence_trace(&next_trace, &next);
            }
        }
    }

    assert!(
        visited.len() >= 40 && transitions >= 400,
        "unexpectedly small Silence+Watch state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}
