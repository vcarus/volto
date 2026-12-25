use std::collections::{BTreeSet, VecDeque};

use super::peer;
use crate::conn::request::{SessionBranch, session_branch};
use crate::quic::drivers::Driver;
use crate::quic::roster::{Registration, Roster};
use crate::quic::unauthenticated::{
    AuthGate, MarkOutcome, UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR,
    UnauthenticatedTotal,
};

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
// 3. conn::request::session_branch pre-auth isolation & SETTINGS transitions
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SessionConnState {
    auth_disabled: bool,
    session_auth_config: bool,
    is_authenticated: bool,
    peer_settings_read: bool,
    peer_session_auth: bool,
}

#[derive(Clone, Copy, Debug)]
enum SessionOp {
    Request {
        has_credentials: bool,
        valid_credentials: bool,
    },
    ArrivePeerSettings {
        session_auth: bool,
    },
}

/// Exhaustively explores all reachable connection states and request sequences over
/// [`session_branch`] (all 64 boolean input combinations plus multi-step transitions across first
/// authentication and peer SETTINGS arrival), proving:
/// - `SessionBranch::Defer`, `SessionBranch::AdmitSession`, and `SessionBranch::DenyMissing` are
///   unreachable whenever `!is_authenticated` (no unauthenticated request can defer on SETTINGS or
///   bypass `authenticate`, D76 / D167);
/// - `SessionBranch::AdmitSession` holds iff `!has_credentials && !auth_disabled &&
///   session_auth_config && is_authenticated && peer_settings_read && peer_session_auth`;
/// - once `peer_settings_read` becomes `true`, `SessionBranch::Defer` is permanently unreachable.
#[test]
fn model_check_request_session_auth_preauth_bounds() {
    // 1. Direct exhaustive truth-table check over all 2^6 = 64 boolean tuples.
    for mask in 0u8..64 {
        let has_credentials = (mask & 1) != 0;
        let auth_disabled = (mask & 2) != 0;
        let session_auth_config = (mask & 4) != 0;
        let is_authenticated = (mask & 8) != 0;
        let peer_settings_read = (mask & 16) != 0;
        let peer_session_auth = (mask & 32) != 0;

        let branch = session_branch(
            has_credentials,
            auth_disabled,
            session_auth_config,
            is_authenticated,
            peer_settings_read,
            peer_session_auth,
        );

        if !is_authenticated || has_credentials || auth_disabled || !session_auth_config {
            assert_eq!(branch, SessionBranch::Authenticate);
        } else if !peer_settings_read {
            assert_eq!(branch, SessionBranch::Defer);
        } else if peer_session_auth {
            assert_eq!(branch, SessionBranch::AdmitSession);
        } else {
            assert_eq!(branch, SessionBranch::DenyMissing);
        }
    }

    // 2. Exhaustive BFS over multi-step connection trajectories (config combinations x request
    // arrivals x asynchronous peer SETTINGS arrival).
    let mut visited: BTreeSet<SessionConnState> = BTreeSet::new();
    let mut queue: VecDeque<SessionConnState> = VecDeque::new();
    for auth_disabled in [false, true] {
        for session_auth_config in [false, true] {
            let init = SessionConnState {
                auth_disabled,
                session_auth_config,
                is_authenticated: false,
                peer_settings_read: false,
                peer_session_auth: false,
            };
            visited.insert(init);
            queue.push_back(init);
        }
    }

    let mut transitions = 0usize;
    while let Some(state) = queue.pop_front() {
        let ops = [
            SessionOp::Request {
                has_credentials: false,
                valid_credentials: false,
            },
            SessionOp::Request {
                has_credentials: true,
                valid_credentials: false,
            },
            SessionOp::Request {
                has_credentials: true,
                valid_credentials: true,
            },
            SessionOp::ArrivePeerSettings {
                session_auth: false,
            },
            SessionOp::ArrivePeerSettings { session_auth: true },
        ];

        for op in ops {
            let mut next = state;
            match op {
                SessionOp::Request {
                    has_credentials,
                    valid_credentials,
                } => {
                    let branch = session_branch(
                        has_credentials,
                        state.auth_disabled,
                        state.session_auth_config,
                        state.is_authenticated,
                        state.peer_settings_read,
                        state.peer_session_auth,
                    );
                    if !state.is_authenticated {
                        assert_eq!(branch, SessionBranch::Authenticate);
                    }
                    if state.peer_settings_read {
                        assert_ne!(branch, SessionBranch::Defer);
                    }
                    let passes_auth = match branch {
                        SessionBranch::Authenticate => {
                            state.auth_disabled || (has_credentials && valid_credentials)
                        }
                        SessionBranch::AdmitSession => true,
                        SessionBranch::DenyMissing => false,
                        SessionBranch::Defer => {
                            assert!(state.is_authenticated);
                            false
                        }
                    };
                    if passes_auth {
                        next.is_authenticated = true;
                    }
                }
                SessionOp::ArrivePeerSettings { session_auth } => {
                    if !state.peer_settings_read {
                        next.peer_settings_read = true;
                        next.peer_session_auth = session_auth;
                    }
                }
            }
            transitions += 1;
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }

    assert_eq!(visited.len(), 24, "4 configs x 2 auth x 3 settings states");
    assert_eq!(transitions, 120);
}
