use std::collections::{BTreeSet, VecDeque};
use std::io::IoSliceMut;
use std::net::SocketAddr;
use std::time::Duration;

use super::peer;
use crate::client::{SleepHeard, sleep_closing_points};
use crate::conn::request::{SessionBranch, session_branch};
use crate::gate::{Dropped, Refusal};
use crate::quic::clocks::{ClockPoint, SLEEP_IN_A_SILENCE, TickReading};
use crate::quic::drivers::Driver;
use crate::quic::roster::{Registration, Roster};
use crate::quic::unauthenticated::{
    AuthGate, MarkOutcome, UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR,
    UnauthenticatedTotal,
};
use crate::quic::{CLIENT_IDLE_TIMEOUT, Gap, Held, Refusals, Stamps};
use crate::quicapi::{self, udp::RecvMeta};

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

// ---------------------------------------------------------------------------
// 4. Received Stamps + client::sleep rule exhaustive BFS (D158, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SleepModelState {
    opened: TickReading,
    now: TickReading,
    stamps: Stamps<TickReading>,
    heard_at: TickReading,
    heard_count: u64,
    depth: u8,
}

#[derive(Clone, Copy, Debug)]
enum SleepOp {
    /// 30 s awake, 0 s sleep: reaches CLIENT_IDLE_TIMEOUT without SLEEP_IN_A_SILENCE.
    AdvanceAwake,
    /// 21 s awake, 9 s sleep: reaches CLIENT_IDLE_TIMEOUT with sub-threshold sleep.
    AdvanceSubSleep,
    /// 5 s awake, 15 s sleep: reaches SLEEP_IN_A_SILENCE without CLIENT_IDLE_TIMEOUT.
    AdvanceShortSleep,
    /// 5 s awake, 25 s sleep: reaches both CLIENT_IDLE_TIMEOUT and SLEEP_IN_A_SILENCE.
    AdvanceFullSleep,
    /// Endpoint receives a stray short header while this connection's valid count is unchanged.
    StrayShortHeader,
    /// Connection receives its own valid short header (including a post-wake held packet).
    OwnShortHeader,
}

fn tick(awake_secs: u64, slept_secs: u64) -> TickReading {
    let awake = Duration::from_secs(awake_secs);
    TickReading {
        awake,
        total: Some(awake + Duration::from_secs(slept_secs)),
    }
}

fn advance_tick(reading: TickReading, awake_secs: u64, slept_secs: u64) -> TickReading {
    let awake_add = Duration::from_secs(awake_secs);
    let total_add = awake_add + Duration::from_secs(slept_secs);
    TickReading {
        awake: reading.awake + awake_add,
        total: reading.total.map(|total| total + total_add),
    }
}

/// Exhaustively explores multi-step trajectories of [`Stamps::stamp`], [`SleepHeard::update`], and
/// [`sleep_closing_points`] over a compact discrete clock domain (covering stray short-header
/// arrivals, full sleep gaps, sub-threshold awake and sleep silences, pre-open gap clamping, and
/// post-wake held packets), proving:
/// - stray short headers move `Stamps::last` but never advance `Heard.at` while the connection's
///   own received-datagram count is unchanged;
/// - `Stamps::stamp` records a [`Gap`] iff the elapsed silence meets both `CLIENT_IDLE_TIMEOUT`
///   and `SLEEP_IN_A_SILENCE`, and otherwise preserves any prior `Gap`;
/// - a post-wake held packet that advances `Heard.at` to `now` still closes the connection via the
///   recorded `Gap`;
/// - `sleep_closing_points` clamps any `Gap` starting before `opened` to `opened` and closes iff
///   at least one silence meets both thresholds (D158, D169).
#[test]
fn model_check_received_stamps_and_sleep_rule() {
    const MAX_DEPTH: u8 = 4;
    const OPS: [SleepOp; 6] = [
        SleepOp::AdvanceAwake,
        SleepOp::AdvanceSubSleep,
        SleepOp::AdvanceShortSleep,
        SleepOp::AdvanceFullSleep,
        SleepOp::StrayShortHeader,
        SleepOp::OwnShortHeader,
    ];

    let mut fresh_stamps = Stamps::default();
    let opened_fresh = tick(0, 0);
    fresh_stamps.anchor(opened_fresh);

    let mut pre_existing_stamps = Stamps::default();
    pre_existing_stamps.stamp(tick(0, 0));
    let opened_later = tick(10, 0);
    pre_existing_stamps.anchor(opened_later);
    assert_eq!(pre_existing_stamps.last(), Some(tick(0, 0)));

    let seeds = [
        SleepModelState {
            opened: opened_fresh,
            now: opened_fresh,
            stamps: fresh_stamps,
            heard_at: opened_fresh,
            heard_count: 0,
            depth: 0,
        },
        SleepModelState {
            opened: opened_later,
            now: opened_later,
            stamps: pre_existing_stamps,
            heard_at: opened_later,
            heard_count: 0,
            depth: 0,
        },
    ];

    let mut visited: BTreeSet<SleepModelState> = BTreeSet::new();
    let mut queue: VecDeque<SleepModelState> = VecDeque::new();
    for seed in seeds {
        visited.insert(seed);
        queue.push_back(seed);
    }

    let mut transitions = 0usize;
    let mut stray_non_advance = 0usize;
    let mut post_wake_held_closed = 0usize;
    let mut sub_threshold_awake_open = 0usize;
    let mut sub_threshold_short_sleep_open = 0usize;
    let mut pre_open_gap_clamped = 0usize;

    while let Some(state) = queue.pop_front() {
        if state.depth >= MAX_DEPTH {
            continue;
        }

        for op in OPS {
            let mut next = state;
            next.depth += 1;
            let mut heard = SleepHeard {
                count: state.heard_count,
                at: state.heard_at,
            };

            match op {
                SleepOp::AdvanceAwake => {
                    next.now = advance_tick(state.now, 30, 0);
                }
                SleepOp::AdvanceSubSleep => {
                    next.now = advance_tick(state.now, 21, 9);
                }
                SleepOp::AdvanceShortSleep => {
                    next.now = advance_tick(state.now, 5, 15);
                }
                SleepOp::AdvanceFullSleep => {
                    next.now = advance_tick(state.now, 5, 25);
                }
                SleepOp::StrayShortHeader => {
                    let prev_last = next.stamps.last();
                    let prev_gap = next.stamps.gap();
                    next.stamps.stamp(next.now);
                    assert_stamp_spec(prev_last, prev_gap, next.now, next.stamps);

                    heard.update(next.heard_count, next.stamps.last());
                    assert_eq!(
                        heard.at, state.heard_at,
                        "stray short header must never advance Heard.at when count is unchanged"
                    );
                    assert_eq!(heard.count, state.heard_count);
                    if next.stamps.last() != Some(heard.at) {
                        stray_non_advance += 1;
                    }
                }
                SleepOp::OwnShortHeader => {
                    let prev_last = next.stamps.last();
                    let prev_gap = next.stamps.gap();
                    next.stamps.stamp(next.now);
                    assert_stamp_spec(prev_last, prev_gap, next.now, next.stamps);

                    next.heard_count += 1;
                    heard.update(next.heard_count, next.stamps.last());
                    assert!(heard.at.awake >= state.heard_at.awake);
                    if next.now.awake_is_after(state.heard_at) {
                        assert_eq!(heard.at, next.now);
                    } else {
                        assert_eq!(heard.at, state.heard_at);
                    }
                }
            }

            next.heard_at = heard.at;

            let gap_pair = next.stamps.gap().map(|gap| (gap.began, gap.ended));
            let closed = sleep_closing_points(&heard, next.opened, gap_pair, next.now);

            let own_closes = heard.at.passed_until(next.now) >= CLIENT_IDLE_TIMEOUT
                && heard.at.slept_until(next.now) >= SLEEP_IN_A_SILENCE;
            let gap_closes = next.stamps.gap().is_some_and(|gap| {
                let from = if next.opened.awake_is_after(gap.began) {
                    next.opened
                } else {
                    gap.began
                };
                from.passed_until(gap.ended) >= CLIENT_IDLE_TIMEOUT
                    && from.slept_until(gap.ended) >= SLEEP_IN_A_SILENCE
            });
            assert_eq!(closed.is_some(), own_closes || gap_closes);

            if let Some(silence) = closed {
                assert!(silence.passed() >= CLIENT_IDLE_TIMEOUT);
                assert!(silence.slept() >= SLEEP_IN_A_SILENCE);
                if matches!(op, SleepOp::OwnShortHeader) && !own_closes && gap_closes {
                    post_wake_held_closed += 1;
                }
            } else {
                let passed = heard.at.passed_until(next.now);
                let slept = heard.at.slept_until(next.now);
                if passed >= CLIENT_IDLE_TIMEOUT && slept < SLEEP_IN_A_SILENCE {
                    sub_threshold_awake_open += 1;
                }
                if passed < CLIENT_IDLE_TIMEOUT && slept >= SLEEP_IN_A_SILENCE {
                    sub_threshold_short_sleep_open += 1;
                }
                if let Some(gap) = next.stamps.gap()
                    && next.opened.awake_is_after(gap.began)
                {
                    pre_open_gap_clamped += 1;
                }
            }

            transitions += 1;
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }

    assert!(
        visited.len() >= 200 && transitions >= 1000,
        "state space unexpectedly small: visited={}, transitions={transitions}",
        visited.len()
    );
    assert!(
        stray_non_advance > 0,
        "must witness stray short headers leaving Heard.at unchanged"
    );
    assert!(
        post_wake_held_closed > 0,
        "must witness post-wake held packets still closing via recorded Gap"
    );
    assert!(
        sub_threshold_awake_open > 0,
        "must witness long silence with < 10 s sleep staying open"
    );
    assert!(
        sub_threshold_short_sleep_open > 0,
        "must witness short silence with >= 10 s sleep staying open"
    );
    assert!(
        pre_open_gap_clamped > 0,
        "must witness pre-open Gap clamped to opened staying open"
    );
}

fn assert_stamp_spec(
    prev_last: Option<TickReading>,
    prev_gap: Option<Gap<TickReading>>,
    now: TickReading,
    after: Stamps<TickReading>,
) {
    assert_eq!(after.last(), Some(now));
    let qualifies = prev_last.is_some_and(|last| {
        last.passed_until(now) >= CLIENT_IDLE_TIMEOUT && last.slept_until(now) >= SLEEP_IN_A_SILENCE
    });
    if qualifies {
        assert_eq!(
            after.gap(),
            Some(Gap {
                began: prev_last.expect("qualified stamp had prior last"),
                ended: now,
            })
        );
    } else {
        assert_eq!(after.gap(), prev_gap);
    }
}

// ---------------------------------------------------------------------------
// 5. Refusals interval deltas and cumulative total conservation (D100, D168, D169)
// ---------------------------------------------------------------------------

const REFUSAL_MAX_PER_CAT: u8 = 2;
const REFUSAL_MAX_INTERVALS: u8 = 3;

/// Three representative refusal classes spanning the obfuscation mask (`0`), SNI/ECH gate (`2`),
/// and TLS handshake (`9`) counters in [`Refusals`].
const REFUSAL_ACTIVE_SLOTS: [usize; 3] = [0, 2, 9];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RefusalSpec {
    totals: [u8; 3],
    last: [u8; 3],
    intervals: u8,
}

#[derive(Clone, Copy, Debug)]
enum RefusalOp {
    Inc(usize),
    Snapshot,
    TakeInterval,
}

fn step_refusal_spec(mut s: RefusalSpec, op: RefusalOp) -> RefusalSpec {
    match op {
        RefusalOp::Inc(cat) => {
            s.totals[cat] += 1;
        }
        RefusalOp::Snapshot => {}
        RefusalOp::TakeInterval => {
            s.last = s.totals;
            s.intervals += 1;
        }
    }
    s
}

fn replay_refusal_trace(trace: &[RefusalOp], expected: &RefusalSpec) {
    let refusals = Refusals::default();
    let crypto_err = quicapi::ConnectionError::TransportError(quicapi::crypto::TransportError {
        code: quicapi::TransportErrorCode::crypto(40),
        frame: None,
        reason: String::new(),
    });

    let mut prev_snap = [0u64; Refusals::CLASS_COUNT];
    let mut sum_deltas = [0u64; Refusals::CLASS_COUNT];
    let mut spec = RefusalSpec {
        totals: [0; 3],
        last: [0; 3],
        intervals: 0,
    };

    for &op in trace {
        let before = spec;
        spec = step_refusal_spec(spec, op);
        match op {
            RefusalOp::Inc(0) => refusals.record_mask_time(),
            RefusalOp::Inc(1) => refusals.record_gate_drop(&Dropped::EchRequired),
            RefusalOp::Inc(2) => refusals.record_handshake_failed(&crypto_err),
            RefusalOp::Inc(_) => unreachable!(),
            RefusalOp::Snapshot => {}
            RefusalOp::TakeInterval => {
                let deltas = refusals.take_interval_deltas();
                for (slot, &delta) in deltas.iter().enumerate() {
                    if let Some(cat) = REFUSAL_ACTIVE_SLOTS.iter().position(|&s| s == slot) {
                        assert_eq!(
                            delta,
                            u64::from(before.totals[cat] - before.last[cat]),
                            "interval delta mismatch for active slot {slot}"
                        );
                    } else {
                        assert_eq!(delta, 0, "untouched refusal slot {slot} must stay zero");
                    }
                    sum_deltas[slot] += delta;
                }
            }
        }

        let snap = refusals.snapshot();
        for slot in 0..Refusals::CLASS_COUNT {
            assert!(
                snap[slot] >= prev_snap[slot],
                "cumulative refusal counter {slot} decreased"
            );
            if let Some(cat) = REFUSAL_ACTIVE_SLOTS.iter().position(|&s| s == slot) {
                assert_eq!(snap[slot], u64::from(spec.totals[cat]));
            } else {
                assert_eq!(snap[slot], 0);
            }
        }
        prev_snap = snap;
    }

    assert_eq!(&spec, expected);

    // Drain any remaining un-summarised activity and verify exact conservation across all 12 slots.
    let tail = refusals.take_interval_deltas();
    for slot in 0..Refusals::CLASS_COUNT {
        sum_deltas[slot] += tail[slot];
    }
    let final_snap = refusals.snapshot();
    assert_eq!(
        sum_deltas, final_snap,
        "sum of interval deltas must equal final cumulative snapshot"
    );
    assert_eq!(
        sum_deltas.iter().sum::<u64>(),
        final_snap.iter().sum::<u64>(),
        "aggregate interval delta total must conserve cumulative total"
    );
    assert_eq!(
        refusals.take_interval_deltas(),
        [0u64; Refusals::CLASS_COUNT],
        "quiet interval immediately after drain must report zero deltas"
    );
}

/// Exhaustively explores multi-interval increments, snapshots, and `take_interval_deltas` calls
/// over [`Refusals`] (D100, D168, D169), proving:
/// - every cumulative counter in `snapshot()` is monotonically non-decreasing;
/// - interval delta reads never underflow and return exact per-class differences since the prior
///   interval (and all zeros across quiet intervals);
/// - `sum(interval_deltas) == final_totals` holds identically across all 12 refusal classes;
/// - every `record_*` entry point increments exactly one mutually exclusive slot.
#[test]
fn model_check_refusals_interval_deltas_and_total_conservation() {
    // 1. Direct slot-exclusivity check across all 12 refusal classes.
    let all = Refusals::default();
    let crypto_err = quicapi::ConnectionError::TransportError(quicapi::crypto::TransportError {
        code: quicapi::TransportErrorCode::crypto(112),
        frame: None,
        reason: String::new(),
    });
    all.record_mask_time();
    all.record_mask_other();
    all.record_gate_drop(&Dropped::EchRequired);
    all.record_gate_drop(&Dropped::EchNotOpened);
    all.record_gate_refusal(&Refusal::OtherName(b"wrong.example".to_vec()));
    all.record_gate_drop(&Dropped::Replayed);
    all.record_gate_refusal(&Refusal::Anonymous);
    all.record_full_refused();
    all.record_handshake_failed(&quicapi::application_closed(0, "peer"));
    all.record_handshake_failed(&crypto_err);
    all.record_handshake_failed(&quicapi::ConnectionError::Reset);
    all.record_handshake_timeout();
    let snap = all.snapshot();
    assert_eq!(snap, [1u64; Refusals::CLASS_COUNT]);
    assert_eq!(all.take_interval_deltas(), [1u64; Refusals::CLASS_COUNT]);
    assert_eq!(all.take_interval_deltas(), [0u64; Refusals::CLASS_COUNT]);

    // 2. Exhaustive BFS over multi-interval increments, snapshots, and interval drains.
    let init = RefusalSpec {
        totals: [0; 3],
        last: [0; 3],
        intervals: 0,
    };
    let mut visited: BTreeSet<RefusalSpec> = BTreeSet::new();
    let mut queue: VecDeque<(RefusalSpec, Vec<RefusalOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_refusal_trace(&trace, &state);
        let mut ops = Vec::with_capacity(5);
        for (cat, &total) in state.totals.iter().enumerate() {
            if total < REFUSAL_MAX_PER_CAT {
                ops.push(RefusalOp::Inc(cat));
            }
        }
        ops.push(RefusalOp::Snapshot);
        if state.intervals < REFUSAL_MAX_INTERVALS {
            ops.push(RefusalOp::TakeInterval);
        }

        for op in ops {
            let next = step_refusal_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_refusal_trace(&next_trace, &next);
            }
        }
    }

    assert!(
        visited.len() >= 150 && transitions >= 600,
        "unexpectedly small Refusals graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 6. quic::unbatch::Held GRO refill and partial hand_up FIFO conservation (D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum UnbatchRefill {
    /// One slot with `stride == 0` (single 4-byte datagram).
    OneZeroStride,
    /// One slot with 2 coalesced datagrams and a partial tail (`len = 5, stride = 3`).
    OnePartialTail,
    /// One slot whose `meta.len` exceeds `entry` (`len = 8, entry = 6, stride = 4`).
    OneLenClamp,
    /// Two slots mixing partial-tail coalescing and `len > entry` clamping (4 datagrams total).
    TwoMixed,
    /// Two slots mixing a 0-byte datagram and a `stride == 0` 4-byte datagram.
    TwoEmptyAndZeroStride,
}

impl UnbatchRefill {
    const ALL: [Self; 5] = [
        Self::OneZeroStride,
        Self::OnePartialTail,
        Self::OneLenClamp,
        Self::TwoMixed,
        Self::TwoEmptyAndZeroStride,
    ];

    /// Builds a `Held<2>` refill (`entry = 6`) with unique per-refill, per-slot byte payloads and
    /// returns the matching FIFO oracle of `(source_addr, datagram_bytes)`.
    fn build(self, seq: u8) -> (Held<2>, Vec<(SocketAddr, Vec<u8>)>) {
        const ENTRY: usize = 6;
        let mut buffers = vec![0u8; ENTRY * 2];
        for (idx, byte) in buffers.iter_mut().enumerate() {
            let i = u8::try_from(idx).expect("small buffer index");
            *byte = seq.wrapping_mul(31).wrapping_add(i).wrapping_add(1);
        }

        let slot0_addr = peer(u16::from(seq) * 10 + 1);
        let slot1_addr = peer(u16::from(seq) * 10 + 2);
        let slot_meta = |addr: SocketAddr, len: usize, stride: usize| RecvMeta {
            addr,
            len,
            stride,
            ..RecvMeta::default()
        };

        let (filled, metas, expected) = match self {
            Self::OneZeroStride => (
                1,
                [slot_meta(slot0_addr, 4, 0), RecvMeta::default()],
                vec![(slot0_addr, buffers[0..4].to_vec())],
            ),
            Self::OnePartialTail => (
                1,
                [slot_meta(slot0_addr, 5, 3), RecvMeta::default()],
                vec![
                    (slot0_addr, buffers[0..3].to_vec()),
                    (slot0_addr, buffers[3..5].to_vec()),
                ],
            ),
            Self::OneLenClamp => (
                1,
                [slot_meta(slot0_addr, 8, 4), RecvMeta::default()],
                vec![
                    (slot0_addr, buffers[0..4].to_vec()),
                    (slot0_addr, buffers[4..6].to_vec()),
                ],
            ),
            Self::TwoMixed => (
                2,
                [slot_meta(slot0_addr, 5, 3), slot_meta(slot1_addr, 8, 4)],
                vec![
                    (slot0_addr, buffers[0..3].to_vec()),
                    (slot0_addr, buffers[3..5].to_vec()),
                    (slot1_addr, buffers[6..10].to_vec()),
                    (slot1_addr, buffers[10..12].to_vec()),
                ],
            ),
            Self::TwoEmptyAndZeroStride => (
                2,
                [slot_meta(slot0_addr, 0, 0), slot_meta(slot1_addr, 4, 0)],
                vec![
                    (slot0_addr, Vec::new()),
                    (slot1_addr, buffers[6..10].to_vec()),
                ],
            ),
        };

        (
            Held::<2>::from_received_for_kani(buffers, ENTRY, metas, filled),
            expected,
        )
    }
}

#[derive(Clone, Copy, Debug)]
enum UnbatchOp {
    Refill(UnbatchRefill),
    HandUp { batch: usize, cap: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct UnbatchStateKey {
    refills: u8,
    first: Option<UnbatchRefill>,
    second: Option<UnbatchRefill>,
    remaining: usize,
}

/// Exhaustively explores multi-step GRO refill and partial `hand_up` drain sequences on
/// [`Held<2>`] across 1-2 filled slots, 1-2 coalesced datagrams per slot (`stride == 0`, partial
/// tail segment, `len > entry` clamp, and 0-byte datagrams), caller batch sizes `{1, 2}`, and
/// caller buffer caps `{2, 4}` against a pure `VecDeque<Vec<u8>>` FIFO oracle (D169):
/// - `holds()` equals `!oracle.is_empty()` before and after every step;
/// - every handed datagram matches the oracle head byte for byte, truncated to `buf.len()`;
/// - `meta.len == meta.stride == handed_len` and `meta.addr` matches the originating slot.
#[test]
fn model_check_unbatch_held_fifo_and_truncation_conservation() {
    const MAX_REFILLS: u8 = 2;
    const HAND_UPS: [(usize, usize); 4] = [(1, 2), (1, 4), (2, 2), (2, 4)];

    let mut saw_zero_stride = false;
    let mut saw_partial_tail = false;
    let mut saw_len_clamp = false;
    let mut saw_truncation = false;
    let mut saw_empty_dgram = false;
    let mut saw_second_refill = false;
    let mut saw_empty_hand_up = false;

    let mut replay = |trace: &[UnbatchOp]| -> UnbatchStateKey {
        let mut held = Held::<2>::default();
        let mut oracle: VecDeque<(SocketAddr, Vec<u8>)> = VecDeque::new();
        let mut refills = 0u8;
        let mut first = None;
        let mut second = None;

        assert!(!held.holds_for_kani());

        for &op in trace {
            match op {
                UnbatchOp::Refill(kind) => {
                    assert!(!held.holds_for_kani(), "refill only when held is empty");
                    assert!(oracle.is_empty());
                    refills += 1;
                    if refills == 1 {
                        first = Some(kind);
                    } else {
                        second = Some(kind);
                        saw_second_refill = true;
                    }
                    match kind {
                        UnbatchRefill::OneZeroStride => saw_zero_stride = true,
                        UnbatchRefill::OnePartialTail => saw_partial_tail = true,
                        UnbatchRefill::OneLenClamp => saw_len_clamp = true,
                        UnbatchRefill::TwoMixed => {
                            saw_partial_tail = true;
                            saw_len_clamp = true;
                        }
                        UnbatchRefill::TwoEmptyAndZeroStride => {
                            saw_empty_dgram = true;
                            saw_zero_stride = true;
                        }
                    }
                    let (new_held, expected) = kind.build(refills);
                    held = new_held;
                    oracle.extend(expected);
                }
                UnbatchOp::HandUp { batch, cap } => {
                    let expected_handed = batch.min(oracle.len());
                    if expected_handed == 0 {
                        saw_empty_hand_up = true;
                    }
                    let mut backing = vec![0xaau8; batch * cap];
                    let mut metas = vec![RecvMeta::default(); batch];
                    let handed = {
                        let mut slices: Vec<IoSliceMut<'_>> =
                            backing.chunks_exact_mut(cap).map(IoSliceMut::new).collect();
                        held.hand_up_for_kani(&mut slices, &mut metas)
                    };
                    assert_eq!(handed, expected_handed);
                    for (idx, meta) in metas.iter().enumerate().take(handed) {
                        let (exp_addr, exp_bytes) = oracle.pop_front().expect("oracle entry");
                        let exp_len = exp_bytes.len().min(cap);
                        if exp_len < exp_bytes.len() {
                            saw_truncation = true;
                        }
                        let slot_buf = &backing[idx * cap..(idx + 1) * cap];
                        assert_eq!(&slot_buf[..exp_len], &exp_bytes[..exp_len]);
                        assert_eq!(meta.len, exp_len);
                        assert_eq!(meta.stride, exp_len);
                        assert_eq!(meta.addr, exp_addr);
                    }
                }
            }
            assert_eq!(
                held.holds_for_kani(),
                !oracle.is_empty(),
                "holds() drifted from FIFO oracle after {op:?}"
            );
        }

        UnbatchStateKey {
            refills,
            first,
            second,
            remaining: oracle.len(),
        }
    };

    let init = UnbatchStateKey {
        refills: 0,
        first: None,
        second: None,
        remaining: 0,
    };
    let mut visited: BTreeSet<UnbatchStateKey> = BTreeSet::new();
    let mut queue: VecDeque<(UnbatchStateKey, Vec<UnbatchOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        let mut ops = Vec::new();
        if state.remaining == 0 && state.refills < MAX_REFILLS {
            for kind in UnbatchRefill::ALL {
                ops.push(UnbatchOp::Refill(kind));
            }
        }
        for (batch, cap) in HAND_UPS {
            ops.push(UnbatchOp::HandUp { batch, cap });
        }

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

    assert!(
        visited.len() >= 80 && transitions >= 350,
        "unbatch state graph unexpectedly small: visited={}, transitions={transitions}",
        visited.len()
    );
    assert!(
        saw_zero_stride
            && saw_partial_tail
            && saw_len_clamp
            && saw_truncation
            && saw_empty_dgram
            && saw_second_refill
            && saw_empty_hand_up,
        "BFS must witness every GRO framing, truncation, and multi-refill branch"
    );
}
