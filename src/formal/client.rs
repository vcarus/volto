use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::client::socks5::{Address, AddressRef, Host, HostRef};
use crate::client::{
    EVENT_FLIGHT_SPACING, EVENT_FLIGHTS, FIRST_RETRY_DELAY, FixedReplayBuf, FlightPlan,
    LAST_RETRY_DELAY, LinkAsker, LinkState, MAX_HANDSHAKE_FLIGHTS, Replay, SILENT_FLIGHTS_AT,
    STALL_AFTER, STALL_PROBE_AFTER, SleepHeard, StallInner, StallStepOutcome, UDP_FLOW_TIMEOUT,
    UDP_RETRY_AFTER, UdpOutcome, UdpPermit, UdpPermits, UdpTable, UdpTestPermits,
    sleep_closing_points,
};
use crate::quic::CLIENT_IDLE_TIMEOUT;
use crate::quic::clocks::{ClockPoint, MEASURABLE_SLEEP, Reading, SLEEP_IN_A_SILENCE, TickReading};

// ---------------------------------------------------------------------------
// 9. client::stall::Inner active probe & parallel replacement state machine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StallSpec {
    rx: u64,
    tx: u64,
    baseline_tx: u64,
    /// Discrete elapsed-time ticks (`500 ms` per unit) since the unanswered stretch began.
    unanswered_ticks: Option<u8>,
    probed: bool,
    stalled: bool,
}

#[derive(Clone, Copy, Debug)]
enum StallOp {
    /// Poll `step` after `500 ms` with no new TX or RX.
    TickIdle,
    /// Poll `step` immediately (`0 ms` delta) after sending one ack-eliciting frame.
    SendEliciting,
    /// Poll `note_open_ticket` after `500 ms` (D158 open silence ticket fallback).
    OpenTicketTick,
    /// Poll `step` when one inbound datagram arrives.
    ReceiveDatagram,
}

const TICK_MS: u64 = 500;
const PROBE_TICKS: u8 = 3; // 1_500 ms == STALL_PROBE_AFTER
const STALL_TICKS: u8 = 8; // 4_000 ms == STALL_AFTER

fn step_stall_spec(mut s: StallSpec, op: StallOp) -> (StallSpec, StallStepOutcome) {
    match op {
        StallOp::TickIdle => {
            if let Some(ticks) = &mut s.unanswered_ticks {
                *ticks = (*ticks + 1).min(STALL_TICKS + 2);
                let send_probe = !s.probed && *ticks >= PROBE_TICKS;
                if send_probe {
                    s.probed = true;
                }
                s.stalled = *ticks >= STALL_TICKS;
                (
                    s,
                    StallStepOutcome {
                        stalled: s.stalled,
                        send_probe,
                    },
                )
            } else {
                (
                    s,
                    StallStepOutcome {
                        stalled: false,
                        send_probe: false,
                    },
                )
            }
        }
        StallOp::SendEliciting => {
            s.tx += 1;
            if s.unanswered_ticks.is_none() {
                s.unanswered_ticks = Some(0);
            }
            let ticks = s.unanswered_ticks.unwrap();
            let send_probe = !s.probed && ticks >= PROBE_TICKS;
            if send_probe {
                s.probed = true;
            }
            s.stalled = ticks >= STALL_TICKS;
            (
                s,
                StallStepOutcome {
                    stalled: s.stalled,
                    send_probe,
                },
            )
        }
        StallOp::OpenTicketTick => {
            let next_ticks = match s.unanswered_ticks {
                None => 0,
                Some(ticks) => (ticks + 1).min(STALL_TICKS + 2),
            };
            s.unanswered_ticks = Some(next_ticks);
            s.stalled = next_ticks >= STALL_TICKS;
            (
                s,
                StallStepOutcome {
                    stalled: s.stalled,
                    send_probe: false,
                },
            )
        }
        StallOp::ReceiveDatagram => {
            s.rx += 1;
            s.baseline_tx = s.tx;
            s.unanswered_ticks = None;
            s.probed = false;
            s.stalled = false;
            (
                s,
                StallStepOutcome {
                    stalled: false,
                    send_probe: false,
                },
            )
        }
    }
}

fn replay_stall_trace(trace: &[StallOp], expected: &StallSpec) {
    assert_eq!(
        Duration::from_millis(u64::from(PROBE_TICKS) * TICK_MS),
        STALL_PROBE_AFTER
    );
    assert_eq!(
        Duration::from_millis(u64::from(STALL_TICKS) * TICK_MS),
        STALL_AFTER
    );

    let mut inner = StallInner::new(10, 20);
    let mut now = Duration::ZERO;
    let mut spec = StallSpec {
        rx: 10,
        tx: 20,
        baseline_tx: 20,
        unanswered_ticks: None,
        probed: false,
        stalled: false,
    };
    let mut probes_since_rx = 0usize;

    for &op in trace {
        match op {
            StallOp::TickIdle | StallOp::OpenTicketTick => {
                if spec.unanswered_ticks.is_none_or(|t| t < STALL_TICKS + 2) {
                    now += Duration::from_millis(TICK_MS);
                }
            }
            StallOp::SendEliciting | StallOp::ReceiveDatagram => {}
        }
        let (next_spec, expected_out) = step_stall_spec(spec, op);
        let actual_out = match op {
            StallOp::OpenTicketTick => StallStepOutcome {
                stalled: inner.note_open_ticket(now),
                send_probe: false,
            },
            StallOp::TickIdle | StallOp::SendEliciting | StallOp::ReceiveDatagram => {
                inner.step(next_spec.rx, next_spec.tx, now)
            }
        };
        assert_eq!(actual_out, expected_out, "mismatch on op {op:?} at {now:?}");
        if matches!(op, StallOp::ReceiveDatagram) {
            probes_since_rx = 0;
        } else if actual_out.send_probe {
            probes_since_rx += 1;
            assert!(
                probes_since_rx <= 1,
                "at most one active probe per unanswered stretch"
            );
        }
        if next_spec.unanswered_ticks.is_none() {
            assert!(!actual_out.stalled && !actual_out.send_probe);
        }
        spec = next_spec;
    }

    assert_eq!(&spec, expected);
}

/// Exhaustively explores all reachable states of [`StallInner`] across idle ticks, ack-eliciting
/// sends, D158 open-silence-ticket fallbacks, and receiving wakeups up to 2 receive cycles and 3
/// sends, proving exact equivalence with the discrete specification, at-most-once active probing
/// per unanswered epoch, and immediate stall recovery on any received datagram (D169, D170).
#[test]
fn model_check_stall_inner_transitions() {
    let init = StallSpec {
        rx: 10,
        tx: 20,
        baseline_tx: 20,
        unanswered_ticks: None,
        probed: false,
        stalled: false,
    };
    let mut visited: BTreeSet<StallSpec> = BTreeSet::new();
    let mut queue: VecDeque<(StallSpec, Vec<StallOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_stall_trace(&trace, &state);

        let mut ops = vec![StallOp::TickIdle, StallOp::OpenTicketTick];
        if state.tx < 23 {
            ops.push(StallOp::SendEliciting);
        }
        if state.rx < 12 {
            ops.push(StallOp::ReceiveDatagram);
        }

        for op in ops {
            let (next, _) = step_stall_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_stall_trace(&next_trace, &next);
            }
        }
    }

    assert!(
        visited.len() >= 150 && transitions >= 600,
        "unexpectedly small StallInner state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 10. client::udp::Permits conservation, oldest-use eviction, and reuse
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PermitsSpec {
    /// Owners of currently live permits ordered strictly from oldest to newest (`len <= 2`).
    live: Vec<u8>,
    /// Whether an already-stolen `Permit` handle is still held un-dropped.
    has_stolen: bool,
    /// Whether each association has dropped its eviction receiver.
    rx_dropped: [bool; 2],
}

#[derive(Clone, Copy, Debug)]
enum PermitsOp {
    Free(u8),
    TakeOldest(u8),
    TouchLive(usize),
    ReuseLive(usize),
    DropLive(usize),
    ReuseStolen,
    TouchStolen,
    DropStolen,
    DropReceiver(usize),
}

fn step_permits_spec(mut s: PermitsSpec, op: PermitsOp) -> PermitsSpec {
    match op {
        PermitsOp::Free(owner) => {
            if s.live.len() < 2 {
                s.live.push(owner);
            }
        }
        PermitsOp::TakeOldest(owner) => {
            if !s.live.is_empty() {
                s.live.remove(0);
                s.live.push(owner);
                s.has_stolen = true;
            }
        }
        PermitsOp::TouchLive(idx) | PermitsOp::ReuseLive(idx) => {
            let owner = s.live.remove(idx);
            s.live.push(owner);
        }
        PermitsOp::DropLive(idx) => {
            s.live.remove(idx);
        }
        PermitsOp::ReuseStolen | PermitsOp::TouchStolen => {}
        PermitsOp::DropStolen => {
            s.has_stolen = false;
        }
        PermitsOp::DropReceiver(assoc) => {
            s.rx_dropped[assoc] = true;
        }
    }
    s
}

fn replay_permits_trace(trace: &[PermitsOp], expected: &PermitsSpec) {
    const COUNT: usize = 2;
    let start = Instant::now();
    let permits = Arc::new(UdpPermits::new(COUNT));
    let (tx0, rx0) = mpsc::unbounded_channel();
    let (tx1, rx1) = mpsc::unbounded_channel();
    let owners = [tx0, tx1];
    let mut rxs = [Some(rx0), Some(rx1)];
    // Live permits ordered strictly from oldest to newest.
    let mut live: Vec<(u8, UdpPermit)> = Vec::new();
    let mut stolen: Option<UdpPermit> = None;
    let mut tick = 0u64;
    let mut next_now = || {
        tick += 1;
        start + Duration::from_secs(tick)
    };

    for &op in trace {
        match op {
            PermitsOp::Free(owner) => {
                let now = next_now();
                let got = permits.free(&owners[usize::from(owner)], now);
                if live.len() < COUNT {
                    let permit = got.expect("free permit must succeed when below count");
                    assert!(permit.held());
                    live.push((owner, permit));
                } else {
                    assert!(got.is_none(), "free permit must fail when count is full");
                }
            }
            PermitsOp::TakeOldest(owner) => {
                let now = next_now();
                let got = permits.take_oldest(&owners[usize::from(owner)], now);
                if live.is_empty() {
                    assert!(got.is_none(), "take_oldest must return None when empty");
                } else {
                    let permit = got.expect("take_oldest must evict oldest live permit");
                    let (victim_owner, victim) = live.remove(0);
                    assert!(!victim.held(), "evicted permit must no longer be held");
                    assert!(permit.held(), "replacement permit must be held");
                    let victim_idx = usize::from(victim_owner);
                    let other_idx = 1 - victim_idx;
                    if let Some(rx) = rxs[victim_idx].as_mut() {
                        assert_eq!(
                            rx.try_recv().ok(),
                            Some(victim.key()),
                            "victim association must receive exact evicted key"
                        );
                    }
                    if let Some(rx) = rxs[other_idx].as_mut() {
                        assert!(
                            rx.try_recv().is_err(),
                            "non-victim association must not receive spurious eviction"
                        );
                    }
                    // Replace any previously held stolen handle before storing the new one.
                    stolen = Some(victim);
                    live.push((owner, permit));
                }
            }
            PermitsOp::TouchLive(idx) => {
                let now = next_now();
                let (owner, permit) = live.remove(idx);
                permit.touch(now);
                assert!(permit.held());
                live.push((owner, permit));
            }
            PermitsOp::ReuseLive(idx) => {
                let now = next_now();
                let (owner, permit) = live.remove(idx);
                assert!(
                    permit.reuse(now),
                    "reuse must return true for a live permit"
                );
                assert!(permit.held());
                live.push((owner, permit));
            }
            PermitsOp::DropLive(idx) => {
                let (_, permit) = live.remove(idx);
                drop(permit);
            }
            PermitsOp::ReuseStolen => {
                let now = next_now();
                let permit = stolen.as_ref().expect("stolen handle present");
                assert!(
                    !permit.reuse(now),
                    "reuse must return false for a stolen permit"
                );
                assert!(!permit.held());
            }
            PermitsOp::TouchStolen => {
                let now = next_now();
                let permit = stolen.as_ref().expect("stolen handle present");
                permit.touch(now);
                assert!(!permit.held());
            }
            PermitsOp::DropStolen => {
                let before_avail = permits.available();
                let before_live = permits.live_records();
                let permit = stolen.take().expect("stolen handle present");
                drop(permit);
                assert_eq!(permits.available(), before_avail);
                assert_eq!(permits.live_records(), before_live);
            }
            PermitsOp::DropReceiver(assoc) => {
                rxs[assoc] = None;
            }
        }

        // Exact conservation invariant at every reachable state.
        assert_eq!(permits.live_records(), live.len());
        assert_eq!(permits.available() + permits.live_records(), COUNT);
        for (_, p) in &live {
            assert!(p.held());
        }
        if let Some(p) = &stolen {
            assert!(!p.held());
        }
        for rx in rxs.iter_mut().flatten() {
            assert!(rx.try_recv().is_err(), "unexpected queued eviction");
        }
    }

    assert_eq!(
        live.iter().map(|(o, _)| *o).collect::<Vec<_>>(),
        expected.live
    );
    assert_eq!(stolen.is_some(), expected.has_stolen);
    assert_eq!([rxs[0].is_none(), rxs[1].is_none()], expected.rx_dropped);

    drop(stolen);
    drop(live);
    assert_eq!(permits.live_records(), 0);
    assert_eq!(permits.available(), COUNT);
}

/// Exhaustively explores all reachable states of [`UdpPermits`] across 2 associations and 2
/// permits (`free`, `take_oldest`, `Permit::touch`, `Permit::reuse`, `Drop`, and dropped eviction
/// receivers), proving exact `available() + live_records() == count` conservation, `reuse ==
/// false` iff stolen, and exact victim eviction delivery (D169).
#[test]
fn model_check_udp_permits_conservation_and_eviction() {
    let init = PermitsSpec {
        live: Vec::new(),
        has_stolen: false,
        rx_dropped: [false, false],
    };
    let mut visited: BTreeSet<PermitsSpec> = BTreeSet::new();
    let mut queue: VecDeque<(PermitsSpec, Vec<PermitsOp>)> = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_permits_trace(&trace, &state);

        let mut ops = vec![
            PermitsOp::Free(0),
            PermitsOp::Free(1),
            PermitsOp::TakeOldest(0),
            PermitsOp::TakeOldest(1),
        ];
        for idx in 0..state.live.len() {
            ops.push(PermitsOp::TouchLive(idx));
            ops.push(PermitsOp::ReuseLive(idx));
            ops.push(PermitsOp::DropLive(idx));
        }
        if state.has_stolen {
            ops.push(PermitsOp::ReuseStolen);
            ops.push(PermitsOp::TouchStolen);
            ops.push(PermitsOp::DropStolen);
        }
        for (assoc, &dropped) in state.rx_dropped.iter().enumerate() {
            if !dropped {
                ops.push(PermitsOp::DropReceiver(assoc));
            }
        }

        for op in ops {
            let next = step_permits_spec(state.clone(), op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next.clone()) {
                queue.push_back((next, next_trace));
            } else {
                replay_permits_trace(&next_trace, &next);
            }
        }
    }

    assert!(
        visited.len() >= 40 && transitions >= 300,
        "unexpectedly small UdpPermits state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 11. client::link::flights::Plan handshake flight bounds and event coalescing
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlightPlanSpec {
    sent: usize,
    passed: usize,
    on_events: usize,
    waiting: bool,
}

#[derive(Clone, Copy, Debug)]
enum FlightPlanOp {
    PathEvent,
    FireEventFlight,
    OffsetPassedSilent,
    OffsetPassedHeard,
}

fn step_flight_plan_spec(mut s: FlightPlanSpec, op: FlightPlanOp) -> FlightPlanSpec {
    match op {
        FlightPlanOp::PathEvent => {
            assert!(!s.waiting && s.on_events < EVENT_FLIGHTS && s.sent < MAX_HANDSHAKE_FLIGHTS);
            s.waiting = true;
        }
        FlightPlanOp::FireEventFlight => {
            assert!(s.waiting && s.sent < MAX_HANDSHAKE_FLIGHTS);
            s.sent += 1;
            s.on_events += 1;
            s.waiting = false;
        }
        FlightPlanOp::OffsetPassedSilent => {
            assert!(s.passed < SILENT_FLIGHTS_AT.len() && s.sent < MAX_HANDSHAKE_FLIGHTS);
            s.passed += 1;
            s.sent += 1;
            s.waiting = false;
        }
        FlightPlanOp::OffsetPassedHeard => {
            assert!(s.passed < SILENT_FLIGHTS_AT.len() && s.sent < MAX_HANDSHAKE_FLIGHTS);
            s.passed += 1;
        }
    }
    s
}

fn replay_flight_plan_trace(trace: &[FlightPlanOp], expected: &FlightPlanSpec) {
    let start = Instant::now();
    let mut last = start;
    let mut plan = FlightPlan::with_offsets(start, SILENT_FLIGHTS_AT);
    let mut spec = FlightPlanSpec {
        sent: 1,
        passed: 0,
        on_events: 0,
        waiting: false,
    };

    let assert_state = |plan: &FlightPlan, spec: &FlightPlanSpec, last: Instant| {
        assert_eq!(plan.sent_count(), spec.sent);
        assert_eq!(plan.on_events_count(), spec.on_events);
        assert!(plan.sent_count() <= MAX_HANDSHAKE_FLIGHTS);
        assert!(plan.on_events_count() <= EVENT_FLIGHTS);
        let exp_offset = if spec.sent < MAX_HANDSHAKE_FLIGHTS {
            SILENT_FLIGHTS_AT
                .get(spec.passed)
                .map(|offset| start + *offset)
        } else {
            None
        };
        assert_eq!(plan.next_offset(), exp_offset);
        let exp_takes =
            !spec.waiting && spec.on_events < EVENT_FLIGHTS && spec.sent < MAX_HANDSHAKE_FLIGHTS;
        assert_eq!(plan.takes_events(), exp_takes);
        let exp_event_at = spec.waiting.then(|| last + EVENT_FLIGHT_SPACING);
        assert_eq!(plan.event_flight_at(), exp_event_at);
        if spec.sent == MAX_HANDSHAKE_FLIGHTS {
            assert!(plan.next_offset().is_none());
            assert!(!plan.takes_events());
            assert!(plan.event_flight_at().is_none());
        }
    };

    assert_state(&plan, &spec, last);

    for &op in trace {
        match op {
            FlightPlanOp::PathEvent => {
                assert!(plan.takes_events());
                plan.event();
                // Coalescing: a waiting event blocks further events until a flight sends.
                assert!(!plan.takes_events());
                assert_eq!(plan.event_flight_at(), Some(last + EVENT_FLIGHT_SPACING));
            }
            FlightPlanOp::FireEventFlight => {
                let at = plan.event_flight_at().expect("waiting event flight");
                last = last.max(at);
                plan.sent(last, true);
            }
            FlightPlanOp::OffsetPassedSilent => {
                let at = plan.next_offset().expect("pending silent offset");
                assert!(plan.offset_passed(true));
                last = last.max(at);
                plan.sent(last, false);
            }
            FlightPlanOp::OffsetPassedHeard => {
                let _ = plan.next_offset().expect("pending silent offset");
                assert!(!plan.offset_passed(false));
            }
        }
        spec = step_flight_plan_spec(spec, op);
        assert_state(&plan, &spec, last);
    }

    assert_eq!(&spec, expected);
}

/// Exhaustively explores all reachable states of [`FlightPlan`] across path events, spaced event
/// flights, and silent/heard offset ticks, proving `sent <= MAX_FLIGHTS` (4), `on_events <=
/// EVENT_FLIGHTS` (2), full termination once `sent == MAX_FLIGHTS`, and path-event coalescing
/// within `EVENT_FLIGHT_SPACING` (D169).
#[test]
fn model_check_handshake_flight_plan_bounds() {
    let init = FlightPlanSpec {
        sent: 1,
        passed: 0,
        on_events: 0,
        waiting: false,
    };
    let mut visited: BTreeSet<FlightPlanSpec> = BTreeSet::new();
    let mut queue: VecDeque<(FlightPlanSpec, Vec<FlightPlanOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_flight_plan_trace(&trace, &state);

        let mut ops = Vec::new();
        if !state.waiting && state.on_events < EVENT_FLIGHTS && state.sent < MAX_HANDSHAKE_FLIGHTS {
            ops.push(FlightPlanOp::PathEvent);
        }
        if state.waiting && state.sent < MAX_HANDSHAKE_FLIGHTS {
            ops.push(FlightPlanOp::FireEventFlight);
        }
        if state.passed < SILENT_FLIGHTS_AT.len() && state.sent < MAX_HANDSHAKE_FLIGHTS {
            ops.push(FlightPlanOp::OffsetPassedSilent);
            ops.push(FlightPlanOp::OffsetPassedHeard);
        }

        for op in ops {
            let next = step_flight_plan_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_flight_plan_trace(&next_trace, &next);
            }
        }
    }

    assert!(
        visited.len() >= 20 && transitions >= 40,
        "unexpectedly small FlightPlan state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 12. client::link::State retry ladder, outage accounting, and log dedup
// ---------------------------------------------------------------------------

const RETRY_LADDER: [Duration; 6] = [
    FIRST_RETRY_DELAY,
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    LAST_RETRY_DELAY,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RetryInvalidation {
    Valid,
    PathChanged,
    Slept,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RetrySpec {
    /// Index into [`RETRY_LADDER`] (`0..=5`).
    ladder: u8,
    /// Whether `path_events` changed or the machine slept since this retry wait was armed.
    invalidation: RetryInvalidation,
    /// Whether awake time has advanced past [`LAST_RETRY_DELAY`] so the wait expired.
    expired: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LinkPhase {
    Idle,
    Failing {
        logged_reason: u8,
        retry: Option<RetrySpec>,
    },
}

impl LinkPhase {
    fn expected_retry_delay(self) -> Option<Duration> {
        match self {
            Self::Idle => None,
            Self::Failing { retry, .. } => retry.map(|r| RETRY_LADDER[usize::from(r.ladder)]),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum LinkOp {
    Fail { asker: LinkAsker, reason: u8 },
    Refuse(LinkAsker),
    CheckWaiting,
    PathEvent,
    SleepJump,
    TickPastRetry,
    Recover,
}

fn reason_label(reason: u8) -> &'static str {
    if reason == 0 { "alpha" } else { "beta" }
}

fn step_link_spec(phase: LinkPhase, op: LinkOp) -> LinkPhase {
    match op {
        LinkOp::Fail { asker, reason } => match phase {
            LinkPhase::Idle => LinkPhase::Failing {
                logged_reason: reason,
                retry: (asker == LinkAsker::Request).then_some(RetrySpec {
                    ladder: 0,
                    invalidation: RetryInvalidation::Valid,
                    expired: false,
                }),
            },
            LinkPhase::Failing { retry, .. } => {
                let next_retry = if asker == LinkAsker::Request {
                    let next_ladder = retry.map_or(0, |r| (r.ladder + 1).min(5));
                    Some(RetrySpec {
                        ladder: next_ladder,
                        invalidation: RetryInvalidation::Valid,
                        expired: false,
                    })
                } else {
                    retry
                };
                LinkPhase::Failing {
                    logged_reason: reason,
                    retry: next_retry,
                }
            }
        },
        LinkOp::Refuse(_) => phase,
        LinkOp::CheckWaiting => match phase {
            LinkPhase::Idle => LinkPhase::Idle,
            LinkPhase::Failing {
                logged_reason,
                retry,
            } => LinkPhase::Failing {
                logged_reason,
                retry: retry.filter(|r| r.invalidation == RetryInvalidation::Valid),
            },
        },
        LinkOp::PathEvent => match phase {
            LinkPhase::Idle => LinkPhase::Idle,
            LinkPhase::Failing {
                logged_reason,
                retry,
            } => LinkPhase::Failing {
                logged_reason,
                retry: retry.map(|mut r| {
                    if r.invalidation == RetryInvalidation::Valid {
                        r.invalidation = RetryInvalidation::PathChanged;
                    }
                    r
                }),
            },
        },
        LinkOp::SleepJump => match phase {
            LinkPhase::Idle => LinkPhase::Idle,
            LinkPhase::Failing {
                logged_reason,
                retry,
            } => LinkPhase::Failing {
                logged_reason,
                retry: retry.map(|mut r| {
                    if r.invalidation == RetryInvalidation::Valid {
                        r.invalidation = RetryInvalidation::Slept;
                    }
                    r
                }),
            },
        },
        LinkOp::TickPastRetry => match phase {
            LinkPhase::Idle => LinkPhase::Idle,
            LinkPhase::Failing {
                logged_reason,
                retry,
            } => LinkPhase::Failing {
                logged_reason,
                retry: retry.map(|mut r| {
                    r.expired = true;
                    r
                }),
            },
        },
        LinkOp::Recover => LinkPhase::Idle,
    }
}

async fn replay_link_trace(trace: &[LinkOp], expected: LinkPhase) {
    let mut state = LinkState::Idle;
    let mut spec = LinkPhase::Idle;
    let mut path_events = 0u64;
    let mut total_clock = Duration::ZERO;
    let mut attempts = 0u64;
    let mut refused = 0u64;

    for &op in trace {
        let next_spec = step_link_spec(spec, op);
        match op {
            LinkOp::Fail { asker, reason } => {
                let prev_retry = state.retry_delay();
                let prev_logged = state.logged().map(str::to_owned);
                let label = reason_label(reason);
                let reading = Reading::new(Instant::now(), Some(total_clock));
                let emitted = state
                    .record_failure(asker, path_events, reading, label.to_owned())
                    .map(str::to_owned);

                let should_log = prev_logged.as_deref() != Some(label);
                assert_eq!(emitted.as_deref(), should_log.then_some(label));
                assert_eq!(state.logged(), Some(label));

                attempts += 1;
                assert_eq!(state.outage_counts(), Some((attempts, refused)));
                if asker == LinkAsker::Start {
                    assert_eq!(
                        state.retry_delay(),
                        prev_retry,
                        "Asker::Start must never arm or alter Retry"
                    );
                } else {
                    assert_eq!(state.retry_delay(), next_spec.expected_retry_delay());
                }
            }
            LinkOp::Refuse(asker) => {
                assert!(state.refuse(asker).is_none());
                if asker == LinkAsker::Request && !matches!(spec, LinkPhase::Idle) {
                    refused += 1;
                }
                if matches!(spec, LinkPhase::Idle) {
                    assert_eq!(state.outage_counts(), None);
                } else {
                    assert_eq!(state.outage_counts(), Some((attempts, refused)));
                }
            }
            LinkOp::CheckWaiting => {
                let reading = Reading::new(Instant::now(), Some(total_clock));
                let waiting = state.retry_waiting(path_events, reading);
                let expected_waiting = matches!(
                    spec,
                    LinkPhase::Failing { retry: Some(r), .. }
                        if r.invalidation == RetryInvalidation::Valid && !r.expired
                );
                assert_eq!(waiting, expected_waiting);
                assert_eq!(state.retry_delay(), next_spec.expected_retry_delay());
            }
            LinkOp::PathEvent => {
                path_events += 1;
            }
            LinkOp::SleepJump => {
                total_clock += MEASURABLE_SLEEP;
            }
            LinkOp::TickPastRetry => {
                tokio::time::advance(LAST_RETRY_DELAY).await;
                total_clock += LAST_RETRY_DELAY;
            }
            LinkOp::Recover => {
                state = LinkState::Idle;
                attempts = 0;
                refused = 0;
                assert_eq!(state.outage_counts(), None);
                assert_eq!(state.logged(), None);
                assert_eq!(state.retry_delay(), None);
            }
        }
        spec = next_spec;
    }

    assert_eq!(spec, expected);
    assert_eq!(state.retry_delay(), expected.expected_retry_delay());
}

/// Exhaustively explores all reachable states of [`LinkState`] across `Idle`/`Failing`,
/// `Asker::{Start, Request}`, path-event increments, measurable-sleep jumps, retry expiry ticks,
/// and failure-reason changes, proving that `Asker::Start` never arms `Retry` or increments
/// `outage.refused`, path or sleep invalidation clears the active retry wait so backoff restarts
/// at [`FIRST_RETRY_DELAY`], and failure log deduplication fires iff entering `Failing` or when
/// the failure reason changes (D169).
#[test]
fn model_check_link_state_retry_and_outage_invariants() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("paused runtime");

    rt.block_on(async {
        let ops = [
            LinkOp::Fail {
                asker: LinkAsker::Start,
                reason: 0,
            },
            LinkOp::Fail {
                asker: LinkAsker::Start,
                reason: 1,
            },
            LinkOp::Fail {
                asker: LinkAsker::Request,
                reason: 0,
            },
            LinkOp::Fail {
                asker: LinkAsker::Request,
                reason: 1,
            },
            LinkOp::Refuse(LinkAsker::Start),
            LinkOp::Refuse(LinkAsker::Request),
            LinkOp::CheckWaiting,
            LinkOp::PathEvent,
            LinkOp::SleepJump,
            LinkOp::TickPastRetry,
            LinkOp::Recover,
        ];

        let mut visited: BTreeSet<LinkPhase> = BTreeSet::new();
        let mut queue: VecDeque<(LinkPhase, Vec<LinkOp>)> = VecDeque::new();
        visited.insert(LinkPhase::Idle);
        queue.push_back((LinkPhase::Idle, Vec::new()));

        let mut transitions = 0usize;
        while let Some((phase, trace)) = queue.pop_front() {
            for op in ops {
                let next = step_link_spec(phase, op);
                let mut next_trace = trace.clone();
                next_trace.push(op);
                replay_link_trace(&next_trace, next).await;
                transitions += 1;
                if visited.insert(next) {
                    queue.push_back((next, next_trace));
                }
            }
        }

        assert!(
            visited.len() >= 70 && transitions >= 750,
            "unexpectedly small LinkState graph: visited={}, transitions={transitions}",
            visited.len()
        );
    });
}

// ---------------------------------------------------------------------------
// 11. client::udp::Table LRU eviction, generation isolation, and timer bound
// ---------------------------------------------------------------------------

const UDP_TABLE_CAP: usize = 2;
const UDP_TARGETS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum UdpSlotKind {
    Open,
    Refused,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum UdpSlotSpec {
    Empty,
    Present {
        kind: UdpSlotKind,
        /// Recency rank among live entries (`0` = oldest, `1` = newer).
        rank: u8,
        /// Whether a stale prior generation id exists for this target.
        has_stale: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct UdpTableSpec([UdpSlotSpec; UDP_TARGETS]);

#[derive(Clone, Copy, Debug)]
enum UdpTableOp {
    Open(u8),
    Used(u8),
    EndCurrent(u8, UdpOutcome),
    EndStale(u8, UdpOutcome),
    ExpireShort,
    ExpireLong,
}

struct RefUdpEntry {
    id: u64,
    kind: UdpSlotKind,
    used: Instant,
    expiry: Instant,
}

fn udp_target(id: u8) -> Arc<Address> {
    Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
        port: 1000 + u16::from(id),
    })
}

fn udp_target_ref(id: u8) -> AddressRef<'static> {
    AddressRef {
        host: HostRef::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
        port: 1000 + u16::from(id),
    }
}

fn abstract_udp_table(
    entries: &BTreeMap<u8, RefUdpEntry>,
    stale_ids: &[Option<u64>; UDP_TARGETS],
) -> UdpTableSpec {
    let mut order: Vec<(u8, Instant)> = entries.iter().map(|(&t, e)| (t, e.used)).collect();
    order.sort_by_key(|&(_, used)| used);

    let mut slots = [UdpSlotSpec::Empty; UDP_TARGETS];
    for (rank, (t, _)) in order.into_iter().enumerate() {
        let entry = &entries[&t];
        slots[usize::from(t)] = UdpSlotSpec::Present {
            kind: entry.kind,
            rank: u8::try_from(rank).unwrap(),
            has_stale: entry.kind == UdpSlotKind::Open
                && stale_ids[usize::from(t)].is_some_and(|old| old != entry.id),
        };
    }
    UdpTableSpec(slots)
}

fn replay_udp_table_trace(
    targets: &[Arc<Address>; UDP_TARGETS],
    pool: &UdpTestPermits,
    trace: &[UdpTableOp],
) -> UdpTableSpec {
    let mut table = UdpTable::with_capacity(UDP_TABLE_CAP);
    let mut entries: BTreeMap<u8, RefUdpEntry> = BTreeMap::new();
    let mut stale_ids: [Option<u64>; UDP_TARGETS] = [None; UDP_TARGETS];
    let mut now = Instant::now();

    for &op in trace {
        match op {
            UdpTableOp::Open(t) => {
                now += Duration::from_secs(1);
                if let Some(prev) = entries.get(&t) {
                    stale_ids[usize::from(t)] = Some(prev.id);
                }
                if entries.len() >= UDP_TABLE_CAP
                    && let Some((&oldest_t, oldest_entry)) =
                        entries.iter().min_by_key(|(_, e)| e.used)
                {
                    stale_ids[usize::from(oldest_t)] = Some(oldest_entry.id);
                    entries.remove(&oldest_t);
                }
                let id = table.open_for_test(targets[usize::from(t)].clone(), now, pool);
                entries.insert(
                    t,
                    RefUdpEntry {
                        id,
                        kind: UdpSlotKind::Open,
                        used: now,
                        expiry: now + UDP_FLOW_TIMEOUT,
                    },
                );
            }
            UdpTableOp::Used(t) => {
                now += Duration::from_secs(1);
                table.used(&targets[usize::from(t)], now);
                if let Some(entry) = entries.get_mut(&t) {
                    entry.used = now;
                    if entry.kind == UdpSlotKind::Open {
                        entry.expiry = now + UDP_FLOW_TIMEOUT;
                    }
                }
            }
            UdpTableOp::EndCurrent(t, outcome) => {
                now += Duration::from_secs(1);
                if let Some(entry) = entries.get(&t) {
                    let id = entry.id;
                    table.ended(&targets[usize::from(t)], id, outcome, now);
                    match outcome {
                        UdpOutcome::Ended => {
                            entries.remove(&t);
                        }
                        UdpOutcome::Refused => {
                            let entry = entries.get_mut(&t).unwrap();
                            entry.kind = UdpSlotKind::Refused;
                            entry.used = now;
                            entry.expiry = now + UDP_FLOW_TIMEOUT;
                        }
                        UdpOutcome::Failed => {
                            let entry = entries.get_mut(&t).unwrap();
                            entry.kind = UdpSlotKind::Failed;
                            entry.used = now;
                            entry.expiry = now + UDP_RETRY_AFTER;
                        }
                    }
                }
            }
            UdpTableOp::EndStale(t, outcome) => {
                let old_id = stale_ids[usize::from(t)].expect("stale id present");
                let before_id = table.entry_id(udp_target_ref(t));
                let before_open = table.is_open(udp_target_ref(t));
                let before_refused = table.is_refused(udp_target_ref(t));
                let before_len = table.len();
                assert_ne!(before_id, Some(old_id));

                table.ended(&targets[usize::from(t)], old_id, outcome, now);

                assert_eq!(table.entry_id(udp_target_ref(t)), before_id);
                assert_eq!(table.is_open(udp_target_ref(t)), before_open);
                assert_eq!(table.is_refused(udp_target_ref(t)), before_refused);
                assert_eq!(table.len(), before_len);
            }
            UdpTableOp::ExpireShort => {
                now += UDP_RETRY_AFTER;
                table.expire(now);
                entries.retain(|_, entry| now < entry.expiry);
                let min_expiry = entries.values().map(|e| e.expiry).min();
                assert_eq!(table.timer_deadline(), min_expiry);
            }
            UdpTableOp::ExpireLong => {
                now += UDP_FLOW_TIMEOUT;
                table.expire(now);
                entries.retain(|_, entry| now < entry.expiry);
                assert!(entries.is_empty());
                assert_eq!(table.len(), 0);
                assert_eq!(table.timer_deadline(), None);
            }
        }

        // Core invariants checked after every single transition.
        assert!(table.len() <= UDP_TABLE_CAP);
        assert_eq!(table.len(), entries.len());
        for t in 0..u8::try_from(UDP_TARGETS).unwrap() {
            let tref = udp_target_ref(t);
            match entries.get(&t) {
                None => {
                    assert_eq!(table.entry_id(tref), None);
                    assert!(!table.is_open(tref));
                    assert!(!table.is_refused(tref));
                }
                Some(entry) => {
                    assert_eq!(table.entry_id(tref), Some(entry.id));
                    assert_eq!(table.is_open(tref), entry.kind == UdpSlotKind::Open);
                    assert_eq!(
                        table.is_refused(tref),
                        matches!(entry.kind, UdpSlotKind::Refused | UdpSlotKind::Failed)
                    );
                }
            }
        }

        let min_expiry = entries.values().map(|e| e.expiry).min();
        assert_eq!(table.next_expiry_for_test(), min_expiry);
        if let Some(earliest) = min_expiry {
            let deadline = table
                .timer_deadline()
                .expect("timer must be armed whenever table is non-empty");
            assert!(
                deadline <= earliest,
                "armed timer deadline {deadline:?} exceeded earliest live expiry {earliest:?}"
            );
        }
    }

    abstract_udp_table(&entries, &stale_ids)
}

/// Exhaustively explores [`UdpTable`] at capacity 2 across 3 distinct targets, `open`, `used`,
/// `ended(id)` (including stale prior generation ids after replacement or eviction),
/// `Refused`/`Failed` holds, and short/long `expire(now)` ticks, proving the LRU capacity bound
/// `len <= max_entries`, generation isolation (late `ended(old_id)` never clobbers a newer flow),
/// and the timer earliest-expiry invariant at every reachable state (D169).
#[test]
fn model_check_udp_table_generation_and_timer_invariants() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");
    let _guard = rt.enter();

    let targets = [udp_target(0), udp_target(1), udp_target(2)];
    let pool = UdpTestPermits::new(UDP_TABLE_CAP + 2);
    let init = replay_udp_table_trace(&targets, &pool, &[]);
    let mut visited: BTreeSet<UdpTableSpec> = BTreeSet::new();
    let mut queue: VecDeque<(UdpTableSpec, Vec<UdpTableOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let outcomes = [UdpOutcome::Ended, UdpOutcome::Failed, UdpOutcome::Refused];
    let mut transitions = 0usize;

    while let Some((spec, trace)) = queue.pop_front() {
        let mut ops = Vec::new();
        let mut any_present = false;
        for t in 0..u8::try_from(UDP_TARGETS).unwrap() {
            ops.push(UdpTableOp::Open(t));
            if let UdpSlotSpec::Present {
                kind, has_stale, ..
            } = spec.0[usize::from(t)]
            {
                any_present = true;
                if kind == UdpSlotKind::Open {
                    ops.push(UdpTableOp::Used(t));
                    for outcome in outcomes {
                        ops.push(UdpTableOp::EndCurrent(t, outcome));
                    }
                }
                if has_stale {
                    for outcome in outcomes {
                        ops.push(UdpTableOp::EndStale(t, outcome));
                    }
                }
            }
        }
        if any_present {
            ops.push(UdpTableOp::ExpireShort);
            ops.push(UdpTableOp::ExpireLong);
        }

        for op in ops {
            let mut next_trace = trace.clone();
            next_trace.push(op);
            let next = replay_udp_table_trace(&targets, &pool, &next_trace);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            }
        }
    }

    assert!(
        visited.len() >= 80 && transitions >= 600,
        "unexpectedly small UdpTable state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 14. client::tcp::Replay single-retry state machine & byte fidelity (D169, D170)
// ---------------------------------------------------------------------------

const REPLAY_TEST_CAP: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ReplayPhase {
    Recording,
    Retrying,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReplaySpec {
    phase: ReplayPhase,
    /// Bytes held in the active recording or retry buffer (`0..=REPLAY_TEST_CAP`).
    held_len: u8,
    /// Prefix length sent by the local client on attempt 1, capped at `REPLAY_TEST_CAP + 1`.
    sent_prefix: u8,
    /// Whether `H3_REQUEST_REJECTED` already consumed the single allowed retry (`D170`).
    retried: bool,
}

#[derive(Clone, Copy, Debug)]
enum ReplayOp {
    /// Local client sends a chunk of `0..=3` bytes before the server answers.
    KeepChunk(u8),
    /// Server commits the response (`200` / refusal) and releases any buffered replay bytes.
    MarkAnswered,
    /// Server resets with `H3_REQUEST_REJECTED` before answering; attempts `try_retry()`.
    RejectRetry,
    /// Retry upload hands off its staged initial bytes and drops the retry buffer.
    FinishRetry,
    /// Alternative single-step retry extraction via `take_for_retry()`.
    TakeForRetry,
}

fn step_replay_spec(mut s: ReplaySpec, op: ReplayOp) -> (ReplaySpec, bool) {
    let cap = u8::try_from(REPLAY_TEST_CAP).expect("small cap");
    match op {
        ReplayOp::KeepChunk(len) => {
            if s.phase == ReplayPhase::Recording {
                s.sent_prefix = s.sent_prefix.saturating_add(len).min(cap + 1);
                if s.held_len.saturating_add(len) > cap {
                    s.phase = ReplayPhase::Stopped;
                    s.held_len = 0;
                } else {
                    s.held_len += len;
                }
            }
            (s, false)
        }
        ReplayOp::MarkAnswered => {
            if s.phase == ReplayPhase::Recording {
                s.phase = ReplayPhase::Stopped;
                s.held_len = 0;
            }
            (s, false)
        }
        ReplayOp::RejectRetry => match s.phase {
            ReplayPhase::Recording => {
                assert!(!s.retried, "retry must happen at most once");
                s.phase = ReplayPhase::Retrying;
                s.retried = true;
                (s, true)
            }
            ReplayPhase::Retrying | ReplayPhase::Stopped => {
                s.phase = ReplayPhase::Stopped;
                s.held_len = 0;
                (s, false)
            }
        },
        ReplayOp::FinishRetry => {
            if s.phase == ReplayPhase::Retrying {
                s.phase = ReplayPhase::Stopped;
                s.held_len = 0;
            }
            (s, false)
        }
        ReplayOp::TakeForRetry => match s.phase {
            ReplayPhase::Recording => {
                assert!(!s.retried, "retry must happen at most once");
                s.phase = ReplayPhase::Stopped;
                s.held_len = 0;
                s.retried = true;
                (s, true)
            }
            ReplayPhase::Retrying | ReplayPhase::Stopped => {
                s.phase = ReplayPhase::Stopped;
                s.held_len = 0;
                (s, false)
            }
        },
    }
}

fn replay_tcp_replay_trace(early_len: u8, trace: &[ReplayOp], expected: &ReplaySpec) {
    let cap = u8::try_from(REPLAY_TEST_CAP).expect("small cap");
    let mut next_byte = b'a';
    let mut make_bytes = |n: u8| -> Vec<u8> {
        let mut out = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            out.push(next_byte);
            next_byte = if next_byte == b'z' {
                b'A'
            } else {
                next_byte + 1
            };
        }
        out
    };

    let early = make_bytes(early_len);
    let mut vec_replay = Replay::with_cap(&early, REPLAY_TEST_CAP);
    let mut fixed_replay =
        Replay::<FixedReplayBuf<REPLAY_TEST_CAP>>::with_storage_cap(&early, REPLAY_TEST_CAP);
    let mut client_prefix = early.clone();
    let mut retries_granted = 0u8;

    let mut spec = if early_len > cap {
        ReplaySpec {
            phase: ReplayPhase::Stopped,
            held_len: 0,
            sent_prefix: cap + 1,
            retried: false,
        }
    } else {
        ReplaySpec {
            phase: ReplayPhase::Recording,
            held_len: early_len,
            sent_prefix: early_len,
            retried: false,
        }
    };

    let assert_synced = |vec_r: &Replay<Vec<u8>>,
                         fixed_r: &Replay<FixedReplayBuf<REPLAY_TEST_CAP>>,
                         spec: &ReplaySpec,
                         prefix: &[u8]| {
        let held = usize::from(spec.held_len);
        assert_eq!(vec_r.held_len(), held);
        assert_eq!(fixed_r.held_len(), held);
        assert!(vec_r.held_len() <= REPLAY_TEST_CAP);
        assert_eq!(vec_r.initial_bytes(), fixed_r.initial_bytes());
        match spec.phase {
            ReplayPhase::Stopped => {
                assert_eq!(vec_r.held_len(), 0, "stopped state must release buffer");
                assert!(vec_r.initial_bytes().is_empty());
            }
            ReplayPhase::Recording | ReplayPhase::Retrying => {
                assert_eq!(
                    vec_r.initial_bytes(),
                    &prefix[..held],
                    "replay buffer must match exact client byte prefix"
                );
            }
        }
    };

    assert_synced(&vec_replay, &fixed_replay, &spec, &client_prefix);

    for &op in trace {
        let prev = spec;
        let (next_spec, expect_retry) = step_replay_spec(spec, op);
        match op {
            ReplayOp::KeepChunk(len) => {
                let chunk = make_bytes(len);
                if prev.phase == ReplayPhase::Recording {
                    client_prefix.extend_from_slice(&chunk);
                }
                vec_replay.keep_unanswered(&chunk);
                fixed_replay.keep_unanswered(&chunk);
            }
            ReplayOp::MarkAnswered => {
                vec_replay.mark_answered();
                fixed_replay.mark_answered();
            }
            ReplayOp::RejectRetry => {
                let got_vec = vec_replay.try_retry();
                let got_fixed = fixed_replay.try_retry();
                assert_eq!(got_vec, expect_retry);
                assert_eq!(got_fixed, expect_retry);
                if got_vec {
                    retries_granted += 1;
                    assert!(retries_granted <= 1, "at most one retry per tunnel");
                }
            }
            ReplayOp::FinishRetry => {
                vec_replay.finish_retry_for_test();
                fixed_replay.finish_retry_for_test();
            }
            ReplayOp::TakeForRetry => {
                let expected_taken =
                    expect_retry.then(|| client_prefix[..usize::from(prev.held_len)].to_vec());
                let got_vec = vec_replay.take_for_retry();
                let got_fixed = fixed_replay.take_for_retry().map(|buf| buf.to_vec());
                assert_eq!(got_vec, expected_taken);
                assert_eq!(got_fixed, expected_taken);
                if got_vec.is_some() {
                    retries_granted += 1;
                    assert!(retries_granted <= 1, "at most one retry per tunnel");
                }
            }
        }
        spec = next_spec;
        assert_synced(&vec_replay, &fixed_replay, &spec, &client_prefix);
    }

    assert_eq!(&spec, expected);
}

/// Exhaustively explores [`Replay`] (both `Replay<Vec<u8>>` and stack-backed
/// `Replay<FixedReplayBuf<4>>`) across initial `early` lengths `0..=5`, chunk reads, cap-exceeding
/// transitions, server `200` commitment (`mark_answered`), single `H3_REQUEST_REJECTED` retry
/// (`try_retry` / `finish_retry` and `take_for_retry`), and non-retryable rejection paths, proving
/// exact byte-for-byte prefix fidelity, at-most-once retry, and immediate buffer release on
/// commitment or cap overshoot (D169, D170).
#[test]
fn model_check_tcp_replay_state_machine_and_byte_fidelity() {
    let cap = u8::try_from(REPLAY_TEST_CAP).expect("small cap");
    let mut visited: BTreeSet<ReplaySpec> = BTreeSet::new();
    let mut queue: VecDeque<(u8, ReplaySpec, Vec<ReplayOp>)> = VecDeque::new();

    let mut saw_cap_overshoot_init = false;
    let mut saw_cap_overshoot_chunk = false;
    let mut saw_answer_release = false;
    let mut saw_retry_success = false;
    let mut saw_exact_cap_retry = false;
    let mut saw_second_rejection_refused = false;
    let mut saw_take_for_retry = false;

    for early_len in 0..=(cap + 1) {
        let init = if early_len > cap {
            saw_cap_overshoot_init = true;
            ReplaySpec {
                phase: ReplayPhase::Stopped,
                held_len: 0,
                sent_prefix: cap + 1,
                retried: false,
            }
        } else {
            ReplaySpec {
                phase: ReplayPhase::Recording,
                held_len: early_len,
                sent_prefix: early_len,
                retried: false,
            }
        };
        if visited.insert(init) {
            queue.push_back((early_len, init, Vec::new()));
        }
        replay_tcp_replay_trace(early_len, &[], &init);
    }

    let ops = [
        ReplayOp::KeepChunk(0),
        ReplayOp::KeepChunk(1),
        ReplayOp::KeepChunk(2),
        ReplayOp::KeepChunk(3),
        ReplayOp::MarkAnswered,
        ReplayOp::RejectRetry,
        ReplayOp::FinishRetry,
        ReplayOp::TakeForRetry,
    ];

    let mut transitions = 0usize;
    while let Some((early_len, state, trace)) = queue.pop_front() {
        for op in ops {
            let (next, granted) = step_replay_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;

            if matches!(op, ReplayOp::KeepChunk(n) if n > 0)
                && state.phase == ReplayPhase::Recording
                && next.phase == ReplayPhase::Stopped
            {
                saw_cap_overshoot_chunk = true;
            }
            if matches!(op, ReplayOp::MarkAnswered)
                && state.phase == ReplayPhase::Recording
                && state.held_len > 0
                && next.phase == ReplayPhase::Stopped
            {
                saw_answer_release = true;
            }
            if matches!(op, ReplayOp::RejectRetry) && granted {
                saw_retry_success = true;
                if next.held_len == cap {
                    saw_exact_cap_retry = true;
                }
            }
            if matches!(op, ReplayOp::RejectRetry) && !granted && state.retried {
                saw_second_rejection_refused = true;
            }
            if matches!(op, ReplayOp::TakeForRetry) && granted {
                saw_take_for_retry = true;
            }

            if visited.insert(next) {
                replay_tcp_replay_trace(early_len, &next_trace, &next);
                queue.push_back((early_len, next, next_trace));
            } else {
                replay_tcp_replay_trace(early_len, &next_trace, &next);
            }
        }
    }

    assert!(
        saw_cap_overshoot_init
            && saw_cap_overshoot_chunk
            && saw_answer_release
            && saw_retry_success
            && saw_exact_cap_retry
            && saw_second_rejection_refused
            && saw_take_for_retry,
        "Replay BFS missed a required state-machine witness"
    );
    assert!(
        visited.len() >= 15 && transitions >= 120,
        "unexpectedly small Replay state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 15. client::sleep Heard updates and closing_points two-clock state machine
// ---------------------------------------------------------------------------

/// Discrete clock quantum (`5 s`) so `< SLEEP_IN_A_SILENCE` (`1` tick), `>= SLEEP_IN_A_SILENCE`
/// (`2` ticks), `< CLIENT_IDLE_TIMEOUT` (`<= 5` ticks), and `>= CLIENT_IDLE_TIMEOUT` (`>= 6`
/// ticks) are all exact integer multiples.
const SLEEP_TICK_SECS: u64 = 5;
const SLEEP_MAX_AWAKE: u8 = 8;
const SLEEP_MAX_SLEPT: u8 = 6;
const SLEEP_OPENED: SleepPoint = SleepPoint { awake: 2, slept: 0 };

/// Discrete two-clock point with `awake <= wall` (`wall = awake + slept`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SleepPoint {
    awake: u8,
    slept: u8,
}

impl SleepPoint {
    fn wall(self) -> u8 {
        self.awake + self.slept
    }

    fn to_tick(self) -> TickReading {
        TickReading {
            awake: Duration::from_secs(u64::from(self.awake) * SLEEP_TICK_SECS),
            total: Some(Duration::from_secs(
                u64::from(self.wall()) * SLEEP_TICK_SECS,
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SleepSpec {
    now: SleepPoint,
    heard_count: u8,
    heard_at: SleepPoint,
}

#[derive(Clone, Copy, Debug)]
enum LastChoice {
    None,
    OlderAwake,
    SameAwake,
    Now,
}

#[derive(Clone, Copy, Debug)]
enum SleepOp {
    AdvanceAwake(u8),
    AdvanceSleep(u8),
    UpdateHeard { bump_count: bool, last: LastChoice },
}

fn oracle_silence(from: SleepPoint, to: SleepPoint) -> Option<(Duration, Duration)> {
    let awake_delta =
        Duration::from_secs(u64::from(to.awake.saturating_sub(from.awake)) * SLEEP_TICK_SECS);
    let wall_delta =
        Duration::from_secs(u64::from(to.wall().saturating_sub(from.wall())) * SLEEP_TICK_SECS);
    let passed = wall_delta.max(awake_delta);
    let slept = passed.saturating_sub(awake_delta);
    (passed >= CLIENT_IDLE_TIMEOUT && slept >= SLEEP_IN_A_SILENCE).then_some((passed, slept))
}

fn oracle_closing(
    heard_at: SleepPoint,
    opened: SleepPoint,
    gap: Option<(SleepPoint, SleepPoint)>,
    now: SleepPoint,
) -> Option<(Duration, Duration)> {
    oracle_silence(heard_at, now).or_else(|| {
        let (began, ended) = gap?;
        let from = if opened.awake > began.awake {
            opened
        } else {
            began
        };
        oracle_silence(from, ended)
    })
}

fn step_sleep_spec(mut s: SleepSpec, op: SleepOp) -> SleepSpec {
    match op {
        SleepOp::AdvanceAwake(delta) => {
            s.now.awake = (s.now.awake + delta).min(SLEEP_MAX_AWAKE);
        }
        SleepOp::AdvanceSleep(delta) => {
            s.now.slept = (s.now.slept + delta).min(SLEEP_MAX_SLEPT);
        }
        SleepOp::UpdateHeard { bump_count, last } => {
            if bump_count && s.heard_count < 2 {
                s.heard_count += 1;
                let candidate = match last {
                    LastChoice::None => None,
                    LastChoice::OlderAwake => Some(SleepPoint {
                        awake: s.heard_at.awake.saturating_sub(1),
                        slept: s.heard_at.slept,
                    }),
                    LastChoice::SameAwake => Some(SleepPoint {
                        awake: s.heard_at.awake,
                        slept: s.now.slept,
                    }),
                    LastChoice::Now => Some(s.now),
                };
                if let Some(c) = candidate
                    && c.awake > s.heard_at.awake
                {
                    s.heard_at = c;
                }
            }
        }
    }
    s
}

/// Endpoint gaps covering before `SLEEP_OPENED`, ending at `SLEEP_OPENED`, spanning `SLEEP_OPENED`
/// (with sub-threshold and closing combinations), and starting after `SLEEP_OPENED`.
const SLEEP_GAPS: [Option<(SleepPoint, SleepPoint)>; 9] = [
    None,
    Some((
        SleepPoint { awake: 0, slept: 0 },
        SleepPoint { awake: 1, slept: 6 },
    )),
    Some((
        SleepPoint { awake: 0, slept: 0 },
        SleepPoint { awake: 2, slept: 0 },
    )),
    Some((
        SleepPoint { awake: 1, slept: 0 },
        SleepPoint { awake: 5, slept: 1 },
    )),
    Some((
        SleepPoint { awake: 1, slept: 0 },
        SleepPoint { awake: 3, slept: 3 },
    )),
    Some((
        SleepPoint { awake: 1, slept: 0 },
        SleepPoint { awake: 8, slept: 1 },
    )),
    Some((
        SleepPoint { awake: 1, slept: 0 },
        SleepPoint { awake: 6, slept: 2 },
    )),
    Some((
        SleepPoint { awake: 3, slept: 0 },
        SleepPoint { awake: 7, slept: 2 },
    )),
    Some((
        SleepPoint { awake: 3, slept: 0 },
        SleepPoint { awake: 6, slept: 1 },
    )),
];

fn replay_sleep_trace(trace: &[SleepOp], expected: &SleepSpec) {
    let opened = SLEEP_OPENED.to_tick();
    let mut heard = SleepHeard {
        count: 0,
        at: opened,
    };
    let mut spec = SleepSpec {
        now: SLEEP_OPENED,
        heard_count: 0,
        heard_at: SLEEP_OPENED,
    };

    for &op in trace {
        let prev_heard = heard;
        let next_spec = step_sleep_spec(spec, op);
        if let SleepOp::UpdateHeard { bump_count, last } = op {
            let count = if bump_count && spec.heard_count < 2 {
                u64::from(spec.heard_count + 1)
            } else {
                u64::from(spec.heard_count)
            };
            let last_tick = match last {
                LastChoice::None => None,
                LastChoice::OlderAwake => Some(
                    SleepPoint {
                        awake: spec.heard_at.awake.saturating_sub(1),
                        slept: spec.heard_at.slept,
                    }
                    .to_tick(),
                ),
                LastChoice::SameAwake => Some(
                    SleepPoint {
                        awake: spec.heard_at.awake,
                        slept: spec.now.slept,
                    }
                    .to_tick(),
                ),
                LastChoice::Now => Some(spec.now.to_tick()),
            };
            heard.update(count, last_tick);

            // Invariant 1: `Heard::update` is a strict no-op when `count == heard.count`.
            if count == prev_heard.count {
                assert_eq!(heard.count, prev_heard.count);
                assert_eq!(heard.at, prev_heard.at);
            }
            // Invariant 2: `heard.at` is monotonically non-decreasing in `awake`.
            assert!(!prev_heard.at.awake_is_after(heard.at));
            assert!(heard.at.awake >= prev_heard.at.awake);
        }
        spec = next_spec;
        assert_eq!(heard.count, u64::from(spec.heard_count));
        assert_eq!(heard.at, spec.heard_at.to_tick());
    }

    assert_eq!(&spec, expected);

    // Invariant 3 & 4: `closing_points` matches the independent reference oracle across all gap
    // shapes, and any gap ending at or before `opened` never triggers closure on its own.
    let now_tick = spec.now.to_tick();
    let primary_closed = oracle_silence(spec.heard_at, spec.now).is_some();
    for gap in SLEEP_GAPS {
        let gap_ticks = gap.map(|(b, e)| (b.to_tick(), e.to_tick()));
        let actual = sleep_closing_points(&heard, opened, gap_ticks, now_tick)
            .map(|s| (s.passed(), s.slept()));
        let oracle = oracle_closing(spec.heard_at, SLEEP_OPENED, gap, spec.now);
        assert_eq!(
            actual, oracle,
            "closing_points mismatch for state={spec:?} gap={gap:?}"
        );
        if let Some((_, ended)) = gap
            && ended.awake <= SLEEP_OPENED.awake
            && ended.wall() <= SLEEP_OPENED.wall()
            && !primary_closed
        {
            assert!(
                actual.is_none(),
                "gap ending at or before opened must never trigger closure: gap={gap:?}"
            );
        }
    }
}

/// Exhaustively explores [`SleepHeard`] and [`sleep_closing_points`] over a bounded two-clock
/// `(awake, wall)` state space (`awake <= wall`) spanning `< SLEEP_IN_A_SILENCE`,
/// `>= SLEEP_IN_A_SILENCE`, `< CLIENT_IDLE_TIMEOUT`, and `>= CLIENT_IDLE_TIMEOUT`, `rx_count`
/// same/incremented updates with `None`/older/same-awake/newer timestamps, and endpoint gaps
/// ending before, at, spanning, or starting after `opened` (D169).
#[test]
fn model_check_sleep_rule_heard_and_closing_transitions() {
    assert_eq!(Duration::from_secs(2 * SLEEP_TICK_SECS), SLEEP_IN_A_SILENCE);
    assert_eq!(
        Duration::from_secs(6 * SLEEP_TICK_SECS),
        CLIENT_IDLE_TIMEOUT
    );

    let init = SleepSpec {
        now: SLEEP_OPENED,
        heard_count: 0,
        heard_at: SLEEP_OPENED,
    };
    let mut visited: BTreeSet<SleepSpec> = BTreeSet::new();
    let mut queue: VecDeque<(SleepSpec, Vec<SleepOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut saw_primary_close = false;
    let mut saw_gap_only_close = false;
    let mut saw_pre_opened_gap_ignored = false;
    let mut saw_short_sleep_no_close = false;

    let ops = [
        SleepOp::AdvanceAwake(2),
        SleepOp::AdvanceAwake(4),
        SleepOp::AdvanceSleep(1),
        SleepOp::AdvanceSleep(2),
        SleepOp::AdvanceSleep(4),
        SleepOp::UpdateHeard {
            bump_count: false,
            last: LastChoice::Now,
        },
        SleepOp::UpdateHeard {
            bump_count: true,
            last: LastChoice::None,
        },
        SleepOp::UpdateHeard {
            bump_count: true,
            last: LastChoice::OlderAwake,
        },
        SleepOp::UpdateHeard {
            bump_count: true,
            last: LastChoice::SameAwake,
        },
        SleepOp::UpdateHeard {
            bump_count: true,
            last: LastChoice::Now,
        },
    ];

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_sleep_trace(&trace, &state);

        let primary = oracle_silence(state.heard_at, state.now);
        if primary.is_some() {
            saw_primary_close = true;
        } else {
            if state.now.wall() - state.heard_at.wall() >= 6
                && state.now.slept - state.heard_at.slept == 1
            {
                saw_short_sleep_no_close = true;
            }
            if oracle_closing(state.heard_at, SLEEP_OPENED, SLEEP_GAPS[6], state.now).is_some() {
                saw_gap_only_close = true;
            }
            if oracle_closing(state.heard_at, SLEEP_OPENED, SLEEP_GAPS[1], state.now).is_none() {
                saw_pre_opened_gap_ignored = true;
            }
        }

        for op in ops {
            let next = step_sleep_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_sleep_trace(&next_trace, &next);
            }
        }
    }

    assert!(
        saw_primary_close
            && saw_gap_only_close
            && saw_pre_opened_gap_ignored
            && saw_short_sleep_no_close,
        "SleepRule BFS missed a required witness"
    );
    assert!(
        visited.len() >= 150 && transitions >= 1_500,
        "unexpectedly small SleepRule state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}
