use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::client::{
    EVENT_FLIGHT_SPACING, EVENT_FLIGHTS, FlightPlan, MAX_HANDSHAKE_FLIGHTS, SILENT_FLIGHTS_AT,
    STALL_AFTER, STALL_PROBE_AFTER, StallInner, StallStepOutcome, UdpPermit, UdpPermits,
};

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
