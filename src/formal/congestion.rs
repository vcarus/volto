use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use crate::congestion::{
    Arrivals, BaseLoss, CONFIRM_INTERVALS, CWND_GAIN_PERMILLE, Closed, DeliveryRate, EMPTY_PROBES,
    GAIN_FLOOR_PERMILLE, GAIN_MAX_WAIT, Gain, LowSamples, MIN_WINDOW_PACKETS, ProbeSchedule,
    RATE_SAMPLES, READINGS, SENDS_PER_SILENCE, SILENCE, Silence, Startup, step_recovery_window,
};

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

// ---------------------------------------------------------------------------
// 9. congestion::startup::Startup exit and restart liveness (D117, D169)
// ---------------------------------------------------------------------------

/// Discretized bandwidth levels hitting every boundary of `GROWTH_PERCENT = 125` (`120 -> 150` is
/// exact 125%, `100 -> 120` is 120% < 125%) and `FALLEN_PERCENT = 50` (`100, 120, 150` are `< 50%`
/// of `400`, while `200` is exact `50%`, not `< 50%`).
const STARTUP_RATES: [u64; 6] = [0, 100, 120, 150, 200, 400];
const STARTUP_LEAST: u64 = 100;
const STARTUP_EXIT_PPM: u64 = 100_000; // 10%

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StartupSpec {
    ended: bool,
    grown_to_idx: u8,
    flat: u8,
    peak_idx: u8,
    last_idx: u8,
    rises: u8,
    enough_bytes: bool,
}

#[derive(Clone, Copy, Debug)]
enum LossEvent {
    CleanSmall,
    CleanEnough,
    Mark,
    LossAbove,
    LossBelow,
}

#[derive(Clone, Copy, Debug)]
struct StartupOp {
    rate_idx: u8,
    app_limited: bool,
    event: LossEvent,
}

fn step_startup_spec(mut s: StartupSpec, op: StartupOp) -> StartupSpec {
    let estimate = STARTUP_RATES[usize::from(op.rate_idx)];
    let (marked, lost, acked) = match op.event {
        LossEvent::CleanSmall => (false, 0u64, 10u64),
        LossEvent::CleanEnough => (false, 0u64, STARTUP_LEAST),
        LossEvent::Mark => (true, 0u64, 10u64),
        // 20 / 100 = 200_000 ppm > 100_000 ppm.
        LossEvent::LossAbove => (false, 20u64, 80u64),
        // 5 / 100 = 50_000 ppm <= 100_000 ppm.
        LossEvent::LossBelow => (false, 5u64, 95u64),
    };
    let added = acked + lost;
    if added >= STARTUP_LEAST {
        s.enough_bytes = true;
    }
    let above = u128::from(lost) * 1_000_000 > u128::from(STARTUP_EXIT_PPM) * u128::from(added);
    s.peak_idx = s.peak_idx.max(op.rate_idx);

    if s.ended {
        if !op.app_limited {
            let last_rate = STARTUP_RATES[usize::from(s.last_idx)];
            let peak_rate = STARTUP_RATES[usize::from(s.peak_idx)];
            s.last_idx = op.rate_idx;
            let fallen = u128::from(last_rate) * 100 < u128::from(peak_rate) * 50;
            let rose = estimate > last_rate;
            s.rises = if fallen && rose { s.rises + 1 } else { 0 };
            if s.rises >= 3 {
                return StartupSpec {
                    ended: false,
                    grown_to_idx: op.rate_idx,
                    flat: 0,
                    peak_idx: s.peak_idx,
                    last_idx: op.rate_idx,
                    rises: 0,
                    enough_bytes: false,
                };
            }
        }
        return s;
    }

    if !op.app_limited {
        s.last_idx = op.rate_idx;
    }
    if op.app_limited && !marked && lost == 0 {
        return s;
    }
    let grown_rate = STARTUP_RATES[usize::from(s.grown_to_idx)];
    if u128::from(estimate) * 100 >= u128::from(grown_rate) * 125 {
        s.grown_to_idx = op.rate_idx;
        s.flat = 0;
    } else if (marked || above) && s.enough_bytes {
        s.ended = true;
    } else if !op.app_limited {
        s.flat += 1;
        s.ended = s.flat >= 3;
    }
    s
}

fn replay_startup_trace(trace: &[StartupOp], expected: &StartupSpec) {
    let mut startup = Startup::default();
    let mut flat_streak = 0u8;
    let mut rise_streak = 0u8;

    for &op in trace {
        let before = startup.state_for_tests();
        let estimate = STARTUP_RATES[usize::from(op.rate_idx)];
        let (marked, lost, acked) = match op.event {
            LossEvent::CleanSmall => (false, 0u64, 10u64),
            LossEvent::CleanEnough => (false, 0u64, STARTUP_LEAST),
            LossEvent::Mark => (true, 0u64, 10u64),
            LossEvent::LossAbove => (false, 20u64, 80u64),
            LossEvent::LossBelow => (false, 5u64, 95u64),
        };
        if acked > 0 {
            startup.on_ack(acked);
        }
        if marked {
            startup.on_loss(0);
        }
        if lost > 0 {
            startup.on_loss(lost);
        }
        let ret = startup.on_interval(estimate, op.app_limited, STARTUP_EXIT_PPM, STARTUP_LEAST);
        assert_eq!(ret, (acked, lost));
        assert!(startup.lost_ppm() <= 1_000_000);

        let after = startup.state_for_tests();
        let grew = u128::from(estimate) * 100 >= u128::from(before.1) * 125;
        let enough_after = (before.6.0 + acked) + (before.6.1 + lost) >= STARTUP_LEAST;
        let above =
            u128::from(lost) * 1_000_000 > u128::from(STARTUP_EXIT_PPM) * u128::from(acked + lost);

        if !before.0 {
            rise_streak = 0;
            if grew && (!op.app_limited || marked || lost > 0) {
                flat_streak = 0;
                assert!(!after.0, "growth must not end startup");
            } else if !grew && (marked || above) && enough_after {
                assert!(after.0, "congestion without growth above least must exit");
                flat_streak = 0;
            } else if !op.app_limited && !grew {
                flat_streak += 1;
                if flat_streak >= 3 {
                    assert!(after.0, "3 flat non-app-limited intervals must exit");
                }
            }
        } else {
            flat_streak = 0;
            if !op.app_limited {
                let peak_after = before.3.max(estimate);
                let fallen = u128::from(before.4) * 100 < u128::from(peak_after) * 50;
                let rose = estimate > before.4;
                rise_streak = if fallen && rose { rise_streak + 1 } else { 0 };
                if rise_streak >= 3 {
                    assert!(!after.0, "3 rises from < 50% of peak must restart startup");
                    assert_eq!(after.3, peak_after, "restart must preserve peak");
                    rise_streak = 0;
                } else {
                    assert!(after.0, "fewer than 3 qualifying rises must not restart");
                }
            }
        }
    }

    let final_state = startup.state_for_tests();
    assert_eq!(final_state.0, expected.ended);
    assert_eq!(
        final_state.1,
        STARTUP_RATES[usize::from(expected.grown_to_idx)]
    );
    assert_eq!(final_state.2, expected.flat);
    assert_eq!(final_state.3, STARTUP_RATES[usize::from(expected.peak_idx)]);
    assert_eq!(final_state.4, STARTUP_RATES[usize::from(expected.last_idx)]);
    assert_eq!(final_state.5, expected.rises);
    assert_eq!(
        final_state.6.0 + final_state.6.1 >= STARTUP_LEAST,
        expected.enough_bytes
    );
}

/// Exhaustively explores `congestion::Startup` over discretized bandwidth levels, `app_limited`,
/// ECN marks, and loss above/below threshold, proving startup exits within `SAMPLES_WITHOUT_GROWTH`
/// flat non-app-limited intervals, exits immediately on `(marked || loss_above) && enough_bytes`
/// without growth, and restarts iff `RISES_TO_RESTART` consecutive rises start from `< 50%` of
/// `peak` (D117, D169).
#[test]
fn model_check_startup_exit_and_restart_liveness() {
    let init = StartupSpec {
        ended: false,
        grown_to_idx: 0,
        flat: 0,
        peak_idx: 0,
        last_idx: 0,
        rises: 0,
        enough_bytes: false,
    };
    let mut visited: BTreeSet<StartupSpec> = BTreeSet::new();
    let mut queue: VecDeque<(StartupSpec, Vec<StartupOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut saw_ended = false;
    let mut saw_restart = false;
    let mut transitions = 0usize;

    while let Some((state, trace)) = queue.pop_front() {
        // Verify the real Startup state machine at every newly discovered reachable state.
        replay_startup_trace(&trace, &state);
        if state.ended {
            saw_ended = true;
        }

        // Only emit CleanSmall when `!enough_bytes` and `!ended`; otherwise CleanEnough / Mark /
        // LossAbove / LossBelow cover all distinct transitions cleanly.
        let events: &[LossEvent] = if !state.ended && !state.enough_bytes {
            &[
                LossEvent::CleanSmall,
                LossEvent::CleanEnough,
                LossEvent::Mark,
                LossEvent::LossAbove,
                LossEvent::LossBelow,
            ]
        } else if !state.ended {
            &[
                LossEvent::CleanEnough,
                LossEvent::Mark,
                LossEvent::LossAbove,
                LossEvent::LossBelow,
            ]
        } else {
            &[LossEvent::CleanEnough]
        };

        for rate_idx in 1..u8::try_from(STARTUP_RATES.len()).expect("small") {
            for app_limited in [false, true] {
                for &event in events {
                    let op = StartupOp {
                        rate_idx,
                        app_limited,
                        event,
                    };
                    let next = step_startup_spec(state, op);
                    transitions += 1;
                    if state.ended && !next.ended {
                        saw_restart = true;
                    }
                    if visited.insert(next) {
                        let mut next_trace = trace.clone();
                        next_trace.push(op);
                        queue.push_back((next, next_trace));
                    }
                }
            }
        }
    }

    assert!(saw_ended, "BFS must reach startup exit");
    assert!(saw_restart, "BFS must reach startup restart");
    assert!(
        visited.len() >= 200 && transitions >= 5_000,
        "unexpectedly small Startup graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 10. congestion::gain::Gain bounds, trial/backoff/hold, floor ratchet, guard (D117, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct GainKey {
    permille: u64,
    floor: u64,
    trial_dir: u8, // 0 = none, 1 = lower, 2 = higher
    backoff: u16,
    hold: u16,
    down_zero: bool,
    up_zero: bool,
    floor_zero: bool,
}

fn gain_key(g: &Gain) -> GainKey {
    let s = g.state_for_tests();
    let trial_dir = match s.trial {
        None => 0,
        Some((from, _)) if s.permille < from => 1,
        Some(_) => 2,
    };
    GainKey {
        permille: s.permille,
        floor: s.floor,
        trial_dir,
        backoff: s.backoff,
        hold: s.hold,
        down_zero: s.down_wait == 0,
        up_zero: s.up_wait == 0,
        floor_zero: s.floor_wait == 0,
    }
}

fn assert_gain_invariants(g: &Gain) {
    let s = g.state_for_tests();
    assert!(
        (GAIN_FLOOR_PERMILLE..=CWND_GAIN_PERMILLE).contains(&s.permille),
        "permille out of bounds: {}",
        s.permille
    );
    assert!(
        (GAIN_FLOOR_PERMILLE..=CWND_GAIN_PERMILLE).contains(&s.floor),
        "floor out of bounds: {}",
        s.floor
    );
    assert!(
        s.backoff <= GAIN_MAX_WAIT,
        "backoff exceeded MAX_WAIT: {}",
        s.backoff
    );
    assert!(
        s.hold <= GAIN_MAX_WAIT,
        "hold exceeded MAX_WAIT: {}",
        s.hold
    );
    assert!(
        s.down_wait <= GAIN_MAX_WAIT,
        "down_wait exceeded MAX_WAIT: {}",
        s.down_wait
    );
    assert!(
        s.up_wait <= GAIN_MAX_WAIT,
        "up_wait exceeded MAX_WAIT: {}",
        s.up_wait
    );
    assert!(
        s.floor_wait <= GAIN_MAX_WAIT,
        "floor_wait exceeded MAX_WAIT: {}",
        s.floor_wait
    );
}

#[derive(Clone, Copy, Debug)]
enum GainOp {
    /// Four 16% loss windows at nominal estimate to start a lower trial (1250 -> 1050) when ready.
    StartLower,
    /// Two skipped windows plus four 0%-loss windows to pass and keep a lower trial.
    KeepLowerTrial,
    /// Two skipped windows plus one high-loss window to fail and refuse a lower trial.
    RefuseLowerTrial,
    /// Advance `down_wait` to zero with clean non-limited windows.
    DrainDownWait,
    /// Advance `up_wait` to zero with clean non-limited windows to trigger a higher trial.
    TriggerHigherTrial,
    /// Keep a higher trial with a clean non-limited window.
    KeepHigherTrial,
    /// Refuse a higher trial with a high-loss window.
    RefuseHigherTrial,
    /// Drop estimate below 75% of reference to fire the rate guard and ratchet the floor.
    FireGuard,
    /// Advance `floor_wait` to zero so a raised floor steps down by 50 per mille.
    DecayFloor,
    /// Run 32 empty intervals to trigger the slow-window timeout reset to 1250.
    SlowWindowTimeout,
}

/// Exhaustively explores quantized `Gain` transitions (lower/higher trial completion, rank
/// improvement vs degradation, backoff/hold doubling up to `MAX_WAIT`, guard firing and floor
/// ratchet/decay, and slow-window timeout reset), proving `GAIN_FLOOR_PERMILLE <= permille <=
/// CWND_GAIN_PERMILLE`, `GAIN_FLOOR_PERMILLE <= floor <= CWND_GAIN_PERMILLE`, and
/// `backoff`/`hold <= MAX_WAIT` across every reachable state (D117, D169).
#[test]
fn model_check_gain_state_machine_bounds_and_guard() {
    const NOMINAL_EST: u64 = 10_000_000;
    const GUARD_EST: u64 = 7_000_000;

    let mut init = Gain::default();
    // Settle initial startup intervals via clean intervals.
    for _ in 0..8 {
        assert!(!init.step_interval_for_tests((1_000, 0), false, false, NOMINAL_EST, 1_000, 0));
    }
    assert_gain_invariants(&init);

    let mut visited: BTreeSet<GainKey> = BTreeSet::new();
    let mut queue: VecDeque<Gain> = VecDeque::new();
    visited.insert(gain_key(&init));
    queue.push_back(init);

    let mut saw_lower_kept = false;
    let mut saw_backoff_cap = false;
    let mut saw_hold_cap = false;
    let mut saw_guard_fired = false;
    let mut saw_floor_decayed = false;
    let mut saw_slow_reset = false;
    let mut transitions = 0usize;

    while let Some(state) = queue.pop_front() {
        let s = state.state_for_tests();
        if s.backoff == GAIN_MAX_WAIT {
            saw_backoff_cap = true;
        }
        if s.hold == GAIN_MAX_WAIT {
            saw_hold_cap = true;
        }

        let mut ops = Vec::new();
        match s.trial {
            None => {
                if s.down_wait > 0 {
                    ops.push(GainOp::DrainDownWait);
                } else if s.permille > s.floor {
                    ops.push(GainOp::StartLower);
                }
                if s.permille < CWND_GAIN_PERMILLE {
                    if s.up_wait > 0 {
                        ops.push(GainOp::TriggerHigherTrial);
                    }
                    ops.push(GainOp::FireGuard);
                    ops.push(GainOp::SlowWindowTimeout);
                }
                if s.floor > GAIN_FLOOR_PERMILLE && s.floor_wait > 0 {
                    ops.push(GainOp::DecayFloor);
                }
            }
            Some((from, _)) if s.permille < from => {
                ops.push(GainOp::KeepLowerTrial);
                ops.push(GainOp::RefuseLowerTrial);
                ops.push(GainOp::FireGuard);
                ops.push(GainOp::SlowWindowTimeout);
            }
            Some(_) => {
                ops.push(GainOp::KeepHigherTrial);
                ops.push(GainOp::RefuseHigherTrial);
                if s.permille < CWND_GAIN_PERMILLE {
                    ops.push(GainOp::FireGuard);
                }
                ops.push(GainOp::SlowWindowTimeout);
            }
        }

        for op in ops {
            let mut next = state;
            let before_floor = s.floor;
            let before_permille = s.permille;
            match op {
                GainOp::StartLower => {
                    for _ in 0..4 {
                        next.step_window_for_tests(160_000, NOMINAL_EST, false);
                        assert_gain_invariants(&next);
                    }
                }
                GainOp::KeepLowerTrial => {
                    for _ in 0..6 {
                        next.step_window_for_tests(0, NOMINAL_EST, false);
                        assert_gain_invariants(&next);
                    }
                    let ns = next.state_for_tests();
                    if ns.permille < CWND_GAIN_PERMILLE && ns.trial.is_none() {
                        saw_lower_kept = true;
                    }
                }
                GainOp::RefuseLowerTrial => {
                    for _ in 0..3 {
                        next.step_window_for_tests(200_000, NOMINAL_EST, false);
                        assert_gain_invariants(&next);
                    }
                }
                GainOp::DrainDownWait => {
                    for _ in 0..s.down_wait {
                        next.step_window_for_tests(0, NOMINAL_EST, true);
                        assert_gain_invariants(&next);
                    }
                }
                GainOp::TriggerHigherTrial => {
                    for _ in 0..s.up_wait {
                        next.step_window_for_tests(0, NOMINAL_EST, false);
                        assert_gain_invariants(&next);
                    }
                }
                GainOp::KeepHigherTrial => {
                    next.step_window_for_tests(0, NOMINAL_EST, false);
                    assert_gain_invariants(&next);
                }
                GainOp::RefuseHigherTrial => {
                    next.step_window_for_tests(300_000, NOMINAL_EST, false);
                    assert_gain_invariants(&next);
                }
                GainOp::FireGuard => {
                    if next.step_window_for_tests(0, GUARD_EST, false) {
                        saw_guard_fired = true;
                        assert_eq!(next.state_for_tests().permille, CWND_GAIN_PERMILLE);
                    }
                    assert_gain_invariants(&next);
                }
                GainOp::DecayFloor => {
                    for _ in 0..s.floor_wait {
                        next.step_window_for_tests(0, NOMINAL_EST, true);
                        assert_gain_invariants(&next);
                    }
                    if next.state_for_tests().floor < before_floor {
                        saw_floor_decayed = true;
                    }
                }
                GainOp::SlowWindowTimeout => {
                    // Drain any settle intervals first, then feed 32 tiny intervals below packets.
                    for _ in 0..40 {
                        next.step_interval_for_tests(
                            (1, 0),
                            false,
                            false,
                            NOMINAL_EST,
                            1_000_000,
                            0,
                        );
                        assert_gain_invariants(&next);
                    }
                    if before_permille < CWND_GAIN_PERMILLE
                        && next.state_for_tests().permille == CWND_GAIN_PERMILLE
                    {
                        saw_slow_reset = true;
                    }
                }
            }
            transitions += 1;
            if visited.insert(gain_key(&next)) {
                queue.push_back(next);
            }
        }
    }

    assert!(saw_lower_kept, "BFS must reach a kept lower gain");
    assert!(saw_backoff_cap, "BFS must reach backoff == MAX_WAIT");
    assert!(saw_hold_cap, "BFS must reach hold == MAX_WAIT");
    assert!(saw_guard_fired, "BFS must reach guard firing");
    assert!(saw_floor_decayed, "BFS must reach raised floor decaying");
    assert!(saw_slow_reset, "BFS must reach slow-window timeout reset");
    assert!(
        visited.len() >= 40 && transitions >= 150,
        "unexpectedly small Gain graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 11. congestion::base_loss::BaseLoss ring, carry, and clearing (D117, D150, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct BaseLossKey {
    len: usize,
    next: usize,
    readings: [u64; READINGS],
    empty: u8,
    carry: (u64, u64),
}

fn base_loss_key(b: &BaseLoss) -> BaseLossKey {
    let (len, next, readings, empty, carry, _) = b.state_for_tests();
    BaseLossKey {
        len,
        next,
        readings,
        empty,
        carry,
    }
}

fn assert_base_loss_invariants(b: &BaseLoss) {
    let (len, next, _, empty, _, open) = b.state_for_tests();
    assert!(!open, "probe must be closed after each step");
    assert!(
        b.ppm_for_tests() <= b.bound_ppm_for_tests(),
        "ppm {} exceeded bound {}",
        b.ppm_for_tests(),
        b.bound_ppm_for_tests()
    );
    assert!(len <= READINGS, "len {len} exceeded READINGS");
    assert!(next < READINGS, "next {next} out of range");
    assert!(
        empty < EMPTY_PROBES,
        "empty {empty} reached EMPTY_PROBES without clearing"
    );
}

#[derive(Clone, Copy, Debug)]
enum BaseLossOp {
    KeptLow,
    KeptAboveBound,
    Short,
    DroppedOutage,
    Unverified,
    Cleared,
    ClearUnprotected,
}

/// Exhaustively explores quantized `BaseLoss` probe lifecycles (`Kept`, `Short` carry
/// accumulation, `Dropped` on `>= OUTAGE_PPM`, `Unverified`, `Cleared`, `EMPTY_PROBES` streak
/// clearing, and `clear_unprotected` D150 handoff), asserting `ppm() <= bound_ppm()`,
/// `len <= READINGS`, `next < READINGS`, `empty < EMPTY_PROBES`, and full reset on `Cleared` /
/// `clear_unprotected` (D117, D150, D169).
#[test]
fn model_check_base_loss_ring_carry_and_clearing() {
    const LEAST: u64 = 100;

    let init = BaseLoss::default();
    assert_base_loss_invariants(&init);

    let mut visited: BTreeSet<BaseLossKey> = BTreeSet::new();
    let mut queue: VecDeque<BaseLoss> = VecDeque::new();
    visited.insert(base_loss_key(&init));
    queue.push_back(init);

    let mut saw_kept = false;
    let mut saw_short_carry = false;
    let mut saw_short_cleared = false;
    let mut saw_dropped = false;
    let mut saw_unverified = false;
    let mut saw_cleared = false;
    let mut saw_unprotected = false;
    let mut transitions = 0usize;

    let ops = [
        BaseLossOp::KeptLow,
        BaseLossOp::KeptAboveBound,
        BaseLossOp::Short,
        BaseLossOp::DroppedOutage,
        BaseLossOp::Unverified,
        BaseLossOp::Cleared,
        BaseLossOp::ClearUnprotected,
    ];

    while let Some(state) = queue.pop_front() {
        for op in ops {
            let mut next = state;
            match op {
                BaseLossOp::KeptLow => {
                    // before: 200 acked, probe: 80 acked + 20 lost (ratio 0.4 <= 0.75, 20% loss).
                    let closed = next.run_probe_for_tests(200, 0, 80, 20, LEAST);
                    assert!(matches!(closed, Closed::Kept { .. }));
                    saw_kept = true;
                }
                BaseLossOp::KeptAboveBound => {
                    // before: 200 acked, probe: 50 acked + 50 lost (50% loss > BOUND_PPM,
                    // < OUTAGE).
                    let closed = next.run_probe_for_tests(200, 0, 50, 50, LEAST);
                    assert!(matches!(closed, Closed::Kept { .. }));
                    assert!(next.ppm_for_tests() <= next.bound_ppm_for_tests());
                    saw_kept = true;
                }
                BaseLossOp::Short => {
                    // before: 200 acked, probe: 40 acked + 10 lost (50 bytes < LEAST = 100).
                    let closed = next.run_probe_for_tests(200, 0, 40, 10, LEAST);
                    match closed {
                        Closed::Short { cleared, .. } => {
                            saw_short_carry = true;
                            if cleared {
                                saw_short_cleared = true;
                                assert_eq!(next.state_for_tests().0, 0);
                                assert_eq!(next.state_for_tests().4, (0, 0));
                            }
                        }
                        Closed::Kept { .. } => {
                            // Second short probe completed the carry into a Kept reading.
                            assert_eq!(next.state_for_tests().4, (0, 0));
                        }
                        other => panic!("unexpected Short outcome: {other:?}"),
                    }
                }
                BaseLossOp::DroppedOutage => {
                    // before: 200 acked, probe: 10 acked + 90 lost (90% loss >= OUTAGE_PPM).
                    let closed = next.run_probe_for_tests(200, 0, 10, 90, LEAST);
                    assert!(matches!(closed, Closed::Dropped { .. }));
                    saw_dropped = true;
                }
                BaseLossOp::Unverified => {
                    // before: 100 acked, probe: 100 acked (ratio 1.0, sent_ratio 1.0 > 0.75).
                    let before_state = next.state_for_tests();
                    let closed = next.run_probe_for_tests(100, 0, 100, 0, LEAST);
                    assert!(matches!(closed, Closed::Unverified { .. }));
                    assert_eq!(next.state_for_tests(), before_state);
                    saw_unverified = true;
                }
                BaseLossOp::Cleared => {
                    // before: 100 acked + 100 lost (200 sent), probe: 100 acked + 0 lost
                    // (arrival ratio 1.0 > 0.75, sent ratio 0.5 <= 0.75 -> Cleared).
                    let closed = next.run_probe_for_tests(100, 100, 100, 0, LEAST);
                    assert!(matches!(closed, Closed::Cleared { .. }));
                    assert_eq!(
                        next.state_for_tests(),
                        (0, 0, next.state_for_tests().2, 0, (0, 0), false)
                    );
                    assert_eq!(next.ppm_for_tests(), 0);
                    saw_cleared = true;
                }
                BaseLossOp::ClearUnprotected => {
                    next.clear_unprotected_for_tests();
                    assert_eq!(next.state_for_tests().0, 0);
                    assert_eq!(next.state_for_tests().1, 0);
                    assert_eq!(next.state_for_tests().3, 0);
                    assert_eq!(next.state_for_tests().4, (0, 0));
                    assert!(!next.state_for_tests().5);
                    assert_eq!(next.ppm_for_tests(), 0);
                    saw_unprotected = true;
                }
            }
            assert_base_loss_invariants(&next);
            transitions += 1;
            if visited.insert(base_loss_key(&next)) {
                queue.push_back(next);
            }
        }
    }

    assert!(saw_kept, "BFS must reach Kept");
    assert!(saw_short_carry, "BFS must reach Short carry");
    assert!(
        saw_short_cleared,
        "BFS must reach EMPTY_PROBES clearing on Short"
    );
    assert!(saw_dropped, "BFS must reach Dropped outage");
    assert!(saw_unverified, "BFS must reach Unverified");
    assert!(saw_cleared, "BFS must reach Cleared");
    assert!(saw_unprotected, "BFS must reach clear_unprotected");
    assert!(
        visited.len() >= 100 && transitions >= 700,
        "unexpectedly small BaseLoss graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 12. congestion::probes::ProbeSchedule invariants and countdown (D117, D150, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum ProbeOp {
    AfterStartup {
        qualifying: bool,
    },
    CountConfirm {
        probing: bool,
    },
    OnReading {
        closed: Closed,
        was_zero: bool,
        base_ppm: u64,
        has_reading: bool,
    },
    ProbeStart,
    UnprotectedHandoff,
}

/// Exhaustively explores 100% of reachable [`ProbeSchedule`] states across
/// `after_startup_interval`, `count_confirm` (active probe vs non-probe), `on_reading` across all
/// 6 [`Closed`] variants (`has_reading` false/true), probe launch consumption, and D150
/// unprotected handoff, verifying `confirm` range bounds, strict `CONFIRM_INTERVALS` countdown
/// termination, `repeat` clearing on `Unverified`/`Cleared`/`has_reading`, and unprotected handoff
/// arming (D117, D150, D169).
#[test]
fn model_check_congestion_probe_schedule() {
    const LEAST: u64 = 120_000;
    const EARLY: u64 = 50_000;

    let ops = [
        ProbeOp::AfterStartup { qualifying: true },
        ProbeOp::AfterStartup { qualifying: false },
        ProbeOp::CountConfirm { probing: true },
        ProbeOp::CountConfirm { probing: false },
        ProbeOp::OnReading {
            closed: Closed::No,
            was_zero: false,
            base_ppm: 0,
            has_reading: false,
        },
        ProbeOp::OnReading {
            closed: Closed::No,
            was_zero: false,
            base_ppm: 0,
            has_reading: true,
        },
        ProbeOp::OnReading {
            closed: Closed::Kept {
                ratio_ppm: 500_000,
                share_ppm: 100_000,
            },
            was_zero: true,
            base_ppm: EARLY,
            has_reading: true,
        },
        ProbeOp::OnReading {
            closed: Closed::Kept {
                ratio_ppm: 500_000,
                share_ppm: 40_000,
            },
            was_zero: true,
            base_ppm: EARLY - 1,
            has_reading: true,
        },
        ProbeOp::OnReading {
            closed: Closed::Kept {
                ratio_ppm: 500_000,
                share_ppm: 100_000,
            },
            was_zero: false,
            base_ppm: 100_000,
            has_reading: true,
        },
        ProbeOp::OnReading {
            closed: Closed::Short {
                own: LEAST / 4,
                lost_ppm: EARLY,
                ratio_ppm: 500_000,
                cleared: false,
            },
            was_zero: true,
            base_ppm: 0,
            has_reading: false,
        },
        ProbeOp::OnReading {
            closed: Closed::Short {
                own: LEAST / 4 - 1,
                lost_ppm: EARLY,
                ratio_ppm: 500_000,
                cleared: false,
            },
            was_zero: true,
            base_ppm: 0,
            has_reading: false,
        },
        ProbeOp::OnReading {
            closed: Closed::Short {
                own: LEAST / 4,
                lost_ppm: EARLY - 1,
                ratio_ppm: 500_000,
                cleared: false,
            },
            was_zero: true,
            base_ppm: 0,
            has_reading: false,
        },
        ProbeOp::OnReading {
            closed: Closed::Short {
                own: LEAST / 4,
                lost_ppm: EARLY,
                ratio_ppm: 500_000,
                cleared: false,
            },
            was_zero: false,
            base_ppm: EARLY,
            has_reading: true,
        },
        ProbeOp::OnReading {
            closed: Closed::Unverified {
                ratio_ppm: Some(900_000),
                sent_ppm: Some(900_000),
            },
            was_zero: true,
            base_ppm: 0,
            has_reading: false,
        },
        ProbeOp::OnReading {
            closed: Closed::Unverified {
                ratio_ppm: Some(900_000),
                sent_ppm: Some(900_000),
            },
            was_zero: false,
            base_ppm: EARLY,
            has_reading: true,
        },
        ProbeOp::OnReading {
            closed: Closed::Cleared {
                ratio_ppm: 900_000,
                sent_ppm: 500_000,
            },
            was_zero: false,
            base_ppm: 0,
            has_reading: false,
        },
        ProbeOp::OnReading {
            closed: Closed::Cleared {
                ratio_ppm: 900_000,
                sent_ppm: 500_000,
            },
            was_zero: false,
            base_ppm: 0,
            has_reading: true,
        },
        ProbeOp::OnReading {
            closed: Closed::Dropped { cleared: false },
            was_zero: true,
            base_ppm: 0,
            has_reading: false,
        },
        ProbeOp::OnReading {
            closed: Closed::Dropped { cleared: false },
            was_zero: false,
            base_ppm: EARLY,
            has_reading: true,
        },
        ProbeOp::ProbeStart,
        ProbeOp::UnprotectedHandoff,
    ];

    let init = ProbeSchedule::default();
    let mut visited: BTreeSet<ProbeSchedule> = BTreeSet::new();
    let mut queue: VecDeque<ProbeSchedule> = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    let mut transitions = 0usize;

    while let Some(state) = queue.pop_front() {
        assert!(
            state
                .confirm()
                .is_none_or(|left| (1..=CONFIRM_INTERVALS).contains(&left)),
            "confirm out of range: {:?}",
            state.confirm()
        );

        // Verify strict countdown termination from any newly armed confirming probe.
        if state.confirm() == Some(CONFIRM_INTERVALS) {
            let mut countdown = state;
            countdown.on_probe_start();
            for step in 1..CONFIRM_INTERVALS {
                countdown.count_confirm(false);
                assert_eq!(countdown.confirm(), Some(CONFIRM_INTERVALS - step));
                assert!(!countdown.probe_due());
            }
            countdown.count_confirm(false);
            assert_eq!(countdown.confirm(), None);
            assert!(countdown.probe_due());
        }

        for op in ops {
            let mut next = state;
            match op {
                ProbeOp::AfterStartup { qualifying } => {
                    if qualifying {
                        next.after_startup_interval(true, false, false, EARLY, EARLY);
                        assert!(next.probe_due() && next.repeat());
                    } else {
                        next.after_startup_interval(true, false, false, EARLY - 1, EARLY);
                        assert_eq!(next, state);
                    }
                }
                ProbeOp::CountConfirm { probing } => {
                    next.count_confirm(probing);
                    if probing {
                        assert_eq!(
                            next.confirm(),
                            state.confirm(),
                            "count_confirm must not mutate confirm while probing"
                        );
                        assert_eq!(next, state);
                    }
                }
                ProbeOp::OnReading {
                    closed,
                    was_zero,
                    base_ppm,
                    has_reading,
                } => {
                    next.on_reading(closed, was_zero, base_ppm, has_reading, LEAST, EARLY);
                    if matches!(closed, Closed::Unverified { .. } | Closed::Cleared { .. })
                        || has_reading
                    {
                        assert!(
                            !next.repeat(),
                            "Unverified, Cleared, and has_reading must always clear repeat"
                        );
                    }
                }
                ProbeOp::ProbeStart => {
                    next.on_probe_start();
                    assert!(!next.probe_due());
                }
                ProbeOp::UnprotectedHandoff => {
                    next.on_unprotected_handoff();
                    assert_eq!(next.confirm(), None);
                    assert!(next.probe_due() && next.repeat());
                }
            }
            assert!(
                next.confirm()
                    .is_none_or(|left| (1..=CONFIRM_INTERVALS).contains(&left)),
                "confirm out of range after {op:?}: {:?}",
                next.confirm()
            );
            transitions += 1;
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }

    // All 2 (probe_due) x 2 (repeat) x 11 (None | Some(1..=10)) = 44 states are reachable.
    assert_eq!(visited.len(), 2 * 2 * (CONFIRM_INTERVALS + 1));
    assert_eq!(transitions, visited.len() * ops.len());
}

// ---------------------------------------------------------------------------
// 13. congestion::min_rtt LowSamples confirmation & Arrivals silence BFS (D108, D169)
// ---------------------------------------------------------------------------

/// Canonical state key for `LowSamples<u32>` normalized by `(age, rtt_ns)` relative to `now`, so
/// the reachable state graph is finite while preserving exact expiry, same-timestamp collapse,
/// 3-distinct-timestamp confirmation, and 4th-timestamp replacement semantics.
type LowSamplesKey = [Option<(u32, u32)>; 3];

fn low_samples_key(low: &LowSamples<u32>, now: u32) -> LowSamplesKey {
    let mut entries = [None; 3];
    for (slot, entry) in entries.iter_mut().zip(low.slots()) {
        *slot = entry.map(|(at, rtt)| {
            let age = now
                .checked_sub(at)
                .expect("stored stamp must not exceed now");
            let rtt_ns = u32::try_from(rtt.as_nanos()).expect("small test rtt fits u32");
            (age, rtt_ns)
        });
    }
    entries.sort_unstable();
    entries
}

/// Canonical state key for `Arrivals<u32>` independent of absolute timestamp `now`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ArrivalsKey {
    has_latest: bool,
    lowest_ns: Option<u32>,
    interval_ns: Option<u32>,
    silence_ns: Option<u32>,
}

fn arrivals_key(a: &Arrivals<u32>) -> ArrivalsKey {
    ArrivalsKey {
        has_latest: a.latest().is_some(),
        lowest_ns: a
            .lowest()
            .map(|d| u32::try_from(d.as_nanos()).expect("small rtt")),
        interval_ns: a
            .interval()
            .map(|d| u32::try_from(d.as_nanos()).expect("small interval")),
        silence_ns: a
            .silence_limit()
            .map(|d| u32::try_from(d.as_nanos()).expect("small silence")),
    }
}

/// Exhaustively explores [`LowSamples`] and [`Arrivals`] over discrete nanosecond `u32` stamps and
/// small RTT domains, proving same-timestamp collapse, 3-distinct-timestamp confirmation equal to
/// the maximum of the 3 lowest unexpired samples, 4th-timestamp replacement vs ignore, lifetime
/// expiry eviction and fallback, and [`Arrivals::silent`] exact threshold and smoothed `interval`
/// bounds with non-vacuous witnesses (D108, D169).
#[test]
fn model_check_min_rtt_low_samples_and_arrivals_silence() {
    // Part 1: LowSamples<u32> with LIFETIME = 3 ns so up to 4 distinct timestamps can be unexpired
    // simultaneously, covering same-timestamp collapse, 3-stamp confirmation, 4th-stamp
    // replacement, and expiry eviction.
    const LIFETIME_NS: u32 = 3;
    const LIFETIME: Duration = Duration::from_nanos(3);
    const DTS: [u32; 4] = [0, 1, 2, 4];
    const RTTS: [u32; 4] = [10, 20, 30, 40];

    let init_low = LowSamples::<u32>::default();
    let mut low_visited: BTreeSet<LowSamplesKey> = BTreeSet::new();
    let mut low_queue: VecDeque<(LowSamples<u32>, u32)> = VecDeque::new();
    low_visited.insert(low_samples_key(&init_low, 0));
    low_queue.push_back((init_low, 0));

    let mut saw_same_ts_collapse = false;
    let mut saw_same_ts_ignored = false;
    let mut saw_three_confirmed = false;
    let mut saw_fourth_replaced = false;
    let mut saw_fourth_ignored = false;
    let mut saw_expiry_fallback = false;
    let mut low_transitions = 0usize;

    while let Some((state, now)) = low_queue.pop_front() {
        let before_slots = state.slots();
        let before_confirmed = state.confirmed();
        for dt in DTS {
            let next_now = now + dt;
            for rtt_ns in RTTS {
                let rtt = Duration::from_nanos(u64::from(rtt_ns));
                let mut next = state;
                next.add(next_now, rtt, Some(LIFETIME));

                let after_slots = next.slots();
                let mut kept: Vec<(u32, Duration)> = after_slots.into_iter().flatten().collect();

                // Every kept slot must be unexpired and carry a unique timestamp.
                for &(at, _) in &kept {
                    assert!(
                        next_now >= at && next_now - at <= LIFETIME_NS,
                        "expired or future stamp remained in LowSamples: at={at}, now={next_now}"
                    );
                }
                kept.sort_unstable_by_key(|&(at, _)| at);
                for pair in kept.windows(2) {
                    assert_ne!(
                        pair[0].0, pair[1].0,
                        "duplicate timestamp in LowSamples: {kept:?}"
                    );
                }

                // Exact confirmation rule: Some(max_rtt) iff all 3 slots are occupied.
                let after_confirmed = next.confirmed();
                if kept.len() == 3 {
                    let expected_max = kept.iter().map(|&(_, d)| d).max().unwrap();
                    assert_eq!(after_confirmed, Some(expected_max));
                    saw_three_confirmed = true;
                } else {
                    assert_eq!(after_confirmed, None);
                }

                // Compute unexpired pre-add slots to check exact branch semantics.
                let surviving: Vec<(u32, Duration)> = before_slots
                    .into_iter()
                    .flatten()
                    .filter(|&(at, _)| next_now - at <= LIFETIME_NS)
                    .collect();

                if let Some(&(_, old_rtt)) = surviving.iter().find(|&&(at, _)| at == next_now) {
                    // Same-timestamp collapse: slot count unchanged, RTT becomes min(old, rtt).
                    assert_eq!(kept.len(), surviving.len());
                    let new_rtt = kept
                        .iter()
                        .find(|&&(at, _)| at == next_now)
                        .expect("collapsed stamp must stay")
                        .1;
                    assert_eq!(new_rtt, old_rtt.min(rtt));
                    if rtt < old_rtt {
                        saw_same_ts_collapse = true;
                    } else if rtt > old_rtt {
                        saw_same_ts_ignored = true;
                    }
                } else if surviving.len() < 3 {
                    // Free slot filled (either initially or after expiry eviction).
                    assert_eq!(kept.len(), surviving.len() + 1);
                    if before_confirmed.is_some() && after_confirmed.is_none() {
                        saw_expiry_fallback = true;
                    }
                } else {
                    // All 3 slots occupied by distinct unexpired timestamps: 4th stamp replaces
                    // the highest slot iff `rtt < highest`.
                    let highest = surviving.iter().map(|&(_, d)| d).max().unwrap();
                    assert_eq!(kept.len(), 3);
                    if rtt < highest {
                        assert!(
                            kept.iter().any(|&(at, d)| at == next_now && d == rtt),
                            "4th stamp strictly below highest must enter LowSamples"
                        );
                        saw_fourth_replaced = true;
                    } else {
                        assert_eq!(after_slots, before_slots);
                        saw_fourth_ignored = true;
                    }
                }

                low_transitions += 1;
                // Re-anchor timestamps to `0..=LIFETIME_NS` so `now` never overflows while keeping
                // identical relative ages.
                let key = low_samples_key(&next, next_now);
                if low_visited.insert(key) {
                    low_queue.push_back((next, next_now));
                }
            }
        }
    }

    assert!(
        saw_same_ts_collapse
            && saw_same_ts_ignored
            && saw_three_confirmed
            && saw_fourth_replaced
            && saw_fourth_ignored
            && saw_expiry_fallback,
        "LowSamples BFS missed a required witness"
    );
    assert!(
        low_visited.len() >= 100 && low_transitions >= 1_500,
        "unexpectedly small LowSamples state graph: visited={}, transitions={low_transitions}",
        low_visited.len()
    );

    // Part 2: Arrivals<u32> silence detection and EWMA interval bounds.
    const GAPS: [u32; 4] = [0, 8, 16, 64];
    const SRTTS: [u32; 2] = [16, 32];
    const ARRIVAL_RTTS: [u32; 3] = [8, 24, 64];

    let init_arr = Arrivals::<u32>::default();
    let mut arr_visited: BTreeSet<ArrivalsKey> = BTreeSet::new();
    let mut arr_queue: VecDeque<Arrivals<u32>> = VecDeque::new();
    arr_visited.insert(arrivals_key(&init_arr));
    arr_queue.push_back(init_arr);

    let mut saw_same_batch_update = false;
    let mut saw_silence_triggered = false;
    let mut saw_silence_cleared = false;
    let mut saw_ewma_up = false;
    let mut saw_ewma_down = false;
    let mut arr_transitions = 0usize;

    while let Some(state) = arr_queue.pop_front() {
        let base_now = state.latest().unwrap_or(0);
        let prev_lowest = state.lowest();
        let prev_interval = state.interval();
        let prev_silence = state.silence_limit();

        for gap_ns in GAPS {
            let next_now = base_now.wrapping_add(gap_ns);
            // Skip wraparound edge if `base_now + gap_ns` ever wrapped (not reachable here).
            if next_now < base_now {
                continue;
            }
            let gap = Duration::from_nanos(u64::from(gap_ns));
            for srtt_ns in SRTTS {
                let srtt = Duration::from_nanos(u64::from(srtt_ns));
                for rtt_ns in ARRIVAL_RTTS {
                    let rtt = Duration::from_nanos(u64::from(rtt_ns));
                    let mut next = state;
                    next.on_ack(next_now, srtt, rtt);

                    if state.latest().is_none() || gap_ns == 0 {
                        // Same batch (or very first ACK): interval and silence unchanged, lowest
                        // tracks the minimum sample of the batch.
                        let expected_lowest = prev_lowest.map_or(rtt, |l| l.min(rtt));
                        assert_eq!(next.lowest(), Some(expected_lowest));
                        assert_eq!(next.interval(), prev_interval);
                        assert_eq!(next.silence_limit(), prev_silence);
                        if prev_lowest.is_some_and(|l| rtt < l) {
                            saw_same_batch_update = true;
                        }
                    } else {
                        // Distinct batch: check exact silence threshold and EWMA interval.
                        let round_trip = srtt.max(prev_lowest.unwrap_or_default());
                        let expected_silence = prev_interval
                            .map(|i| round_trip.saturating_add(i))
                            .filter(|&limit| gap > limit);
                        assert_eq!(next.silence_limit(), expected_silence);

                        let expected_interval = prev_interval
                            .map_or(gap, |i| i.saturating_mul(7).saturating_add(gap) / 8);
                        assert_eq!(next.interval(), Some(expected_interval));
                        assert_eq!(next.lowest(), Some(rtt));

                        // Smoothed interval stays bounded within the gap domain `[8, 64]` ns.
                        assert!(
                            expected_interval >= Duration::from_nanos(8)
                                && expected_interval <= Duration::from_nanos(64),
                            "smoothed interval escaped gap domain: {expected_interval:?}"
                        );
                        if let Some(prev_i) = prev_interval {
                            if expected_interval > prev_i {
                                saw_ewma_up = true;
                            } else if expected_interval < prev_i {
                                saw_ewma_down = true;
                            }
                        }

                        if let Some(limit) = expected_silence {
                            saw_silence_triggered = true;
                            assert!(
                                !next.silent(limit),
                                "sample equal to silence limit must not be silent"
                            );
                            assert!(
                                next.silent(limit + Duration::from_nanos(1)),
                                "sample strictly above silence limit must be silent"
                            );
                            if limit > Duration::ZERO {
                                assert!(!next.silent(limit - Duration::from_nanos(1)));
                            }
                        } else {
                            assert!(!next.silent(Duration::from_secs(1)));
                            if prev_silence.is_some() {
                                saw_silence_cleared = true;
                            }
                        }
                    }

                    arr_transitions += 1;
                    let key = arrivals_key(&next);
                    if arr_visited.insert(key) {
                        arr_queue.push_back(next);
                    }
                }
            }
        }
    }

    assert!(
        saw_same_batch_update
            && saw_silence_triggered
            && saw_silence_cleared
            && saw_ewma_up
            && saw_ewma_down,
        "Arrivals BFS missed a required witness"
    );
    assert!(
        arr_visited.len() >= 100 && arr_transitions >= 2_000,
        "unexpectedly small Arrivals state graph: visited={}, transitions={arr_transitions}",
        arr_visited.len()
    );
}

// ---------------------------------------------------------------------------
// 14. congestion::recovery lifecycle & floor BFS (D108, D169)
// ---------------------------------------------------------------------------

/// Canonical state of the `Idle` <-> `InRecovery` lifecycle at fixed `mtu = 1200`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RecoveryLifecycle {
    Idle,
    InRecovery {
        window: u64,
        /// Whether a later loss refreshed `last_loss` strictly past `began`, opening the
        /// `began < sent <= last_loss` window where ACKs grow the window without exiting.
        last_loss_after_began: bool,
    },
}

/// Relative send epoch of the latest acknowledged packet in an ACK batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckSentEpoch {
    BeforeBegan,
    BetweenBeganAndLastLoss,
    AfterLastLoss,
}

/// Exhaustively explores the multi-round `congestion::recovery` lifecycle (`Idle` <-> `InRecovery`)
/// over discrete `(in_flight, acked, lost, ack_sent_epoch)` transitions at fixed `mtu = 1200`,
/// proving: recovery never lowers the window below `max(in_flight + acked, 4 * mtu)`, window grows
/// by `acked` iff `acked_after_began`, `last_loss` refreshes iff `lost > 0`, and recovery exits
/// iff `lost == 0 && acked_after_last_loss`, with non-vacuous witnesses (D108, D169).
#[test]
fn model_check_recovery_lifecycle_and_floor() {
    const MTU: u64 = 1_200;
    const MIN_FLOOR: u64 = MIN_WINDOW_PACKETS * MTU;
    const WINDOW_EXPLORE_CAP: u64 = 12 * MTU;

    const IN_FLIGHTS: [u64; 4] = [0, MTU, 3 * MTU, 5 * MTU];
    const ACKEDS: [u64; 4] = [0, 600, MTU, 2 * MTU];
    const LOSTS: [u64; 4] = [0, 600, MTU, 3 * MTU];
    const EPOCHS: [AckSentEpoch; 3] = [
        AckSentEpoch::BeforeBegan,
        AckSentEpoch::BetweenBeganAndLastLoss,
        AckSentEpoch::AfterLastLoss,
    ];

    let mut visited: BTreeSet<RecoveryLifecycle> = BTreeSet::new();
    let mut queue: VecDeque<RecoveryLifecycle> = VecDeque::new();
    visited.insert(RecoveryLifecycle::Idle);
    queue.push_back(RecoveryLifecycle::Idle);

    let mut saw_entry_at_floor = false;
    let mut saw_entry_above_floor = false;
    let mut saw_no_growth_before_began = false;
    let mut saw_growth_after_began = false;
    let mut saw_loss_clamped_to_floor = false;
    let mut saw_last_loss_refreshed = false;
    let mut saw_loss_blocked_exit = false;
    let mut saw_exit = false;
    let mut transitions = 0usize;

    while let Some(state) = queue.pop_front() {
        for in_flight in IN_FLIGHTS {
            for acked in ACKEDS {
                for lost in LOSTS {
                    let floor = in_flight.saturating_add(acked).max(MIN_FLOOR);
                    let epochs: &[AckSentEpoch] = match state {
                        RecoveryLifecycle::Idle => &[AckSentEpoch::BeforeBegan],
                        RecoveryLifecycle::InRecovery {
                            last_loss_after_began: false,
                            ..
                        } => &[AckSentEpoch::BeforeBegan, AckSentEpoch::AfterLastLoss],
                        RecoveryLifecycle::InRecovery {
                            last_loss_after_began: true,
                            ..
                        } => &EPOCHS,
                    };

                    for &epoch in epochs {
                        let (prev_window, acked_after_began, acked_after_last_loss) = match state {
                            RecoveryLifecycle::Idle => (None, false, false),
                            RecoveryLifecycle::InRecovery { window, .. } => (
                                Some(window),
                                matches!(
                                    epoch,
                                    AckSentEpoch::BetweenBeganAndLastLoss
                                        | AckSentEpoch::AfterLastLoss
                                ),
                                matches!(epoch, AckSentEpoch::AfterLastLoss),
                            ),
                        };

                        let outcome = step_recovery_window(
                            prev_window,
                            in_flight,
                            acked,
                            lost,
                            MTU,
                            acked_after_began,
                            acked_after_last_loss,
                        );

                        let next = match (state, outcome) {
                            (RecoveryLifecycle::Idle, None) => {
                                assert_eq!(lost, 0, "Idle with lost > 0 must enter recovery");
                                RecoveryLifecycle::Idle
                            }
                            (RecoveryLifecycle::Idle, Some((win, refresh))) => {
                                assert!(lost > 0, "Idle with lost == 0 must not enter recovery");
                                assert!(refresh, "entering recovery must stamp last_loss");
                                assert_eq!(win, floor);
                                assert!(win >= MIN_FLOOR);
                                if in_flight + acked < MIN_FLOOR {
                                    saw_entry_at_floor = true;
                                } else if in_flight + acked > MIN_FLOOR {
                                    saw_entry_above_floor = true;
                                }
                                RecoveryLifecycle::InRecovery {
                                    window: win,
                                    last_loss_after_began: false,
                                }
                            }
                            (RecoveryLifecycle::InRecovery { .. }, None) => {
                                assert!(
                                    lost == 0 && acked_after_last_loss,
                                    "recovery must exit iff lost == 0 && acked_after_last_loss"
                                );
                                saw_exit = true;
                                RecoveryLifecycle::Idle
                            }
                            (
                                RecoveryLifecycle::InRecovery {
                                    window: prev,
                                    last_loss_after_began,
                                },
                                Some((win, refresh)),
                            ) => {
                                assert!(
                                    !(lost == 0 && acked_after_last_loss),
                                    "recovery failed to exit when lost == 0 && \
                                     acked_after_last_loss"
                                );
                                assert_eq!(
                                    refresh,
                                    lost > 0,
                                    "last_loss must refresh iff lost > 0"
                                );
                                assert!(win >= floor, "recovery window dropped below floor");
                                assert!(win >= MIN_FLOOR, "recovery window dropped below 4*MTU");

                                let grown = if acked_after_began { acked } else { 0 };
                                let expected =
                                    prev.saturating_sub(lost).saturating_add(grown).max(floor);
                                assert_eq!(win, expected);

                                if !acked_after_began && acked > 0 && lost == 0 && prev >= floor {
                                    assert_eq!(win, prev);
                                    saw_no_growth_before_began = true;
                                }
                                if acked_after_began
                                    && acked > 0
                                    && lost == 0
                                    && prev + acked > floor
                                {
                                    assert_eq!(win, prev + acked);
                                    saw_growth_after_began = true;
                                }
                                if lost > 0 && prev.saturating_sub(lost) + grown < floor {
                                    assert_eq!(win, floor);
                                    saw_loss_clamped_to_floor = true;
                                }
                                if refresh {
                                    saw_last_loss_refreshed = true;
                                }
                                if lost > 0 && acked_after_last_loss {
                                    saw_loss_blocked_exit = true;
                                }

                                RecoveryLifecycle::InRecovery {
                                    window: win,
                                    last_loss_after_began: last_loss_after_began || refresh,
                                }
                            }
                        };

                        transitions += 1;
                        let within_cap = match next {
                            RecoveryLifecycle::Idle => true,
                            RecoveryLifecycle::InRecovery { window, .. } => {
                                window <= WINDOW_EXPLORE_CAP
                            }
                        };
                        if within_cap && visited.insert(next) {
                            queue.push_back(next);
                        }
                    }
                }
            }
        }
    }

    assert!(
        saw_entry_at_floor
            && saw_entry_above_floor
            && saw_no_growth_before_began
            && saw_growth_after_began
            && saw_loss_clamped_to_floor
            && saw_last_loss_refreshed
            && saw_loss_blocked_exit
            && saw_exit,
        "recovery BFS missed a required witness"
    );
    assert!(
        visited.len() >= 20 && transitions >= 2_000,
        "unexpectedly small recovery state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 16. congestion::rate::DeliveryRate filter expiry, app-limited guard & resume (D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RateRef {
    started: Option<u32>,
    bytes: u64,
    app_limited: bool,
    last_app_limited: Option<u32>,
    sent: Option<u32>,
    earliest: Option<u32>,
    idle: bool,
    samples: [u64; RATE_SAMPLES],
    stored_at: [usize; RATE_SAMPLES],
    next: usize,
    intervals: usize,
}

impl Default for RateRef {
    fn default() -> Self {
        Self {
            started: None,
            bytes: 0,
            app_limited: false,
            last_app_limited: None,
            sent: None,
            earliest: None,
            idle: false,
            samples: [0; RATE_SAMPLES],
            stored_at: [0; RATE_SAMPLES],
            next: 0,
            intervals: 0,
        }
    }
}

impl RateRef {
    fn max(&self) -> Option<u64> {
        self.samples.iter().copied().max().filter(|&v| v > 0)
    }

    fn has_expired_positive(&self) -> bool {
        self.samples
            .iter()
            .zip(&self.stored_at)
            .any(|(&v, &at)| v > 0 && self.intervals.wrapping_sub(at) >= RATE_SAMPLES)
    }

    fn on_ack(&mut self, now: u32, sent: u32, bytes: u64, app_limited: bool) {
        if std::mem::take(&mut self.idle) {
            self.started = Some(sent);
            self.earliest = None;
            self.app_limited = false;
        }
        self.bytes = self.bytes.saturating_add(bytes);
        if app_limited {
            self.last_app_limited = Some(self.last_app_limited.map_or(now, |p| p.max(now)));
            self.app_limited = true;
        } else if self.last_app_limited.is_some_and(|at| sent <= at) {
            self.app_limited = true;
        }
        self.sent = self.sent.max(Some(sent));
        self.earliest = Some(self.earliest.map_or(sent, |e| e.min(sent)));
    }

    fn on_end_acks(
        &mut self,
        now: u32,
        app_limited: bool,
        round: Duration,
    ) -> Option<(u64, bool, bool)> {
        if app_limited {
            self.last_app_limited = Some(self.last_app_limited.map_or(now, |p| p.max(now)));
        }
        if self.idle {
            return None;
        }
        self.app_limited |= app_limited;
        let Some(started) = self.started else {
            self.started = Some(now);
            self.earliest = self.sent;
            self.bytes = 0;
            self.app_limited = false;
            return None;
        };
        let ack_elapsed = Duration::new(0, now.saturating_sub(started));
        if ack_elapsed.is_zero() || ack_elapsed < round {
            return None;
        }
        let send_elapsed = match (self.earliest, self.sent) {
            (Some(first), Some(last)) => Duration::new(0, last.saturating_sub(first)),
            _ => Duration::ZERO,
        };
        let elapsed = ack_elapsed.max(send_elapsed);
        let rate = u64::try_from(u128::from(self.bytes) * 1_000_000 / elapsed.as_micros().max(1))
            .unwrap_or(u64::MAX);
        let was_app_limited = self.app_limited;
        let stored = !was_app_limited || rate > self.max().unwrap_or(0);
        if stored {
            if rate > 0 {
                for (slot, &at) in self.samples.iter_mut().zip(&self.stored_at) {
                    if self.intervals.wrapping_sub(at) >= RATE_SAMPLES {
                        *slot = 0;
                    }
                }
            }
            self.samples[self.next] = rate;
            self.stored_at[self.next] = self.intervals;
            self.next = (self.next + 1) % RATE_SAMPLES;
        }
        self.intervals = self.intervals.wrapping_add(1);
        self.started = Some(now);
        self.earliest = self.sent;
        self.bytes = 0;
        self.app_limited = false;
        Some((rate, was_app_limited, stored))
    }

    fn resume(&mut self) {
        if self.started.is_some() && self.bytes == 0 {
            self.idle = true;
        }
    }
}

/// Finite abstract key over [`DeliveryRate`] state that preserves every filter-expiry age boundary
/// (`0..=RATE_SAMPLES`), pending byte tier, `app_limited`, `last_app_limited`, and `idle` phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RateKey {
    started: bool,
    idle: bool,
    pending_tier: u8,
    app_limited: bool,
    has_last_app: bool,
    high_age: Option<u8>,
    low_age: Option<u8>,
}

fn rate_key(r: &RateRef) -> RateKey {
    let pending_tier = match r.bytes {
        0 => 0,
        1..=100 => 1,
        _ => 2,
    };
    let newest_age = |high: bool| -> Option<u8> {
        r.samples
            .iter()
            .zip(&r.stored_at)
            .filter(|&(&v, _)| {
                if high {
                    v >= 150_000
                } else {
                    v > 0 && v < 150_000
                }
            })
            .map(|(_, &at)| {
                let age = r.intervals.wrapping_sub(at).min(RATE_SAMPLES);
                u8::try_from(age).expect("capped at RATE_SAMPLES")
            })
            .min()
    };
    RateKey {
        started: r.started.is_some(),
        idle: r.idle,
        pending_tier,
        app_limited: r.app_limited,
        has_last_app: r.last_app_limited.is_some(),
        high_age: newest_age(true),
        low_age: newest_age(false),
    }
}

#[derive(Clone, Copy, Debug)]
enum RateOp {
    /// Acknowledge a packet sent after `last_app_limited` (or at `last_app_limited` when
    /// `stale_sent` is true) with `bytes` in `{100, 200}`.
    OnAck {
        bytes: u64,
        stale_sent: bool,
        app_limited: bool,
    },
    /// Early app-limited `on_end_acks` before `ROUND` elapses, setting `app_limited` without
    /// closing the interval so `Resume` can exercise clearing `app_limited` on wake.
    OnEndAcksEarlyAppLimited,
    /// Close an interval after `ROUND` ns.
    OnEndAcks { app_limited: bool },
    /// Mark in-flight empty (`DeliveryRate::resume`).
    Resume,
}

/// Exhaustively BFS-explores [`DeliveryRate<u32>`] across bounded `on_ack`, `on_end_acks`, and
/// `resume` transitions against an independent reference model, proving:
/// (a) `max()` equals the exact maximum of unexpired positive stored samples,
/// (b) app-limited intervals with `rate <= max()` are never stored and never expire existing slots,
/// (c) positive stored samples expire every slot `>= SAMPLES` intervals old, while zero samples
///     expire none,
/// (d) `sent <= last_app_limited` marks the interval app-limited even when `app_limited == false`,
/// (e) `resume()` on an empty started interval defers `started` to the next `on_ack(sent)`, ignores
///     `on_end_acks` while idle, and clears `app_limited` on wake (D169).
#[test]
fn model_check_delivery_rate_filter_and_app_limited_guard() {
    const ROUND_NS: u32 = 1_000_000; // 1 ms
    const STEP_NS: u32 = 100_000; // 0.1 ms
    const ROUND: Duration = Duration::from_millis(1);

    let init_rate = DeliveryRate::<u32>::default();
    let init_ref = RateRef::default();
    let init_now = 10 * ROUND_NS;

    let mut visited: BTreeSet<RateKey> = BTreeSet::new();
    let mut queue: VecDeque<(DeliveryRate<u32>, RateRef, u32)> = VecDeque::new();
    visited.insert(rate_key(&init_ref));
    queue.push_back((init_rate, init_ref, init_now));

    let mut saw_app_limited_skipped_with_expired = false;
    let mut saw_app_limited_raised = false;
    let mut saw_expiry_on_positive = false;
    let mut saw_zero_no_expiry = false;
    let mut saw_sent_le_last_app_limited = false;
    let mut saw_resume_idle_end_ignored = false;
    let mut saw_resume_deferred_and_cleared = false;
    let mut transitions = 0usize;

    while let Some((rate, reference, now)) = queue.pop_front() {
        let mut ops = vec![
            RateOp::OnEndAcks { app_limited: false },
            RateOp::OnEndAcks { app_limited: true },
            RateOp::Resume,
        ];
        if reference.started.is_some()
            && !reference.idle
            && !reference.app_limited
            && reference.bytes == 0
        {
            ops.push(RateOp::OnEndAcksEarlyAppLimited);
        }
        if reference.bytes == 0 {
            for bytes in [100u64, 200] {
                for app_limited in [false, true] {
                    ops.push(RateOp::OnAck {
                        bytes,
                        stale_sent: false,
                        app_limited,
                    });
                }
                if reference.last_app_limited.is_some() {
                    ops.push(RateOp::OnAck {
                        bytes,
                        stale_sent: true,
                        app_limited: false,
                    });
                }
            }
        }

        for op in ops {
            let mut next_rate = rate.clone();
            let mut next_ref = reference.clone();
            let mut next_now = now;

            let prev_max = reference.max();
            let prev_samples = reference.samples;
            let prev_had_expired = reference.has_expired_positive();
            let prev_idle = reference.idle;
            let prev_app_limited = reference.app_limited;

            match op {
                RateOp::OnAck {
                    bytes,
                    stale_sent,
                    app_limited,
                } => {
                    next_now = next_now.saturating_add(STEP_NS);
                    let sent = if stale_sent {
                        reference
                            .last_app_limited
                            .expect("stale_sent requires last_app_limited")
                    } else {
                        next_now
                    };
                    next_rate.on_ack(next_now, sent, bytes, app_limited);
                    next_ref.on_ack(next_now, sent, bytes, app_limited);

                    if stale_sent && !app_limited {
                        assert!(
                            next_rate.state_for_tests().2,
                            "sent <= last_app_limited must mark interval app-limited"
                        );
                        saw_sent_le_last_app_limited = true;
                    }
                    if prev_idle {
                        assert_eq!(
                            next_rate.state_for_tests().0,
                            Some(sent),
                            "resume must defer started to next on_ack(sent)"
                        );
                        assert!(!next_rate.state_for_tests().4, "on_ack must clear idle");
                        if prev_app_limited && !app_limited && !stale_sent {
                            assert!(
                                !next_rate.state_for_tests().2,
                                "resume wake must clear prior app_limited"
                            );
                            saw_resume_deferred_and_cleared = true;
                        }
                    }
                }
                RateOp::OnEndAcksEarlyAppLimited => {
                    next_now = next_now.saturating_add(STEP_NS);
                    let got = next_rate.on_end_acks(next_now, true, ROUND);
                    let exp = next_ref.on_end_acks(next_now, true, ROUND);
                    assert!(got.is_none() && exp.is_none());
                }
                RateOp::OnEndAcks { app_limited } => {
                    next_now = reference.started.map_or(now.saturating_add(ROUND_NS), |s| {
                        s.saturating_add(ROUND_NS).max(now.saturating_add(STEP_NS))
                    });
                    let got = next_rate.on_end_acks(next_now, app_limited, ROUND);
                    let exp = next_ref.on_end_acks(next_now, app_limited, ROUND);

                    if prev_idle {
                        assert!(got.is_none(), "on_end_acks while idle must close nothing");
                        assert_eq!(
                            next_rate.state_for_tests().5,
                            reference.intervals,
                            "idle on_end_acks must not advance intervals"
                        );
                        saw_resume_idle_end_ignored = true;
                    }

                    match (got, exp) {
                        (None, None) => {}
                        (Some(sample), Some((exp_rate, exp_app, exp_stored))) => {
                            assert_eq!(sample.rate, exp_rate);
                            assert_eq!(sample.app_limited, exp_app);
                            assert_eq!(sample.stored, exp_stored);

                            if sample.app_limited && sample.rate <= prev_max.unwrap_or(0) {
                                assert!(!sample.stored);
                                assert_eq!(
                                    next_rate.samples, prev_samples,
                                    "skipped app-limited interval must not expire or overwrite"
                                );
                                if prev_had_expired {
                                    saw_app_limited_skipped_with_expired = true;
                                }
                            }
                            if sample.app_limited && sample.rate > prev_max.unwrap_or(0) {
                                assert!(sample.stored);
                                assert_eq!(next_rate.max(), Some(sample.rate));
                                saw_app_limited_raised = true;
                            }
                            if sample.stored && sample.rate > 0 && prev_had_expired {
                                saw_expiry_on_positive = true;
                            }
                            if sample.stored && sample.rate == 0 && prev_had_expired {
                                assert_eq!(
                                    next_rate.max(),
                                    next_ref.max(),
                                    "zero sample must not expire aged slots"
                                );
                                saw_zero_no_expiry = true;
                            }
                        }
                        _ => panic!("DeliveryRate and RateRef disagreed on interval close"),
                    }
                }
                RateOp::Resume => {
                    next_rate.resume();
                    next_ref.resume();
                }
            }

            assert_eq!(next_rate.max(), next_ref.max());
            assert_eq!(next_rate.samples, next_ref.samples);
            assert_eq!(
                next_rate.state_for_tests(),
                (
                    next_ref.started,
                    next_ref.bytes,
                    next_ref.app_limited,
                    next_ref.last_app_limited,
                    next_ref.idle,
                    next_ref.intervals,
                )
            );

            transitions += 1;
            let key = rate_key(&next_ref);
            if visited.insert(key) {
                queue.push_back((next_rate, next_ref, next_now));
            }
        }
    }

    assert!(
        saw_app_limited_skipped_with_expired
            && saw_app_limited_raised
            && saw_expiry_on_positive
            && saw_zero_no_expiry
            && saw_sent_le_last_app_limited
            && saw_resume_idle_end_ignored
            && saw_resume_deferred_and_cleared,
        "DeliveryRate BFS missed a required witness: \
         skipped_exp={saw_app_limited_skipped_with_expired}, \
         raised={saw_app_limited_raised}, \
         exp_pos={saw_expiry_on_positive}, \
         zero_no_exp={saw_zero_no_expiry}, \
         stale_sent={saw_sent_le_last_app_limited}, \
         idle_end={saw_resume_idle_end_ignored}, \
         resume_wake={saw_resume_deferred_and_cleared}"
    );
    assert!(
        visited.len() >= 150 && transitions >= 1_500,
        "unexpectedly small DeliveryRate state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}
