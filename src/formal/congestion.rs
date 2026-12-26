use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use crate::congestion::{SENDS_PER_SILENCE, SILENCE, Silence, Startup};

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
