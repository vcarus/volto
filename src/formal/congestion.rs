use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use crate::congestion::{SENDS_PER_SILENCE, SILENCE, Silence};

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
