use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use crate::client::{STALL_AFTER, STALL_PROBE_AFTER, StallInner, StallStepOutcome};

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
