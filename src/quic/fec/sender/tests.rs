use std::collections::{BTreeSet, VecDeque};
use std::io::{self, IoSliceMut};
use std::pin::Pin;
use std::task::{Context, Poll};

use super::*;
use crate::fec::SEQ_MASK;
use crate::quic::fec::trailer::{NONCE_LEN, Origin};
use crate::quicapi::UdpPoller;
use crate::quicapi::udp::RecvMeta;

#[derive(Debug)]
struct StubSocket {
    allow_send: bool,
}

impl AsyncUdpSocket for StubSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unimplemented!()
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
        if self.allow_send {
            Ok(())
        } else {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        _: &mut [IoSliceMut<'_>],
        _: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        unimplemented!()
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
    }
}

/// Every `SenderCounts` telemetry counter saturates at `u64::MAX` instead of overflowing across
/// protected sources, ceiling-over sources, closed bursts, sent/extra/covered repairs, and refused
/// repairs.
#[test]
fn sender_counts_saturate_at_u64_max() {
    let keys = Arc::new(Keys::derive(&[7u8; 32]));
    let mut sender = Sender::new(
        1,
        keys.clone(),
        Direction::new(&keys, 42, Origin::Server),
        2,
    );
    sender.counts = SenderCounts {
        sources_sent: u64::MAX,
        sources_protected: u64::MAX,
        sources_over: u64::MAX,
        bursts_closed: u64::MAX,
        repairs_sent: u64::MAX,
        repairs_extra: u64::MAX,
        repairs_refused: u64::MAX,
        covered: u64::MAX,
    };

    let ok_sock: Arc<dyn AsyncUdpSocket> = Arc::new(StubSocket { allow_send: true });
    let err_sock: Arc<dyn AsyncUdpSocket> = Arc::new(StubSocket { allow_send: false });
    let dest = SocketAddr::from(([127, 0, 0, 1], 4433));
    let now = Instant::now();

    // Protected burst close with accepted repairs (including extra quiet-style repairs).
    let payload = [0xab; 64];
    sender.sent(
        std::iter::once(&payload[..]),
        RouteRef {
            socket: &ok_sock,
            destination: dest,
            src_ip: None,
        },
        now,
    );
    sender.send_if_due(now + BURST_TIME);

    // Protected burst close with refused repairs.
    sender.sent(
        std::iter::once(&payload[..]),
        RouteRef {
            socket: &err_sock,
            destination: dest,
            src_ip: None,
        },
        now + BURST_TIME,
    );
    sender.send_if_due(now + BURST_TIME + BURST_TIME);

    // Ceiling-over source when budget is zero.
    sender.ceiling.set(0, 0, now + BURST_TIME + BURST_TIME);
    sender.sent(
        std::iter::once(&payload[..]),
        RouteRef {
            socket: &ok_sock,
            destination: dest,
            src_ip: None,
        },
        now + BURST_TIME + BURST_TIME,
    );

    let counts = sender.counts();
    assert_eq!(counts.sources_sent, u64::MAX);
    assert_eq!(counts.sources_protected, u64::MAX);
    assert_eq!(counts.sources_over, u64::MAX);
    assert_eq!(counts.bursts_closed, u64::MAX);
    assert_eq!(counts.repairs_sent, u64::MAX);
    assert_eq!(counts.repairs_extra, u64::MAX);
    assert_eq!(counts.repairs_refused, u64::MAX);
    assert_eq!(counts.covered, u64::MAX);
}

/// Exhaustively explores reachable [`Sender`] burst, quiet-repair, framing, repair-count, and
/// ceiling transitions (D150, D169), proving framing-off clearance, `next` wraparound advance on
/// resume, `Stage::Quiet` cancellation on `sent`, ceiling/R=0 gating, and counter conservation.
#[test]
fn model_check_fec_sender_burst_quiet_and_framing_lifecycle() {
    /// Smallest candidate repair count where a 2-source sliding window leaves a quiet repair
    /// (`need(2, 8) == 2 > share(1, 8) == 1`), so closing two consecutive bursts enters `Quiet`.
    const ACTIVE_REPAIRS: u8 = 8;
    const PAYLOAD: [u8; NONCE_LEN] = [0x11; NONCE_LEN];

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum StageTag {
        None,
        Open,
        Quiet,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Action {
        SentUnderCeiling,
        SentOverCeiling,
        SendIfDueBefore,
        SendIfDueAt,
        SetFraming(bool),
        SetRepairs(u8),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    struct StateKey {
        stage: StageTag,
        framing: bool,
        repairs_on: bool,
        run_bucket: u8,
        over_ceiling: bool,
    }

    fn stage_of(sender: &Sender) -> StageTag {
        match &sender.pending {
            None => StageTag::None,
            Some(Pending {
                stage: Stage::Open, ..
            }) => StageTag::Open,
            Some(Pending {
                stage: Stage::Quiet(_),
                ..
            }) => StageTag::Quiet,
        }
    }

    fn key_of(sender: &Sender) -> StateKey {
        let run_bucket = u8::try_from(sender.encoder.run_for_tests().min(2)).expect("<= 2");
        StateKey {
            stage: stage_of(sender),
            framing: sender.framing,
            repairs_on: sender.repairs > 0,
            run_bucket,
            over_ceiling: sender.ceiling.is_over().unwrap_or(false),
        }
    }

    let keys = Arc::new(Keys::derive(&[9u8; 32]));
    let socket: Arc<dyn AsyncUdpSocket> = Arc::new(StubSocket { allow_send: true });
    let dest = SocketAddr::from(([127, 0, 0, 1], 4433));
    let t0 = Instant::now();

    let apply = |sender: &mut Sender, now: &mut Instant, action: Action| -> bool {
        let route = RouteRef {
            socket: &socket,
            destination: dest,
            src_ip: None,
        };
        match action {
            Action::SentUnderCeiling => {
                sender.ceiling = Bucket::new();
                sender.sent(std::iter::once(&PAYLOAD[..]), route, *now)
            }
            Action::SentOverCeiling => {
                sender.ceiling.set(0, 0, *now);
                sender.sent(std::iter::once(&PAYLOAD[..]), route, *now)
            }
            Action::SendIfDueBefore => {
                if let Some(due) = sender.due() {
                    let before = due.checked_sub(Duration::from_millis(1)).unwrap_or(*now);
                    *now = (*now).max(before);
                }
                sender.send_if_due(*now);
                false
            }
            Action::SendIfDueAt => {
                if let Some(due) = sender.due() {
                    *now = (*now).max(due);
                }
                sender.send_if_due(*now);
                false
            }
            Action::SetFraming(active) => {
                sender.set_framing(active);
                false
            }
            Action::SetRepairs(r) => {
                sender.repairs = r;
                false
            }
        }
    };

    let replay = |trace: &[Action]| -> (Sender, Instant) {
        let mut sender = Sender::new(
            1,
            keys.clone(),
            Direction::new(&keys, 42, Origin::Server),
            ACTIVE_REPAIRS,
        );
        let mut now = t0;
        for &action in trace {
            let _ = apply(&mut sender, &mut now, action);
        }
        (sender, now)
    };

    const ACTIONS: [Action; 8] = [
        Action::SentUnderCeiling,
        Action::SentOverCeiling,
        Action::SendIfDueBefore,
        Action::SendIfDueAt,
        Action::SetFraming(false),
        Action::SetFraming(true),
        Action::SetRepairs(0),
        Action::SetRepairs(ACTIVE_REPAIRS),
    ];

    let mut visited: BTreeSet<StateKey> = BTreeSet::new();
    let mut queue: VecDeque<Vec<Action>> = VecDeque::new();
    let (init_sender, _) = replay(&[]);
    visited.insert(key_of(&init_sender));
    queue.push_back(Vec::new());

    let mut saw_open = false;
    let mut saw_quiet = false;
    let mut saw_quiet_cancelled_by_sent = false;
    let mut saw_framing_cleared_open = false;
    let mut saw_framing_cleared_quiet = false;

    while let Some(trace) = queue.pop_front() {
        for action in ACTIONS {
            let (mut sender, mut now) = replay(&trace);
            let prev_stage = stage_of(&sender);
            let prev_framing = sender.framing;
            let prev_repairs = sender.repairs;
            let prev_next = sender.next;
            let prev_counts = sender.counts();

            let opened = apply(&mut sender, &mut now, action);

            let next_stage = stage_of(&sender);
            let counts = sender.counts();
            assert!(
                counts.sources_protected + counts.sources_over <= counts.sources_sent,
                "source accounting violated after {action:?}: protected={} over={} sent={}",
                counts.sources_protected,
                counts.sources_over,
                counts.sources_sent,
            );

            match action {
                Action::SetFraming(false) => {
                    assert!(!sender.framing);
                    assert!(
                        !sender.has_pending(),
                        "set_framing(false) must clear Open/Quiet pending state"
                    );
                    assert_eq!(sender.next, prev_next);
                    if prev_stage == StageTag::Open {
                        saw_framing_cleared_open = true;
                    }
                    if prev_stage == StageTag::Quiet {
                        saw_framing_cleared_quiet = true;
                    }
                }
                Action::SetFraming(true) => {
                    assert!(sender.framing);
                    let expected_next = if prev_framing {
                        prev_next
                    } else {
                        add(prev_next, 1)
                    };
                    assert_eq!(sender.next, expected_next);
                    assert_eq!(next_stage, prev_stage);
                }
                Action::SetRepairs(r) => {
                    assert_eq!(sender.repairs, r);
                    assert_eq!(next_stage, prev_stage);
                }
                Action::SendIfDueBefore => {
                    assert_eq!(next_stage, prev_stage);
                    assert_eq!(counts.bursts_closed, prev_counts.bursts_closed);
                }
                Action::SendIfDueAt => match prev_stage {
                    StageTag::None => {
                        assert_eq!(next_stage, StageTag::None);
                        assert_eq!(counts.bursts_closed, prev_counts.bursts_closed);
                    }
                    StageTag::Open => {
                        assert_eq!(counts.bursts_closed, prev_counts.bursts_closed + 1);
                        assert_ne!(next_stage, StageTag::Open);
                        if next_stage == StageTag::Quiet {
                            saw_quiet = true;
                        }
                    }
                    StageTag::Quiet => {
                        assert_eq!(next_stage, StageTag::None);
                        assert_eq!(counts.bursts_closed, prev_counts.bursts_closed);
                    }
                },
                Action::SentUnderCeiling | Action::SentOverCeiling => {
                    let over = action == Action::SentOverCeiling;
                    assert_eq!(sender.next, add(prev_next, 1));
                    assert_eq!(counts.sources_sent, prev_counts.sources_sent + 1);
                    if prev_stage == StageTag::Quiet {
                        assert_ne!(
                            next_stage,
                            StageTag::Quiet,
                            "sent must cancel Stage::Quiet before opening any burst"
                        );
                        saw_quiet_cancelled_by_sent = true;
                    }
                    match prev_stage {
                        StageTag::Open => {
                            assert!(!opened);
                            assert_eq!(next_stage, StageTag::Open);
                            assert_eq!(counts.sources_protected, prev_counts.sources_protected + 1);
                        }
                        StageTag::None | StageTag::Quiet => {
                            if prev_repairs > 0 && !over {
                                assert!(opened);
                                assert_eq!(next_stage, StageTag::Open);
                                assert_eq!(
                                    counts.sources_protected,
                                    prev_counts.sources_protected + 1
                                );
                                saw_open = true;
                            } else {
                                assert!(!opened);
                                assert_eq!(next_stage, StageTag::None);
                                assert_eq!(counts.sources_protected, prev_counts.sources_protected);
                                if over {
                                    assert_eq!(counts.sources_over, prev_counts.sources_over + 1);
                                }
                            }
                        }
                    }
                }
            }

            let next_key = key_of(&sender);
            if visited.insert(next_key) {
                let mut next_trace = trace.clone();
                next_trace.push(action);
                queue.push_back(next_trace);
            }
        }
    }

    assert!(saw_open, "BFS must reach Stage::Open");
    assert!(saw_quiet, "BFS must reach Stage::Quiet");
    assert!(saw_quiet_cancelled_by_sent);
    assert!(saw_framing_cleared_open);
    assert!(saw_framing_cleared_quiet);
    assert!(visited.len() >= 16);

    // Explicit 2^25 wraparound check for `set_framing(false -> true)` at `SEQ_MASK`.
    let mut wrap = Sender::new(
        1,
        keys.clone(),
        Direction::new(&keys, 42, Origin::Server),
        ACTIVE_REPAIRS,
    );
    wrap.set_next(SEQ_MASK);
    wrap.set_framing(false);
    assert_eq!(wrap.next, SEQ_MASK);
    wrap.set_framing(true);
    assert_eq!(wrap.next, 0);
}
