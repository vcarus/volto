//! Pure dormant and settling state machine for [`super::Control`].

use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::Instant;

use super::super::message::Framing;
use super::{PERIOD, SETTLING_PERIOD, SETTLING_SOURCES};

/// Outgoing wire framing state of one flow when dormant mode is negotiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SendMode {
    /// Outgoing datagrams carry 14-byte trailers.
    Active,
    /// Outgoing datagrams are unframed (`R = 0`); QUIC path stats detect new packet loss.
    Dormant { base_sent: u64, base_lost: u64 },
    /// Loss was detected while dormant and [`Framing::Wake`] was sent; waiting for
    /// [`Framing::Ready`] before resuming outgoing trailers.
    Waking,
}

/// Incoming wire framing state of one flow when dormant mode is negotiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RecvMode {
    /// Incoming datagrams are inspected for 14-byte trailers and fed to the rule.
    Framed,
    /// Peer sent [`Framing::Paused`]; counts down remaining 1 s [`PERIOD`] ticks before disabling
    /// incoming trailer inspection so in-flight framed datagrams finish draining (D166).
    Draining(u8),
    /// Incoming trailer inspection and rule polling are off until [`Framing::Wake`] arrives.
    Unframed,
}

/// Dormant-mode negotiation and per-direction framing state of one flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dormancy {
    /// Server waiting for the client's t = 0 setup REPORT before negotiating dormancy.
    AwaitingSetup,
    /// Peer did not advertise dormant support; both directions stay permanently framed.
    Disabled,
    /// Both ends negotiated dormant unframed operation at `R = 0`.
    Enabled { send: SendMode, recv: RecvMode },
}

/// Rule-settling state for the current epoch (from flow start or the last [`Framing::Wake`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Epoch {
    /// Rule has not yet answered in this epoch; tracks the last tick's time and newest source so
    /// fast streams poll every [`SETTLING_PERIOD`].
    Settling {
        last: Option<(Instant, Option<u32>)>,
    },
    /// Rule has answered in this epoch; tracks whether a settled `R = 0` was already reported so
    /// either end re-sends `R = 0` after a wakeup and lets the peer pause again (D166).
    Settled { zero_reported: bool },
}

/// Side-effect action returned by [`LoopState::on_report`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReportAction {
    None,
    /// Disable outgoing framing and emit `Framing::Paused`.
    PauseSending,
    /// Emit `Framing::Wake` to resume peer receiving before outgoing trailers resume.
    SendWake,
}

/// Side-effect action returned by [`LoopState::on_framing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FramingAction {
    None,
    /// Resume incoming framing (resetting fates and decoder), reset settling tick, and emit
    /// `Framing::Ready`.
    ResumeAndReady,
    /// Re-enable outgoing framing after receiving `Framing::Ready`.
    EnableSending,
}

/// Evaluates QUIC path packet counters while dormant, updating `(base_sent, base_lost)` and
/// returning `true` when loss reached the wakeup threshold (`d_lost >= 2` and `>= 1%` loss).
///
/// Exposed for Kani symbolic verification of the threshold and rebase arithmetic (D169).
#[cfg_attr(any(test, kani), allow(unreachable_pub))]
pub(crate) fn dormant_path_stats_step(
    base_sent: &mut u64,
    base_lost: &mut u64,
    sent_packets: u64,
    lost_packets: u64,
) -> bool {
    match (
        sent_packets.checked_sub(*base_sent),
        lost_packets.checked_sub(*base_lost),
    ) {
        (Some(d_sent), Some(d_lost)) => {
            if d_lost >= 2 && d_lost.saturating_mul(100) >= d_sent {
                return true;
            }
            if d_sent >= 200 {
                *base_sent = sent_packets;
                *base_lost = lost_packets;
            }
        }
        _ => {
            *base_sent = sent_packets;
            *base_lost = lost_packets;
        }
    }
    false
}

/// Per-loop control state held across ticks and received messages.
pub(crate) struct LoopState {
    pub(crate) asked: Option<u8>,
    /// `Some` once the client holds the flow: on the client right after the first REPORT goes out,
    /// and on the server from the client's first REPORT on.
    pub(super) peer: Option<SocketAddr>,
    dormancy: Dormancy,
    epoch: Epoch,
}

impl LoopState {
    /// Initial state for the server side, awaiting the client's t = 0 setup REPORT.
    pub(crate) fn server() -> Self {
        Self::with_dormancy(Dormancy::AwaitingSetup)
    }

    /// Initial state for the client side, after reading whether the server advertised dormancy.
    pub(crate) fn client(server_dormant: bool) -> Self {
        let dormancy = if server_dormant {
            Dormancy::Enabled {
                send: SendMode::Active,
                recv: RecvMode::Framed,
            }
        } else {
            Dormancy::Disabled
        };
        Self::with_dormancy(dormancy)
    }

    fn with_dormancy(dormancy: Dormancy) -> Self {
        Self {
            asked: None,
            peer: None,
            dormancy,
            epoch: Epoch::Settling { last: None },
        }
    }

    /// Whether the outgoing direction is dormant and monitoring QUIC path stats for loss.
    pub(crate) fn is_sending_dormant(&self) -> bool {
        matches!(
            self.dormancy,
            Dormancy::Enabled {
                send: SendMode::Dormant { .. },
                ..
            }
        )
    }

    /// Whether incoming datagrams are still framed and should be polled via `Flow::reading`.
    pub(crate) fn is_receiving_framed(&self) -> bool {
        !matches!(
            self.dormancy,
            Dormancy::Enabled {
                recv: RecvMode::Unframed,
                ..
            }
        )
    }

    /// Advances the pause-drain countdown on a [`PERIOD`] tick, returning `true` when incoming
    /// trailer inspection should be disabled.
    pub(crate) fn on_period_pause_drain(&mut self) -> bool {
        let Dormancy::Enabled { recv, .. } = &mut self.dormancy else {
            return false;
        };
        if let RecvMode::Draining(left) = recv {
            *left = left.saturating_sub(1);
            if *left == 0 {
                *recv = RecvMode::Unframed;
                return true;
            }
        }
        false
    }

    /// Evaluates QUIC path packet counters while dormant, transitioning to [`SendMode::Waking`]
    /// and returning `true` when `Framing::Wake` must be sent.
    pub(crate) fn on_dormant_path_stats(&mut self, sent_packets: u64, lost_packets: u64) -> bool {
        let Dormancy::Enabled {
            send:
                send @ SendMode::Dormant {
                    base_sent: _,
                    base_lost: _,
                },
            ..
        } = &mut self.dormancy
        else {
            return false;
        };
        let SendMode::Dormant {
            base_sent,
            base_lost,
        } = send
        else {
            return false;
        };
        if dormant_path_stats_step(base_sent, base_lost, sent_packets, lost_packets) {
            *send = SendMode::Waking;
            return true;
        }
        false
    }

    /// Updates [`Epoch`] from one rule reading and returns the next tick period. Once the epoch is
    /// [`Epoch::Settled`], returns [`PERIOD`] directly without updating `last` or running
    /// [`settling`].
    pub(crate) fn tick_period(
        &mut self,
        reading_repairs: Option<u8>,
        newest: Option<u32>,
        now: Instant,
    ) -> Duration {
        if reading_repairs.is_some() {
            if matches!(self.epoch, Epoch::Settling { .. }) {
                self.epoch = Epoch::Settled {
                    zero_reported: false,
                };
            }
            return PERIOD;
        }
        match &mut self.epoch {
            Epoch::Settled { .. } => PERIOD,
            Epoch::Settling { last } => {
                let fast = last.is_none_or(|(at, prev)| {
                    settling(prev, newest, now.saturating_duration_since(at))
                });
                *last = Some((now, newest));
                if fast { SETTLING_PERIOD } else { PERIOD }
            }
        }
    }

    /// Returns the repair count to emit in a `Message::Report` for `reading_repairs`, if any.
    pub(crate) fn report_to_send(&self, reading_repairs: Option<u8>) -> Option<u8> {
        let dormant_enabled = matches!(self.dormancy, Dormancy::Enabled { .. });
        let settled_zero_reported = matches!(
            self.epoch,
            Epoch::Settled {
                zero_reported: true
            }
        );
        reading_repairs.filter(|&repairs| {
            self.asked != Some(repairs)
                || (dormant_enabled && repairs == 0 && !settled_zero_reported)
        })
    }

    /// Records that a settled `Message::Report` carrying `repairs` was sent in this epoch.
    pub(crate) fn note_settled_report(&mut self, repairs: u8) {
        if let Epoch::Settled { zero_reported } = &mut self.epoch {
            *zero_reported = repairs == 0;
        }
    }

    /// Applies an incoming `Message::Report` to dormant-mode state and returns the action to run.
    pub(crate) fn on_report(
        &mut self,
        repairs: u8,
        dormant: bool,
        path_stats: impl FnOnce() -> (u64, u64),
    ) -> ReportAction {
        match &mut self.dormancy {
            Dormancy::AwaitingSetup => {
                self.dormancy = if dormant {
                    Dormancy::Enabled {
                        send: SendMode::Active,
                        recv: RecvMode::Framed,
                    }
                } else {
                    Dormancy::Disabled
                };
                ReportAction::None
            }
            Dormancy::Disabled => ReportAction::None,
            Dormancy::Enabled { send, .. } => {
                if repairs == 0 {
                    if matches!(send, SendMode::Active | SendMode::Waking) {
                        let (base_sent, base_lost) = path_stats();
                        *send = SendMode::Dormant {
                            base_sent,
                            base_lost,
                        };
                        return ReportAction::PauseSending;
                    }
                } else if matches!(send, SendMode::Dormant { .. }) {
                    *send = SendMode::Waking;
                    return ReportAction::SendWake;
                }
                ReportAction::None
            }
        }
    }

    /// Applies an incoming `Message::Framing` capsule and returns the action to run.
    pub(crate) fn on_framing(&mut self, framing: Framing) -> FramingAction {
        let Dormancy::Enabled { send, recv } = &mut self.dormancy else {
            return FramingAction::None;
        };
        match framing {
            Framing::Paused => {
                if !matches!(recv, RecvMode::Unframed) {
                    *recv = RecvMode::Draining(2);
                }
                FramingAction::None
            }
            Framing::Wake => {
                *recv = RecvMode::Framed;
                self.epoch = Epoch::Settling { last: None };
                FramingAction::ResumeAndReady
            }
            Framing::Ready => {
                if matches!(send, SendMode::Waking) {
                    *send = SendMode::Active;
                    FramingAction::EnableSending
                } else {
                    FramingAction::None
                }
            }
        }
    }

    #[cfg(any(test, kani))]
    pub(crate) fn dormancy(&self) -> Dormancy {
        self.dormancy
    }

    #[cfg(test)]
    pub(crate) fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[cfg(any(test, kani))]
    pub(crate) fn from_parts(dormancy: Dormancy, epoch: Epoch, asked: Option<u8>) -> Self {
        Self {
            asked,
            peer: None,
            dormancy,
            epoch,
        }
    }
}

/// Whether the peer's newest source went from `before` to `after` in `elapsed` at a rate of
/// [`SETTLING_SOURCES`] a [`SETTLING_PERIOD`] or more. A flow's first source is 0, so `None`
/// stands for the number before it; the count is taken modulo the sequence space.
#[cfg_attr(any(test, kani), allow(unreachable_pub))]
pub(crate) fn settling(before: Option<u32>, after: Option<u32>, elapsed: Duration) -> bool {
    let advanced = match (before, after) {
        (_, None) => 0u64,
        (None, Some(after)) => u64::from(after) + 1,
        (Some(before), Some(after)) => u64::from(crate::fec::distance(before, after)),
    };
    SETTLING_PERIOD
        .as_nanos()
        .saturating_mul(u128::from(advanced))
        >= elapsed
            .as_nanos()
            .saturating_mul(u128::from(SETTLING_SOURCES))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settling_does_not_overflow_at_u32_max_or_duration_max() {
        assert!(settling(None, Some(u32::MAX), Duration::from_secs(1)));
        assert!(!settling(None, Some(u32::MAX), Duration::MAX));
        assert!(!settling(Some(0), Some(100), Duration::MAX));
        assert!(settling(None, Some(7), SETTLING_PERIOD));
        assert!(!settling(None, Some(6), SETTLING_PERIOD));
        assert!(settling(None, None, Duration::ZERO));
        assert!(!settling(None, None, Duration::from_nanos(1)));
    }

    #[test]
    fn tick_period_saturates_when_now_precedes_last_tick() {
        let mut state = LoopState::client(true);
        let earlier = Instant::now();
        let later = earlier + Duration::from_secs(1);
        assert_eq!(state.tick_period(None, Some(0), later), SETTLING_PERIOD);
        // `now < at` saturates elapsed time to zero instead of panicking under overflow checks.
        assert_eq!(state.tick_period(None, Some(0), earlier), SETTLING_PERIOD);
    }

    #[test]
    fn on_period_pause_drain_saturates_from_zero() {
        let mut state = LoopState::from_parts(
            Dormancy::Enabled {
                send: SendMode::Active,
                recv: RecvMode::Draining(0),
            },
            Epoch::Settled {
                zero_reported: false,
            },
            None,
        );
        assert!(state.on_period_pause_drain());
        assert_eq!(
            state.dormancy(),
            Dormancy::Enabled {
                send: SendMode::Active,
                recv: RecvMode::Unframed,
            }
        );
    }

    #[test]
    fn dormant_rebase_from_u64_max_sentinel_does_not_wake() {
        let mut state = LoopState::client(true);
        assert_eq!(
            state.on_report(0, true, || (u64::MAX, u64::MAX)),
            ReportAction::PauseSending
        );
        assert_eq!(
            state.dormancy(),
            Dormancy::Enabled {
                send: SendMode::Dormant {
                    base_sent: u64::MAX,
                    base_lost: u64::MAX,
                },
                recv: RecvMode::Framed,
            }
        );
        // The first real stats read rebases the sentinel without triggering a spurious wake.
        assert!(!state.on_dormant_path_stats(500, 50));
        assert_eq!(
            state.dormancy(),
            Dormancy::Enabled {
                send: SendMode::Dormant {
                    base_sent: 500,
                    base_lost: 50,
                },
                recv: RecvMode::Framed,
            }
        );
        assert!(state.on_dormant_path_stats(520, 52));
        assert_eq!(
            state.dormancy(),
            Dormancy::Enabled {
                send: SendMode::Waking,
                recv: RecvMode::Framed,
            }
        );
    }
}
