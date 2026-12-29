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

/// Minimum newly settled sources (`arrived + lost`) per [`PolicerGuard`] judgment window, matching
/// `crate::fec::rule::MIN_FATES`.
pub(crate) const POLICER_WINDOW: u64 = 512;

/// Settled sources over which a policer clamp stays active before re-evaluating higher `R`,
/// spanning multiple 2 MiB bursts (~1,500 packets each) and decaying solely by settled volume.
pub(crate) const POLICER_COOLDOWN_SOURCES: u64 = 4096;

/// Clamped repair count when a policer triggers on a path that also has exogenous baseline loss
/// (`>= 2%`, e.g. `4%` sub-capacity edge loss on Host A).
pub(crate) const POLICER_EXOGENOUS_CAP_R: u8 = 4;

/// Number of [`PERIOD`] (1 s) ticks between counter-only client `Message::Report` refreshes when
/// downlink `(lost, recovered)` changed while requested `R` stayed steady (D171).
pub(crate) const PEER_COUNTS_FLUSH_TICKS: u8 = 30;

/// Minimum received repairs in one settled window before the unpaying-repair guard evaluates a
/// window: one [`POLICER_WINDOW`] at the smallest non-zero candidate `R = 4` (D150).
const UNPAYING_MIN_REPAIRS: u64 = (POLICER_WINDOW * 4) / 32;

/// Maximum repairs received per recovered source tolerated before a settled window counts as
/// unpaying: `4/3 * REPAIRS_PER_RECOVERY` (`16`), matching Condition (a)'s `4/3` variance margin
/// with compile-time integer arithmetic and zero runtime 128-bit division (D150, D169).
#[allow(clippy::as_conversions)]
const UNPAYING_MAX_REPAIRS_PER_RECOVERY: u128 = (crate::fec::REPAIRS_PER_RECOVERY as u128 * 4) / 3;

/// Shifts `(lost, sources)` right equally so `sources <= (1 << 55)` and `412 * l * s` never
/// overflows `u128` across the full `u64` counter domain, with zero 128-bit division (D169).
fn scale_pair(lost: u64, sources: u64) -> (u128, u128) {
    let shift = 64u32
        .saturating_sub(sources.leading_zeros())
        .saturating_sub(55);
    (u128::from(lost >> shift), u128::from(sources >> shift))
}

/// Pure self-verifying policer / self-congestion guard for the receiver's FEC control loop.
///
/// Checks the premise of `R > 0` over settled windows of at least [`POLICER_WINDOW`] sources:
/// repairs must heal exogenous losses without inflating raw source loss, leaving heavy unrecovered
/// burst chops, or running two consecutive active windows where repairs fail to pay their own
/// recovery cost. All ratio checks use `u128` cross-multiplication with zero 128-bit division so
/// `overflow-checks = true` and Kani CBMC stay overflow-free (D150, D166, D169).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PolicerGuard {
    snap_arrived: u64,
    snap_lost: u64,
    snap_recovered: u64,
    snap_repairs: u64,
    /// Baseline `(lost, sources)` observed in a settled window with `d_repairs == 0` (or a lower
    /// raw-loss paying active window), `None` until one window settles.
    baseline: Option<(u64, u64)>,
    /// Active clamp `(cap_r, remaining_sources)` capping requested `R` to `cap_r`.
    cooldown: Option<(u8, u64)>,
    /// Whether the immediately preceding active window was unpaying; two consecutive unpaying
    /// active windows clamp straight to `0` while single transient blackout holes do not (D150).
    prev_unpaying: bool,
}

impl PolicerGuard {
    /// Evaluates cumulative receiver counters `(arrived, lost, recovered, repairs_received)` under
    /// currently requested repair count `asked`. Returns `Some(cap_r)` when policer
    /// self-congestion or sustained unpaying repair waste is detected and the caller must clamp
    /// `R` to `cap_r` and reset `Fates`.
    pub(crate) fn observe(
        &mut self,
        asked: u8,
        arrived: u64,
        lost: u64,
        recovered: u64,
        repairs_received: u64,
    ) -> Option<u8> {
        let d_arrived = arrived.saturating_sub(self.snap_arrived);
        let d_lost = lost.saturating_sub(self.snap_lost);
        let d_sources = d_arrived.saturating_add(d_lost);
        if d_sources < POLICER_WINDOW {
            return None;
        }
        let d_rec = recovered.saturating_sub(self.snap_recovered);
        let d_rep = repairs_received.saturating_sub(self.snap_repairs);
        self.snap_arrived = arrived;
        self.snap_lost = lost;
        self.snap_recovered = recovered;
        self.snap_repairs = repairs_received;

        if let Some((cap, rem)) = self.cooldown {
            if rem > d_sources {
                self.cooldown = Some((cap, rem - d_sources));
            } else {
                self.cooldown = None;
            }
        }

        if asked == 0 || d_rep == 0 {
            self.prev_unpaying = false;
            self.baseline = Some((d_lost, d_sources));
            return None;
        }

        let d_unrec = d_lost.saturating_sub(d_rec);
        let (nl, ns) = scale_pair(d_lost, d_sources);

        // Condition (a): raw loss jumped above `4/3 * p_base + 4%` (with at least 16 lost sources)
        // even when repairs heal part of the self-inflicted policer drops.
        let displaced = d_lost >= 16
            && self.baseline.is_some_and(|(bl, bs)| {
                let (sbl, sbs) = scale_pair(bl, bs);
                300u128 * nl * sbs > 400u128 * sbl * ns + 12u128 * ns * sbs
            });

        // Condition (b): heavy repair rate (`R >= 16` and `d_rep >= 25%` of sources) yet decoder
        // recovered fewer than two-thirds of losses and left `> 6%` unrecovered (policer burst
        // chopping even without a prior zero-repair baseline).
        let burst_chop = asked >= 16
            && u128::from(d_rep) * 4 >= u128::from(d_sources)
            && u128::from(d_unrec) * 100 > u128::from(d_sources) * 6
            && u128::from(d_rec) * 3 < u128::from(d_lost) * 2;

        // Condition (c): sustained unpaying repairs on sparse or blackout flows where
        // `rule::replay` spans far longer than the encoder window; two consecutive active windows
        // failing the `1/16` payback floor with `< 50%` recovery and `>= 16` unrecovered losses
        // clamp straight to `0` so D166 dormancy takes over without wasting a window at `R = 4`
        // (D150, D166).
        let unpaying_window = d_rep >= UNPAYING_MIN_REPAIRS
            && d_unrec >= 16
            && u128::from(d_rec) * 2 < u128::from(d_lost)
            && u128::from(d_rep) > u128::from(d_rec) * UNPAYING_MAX_REPAIRS_PER_RECOVERY;

        if displaced || burst_chop {
            self.prev_unpaying = false;
            let cap_r = if asked <= POLICER_EXOGENOUS_CAP_R {
                0
            } else {
                match self.baseline {
                    Some((bl, bs))
                        if u128::from(bl) * 100 >= u128::from(bs) * 2
                            && u128::from(bl) * 100 <= u128::from(bs) * 10 =>
                    {
                        POLICER_EXOGENOUS_CAP_R
                    }
                    _ => 0,
                }
            };
            self.cooldown = Some((cap_r, POLICER_COOLDOWN_SOURCES));
            return Some(cap_r);
        }

        if unpaying_window && self.prev_unpaying {
            self.prev_unpaying = false;
            self.cooldown = Some((0, POLICER_COOLDOWN_SOURCES));
            return Some(0);
        }

        self.prev_unpaying = unpaying_window;

        // Refresh baseline downward if paying active repairs saw lower raw loss than the stored
        // baseline; unpaying windows do not lower the baseline.
        if !unpaying_window && let Some((bl, bs)) = self.baseline {
            let (sbl, sbs) = scale_pair(bl, bs);
            if nl * sbs < sbl * ns {
                self.baseline = Some((d_lost, d_sources));
            }
        }
        None
    }

    /// Clears any single-window `prev_unpaying` latch on [`Framing::Wake`] while preserving active
    /// `cooldown` and `baseline` state across dormancy (D150, D166).
    pub(crate) fn on_wake(&mut self) {
        self.prev_unpaying = false;
    }

    /// Clamps a rule repair request to the active cooldown ceiling, if any.
    pub(crate) fn clamp(&self, repairs: u8) -> u8 {
        match self.cooldown {
            Some((cap, _)) => repairs.min(cap),
            None => repairs,
        }
    }

    /// Active cooldown state, for tests and formal model checks (D169).
    #[cfg(any(test, kani))]
    pub(crate) fn cooldown(&self) -> Option<(u8, u64)> {
        self.cooldown
    }

    /// Stored baseline `(lost, sources)`, for tests and formal model checks (D169).
    #[cfg(any(test, kani))]
    pub(crate) fn baseline(&self) -> Option<(u64, u64)> {
        self.baseline
    }

    /// Whether the previous active window was unpaying, for tests and formal model checks (D169).
    #[cfg(any(test, kani))]
    pub(crate) fn prev_unpaying(&self) -> bool {
        self.prev_unpaying
    }
}

/// Per-loop control state held across ticks and received messages.
pub(crate) struct LoopState {
    pub(crate) asked: Option<u8>,
    /// `Some` once the client holds the flow: on the client right after the first REPORT goes out,
    /// and on the server from the client's first REPORT on.
    pub(super) peer: Option<SocketAddr>,
    dormancy: Dormancy,
    epoch: Epoch,
    policer: PolicerGuard,
    /// Cumulative `(lost, recovered)` counts last sent in a client `Message::Report` (D171).
    reported_peer_counts: (u64, u64),
    /// Number of [`PERIOD`] ticks elapsed since the last client `Message::Report` was sent (D171).
    ticks_since_peer_counts_flush: u8,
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
            policer: PolicerGuard::default(),
            reported_peer_counts: (0, 0),
            ticks_since_peer_counts_flush: 0,
        }
    }

    /// Evaluates receiver counters against [`PolicerGuard`], returning `Some(cap_r)` when policer
    /// self-congestion tripped and the caller must clamp `R` to `cap_r` and reset `Fates`.
    pub(crate) fn observe_policer(
        &mut self,
        arrived: u64,
        lost: u64,
        recovered: u64,
        repairs_received: u64,
    ) -> Option<u8> {
        self.policer.observe(
            self.asked.unwrap_or(0),
            arrived,
            lost,
            recovered,
            repairs_received,
        )
    }

    /// Clamps a rule reading `repairs` to the active [`PolicerGuard`] ceiling, if any.
    pub(crate) fn clamp_repairs(&self, repairs: u8) -> u8 {
        self.policer.clamp(repairs)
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

    /// Records that a settled `Message::Report` carrying `repairs` was sent in this epoch,
    /// transitioning [`Epoch::Settling`] to [`Epoch::Settled`] even when [`PolicerGuard`] clamped
    /// before [`Self::tick_period`] ran so no duplicate `Report(0)` leaves during draining (D166).
    pub(crate) fn note_settled_report(&mut self, repairs: u8) {
        self.epoch = Epoch::Settled {
            zero_reported: repairs == 0,
        };
    }

    /// Records that a client `Message::Report` carried `(lost, recovered)` and resets the
    /// counter-only refresh cooldown (D171).
    pub(crate) fn note_peer_counts_reported(&mut self, lost: u64, recovered: u64) {
        self.reported_peer_counts = (lost, recovered);
        self.ticks_since_peer_counts_flush = 0;
    }

    /// Advances the 1 s counter-only refresh timer on a [`PERIOD`] tick when no `Message::Report`
    /// was already sent on this tick, returning `Some(repairs)` to echo when `(lost, recovered)`
    /// changed and either `lost` or `recovered` just became non-zero or [`PEER_COUNTS_FLUSH_TICKS`]
    /// ticks have elapsed since the last report (D171).
    pub(crate) fn poll_peer_counts_flush(&mut self, lost: u64, recovered: u64) -> Option<u8> {
        self.ticks_since_peer_counts_flush = self
            .ticks_since_peer_counts_flush
            .saturating_add(1)
            .min(PEER_COUNTS_FLUSH_TICKS);
        if (lost, recovered) == self.reported_peer_counts {
            return None;
        }
        let repairs = self.asked.unwrap_or(0);
        // Never emit a counter-only `Report(0)` when dormant operation is enabled: D166 allows at
        // most one settled `Report(0)` per epoch (`report_to_send`), because an unsolicited second
        // `Report(0)` during `RecvMode::Draining` could race an in-flight `Framing::Wake` from a
        // `SendMode::Waking` server and revert it to `SendMode::Dormant` (D166, D171).
        if repairs == 0 && matches!(self.dormancy, Dormancy::Enabled { .. }) {
            return None;
        }
        let first_nonzero = (self.reported_peer_counts.0 == 0 && lost > 0)
            || (self.reported_peer_counts.1 == 0 && recovered > 0);
        if first_nonzero || self.ticks_since_peer_counts_flush >= PEER_COUNTS_FLUSH_TICKS {
            return Some(repairs);
        }
        None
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
                self.policer.on_wake();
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
            policer: PolicerGuard::default(),
            reported_peer_counts: (0, 0),
            ticks_since_peer_counts_flush: 0,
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

    #[test]
    fn policer_guard_distinguishes_exogenous_loss_from_policer_self_congestion() {
        // Exogenous 23% random loss (L23_loss): baseline 23%, active R=24 recovers 88% (unrec 2.8%)
        // -> must never trigger.
        let mut l23 = PolicerGuard::default();
        assert_eq!(l23.observe(0, 770, 230, 0, 0), None);
        assert_eq!(l23.observe(24, 1540, 460, 202, 750), None);
        assert_eq!(l23.clamp(24), 24);

        // Exogenous 4% loss + policer (P5_p0_A): stays protected at R=4 with 0.4% unrecovered, and
        // clamps to POLICER_EXOGENOUS_CAP_R (4) if a policer burst spikes raw loss to 22%.
        let mut p5 = PolicerGuard::default();
        assert_eq!(p5.observe(0, 960, 40, 0, 0), None);
        assert_eq!(p5.observe(4, 1920, 80, 36, 125), None);
        assert_eq!(p5.clamp(4), 4);
        assert_eq!(
            p5.observe(24, 2700, 300, 156, 875),
            Some(POLICER_EXOGENOUS_CAP_R)
        );
        assert_eq!(p5.clamp(24), POLICER_EXOGENOUS_CAP_R);

        // Zero-loss shallow policer (P1): even when FEC heals 86% of its own self-inflicted drops
        // (unrec = 3.3% <= 4%), raw loss jumping from 4% to 24% triggers displacement and clamps
        // to 0 across POLICER_COOLDOWN_SOURCES (4096) settled sources.
        let mut p1 = PolicerGuard::default();
        assert_eq!(p1.observe(0, 960, 40, 0, 0), None);
        assert_eq!(
            p1.observe(24, 1720, 280, 207, 1000),
            Some(POLICER_EXOGENOUS_CAP_R)
        );
        assert_eq!(p1.clamp(24), POLICER_EXOGENOUS_CAP_R);
        // Stepping down further when asked <= POLICER_EXOGENOUS_CAP_R still displaces clamps to 0.
        assert_eq!(p1.observe(4, 2480, 520, 400, 1200), Some(0));
        assert_eq!(p1.clamp(16), 0);
        assert_eq!(p1.observe(0, 6576, 520, 400, 1200), None);
        assert_eq!(p1.clamp(16), 16);

        // Tight 8 kB policer (P2) with > 10% baseline chop clamps straight to 0 (not 4).
        let mut p2 = PolicerGuard::default();
        assert_eq!(p2.observe(0, 880, 120, 0, 0), None);
        assert_eq!(p2.observe(24, 1630, 370, 110, 500), Some(0));
        assert_eq!(p2.clamp(24), 0);

        // Dormancy Framing::Wake must NOT clear an active policer cooldown.
        let mut loop_state = LoopState::client(true);
        loop_state.asked = Some(24);
        assert_eq!(loop_state.observe_policer(750, 250, 110, 500), Some(0));
        assert_eq!(loop_state.clamp_repairs(24), 0);
        assert_eq!(
            loop_state.on_framing(Framing::Wake),
            FramingAction::ResumeAndReady
        );
        assert_eq!(loop_state.clamp_repairs(24), 0);
    }

    #[test]
    fn policer_guard_clamps_two_consecutive_unpaying_windows_to_zero() {
        // Single transient unpaying blackout window on an Edge4 (4%) line sets `prev_unpaying`
        // without clamping, and a subsequent paying window resets `prev_unpaying` without clamping.
        let mut transient = PolicerGuard::default();
        assert_eq!(transient.observe(0, 960, 40, 0, 0), None);
        assert!(!transient.prev_unpaying());
        assert_eq!(transient.observe(8, 1915, 85, 3, 100), None);
        assert!(transient.prev_unpaying());
        assert_eq!(transient.clamp(8), 8);
        assert_eq!(transient.observe(8, 2875, 125, 39, 225), None);
        assert!(!transient.prev_unpaying());
        assert_eq!(transient.clamp(8), 8);
        // Another single unpaying window after a paying window still must NOT clamp.
        assert_eq!(transient.observe(8, 3830, 170, 42, 325), None);
        assert!(transient.prev_unpaying());
        assert_eq!(transient.clamp(8), 8);

        // Two consecutive unpaying windows (4.5% loss, 33.3 repairs/recovery, < 50% recovered,
        // d_unrec = 42 >= 16, d_rep = 100 >= 64) clamp straight to 0 even from an Edge4 baseline.
        let mut sustained = PolicerGuard::default();
        assert_eq!(sustained.observe(0, 960, 40, 0, 0), None);
        assert_eq!(sustained.observe(24, 1915, 85, 3, 100), None);
        assert!(sustained.prev_unpaying());
        assert_eq!(sustained.observe(24, 2870, 130, 6, 200), Some(0));
        assert!(!sustained.prev_unpaying());
        assert_eq!(sustained.cooldown(), Some((0, POLICER_COOLDOWN_SOURCES)));
        assert_eq!(sustained.clamp(24), 0);

        // Clean-up window (d_lost = 4, d_rec = 4, d_unrec = 0, d_rep = 128) never sets
        // `prev_unpaying`.
        let mut cleanup = PolicerGuard::default();
        assert_eq!(cleanup.observe(0, 996, 4, 0, 0), None);
        assert_eq!(cleanup.observe(8, 1992, 8, 4, 128), None);
        assert!(!cleanup.prev_unpaying());
        assert_eq!(cleanup.observe(8, 2988, 12, 8, 256), None);
        assert!(!cleanup.prev_unpaying());
        assert_eq!(cleanup.clamp(8), 8);

        // Framing::Wake clears a half-armed `prev_unpaying` latch while preserving `cooldown`, and
        // `note_settled_report(0)` from `Epoch::Settling` marks `zero_reported: true` so draining
        // cannot emit a second `Report(0)` in the same epoch (Fresh-Eyes M-1, L-1).
        let mut wake_state = LoopState::client(true);
        wake_state.asked = Some(16);
        assert_eq!(wake_state.observe_policer(960, 40, 0, 0), None);
        assert_eq!(wake_state.observe_policer(1915, 85, 3, 100), None);
        assert!(wake_state.policer.prev_unpaying());
        assert_eq!(
            wake_state.on_framing(Framing::Wake),
            FramingAction::ResumeAndReady
        );
        assert!(!wake_state.policer.prev_unpaying());

        let mut settle_on_clamp = LoopState::client(true);
        settle_on_clamp.asked = Some(24);
        assert!(matches!(settle_on_clamp.epoch(), Epoch::Settling { .. }));
        settle_on_clamp.note_settled_report(0);
        settle_on_clamp.asked = Some(0);
        assert_eq!(
            settle_on_clamp.epoch(),
            Epoch::Settled {
                zero_reported: true
            }
        );
        assert_eq!(settle_on_clamp.report_to_send(Some(0)), None);
    }
}
