//! Pure retry, outage, and connection-slot state types for [`super::Link`].

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::super::sleep::SleepRule;
use super::super::stall::StallRule;
use crate::h3api::ClientConnection;
use crate::quic::clocks::{ClockPoint, MEASURABLE_SLEEP, Reading};
use crate::quicapi;

/// The wait after a failed attempt before the next one, unless a path event has come since the
/// failed attempt began ([`crate::quic::ClientEndpoint::path_events`]), or the machine has slept
/// since it began: then the next attempt starts at once.
pub(crate) const FIRST_RETRY_DELAY: Duration = Duration::from_millis(500);

/// The longest wait between attempts. Each failure doubles the wait up to this. A success resets
/// it, and so do a path event and a sleep.
pub(crate) const LAST_RETRY_DELAY: Duration = Duration::from_secs(10);

/// Next clean backoff delay on the retry ladder, doubling `before` up to [`LAST_RETRY_DELAY`] or
/// starting at [`FIRST_RETRY_DELAY`] when no prior delay held.
pub(crate) fn next_retry_delay(before: Option<Duration>) -> Duration {
    before.map_or(FIRST_RETRY_DELAY, |delay| {
        delay.saturating_mul(2).min(LAST_RETRY_DELAY)
    })
}

/// Inclusive jitter window (`60%..=100%`) for a retry backoff `delay`.
pub(crate) fn retry_jitter_bounds(delay: Duration) -> (Duration, Duration) {
    (delay.saturating_mul(3) / 5, delay)
}

/// The connection and the record of failed attempts.
#[derive(Default)]
pub(crate) enum State {
    /// No active connection and no active outage (initial state or after GOAWAY / close).
    #[default]
    Idle,
    /// An active connection with its sleep and stall rules.
    Connected(Current),
    /// A run of failed attempts since the last attempt that succeeded.
    Failing {
        outage: Outage,
        /// The reason of the last failure that was logged. A failure with the same reason is not
        /// logged again until an attempt succeeds.
        logged: String,
        /// The wait after a failed attempt, or `None` after an `Asker::Start` failure or once the
        /// wait has been cleared.
        retry: Option<Retry>,
    },
}

impl State {
    /// Gives `asker` no connection. A request is counted against the run of failures.
    pub(crate) fn refuse(&mut self, asker: Asker) -> Option<Arc<ClientConnection>> {
        if asker == Asker::Request
            && let Self::Failing { outage, .. } = self
        {
            outage.refused = outage.refused.saturating_add(1);
        }
        None
    }

    pub(super) fn outage(&self) -> Option<Outage> {
        match self {
            Self::Failing { outage, .. } => Some(*outage),
            Self::Idle | Self::Connected(_) => None,
        }
    }

    /// Drops any retry wait that no longer holds and returns whether a wait is still active now.
    pub(crate) fn retry_waiting(&mut self, path_events: u64, now: Reading) -> bool {
        let Self::Failing { retry, .. } = self else {
            return false;
        };
        *retry = retry.filter(|wait| wait.holds(path_events, now));
        retry.is_some_and(|wait| Instant::now() < wait.at)
    }

    /// Records a failed attempt and returns `Some(reason)` when the failure should be logged.
    pub(crate) fn record_failure(
        &mut self,
        asker: Asker,
        path_events: u64,
        began: Reading,
        reason: String,
    ) -> Option<&str> {
        match self {
            Self::Failing {
                outage,
                logged,
                retry,
            } => {
                if asker == Asker::Request {
                    *retry = Some(Retry::after(*retry, path_events, began));
                }
                outage.attempts = outage.attempts.saturating_add(1);
                if *logged != reason {
                    *logged = reason;
                    Some(logged.as_str())
                } else {
                    None
                }
            }
            Self::Idle | Self::Connected(_) => {
                let retry =
                    (asker == Asker::Request).then(|| Retry::after(None, path_events, began));
                *self = Self::Failing {
                    outage: Outage {
                        since: Instant::now(),
                        attempts: 1,
                        refused: 0,
                    },
                    logged: reason,
                    retry,
                };
                let Self::Failing { logged, .. } = self else {
                    unreachable!("just assigned Failing");
                };
                Some(logged.as_str())
            }
        }
    }

    #[cfg(test)]
    pub(super) fn current(&self) -> Option<&Current> {
        match self {
            Self::Connected(current) => Some(current),
            Self::Idle | Self::Failing { .. } => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn logged(&self) -> Option<&str> {
        match self {
            Self::Failing { logged, .. } => Some(logged.as_str()),
            Self::Idle | Self::Connected(_) => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn retry_delay(&self) -> Option<Duration> {
        match self {
            Self::Failing { retry, .. } => retry.map(|wait| wait.delay),
            Self::Idle | Self::Connected(_) => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn outage_counts(&self) -> Option<(u64, u64)> {
        match self {
            Self::Failing { outage, .. } => Some((outage.attempts, outage.refused)),
            Self::Idle | Self::Connected(_) => None,
        }
    }
}

/// The connection new tunnels go to, the sleep rule that may close it, and the stall rule that may
/// hand new requests to a replacement connection, stored and cleared together.
pub(crate) struct Current {
    pub(super) connection: Arc<ClientConnection>,
    pub(super) rule: Arc<SleepRule>,
    pub(super) stall: Arc<StallRule>,
}

/// The wait after a failed attempt. It holds only while the endpoint's count of path events has not
/// moved and the machine has not slept since the attempt began, because a failure says nothing
/// about a path that came after it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Retry {
    /// When the next attempt may start.
    pub(super) at: Instant,
    /// The wait that came before it.
    pub(super) delay: Duration,
    /// The endpoint's count of path events when the failed attempt began.
    path_events: u64,
    /// The clocks when the failed attempt began.
    began: Reading,
}

impl Retry {
    /// The wait after an attempt that began at `began`, with the endpoint's count of path events at
    /// `path_events`, and has failed now: twice `before`, the wait that held when the attempt
    /// began, up to [`LAST_RETRY_DELAY`], or [`FIRST_RETRY_DELAY`] when none held. `delay` tracks
    /// the clean doubling ladder so repeated doublings do not drift, while `at` draws uniformly
    /// from `60%..=100%` of `delay`.
    pub(super) fn after(before: Option<Self>, path_events: u64, began: Reading) -> Self {
        let delay = next_retry_delay(before.map(|retry| retry.delay));
        let (min_wait, max_wait) = retry_jitter_bounds(delay);
        let wait = crate::jitter::between(min_wait, max_wait);
        Self {
            at: saturating_deadline(Instant::now(), wait),
            delay,
            path_events,
            began,
        }
    }

    /// Whether the wait still holds when the endpoint's count of path events is `path_events` and
    /// the clocks read `now`.
    fn holds(&self, path_events: u64, now: Reading) -> bool {
        retry_holds_points(self.path_events, path_events, self.began, now)
    }
}

/// Whether a failed-attempt retry wait recorded at `(retry_events, began)` still holds at
/// `(current_events, now)` (D141, D169).
fn retry_holds_points<R: ClockPoint>(
    retry_events: u64,
    current_events: u64,
    began: R,
    now: R,
) -> bool {
    retry_events == current_events && began.slept_until(now) < MEASURABLE_SLEEP
}

/// What asks the link for a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asker {
    /// A tunnel or a UDP flow.
    Request,
    /// The client as it starts to serve ([`super::Link::open_at_start`]).
    Start,
}

/// A run of failed attempts, which the next connection's line and the line written at the stop
/// report.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Outage {
    /// When the first attempt of the run failed.
    since: Instant,
    /// The attempts of the run, all failed.
    pub(in crate::client) attempts: u64,
    /// The requests that got no connection during the run.
    pub(in crate::client) refused: u64,
}

impl Outage {
    /// The whole seconds from the first failure of the run to now.
    pub(in crate::client) fn seconds(&self) -> u64 {
        self.since.elapsed().as_secs()
    }
}

/// The step of an attempt, named on the line its failure writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Step {
    /// Asking Surge for the address of the server's name and the interface to send through.
    #[default]
    Lookup,
    /// Moving the endpoint to the server's address.
    Retarget,
    /// The QUIC handshake until the server's answer has been read: its TLS ServerHello and the
    /// extensions after it, which name the protocol.
    Answer,
    /// The rest of the QUIC handshake: the server's certificate, its check, and the end of TLS.
    Handshake,
    /// The HTTP/3 handshake: opening this end's control stream and QPACK streams. It does not wait
    /// for the server's SETTINGS.
    Http3,
}

impl Step {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Lookup => "lookup",
            Self::Retarget => "retarget",
            Self::Answer => "answer",
            Self::Handshake => "handshake",
            Self::Http3 => "h3",
        }
    }
}

/// How far an attempt has come, read when it fails or runs out of time.
pub(super) struct Progress {
    pub(super) step: Step,
    /// The first flights the attempt has sent.
    pub(super) flights: usize,
    /// The QUIC connection, once the QUIC handshake has completed.
    pub(super) quic: Option<quicapi::Connection>,
}

/// An attempt that failed.
pub(super) struct Failed {
    pub(super) error: anyhow::Error,
    pub(super) step: Step,
    /// The first flights the attempt sent.
    pub(super) flights: usize,
    /// What the attempt's QUIC connection received from the server: datagrams and bytes. `None`
    /// before the QUIC handshake completed, since quinn gives no counts for a handshake in
    /// progress.
    pub(super) received: Option<(u64, u64)>,
}

/// Returns `now + duration` clamped to a representable future `Instant` via halving fallback so
/// retry deadlines neither panic on overflow nor collapse to an already-elapsed `now`.
fn saturating_deadline(now: Instant, duration: Duration) -> Instant {
    let mut step = duration;
    while !step.is_zero() {
        if let Some(deadline) = now.checked_add(step) {
            return deadline;
        }
        step /= 2;
    }
    now
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturating_deadline_clamps_overflow_to_far_future_without_panicking() {
        let now = Instant::now();
        assert_eq!(saturating_deadline(now, Duration::ZERO), now);
        assert_eq!(
            saturating_deadline(now, FIRST_RETRY_DELAY),
            now.checked_add(FIRST_RETRY_DELAY)
                .expect("FIRST_RETRY_DELAY fits in Instant")
        );
        assert!(saturating_deadline(now, Duration::MAX) > now);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use std::time::Duration;

    use super::retry_holds_points;
    use crate::quic::clocks::{ClockPoint, MEASURABLE_SLEEP, TickReading};

    fn any_duration() -> Duration {
        let secs: u64 = kani::any();
        let nanos: u32 = kani::any();
        kani::assume(nanos < 1_000_000_000);
        Duration::new(secs, nanos)
    }

    /// Proves across all `2^128` `(retry_events, current_events)` pairs (including `u64::MAX -> 0`
    /// wraparound) and full-range `0..=Duration::MAX` [`TickReading`] pairs that
    /// [`retry_holds_points`] holds iff `retry_events == current_events` and
    /// `began.slept_until(now) < MEASURABLE_SLEEP` (D141, D169).
    #[kani::proof]
    fn proof_retry_holds_path_events_wraparound_and_sleep_threshold() {
        let retry_events: u64 = kani::any();
        let current_events: u64 = kani::any();

        let began_awake = any_duration();
        let now_awake = any_duration();
        let began_has_total: bool = kani::any();
        let now_has_total: bool = kani::any();
        let began_total = if began_has_total {
            Some(any_duration())
        } else {
            None
        };
        let now_total = if now_has_total {
            Some(any_duration())
        } else {
            None
        };

        let began = TickReading {
            awake: began_awake,
            total: began_total,
        };
        let now = TickReading {
            awake: now_awake,
            total: now_total,
        };

        let holds = retry_holds_points(retry_events, current_events, began, now);
        let slept = began.slept_until(now);
        assert!(holds == (retry_events == current_events && slept < MEASURABLE_SLEEP));

        // Any single path-event increment (including `u64::MAX -> 0` wraparound) breaks the wait.
        let bumped = retry_events.wrapping_add(1);
        assert!(!retry_holds_points(retry_events, bumped, began, now));

        // Without a sleep-counting clock on either side, sleep is zero so event equality decides.
        if began_total.is_none() || now_total.is_none() {
            assert!(slept == Duration::ZERO);
            assert!(holds == (retry_events == current_events));
        }
    }
}
