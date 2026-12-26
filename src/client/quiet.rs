//! What a quiet stop waits for: the time of the last chunk or datagram any tunnel or association
//! relayed.
//!
//! Until a quiet stop is asked for, a relay pays one relaxed load per chunk or datagram, and
//! nothing is recorded: the stop's wait starts at the request, and every earlier relay comes before
//! it. After the request, a relay also reads the clock and raises the recorded time with one
//! `fetch_max`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use tokio::time::Instant;

/// When the tunnels and associations last relayed something, once a quiet stop is asked for.
pub(super) struct Activity {
    /// The origin of `last`.
    origin: Instant,
    /// Whether a quiet stop was asked for.
    watched: AtomicBool,
    /// Nanoseconds from `origin` to the last relay, or to the request when nothing came after it.
    last: AtomicU64,
}

impl Activity {
    /// A record with no quiet stop asked for.
    pub(super) fn new() -> Self {
        Self {
            origin: Instant::now(),
            watched: AtomicBool::new(false),
            last: AtomicU64::new(0),
        }
    }

    /// Records a relay at this moment, once a quiet stop is asked for.
    pub(super) fn touch(&self) {
        if self.watched.load(Relaxed) {
            // `fetch_max`, so that a relay that read the clock earlier and stores later does not
            // move the time back.
            self.last
                .fetch_max(self.since_origin(Instant::now()), Relaxed);
        }
    }

    /// Starts recording, with this moment as the last relay.
    pub(super) fn watch(&self) {
        self.watched.store(true, Relaxed);
        self.touch();
    }

    /// Completes once nothing has been relayed for `quiet`, counted from [`Activity::watch`] at the
    /// earliest.
    pub(super) async fn quiet_for(&self, quiet: Duration) {
        let Some(deadline) = self.deadline(quiet) else {
            std::future::pending::<()>().await;
            return;
        };
        if Instant::now() >= deadline {
            return;
        }
        // Reuse one stack-pinned Sleep across relay wakeups instead of registering a fresh timer on
        // each loop iteration.
        let mut sleep = std::pin::pin!(tokio::time::sleep_until(deadline));
        loop {
            sleep.as_mut().await;
            let Some(next) = self.deadline(quiet) else {
                std::future::pending::<()>().await;
                return;
            };
            if Instant::now() >= next {
                return;
            }
            sleep.as_mut().reset(next);
        }
    }

    /// Computes the quiet deadline without panicking on extreme `quiet` durations or `Instant`
    /// overflow.
    fn deadline(&self, quiet: Duration) -> Option<Instant> {
        let offset = Duration::from_nanos(self.last.load(Relaxed)).saturating_add(quiet);
        self.origin.checked_add(offset)
    }

    /// The nanoseconds from `origin` to `now`. A u64 holds 584 years of them.
    fn since_origin(&self, now: Instant) -> u64 {
        u64::try_from(now.duration_since(self.origin).as_nanos()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUIET: Duration = Duration::from_secs(30);

    /// With nothing relayed after the request, the wait ends `QUIET` after it. A relay before the
    /// request does not count.
    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_quiet_after_the_request() {
        let activity = Activity::new();
        tokio::time::advance(QUIET).await;
        activity.touch();
        tokio::time::advance(QUIET / 2).await;
        let asked = Instant::now();
        activity.watch();
        activity.quiet_for(QUIET).await;
        assert_eq!(Instant::now(), asked + QUIET);
    }

    /// A relay after the request moves the end to `QUIET` after that relay, and not earlier.
    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_quiet_after_the_last_relay() {
        let activity = Activity::new();
        let asked = Instant::now();
        activity.watch();
        let relays = async {
            for _ in 0..3 {
                tokio::time::sleep(QUIET / 2).await;
                activity.touch();
            }
        };
        tokio::join!(activity.quiet_for(QUIET), relays);
        assert_eq!(Instant::now(), asked + QUIET / 2 * 3 + QUIET);
    }

    /// Multiple uneven wakeups reset the pinned timer accurately to `QUIET` after the final touch.
    #[tokio::test(start_paused = true)]
    async fn multi_wakeup_sleep_reset_tracks_the_final_relay() {
        let activity = Activity::new();
        let asked = Instant::now();
        activity.watch();
        let relays = async {
            for delay in [
                Duration::from_secs(20),
                Duration::from_secs(25),
                Duration::from_secs(10),
                Duration::from_secs(29),
            ] {
                tokio::time::sleep(delay).await;
                activity.touch();
            }
        };
        tokio::join!(activity.quiet_for(QUIET), relays);
        assert_eq!(
            Instant::now(),
            asked + Duration::from_secs(20 + 25 + 10 + 29) + QUIET
        );
    }

    /// Extreme `quiet` durations saturate instead of panicking on `Duration` or `Instant` overflow.
    #[tokio::test(start_paused = true)]
    async fn huge_quiet_duration_does_not_overflow_or_panic() {
        let activity = Activity::new();
        tokio::time::advance(Duration::from_secs(5)).await;
        activity.watch();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), activity.quiet_for(Duration::MAX))
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(
                Duration::from_secs(1),
                activity.quiet_for(Duration::MAX - Duration::from_nanos(1)),
            )
            .await
            .is_err()
        );
    }
}
