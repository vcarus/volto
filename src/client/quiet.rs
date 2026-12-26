//! What a quiet stop waits for: the time of the last chunk or datagram any tunnel or association
//! relayed.
//!
//! Until a quiet stop is asked for, a relay pays one relaxed load per chunk or datagram, and
//! nothing is recorded: the stop's wait starts at the request, and every earlier relay comes before
//! it. After the request, a relay also reads the clock and raises the recorded time with one
//! `fetch_max`.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use tokio::time::{Instant, Sleep};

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
            self.touch_at(Instant::now());
        }
    }

    /// Records a relay at an already-sampled `now`, once a quiet stop is asked for, avoiding a
    /// duplicate `clock_gettime` syscall on paths that already hold `now` (D139).
    pub(crate) fn touch_at(&self, now: Instant) {
        if self.watched.load(Relaxed) {
            // `fetch_max`, so that a relay that read the clock earlier and stores later does not
            // move the time back.
            self.last.fetch_max(self.since_origin(now), Relaxed);
        }
    }

    /// Starts recording, with this moment as the last relay.
    pub(super) fn watch(&self) {
        self.watched.store(true, Relaxed);
        self.touch();
    }

    /// Completes once nothing has been relayed for `quiet`, counted from [`Activity::watch`] at the
    /// earliest, reusing the caller's pinned [`Sleep`] across `select!` cancellations and relay
    /// wakeups so no fresh timer registration is created per loop turn.
    pub(super) async fn quiet_for_using(&self, quiet: Duration, mut sleep: Pin<&mut Sleep>) {
        loop {
            let Some(deadline) = self.deadline(quiet) else {
                std::future::pending::<()>().await;
                return;
            };
            if Instant::now() >= deadline {
                return;
            }
            // Only reset when the target deadline actually moved so a cancelled `select!` turn
            // with no new relay keeps the existing timer wheel entry untouched.
            if sleep.deadline() != deadline {
                sleep.as_mut().reset(deadline);
            }
            sleep.as_mut().await;
        }
    }

    /// Completes once nothing has been relayed for `quiet`, counted from [`Activity::watch`] at the
    /// earliest.
    #[cfg(test)]
    pub(super) async fn quiet_for(&self, quiet: Duration) {
        let sleep = std::pin::pin!(tokio::time::sleep_until(Instant::now()));
        self.quiet_for_using(quiet, sleep).await;
    }

    /// Computes the quiet deadline without panicking on extreme `quiet` durations or `Instant`
    /// overflow.
    fn deadline(&self, quiet: Duration) -> Option<Instant> {
        let offset = Duration::from_nanos(self.last.load(Relaxed)).saturating_add(quiet);
        self.origin.checked_add(offset)
    }

    /// The nanoseconds from `origin` to `now`. A u64 holds 584 years of them.
    fn since_origin(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.origin).as_nanos()).unwrap_or(u64::MAX)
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

    /// An instant before `origin` saturates to zero instead of panicking.
    #[tokio::test(start_paused = true)]
    async fn since_origin_saturates_for_instant_before_origin() {
        let before = Instant::now();
        tokio::time::advance(Duration::from_secs(5)).await;
        let activity = Activity::new();
        assert_eq!(activity.since_origin(before), 0);
    }

    /// Reusing a single pinned `Sleep` across `select!` cancellations still waits until the full
    /// `QUIET` window after the final touch.
    #[tokio::test(start_paused = true)]
    async fn quiet_for_using_reuses_pinned_sleep_across_cancellations() {
        let activity = Activity::new();
        let asked = Instant::now();
        activity.watch();
        let sleep = tokio::time::sleep_until(Instant::now());
        tokio::pin!(sleep);

        // Cancel halfway through without touching; deadline must remain unchanged.
        tokio::select! {
            () = activity.quiet_for_using(QUIET, sleep.as_mut()) => {
                panic!("quiet_for_using completed early");
            }
            () = tokio::time::sleep(QUIET / 2) => {}
        }
        assert_eq!(sleep.deadline(), asked + QUIET);

        // Touch on a second cancellation and confirm the reused sleep advances to the new end.
        tokio::select! {
            () = activity.quiet_for_using(QUIET, sleep.as_mut()) => {
                panic!("quiet_for_using completed early");
            }
            () = tokio::time::sleep(Duration::from_secs(5)) => {
                activity.touch();
            }
        }
        let last_touch = Instant::now();
        activity.quiet_for_using(QUIET, sleep.as_mut()).await;
        assert_eq!(Instant::now(), last_touch + QUIET);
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

    /// `touch_at` ignores timestamps while unwatched, records an already-sampled `now` once
    /// watched, and never moves the recorded timestamp backward when given an earlier instant.
    #[tokio::test(start_paused = true)]
    async fn touch_at_respects_watched_flag_and_monotonic_max() {
        let activity = Activity::new();
        tokio::time::advance(QUIET).await;
        // A future-dated timestamp while unwatched must not be recorded.
        activity.touch_at(Instant::now() + QUIET * 4);
        assert_eq!(activity.last.load(Relaxed), 0);

        let asked = Instant::now();
        activity.watch();
        let at_watch = activity.last.load(Relaxed);
        assert!(at_watch > 0);

        tokio::time::advance(Duration::from_secs(10)).await;
        let sampled = Instant::now();
        activity.touch_at(sampled);
        let after_sampled = activity.last.load(Relaxed);
        assert_eq!(after_sampled, activity.since_origin(sampled));

        // Passing an older timestamp must not move `last` backward.
        activity.touch_at(asked);
        assert_eq!(activity.last.load(Relaxed), after_sampled);

        activity.quiet_for(QUIET).await;
        assert_eq!(Instant::now(), sampled + QUIET);
    }
}
