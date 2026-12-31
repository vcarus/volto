//! Two clocks of the client, read together, to tell how long the machine slept.
//!
//! Every timer of the client runs on tokio's clock, which is std's `Instant`, and that clock does
//! not run while the machine sleeps. On macOS std reads `CLOCK_UPTIME_RAW`, which clock_gettime(3)
//! describes as a clock "that does not increment while the system is asleep". On Linux std reads
//! `CLOCK_MONOTONIC`, which by clock_gettime(2) does not count the time the system is suspended.
//! So quinn's idle timer, its keep-alive and its probe timeouts stop during a sleep. The server's
//! clock runs on.
//!
//! A [`Reading`] holds tokio's clock and a second clock that does count a sleep. On macOS that is
//! `CLOCK_MONOTONIC`, which clock_gettime(3) says "will continue to increment while the system is
//! asleep". On Linux it is `CLOCK_BOOTTIME`, which by clock_gettime(2) is `CLOCK_MONOTONIC` with
//! the time the system is suspended added. From one reading to a later one, the second clock's
//! advance is the time that passed, and its advance past tokio's clock is the time the machine
//! slept. On other systems no second clock is read: the time that passed is tokio's, and the time
//! slept is zero.
//!
//! The two clocks of macOS are not adjusted alike. clock_gettime(3) describes `CLOCK_MONOTONIC_RAW`
//! as "unaffected by frequency or time adjustments", in contrast with `CLOCK_MONOTONIC`, so
//! `CLOCK_MONOTONIC` may follow them, and `CLOCK_UPTIME_RAW` is in the manner of the raw clock. A
//! frequency adjustment moves the two apart by at most some hundreds of parts per million, which is
//! milliseconds over the minutes between the readings compared. A forward step of the second clock
//! reads as time slept. A step of 1 s or more ends the wait after a failed attempt, so the next
//! request makes an attempt at once. A step of 10 s or more closes the open connection once the
//! silence it falls in, step included, reaches 30 s, at once when the step and the time since the
//! last receive add up to 30 s, which costs its tunnels and the next request a new handshake
//! (`client::sleep`). A step of 20 s or more fails an attempt in progress (`client::link`).
//!
//! The link reads the clocks where a decision needs them, and the outermost layer of each socket
//! reads them at each receive call that brings a datagram of an established connection
//! (`received`).

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

/// The least time slept that counts as a sleep, for the wait after a failed attempt. Under it, the
/// second clock's advance past tokio's is the drift of a frequency adjustment and the moment
/// between the two calls of a reading, both far under a second.
pub(crate) const MEASURABLE_SLEEP: Duration = Duration::from_secs(1);

/// The least sleep, summed over a silence, for which the sleep rule closes a connection and the
/// receive layer records the silence: the keep-alive interval. The rule exists because quinn's idle
/// timer does not count sleep. That timer runs from the first send after the last receive, so awake
/// it is already up to one interval late, and a shorter sleep makes it late by less than that.
pub(crate) const SLEEP_IN_A_SILENCE: Duration = super::transport::CLIENT_KEEP_ALIVE_INTERVAL;

/// Pure `Duration`-based elapsed-time delta shared by [`Reading`] and `TickReading` (D169).
pub(crate) fn passed_between(
    awake_delta: Duration,
    before_total: Option<Duration>,
    after_total: Option<Duration>,
) -> Duration {
    match (before_total, after_total) {
        (Some(before), Some(after)) => after.saturating_sub(before).max(awake_delta),
        _ => awake_delta,
    }
}

/// Pure `Duration`-based sleep delta shared by [`Reading`] and `TickReading` (D169).
pub(crate) fn slept_between(
    awake_delta: Duration,
    before_total: Option<Duration>,
    after_total: Option<Duration>,
) -> Duration {
    passed_between(awake_delta, before_total, after_total).saturating_sub(awake_delta)
}

/// Common interface over [`Reading`] (runtime `Instant`) and `TickReading` (zero-syscall
/// `Duration` ticks) so `client::sleep` logic is shared verbatim with Kani proofs (D169).
pub(crate) trait ClockPoint: Copy {
    /// Whether `self`'s awake clock is strictly later than `other`'s.
    fn awake_is_after(self, other: Self) -> bool;

    /// Total time passed from `self` to `later`, sleep included.
    fn passed_until(self, later: Self) -> Duration;

    /// Time the machine slept from `self` to `later`.
    fn slept_until(self, later: Self) -> Duration;
}

/// Zero-syscall clock reading expressed as `Duration` ticks from an arbitrary origin, used by Kani
/// proofs and exhaustive BFS model checks over `clocks`, `received`, and `client::sleep` (D169).
#[cfg(any(test, kani))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TickReading {
    /// Awake clock offset from an arbitrary origin.
    pub(crate) awake: Duration,
    /// Total clock offset (including sleep), or `None` when no second clock is available.
    pub(crate) total: Option<Duration>,
}

#[cfg(any(test, kani))]
impl ClockPoint for TickReading {
    fn awake_is_after(self, other: Self) -> bool {
        self.awake > other.awake
    }

    fn passed_until(self, later: Self) -> Duration {
        passed_between(
            later.awake.saturating_sub(self.awake),
            self.total,
            later.total,
        )
    }

    fn slept_until(self, later: Self) -> Duration {
        slept_between(
            later.awake.saturating_sub(self.awake),
            self.total,
            later.total,
        )
    }
}

/// One reading of the two clocks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reading {
    /// The clock that stops while the machine sleeps: tokio's.
    awake: Instant,
    /// The clock that runs while the machine sleeps, from its own origin. `None` on a system where
    /// none is read.
    total: Option<Duration>,
}

impl Reading {
    /// A reading made of `awake` and `total`.
    pub(crate) fn new(awake: Instant, total: Option<Duration>) -> Self {
        Self { awake, total }
    }

    /// Tokio's clock at this reading.
    pub(crate) fn awake(self) -> Instant {
        self.awake
    }

    /// The time from this reading to `later`, sleep included: the second clock's advance, or
    /// tokio's when either reading has no second clock.
    pub(crate) fn passed_until(self, later: Self) -> Duration {
        passed_between(
            later.awake.saturating_duration_since(self.awake),
            self.total,
            later.total,
        )
    }

    /// The time the machine slept from this reading to `later`. Zero when either reading has no
    /// second clock.
    pub(crate) fn slept_until(self, later: Self) -> Duration {
        slept_between(
            later.awake.saturating_duration_since(self.awake),
            self.total,
            later.total,
        )
    }
}

impl ClockPoint for Reading {
    fn awake_is_after(self, other: Self) -> bool {
        self.awake() > other.awake()
    }

    fn passed_until(self, later: Self) -> Duration {
        Reading::passed_until(self, later)
    }

    fn slept_until(self, later: Self) -> Duration {
        Reading::slept_until(self, later)
    }
}

/// Where readings come from: the system's two clocks, or a test's.
pub(crate) trait Clocks: Send + Sync {
    /// Reads both clocks.
    fn read(&self) -> Reading;
}

/// The system's two clocks, as the module documentation names them.
pub(crate) struct SystemClocks;

impl SystemClocks {
    /// The system's clocks, shared.
    pub(crate) fn shared() -> Arc<dyn Clocks> {
        Arc::new(Self)
    }
}

impl Clocks for SystemClocks {
    fn read(&self) -> Reading {
        Reading::new(Instant::now(), counts_sleep())
    }
}

/// The clock that runs while the machine sleeps, on Apple platforms.
#[cfg(target_vendor = "apple")]
fn counts_sleep() -> Option<Duration> {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    Duration::try_from(now).ok()
}

/// The clock that runs while the machine sleeps, on Linux.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn counts_sleep() -> Option<Duration> {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::try_from(now).ok()
}

/// No clock is read on another system, so no sleep is ever seen there.
#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
fn counts_sleep() -> Option<Duration> {
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Mutex, PoisonError};

    use super::*;

    /// A test's clocks: tokio's clock, ahead by the awake time the test adds, and a second clock
    /// that runs ahead of that by the sleeps the test adds.
    pub(crate) struct TestClocks {
        /// The second clock's origin, on tokio's clock.
        origin: Instant,
        /// The awake time and the sleeps the test added.
        added: Mutex<(Duration, Duration)>,
    }

    impl TestClocks {
        /// Clocks that have not slept.
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self {
                origin: Instant::now(),
                added: Mutex::default(),
            })
        }

        /// Has the machine sleep for `duration`: the second clock moves, tokio's does not.
        pub(crate) fn sleep(&self, duration: Duration) {
            self.added.lock().unwrap_or_else(PoisonError::into_inner).1 += duration;
        }

        /// Has `duration` of awake time pass: both clocks move. Only the readings move; tokio's
        /// timers, quinn's among them, do not.
        pub(crate) fn pass(&self, duration: Duration) {
            self.added.lock().unwrap_or_else(PoisonError::into_inner).0 += duration;
        }
    }

    impl Clocks for TestClocks {
        fn read(&self) -> Reading {
            let (passed, slept) = *self.added.lock().unwrap_or_else(PoisonError::into_inner);
            let awake = Instant::now() + passed;
            Reading::new(awake, Some(awake.duration_since(self.origin) + slept))
        }
    }

    /// A reading `awake` seconds after `origin` on tokio's clock, with the second clock `slept`
    /// seconds ahead.
    pub(crate) fn at(origin: Instant, awake: u64, slept: u64) -> Reading {
        let awake = Duration::from_secs(awake);
        Reading::new(origin + awake, Some(awake + Duration::from_secs(slept)))
    }

    /// The time slept is what the second clock gained over tokio's, and nothing without a second
    /// clock. The time passed is the second clock's advance, and tokio's without one.
    #[test]
    fn the_time_slept_is_the_gain_of_the_second_clock() {
        let origin = Instant::now();
        let secs = Duration::from_secs;
        assert_eq!(at(origin, 0, 0).slept_until(at(origin, 10, 0)), secs(0));
        assert_eq!(at(origin, 0, 0).slept_until(at(origin, 10, 29)), secs(29));
        assert_eq!(at(origin, 5, 3).slept_until(at(origin, 6, 40)), secs(37));
        assert_eq!(at(origin, 5, 3).passed_until(at(origin, 6, 40)), secs(38));
        // A second clock behind tokio's, which a test of tokio's paused clock makes.
        assert_eq!(at(origin, 0, 5).slept_until(at(origin, 1, 0)), secs(0));
        assert_eq!(at(origin, 0, 5).passed_until(at(origin, 1, 0)), secs(1));
        let none = Reading::new(origin + secs(10), None);
        assert_eq!(at(origin, 0, 0).slept_until(none), secs(0));
        assert_eq!(none.slept_until(at(origin, 20, 100)), secs(0));
        assert_eq!(none.passed_until(at(origin, 20, 100)), secs(10));
    }
}
