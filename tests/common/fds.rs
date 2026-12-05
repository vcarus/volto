//! Counting the file descriptors this process holds.
//!
//! Two binaries prove that nothing leaks one -- `it_os_faults`, over a burst of
//! requests that each fail on a different exhausted resource, and `it_soak`, over
//! a long run of tunnels that all succeed.
//!
//! A leaf module reached with `#[path = "common/fds.rs"] mod fds;` rather than an
//! item in [`super`], the way `common/alloc.rs` already is for the three binaries
//! that count allocations. Nothing here has anything to do with a running server:
//! it is a directory listing about this process, it uses the standard library and
//! one `tokio::time::sleep`, and keeping it out of `common/mod.rs` is what lets a
//! future binary ask the question without linking rcgen, quinn and rustls to get
//! an answer (D66).

#![allow(dead_code)] // Each of these binaries uses a subset of this.

use std::time::Duration;

/// The descriptors this process holds, if the platform will say.
///
/// `/dev/fd` on macOS and `/proc/self/fd` on Linux are the same directory under
/// two names: one entry per open descriptor of the calling process. Linux CI
/// and the macOS dev host both have one, so the assertion is never skipped
/// where it is judged; anywhere else it returns `None` and the caller says so
/// rather than passing quietly. Reading it needs a descriptor of its own, so it
/// is only ever called with the budget intact.
fn open_fds() -> Option<usize> {
    let listing = if cfg!(target_os = "macos") {
        "/dev/fd"
    } else {
        "/proc/self/fd"
    };

    std::fs::read_dir(listing)
        .ok()
        .map(std::iter::Iterator::count)
}

/// [`open_fds`] once the descriptors a just-finished request or tunnel owned are
/// gone.
///
/// Work is over from the client's point of view as soon as it has read the
/// server's answer; the server task that owned anything is finished a scheduling
/// turn or two later. Sampling the moment the client is done would therefore
/// count descriptors that are on their way out, and would count a different
/// number of them each run. The lowest of the samples is the steady state;
/// anything above it is that tail.
///
/// A reading is taken at once and then one per `interval`, up to
/// [`MOST_SAMPLES`] of them. It stops early at the first sample that reads the
/// same as the one before it: what drains in a scheduling turn or two has
/// drained by then. A caller whose descriptors take longer than one interval
/// to go uses [`settled_fds_after`] instead.
///
/// `interval` is how long to leave between samples, and is the caller's because
/// what has to drain differs: a refused request's descriptors are gone almost at
/// once, while a tunnel's target socket takes the longer of the two.
pub async fn settled_fds(interval: Duration) -> Option<usize> {
    settled_fds_after(interval, 1).await
}

/// The most samples [`settled_fds`] takes after its first reading.
pub const MOST_SAMPLES: usize = 8;

/// [`settled_fds`], which may stop early only from the sample numbered
/// `floor` on.
///
/// For descriptors that go in steps over more than one interval, such as a
/// closed QUIC connection's, which goes once its draining period ends: two
/// equal readings taken during the drain would otherwise end the count above
/// the steady state. The floor is capped at [`MOST_SAMPLES`].
pub async fn settled_fds_after(interval: Duration, floor: usize) -> Option<usize> {
    let mut previous = open_fds()?;
    let mut lowest = previous;

    for sample in 1..=MOST_SAMPLES {
        tokio::time::sleep(interval).await;
        let reading = open_fds()?;
        lowest = lowest.min(reading);
        if sample >= floor && reading == previous {
            break;
        }
        previous = reading;
    }

    Some(lowest)
}
