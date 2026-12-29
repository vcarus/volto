//! Request routing, the per-connection context, and the tunnel implementations.
//!
//! Each concern of this module's own is a file, and its items are re-exported from here so that
//! `tunnel::admit_target` and `tunnel::Context` stay the paths the rest of the crate uses:
//!
//! * `request`: how a request is routed, and the host and port rules of both routes.
//! * `context`: the per-connection context, its configuration generation, its failed setups and its
//!   authentication failure buckets.
//! * `resolve`: a target's name resolution, under its budget and family preference.
//! * `walk`: the staggered walk over a target's addresses (D128).
//! * `slow`: the process's table of target addresses that recently did not answer (D134).
//! * `admit`: the destination policy applied to a target before it is dialled.
//! * `status`: refusals and the RFC 9209 vocabulary they are written in.
//! * `quota`: the per-connection tunnel budget and the guards that spend it.
//! * `progress`: the wait at the end of either tunnel kind for the client's acknowledgement, and
//!   its bound, whether the client still acknowledges what its connection sends.
//! * `lab`, in tests only: the stand-in resolver and dialler those tests share.
//!
//! The two tunnel kinds are the public modules [`tcp`] and [`udp`].

pub(crate) mod admit;
mod context;
#[cfg(test)]
mod lab;
mod progress;
mod quota;
mod request;
mod resolve;
mod slow;
mod status;
pub mod tcp;
pub mod udp;
mod walk;

use std::time::Duration;

pub(crate) use admit::{Admitted, admit_target, usable_addresses};
pub(crate) use context::{AuthCap, Context, FailedSetups, Generation, Shares};
#[cfg(doc)]
pub(crate) use quota::Quota;
pub(crate) use quota::{Pending, Slot};
#[cfg(kani)]
pub(crate) use request::JUDGED_CONNECTION_SPECIFIC_FIELDS;
pub use request::connection_specific_field;
pub(crate) use request::{
    MAX_HOST_LEN, Route, connection_specific_index, first_connection_specific, parse_host,
    parse_port, parse_reg_name_host, route,
};
#[cfg(test)]
pub(crate) use resolve::resolve_within;
pub(crate) use slow::SlowAddresses;
pub use slow::{SLOW_ADDRESS_CAPACITY, SLOW_ADDRESS_LIFETIME};
pub(crate) use status::ProxyError;
pub(crate) use status::{
    ResolveFailure, Unreachable, accept_then_close, refuse, refuse_because, refuse_unreachable,
    refuse_with, respond,
};
pub use udp::budget::CONNECTION_UNANSWERED_MULTIPLIER;
pub use walk::{
    CONNECT_ATTEMPT_DELAY, MAX_ATTEMPTS_IN_FLIGHT, REMEMBERED_ATTEMPT_DELAY,
    SINGLE_ADDRESS_RETRY_DELAY,
};
#[cfg(test)]
pub(crate) use walk::{Later, first_reachable};
pub(crate) use walk::{first_reachable_then, later_addresses, no_spare_slot, nothing_remembered};

/// One poll on a no-op waker, for the tests of other modules.
#[cfg(test)]
pub(crate) use lab::poll_once;

/// The `ended` tokens that the close lines of both tunnel kinds print, `tcp tunnel closed` and
/// `udp session closed`, spelled once.
///
/// A UDP session has endings a TCP tunnel does not (`idle_timeout`, `unanswered_budget`,
/// `malformed`), and those stay with it.
pub(crate) mod ended {
    /// A peer ended the tunnel cleanly.
    pub(crate) const FINISHED: &str = "finished";
    /// The target's socket failed.
    pub(crate) const TARGET_ERROR: &str = "target_error";
    /// The client abandoned the request stream, or the connection under it ended.
    pub(crate) const CLIENT_ABORT: &str = "client_abort";
    /// Neither peer ended the tunnel: its task was ended from outside.
    pub(crate) const CUT: &str = "cut";
}

/// Runs `work` and returns what it gave with the time it took.
///
/// On tokio's clock, like every budget in this module, so a test on a paused clock reads the time
/// exactly.
pub(crate) async fn timed<F: std::future::Future>(work: F) -> (F::Output, Duration) {
    let started = tokio::time::Instant::now();
    let output = work.await;
    (output, started.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The time a tunnel line reports for a step is the time the step took, and nothing before or
    /// after it.
    #[tokio::test(start_paused = true)]
    async fn a_timed_step_reads_the_time_the_step_took() {
        tokio::time::advance(Duration::from_millis(7)).await;

        let (output, took) = timed(async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            "done"
        })
        .await;
        tokio::time::advance(Duration::from_millis(5)).await;

        assert_eq!(output, "done");
        assert_eq!(took, Duration::from_millis(30));
    }
}
