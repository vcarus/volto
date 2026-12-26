//! The per-connection tunnel budget and its two guards.
//!
//! [`Slot`] is a rationed tunnel and [`Pending`] an accepted request that has not reached the
//! ration yet; the graceful-shutdown drain has to watch both.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::sync::Notify;

/// Shared state for one connection's [`Quota`], [`Slot`], and [`Pending`] guards.
///
/// Keeping both counters and the drain signal in one allocation lets every guard hold a single
/// pointer-sized `Arc<QuotaInner>` instead of separate `Semaphore`, counter, and `Notify` handles.
struct QuotaInner {
    limit: u32,
    live: AtomicU32,
    /// Accepted requests that have not finished, whether or not they ever take a slot.
    ///
    /// The slot is taken late on purpose: after the credentials check, so an unauthenticated peer
    /// cannot spend one, and after the 400 an RFC 9114 §4.2 violation gets. That leaves a stretch
    /// of every request's life during which it is being served and holds nothing. `live` cannot
    /// see that stretch, and the drain must: a request below the GOAWAY identifier is one the peer
    /// was told "might have been processed" (RFC 9114 §5.2), and this server serves those rather
    /// than rejecting them individually. So a request whose HEADERS frame is still arriving must
    /// keep the connection open.
    pending: AtomicU32,
    /// Signalled by every [`Slot`] and every [`Pending`] as it goes, so the drain can watch the
    /// counts instead of taking part in admission.
    idle: Notify,
}

/// One connection's tunnel budget.
///
/// Every tunnel, TCP or UDP, costs a file descriptor on the target side, and a single client
/// multiplexes as many as it likes onto one QUIC connection. This is the bound that keeps one
/// client from exhausting the process fd limit, so both tunnel types draw on the *same* budget
/// rather than one each.
///
/// A TCP connect that has more than one attempt in flight holds one more [`Slot`] for each attempt
/// beyond the first, taken with [`Quota::acquire`] and given back when that attempt is no longer in
/// flight, so a slot still stands for one descriptor (D128). Those slots are counted by `live()`
/// and watched by the drain like any other, and they never outlive the request that took them.
///
/// Admission uses a lock-free `AtomicU32` counter paired with a `Notify` for the drain rather than
/// a `Semaphore`: the shutdown path needs to *observe* the counts reaching zero without competing
/// for slots (D96). A fair semaphore drained with `acquire_many(limit)` would reserve every free
/// permit up front while waiting, making `acquire()` refuse requests below the GOAWAY identifier
/// that the peer was told "might have been processed" (RFC 9114 §5.2) and that this server means
/// to serve.
pub(crate) struct Quota {
    inner: Arc<QuotaInner>,
}

/// One occupied tunnel slot, released when dropped.
///
/// Dropping is the *only* way a slot is returned, which makes every exit path (response failure,
/// idle timeout, reset, panic) leak-free by construction, as with the
/// [`crate::h3api::DatagramReceiver`] a UDP session holds for as long as its Quarter Stream ID
/// routes.
pub(crate) struct Slot {
    inner: Arc<QuotaInner>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        // Decrement strictly before notifying `idle`. On the multi-threaded runtime the server
        // actually uses, waking the drain first lets it re-read a count that has not moved yet on
        // another core and park again with nothing left to wake it. A current-thread runtime,
        // which the unit tests run on, cannot show the difference, so this ordering is stated
        // rather than asserted.
        self.inner.live.fetch_sub(1, Ordering::AcqRel);
        self.inner.idle.notify_one();
    }
}

/// One accepted request that has not finished, released when dropped.
///
/// Taken when the request stream is accepted and rationing nothing, so the drain sees a request
/// that holds no slot yet (see `QuotaInner::pending`).
///
/// Dropping is the only way it is given back, for the reason [`Slot`] gives.
pub(crate) struct Pending {
    inner: Arc<QuotaInner>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        // Decrement first, announce second, for the reason `Slot` does it in that order: a drain
        // woken by the announcement must not re-read a count that has yet to move.
        self.inner.pending.fetch_sub(1, Ordering::Release);
        self.inner.idle.notify_one();
    }
}

impl Quota {
    /// Creates a quota allowing `limit` concurrent tunnels.
    pub(crate) fn new(limit: u32) -> Self {
        Self {
            inner: Arc::new(QuotaInner {
                limit,
                live: AtomicU32::new(0),
                pending: AtomicU32::new(0),
                idle: Notify::new(),
            }),
        }
    }

    /// Takes a slot, or `None` when the connection is at its limit.
    pub(crate) fn acquire(&self) -> Option<Slot> {
        self.inner
            .live
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.inner.limit).then_some(n + 1)
            })
            .ok()?;
        Some(Slot {
            inner: Arc::clone(&self.inner),
        })
    }

    /// Records that a request has been accepted and is being served.
    ///
    /// Held from the moment the request stream is accepted until its task ends.
    pub(crate) fn enter(&self) -> Pending {
        self.inner.pending.fetch_add(1, Ordering::AcqRel);
        Pending {
            inner: Arc::clone(&self.inner),
        }
    }

    /// How many tunnels are open right now.
    pub(crate) fn live(&self) -> u32 {
        self.inner.live.load(Ordering::Acquire)
    }

    /// Whether anything on this connection is still being served.
    ///
    /// A request accepted before the GOAWAY may hold no slot yet, so both counts are read.
    pub(crate) fn is_busy(&self) -> bool {
        self.live() > 0 || self.inner.pending.load(Ordering::Acquire) > 0
    }

    /// Resolves once every request on this connection has finished.
    ///
    /// Used by the graceful shutdown path. The caller is responsible for bounding the wait: a
    /// tunnel that never ends would otherwise hold shutdown open forever.
    ///
    /// Cancel-safe, which it has to be: `crate::conn::handle` polls this as one arm of a `select!`
    /// and drops it again on every pass. `notify_one` leaves a permit behind when nobody is waiting
    /// and hands an unclaimed notification on when a waiter is dropped, so neither a slot released
    /// between the check and the park nor a lost race can wedge the drain.
    pub(crate) async fn wait_until_idle(&self) {
        while self.is_busy() {
            self.inner.idle.notified().await;
        }
    }
}

#[cfg(test)]
impl Slot {
    /// Constructs a [`Quota`] for model-checking tests outside `tunnel::quota`.
    pub(crate) fn new_quota_for_tests(limit: u32) -> Quota {
        Quota::new(limit)
    }
}

#[cfg(test)]
mod tests;
