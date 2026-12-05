//! The per-connection budgets: the tunnel budget and its two guards, the
//! unanswered-packet allowance of the UDP sessions, the bound on the room in
//! quinn's datagram queue, and the authentication failure buckets.
//!
//! [`Slot`] is a rationed tunnel and [`Pending`] an accepted request that has
//! not reached the ration yet; the graceful-shutdown drain has to watch both.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

/// One connection's tunnel budget.
///
/// Every tunnel, TCP or UDP, costs a file descriptor on the target side, and a
/// single client multiplexes as many as it likes onto one QUIC connection. This
/// is the bound that keeps one client from exhausting the process fd limit, so
/// both tunnel types draw on the *same* budget rather than one each.
///
/// A TCP connect that has more than one attempt in flight holds one more
/// [`Slot`] for each attempt beyond the first, taken with [`Quota::acquire`]
/// and given back when that attempt is no longer in flight, so a slot still
/// stands for one descriptor (D128). Those slots are counted by `live()` and
/// watched by the drain like any other, and they never outlive the request
/// that took them.
///
/// A semaphore for the admission decision, plus a signal for the drain: the
/// shutdown path needs to *observe* the count reaching zero without competing
/// for it.
///
/// The drain must not wait by taking every permit with `acquire_many(limit)`.
/// `tokio`'s semaphore is fair, so a waiter that cannot be satisfied yet *takes
/// the permits that are free* and queues for the rest. While it waited,
/// `available_permits()` would be zero, so `live()` would report the full limit
/// and `acquire()` would refuse every caller. The connection would answer
/// `503 connection_limit_reached` to requests below the GOAWAY identifier, which
/// the peer was told "might have been processed" (RFC 9114 §5.2) and which this
/// server means to serve.
pub struct Quota {
    permits: Arc<Semaphore>,
    limit: u32,
    /// Accepted requests that have not finished, whether or not they ever take
    /// a slot.
    ///
    /// The slot is taken late on purpose: after the credentials check, so an
    /// unauthenticated peer cannot spend one, and after the 400 an RFC 9114 §4.2
    /// violation gets. That leaves a stretch of every request's life during
    /// which it is being served and holds nothing. The semaphore cannot see that
    /// stretch, and the drain must: a request below the GOAWAY identifier is
    /// one the peer was told "might have been processed" (RFC 9114 §5.2), and
    /// this server serves those rather than rejecting them individually. So a
    /// request whose HEADERS frame is still arriving must keep the connection
    /// open.
    pending: Arc<AtomicU32>,
    /// Signalled by every [`Slot`] and every [`Pending`] as it goes, so the
    /// drain can watch the count instead of taking part in it.
    idle: Arc<Notify>,
}

/// One occupied tunnel slot, released when dropped.
///
/// Dropping is the *only* way a slot is returned, which makes every exit path
/// (response failure, idle timeout, reset, panic) leak-free by construction, as
/// with the [`crate::h3api::DatagramReceiver`] a UDP session holds for as long
/// as its Quarter Stream ID routes.
pub struct Slot {
    /// `None` only inside [`Drop::drop`], which is how the permit is given back
    /// before the announcement that it was; see there.
    permit: Option<OwnedSemaphorePermit>,
    idle: Arc<Notify>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        // Order matters, and is the reason the permit is an `Option` at all:
        // fields are dropped *after* this body runs. On the multi-threaded
        // runtime the server actually uses, waking the drain first lets it
        // re-read a count that has not moved yet on another core and park again
        // with nothing left to wake it. A current-thread runtime, which the
        // tests below run on, cannot show the difference, so this ordering is
        // stated rather than asserted.
        drop(self.permit.take());
        self.idle.notify_one();
    }
}

/// One accepted request that has not finished, released when dropped.
///
/// Taken when the request stream is accepted and rationing nothing, so the
/// drain sees a request that holds no slot yet (see `Quota`'s `pending` field).
///
/// Dropping is the only way it is given back, for the reason [`Slot`] gives.
pub struct Pending {
    pending: Arc<AtomicU32>,
    idle: Arc<Notify>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        // Decrement first, announce second, for the reason `Slot` does it in
        // that order: a drain woken by the announcement must not re-read a
        // count that has yet to move.
        //
        // `Relaxed` is enough on the counter itself. Nothing is published
        // through it, and the only reader is the drain. The drain either
        // reaches it through `Notify`, whose own synchronisation orders this
        // write before that wake-up, or is about to look again anyway.
        self.pending.fetch_sub(1, Ordering::Relaxed);
        self.idle.notify_one();
    }
}

impl Quota {
    /// Creates a quota allowing `limit` concurrent tunnels.
    pub fn new(limit: u32) -> Self {
        Self {
            // Saturating rather than truncating, though neither is reachable:
            // a `u32` is always a `usize` on both supported targets.
            permits: Arc::new(Semaphore::new(usize::try_from(limit).unwrap_or(usize::MAX))),
            limit,
            pending: Arc::new(AtomicU32::new(0)),
            idle: Arc::new(Notify::new()),
        }
    }

    /// Takes a slot, or `None` when the connection is at its limit.
    pub fn acquire(&self) -> Option<Slot> {
        let permit = Arc::clone(&self.permits).try_acquire_owned().ok()?;
        Some(Slot {
            permit: Some(permit),
            idle: self.idle.clone(),
        })
    }

    /// Records that a request has been accepted and is being served.
    ///
    /// Held from the moment the request stream is accepted until its task ends.
    pub fn enter(&self) -> Pending {
        self.pending.fetch_add(1, Ordering::Relaxed);
        Pending {
            pending: self.pending.clone(),
            idle: self.idle.clone(),
        }
    }

    /// How many tunnels are open right now.
    pub fn live(&self) -> u32 {
        // The semaphore was built with `limit` permits and never gains any, so
        // the count is at most `limit`; a count past a `u32` would mean no
        // tunnel is live, which is what the fallback reads as.
        self.limit - u32::try_from(self.permits.available_permits()).unwrap_or(self.limit)
    }

    /// Whether anything on this connection is still being served.
    ///
    /// A request accepted before the GOAWAY may hold no slot yet, so both
    /// counts are read.
    pub fn is_busy(&self) -> bool {
        self.live() > 0 || self.pending.load(Ordering::Relaxed) > 0
    }

    /// Resolves once every request on this connection has finished.
    ///
    /// Used by the graceful shutdown path. The caller is responsible for
    /// bounding the wait: a tunnel that never ends would otherwise hold
    /// shutdown open forever.
    ///
    /// Cancel-safe, which it has to be: `crate::conn::handle` polls this as one
    /// arm of a `select!` and drops it again on every pass. `notify_one` leaves
    /// a permit behind when nobody is waiting and hands an unclaimed
    /// notification on when a waiter is dropped, so neither a slot released
    /// between the check and the park nor a lost race can wedge the drain.
    pub async fn wait_until_idle(&self) {
        while self.is_busy() {
            self.idle.notified().await;
        }
    }
}

#[cfg(test)]
mod tests;
