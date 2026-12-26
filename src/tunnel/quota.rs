//! The per-connection tunnel budget and its two guards.
//!
//! [`Slot`] is a rationed tunnel and [`Pending`] an accepted request that has not reached the
//! ration yet; the graceful-shutdown drain has to watch both.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::Notify;

/// Bit mask for the lower 32-bit `live` tunnel count inside `QuotaInner::counts`.
const LIVE_MASK: u64 = 0xffff_ffff;

/// Increment for one `Pending` request in the upper 32 bits of `QuotaInner::counts`.
const PENDING_ONE: u64 = 1u64 << 32;

/// Advances the lower 32-bit `live` count by one if it is strictly below `limit`.
fn try_acquire_packed(counts: u64, limit: u32) -> Option<u64> {
    if (counts & LIVE_MASK) < u64::from(limit) {
        Some(counts + 1)
    } else {
        None
    }
}

/// Advances the upper 32-bit `pending` count by one if it has not reached `u32::MAX`.
fn try_enter_packed(counts: u64) -> Option<u64> {
    if (counts >> 32) < u64::from(u32::MAX) {
        Some(counts + PENDING_ONE)
    } else {
        None
    }
}

/// Decrements the lower 32-bit `live` count from `prev` and reports whether the packed count
/// reached zero (requiring an `idle` wake). Caller guarantees `(prev & LIVE_MASK) >= 1`.
fn release_slot_packed(prev: u64) -> (u64, bool) {
    let next = prev - 1;
    (next, next == 0)
}

/// Decrements the upper 32-bit `pending` count from `prev` and reports whether the packed count
/// reached zero (requiring an `idle` wake). Caller guarantees `(prev >> 32) >= 1`.
fn release_pending_packed(prev: u64) -> (u64, bool) {
    let next = prev - PENDING_ONE;
    (next, next == 0)
}

/// Shared state for one connection's [`Quota`], [`Slot`], and [`Pending`] guards.
///
/// Keeping both packed counters and the drain signal in one allocation lets every guard hold a
/// single pointer-sized `Arc<QuotaInner>` instead of separate `Semaphore`, counter, and `Notify`
/// handles.
struct QuotaInner {
    limit: u32,
    /// Packed `(pending: u32, live: u32)` counts stored as
    /// `(u64::from(pending) << 32) | u64::from(live)`.
    ///
    /// The lower 32 bits hold `live` (occupied tunnel slots, bounded by `limit`). The upper 32
    /// bits hold `pending` (accepted requests that have not finished, whether or not they ever
    /// take a slot). The slot is taken late on purpose: after the credentials check, so an
    /// unauthenticated peer cannot spend one, and after the 400 an RFC 9114 §4.2 violation gets.
    /// That leaves a stretch of every request's life during which it is being served and holds
    /// nothing. `live` cannot see that stretch, and the drain must: a request below the GOAWAY
    /// identifier is one the peer was told "might have been processed" (RFC 9114 §5.2), and this
    /// server serves those rather than rejecting them individually. So a request whose HEADERS
    /// frame is still arriving must keep the connection open.
    counts: AtomicU64,
    /// Signalled when the packed `(pending, live)` count reaches zero, so the drain can watch idle
    /// without taking part in admission or waking on non-final releases.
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
/// Admission uses a lock-free `AtomicU64` packing `(pending, live)` paired with a `Notify` for the
/// drain rather than a `Semaphore`: the shutdown path needs to *observe* the packed count reaching
/// zero without competing for slots (D96). A fair semaphore drained with `acquire_many(limit)`
/// would reserve every free permit up front while waiting, making `acquire()` refuse requests below
/// the GOAWAY identifier that the peer was told "might have been processed" (RFC 9114 §5.2) and
/// that this server means to serve.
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
        // Decrement strictly before notifying `idle`, and notify only on the exact `1 -> 0`
        // transition (`pending == 0` and last `Slot` released). On the multi-threaded runtime the
        // server actually uses, waking the drain before the decrement lets it re-read a non-zero
        // count on another core and park again with nothing left to wake it.
        let prev = self.inner.counts.fetch_sub(1, Ordering::AcqRel);
        let (_, notify) = release_slot_packed(prev);
        if notify {
            self.inner.idle.notify_one();
        }
    }
}

/// One accepted request that has not finished, released when dropped.
///
/// Taken when the request stream is accepted and rationing nothing, so the drain sees a request
/// that holds no slot yet (see `QuotaInner::counts`).
///
/// Dropping is the only way it is given back, for the reason [`Slot`] gives.
pub(crate) struct Pending {
    inner: Arc<QuotaInner>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        // Decrement first, announce second, only on the exact `(1 << 32) -> 0` transition
        // (`live == 0` and last `Pending` released), for the reason `Slot` does it in that order.
        let prev = self.inner.counts.fetch_sub(PENDING_ONE, Ordering::AcqRel);
        let (_, notify) = release_pending_packed(prev);
        if notify {
            self.inner.idle.notify_one();
        }
    }
}

impl Quota {
    /// Creates a quota allowing `limit` concurrent tunnels.
    pub(crate) fn new(limit: u32) -> Self {
        Self {
            inner: Arc::new(QuotaInner {
                limit,
                counts: AtomicU64::new(0),
                idle: Notify::new(),
            }),
        }
    }

    /// Takes a slot, or `None` when the connection is at its limit.
    pub(crate) fn acquire(&self) -> Option<Slot> {
        self.inner
            .counts
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                try_acquire_packed(c, self.inner.limit)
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
        self.inner
            .counts
            .try_update(Ordering::AcqRel, Ordering::Acquire, try_enter_packed)
            .expect("pending request count overflow");
        Pending {
            inner: Arc::clone(&self.inner),
        }
    }

    /// How many tunnels are open right now.
    pub(crate) fn live(&self) -> u32 {
        u32::try_from(self.inner.counts.load(Ordering::Acquire) & LIVE_MASK)
            .expect("LIVE_MASK fits in u32")
    }

    /// Whether anything on this connection is still being served.
    ///
    /// Both `pending` and `live` live in `counts`, so a single atomic load checks both.
    pub(crate) fn is_busy(&self) -> bool {
        self.inner.counts.load(Ordering::Acquire) != 0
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

#[cfg(kani)]
mod kani_proofs {
    use super::{
        LIVE_MASK, PENDING_ONE, release_pending_packed, release_slot_packed, try_acquire_packed,
        try_enter_packed,
    };

    /// Proves over all 2^64 packed `(pending, live)` states and all 2^32 limits (zero heap
    /// allocation, zero loops) that `Quota`'s packed-`u64` admission and release transitions never
    /// bleed between the 32-bit halves, enforce `live <= limit` and `pending <= u32::MAX`, and
    /// wake `idle` on and only on the exact transition to zero (D96, D169).
    #[kani::proof]
    fn proof_quota_packed_counts_no_bleed_and_exact_idle_edge() {
        let counts: u64 = kani::any();
        let limit: u32 = kani::any();
        let live = counts & LIVE_MASK;
        let pending = counts >> 32;

        // 1. Slot acquisition: succeeds iff `live < limit`, never bleeds into `pending`.
        match try_acquire_packed(counts, limit) {
            Some(next) => {
                assert!(live < u64::from(limit));
                assert_eq!(next >> 32, pending);
                assert_eq!(next & LIVE_MASK, live + 1);
                assert!(next & LIVE_MASK <= u64::from(limit));
            }
            None => {
                assert!(live >= u64::from(limit));
            }
        }

        // 2. Pending admission: succeeds iff `pending < u32::MAX`, never bleeds into `live`.
        match try_enter_packed(counts) {
            Some(next) => {
                assert!(pending < u64::from(u32::MAX));
                assert_eq!(next & LIVE_MASK, live);
                assert_eq!(next >> 32, pending + 1);
            }
            None => {
                assert_eq!(pending, u64::from(u32::MAX));
            }
        }

        // 3. Slot release: never bleeds into `pending`, wakes iff `prev == 1` (`next == 0`).
        if live >= 1 {
            let (next, notify) = release_slot_packed(counts);
            assert_eq!(next >> 32, pending);
            assert_eq!(next & LIVE_MASK, live - 1);
            assert_eq!(notify, next == 0);
            assert_eq!(notify, counts == 1);
        }

        // 4. Pending release: never bleeds into `live`, wakes iff `prev == PENDING_ONE`
        // (`next == 0`).
        if pending >= 1 {
            let (next, notify) = release_pending_packed(counts);
            assert_eq!(next & LIVE_MASK, live);
            assert_eq!(next >> 32, pending - 1);
            assert_eq!(notify, next == 0);
            assert_eq!(notify, counts == PENDING_ONE);
        }
    }
}
