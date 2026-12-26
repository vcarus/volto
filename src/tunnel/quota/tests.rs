use super::*;
use std::time::Duration;

#[tokio::test]
async fn a_quota_hands_out_exactly_its_limit() {
    let quota = Quota::new(2);
    assert_eq!(quota.live(), 0);

    let first = quota.acquire().expect("first slot");
    let second = quota.acquire().expect("second slot");
    assert_eq!(quota.live(), 2);
    assert!(quota.acquire().is_none(), "the limit must be enforced");

    // Slots are returned by dropping them, on every path.
    drop(first);
    assert_eq!(quota.live(), 1);
    let third = quota.acquire().expect("a freed slot is reusable");
    assert!(quota.acquire().is_none());

    drop(second);
    drop(third);
    assert_eq!(quota.live(), 0);
}

#[tokio::test]
async fn waiting_for_idle_resolves_when_the_last_slot_goes() {
    let quota = Quota::new(4);
    let slot = quota.acquire().expect("slot");

    // Still busy: one poll of the wait must find it pending.
    let mut waiter = std::pin::pin!(quota.wait_until_idle());
    assert!(
        crate::tunnel::poll_once(waiter.as_mut()).is_none(),
        "the wait resolved while a slot was held"
    );

    drop(slot);
    tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("idle within the timeout");
}

/// Watching for idle must not *take* the budget it is watching.
///
/// `crate::conn::handle` polls `wait_until_idle` for the whole of a GOAWAY drain, while requests
/// below the GOAWAY identifier are still being dispatched. A wait that took `acquire_many(limit)`
/// would be handed every free permit up front by the fair semaphore, and every request would be
/// refused until the drain ended; [`Quota`] has the argument.
#[tokio::test]
async fn waiting_for_idle_neither_spends_the_budget_nor_miscounts_it() {
    let quota = Quota::new(4);
    let held = quota.acquire().expect("first slot");

    // Parked, exactly as the drain parks it: one poll registers the waiter and stays pending.
    let mut waiting = std::pin::pin!(quota.wait_until_idle());
    assert!(
        crate::tunnel::poll_once(waiting.as_mut()).is_none(),
        "one tunnel is still live"
    );

    assert_eq!(quota.live(), 1, "the wait must not count as a tunnel");
    let during = quota
        .acquire()
        .expect("a slot must still be available while the drain waits");
    assert_eq!(quota.live(), 2);

    drop(during);
    drop(held);
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the wait resolves once the last slot goes");
}

/// The drain's own shape: the wait is rebuilt and dropped on every pass of a `select!`, and a slot
/// released while it is not parked must still be noticed.
#[tokio::test]
async fn the_idle_wait_survives_being_cancelled_repeatedly() {
    let quota = Arc::new(Quota::new(4));
    let slots: Vec<_> = (0..3).map(|_| quota.acquire().expect("slot")).collect();

    let mut slots = slots.into_iter();
    for _ in 0..3 {
        // One pass of the loop: build the wait, poll it once, drop it, and release a slot in
        // between, which is the notification most easily lost.
        {
            let mut waiting = std::pin::pin!(quota.wait_until_idle());
            assert!(
                crate::tunnel::poll_once(waiting.as_mut()).is_none(),
                "tunnels are still live"
            );
        }
        drop(slots.next().expect("a slot to release"));
    }

    tokio::time::timeout(Duration::from_secs(5), quota.wait_until_idle())
        .await
        .expect("every slot is back, so the wait must resolve");
    assert_eq!(quota.live(), 0);
}

/// A request that has been accepted and holds no slot yet is still work.
///
/// The whole of the gap `Pending` closes: a request stream is accepted the moment the peer opens
/// it, and does not reach [`Quota::acquire`] until its headers have arrived and its credentials
/// have been checked. Between those two points `live()` is zero while the connection has committed
/// to serving something, and after a GOAWAY that something is a request the peer was told "might
/// have been processed" (RFC 9114 §5.2). A drain reading `live()` alone would close the connection
/// on it.
#[tokio::test]
async fn a_request_that_has_not_taken_a_slot_still_holds_the_drain() {
    let quota = Quota::new(4);
    let pending = quota.enter();

    assert_eq!(quota.live(), 0, "an accepted request is not yet a tunnel");
    assert!(quota.is_busy(), "but the connection is not idle either");

    let mut waiting = std::pin::pin!(quota.wait_until_idle());
    assert!(
        crate::tunnel::poll_once(waiting.as_mut()).is_none(),
        "a request is still being served"
    );

    // The request reaches the quota, runs, and gives its slot back: still not idle, because the
    // task itself has not finished.
    let slot = quota.acquire().expect("a slot for the accepted request");
    assert_eq!(quota.live(), 1);
    drop(slot);
    tokio::select! {
        () = &mut waiting => panic!("the request's task has not ended"),
        () = tokio::time::sleep(Duration::from_millis(20)) => {}
    }

    drop(pending);
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the wait resolves once the request's task ends");
    assert!(!quota.is_busy());
}

/// Entering costs no slot, so the tunnel budget is unchanged by it.
///
/// `Pending` rations nothing (it only records that a request exists), and a version of it that
/// spent a permit would refuse tunnels a connection is entitled to, the same shape as the wait
/// [`Quota`]'s doc rules out.
#[test]
fn an_accepted_request_does_not_spend_the_tunnel_budget() {
    let quota = Quota::new(2);
    let _entered: Vec<_> = (0..8).map(|_| quota.enter()).collect();

    assert_eq!(quota.live(), 0);
    let first = quota.acquire().expect("the budget is untouched");
    let second = quota.acquire().expect("the budget is untouched");
    assert!(quota.acquire().is_none(), "the limit is still the limit");
    assert_eq!(quota.live(), 2);

    drop((first, second));
    assert_eq!(quota.live(), 0);
    assert!(quota.is_busy(), "the requests themselves are still running");
}

/// Both guards hold a single `Arc<QuotaInner>`, so each is pointer-sized on every target.
#[test]
fn guards_are_pointer_sized() {
    assert_eq!(std::mem::size_of::<Slot>(), std::mem::size_of::<usize>());
    assert_eq!(std::mem::size_of::<Pending>(), std::mem::size_of::<usize>());
}

/// A zero-limit quota refuses every tunnel slot while remaining immediately idle.
#[tokio::test]
async fn zero_limit_quota_refuses_all_slots() {
    let quota = Quota::new(0);
    assert_eq!(quota.live(), 0);
    assert!(!quota.is_busy());
    assert!(
        quota.acquire().is_none(),
        "limit 0 must never hand out a slot"
    );
    assert_eq!(quota.live(), 0);

    tokio::time::timeout(Duration::from_secs(5), quota.wait_until_idle())
        .await
        .expect("a zero-limit quota with no pending requests is already idle");
}
