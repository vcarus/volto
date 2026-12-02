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
/// `crate::conn::handle` polls `wait_until_idle` for the whole of a GOAWAY
/// drain, while requests below the GOAWAY identifier are still being
/// dispatched. A wait that took `acquire_many(limit)` would be handed every
/// free permit up front by the fair semaphore, and every request would be
/// refused until the drain ended; [`Quota`] has the argument.
#[tokio::test]
async fn waiting_for_idle_neither_spends_the_budget_nor_miscounts_it() {
    let quota = Quota::new(4);
    let held = quota.acquire().expect("first slot");

    // Parked, exactly as the drain parks it: polled inside a `select!` that
    // it loses.
    let mut waiting = std::pin::pin!(quota.wait_until_idle());
    tokio::select! {
        () = &mut waiting => panic!("one tunnel is still live"),
        () = tokio::time::sleep(Duration::from_millis(20)) => {}
    }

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

/// The drain's own shape: the wait is rebuilt and dropped on every pass of
/// a `select!`, and a slot released while it is not parked must still be
/// noticed.
#[tokio::test]
async fn the_idle_wait_survives_being_cancelled_repeatedly() {
    let quota = Arc::new(Quota::new(4));
    let slots: Vec<_> = (0..3).map(|_| quota.acquire().expect("slot")).collect();

    let mut slots = slots.into_iter();
    for _ in 0..3 {
        // One pass of the loop: build the wait, lose the race, drop it --
        // and release a slot in between, which is the notification most
        // easily lost.
        tokio::select! {
            () = quota.wait_until_idle() => panic!("tunnels are still live"),
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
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
/// The whole of the gap `Pending` closes: a request stream is accepted the
/// moment the peer opens it, and does not reach [`Quota::acquire`] until its
/// headers have arrived and its credentials have been checked. Between those
/// two points `live()` is zero while the connection has committed to serving
/// something, and after a GOAWAY that something is a request the peer was
/// told "might have been processed" (RFC 9114 §5.2). A drain reading
/// `live()` alone would close the connection on it.
#[tokio::test]
async fn a_request_that_has_not_taken_a_slot_still_holds_the_drain() {
    let quota = Quota::new(4);
    let pending = quota.enter();

    assert_eq!(quota.live(), 0, "an accepted request is not yet a tunnel");
    assert!(quota.is_busy(), "but the connection is not idle either");

    let mut waiting = std::pin::pin!(quota.wait_until_idle());
    tokio::select! {
        () = &mut waiting => panic!("a request is still being served"),
        () = tokio::time::sleep(Duration::from_millis(20)) => {}
    }

    // The request reaches the quota, runs, and gives its slot back: still
    // not idle, because the task itself has not finished.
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
/// `Pending` rations nothing (it only records that a request exists), and
/// a version of it that spent a permit would refuse tunnels a connection is
/// entitled to, the same shape as the wait [`Quota`]'s doc rules out.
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

/// An authenticator that knows exactly one user.
fn one_user() -> Authenticator {
    Authenticator::new(&crate::config::Auth {
        users: vec![crate::config::User {
            username: "user1".into(),
            password: "s3cret".into(),
        }],
    })
}

/// A cap well above what the bucket tests record, so every failure answers
/// "not yet" and the buckets are the only subject.
const CAP: u32 = 100;

/// A refund returns exactly what one session charged, and never lifts the
/// counter past the total the connection was created with.
///
/// The three things D84's 2026-09-05 addendum promises, in order: a spent
/// total buys nothing, a refund of two buys two and no third, and a refund
/// of everything an attacker could ask for stops at the total. The last one
/// is the cap `Unanswered::refund` applies; without it a connection could
/// end up with more allowance than it was created with.
#[test]
fn a_refund_returns_a_sessions_own_charge_and_no_more() {
    const BUDGET: u32 = 3;
    const TOTAL: u32 = BUDGET * super::super::CONNECTION_UNANSWERED_MULTIPLIER;

    let unanswered = Unanswered::new(BUDGET);
    for _ in 0..TOTAL {
        assert!(unanswered.charge());
    }
    assert!(!unanswered.charge(), "the total is spent");

    // One answered session hands back the two packets it sent into silence
    // before the answer, and exactly two more packets fit.
    unanswered.refund(2);
    assert!(unanswered.charge());
    assert!(unanswered.charge());
    assert!(!unanswered.charge(), "a refund of two must buy exactly two");

    // A refund past the total is capped at it: the counter is what the
    // connection was created with, never more.
    unanswered.refund(u32::MAX);
    for packet in 0..TOTAL {
        assert!(unanswered.charge(), "packet {packet} after a full refund");
    }
    assert!(
        !unanswered.charge(),
        "a refund cannot lift the counter past the connection's total"
    );

    // Uncapped stays uncapped, and a refund of nothing changes nothing.
    let uncapped = Unanswered::new(0);
    uncapped.refund(5);
    assert!(uncapped.charge());
}

/// The connection's allowance is spent once and, with nothing outstanding
/// to repay it, never given back; and the operator's off switch turns it
/// off too.
///
/// Charged one packet at a time because that is how a session spends it, and
/// the number that has to be exact is the last one: the packet after the
/// total is the one whose session is closed.
#[test]
fn the_connections_unanswered_total_is_spent_exactly_once() {
    const BUDGET: u32 = 3;

    let unanswered = Unanswered::new(BUDGET);
    for packet in 0..BUDGET * super::super::CONNECTION_UNANSWERED_MULTIPLIER {
        assert!(
            unanswered.charge(),
            "packet {packet} is inside the connection's total"
        );
    }

    assert!(
        !unanswered.charge(),
        "the packet after the total must find nothing left"
    );
    assert!(
        !unanswered.charge(),
        "and a second session opened afterwards finds the same"
    );

    // Zero is the operator switching the mitigation off, which has to switch
    // off both halves of it: a session that is never capped must never be
    // closed for having reached a cap.
    let uncapped = Unanswered::new(0);
    for _ in 0..1000 {
        assert!(uncapped.charge());
    }
}

/// A guess at a user-id nobody has must not become a key.
///
/// The buckets are what make clearing failures on success honest, and this
/// is the half of them whose input a peer chooses: a failure naming a
/// configured user gets that user's own counter, and every other name is
/// charged to the one counter no success clears. One connection therefore
/// holds at most `|configured users| + 2` counters however many names are
/// tried against it.
#[test]
fn a_guess_at_a_name_nobody_has_never_grows_the_buckets() {
    let auth = one_user();
    let mut failures = AuthFailures::default();

    // Near misses included: what decides the bucket is the comparison
    // `Authenticator` makes, not how close the name looks.
    for guess in ["admin", "root", "user1 ", "USER1", ""] {
        assert!(
            !failures.record(&auth, Some(guess), CAP),
            "{guess:?} must not reach the cap"
        );
    }

    assert_eq!(failures.unconfigured, 5);
    assert!(
        failures.configured.is_empty(),
        "a name nobody has became a key: {:?}",
        failures.configured.keys().collect::<Vec<_>>()
    );
    assert_eq!(failures.anonymous, 0);

    // The other two buckets, so the assertions above can only hold for the
    // right reason: a configured name does get a counter of its own, and a
    // failure that named nobody at all gets the third.
    assert!(!failures.record(&auth, Some("user1"), CAP));
    assert!(!failures.record(&auth, None, CAP));

    assert_eq!(failures.configured.len(), 1);
    assert_eq!(failures.configured.get("user1").copied(), Some(1));
    assert_eq!(failures.unconfigured, 5);
    assert_eq!(failures.anonymous, 1);
}

/// Failures as one configured user add up in that user's one bucket.
#[test]
fn failures_as_one_user_add_up_in_its_bucket() {
    let auth = one_user();
    let mut failures = AuthFailures::default();
    for _ in 0..3 {
        assert!(!failures.record(&auth, Some("user1"), CAP));
    }

    assert_eq!(failures.configured.len(), 1);
    assert_eq!(failures.configured.get("user1").copied(), Some(3));
}
