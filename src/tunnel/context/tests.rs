use super::*;

/// An authenticator that knows exactly one user.
fn one_user() -> Authenticator {
    Authenticator::new(&crate::config::Auth {
        users: vec![crate::config::User {
            username: "user1".into(),
            password: "s3cret".into(),
        }],
    })
}

/// A cap well above what the bucket tests record, so every failure answers "not yet" and the
/// buckets are the only subject.
const CAP: u32 = 100;

/// A guess at a user-id nobody has must not become a key.
///
/// The buckets are what make clearing failures on success honest, and this is the half of them
/// whose input a peer chooses: a failure naming a configured user gets that user's own counter, and
/// every other name is charged to the one counter no success clears. One connection therefore holds
/// at most `|configured users| + 2` counters however many names are tried against it.
#[test]
fn a_guess_at_a_name_nobody_has_never_grows_the_buckets() {
    let auth = one_user();
    let mut failures = AuthFailures::default();

    // Near misses included: what decides the bucket is the comparison `Authenticator` makes, not
    // how close the name looks.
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

    // The other two buckets, so the assertions above can only hold for the right reason: a
    // configured name does get a counter of its own, and a failure that named nobody at all gets
    // the third.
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

/// Once `record_batch` latches `spent`, neither subsequent failures nor an interleaved `clear_for`
/// can trigger a second `JustSpent` transition.
#[test]
fn spent_latch_emits_just_spent_at_most_once_even_across_clear_for() {
    let auth = one_user();
    let mut failures = AuthFailures::default();

    assert_eq!(
        failures.record_batch(&auth, [Some("user1")], 2),
        AuthCap::Within
    );
    assert_eq!(
        failures.record_batch(&auth, [Some("user1")], 2),
        AuthCap::JustSpent
    );
    // An interleaved success on another stream must not clear the latch or lower the total.
    failures.clear_for(Some("user1"));
    assert_eq!(
        failures.record_batch(&auth, [Some("user1")], 2),
        AuthCap::AlreadySpent
    );
    assert_eq!(
        failures.record_batch(&auth, [Some("other")], 2),
        AuthCap::AlreadySpent
    );
}

#[tokio::test]
async fn clean_connection_skips_auth_failures_mutex_on_mark_authenticated() {
    let (_client, server) = crate::tunnel::lab::loopback_pair_with_client_window(65_536).await;
    let ctx = crate::tunnel::lab::test_context(
        server,
        true,
        "\n[[auth.users]]\nusername = \"user1\"\npassword = \"pw1\"\n",
    );

    assert!(!ctx.has_clearable_failures.load(Ordering::Acquire));
    // Holding the mutex on the same thread proves `mark_authenticated` skips locking on a clean
    // connection instead of deadlocking.
    let _guard = ctx.auth_failures.lock().expect("unpoisoned");
    assert!(ctx.mark_authenticated(Some("user1")));
}

#[tokio::test]
async fn clearable_failures_flag_tracks_configured_anonymous_and_unconfigured_buckets() {
    let (_client, server) = crate::tunnel::lab::loopback_pair_with_client_window(65_536).await;
    let ctx = crate::tunnel::lab::test_context(
        server,
        true,
        "\n[security]\nmax_auth_failures = 100\n\
         [[auth.users]]\nusername = \"user1\"\npassword = \"pw1\"\n\
         [[auth.users]]\nusername = \"user2\"\npassword = \"pw2\"\n",
    );

    // Unconfigured-only failures are never cleared by `clear_for`, so the flag stays false and
    // `mark_authenticated` still skips the mutex.
    assert_eq!(ctx.record_auth_failures([Some("nobody")]), AuthCap::Within);
    assert!(!ctx.has_clearable_failures.load(Ordering::Acquire));
    {
        let _guard = ctx.auth_failures.lock().expect("unpoisoned");
        assert!(ctx.mark_authenticated(Some("user1")));
    }

    // Anonymous failures set the flag; any authentication clears them and resets the flag.
    assert_eq!(ctx.record_auth_failures([None]), AuthCap::Within);
    assert!(ctx.has_clearable_failures.load(Ordering::Acquire));
    assert!(ctx.mark_authenticated(Some("user1")));
    assert!(!ctx.has_clearable_failures.load(Ordering::Acquire));

    // Multi-user failures keep the flag true until every configured user's bucket is cleared.
    assert_eq!(
        ctx.record_auth_failures([Some("user1"), Some("user2")]),
        AuthCap::Within
    );
    assert!(ctx.has_clearable_failures.load(Ordering::Acquire));
    assert!(ctx.mark_authenticated(Some("user1")));
    assert!(ctx.has_clearable_failures.load(Ordering::Acquire));
    assert!(ctx.mark_authenticated(Some("user2")));
    assert!(!ctx.has_clearable_failures.load(Ordering::Acquire));
}
