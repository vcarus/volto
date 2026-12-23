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
