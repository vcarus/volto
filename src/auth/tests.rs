use super::*;
use std::assert_matches;

fn authenticator(users: &[(&str, &str)]) -> Authenticator {
    Authenticator::new(&config::Auth {
        users: users
            .iter()
            .map(|(username, password)| config::User {
                username: (*username).to_owned(),
                password: (*password).to_owned(),
            })
            .collect(),
    })
}

/// The two fields credentials may arrive in (decision D3).
const PROXY_AUTHORIZATION: &str = "proxy-authorization";
const AUTHORIZATION: &str = "authorization";

fn value(text: &str) -> FieldValue {
    FieldValue::parse(text.as_bytes()).expect("field value")
}

fn basic(username: &str, password: &str) -> FieldValue {
    let token = crate::base64::encode(format!("{username}:{password}").as_bytes());
    value(&format!("Basic {token}"))
}

fn fields(pairs: &[(&str, FieldValue)]) -> Fields {
    let mut fields = Fields::new();
    for (name, value) in pairs {
        fields.append(*name, value.clone());
    }
    fields
}

#[test]
fn no_users_disables_authentication() {
    let auth = authenticator(&[]);
    assert!(auth.is_disabled());
    // Even a nonsense credential is irrelevant when nothing is required.
    assert_eq!(auth.authenticate(&Fields::new()), Ok(None));
    assert_eq!(
        auth.authenticate(&fields(&[(PROXY_AUTHORIZATION, value("garbage"))])),
        Ok(None)
    );
}

#[test]
fn proxy_authorization_is_accepted() {
    let auth = authenticator(&[("user1", "s3cret")]);
    let fields = fields(&[(PROXY_AUTHORIZATION, basic("user1", "s3cret"))]);
    assert_eq!(auth.authenticate(&fields), Ok(Some("user1")));
}

/// The fallback field (D3).
#[test]
fn authorization_is_accepted_as_a_fallback() {
    let auth = authenticator(&[("user1", "s3cret")]);
    let fields = fields(&[(AUTHORIZATION, basic("user1", "s3cret"))]);
    assert_eq!(auth.authenticate(&fields), Ok(Some("user1")));
}

/// Whichever header carries the good credentials, the request passes.
#[test]
fn either_header_matching_is_enough() {
    let auth = authenticator(&[("user1", "s3cret")]);

    let good_fallback = fields(&[
        (PROXY_AUTHORIZATION, basic("user1", "wrong")),
        (AUTHORIZATION, basic("user1", "s3cret")),
    ]);
    assert_eq!(auth.authenticate(&good_fallback), Ok(Some("user1")));

    let good_primary = fields(&[
        (PROXY_AUTHORIZATION, basic("user1", "s3cret")),
        (AUTHORIZATION, basic("user1", "wrong")),
    ]);
    assert_eq!(auth.authenticate(&good_primary), Ok(Some("user1")));
}

#[test]
fn the_right_user_out_of_several_is_reported() {
    let auth = authenticator(&[("a", "pw-a"), ("b", "pw-b"), ("c", "pw-c")]);

    for (username, password) in [("a", "pw-a"), ("b", "pw-b"), ("c", "pw-c")] {
        let fields = fields(&[(PROXY_AUTHORIZATION, basic(username, password))]);
        assert_eq!(auth.authenticate(&fields), Ok(Some(username)));
    }
}

/// A username from one user and a password from another must not combine into a valid credential,
/// which a per-field lookup would allow.
#[test]
fn credentials_may_not_be_mixed_between_users() {
    let auth = authenticator(&[("a", "pw-a"), ("b", "pw-b")]);
    let fields = fields(&[(PROXY_AUTHORIZATION, basic("a", "pw-b"))]);

    assert_eq!(
        auth.authenticate(&fields),
        Err(Denied::Rejected {
            username: "a".to_owned()
        }
        .into())
    );
}

#[test]
fn wrong_credentials_are_rejected_and_name_the_attempted_user() {
    let auth = authenticator(&[("user1", "s3cret")]);

    for (username, password) in [("user1", "wrong"), ("user2", "s3cret"), ("", "")] {
        let fields = fields(&[(PROXY_AUTHORIZATION, basic(username, password))]);
        let denials = auth.authenticate(&fields).expect_err("must be rejected");
        assert_eq!(denials.reported().username(), Some(username), "{denials:?}");
    }
}

/// One refusal per credential value tried, each naming its own claim.
///
/// Two guesses in one request are two failures, and each is charged to the user-id its own value
/// claimed rather than all of them to the first.
#[test]
fn every_refused_value_draws_its_own_refusal() {
    let auth = authenticator(&[("user1", "s3cret")]);
    let fields = fields(&[
        (PROXY_AUTHORIZATION, basic("user1", "wrong")),
        (AUTHORIZATION, basic("user2", "wrong")),
    ]);

    let denials = auth.authenticate(&fields).expect_err("must be rejected");
    assert_eq!(denials.charged(), 2);
    assert_eq!(
        denials.claims().collect::<Vec<_>>(),
        vec![Some("user1"), Some("user2")]
    );
    // The reported one is the first, from the primary field.
    assert_eq!(denials.reported().username(), Some("user1"));
}

/// A request carrying no credential value at all is one failure, not none.
#[test]
fn a_request_without_credentials_is_charged_once() {
    let auth = authenticator(&[("user1", "s3cret")]);

    let denials = auth
        .authenticate(&Fields::new())
        .expect_err("must be rejected");
    assert_eq!(denials.charged(), 1);
    assert_eq!(denials.claims().collect::<Vec<_>>(), vec![None]);
}

/// What `conn` compares against [`MAX_CREDENTIAL_VALUES`]: both names, summed.
#[test]
fn credential_values_counts_both_field_names() {
    assert_eq!(credential_values(&Fields::new()), 0);

    let one = fields(&[(PROXY_AUTHORIZATION, value("Basic eA=="))]);
    assert_eq!(credential_values(&one), 1);

    let both = fields(&[
        (PROXY_AUTHORIZATION, value("Basic eA==")),
        (AUTHORIZATION, value("Basic eQ==")),
    ]);
    assert_eq!(credential_values(&both), MAX_CREDENTIAL_VALUES);

    // Repeating one name is how a request gets past two values, so the count is over values and not
    // over names.
    let three = fields(&[
        (PROXY_AUTHORIZATION, value("Basic eA==")),
        (PROXY_AUTHORIZATION, value("Basic eQ==")),
        (AUTHORIZATION, value("Basic ej0=")),
    ]);
    assert_eq!(credential_values(&three), 3);
}

/// The classification a failure's bucket is chosen by: a user-id the operator configured, or a name
/// nobody has.
#[test]
fn only_configured_user_ids_are_recognised() {
    let auth = authenticator(&[("user1", "s3cret"), ("user2", "hunter2")]);

    assert!(auth.is_configured("user1"));
    assert!(auth.is_configured("user2"));

    // Exact, the way a password comparison is: a near miss is a name nobody has, and its guesses
    // are charged where they cannot be cleared.
    for name in ["", "user", "user3", "USER1", "user1 ", " user1"] {
        assert!(!auth.is_configured(name), "{name:?} is nobody");
    }
}

/// A near-miss must not pass: no prefix, case or padding leniency anywhere.
#[test]
fn near_misses_are_rejected() {
    let auth = authenticator(&[("user1", "s3cret")]);

    for (username, password) in [
        ("user1", "s3cre"),
        ("user1", "s3crett"),
        ("user1", "S3cret"),
        ("user1", " s3cret"),
        ("user1", "s3cret "),
        ("USER1", "s3cret"),
        ("user1 ", "s3cret"),
    ] {
        let fields = fields(&[(PROXY_AUTHORIZATION, basic(username, password))]);
        assert!(
            auth.authenticate(&fields).is_err(),
            "{username:?}/{password:?} must not authenticate"
        );
    }
}

#[test]
fn missing_credentials_are_reported_as_missing() {
    let auth = authenticator(&[("user1", "s3cret")]);
    assert_eq!(
        auth.authenticate(&Fields::new()),
        Err(Denied::Missing.into())
    );
    assert_eq!(Denied::Missing.username(), None);
}

#[test]
fn malformed_credentials_are_rejected() {
    let auth = authenticator(&[("user1", "s3cret")]);

    let cases = [
        // No scheme at all.
        "dXNlcjE6czNjcmV0",
        // The wrong scheme.
        "Bearer dXNlcjE6czNjcmV0",
        "Digest dXNlcjE6czNjcmV0",
        // Not base64.
        "Basic not base64!",
        "Basic dXNlcjE6czNjcmV",
        // Base64 without a colon in it.
        "Basic dXNlcjE=",
        // Empty token.
        "Basic ",
    ];

    for case in cases {
        let fields = fields(&[(PROXY_AUTHORIZATION, value(case))]);
        let denials = auth.authenticate(&fields).expect_err("must be rejected");
        let denied = denials.reported();
        assert_matches!(denied, Denied::Malformed(_), "{case:?} gave {denied:?}");
        // Whatever the reason, it must not quote the credentials back.
        assert!(!denied.reason().contains("dXNl"), "{denied:?}");
    }
}

/// The scheme is case-insensitive (RFC 9110 §11.1) and extra spaces are legal.
#[test]
fn the_scheme_is_case_insensitive() {
    let auth = authenticator(&[("user1", "s3cret")]);
    let token = crate::base64::encode(b"user1:s3cret");

    for text in [
        format!("basic {token}"),
        format!("BASIC {token}"),
        format!("bAsIc {token}"),
        format!("Basic  {token}"),
    ] {
        let fields = fields(&[(PROXY_AUTHORIZATION, value(&text))]);
        assert_eq!(
            auth.authenticate(&fields),
            Ok(Some("user1")),
            "{text:?} must authenticate"
        );
    }
}

/// RFC 7617 lets a password contain colons; only the first one separates.
#[test]
fn passwords_may_contain_colons() {
    let auth = authenticator(&[("user1", "a:b:c")]);
    let fields = fields(&[(PROXY_AUTHORIZATION, basic("user1", "a:b:c"))]);
    assert_eq!(auth.authenticate(&fields), Ok(Some("user1")));
}

/// Credentials are bytes, so non-ASCII passwords work as long as the client encodes them the same
/// way the config file does.
#[test]
fn non_ascii_credentials_round_trip() {
    let auth = authenticator(&[("üser", "pässwörd")]);
    let fields = fields(&[(PROXY_AUTHORIZATION, basic("üser", "pässwörd"))]);
    assert_eq!(auth.authenticate(&fields), Ok(Some("üser")));
}

#[test]
fn the_challenge_names_the_realm() {
    let fields = challenge_fields();
    assert_eq!(
        fields.get(PROXY_AUTHENTICATE).and_then(FieldValue::to_str),
        Some("Basic realm=\"proxy\"")
    );
}

#[test]
fn authenticate_handles_credentials_across_stack_decode_boundary() {
    // Decoded `user:password` lengths 20 and 255 stay on the stack; 256 and 258 exercise the heap
    // fallback in `base64::decode_with`.
    for total_len in [20usize, 255, 256, 258] {
        let username = "user1";
        let password = "p".repeat(total_len - username.len() - 1);
        let auth = authenticator(&[(username, &password)]);
        let good = fields(&[(PROXY_AUTHORIZATION, basic(username, &password))]);
        assert_eq!(auth.authenticate(&good), Ok(Some(username)));

        let wrong_pw = format!("{}x", &password[..password.len() - 1]);
        let bad = fields(&[(PROXY_AUTHORIZATION, basic(username, &wrong_pw))]);
        assert_eq!(
            auth.authenticate(&bad),
            Err(Denied::Rejected {
                username: username.to_owned(),
            }
            .into())
        );
    }

    let auth = authenticator(&[("user1", "s3cret")]);
    let long_malformed = format!("Basic {}!AAA", "AAAA".repeat(86));
    let denials = auth
        .authenticate(&fields(&[(PROXY_AUTHORIZATION, value(&long_malformed))]))
        .expect_err("malformed long base64 must fail");
    assert_matches!(denials.reported(), Denied::Malformed(_));
}

#[test]
fn denials_stay_inline_up_to_max_credential_values_and_spill_beyond() {
    let auth = authenticator(&[("user1", "s3cret")]);

    // Zero denials: open proxy or first header matches immediately.
    let (user, earlier) = auth
        .authenticate_detailed(&fields(&[(PROXY_AUTHORIZATION, basic("user1", "s3cret"))]))
        .expect("must authenticate");
    assert_eq!(user, Some("user1"));
    assert!(earlier.is_empty());
    assert_eq!(earlier.charged(), 0);
    assert_eq!(earlier.spill.capacity(), 0);

    // One denial: missing credentials and dual-header retry both stay inline without heap spill.
    let missing = auth
        .authenticate(&Fields::new())
        .expect_err("must be rejected");
    assert_eq!(missing.charged(), 1);
    assert_eq!(missing.spill.capacity(), 0);
    assert_eq!(missing.reported(), &Denied::Missing);

    let (user, earlier) = auth
        .authenticate_detailed(&fields(&[
            (PROXY_AUTHORIZATION, basic("user2", "wrong")),
            (AUTHORIZATION, basic("user1", "s3cret")),
        ]))
        .expect("second header must authenticate");
    assert_eq!(user, Some("user1"));
    assert_eq!(earlier.charged(), 1);
    assert_eq!(earlier.spill.capacity(), 0);
    assert_eq!(earlier.claims().collect::<Vec<_>>(), vec![Some("user2")]);

    // Two denials: production ceiling stays inline with zero spill allocation.
    let two = auth
        .authenticate(&fields(&[
            (PROXY_AUTHORIZATION, basic("user1", "wrong")),
            (AUTHORIZATION, basic("user2", "wrong")),
        ]))
        .expect_err("must be rejected");
    assert_eq!(two.charged(), MAX_CREDENTIAL_VALUES);
    assert_eq!(two.spill.capacity(), 0);
    assert_eq!(
        two.claims().collect::<Vec<_>>(),
        vec![Some("user1"), Some("user2")]
    );
    assert_eq!(two.reported().username(), Some("user1"));

    // More than MAX_CREDENTIAL_VALUES denials (tests/fuzzers) spill seamlessly in order.
    let four = auth
        .authenticate(&fields(&[
            (PROXY_AUTHORIZATION, basic("a", "wrong")),
            (PROXY_AUTHORIZATION, basic("b", "wrong")),
            (PROXY_AUTHORIZATION, basic("c", "wrong")),
            (AUTHORIZATION, basic("d", "wrong")),
        ]))
        .expect_err("must be rejected");
    assert_eq!(four.charged(), 4);
    assert_eq!(four.spill.len(), 2);
    assert_eq!(
        four.claims().collect::<Vec<_>>(),
        vec![Some("a"), Some("b"), Some("c"), Some("d")]
    );
    assert_eq!(four.reported().username(), Some("a"));

    // Spill also preserves earlier denials when a later header finally matches.
    let (user, earlier) = auth
        .authenticate_detailed(&fields(&[
            (PROXY_AUTHORIZATION, basic("a", "wrong")),
            (PROXY_AUTHORIZATION, basic("b", "wrong")),
            (PROXY_AUTHORIZATION, basic("c", "wrong")),
            (AUTHORIZATION, basic("user1", "s3cret")),
        ]))
        .expect("fourth header must authenticate");
    assert_eq!(user, Some("user1"));
    assert_eq!(earlier.charged(), 3);
    assert_eq!(earlier.spill.len(), 1);
    assert_eq!(
        earlier.claims().collect::<Vec<_>>(),
        vec![Some("a"), Some("b"), Some("c")]
    );
}
