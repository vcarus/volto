use super::*;
use std::assert_matches;

/// Standard base64, built without the decoder under test.
fn encode_base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut out = String::new();
    for quantum in input.chunks(3) {
        // Accumulated as a `usize` because every sextet is an index into
        // `ALPHABET`; three bytes is 24 bits, well inside one.
        let mut bits: usize = 0;
        for i in 0..3 {
            bits = (bits << 8) | usize::from(quantum.get(i).copied().unwrap_or(0));
        }
        let significant = quantum.len() + 1;
        for i in 0..significant {
            let sextet = (bits >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(ALPHABET[sextet]));
        }
        for _ in significant..4 {
            out.push('=');
        }
    }
    out
}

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
    let token = encode_base64(format!("{username}:{password}").as_bytes());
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

/// A username from one user and a password from another must not combine into
/// a valid credential, which a per-field lookup would allow.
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
/// Two guesses in one request are two failures, and each is charged to the
/// user-id its own value claimed rather than all of them to the first.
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

    // Repeating one name is how a request gets past two values, so the
    // count is over values and not over names.
    let three = fields(&[
        (PROXY_AUTHORIZATION, value("Basic eA==")),
        (PROXY_AUTHORIZATION, value("Basic eQ==")),
        (AUTHORIZATION, value("Basic ej0=")),
    ]);
    assert_eq!(credential_values(&three), 3);
}

/// The classification a failure's bucket is chosen by: a user-id the
/// operator configured, or a name nobody has.
#[test]
fn only_configured_user_ids_are_recognised() {
    let auth = authenticator(&[("user1", "s3cret"), ("user2", "hunter2")]);

    assert!(auth.is_configured("user1"));
    assert!(auth.is_configured("user2"));

    // Exact, the way a password comparison is: a near miss is a name
    // nobody has, and its guesses are charged where they cannot be cleared.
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
    let token = encode_base64(b"user1:s3cret");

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

/// Credentials are bytes, so non-ASCII passwords work as long as the client
/// encodes them the same way the config file does.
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
fn base64_decodes_every_padding_case() {
    // One, two and zero padding characters respectively.
    for plain in [
        &b"a"[..],
        &b"ab"[..],
        &b"abc"[..],
        &b"abcd"[..],
        &b"user1:s3cret"[..],
        &[0x00, 0xff, 0x80, 0x7f][..],
    ] {
        let encoded = encode_base64(plain);
        assert_eq!(
            decode_base64(encoded.as_bytes())
                .as_deref()
                .map(Vec::as_slice),
            Some(plain),
            "{encoded:?}"
        );
    }
}

#[test]
fn base64_matches_a_known_vector() {
    // RFC 7617 §2's own example.
    assert_eq!(
        decode_base64(b"QWxhZGRpbjpvcGVuIHNlc2FtZQ==")
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"Aladdin:open sesame"[..])
    );
}

/// The two alphabet characters the range arms cannot reach, pinned against
/// literals rather than [`encode_base64`] so a bug shared by both sides
/// cannot vouch for itself.
///
/// `+` and `/` are where a table lookup and a range comparison differ, and
/// a password has every right to put 62 or 63 in a sextet: `u:?a` encodes
/// to one.
#[test]
fn base64_reads_the_last_two_alphabet_characters() {
    assert_eq!(
        decode_base64(b"dTo/YQ==").as_deref().map(Vec::as_slice),
        Some(&b"u:?a"[..])
    );
    assert_eq!(
        decode_base64(b"dTo+YQ==").as_deref().map(Vec::as_slice),
        Some(&b"u:>a"[..])
    );
    assert_eq!(
        decode_base64(b"//8=").as_deref().map(Vec::as_slice),
        Some(&[0xff, 0xff][..])
    );
}

#[test]
fn base64_rejects_malformed_input() {
    for case in [
        &b""[..],
        // Not a multiple of four.
        &b"YQ"[..],
        &b"YWJjZA"[..],
        // Padding in the middle.
        &b"YQ==YQ=="[..],
        &b"Y=JD"[..],
        // Too much padding.
        &b"===="[..],
        &b"Y==="[..],
        // Outside the alphabet: whitespace, newline, url-safe variants.
        &b"YQ =="[..],
        &b"YWJj\nZA=="[..],
        &b"YQ-="[..],
        &b"YQ_="[..],
    ] {
        assert_eq!(
            decode_base64(case),
            None,
            "{:?} must not decode",
            String::from_utf8_lossy(case)
        );
    }
}
