use super::*;

fn redact(value: &str) -> String {
    redact_credentials(&FieldValue::parse(value.as_bytes()).expect("field value"))
}

/// The redaction above and the acceptance in [`auth`] read the same list,
/// so a field accepted for credentials is never printed.
#[test]
fn both_credential_headers_are_recognised() {
    assert!(auth::is_credential_field("proxy-authorization"));
    assert!(auth::is_credential_field("authorization"));
    // The wire name is lowercase (RFC 9114 §4.2); the match does not lean
    // on that having been enforced elsewhere.
    assert!(auth::is_credential_field("Proxy-Authorization"));
    assert!(auth::is_credential_field("AUTHORIZATION"));
    assert!(!auth::is_credential_field("user-agent"));
    assert!(!auth::is_credential_field("x-volto-probe"));
}

/// The scheme survives, the secret does not.
#[test]
fn the_scheme_is_kept_and_the_secret_is_not() {
    // base64("user1:s3cret") is 16 bytes.
    assert_eq!(
        redact("Basic dXNlcjE6czNjcmV0"),
        "Basic <redacted 16 bytes>"
    );
    assert_eq!(redact("Bearer abcdef"), "Bearer <redacted 6 bytes>");
    // Extra whitespace is not part of the secret.
    assert_eq!(redact("Basic   abcd"), "Basic <redacted 4 bytes>");
    // An empty credential is diagnostic in itself.
    assert_eq!(redact("Basic "), "Basic <redacted 0 bytes>");
}

#[test]
fn no_credential_material_survives_redaction() {
    for value in [
        "Basic dXNlcjE6czNjcmV0",
        "basic dXNlcjE6czNjcmV0",
        "dXNlcjE6czNjcmV0",
        "Bearer eyJhbGciOiJIUzI1NiJ9.c3VwZXItc2VjcmV0",
    ] {
        let redacted = redact(value);
        assert!(
            !redacted.contains("dXNlcjE6czNjcmV0") && !redacted.contains("c3VwZXItc2VjcmV0"),
            "{value:?} leaked as {redacted:?}"
        );
    }
}

/// A value with no scheme at all is redacted whole: there is nothing to keep,
/// and the bytes may well be a credential sent the wrong way round.
#[test]
fn a_schemeless_value_is_redacted_whole() {
    assert_eq!(redact("dXNlcjE6czNjcmV0"), "<redacted 16 bytes>");
    assert_eq!(redact(""), "<redacted 0 bytes>");
}

/// The scheme is attacker-controlled, so it cannot be echoed unconditionally:
/// this is what stops an unauthenticated peer writing arbitrary text, or a
/// forged log line, into the log through it.
#[test]
fn an_untrustworthy_scheme_is_not_echoed() {
    let long = "S".repeat(17);
    assert_eq!(redact(&format!("{long} secret")), "<redacted 24 bytes>");

    for scheme in ["Ba-sic", "Ba_sic", "Ba.sic", "Ba\tsic", "Ba:sic"] {
        let redacted = redact(&format!("{scheme} dXNlcjE6czNjcmV0"));
        assert!(
            !redacted.contains(scheme),
            "scheme {scheme:?} must not be echoed: {redacted:?}"
        );
        assert!(!redacted.contains("dXNlcjE6czNjcmV0"), "{redacted:?}");
    }
}

/// A CONNECT request carrying the given fields.
fn request_with(fields: &[(&str, &str)]) -> Request {
    let mut request = Request::new(h3api::Method::Connect);
    request.authority = Some("example.com:443".into());
    for (name, value) in fields {
        request.fields.append(
            *name,
            FieldValue::parse(value.as_bytes()).expect("field value"),
        );
    }
    request
}

/// A request with nothing wrong in its message is left to the later phases,
/// credentials and all.
#[test]
fn an_ordinary_message_is_not_refused() {
    assert_eq!(refused_as_a_message(&request_with(&[])), None);
    assert_eq!(
        refused_as_a_message(&request_with(&[
            ("proxy-authorization", "Basic eA=="),
            ("authorization", "Basic eQ=="),
            ("user-agent", "surge"),
        ])),
        None,
        "one value per credential field is every value D3 answers for"
    );
}

/// Each connection-specific field is named in the refusal.
#[test]
fn a_connection_specific_field_is_refused_by_name() {
    for field in [
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
    ] {
        assert_eq!(
            refused_as_a_message(&request_with(&[(field, "x")])),
            Some(MessageRefusal::ConnectionSpecificField(field)),
        );
    }
}

/// A third credential value is refused, and counted, whichever name it
/// repeats.
#[test]
fn more_credential_values_than_allowed_are_refused() {
    let three = request_with(&[
        ("proxy-authorization", "Basic eA=="),
        ("proxy-authorization", "Basic eQ=="),
        ("authorization", "Basic ej0="),
    ]);
    assert_eq!(
        refused_as_a_message(&three),
        Some(MessageRefusal::TooManyCredentials(3))
    );
}

/// The field check is judged first, so a request failing both is refused
/// for the field.
#[test]
fn the_field_check_comes_before_the_credential_count() {
    let both = request_with(&[
        ("authorization", "Basic eA=="),
        ("authorization", "Basic eQ=="),
        ("authorization", "Basic ej0="),
        ("upgrade", "h2c"),
    ]);
    assert_eq!(
        refused_as_a_message(&both),
        Some(MessageRefusal::ConnectionSpecificField("upgrade"))
    );
}

/// The request dump runs before the credentials check, so a peer that has
/// not authenticated chooses how long its `:path` and `:method` are. Both
/// are cut to what [`bounded`] keeps, like every other peer token a log line
/// carries.
#[test]
fn the_request_dump_bounds_the_peer_path_and_method() {
    let long_path = format!("/{}", "p".repeat(4096));
    let long_method = "M".repeat(4096);
    let mut request = Request::new(h3api::Method::Other(long_method.as_str().into()));
    request.path = Some(long_path.as_str().into());

    let logged = dump(&request);
    assert!(logged.contains("inbound request"), "{logged}");
    assert!(logged.contains(bounded(&long_path).as_ref()), "{logged}");
    assert!(logged.contains(bounded(&long_method).as_ref()), "{logged}");
    assert!(
        !logged.contains(&"p".repeat(64)),
        "an unbounded :path: {logged}"
    );
    assert!(
        !logged.contains(&"M".repeat(64)),
        "an unbounded :method: {logged}"
    );
}

/// The rest of the dump is the peer's too: `:authority`, `:scheme` and
/// every header name and value are cut to what [`bounded`] keeps.
#[test]
fn the_request_dump_bounds_the_authority_scheme_and_headers() {
    let long_authority = format!("{}:443", "a".repeat(4096));
    let long_scheme = "s".repeat(4096);
    let long_name = "n".repeat(4096);
    let long_value = "v".repeat(4096);
    let mut request = request_with(&[
        ("user-agent", long_value.as_str()),
        (long_name.as_str(), "x"),
    ]);
    request.authority = Some(long_authority.as_str().into());
    request.scheme = Some(long_scheme.as_str().into());

    let logged = dump(&request);
    assert!(logged.contains("inbound request"), "{logged}");
    for (field, filler) in [
        (":authority", 'a'),
        (":scheme", 's'),
        ("a header name", 'n'),
        ("a header value", 'v'),
    ] {
        assert!(
            !logged.contains(&filler.to_string().repeat(64)),
            "an unbounded {field}: {logged}"
        );
    }
    assert!(logged.contains("<truncated from 4100 bytes>"), "{logged}");
    assert!(logged.contains("<truncated from 4096 bytes>"), "{logged}");
}

/// What [`log_request`] writes for `request` at DEBUG.
fn dump(request: &Request) -> String {
    crate::logfmt::captured("debug", || log_request(request, 0))
}

/// A non-UTF-8 value cannot be split into scheme and secret, so all of it goes.
#[test]
fn a_non_utf8_value_is_redacted_whole() {
    let value = FieldValue::parse(&[0x42, 0x61, 0x73, 0x69, 0x63, 0x20, 0xff, 0xfe])
        .expect("field value");
    assert_eq!(redact_credentials(&value), "<redacted 8 bytes>");
}
