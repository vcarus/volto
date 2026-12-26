use super::*;

fn value(text: &str) -> FieldValue {
    FieldValue::parse(text.as_bytes()).expect("a field value")
}

fn fields(pairs: &[(&str, &str)]) -> Fields {
    pairs
        .iter()
        .map(|(name, text)| ((*name).to_owned(), value(text)))
        .collect()
}

/// A lookup folds case, so nothing depends on RFC 9114 §4.2's lowercase rule having been
/// enforced somewhere else.
#[test]
fn a_lookup_ignores_the_case_of_the_name() {
    let fields = fields(&[("proxy-authorization", "Basic dXNlcjE6czNjcmV0")]);

    for name in [
        "proxy-authorization",
        "Proxy-Authorization",
        "PROXY-AUTHORIZATION",
        "pRoXy-AuThOrIzAtIoN",
    ] {
        assert_eq!(
            fields.get(name).map(FieldValue::as_bytes),
            Some(&b"Basic dXNlcjE6czNjcmV0"[..]),
            "{name} must find the field"
        );
        assert!(fields.contains(name));
    }

    assert_eq!(fields.get("authorization"), None);
    assert!(!fields.contains("authorization"));
}

/// A repeated name keeps every value, in the order they arrived: this is what lets `auth` try
/// each credential the client sent.
#[test]
fn a_repeated_name_keeps_every_value_in_order() {
    let fields = fields(&[
        ("proxy-authorization", "first"),
        ("user-agent", "volto-test"),
        ("proxy-authorization", "second"),
    ]);

    let values: Vec<&[u8]> = fields
        .get_all("Proxy-Authorization")
        .map(FieldValue::as_bytes)
        .collect();
    assert_eq!(values, vec![&b"first"[..], &b"second"[..]]);

    // `get` is the first of them, not the last and not an arbitrary one.
    assert_eq!(fields.get("proxy-authorization"), Some(&value("first")));
    assert_eq!(fields.len(), 3);
}

/// Iteration is the arrival order, which is what the request log prints.
#[test]
fn iteration_is_the_order_the_fields_arrived_in() {
    let fields = fields(&[("b", "1"), ("a", "2"), ("b", "3")]);

    let seen: Vec<(&str, &str)> = fields
        .iter()
        .map(|(name, value)| (name, value.to_str().expect("text")))
        .collect();
    assert_eq!(seen, vec![("b", "1"), ("a", "2"), ("b", "3")]);
}

#[test]
fn an_empty_field_section_is_empty() {
    let empty = Fields::new();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.get("proxy-authorization"), None);
    assert_eq!(empty.iter().count(), 0);
}

/// RFC 9114 §4.2 with RFC 9110 §5.6.2: a lowercase token, and nothing else.
#[test]
fn a_field_name_is_a_lowercase_token() {
    for name in [
        "proxy-authorization",
        "te",
        "x-volto-probe",
        "a1!#$%&'*+-.^_`|~",
    ] {
        assert_eq!(field_name(name.as_bytes()), Some(name));
    }

    for name in [
        &b"Proxy-Authorization"[..],
        b"TE",
        b"",
        b"user agent",
        b"user\tagent",
        b"user:agent",
        b"user(agent)",
        b"\xff",
        b":method",
    ] {
        assert_eq!(field_name(name), None, "{name:?} is not a field name");
    }
}

/// RFC 9114 §10.3's rule, whose point is that CR, LF and NUL never reach a downstream parser.
#[test]
fn a_field_value_admits_obs_text_but_no_control_characters() {
    for value in [
        &b"Basic dXNlcjE6czNjcmV0"[..],
        b"",
        b"?1",
        b"a b\tc",
        b" leading and trailing ",
        b"\x80\xff",
        b"\x21\x7e",
    ] {
        assert!(
            FieldValue::parse(value).is_some(),
            "{value:?} is a field value"
        );
    }

    for value in [
        &b"one\r\ntwo"[..],
        b"one\rtwo",
        b"one\ntwo",
        b"one\0two",
        b"one\x7ftwo",
        b"one\x1btwo",
    ] {
        assert!(
            FieldValue::parse(value).is_none(),
            "{value:?} is not a field value"
        );
    }
}

/// A value is not required to be UTF-8, and asking for it as text says so.
#[test]
fn a_value_that_is_not_utf8_survives_as_bytes() {
    let value = FieldValue::parse(b"Basic \xff\xfe").expect("a field value");
    assert_eq!(value.to_str(), None);
    assert_eq!(value.as_bytes(), b"Basic \xff\xfe");
    assert_eq!(value.len(), 8);
    assert!(!value.is_empty());
}

#[test]
fn a_status_is_three_digits() {
    assert_eq!(Status::OK.as_str(), "200");
    assert_eq!(Status::PROXY_AUTHENTICATION_REQUIRED.as_str(), "407");
    assert_eq!(Status::GATEWAY_TIMEOUT.as_str(), "504");
    assert_eq!(format!("{}", Status::NOT_IMPLEMENTED), "501");

    assert_eq!(Status::parse(b"200"), Some(Status::OK));
    assert_eq!(
        Status::parse(b"431"),
        Some(Status::REQUEST_HEADER_FIELDS_TOO_LARGE)
    );
    for invalid in [
        &b"20"[..],
        b"2000",
        b"",
        b"0200",
        b"099",
        b"2 0",
        b"abc",
        b"20\xff",
    ] {
        assert_eq!(Status::parse(invalid), None, "{invalid:?} is not a status");
    }
}

/// The method this server serves is a variant; every other token survives so it can be answered
/// with a 501.
#[test]
fn a_method_is_a_token_and_connect_is_the_one_that_matters() {
    assert_eq!(Method::parse(b"CONNECT"), Some(Method::Connect));
    assert_eq!(
        Method::parse(b"CONNECT").as_ref().map(Method::as_str),
        Some("CONNECT")
    );

    for token in ["GET", "POST", "connect", "Connect", "M-SEARCH"] {
        assert_eq!(
            Method::parse(token.as_bytes()),
            Some(Method::Other(token.into())),
            "{token} is not CONNECT"
        );
    }

    for invalid in [&b""[..], b"GET POST", b"GET\r\n", b"GE(T", b"\xff"] {
        assert_eq!(Method::parse(invalid), None, "{invalid:?} is not a method");
    }
}

#[test]
fn field_value_zeroizes_on_drop_and_on_rejection() {
    use zeroize::{Zeroize as _, ZeroizeOnDrop};

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<FieldValue>();

    let mut value =
        FieldValue::from_vec(b"Basic dXNlcjpwYXNz".to_vec()).expect("valid field value");
    value.zeroize();
    assert!(value.is_empty());

    let mut static_value = FieldValue::from_static("?1");
    assert_eq!(static_value, FieldValue::parse(b"?1").expect("valid"));
    static_value.zeroize();
    assert!(static_value.is_empty());

    assert_eq!(FieldValue::from_vec(b"Basic bad\r\n".to_vec()), None);
}

#[test]
fn static_fields_stay_compact_and_promote_on_append() {
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(std::mem::size_of::<FieldValue>(), 24);
        assert_eq!(std::mem::size_of::<Fields>(), 24);
    }

    static STATIC: [(&str, FieldValue); 1] = [("capsule-protocol", FieldValue::from_static("?1"))];
    let mut fields = Fields::from_static(&STATIC);
    assert_eq!(fields.len(), 1);
    assert!(!fields.is_empty());
    assert_eq!(
        fields.get("Capsule-Protocol").map(FieldValue::as_bytes),
        Some(&b"?1"[..])
    );

    fields.append("x-extra", FieldValue::from_static("ok"));
    assert_eq!(fields.len(), 2);
    let pairs: Vec<(&str, &[u8])> = fields
        .iter()
        .map(|(name, value)| (name, value.as_bytes()))
        .collect();
    assert_eq!(
        pairs,
        vec![("capsule-protocol", &b"?1"[..]), ("x-extra", &b"ok"[..])]
    );
    assert!(matches!(
        &fields.0,
        FieldsRepr::Owned(entries)
            if matches!(entries[0].0, FieldName::Static("capsule-protocol"))
                && matches!(entries[1].0, FieldName::Owned(_))
    ));
}

#[test]
fn parse_static_and_append_name_keep_static_entries_off_the_heap() {
    let valid = FieldValue::parse_static(b"gzip, deflate, br").expect("valid static value");
    assert!(matches!(valid.0, ValueBytes::Static(b"gzip, deflate, br")));
    assert_eq!(FieldValue::parse_static(b"bad\r\nvalue"), None);

    let mut fields = Fields::new();
    fields.append_name(FieldName::Static("accept-encoding"), valid);
    assert!(matches!(
        &fields.0,
        FieldsRepr::Owned(entries)
            if matches!(entries[0].0, FieldName::Static("accept-encoding"))
                && matches!(entries[0].1.0, ValueBytes::Static(b"gzip, deflate, br"))
    ));
}
