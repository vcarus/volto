//! Response validation, `h3::response::build_response`.

use super::*;

use volto::h3::response::build_response;

// ---------------------------------------------------------------------------
// Response validation
// ---------------------------------------------------------------------------
//
// `response::build_response` is the client-side twin of `request::build_request`: it turns a
// decoded field section into `(Status, Fields)` or refuses it with `H3_MESSAGE_ERROR` (RFC 9114
// §4.1.2). These properties mirror `requests.rs` over arbitrary field sections and structured
// mutations.

/// Connection-specific fields RFC 9114 §4.2 forbids in every response (including `te`, which is
/// allowed only in requests).
const FORBIDDEN_RESPONSE_FIELDS: [&str; 6] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "transfer-encoding",
    "upgrade",
];

/// One field, in the vocabulary `qpack::decode` hands `build_response`.
fn field(name: &[u8], value: &[u8]) -> Field {
    Field {
        name: Cow::Owned(name.to_vec()),
        value: Cow::Owned(value.to_vec()),
    }
}

/// A name that might appear in a response: `:status`, request pseudo-headers, connection-specific
/// fields, or arbitrary name bytes.
fn any_response_name_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => prop::sample::select(vec![
            b":status".to_vec(),
            b":method".to_vec(),
            b":scheme".to_vec(),
            b":authority".to_vec(),
            b":path".to_vec(),
            b":protocol".to_vec(),
            b"connection".to_vec(),
            b"proxy-connection".to_vec(),
            b"keep-alive".to_vec(),
            b"te".to_vec(),
            b"transfer-encoding".to_vec(),
            b"upgrade".to_vec(),
            b"proxy-status".to_vec(),
        ]),
        1 => any_name_bytes().prop_map(|name| [b":".to_vec(), name].concat()),
        3 => any_name_bytes(),
    ]
}

/// A value that might appear in a response: valid, interim, forbidden, out-of-range, or raw bytes.
fn any_response_value_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => prop::sample::select(vec![
            b"200".to_vec(),
            b"100".to_vec(),
            b"101".to_vec(),
            b"103".to_vec(),
            b"407".to_vec(),
            b"500".to_vec(),
            b"600".to_vec(),
            b"999".to_vec(),
            b"099".to_vec(),
            b"trailers".to_vec(),
            b"volto".to_vec(),
            Vec::new(),
        ]),
        2 => any_value_bytes(),
    ]
}

/// A valid regular header name that is not connection-specific.
fn valid_response_field_name() -> impl Strategy<Value = String> {
    "[a-z0-9!#$%&'*+.^_`|~-]{1,20}".prop_filter("not connection-specific", |name| {
        !FORBIDDEN_RESPONSE_FIELDS.contains(&name.as_str())
    })
}

/// A valid header field value (RFC 9114 §10.3).
fn valid_response_field_value() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(
        prop_oneof![0x21u8..=0x7e, 0x80u8..=0xff, Just(b' '), Just(b'\t')],
        0..24,
    )
}

proptest! {
    #![proptest_config(config(2048))]

    /// Any arbitrary field section never panics, and every accepted response satisfies RFC 9114's
    /// status, field-name, connection-specific, and field-value invariants.
    #[test]
    fn every_accepted_response_satisfies_rfc9114_invariants(
        lines in prop::collection::vec((any_response_name_bytes(), any_response_value_bytes()), 0..16),
    ) {
        let section: Vec<Field> = lines
            .iter()
            .map(|(name, value)| field(name, value))
            .collect();
        match build_response(section) {
            Ok((status, fields)) => {
                let code: u16 = status.as_str().parse().expect("three ASCII digits");
                prop_assert!((100..=999).contains(&code));
                prop_assert_ne!(code, 101);
                prop_assert_eq!(Status::parse(status.as_str().as_bytes()), Some(status));
                for (name, value) in fields.iter() {
                    prop_assert!(!name.starts_with(':'));
                    prop_assert!(message::field_name(name.as_bytes()).is_some());
                    prop_assert!(!FORBIDDEN_RESPONSE_FIELDS.contains(&name));
                    prop_assert!(FieldValue::parse(value.as_bytes()).is_some());
                    let bytes = value.as_bytes();
                    prop_assert!(!matches!(bytes.first(), Some(b' ' | b'\t')));
                    prop_assert!(!matches!(bytes.last(), Some(b' ' | b'\t')));
                }
            }
            Err(violation) => {
                prop_assert_eq!(violation.code(), Code::H3_MESSAGE_ERROR);
                prop_assert!(!violation.is_connection_error());
            }
        }
    }

    /// Every 3-digit status in 100..=999 except 101 is accepted with valid regular fields, and 101
    /// is always refused as a stream error (`H3_MESSAGE_ERROR`).
    #[test]
    fn valid_status_codes_except_101_are_accepted(
        code in 100u16..=999,
        extra in prop::collection::vec((valid_response_field_name(), valid_response_field_value()), 0..8),
    ) {
        let status_text = format!("{code:03}");
        let mut section = vec![field(b":status", status_text.as_bytes())];
        for (name, value) in &extra {
            section.push(field(name.as_bytes(), value));
        }
        let outcome = build_response(section);
        if code == 101 {
            let violation = outcome.expect_err("101 must be refused");
            prop_assert_eq!(violation.code(), Code::H3_MESSAGE_ERROR);
            prop_assert!(!violation.is_connection_error());
        } else {
            let (status, fields) = outcome.expect("well-formed response");
            prop_assert_eq!(status.as_str(), status_text);
            prop_assert_eq!(fields.len(), extra.len());
        }
    }

    /// Any extra pseudo-header (a second `:status`, a request pseudo-header, or an undefined one)
    /// or a `:status` placed after a regular field is always malformed.
    #[test]
    fn extra_or_late_pseudo_headers_in_a_response_are_malformed(
        extra_name in prop_oneof![
            Just(b":status".to_vec()),
            Just(b":method".to_vec()),
            Just(b":scheme".to_vec()),
            Just(b":authority".to_vec()),
            Just(b":path".to_vec()),
            Just(b":protocol".to_vec()),
            any_name_bytes().prop_map(|name| [b":".to_vec(), name].concat()),
        ],
        extra_value in any_response_value_bytes(),
        reg_name in valid_response_field_name(),
        reg_value in valid_response_field_value(),
    ) {
        let with_extra = vec![
            field(b":status", b"200"),
            field(&extra_name, &extra_value),
        ];
        let violation = build_response(with_extra).expect_err("extra pseudo-header");
        prop_assert_eq!(violation.code(), Code::H3_MESSAGE_ERROR);
        prop_assert!(!violation.is_connection_error());

        let late_status = vec![
            field(reg_name.as_bytes(), &reg_value),
            field(b":status", b"200"),
        ];
        let violation = build_response(late_status).expect_err("late :status");
        prop_assert_eq!(violation.code(), Code::H3_MESSAGE_ERROR);
        prop_assert!(!violation.is_connection_error());
    }

    /// Every connection-specific field (including `te: trailers`) is refused in a response.
    #[test]
    fn connection_specific_fields_in_a_response_are_malformed(
        forbidden in prop::sample::select(FORBIDDEN_RESPONSE_FIELDS.to_vec()),
        value in valid_response_field_value(),
    ) {
        let section = vec![
            field(b":status", b"200"),
            field(forbidden.as_bytes(), &value),
        ];
        let violation = build_response(section).expect_err("connection-specific field");
        prop_assert_eq!(violation.code(), Code::H3_MESSAGE_ERROR);
        prop_assert!(!violation.is_connection_error());
    }
}
