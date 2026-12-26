use super::*;

fn field(name: &str, value: &str) -> Field {
    Field {
        name: Cow::Owned(name.as_bytes().to_vec()),
        value: Cow::Owned(value.as_bytes().to_vec()),
    }
}

/// A classic CONNECT: authority only, exactly as RFC 9114 §4.4 requires.
fn connect() -> Vec<Field> {
    vec![
        field(":method", "CONNECT"),
        field(":authority", "example.com:443"),
    ]
}

/// A CONNECT-UDP request, the shape RFC 9298 §3 and RFC 9220 §3 give it.
fn connect_udp() -> Vec<Field> {
    vec![
        field(":method", "CONNECT"),
        field(":protocol", "connect-udp"),
        field(":scheme", "https"),
        field(":authority", "proxy.example:443"),
        field(":path", "/.well-known/masque/udp/192.0.2.1/443/"),
    ]
}

/// [`connect_udp`] with the value of one pseudo-header replaced.
fn replacing(name: &str, value: &str) -> Vec<Field> {
    let mut fields = connect_udp();
    for existing in &mut fields {
        if existing.name.as_ref() == name.as_bytes() {
            *existing = field(name, value);
        }
    }
    fields
}

#[track_caller]
fn refused(fields: Vec<Field>) {
    let error = build_request(fields).expect_err("malformed");
    assert_eq!(error.code(), Code::H3_MESSAGE_ERROR);
    assert!(
        !error.is_connection_error(),
        "a malformed message ends the stream, not the connection"
    );
}

#[test]
fn a_classic_connect_becomes_an_authority_form_request() {
    let request = build_request(connect()).expect("accepted");

    assert_eq!(request.method, Method::Connect);
    assert_eq!(request.authority.as_deref(), Some("example.com:443"));
    assert_eq!(request.scheme, None);
    assert_eq!(request.path, None);
    assert_eq!(request.query, None);
    assert_eq!(request.protocol, None);
}

#[test]
fn an_extended_connect_keeps_its_protocol_scheme_and_path() {
    let request = build_request(connect_udp()).expect("accepted");

    assert_eq!(request.scheme.as_deref(), Some("https"));
    assert_eq!(
        request.path.as_deref(),
        Some("/.well-known/masque/udp/192.0.2.1/443/")
    );
    assert_eq!(request.query, None);
    assert_eq!(request.protocol.as_deref(), Some("connect-udp"));
}

/// The point of decoding `:protocol` as bytes: an unimplemented protocol has to reach the router,
/// which answers it with a 501, rather than being rejected as malformed before anyone can look at
/// it.
#[test]
fn an_unknown_protocol_is_accepted_so_it_can_be_answered() {
    let mut fields = connect_udp();
    fields[1] = field(":protocol", "connect-ip");

    let request = build_request(fields).expect("accepted");
    assert_eq!(request.protocol.as_deref(), Some("connect-ip"));
}

#[test]
fn an_ordinary_request_is_accepted() {
    let request = build_request(vec![
        field(":method", "GET"),
        field(":scheme", "https"),
        field(":authority", "example.com"),
        field(":path", "/"),
    ])
    .expect("accepted");

    assert_eq!(request.method, Method::Other("GET".into()));
    assert_eq!(request.path.as_deref(), Some("/"));
}

/// RFC 9114 §4.3.1 lets the authority arrive as a Host field instead.
#[test]
fn host_stands_in_for_an_absent_authority() {
    let request = build_request(vec![
        field(":method", "GET"),
        field(":scheme", "https"),
        field(":path", "/"),
        field("host", "example.com"),
    ])
    .expect("accepted");

    assert_eq!(request.authority.as_deref(), Some("example.com"));
}

#[test]
fn authority_and_host_must_agree() {
    refused(vec![
        field(":method", "GET"),
        field(":scheme", "https"),
        field(":authority", "one.example"),
        field(":path", "/"),
        field("host", "other.example"),
    ]);

    // A Host field that says the same thing is not a disagreement, on an ordinary request or an
    // extended CONNECT.
    let mut agreeing = connect_udp();
    agreeing.push(field("host", "proxy.example:443"));
    assert!(build_request(agreeing).is_ok());
}

/// A second Host field is refused rather than resolved: the check above reads one of them, and the
/// other would be free to say anything.
#[test]
fn a_repeated_host_field_is_refused() {
    for second in ["one.example", "other.example"] {
        refused(vec![
            field(":method", "GET"),
            field(":scheme", "https"),
            field(":path", "/"),
            field("host", "one.example"),
            field("host", second),
        ]);
    }

    // Repeating a field that is not Host is ordinary HTTP.
    let mut repeated = connect();
    repeated.push(field("x-volto-probe", "one"));
    repeated.push(field("x-volto-probe", "two"));
    assert!(build_request(repeated).is_ok());
}

/// The table of malformed requests, each naming the rule it breaks.
#[test]
fn malformed_requests_are_refused() {
    // RFC 9114 §4.4: a classic CONNECT omits :scheme and :path.
    let mut with_path = connect();
    with_path.push(field(":path", "/"));
    refused(with_path);

    let mut with_scheme = connect();
    with_scheme.push(field(":scheme", "https"));
    refused(with_scheme);

    // RFC 9114 §4.4: and it must carry :authority.
    refused(vec![field(":method", "CONNECT")]);

    // RFC 8441 §4 requires :scheme and :path on an extended CONNECT, and RFC 9298 §3.4 requires
    // :authority for the connect-udp request this one is.
    for missing in [":scheme", ":path", ":authority"] {
        let fields = connect_udp()
            .into_iter()
            .filter(|f| f.name.as_ref() != missing.as_bytes())
            .collect();
        refused(fields);
    }

    // RFC 9114 §4.3.1: the agreement rule holds for an extended CONNECT too. For connect-udp
    // :authority is mandatory (RFC 9298 §3.4), but the rule about the two values agreeing is the
    // same either way.
    let mut disagreeing = connect_udp();
    disagreeing.push(field("host", "other.example:443"));
    refused(disagreeing);

    // RFC 9114 §4.3 with RFC 8441 §4: :protocol is defined for the extended CONNECT method only, so
    // anywhere else it is an undefined pseudo-header field.
    refused(vec![
        field(":method", "GET"),
        field(":protocol", "connect-udp"),
        field(":scheme", "https"),
        field(":authority", "example.com"),
        field(":path", "/"),
    ]);

    // RFC 9114 §4.3: only the five defined pseudo-headers, each once, all before any regular field,
    // and none defined for responses.
    let mut undefined = connect();
    undefined.insert(0, field(":volto", "1"));
    refused(undefined);

    let mut status = connect();
    status.insert(0, field(":status", "200"));
    refused(status);

    let mut repeated = connect();
    repeated.push(field(":authority", "example.com:443"));
    refused(repeated);

    refused(vec![
        field(":method", "CONNECT"),
        field("user-agent", "volto-test"),
        field(":authority", "example.com:443"),
    ]);

    // RFC 9114 §4.3.1: no request at all without :method.
    refused(vec![field(":authority", "example.com:443")]);

    // RFC 9114 §4.3.1: a present pseudo-header must not be empty.
    refused(vec![field(":method", "CONNECT"), field(":authority", "")]);

    // RFC 9114 §4.2: uppercase field names, and the Connection field.
    refused(vec![
        field(":method", "CONNECT"),
        field(":authority", "example.com:443"),
        field("User-Agent", "volto-test"),
    ]);

    let mut connection = connect();
    connection.push(field("connection", "keep-alive"));
    refused(connection);

    // RFC 9114 §4.2: TE may only say "trailers".
    let mut te = connect();
    te.push(field("te", "gzip"));
    refused(te);
}

/// RFC 9110 §5.5: the whitespace around a field value is not part of the value, so what every
/// reading below sees is what was sent rather than how it was padded.
#[test]
fn optional_whitespace_is_excluded_from_a_field_value() {
    for (padded, value) in [
        (&b" \tvalue \t"[..], &b"value"[..]),
        (b"value", b"value"),
        (b" \t ", b""),
        (b"", b""),
        // Only the ends: whitespace inside a value is part of it.
        (b" a b ", b"a b"),
    ] {
        assert_eq!(trim_optional_whitespace(padded), value, "{padded:?}");
    }

    // The field this most matters for: `auth` reads a scheme and a token, and a leading space would
    // leave it reading a scheme that is empty.
    let mut padded = connect();
    padded.push(field("proxy-authorization", " Basic dXNlcjE6czNjcmV0\t"));
    let request = build_request(padded).expect("accepted");
    assert_eq!(
        request
            .fields
            .get("proxy-authorization")
            .map(FieldValue::as_bytes),
        Some(&b"Basic dXNlcjE6czNjcmV0"[..])
    );

    // And the :authority/Host agreement of RFC 9114 §4.3.1 is judged on the values rather than on
    // their padding.
    assert!(
        build_request(vec![
            field(":method", "GET"),
            field(":scheme", "https"),
            field(":authority", "example.com"),
            field(":path", "/"),
            field("host", "  example.com "),
        ])
        .is_ok()
    );
}

/// The owned path of a decoded value trims in place, and accepts and refuses exactly what trimming
/// a slice and parsing it does.
#[test]
fn an_owned_value_is_trimmed_and_checked_like_a_borrowed_one() {
    for padded in [
        &b"value"[..],
        b" \tvalue",
        b"value\t ",
        b" \tvalue \t",
        b"\t a b \t",
        b" \t ",
        b"",
        b" \t\nvalue",
        b"  value\0",
        b"\tva\rlue ",
    ] {
        let expected = FieldValue::parse(trim_optional_whitespace(padded));
        assert_eq!(
            owned_field_value(Cow::Owned(padded.to_vec())),
            expected,
            "{padded:?}"
        );
        assert_eq!(
            owned_field_value(Cow::Borrowed(padded)),
            expected,
            "{padded:?}"
        );
    }
}

/// The same equivalence over arbitrary bytes.
#[test]
fn an_owned_value_matches_a_borrowed_one_for_any_bytes() {
    proptest::proptest!(|(value: Vec<u8>, leading in 0usize..4, trailing in 0usize..4)| {
        let mut padded = vec![b' '; leading];
        padded.extend_from_slice(&value);
        padded.extend(std::iter::repeat_n(b'\t', trailing));
        proptest::prop_assert_eq!(
            owned_field_value(Cow::Owned(padded.clone())),
            FieldValue::parse(trim_optional_whitespace(&padded))
        );
    });
}

/// A decoded literal name and value with no padding become the stored name and value: the buffers
/// `qpack::decode` allocated are kept, not copied.
#[test]
fn a_literal_field_keeps_the_buffers_it_was_decoded_into() {
    let name = b"proxy-authorization".to_vec();
    let value = b"Basic dXNlcjE6czNjcmV0".to_vec();
    let (name_at, value_at) = (name.as_ptr(), value.as_ptr());

    let mut section = connect();
    section.push(Field {
        name: Cow::Owned(name),
        value: Cow::Owned(value),
    });
    let request = build_request(section).expect("accepted");

    let (stored_name, stored_value) = request.fields.iter().next().expect("one field");
    assert_eq!(stored_name.as_ptr(), name_at, "the name was copied");
    assert_eq!(
        stored_value.as_bytes().as_ptr(),
        value_at,
        "the value was copied"
    );
}

/// An owned name is refused on the same grounds as a borrowed one, and a borrowed static-table
/// field keeps its static name and value pointers without allocating on the heap.
#[test]
fn an_owned_name_is_checked_like_a_borrowed_one() {
    for name in [&b"accept"[..], b"Accept", b"", b"a b", b"x:y", b"\xff"] {
        let expected = message::field_name(name);
        assert_eq!(
            owned_field_name(Cow::Owned(name.to_vec())).as_deref(),
            expected,
            "{name:?}"
        );
        assert_eq!(
            owned_field_name(Cow::Borrowed(name)).as_deref(),
            expected,
            "{name:?}"
        );
    }

    let static_name: &'static [u8] = b"accept-encoding";
    let static_value: &'static [u8] = b"gzip, deflate, br";
    let mut section = connect();
    section.push(Field {
        name: Cow::Borrowed(static_name),
        value: Cow::Borrowed(static_value),
    });
    let request = build_request(section).expect("accepted");
    let (stored_name, stored_value) = request.fields.iter().next().expect("one field");
    assert_eq!(stored_name.as_ptr(), static_name.as_ptr());
    assert_eq!(stored_value.as_bytes().as_ptr(), static_value.as_ptr());
}

/// The one exception §4.2 makes for TE.
#[test]
fn te_trailers_is_allowed() {
    let mut fields = connect();
    fields.push(field("te", "trailers"));
    assert!(build_request(fields).is_ok());
}

/// Ordinary fields survive intact: this is how credentials reach `auth`.
#[test]
fn regular_fields_reach_the_request() {
    let mut fields = connect();
    fields.push(field("proxy-authorization", "Basic dXNlcjE6czNjcmV0"));

    let request = build_request(fields).expect("accepted");
    assert_eq!(
        request
            .fields
            .get("proxy-authorization")
            .map(FieldValue::as_bytes),
        Some(&b"Basic dXNlcjE6czNjcmV0"[..])
    );
}

/// The query is kept apart from the path, because the CONNECT-UDP template is a rule about each
/// (RFC 9298 §2).
#[test]
fn a_path_carries_its_query_separately() {
    let with_query = |path: &str| {
        let mut fields = connect_udp();
        fields[4] = field(":path", path);
        let request = build_request(fields).expect("accepted");
        (request.path.clone().expect("a path"), request.query.clone())
    };

    let (path, query) = with_query("/a/b?x=1&y=2");
    assert_eq!(&*path, "/a/b");
    assert_eq!(query.as_deref(), Some("x=1&y=2"));

    // A trailing "?" is a query that is present and empty, which is not the same as one that is
    // absent.
    let (path, query) = with_query("/a/b?");
    assert_eq!(&*path, "/a/b");
    assert_eq!(query.as_deref(), Some(""));

    let (path, query) = with_query("/a/b");
    assert_eq!(&*path, "/a/b");
    assert_eq!(query, None);
}

/// The pseudo-headers that name a target are checked for the characters RFC 3986 allows them, since
/// nothing downstream would refuse the rest as loudly.
#[test]
fn pseudo_headers_that_name_a_target_are_checked_for_syntax() {
    // A scheme is ALPHA then ALPHA / DIGIT / "+" / "-" / "." (RFC 3986 §3.1).
    assert!(build_request(replacing(":scheme", "coap+tcp")).is_ok());
    for scheme in ["1https", "http s", "http/1"] {
        refused(replacing(":scheme", scheme));
    }

    // An authority is unreserved / pct-encoded / sub-delims / ":@[]" (RFC 3986 §3.2); its shape is
    // `tunnel::tcp`'s to judge, not this.
    assert!(build_request(replacing(":authority", "[2001:db8::1]:443")).is_ok());
    assert!(build_request(replacing(":authority", "user@host:443")).is_ok());
    for authority in ["proxy example:443", "proxy.example:443/", "proxy\u{7f}:443"] {
        refused(replacing(":authority", authority));
    }

    // A path is an absolute path, and a fragment is not part of a target.
    for path in ["masque/udp/", "/a b", "/a#b", "/a\u{1}b"] {
        refused(replacing(":path", path));
    }

    // A query is pchar / "/" / "?" (RFC 3986 §3.4), and "#" opens a fragment there as much as it
    // does in a path.
    assert!(build_request(replacing(":path", "/a?b=c&d=%20e")).is_ok());
    for path in ["/a?b#c", "/a?b[c", "/a?b c", "/a?b\u{1}c"] {
        refused(replacing(":path", path));
    }

    // §4.3.1's asterisk form is OPTIONS's and is not a path: an ordinary request may carry it so
    // that the answer is the 501 an unimplemented method gets, and an extended CONNECT may not,
    // because RFC 8441 §4 asks it for the :path of a target URI.
    let mut options = vec![
        field(":method", "OPTIONS"),
        field(":scheme", "https"),
        field(":authority", "proxy.example:443"),
        field(":path", "*"),
    ];
    assert!(build_request(options.clone()).is_ok());
    refused(replacing(":path", "*"));

    // And an ordinary request is not thereby excused a real path.
    options[3] = field(":path", "masque/udp/");
    refused(options);
}

/// A "%" in a target is the start of `pct-encoded`, `"%" HEXDIG HEXDIG` (RFC 3986 §2.1), and never
/// a character of its own.
#[test]
fn a_percent_sign_must_begin_a_percent_encoded_octet() {
    for path in [
        "/.well-known/masque/udp/%5B2001%3adb8%3A%3A1%5D/53/",
        "/a?b=%20",
    ] {
        assert!(build_request(replacing(":path", path)).is_ok(), "{path}");
    }
    assert!(build_request(replacing(":authority", "proxy%2Dexample:443")).is_ok());

    for path in [
        "/.well-known/masque/udp/a%zz/53/",
        "/%",
        "/a%2",
        "/a%%41",
        "/a?b=%",
        "/a?b=%g0",
    ] {
        refused(replacing(":path", path));
    }
    refused(replacing(":authority", "proxy%:443"));
}

/// Streaming QPACK decoding preserves exact RFC 9204 / RFC 9114 error precedence: a later
/// connection-level `QPACK_DECOMPRESSION_FAILED` or `FieldSectionTooLarge` still wins over an
/// earlier stream-level `H3_MESSAGE_ERROR`.
#[test]
fn streaming_decode_preserves_qpack_and_size_error_precedence() {
    use bytes::BytesMut;

    // Undefined pseudo-header `:bogus` followed by a dynamic-table indexed reference (0x80).
    let mut block = BytesMut::new();
    qpack::encode(&mut block, [(b":bogus".as_slice(), b"1".as_slice())]);
    block.extend_from_slice(&[0x80]);

    let err = build_request_from_block(&block, 65_536).expect_err("dynamic ref must fail");
    assert_eq!(err.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(err.is_connection_error());

    // Undefined pseudo-header `:bogus` followed by a field pushing uncompressed size past budget.
    let mut over = BytesMut::new();
    qpack::encode(
        &mut over,
        [
            (b":bogus".as_slice(), b"1".as_slice()),
            (b"x-pad".as_slice(), b"0123456789".as_slice()),
        ],
    );
    let err = build_request_from_block(&over, 50).expect_err("oversized section must fail");
    assert_eq!(err.code(), Code::H3_EXCESSIVE_LOAD);
    assert!(err.is_field_section_too_large());
}

/// The single-pass 256-byte LUT validator matches the two-pass reference predicates on every byte
/// `0..=255`, every `%XY` pair, and malformed percent-encoding boundary shapes.
#[test]
fn uri_lut_single_pass_matches_reference_predicates() {
    fn ref_is_pchar(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=:@".contains(&byte)
    }

    fn ref_pct_complete(component: &[u8]) -> bool {
        component.split(|byte| *byte == b'%').skip(1).all(|after| {
            after
                .get(..2)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        })
    }

    fn ref_authority(bytes: &[u8]) -> bool {
        bytes
            .iter()
            .all(|byte| ref_is_pchar(*byte) || matches!(byte, b'[' | b']'))
            && ref_pct_complete(bytes)
    }

    fn ref_path(bytes: &[u8]) -> bool {
        bytes
            .iter()
            .all(|byte| ref_is_pchar(*byte) || *byte == b'/')
            && ref_pct_complete(bytes)
    }

    fn ref_query(bytes: &[u8]) -> bool {
        bytes
            .iter()
            .all(|byte| ref_is_pchar(*byte) || matches!(byte, b'/' | b'?'))
            && ref_pct_complete(bytes)
    }

    // Exhaustive check across all 256 single-byte values for each component and parser entry point.
    for byte in 0u8..=255 {
        let single = [byte];
        assert_eq!(
            is_valid_uri_component(&single, URI_AUTHORITY),
            ref_authority(&single),
            "authority LUT mismatch for byte 0x{byte:02x}"
        );
        assert_eq!(
            uri_authority(&single).is_ok(),
            ref_authority(&single),
            "uri_authority mismatch for byte 0x{byte:02x}"
        );
        assert_eq!(
            is_valid_uri_component(&single, URI_PATH),
            ref_path(&single),
            "path LUT mismatch for byte 0x{byte:02x}"
        );
        assert_eq!(
            is_valid_uri_component(&single, URI_QUERY),
            ref_query(&single),
            "query LUT mismatch for byte 0x{byte:02x}"
        );

        let path_sample = [b'/', byte];
        let expected_path = if byte == b'?' {
            // `/?` splits into path `/` and empty query ``, both valid.
            true
        } else {
            ref_path(&path_sample)
        };
        assert_eq!(
            split_target(&path_sample, true).is_ok(),
            expected_path,
            "split_target path mismatch for byte 0x{byte:02x}"
        );

        let query_sample = [b'/', b'?', byte];
        assert_eq!(
            split_target(&query_sample, true).is_ok(),
            ref_query(&[byte]),
            "split_target query mismatch for byte 0x{byte:02x}"
        );
    }

    // Exhaustive check across all 65,536 `%XY` pairs.
    for x in 0u8..=255 {
        for y in 0u8..=255 {
            let pct = [b'%', x, y];
            let expected = x.is_ascii_hexdigit() && y.is_ascii_hexdigit();
            assert_eq!(is_valid_uri_component(&pct, URI_AUTHORITY), expected);
            assert_eq!(is_valid_uri_component(&pct, URI_PATH), expected);
            assert_eq!(is_valid_uri_component(&pct, URI_QUERY), expected);
        }
    }

    // Boundary shapes: trailing `%`/`%A`, chained/nested `%`, brackets, `/`, `?`, `#`, controls,
    // and non-ASCII bytes.
    let cases: &[&[u8]] = &[
        b"",
        b"%",
        b"%A",
        b"%41",
        b"%41%",
        b"%41%4",
        b"%41%42",
        b"%%41",
        b"%4%",
        b"%41 ",
        b"[::1]:443",
        b"/a/b?c=1&d=%2F",
        b"/a#frag",
        b"\x00",
        b"\x7f",
        b"\x80",
        b"\xff",
    ];
    for &case in cases {
        assert_eq!(
            is_valid_uri_component(case, URI_AUTHORITY),
            ref_authority(case),
            "authority mismatch for {case:?}"
        );
        assert_eq!(
            is_valid_uri_component(case, URI_PATH),
            ref_path(case),
            "path mismatch for {case:?}"
        );
        assert_eq!(
            is_valid_uri_component(case, URI_QUERY),
            ref_query(case),
            "query mismatch for {case:?}"
        );
    }
}
