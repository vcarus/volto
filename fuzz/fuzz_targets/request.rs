//! Four modes on the request and response validators, chosen by the first byte.
//!
//! [`build_request`] and [`build_response`] are where RFC 9114 §4.1.2's "malformed" verdict is
//! reached, and every pseudo-header syntax rule in `h3::message` is reached through them. They sit
//! one step past [`qpack::decode`], which the `qpack` target already covers on its own; what is new
//! here is the pass that turns a decoded section into a [`Request`] or `(Status, Fields)`.
//!
//! Bit 1 of the first byte picks the validator: 0 for [`build_request`], 1 for [`build_response`].
//! Bit 0 picks how the section is built:
//!
//! * Even inputs (bit 0 = 0): the whole path a peer's bytes take, comparing the streaming
//!   production decoder (`build_request_from_block` / `build_response_from_block`) against the
//!   two-pass `qpack::decode` + `build_request` / `build_response` reference path for exact
//!   acceptance and error-precedence equivalence.
//! * Odd inputs (bit 0 = 1): a section cut straight out of the input using dictionaries as well as
//!   raw bytes, so the fuzzer varies pseudo-header combinations rather than QPACK encodings.
//!
//! Both modes check the same invariants on an accepted request or response. On requests, two
//! judgements that read an accepted request (`connection_specific_field` and `udp::validate`) are
//! also called so neither may panic on anything `build_request` let through.

#![no_main]

use std::borrow::Cow;

use libfuzzer_sys::fuzz_target;
use volto::h3::MAX_FIELD_SECTION_SIZE;
use volto::h3::message::{FieldValue, Fields, Method, Request, Status, field_name, token};
use volto::h3::qpack::{self, Field};
use volto::h3::request::{build_request, build_request_from_block};
use volto::h3::response::{build_response, build_response_from_block};

/// Names worth spelling exactly: the five pseudo-headers of RFC 9114 §4.3, the Host field §4.3.1
/// lets stand in for `:authority`, and the fields the tunnels refuse a request for.
const NAMES: [&[u8]; 12] = [
    b":method",
    b":scheme",
    b":authority",
    b":path",
    b":protocol",
    b":status",
    b"host",
    b"te",
    b"connection",
    b"content-length",
    b"content-type",
    b"proxy-authorization",
];

/// Values worth spelling exactly: what a real CONNECT or CONNECT-UDP carries.
const VALUES: [&[u8]; 10] = [
    b"CONNECT",
    b"GET",
    b"https",
    b"connect-udp",
    b"example.com:443",
    b"[2001:db8::1]:443",
    b"/.well-known/masque/udp/example.com/53/",
    b"/",
    b"trailers",
    b"",
];

/// Names worth spelling in a response: `:status`, request pseudo-headers that must be refused, and
/// every connection-specific field that RFC 9114 §4.2 forbids in a response.
const RESPONSE_NAMES: [&[u8]; 13] = [
    b":status",
    b":method",
    b":scheme",
    b":authority",
    b":path",
    b":protocol",
    b"connection",
    b"proxy-connection",
    b"keep-alive",
    b"te",
    b"transfer-encoding",
    b"upgrade",
    b"proxy-status",
];

/// Values worth spelling in a response: valid, interim, forbidden (101), out-of-range, and 600..999
/// statuses alongside regular header values.
const RESPONSE_VALUES: [&[u8]; 12] = [
    b"200",
    b"100",
    b"101",
    b"103",
    b"407",
    b"500",
    b"600",
    b"999",
    b"099",
    b"Basic realm=\"volto\"",
    b"trailers",
    b"",
];

/// Most fields one section may carry, so a huge input cannot make one run long.
const MAX_FIELDS: usize = 64;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };

    if mode & 2 != 0 {
        if mode & 1 == 0 {
            let streaming = build_response_from_block(rest, MAX_FIELD_SECTION_SIZE);
            let two_pass = qpack::decode(rest, MAX_FIELD_SECTION_SIZE).and_then(build_response);
            match (streaming, two_pass) {
                (Ok((s_status, s_fields)), Ok((t_status, t_fields))) => {
                    assert_eq!(
                        s_status, t_status,
                        "streaming and two-pass response status differ"
                    );
                    assert_fields_eq(&s_fields, &t_fields);
                    check_response(s_status, &s_fields);
                }
                (Err(s_err), Err(t_err)) => {
                    assert_eq!(
                        s_err, t_err,
                        "streaming and two-pass response violation differ"
                    );
                }
                (Ok(_), Err(t_err)) => {
                    panic!("streaming accepted response that two-pass rejected: {t_err}");
                }
                (Err(s_err), Ok(_)) => {
                    panic!("streaming rejected response that two-pass accepted: {s_err}");
                }
            }
            return;
        }
        if let Ok((status, fields)) =
            build_response(cut_section(rest, &RESPONSE_NAMES, &RESPONSE_VALUES))
        {
            check_response(status, &fields);
        }
        return;
    }

    if mode & 1 == 0 {
        // The reachable path: streaming production entry point must match two-pass decode+build.
        let streaming = build_request_from_block(rest, MAX_FIELD_SECTION_SIZE);
        let two_pass = qpack::decode(rest, MAX_FIELD_SECTION_SIZE).and_then(build_request);
        match (streaming, two_pass) {
            (Ok(s_req), Ok(t_req)) => {
                assert_requests_eq(&s_req, &t_req);
                check(&s_req);
            }
            (Err(s_err), Err(t_err)) => {
                assert_eq!(
                    s_err, t_err,
                    "streaming and two-pass request violation differ"
                );
            }
            (Ok(_), Err(t_err)) => {
                panic!("streaming accepted request that two-pass rejected: {t_err}");
            }
            (Err(s_err), Ok(_)) => {
                panic!("streaming rejected request that two-pass accepted: {s_err}");
            }
        }
        return;
    }

    if let Ok(request) = build_request(cut_section(rest, &NAMES, &VALUES)) {
        check(&request);
    }
});

/// Asserts two accepted field lists carry identical `(name, value)` lines in identical order.
fn assert_fields_eq(a: &Fields, b: &Fields) {
    assert_eq!(a.len(), b.len(), "field count differs");
    for ((an, av), (bn, bv)) in a.iter().zip(b.iter()) {
        assert_eq!(an, bn, "field name differs");
        assert_eq!(av.as_bytes(), bv.as_bytes(), "field value differs");
    }
}

/// Asserts two accepted requests match across all pseudo-headers and regular field lines.
fn assert_requests_eq(a: &Request, b: &Request) {
    assert_eq!(a.method, b.method, "request method differs");
    assert_eq!(a.scheme, b.scheme, "request scheme differs");
    assert_eq!(a.authority, b.authority, "request authority differs");
    assert_eq!(a.path, b.path, "request path differs");
    assert_eq!(a.query, b.query, "request query differs");
    assert_eq!(a.protocol, b.protocol, "request protocol differs");
    assert_fields_eq(&a.fields, &b.fields);
}

/// Cuts a field section out of arbitrary bytes.
///
/// Each field is a selector byte, then a name and a value that are either an index into the
/// dictionaries above or a length-prefixed run of raw bytes.
fn cut_section(mut input: &[u8], names: &[&'static [u8]], values: &[&'static [u8]]) -> Vec<Field> {
    let mut section = Vec::new();

    while section.len() < MAX_FIELDS {
        let Some((&selector, rest)) = input.split_first() else {
            break;
        };
        input = rest;

        let Some((name, rest)) = cut_token(input, selector & 0x0f, names) else {
            break;
        };
        input = rest;
        let Some((value, rest)) = cut_token(input, selector >> 4, values) else {
            break;
        };
        input = rest;

        section.push(Field { name, value });
    }

    section
}

/// One name or value: a dictionary entry, or a length-prefixed run of bytes.
///
/// `choice` below the dictionary's length picks an entry and costs no input bytes; anything else
/// takes a length byte and that many bytes of input, so a value the dictionary does not hold is
/// still reachable.
fn cut_token<'a>(
    input: &'a [u8],
    choice: u8,
    dictionary: &[&'static [u8]],
) -> Option<(Cow<'static, [u8]>, &'a [u8])> {
    if let Some(entry) = dictionary.get(usize::from(choice)) {
        return Some((Cow::Borrowed(entry), input));
    }

    let (&length, rest) = input.split_first()?;
    let length = usize::from(length) % 40;
    let token = rest.get(..length)?;
    Some((Cow::Owned(token.to_vec()), &rest[length..]))
}

/// What every accepted request promises, whichever shape it has.
fn check(request: &Request) {
    // The two judgements a request passes on its way to a tunnel, called here because neither may
    // panic on anything `build_request` accepted. Both are `#[doc(hidden)] pub` seams over the
    // functions the request path itself calls (D83), so a finding is a finding in what the server
    // runs.
    let _ = volto::tunnel::connection_specific_field(request);
    let _ = volto::tunnel::udp::validate(request);

    // A method survives a round trip through its own parser: the token is kept as it arrived, which
    // is what a 501 has to name.
    assert_eq!(
        Method::parse(request.method.as_str().as_bytes()).as_ref(),
        Some(&request.method),
        "a method must re-parse as itself"
    );

    let mut hosts = 0;
    for (name, value) in request.fields.iter() {
        assert!(
            !name.starts_with(':'),
            "a pseudo-header must not reach the regular fields: {name:?}"
        );
        assert!(
            field_name(name.as_bytes()).is_some(),
            "a field name must be a lowercase token: {name:?}"
        );
        assert!(
            FieldValue::parse(value.as_bytes()).is_some(),
            "a field value must be one every octet of which is legal: {value:?}"
        );

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2
        //# any message containing connection-specific fields MUST be treated
        //# as malformed
        assert_ne!(name, "connection", "the Connection field survived");

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2
        //# The only exception to this is the TE header field [...] it MUST NOT
        //# contain any value other than "trailers".
        if name == "te" {
            assert_eq!(value.as_bytes(), b"trailers", "a TE field said something");
        }

        // RFC 9110 §5.5's optional whitespace was excluded before anything evaluated the value.
        // That is what makes the agreement check below and `auth` read the value the peer actually
        // sent.
        let bytes = value.as_bytes();
        assert!(
            !matches!(bytes.first(), Some(b' ' | b'\t')),
            "leading whitespace survived: {value:?}"
        );
        assert!(
            !matches!(bytes.last(), Some(b' ' | b'\t')),
            "trailing whitespace survived: {value:?}"
        );

        hosts += usize::from(name == "host");
    }

    // A second Host field could say anything at all, since the agreement check reads whichever came
    // first: the request-smuggling shape this proxy least wants to be the first hop of.
    assert!(hosts <= 1, "{hosts} Host fields survived");

    let classic_connect = request.method == Method::Connect && request.protocol.is_none();
    if classic_connect {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.4
        //# The :scheme and :path pseudo-header fields are omitted
        assert!(request.scheme.is_none(), "a CONNECT carries no :scheme");
        assert!(request.path.is_none(), "a CONNECT carries no :path");
        assert!(request.query.is_none(), "a CONNECT carries no query");
        assert!(
            request.authority.is_some(),
            "a CONNECT names the host and port to connect to"
        );
    } else {
        // Every other shape is built from a scheme, an authority and a path.
        assert!(request.scheme.is_some(), "a request names a :scheme");
        assert!(request.authority.is_some(), "a request names an authority");
        assert!(request.path.is_some(), "a request names a :path");

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3.1
        //# If both fields are present, they MUST contain the same value.
        //
        // The authority is what gets dialled, so a Host field that outlived a disagreement is a
        // target the client did not name.
        if let Some(host) = request.fields.get("host") {
            assert_eq!(
                Some(host.as_bytes()),
                request.authority.as_deref().map(str::as_bytes),
                "the authority and the Host field disagree"
            );
        }
    }

    if let Some(scheme) = request.scheme.as_deref() {
        assert!(
            scheme.starts_with(|first: char| first.is_ascii_alphabetic()),
            "a scheme begins with a letter: {scheme:?}"
        );
    }

    if let Some(protocol) = request.protocol.as_deref() {
        //= https://www.rfc-editor.org/rfc/rfc8441#section-4
        //# The pseudo-header field is single valued and
        //# contains a value from the "Hypertext Transfer Protocol (HTTP)
        //# Upgrade Token Registry"
        // An upgrade token is a `token` (RFC 9110 §16.7, §7.8), so no non-tchar octet survives.
        assert!(
            token(protocol.as_bytes()).is_some(),
            "a :protocol is a token: {protocol:?}"
        );
    }

    if let Some(authority) = request.authority.as_deref() {
        // `tunnel::tcp` and `ConnectionResolver::lookup` are handed this without re-checking.
        assert!(!authority.is_empty(), "an authority is never empty");
        assert!(authority.is_ascii(), "an authority is ASCII: {authority:?}");
    }

    if let Some(path) = request.path.as_deref() {
        assert!(
            path == "*" || path.starts_with('/'),
            "a path is absolute or the asterisk form: {path:?}"
        );
        // The query was split off, so the path cannot still carry one.
        assert!(!path.contains('?'), "a path holds no query: {path:?}");
    }
}

/// What every accepted response promises under RFC 9114 §4.1.2, §4.2, §4.3.2, and §4.5.
fn check_response(status: Status, fields: &Fields) {
    let code: u16 = status
        .as_str()
        .parse()
        .expect("a status is three ASCII digits");
    assert!((100..=999).contains(&code), "status out of range: {code}");
    assert_ne!(code, 101, "101 Switching Protocols is forbidden in HTTP/3");
    assert_eq!(
        Status::parse(status.as_str().as_bytes()),
        Some(status),
        "a status must re-parse as itself"
    );

    for (name, value) in fields.iter() {
        assert!(
            !name.starts_with(':'),
            "a pseudo-header must not reach the regular fields: {name:?}"
        );
        assert!(
            field_name(name.as_bytes()).is_some(),
            "a field name must be a lowercase token: {name:?}"
        );
        assert!(
            !matches!(
                name,
                "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "te"
                    | "transfer-encoding"
                    | "upgrade"
            ),
            "a connection-specific field survived in a response: {name:?}"
        );
        assert!(
            FieldValue::parse(value.as_bytes()).is_some(),
            "a field value must be one every octet of which is legal: {value:?}"
        );
        let bytes = value.as_bytes();
        assert!(
            !matches!(bytes.first(), Some(b' ' | b'\t')),
            "leading whitespace survived: {value:?}"
        );
        assert!(
            !matches!(bytes.last(), Some(b' ' | b'\t')),
            "trailing whitespace survived: {value:?}"
        );
    }
}
