//! The two parsers that turn a client-named target into a host and a port, chosen by the first
//! byte.
//!
//! They are one decision reached along two routes: `tcp::split_authority` reads the `:authority` of
//! a classic CONNECT (RFC 9114 §4.4), `udp::parse_target` reads the RFC 9298 §2 URI template of a
//! CONNECT-UDP. What comes out of either is what gets dialled and what gets logged, so they are
//! fuzzed together and held to the same invariants.
//!
//! Even inputs: the template, with the well-known prefix optionally prepended so the fuzzer reaches
//! the segment rules without having to spell it, and the query split off at the first "?" exactly
//! as `request::split_target` does before handing the two halves over.
//!
//! Odd inputs: the authority form.
//!
//! Both parsers take a `&str`, because a peer's bytes have already been through RFC 3986's
//! character rules by the time either is called; an input that is not UTF-8 is one no route can
//! produce, so it is dropped rather than coerced.

#![no_main]

use std::fmt::Write as _;

use libfuzzer_sys::fuzz_target;
use volto::tunnel::tcp::split_authority;
use volto::tunnel::udp::{WELL_KNOWN_PREFIX, parse_target};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let Ok(rest) = std::str::from_utf8(rest) else {
        return;
    };

    if mode & 1 == 1 {
        if let Ok((host, port)) = split_authority(rest) {
            // The host is a slice of what the client sent, never something assembled here:
            // `example.com]:443` must not be dialled as `example.com`.
            assert!(
                rest.contains(host),
                "the dialled host {host:?} is not part of {rest:?}"
            );
            check_target_oracles(host, port);
        }
        return;
    }

    // `:path` is split at the first "?" before either half reaches the template parser; an absent
    // "?" is an absent query, and a trailing one is a query that is present and empty.
    let (path, query) = match rest.find('?') {
        Some(mark) => (&rest[..mark], Some(&rest[mark + 1..])),
        None => (rest, None),
    };

    let prefixed;
    let path = if mode & 2 == 0 {
        path
    } else {
        prefixed = format!("{WELL_KNOWN_PREFIX}{path}");
        &prefixed
    };

    if let Ok((host, port)) = parse_target(path, query) {
        check_target_oracles(&host, port);
    }
});

/// Percent-encodes every byte outside RFC 3986 `unreserved` (`:` and sub-delims `!$&'()*+,;=`)
/// using either uppercase (`%XX`) or lowercase (`%xx`) hex digits.
fn percent_encode_non_unreserved(host: &str, upper: bool) -> String {
    let mut out = String::with_capacity(host.len());
    for byte in host.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else if upper {
            let _ = write!(out, "%{byte:02X}");
        } else {
            let _ = write!(out, "%{byte:02x}");
        }
    }
    out
}

/// Cross-parser and malformed-variant oracles enforced on every accepted `(host, port)`.
fn check_target_oracles(host: &str, port: u16) {
    check(host, port);

    // 1. Uppercase and lowercase RFC 3986 percent-encoding of `:` and sub-delims round-trips
    // identically through `udp::parse_target`.
    let encoded_upper = percent_encode_non_unreserved(host, true);
    let encoded_lower = percent_encode_non_unreserved(host, false);
    let template_upper = format!("{WELL_KNOWN_PREFIX}{encoded_upper}/{port}/");
    let template_lower = format!("{WELL_KNOWN_PREFIX}{encoded_lower}/{port}/");

    for template in [&template_upper, &template_lower] {
        let (udp_host, udp_port) = parse_target(template, None).unwrap_or_else(|err| {
            panic!("accepted target ({host:?}, {port}) failed CONNECT-UDP round-trip {template:?}: {err}")
        });
        assert_eq!(
            (udp_host.as_str(), udp_port),
            (host, port),
            "CONNECT-UDP percent-encoded round-trip altered target"
        );
    }

    // 2. Empty query matches `None`, while non-empty query strings and extra path segments fail.
    let (empty_q_host, empty_q_port) =
        parse_target(&template_upper, Some("")).unwrap_or_else(|err| {
            panic!("empty query rejected for accepted target ({host:?}, {port}): {err}")
        });
    assert_eq!((empty_q_host.as_str(), empty_q_port), (host, port));
    assert!(
        parse_target(&template_upper, Some("k=v")).is_err(),
        "non-empty query must be rejected for {template_upper:?}"
    );
    let extra = format!("{template_upper}extra/");
    assert!(
        parse_target(&extra, None).is_err(),
        "extra path segment must be rejected for {extra:?}"
    );

    // 3. TCP `:authority` round-trips identically (bracketing IPv6 literals per RFC 3986).
    let auth_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let authority = format!("{auth_host}:{port}");
    let (tcp_host, tcp_port) = split_authority(&authority).unwrap_or_else(|err| {
        panic!("accepted target ({host:?}, {port}) failed TCP round-trip {authority:?}: {err}")
    });
    assert_eq!(
        (tcp_host, tcp_port),
        (host, port),
        "TCP authority round-trip altered target"
    );

    // 4. Both parsers reject leading-zero ports and port zero.
    assert!(
        split_authority(&format!("{auth_host}:0{port}")).is_err(),
        "TCP authority must reject leading-zero port for {auth_host:?}"
    );
    assert!(
        split_authority(&format!("{auth_host}:0")).is_err(),
        "TCP authority must reject port 0 for {auth_host:?}"
    );
    assert!(
        parse_target(
            &format!("{WELL_KNOWN_PREFIX}{encoded_upper}/0{port}/"),
            None
        )
        .is_err(),
        "CONNECT-UDP must reject leading-zero port for {encoded_upper:?}"
    );
    assert!(
        parse_target(&format!("{WELL_KNOWN_PREFIX}{encoded_upper}/0/"), None).is_err(),
        "CONNECT-UDP must reject port 0 for {encoded_upper:?}"
    );
}

/// What both parsers promise about a target they accepted.
fn check(host: &str, port: u16) {
    assert!(!host.is_empty(), "an accepted target names a host");
    assert_ne!(port, 0, "port zero is not a port");
    // `tunnel::parse_host`, the rule both parsers share: an IPv6 address, or a reg-name or IPv4
    // address made of RFC 3986's `unreserved` and `sub-delims`. Brackets belong to the URI syntax
    // the host was cut out of, so neither form leaves one in the host.
    assert!(
        host.parse::<std::net::Ipv6Addr>().is_ok()
            || host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&byte)),
        "the host is neither an IPv6 address nor a reg-name: {host:?}"
    );
}
