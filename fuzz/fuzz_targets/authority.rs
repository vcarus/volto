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
            check(host, port);
            // The host is a slice of what the client sent, never something assembled here:
            // `example.com]:443` must not be dialled as `example.com`.
            assert!(
                rest.contains(host),
                "the dialled host {host:?} is not part of {rest:?}"
            );
            // Cross-parser oracle: every accepted TCP `:authority` must round-trip identically
            // through the RFC 9298 CONNECT-UDP URI template (percent-encoding `:` in IPv6).
            let encoded_host = if host.contains(':') {
                host.replace(':', "%3A")
            } else {
                host.to_owned()
            };
            let template = format!("{WELL_KNOWN_PREFIX}{encoded_host}/{port}/");
            let (udp_host, udp_port) = parse_target(&template, None).unwrap_or_else(|err| {
                panic!(
                    "TCP authority ({host:?}, {port}) failed CONNECT-UDP round-trip \
                     {template:?}: {err}"
                )
            });
            assert_eq!(
                (udp_host.as_str(), udp_port),
                (host, port),
                "TCP -> CONNECT-UDP round-trip altered target"
            );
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
        check(&host, port);
        // Cross-parser oracle: every accepted CONNECT-UDP target must round-trip identically
        // through TCP `:authority` (bracketing IPv6 literals per RFC 3986).
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let (tcp_host, tcp_port) = split_authority(&authority).unwrap_or_else(|err| {
            panic!(
                "CONNECT-UDP target ({host:?}, {port}) failed TCP round-trip {authority:?}: {err}"
            )
        });
        assert_eq!(
            (tcp_host, tcp_port),
            (host.as_str(), port),
            "CONNECT-UDP -> TCP round-trip altered target"
        );
    }
});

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
