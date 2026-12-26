use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use proptest::prelude::*;

use super::*;

#[test]
fn proxy_status_values_are_rfc_9209_shaped() {
    for (error, expected) in [
        (ProxyError::DnsError, "dns_error"),
        (ProxyError::DnsTimeout, "dns_timeout"),
        (
            ProxyError::DestinationIpProhibited,
            "destination_ip_prohibited",
        ),
        (
            ProxyError::ConnectionLimitReached,
            "connection_limit_reached",
        ),
        (ProxyError::HttpRequestDenied, "http_request_denied"),
        (ProxyError::ProxyInternalError, "proxy_internal_error"),
    ] {
        let value = error.field_value();
        // `<identifier>; error=<type>`: the identifier names this proxy, the parameter names the
        // failure.
        assert_eq!(value, format!("volto; error={expected}"));

        let fields = error.fields();
        assert_eq!(
            fields.get(PROXY_STATUS).and_then(FieldValue::to_str),
            Some(value)
        );
    }
}

/// RFC 9209 §2.3 pairs each registered type with a recommended status. Every pairing here is the
/// registry's, except the documented D11 choice of 403 for a destination the policy refuses.
#[test]
fn every_error_type_carries_its_recommended_status() {
    for (error, expected) in [
        (ProxyError::DnsError, Status::BAD_GATEWAY),
        (ProxyError::DnsTimeout, Status::GATEWAY_TIMEOUT),
        (ProxyError::ConnectionRefused, Status::BAD_GATEWAY),
        (ProxyError::ConnectionTimeout, Status::GATEWAY_TIMEOUT),
        (
            ProxyError::DestinationUnavailable,
            Status::SERVICE_UNAVAILABLE,
        ),
        (
            ProxyError::ConnectionLimitReached,
            Status::SERVICE_UNAVAILABLE,
        ),
        (ProxyError::HttpRequestDenied, Status::FORBIDDEN),
        (ProxyError::DestinationIpProhibited, Status::FORBIDDEN),
        (
            ProxyError::ProxyInternalError,
            Status::INTERNAL_SERVER_ERROR,
        ),
    ] {
        assert_eq!(
            error.recommended_status(),
            expected,
            "{error:?} must answer {expected}"
        );
    }
}

/// A failure of *this host* is not a report about the target (D89).
///
/// Every errno here is raised by the allocation itself, before anything is addressed anywhere, so
/// none of them can be evidence that "the next hop [is] unavailable", RFC 9209 §2.3.4's definition
/// of the type they used to be reported as. `proxy_internal_error` is §2.3.30's "internal error
/// unrelated to the origin", which is what happened.
#[test]
fn a_local_resource_failure_does_not_blame_the_target() {
    for code in [
        Errno::MFILE,
        Errno::NFILE,
        Errno::NOBUFS,
        Errno::NOMEM,
        Errno::ADDRNOTAVAIL,
    ] {
        let error = std::io::Error::from(code);
        assert_eq!(
            ProxyError::from_connect_error(&error),
            ProxyError::ProxyInternalError,
            "errno {code} ({error}) is this host's failure, not the target's"
        );
        assert_eq!(
            ProxyError::from_connect_error(&error).recommended_status(),
            Status::INTERNAL_SERVER_ERROR
        );
    }
}

/// The other side of that line: a failure that really is about reaching this target keeps saying
/// so.
///
/// `EACCES` and `EPERM` are the pair worth naming: a local firewall refusing the route to one
/// destination is a fact about that destination, however local the component enforcing it is.
#[test]
fn a_failure_to_reach_the_target_still_blames_the_target() {
    for code in [
        Errno::CONNREFUSED,
        Errno::TIMEDOUT,
        Errno::HOSTUNREACH,
        Errno::NETUNREACH,
        Errno::ACCESS,
        Errno::PERM,
    ] {
        let error = std::io::Error::from(code);
        assert_ne!(
            ProxyError::from_connect_error(&error),
            ProxyError::ProxyInternalError,
            "errno {code} ({error}) is about the target"
        );
    }
}

/// The three failures `from_connect_error` distinguishes, each onto its own type, which
/// `every_error_type_carries_its_recommended_status` then holds to three different statuses.
#[test]
fn connect_errors_map_onto_registered_types() {
    use std::io::{Error, ErrorKind};

    assert_eq!(
        ProxyError::from_connect_error(&Error::from(ErrorKind::ConnectionRefused)),
        ProxyError::ConnectionRefused
    );
    assert_eq!(
        ProxyError::from_connect_error(&Error::from(ErrorKind::TimedOut)),
        ProxyError::ConnectionTimeout
    );
    assert_eq!(
        ProxyError::from_connect_error(&Error::from(ErrorKind::PermissionDenied)),
        ProxyError::DestinationUnavailable
    );
}

/// Reads the `Proxy-Status` field out of a field list.
fn proxy_status(fields: &Fields) -> String {
    fields
        .get(PROXY_STATUS)
        .and_then(FieldValue::to_str)
        .expect("every refusal carries a Proxy-Status field")
        .to_owned()
}

/// RFC 9209 §2.1.2's `next-hop` "identifies the intermediary or origin server selected (and used,
/// if contacted) to obtain this response", so it belongs on the failures that are about reaching
/// one, and nowhere else.
#[test]
fn only_failures_to_reach_a_hop_name_it() {
    let hop: SocketAddr = "192.0.2.7:443".parse().expect("address");

    for error in [
        ProxyError::ConnectionRefused,
        ProxyError::ConnectionTimeout,
        ProxyError::DestinationUnavailable,
    ] {
        assert_eq!(
            proxy_status(&error.fields_with_next_hop(Some(hop))),
            format!("{}; next-hop=\"192.0.2.7:443\"", error.field_value())
        );
    }
}

/// The exclusions, and the reason for the middle two: a policy refusal that echoed the resolved
/// address would hand the client this server's view of a name it is not allowed to reach: an
/// internal DNS mapping, read straight out of the refusal. `dns_error` has no hop to name at all.
#[test]
fn refusals_that_are_not_about_a_hop_never_echo_an_address() {
    let hop: SocketAddr = "10.1.2.3:53".parse().expect("address");

    for error in [
        ProxyError::DnsError,
        ProxyError::DnsTimeout,
        ProxyError::DestinationIpProhibited,
        ProxyError::HttpRequestDenied,
        ProxyError::ConnectionLimitReached,
        // Nothing was contacted, so there is no hop this one could name even though it is
        // produced by the connect step (D89).
        ProxyError::ProxyInternalError,
    ] {
        let value = proxy_status(&error.fields_with_next_hop(Some(hop)));
        assert_eq!(
            value,
            error.field_value(),
            "{error:?} must stay exactly as it is without a next-hop"
        );
        assert!(
            !value.contains("10.1.2.3") && !value.contains("next-hop"),
            "{error:?} leaked an address: {value}"
        );
    }
}

/// No address to report (an empty candidate list) leaves the field as the plain one, byte for byte.
#[test]
fn a_missing_address_leaves_the_field_untouched() {
    for error in [
        ProxyError::ConnectionRefused,
        ProxyError::ConnectionTimeout,
        ProxyError::DestinationUnavailable,
    ] {
        assert_eq!(
            error.fields_with_next_hop(None).get(PROXY_STATUS),
            error.fields().get(PROXY_STATUS)
        );
    }
}

/// RFC 9209 §2.1.2 accepts a String or a Token, and RFC 8941 §3.3.3 defines the String:
/// DQUOTE-delimited, with DQUOTE and backslash escaped. An IPv6 hop is the case that decides it:
/// its brackets are not Token characters.
#[test]
fn a_next_hop_is_a_quoted_structured_field_string() {
    let ipv6: SocketAddr = "[2001:db8::1]:53".parse().expect("address");
    assert_eq!(
        proxy_status(&ProxyError::ConnectionRefused.fields_with_next_hop(Some(ipv6))),
        "volto; error=connection_refused; next-hop=\"[2001:db8::1]:53\""
    );

    // The escaping rule itself, on inputs a socket address cannot produce but the encoder must
    // still handle.
    assert_eq!(sf_string("192.0.2.7:443"), "\"192.0.2.7:443\"");
    assert_eq!(sf_string("[2001:db8::1]:53"), "\"[2001:db8::1]:53\"");
    assert_eq!(sf_string(r#"a"b"#), r#""a\"b""#);
    assert_eq!(sf_string(r"a\b"), r#""a\\b""#);
    assert_eq!(sf_string(""), "\"\"");
}

/// Parses an RFC 8941 §3.3.3 quoted String back into its raw characters, rejecting unescaped `"`
/// or `\` and any escape sequence other than `\"` or `\\`.
fn parse_rfc8941_string(encoded: &str) -> Result<String, &'static str> {
    let inner = encoded
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or("missing surrounding quotes")?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Err("unescaped quote inside structured field string"),
            '\\' => match chars.next() {
                Some(escaped @ ('"' | '\\')) => out.push(escaped),
                Some(_) => return Err("invalid escape sequence"),
                None => return Err("trailing backslash"),
            },
            other if (' '..='~').contains(&other) => out.push(other),
            _ => return Err("character outside RFC 8941 printable ASCII"),
        }
    }
    Ok(out)
}

/// `sf_string` must encode any printable ASCII input into a valid RFC 8941 §3.3.3 String that
/// round-trips back to the exact input.
#[test]
fn sf_string_round_trips_arbitrary_printable_ascii() {
    let char_strategy = prop_oneof![
        3 => prop::sample::select(vec!['"', '\\', ' ', '[', ']', ':', ';', '=']),
        5 => (0x20u8..=0x7eu8).prop_map(char::from),
    ];
    let string_strategy = prop::collection::vec(char_strategy, 0..=128)
        .prop_map(|chars| chars.into_iter().collect::<String>());

    proptest!(|(input in string_strategy)| {
        let encoded = sf_string(&input);
        prop_assert!(encoded.starts_with('"'));
        prop_assert!(encoded.ends_with('"'));
        let decoded = parse_rfc8941_string(&encoded)
            .unwrap_or_else(|err| panic!("invalid RFC 8941 string {encoded:?}: {err}"));
        prop_assert_eq!(decoded, input);
    });
}

/// Every `ProxyError` variant and arbitrary IPv4/IPv6 `Option<SocketAddr>` must produce a valid
/// `Proxy-Status` field that discloses `next-hop` if and only if `next_hop.is_some()` and
/// `discloses_next_hop()` hold.
#[test]
fn fields_with_next_hop_discloses_only_for_permitted_variants() {
    let error_strategy = prop::sample::select(vec![
        ProxyError::DnsError,
        ProxyError::DnsTimeout,
        ProxyError::DestinationIpProhibited,
        ProxyError::DestinationUnavailable,
        ProxyError::ConnectionRefused,
        ProxyError::ConnectionTimeout,
        ProxyError::ProxyInternalError,
        ProxyError::ConnectionLimitReached,
        ProxyError::HttpRequestDenied,
    ]);
    let ip_strategy = prop_oneof![
        any::<[u8; 4]>().prop_map(|octets| IpAddr::V4(Ipv4Addr::from(octets))),
        any::<[u8; 16]>().prop_map(|octets| IpAddr::V6(Ipv6Addr::from(octets))),
    ];
    let next_hop_strategy =
        prop::option::of((ip_strategy, any::<u16>()).prop_map(SocketAddr::from));

    proptest!(|(error in error_strategy, next_hop in next_hop_strategy)| {
        let fields = error.fields_with_next_hop(next_hop);
        let value = proxy_status(&fields);
        let base = error.field_value();

        if let Some(addr) = next_hop.filter(|_| error.discloses_next_hop()) {
            let expected = format!("{base}; next-hop={}", sf_string(&addr.to_string()));
            prop_assert_eq!(&value, &expected);
            let quoted = value
                .strip_prefix(&format!("{base}; next-hop="))
                .expect("next-hop prefix");
            let parsed_addr = parse_rfc8941_string(quoted).expect("valid quoted next-hop");
            prop_assert_eq!(parsed_addr, addr.to_string());
        } else {
            prop_assert_eq!(&value, base);
            prop_assert!(!value.contains("next-hop"));
            if let Some(addr) = next_hop {
                prop_assert!(!value.contains(&addr.ip().to_string()));
                prop_assert!(!value.contains(&addr.to_string()));
                prop_assert!(!value.chars().any(|ch| ch.is_ascii_digit() || ch == ':' || ch == '[' || ch == ']'));
            }
        }
    });
}
