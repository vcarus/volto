use std::time::Duration;

use super::*;

fn parse(path: &str) -> Result<(String, u16), &'static str> {
    parse_target(path, None)
}

/// Ruling 4 of D123: CONNECT-UDP opens its socket on the first address with a route, and goes on to
/// the other family when every preferred address has failed to connect, and only then.
///
/// No slot is spare, so the stand-in shows whether the other family was asked for at all, and the
/// wait for it is lookup time.
#[tokio::test(start_paused = true)]
async fn udp_goes_on_to_the_other_family_only_when_every_preferred_address_fails() {
    use crate::config::IpFamilyPreference;
    use crate::net::Family;
    use crate::tunnel::lab::{Answer, Lab, at, ms};

    for has_ipv4_route in [true, false] {
        let lab = Lab::new(
            Answer::Addresses(ms(0), vec!["192.0.2.1"]),
            Answer::Addresses(ms(30), vec!["2001:db8::1"]),
            Answer::Never,
        );
        let _held = lab.budget.hold_shared();

        let resolved = tunnel::resolve_within(
            "example.test",
            443,
            &lab.resolver,
            Some(ms(5_000)),
            IpFamilyPreference::Ipv4,
        )
        .await
        .expect("the name resolves");
        let other = resolved
            .other
            .expect("the other family is still to be read");
        let later =
            tunnel::later_addresses(other, &lab.resolver, None, <[std::net::SocketAddr]>::to_vec);

        let dial = |address: std::net::SocketAddr| async move {
            if address.is_ipv4() && !has_ipv4_route {
                Err(std::io::Error::from(std::io::ErrorKind::NetworkUnreachable))
            } else {
                Ok(address)
            }
        };
        let walk = tunnel::first_reachable_then(
            resolved.addresses,
            Some(later),
            None,
            dial,
            tunnel::no_spare_slot,
            tunnel::nothing_remembered,
            "test",
        )
        .await;

        let reached = match walk.result {
            Ok(address) => address,
            Err(failure) => panic!("no socket was opened: {}", failure.error),
        };
        assert_eq!(walk.reached, Some(reached));
        if has_ipv4_route {
            assert_eq!(reached, at("192.0.2.1"));
            assert_eq!(lab.asked(), vec![(Some(Family::Ipv4), ms(0))]);
            assert_eq!(walk.waited, Duration::ZERO);
        } else {
            assert_eq!(reached, at("2001:db8::1"));
            assert_eq!(
                lab.asked(),
                vec![(Some(Family::Ipv4), ms(0)), (Some(Family::Ipv6), ms(0))]
            );
            assert_eq!(walk.waited, ms(30));
            assert_eq!(walk.addresses, vec![at("192.0.2.1"), at("2001:db8::1")]);
        }
    }
}

/// The other family's addresses meet the destination policy before the walk opens a socket to
/// them. The name answers with a documentation address, which the open policy allows and which has
/// no route here, and with an IPv6 multicast address, which no setting allows: only the first is
/// dialled.
#[tokio::test]
async fn the_other_familys_address_the_policy_refuses_is_not_dialled() {
    use crate::tunnel::lab::{Answer, Lab, at, ms};

    let (client, server) = crate::quic::tests::default_loopback_pair().await;
    let (mut send, _recv) = client.open_bi().await.expect("open a request stream");
    send.write_all(&[0x00, 0x00])
        .await
        .expect("write an empty DATA frame");
    let (server_send, server_recv) = server.accept_bi().await.expect("accept the stream");
    let mut stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);
    let config = crate::tunnel::lab::test_config("[security]\nallow_private_networks = true\n");
    let ctx = crate::tunnel::lab::test_context_with_shares(
        server,
        true,
        tunnel::Shares {
            resolver: Lab::new(
                Answer::Addresses(ms(0), vec!["192.0.2.1"]),
                Answer::Addresses(ms(0), vec!["ff02::1"]),
                Answer::Never,
            )
            .resolver,
            ..tunnel::Shares::for_tests(std::sync::Arc::new(tunnel::Generation::new(
                std::sync::Arc::new(config),
            )))
        },
    );
    let mut request = connect_udp_request();
    request.path = Some("/.well-known/masque/udp/example.test/443/".into());
    let (host, port) = target(&request, stream.id()).expect("a well-formed request");
    let dialled = std::cell::RefCell::new(Vec::new());

    let session = establish(host, port, &mut stream, &ctx, |address| {
        dialled.borrow_mut().push(address);
        std::future::ready(Err::<UdpSocket, _>(std::io::Error::from(
            std::io::ErrorKind::NetworkUnreachable,
        )))
    })
    .await;

    assert!(session.is_none(), "a socket with no route opens nothing");
    assert_eq!(dialled.into_inner(), vec![at("192.0.2.1")]);
}

#[test]
fn parses_the_default_template() {
    assert_eq!(
        parse("/.well-known/masque/udp/192.0.2.1/53/"),
        Ok(("192.0.2.1".to_owned(), 53))
    );
}

#[test]
fn the_trailing_slash_is_optional() {
    assert_eq!(
        parse("/.well-known/masque/udp/example.com/443"),
        Ok(("example.com".to_owned(), 443))
    );
    assert_eq!(
        parse("/.well-known/masque/udp/example.com/443/"),
        Ok(("example.com".to_owned(), 443))
    );
}

#[test]
fn percent_encoded_hosts_are_decoded() {
    assert_eq!(
        parse("/.well-known/masque/udp/dns.example%2Ecom/53"),
        Ok(("dns.example.com".to_owned(), 53))
    );
}

/// RFC 9298 §3: an IPv6 literal appears with its colons escaped and no brackets.
#[test]
fn parses_bare_ipv6_literals() {
    assert_eq!(
        parse("/.well-known/masque/udp/2001%3Adb8%3A%3A1/53/"),
        Ok(("2001:db8::1".to_owned(), 53))
    );
}

/// A bracket anywhere but around the whole host is not part of a host.
///
/// `tcp::split_authority` refuses the same shape on the other route, and the two must diagnose one
/// malformed target the same way rather than one answering 400 and the other letting the resolver
/// answer 502.
#[test]
fn rejects_a_stray_bracket_in_the_target_host() {
    assert!(parse("/.well-known/masque/udp/example.com%5D/53/").is_err());
    assert!(parse("/.well-known/masque/udp/example.com%5B/53/").is_err());
    assert!(parse("/.well-known/masque/udp/%5Bexample.com/53/").is_err());
    assert!(parse("/.well-known/masque/udp/exa%5Dmple.com/53/").is_err());
}

/// Not the standard form, but cheap to accept and some clients send it. The brackets are this
/// template's syntax, so they come off with it.
#[test]
fn tolerates_bracketed_ipv6_literals() {
    assert_eq!(
        parse("/.well-known/masque/udp/%5B2001%3Adb8%3A%3A1%5D/53/"),
        Ok(("2001:db8::1".to_owned(), 53))
    );
}

#[test]
fn rejects_a_foreign_path() {
    assert!(parse("/").is_err());
    assert!(parse("/.well-known/masque/ip/192.0.2.1/53/").is_err());
    assert!(parse("/masque/udp/192.0.2.1/53/").is_err());
}

#[test]
fn rejects_a_missing_or_invalid_port() {
    assert!(parse("/.well-known/masque/udp/192.0.2.1").is_err());
    assert!(parse("/.well-known/masque/udp/192.0.2.1/").is_err());
    assert!(parse("/.well-known/masque/udp/192.0.2.1/0").is_err());
    assert!(parse("/.well-known/masque/udp/192.0.2.1/65536").is_err());
    assert!(parse("/.well-known/masque/udp/192.0.2.1/domain").is_err());
}

/// RFC 9298 §3 writes `target_port = port`, which is RFC 3986 §3.2.3's `*DIGIT`, and
/// `u16::from_str` accepts a leading sign on top of that. The percent-encoded spellings are here
/// because this template is decoded before the number is read, so `%2B443` is the same request as
/// `+443` and has to meet the same rule.
#[test]
fn rejects_a_port_that_is_not_digits() {
    for path in [
        "/.well-known/masque/udp/192.0.2.1/+443/",
        "/.well-known/masque/udp/192.0.2.1/-443/",
        "/.well-known/masque/udp/192.0.2.1/%2B443/",
        "/.well-known/masque/udp/192.0.2.1/%20443/",
        "/.well-known/masque/udp/192.0.2.1/443%20/",
    ] {
        assert!(parse(path).is_err(), "{path} must not be dialled");
    }
}

/// The authority route's rule for a port with a leading zero, and on the decoded segment, so
/// `%30443` meets it as `0443` does.
#[test]
fn rejects_a_port_with_a_leading_zero() {
    for path in [
        "/.well-known/masque/udp/192.0.2.1/0443/",
        "/.well-known/masque/udp/192.0.2.1/00443/",
        "/.well-known/masque/udp/192.0.2.1/080/",
        "/.well-known/masque/udp/192.0.2.1/%30443/",
    ] {
        assert_eq!(
            parse(path),
            Err("port has a leading zero"),
            "{path} must not be dialled"
        );
    }
    assert_eq!(
        parse("/.well-known/masque/udp/192.0.2.1/0/"),
        Err("port must not be zero")
    );
}

#[test]
fn rejects_an_empty_host() {
    assert!(parse("/.well-known/masque/udp//53").is_err());
}

#[test]
fn rejects_extra_segments() {
    assert!(parse("/.well-known/masque/udp/192.0.2.1/53/extra").is_err());
}

#[test]
fn rejects_a_query_string() {
    assert!(parse_target("/.well-known/masque/udp/192.0.2.1/53/", Some("x=1")).is_err());
    // An empty query is indistinguishable from none.
    assert!(parse_target("/.well-known/masque/udp/192.0.2.1/53/", Some("")).is_ok());
}

/// A percent-encoded slash must stay inside its segment. It then reaches the host rule as part of
/// the host, which refuses it: a slash is not a reg-name character. A split at it would have
/// refused the path for its segment count instead.
#[test]
fn an_encoded_slash_does_not_split_segments() {
    assert_eq!(
        parse("/.well-known/masque/udp/a%2Fb/53"),
        Err("host is not a registered name or an IP address")
    );
}

/// Builds a well-formed CONNECT-UDP request, which the caller then spoils.
fn connect_udp_request() -> Request {
    let mut request = Request::new(crate::h3api::Method::Connect);
    request.scheme = Some("https".into());
    request.authority = Some("proxy.example".into());
    request.path = Some("/.well-known/masque/udp/192.0.2.1/53/".into());
    request.protocol = Some("connect-udp".into());
    request
}

#[test]
fn accepts_a_well_formed_request() {
    assert_eq!(validate(&connect_udp_request()), Ok(()));
}

/// RFC 9298 §3.4: `:scheme` must be there and must not be empty. Only a hand-rolled client can get
/// this wrong (a client library fills the field in), which is exactly why the server cannot assume
/// it.
#[test]
fn rejects_a_request_without_a_scheme() {
    let mut request = connect_udp_request();
    request.scheme = None;
    assert!(validate(&request).is_err());

    request.scheme = Some("".into());
    assert!(validate(&request).is_err());
}

/// RFC 9298 §3.4 does not fix the scheme to `https`, so neither does this.
#[test]
fn accepts_any_non_empty_scheme() {
    let mut request = connect_udp_request();
    request.scheme = Some("http".into());

    assert_eq!(validate(&request), Ok(()));
}

/// RFC 9297 §3.2: none of these can describe the body of a capsule stream, and a receiver that sees
/// one must treat the message as malformed.
#[test]
fn rejects_content_framing_headers() {
    for (name, value) in [
        ("content-length", "0"),
        ("content-length", "42"),
        ("content-type", "application/octet-stream"),
    ] {
        let mut request = connect_udp_request();
        request.fields.append(name, FieldValue::from_static(value));

        assert!(
            validate(&request).is_err(),
            "{name}: {value} must be refused"
        );
    }
}

/// The capsule protocol is in use because the upgrade token says so, so the header is advisory and
/// none of its values change what happens here.
#[test]
fn the_capsule_protocol_header_is_never_a_reason_to_refuse() {
    for value in ["?1", "?0", "1", "not-a-boolean", ""] {
        let mut request = connect_udp_request();
        request.fields.append(
            "capsule-protocol",
            FieldValue::parse(value.as_bytes()).expect("field value"),
        );

        assert_eq!(validate(&request), Ok(()), "capsule-protocol: {value:?}");
    }
}

/// An unstarted `OtherFamily` lookup must not be spawned once the resolution deadline has passed.
#[tokio::test(start_paused = true)]
async fn udp_does_not_start_other_family_after_resolution_deadline() {
    use crate::config::IpFamilyPreference;
    use crate::net::Family;
    use crate::tunnel::lab::{Answer, Lab, ms};

    let budget = ms(100);
    let lab = Lab::new(
        Answer::Addresses(budget, vec!["192.0.2.1"]),
        Answer::Addresses(ms(10), vec!["2001:db8::1"]),
        Answer::Never,
    );
    let _held = lab.budget.hold_shared();
    let deadline = tokio::time::Instant::now() + budget;

    let resolved = tunnel::resolve_within(
        "example.test",
        443,
        &lab.resolver,
        Some(budget + ms(50)),
        IpFamilyPreference::Ipv4,
    )
    .await
    .expect("preferred family resolves at deadline");
    let other = resolved.other.expect("other family pending");
    assert!(!other.is_started(), "shared allowance kept it unstarted");

    // `now == deadline`: polling `later_addresses` must return empty without spawning IPv6.
    let later = tunnel::later_addresses(
        other,
        &lab.resolver,
        Some(deadline),
        <[std::net::SocketAddr]>::to_vec,
    );
    let walk = tunnel::first_reachable_then(
        resolved.addresses,
        Some(later),
        None,
        |_| async {
            Err::<std::net::SocketAddr, _>(std::io::Error::from(
                std::io::ErrorKind::NetworkUnreachable,
            ))
        },
        tunnel::no_spare_slot,
        tunnel::nothing_remembered,
        "test",
    )
    .await;
    assert!(walk.result.is_err());
    assert_eq!(
        lab.asked(),
        vec![(Some(Family::Ipv4), ms(0))],
        "unstarted IPv6 lookup must not be spawned past the deadline"
    );
}

/// `establish` logs `Walk::reached` instead of calling `socket.peer_addr()`, so a session
/// establishes cleanly even when a test dialler returns an unconnected socket.
#[tokio::test]
async fn udp_establish_succeeds_without_peer_addr() {
    let (client, server) = crate::quic::tests::default_loopback_pair().await;
    let (mut send, _recv) = client.open_bi().await.expect("open a request stream");
    send.write_all(&[0x00, 0x00])
        .await
        .expect("write an empty DATA frame");
    let (server_send, server_recv) = server.accept_bi().await.expect("accept the stream");
    let mut stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);
    let ctx = crate::tunnel::lab::test_context(
        server,
        true,
        "[security]\nallow_private_networks = true\n",
    );
    let mut request = connect_udp_request();
    request.path = Some("/.well-known/masque/udp/127.0.0.1/53/".into());
    let (host, port) = target(&request, stream.id()).expect("a well-formed request");
    let dialled = std::cell::Cell::new(None);

    let session = establish(host, port, &mut stream, &ctx, |address| {
        dialled.set(Some(address));
        async move { UdpSocket::bind("127.0.0.1:0").await }
    })
    .await;

    let (socket, _inbound) = session.expect("session established");
    assert!(
        socket.peer_addr().is_err(),
        "test dialler returned an unconnected socket"
    );
    assert_eq!(
        dialled.get(),
        Some(std::net::SocketAddr::from(([127, 0, 0, 1], 53)))
    );
}
