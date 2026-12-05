use std::time::Duration;

use super::*;

fn parse(path: &str) -> Result<(String, u16), &'static str> {
    parse_target(path, None)
}

/// Ruling 4 of D123: CONNECT-UDP opens its socket on the first address
/// with a route, and goes on to the other family when every preferred
/// address has failed to connect, and only then.
///
/// No slot is spare, so the stand-in shows whether the other family was
/// asked for at all, and the wait for it is lookup time.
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
        let mut other = resolved
            .other
            .expect("the other family is still to be read");
        let later =
            tunnel::later_addresses(&mut other, &lab.resolver, <[std::net::SocketAddr]>::to_vec);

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

// -----------------------------------------------------------------------
// The idle deadline
// -----------------------------------------------------------------------

/// A source the peer keeps ready must not carry a session past its deadline.
///
/// The regression this exists for: `timeout_at` polls the future it wraps
/// first and returns its value without consulting the clock, so a peer that
/// always had another payload queued was never measured against the deadline
/// at all. A thousand ready polls is a flood in miniature, and not one of
/// them may buy the session a step. A clock that then jumps hours past the
/// deadline, as a resumed VM's does, lands on the same answer.
#[tokio::test(start_paused = true)]
async fn a_source_that_is_always_ready_does_not_step_over_the_deadline() {
    let budget = Duration::from_secs(180);
    let deadline = tokio::time::Instant::now() + budget;

    // The deadline itself is already late enough: the comparison is `>=`,
    // so a session does not get one more pass for landing exactly on it.
    tokio::time::advance(budget).await;

    for step in 0..1000 {
        assert_eq!(
            before_deadline(deadline, std::future::ready(())).await,
            None,
            "a peer with another packet always ready stepped over the deadline at {step}"
        );
    }

    tokio::time::advance(Duration::from_secs(3 * 60 * 60)).await;
    assert_eq!(
        before_deadline(deadline, std::future::ready(())).await,
        None
    );
}

/// Work that arrives before the deadline is still served.
///
/// The other half of the clock read, and the one that would turn a bound
/// into a bug: a session with a millisecond left is a working session, and
/// the packet in its queue belongs to the target, not to the floor.
#[tokio::test(start_paused = true)]
async fn work_that_beats_the_deadline_is_served() {
    let budget = Duration::from_secs(180);
    let deadline = tokio::time::Instant::now() + budget;

    tokio::time::advance(budget - Duration::from_millis(1)).await;

    assert_eq!(
        before_deadline(deadline, std::future::ready(7)).await,
        Some(7),
        "a session was cut a millisecond early"
    );
}

/// A silent session ends at its deadline, and not a millisecond before.
///
/// Nothing is ready here, which is the ordinary case the timer serves: the
/// wait is still unresolved a millisecond short of the budget, and over at
/// the budget. Auto-advance carries the paused clock through both without a
/// real millisecond passing.
#[tokio::test(start_paused = true)]
async fn a_silent_session_ends_at_its_deadline_and_not_before() {
    let budget = Duration::from_secs(180);
    let deadline = tokio::time::Instant::now() + budget;

    assert!(
        tokio::time::timeout(
            budget - Duration::from_millis(1),
            before_deadline(deadline, std::future::pending::<()>()),
        )
        .await
        .is_err(),
        "the idle bound expired early"
    );

    assert_eq!(
        before_deadline(deadline, std::future::pending::<()>()).await,
        None,
        "the idle bound did not expire at the deadline"
    );
}

/// A loopback connection whose client side gives each stream a receive
/// window of `window` bytes, returned as the client's side and the server's.
async fn loopback_pair_with_client_window(
    window: u32,
) -> (crate::quicapi::Connection, crate::quicapi::Connection) {
    use crate::quicapi;

    let (server_config, mut client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let mut transport = quicapi::TransportConfig::default();
    transport.stream_receive_window(quicapi::VarInt::from_u32(window));
    client_config.transport_config(std::sync::Arc::new(transport));

    let bind = "127.0.0.1:0".parse().expect("bind address");
    let server = quicapi::Endpoint::server(server_config, bind).expect("server endpoint");
    let addr = server.local_addr().expect("local address");
    let mut client = quicapi::Endpoint::client(bind).expect("client endpoint");
    client.set_default_client_config(client_config);
    let (connection, accepted) = tokio::join!(
        client.connect(addr, "localhost").expect("start connecting"),
        async {
            server
                .accept()
                .await
                .expect("an incoming connection")
                .await
                .expect("the server side of the handshake")
        }
    );
    (
        connection.expect("the client side of the handshake"),
        accepted,
    )
}

/// On the capsule path the idle timeout counts from the end of the write
/// that carried the last packet to the client, not from the packet's
/// arrival: the timeout covers the wait for work and not the work.
///
/// The client's stream window is smaller than the one capsule, so the
/// write lasts until the client reads, `WRITE` after the packet arrived.
/// The session must then live one whole `BUDGET` past the write. Counted
/// from the arrival, it ends `BUDGET` after the packet, which is before
/// the check below. Real time, because the write waits on the loopback.
#[tokio::test]
async fn the_idle_timeout_counts_from_the_end_of_a_capsule_write() {
    const BUDGET: Duration = Duration::from_secs(1);
    const WRITE: Duration = Duration::from_millis(600);
    let packet = [7; 1200];

    let (client, server) = loopback_pair_with_client_window(1000).await;
    let (mut send, mut recv) = client.open_bi().await.expect("open a request stream");
    // An empty DATA frame, which makes the stream known to the server and
    // which a tunnel's reader skips.
    send.write_all(&[0, 0])
        .await
        .expect("write the client's bytes");
    let (server_send, server_recv) = server.accept_bi().await.expect("accept the stream");
    let mut stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);
    let inbound = stream.datagrams().expect("the stream's datagrams");

    let config: crate::config::Config = toml::from_str(
        r#"
            [server]
            listen = "127.0.0.1:0"
            cert = "unused.pem"
            key = "unused.pem"
        "#,
    )
    .expect("the test configuration must parse");
    let mut ctx = Context::new(
        std::sync::Arc::new(crate::tunnel::Generation::new(std::sync::Arc::new(config))),
        server,
        // No SETTINGS_H3_DATAGRAM, so every packet goes out as a capsule.
        crate::h3api::PeerSettings::for_tests(false),
        crate::net::ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS).per_connection(),
        std::sync::Arc::default(),
        std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        std::sync::Arc::new(crate::tunnel::FailedSetups::default()),
        crate::quic::AuthGate::closed(),
    );
    ctx.stall_budget = BUDGET;

    let (socket, target) = block::socket_pair().await;
    let mut session = Session::new(stream, socket, inbound, &ctx);

    // A DATA frame header of three bytes, type 0 and a two-byte length, in
    // front of the capsule.
    let frame_len =
        3 + crate::capsule::encode_datagram(datagram::CONTEXT_ID_UDP_PAYLOAD, &packet).len();
    target.send(&packet).await.expect("the target sends");
    let arrived = tokio::time::Instant::now();
    let reader = tokio::spawn(async move {
        tokio::time::sleep(WRITE).await;
        let mut frame = vec![0; frame_len];
        recv.read_exact(&mut frame)
            .await
            .expect("the client reads the capsule");
        recv
    });

    {
        let mut run = std::pin::pin!(session.run());
        let early = tokio::time::timeout_at(arrived + BUDGET + WRITE / 2, &mut run).await;
        assert!(
            early.is_err(),
            "the session ended {:?} after the packet arrived, within one idle timeout of the \
             end of the capsule write",
            arrived.elapsed()
        );
        tokio::time::timeout(Duration::from_secs(10), &mut run)
            .await
            .expect("the session ends at its idle timeout");
    }
    assert_eq!(session.record.ended, Some(Ended::IdleTimeout));
    assert_eq!(session.record.to_client.packets, 1);
    let _recv = reader.await.expect("the client's reader");
    drop((send, client));
}

/// A burst takes at most `BURST` events, and ends at the first step that
/// ends the session.
///
/// The bound is what lets the other two sources and the idle deadline be
/// read between bursts; the early end is what keeps a closed or aborted
/// session from handling another packet.
#[test]
fn a_burst_is_bounded_and_ends_with_the_session() {
    // Counted over a range past the bound, so a burst with no bound fails
    // here rather than running for ever.
    let taken = (1..=4 * BURST)
        .take_while(|&handled| burst_continues(handled, Step::Continue))
        .count();
    assert_eq!(taken + 1, BURST, "a burst handles {BURST} events in all");
    assert!(!burst_continues(BURST, Step::Continue));

    for over in [Step::Stop, Step::Aborted(h3api::Code::H3_REQUEST_CANCELLED)] {
        assert!(
            !burst_continues(1, over),
            "{over:?} must end the burst after the event that produced it"
        );
    }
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

/// RFC 9298 §3: an IPv6 literal appears with its colons escaped and no
/// brackets.
#[test]
fn parses_bare_ipv6_literals() {
    assert_eq!(
        parse("/.well-known/masque/udp/2001%3Adb8%3A%3A1/53/"),
        Ok(("2001:db8::1".to_owned(), 53))
    );
}

/// A bracket anywhere but around the whole host is not part of a host.
///
/// `tcp::split_authority` refuses the same shape on the other route, and the
/// two must diagnose one malformed target the same way rather than one
/// answering 400 and the other letting the resolver answer 502.
#[test]
fn rejects_a_stray_bracket_in_the_target_host() {
    assert!(parse("/.well-known/masque/udp/example.com%5D/53/").is_err());
    assert!(parse("/.well-known/masque/udp/example.com%5B/53/").is_err());
    assert!(parse("/.well-known/masque/udp/%5Bexample.com/53/").is_err());
    assert!(parse("/.well-known/masque/udp/exa%5Dmple.com/53/").is_err());
}

/// Not the standard form, but cheap to accept and some clients send it. The
/// brackets are this template's syntax, so they come off with it.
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

/// RFC 9298 §3 writes `target_port = port`, which is RFC 3986 §3.2.3's
/// `*DIGIT`, and `u16::from_str` accepts a leading sign on top of that. The
/// percent-encoded spellings are here because this template is decoded
/// before the number is read, so `%2B443` is the same request as `+443` and
/// has to meet the same rule.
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

/// The authority route's rule for a port with a leading zero, and on the
/// decoded segment, so `%30443` meets it as `0443` does.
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

/// A percent-encoded slash must stay inside its segment. It then reaches
/// the host rule as part of the host, which refuses it: a slash is not a
/// reg-name character. A split at it would have refused the path for its
/// segment count instead.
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

/// RFC 9298 §3.4: `:scheme` must be there and must not be empty. Only a
/// hand-rolled client can get this wrong (a client library fills the field
/// in), which is exactly why the server cannot assume it.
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

/// RFC 9297 §3.2: none of these can describe the body of a capsule stream,
/// and a receiver that sees one must treat the message as malformed.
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

/// The capsule protocol is in use because the upgrade token says so, so the
/// header is advisory and none of its values change what happens here.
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

/// One rule for both directions: an error about one packet costs that
/// packet, and an error about the socket ends the session.
///
/// RFC 9298 §5: a payload the link cannot carry is discarded, not a reason
/// to end the session. RFC 9298 §3.1 requires the request stream to be
/// closed when the socket itself is reported unusable, which is what
/// `ECONNREFUSED` from an ICMP port-unreachable means. Both the send side
/// and the read side ask [`is_per_packet_error`], so the verdicts below
/// hold both.
///
/// Tested as a pure function because the condition cannot be produced on
/// loopback: `EMSGSIZE` needs the DF bit, which is a no-op on macOS, and a
/// Linux loopback MTU is far larger than anything a test would send. The
/// codes below are POSIX and defined on both hosts.
#[test]
fn a_per_packet_error_on_the_read_side_does_not_end_the_session() {
    for code in [Errno::MSGSIZE, Errno::PERM, Errno::ACCESS, Errno::NOBUFS] {
        let error = std::io::Error::from(code);
        assert!(
            is_per_packet_error(&error),
            "errno {code} ({error}) must only cost one packet"
        );
    }

    for code in [Errno::CONNREFUSED, Errno::NETUNREACH, Errno::HOSTUNREACH] {
        let error = std::io::Error::from(code);
        assert!(
            !is_per_packet_error(&error),
            "errno {code} ({error}) is a verdict on the socket (RFC 9298 §3.1)"
        );
    }

    assert!(
        !is_per_packet_error(&std::io::Error::other("synthetic")),
        "an error with no OS number is not a per-packet verdict"
    );
}
