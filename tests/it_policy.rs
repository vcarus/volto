//! Authentication, the destination policy, quotas and abuse mitigations.
//!
//! Everything here is asserted on the wire — status codes and response header
//! fields — rather than against internal state, so the tests keep their meaning
//! if the implementation behind them is rearranged.

mod common;

use std::assert_matches;
use std::time::Duration;

use common::Response;
use common::h3client::stops_with_no_error_at_once;
use common::rawstream::H3_REQUEST_CANCELLED;
use common::{
    ALLOW_PRIVATE, H3Client, TIMEOUT, TestServer, assert_peer_reset, auth_section, authorize,
    authorized_connect, basic_credentials, close_and_drain, connect_request, connect_udp_request,
    connect_until_accepted, counted_at_least, echoes, open_tcp_tunnel, open_udp_session,
    proxy_status, respond_to, send_and_respond, send_udp_payload, spawn_echo_target,
    spawn_silent_udp_target, spawn_udp_echo_target, udp_round_trip,
};
use volto::h3api::{FieldValue, Method, Request, Status};
use volto::quicapi;

/// The credentials the test servers below are configured with.
const USER: (&str, &str) = ("user1", "s3cret");

/// Asserts a refusal carries the RFC 9209 reason it should.
#[track_caller]
fn assert_refused(response: &Response, status: Status, error: &str) {
    assert_eq!(response.status, status);
    assert_eq!(
        proxy_status(response),
        Some(format!("volto; error={error}").as_str()),
        "the refusal must say why in a Proxy-Status field"
    );
}

/// A CONNECT request carrying credentials in `field`, which is the axis one
/// test below is about -- every other caller wants `common::authorized_connect`.
fn authorized_connect_in(authority: &str, field: &str, value: &str) -> Request {
    let mut request = connect_request(authority);
    request.fields.append(field, common::field_value(value));
    request
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

/// Both header names are accepted (decision D3): Surge's manual does not say
/// which one it uses, so neither may be the only one that works.
#[tokio::test]
async fn correct_credentials_are_accepted_in_either_header() {
    let server = TestServer::start_with(&format!("{}{ALLOW_PRIVATE}", auth_section(&[USER]))).await;
    let target = spawn_echo_target().await;
    let credentials = basic_credentials(USER.0, USER.1);

    for field in ["proxy-authorization", "authorization"] {
        let mut client = H3Client::connect(&server).await;
        let response = respond_to(
            &mut client,
            authorized_connect_in(&target.to_string(), field, &credentials),
        )
        .await;

        assert_eq!(
            response.status,
            Status::OK,
            "credentials in {field} must be accepted"
        );
    }
}

#[tokio::test]
async fn bad_or_missing_credentials_are_refused_with_a_challenge() {
    let server = TestServer::start_with(&format!("{}{ALLOW_PRIVATE}", auth_section(&[USER]))).await;
    let target = spawn_echo_target().await;

    // Wrong password, wrong user, well-formed but unknown, and every flavour of
    // malformed — none of them may open a tunnel.
    let bad = [
        basic_credentials(USER.0, "wrong"),
        basic_credentials("user2", USER.1),
        basic_credentials("", ""),
        "Basic not-base64".to_owned(),
        "Bearer sometoken".to_owned(),
        format!("Basic {}", "dXNlcjE="), // no colon inside
        "Basic ".to_owned(),
        String::from("garbage"),
    ];

    for credentials in &bad {
        let mut client = H3Client::connect(&server).await;
        let mut request = connect_request(&target.to_string());
        authorize(&mut request, credentials);
        let response = respond_to(&mut client, request).await;

        assert_eq!(
            response.status,
            Status::PROXY_AUTHENTICATION_REQUIRED,
            "{credentials:?} must not authenticate"
        );
        assert_eq!(
            response
                .fields
                .get("proxy-authenticate")
                .and_then(FieldValue::to_str),
            Some("Basic realm=\"proxy\""),
            "RFC 9110 §11.7.1: a 407 must carry a challenge"
        );
    }

    // And no credentials at all.
    let mut client = H3Client::connect(&server).await;
    let response = respond_to(&mut client, connect_request(&target.to_string())).await;
    assert_eq!(response.status, Status::PROXY_AUTHENTICATION_REQUIRED);
    assert!(response.fields.get("proxy-authenticate").is_some());
}

/// Surge sends credentials on *every* CONNECT, so CONNECT-UDP is checked exactly
/// like a TCP tunnel.
#[tokio::test]
async fn connect_udp_is_authenticated_too() {
    let server = TestServer::start_with(&format!("{}{ALLOW_PRIVATE}", auth_section(&[USER]))).await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let unauthenticated = respond_to(
        &mut client,
        connect_udp_request(server.addr, &target.ip().to_string(), target.port()),
    )
    .await;
    assert_eq!(
        unauthenticated.status,
        Status::PROXY_AUTHENTICATION_REQUIRED
    );

    let mut request = connect_udp_request(server.addr, &target.ip().to_string(), target.port());
    authorize(&mut request, &basic_credentials(USER.0, USER.1));
    let authenticated = respond_to(&mut client, request).await;
    assert_eq!(authenticated.status, Status::OK);
}

/// One user's password must not open another user's account.
#[tokio::test]
async fn credentials_are_not_interchangeable_between_users() {
    let server = TestServer::start_with(&format!(
        "{}{ALLOW_PRIVATE}",
        auth_section(&[("alice", "pw-alice"), ("bob", "pw-bob")])
    ))
    .await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let mixed = respond_to(
        &mut client,
        authorized_connect(&target.to_string(), "alice", "pw-bob"),
    )
    .await;
    assert_eq!(mixed.status, Status::PROXY_AUTHENTICATION_REQUIRED);

    // Both real users still work.
    for (username, password) in [("alice", "pw-alice"), ("bob", "pw-bob")] {
        let mut client = H3Client::connect(&server).await;
        let response = respond_to(
            &mut client,
            authorized_connect(&target.to_string(), username, password),
        )
        .await;
        assert_eq!(response.status, Status::OK, "{username} must pass");
    }
}

// ---------------------------------------------------------------------------
// Destination policy
// ---------------------------------------------------------------------------

/// The production default: loopback is out of reach. Note the server here is
/// started *without* the `ALLOW_PRIVATE` fragment every other test uses.
#[tokio::test]
async fn loopback_is_prohibited_by_default() {
    let server = TestServer::start_with("").await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let response = respond_to(&mut client, connect_request(&target.to_string())).await;
    assert_refused(&response, Status::FORBIDDEN, "destination_ip_prohibited");
}

/// `::ffff:127.0.0.1` is loopback in IPv6 clothing — the bypass the policy
/// normalizes for. The IPv6 loopback literal goes the same way.
#[tokio::test]
async fn ipv4_mapped_and_ipv6_loopback_are_prohibited() {
    let server = TestServer::start_with("").await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    for authority in [
        format!("[::ffff:127.0.0.1]:{}", target.port()),
        format!("[::ffff:7f00:1]:{}", target.port()),
        format!("[::1]:{}", target.port()),
        format!("[::127.0.0.1]:{}", target.port()),
    ] {
        let response = respond_to(&mut client, connect_request(&authority)).await;
        assert_refused(&response, Status::FORBIDDEN, "destination_ip_prohibited");
    }
}

/// A CGNAT address, and two transition addresses that carry a private IPv4
/// address: NAT64 over 127.0.0.1 and 6to4 over 10.0.0.1.
const SPECIAL_PURPOSE_AND_TRANSITION: [&str; 3] = [
    "100.64.0.1:443",
    "[64:ff9b::7f00:1]:443",
    "[2002:a00:1::]:443",
];

/// RFC 6890's special-purpose space is not public space.
///
/// `100.64.0.0/10` is where a carrier-grade NAT keeps its subscribers, so a
/// proxy that dials it is reaching into somebody's private network with the
/// proxy's own source address — the thing `allow_private_networks = false`
/// exists to prevent. The same goes for a transition address that carries a
/// private IPv4 address: `64:ff9b::7f00:1` is a route to 127.0.0.1 written as a
/// global-looking IPv6 literal.
#[tokio::test]
async fn special_purpose_and_transition_addresses_are_prohibited_by_default() {
    let server = TestServer::start_with("").await;
    let mut client = H3Client::connect(&server).await;

    for authority in SPECIAL_PURPOSE_AND_TRANSITION {
        let response = respond_to(&mut client, connect_request(authority)).await;
        assert_refused(&response, Status::FORBIDDEN, "destination_ip_prohibited");
    }
}

/// The IPv4-translated form of RFC 2765 (`::ffff:0:a.b.c.d`) and the rest of
/// `::/8` are refused by default, at the wire.
///
/// `::ffff:0:7f00:1` is 127.0.0.1 in the translated form, which
/// `to_canonical` does not unwrap. The connect budget is pinned low so that,
/// should the policy let one through, the answer is a prompt gateway error and
/// not the 403 asserted here.
#[tokio::test]
async fn the_translated_form_and_the_reserved_block_are_prohibited_by_default() {
    let server = TestServer::start_with("[limits]\nconnect_timeout = 1\n").await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    for authority in [
        format!("[::ffff:0:7f00:1]:{}", target.port()),
        format!("[::ffff:0:127.0.0.1]:{}", target.port()),
        "[::1:0:0:0]:443".to_owned(),
        "[64:ff9b:2::1]:443".to_owned(),
    ] {
        let response = respond_to(&mut client, connect_request(&authority)).await;
        assert_refused(&response, Status::FORBIDDEN, "destination_ip_prohibited");
    }
}

/// The other half: the switch reaches all three like any other private range.
///
/// "Reachable" is asserted as "not refused by this proxy", and deliberately no
/// further. What happens after the policy lets the address through belongs to
/// the network the test runs on — 100.64.0.0/10 is unroutable on one host, the
/// path to the ISP's own CGNAT on the next — so any answer other than the policy
/// refusal is the whole observable difference. The connect budget is pinned low
/// so a host where the range black-holes still answers promptly.
///
/// With the 200 sent before the connect (D135, the default), a connect that
/// fails resets the stream after the 200, and a reset that overtakes the 200
/// arrives in place of the response. The policy's refusal is a 403 sent before
/// any 200, so that reset is one more answer that is not the policy's.
#[tokio::test]
async fn special_purpose_addresses_are_reachable_when_private_space_is_allowed() {
    let server =
        TestServer::start_with(&format!("[limits]\nconnect_timeout = 1\n{ALLOW_PRIVATE}")).await;
    let mut client = H3Client::connect(&server).await;

    for authority in SPECIAL_PURPOSE_AND_TRANSITION {
        let mut stream = client
            .send
            .send_request(connect_request(authority))
            .await
            .expect("send the request");
        let response = match tokio::time::timeout(common::TIMEOUT, stream.recv_response())
            .await
            .unwrap_or_else(|_| panic!("{authority}: no answer"))
        {
            Ok(response) => response,
            Err(error) => {
                assert_eq!(
                    volto::h3api::peer_reset_code(&error),
                    Some(volto::h3api::Code::H3_CONNECT_ERROR.value()),
                    "{authority}: a reset in place of the response is a failed connect: {error:?}"
                );
                continue;
            }
        };
        assert_ne!(
            response.status,
            Status::FORBIDDEN,
            "{authority} must not be refused by policy once private space is open"
        );
        if let Some(reason) = proxy_status(&response) {
            assert!(
                !reason.contains("destination_ip_prohibited"),
                "{authority}: the policy must not be what refused it: {reason}"
            );
        }
    }
}

/// Addresses no setting opens: multicast, the limited broadcast, and each of
/// them carried in the IPv4-mapped, IPv4-compatible and IPv4-translated forms.
const NEVER_ALLOWED: [&str; 8] = [
    "224.0.0.1",
    "255.255.255.255",
    "ff02::1",
    "::ffff:224.0.0.1",
    "::224.0.0.1",
    "::ffff:0:224.0.0.1",
    "::255.255.255.255",
    "::ffff:0:255.255.255.255",
];

/// A never-allowed address is refused on both methods with private space
/// open, in every form that carries it, so no form reaches a dial.
///
/// The connect budget is pinned low so that, should the policy let one
/// through, the answer is a prompt gateway error and not the 403 asserted
/// here.
#[tokio::test]
async fn never_allowed_addresses_are_refused_in_every_form_with_private_space_open() {
    let server =
        TestServer::start_with(&format!("[limits]\nconnect_timeout = 1\n{ALLOW_PRIVATE}")).await;
    let mut client = H3Client::connect(&server).await;

    for host in NEVER_ALLOWED {
        let authority = if host.contains(':') {
            format!("[{host}]:443")
        } else {
            format!("{host}:443")
        };
        let response = respond_to(&mut client, connect_request(&authority)).await;
        assert_refused(&response, Status::FORBIDDEN, "destination_ip_prohibited");
        let response = respond_to(&mut client, connect_udp_request(server.addr, host, 443)).await;
        assert_refused(&response, Status::FORBIDDEN, "destination_ip_prohibited");
    }
}

#[tokio::test]
async fn connect_udp_to_a_prohibited_address_is_refused() {
    let server = TestServer::start_with("").await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    for host in ["127.0.0.1", "::ffff:127.0.0.1", "::1"] {
        let response = respond_to(
            &mut client,
            connect_udp_request(server.addr, host, target.port()),
        )
        .await;
        assert_refused(&response, Status::FORBIDDEN, "destination_ip_prohibited");
    }
}

/// An address this host holds, which RFC 9298 §7 names as a class of its own:
/// "the UDP proxy's own addresses". Refused on both routes, at any port, and
/// with private space open. The reason is not that the address is private but
/// that it is this proxy's, and `allow_private_networks` says nothing about
/// that.
///
/// The address is discovered rather than assumed, because only the host running
/// the test knows which addresses it carries. Loopback is deliberately not the
/// one used: the same RFC sentence names "localhost" separately, this proxy
/// implements that class in the private bucket, and `ALLOW_PRIVATE` here is
/// what opens it.
#[tokio::test]
async fn an_address_this_host_holds_is_refused_on_both_routes() {
    let own = match own_address_precondition(
        own_non_loopback_address(),
        listed_ipv4_addresses(),
        std::env::var_os("CI").is_some(),
    ) {
        Precondition::Test(own) => own,
        Precondition::Skip(why) => {
            eprintln!("skipped: {why}");
            return;
        }
        // A latch, not a silent skip: the test is the only coverage of RFC 9298
        // §7's own-address class, so a probe that misses an address the host
        // has would leave the rule untested with every run green.
        Precondition::Missed(why) => panic!("{why}; the own-address rule would go untested"),
    };

    // The connect budget is pinned low so that a host which drops rather than
    // refuses traffic to its own address still answers inside the test timeout
    // when the policy is the thing being asserted absent.
    let server =
        TestServer::start_with(&format!("[limits]\nconnect_timeout = 1\n{ALLOW_PRIVATE}")).await;
    let mut client = H3Client::connect(&server).await;

    // Two ports, neither of them the proxy's own, because the address is the
    // whole of the rule.
    for port in [80u16, 9] {
        let tcp = respond_to(&mut client, connect_request(&format!("{own}:{port}"))).await;
        assert_refused(&tcp, Status::FORBIDDEN, "destination_ip_prohibited");

        let udp = respond_to(
            &mut client,
            connect_udp_request(server.addr, &own.to_string(), port),
        )
        .await;
        assert_refused(&udp, Status::FORBIDDEN, "destination_ip_prohibited");
    }
}

/// An address this host holds that is not loopback, or `None` on a host that
/// has none.
///
/// Read off a UDP socket connected towards a documentation address: `connect`
/// on a UDP socket sends nothing, and what it fixes is the source address the
/// route to that destination would use, which is one of this host's own. A host
/// with no route at all, a container on no network, has no such address, and
/// the caller says so rather than inventing one.
fn own_non_loopback_address() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let address = socket.local_addr().ok()?.ip();
    (!address.is_loopback() && !address.is_unspecified()).then_some(address)
}

/// What the own-address test can do on this host.
#[derive(Debug, PartialEq)]
enum Precondition {
    /// Run, with this address.
    Test(std::net::IpAddr),
    /// The host has no non-loopback IPv4 address to test with.
    Skip(String),
    /// The probe missed an address the host has, or could not be checked on a
    /// host that must have one.
    Missed(String),
}

/// Decides whether the own-address test runs, skips or fails.
///
/// `probed` is what [`own_non_loopback_address`] found. `listed` is the
/// operating system's own list of non-loopback IPv4 addresses, or `None` when
/// no listing tool could be run. The list is the independent witness: a host
/// that lists an address the probe missed is a probe fault, and a host that
/// lists none, offline or on an IPv6-only network, has nothing to test with.
/// Without a list, a CI host must still find an address, because every CI
/// runner has one, and any other host skips.
fn own_address_precondition(
    probed: Option<std::net::IpAddr>,
    listed: Option<Vec<std::net::Ipv4Addr>>,
    on_ci: bool,
) -> Precondition {
    match (probed, listed) {
        (Some(own), _) => Precondition::Test(own),
        (None, Some(listed)) if !listed.is_empty() => Precondition::Missed(format!(
            "the own-address probe found no non-loopback address, but this host lists \
             {listed:?}"
        )),
        (None, Some(_)) => {
            Precondition::Skip("this host lists no non-loopback IPv4 address to test with".into())
        }
        (None, None) if on_ci => Precondition::Missed(
            "the own-address probe found no non-loopback address on a CI host, and no \
             address listing could be read to say why"
                .into(),
        ),
        (None, None) => Precondition::Skip(
            "the own-address probe found no non-loopback address, and no address listing \
             could be read"
                .into(),
        ),
    }
}

/// The non-loopback, non-link-local IPv4 addresses the operating system lists
/// for this host, or `None` when no listing tool could be run.
///
/// Read from `ifconfig` on macOS and from `ip -o -4 addr show` on Linux, which
/// read the interface table rather than a route. `169.254.0.0/16` is left out:
/// a Mac with no network assigns itself one, and it has no route to the
/// documentation address the probe asks about.
fn listed_ipv4_addresses() -> Option<Vec<std::net::Ipv4Addr>> {
    let output = if cfg!(target_os = "macos") {
        std::process::Command::new("/sbin/ifconfig").output().ok()?
    } else {
        std::process::Command::new("ip")
            .args(["-o", "-4", "addr", "show"])
            .output()
            .ok()?
    };
    if !output.status.success() {
        return None;
    }
    Some(parse_listed_ipv4(&String::from_utf8_lossy(&output.stdout)))
}

/// The IPv4 address after each `inet` word in `listing`, without loopback,
/// link-local or unspecified addresses.
///
/// `ifconfig` writes `inet 192.0.2.7 netmask ...` and `ip -o` writes
/// `inet 192.0.2.7/24 brd ...`, so a prefix length is cut off.
fn parse_listed_ipv4(listing: &str) -> Vec<std::net::Ipv4Addr> {
    let mut addresses = Vec::new();
    for line in listing.lines() {
        let mut words = line.split_whitespace();
        while let Some(word) = words.next() {
            if word != "inet" {
                continue;
            }
            let Some(address) = words.next() else { break };
            let address = address.split('/').next().unwrap_or(address);
            if let Ok(address) = address.parse::<std::net::Ipv4Addr>()
                && !address.is_loopback()
                && !address.is_link_local()
                && !address.is_unspecified()
            {
                addresses.push(address);
            }
        }
    }
    addresses
}

/// The latch decides from the host's own address list, not from the platform.
///
/// An offline Mac and a host on an IPv6-only network list no usable IPv4
/// address and skip. A host that lists one while the probe found none fails,
/// on any platform. Without a list, only a CI host fails.
#[test]
fn the_own_address_latch_follows_the_address_list() {
    let own: std::net::IpAddr = "192.0.2.7".parse().unwrap();
    let listed = vec!["192.0.2.7".parse().unwrap()];

    assert_eq!(
        own_address_precondition(Some(own), Some(listed.clone()), true),
        Precondition::Test(own)
    );
    assert_matches!(
        own_address_precondition(None, Some(Vec::new()), false),
        Precondition::Skip(_)
    );
    assert_matches!(
        own_address_precondition(None, Some(Vec::new()), true),
        Precondition::Skip(_)
    );
    assert_matches!(
        own_address_precondition(None, Some(listed.clone()), false),
        Precondition::Missed(_)
    );
    assert_matches!(
        own_address_precondition(None, None, true),
        Precondition::Missed(_)
    );
    assert_matches!(
        own_address_precondition(None, None, false),
        Precondition::Skip(_)
    );
}

/// The two listing formats, and what is left out of them.
#[test]
fn the_address_listing_is_read_in_both_formats() {
    let ifconfig = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\
                    \tinet 127.0.0.1 netmask 0xff000000\n\
                    \tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1\n\
                    en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
                    \tinet 169.254.10.20 netmask 0xffff0000 broadcast 169.254.255.255\n\
                    \tinet 192.0.2.7 netmask 0xffffff00 broadcast 192.0.2.255\n";
    assert_eq!(
        parse_listed_ipv4(ifconfig),
        vec!["192.0.2.7".parse::<std::net::Ipv4Addr>().unwrap()]
    );

    let ip = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n\
              2: eth0    inet 198.51.100.4/24 brd 198.51.100.255 scope global eth0\n";
    assert_eq!(
        parse_listed_ipv4(ip),
        vec!["198.51.100.4".parse::<std::net::Ipv4Addr>().unwrap()]
    );
}

/// The unspecified address, as the request may write it: IPv4, IPv6, and
/// IPv6 in the IPv4-mapped form.
const UNSPECIFIED: [&str; 3] = ["0.0.0.0", "::", "::ffff:0.0.0.0"];

/// The unspecified address as a literal target is what a resolver upstream
/// answers for a name it blackholes, so it is not answered like a refusal
/// (decision D49): the tunnel is accepted and closed at once, which is what a
/// target that accepts and immediately hangs up looks like on the wire. The
/// same holds for each form in [`UNSPECIFIED`].
///
/// The address is in the never-allowed bucket, so `allow_private_networks` makes
/// no difference to it — it is on here to show that.
#[tokio::test]
async fn a_blackholed_tcp_target_is_accepted_then_closed() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mut client = H3Client::connect(&server).await;

    for host in UNSPECIFIED {
        let authority = if host.contains(':') {
            format!("[{host}]:443")
        } else {
            format!("{host}:443")
        };
        let (response, mut stream) =
            send_and_respond(&mut client, connect_request(&authority)).await;
        assert_eq!(response.status, Status::OK, "{authority}");
        assert!(
            proxy_status(&response).is_none(),
            "{authority}: an accepted request carries no refusal reason"
        );

        // Reading must reach end of stream rather than fail: the server
        // finished its sending side, and never reset the stream.
        let payload = common::read_to_end(&mut stream).await;
        assert!(
            payload.is_empty(),
            "{authority}: nothing may be sent through a tunnel with no target"
        );
    }
}

/// The same on the UDP path, where the 200 also has to keep the RFC 9297
/// `Capsule-Protocol` field that makes it a well-formed CONNECT-UDP response.
#[tokio::test]
async fn a_blackholed_udp_target_is_accepted_then_closed() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mut client = H3Client::connect(&server).await;

    for host in UNSPECIFIED {
        let (response, mut stream) =
            send_and_respond(&mut client, connect_udp_request(server.addr, host, 443)).await;
        assert_eq!(response.status, Status::OK, "{host}");
        assert_eq!(
            response
                .fields
                .get("capsule-protocol")
                .and_then(FieldValue::to_str),
            Some("?1"),
            "{host}: a 2xx to connect-udp must still carry the capsule protocol field"
        );
        assert!(
            proxy_status(&response).is_none(),
            "{host}: an accepted request carries no refusal reason"
        );

        let capsules = common::read_to_end(&mut stream).await;
        assert!(
            capsules.is_empty(),
            "{host}: no capsule may precede the close of a session with no socket"
        );
    }
}

/// The tunnel accepted and closed on the spot asks the client to stop sending
/// with H3_NO_ERROR, and asks at once (`stops_with_no_error_at_once` says why
/// both halves matter). `it_udp` pins the same on the CONNECT-UDP path, which
/// reaches the shared close through a different route.
#[tokio::test]
async fn a_tunnel_closed_on_the_spot_stops_the_client_with_no_error() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, "0.0.0.0:443").await;

    stops_with_no_error_at_once(&mut stream).await;
}

/// Private space can be opened up deliberately — the deployments where reaching a
/// private network is the whole point.
///
/// The server has no users, which disables authentication: the open-proxy case
/// the startup warning is about, and how the server is run during interop
/// debugging.
#[tokio::test]
async fn private_addresses_are_reachable_when_allowed() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (response, mut stream) =
        send_and_respond(&mut client, connect_request(&target.to_string())).await;
    assert_eq!(response.status, Status::OK);
    assert!(proxy_status(&response).is_none(), "a 200 needs no reason");

    // And the tunnel really works, rather than merely being answered.
    echoes(&mut stream, b"through the acl").await;
}

/// Port 25 is closed by default; the refusal is about the port, not the address,
/// so it reports `http_request_denied` rather than an IP prohibition.
#[tokio::test]
async fn a_denied_port_is_refused_on_both_paths() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mut client = H3Client::connect(&server).await;

    let tcp = respond_to(&mut client, connect_request("127.0.0.1:25")).await;
    assert_refused(&tcp, Status::FORBIDDEN, "http_request_denied");

    let udp = respond_to(
        &mut client,
        connect_udp_request(server.addr, "127.0.0.1", 25),
    )
    .await;
    assert_refused(&udp, Status::FORBIDDEN, "http_request_denied");
}

/// A device that sends all of its traffic through the tunnel sets its clock
/// with an NTP query to port 123, so port 123 has to be reachable with a stock
/// configuration. Port 53 has to be reachable too: a client that resolves names
/// through the tunnel sends its DNS queries there, and Surge's UDP relay test is
/// one. Nothing needs to be listening: connecting a UDP socket is enough to
/// answer.
#[tokio::test]
async fn udp_ports_123_and_53_are_reachable_by_default() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mut client = H3Client::connect(&server).await;

    for (port, consequence) in [
        (123, "denying UDP/123 would refuse a device's time sync"),
        (
            53,
            "denying UDP/53 would refuse DNS through the tunnel, Surge's UDP relay test included",
        ),
    ] {
        let response = respond_to(
            &mut client,
            connect_udp_request(server.addr, "127.0.0.1", port),
        )
        .await;
        assert_eq!(response.status, Status::OK, "{consequence}");
    }
}

/// A name that cannot be resolved is the proxy's problem to report, not the
/// client's fault: 502 with `dns_error`, not 400 (decision D9).
///
/// The name `common::unresolvable_host` builds, which is longer than the 255
/// octets DNS permits, so the stub resolver rejects it locally. Why a merely
/// nonexistent name would not do is written on that helper (D16).
#[tokio::test]
async fn an_unresolvable_target_is_a_bad_gateway() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mut client = H3Client::connect(&server).await;

    let host = common::unresolvable_host();

    let tcp = respond_to(&mut client, connect_request(&format!("{host}:443"))).await;
    assert_refused(&tcp, Status::BAD_GATEWAY, "dns_error");

    let udp = respond_to(&mut client, connect_udp_request(server.addr, &host, 443)).await;
    assert_refused(&udp, Status::BAD_GATEWAY, "dns_error");
}

// ---------------------------------------------------------------------------
// Per-connection tunnel quota
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_tunnel_quota_is_enforced_per_connection() {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = 2\n{ALLOW_PRIVATE}"
    ))
    .await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    // Held open, so the slots stay occupied.
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(open_tcp_tunnel(&mut client, &target.to_string()).await);
    }

    let refused = respond_to(&mut client, connect_request(&target.to_string())).await;
    assert_refused(
        &refused,
        Status::SERVICE_UNAVAILABLE,
        "connection_limit_reached",
    );

    // A second connection has its own budget: the limit is per connection, not
    // per server.
    let mut other = H3Client::connect(&server).await;
    let response = respond_to(&mut other, connect_request(&target.to_string())).await;
    assert_eq!(response.status, Status::OK);
}

/// TCP and UDP tunnels draw on one budget, because they cost the same thing: a
/// file descriptor.
#[tokio::test]
async fn tcp_and_udp_tunnels_share_the_quota() {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = 1\n{ALLOW_PRIVATE}"
    ))
    .await;
    let tcp_target = spawn_echo_target().await;
    let udp_target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let _held = open_tcp_tunnel(&mut client, &tcp_target.to_string()).await;

    let refused = respond_to(
        &mut client,
        connect_udp_request(server.addr, &udp_target.ip().to_string(), udp_target.port()),
    )
    .await;
    assert_refused(
        &refused,
        Status::SERVICE_UNAVAILABLE,
        "connection_limit_reached",
    );
}

/// The slot has to come back when a tunnel ends, or a long-lived connection
/// slowly dies.
#[tokio::test]
async fn a_finished_tunnel_returns_its_slot() {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = 1\n{ALLOW_PRIVATE}"
    ))
    .await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // Close the tunnel from the client side and let it drain.
    close_and_drain(&mut stream).await;

    // The slot is released when the server-side task ends, a moment after the
    // stream closes, so the request is repeated rather than raced.
    connect_until_accepted(&mut client, &target.to_string(), TIMEOUT).await;
}

/// Two requests that name no tunnel this server serves: a method other than
/// CONNECT, and a CONNECT whose `:protocol` is one it does not implement.
fn requests_for_no_tunnel(server: &TestServer) -> [Request; 2] {
    let mut get = Request::new(Method::Other("GET".into()));
    get.scheme = Some("https".into());
    get.authority = Some(server.addr.to_string().into());
    get.path = Some("/".into());

    let mut connect_ip = Request::new(Method::Connect);
    connect_ip.scheme = Some("https".into());
    connect_ip.authority = Some(server.addr.to_string().into());
    connect_ip.path = Some("/.well-known/masque/ip/*/*/".into());
    connect_ip.protocol = Some("connect-ip".into());

    [get, connect_ip]
}

/// A request that names no tunnel needs no slot, so a connection at its
/// tunnel limit still answers it with the 501 it earns, not with the limit.
#[tokio::test]
async fn a_request_for_no_tunnel_is_answered_501_at_the_tunnel_limit() {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = 1\n{ALLOW_PRIVATE}"
    ))
    .await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let _held = open_tcp_tunnel(&mut client, &target.to_string()).await;

    for request in requests_for_no_tunnel(&server) {
        let response = respond_to(&mut client, request).await;
        assert_eq!(
            response.status,
            Status::NOT_IMPLEMENTED,
            "a request for no tunnel is answered 501, at the limit or not"
        );
    }
}

/// The same answer while the connection's one tunnel is ending: the request
/// is sent at the moment the client finishes the tunnel, so the slot may be
/// held, being given back, or free when it arrives, and the answer is 501 in
/// every round, never 503. The two requests take turns over twenty rounds.
#[tokio::test]
async fn a_request_for_no_tunnel_is_answered_501_while_the_last_tunnel_ends() {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = 1\n{ALLOW_PRIVATE}"
    ))
    .await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    for round in 0..20 {
        // The slot of the last round's tunnel comes back when the server has
        // ended it, so the tunnel is asked for until it is granted.
        let deadline = tokio::time::Instant::now() + TIMEOUT;
        let mut held = loop {
            let (response, stream) =
                send_and_respond(&mut client, connect_request(&target.to_string())).await;
            if response.status == Status::OK {
                break stream;
            }
            assert_refused(
                &response,
                Status::SERVICE_UNAVAILABLE,
                "connection_limit_reached",
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "round {round}: the tunnel slot did not come back"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };

        let [get, connect_ip] = requests_for_no_tunnel(&server);
        let request = if round % 2 == 0 { get } else { connect_ip };
        held.finish().expect("finish the held tunnel");
        let response = respond_to(&mut client, request).await;
        assert_eq!(
            response.status,
            Status::NOT_IMPLEMENTED,
            "round {round}: a request for no tunnel is answered 501 while a tunnel ends"
        );
    }
}

// ---------------------------------------------------------------------------
// Amplification mitigation
// ---------------------------------------------------------------------------

/// A session whose target never answers may not be used as a flood engine: only
/// the configured budget of packets gets through (RFC 9298 §7).
#[tokio::test]
async fn packets_to_a_silent_target_are_capped() {
    const BUDGET: u64 = 3;
    const SENT: u64 = 20;

    let server = TestServer::start_with(&format!(
        "{ALLOW_PRIVATE}unanswered_packet_budget = {BUDGET}\n"
    ))
    .await;
    let (target, received) = spawn_silent_udp_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    for i in 0..SENT {
        send_udp_payload(&client.quic, qsid, format!("packet {i}").as_bytes());
    }

    // Wait for the budget to be spent, then keep waiting to catch any leak past
    // it. Without the cap all 20 packets would arrive.
    counted_at_least(&received, BUDGET).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(
        received.load(std::sync::atomic::Ordering::Relaxed),
        BUDGET,
        "no packet may pass the budget until the target answers"
    );
}

/// The same cap, against the way around it: a client that opens a session per
/// handful of packets, each with a budget of its own, against one silent
/// victim. The connection carries a total of its own, and it is not restored by anything a
/// client can do on that connection.
///
/// Sessions are opened one after another and each spends its whole session
/// budget. The count the victim sees must stop at the connection total, and the
/// session that finds it spent must be closed rather than left running and
/// muted.
#[tokio::test]
async fn a_churn_of_sessions_cannot_restore_the_unanswered_budget() {
    const BUDGET: u64 = 2;
    let connection_total = BUDGET * u64::from(volto::tunnel::CONNECTION_UNANSWERED_MULTIPLIER);
    const SESSIONS: u64 = 20;

    let server = TestServer::start_with(&format!(
        "{ALLOW_PRIVATE}unanswered_packet_budget = {BUDGET}\n"
    ))
    .await;
    let (target, received) = spawn_silent_udp_target().await;
    let mut client = H3Client::connect(&server).await;

    // Far more sessions than the connection total allows, each spending its own
    // budget in full. Every stream is held open, so nothing here is the tunnel
    // quota running out instead.
    let mut streams = Vec::new();
    for _ in 0..SESSIONS {
        let (qsid, stream) = open_udp_session(&mut client, &server, target).await;
        for i in 0..BUDGET {
            send_udp_payload(&client.quic, qsid, format!("packet {i}").as_bytes());
        }
        streams.push(stream);
    }

    // Wait for the total to be spent, then keep waiting to catch any leak past
    // it. Without a connection-level total all 40 packets would arrive.
    counted_at_least(&received, connection_total).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(
        received.load(std::sync::atomic::Ordering::Relaxed),
        connection_total,
        "a new session must not restore what the connection has already spent"
    );

    // And the last session was closed, not merely muted: the proxy reset the
    // request stream rather than leaving it to idle out.
    let last = streams.last_mut().expect("a session to inspect");
    let error = tokio::time::timeout(TIMEOUT, last.recv_data())
        .await
        .expect("the session ends inside the timeout")
        .expect_err("a session past the connection total must be ended by the proxy");
    assert_peer_reset(&error, H3_REQUEST_CANCELLED);

    // Both halves of that stream carry one verdict. Left to the `Reader` being
    // dropped, quinn sends STOP_SENDING with code 0, which RFC 9114 §8.1 makes
    // equivalent to H3_NO_ERROR, so the client would read a fault on the half
    // it reads and "no error" on the half it writes.
    let stopped = tokio::time::timeout(TIMEOUT, last.stopped())
        .await
        .expect("the proxy must stop the client's sending side")
        .expect("the stream must still be open to be stopped");
    assert_eq!(
        stopped.map(quicapi::VarInt::into_inner),
        Some(H3_REQUEST_CANCELLED),
        "the STOP_SENDING must carry the code the stream was reset with"
    );
}

/// A session whose target answers must give the connection back what it spent
/// on the way there. Every session's first packet is sent into silence, so
/// without the refund a long-lived connection that opens short answered sessions
/// one after another, which is what a DNS query through the tunnel is, spends
/// the connection total at session `connection_total + 1` and is reset with
/// every target consenting.
#[tokio::test]
async fn answered_sessions_give_the_connection_total_back() {
    const BUDGET: u64 = 1;
    let connection_total = BUDGET * u64::from(volto::tunnel::CONNECTION_UNANSWERED_MULTIPLIER);
    let sessions = connection_total + 4;

    let server = TestServer::start_with(&format!(
        "{ALLOW_PRIVATE}unanswered_packet_budget = {BUDGET}\n"
    ))
    .await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    for i in 0..sessions {
        let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;
        let payload = format!("session {i}");
        let echoed = udp_round_trip(&client, qsid, payload.as_bytes()).await;
        assert_eq!(
            String::from_utf8_lossy(&echoed),
            payload,
            "session {i} of {sessions} must be answered: a target that answers \
             refunds what its session spent, so a connection total of \
             {connection_total} is never reached by answered sessions"
        );
        close_and_drain(&mut stream).await;
    }
}

/// Once the target has answered, the conversation is consensual and the cap is
/// gone — a budget of one must not throttle a working flow.
#[tokio::test]
async fn the_cap_is_lifted_once_the_target_answers() {
    let server =
        TestServer::start_with(&format!("{ALLOW_PRIVATE}unanswered_packet_budget = 1\n")).await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    // The one packet the budget allows, and its echo: that reply lifts the cap.
    let echoed = udp_round_trip(&client, qsid, b"first").await;
    assert_eq!(&echoed[..], b"first", "the first packet is answered");

    // Everything after it flows normally.
    for i in 0..5u8 {
        let payload = [b'x', i];
        assert_eq!(
            &udp_round_trip(&client, qsid, &payload).await[..],
            &payload,
            "the cap must be lifted after the first reply"
        );
    }
}
