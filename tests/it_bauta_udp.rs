//! `bauta`'s UDP path, against the real server.
//!
//! Each test opens a SOCKS5 UDP association through a `bauta` in front of a [`TestServer`], and
//! sends datagrams to UDP targets on loopback through it. The server is volto's own, so these tests
//! check that the two ends agree; they do not check the client against an independent server.

mod common;

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::BytesMut;
use common::bauta::{
    Bauta, DATAPATHS, OBFUSCATION_KEY, UDP_HEADER, associate, client_socket, config_text,
    config_text_on, greet, obfuscation, start_bauta, start_bauta_at, start_bauta_on,
    start_bauta_with, tcp_connect, udp_datagram, unmasked, with_obfuscation,
};
use common::forwarder::{Direction, Forwarder, Loss};
use common::rawstream::{H3_NO_ERROR, application_close};
use common::{
    ALLOW_PRIVATE, GATE_LOCALHOST, H3Client, SharedBuffer, TIMEOUT, TempDir, TestServer,
    client_endpoint, echoes, field_text, finish_connect, is_version_negotiation, numeric_field,
    open_tcp_tunnel, open_udp_session, spawn_echo_target, spawn_pushing_udp_target,
    spawn_silent_udp_target, spawn_tagged_udp_target, spawn_udp_echo_target, spawn_udp_target,
    udp_round_trip, until,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use volto::h3api::{Code, DATA_HEADER_ROOM, Fields, Status, peer_reset_code};
use volto::{capsule, datagram};

/// How long a test waits for a datagram that must not come.
const SILENCE: Duration = Duration::from_millis(500);

/// Sends `payload` to `target`, an IPv4 address, through the association at `relay`.
async fn send(socket: &UdpSocket, relay: SocketAddr, target: SocketAddr, payload: &[u8]) {
    socket
        .send_to(&udp_datagram(target, payload), relay)
        .await
        .expect("send a datagram");
}

/// The next datagram on `socket` from `relay`, as the target its header names and its payload.
///
/// A datagram from any other sender is skipped: the socket's ephemeral port may have been another
/// test's a moment ago, and that test's server or forwarder can still be sending to it.
async fn receive(socket: &UdpSocket, relay: SocketAddr) -> (SocketAddr, Vec<u8>) {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let mut datagram = vec![0; 65536];
    let length = loop {
        let (length, from) = tokio::time::timeout_at(deadline, socket.recv_from(&mut datagram))
            .await
            .expect("a datagram must arrive")
            .expect("receive a datagram");
        if from == relay {
            break length;
        }
    };
    assert_eq!(
        datagram[..4],
        [0, 0, 0, 1],
        "a header naming an IPv4 target"
    );
    let ip = Ipv4Addr::new(datagram[4], datagram[5], datagram[6], datagram[7]);
    let port = u16::from_be_bytes([datagram[8], datagram[9]]);
    (
        SocketAddrV4::new(ip, port).into(),
        datagram[UDP_HEADER..length].to_vec(),
    )
}

/// Asserts that nothing arrives on `socket` from `relay` for [`SILENCE`]. Datagrams from other
/// senders are skipped, as in [`receive`].
async fn assert_silent(socket: &UdpSocket, relay: SocketAddr) {
    let deadline = tokio::time::Instant::now() + SILENCE;
    let mut datagram = vec![0; 65536];
    while let Ok(arrived) = tokio::time::timeout_at(deadline, socket.recv_from(&mut datagram)).await
    {
        let (length, from) = arrived.expect("receive a datagram");
        assert!(
            from != relay,
            "nothing must arrive from {relay}: {:02x?}",
            &datagram[..length.min(16)]
        );
    }
}

/// One datagram goes to the target, and its reply comes back with a header that names the target,
/// on each datapath.
#[tokio::test]
async fn one_datagram_goes_out_and_back() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    for datapath in DATAPATHS {
        let bauta = start_bauta_on(&server, datapath).await;
        let (_control, relay) = associate(&bauta).await;
        let socket = client_socket().await;

        send(&socket, relay, target, b"ping").await;
        assert_eq!(
            receive(&socket, relay).await,
            (target, b"ping".to_vec()),
            "{datapath}"
        );
    }
}

/// A server with an `obfuscation_key` and a `bauta` with the same key carry a UDP association on
/// each datapath, while a plain client on the same port carries a UDP session at the same time.
#[tokio::test]
async fn a_masked_bauta_and_a_plain_client_carry_udp_on_one_port() {
    let server =
        TestServer::start_with(&format!("{}{ALLOW_PRIVATE}", obfuscation(OBFUSCATION_KEY))).await;
    let target = spawn_udp_echo_target().await;
    let mut plain = H3Client::connect(&server).await;
    let (quarter_stream_id, _session) = open_udp_session(&mut plain, &server, target).await;
    for datapath in DATAPATHS {
        let text = config_text_on(
            server.addr,
            &server.ca,
            "unused",
            "127.0.0.1:0",
            Some(datapath),
        );
        let bauta = start_bauta_with(
            TempDir::new("bauta-masked-udp"),
            &with_obfuscation(&text, OBFUSCATION_KEY),
        )
        .await;
        let (_control, relay) = associate(&bauta).await;
        let socket = client_socket().await;
        send(&socket, relay, target, b"masked").await;
        let plain_answer = udp_round_trip(&plain, quarter_stream_id, b"plain").await;
        assert_eq!(&plain_answer[..], b"plain");
        assert_eq!(
            receive(&socket, relay).await,
            (target, b"masked".to_vec()),
            "{datapath}"
        );
    }
}

/// A server with `obfuscation_key`, for the tests of the wire between it and a masked `bauta`.
async fn masked_server() -> TestServer {
    TestServer::start_with(&format!("{}{ALLOW_PRIVATE}", obfuscation(OBFUSCATION_KEY))).await
}

/// [`masked_server`] with the SNI gate on, which refuses a long header of any version but 1. A
/// datagram the server cannot identify then draws nothing: quinn drops a short header for no
/// connection without a reply, since the server sends no Stateless Reset.
async fn gated_masked_server() -> TestServer {
    TestServer::start_with(&format!("{}{GATE_LOCALHOST}", obfuscation(OBFUSCATION_KEY))).await
}

/// A `bauta` with the server's key that reaches `server` through `forwarder`.
async fn masked_bauta_via(server: &TestServer, forwarder: &Forwarder) -> Bauta {
    let text = config_text(forwarder.addr, &server.ca, "unused", "127.0.0.1:0");
    start_bauta_with(
        TempDir::new("bauta-wire"),
        &with_obfuscation(&text, OBFUSCATION_KEY),
    )
    .await
}

/// Sends `payload` through `tunnel`, an echo, and asserts it comes back.
async fn echo_through(tunnel: &mut TcpStream, payload: &[u8]) {
    tunnel.write_all(payload).await.expect("write");
    let mut back = vec![0; payload.len()];
    tokio::time::timeout(TIMEOUT, tunnel.read_exact(&mut back))
        .await
        .expect("the echo must arrive")
        .expect("read the echo");
    assert!(back == payload, "the echo is the payload");
}

/// A pattern matcher on the path between a masked `bauta` and the server cannot recognise the
/// datagrams as QUIC, while they carry a TCP tunnel and a UDP association.
///
/// No datagram starts with a version 1 long header, and no datagram has the version 1 at bytes 1 to
/// 4 whatever its first byte.
///
/// The first byte, over at least 2000 datagrams, takes more than 192 values. In each direction,
/// over at least 500 datagrams, it has its top bit set in at least a quarter of them. The mask
/// makes the byte uniform. The chance that 2000 uniform bytes miss 64 values or more is below
/// C(256, 64) * (3/4)^2000, which is under 2^-600, and the chance that fewer than a quarter of 500
/// have the top bit is below e^-62 (Hoeffding), so neither bound fails by chance. Unmasked, the top
/// bit is the long header bit, which only the few packets of a handshake have, so a direction left
/// unmasked fails the second bound.
#[tokio::test]
async fn the_datagrams_between_a_masked_bauta_and_the_server_do_not_read_as_quic() {
    let server = masked_server().await;
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    let bauta = masked_bauta_via(&server, &forwarder).await;

    let mut tunnel = tcp_connect(&bauta, spawn_echo_target().await).await;
    echo_through(&mut tunnel, &vec![0x5a; 2 * 1024 * 1024]).await;
    let target = spawn_udp_echo_target().await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;
    for round in 0..64_u8 {
        send(&socket, relay, target, &[round; 200]).await;
        assert_eq!(receive(&socket, relay).await, (target, vec![round; 200]));
    }

    let recorded = forwarder.recorded();
    assert!(recorded.len() >= 2000, "{} datagrams", recorded.len());
    for (direction, datagram) in &recorded {
        let version_1 = datagram.get(1..5) == Some(&[0, 0, 0, 1][..]);
        let long = datagram.first().is_some_and(|first| first & 0x80 != 0);
        assert!(
            !(long && version_1),
            "a version 1 long header {direction:?}"
        );
        assert!(!version_1, "version 1 at bytes 1 to 4 {direction:?}");
    }
    let first_bytes: HashSet<u8> = recorded
        .iter()
        .filter_map(|(_, datagram)| datagram.first().copied())
        .collect();
    assert!(first_bytes.len() > 192, "{} values", first_bytes.len());
    for direction in [Direction::ToServer, Direction::ToClient] {
        let firsts: Vec<u8> = recorded
            .iter()
            .filter(|(each, _)| *each == direction)
            .filter_map(|(_, datagram)| datagram.first().copied())
            .collect();
        let top_bit = firsts.iter().filter(|first| **first & 0x80 != 0).count();
        assert!(
            firsts.len() >= 500,
            "{direction:?}: {} datagrams",
            firsts.len()
        );
        assert!(
            top_bit * 4 >= firsts.len(),
            "{direction:?}: {top_bit} of {}",
            firsts.len()
        );
    }
}

/// Sends `flight` to `server` from a new socket, asserts that the server logged each datagram as a
/// replay, and returns what came back from the server until nothing came for [`SILENCE`]. Datagrams
/// from other senders are skipped, as in [`receive`].
async fn replay(log: &SharedBuffer, server: &TestServer, flight: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mark = log.mark();
    let prober = client_socket().await;
    for datagram in flight {
        prober
            .send_to(datagram, server.addr)
            .await
            .expect("send the replay");
    }
    let mut answers = Vec::new();
    let mut buf = vec![0; 65536];
    while let Ok(received) = tokio::time::timeout(SILENCE, prober.recv_from(&mut buf)).await {
        let (length, from) = received.expect("receive");
        if from == server.addr {
            answers.push(buf[..length].to_vec());
        }
    }
    let refused = log.own_lines_since(
        mark,
        prober.local_addr().expect("an address"),
        &["refusing a masked first Initial"],
    );
    assert_eq!(refused.len(), flight.len(), "{refused:?}");
    assert!(
        refused
            .iter()
            .all(|line| line.contains("reason=\"replay\""))
    );
    answers
}

/// The first flight of a masked `bauta`, recorded on the path and sent again from another socket to
/// a server with the SNI gate, draws no datagram from the server, and the server logs each datagram
/// as a replay. A plain client on the same port goes on working throughout.
///
/// The server passes a refused datagram up as it arrived, as bytes it cannot identify, and the gate
/// and quinn answer such bytes with nothing. The replay is sent twice: while `bauta`'s connection
/// is open, and once the connection has ended and its drain is over, when quinn has forgotten its
/// connection IDs and would answer an admitted replay as a new handshake. The drain lasts three
/// probe timeouts after the closing line, and the test waits until the server's endpoint holds only
/// the plain client's connection, which is when quinn has removed `bauta`'s connection IDs.
///
/// The server answers a first flight it admits on loopback within milliseconds (the unit test
/// `a_good_first_flight_is_answered_at_once` bounds it), so [`SILENCE`] is many times that. Its
/// ClientHello has a post-quantum key share, so the flight is at least two datagrams.
#[tokio::test]
async fn a_replayed_first_flight_draws_nothing_and_both_clients_go_on() {
    let log = SharedBuffer::shared("volto=debug");
    let server = gated_masked_server().await;
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    let mut bauta = masked_bauta_via(&server, &forwarder).await;
    let target = spawn_echo_target().await;
    let mut tunnel = tcp_connect(&bauta, target).await;
    echo_through(&mut tunnel, b"before").await;
    let mut plain = H3Client::connect(&server).await;
    let mut plain_tunnel = open_tcp_tunnel(&mut plain, &target.to_string()).await;
    echoes(&mut plain_tunnel, b"plain, before").await;

    // A ClientHello in two datagrams under one 16-byte connection ID, and whatever a loaded runner
    // had `bauta` send again before the answer.
    let flight = forwarder.first_flight();
    assert!(flight.len() >= 2, "{} datagrams", flight.len());
    let first = [unmasked(&flight[0]), unmasked(&flight[1])];
    assert_eq!(first[0][5], 16, "a first connection ID");
    assert_eq!(first[0][1..22], first[1][1..22], "one connection ID");
    let flight = &flight[..2];
    assert_eq!(replay(&log, &server, flight).await, NONE);
    echo_through(&mut tunnel, b"after").await;
    echoes(&mut plain_tunnel, b"plain, after").await;

    let mark = log.mark();
    drop(tunnel);
    bauta.stop();
    log.wait_for_own_line(mark, forwarder.server_side, &["connection closed"])
        .await;
    until("the server lets go of bauta's connection", || {
        server.open_connections() == 1
    })
    .await;
    assert_eq!(replay(&log, &server, flight).await, NONE);
    echoes(&mut plain_tunnel, b"plain, at the end").await;
}

/// No answer, as [`replay`] returns them.
const NONE: [Vec<u8>; 0] = [];

/// A replayed first flight never draws the handshake from a server without the SNI gate either.
///
/// The refused datagrams go up as they arrived. quinn answers a long header of an unknown version
/// in a datagram of 1200 bytes or more with a Version Negotiation packet, as it answers noise, and
/// a masked first byte has the long header bit about half the time. That is all that may come back.
#[tokio::test]
async fn a_replayed_first_flight_draws_no_handshake_from_a_server_without_the_gate() {
    let log = SharedBuffer::shared("volto=debug");
    let server = masked_server().await;
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    let bauta = masked_bauta_via(&server, &forwarder).await;
    let mut tunnel = tcp_connect(&bauta, spawn_echo_target().await).await;
    echo_through(&mut tunnel, b"before").await;

    let flight = forwarder.first_flight();
    assert!(flight.len() >= 2, "{} datagrams", flight.len());
    for answer in replay(&log, &server, &flight[..2]).await {
        assert!(
            is_version_negotiation(&answer),
            "{} bytes, starting {:02x?}",
            answer.len(),
            &answer[..answer.len().min(5)]
        );
    }
    echo_through(&mut tunnel, b"after").await;
}

/// A masked handshake completes and the server refuses none of its first datagrams when the path
/// loses, once, the first datagram from `bauta`, or the server's whole first flight.
///
/// With the server's flight lost, `bauta` has heard nothing, so it sends its first Initial again
/// under its first connection ID, and the server has admitted that ID before. The packet number is
/// new, so the tail is new and the datagram is admitted. With only the client's first datagram
/// lost, the second one of its flight draws the server's acknowledgement, and `bauta` sends what
/// was lost under the server's connection ID.
#[tokio::test]
async fn a_handshake_completes_when_a_first_datagram_is_lost() {
    let log = SharedBuffer::shared("volto=debug");
    let server = masked_server().await;
    let target = spawn_echo_target().await;
    for loss in [Loss::FirstToServer, Loss::FirstFlightToClient] {
        let forwarder = Forwarder::start(server.addr, loss).await;
        let mark = log.mark();
        let bauta = masked_bauta_via(&server, &forwarder).await;
        let mut tunnel = tcp_connect(&bauta, target).await;
        echo_through(&mut tunnel, b"after a loss").await;
        let refused = log.own_lines_since(
            mark,
            forwarder.server_side,
            &["refusing a masked first Initial"],
        );
        assert!(refused.is_empty(), "{loss:?}: {refused:?}");
    }
}

/// Opens a SOCKS5 `CONNECT` through `bauta` to `target`, an IPv4 address, and echoes `payload`
/// through it. Whether both worked, within [`TIMEOUT`].
async fn echo_once(bauta: &Bauta, target: SocketAddr, payload: &[u8]) -> bool {
    let SocketAddr::V4(target) = target else {
        panic!("an IPv4 target");
    };
    let echoed = async {
        let mut socket = greet(bauta.addr).await;
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&target.ip().octets());
        request.extend_from_slice(&target.port().to_be_bytes());
        socket.write_all(&request).await.ok()?;
        let mut reply = [0; 10];
        socket.read_exact(&mut reply).await.ok()?;
        (reply[..2] == [5, 0]).then_some(())?;
        socket.write_all(payload).await.ok()?;
        let mut back = vec![0; payload.len()];
        socket.read_exact(&mut back).await.ok()?;
        (back == payload).then_some(())
    };
    matches!(tokio::time::timeout(TIMEOUT, echoed).await, Ok(Some(())))
}

/// Whether `datagram` starts with a QUIC version 1 Retry packet: the first byte of a long header of
/// type 3 (RFC 9000 section 17.2.5), and version 1.
fn is_retry(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|first| first & 0xf0 == 0xf0)
        && datagram.get(1..5) == Some(&[0, 0, 0, 1][..])
}

/// At `max_connections`, a server with `obfuscation_key` asks a plain newcomer for a Retry, and
/// evicts for a masked `bauta` at once.
///
/// The layer admitted `bauta`'s first datagram as fresh and from a holder of the key, once, which
/// is what a Retry would establish. So the server treats it as a validated address: the forwarder
/// sees no Retry, the server logs no request to validate, and `bauta` takes the slot of the plain
/// newcomer, which never authenticated. The server's first answer to `bauta` is its handshake
/// flight, at least 1200 bytes, where a Retry carries no padding.
///
/// On a loaded machine `bauta` may hear nothing from the server for 1.8 s and send a second first
/// flight (`client::link`). That flight is a masked first datagram too, and evicts the first
/// flight's connection, which has not authenticated: each flight of the attempt evicts once, and
/// none is asked for a Retry.
///
/// The window: the first flight's handshake can complete at `bauta` while the second flight's
/// first datagram is in flight, or has just evicted it at the server. `bauta` then hands out the
/// first flight's connection, and the server's close reaches it within one round trip, before or
/// just after the tunnel's CONNECT. The tunnel fails, and the test waits for `bauta`'s end line of
/// that connection and asks once more, which opens a new connection. The evictions before that
/// second request are the first attempt's flights. The second attempt's flights evict only while
/// the server still counts the connections `bauta` closed, so they evict at most once each.
///
/// So the test excludes the window once. It does not exclude a second attempt that meets the same
/// window: then the second request fails too, and so does the test. A Retry asked of the masked
/// `bauta` fails it in either attempt: no line may ask an unvalidated address after the mark, and
/// the first answer to `bauta` must be 1200 bytes or more, which a Retry is not.
#[tokio::test]
async fn a_full_server_asks_a_plain_newcomer_for_a_retry_and_not_a_masked_bauta() {
    let log = SharedBuffer::shared("volto=debug");
    let server = TestServer::start_with(&format!(
        "{}[limits]\nmax_connections = 1\n{ALLOW_PRIVATE}",
        obfuscation(OBFUSCATION_KEY)
    ))
    .await;
    // Holds the one slot and never authenticates.
    let _parked = H3Client::connect(&server).await;

    let plain = Forwarder::start(server.addr, Loss::Nothing).await;
    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let _newcomer = finish_connect(&endpoint, plain.addr)
        .await
        .expect("a plain newcomer is admitted after its Retry");
    assert!(
        plain
            .recorded()
            .iter()
            .any(|(direction, datagram)| *direction == Direction::ToClient && is_retry(datagram)),
        "a plain newcomer at a full server draws a Retry"
    );

    let masked = Forwarder::start(server.addr, Loss::Nothing).await;
    let server_is = format!("server={}", masked.addr);
    let target = spawn_echo_target().await;
    let mark = log.mark();
    let bauta = masked_bauta_via(&server, &masked).await;
    let first = echo_once(&bauta, target, b"in the plain newcomer's slot").await;
    let again = log.mark();
    if !first {
        until("bauta writes the end of its first connection", || {
            !log.lines_since(mark, &["the connection to the server ended", &server_is])
                .is_empty()
        })
        .await;
        assert!(
            echo_once(&bauta, target, b"in the plain newcomer's slot").await,
            "the second request gets a new connection"
        );
    }
    let asked = log.own_lines_since(mark, masked.server_side, &["asking an unvalidated address"]);
    assert!(asked.is_empty(), "{asked:?}");
    let evicted = |since| {
        log.own_lines_since(
            since,
            masked.server_side,
            &["evicting the oldest connection"],
        )
        .len()
    };
    let connected = log.lines_since(mark, &["connected to the server", &server_is]);
    assert_eq!(connected.len(), if first { 1 } else { 2 }, "{connected:?}");
    let flights = |line: &str| {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix("flights="))
            .and_then(|flights| flights.parse::<usize>().ok())
            .expect("the connected line gives its flights")
    };
    assert_eq!(evicted(mark) - evicted(again), flights(&connected[0]));
    if !first {
        assert!(evicted(again) <= flights(&connected[1]), "{connected:?}");
    }
    let (_, answer) = masked
        .recorded()
        .into_iter()
        .find(|(direction, _)| *direction == Direction::ToClient)
        .expect("an answer");
    assert!(answer.len() >= 1200, "{} bytes", answer.len());
}

/// Many datagrams cross in both directions. The order they arrive in is not asserted. Each round
/// stays under the queue of one flow.
///
/// One round trip opens the flow first. A burst on a flow whose session the server has not set up
/// yet is cut to the few datagrams the server holds for a session that has not claimed them
/// (`EARLY_DATAGRAMS`), as UDP may.
#[tokio::test]
async fn many_datagrams_cross_in_both_directions() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;
    send(&socket, relay, target, b"open").await;
    assert_eq!(receive(&socket, relay).await, (target, b"open".to_vec()));

    for round in 0..8 {
        let sent: HashSet<Vec<u8>> = (0..25)
            .map(|nth| format!("round {round} datagram {nth}").into_bytes())
            .collect();
        for payload in &sent {
            send(&socket, relay, target, payload).await;
        }
        let mut received = HashSet::new();
        while received.len() < sent.len() {
            let (from, payload) = receive(&socket, relay).await;
            assert_eq!(from, target);
            received.insert(payload);
        }
        assert_eq!(received, sent, "round {round}");
    }
}

/// A payload too large for a QUIC datagram travels as a capsule on the request stream, before the
/// response and after it, and reaches the target whole.
#[tokio::test]
async fn a_payload_larger_than_a_quic_datagram_carries() {
    let server = TestServer::start().await;
    // The reply is the length received, which fits in a datagram. A reply as large as the payload
    // would be dropped by the server (RFC 9298 §6.1).
    let target = spawn_udp_target(|packet| {
        Some(
            u32::try_from(packet.len())
                .expect("a UDP payload")
                .to_be_bytes()
                .to_vec(),
        )
    })
    .await;
    let bauta = start_bauta(&server, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;

    for length in [4000_u32, 9000] {
        let payload = vec![0xa5; usize::try_from(length).expect("a length")];
        send(&socket, relay, target, &payload).await;
        assert_eq!(
            receive(&socket, relay).await,
            (target, length.to_be_bytes().to_vec())
        );
    }
}

/// Two targets in one association, and two associations, each get only their own replies, under the
/// header of the target that sent them.
#[tokio::test]
async fn two_targets_and_two_associations_do_not_cross() {
    let server = TestServer::start().await;
    let targets = [
        (spawn_tagged_udp_target(b'a').await, b'a'),
        (spawn_tagged_udp_target(b'b').await, b'b'),
    ];
    let bauta = start_bauta(&server, "unused").await;
    let (_first, first_relay) = associate(&bauta).await;
    let (_second, second_relay) = associate(&bauta).await;
    let associations = [
        (client_socket().await, first_relay, "first"),
        (client_socket().await, second_relay, "second"),
    ];

    for round in 0..20 {
        for (socket, relay, name) in &associations {
            for (target, _) in targets {
                send(socket, *relay, target, format!("{name} {round}").as_bytes()).await;
            }
        }
        for (socket, relay, name) in &associations {
            let expected: HashSet<(SocketAddr, Vec<u8>)> = targets
                .iter()
                .map(|&(target, tag)| {
                    (
                        target,
                        [&[tag], format!("{name} {round}").as_bytes()].concat(),
                    )
                })
                .collect();
            let mut received = HashSet::new();
            for _ in 0..expected.len() {
                received.insert(receive(socket, *relay).await);
            }
            assert_eq!(received, expected, "{name} association, round {round}");
        }
    }
}

/// A target the server refuses gets no reply and costs the association nothing: the next target
/// still works. The refusal is kept, so the server is asked about the refused target once, not once
/// per datagram.
#[tokio::test]
async fn a_refused_target_drops_quietly_and_the_association_goes_on() {
    let log = SharedBuffer::shared("volto=debug");
    let mark = log.mark();
    let refused = spawn_udp_echo_target().await;
    let server = TestServer::start_with(&format!(
        "[security]\nallow_private_networks = true\ndenied_ports = [{}]\n",
        refused.port()
    ))
    .await;
    let target = spawn_udp_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;

    send(&socket, relay, refused, b"refused").await;
    assert_silent(&socket, relay).await;
    send(&socket, relay, refused, b"refused again").await;
    send(&socket, relay, target, b"allowed").await;
    assert_eq!(receive(&socket, relay).await, (target, b"allowed".to_vec()));
    assert_silent(&socket, relay).await;

    let port = refused.port().to_string();
    let asked = log
        .lines_since(mark, &["target port denied by policy"])
        .into_iter()
        .filter(|line| field_text(line, "port") == port)
        .count();
    assert_eq!(asked, 1, "the server was asked about the refused target");
}

/// The flows of every association together stop at the link's bound, an association with no flow
/// of its own then ends the flow used longest ago over every association, and a `CONNECT` made then
/// gets its tunnel at once.
///
/// The server allows the bound and two more tunnels on one connection. The first association fills
/// the bound. The second one's first target ends the first association's flow used longest ago and
/// takes its permit, and its second target ends its own first flow. Without the shared bound they
/// would take the last two tunnels, and the server would refuse the `CONNECT` with 503. The
/// `CONNECT` is made once the server has seen both ended flows finish. Last, the first association
/// opens a new target by ending its own flow used longest ago. Each association's line counts the
/// flows it ended for its new ones.
#[tokio::test]
async fn udp_flows_stop_at_the_links_bound_and_leave_room_for_a_connect() {
    let log = SharedBuffer::shared("volto=debug");
    let bound = volto::client::MAX_UDP_FLOWS;
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = {}\n{ALLOW_PRIVATE}",
        bound + 2
    ))
    .await;
    let mut targets = Vec::new();
    for _ in 0..bound + 3 {
        targets.push(spawn_udp_echo_target().await);
    }
    let bauta = start_bauta(&server, "unused").await;
    let mark = log.mark();
    let (first, first_relay) = associate(&bauta).await;
    let (second, second_relay) = associate(&bauta).await;
    let first_socket = client_socket().await;
    let second_socket = client_socket().await;

    for &target in &targets[..bound] {
        send(&first_socket, first_relay, target, b"fill").await;
        assert_eq!(
            receive(&first_socket, first_relay).await,
            (target, b"fill".to_vec())
        );
    }

    for &target in &targets[bound..bound + 2] {
        send(&second_socket, second_relay, target, b"over").await;
        assert_eq!(
            receive(&second_socket, second_relay).await,
            (target, b"over".to_vec()),
            "an association with no flow of its own takes a permit"
        );
    }
    for ended in [targets[0], targets[bound]] {
        session_finished(&log, mark, ended).await;
    }

    let mut tunnel = tcp_connect(&bauta, spawn_echo_target().await).await;
    tunnel.write_all(b"tcp").await.expect("write");
    let mut back = [0; 3];
    tokio::time::timeout(TIMEOUT, tunnel.read_exact(&mut back))
        .await
        .expect("the echo must arrive")
        .expect("the tunnel is open");
    assert_eq!(&back, b"tcp");

    let newest = targets[bound + 2];
    send(&first_socket, first_relay, newest, b"new").await;
    assert_eq!(
        receive(&first_socket, first_relay).await,
        (newest, b"new".to_vec())
    );

    for (control, socket, flows, own, other) in [
        (first, &first_socket, bound + 1, 1, 0),
        (second, &second_socket, 2, 1, 1),
    ] {
        let client = format!("client={} ", socket.local_addr().expect("an address"));
        drop(control);
        log.wait_for_line(
            mark,
            &[
                "udp association ended",
                &client,
                &format!("flows={flows} "),
                &format!("evicted_own={own} "),
                &format!("evicted_other={other} "),
                "dropped_no_slot=0 ",
            ],
        )
        .await;
    }
}

/// Waits until `log`, after `mark`, says that the server's session to `target` finished: its flow
/// ended its request cleanly.
async fn session_finished(log: &SharedBuffer, mark: usize, target: SocketAddr) {
    let established = log
        .wait_for_line(
            mark,
            &[
                "udp session established",
                &format!(" port={} ", target.port()),
            ],
        )
        .await;
    log.wait_for_own_line(
        mark,
        field_text(&established, "remote"),
        &[
            "udp session closed",
            &format!(" stream_id={} ", numeric_field(&established, "stream_id")),
            "ended=finished",
        ],
    )
    .await;
}

/// A CONNECT-UDP request the server rejects with H3_REQUEST_REJECTED after its GOAWAY, which had
/// not reached the client, is sent once more on a new connection, and the flow carries the
/// server's reply.
///
/// A first flow, to another target, is taken by the server before its GOAWAY, so the client has
/// read the server's SETTINGS before the relay starts to drop. The payload that opened the second
/// flow went in a capsule on the rejected request and is not sent again, as a UDP datagram the
/// path lost. The server's second connection answers 200 and sends one capsule, which must reach
/// the SOCKS5 client under the target's header.
#[tokio::test]
async fn a_connect_udp_rejected_after_goaway_is_sent_again() {
    let log = SharedBuffer::shared("volto=debug");
    let mut server = common::bauta::GoawayUnseen::start().await;
    let bauta = start_bauta_at(server.relay.addr, &server.ca, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;
    send(&socket, relay, (Ipv4Addr::LOCALHOST, 7).into(), b"first").await;
    let first = server.request_before_goaway().await;
    assert_eq!(
        first.path.as_deref(),
        Some("/.well-known/masque/udp/127.0.0.1/7/")
    );
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let mark = log.mark();
    server.send_goaway().await;

    send(&socket, relay, target, b"lost").await;
    server.release_after_rejection(&log, mark).await;
    let (request, mut stream, halves) = server.second_request().await;
    assert_eq!(
        request.path.as_deref(),
        Some("/.well-known/masque/udp/127.0.0.1/9/")
    );
    let _inbound = stream.datagrams().expect("the first claim");
    stream
        .respond_within(Status::OK, Fields::default())
        .await
        .expect("the 200");
    let (mut writer, _reader) = stream.split();
    let mut block = BytesMut::zeroed(DATA_HEADER_ROOM);
    block.extend_from_slice(&capsule::encode_datagram(0, b"reply"));
    writer
        .send_data_in_place(block)
        .await
        .expect("write the capsule");
    assert_eq!(receive(&socket, relay).await, (target, b"reply".to_vec()));
    drop(halves);
}

/// Closing the association's TCP connection ends its flows, and the server sees each of its
/// sessions finished.
#[tokio::test]
async fn the_association_ends_with_its_tcp_connection() {
    let log = SharedBuffer::shared("volto=debug");
    let server = TestServer::start().await;
    let targets = [spawn_udp_echo_target().await, spawn_udp_echo_target().await];
    let bauta = start_bauta(&server, "unused").await;
    let mark = log.mark();
    let (control, relay) = associate(&bauta).await;
    let socket = client_socket().await;

    let mut sessions = Vec::new();
    for target in targets {
        send(&socket, relay, target, b"open").await;
        assert_eq!(receive(&socket, relay).await, (target, b"open".to_vec()));
        let established = log
            .wait_for_line(
                mark,
                &[
                    "udp session established",
                    &format!(" port={} ", target.port()),
                ],
            )
            .await;
        sessions.push((
            field_text(&established, "remote").to_owned(),
            numeric_field(&established, "stream_id"),
        ));
    }

    drop(control);
    for (remote, stream_id) in sessions {
        log.wait_for_own_line(
            mark,
            &remote,
            &[
                "udp session closed",
                &format!(" stream_id={stream_id} "),
                "ended=finished",
            ],
        )
        .await;
    }
}

/// Datagrams in either direction alone keep a quiet stop waiting, and once they end the run ends.
///
/// The client first sends to a target that never answers, then a target pushes datagrams to a
/// client that sends nothing after its first. Each lasts twice the silence.
#[tokio::test]
async fn datagrams_in_either_direction_keep_a_quiet_stop_waiting() {
    const QUIET: Duration = Duration::from_secs(1);
    let server = TestServer::start().await;
    let (silent, received) = spawn_silent_udp_target().await;
    let pushing = spawn_pushing_udp_target(QUIET / 4, 8).await;
    let mut bauta = start_bauta(&server, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;

    bauta.stop_when_quiet(QUIET);
    for _ in 0..8 {
        tokio::time::sleep(QUIET / 4).await;
        send(&socket, relay, silent, b"up").await;
    }
    until("the silent target receives every datagram", || {
        received.load(Ordering::Relaxed) == 8
    })
    .await;
    assert!(!bauta.task.is_finished(), "the client's datagrams keep it");

    // Every push arriving shows that the datagrams to the client keep it.
    send(&socket, relay, pushing, b"subscribe").await;
    for _ in 0..8 {
        assert_eq!(receive(&socket, relay).await.0, pushing);
    }
    bauta.ends().await;
}

/// A server restarted between two datagrams is reached on a new connection, and the second datagram
/// gets its reply.
#[tokio::test]
async fn a_restarted_server_is_reached_on_a_new_connection() {
    let mut server = TestServer::start_with(&format!("shutdown_grace = 0\n{ALLOW_PRIVATE}")).await;
    let target = spawn_udp_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;

    send(&socket, relay, target, b"before").await;
    assert_eq!(receive(&socket, relay).await, (target, b"before".to_vec()));

    server.restart().await;

    send(&socket, relay, target, b"after").await;
    assert_eq!(receive(&socket, relay).await, (target, b"after".to_vec()));
}

/// Once an address has sent, a datagram from any other address is ignored.
#[tokio::test]
async fn a_datagram_from_another_address_is_ignored() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let client = client_socket().await;
    let other = client_socket().await;

    send(&client, relay, target, b"first").await;
    assert_eq!(receive(&client, relay).await, (target, b"first".to_vec()));

    send(&other, relay, target, b"other").await;
    assert_silent(&other, relay).await;
    send(&client, relay, target, b"second").await;
    assert_eq!(
        receive(&client, relay).await,
        (target, b"second".to_vec()),
        "the other address's datagram went nowhere"
    );
}

/// After the client's first datagram, the association's socket is connected to the client, so the
/// kernel refuses a datagram from any other address. A connected sender sees the refusal as
/// `ConnectionRefused` on its next receive, on macOS and on Linux. An unconnected relay would take
/// the datagram and send nothing back.
#[tokio::test]
async fn the_associations_socket_is_connected_to_its_client() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let client = client_socket().await;
    send(&client, relay, target, b"first").await;
    assert_eq!(receive(&client, relay).await, (target, b"first".to_vec()));

    let other = client_socket().await;
    other.connect(relay).await.expect("connect");
    other
        .send(&udp_datagram(target, b"other"))
        .await
        .expect("send a datagram");
    let mut datagram = [0; 64];
    let refused = tokio::time::timeout(TIMEOUT, other.recv(&mut datagram))
        .await
        .expect("the refusal must arrive")
        .expect_err("nothing may come back but the refusal");
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
}

/// The address `payload` arrives at `target` from. Other datagrams are skipped, as in [`receive`].
async fn arrival(target: &UdpSocket, payload: &[u8]) -> SocketAddr {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let mut datagram = vec![0; 65536];
    loop {
        let (length, from) = tokio::time::timeout_at(deadline, target.recv_from(&mut datagram))
            .await
            .expect("the datagram must reach the target")
            .expect("receive a datagram");
        if datagram[..length] == *payload {
            return from;
        }
    }
}

/// A reply that the client's port refuses does not end the association.
///
/// The client keeps its socket and its port for the whole test, because a released port may be
/// taken by another test before it is bound again. It connects its socket to a second socket the
/// test holds, so the kernel refuses the target's reply, which then comes from no address the
/// client's socket accepts. It connects back to the association, sends again and gets its reply.
///
/// The replies of one flow reach the client in the order the target sent them. So when the reply
/// after the reconnect arrives with no refused reply before it, the refused reply met the other
/// connection and was refused. Under load it may cross only after the reconnect, and that round is
/// tried again. With the association ended by the refusal, nothing comes back and the test fails.
#[tokio::test]
async fn the_association_outlives_a_refused_reply() {
    let server = TestServer::start().await;
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind a target");
    let target_address = target.local_addr().expect("an address");
    let bauta = start_bauta(&server, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let client = client_socket().await;
    // Held to the end, so that its port stays this test's.
    let other = client_socket().await;
    let elsewhere = other.local_addr().expect("an address");

    send(&client, relay, target_address, b"first").await;
    let server_side = arrival(&target, b"first").await;
    for round in 0..5 {
        let refused = format!("refused {round}").into_bytes();
        let back = format!("back {round}").into_bytes();
        client.connect(elsewhere).await.expect("connect elsewhere");
        target
            .send_to(&refused, server_side)
            .await
            .expect("send a reply");
        tokio::time::sleep(SILENCE).await;

        client
            .connect(relay)
            .await
            .expect("connect to the association");
        let again = format!("again {round}").into_bytes();
        client
            .send(&udp_datagram(target_address, &again))
            .await
            .expect("send a datagram");
        let from = arrival(&target, &again).await;
        target.send_to(&back, from).await.expect("send a reply");
        let (_, first) = receive(&client, relay).await;
        if first == back {
            return;
        }
        assert_eq!(first, refused, "round {round}");
        assert_eq!(receive(&client, relay).await, (target_address, back));
    }
    panic!("in every round the reply meant to be refused arrived after the reconnect");
}

/// After a GOAWAY, a flow that is already open goes on. Once the association has ended and nothing
/// else holds the connection, the client closes it.
///
/// The server is the crate's HTTP/3 server half on a bare QUIC endpoint, as in the GOAWAY test
/// of `it_bauta_tcp`: volto closes a drained connection itself, so only a server that waits shows
/// whether the client closes. This one answers the one request 200 and echoes its payloads, which
/// come as a DATAGRAM capsule on the stream before the 200 and as a datagram after it. It sends
/// GOAWAY before the first echo, then echoes the second payload, then waits.
#[tokio::test]
async fn after_goaway_a_flow_goes_on_and_its_end_closes_the_connection() {
    let (endpoint, ca) = common::h3_server_endpoint();
    let addr = endpoint.local_addr().expect("the server's address");
    let server = tokio::spawn(async move {
        let (quic, mut connection, mut stream) = common::one_request(&endpoint).await;
        let mut inbound = stream.datagrams().expect("the first claim");
        stream
            .respond_within(Status::OK, Fields::default())
            .await
            .expect("the 200");
        let quarter_stream_id = datagram::quarter_stream_id(stream.id());
        let (writer, mut reader) = stream.split();
        let mut decoder = volto::capsule::CapsuleDecoder::new();
        for round in 0..2 {
            let payload = tokio::time::timeout(TIMEOUT, async {
                loop {
                    if let Some(payload) = common::next_udp_payload(&mut decoder) {
                        break payload;
                    }
                    tokio::select! {
                        payload = inbound.recv() => break payload.expect("the claim is held"),
                        data = reader.recv_data() => match data {
                            Ok(Some(data)) => decoder.push(data),
                            ended => panic!("the client ended the stream: {ended:?}"),
                        },
                    }
                }
            })
            .await
            .expect("a payload must arrive");
            if round == 0 {
                connection.shutdown().await.expect("the GOAWAY");
            }
            quic.send_datagram(datagram::encode_udp_payload(quarter_stream_id, &payload))
                .expect("echo the datagram");
        }
        // The endpoint and the connection stay alive until the client closes.
        let (code, _reason) = application_close(&quic, TIMEOUT).await;
        drop((writer, reader, connection, endpoint));
        code
    });

    let bauta = start_bauta_at(addr, &ca, "unused").await;
    let (control, relay) = associate(&bauta).await;
    let socket = client_socket().await;
    // The server half connects to no target, so any address will do.
    let target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53));

    send(&socket, relay, target, b"before").await;
    assert_eq!(receive(&socket, relay).await, (target, b"before".to_vec()));
    send(&socket, relay, target, b"after").await;
    assert_eq!(receive(&socket, relay).await, (target, b"after".to_vec()));

    drop(control);
    assert_eq!(server.await.expect("the server task"), H3_NO_ERROR);
}

/// A DATAGRAM capsule with Context ID 0 whose payload is longer than 65527 bytes aborts the stream
/// with H3_DATAGRAM_ERROR (RFC 9298 §5), in both directions: the client resets its sending half and
/// stops the server's.
///
/// The server is the crate's HTTP/3 server half on a bare QUIC endpoint, as in the test above,
/// because volto never sends such a capsule. It answers the one request 200 and writes one capsule
/// of 65528 bytes of payload on the request stream, then reads the stream until the client ends it,
/// and waits for the client's STOP_SENDING on its own half.
#[tokio::test]
async fn an_oversized_capsule_payload_aborts_the_flow_with_h3_datagram_error() {
    let (endpoint, ca) = common::h3_server_endpoint();
    let addr = endpoint.local_addr().expect("the server's address");
    let server = tokio::spawn(async move {
        let (quic, connection, mut stream) = common::one_request(&endpoint).await;
        let _inbound = stream.datagrams().expect("the first claim");
        stream
            .respond_within(Status::OK, Fields::default())
            .await
            .expect("the 200");
        let (mut writer, mut reader) = stream.split();
        let mut block = BytesMut::zeroed(DATA_HEADER_ROOM);
        block.extend_from_slice(&capsule::encode_datagram(0, &[0; 65528]));
        writer
            .send_data_in_place(block)
            .await
            .expect("write the capsule");
        let ended = loop {
            match tokio::time::timeout(TIMEOUT, reader.recv_data())
                .await
                .expect("the client must end the stream")
            {
                Ok(Some(_)) => {}
                Ok(None) => panic!("the stream was finished, not reset"),
                Err(error) => break error,
            }
        };
        let stopped = tokio::time::timeout(TIMEOUT, writer.stopped())
            .await
            .expect("the client must stop the stream");
        drop((writer, connection, quic, endpoint));
        (peer_reset_code(&ended), peer_reset_code(&stopped))
    });

    let bauta = start_bauta_at(addr, &ca, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;
    // The server half connects to no target, so any address will do.
    let target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53));
    send(&socket, relay, target, b"open").await;

    let (reset, stopped) = server.await.expect("the server task");
    assert_eq!(
        reset,
        Some(Code::H3_DATAGRAM_ERROR.value()),
        "the client's reset"
    );
    assert_eq!(
        stopped,
        Some(Code::H3_DATAGRAM_ERROR.value()),
        "the client's STOP_SENDING"
    );
}

/// A reply larger than a UDP socket's default send buffer on macOS, 9216 bytes, reaches the SOCKS5
/// client: the association's socket is given a send buffer that holds the largest reply.
///
/// The server is the crate's HTTP/3 server half on a bare QUIC endpoint, as in the test above,
/// because volto drops a target's packet too large for a QUIC datagram rather than send it as a
/// capsule (RFC 9298 §6.1). It answers the one request 200 and writes two DATAGRAM capsules on the
/// request stream, of 10000 and 60000 bytes of payload, then holds the stream until the client
/// closes.
#[tokio::test]
async fn a_reply_larger_than_the_default_send_buffer_reaches_the_client() {
    const SIZES: [usize; 2] = [10_000, 60_000];

    let (endpoint, ca) = common::h3_server_endpoint();
    let addr = endpoint.local_addr().expect("the server's address");
    let server = tokio::spawn(async move {
        let (quic, connection, mut stream) = common::one_request(&endpoint).await;
        let _inbound = stream.datagrams().expect("the first claim");
        stream
            .respond_within(Status::OK, Fields::default())
            .await
            .expect("the 200");
        let (mut writer, reader) = stream.split();
        for size in SIZES {
            let mut block = BytesMut::zeroed(DATA_HEADER_ROOM);
            block.extend_from_slice(&capsule::encode_datagram(0, &vec![0x5a; size]));
            writer
                .send_data_in_place(block)
                .await
                .expect("write a capsule");
        }
        let _closed = quic.closed().await;
        drop((writer, reader, connection, endpoint));
    });

    let bauta = start_bauta_at(addr, &ca, "unused").await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;
    // The server half connects to no target, so any address will do.
    let target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53));
    send(&socket, relay, target, b"open").await;

    for size in SIZES {
        let (from, payload) = receive(&socket, relay).await;
        assert_eq!(from, target);
        assert!(
            payload.len() == size && payload.iter().all(|&byte| byte == 0x5a),
            "the reply of {size} bytes arrived as {} bytes",
            payload.len()
        );
    }
    server.abort();
}

/// Many flows opened at once, each with one payload sent before the server can answer: every first
/// payload reaches its target, and the server's close line counts no drop of the two kinds a flow's
/// start can lose a payload to.
///
/// Before the fix (a26), `bauta` sent a flow's first payload as a QUIC datagram beside its request.
/// The server holds such a datagram only until its request claims the stream, at most
/// `EARLY_DATAGRAMS` of them per connection, and only while no later request has claimed first. With
/// flows opening together, some first payloads arrived when the hold was full or below a later
/// claim, and were dropped. Measured on loopback: 5 to 8 percent of first payloads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_first_payload_of_flows_opened_together_reaches_its_target() {
    const FLOWS: usize = 30;
    const ROUNDS: usize = 3;
    let log = SharedBuffer::shared("volto=debug");
    let server = TestServer::start().await;
    // The server sees `bauta` at the relay's address, which names its close line.
    let relay = common::udp_relay(server.addr, |_, _| common::Relayed::Forward).await;
    let mark = log.mark();
    let mut bauta = start_bauta_at(relay.addr, &server.ca, "unused").await;
    let (control, association) = associate(&bauta).await;
    let socket = client_socket().await;

    // One exchange first, so the flows below open on a connection that is up.
    let warm = spawn_udp_echo_target().await;
    send(&socket, association, warm, b"warm").await;
    assert_eq!(receive(&socket, association).await.0, warm);

    let mut arrivals = Vec::new();
    for _ in 0..ROUNDS {
        let mut targets = Vec::new();
        for _ in 0..FLOWS {
            let arrived = Arc::new(AtomicU64::new(0));
            let counter = arrived.clone();
            targets.push(
                spawn_udp_target(move |_| {
                    counter.fetch_add(1, Ordering::Relaxed);
                    None
                })
                .await,
            );
            arrivals.push(arrived);
        }
        for target in targets {
            send(&socket, association, target, b"first").await;
        }
    }

    // A payload that was dropped never arrives, so the wait is bounded and then judged.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let arrived = || {
        arrivals
            .iter()
            .filter(|count| count.load(Ordering::Relaxed) == 1)
            .count()
    };
    while arrived() < arrivals.len() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        arrived(),
        FLOWS * ROUNDS,
        "every first payload reaches its target, once"
    );

    drop(control);
    bauta.stop();
    bauta.ends().await;
    let line = log
        .wait_for_own_line(mark, relay.addr, &["connection closed"])
        .await;
    assert_eq!(numeric_field(&line, "dropped_early"), 0, "{line}");
    assert_eq!(numeric_field(&line, "dropped_unclaimed"), 0, "{line}");
}

/// A refusal, or a reset, that comes while a flow's first payload waits for the stream's credit is
/// recorded as it was when that payload went as a QUIC datagram: the refused target is not asked
/// again within the flow timeout, and the reset one is asked again after `RETRY_AFTER`, 5 s.
///
/// The server is the crate's HTTP/3 server half on a bare QUIC endpoint whose stream receive window
/// is 400 bytes, so the capsule of a 1200-byte payload cannot be written whole after the request.
/// The server reads the request, waits, and then answers the first target 403 and stops reading,
/// so the waiting write fails, and resets the second's stream without an answer, so only the
/// response tells the flow. A flow that only waited on its write fails this test at the reset.
#[tokio::test]
async fn an_answer_while_a_first_payload_waits_for_credit_is_recorded_as_before() {
    let refused = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53));
    let reset = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 53));
    let mut transport = volto::quicapi::TransportConfig::default();
    transport.stream_receive_window(volto::quicapi::VarInt::from_u32(400));
    let (endpoint, ca) = common::server_endpoint(&["h3"], transport);
    let addr = endpoint.local_addr().expect("the server's address");
    let asked: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let server = tokio::spawn({
        let asked = asked.clone();
        async move {
            let quic = endpoint
                .accept()
                .await
                .expect("a connection")
                .await
                .expect("the QUIC handshake");
            let mut connection = volto::h3api::Connection::handshake(
                quic.clone(),
                TIMEOUT,
                volto::quic::SEND_WINDOW,
                Arc::default(),
                false,
            )
            .await
            .expect("the HTTP/3 handshake");
            let mut requests = tokio::task::JoinSet::new();
            while let Ok(resolver) = connection.accept().await {
                let asked = asked.clone();
                requests.spawn(async move {
                    let (request, mut stream) = resolver.resolve().await.expect("a request");
                    let path = request.path.as_deref().unwrap_or_default().to_owned();
                    asked.lock().expect("the record").push(path.clone());
                    // The capsule behind the request waits for credit meanwhile.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    if path.contains("192.0.2.1") {
                        let _ = stream
                            .respond_within(Status::FORBIDDEN, Fields::default())
                            .await;
                        let (mut writer, reader) = stream.split();
                        let _ = writer.finish();
                        // quinn stops a receiving half that is dropped unfinished, so the write
                        // waiting for credit fails, and the flow must still record the 403.
                        drop(reader);
                        tokio::time::sleep(TIMEOUT).await;
                    } else {
                        let (mut writer, _reader) = stream.split();
                        writer.reset(Code::H3_REQUEST_REJECTED);
                        tokio::time::sleep(TIMEOUT).await;
                    }
                });
            }
            drop((connection, quic, endpoint));
        }
    });

    let mut bauta = start_bauta_at(addr, &ca, "unused").await;
    let (control, relay) = associate(&bauta).await;
    let socket = client_socket().await;
    let count = |target: &str| {
        asked
            .lock()
            .expect("the record")
            .iter()
            .filter(|path| path.contains(target))
            .count()
    };

    send(&socket, relay, refused, &[1; 1200]).await;
    send(&socket, relay, reset, &[2; 1200]).await;
    until("both requests arrive", || {
        count("192.0.2.1") == 1 && count("192.0.2.2") == 1
    })
    .await;
    // Both targets are sent to every 250 ms. The reset one is asked again once `RETRY_AFTER`, 5 s,
    // has passed from its reset, which came 300 ms after its request; the bound leaves 5 s more for
    // a loaded machine.
    let asked = tokio::time::Instant::now();
    let within = Duration::from_secs(10);
    while count("192.0.2.2") < 2 {
        assert!(
            asked.elapsed() < within,
            "the reset target is asked again within {within:?} of its first request"
        );
        send(&socket, relay, refused, &[3; 1200]).await;
        send(&socket, relay, reset, &[4; 1200]).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        asked.elapsed() >= Duration::from_secs(4),
        "the reset target must not be retried before RETRY_AFTER (5 s); retried after {:?}",
        asked.elapsed()
    );
    send(&socket, relay, refused, &[3; 1200]).await;
    tokio::time::sleep(SILENCE).await;
    assert_eq!(count("192.0.2.1"), 1, "a refused target is not asked again");

    drop(control);
    bauta.stop();
    bauta.ends().await;
    server.abort();
}

/// A 2xx that comes while a flow's first payload waits for the stream's credit opens the tunnel,
/// and the write goes on: that payload reaches the server once, as a DATAGRAM capsule, and the
/// payloads queued behind it go as QUIC datagrams, each once.
///
/// The server is the crate's HTTP/3 server half on a bare QUIC endpoint whose stream receive window
/// is 400 bytes, so the capsule of the 1200-byte first payload cannot be written whole after the
/// request. The server answers 200 at once and reads the stream only 300 ms later, so the 200
/// reaches the client while that write waits. It records each payload with the path it came by.
#[tokio::test]
async fn a_2xx_while_a_first_payload_waits_for_credit_opens_the_tunnel_and_the_write_goes_on() {
    let target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 3), 53));
    let mut transport = volto::quicapi::TransportConfig::default();
    transport.stream_receive_window(volto::quicapi::VarInt::from_u32(400));
    let (endpoint, ca) = common::server_endpoint(&["h3"], transport);
    let addr = endpoint.local_addr().expect("the server's address");
    let (arrived, mut arrivals) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        let quic = endpoint
            .accept()
            .await
            .expect("a connection")
            .await
            .expect("the QUIC handshake");
        let mut connection = volto::h3api::Connection::handshake(
            quic.clone(),
            TIMEOUT,
            volto::quic::SEND_WINDOW,
            Arc::default(),
            false,
        )
        .await
        .expect("the HTTP/3 handshake");
        let resolver = connection.accept().await.expect("a request stream");
        let (_request, mut stream) = resolver.resolve().await.expect("a request");
        let mut inbound = stream.datagrams().expect("the first claim");
        stream
            .respond_within(Status::OK, Fields::default())
            .await
            .expect("the 200");
        let (writer, mut reader) = stream.split();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut decoder = volto::capsule::CapsuleDecoder::new();
        loop {
            while let Some(payload) = common::next_udp_payload(&mut decoder) {
                let _ = arrived.send(("capsule", payload.to_vec()));
            }
            tokio::select! {
                payload = inbound.recv() => match payload {
                    Some(payload) => {
                        let _ = arrived.send(("datagram", payload.to_vec()));
                    }
                    None => break,
                },
                data = reader.recv_data() => match data {
                    Ok(Some(data)) => decoder.push(data),
                    _ => break,
                },
            }
        }
        drop((writer, reader, connection, quic, endpoint));
    });

    let mut bauta = start_bauta_at(addr, &ca, "unused").await;
    let (control, relay) = associate(&bauta).await;
    let socket = client_socket().await;
    let first = vec![1; 1200];
    send(&socket, relay, target, &first).await;
    send(&socket, relay, target, b"second").await;
    send(&socket, relay, target, b"third").await;

    let mut got = Vec::new();
    while got.len() < 3 {
        let arrival = tokio::time::timeout(TIMEOUT, arrivals.recv())
            .await
            .expect("every payload reaches the server")
            .expect("the server is recording");
        got.push(arrival);
    }
    // A payload that came twice would come now.
    tokio::time::sleep(SILENCE).await;
    while let Ok(arrival) = arrivals.try_recv() {
        got.push(arrival);
    }
    got.sort();
    assert_eq!(
        got,
        vec![
            ("capsule", first),
            ("datagram", b"second".to_vec()),
            ("datagram", b"third".to_vec()),
        ],
        "the first payload once as a capsule, the two behind it once each as datagrams"
    );

    drop(control);
    bauta.stop();
    bauta.ends().await;
    server.abort();
}

/// CONNECT-UDP over `server.socks5_proxy` with a host-name `server.address`, `obfuscation_key` and
/// `fec = true` carries both small UDP payloads and 1200-byte inner-QUIC-sized UDP payloads at the
/// lowered proxy+FEC MTU ceiling.
#[tokio::test]
async fn udp_flows_work_over_an_upstream_socks5_proxy_with_fec_and_1200_byte_payloads() {
    use common::bauta::Socks5UdpRelay;

    let server = TestServer::start_with(&format!(
        "{}fec = true\n{ALLOW_PRIVATE}",
        obfuscation(OBFUSCATION_KEY),
    ))
    .await;
    let relay = Socks5UdpRelay::start(server.addr, false).await;
    let target = spawn_udp_echo_target().await;

    let base = config_text_on(server.addr, &server.ca, "unused", "127.0.0.1:0", None);
    let text = with_obfuscation(&base, OBFUSCATION_KEY).replacen(
        &format!("address = \"{}\"\n", server.addr),
        &format!(
            "address = \"volto.udp-proxy.invalid:{}\"\nsocks5_proxy = \"{}\"\nfec = true\n",
            server.addr.port(),
            relay.addr,
        ),
        1,
    );
    let mut bauta = start_bauta_with(TempDir::new("bauta-socks5-udp"), &text).await;
    let (control, assoc_relay) = associate(&bauta).await;
    let socket = client_socket().await;

    send(&socket, assoc_relay, target, b"small-udp").await;
    assert_eq!(
        receive(&socket, assoc_relay).await,
        (target, b"small-udp".to_vec())
    );

    let quic_sized = vec![0x5au8; 1200];
    send(&socket, assoc_relay, target, &quic_sized).await;
    assert_eq!(receive(&socket, assoc_relay).await, (target, quic_sized));

    drop(control);
    bauta.stop();
    bauta.ends().await;
}
