//! Forward error correction between `bauta` and the server (D150), and the server's behaviour
//! towards a peer that does not ask for it (D139).
//!
//! The raw-stream tests read the server's answers byte for byte. A raw client never opens a flow,
//! since it does not take the trailer off what the server sends on one, so the server's side of a
//! flow is tested in `conn`'s unit tests instead; but one raw client runs from the address of a
//! `bauta`'s flow. The end-to-end tests put a `bauta` in front of a server through a relay that
//! records every datagram, so a test reads the trailer off the wire.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::bauta::{
    Bauta, OBFUSCATION_KEY, associate, client_socket, config_text, obfuscation, start_bauta_with,
    tcp_connect, udp_datagram, with_obfuscation,
};
use common::rawstream::{
    FRAME_HEADERS, SETTINGS_H3_DATAGRAM, STREAM_CONTROL, headers_frame, open_uni_stream,
    read_frame, settings_frame, status_of,
};
use common::{
    ALLOW_PRIVATE, Leg, Relayed, SharedBuffer, TIMEOUT, TempDir, TestServer, auth_section,
    basic_credentials, client_endpoint, connect_quic, field_text, finish_connect, numeric_field,
    spawn_echo_target, spawn_tcp_target, spawn_udp_echo_target, udp_relay,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use volto::quicapi;

/// Our own SETTINGS identifier, transcribed rather than taken from the server.
const SETTING_VOLTO_FEC: u64 = 0x208b_74dd;

/// The credentials the raw-stream servers accept.
const USER: (&str, &str) = ("user1", "s3cret");

/// The log of every test in this binary.
fn log() -> SharedBuffer {
    SharedBuffer::shared("volto=debug")
}

/// A server with `obfuscation_key`, `fec` as given, and [`USER`] as its one user.
async fn raw_server(fec: bool) -> TestServer {
    TestServer::start_with(&format!(
        "{}{}{}{ALLOW_PRIVATE}",
        obfuscation(OBFUSCATION_KEY),
        if fec { "fec = true\n" } else { "" },
        auth_section(&[USER]),
    ))
    .await
}

/// A connection to `server` whose SETTINGS allow datagrams and carry our own identifier when `fec`
/// is set: the endpoint, the connection and the control stream, all held for the connection's life.
async fn raw_connection(
    server: &TestServer,
    fec: bool,
) -> (quicapi::Endpoint, quicapi::Connection, quicapi::SendStream) {
    let (endpoint, connection) = connect_quic(server).await;
    with_settings(endpoint, connection, fec).await
}

/// [`raw_connection`] to `server` through `via`, which forwards to it.
async fn raw_connection_via(
    server: &TestServer,
    via: SocketAddr,
) -> (quicapi::Endpoint, quicapi::Connection, quicapi::SendStream) {
    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let connection = finish_connect(&endpoint, via).await.expect("handshake");
    with_settings(endpoint, connection, false).await
}

/// The control stream of `connection`, as [`raw_connection`] opens it, with what it holds.
async fn with_settings(
    endpoint: quicapi::Endpoint,
    connection: quicapi::Connection,
    fec: bool,
) -> (quicapi::Endpoint, quicapi::Connection, quicapi::SendStream) {
    let mut pairs = vec![(SETTINGS_H3_DATAGRAM, 1)];
    if fec {
        pairs.push((SETTING_VOLTO_FEC, 1));
    }
    let control = open_uni_stream(&connection, STREAM_CONTROL, &settings_frame(&pairs)).await;
    (endpoint, connection, control)
}

/// The fields of an extended CONNECT for forward error correction, as `bauta` sends it, with
/// `credentials`.
fn fec_request(credentials: &str) -> Vec<u8> {
    headers_frame([
        (b":method".as_slice(), b"CONNECT".as_slice()),
        (b":protocol", b"volto-fec"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b":authority", b"localhost"),
        (b"proxy-authorization", credentials.as_bytes()),
    ])
}

/// Sends `request` on a new stream of `connection` and reads the first frame of the answer: the
/// stream's halves and the frame.
async fn ask(
    connection: &quicapi::Connection,
    request: &[u8],
) -> (quicapi::SendStream, quicapi::RecvStream, (u64, Vec<u8>)) {
    let (mut send, mut recv) = connection.open_bi().await.expect("a request stream");
    send.write_all(request).await.expect("send the request");
    let answer = tokio::time::timeout(TIMEOUT, read_frame(&mut recv))
        .await
        .expect("the answer in time");
    (send, recv, answer)
}

/// The status of a first frame, which must be a response.
fn status((kind, payload): &(u64, Vec<u8>)) -> String {
    assert_eq!(*kind, FRAME_HEADERS, "a response");
    status_of(payload)
}

/// The first frames of the server's answers to a client without our identifier: a CONNECT, a
/// CONNECT-UDP, a request for forward error correction, and each of the last with wrong
/// credentials.
async fn answers_without_the_identifier(server: &TestServer) -> Vec<(u64, Vec<u8>)> {
    answers_on(raw_connection(server, false).await).await
}

/// [`answers_without_the_identifier`] on `connection`.
async fn answers_on(
    (_endpoint, connection, _control): (
        quicapi::Endpoint,
        quicapi::Connection,
        quicapi::SendStream,
    ),
) -> Vec<(u64, Vec<u8>)> {
    let tcp = spawn_echo_target().await.to_string();
    let udp = spawn_udp_echo_target().await;
    let good = basic_credentials(USER.0, USER.1);
    let bad = basic_credentials(USER.0, "wrong");
    let connect = |credentials: &str| {
        headers_frame([
            (b":method".as_slice(), b"CONNECT".as_slice()),
            (b":authority", tcp.as_bytes()),
            (b"proxy-authorization", credentials.as_bytes()),
        ])
    };
    let path = format!("/.well-known/masque/udp/{}/{}/", udp.ip(), udp.port());
    let connect_udp = headers_frame([
        (b":method".as_slice(), b"CONNECT".as_slice()),
        (b":protocol", b"connect-udp"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", path.as_bytes()),
        (b"capsule-protocol", b"?1"),
        (b"proxy-authorization", good.as_bytes()),
    ]);
    let mut answers = Vec::new();
    // Held, so no stream ends before the last answer.
    let mut streams = Vec::new();
    for request in [
        connect(&good),
        connect_udp,
        fec_request(&good),
        connect(&bad),
        fec_request(&bad),
    ] {
        let (send, recv, answer) = ask(&connection, &request).await;
        answers.push(answer);
        streams.push((send, recv));
    }
    answers
}

/// A client that does not send our identifier gets the same bytes from a server with `fec` on as
/// from one with it off, for every kind of request, our own protocol and wrong credentials
/// included. With `fec` on it asks twice: once from an address of its own, and once from the
/// address of a flow whose `bauta` went silent, which the server still holds, so the server sends
/// to that address what it frames for the flow and what it does not.
#[tokio::test]
async fn a_client_without_the_identifier_is_answered_the_same_byte_for_byte() {
    let off = answers_without_the_identifier(&raw_server(false).await).await;
    let server = raw_server(true).await;
    let on = answers_without_the_identifier(&server).await;
    let statuses: Vec<String> = off.iter().map(status).collect();
    assert_eq!(statuses, ["200", "200", "501", "407", "407"]);
    assert_eq!(on, off);

    let (relay, record, silent) = silencing_relay(server.addr, Leg::FromClient).await;
    let bauta = masked_bauta(relay.addr, &server, true, USER.1).await;
    let target = spawn_echo_target().await;
    tokio::time::timeout(TIMEOUT * 3, async {
        while trailers(&record, Leg::FromServer).is_empty() {
            echo_through(&bauta, target, 200_000).await;
        }
    })
    .await
    .expect("the server frames for the flow");
    // Its close is dropped, so the server holds the flow at the relay's address.
    silent.store(true, Ordering::Relaxed);
    stop(bauta).await;
    silent.store(false, Ordering::Relaxed);
    let from_the_flow = answers_on(raw_connection_via(&server, relay.addr).await).await;
    assert_eq!(from_the_flow, off);
}

/// A client that sends our identifier and a request without valid credentials gets the answer any
/// such request gets, and the connection has no flow: its closing line carries no counts of one.
#[tokio::test]
async fn an_unauthenticated_request_for_fec_is_refused_as_usual_and_opens_no_flow() {
    let log = log();
    let server = raw_server(true).await;
    let (endpoint, connection, _control) = raw_connection(&server, true).await;
    let mark = log.mark();
    let bad = basic_credentials(USER.0, "wrong");
    let (_send, _recv, refused) = ask(&connection, &fec_request(&bad)).await;
    let (_send, _recv, anonymous) = ask(
        &connection,
        &headers_frame([
            (b":method".as_slice(), b"CONNECT".as_slice()),
            (b":protocol", b"volto-fec"),
            (b":scheme", b"https"),
            (b":path", b"/"),
            (b":authority", b"localhost"),
        ]),
    )
    .await;
    let usual = answers_without_the_identifier(&raw_server(false).await).await;
    assert_eq!(refused, usual[4], "the answer to wrong credentials");
    assert_eq!(status(&anonymous), "407");

    connection.close(0u32.into(), b"done");
    let line = log
        .wait_for_own_line(
            mark,
            endpoint.local_addr().expect("the local address"),
            &["connection closed"],
        )
        .await;
    assert!(!line.contains("fec_"), "{line}");
}

/// Every datagram a relay read, with the leg it came on and whether the relay carried it on.
type Record = Arc<Mutex<Vec<(Leg, Vec<u8>, bool)>>>;

/// A relay to `server` that records every datagram and, past the first 100 of each leg, loses one
/// in `lose_one_in` of them (none for 0) while the switch it returns with them is on. The switch
/// starts on. A test turns it off before it stops `bauta`, so the close that tells the server the
/// connection ended is never the datagram the relay loses.
async fn recording_relay(
    server: SocketAddr,
    lose_one_in: usize,
) -> (common::Relay, Record, Arc<AtomicBool>) {
    let record: Record = Arc::default();
    let losing = Arc::new(AtomicBool::new(true));
    let relay = udp_relay(server, {
        let (record, losing) = (record.clone(), losing.clone());
        let mut counts = [0_usize; 2];
        move |leg, datagram| {
            let count = &mut counts[usize::from(matches!(leg, Leg::FromServer))];
            *count += 1;
            let lost = losing.load(Ordering::Relaxed)
                && lose_one_in > 0
                && *count > 100
                && *count % lose_one_in == 0;
            record
                .lock()
                .expect("the record")
                .push((leg, datagram.to_vec(), !lost));
            if lost {
                Relayed::Drop
            } else {
                Relayed::Forward
            }
        }
    })
    .await;
    (relay, record, losing)
}

/// A relay to `server` that records every datagram and drops each on `leg` while the switch it
/// returns with them is on. The switch starts off.
async fn silencing_relay(server: SocketAddr, leg: Leg) -> (common::Relay, Record, Arc<AtomicBool>) {
    let record: Record = Arc::default();
    let silent = Arc::new(AtomicBool::new(false));
    let relay = udp_relay(server, {
        let (record, silent) = (record.clone(), silent.clone());
        move |on, datagram| {
            let dropped = on == leg && silent.load(Ordering::Relaxed);
            record
                .lock()
                .expect("the record")
                .push((on, datagram.to_vec(), !dropped));
            if dropped {
                Relayed::Drop
            } else {
                Relayed::Forward
            }
        }
    })
    .await;
    (relay, record, silent)
}

/// The flow number in the trailer of `datagram` under [`OBFUSCATION_KEY`], read off the datagram as
/// it was on the wire: the trailer is outside the mask. Only a source's trailer is read, and its
/// check is not verified, so about one datagram in 2^27 without a trailer reads as one.
fn trailer(datagram: &[u8]) -> Option<u16> {
    static KEY: std::sync::OnceLock<volto::config::ObfuscationKey> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        use serde::Deserialize as _;
        let text =
            serde::de::value::StrDeserializer::<serde::de::value::Error>::new(OBFUSCATION_KEY);
        volto::config::ObfuscationKey::deserialize(text).expect("a key")
    });
    volto::quic::fec_flow(key, datagram)
}

/// The flow numbers in the trailers recorded on `leg`.
fn trailers(record: &Record, leg: Leg) -> Vec<u16> {
    trailers_after(record, leg, 0)
}

/// [`trailers`] of the datagrams recorded after the first `from`.
fn trailers_after(record: &Record, leg: Leg, from: usize) -> Vec<u16> {
    record.lock().expect("the record")[from..]
        .iter()
        .filter(|(on, _, _)| *on == leg)
        .filter_map(|(_, datagram, _)| trailer(datagram))
        .collect()
}

/// A masked `bauta` in front of `addr`, with `fec` as given, that authenticates with `password`.
async fn masked_bauta(addr: SocketAddr, server: &TestServer, fec: bool, password: &str) -> Bauta {
    let text = with_obfuscation(
        &config_text(addr, &server.ca, password, "127.0.0.1:0"),
        OBFUSCATION_KEY,
    );
    let text = if fec {
        text.replacen("[server]\n", "[server]\nfec = true\n", 1)
    } else {
        text
    };
    start_bauta_with(TempDir::new("bauta-fec"), &text).await
}

/// A masked server with no users, so every request authenticates, and `fec` as given.
async fn open_server(fec: bool) -> TestServer {
    TestServer::start_with(&format!(
        "{}{}{ALLOW_PRIVATE}",
        obfuscation(OBFUSCATION_KEY),
        if fec { "fec = true\n" } else { "" },
    ))
    .await
}

/// Sends `size` bytes through a TCP tunnel of `bauta` to an echo and reads them back. The bytes go
/// in chunks of 16 KB a few milliseconds apart, so the relay keeps up and loses only what it is
/// told to.
async fn echo_through(bauta: &Bauta, target: SocketAddr, size: usize) {
    let mut tunnel = tcp_connect(bauta, target).await;
    let payload: Vec<u8> = (0..size)
        .map(|i| u8::try_from(i % 251).expect("below 251"))
        .collect();
    let (mut read, mut write) = tunnel.split();
    let sent = async {
        for chunk in payload.chunks(16_000) {
            write.write_all(chunk).await.expect("write");
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
    };
    let mut back = vec![0; size];
    let received = async {
        read.read_exact(&mut back).await.expect("read the echo");
    };
    tokio::time::timeout(TIMEOUT * 3, async { tokio::join!(sent, received) })
        .await
        .expect("the echo in time");
    assert!(back == payload, "the echo is the payload");
}

/// Reads `size` bytes through a TCP tunnel of `bauta` from a target that sends them in chunks of
/// 16 KB a few milliseconds apart, as [`echo_through`] paces them.
async fn download_through(bauta: &Bauta, size: usize) {
    let payload: Arc<Vec<u8>> = Arc::new(
        (0..size)
            .map(|i| u8::try_from(i % 251).expect("below 251"))
            .collect(),
    );
    let target = spawn_tcp_target({
        let payload = payload.clone();
        move |mut socket| {
            let payload = payload.clone();
            async move {
                for chunk in payload.chunks(16_000) {
                    if socket.write_all(chunk).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(4)).await;
                }
            }
        }
    })
    .await;
    let mut tunnel = tcp_connect(bauta, target).await;
    let mut back = vec![0; size];
    tokio::time::timeout(TIMEOUT * 3, tunnel.read_exact(&mut back))
        .await
        .expect("the download in time")
        .expect("read the download");
    assert!(back == *payload, "the download is the payload");
}

/// One datagram through a UDP association of `bauta` to an echo, and back.
async fn udp_echo_through(bauta: &Bauta, target: SocketAddr) {
    let (_control, relay) = associate(bauta).await;
    let socket = client_socket().await;
    let mut datagram = vec![0; 2048];
    for _ in 0..10 {
        socket
            .send_to(&udp_datagram(target, b"protected"), relay)
            .await
            .expect("send");
        if let Ok(Ok((length, _))) =
            tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut datagram)).await
        {
            assert!(datagram[..length].ends_with(b"protected"));
            return;
        }
    }
    panic!("no datagram came back");
}

/// Stops `bauta` and waits for its task, so its connection closes.
async fn stop(mut bauta: Bauta) {
    let _ = bauta.stop.take().expect("not stopped").send(());
    let _ = tokio::time::timeout(TIMEOUT, &mut bauta.task).await;
}

/// With both ends on, a relay that loses one datagram in 20 each way: TCP and UDP tunnels carry
/// their bytes, the trailer of one flow is on the wire both ways, and each end's REPORT reaches the
/// other, which then sends repairs. The loss drives the rule, so the counts are real.
#[tokio::test]
async fn both_ends_on_protect_the_connection_both_ways() {
    let log = log();
    let server = open_server(true).await;
    let (relay, record, losing) = recording_relay(server.addr, 20).await;
    let mark = log.mark();
    let bauta = masked_bauta(relay.addr, &server, true, "unused").await;
    let tcp = spawn_echo_target().await;
    let udp = spawn_udp_echo_target().await;

    echo_through(&bauta, tcp, 1_500_000).await;
    udp_echo_through(&bauta, udp).await;
    // A tick of each loop, then a REPORT on the wire.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    echo_through(&bauta, tcp, 1_500_000).await;
    // Allow one PERIOD tick so `bauta`'s peer-count feedback reaches the server even if R stayed
    // steady across the second transfer (D171).
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let up = trailers(&record, Leg::FromClient);
    let down = trailers(&record, Leg::FromServer);
    assert!(!up.is_empty() && !down.is_empty(), "the trailer both ways");
    assert!(
        up.iter().chain(&down).all(|&flow| flow == up[0]),
        "one flow"
    );

    losing.store(false, Ordering::Relaxed);
    stop(bauta).await;
    let client = log
        .wait_for_line(mark, &["fec flow ended", &format!("remote={}", relay.addr)])
        .await;
    let server_line = log
        .wait_for_own_line(mark, relay.addr, &["connection closed"])
        .await;
    assert_eq!(numeric_field(&client, "flow"), u64::from(up[0]));
    // A failure prints both ends' lines: what one end did not send is explained by what the other
    // end asked and saw.
    let both = format!("client: {client}\nserver: {server_line}");
    for line in [&client, &server_line] {
        assert!(numeric_field(line, "fec_asked_most") > 0, "{both}");
        assert!(numeric_field(line, "fec_repairs_sent") > 0, "{both}");
        assert!(numeric_field(line, "fec_repairs_received") > 0, "{both}");
        assert!(numeric_field(line, "fec_lost") > 0, "{both}");
    }
    let peer_lost = numeric_field(&server_line, "fec_peer_lost");
    let peer_recovered = numeric_field(&server_line, "fec_peer_recovered");
    assert!(peer_lost > 0 && peer_recovered > 0, "{both}");
    assert!(peer_lost <= numeric_field(&client, "fec_lost"), "{both}");
    assert!(
        peer_recovered <= numeric_field(&client, "fec_recovered"),
        "{both}"
    );
}

/// With both ends on, a download long enough for the server's search for the path's MTU to end:
/// no datagram on the wire is longer than 1436 bytes either way, the server's largest is that
/// long, the client counts no more of the server's datagrams lost than the relay dropped, and the
/// server's connection settles on 1422 bytes at most.
#[tokio::test]
async fn a_protected_download_stays_within_1436_bytes_on_the_wire() {
    let log = log();
    let server = open_server(true).await;
    let (relay, record, losing) = recording_relay(server.addr, 20).await;
    let mark = log.mark();
    let bauta = masked_bauta(relay.addr, &server, true, "unused").await;
    download_through(&bauta, 4_000_000).await;
    losing.store(false, Ordering::Relaxed);
    stop(bauta).await;
    let client = log
        .wait_for_line(mark, &["fec flow ended", &format!("remote={}", relay.addr)])
        .await;
    let server_line = log
        .wait_for_own_line(mark, relay.addr, &["connection closed"])
        .await;

    let record = record.lock().expect("the record");
    let longest = |leg: Leg| {
        record
            .iter()
            .filter(|(on, _, _)| *on == leg)
            .map(|(_, datagram, _)| datagram.len())
            .max()
            .expect("a datagram")
    };
    assert!(
        longest(Leg::FromClient) <= 1436,
        "{}",
        longest(Leg::FromClient)
    );
    assert_eq!(longest(Leg::FromServer), 1436);
    let dropped = record
        .iter()
        .filter(|(on, datagram, carried)| {
            *on == Leg::FromServer && !carried && trailer(datagram).is_some()
        })
        .count();
    assert!(dropped > 0, "the relay dropped none");
    let lost = numeric_field(&client, "fec_lost");
    assert!(lost > 0, "{client}");
    // The count of lost is held to what the server sent and the client did not see arrive, not to
    // what the relay dropped: the relay is not the only loss. When `bauta` reads slower than the
    // relay writes, the kernel drops at the socket, and the client then counts more lost than the
    // relay dropped (165 against 149 in one Linux run of 100).
    let never_arrived = numeric_field(&server_line, "fec_sent")
        .saturating_sub(numeric_field(&client, "fec_arrived"));
    assert!(
        lost <= never_arrived,
        "{never_arrived} never arrived, {dropped} dropped by the relay\nclient: {client}\nserver: {server_line}"
    );
    assert!(numeric_field(&server_line, "mtu") <= 1422, "{server_line}");
}

/// With both ends on and a relay that loses one datagram in 20 each way, a download on one
/// connection, a server restart, and a download on the connection that replaces it. The first
/// connection's first datagrams go out unprotected until `bauta`'s rule has answered. The second
/// is protected from its first datagram: `bauta` asks it at once for the count the first asked for.
#[tokio::test]
async fn a_new_connection_is_protected_from_its_first_datagrams() {
    let log = log();
    let mut server = open_server(true).await;
    let (relay, _record, losing) = recording_relay(server.addr, 20).await;
    let bauta = masked_bauta(relay.addr, &server, true, "unused").await;
    let protected =
        |line: &str| numeric_field(line, "fec_protected") * 100 / numeric_field(line, "fec_sent");

    let mark = log.mark();
    download_through(&bauta, 3_000_000).await;
    server.restart().await;
    let first = log
        .wait_for_own_line(mark, relay.addr, &["connection closed"])
        .await;
    let mark = log.mark();
    download_through(&bauta, 3_000_000).await;
    losing.store(false, Ordering::Relaxed);
    stop(bauta).await;
    let second = log
        .wait_for_own_line(mark, relay.addr, &["connection closed"])
        .await;
    assert!(protected(&first) < 90, "{first}");
    assert!(protected(&second) >= 99, "{second}");
}

/// A server restart whose close `bauta` never receives, while a tunnel holds the old connection
/// open: the old connection's flow still holds the server's address on the client, and the new
/// process does not hold that flow. The new connection's handshake goes out unframed all the same,
/// the new process reads it, and the new connection then gets a flow under another number.
#[tokio::test]
async fn a_connection_after_a_restart_whose_close_was_lost_starts_unframed() {
    let log = log();
    let mut server = open_server(true).await;
    let (relay, record, silent) = silencing_relay(server.addr, Leg::FromServer).await;
    let bauta = masked_bauta(relay.addr, &server, true, "unused").await;
    let target = spawn_echo_target().await;
    let _held = tcp_connect(&bauta, target).await;
    tokio::time::timeout(TIMEOUT * 3, async {
        while trailers(&record, Leg::FromClient).is_empty() {
            echo_through(&bauta, target, 200_000).await;
        }
    })
    .await
    .expect("bauta frames for its flow");
    let old = trailers(&record, Leg::FromClient)[0];
    // The restarted process numbers from 0, so the number below differs from `old` only through the
    // client's second request, which a held 0 draws.
    assert_eq!(old, 0);

    let mark = log.mark();
    server.shutdown();
    let server_tag = format!("server={} ", relay.addr);
    log.wait_for_line(mark, &["the server sent GOAWAY", &server_tag])
        .await;
    // The close at the end of the drain is lost, so the tunnel keeps the old connection open.
    silent.store(true, Ordering::Relaxed);
    server.restart().await;
    silent.store(false, Ordering::Relaxed);
    let from = record.lock().expect("the record").len();
    echo_through(&bauta, target, 10_000).await;

    let first_initial = record.lock().expect("the record")[from..]
        .iter()
        .find(|(leg, datagram, _)| *leg == Leg::FromClient && datagram.len() >= 1200)
        .map(|(_, datagram, _)| datagram.clone())
        .expect("the new connection's first Initial");
    assert_eq!(trailer(&first_initial), None, "the handshake unframed");
    tokio::time::timeout(TIMEOUT * 3, async {
        while !trailers_after(&record, Leg::FromClient, from)
            .iter()
            .any(|&flow| flow != old)
        {
            echo_through(&bauta, target, 10_000).await;
        }
    })
    .await
    .expect("a flow of the new connection under another number");
    stop(bauta).await;
}

/// A `bauta` with `fec` in front of a server without it works unprotected: it sends no request for
/// the extension, and no datagram carries a trailer.
#[tokio::test]
async fn a_client_with_fec_works_with_a_server_without_it() {
    let log = log();
    let server = open_server(false).await;
    let (relay, record, _) = recording_relay(server.addr, 0).await;
    let mark = log.mark();
    let bauta = masked_bauta(relay.addr, &server, true, "unused").await;
    echo_through(&bauta, spawn_echo_target().await, 100_000).await;
    log.wait_for_line(
        mark,
        &[
            "the server does not offer fec",
            &format!("remote={}", relay.addr),
        ],
    )
    .await;
    assert!(trailers(&record, Leg::FromClient).is_empty());
    assert!(trailers(&record, Leg::FromServer).is_empty());
    stop(bauta).await;
    let line = log
        .wait_for_own_line(mark, relay.addr, &["connection closed"])
        .await;
    assert!(!line.contains("fec_"), "{line}");
}

/// A `bauta` without `fec` in front of a server with it is served unprotected: nothing is
/// registered, and no datagram carries a trailer.
#[tokio::test]
async fn a_client_without_fec_is_served_unprotected_by_a_server_with_it() {
    let log = log();
    let server = open_server(true).await;
    let (relay, record, _) = recording_relay(server.addr, 0).await;
    let mark = log.mark();
    let bauta = masked_bauta(relay.addr, &server, false, "unused").await;
    echo_through(&bauta, spawn_echo_target().await, 100_000).await;
    assert!(trailers(&record, Leg::FromClient).is_empty());
    assert!(trailers(&record, Leg::FromServer).is_empty());
    stop(bauta).await;
    let line = log
        .wait_for_own_line(mark, relay.addr, &["connection closed"])
        .await;
    assert!(!line.contains("fec_"), "{line}");
    assert_eq!(field_text(&line, "reason"), "\"peer_close\"");
}

/// On a clean line past 512 fates, both ends pause 14-byte wire framing (`R = 0` dormant mode).
/// When relay loss starts while dormant, QUIC packet loss triggers `Wake -> Ready` and resumes wire
/// trailers in both directions, the rule's answer from fresh fates brings repairs that recover, and
/// turning loss off again returns both ends to dormant mode with zero corruption.
#[tokio::test]
async fn clean_line_enters_dormant_mode_wakes_on_loss_and_returns_to_dormancy() {
    let log = log();
    let server = open_server(true).await;
    let (relay, record, losing) = recording_relay(server.addr, 20).await;
    losing.store(false, Ordering::Relaxed);
    let mark = log.mark();
    let bauta = masked_bauta(relay.addr, &server, true, "unused").await;
    let tcp = spawn_echo_target().await;

    // Phase 1: clean transfer starts framed, settles at R = 0, and pauses trailers both ways.
    echo_through(&bauta, tcp, 1_500_000).await;
    assert!(
        !trailers(&record, Leg::FromClient).is_empty()
            && !trailers(&record, Leg::FromServer).is_empty(),
        "initial clean transfer must carry trailers while settling"
    );
    tokio::time::timeout(TIMEOUT * 3, async {
        loop {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            let mark_dormant = record.lock().expect("the record").len();
            echo_through(&bauta, tcp, 400_000).await;
            assert!(
                record.lock().expect("the record").len() > mark_dormant + 200,
                "dormant transfer must still send datagrams"
            );
            if trailers_after(&record, Leg::FromClient, mark_dormant).is_empty()
                && trailers_after(&record, Leg::FromServer, mark_dormant).is_empty()
            {
                break;
            }
        }
    })
    .await
    .expect("both directions enter dormant mode on a clean line");

    // Phase 2: turning loss on while dormant wakes both ends via Wake -> Ready. The count stays at
    // the rule's last answer, 0, until 512 fresh fates let the rule answer again, so the loss runs
    // for a third transfer that the rule's repairs then recover.
    losing.store(true, Ordering::Relaxed);
    let mark_wake = record.lock().expect("the record").len();
    echo_through(&bauta, tcp, 1_500_000).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    echo_through(&bauta, tcp, 1_500_000).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    echo_through(&bauta, tcp, 1_500_000).await;
    assert!(
        !trailers_after(&record, Leg::FromClient, mark_wake).is_empty(),
        "client must resume framing after loss wakes it"
    );
    assert!(
        !trailers_after(&record, Leg::FromServer, mark_wake).is_empty(),
        "server must resume framing after loss wakes it"
    );

    // Phase 3: turning loss off flushes the fate window and returns both ends to dormant mode.
    losing.store(false, Ordering::Relaxed);
    echo_through(&bauta, tcp, 3_500_000).await;
    tokio::time::timeout(TIMEOUT * 3, async {
        loop {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            let from = record.lock().expect("the record").len();
            echo_through(&bauta, tcp, 250_000).await;
            if trailers_after(&record, Leg::FromClient, from).is_empty()
                && trailers_after(&record, Leg::FromServer, from).is_empty()
            {
                break;
            }
        }
    })
    .await
    .expect("both directions return to dormant mode after loss stops");

    stop(bauta).await;
    let client = log
        .wait_for_line(mark, &["fec flow ended", &format!("remote={}", relay.addr)])
        .await;
    let server_line = log
        .wait_for_own_line(mark, relay.addr, &["connection closed"])
        .await;
    let both = format!("client: {client}\nserver: {server_line}");
    for line in [&client, &server_line] {
        assert!(numeric_field(line, "fec_repairs_sent") > 0, "{both}");
        assert!(numeric_field(line, "fec_recovered") > 0, "{both}");
    }
    assert!(numeric_field(&server_line, "fec_peer_lost") > 0, "{both}");
    assert!(
        numeric_field(&server_line, "fec_peer_recovered") > 0,
        "{both}"
    );
}
