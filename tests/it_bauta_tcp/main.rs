//! `bauta`'s TCP path, against the real server.
//!
//! Each test starts a server, writes a `bauta` configuration file pinned to the server's
//! certificate, and runs the client's SOCKS5 listener in the test's runtime. A test speaks SOCKS5
//! to the listener, as Surge does. The server is volto's own, so these tests check that the two
//! ends agree; they do not check the client against an independent server.

#[path = "../common/mod.rs"]
mod common;

mod ops;
mod recover;
mod session_auth;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::bauta::{
    DATAPATHS, OBFUSCATION_KEY, OTHER_OBFUSCATION_KEY, config_text, config_text_on, greet,
    obfuscation, start_bauta, start_bauta_at, start_bauta_on, start_bauta_with, with_obfuscation,
    write_config,
};
use common::rawstream::{H3_NO_ERROR, application_close};
use common::{
    ALLOW_PRIVATE, H3Client, Leg, RFC_ORDER, Relayed, TIMEOUT, TempDir, TestServer, auth_section,
    closed_address, echoes, field_text, maybe_field, numeric_field, open_tcp_tunnel,
    spawn_echo_target, spawn_tcp_target, udp_relay, until,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use volto::client::VERSION;
use volto::h3api::{DATA_HEADER_ROOM, Fields, Status};

/// The SOCKS5 reply code for success.
const SUCCEEDED: u8 = 0;

/// Opens a SOCKS5 connection through `proxy` to `host`:`port`, a domain name, and returns the
/// socket and the reply code.
async fn socks5_connect(proxy: SocketAddr, host: &str, port: u16) -> (TcpStream, u8) {
    let mut socket = greet(proxy).await;
    let mut request = vec![5, 1, 0, 3, u8::try_from(host.len()).expect("a short name")];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&request).await.expect("send the request");
    // Without a connection the reply waits for a handshake, which may take all of bauta's ten
    // seconds when the server does not answer.
    let mut reply = [0; 10];
    tokio::time::timeout(TIMEOUT * 2, socket.read_exact(&mut reply))
        .await
        .expect("the reply must arrive")
        .expect("read the reply");
    assert_eq!(reply[0], 5, "a SOCKS5 reply");
    (socket, reply[1])
}

/// [`socks5_connect`] to a loopback `target` by the name `localhost`.
async fn connect_to(proxy: SocketAddr, target: SocketAddr) -> (TcpStream, u8) {
    socks5_connect(proxy, "localhost", target.port()).await
}

/// Writes `payload` and reads the same number of bytes back.
async fn echo(socket: &mut TcpStream, payload: &[u8]) -> Vec<u8> {
    socket.write_all(payload).await.expect("write");
    let mut back = vec![0; payload.len()];
    tokio::time::timeout(TIMEOUT, socket.read_exact(&mut back))
        .await
        .expect("the echo must arrive")
        .expect("read the echo");
    back
}

/// Asserts that `socket` is reset by `bauta`.
async fn assert_reset(socket: &mut TcpStream) {
    let mut buf = [0; 64];
    let read = tokio::time::timeout(TIMEOUT, socket.read(&mut buf))
        .await
        .expect("the socket must be closed");
    assert!(
        matches!(&read, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
        "expected a reset, got {read:?}"
    );
}

/// Closes the writing side of `socket` and waits for the far end to close.
async fn finish(socket: &mut TcpStream) {
    socket.shutdown().await.expect("shut down the write side");
    let mut rest = Vec::new();
    tokio::time::timeout(TIMEOUT, socket.read_to_end(&mut rest))
        .await
        .expect("the tunnel must end")
        .expect("a clean end");
    assert!(rest.is_empty(), "nothing after the echo: {rest:?}");
}

/// A tunnel carries bytes both ways, and the client's EOF ends it cleanly, on each datapath.
#[tokio::test]
async fn a_tunnel_carries_bytes_both_ways_and_ends_cleanly() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    for datapath in DATAPATHS {
        let bauta = start_bauta_on(&server, datapath).await;

        let (mut socket, reply) = connect_to(bauta.addr, target).await;
        assert_eq!(reply, SUCCEEDED, "{datapath}");
        assert_eq!(echo(&mut socket, b"hello").await, b"hello");
        assert_eq!(echo(&mut socket, b"again").await, b"again");
        finish(&mut socket).await;
    }
}

/// A server with an `obfuscation_key` and a `bauta` with the same key carry a tunnel on each
/// datapath, while a plain client on the same port carries one at the same time.
#[tokio::test]
async fn a_masked_bauta_and_a_plain_client_share_the_port() {
    let server =
        TestServer::start_with(&format!("{}{ALLOW_PRIVATE}", obfuscation(OBFUSCATION_KEY))).await;
    let target = spawn_echo_target().await;
    let mut plain = H3Client::connect(&server).await;
    let mut plain_tunnel = open_tcp_tunnel(&mut plain, &target.to_string()).await;
    for datapath in DATAPATHS {
        let text = config_text_on(
            server.addr,
            &server.ca,
            "unused",
            "127.0.0.1:0",
            Some(datapath),
        );
        let text = with_obfuscation(&text, OBFUSCATION_KEY);
        let bauta = start_bauta_with(TempDir::new("bauta-masked"), &text).await;
        let (mut socket, reply) = connect_to(bauta.addr, target).await;
        assert_eq!(reply, SUCCEEDED, "{datapath}");
        echoes(&mut plain_tunnel, b"plain, beside the masked").await;
        assert_eq!(echo(&mut socket, b"masked").await, b"masked", "{datapath}");
        echoes(&mut plain_tunnel, b"plain, after the masked").await;
        finish(&mut socket).await;
    }
}

/// A `bauta` whose key the server does not share gets no connection: one with another key, and one
/// with a key in front of a server without one. A `bauta` without a key is served by a server with
/// one.
#[tokio::test]
async fn only_matching_keys_connect_and_no_key_is_served_as_before() {
    let masked =
        TestServer::start_with(&format!("{}{ALLOW_PRIVATE}", obfuscation(OBFUSCATION_KEY))).await;
    let plain = TestServer::start().await;
    let target = spawn_echo_target().await;
    let start = async |server: &TestServer, key: Option<&str>| {
        let text = config_text(server.addr, &server.ca, "unused", "127.0.0.1:0");
        let text = key.map_or(text.clone(), |key| with_obfuscation(&text, key));
        start_bauta_with(TempDir::new("bauta-keys"), &text).await
    };

    let unkeyed = start(&masked, None).await;
    let (mut socket, reply) = connect_to(unkeyed.addr, target).await;
    assert_eq!(reply, SUCCEEDED, "no key in front of a server with one");
    assert_eq!(echo(&mut socket, b"plain").await, b"plain");

    let other = start(&masked, Some(OTHER_OBFUSCATION_KEY)).await;
    let keyed = start(&plain, Some(OBFUSCATION_KEY)).await;
    let ((_, other), (_, keyed)) = tokio::join!(
        connect_to(other.addr, target),
        connect_to(keyed.addr, target)
    );
    assert_ne!(other, SUCCEEDED, "another key");
    assert_ne!(keyed, SUCCEEDED, "a key in front of a server without one");
}

/// With a connection open, the SOCKS5 answer does not wait for the server.
///
/// The server answers in RFC 9114 order, after its connect to the target, and this target refuses,
/// so the server answers 502 and never 200. The SOCKS5 client still reads success first, and the
/// refusal reaches it as a reset.
#[tokio::test]
async fn the_answer_comes_before_the_servers_response() {
    let server = TestServer::start_with(&format!("[limits]\n{RFC_ORDER}{ALLOW_PRIVATE}")).await;
    let target = spawn_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;

    // The first tunnel opens the connection.
    let (mut first, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut first, b"open").await, b"open");

    let (mut refused, reply) = connect_to(bauta.addr, closed_address().await).await;
    assert_eq!(reply, SUCCEEDED, "the answer is sent before the 502");
    assert_reset(&mut refused).await;
}

/// A target that refuses after the server's 200 resets the local socket.
#[tokio::test]
async fn a_target_that_refuses_resets_the_socket() {
    let server = TestServer::start().await;
    let bauta = start_bauta(&server, "unused").await;

    let (mut socket, reply) = connect_to(bauta.addr, closed_address().await).await;
    assert_eq!(reply, SUCCEEDED);
    assert_reset(&mut socket).await;
}

/// A wrong password is answered 407 by the server, which resets the socket.
#[tokio::test]
async fn a_wrong_password_resets_the_socket() {
    let server = TestServer::start_with(&format!(
        "{ALLOW_PRIVATE}{}",
        auth_section(&[("user1", "s3cret")])
    ))
    .await;
    let target = spawn_echo_target().await;

    let wrong = start_bauta(&server, "wrong").await;
    let (mut socket, reply) = connect_to(wrong.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_reset(&mut socket).await;

    let right = start_bauta(&server, "s3cret").await;
    let (mut socket, reply) = connect_to(right.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut socket, b"in").await, b"in");
}

/// A server that cannot be reached is a SOCKS5 failure, not a silent close.
#[tokio::test]
async fn an_unreachable_server_is_a_socks5_failure() {
    let mut server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;
    server.shutdown();
    server.wait_until_stopped(common::STOP_TIMEOUT).await;

    let (_socket, reply) = connect_to(bauta.addr, target).await;
    assert_ne!(reply, SUCCEEDED);
}

/// A server given as an IPv4-mapped IPv6 address is reached on the plain socket, which the fallback
/// from Network.framework uses too.
#[tokio::test]
async fn a_mapped_server_address_is_reached_on_the_socket() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mapped = SocketAddr::new(
        Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
        server.addr.port(),
    );
    let text = config_text_on(mapped, &server.ca, "unused", "127.0.0.1:0", Some("socket"));
    let bauta = start_bauta_with(TempDir::new("bauta-mapped"), &text).await;

    let (mut socket, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut socket, b"mapped").await, b"mapped");
    finish(&mut socket).await;
}

/// A stand-in for `surge-cli` in `dir` that runs `body`, after it has written its arguments to the
/// file `asked` beside it. Returns its path.
#[cfg(target_os = "macos")]
fn surge_cli(dir: &TempDir, body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let path = dir.path().join("surge-cli");
    let script = format!("#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/asked\"\n{body}\n");
    std::fs::write(&path, script).expect("write the script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("make the script executable");
    path
}

/// The configuration of a `bauta` in front of `server` that names it `example.com` and asks the
/// program at `cli` about it, on `datapath`, or on the run's datapath for `None`.
#[cfg(target_os = "macos")]
fn named_config(server: &TestServer, cli: &Path, datapath: Option<&str>) -> String {
    let text = match datapath {
        Some(_) => common::bauta::config_text_on(
            server.addr,
            &server.ca,
            "unused",
            "127.0.0.1:0",
            datapath,
        ),
        None => config_text(server.addr, &server.ca, "unused", "127.0.0.1:0"),
    };
    let address = server.addr.to_string();
    let name = format!("example.com:{}", server.addr.port());
    format!(
        "{}[surge]\ncli = \"{}\"\n",
        text.replace(&address, &name),
        cli.display()
    )
}

/// With a host name as the server's address, the client asks Surge's program for the name's address
/// and for the primary interface, binds to that interface, and its line says what it used, on each
/// datapath.
///
/// The script answers `127.0.0.1` and `lo0`. The name is `example.com`, which is not where the test
/// server is, so a tunnel works only if the client used the answer.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_host_name_is_reached_at_the_address_surge_gives() {
    let log = common::SharedBuffer::shared("volto=debug");
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    for datapath in DATAPATHS {
        let dir = TempDir::new("bauta-name");
        let cli = surge_cli(
            &dir,
            r#"case "$*" in
  "dns lookup example.com") printf 'Domain: example.com\nA: 127.0.0.1\nAAAA: (none)\n' ;;
  "dump summary") printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n  Primary IPv6 interface: lo0\n' ;;
  *) echo "Error: not a question this script answers" >&2; exit 1 ;;
esac"#,
        );
        let text = named_config(&server, &cli, Some(datapath));
        let asked = dir.path().join("asked");
        let mark = log.mark();
        let bauta = common::bauta::start_bauta_with(dir, &text).await;

        let (mut socket, reply) = connect_to(bauta.addr, target).await;
        assert_eq!(reply, SUCCEEDED, "{datapath}");
        assert_eq!(echo(&mut socket, b"named").await, b"named");
        finish(&mut socket).await;

        let asked_text = std::fs::read_to_string(&asked).expect("the script was run");
        let mut asked_lines: Vec<&str> = asked_text.lines().collect();
        asked_lines.sort_unstable();
        assert_eq!(asked_lines, vec!["dns lookup example.com", "dump summary"]);
        log.wait_for_line(
            mark,
            &[
                "connected to the server",
                &format!("server=example.com:{}", server.addr.port()),
                "address=127.0.0.1 ",
                "interface=lo0 ",
                &format!("datapath={datapath} "),
            ],
        )
        .await;
    }
}

/// A program that fails, or that is not there, fails the attempt, and the client's line gives the
/// reason.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_failing_surge_is_the_reason_the_client_gives() {
    let log = common::SharedBuffer::shared("volto=debug");
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;

    let dir = TempDir::new("bauta-name-fails");
    let cli = surge_cli(&dir, "echo 'Error: Surge is not running here' >&2; exit 1");
    let text = named_config(&server, &cli, None);
    let mark = log.mark();
    let bauta = common::bauta::start_bauta_with(dir, &text).await;
    let (_socket, reply) = connect_to(bauta.addr, target).await;
    assert_ne!(reply, SUCCEEDED);
    log.wait_for_line(
        mark,
        &[
            "cannot connect to the server",
            &format!("{} dns lookup example.com` failed", cli.display()),
            "Error: Surge is not running here",
        ],
    )
    .await;

    let dir = TempDir::new("bauta-name-missing");
    let cli = dir.path().join("no-such-program");
    let text = named_config(&server, &cli, None);
    let mark = log.mark();
    let bauta = common::bauta::start_bauta_with(dir, &text).await;
    let (_socket, reply) = connect_to(bauta.addr, target).await;
    assert_ne!(reply, SUCCEEDED);
    log.wait_for_line(
        mark,
        &[
            "cannot connect to the server",
            &format!("cannot run surge.cli = {}", cli.display()),
        ],
    )
    .await;
}

/// The client connects to the server when it starts to serve: the server holds a connection from
/// it though no SOCKS5 client has connected.
#[tokio::test]
async fn the_client_connects_before_its_first_request() {
    let server = TestServer::start().await;
    let _bauta = start_bauta(&server, "unused").await;
    until("the server holds a connection from the client", || {
        server.open_connections() == 1
    })
    .await;
}

/// The first attempt, which the client makes as it starts to serve, fails as for a server that
/// cannot be reached yet. A request right after that failure, well inside the 500 ms wait that
/// follows any other failed attempt, makes an attempt of its own and is served, and the
/// connection's line counts the failed attempt and no refused request.
///
/// The stand-in for Surge fails its first lookup and answers every later one.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn the_first_request_after_a_failed_first_attempt_is_served() {
    let log = common::SharedBuffer::shared("volto=debug");
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let dir = TempDir::new("bauta-first-attempt-fails");
    let cli = surge_cli(
        &dir,
        r#"case "$*" in
  "dns lookup example.com")
    if [ "$(grep -c 'dns lookup' "$(dirname "$0")/asked")" -eq 1 ]; then
      echo 'Error: the first lookup fails' >&2; exit 1
    fi
    printf 'Domain: example.com\nA: 127.0.0.1\nAAAA: (none)\n' ;;
  "dump summary") printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n' ;;
  *) exit 1 ;;
esac"#,
    );
    let text = named_config(&server, &cli, Some("socket"));
    let mark = log.mark();
    let bauta = start_bauta_with(dir, &text).await;
    log.wait_for_line(
        mark,
        &[
            "cannot connect to the server",
            "Error: the first lookup fails",
            "step=lookup",
        ],
    )
    .await;

    let (mut socket, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut socket, b"served").await, b"served");
    finish(&mut socket).await;
    let line = log
        .wait_for_line(
            mark,
            &[
                "connected to the server",
                &format!("server=example.com:{} ", server.addr.port()),
            ],
        )
        .await;
    assert_eq!(numeric_field(&line, "failed_attempts"), 1, "{line}");
    assert_eq!(numeric_field(&line, "refused_requests"), 0, "{line}");
    assert!(numeric_field(&line, "failing_for_s") < 5, "{line}");
}

/// A server restarted between two requests is reached on a new connection.
#[tokio::test]
async fn a_restarted_server_is_reached_on_a_new_connection() {
    let mut server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;

    let (mut socket, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut socket, b"before").await, b"before");
    finish(&mut socket).await;

    server.restart().await;

    let (mut socket, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut socket, b"after").await, b"after");
}

/// After GOAWAY the open tunnel goes on, and a new request waits for a new connection.
///
/// The server stops taking connections once it has sent GOAWAY, so the new request's handshake is
/// answered only by the server started after the old one has drained. Its SOCKS5 answer arrives
/// then, and its tunnel works.
#[tokio::test]
async fn after_goaway_a_new_request_goes_to_a_new_connection() {
    let log = common::SharedBuffer::shared("volto=debug");
    let mut server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;

    let (mut old, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut old, b"one").await, b"one");

    let mark = log.mark();
    server.shutdown();
    assert_eq!(
        echo(&mut old, b"two").await,
        b"two",
        "the old tunnel goes on"
    );
    // The client's line says the connection takes no new request, so the request below cannot be
    // sent on it.
    log.wait_for_line(
        mark,
        &[
            "the server sent GOAWAY",
            &format!("server={} ", server.addr),
        ],
    )
    .await;

    let new = tokio::spawn(connect_to(bauta.addr, target));
    // A negative window: the request must still be waiting after it.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !new.is_finished(),
        "the new request waits for a new connection"
    );

    // Ending the old tunnel lets the server finish its drain.
    finish(&mut old).await;
    server.restart().await;

    let (mut socket, reply) = new.await.expect("the request task");
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut socket, b"three").await, b"three");
}

/// After a GOAWAY, the client closes the connection once no tunnel holds it, even when no request
/// follows.
///
/// The server is the crate's HTTP/3 server half on a bare QUIC endpoint, not [`TestServer`]. volto
/// closes a connection itself once its last tunnel has ended after GOAWAY, so only a server that
/// waits shows whether the client closes. This one answers the one request 502, sends GOAWAY and
/// waits.
#[tokio::test]
async fn after_goaway_the_client_closes_the_connection_no_tunnel_holds() {
    let (endpoint, ca) = common::h3_server_endpoint();
    let addr = endpoint.local_addr().expect("the server's address");
    let server = tokio::spawn(async move {
        let (quic, mut connection, mut stream) = common::one_request(&endpoint).await;
        stream
            .respond_within(Status::BAD_GATEWAY, Fields::default())
            .await
            .expect("the 502");
        connection.shutdown().await.expect("the GOAWAY");
        // The endpoint and the connection stay alive until the client closes.
        let (code, _reason) = application_close(&quic, TIMEOUT).await;
        drop((connection, endpoint));
        code
    });

    let bauta = start_bauta_at(addr, &ca, "unused").await;
    let (mut socket, reply) = connect_to(bauta.addr, spawn_echo_target().await).await;
    assert_eq!(reply, SUCCEEDED);
    assert_reset(&mut socket).await;
    assert_eq!(server.await.expect("the server task"), H3_NO_ERROR);
}

/// A CONNECT the server rejects with H3_REQUEST_REJECTED after its GOAWAY, which had not reached
/// the client, is sent once more on a new connection, with the bytes the SOCKS5 client sent behind
/// it, and the SOCKS5 client gets its tunnel and not a reset.
///
/// The bytes go into the socket after the request, and before the server rejects it, so the client
/// may send them on the first request or read them after the rejection; either way the second
/// request must carry them, once and in order. The server's second connection answers 200 and
/// echoes what it reads.
#[tokio::test]
async fn a_connect_rejected_after_goaway_is_sent_again_with_its_bytes() {
    let log = common::SharedBuffer::shared("volto=debug");
    let mut server = common::bauta::GoawayUnseen::start().await;
    let bauta = start_bauta_at(server.relay.addr, &server.ca, "unused").await;
    let mark = log.mark();
    server.send_goaway().await;

    let (mut socket, reply) = socks5_connect(bauta.addr, "example.test", 443).await;
    assert_eq!(reply, SUCCEEDED);
    socket.write_all(b"first").await.expect("write");
    server.release_after_rejection(&log, mark).await;

    let echo_server = tokio::spawn(async move {
        let (request, mut stream, halves) = server.second_request().await;
        assert_eq!(request.authority.as_deref(), Some("example.test:443"));
        stream
            .respond_within(Status::OK, Fields::new())
            .await
            .expect("the 200");
        let (mut writer, mut reader) = stream.split();
        while let Some(data) = reader.recv_data().await.expect("the tunnel's bytes") {
            if data.is_empty() {
                continue;
            }
            let mut block = bytes::BytesMut::zeroed(DATA_HEADER_ROOM);
            block.extend_from_slice(&data);
            writer.send_data_in_place(block).await.expect("the echo");
        }
        writer.finish().expect("the end of the echo");
        (writer, halves)
    });

    let mut back = [0; 5];
    tokio::time::timeout(TIMEOUT * 3, socket.read_exact(&mut back))
        .await
        .expect("the echo must arrive")
        .expect("the tunnel must not be reset");
    assert_eq!(&back, b"first");
    assert_eq!(echo(&mut socket, b"then").await, b"then");
    finish(&mut socket).await;
    let _halves = echo_server.await.expect("the server's task");
}

/// The client's line for a connection that ended, from `log` after `mark`, for the server at
/// `server`.
async fn connection_ended(log: &common::SharedBuffer, mark: usize, server: SocketAddr) -> String {
    log.wait_for_line(
        mark,
        &[
            "the connection to the server ended",
            &format!("server={server} "),
        ],
    )
    .await
}

/// A server that goes silent ends the connection at the idle timeout, and the client's line names
/// that reason with no close code. The server's own keep-alive holds the connection open, with an
/// idle timeout of 3 s, until a relay drops everything the server sends.
#[tokio::test]
async fn a_silent_server_ends_the_connection_at_the_idle_timeout() {
    let log = common::SharedBuffer::shared("volto=debug");
    let server = TestServer::start_with(&format!(
        "{ALLOW_PRIVATE}[limits]\nmax_idle_timeout = 3\nkeep_alive_interval = 1\n"
    ))
    .await;
    let silent = Arc::new(AtomicBool::new(false));
    let relay = udp_relay(server.addr, {
        let silent = silent.clone();
        move |leg, _| {
            if leg == Leg::FromServer && silent.load(Ordering::Relaxed) {
                Relayed::Drop
            } else {
                Relayed::Forward
            }
        }
    })
    .await;
    let bauta = start_bauta_at(relay.addr, &server.ca, "unused").await;
    let (mut socket, reply) = connect_to(bauta.addr, spawn_echo_target().await).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut socket, b"before").await, b"before");

    let mark = log.mark();
    silent.store(true, Ordering::Relaxed);
    let line = connection_ended(&log, mark, relay.addr).await;
    assert_eq!(field_text(&line, "reason"), "\"idle\"", "{line}");
    assert_eq!(maybe_field(&line, "code"), None, "{line}");
    assert_eq!(field_text(&line, "goaway"), "false", "{line}");
    numeric_field(&line, "age_s");
}

/// A close from the server ends the connection, and the client's line names it with the server's
/// code. The server is the crate's HTTP/3 server half on a bare QUIC endpoint, which answers the
/// one request 502 and then drops its half, which closes the connection with H3_NO_ERROR.
#[tokio::test]
async fn a_close_from_the_server_is_named_with_its_code() {
    let log = common::SharedBuffer::shared("volto=debug");
    let (endpoint, ca) = common::h3_server_endpoint();
    let addr = endpoint.local_addr().expect("the server's address");
    let mark = log.mark();
    let server = tokio::spawn(async move {
        let (_quic, connection, mut stream) = common::one_request(&endpoint).await;
        stream
            .respond_within(Status::BAD_GATEWAY, Fields::default())
            .await
            .expect("the 502");
        drop((stream, connection));
        endpoint.wait_idle().await;
    });

    let bauta = start_bauta_at(addr, &ca, "unused").await;
    let (_socket, reply) = connect_to(bauta.addr, spawn_echo_target().await).await;
    assert_eq!(reply, SUCCEEDED);
    let line = connection_ended(&log, mark, addr).await;
    assert_eq!(field_text(&line, "reason"), "\"peer_close\"", "{line}");
    assert_eq!(numeric_field(&line, "code"), H3_NO_ERROR, "{line}");
    assert_eq!(field_text(&line, "goaway"), "false", "{line}");
    server.await.expect("the server task");
}

/// Two tunnels at once each get their own bytes back.
#[tokio::test]
async fn two_tunnels_at_once_do_not_cross() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;

    let (mut a, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    let (mut b, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);

    tokio::join!(rounds("a", &mut a), rounds("b", &mut b));
    finish(&mut a).await;
    finish(&mut b).await;
}

/// Fifty echoes on `tunnel`, each payload marked with `tag`.
async fn rounds(tag: &str, tunnel: &mut TcpStream) {
    for round in 0..50 {
        let payload = format!("{tag}{round:03}");
        assert_eq!(echo(tunnel, payload.as_bytes()).await, payload.as_bytes());
    }
}

/// Stopping `bauta` ends its run.
#[tokio::test]
async fn a_stopped_client_ends_its_run() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut bauta = start_bauta(&server, "unused").await;
    let (mut socket, _) = connect_to(bauta.addr, target).await;
    assert_eq!(echo(&mut socket, b"x").await, b"x");

    bauta.stop();
    bauta.ends().await;
}

/// The silence a quiet stop waits for in these tests.
const QUIET: Duration = Duration::from_secs(1);

/// Waits until the client's stop cuts `socket` off with a reset, and returns when it did.
async fn cut(socket: &mut TcpStream) -> Instant {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(TIMEOUT, socket.read_to_end(&mut rest))
        .await
        .expect("the client's stop must cut the tunnel");
    assert!(read.is_err(), "a reset, not a clean end: {read:?}");
    Instant::now()
}

/// Asserts that a run asked for a quiet stop at `start` or later, whose tunnel relayed nothing
/// after it, was cut at `cut`, [`QUIET`] after `start` and not earlier. The bound above leaves the
/// client a whole second silence to close.
fn assert_cut_quiet_after(start: Instant, cut: Instant) {
    let waited = cut - start;
    assert!(waited >= QUIET, "cut {waited:?} after the last relay");
    assert!(waited < QUIET * 2, "cut {waited:?} after the last relay");
}

/// A quiet stop asked for while no SOCKS5 connection is open ends the run at once, though the
/// silence it waits for is an hour.
#[tokio::test]
async fn a_quiet_stop_with_no_connection_open_ends_the_run_at_once() {
    let server = TestServer::start().await;
    let mut bauta = start_bauta(&server, "unused").await;
    bauta.stop_when_quiet(Duration::from_secs(3600));
    bauta.ends().await;
}

/// While a tunnel keeps carrying bytes, a quiet stop waits past its silence, a new SOCKS5
/// connection is served, and every byte arrives. Once the bytes end, the run ends one silence
/// later, and not earlier.
#[tokio::test]
async fn a_quiet_stop_waits_until_the_tunnels_have_been_quiet() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut bauta = start_bauta(&server, "unused").await;
    let (mut busy, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut busy, b"open").await, b"open");

    bauta.stop_when_quiet(QUIET);
    // Three times the silence, with an echo every quarter of it.
    let mut last = Instant::now();
    for round in 0..12 {
        tokio::time::sleep(QUIET / 4).await;
        let payload = format!("round {round}");
        last = Instant::now();
        assert_eq!(
            echo(&mut busy, payload.as_bytes()).await,
            payload.as_bytes()
        );
        if round == 6 {
            let (mut new, reply) = connect_to(bauta.addr, target).await;
            assert_eq!(reply, SUCCEEDED, "a connection after the request is served");
            assert_eq!(echo(&mut new, b"new").await, b"new");
            finish(&mut new).await;
        }
    }
    assert!(
        !bauta.task.is_finished(),
        "the run goes on while bytes move"
    );

    // `last` is before the last echo was written, so before the client's last relay.
    assert_cut_quiet_after(last, cut(&mut busy).await);
    bauta.ends().await;
}

/// A tunnel that carries nothing after the request is cut [`QUIET`] after the request, though its
/// last byte was half a silence before it.
#[tokio::test]
async fn a_silent_tunnel_is_cut_quiet_after_the_request() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut bauta = start_bauta(&server, "unused").await;
    let (mut idle, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut idle, b"open").await, b"open");

    tokio::time::sleep(QUIET / 2).await;
    let asked = Instant::now();
    bauta.stop_when_quiet(QUIET);
    assert_cut_quiet_after(asked, cut(&mut idle).await);
    bauta.ends().await;
}

/// A stop after a quiet stop was asked for stops at once.
///
/// The stop is sent once the client has written its line for the quiet stop. That line's silence,
/// two hours, is this test's alone among the tests of this binary, which share one log.
#[tokio::test]
async fn a_stop_after_a_quiet_stop_stops_at_once() {
    let log = common::SharedBuffer::shared("volto=debug");
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut bauta = start_bauta(&server, "unused").await;
    let (mut idle, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut idle, b"open").await, b"open");

    let mark = log.mark();
    bauta.stop_when_quiet(Duration::from_secs(7200));
    log.wait_for_line(
        mark,
        &[
            "bauta stops when its tunnels have been quiet",
            "quiet_secs=7200",
        ],
    )
    .await;
    bauta.stop();
    cut(&mut idle).await;
    bauta.ends().await;
}

/// A SOCKS5 client that connects once a quiet stop has taken effect is refused at once, and not
/// accepted by the kernel and reset when the run ends.
///
/// The client closes its listener and then its connection to the server, so its line that the
/// connection ended with `reason="local_close"` comes after the listener has closed. The test
/// connects once it has read that line. The run then still waits while the connection drains, so a
/// listener kept open until the run ends would take the connect.
#[tokio::test]
async fn a_connect_during_the_stop_is_refused() {
    let log = common::SharedBuffer::shared("volto=debug");
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut bauta = start_bauta(&server, "unused").await;
    let mark = log.mark();
    let (mut socket, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut socket, b"open").await, b"open");
    finish(&mut socket).await;
    let authority = format!("localhost:{}", target.port());
    log.wait_for_line(mark, &["tunnel ended", &authority]).await;

    let mark = log.mark();
    bauta.stop_when_quiet(QUIET);
    log.wait_for_line(
        mark,
        &[
            "the connection to the server ended",
            &format!("server={} ", server.addr),
            "reason=\"local_close\"",
        ],
    )
    .await;
    let connected = TcpStream::connect(bauta.addr).await;
    assert!(
        matches!(&connected, Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused),
        "a refused connect: {connected:?}"
    );
    bauta.ends().await;
}

/// An accepted SOCKS5 connection counts as a relay: one that only greets, half a silence after the
/// request, moves the stop to a silence after its accept.
#[tokio::test]
async fn an_accepted_connection_keeps_a_quiet_stop_waiting() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut bauta = start_bauta(&server, "unused").await;
    let (mut idle, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut idle, b"open").await, b"open");

    bauta.stop_when_quiet(QUIET);
    tokio::time::sleep(QUIET / 2).await;
    let accepted = Instant::now();
    let _greeted = greet(bauta.addr).await;
    assert_cut_quiet_after(accepted, cut(&mut idle).await);
    bauta.ends().await;
}

/// Bytes in one direction alone keep a quiet stop waiting, and once they end the run ends.
///
/// The client first sends to a target that answers nothing, then a target pushes bytes to a client
/// that sends nothing after its first byte. Each lasts twice the silence.
#[tokio::test]
async fn bytes_in_either_direction_alone_keep_a_quiet_stop_waiting() {
    let server = TestServer::start().await;
    let received = Arc::new(AtomicUsize::new(0));
    let sink = spawn_tcp_target({
        let received = received.clone();
        move |mut socket| {
            let received = received.clone();
            async move {
                let mut buf = [0; 64];
                while let Ok(read @ 1..) = socket.read(&mut buf).await {
                    received.fetch_add(read, Ordering::Relaxed);
                }
            }
        }
    })
    .await;
    let pushing = spawn_tcp_target(|mut socket| async move {
        let mut asked = [0; 1];
        if socket.read_exact(&mut asked).await.is_err() {
            return;
        }
        for _ in 0..8 {
            tokio::time::sleep(QUIET / 4).await;
            if socket.write_all(b"push").await.is_err() {
                return;
            }
        }
        let _ = socket.read(&mut asked).await;
    })
    .await;
    let mut bauta = start_bauta(&server, "unused").await;
    let (mut up, reply) = connect_to(bauta.addr, sink).await;
    assert_eq!(reply, SUCCEEDED);
    let (mut down, reply) = connect_to(bauta.addr, pushing).await;
    assert_eq!(reply, SUCCEEDED);

    bauta.stop_when_quiet(QUIET);
    for _ in 0..8 {
        tokio::time::sleep(QUIET / 4).await;
        up.write_all(b"up").await.expect("send to the sink");
    }
    until("the sink receives every byte", || {
        received.load(Ordering::Relaxed) == 16
    })
    .await;
    assert!(!bauta.task.is_finished(), "the client's bytes keep it");

    down.write_all(b"s").await.expect("ask for the pushes");
    let mut push = [0; 4];
    for _ in 0..8 {
        tokio::time::timeout(TIMEOUT, down.read_exact(&mut push))
            .await
            .expect("a push must arrive")
            .expect("a push, not a cut");
    }
    bauta.ends().await;
}

/// Asks `bauta` for a quiet stop of `silence` while a greeted SOCKS5 connection holds the run with
/// no relay, and half a silence later opens a request to `target`, which must succeed. Returns the
/// greeted connection and the request's socket.
///
/// The silence counted from the stop's request ends half a silence after the request's accept, and
/// the silence counted from the accept a whole silence after it.
async fn a_request_half_a_silence_after_the_stop(
    bauta: &mut common::bauta::Bauta,
    silence: Duration,
    target: SocketAddr,
) -> (TcpStream, TcpStream) {
    let holding = greet(bauta.addr).await;
    bauta.stop_when_quiet(silence);
    tokio::time::sleep(silence / 2).await;
    let (late, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED, "the request waited for its connection");
    (holding, late)
}

/// A request accepted after the stop's request, whose target speaks first after most of a silence,
/// gets the target's first bytes and is not cut.
///
/// The silence is twice the other tests', so that the bytes come 0.8 s before the silence counted
/// from the accept ends. Both SOCKS5 connections then close, so the run ends at once, and not a
/// silence after the bytes.
#[tokio::test]
async fn a_request_waiting_for_its_first_byte_is_served_through_a_quiet_stop() {
    let silence = QUIET * 2;
    let server = TestServer::start().await;
    let speaking = spawn_tcp_target(move |mut socket| async move {
        tokio::time::sleep(silence * 6 / 10).await;
        let _ = socket.write_all(b"banner").await;
        let mut rest = Vec::new();
        let _ = socket.read_to_end(&mut rest).await;
    })
    .await;
    let mut bauta = start_bauta(&server, "unused").await;
    let (holding, mut late) =
        a_request_half_a_silence_after_the_stop(&mut bauta, silence, speaking).await;
    let mut banner = [0; 6];
    tokio::time::timeout(TIMEOUT, late.read_exact(&mut banner))
        .await
        .expect("the first bytes must arrive")
        .expect("the first bytes, not a cut");
    assert_eq!(&banner, b"banner");
    finish(&mut late).await;
    drop(holding);
    bauta.ends().await;
}

/// A request accepted after the stop's request, which waits for the link's connection until the
/// silence counted from the stop's request has passed, is answered and carries bytes.
///
/// The test decides when the client's lookup of the server's name returns. The stand-in for Surge
/// answers `dump summary`, the second of the lookup's two questions, only once the file `release`
/// exists beside it, and the test writes that file. So the order is fixed by the test: the stop is
/// asked for, the request is accepted half a silence later and waits on the link, the silence
/// counted from the stop's request passes, the test releases the lookup, and the request is
/// answered. The stand-in runs once before the client starts, so the system's check of a new
/// executable comes before every window the test measures.
///
/// What still depends on durations, each with a margin of about half the silence, 2 s:
/// - the request's accept must come before the silence counted from the stop's request ends, after
///   the test's sleep of half a silence;
/// - after the release, the stand-in's last poll (50 ms), the QUIC and HTTP/3 handshakes on
///   loopback and the SOCKS5 answer must come before the silence counted from the accept ends.
///
/// The attempt the request waits for must also end within the client's 10 s for an attempt. The
/// client starts that attempt when it starts to serve, and it is released about 4.2 s later.
///
/// The socket datapath keeps the path out of the wait: on Network.framework the first attempt to a
/// named server took more than a second.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_request_waiting_for_its_connection_is_served_through_a_quiet_stop() {
    let silence = QUIET * 4;
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let dir = TempDir::new("bauta-held-name");
    let release = dir.path().join("release");
    let cli = surge_cli(
        &dir,
        r#"case "$*" in
  "dns lookup example.com") printf 'Domain: example.com\nA: 127.0.0.1\nAAAA: (none)\n' ;;
  "dump summary")
    while [ ! -e "$(dirname "$0")/release" ]; do sleep 0.05; done
    printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n' ;;
  *) exit 1 ;;
esac"#,
    );
    let _ = tokio::process::Command::new(&cli)
        .arg("first run")
        .output()
        .await
        .expect("run the stand-in once");
    let text = named_config(&server, &cli, Some("socket"));
    let mut bauta = common::bauta::start_bauta_with(dir, &text).await;

    let holding = greet(bauta.addr).await;
    bauta.stop_when_quiet(silence);
    let stopped = Instant::now();
    tokio::time::sleep(silence / 2).await;
    let mut late = greet(bauta.addr).await;
    let mut request = vec![5, 1, 0, 3, 9];
    request.extend_from_slice(b"localhost");
    request.extend_from_slice(&target.port().to_be_bytes());
    late.write_all(&request).await.expect("send the request");
    let released = stopped + silence + Duration::from_millis(200);
    tokio::time::sleep(released.saturating_duration_since(Instant::now())).await;
    std::fs::write(&release, "").expect("release the lookup");

    let mut reply = [0; 10];
    tokio::time::timeout(TIMEOUT, late.read_exact(&mut reply))
        .await
        .expect("the reply must arrive")
        .expect("read the reply");
    assert_eq!(
        reply[..2],
        [5, SUCCEEDED],
        "the request waited for its connection"
    );
    assert_eq!(echo(&mut late, b"late").await, b"late");
    finish(&mut late).await;
    drop(holding);
    bauta.ends().await;
}

/// A tunnel cut off in the middle of a transfer by the client's stop ends as a reset at both ends,
/// never as a clean end.
///
/// The target sends the start of a response and then reads, and reports how its read ended. The
/// local socket has read that start when the client stops.
#[tokio::test]
async fn a_stop_in_the_middle_of_a_transfer_resets_both_ends() {
    let server = TestServer::start().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the target");
    let target = listener.local_addr().expect("the target's address");
    let ended = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("the tunnel's connection");
        socket.write_all(b"partial").await.expect("write");
        let mut rest = Vec::new();
        tokio::time::timeout(TIMEOUT, socket.read_to_end(&mut rest))
            .await
            .expect("the target's read must end")
    });
    let mut bauta = start_bauta(&server, "unused").await;
    let (mut socket, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    let mut start = [0; 7];
    tokio::time::timeout(TIMEOUT, socket.read_exact(&mut start))
        .await
        .expect("the start must arrive")
        .expect("read the start");

    bauta.stop();

    let mut rest = Vec::new();
    let local = tokio::time::timeout(TIMEOUT, socket.read_to_end(&mut rest))
        .await
        .expect("the local read must end");
    assert!(local.is_err(), "the local side read a clean end: {local:?}");
    let target = ended.await.expect("the target task");
    assert!(target.is_err(), "the target read a clean end: {target:?}");
}

/// Runs the `bauta` binary with `args`.
fn run_bauta(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bauta"))
        .args(args)
        .output()
        .expect("run bauta")
}

/// `--check-config` accepts a good file and refuses a bad one, and opens no socket either way.
#[tokio::test]
async fn check_config_accepts_a_good_file_and_refuses_a_bad_one() {
    let server = TestServer::start().await;
    let dir = TempDir::new("bauta-check");

    let good = write_config(
        &dir,
        &config_text(server.addr, &server.ca, "unused", "127.0.0.1:1"),
    );
    let output = run_bauta(&["--config", path(&good), "--check-config"]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains(&format!("loads and validates on bauta {VERSION}"))
    );

    let bad = write_config(
        &dir,
        &config_text(server.addr, &server.ca, "unused", "0.0.0.0:1080"),
    );
    let output = run_bauta(&["--config", path(&bad), "--check-config"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not a loopback address"));
}

/// Runs the `bauta` binary with `args`, with one of its output streams a pipe whose reading end is
/// already closed, so every write to it fails with a broken pipe, and the other stream captured.
fn run_bauta_with_a_closed(stream: &str, args: &[&str]) -> std::process::Output {
    use std::process::Stdio;

    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let mut command = Command::new(env!("CARGO_BIN_EXE_bauta"));
    command.args(args);
    match stream {
        "stdout" => command.stdout(writer).stderr(Stdio::piped()),
        "stderr" => command.stdout(Stdio::piped()).stderr(writer),
        _ => unreachable!("{stream}"),
    };
    command
        .spawn()
        .expect("start bauta")
        .wait_with_output()
        .expect("wait for bauta")
}

/// `--check-config` whose reader has gone stops with its normal status and without a panic, and a
/// refused file exits 1 whatever stderr is.
///
/// `println!` and `eprintln!` panic when the write fails, and a Rust binary ignores `SIGPIPE`, so a
/// closed pipe is a failed write and not a signal. The file is readable by others, so the check
/// writes a warning to stderr as well as its answer to stdout.
#[cfg(unix)]
#[test]
fn check_config_ends_without_a_panic_when_its_reader_has_gone() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::new("bauta-reader-gone");
    let good = write_config(&dir, &serverless_config_text());
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o644))
        .expect("open the file to others");
    let args = ["--config", path(&good), "--check-config"];

    let output = run_bauta(&args);
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("the [auth] password in clear text"),
        "the check must write a warning for the stderr case: {output:?}"
    );

    for stream in ["stdout", "stderr"] {
        let output = run_bauta_with_a_closed(stream, &args);
        assert_eq!(output.status.code(), Some(0), "{stream}: {output:?}");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("panicked"),
            "{stream}: {output:?}"
        );
    }

    let bad_dir = TempDir::new("bauta-reader-gone-bad");
    let bad = write_config(
        &bad_dir,
        &serverless_config_text().replace("127.0.0.1:0", "0.0.0.0:1080"),
    );
    let output = run_bauta_with_a_closed("stderr", &["--config", path(&bad), "--check-config"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

/// A configuration for a server at a loopback port nothing serves, with a fingerprint no
/// certificate has, for a test that never reaches the server.
fn serverless_config_text() -> String {
    format!(
        "[server]\n\
         address = \"127.0.0.1:9\"\n\
         sni = \"localhost\"\n\
         certificate_sha256 = \"{}\"\n\
         [auth]\n\
         username = \"user1\"\n\
         password = \"unused\"\n\
         [socks5]\n\
         listen = \"127.0.0.1:0\"\n\
         [log]\n\
         level = \"volto=debug\"\n",
        "00".repeat(32)
    )
}

/// The `bauta` binary, running, with what it has written to stdout and stderr so far.
#[cfg(unix)]
struct Process {
    child: common::bauta::KillOnDrop,
    /// Each line of stdout, from the thread that reads it, so that a missing line is a failure
    /// after [`TIMEOUT`] and not a wait for ever.
    lines: std::sync::mpsc::Receiver<String>,
    /// Each line of stderr, from a separate reader thread, for hidden-warning assertions.
    stderr_lines: std::sync::mpsc::Receiver<String>,
    log: String,
    stderr_log: String,
}

#[cfg(unix)]
impl Process {
    /// Starts the binary with `config`, and waits for its listening line.
    fn start(config: &Path) -> Self {
        use std::io::{BufRead as _, BufReader};
        use std::process::Stdio;

        let mut child = common::bauta::KillOnDrop(
            Command::new(env!("CARGO_BIN_EXE_bauta"))
                .args(["--config", path(config)])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("start bauta"),
        );
        let stdout = child.0.stdout.take().expect("stdout is piped");
        let stderr = child.0.stderr.take().expect("stderr is piped");
        let (send, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    return;
                }
            }
        });
        let (err_send, stderr_lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if err_send.send(line).is_err() {
                    return;
                }
            }
        });
        let mut process = Self {
            child,
            lines,
            stderr_lines,
            log: String::new(),
            stderr_log: String::new(),
        };
        process.wait_for("bauta is listening for SOCKS5 clients");
        process
    }

    /// Reads stdout until a line holds `text`, and returns that line.
    fn wait_for(&mut self, text: &str) -> String {
        loop {
            match self.lines.recv_timeout(TIMEOUT) {
                Ok(line) => {
                    self.log.push_str(&line);
                    self.log.push('\n');
                    if line.contains(text) {
                        return line;
                    }
                }
                Err(_) => panic!("no line with {text:?} within {TIMEOUT:?}:\n{}", self.log),
            }
        }
    }

    /// Reads stderr until a line holds `text`, and returns that line.
    fn wait_for_stderr(&mut self, text: &str) -> String {
        loop {
            match self.stderr_lines.recv_timeout(TIMEOUT) {
                Ok(line) => {
                    self.stderr_log.push_str(&line);
                    self.stderr_log.push('\n');
                    if line.contains(text) {
                        return line;
                    }
                }
                Err(_) => panic!(
                    "no stderr line with {text:?} within {TIMEOUT:?}:\n{}",
                    self.stderr_log
                ),
            }
        }
    }

    /// The SOCKS5 listener's address, from the listening line.
    fn listen(&self) -> SocketAddr {
        let line = self
            .log
            .lines()
            .find(|line| line.contains("bauta is listening for SOCKS5 clients"))
            .expect("the listening line");
        common::field_text(line, "listen")
            .parse()
            .expect("an address")
    }

    /// Sends `signal` to the process.
    fn signal(&self, signal: rustix::process::Signal) {
        use rustix::process::{Pid, kill_process};

        kill_process(Pid::from_child(&self.child.0), signal).expect("send the signal");
    }

    /// Whether the process is still running.
    fn running(&mut self) -> bool {
        self.child
            .0
            .try_wait()
            .expect("read bauta's state")
            .is_none()
    }

    /// Waits up to `within` for the process to exit with success, and returns all it wrote.
    fn exited(mut self, within: Duration) -> String {
        let ended = common::bauta::exit_within(&mut self.child.0, within)
            .unwrap_or_else(|| panic!("bauta did not end within {within:?}:\n{}", self.log));
        self.log.extend(self.lines.iter().map(|line| line + "\n"));
        assert!(ended.success(), "{}", self.log);
        self.log
    }
}

/// The client's own lines survive a filter that keeps only the `volto` target: a configuration
/// warning, the listening line and the stop line.
///
/// The filter rule refuses only filters that turn the `volto` target off, so these lines must be
/// under it. The interop judge finds the SOCKS5 port in the listening line.
#[cfg(unix)]
#[test]
fn the_clients_own_lines_survive_a_volto_only_filter() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::new("bauta-lines");
    let config = write_config(&dir, &serverless_config_text());
    // Readable by others, so that loading the file writes a warning.
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644))
        .expect("open the file to others");

    let bauta = Process::start(&config);
    bauta.signal(rustix::process::Signal::TERM);
    let log = bauta.exited(TIMEOUT);
    for line in [
        "the [auth] password in clear text",
        "bauta is listening for SOCKS5 clients",
        "bauta stopped",
    ] {
        assert!(log.contains(line), "{line:?} is missing:\n{log}");
    }
}

/// SIGUSR1 asks the binary for a quiet stop: it goes on while a SOCKS5 connection is open, a second
/// SIGUSR1 changes nothing, and it stops when the connection closes. After a SIGUSR1, SIGTERM still
/// stops it at once.
///
/// The connection sends its greeting and no request, so `bauta` would close it after its own 10 s.
/// Each stop is awaited for less than that, and far less than the binary's silence of 30 s.
#[cfg(unix)]
#[test]
fn sigusr1_stops_at_a_quiet_moment_and_sigterm_still_stops_at_once() {
    use std::io::{Read as _, Write as _};

    use rustix::process::Signal;

    const AT_ONCE: Duration = Duration::from_secs(5);
    const ASKED: &str = "bauta stops when its tunnels have been quiet";

    /// A SOCKS5 connection to `bauta` that has been greeted, so it is open on both ends.
    fn greeted(bauta: &Process) -> std::net::TcpStream {
        let mut socket = std::net::TcpStream::connect(bauta.listen()).expect("reach the listener");
        socket.set_read_timeout(Some(TIMEOUT)).expect("a timeout");
        socket.write_all(&[5, 1, 0]).expect("send the greeting");
        let mut method = [0; 2];
        socket.read_exact(&mut method).expect("read the method");
        socket
    }

    let dir = TempDir::new("bauta-quiet");
    let config = write_config(&dir, &serverless_config_text());

    let mut bauta = Process::start(&config);
    let socket = greeted(&bauta);
    bauta.signal(Signal::USR1);
    let line = bauta.wait_for(ASKED);
    assert!(line.contains("quiet_secs=30"), "{line}");
    assert!(line.contains("limit_secs=3600"), "{line}");
    bauta.signal(Signal::USR1);
    // A negative window: the second signal must not end the process.
    std::thread::sleep(Duration::from_millis(300));
    assert!(bauta.running(), "a connection is open:\n{}", bauta.log);
    drop(socket);
    let log = bauta.exited(AT_ONCE);
    assert_eq!(log.matches(ASKED).count(), 1, "{log}");
    assert!(log.contains("bauta stopped"), "{log}");

    let mut bauta = Process::start(&config);
    let _socket = greeted(&bauta);
    bauta.signal(Signal::USR1);
    bauta.wait_for(ASKED);
    bauta.signal(Signal::TERM);
    let log = bauta.exited(AT_ONCE);
    assert!(log.contains("bauta stopped"), "{log}");
}

/// `--version` names the binary and its own version, not the crate's.
#[test]
fn version_names_the_binary_and_its_version() {
    let output = run_bauta(&["--version"]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("bauta {VERSION}")
    );
}

/// `path` as a `&str`, for a command line.
fn path(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 path")
}

/// Through `server.socks5_proxy`, `bauta` sends a host-name `server.address` verbatim in the
/// SOCKS5 UDP header without local DNS or `surge-cli`, runs obfuscation, ECH and FEC end to end,
/// accepts an unspecified `0.0.0.0` `BND.ADDR` in the `UDP ASSOCIATE` reply, and migrates an open
/// tunnel across a proxy control-TCP drop without breaking the tunnel.
#[tokio::test]
async fn a_bauta_behind_a_socks5_proxy_carries_tunnels_with_a_name_mask_ech_and_fec_and_heals() {
    use common::bauta::Socks5UdpRelay;
    use volto::client::socks5::{Address, Host};

    let dir = TempDir::new("bauta-socks5-proxy");
    let ech_path = dir.path().join("ech.pem");
    let ech_key = volto::tls::EchKey::generate("public.example", 7, 0).expect("generate ECH key");
    volto::tls::write_new_key_file(&ech_path, &ech_key).expect("write ECH key");
    let ech_list = ech_key.config_list_base64();

    let server = TestServer::start_with(&format!(
        "{}fec = true\n\
         ech_key = {:?}\n\
         [security]\n\
         allow_private_networks = true\n\
         require_ech = true\n",
        obfuscation(OBFUSCATION_KEY),
        path(&ech_path),
    ))
    .await;
    let relay = Socks5UdpRelay::start(server.addr, true).await;
    let target = spawn_echo_target().await;

    // Leave `datapath` out on purpose so macOS exercises the automatic `"socket"` default under
    // `socks5_proxy`, and give an unresolvable `.invalid` host name for `server.address`.
    let base = config_text_on(server.addr, &server.ca, "unused", "127.0.0.1:0", None);
    let proxy_cfg = format!(
        "address = \"volto.proxy.invalid:{}\"\n\
         socks5_proxy = \"{}\"\n\
         ech_config = \"{ech_list}\"\n\
         fec = true\n",
        server.addr.port(),
        relay.addr,
    );
    let text = with_obfuscation(&base, OBFUSCATION_KEY).replacen(
        &format!("address = \"{}\"\n", server.addr),
        &proxy_cfg,
        1,
    );
    let mut bauta = start_bauta_with(dir, &text).await;

    let (mut first, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut first, b"before-reload").await, b"before-reload");

    let expected_target = Address {
        host: Host::Name("volto.proxy.invalid".into()),
        port: server.addr.port(),
    };
    let seen = relay.seen_targets();
    assert!(
        !seen.is_empty(),
        "the proxy must observe outgoing datagrams"
    );
    assert!(
        seen.iter().all(|addr| *addr == expected_target),
        "unexpected SOCKS5 UDP targets: {seen:?}"
    );
    assert_eq!(relay.associations_opened(), 1);

    // Simulate a Surge reload with an 80 ms reopen gap while a concurrent SOCKS5 `CONNECT`
    // arrives inside the gap: neither the concurrent request nor the watcher tears down the live
    // QUIC connection (`first` stays unbroken), and both tunnels succeed once the listener
    // reopens.
    relay.reload_with_gap(Duration::from_millis(80));
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (mut second, reply2) = connect_to(bauta.addr, target).await;
    assert_eq!(reply2, SUCCEEDED);
    assert_eq!(relay.associations_opened(), 2);

    assert_eq!(echo(&mut first, b"after-reload").await, b"after-reload");
    assert_eq!(echo(&mut second, b"second-tunnel").await, b"second-tunnel");

    finish(&mut first).await;
    finish(&mut second).await;
    bauta.stop();
    bauta.ends().await;
}

/// When the upstream SOCKS5 proxy shuts down after a connection has opened, the next request does
/// not hang on the stranded QUIC connection: `heal` fails at once, closes the old connection,
/// logs `step=retarget`, and refuses the SOCKS5 `CONNECT`.
#[tokio::test]
async fn a_stopped_socks5_proxy_refuses_new_tunnels_at_once_in_retarget() {
    use common::bauta::Socks5UdpRelay;

    let log = common::SharedBuffer::shared("volto=debug");
    let server = TestServer::start().await;
    let relay = Socks5UdpRelay::start(server.addr, false).await;
    let target = spawn_echo_target().await;

    let text = config_text_on(server.addr, &server.ca, "unused", "127.0.0.1:0", None).replacen(
        "[server]\n",
        &format!("[server]\nsocks5_proxy = \"{}\"\n", relay.addr),
        1,
    );
    let mut bauta = start_bauta_with(TempDir::new("bauta-socks5-down"), &text).await;

    let (mut first, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut first, b"ok").await, b"ok");
    finish(&mut first).await;

    let mark = log.mark();
    relay.shut_down();
    // Let the watcher notice the closed TCP control socket and exhaust its 200 ms quick retry.
    tokio::time::sleep(Duration::from_millis(350)).await;

    let started = Instant::now();
    let (_refused, code) = connect_to(bauta.addr, target).await;
    assert_ne!(
        code, SUCCEEDED,
        "a dead upstream SOCKS5 proxy must refuse CONNECT"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "refusal took {:?}, expected fast retarget failure",
        started.elapsed()
    );
    let own_server = format!("server={}", server.addr);
    let line = log
        .wait_for_line(mark, &["cannot connect to the server", &own_server])
        .await;
    assert!(line.contains("step=retarget"), "{line}");

    bauta.stop();
    bauta.ends().await;
}

/// While eight bulk uploads fill `bauta`'s 10 MB `send_window` over a shaped uplink (0.5 MB/s,
/// 10 ms one-way delay), new tunnels' first 2 KiB DATA frame (standing in for a TLS ClientHello)
/// is admitted immediately through `ANSWER_ROOM` instead of waiting behind queued bulk chunks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnels_first_small_upload_is_admitted_beside_bulk_uploads() {
    use std::sync::Mutex;
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::mpsc;

    const BULK: usize = 8;
    const PROBES: usize = 8;
    const HELLO_LEN: usize = 2 * 1024;
    const RATE: f64 = 0.5e6;
    const DELAY: Duration = Duration::from_millis(10);
    const QUEUE: usize = 1_000_000;
    const BOUND_MS: u128 = 1_000;
    const PATH_FLOOR: f64 = 250_000.0;

    fn paced_leg(
        out: Arc<UdpSocket>,
        to: impl Fn() -> Option<SocketAddr> + Send + 'static,
        carried: Arc<AtomicUsize>,
        tasks: &mut Vec<tokio::task::JoinHandle<()>>,
    ) -> mpsc::UnboundedSender<Vec<u8>> {
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (paced_tx, mut paced_rx) = mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
        let queued = Arc::new(AtomicUsize::new(0));
        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tasks.push(tokio::spawn({
            let queued = queued.clone();
            async move {
                while let Some(pkt) = rx.recv().await {
                    if queued.load(Ordering::Relaxed) + pkt.len() > QUEUE {
                        continue;
                    }
                    queued.fetch_add(pkt.len(), Ordering::Relaxed);
                    if in_tx.send(pkt).is_err() {
                        return;
                    }
                }
            }
        }));
        tasks.push(tokio::spawn(async move {
            let mut next = tokio::time::Instant::now();
            while let Some(pkt) = in_rx.recv().await {
                let now = tokio::time::Instant::now();
                let floor = now - Duration::from_millis(5);
                if next < floor {
                    next = floor;
                }
                if next > now {
                    tokio::time::sleep_until(next).await;
                }
                #[allow(clippy::as_conversions)]
                let len = pkt.len() as f64;
                next += Duration::from_secs_f64(len / RATE);
                queued.fetch_sub(pkt.len(), Ordering::Relaxed);
                let due = tokio::time::Instant::now() + DELAY;
                if paced_tx.send((due, pkt)).is_err() {
                    return;
                }
            }
        }));
        tasks.push(tokio::spawn(async move {
            while let Some((due, pkt)) = paced_rx.recv().await {
                tokio::time::sleep_until(due).await;
                if let Some(to) = to() {
                    let _ = out.send_to(&pkt, to).await;
                    carried.fetch_add(pkt.len(), Ordering::Relaxed);
                }
            }
        }));
        tx
    }

    let server = TestServer::start_with(&format!(
        "{}[limits]\nmax_targets_per_conn = 512\n{ALLOW_PRIVATE}",
        obfuscation(OBFUSCATION_KEY),
    ))
    .await;

    // Shaped UDP proxy between `bauta` and `server`.
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind front"));
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind back"));
    let shaped_addr = front.local_addr().expect("front addr");
    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let up_carried = Arc::new(AtomicUsize::new(0));
    let mut shaper_tasks = Vec::new();
    let server_addr = server.addr;
    let up = paced_leg(
        back.clone(),
        move || Some(server_addr),
        up_carried.clone(),
        &mut shaper_tasks,
    );
    let down = paced_leg(
        front.clone(),
        {
            let client_addr = client_addr.clone();
            move || *client_addr.lock().expect("client addr")
        },
        Arc::default(),
        &mut shaper_tasks,
    );
    shaper_tasks.push(tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = front.recv_from(&mut buf).await {
            *client_addr.lock().expect("client addr") = Some(from);
            if up.send(buf[..n].to_vec()).is_err() {
                return;
            }
        }
    }));
    shaper_tasks.push(tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, _)) = back.recv_from(&mut buf).await {
            if down.send(buf[..n].to_vec()).is_err() {
                return;
            }
        }
    }));

    // Local TCP sink for bulk uploads.
    let sink_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind sink");
    let sink_addr = sink_listener.local_addr().expect("sink addr");
    let sink_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = sink_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
            });
        }
    });

    // Local TCP target for probes: reads `HELLO_LEN` bytes and replies with 1 byte.
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind probe");
    let probe_addr = probe_listener.local_addr().expect("probe addr");
    let (arrived_tx, mut arrived_rx) = mpsc::unbounded_channel::<Instant>();
    let probe_target = tokio::spawn(async move {
        while let Ok((mut sock, _)) = probe_listener.accept().await {
            let arrived_tx = arrived_tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; HELLO_LEN];
                if sock.read_exact(&mut buf).await.is_ok() {
                    let _ = arrived_tx.send(Instant::now());
                    let _ = sock.write_all(&[0x01]).await;
                }
            });
        }
    });

    let text = with_obfuscation(
        &config_text_on(
            shaped_addr,
            &server.ca,
            "unused",
            "127.0.0.1:0",
            Some("socket"),
        ),
        OBFUSCATION_KEY,
    );
    let mut bauta = start_bauta_with(TempDir::new("bauta-first-data-up"), &text).await;

    let mut bulk_writers = Vec::with_capacity(BULK);
    for _ in 0..BULK {
        let (mut sock, reply) = connect_to(bauta.addr, sink_addr).await;
        assert_eq!(reply, SUCCEEDED);
        bulk_writers.push(tokio::spawn(async move {
            let chunk = vec![0x5au8; 64 * 1024];
            while sock.write_all(&chunk).await.is_ok() {}
        }));
    }

    tokio::time::sleep(Duration::from_millis(700)).await;
    let carried_before = up_carried.load(Ordering::Relaxed);
    let started = Instant::now();

    let mut probe_sockets = Vec::with_capacity(PROBES);
    for _ in 0..PROBES {
        let (sock, reply) = connect_to(bauta.addr, probe_addr).await;
        assert_eq!(reply, SUCCEEDED);
        probe_sockets.push(sock);
    }

    let sent = Instant::now();
    let hello = vec![0x16u8; HELLO_LEN];
    for sock in &mut probe_sockets {
        sock.write_all(&hello).await.expect("write ClientHello");
    }
    let mut lags = Vec::with_capacity(PROBES);
    for _ in 0..PROBES {
        let at = tokio::time::timeout(Duration::from_secs(15), arrived_rx.recv())
            .await
            .expect("probe ClientHello must arrive at target")
            .expect("channel open");
        lags.push(at.saturating_duration_since(sent).as_millis());
    }
    lags.sort_unstable();
    let seconds = started.elapsed().as_secs_f64();
    let up_bytes = up_carried.load(Ordering::Relaxed) - carried_before;

    for w in bulk_writers {
        w.abort();
    }
    for t in shaper_tasks {
        t.abort();
    }
    sink_task.abort();
    probe_target.abort();
    bauta.stop();
    bauta.ends().await;

    #[allow(clippy::as_conversions)]
    let rate = up_bytes as f64 / seconds;
    let median = lags[lags.len() / 2];
    println!(
        "first_data_uplink: n={} median {} max {} ms | up path {:.2} MB/s | all={lags:?}",
        lags.len(),
        median,
        lags.last().copied().unwrap_or(0),
        rate / 1e6,
    );

    assert!(
        rate >= PATH_FLOOR,
        "uplink path carried {rate:.0} B/s during probes, below {PATH_FLOOR}"
    );
    assert!(
        median <= BOUND_MS,
        "median uplink first-DATA lag was {median} ms, above {BOUND_MS} ms: {lags:?}"
    );
}
