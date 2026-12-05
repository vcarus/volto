//! `bauta`'s TCP path, against the real server.
//!
//! Each test starts a server, writes a `bauta` configuration file pinned to
//! the server's certificate, and runs the client's SOCKS5 listener in the
//! test's runtime. A test speaks SOCKS5 to the listener, as Surge does. The
//! server is volto's own, so these tests check that the two ends agree; they
//! do not check the client against an independent server.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use common::bauta::{
    DATAPATHS, OBFUSCATION_KEY, OTHER_OBFUSCATION_KEY, config_text, config_text_on, greet,
    obfuscation, start_bauta, start_bauta_at, start_bauta_on, start_bauta_with, with_obfuscation,
    write_config,
};
use common::rawstream::{H3_NO_ERROR, application_close};
use common::{
    ALLOW_PRIVATE, H3Client, RFC_ORDER, TIMEOUT, TempDir, TestServer, auth_section, closed_address,
    echoes, open_tcp_tunnel, spawn_echo_target,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use volto::client::VERSION;
use volto::h3api::{Connection, Fields, Status};

/// The SOCKS5 reply code for success.
const SUCCEEDED: u8 = 0;

/// Opens a SOCKS5 connection through `proxy` to `host`:`port`, a domain name,
/// and returns the socket and the reply code.
async fn socks5_connect(proxy: SocketAddr, host: &str, port: u16) -> (TcpStream, u8) {
    let mut socket = greet(proxy).await;
    let mut request = vec![5, 1, 0, 3, u8::try_from(host.len()).expect("a short name")];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&request).await.expect("send the request");
    // Without a connection the reply waits for a handshake, which may take
    // all of bauta's ten seconds when the server does not answer.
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

/// A tunnel carries bytes both ways, and the client's EOF ends it cleanly,
/// on each datapath.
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

/// A server with an `obfuscation_key` and a `bauta` with the same key carry a
/// tunnel on each datapath, while a plain client on the same port carries one
/// at the same time.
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

/// A `bauta` whose key the server does not share gets no connection: one
/// with another key, and one with a key in front of a server without one.
/// A `bauta` without a key is served by a server with one.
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
/// The server answers in RFC 9114 order, after its connect to the target, and
/// this target refuses, so the server answers 502 and never 200. The SOCKS5
/// client still reads success first, and the refusal reaches it as a reset.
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

/// A stand-in for `surge-cli` in `dir` that runs `body`, after it has written
/// its arguments to the file `asked` beside it. Returns its path.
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

/// The configuration of a `bauta` in front of `server` that names it
/// `example.com` and asks the program at `cli` about it, on `datapath`, or on
/// the run's datapath for `None`.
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

/// With a host name as the server's address, the client asks Surge's program
/// for the name's address and for the primary interface, binds to that
/// interface, and its line says what it used, on each datapath.
///
/// The script answers `127.0.0.1` and `lo0`. The name is `example.com`, which
/// is not where the test server is, so a tunnel works only if the client used
/// the answer.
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

        assert_eq!(
            std::fs::read_to_string(&asked).expect("the script was run"),
            "dns lookup example.com\ndump summary\n"
        );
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

/// A program that fails, or that is not there, fails the attempt, and the
/// client's line gives the reason.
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

/// After GOAWAY the open tunnel goes on, and a new request waits for a new
/// connection.
///
/// The server stops taking connections once it has sent GOAWAY, so the new
/// request's handshake is answered only by the server started after the old
/// one has drained. Its SOCKS5 answer arrives then, and its tunnel works.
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
    // The client's line says the connection takes no new request, so the
    // request below cannot be sent on it.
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
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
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

/// After a GOAWAY, the client closes the connection once no tunnel holds it,
/// even when no request follows.
///
/// The server is the crate's HTTP/3 server half on a bare QUIC endpoint, not
/// [`TestServer`]. volto closes a connection itself once its last tunnel has
/// ended after GOAWAY, so only a server that waits shows whether the client
/// closes. This one answers the one request 502, sends GOAWAY and waits.
#[tokio::test]
async fn after_goaway_the_client_closes_the_connection_no_tunnel_holds() {
    let (endpoint, ca) = common::h3_server_endpoint();
    let addr = endpoint.local_addr().expect("the server's address");
    let server = tokio::spawn(async move {
        let quic = endpoint
            .accept()
            .await
            .expect("an incoming connection")
            .await
            .expect("the QUIC handshake");
        let mut connection = Connection::handshake(
            quic.clone(),
            TIMEOUT,
            volto::quic::SEND_WINDOW,
            Arc::default(),
        )
        .await
        .expect("the HTTP/3 handshake");
        let (_request, mut stream) = connection
            .accept()
            .await
            .expect("a request")
            .resolve()
            .await
            .expect("the request's headers");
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

    bauta
        .stop
        .take()
        .expect("not stopped yet")
        .send(())
        .expect("the client runs");
    tokio::time::timeout(TIMEOUT, &mut bauta.task)
        .await
        .expect("the run ends")
        .expect("the run did not panic");
}

/// A tunnel cut off in the middle of a transfer by the client's stop ends as
/// a reset at both ends, never as a clean end.
///
/// The target sends the start of a response and then reads, and reports how
/// its read ended. The local socket has read that start when the client
/// stops.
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

    bauta
        .stop
        .take()
        .expect("not stopped yet")
        .send(())
        .expect("the client runs");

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

/// `--check-config` accepts a good file and refuses a bad one, and opens no
/// socket either way.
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

/// Runs the `bauta` binary with `args`, with one of its output streams a pipe
/// whose reading end is already closed, so every write to it fails with a
/// broken pipe, and the other stream captured.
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

/// `--check-config` whose reader has gone stops with its normal status and
/// without a panic, and a refused file exits 1 whatever stderr is.
///
/// `println!` and `eprintln!` panic when the write fails, and a Rust binary
/// ignores `SIGPIPE`, so a closed pipe is a failed write and not a signal. The
/// file is readable by others, so the check writes a warning to stderr as well
/// as its answer to stdout.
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

/// A configuration for a server at a loopback port nothing serves, with a
/// fingerprint no certificate has, for a test that never reaches the server.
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

/// The client's own lines survive a filter that keeps only the `volto`
/// target: a configuration warning, the listening line and the stop line.
///
/// The filter rule refuses only filters that turn the `volto` target off, so
/// these lines must be under it. The interop judge finds the SOCKS5 port in
/// the listening line.
#[cfg(unix)]
#[test]
fn the_clients_own_lines_survive_a_volto_only_filter() {
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Stdio;

    use common::bauta::{KillOnDrop, exit_within};
    use rustix::process::{Pid, Signal, kill_process};

    let dir = TempDir::new("bauta-lines");
    let config = write_config(&dir, &serverless_config_text());
    // Readable by others, so that loading the file writes a warning.
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644))
        .expect("open the file to others");

    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_bauta"))
            .args(["--config", path(&config)])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start bauta"),
    );
    // Read on a thread, so that a missing line is a failure after TIMEOUT
    // and not a wait for ever.
    let stdout = child.0.stdout.take().expect("stdout is piped");
    let (lines, read) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                return;
            }
        }
    });
    let mut log = String::new();
    while !log.contains("bauta is listening for SOCKS5 clients") {
        match read.recv_timeout(TIMEOUT) {
            Ok(line) => log.push_str(&(line + "\n")),
            Err(_) => panic!("no listening line within {TIMEOUT:?}:\n{log}"),
        }
    }
    kill_process(Pid::from_child(&child.0), Signal::TERM).expect("send SIGTERM");
    let ended = exit_within(&mut child.0, TIMEOUT)
        .unwrap_or_else(|| panic!("bauta did not end within {TIMEOUT:?} of SIGTERM:\n{log}"));
    log.extend(read.iter().map(|line| line + "\n"));
    assert!(ended.success(), "{log}");

    for line in [
        "the [auth] password in clear text",
        "bauta is listening for SOCKS5 clients",
        "bauta stopped",
    ] {
        assert!(log.contains(line), "{line:?} is missing:\n{log}");
    }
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
