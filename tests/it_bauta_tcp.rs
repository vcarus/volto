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

use common::rawstream::{H3_NO_ERROR, application_close};
use common::{
    ALLOW_PRIVATE, RFC_ORDER, TIMEOUT, TempDir, TestServer, auth_section, closed_address,
    spawn_echo_target,
};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use volto::client::Client;
use volto::client::config::Config;
use volto::h3api::{Connection, Fields, Status};

/// The SOCKS5 reply code for success.
const SUCCEEDED: u8 = 0;

/// A running `bauta`, stopped when dropped.
struct Bauta {
    /// The SOCKS5 listener.
    addr: SocketAddr,
    /// Completes `Client::run`'s stop future.
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    /// Holds the configuration file.
    _dir: TempDir,
}

impl Drop for Bauta {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The SHA-256 fingerprint of `ca` in lowercase hex, without colons.
fn fingerprint(ca: &CertificateDer<'_>) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, ca.as_ref())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A configuration file for a `bauta` in front of the server at `addr` whose
/// certificate is `ca`, with `password` and a SOCKS5 listener on `listen`.
fn config_text(addr: SocketAddr, ca: &CertificateDer<'_>, password: &str, listen: &str) -> String {
    format!(
        "[server]\n\
         address = \"{}\"\n\
         sni = \"localhost\"\n\
         certificate_sha256 = \"{}\"\n\
         [auth]\n\
         username = \"user1\"\n\
         password = \"{password}\"\n\
         [socks5]\n\
         listen = \"{listen}\"\n\
         [log]\n\
         level = \"debug\"\n",
        addr,
        fingerprint(ca),
    )
}

/// Writes `text` to a file in `dir` and returns its path.
fn write_config(dir: &TempDir, text: &str) -> std::path::PathBuf {
    let path = dir.path().join("bauta.toml");
    std::fs::write(&path, text).expect("write the configuration");
    path
}

/// Starts a `bauta` in front of `server` that sends `password`.
async fn start_bauta(server: &TestServer, password: &str) -> Bauta {
    start_bauta_at(server.addr, &server.ca, password).await
}

/// Starts a `bauta` in front of the server at `addr` whose certificate is
/// `ca`, sending `password`.
async fn start_bauta_at(addr: SocketAddr, ca: &CertificateDer<'_>, password: &str) -> Bauta {
    let dir = TempDir::new("bauta");
    let path = write_config(&dir, &config_text(addr, ca, password, "127.0.0.1:0"));
    let config = Config::load(&path).expect("the configuration loads");
    let client = Client::bind(config).await.expect("bind the client");
    let addr = client.local_addr().expect("the listener's address");
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(client.run(async move {
        let _ = stopped.await;
    }));
    Bauta {
        addr,
        stop: Some(stop),
        task,
        _dir: dir,
    }
}

/// Opens a SOCKS5 connection through `proxy` to `host`:`port`, a domain name,
/// and returns the socket and the reply code.
async fn socks5_connect(proxy: SocketAddr, host: &str, port: u16) -> (TcpStream, u8) {
    let mut socket = TcpStream::connect(proxy).await.expect("reach the listener");
    socket
        .write_all(&[5, 1, 0])
        .await
        .expect("send the greeting");
    let mut method = [0; 2];
    socket
        .read_exact(&mut method)
        .await
        .expect("read the method");
    assert_eq!(method, [5, 0], "the method needs no authentication");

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

/// A tunnel carries bytes both ways, and the client's EOF ends it cleanly.
#[tokio::test]
async fn a_tunnel_carries_bytes_both_ways_and_ends_cleanly() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;

    let (mut socket, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut socket, b"hello").await, b"hello");
    assert_eq!(echo(&mut socket, b"again").await, b"again");
    finish(&mut socket).await;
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
    let mut server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let bauta = start_bauta(&server, "unused").await;

    let (mut old, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut old, b"one").await, b"one");

    server.shutdown();
    // The GOAWAY leaves on the control stream when the shutdown fires. A
    // round trip on the old tunnel, and a moment more, let it arrive.
    assert_eq!(
        echo(&mut old, b"two").await,
        b"two",
        "the old tunnel goes on"
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let new = tokio::spawn(connect_to(bauta.addr, target));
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
    assert!(String::from_utf8_lossy(&output.stdout).contains("loads and validates"));

    let bad = write_config(
        &dir,
        &config_text(server.addr, &server.ca, "unused", "0.0.0.0:1080"),
    );
    let output = run_bauta(&["--config", path(&bad), "--check-config"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not a loopback address"));
}

/// `--version` names the binary and the crate's version.
#[test]
fn version_names_the_binary_and_its_version() {
    let output = run_bauta(&["--version"]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("bauta {}", env!("CARGO_PKG_VERSION"))
    );
}

/// `path` as a `&str`, for a command line.
fn path(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 path")
}
