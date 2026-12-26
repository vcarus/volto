//! `SIGHUP` configuration reload (spec §6).
//!
//! The two properties that matter operationally:
//!
//! * a **good** reload takes effect for new connections -- new credentials work, withdrawn ones stop
//!   working, without dropping anyone who is connected;
//! * a **bad** reload changes nothing at all. The usual sender of this signal is
//!   `certbot --deploy-hook` at three in the morning, so "config file is broken" must mean "carry
//!   on as before", never "exit".
//!
//! The signal itself is not delivered here: these tests call the same `ReloadHandle::reload` that
//! `main`'s `SIGHUP` handler calls, which is where all the behaviour lives. The handler around it
//! is a `while signal.recv()` loop.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: the
// configuration numbers are ones this file writes out itself.
#![allow(clippy::as_conversions)]

mod common;
#[path = "common/scripts.rs"]
mod scripts;

use std::assert_matches;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use common::Response;
use common::rawstream::{connect_headers_frame, read_frame, status_of};
use common::{
    ALLOW_PRIVATE, GATE_LOCALHOST, H3Client, Leg, Relayed, STOP_TIMEOUT, SharedBuffer, TIMEOUT,
    TestServer, auth_section, authorized_connect, close_and_drain, connect_request, echoes,
    is_version_negotiation, open_tcp_tunnel, open_tcp_tunnel_as, open_udp_session, read_at_least,
    respond_to, spawn_echo_target, spawn_end_reporting_target, spawn_udp_echo_target, udp_relay,
    udp_round_trip, version_probe,
};
use tokio::sync::oneshot;
use volto::h3api::{FieldValue, Status};
use volto::quicapi;
use volto::tls::{ClientSettings, client_config};

/// Reloads the server with a subscriber of this test's own, and returns everything it logged.
///
/// Scoped rather than process-wide (`SharedBuffer::shared`) because this file is many
/// `#[tokio::test]`s and `tracing_subscriber::fmt().init()` may run only once per process.
/// `ReloadHandle::reload` is synchronous and runs on the caller's own thread, which is exactly what
/// a thread-local default subscriber covers -- so this captures the reload's lines and nothing
/// else's.
fn reload_capturing_logs(server: &TestServer) -> (anyhow::Result<()>, String) {
    capturing_logs(|| server.reload())
}

/// Runs `body` with a subscriber of this thread's own, and returns everything `body` logged.
fn capturing_logs<T>(body: impl FnOnce() -> T) -> (T, String) {
    use tracing_subscriber::layer::SubscriberExt as _;

    common::keep_two_dispatchers();
    let logs = SharedBuffer::default();
    let subscriber = tracing_subscriber::registry()
        .with(volto::config::parse_targets("volto=info").expect("volto=info filter"))
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(logs.clone())
                .with_ansi(false),
        );

    let result = tracing::subscriber::with_default(subscriber, body);
    (result, logs.contents())
}

/// A capture holds a line that a thread without a subscriber reached first.
#[test]
fn a_capture_holds_a_line_another_thread_reached_first() {
    fn reach() {
        tracing::info!(target: "volto::it_reload", "reached by two threads");
    }

    let ((), logs) = capturing_logs(|| {
        std::thread::spawn(reach).join().expect("the other thread");
        reach();
    });
    assert!(logs.contains("reached by two threads"), "log was:\n{logs}");
}

/// The one `configuration reloaded` line in `logs`.
fn reloaded_line(logs: &str) -> &str {
    let mut lines = logs
        .lines()
        .filter(|line| line.contains("configuration reloaded"));
    let line = lines
        .next()
        .unwrap_or_else(|| panic!("no reload line; log was:\n{logs}"));
    assert!(lines.next().is_none(), "one reload line; log was:\n{logs}");
    line
}

/// Sends a CONNECT with credentials and returns the response.
async fn connect_as(
    client: &mut H3Client,
    authority: &str,
    username: &str,
    password: &str,
) -> Response {
    respond_to(client, authorized_connect(authority, username, password)).await
}

/// The headline case: rotate the credentials, reload, and the change is in force for new
/// connections -- old password out, new password in.
#[tokio::test]
async fn reloading_replaces_the_accepted_credentials() {
    let server = TestServer::start_with(&format!(
        "{}{ALLOW_PRIVATE}",
        auth_section(&[("user1", "old-password")])
    ))
    .await;
    let target = spawn_echo_target().await;

    // Before: the old password works, the new one does not exist yet.
    let mut client = H3Client::connect(&server).await;
    assert_eq!(
        connect_as(&mut client, &target.to_string(), "user1", "old-password")
            .await
            .status,
        Status::OK
    );
    assert_eq!(
        connect_as(&mut client, &target.to_string(), "user1", "new-password")
            .await
            .status,
        Status::PROXY_AUTHENTICATION_REQUIRED
    );

    server.rewrite_config(&format!(
        "{}{ALLOW_PRIVATE}",
        auth_section(&[("user1", "new-password")])
    ));
    server.reload().expect("a valid configuration must apply");

    // After, on a new connection: exactly the other way round.
    let mut fresh = H3Client::connect(&server).await;
    assert_eq!(
        connect_as(&mut fresh, &target.to_string(), "user1", "new-password")
            .await
            .status,
        Status::OK,
        "the new password must be accepted after a reload"
    );
    assert_eq!(
        connect_as(&mut fresh, &target.to_string(), "user1", "old-password")
            .await
            .status,
        Status::PROXY_AUTHENTICATION_REQUIRED,
        "the withdrawn password must stop working after a reload"
    );
}

/// A connection that predates the reload keeps the configuration it was accepted with. Documented
/// behaviour rather than an accident: the alternative is a tunnel's rules changing under it
/// mid-transfer.
#[tokio::test]
async fn existing_connections_keep_the_configuration_they_started_with() {
    let server = TestServer::start_with(&format!(
        "{}{ALLOW_PRIVATE}",
        auth_section(&[("user1", "old-password")])
    ))
    .await;
    let target = spawn_echo_target().await;

    let mut client = H3Client::connect(&server).await;
    let mut held =
        open_tcp_tunnel_as(&mut client, &target.to_string(), "user1", "old-password").await;

    server.rewrite_config(&format!(
        "{}{ALLOW_PRIVATE}",
        auth_section(&[("user1", "new-password")])
    ));
    server.reload().expect("reload");

    // The tunnel opened before the reload is untouched.
    echoes(&mut held, b"still mine").await;

    // And so is the credential this connection was accepted with.
    assert_eq!(
        connect_as(&mut client, &target.to_string(), "user1", "old-password")
            .await
            .status,
        Status::OK,
        "an existing connection keeps its original configuration"
    );
}

/// Attempts a bare QUIC connection, reporting whether the server took it.
///
/// A connection past the cap is refused during the handshake, so the attempt fails rather than
/// producing a connection that is then unusable.
async fn connect_attempt(server: &TestServer) -> bool {
    let endpoint = common::client_endpoint(&server.ca, &["h3"]);
    common::finish_connect(&endpoint, server.addr).await.is_ok()
}

/// `max_connections` is read per accepted connection, so a reload moves it.
///
/// This is the knob an operator turns during an incident, and `docs/deployment.md#reloading`
/// promises it applies to connections accepted from then on.
#[tokio::test]
async fn reloading_replaces_the_connection_cap() {
    let server =
        TestServer::start_with(&format!("[limits]\nmax_connections = 1\n{ALLOW_PRIVATE}")).await;
    let target = spawn_echo_target().await;

    // One connection fits, and is kept for the rest of the test so the cap keeps biting.
    let mut first = H3Client::connect(&server).await;
    assert_eq!(
        respond_to(&mut first, connect_request(&target.to_string()))
            .await
            .status,
        Status::OK
    );
    assert!(
        !connect_attempt(&server).await,
        "a second connection must be refused while the cap is 1"
    );

    // Raised: the second connection now fits.
    server.rewrite_config(&format!("[limits]\nmax_connections = 2\n{ALLOW_PRIVATE}"));
    server.reload().expect("a valid configuration must apply");

    let mut second = H3Client::connect(&server).await;
    assert_eq!(
        respond_to(&mut second, connect_request(&target.to_string()))
            .await
            .status,
        Status::OK,
        "the raised cap must apply to connections accepted after the reload"
    );

    // With `first` and `second` open and both authenticated, a newcomer is refused at a cap of 2 as
    // much as at a cap of 1, so lowering the cap now would show nothing. `second` goes, and a
    // newcomer admitted at a cap of 2 proves that one live connection leaves room. Retried because
    // the server gives the slot back a moment after the peer goes away. The newcomer is dropped at
    // once and never authenticates, so whether or not its slot is back yet, the next arrival may
    // evict it.
    second
        .quic
        .close(quicapi::VarInt::from_u32(0), b"leaving the cap test");
    drop(second);
    let mut admitted = false;
    for _ in 0..40 {
        if connect_attempt(&server).await {
            admitted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        admitted,
        "with one connection open, a cap of 2 must admit a newcomer"
    );

    // Lowered to what is already open: the connection that exists is left alone, and the next one
    // is refused. Under a cap of 2 it would be admitted.
    server.rewrite_config(&format!("[limits]\nmax_connections = 1\n{ALLOW_PRIVATE}"));
    server.reload().expect("a valid configuration must apply");

    assert!(
        !connect_attempt(&server).await,
        "the lowered cap must apply to connections accepted after the reload"
    );
    assert_eq!(
        respond_to(&mut first, connect_request(&target.to_string()))
            .await
            .status,
        Status::OK,
        "connections already open must survive a lowered cap"
    );
}

/// A relay between one client and a server, with a report of when the server endpoint has handled
/// the client's first datagram.
struct ArrivalRelay {
    /// Where the client connects to.
    addr: SocketAddr,
    /// Completes once the server endpoint has handled the client's first datagram. Dropped unsent
    /// if the relay's socket fails first.
    handled: oneshot::Receiver<()>,
}

/// Carries datagrams both ways between one client and `server`, and reports when the server
/// endpoint has handled the client's first datagram.
///
/// quinn answers a queued `Incoming` with nothing, so its arrival has no signal of its own. The
/// relay sends the endpoint a datagram it does answer instead. Right behind the client's first
/// datagram it sends a [`version_probe`], from the same socket to the same address. The SNI gate
/// would refuse that probe, and this file's servers run with the gate off. quinn's endpoint driver
/// handles the datagrams of a socket in the order it reads them, and loopback delivers two
/// datagrams one socket sends to one address in the order they were sent. So the Version
/// Negotiation packet that comes back was sent after the endpoint handled the client's Initial.
/// Handling that Initial is what queues the `Incoming`, and what copies the endpoint's server
/// configuration into the buffer quinn-proto keeps for it.
///
/// The Version Negotiation packet is not passed on to the client, which has no use for an answer to
/// a probe it did not send.
async fn arrival_reporting_relay(server: SocketAddr) -> ArrivalRelay {
    let (report, handled) = oneshot::channel();
    let mut report = Some(report);
    let mut probed = false;
    let relay = udp_relay(server, move |leg, datagram| match leg {
        Leg::FromServer if is_version_negotiation(datagram) => {
            if let Some(report) = report.take() {
                let _ = report.send(());
            }
            Relayed::Drop
        }
        Leg::FromServer => Relayed::Forward,
        Leg::FromClient if !probed => {
            probed = true;
            Relayed::ForwardThenToServer(version_probe())
        }
        Leg::FromClient => Relayed::Forward,
    })
    .await;
    ArrivalRelay {
        addr: relay.addr,
        handled,
    }
}

/// A handshake that arrived before a reload is accepted on the reloaded transport parameters.
///
/// quinn-proto 0.11.18 copies the endpoint's server configuration into the buffer it keeps for a
/// pending `Incoming` when that connection's first Initial arrives, so a `SIGHUP` between the
/// arrival and this server's accept used to leave the connection on the old transport parameters
/// beside the new `Config`. `Server::serve` states the configuration instead, through
/// `Incoming::accept_with`, and this is that from the client's side.
///
/// `max_streams_bidi` is the observable: below `INITIAL_BIDI_STREAMS` it is what the handshake
/// advertises as `max_concurrent_bidi_streams` verbatim, so counting the request streams that open
/// without blocking reads the transport parameter back. Both edges are asserted, so a count that
/// happened to match some other allowance would not pass.
///
/// The accept loop is started after the reload rather than before it. That is the only way to hold
/// a handshake between its arrival and its acceptance: with the loop running, `Server::run` takes
/// each `Incoming` off `endpoint.accept()` and accepts it in the same synchronous step. The client
/// connects through [`arrival_reporting_relay`], and the reload waits for its report that the
/// endpoint has handled the client's first Initial.
#[tokio::test]
async fn a_handshake_queued_before_a_reload_is_accepted_on_the_reloaded_parameters() {
    /// The allowance the endpoint is bound with, and the one a broken accept would leave this
    /// connection on.
    const BEFORE: usize = 2;
    /// The allowance the reload installs. Neither a multiple of `BEFORE` nor a number anything else
    /// in this server defaults to.
    const AFTER: usize = 5;

    let mut server = TestServer::bind_with(&format!(
        "[limits]\nmax_streams_bidi = {BEFORE}\n{ALLOW_PRIVATE}"
    ))
    .await;

    // Started, not awaited: quinn sends the Initial from the connection driver it spawns here, and
    // nothing accepts it until `serve` below.
    let relay = arrival_reporting_relay(server.addr).await;
    let endpoint = common::client_endpoint(&server.ca, &["h3"]);
    let connecting = endpoint
        .connect(relay.addr, "localhost")
        .expect("start a handshake");

    // The reload has to run after the endpoint has queued the handshake. Otherwise the handshake
    // gets the new configuration whatever the accept passes, and this test passes without testing
    // anything.
    tokio::time::timeout(TIMEOUT, relay.handled)
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the server endpoint did not handle the client's first Initial within \
                 {TIMEOUT:?}, so no handshake is queued before the reload"
            )
        })
        .expect("the relay's socket failed before the server endpoint answered its probe");

    server.rewrite_config(&format!(
        "[limits]\nmax_streams_bidi = {AFTER}\n{ALLOW_PRIVATE}"
    ));
    server.reload().expect("a valid configuration must apply");

    server.serve();

    let connection = tokio::time::timeout(TIMEOUT, connecting)
        .await
        .expect("the queued handshake completes once the accept loop starts")
        .expect("the queued handshake completes once the accept loop starts");

    // Held rather than dropped, because the transport parameter bounds streams open at once rather
    // than streams opened in total.
    let mut streams = Vec::new();
    for n in 0..AFTER {
        let stream = tokio::time::timeout(TIMEOUT, connection.open_bi())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "request stream {n} was refused: a handshake queued before the reload must \
                     run on the {AFTER} streams the reload installed, not the {BEFORE} it replaced"
                )
            })
            .expect("open a request stream");
        streams.push(stream);
    }

    // The upper edge, and not an error: there is no credit for one more, so it never leaves this
    // client (STREAMS_BLOCKED, RFC 9000 §4.6).
    assert!(
        tokio::time::timeout(Duration::from_millis(500), connection.open_bi())
            .await
            .is_err(),
        "a request stream past the reloaded allowance must not be granted"
    );
    assert!(
        connection.close_reason().is_none(),
        "asking for one stream too many is not a protocol violation"
    );
}

/// A broken configuration file must be rejected whole, leaving the running one in force -- and the
/// server must keep serving throughout.
#[tokio::test]
async fn a_broken_configuration_changes_nothing() {
    let server = TestServer::start_with(&format!(
        "{}{ALLOW_PRIVATE}",
        auth_section(&[("user1", "s3cret")])
    ))
    .await;
    let target = spawn_echo_target().await;

    let cases: Vec<(&str, String)> = vec![
        // Not TOML at all.
        ("malformed TOML", "[server\nlisten = oops".to_owned()),
        // Valid TOML, unknown key.
        (
            "unknown key",
            format!("{}lisen = 1\n", server.server_section()),
        ),
        // Valid TOML, fails validation: a username with a colon in it.
        (
            "invalid user",
            format!(
                "{}[auth]\nusers = [{{ username = \"a:b\", password = \"p\" }}]\n",
                server.server_section()
            ),
        ),
        // Valid TOML whose integers are out of range. TOML deserializes across the whole of the
        // target type, so `u64::MAX` is something a typo can put in the file. Both are refused by
        // validation (D86).
        (
            "keep-alive past what its own check could double",
            format!(
                "{}[limits]\nkeep_alive_interval = 18446744073709551615\n",
                server.server_section()
            ),
        ),
        (
            "unbounded shutdown grace",
            format!(
                "{}shutdown_grace = 18446744073709551615\n",
                server.server_section()
            ),
        ),
        // Valid and internally consistent, but the certificate is missing.
        (
            "missing certificate",
            "[server]\nlisten = \"127.0.0.1:0\"\ncert = \"/nonexistent/volto/fullchain.pem\"\n\
             key = \"/nonexistent/volto/privkey.pem\"\n"
                .to_owned(),
        ),
        // The half-written-renewal case, and the one that only the *second* stage of the reload can
        // catch: the files exist and pass validation, but their contents are not a usable
        // certificate yet.
        ("truncated certificate", {
            let truncated = server.dir().join("truncated.pem");
            std::fs::write(&truncated, "-----BEGIN CERTIFICATE-----\nnot base64 yet")
                .expect("write truncated cert");
            scripts::server_section(&truncated, &server.dir().join("key.pem"), "127.0.0.1:0")
        }),
        // A certificate and a key that are individually fine but do not match -- what a deploy hook
        // that copies one file and not the other produces.
        ("mismatched key", {
            let other = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
                .expect("generate an unrelated key");
            let stray = server.dir().join("stray-key.pem");
            std::fs::write(&stray, other.signing_key.serialize_pem()).expect("write stray key");
            scripts::server_section(&server.dir().join("cert.pem"), &stray, "127.0.0.1:0")
        }),
    ];

    for (label, text) in &cases {
        server.write_invalid_config(text);
        let error = server
            .reload()
            .expect_err(&format!("{label} must be rejected"));
        // The error has to name what is wrong, since it is all the operator gets. A key the file
        // got wrong is named by its path; the parser's messages do not echo the file's text, so
        // those two are named by the kind of mistake.
        let names = match *label {
            "malformed TOML" => "unclosed table",
            "unknown key" => "unknown field",
            "invalid user" => "auth.users[0].username",
            "keep-alive past what its own check could double" => "limits.keep_alive_interval",
            "unbounded shutdown grace" => "server.shutdown_grace",
            "missing certificate" => "server.cert",
            "truncated certificate" => "failed to parse server.cert",
            "mismatched key" => "do not form a usable certificate/key pair",
            other => panic!("no expected error text for the case {other:?}"),
        };
        assert!(
            format!("{error:#}").contains(names),
            "{label} produced an error that does not say {names:?}: {error:#}"
        );

        // The original credentials still work, on a brand new connection, after every failed
        // reload.
        let mut client = H3Client::connect(&server).await;
        assert_eq!(
            connect_as(&mut client, &target.to_string(), "user1", "s3cret")
                .await
                .status,
            Status::OK,
            "after a failed reload ({label}), the running configuration must survive"
        );
        // And a wrong one is still refused: several of these files have no `[auth]`, which applied
        // alone would leave an open proxy.
        assert_eq!(
            connect_as(&mut client, &target.to_string(), "user1", "wrong")
                .await
                .status,
            Status::PROXY_AUTHENTICATION_REQUIRED,
            "after a failed reload ({label}), a wrong credential must still be refused"
        );
    }

    // A good reload still works after all those failures.
    server.rewrite_config(&format!(
        "{}{ALLOW_PRIVATE}",
        auth_section(&[("user2", "another")])
    ));
    server
        .reload()
        .expect("a valid configuration must still apply");

    let mut client = H3Client::connect(&server).await;
    assert_eq!(
        connect_as(&mut client, &target.to_string(), "user2", "another")
            .await
            .status,
        Status::OK
    );
}

/// Reloading a certificate must keep the endpoint serving.
///
/// The new certificate here is a *different* self-signed one, so a client that trusts only the
/// original CA must now fail to handshake -- which proves the swap reached the endpoint rather than
/// being accepted and dropped.
#[tokio::test]
async fn reloading_swaps_the_certificate() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_echo_target().await;

    let mut client = H3Client::connect(&server).await;
    assert_eq!(
        respond_to(&mut client, connect_request(&target.to_string()))
            .await
            .status,
        Status::OK
    );

    // Issue a fresh certificate for the same name and point the config at it.
    let reissued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate a second self-signed certificate");
    let cert = server.dir().join("cert2.pem");
    let key = server.dir().join("key2.pem");
    std::fs::write(&cert, reissued.cert.pem()).expect("write cert");
    std::fs::write(&key, reissued.signing_key.serialize_pem()).expect("write key");

    server.write_invalid_config(&format!(
        "{}[security]\nallow_private_networks = true\n[log]\nlevel = \"debug\"\n",
        scripts::server_section(&cert, &key, "127.0.0.1:0")
    ));
    server
        .reload()
        .expect("the reissued certificate must apply");

    // A client trusting only the old CA can no longer complete the handshake.
    let endpoint = common::client_endpoint(&server.ca, &["h3"]);
    let result = common::finish_connect(&endpoint, server.addr).await;
    assert!(
        result.is_err(),
        "after the swap, the old CA must no longer validate the server"
    );

    // While a client trusting the new one connects and tunnels normally.
    let trusting = common::client_endpoint(reissued.cert.der(), &["h3"]);
    let mut trusting = H3Client::connect_on(trusting, &server).await;
    assert_eq!(
        respond_to(&mut trusting, connect_request(&target.to_string()))
            .await
            .status,
        Status::OK,
        "the endpoint must serve the reloaded certificate"
    );
}

/// Whether a client on `endpoint` completes a handshake with `server`.
async fn handshakes(endpoint: &quicapi::Endpoint, server: &TestServer) -> bool {
    common::finish_connect(endpoint, server.addr).await.is_ok()
}

/// `server.ml_dsa_cert` and `server.ml_dsa_key` are reloadable (D146). A reload that adds the pair
/// serves its chain to a client that offers ML-DSA alone, and one that removes it stops doing so. A
/// pair whose key is not the certificate's is refused and leaves the running chain in force. A
/// plain client is served throughout. The reload line's `ml_dsa_cert` names the chain's path while
/// the pair is set and is a dash once it is removed.
#[tokio::test]
async fn a_reload_adds_and_removes_the_ml_dsa_chain() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).expect("an ML-DSA-87 key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .expect("certificate parameters")
        .self_signed(&key)
        .expect("an ML-DSA certificate");
    let stray = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).expect("an ML-DSA-87 key");
    let dir = server.dir();
    std::fs::write(dir.join("ml-dsa-cert.pem"), cert.pem()).expect("write the certificate");
    std::fs::write(dir.join("ml-dsa-key.pem"), key.serialize_pem()).expect("write the key");
    std::fs::write(dir.join("stray-key.pem"), stray.serialize_pem()).expect("write the stray key");
    let with_pair = |key: &str| {
        format!(
            "ml_dsa_cert = \"{}\"\nml_dsa_key = \"{}\"\n{ALLOW_PRIVATE}",
            dir.join("ml-dsa-cert.pem").display(),
            dir.join(key).display()
        )
    };

    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.der());
    let fingerprint = digest.as_ref().try_into().expect("a SHA-256 is 32 bytes");
    let mut ml_dsa =
        quicapi::Endpoint::client("127.0.0.1:0".parse().expect("an address")).expect("an endpoint");
    ml_dsa.set_default_client_config(
        client_config(ClientSettings::ml_dsa(fingerprint)).expect("a client configuration"),
    );

    assert!(!handshakes(&ml_dsa, &server).await, "no ML-DSA chain yet");
    server.rewrite_config(&with_pair("ml-dsa-key.pem"));
    let (reloaded, logs) = reload_capturing_logs(&server);
    reloaded.expect("the ML-DSA pair applies");
    let line = reloaded_line(&logs);
    let cert_path = dir.join("ml-dsa-cert.pem");
    assert!(
        line.contains(&format!(" ml_dsa_cert={} ech=", cert_path.display())),
        "the reload line names the added chain: {line}"
    );
    assert!(
        handshakes(&ml_dsa, &server).await,
        "the added chain is served"
    );
    drop(H3Client::connect(&server).await);

    server.rewrite_config(&with_pair("stray-key.pem"));
    let error = server
        .reload()
        .expect_err("a key that is not the certificate's");
    assert!(
        format!("{error:#}").contains(
            "server.ml_dsa_cert and server.ml_dsa_key do not form a usable certificate/key pair"
        ),
        "{error:#}"
    );
    assert!(
        handshakes(&ml_dsa, &server).await,
        "the running chain is kept"
    );

    server.rewrite_config(ALLOW_PRIVATE);
    let (reloaded, logs) = reload_capturing_logs(&server);
    reloaded.expect("the pair's removal applies");
    let line = reloaded_line(&logs);
    assert!(
        line.contains(" ml_dsa_cert=- ech="),
        "the reload line says no chain is set: {line}"
    );
    assert!(
        !handshakes(&ml_dsa, &server).await,
        "the removed chain is not served"
    );
    drop(H3Client::connect(&server).await);
}

// ---------------------------------------------------------------------------
// Storms: many reloads in quick succession, with traffic in flight.
//
// Everything above is a single reload in a quiet moment. What an operator actually produces is a
// stream of them -- a config-management run that reloads on every convergence pass, a renewal hook
// that fires per certificate -- while tunnels are open. These pin that shape: the reload path and
// the teardown paths share the endpoint, the live configuration and the per-connection quota, and
// none of them may disturb the others.
//
// `TestServer::reload` is synchronous and these tests run on a current-thread
// runtime, so a reload never runs at the same instant as server work. What
// they interleave is the order of events: reloads between round trips, between
// a client's departure and its reaping, or across a session's idle timeout.
// ---------------------------------------------------------------------------

/// How many reloads a storm fires. Even rounds move a live-reloadable transport parameter, odd ones
/// re-apply the text already in force.
const STORM_ROUNDS: u32 = 24;

/// A burst of reloads while both tunnel types are carrying data.
///
/// Half of these re-apply the very text already in force, which is what an unattended
/// `systemctl reload` loop mostly does, and half move `max_streams_bidi`. Between each pair a TCP
/// tunnel and a UDP session opened before the storm both make a round trip: a reload swaps the
/// endpoint's server configuration and the live `Config` behind an `Arc`, and neither is allowed to
/// reach a connection that is already running.
#[tokio::test]
async fn a_storm_of_reloads_leaves_live_tunnels_untouched() {
    let server = TestServer::start().await;
    let tcp = spawn_echo_target().await;
    let udp = spawn_udp_echo_target().await;

    let mut client = H3Client::connect(&server).await;
    let mut tunnel = open_tcp_tunnel(&mut client, &tcp.to_string()).await;
    let (qsid, _session) = open_udp_session(&mut client, &server, udp).await;

    for round in 0..STORM_ROUNDS {
        // Applied in pairs, so every second reload is a genuine no-op re-apply of a file that has
        // not changed.
        let streams = 8 + (round / 2) % 2;
        server.rewrite_config(&format!(
            "[limits]\nmax_streams_bidi = {streams}\n{ALLOW_PRIVATE}"
        ));
        server
            .reload()
            .unwrap_or_else(|error| panic!("round {round} of the storm was refused: {error:#}"));

        // Both directions of both tunnel types, every round: a reload that disturbed a live tunnel
        // would show up here rather than at the end.
        let payload = Bytes::from(format!("round-{round:02}"));
        tunnel
            .send_data(payload.clone())
            .await
            .unwrap_or_else(|error| panic!("round {round}: the TCP tunnel broke: {error}"));
        assert_eq!(
            read_at_least(&mut tunnel, payload.len()).await,
            &payload[..],
            "round {round}: the TCP tunnel echoed the wrong bytes"
        );
        assert_eq!(
            &udp_round_trip(&client, qsid, &payload).await[..],
            &payload[..],
            "round {round}: the UDP session echoed the wrong bytes"
        );
    }

    // The last configuration of the storm is the one in force, and it is in force on the wire: a
    // connection accepted now may hold one request stream and no more, so the second cannot even be
    // opened.
    server.rewrite_config(&format!("[limits]\nmax_streams_bidi = 1\n{ALLOW_PRIVATE}"));
    server
        .reload()
        .expect("the last reload of the storm applies");

    let fresh = H3Client::connect(&server).await;
    let (mut send, mut recv) = fresh
        .quic
        .open_bi()
        .await
        .expect("the first request stream fits inside a limit of one");
    send.write_all(&connect_headers_frame(&tcp.to_string()))
        .await
        .expect("send the CONNECT request");
    let (_, block) = read_frame(&mut recv).await;
    assert_eq!(status_of(&block), "200");

    assert!(
        tokio::time::timeout(Duration::from_millis(500), fresh.quic.open_bi())
            .await
            .is_err(),
        "a connection accepted after the storm must be held to the reloaded stream limit"
    );

    // While the connection that predates the storm keeps what it negotiated: it already holds two
    // request streams, and a third still opens.
    let _third = open_tcp_tunnel(&mut client, &tcp.to_string()).await;
}

/// The same storm with the failures interleaved.
///
/// A reload that cannot be applied has to be a no-op *and* leave the machinery intact for the next
/// one, and the interesting moment is when it happens with tunnels running: the failure is
/// discovered at three different depths -- the TOML parse, `Config::validate`, and loading the
/// certificate -- and the last of those is past the point where a careless implementation would
/// already have swapped something.
#[tokio::test]
async fn a_storm_of_failed_reloads_changes_nothing_and_leaves_the_next_one_working() {
    let server = TestServer::start().await;
    let tcp = spawn_echo_target().await;
    let udp = spawn_udp_echo_target().await;

    let mut client = H3Client::connect(&server).await;
    let mut tunnel = open_tcp_tunnel(&mut client, &tcp.to_string()).await;
    let (qsid, _session) = open_udp_session(&mut client, &server, udp).await;

    let broken: Vec<(&str, String)> = vec![
        ("malformed TOML", "[limits\nmax_streams_bidi = ".to_owned()),
        (
            // Rejected by `Config::validate`, not by the parser: the keep-alive has to be strictly
            // under half the idle timeout.
            "a keep-alive longer than the idle timeout allows",
            format!(
                "{}[limits]\nmax_idle_timeout = 10\nkeep_alive_interval = 9\n",
                server.server_section()
            ),
        ),
        (
            // Valid and consistent; the failure is in the certificate load, which happens after
            // validation and before anything is swapped.
            "a certificate that is not there",
            "[server]\nlisten = \"127.0.0.1:0\"\ncert = \"/nonexistent/volto/fullchain.pem\"\n\
             key = \"/nonexistent/volto/privkey.pem\"\n"
                .to_owned(),
        ),
    ];

    for round in 0..STORM_ROUNDS {
        let (label, text) = &broken[round as usize % broken.len()];

        if round % 2 == 0 {
            server.write_invalid_config(text);
            let error = server
                .reload()
                .expect_err(&format!("round {round} ({label}) must be refused"));
            let names = match *label {
                "malformed TOML" => "unclosed table",
                "a keep-alive longer than the idle timeout allows" => "limits.keep_alive_interval",
                "a certificate that is not there" => "server.cert",
                other => panic!("no expected error text for the case {other:?}"),
            };
            assert!(
                format!("{error:#}").contains(names),
                "round {round} ({label}) produced an error that does not say {names:?}: \
                 {error:#}"
            );
        } else {
            // A good one in between, so the failures are not merely being ignored by a reload path
            // that stopped working altogether.
            server.rewrite_config(&format!("[limits]\nmax_streams_bidi = 16\n{ALLOW_PRIVATE}"));
            server
                .reload()
                .unwrap_or_else(|error| panic!("round {round} must apply: {error:#}"));
        }

        let payload = Bytes::from(format!("round-{round:02}"));
        tunnel
            .send_data(payload.clone())
            .await
            .unwrap_or_else(|error| panic!("round {round} ({label}): the tunnel broke: {error}"));
        assert_eq!(
            read_at_least(&mut tunnel, payload.len()).await,
            &payload[..],
            "round {round} ({label}): the TCP tunnel echoed the wrong bytes"
        );
        assert_eq!(
            &udp_round_trip(&client, qsid, &payload).await[..],
            &payload[..],
            "round {round} ({label}): the UDP session echoed the wrong bytes"
        );
    }

    // The failures cost the next reload nothing: this one is observable on a fresh connection.
    server.rewrite_config("[security]\nallow_private_networks = false\n");
    server
        .reload()
        .expect("a valid configuration must still apply after the storm");

    let mut afterwards = H3Client::connect(&server).await;
    let refused = respond_to(&mut afterwards, connect_request(&tcp.to_string())).await;
    assert_eq!(refused.status, Status::FORBIDDEN);
    assert_eq!(
        refused
            .fields
            .get("proxy-status")
            .and_then(FieldValue::to_str),
        Some("volto; error=destination_ip_prohibited")
    );
}

/// A reload that raises the tunnel quota past `RLIMIT_NOFILE` says so.
///
/// Both halves of the product are reloadable, so the bind-time check (D19) runs on reload too.
///
/// The numbers overshoot any host's limit by orders of magnitude, so the test does not depend on
/// what `RLIMIT_NOFILE` happens to be here.
#[tokio::test]
async fn a_reload_that_outgrows_the_fd_budget_says_so() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;

    server.rewrite_config("[limits]\nmax_connections = 4000000\nmax_targets_per_conn = 65536\n");
    let (reloaded, logs) = reload_capturing_logs(&server);
    reloaded.expect("raising a quota is a valid configuration, not a refusal");

    let warning = logs
        .lines()
        .find(|line| line.contains("RLIMIT_NOFILE leaves no room"))
        .unwrap_or_else(|| panic!("the fd budget must be re-checked; log was:\n{logs}"));
    assert!(
        warning.contains("WARN"),
        "a quota the process cannot meet is a warning, not an aside: {warning}"
    );
    assert!(
        warning.contains("max_connections=4000000"),
        "the warning must name the quota that was asked for: {warning}"
    );
    assert!(
        warning.contains("max_targets_per_conn=65536"),
        "and the other half of the product: {warning}"
    );
}

/// `[server] listen` and the socket buffers are startup keys: a reload carrying new values for them
/// is accepted and moves nothing -- and says so.
///
/// `docs/configuration.md` and `docs/deployment.md` both promise the no-op: the usual sender of
/// `SIGHUP` is a renewal hook that re-writes the whole file, and a reload that refused it -- or
/// worse, tried to rebind -- would take the proxy off the air over a key the operator did not mean
/// to change. So the rest of the same file still applies, which is what separates "this key is a
/// no-op" from "the reload failed".
///
/// The no-op is reported with a WARN naming both values.
#[tokio::test]
async fn a_reload_cannot_move_the_listening_socket() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_echo_target().await;
    let elsewhere = common::closed_udp_address().await;

    server.write_invalid_config(&format!(
        "{}[limits]\nsocket_recv_buffer = 1048576\nsocket_send_buffer = 1048576\n\
         [security]\nallow_private_networks = false\n",
        scripts::server_section(
            &server.dir().join("cert.pem"),
            &server.dir().join("key.pem"),
            &elsewhere.to_string()
        ),
    ));
    let (reloaded, logs) = reload_capturing_logs(&server);
    reloaded.expect("a startup-only key is not a reason to refuse a whole reload");

    // Named, both halves: what the socket is on and what the file asked for.
    let warning = logs
        .lines()
        .find(|line| line.contains("a reload cannot move the listening socket"))
        .unwrap_or_else(|| panic!("the ignored key must be reported; log was:\n{logs}"));
    assert!(
        warning.contains("WARN"),
        "a key that silently did not apply is a warning, not an aside: {warning}"
    );
    assert!(
        warning.contains(&format!("configured={elsewhere}")),
        "the warning must name the address the file asked for: {warning}"
    );
    assert!(
        warning.contains("bound=127.0.0.1:0"),
        "the warning must name the address it was configured with at startup: {warning}"
    );

    // The socket buffers are the same class and the same no-op, so they draw the same warning, one
    // per direction the file moved. The configured number is what is compared, not the granted one:
    // Linux reports back double what it granted, so a reload that changed nothing would otherwise
    // warn twice on every host.
    for (key, bound) in [
        (
            "limits.socket_recv_buffer",
            volto::config::DEFAULT_SOCKET_RECV_BUFFER,
        ),
        (
            "limits.socket_send_buffer",
            volto::config::DEFAULT_SOCKET_SEND_BUFFER,
        ),
    ] {
        let line = logs
            .lines()
            .find(|line| {
                line.contains("a startup-only socket buffer changed") && line.contains(key)
            })
            .unwrap_or_else(|| panic!("{key} must be reported; log was:\n{logs}"));
        assert!(
            line.contains("WARN"),
            "a key that silently did not apply is a warning, not an aside: {line}"
        );
        assert!(
            line.contains("configured=1048576"),
            "the warning must name the size the file asked for: {line}"
        );
        assert!(
            line.contains(&format!("bound={bound}")),
            "and the size the socket was bound with: {line}"
        );
    }

    // The server started on `debug` (`TestServer`'s file) and this file has no `[log]` table, so it
    // asks for the default. Applying `log.level` is the binary's work, so the library says nothing
    // about it.
    assert!(
        !logs.contains("log.level"),
        "the library reports nothing about log.level; log was:\n{logs}"
    );

    // Still answering where it was bound, and the reloadable key from the same file did take
    // effect.
    let mut client = H3Client::connect(&server).await;
    assert_eq!(
        respond_to(&mut client, connect_request(&target.to_string()))
            .await
            .status,
        Status::FORBIDDEN,
        "the reloadable half of that file must have applied"
    );

    // And nothing came up on the address it named. The server binds its socket without SO_REUSEADDR
    // or SO_REUSEPORT, so a bind that succeeds here shows that nothing holds the address.
    std::net::UdpSocket::bind(elsewhere).unwrap_or_else(|error| {
        panic!("a reload must not bind the address it was handed: {error}")
    });
}

/// A `SIGHUP` that lands after `SIGTERM` must not reopen the door.
///
/// The drain closes the listener with `set_server_config(None)`; a reload that went on to install a
/// new one would put the endpoint back to accepting handshakes it is seconds from closing. So a
/// reload during the drain is refused outright -- and refusing it must cost the drain nothing,
/// which is the other half of what is asserted here.
#[tokio::test]
async fn a_reload_during_the_shutdown_drain_is_refused() {
    let mut server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    // Something to drain, so the shutdown is genuinely still in progress.
    let mut tunnel = open_tcp_tunnel(&mut client, &target.to_string()).await;

    server.shutdown();
    client.await_goaway().await;

    server.rewrite_config(&format!("[limits]\nmax_streams_bidi = 4\n{ALLOW_PRIVATE}"));
    let error = server
        .reload()
        .expect_err("a reload during the drain must be refused");
    assert!(
        format!("{error:#}").contains("shutting down"),
        "the refusal must say why: {error:#}"
    );

    // The tunnel being drained is untouched by the refusal, and the drain still ends on its own
    // terms.
    echoes(&mut tunnel, b"draining").await;

    close_and_drain(&mut tunnel).await;
    server.wait_until_stopped(STOP_TIMEOUT).await;
}

/// Reloads landing throughout a UDP session's idle timeout must not disturb it.
///
/// The session holds the configuration its connection was accepted with, so moving
/// `udp_session_timeout` under it changes nothing -- and the invariant on the far side is RFC 9298
/// §3.1's: reclaiming the socket has to close the request stream, or the client is left believing
/// the session still exists. The two paths meet on the live `Config` and on the connection's tunnel
/// quota, which is what this hammers.
#[tokio::test]
async fn reloads_during_a_session_timeout_still_close_the_request_stream() {
    // The session's own timeout, and the most the storm may take, measured from before the round
    // trip that last touches the session. The second between the two covers the final reload and
    // the scheduling of the session task.
    //
    // The storm stops starting rounds once `STORM_BUDGET` has passed, so its length does not grow
    // with the cost of a reload: a reload reads and parses the certificate, and under
    // AddressSanitizer twenty-four of them took 2.4 s. It always runs `STORM_MIN_ROUNDS`, which
    // flip the key both ways twice.
    const SESSION_TIMEOUT: u64 = 3;
    const STORM_BOUND: Duration = Duration::from_secs(2);
    const STORM_BUDGET: Duration = Duration::from_secs(1);
    const STORM_MIN_ROUNDS: u32 = 4;

    let server = TestServer::start_with(&format!(
        "[limits]\nudp_session_timeout = {SESSION_TIMEOUT}\n{ALLOW_PRIVATE}"
    ))
    .await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;
    let touched_by = std::time::Instant::now();
    assert_eq!(&udp_round_trip(&client, qsid, b"alive").await[..], b"alive");

    // From here nothing crosses the proxy, so the session's clock is running. Flip the very key it
    // is counting down on, throughout.
    let storm = async {
        for round in 0..STORM_ROUNDS {
            if round >= STORM_MIN_ROUNDS && touched_by.elapsed() >= STORM_BUDGET {
                break;
            }
            let timeout = if round % 2 == 0 { 30 } else { 1 };
            server.rewrite_config(&format!(
                "[limits]\nudp_session_timeout = {timeout}\n{ALLOW_PRIVATE}"
            ));
            server
                .reload()
                .unwrap_or_else(|error| panic!("round {round} was refused: {error:#}"));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // The storm ends, inside the session's timeout, on a value that would keep it alive for
        // another half minute if the timeout were read live rather than snapshotted when the
        // connection was accepted. Such a server fails the wait for the close below. The check is
        // only meaningful if the session is still open at the last reload, so a storm that ends too
        // late fails here instead.
        let age = touched_by.elapsed();
        assert!(
            age < STORM_BOUND,
            "the storm ended {age:?} after the session was last touched, so the session \
             may have been reclaimed before its last reload and the check below would \
             test nothing"
        );
        server.rewrite_config(&format!(
            "[limits]\nudp_session_timeout = 30\n{ALLOW_PRIVATE}"
        ));
        server
            .reload()
            .expect("the last reload of the storm applies");
    };

    let closed = async {
        tokio::time::timeout(TIMEOUT, async {
            loop {
                match stream.recv_data().await {
                    Ok(Some(_)) => continue,
                    ended => return ended,
                }
            }
        })
        .await
        .expect("the server must close the idled-out session")
    };

    let (_, ended) = tokio::join!(storm, closed);
    assert_matches!(
        ended,
        Ok(None),
        "an idled-out session must end its request stream cleanly, got {ended:?}"
    );
}

/// A client that leaves mid-transfer is reaped while reloads are landing.
///
/// The client drops its connection without finishing its stream and without a GOAWAY. Dropping the
/// last handle sends a CONNECTION_CLOSE, so the server learns of the departure at once rather than
/// at its idle timeout; a phone that changes networks sends nothing, and that slower case is not
/// driven here. The target socket has to go with the connection (RFC 9114 §4.4: a proxy that
/// detects an error on the QUIC connection MUST close the TCP connection). *How* the target learns
/// is a property of the host's TCP stack rather than of this server, so what is asserted is that it
/// learns at all: nothing arrives on the channel if the socket is leaked.
///
/// The test runs on a current-thread runtime and a reload is synchronous, so each reload yields
/// afterwards. That lets the server's tasks handle the close between reloads instead of only after
/// the last one.
#[tokio::test]
async fn a_tunnel_abandoned_during_a_reload_storm_still_closes_its_target() {
    let server = TestServer::start().await;
    let (target, mut ended) = spawn_end_reporting_target().await;
    let mut client = H3Client::connect(&server).await;

    // This target only reads and reports how its connection ended, so the write below is one-way:
    // it exists to make the tunnel a live transfer rather than a freshly opened one.
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    stream
        .send_data(Bytes::from_static(b"in flight"))
        .await
        .expect("send through the tunnel");

    // The connection goes away with the tunnel still open, in the middle of a run of reloads.
    server.rewrite_config(&format!("[limits]\nmax_streams_bidi = 32\n{ALLOW_PRIVATE}"));
    server.reload().expect("the reload before the abandonment");
    drop(stream);
    drop(client);
    for round in 0..STORM_ROUNDS {
        server
            .reload()
            .unwrap_or_else(|error| panic!("round {round} after the abandonment: {error:#}"));
        tokio::task::yield_now().await;
    }

    tokio::time::timeout(TIMEOUT, ended.recv())
        .await
        .expect("the abandoned target socket must be closed, not leaked")
        .expect("close notification");

    // And the server is still serving, on the configuration the storm left.
    let mut afterwards = H3Client::connect(&server).await;
    assert_eq!(
        respond_to(&mut afterwards, connect_request(&target.to_string()))
            .await
            .status,
        Status::OK,
        "the server must still serve after an abandonment crossed with a reload storm"
    );
}

/// A gate name with an empty label is refused at reload, not held unmatchably.
///
/// A name with an empty label can never match a ClientHello, and the D106 coverage check cannot see
/// it, so validation refuses it (`names::root_relative`).
#[tokio::test]
async fn a_reloaded_gate_name_with_an_empty_label_is_refused() {
    let mut server = TestServer::start_with(GATE_LOCALHOST).await;

    server.rewrite_config(
        "[security]\nallow_private_networks = true\nexpected_sni = [\"local..host\"]\n",
    );
    let error = server
        .reload()
        .expect_err("a name with an empty label must be refused");
    let message = format!("{error:#}");
    assert!(
        message.contains("security.expected_sni[0]") && message.contains("empty label"),
        "the refusal must name the entry and say what is wrong with it: {message}"
    );

    // The refusal left the gate where it was, so the name the certificate covers still opens a
    // connection. A reload that had applied would have made this time out with nothing on the wire,
    // which is the failure being prevented.
    let client = H3Client::connect(&server).await;
    drop(client);

    server.shutdown();
    server.wait_until_stopped(STOP_TIMEOUT).await;
}

/// A reloaded name the certificate cannot prove draws the D106 warning.
///
/// One name the certificate covers and one it does not, both spelled with the trailing root dot a
/// client may or may not send. The uncovered one has to be reported, because a gate that admits a
/// name no certificate covers refuses the handshake at TLS and the operator has nothing else to go
/// on; the covered one must be silent, or a configuration written the absolute way draws a warning
/// it does not deserve.
///
/// Not a red proof of the trailing-dot helper. `rustls::pki_types::ServerName` parses `localhost.`
/// and matches it against the certificate itself, so for every name that passes validation the
/// coverage check reads the same either way; what the helper closes is the two-dot form, and that
/// is refused at validation now.
#[tokio::test]
async fn a_reloaded_name_the_certificate_cannot_prove_draws_the_warning() {
    let mut server = TestServer::start_with(GATE_LOCALHOST).await;

    server.rewrite_config(
        "[security]\nallow_private_networks = true\n\
         expected_sni = [\"localhost.\", \"porxy.example.\"]\n",
    );
    let (result, logs) = reload_capturing_logs(&server);
    result.expect("the reload itself is valid; the names are only warned about");

    assert_eq!(
        logs.matches("does not cover").count(),
        1,
        "exactly one of the two names is uncovered; log was:\n{logs}"
    );
    assert!(
        logs.contains("porxy.example."),
        "the warning must name the entry as the operator wrote it; log was:\n{logs}"
    );

    server.shutdown();
    server.wait_until_stopped(STOP_TIMEOUT).await;
}

/// A rewritten configuration keeps the `[log]` keys the server started with.
///
/// A harness check: `rewrite_config` once dropped them, so a test that started a server with
/// `start_with_log` and then reloaded it lost those keys without being told.
#[tokio::test]
async fn a_rewritten_config_keeps_the_log_keys_the_server_started_with() {
    let server = TestServer::start_with_log(ALLOW_PRIVATE, "keylog = true\n").await;

    server.rewrite_config(ALLOW_PRIVATE);

    let text = std::fs::read_to_string(server.dir().join("config.toml")).expect("the config");
    assert!(
        text.contains("keylog = true"),
        "the rewritten config dropped the [log] keys; it was:\n{text}"
    );
}

/// `[server] obfuscation_key` is a startup key: a reload that sets, removes or replaces it is
/// accepted, keeps the key the socket was built with, and says so without writing either key. A
/// reload that keeps it says nothing. After each reload a plain client and a `bauta` with the
/// original key are both served.
#[tokio::test]
async fn a_reload_cannot_change_the_obfuscation_key() {
    use common::bauta::{
        OBFUSCATION_KEY, OTHER_OBFUSCATION_KEY, config_text, obfuscation, start_bauta_with,
        tcp_connect, with_obfuscation,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let server =
        TestServer::start_with(&format!("{}{ALLOW_PRIVATE}", obfuscation(OBFUSCATION_KEY))).await;
    let warning = "server.obfuscation_key changed, but a reload cannot change the key";

    for (extra, warned, configured) in [
        (obfuscation(OBFUSCATION_KEY), false, true),
        (obfuscation(OTHER_OBFUSCATION_KEY), true, true),
        (String::new(), true, false),
    ] {
        server.rewrite_config(&format!("{extra}{ALLOW_PRIVATE}"));
        let (reloaded, logs) = reload_capturing_logs(&server);
        reloaded.expect("a startup-only key is not a reason to refuse a whole reload");
        let line = logs.lines().find(|line| line.contains(warning));
        assert_eq!(line.is_some(), warned, "{extra}: {logs}");
        if let Some(line) = line {
            assert!(line.contains("WARN"), "{line}");
            assert!(line.contains("bound=true"), "{line}");
            assert!(line.contains(&format!("configured={configured}")), "{line}");
        }
        assert!(!logs.contains(OBFUSCATION_KEY), "{logs}");
        assert!(!logs.contains(OTHER_OBFUSCATION_KEY), "{logs}");

        // A plain client is served as before.
        let mut client = H3Client::connect(&server).await;
        let target = spawn_echo_target().await;
        let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
        echoes(&mut stream, b"after the reload").await;

        // So is a `bauta` with the key the server started with.
        let text = config_text(server.addr, &server.ca, "unused", "127.0.0.1:0");
        let bauta = start_bauta_with(
            common::TempDir::new("bauta-reload"),
            &with_obfuscation(&text, OBFUSCATION_KEY),
        )
        .await;
        let mut tunnel = tcp_connect(&bauta, target).await;
        tunnel.write_all(b"masked").await.expect("write");
        let mut back = [0; 6];
        tokio::time::timeout(TIMEOUT, tunnel.read_exact(&mut back))
            .await
            .expect("the echo must arrive")
            .expect("read the echo");
        assert_eq!(&back, b"masked", "{extra}");
    }
}

/// The `configuration reloaded` line (`aie853ib`) reports both `expected_sni` and `session_auth`
/// whenever a reload changes or clears them.
#[tokio::test]
async fn a_reload_line_reports_expected_sni_and_session_auth() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;

    server.rewrite_config(&format!("session_auth = true\n{GATE_LOCALHOST}"));
    let (reloaded, logs) = reload_capturing_logs(&server);
    reloaded.expect("reload enabling expected_sni and session_auth applies");
    let line = reloaded_line(&logs);
    assert!(
        line.contains("expected_sni=[\"localhost\"]") && line.contains("session_auth=true"),
        "reload line must report enabled expected_sni and session_auth: {line}"
    );

    server.rewrite_config(ALLOW_PRIVATE);
    let (reloaded, logs) = reload_capturing_logs(&server);
    reloaded.expect("reload clearing expected_sni and session_auth applies");
    let line = reloaded_line(&logs);
    assert!(
        line.contains("expected_sni=[]") && line.contains("session_auth=false"),
        "reload line must report cleared expected_sni and session_auth: {line}"
    );
}
