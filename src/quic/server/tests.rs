use super::*;

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::Poll;

use crate::config::tests::Minted;

/// How long a thread blocked on the slot's lock is given to prove it is blocked.
///
/// Nothing in the green direction depends on it: a reload waiting for the lock waits for as long as
/// the test holds it. It is there for the red direction, where a reload that does not take the lock
/// has to have finished before the assertions run, and parsing a configuration file and a
/// certificate is milliseconds.
const SETTLE: Duration = Duration::from_millis(300);

/// A bound server, and the files it was built from so a reload has something new to read.
struct Bound {
    server: Server,
    config_path: PathBuf,
    /// The certificate and key, in the directory that also holds the configuration file and is
    /// removed when the test ends.
    minted: Minted,
}

impl Bound {
    /// Rewrites the configuration file, with `extra` after the `[server]` keys.
    fn rewrite(&self, extra: &str) {
        write_config(&self.config_path, &self.minted, extra);
    }
}

/// Writes a configuration file naming the certificate and key of `minted`, with `extra` after the
/// `[server]` keys.
fn write_config(path: &Path, minted: &Minted, extra: &str) {
    std::fs::write(
        path,
        format!(
            "[server]\nlisten = \"127.0.0.1:0\"\ncert = {:?}\nkey = {:?}\n{extra}",
            minted.cert.display().to_string(),
            minted.key.display().to_string(),
        ),
    )
    .expect("write the configuration file");
}

/// Binds a real endpoint on an ephemeral loopback port.
///
/// The reload race is between [`Server::drain`] and [`ReloadHandle::reload`], and both of those are
/// methods on the real thing, so the test drives the real thing: a certificate on disk, a
/// configuration file `reload` can re-read, and an endpoint whose server configuration those two
/// write.
fn bound_server(extra: &str) -> Bound {
    let minted = Minted::new(&["localhost"], &rcgen::PKCS_ECDSA_P256_SHA256);
    let config_path = minted.dir.join("config.toml");
    write_config(&config_path, &minted, extra);
    let config = Config::load(&config_path).expect("the test configuration loads");

    Bound {
        server: Server::bind(Arc::new(config)).expect("bind the test endpoint"),
        config_path,
        minted,
    }
}

/// A test server leaves no files behind once it is dropped.
#[tokio::test]
async fn a_bound_server_removes_its_files_when_dropped() {
    let bound = bound_server("");
    let dir = bound
        .config_path
        .parent()
        .expect("the configuration file has a directory")
        .to_owned();
    assert!(dir.exists(), "{} holds the test files", dir.display());
    drop(bound);
    assert!(
        !dir.exists(),
        "{} is left behind after the test",
        dir.display()
    );
}

/// A peer that has not authenticated has one configured idle timeout to finish its handshake, for
/// any value the file sets.
///
/// `a_quic_handshake_that_never_completes_gives_its_slot_back` in `tests/it_handshake.rs` shows
/// from outside that a deadline exists and frees the slot, but its bound passes a deadline of up to
/// about 4 s. The value is held here, where no clock is involved.
#[test]
fn the_handshake_deadline_is_the_configured_idle_timeout() {
    for seconds in [1, 13] {
        let limits = Limits {
            max_idle_timeout: seconds,
            ..Limits::default()
        };
        assert_eq!(
            handshake_deadline(&limits),
            Duration::from_secs(seconds),
            "max_idle_timeout = {seconds}"
        );
    }
}

/// Starts a reload on its own thread, and answers when it has begun.
fn reload_on_another_thread(
    handle: ReloadHandle,
    path: PathBuf,
) -> std::thread::JoinHandle<Result<Arc<Config>>> {
    let (started, has_started) = std::sync::mpsc::channel();
    let reloading = std::thread::spawn(move || {
        started.send(()).expect("announce the reload");
        handle.reload(&path)
    });
    has_started.recv().expect("the reload thread started");
    std::thread::sleep(SETTLE);
    reloading
}

/// Connections accepted under one configuration generation share its credentials and destination
/// rules, and a reload's generation gets its own.
#[tokio::test]
async fn a_generation_is_built_once_and_a_reload_builds_the_next() {
    let bound = bound_server("");
    let first = bound.server.live().generation.clone();
    let again = bound.server.live().generation.clone();
    assert!(Arc::ptr_eq(&first, &again), "one generation, one value");

    bound
        .server
        .reload_handle()
        .reload(&bound.config_path)
        .expect("the reload succeeds");
    let next = bound.server.live().generation.clone();
    assert!(!Arc::ptr_eq(&first, &next), "a reload builds the next one");
}

/// The grace a reload raises is the grace the exit bound gets.
///
/// `Server::drain` asks for it, so a `SIGHUP` raising the key raises the drain, and with it the
/// exit bound, only while the read is of the live configuration.
#[tokio::test]
async fn a_reload_moves_the_grace_the_exit_is_bounded_by() {
    let bound = bound_server("");
    assert_eq!(
        bound.server.shutdown_grace(),
        Duration::from_secs(crate::config::DEFAULT_SHUTDOWN_GRACE),
        "the grace the process started on"
    );

    bound.rewrite("shutdown_grace = 300\n");
    bound
        .server
        .reload_handle()
        .reload(&bound.config_path)
        .expect("the raised grace reloads");

    assert_eq!(
        bound.server.shutdown_grace(),
        Duration::from_secs(300),
        "the grace in force after the reload"
    );
}

/// Every reload of a file that changes each startup-only key warns about each of them, the second
/// as much as the first, so the comparison is with the bound configuration and not the live one.
#[tokio::test]
async fn a_startup_only_key_is_warned_about_on_every_reload_that_changes_it() {
    let bound = bound_server("");
    std::fs::write(
        &bound.config_path,
        format!(
            "[server]\nlisten = \"127.0.0.1:1\"\ncert = {:?}\nkey = {:?}\n\
             obfuscation_key = {:?}\nfec = true\n\
             [limits]\nsocket_recv_buffer = 1048576\nsocket_send_buffer = 1048576\n",
            bound.minted.cert.display().to_string(),
            bound.minted.key.display().to_string(),
            crate::config::tests::OBFUSCATION_KEY,
        ),
    )
    .expect("write the configuration file");
    let handle = bound.server.reload_handle();

    for reload in [1, 2] {
        let logged = crate::logfmt::captured("warn", || {
            handle
                .reload(&bound.config_path)
                .expect("the reload applies");
        });
        for (log_id, lines) in [
            ("amplq5bv", 1),
            ("q3vx8n2d", 1),
            ("c7nw2ref", 1),
            ("om0np2q6", 2),
        ] {
            assert_eq!(
                logged.matches(log_id).count(),
                lines,
                "reload {reload}, {log_id}: {logged}"
            );
        }
    }
}

/// A reload that has not got the slot's lock yet has applied none of its writes.
///
/// The three are the SNI gate's list, the [`Live`] slot an accept reads and the endpoint's own
/// copy. Under the lock they are one step against the drain and against an accept, which is what
/// D22 means by no half-applied state. The endpoint's copy has no getter, so the test reads the
/// other two, the slot through the guard it holds.
#[tokio::test]
async fn a_reload_applies_none_of_its_writes_before_it_has_the_swap() {
    let bound = bound_server(
        "[limits]\nmax_streams_bidi = 64\n\
             [security]\nexpected_sni = [\"localhost\"]\n",
    );
    bound.rewrite(
        "[limits]\nmax_streams_bidi = 32\n\
             [security]\nexpected_sni = [\"other.example\"]\n",
    );
    let before = bound.server.live();

    let slot = bound.server.live.hold();
    let reloading =
        reload_on_another_thread(bound.server.reload_handle(), bound.config_path.clone());

    assert_eq!(
        slot.generation.config.limits.max_streams_bidi, 64,
        "a reload waiting for the lock must not have replaced the live configuration"
    );
    assert!(
        Arc::ptr_eq(&slot, &before),
        "nor the generation an accept reads"
    );
    assert!(
        bound.server.expected.current().names().accepts("localhost"),
        "nor the gate's list"
    );
    assert!(
        !bound
            .server
            .expected
            .current()
            .names()
            .accepts("other.example"),
        "nor the gate's list"
    );

    drop(slot);
    reloading
        .join()
        .expect("the reload thread")
        .expect("the reload applies once the lock is free");

    assert_eq!(bound.server.config().limits.max_streams_bidi, 32);
    assert!(
        bound
            .server
            .expected
            .current()
            .names()
            .accepts("other.example")
    );
    assert!(
        !Arc::ptr_eq(&bound.server.live().quic, &before.quic),
        "the reload replaces the server configuration an accept reads"
    );
}

/// A reload cannot re-open the listener the drain has just closed.
///
/// D22: "a listener that `drain` has just closed must not be reopened". `reload` reads the shutdown
/// latch and then writes, so without the lock a `SIGTERM` landing between the two would put the
/// endpoint back to accepting handshakes for the whole grace period, with quinn's unaccepted
/// `Incoming` queue growing behind it. The sequential case is
/// `it_reload::a_reload_during_the_shutdown_drain_is_refused`; this is the racing one, made
/// deterministic by holding the lock the drain holds.
#[tokio::test]
async fn a_reload_racing_the_drain_cannot_reopen_the_listener() {
    let bound = bound_server("[limits]\nmax_streams_bidi = 64\n");
    bound.rewrite("[limits]\nmax_streams_bidi = 32\n");
    let before = bound.server.live();

    let slot = bound.server.live.hold();
    let reloading =
        reload_on_another_thread(bound.server.reload_handle(), bound.config_path.clone());

    // What `Server::drain` does under this same guard, in its order.
    bound.server.endpoint.set_server_config(None);
    bound.server.trigger.fire();
    drop(slot);

    let error = reloading
        .join()
        .expect("the reload thread")
        .expect_err("a reload that resumes after the drain must be refused");
    assert!(
        format!("{error:#}").contains("shutting down"),
        "the refusal must say why: {error:#}"
    );
    assert_eq!(
        bound.server.config().limits.max_streams_bidi,
        64,
        "a refused reload changes nothing"
    );
    assert!(
        Arc::ptr_eq(&bound.server.live(), &before),
        "nor the generation an accept reads"
    );
}

/// A socket whose every receive fails with an error other than `ConnectionReset`, the one error
/// quinn's endpoint driver does not end on.
#[derive(Debug)]
struct FailingSocket(SocketAddr);

/// The poller [`FailingSocket`] hands out: the socket is always writable.
#[derive(Debug)]
struct AlwaysWritable;

impl quicapi::UdpPoller for AlwaysWritable {
    fn poll_writable(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl quicapi::AsyncUdpSocket for FailingSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quicapi::UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, _transmit: &quicapi::udp::Transmit) -> std::io::Result<()> {
        Ok(())
    }

    fn poll_recv(
        &self,
        _cx: &mut std::task::Context<'_>,
        _bufs: &mut [std::io::IoSliceMut<'_>],
        _meta: &mut [quicapi::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Err(std::io::Error::other("an injected receive failure")))
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.0)
    }
}

/// An endpoint whose driver ends on a receive error stops the accept loop, and `run` says so rather
/// than reporting a shutdown.
///
/// The receive error is the real one: the endpoint is moved onto a socket whose receive fails, so
/// quinn's driver returns the error, its `Drop` marks the driver lost and `accept` returns `None`.
/// The trigger is never fired. Before D124 `run` returned the same `()` for this as for a shutdown,
/// and the process exited with status 0.
#[tokio::test]
async fn a_lost_endpoint_ends_the_accept_loop_as_a_failure() {
    let bound = bound_server("");
    let server = Arc::new(bound.server);
    let addr = server.local_addr().expect("the bound address");

    let running = tokio::spawn({
        let server = server.clone();
        async move { server.run().await }
    });
    server
        .endpoint
        .rebind_abstract(Arc::new(FailingSocket(addr)))
        .expect("the endpoint takes the failing socket");

    let stopped = tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .expect("the accept loop must end once the driver is lost")
        .expect("the accept loop task");
    assert_eq!(stopped, Stopped::EndpointLost);
    assert!(
        !server.shutdown.is_fired(),
        "nothing fired the trigger, so this was not a shutdown"
    );
}

/// A fired trigger still ends the loop as a shutdown.
#[tokio::test]
async fn a_fired_trigger_ends_the_accept_loop_as_a_shutdown() {
    let bound = bound_server("shutdown_grace = 0\n");
    let server = Arc::new(bound.server);
    let running = tokio::spawn({
        let server = server.clone();
        async move { server.run().await }
    });
    server.trigger.fire();
    let stopped = tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .expect("the drain must end")
        .expect("the accept loop task");
    assert_eq!(stopped, Stopped::Shutdown);
}

/// A client on quinn's rustls provider that trusts the certificate in the PEM file `cert` alone.
fn client_trusting(cert: &Path) -> quicapi::ClientConfig {
    use rustls::pki_types::pem::PemObject as _;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_file(cert).expect("read the certificate"))
        .expect("trust the certificate");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    quicapi::ClientConfig::new(Arc::new(
        quicapi::crypto::QuicClientConfig::try_from(crypto).expect("quic tls"),
    ))
}

/// The server's side of one handshake from `client` to `bound`, taken as `serve` takes it, once
/// the handshake has ended and the connection has closed. A client whose handshake completes closes
/// the connection at once.
async fn ended_handshake(bound: &Bound, client: quicapi::ClientConfig) -> quicapi::Connection {
    let addr = bound.server.local_addr().expect("the server's address");
    let endpoint = quicapi::Endpoint::client("127.0.0.1:0".parse().expect("bind address"))
        .expect("client endpoint");
    let connecting = endpoint
        .connect_with(client, addr, "localhost")
        .expect("start connecting");
    let incoming = bound.server.endpoint.accept().await.expect("an arrival");
    let Ok((quic, handshaken)) = incoming.accept().expect("accepted").into_0rtt() else {
        panic!("`into_0rtt` succeeds on a server");
    };
    if let Ok(connection) = connecting.await {
        connection.close(0u32.into(), b"");
    }
    handshaken.await;
    tokio::time::timeout(Duration::from_secs(10), quic.closed())
        .await
        .expect("the connection closes");
    quic
}

/// A handshake that completed stays completed after the peer has closed the connection.
#[tokio::test]
async fn a_completed_handshake_stays_completed_after_the_peer_closes() {
    let bound = bound_server("");
    let quic = ended_handshake(&bound, client_trusting(&bound.minted.cert)).await;
    assert_eq!(
        quic.close_reason(),
        Some(quicapi::application_closed(0, ""))
    );
    assert!(completed(&quic).is_some());
}

/// A handshake the client refused never completed, although the server sent its Finished.
#[tokio::test]
async fn a_handshake_the_client_refused_never_completed() {
    let bound = bound_server("");
    let other = Minted::new(&["localhost"], &rcgen::PKCS_ECDSA_P256_SHA256);
    let quic = ended_handshake(&bound, client_trusting(&other.cert)).await;
    assert!(completed(&quic).is_none());
}
