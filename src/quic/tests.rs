use super::*;
use std::sync::atomic::AtomicU64;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::quicapi::crypto::QuicServerConfig;

/// How long a thread blocked on the swap is given to prove it is blocked.
///
/// Nothing in the green direction depends on it: a reload waiting for the
/// lock waits for as long as the test holds it. It is there for the red
/// direction, where a reload that does not take the lock has to have
/// finished before the assertions run, and parsing a configuration file and
/// a certificate is milliseconds.
const SETTLE: Duration = Duration::from_millis(300);

/// A bound server, and the files it was built from so a reload has
/// something new to read.
struct Bound {
    server: Server,
    config_path: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    /// Removes the files above when the test ends.
    _dir: ScratchDir,
}

/// A directory that is removed with everything in it when dropped.
///
/// A field of its own rather than `Drop for Bound`, so a test may still
/// move the server out of a [`Bound`].
struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        // A failure leaves a directory behind and nothing else, so it is
        // not worth failing a test over.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Writes a configuration file naming `cert` and `key`, with `extra` after
/// the `[server]` keys.
fn write_config(path: &Path, cert: &Path, key: &Path, extra: &str) {
    std::fs::write(
        path,
        format!(
            "[server]\nlisten = \"127.0.0.1:0\"\ncert = {:?}\nkey = {:?}\n{extra}",
            cert.display().to_string(),
            key.display().to_string(),
        ),
    )
    .expect("write the configuration file");
}

/// Binds a real endpoint on an ephemeral loopback port.
///
/// The reload race is between [`Server::drain`] and
/// [`ReloadHandle::reload`], and both of those are methods on the real
/// thing, so the test drives the real thing: a certificate on disk, a
/// configuration file `reload` can re-read, and an endpoint whose server
/// configuration those two write.
fn bound_server(extra: &str) -> Bound {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("a self-signed certificate");

    // Distinct per call, not per instant: two tests minting in the same
    // microsecond would otherwise share a directory.
    static MINTED: AtomicU64 = AtomicU64::new(0);
    let serial = MINTED.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("volto-quic-test-{}-{serial}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create the directory");
    let dir = ScratchDir(dir);

    let cert = dir.0.join("cert.pem");
    let key = dir.0.join("key.pem");
    std::fs::write(&cert, issued.cert.pem()).expect("write the certificate");
    std::fs::write(&key, issued.signing_key.serialize_pem()).expect("write the key");

    let config_path = dir.0.join("config.toml");
    write_config(&config_path, &cert, &key, extra);
    let config = Config::load(&config_path).expect("the test configuration loads");

    Bound {
        server: Server::bind(Arc::new(config)).expect("bind the test endpoint"),
        config_path,
        cert,
        key,
        _dir: dir,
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

/// The grading the closing line logs by: four endings are routine, the
/// rest warn.
#[test]
fn routine_endings_are_graded_as_such() {
    use h3api::{Code, ConnectionError, Violation};
    assert_eq!(
        graded(ConnectionError::Timeout).ok(),
        Some(CloseReason::Idle)
    );
    for code in [Code::new(0), Code::H3_NO_ERROR] {
        assert_eq!(
            graded(ConnectionError::ApplicationClose { code }).ok(),
            Some(CloseReason::PeerClosed),
            "{code}"
        );
    }
    // The transport's own NO_ERROR is the same goodbye, whatever phrase
    // the peer wrote beside it (RFC 9000 §20.1).
    let transport =
        quicapi::transport_closed(quicapi::TransportErrorCode::NO_ERROR, "shutting down");
    assert_eq!(
        graded(ConnectionError::from(transport)).ok(),
        Some(CloseReason::PeerClosed)
    );
    // A close this endpoint makes with nothing to report is graded with
    // the idle timeout it stands in for, not with the violations (D76).
    let quiet = Violation::connection(Code::H3_NO_ERROR, "no request within the timeout");
    assert_eq!(
        graded(ConnectionError::Local(quiet)).ok(),
        Some(CloseReason::Idle)
    );
}

#[test]
fn a_reported_problem_still_warns() {
    use h3api::{Code, ConnectionError, Violation};
    assert!(
        graded(ConnectionError::ApplicationClose {
            code: Code::new(42)
        })
        .is_err()
    );
    // A violation is still a violation, whatever its code says about us.
    let violation = Violation::connection(
        Code::H3_FRAME_UNEXPECTED,
        "a frame that may not appear here",
    );
    assert!(graded(ConnectionError::Local(violation)).is_err());
    assert!(
        graded(ConnectionError::Transport(
            quicapi::ConnectionError::LocallyClosed
        ))
        .is_err()
    );
    // A transport close with any code but NO_ERROR is the peer's QUIC
    // stack reporting a problem.
    let transport = quicapi::transport_closed(quicapi::TransportErrorCode::PROTOCOL_VIOLATION, "");
    assert!(graded(ConnectionError::from(transport)).is_err());
}

/// Connections accepted under one configuration generation share its
/// credentials and destination rules, and a reload's generation gets its
/// own.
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
/// `Server::drain` asks for it, so a `SIGHUP` raising the key raises the
/// drain, and with it the exit bound, only while the read is of the live
/// configuration.
#[tokio::test]
async fn a_reload_moves_the_grace_the_exit_is_bounded_by() {
    let bound = bound_server("");
    assert_eq!(
        bound.server.shutdown_grace(),
        Duration::from_secs(crate::config::DEFAULT_SHUTDOWN_GRACE),
        "the grace the process started on"
    );

    write_config(
        &bound.config_path,
        &bound.cert,
        &bound.key,
        "shutdown_grace = 300\n",
    );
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

/// A reload that has not got the swap yet has applied none of its writes.
///
/// The three are the SNI gate's list, the [`Live`] slot an accept reads and
/// the endpoint's own copy. Under the swap they are one step against the
/// drain, and the slot is one value, which is what D22 means by no
/// half-applied state. The endpoint's copy has no getter, so the test reads
/// the other two.
#[tokio::test]
async fn a_reload_applies_none_of_its_writes_before_it_has_the_swap() {
    let bound = bound_server(
        "[limits]\nmax_streams_bidi = 64\n\
             [security]\nexpected_sni = [\"localhost\"]\n",
    );
    write_config(
        &bound.config_path,
        &bound.cert,
        &bound.key,
        "[limits]\nmax_streams_bidi = 32\n\
             [security]\nexpected_sni = [\"other.example\"]\n",
    );
    let before = bound.server.live();

    let swapping = bound.server.swap.hold();
    let reloading =
        reload_on_another_thread(bound.server.reload_handle(), bound.config_path.clone());

    assert_eq!(
        bound.server.config().limits.max_streams_bidi,
        64,
        "a reload waiting for the swap must not have replaced the live configuration"
    );
    assert!(
        Arc::ptr_eq(&bound.server.live(), &before),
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

    drop(swapping);
    reloading
        .join()
        .expect("the reload thread")
        .expect("the reload applies once the swap is free");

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

/// A `quinn::Incoming` stand-in that needs no peer on the other end.
///
/// Records the `quinn::ServerConfig` it was accepted with, the argument
/// `accept_on_one_generation` states.
struct Arriving(Arc<Mutex<Option<Arc<quicapi::ServerConfig>>>>);

impl Arriving {
    /// A stand-in, and the slot it writes what it was handed into.
    fn new() -> (Self, Arc<Mutex<Option<Arc<quicapi::ServerConfig>>>>) {
        let recorded = Arc::new(Mutex::new(None));
        (Self(recorded.clone()), recorded)
    }
}

impl AcceptWith for Arriving {
    type Accepted = std::future::Ready<()>;

    fn accept_with(self, server_config: Arc<quicapi::ServerConfig>) -> Self::Accepted {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(server_config);
        std::future::ready(())
    }
}

/// An accept takes both halves of what a connection runs on from one
/// generation, the one a reload installed, and does not wait on the swap.
///
/// The `Arc::ptr_eq` pair pins that the configuration the accept states is
/// the one in the slot, not the one quinn-proto pinned to the `Incoming`
/// (D22). The swap is held throughout: only a reload and the drain take it.
#[tokio::test]
async fn an_accept_takes_both_halves_from_one_generation() {
    let bound = bound_server("[limits]\nmax_streams_bidi = 64\n");
    write_config(
        &bound.config_path,
        &bound.cert,
        &bound.key,
        "[limits]\nmax_streams_bidi = 32\n",
    );
    bound
        .server
        .reload_handle()
        .reload(&bound.config_path)
        .expect("the reload succeeds");
    let live = bound.server.live();

    let _swapping = bound.server.swap.hold();
    let (arriving, accepted_with) = Arriving::new();
    let (generation, _accepted) = bound.server.accept_on_one_generation(arriving);

    assert_eq!(generation.config.limits.max_streams_bidi, 32);
    assert!(Arc::ptr_eq(&generation, &live.generation));
    let handed = accepted_with
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .expect("the accept states a server configuration");
    assert!(
        Arc::ptr_eq(&handed, &live.quic),
        "the accept must state the server configuration of the same generation"
    );
}

/// A reload cannot re-open the listener the drain has just closed.
///
/// D22: "a listener that `drain` has just closed must not be reopened".
/// `reload` reads the shutdown latch and then writes, so before the swap a
/// `SIGTERM` landing between the two put the endpoint back to accepting
/// handshakes for the whole grace period, with quinn's unaccepted
/// `Incoming` queue growing behind it. The sequential case is
/// `it_reload::a_reload_during_the_shutdown_drain_is_refused`; this is the
/// racing one, made deterministic by holding the swap the drain holds.
#[tokio::test]
async fn a_reload_racing_the_drain_cannot_reopen_the_listener() {
    let bound = bound_server("[limits]\nmax_streams_bidi = 64\n");
    write_config(
        &bound.config_path,
        &bound.cert,
        &bound.key,
        "[limits]\nmax_streams_bidi = 32\n",
    );
    let before = bound.server.live();

    let swapping = bound.server.swap.hold();
    let reloading =
        reload_on_another_thread(bound.server.reload_handle(), bound.config_path.clone());

    // What `Server::drain` does under this same guard, in its order.
    bound.server.endpoint.set_server_config(None);
    bound.server.trigger.fire();
    drop(swapping);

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

/// A socket whose every receive fails with an error other than
/// `ConnectionReset`, the one error quinn's endpoint driver does not end on.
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

/// An endpoint whose driver ends on a receive error stops the accept loop,
/// and `run` says so rather than reporting a shutdown.
///
/// The receive error is the real one: the endpoint is moved onto a socket
/// whose receive fails, so quinn's driver returns the error, its `Drop`
/// marks the driver lost and `accept` returns `None`. The trigger is never
/// fired. Before D124 `run` returned the same `()` for this as for a
/// shutdown, and the process exited with status 0.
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

/// [`loopback_pair`] on quinn's default transport parameters, which is
/// what the tests in `h3` and `tunnel` need.
pub(crate) async fn default_loopback_pair() -> (quicapi::Connection, quicapi::Connection) {
    loopback_pair(quicapi::TransportConfig::default()).await
}

/// A QUIC connection over the loopback whose server side uses `transport`,
/// returned as the client's side and the server's.
///
/// For the tests here and in `congestion` and `tunnel` that need a real
/// connection.
pub(crate) async fn loopback_pair(
    transport: quicapi::TransportConfig,
) -> (quicapi::Connection, quicapi::Connection) {
    let (server_config, client_config) = loopback_configs(transport);
    let bind = "127.0.0.1:0".parse().expect("bind address");
    let server = quicapi::Endpoint::server(server_config, bind).expect("server endpoint");
    let addr = server.local_addr().expect("local address");
    let mut client = quicapi::Endpoint::client(bind).expect("client endpoint");
    client.set_default_client_config(client_config);

    // Both sides have to be driven for either handshake to finish.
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

/// A server configuration on a fresh self-signed certificate for `localhost`,
/// whose transport is `transport`, and a client configuration that trusts it.
/// Both speak `h3`.
///
/// The certificate is generated here rather than taken from `tests/common`,
/// which the lib target cannot reach.
pub(crate) fn loopback_configs(
    transport: quicapi::TransportConfig,
) -> (quicapi::ServerConfig, quicapi::ClientConfig) {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate a self-signed certificate");
    let certificate = issued.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(issued.signing_key.serialize_der().into());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .expect("certificate and key");
    server_crypto.alpn_protocols = vec![b"h3".to_vec()];
    let mut server_config = quicapi::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_crypto).expect("quic tls"),
    ));
    server_config.transport_config(Arc::new(transport));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("trust the certificate");
    let mut client_crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![b"h3".to_vec()];
    let client_config = quicapi::ClientConfig::new(Arc::new(
        quicapi::crypto::QuicClientConfig::try_from(client_crypto).expect("quic tls"),
    ));
    (server_config, client_config)
}

/// The retarget of the plain datapath, and the socket it binds. macOS only,
/// as a server named by a host name is.
#[cfg(target_os = "macos")]
mod plain_retarget {
    use super::*;

    fn index(name: &str) -> NonZeroU32 {
        interface_index(name).expect("an interface")
    }

    /// An interface of this host other than `lo0`. Binding a socket to it
    /// needs no address on it, and the test sends nothing.
    fn another_interface() -> NonZeroU32 {
        let lo0 = index("lo0").get();
        nix::net::if_::if_nameindex()
            .expect("the list of interfaces")
            .iter()
            .map(|interface| interface.index())
            .find(|&index| index != lo0)
            .and_then(NonZeroU32::new)
            .expect("a second interface")
    }

    /// A new socket has a new local address: a new port, or the other family
    /// for a change of family. So a local address that stays the same is a
    /// socket that stayed. The server's address alone does not matter to a
    /// plain socket.
    #[tokio::test]
    async fn the_socket_is_replaced_when_the_family_or_the_interface_changes() {
        let endpoint = ClientEndpoint {
            endpoint: quicapi::Endpoint::client("0.0.0.0:0".parse().expect("an address"))
                .expect("an endpoint"),
            sockets: ClientSockets::new(None).expect("a runtime"),
            carrier: Carrier::Socket(std::sync::Mutex::new(Binding {
                ipv6: false,
                interface: None,
            })),
        };
        let (lo0, other) = (index("lo0"), another_interface());
        let v4 = |last| SocketAddr::from(([127, 0, 0, last], 443));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let mut before = endpoint.local_addr().expect("the local address");
        for (remote, interface, replaced) in [
            (v4(1), lo0, true),
            (v4(1), lo0, false),
            (v4(2), lo0, false),
            (v6, lo0, true),
            (v6, lo0, false),
            (v6, other, true),
            (v4(1), other, true),
            (v4(1), lo0, true),
        ] {
            let target = Target {
                remote,
                interface: Some(interface),
            };
            endpoint.retarget(target).await.expect("the retarget");
            let after = endpoint.local_addr().expect("the local address");
            assert_eq!(after.is_ipv6(), remote.is_ipv6(), "{after}");
            assert_eq!(
                after != before,
                replaced,
                "{target:?}: {before} then {after}"
            );
            before = after;
        }
    }

    /// The socket a retarget uses is bound to its interface, and one of IPv6
    /// takes IPv6 only.
    #[test]
    fn the_new_socket_is_bound_to_its_interface() {
        let lo0 = index("lo0");
        let v4 = client_socket(false, Some(lo0)).expect("a socket");
        let v4 = socket2::SockRef::from(&v4);
        assert_eq!(v4.device_index_v4().expect("IP_BOUND_IF"), Some(lo0));

        let v6 = client_socket(true, Some(lo0)).expect("a socket");
        let v6 = socket2::SockRef::from(&v6);
        assert_eq!(v6.device_index_v6().expect("IPV6_BOUND_IF"), Some(lo0));
        assert!(v6.only_v6().expect("IPV6_V6ONLY"));

        let unbound = client_socket(false, None).expect("a socket");
        let unbound = socket2::SockRef::from(&unbound);
        assert_eq!(unbound.device_index_v4().expect("IP_BOUND_IF"), None);
    }
}
