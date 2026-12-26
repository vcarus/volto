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

/// The server's socket layers as `layered` builds them, over a stand-in for a kernel socket that
/// joins datagrams.
mod stack {
    use std::collections::VecDeque;
    use std::fmt;
    use std::io::{self, IoSliceMut};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Context, Waker};

    use super::*;
    use crate::fec::MAX_DATAGRAM;
    use crate::gate::{Names, Policy};
    use crate::quic::fec::TRAILER_LEN;
    use crate::quicapi::udp::{BATCH_SIZE, RecvMeta, Transmit};
    use crate::quicapi::{
        AsyncUdpSocket, ConnectionIdGenerator, HashedConnectionIdGenerator, UdpPoller,
    };
    use crate::tls::{EchKey, EchKeySet};

    const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);

    /// The most datagrams the stand-in joins into one buffer.
    const SEGMENTS: usize = 8;

    /// quinn's buffers over a socket that answers 1 segment: its default `max_udp_payload_size`.
    const QUINN: usize = 1472;

    /// A socket that records what it sends, and receives what a test queues as GRO joins it: in
    /// each buffer a run of up to [`SEGMENTS`] datagrams of one length, the last of which may be
    /// shorter, one buffer for each the caller passes. `polls` counts its receive calls.
    #[derive(Default)]
    struct Kernel {
        sent: Mutex<Vec<Vec<u8>>>,
        incoming: Mutex<VecDeque<Vec<u8>>>,
        polls: AtomicUsize,
    }

    impl fmt::Debug for Kernel {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Kernel")
        }
    }

    impl AsyncUdpSocket for Kernel {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unimplemented!("the test polls by hand")
        }

        fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
            assert_eq!(transmit.segment_size, None, "one datagram per transmit");
            self.sent
                .lock()
                .expect("the record")
                .push(transmit.contents.to_vec());
            Ok(())
        }

        fn poll_recv(
            &self,
            _: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            metas: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            self.polls.fetch_add(1, Ordering::Relaxed);
            let mut incoming = self.incoming.lock().expect("the queue");
            let mut count = 0;
            for (buf, meta) in bufs.iter_mut().zip(metas.iter_mut()) {
                let Some(first) = incoming.pop_front() else {
                    break;
                };
                let stride = first.len();
                let mut run = first;
                for joined in 1..SEGMENTS {
                    match incoming.front() {
                        Some(next)
                            if next.len() <= stride && run.len() + next.len() <= buf.len() =>
                        {
                            let next = incoming.pop_front().expect("the front");
                            let shorter = next.len() < stride;
                            run.extend_from_slice(&next);
                            if shorter || joined + 1 == SEGMENTS {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                assert!(run.len() <= buf.len(), "the buffer holds the run");
                buf[..run.len()].copy_from_slice(&run);
                *meta = RecvMeta {
                    addr: CLIENT,
                    len: run.len(),
                    stride,
                    ..RecvMeta::default()
                };
                count += 1;
            }
            if count == 0 {
                Poll::Pending
            } else {
                Poll::Ready(Ok(count))
            }
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SERVER)
        }

        fn max_receive_segments(&self) -> usize {
            SEGMENTS
        }
    }

    /// How many buffers [`Kernel`] fills with `datagrams`.
    fn buffers(datagrams: &[Vec<u8>]) -> usize {
        let mut buffers = 0;
        let mut rest = datagrams.iter().map(Vec::len).peekable();
        while let Some(stride) = rest.next() {
            buffers += 1;
            for joined in 1..SEGMENTS {
                match rest.peek() {
                    Some(&next) if next <= stride => {
                        rest.next();
                        if next < stride || joined + 1 == SEGMENTS {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
        buffers
    }

    /// `len` bytes of a short header addressed to `cid`, numbered `n` after it.
    fn short_header(len: usize, cid: &[u8], n: usize) -> Vec<u8> {
        let mut bytes = vec![0x41];
        bytes.extend_from_slice(cid);
        bytes.extend_from_slice(&u32::try_from(n).expect("fits").to_be_bytes());
        bytes.extend((0..len - bytes.len()).map(|i| (i * 7 + n).to_le_bytes()[0]));
        bytes
    }

    /// The layers of one stack.
    #[derive(Clone, Copy, Debug)]
    struct Case {
        /// The gate's policy on, as production runs it: an ECH key with `require_ech`.
        gate: bool,
        mask: bool,
        fec: bool,
        /// One flow registered, which the client frames every datagram for, with 8 repairs per
        /// burst of 32.
        flow: bool,
    }

    /// What a stack handed up: each call's entries, and what the client sent and the flows
    /// counted.
    struct Run {
        sent: Vec<Vec<u8>>,
        calls: Vec<Vec<Vec<u8>>>,
        repairs: usize,
        recovered: u64,
    }

    impl Run {
        /// Every entry in the order it went up, those of no bytes too.
        fn entries(&self) -> Vec<Vec<u8>> {
            self.calls.concat()
        }

        /// Every entry with bytes, in the order it went up.
        fn received(&self) -> Vec<Vec<u8>> {
            self.entries()
                .into_iter()
                .filter(|e| !e.is_empty())
                .collect()
        }
    }

    /// The client sends a datagram of each of `lengths` through the stack of `case`, the path
    /// loses the datagrams on the wire at `lost`, and a caller in quinn's place receives through
    /// `slots` buffers of [`QUINN`] bytes per call until the stack is pending.
    ///
    /// Each call asks the kernel at most once and gives at least one entry and at most `slots`,
    /// each a datagram alone from the client, and the kernel is asked once for each
    /// [`BATCH_SIZE`] buffers it fills, then once more for its `Pending`.
    async fn run(case: Case, slots: usize, lengths: &[usize], lost: &[usize]) -> Run {
        let keys = case
            .mask
            .then(|| Arc::new(obfuscation::Keys::derive(&[9; 32])));
        let flows = keys
            .as_ref()
            .filter(|_| case.fec)
            .map(|keys| Flows::new(keys.clone(), MAX_DATAGRAM + TRAILER_LEN));
        let assigned = flows
            .as_ref()
            .filter(|_| case.flow)
            .map(|flows| flows.assign().expect("a free number"));
        let kernel = Arc::new(Kernel::default());
        let policy = if case.gate {
            let key = Arc::new(EchKey::generate("public.example", 7, 0).expect("an ECH key"));
            Policy::new(Names::new(&[]), Some(Arc::new(EchKeySet::new(key))), true)
        } else {
            Policy::new(Names::new(&[]), None, false)
        };
        let (top, own) = layered(
            kernel.clone(),
            keys.as_ref(),
            flows,
            Expected::new(policy),
            Arc::default(),
        )
        .expect("the stack");
        assert_eq!(top.max_receive_segments(), 1);

        let wire = Arc::new(Kernel::default());
        let joined = assigned.as_ref().map(|assigned| {
            let keys = keys.clone().expect("the mask");
            let flows = Flows::new(keys, MAX_DATAGRAM + TRAILER_LEN);
            let joined = flows
                .join(assigned.number(), assigned.salt())
                .expect("the number");
            joined.set_peer(SERVER);
            joined.set_repairs(8);
            (flows, joined)
        });
        let client: Arc<dyn AsyncUdpSocket> = match &keys {
            None => wire.clone(),
            Some(keys) => Arc::new(obfuscation::Obfuscated::client(
                unbatch::unbatched(wire.clone()),
                keys.clone(),
                joined.as_ref().map(|(flows, _)| flows.clone()),
            )),
        };
        let cid = own.map_or_else(
            || vec![0x5a; 8],
            |key| HashedConnectionIdGenerator::from_key(key).generate_cid()[..].to_vec(),
        );
        let mut sent = Vec::new();
        for &len in lengths {
            let datagram = short_header(len, &cid, sent.len());
            client
                .try_send(&Transmit {
                    destination: SERVER,
                    ecn: None,
                    contents: &datagram,
                    segment_size: None,
                    src_ip: None,
                })
                .expect("the send");
            sent.push(datagram);
        }
        let repairs = joined.as_ref().map_or(0, |(_, joined)| {
            usize::try_from(joined.tally().counts().repairs_sent).expect("fits")
        });
        let on_wire: Vec<Vec<u8>> = std::mem::take(&mut *wire.sent.lock().expect("the record"))
            .into_iter()
            .enumerate()
            .filter_map(|(n, datagram)| (!lost.contains(&n)).then_some(datagram))
            .collect();
        assert_eq!(on_wire.len(), sent.len() + repairs - lost.len());
        let buffers = buffers(&on_wire);
        assert!(buffers < on_wire.len(), "the kernel joins datagrams");
        kernel.incoming.lock().expect("the queue").extend(on_wire);

        let mut storage = vec![0; QUINN * slots];
        let mut cx = Context::from_waker(Waker::noop());
        let mut calls = Vec::new();
        loop {
            let polls = kernel.polls.load(Ordering::Relaxed);
            let mut bufs: Vec<IoSliceMut<'_>> =
                storage.chunks_mut(QUINN).map(IoSliceMut::new).collect();
            let mut metas = vec![RecvMeta::default(); slots];
            let poll = top.poll_recv(&mut cx, &mut bufs, &mut metas);
            assert!(kernel.polls.load(Ordering::Relaxed) <= polls + 1);
            let Poll::Ready(count) = poll else {
                break;
            };
            let count = count.expect("the receive");
            assert!((1..=slots).contains(&count));
            let mut entries = Vec::new();
            for (meta, buf) in metas.iter().zip(&bufs).take(count) {
                assert_eq!(meta.stride, meta.len, "one datagram per entry");
                assert_eq!(meta.addr, CLIENT);
                entries.push(buf[..meta.len].to_vec());
            }
            calls.push(entries);
        }
        assert_eq!(
            kernel.polls.load(Ordering::Relaxed),
            buffers.div_ceil(BATCH_SIZE) + 1,
            "the kernel is asked once per full batch, then for its Pending"
        );
        let recovered = assigned
            .as_ref()
            .map_or(0, |assigned| assigned.tally().counts().recovered);
        Run {
            sent,
            calls,
            repairs,
            recovered,
        }
    }

    /// The callers: quinn's, and two that offer fewer buffers, so that what a call cannot take
    /// waits in a layer for the next.
    const SLOTS: [usize; 3] = [BATCH_SIZE, 5, 1];

    /// Every datagram the client sent comes up once and in order, each an entry of its own, and
    /// a repair as an entry of no bytes, through a gate off and a gate on, which walks the entries
    /// of no bytes too, and through callers of 32, 5 and 1 buffers.
    #[tokio::test]
    async fn joined_buffers_come_up_once_and_in_order_through_the_real_order() {
        // Runs of one length up to more than the kernel joins, some with a shorter last.
        let mut lengths = Vec::new();
        for run in 0..40 {
            let len = 100 + (run * 211) % 1300;
            for n in 0..=(run % 11) {
                lengths.push(if n == 9 { len / 2 + 20 } else { len });
            }
        }
        for gate in [false, true] {
            for (mask, fec, flow) in [
                (false, false, false),
                (true, false, false),
                (true, true, false),
                (true, true, true),
            ] {
                for slots in SLOTS {
                    let case = Case {
                        gate,
                        mask,
                        fec,
                        flow,
                    };
                    let run = run(case, slots, &lengths, &[]).await;
                    let what = format!("{case:?}, {slots} slots");
                    assert!(run.received() == run.sent, "{what}: each once and in order");
                    let empty = run.entries().iter().filter(|e| e.is_empty()).count();
                    assert_eq!(
                        empty, run.repairs,
                        "{what}: a repair is an entry of no bytes"
                    );
                    assert_eq!(run.repairs > 0, flow, "{what}: repairs with a flow");
                }
            }
        }
    }

    /// A burst of 32 sources whose last is longer than quinn's buffer, under 8 repairs, loses its
    /// fourth source on the path. Through the production stack, gate on, the over-long source is
    /// an entry of no bytes and the lost source comes up recovered, once, with every other source
    /// in order. Where a call holds more than one entry, the recovered source takes the slot the
    /// over-long source left, which comes before the first repair's; with one entry per call it
    /// takes the first repair's.
    #[tokio::test]
    async fn a_recovered_datagram_comes_up_through_the_stack_in_a_slot_left_empty() {
        const LOST: usize = 3;
        const LONG: usize = 31;
        let mut lengths = vec![600; 32];
        lengths[LONG] = QUINN + 8;
        let case = Case {
            gate: true,
            mask: true,
            fec: true,
            flow: true,
        };
        for slots in SLOTS {
            let run = run(case, slots, &lengths, &[LOST]).await;
            assert_eq!(run.recovered, 1, "{slots} slots");
            let mut expected: Vec<Vec<u8>> = run.sent[..LONG].to_vec();
            let mut received = run.received();
            assert_eq!(received.len(), expected.len(), "{slots} slots");
            received.sort();
            expected.sort();
            assert!(received == expected, "{slots} slots: each once");
            let in_order: Vec<&Vec<u8>> = run.sent[..LONG]
                .iter()
                .filter(|d| **d != run.sent[LOST])
                .collect();
            let received: Vec<Vec<u8>> = run.received();
            let arrived: Vec<&Vec<u8>> =
                received.iter().filter(|d| **d != run.sent[LOST]).collect();
            assert_eq!(arrived, in_order, "{slots} slots: in order");
            // On the wire the over-long source is 30th, the lost one missing, and the first
            // repair, which completes the recovery, 31st.
            let entries = run.entries();
            if slots.min(BATCH_SIZE) > 1 {
                assert_eq!(entries[30], run.sent[LOST], "{slots} slots");
            } else {
                assert!(entries[30].is_empty(), "{slots} slots");
                assert_eq!(entries[31], run.sent[LOST], "{slots} slots");
            }
        }
    }
}

/// The server's quinn configuration carries our limits on what quinn holds for connection attempts
/// the accept loop has not taken, and quinn's defaults, which the constants' comments quote, are
/// still the ones quoted.
///
/// quinn's `ServerConfig` has no getters, but its `Debug` prints these three fields.
#[tokio::test]
async fn quinns_limits_before_the_accept_are_ours() {
    use crate::quic::{UNACCEPTED_BUFFER, UNACCEPTED_BUFFER_TOTAL, UNACCEPTED_CONNECTIONS};

    let bound = bound_server("");
    let ours = format!("{:?}", bound.server.live().quic);
    let (default, _) = crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let default = format!("{default:?}");
    for (field, value, quinns) in [
        (
            "max_incoming",
            u64::try_from(UNACCEPTED_CONNECTIONS).expect("a count that fits"),
            65_536,
        ),
        ("incoming_buffer_size", UNACCEPTED_BUFFER, 10 << 20),
        (
            "incoming_buffer_size_total",
            UNACCEPTED_BUFFER_TOTAL,
            100 << 20,
        ),
    ] {
        assert!(
            ours.contains(&format!("{field}: {value},")),
            "the server sets {field} to {value}: {ours}"
        );
        assert!(
            default.contains(&format!("{field}: {quinns},")),
            "quinn's default {field} is no longer the {quinns} our comment quotes: {default}"
        );
    }
}

/// A TCP listener on the loopback that echoes what each connection sends, for the tunnels below.
async fn echo_target() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the echo target");
    let addr = listener.local_addr().expect("the echo target's address");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = socket.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    addr
}

/// A client's HTTP/3 connection to the server at `server`, which trusts `cert`.
async fn h3_client(
    server: SocketAddr,
    cert: &Path,
) -> (quicapi::Endpoint, crate::h3api::ClientConnection) {
    let endpoint = quicapi::Endpoint::client("127.0.0.1:0".parse().expect("bind address"))
        .expect("client endpoint");
    let quic = endpoint
        .connect_with(client_trusting(cert), server, "localhost")
        .expect("start connecting")
        .await
        .expect("the QUIC handshake");
    let h3 = crate::h3api::ClientConnection::handshake(
        quic,
        Duration::from_secs(5),
        10_000_000,
        Arc::default(),
        false,
    )
    .await
    .expect("the HTTP/3 handshake");
    (endpoint, h3)
}

/// A tunnel through `h3` to `target`: its sending and receiving halves.
async fn tunnel_to(
    h3: &crate::h3api::ClientConnection,
    target: SocketAddr,
) -> (crate::h3api::Writer, crate::h3api::Reader) {
    let (writer, pending) = h3
        .connect(&target.to_string(), &crate::h3api::Fields::new())
        .await
        .expect("send the CONNECT request");
    let response = pending.response().await.expect("the response");
    assert!(response.status.is_successful(), "{:?}", response.status);
    (writer, response.tunnel.expect("a 2xx carries the tunnel"))
}

/// Sends `bytes` zero bytes through the tunnel and reads them back from the echo target, within
/// five seconds. `Err` names the first failure.
async fn echo(
    writer: &mut crate::h3api::Writer,
    reader: &mut crate::h3api::Reader,
    bytes: usize,
) -> std::result::Result<(), String> {
    let exchange = async {
        let send = async {
            let mut left = bytes;
            while left > 0 {
                let chunk = left.min(16_384);
                let mut block = bytes::BytesMut::zeroed(crate::h3api::DATA_HEADER_ROOM + chunk);
                block[crate::h3api::DATA_HEADER_ROOM..].fill(0);
                writer
                    .send_data_in_place(block)
                    .await
                    .map_err(|error| format!("send: {error}"))?;
                left -= chunk;
            }
            Ok::<(), String>(())
        };
        let receive = async {
            let mut got = 0;
            while got < bytes {
                match reader.recv_data().await {
                    Ok(Some(data)) => got += data.len(),
                    Ok(None) => return Err(format!("the tunnel ended after {got} bytes")),
                    Err(error) => return Err(format!("receive: {error}")),
                }
            }
            Ok(())
        };
        tokio::try_join!(send, receive).map(drop)
    };
    tokio::time::timeout(Duration::from_secs(5), exchange)
        .await
        .map_err(|_| "no echo within five seconds".to_owned())?
}

/// The child's half of [`a_panic_in_the_controller_ends_one_connection_and_not_the_process`].
///
/// One connection carries a tunnel to an echo target. The next controller to end an ACK batch is
/// then armed to panic, and the tunnel carries more, so that the server's controller of that
/// connection panics inside quinn's connection driver. The child then writes on stdout what the
/// first connection saw and whether a second connection is served, each on a line of its own, and
/// the server's log lines at `volto=info`.
async fn controller_panic_child() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    tracing_subscriber::registry()
        .with(crate::config::parse_targets("volto=info").expect("volto=info filter"))
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(std::io::stdout),
        )
        .init();
    let target = echo_target().await;
    let bound = bound_server("[security]\nallow_private_networks = true\n");
    let server = Arc::new(bound.server);
    let addr = server.local_addr().expect("the bound address");
    tokio::spawn({
        let server = server.clone();
        async move { server.run().await }
    });

    let (_first_endpoint, first) = h3_client(addr, &bound.minted.cert).await;
    let (mut writer, mut reader) = tunnel_to(&first, target).await;
    echo(&mut writer, &mut reader, 100_000)
        .await
        .expect("the tunnel carries data before the fault");

    crate::congestion::fault::arm_next(crate::congestion::fault::Fault::OnEndAcks);
    let after = echo(&mut writer, &mut reader, 1_000_000).await;
    println!("PANIC-CHILD first tunnel after the fault: {after:?}");
    match tokio::time::timeout(Duration::from_secs(5), first.quic().closed()).await {
        Ok(quicapi::ConnectionError::ApplicationClosed(close)) => println!(
            "PANIC-CHILD first connection closed with {:#x} {:?}",
            close.error_code.into_inner(),
            close.reason
        ),
        other => println!("PANIC-CHILD first connection: {other:?}"),
    }

    let (_second_endpoint, second) = h3_client(addr, &bound.minted.cert).await;
    let (mut writer, mut reader) = tunnel_to(&second, target).await;
    match echo(&mut writer, &mut reader, 1_000_000).await {
        Ok(()) => println!("PANIC-CHILD second connection served"),
        Err(error) => println!("PANIC-CHILD second connection: {error}"),
    }
}

/// A panic in the congestion controller, which quinn's connection driver calls with the
/// connection's lock held, ends that one connection with H3_INTERNAL_ERROR and the server goes on
/// serving others (`congestion::guard`).
///
/// Before the boundary the child process aborted (status 6) within a second of the fault: the
/// panic poisoned the connection's mutex, the next lock of a task of the connection panicked on
/// it, and the drop of that task's `SendStream` locked it again during the unwind. The scenario
/// runs in a child process for that reason, so that a regression aborts the child and not the
/// suite.
#[test]
fn a_panic_in_the_controller_ends_one_connection_and_not_the_process() {
    if crate::congestion::fault::in_child() {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the child's runtime")
            .block_on(controller_panic_child());
        return;
    }
    let output = crate::congestion::fault::run_alone(
        "quic::server::tests::a_panic_in_the_controller_ends_one_connection_and_not_the_process",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let report = format!("--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}");
    assert!(output.status.success(), "{:?}\n{report}", output.status);
    assert!(
        stderr.contains("panicked at src/congestion/fault.rs"),
        "the panic hook printed the panic: {report}"
    );
    assert!(
        stdout.contains("PANIC-CHILD first connection closed with 0x102"),
        "the first connection ended with H3_INTERNAL_ERROR: {report}"
    );
    assert!(
        stdout.contains("log_id=\"pwvkbp0x\""),
        "the connection's task wrote its error line: {report}"
    );
    assert!(
        stdout.contains("PANIC-CHILD second connection served"),
        "the server went on: {report}"
    );
}

/// A UDP relay on the loopback between `server` and one client, the first address that sends to
/// it, which loses every datagram from the client while `cut` is set. Its address.
async fn cutting_relay(server: SocketAddr, cut: Arc<AtomicBool>) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind the relay");
    let address = socket.local_addr().expect("the relay's address");
    tokio::spawn(async move {
        let mut client = None;
        let mut datagram = vec![0; 65_536];
        while let Ok((length, from)) = socket.recv_from(&mut datagram).await {
            let to = if from == server {
                match client {
                    Some(client) => client,
                    None => continue,
                }
            } else {
                client = Some(from);
                if cut.load(Ordering::SeqCst) {
                    continue;
                }
                server
            };
            let _ = socket.send_to(&datagram[..length], to).await;
        }
    });
    address
}

/// A TCP listener on the loopback that, once `go` is notified, writes `bytes` zero bytes to the
/// first connection it accepts and then keeps that connection open.
async fn source_target(bytes: usize, go: Arc<tokio::sync::Notify>) -> SocketAddr {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the source target");
    let addr = listener.local_addr().expect("the source target's address");
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        go.notified().await;
        let _ = socket.write_all(&vec![0; bytes]).await;
        let mut sink = [0; 1024];
        while socket.read(&mut sink).await.is_ok_and(|read| read > 0) {}
    });
    addr
}

/// The child's half of [`the_close_after_a_controller_panic_is_not_held_by_data_in_flight`].
///
/// One connection, through a relay, carries a tunnel to a target that writes 600 kB when told. The
/// relay then loses everything the client sends, so the server receives no more ACKs: what it
/// sends from then on stays in flight, and the target's bytes beyond the window stay queued on the
/// stream. Once the client has read 100 kB, the next reading of a controller's window is armed to
/// panic. The server reads its window at its next attempt to send queued data, the probe timeout's
/// among them, so the controller fails with far more than two packets in flight and data queued.
/// The child writes on stdout how the client's connection ended, on a line of its own, and the
/// server's log lines at `volto=info`.
async fn held_close_child() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    tracing_subscriber::registry()
        .with(crate::config::parse_targets("volto=info").expect("volto=info filter"))
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(std::io::stdout),
        )
        .init();
    let go = Arc::new(tokio::sync::Notify::new());
    let target = source_target(600_000, go.clone()).await;
    let bound = bound_server("[security]\nallow_private_networks = true\n");
    let server = Arc::new(bound.server);
    let addr = server.local_addr().expect("the bound address");
    tokio::spawn({
        let server = server.clone();
        async move { server.run().await }
    });
    let cut = Arc::new(AtomicBool::new(false));
    let relay = cutting_relay(addr, cut.clone()).await;

    let (_endpoint, client) = h3_client(relay, &bound.minted.cert).await;
    let (_writer, mut reader) = tunnel_to(&client, target).await;
    cut.store(true, Ordering::SeqCst);
    go.notify_one();
    let read = tokio::time::timeout(Duration::from_secs(5), async {
        let mut got = 0;
        while got < 100_000 {
            match reader.recv_data().await {
                Ok(Some(data)) => got += data.len(),
                other => return Err(format!("after {got} bytes: {other:?}")),
            }
        }
        Ok(())
    })
    .await;
    println!("HELD-CLOSE read before the fault: {read:?}");

    crate::congestion::fault::arm_next(crate::congestion::fault::Fault::Window);
    match tokio::time::timeout(Duration::from_secs(5), client.quic().closed()).await {
        Ok(quicapi::ConnectionError::ApplicationClosed(close)) => println!(
            "HELD-CLOSE connection closed with {:#x}",
            close.error_code.into_inner()
        ),
        other => println!("HELD-CLOSE connection: {other:?}"),
    }
}

/// The CONNECTION_CLOSE after a controller panic reaches the peer while packets are in flight and
/// stream data is queued, a case nothing acknowledges any more: quinn checks the window before it
/// writes the close whenever the Data space has stream data to send, and a closed connection reads
/// no ACK. Without `congestion::silence::Failure::release_window` the failed window of two packets
/// holds the close, and the client learns of the end only at its idle timeout.
///
/// In a child process, because it arms the switch of `congestion::fault` for the whole process.
#[test]
fn the_close_after_a_controller_panic_is_not_held_by_data_in_flight() {
    if crate::congestion::fault::in_child() {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the child's runtime")
            .block_on(held_close_child());
        return;
    }
    let output = crate::congestion::fault::run_alone(
        "quic::server::tests::the_close_after_a_controller_panic_is_not_held_by_data_in_flight",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let report = format!("--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}");
    assert!(output.status.success(), "{:?}\n{report}", output.status);
    assert!(
        stdout.contains("HELD-CLOSE read before the fault: Ok(Ok(()))"),
        "the tunnel carried the target's bytes: {report}"
    );
    assert!(
        stderr.contains("panicked at src/congestion/fault.rs"),
        "the controller panicked: {report}"
    );
    assert!(
        stdout.contains("log_id=\"pwvkbp0x\""),
        "the connection's task closed the connection: {report}"
    );
    assert!(
        stdout.contains("HELD-CLOSE connection closed with 0x102"),
        "the client read H3_INTERNAL_ERROR: {report}"
    );
}

/// A handshake that a panic in a TLS callback ended writes the error line that names the peer, and
/// a handshake the peer closed with the same code and text does not.
#[test]
fn a_handshake_a_tls_panic_ended_writes_its_line() {
    let remote: SocketAddr = "127.0.0.1:4433".parse().expect("an address");
    let panic = crate::tls::panic_error();
    let refusals = Refusals::default();
    let logged = crate::logfmt::captured("error", || {
        handshake_failed(
            remote,
            quicapi::transport_closed(panic.code, panic.reason.clone()),
            &refusals,
        );
        handshake_failed(
            remote,
            quicapi::ConnectionError::TransportError(panic),
            &refusals,
        );
    });
    assert_eq!(logged.matches("q3v8ktd2").count(), 1, "{logged}");
    assert!(logged.contains("remote=127.0.0.1:4433"), "{logged}");
}

/// Tests that obfuscation-admitted `bauta` first Initials bypass `Gate::hold` while preserving ECH,
/// SNI, replay, plain-packet, and shutdown-grace enforcement.
mod obfuscation_gate_bypass {
    use super::*;
    use crate::config::ObfuscationKey;
    use crate::gate::{QUIC_V1, starts_with_an_initial};
    use crate::quic::{Datapath, client_endpoint};
    use crate::tls::{ClientSettings, EchKey};
    use serde::Deserialize as _;

    /// The TLS `handshake_failure` alert (RFC 8446 section 6.2).
    const ALERT_HANDSHAKE_FAILURE: u8 = 40;

    /// The TLS `unrecognized_name` alert (RFC 6066 section 3).
    const ALERT_UNRECOGNIZED_NAME: u8 = 112;

    /// Long header packet type mask and Handshake packet type (RFC 9000 section 17.2).
    const LONG_HEADER_FORM: u8 = 0x80;
    const LONG_PACKET_TYPE: u8 = 0x30;
    const HANDSHAKE_PACKET_TYPE: u8 = 0x20;

    /// How long a silence assertion waits for an answer that must not arrive.
    const SILENCE: Duration = Duration::from_millis(500);

    fn obfuscation_key() -> ObfuscationKey {
        let deserializer =
            serde::de::value::BorrowedStrDeserializer::<serde::de::value::Error>::new;
        ObfuscationKey::deserialize(deserializer(crate::config::tests::OBFUSCATION_KEY))
            .expect("the test obfuscation key")
    }

    fn cert_fingerprint(cert: &Path) -> [u8; 32] {
        use rustls_pki_types::pem::PemObject as _;
        let der = rustls_pki_types::CertificateDer::from_pem_file(cert)
            .expect("read the minted certificate");
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der.as_ref())
            .as_ref()
            .try_into()
            .expect("SHA-256 is 32 bytes")
    }

    struct Harness {
        server: Arc<Server>,
        addr: SocketAddr,
        ech: EchKey,
        fingerprint: [u8; 32],
        obf_key: ObfuscationKey,
        obf_keys: Arc<obfuscation::Keys>,
        task: tokio::task::JoinHandle<Stopped>,
        _minted: Minted,
    }

    impl Harness {
        fn start(shutdown_grace: u64) -> Self {
            let minted = Minted::new(
                &["localhost", "other.example"],
                &rcgen::PKCS_ECDSA_P256_SHA256,
            );
            let ech = EchKey::generate("public.example", 7, 0).expect("generate an ECH key");
            let ech_path = minted.dir.join("ech.pem");
            crate::tls::write_new_key_file(&ech_path, &ech).expect("write the ECH key file");
            let config_path = minted.dir.join("config.toml");
            write_config(
                &config_path,
                &minted,
                &format!(
                    "shutdown_grace = {shutdown_grace}\n\
                     ech_key = {:?}\n\
                     obfuscation_key = {:?}\n\
                     [security]\n\
                     allow_private_networks = true\n\
                     require_ech = true\n\
                     expected_sni = [\"localhost\"]\n",
                    ech_path.display().to_string(),
                    crate::config::tests::OBFUSCATION_KEY,
                ),
            );
            let config = Config::load(&config_path).expect("the harness config loads");
            let server = Arc::new(Server::bind(Arc::new(config)).expect("bind the harness server"));
            let addr = server.local_addr().expect("local address");
            let task = tokio::spawn({
                let server = server.clone();
                async move { server.run().await }
            });
            let fingerprint = cert_fingerprint(&minted.cert);
            let obf_key = obfuscation_key();
            let obf_keys = Arc::new(obfuscation::Keys::new(&obf_key));
            Self {
                server,
                addr,
                ech,
                fingerprint,
                obf_key,
                obf_keys,
                task,
                _minted: minted,
            }
        }

        fn bauta_tls(&self, ech_list: Option<Vec<u8>>) -> quicapi::ClientConfig {
            let mut settings = ClientSettings::new(self.fingerprint);
            if let Some(list) = ech_list {
                settings = settings.with_ech(list);
            }
            crate::tls::client_config(settings).expect("build bauta client TLS config")
        }

        /// Captures the masked first flight a `bauta` client sends toward a silent UDP socket.
        async fn capture_masked_flight(&self, ech_list: Option<Vec<u8>>) -> Vec<Vec<u8>> {
            let silent = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind silent socket");
            let target = silent.local_addr().expect("silent address");
            let endpoint = client_endpoint(
                Some(target),
                self.bauta_tls(ech_list),
                Datapath::Socket,
                Some(&self.obf_key),
                false,
                Duration::from_millis(100),
                0,
            )
            .expect("build masked bauta client");
            let _connecting = endpoint
                .connect(target, "localhost")
                .expect("start connecting");
            let mut flight = Vec::new();
            let mut buf = [0u8; 2048];
            // Wait up to 5 s for packet 0 so unoptimized ML-KEM + ECH handshake assembly never
            // loses a wall-clock race before `ConnectionDriver`'s first transmit, then drain the
            // remaining datagrams of that burst well inside the 300 ms initial PTO.
            loop {
                let wait = if flight.is_empty() {
                    Duration::from_secs(5)
                } else {
                    Duration::from_millis(80)
                };
                match tokio::time::timeout(wait, silent.recv(&mut buf)).await {
                    Ok(Ok(len)) => flight.push(buf[..len].to_vec()),
                    Ok(Err(error)) => panic!("silent recv failed: {error}"),
                    Err(_) => break,
                }
            }
            flight
        }

        /// Sends `datagrams` from one fresh UDP socket to the server and collects every reply
        /// within `patience`.
        async fn probe(&self, datagrams: &[Vec<u8>], patience: Duration) -> Vec<Vec<u8>> {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind probe socket");
            for datagram in datagrams {
                socket
                    .send_to(datagram, self.addr)
                    .await
                    .expect("send probe");
            }
            let deadline = tokio::time::Instant::now() + patience;
            let mut replies = Vec::new();
            let mut buf = [0u8; 2048];
            while let Some(left) = deadline.checked_duration_since(tokio::time::Instant::now()) {
                match tokio::time::timeout(left, socket.recv(&mut buf)).await {
                    Ok(Ok(len)) => replies.push(buf[..len].to_vec()),
                    Ok(Err(error)) => panic!("probe recv failed: {error}"),
                    Err(_) => break,
                }
            }
            replies
        }

        /// A UDP relay that records every datagram sent from the server to the client.
        async fn recording_relay(&self) -> (SocketAddr, Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind relay");
            let addr = socket.local_addr().expect("relay address");
            let server = self.addr;
            let from_server = Arc::new(std::sync::Mutex::new(Vec::new()));
            let record = from_server.clone();
            tokio::spawn(async move {
                let mut client = None;
                let mut buf = vec![0u8; 65_536];
                while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                    let to = if from == server {
                        record.lock().expect("record").push(buf[..len].to_vec());
                        let Some(client) = client else { continue };
                        client
                    } else {
                        client = Some(from);
                        server
                    };
                    let _ = socket.send_to(&buf[..len], to).await;
                }
            });
            (addr, from_server)
        }

        fn unmask(&self, datagram: &[u8]) -> Vec<u8> {
            let mut copy = datagram.to_vec();
            self.obf_keys.unmask(&mut copy);
            copy
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Property 1: when packet 1 of a masked 2-packet `bauta` first flight is dropped, packet 0
    /// bypasses `Gate::hold` and draws an immediate masked Initial ACK from quinn even under
    /// `require_ech = true`.
    #[tokio::test]
    async fn partial_bauta_first_flight_draws_immediate_initial_ack() {
        let h = Harness::start(1);
        let flight = h.capture_masked_flight(Some(h.ech.config_list())).await;
        assert!(
            flight.len() >= 2,
            "a post-quantum ClientHello with ECH must span at least two datagrams, got {}",
            flight.len()
        );
        assert!(
            flight[0].len() >= 1200,
            "packet 0 must be padded to at least 1200 bytes, got {}",
            flight[0].len()
        );

        let replies = h.probe(&flight[..1], SILENCE).await;
        assert!(
            !replies.is_empty(),
            "packet 0 of an obfuscation-admitted bauta first flight must draw an immediate \
             Initial ACK instead of being held in Gate::hold"
        );
        let first_reply = h.unmask(&replies[0]);
        assert!(
            starts_with_an_initial(&first_reply)
                && first_reply.get(1..5) == Some(QUIC_V1.to_be_bytes().as_slice()),
            "the reply must unmask to a QUIC v1 Initial ACK, got {:02x?}",
            &first_reply[..first_reply.len().min(16)]
        );
    }

    /// Property 2: bypassed `bauta` flights still pass through `judge_client_hello`, which admits
    /// valid ECH + expected inner SNI, refuses missing or unaccepted ECH with `handshake_failure`
    /// without leaking `retry_configs`, and refuses a wrong inner SNI with `unrecognized_name`.
    #[tokio::test]
    async fn tls_second_line_enforces_ech_and_inner_sni_without_leaking_retry_configs() {
        let h = Harness::start(1);
        let ech_list = h.ech.config_list();

        // (a) Valid ECH + expected inner SNI ("localhost") succeeds.
        let ok_client = client_endpoint(
            Some(h.addr),
            h.bauta_tls(Some(ech_list.clone())),
            Datapath::Socket,
            Some(&h.obf_key),
            false,
            Duration::from_millis(50),
            0,
        )
        .expect("build valid bauta client");
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            ok_client.connect(h.addr, "localhost").expect("connect"),
        )
        .await
        .expect("handshake must not time out")
        .expect("valid ECH + expected inner SNI must succeed");
        conn.close(0u32.into(), b"done");

        // (b) Masked bauta without ECH fails with CRYPTO_ERROR(handshake_failure) and draws no
        // Handshake packet or retry_configs.
        let (relay_addr, recorded) = h.recording_relay().await;
        let no_ech_client = client_endpoint(
            Some(relay_addr),
            h.bauta_tls(None),
            Datapath::Socket,
            Some(&h.obf_key),
            false,
            Duration::from_millis(50),
            0,
        )
        .expect("build no-ECH bauta client");
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            no_ech_client
                .connect(relay_addr, "localhost")
                .expect("connect"),
        )
        .await
        .expect("refusal alert must arrive without timing out")
        .expect_err("missing ECH under require_ech must fail");
        assert!(
            matches!(
                err,
                quicapi::ConnectionError::ConnectionClosed(quicapi::ConnectionClose {
                    error_code,
                    ..
                }) if error_code == quicapi::TransportErrorCode::crypto(ALERT_HANDSHAKE_FAILURE)
            ),
            "expected CRYPTO_ERROR(handshake_failure), got {err:?}"
        );
        for raw in recorded.lock().expect("record").iter() {
            let plain = h.unmask(raw);
            let is_handshake = plain.first().is_some_and(|&b| {
                b & LONG_HEADER_FORM != 0 && b & LONG_PACKET_TYPE == HANDSHAKE_PACKET_TYPE
            });
            assert!(
                !is_handshake,
                "server must not write a Handshake packet when refusing in judge_client_hello"
            );
            assert!(
                !plain
                    .windows(ech_list.len())
                    .any(|w| w == ech_list.as_slice()),
                "server must not leak retry_configs"
            );
        }

        // (c) Masked bauta with a wrong ECH key fails with CRYPTO_ERROR(handshake_failure) and
        // draws no Handshake packet or retry_configs.
        let wrong_ech = EchKey::generate("public.example", 9, 0).expect("wrong ECH key");
        let (relay_addr, recorded) = h.recording_relay().await;
        let wrong_ech_client = client_endpoint(
            Some(relay_addr),
            h.bauta_tls(Some(wrong_ech.config_list())),
            Datapath::Socket,
            Some(&h.obf_key),
            false,
            Duration::from_millis(50),
            0,
        )
        .expect("build wrong-ECH bauta client");
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            wrong_ech_client
                .connect(relay_addr, "localhost")
                .expect("connect"),
        )
        .await
        .expect("refusal alert must arrive without timing out")
        .expect_err("wrong ECH key must fail");
        assert!(
            matches!(
                err,
                quicapi::ConnectionError::ConnectionClosed(quicapi::ConnectionClose {
                    error_code,
                    ..
                }) if error_code == quicapi::TransportErrorCode::crypto(ALERT_HANDSHAKE_FAILURE)
            ),
            "expected CRYPTO_ERROR(handshake_failure), got {err:?}"
        );
        for raw in recorded.lock().expect("record").iter() {
            let plain = h.unmask(raw);
            let is_handshake = plain.first().is_some_and(|&b| {
                b & LONG_HEADER_FORM != 0 && b & LONG_PACKET_TYPE == HANDSHAKE_PACKET_TYPE
            });
            assert!(
                !is_handshake,
                "server must not write a Handshake packet when refusing wrong ECH"
            );
            assert!(
                !plain
                    .windows(ech_list.len())
                    .any(|w| w == ech_list.as_slice()),
                "server must not leak retry_configs on wrong ECH"
            );
        }

        // (d) Valid ECH + wrong inner SNI ("other.example") fails with unrecognized_name.
        let wrong_sni_client = client_endpoint(
            Some(h.addr),
            h.bauta_tls(Some(ech_list)),
            Datapath::Socket,
            Some(&h.obf_key),
            false,
            Duration::from_millis(50),
            0,
        )
        .expect("build wrong-SNI bauta client");
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            wrong_sni_client
                .connect(h.addr, "other.example")
                .expect("connect"),
        )
        .await
        .expect("refusal alert must arrive without timing out")
        .expect_err("wrong inner SNI must fail");
        assert!(
            matches!(
                err,
                quicapi::ConnectionError::ConnectionClosed(quicapi::ConnectionClose {
                    error_code,
                    ..
                }) if error_code == quicapi::TransportErrorCode::crypto(ALERT_UNRECOGNIZED_NAME)
            ),
            "expected CRYPTO_ERROR(unrecognized_name), got {err:?}"
        );
    }

    /// Property 3: an unmasked (plain) QUIC v1 Initial carrying a valid 16-byte `Keys::first_id`
    /// DCID and a replayed masked `bauta` first Initial never bypass `Gate` and draw silence.
    #[tokio::test]
    async fn unmasked_and_replayed_initials_never_bypass_the_gate() {
        let h = Harness::start(1);

        // (a) Unmask a real no-ECH bauta flight so it is plain QUIC v1 with a genuine valid
        // 16-byte `Keys::first_id` DCID. Neither packet 0 alone nor the full flight may bypass
        // `Gate::hold`.
        let masked_no_ech = h.capture_masked_flight(None).await;
        assert!(masked_no_ech.len() >= 2);
        let plain_no_ech: Vec<Vec<u8>> = masked_no_ech.iter().map(|d| h.unmask(d)).collect();
        assert_eq!(plain_no_ech[0][5], 16, "valid 16-byte first_id DCID");
        assert!(
            h.obf_keys.is_first_id(&plain_no_ech[0][6..22]),
            "DCID must verify under Keys::first_ids"
        );

        let replies_partial = h.probe(&plain_no_ech[..1], SILENCE).await;
        assert!(
            replies_partial.is_empty(),
            "plain Initial with valid first_id DCID must not bypass Gate: got {} replies",
            replies_partial.len()
        );
        let replies_full = h.probe(&plain_no_ech, SILENCE).await;
        assert!(
            replies_full.is_empty(),
            "plain no-ECH flight with valid first_id DCID must be dropped silently by Gate: got \
             {} replies",
            replies_full.len()
        );

        // (b) Replayed masked bauta first Initial: first delivery draws an immediate ACK, second
        // delivery of the exact same bytes/tail is refused by Obfuscated::admit and draws silence.
        let masked_valid = h.capture_masked_flight(Some(h.ech.config_list())).await;
        assert!(!masked_valid.is_empty());
        let first = h.probe(&masked_valid[..1], SILENCE).await;
        assert!(
            !first.is_empty(),
            "fresh masked bauta first Initial must draw an immediate Initial ACK"
        );
        let replay = h.probe(&masked_valid[..1], SILENCE).await;
        assert!(
            replay.is_empty(),
            "replayed masked bauta first Initial must draw silence, got {} replies",
            replay.len()
        );
    }

    /// Property 4: once shutdown grace begins (`Expected::close()`), even a fresh valid masked
    /// `bauta` first Initial is blinded by `Gate` and draws zero packets (no Stateless Reset).
    #[tokio::test]
    async fn shutdown_grace_still_blinds_admitted_bauta_first_initials() {
        let mut h = Harness::start(3);
        let target = echo_target().await;

        // Hold one live connection with an open tunnel so the server stays in its shutdown grace
        // period while the probe runs.
        let client = client_endpoint(
            Some(h.addr),
            h.bauta_tls(Some(h.ech.config_list())),
            Datapath::Socket,
            Some(&h.obf_key),
            false,
            Duration::from_millis(50),
            0,
        )
        .expect("build live client");
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect(h.addr, "localhost").expect("connect"),
        )
        .await
        .expect("live client must connect")
        .expect("live handshake");
        let h3 = crate::h3api::ClientConnection::handshake(
            conn.clone(),
            Duration::from_secs(5),
            10_000_000,
            Arc::default(),
            false,
        )
        .await
        .expect("live H3 handshake");
        let (mut writer, mut reader) = tunnel_to(&h3, target).await;
        echo(&mut writer, &mut reader, 64)
            .await
            .expect("live tunnel echoes before drain");

        // Capture a fresh valid masked first Initial before drain.
        let fresh_flight = h.capture_masked_flight(Some(h.ech.config_list())).await;
        assert!(!fresh_flight.is_empty());

        // Trigger drain and let `Server::drain` close the gate and drop the server config under
        // `live.hold()`.
        h.server.shutdown_trigger().fire();
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Acquiring and releasing `live.hold()` orders after `Server::drain` releases that lock
        // right after `endpoint.set_server_config(None)`.
        drop(h.server.live.hold());

        let replies = h.probe(&fresh_flight[..1], SILENCE).await;
        assert!(
            replies.is_empty(),
            "fresh masked bauta first Initial during shutdown grace must be blinded and draw 0 \
             packets, got {} replies",
            replies.len()
        );

        // The live tunnel is still served while the probe is out, so the silence is the closed
        // gate's and not a stopped server's.
        assert!(
            !h.task.is_finished(),
            "server must still be in its grace period"
        );
        echo(&mut writer, &mut reader, 64)
            .await
            .expect("live tunnel still echoes during grace");
        drop((writer, reader, h3));
        conn.close(0u32.into(), b"done");
        let stopped = tokio::time::timeout(Duration::from_secs(5), &mut h.task)
            .await
            .expect("server must finish shutdown")
            .expect("server task must not panic");
        assert_eq!(stopped, Stopped::Shutdown);
    }
}

/// A pre-handshake gate refusal is summarised once after [`REFUSAL_SUMMARY_PERIOD`] and not before,
/// and a quiet interval after it writes no further summary line.
#[test]
fn refusal_summary_fires_only_after_the_period_and_only_on_non_zero_deltas() {
    use std::io::Write;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    struct SinkWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for SinkWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink lock").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
        type Writer = SinkWriter;
        fn make_writer(&'a self) -> Self::Writer {
            SinkWriter(self.0.clone())
        }
    }

    use tracing_subscriber::layer::SubscriberExt as _;

    let sink = Sink::default();
    let subscriber = tracing_subscriber::registry()
        .with(crate::config::parse_targets("volto=info").expect("volto=info filter"))
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(sink.clone())
                .with_ansi(false),
        );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("current-thread paused runtime");

    crate::logfmt::with_subscriber(subscriber, || {
        runtime.block_on(async {
            let bound = bound_server("[security]\nexpected_sni = [\"localhost\"]\n");
            let addr = bound.server.local_addr().expect("bound addr");
            let trigger = bound.server.shutdown_trigger();
            let server = Arc::new(bound.server);
            let task = tokio::spawn({
                let server = server.clone();
                async move { server.run().await }
            });
            tokio::task::yield_now().await;

            // Send a 1200-byte long-header datagram with an unsupported QUIC version so the SNI
            // gate refuses it (`Refusal::Version` -> `gate_other`).
            let mut probe = vec![0u8; 1200];
            probe[0] = 0xc0;
            probe[1..5].copy_from_slice(&0x0a0a_0a0au32.to_be_bytes());
            let sender = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind probe socket");
            sender.send_to(&probe, addr).await.expect("send probe");

            // Wait until the socket layer has processed the probe before advancing virtual time.
            for _ in 0..50 {
                if server.refusals.snapshot().iter().sum::<u64>() >= 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(
                server.refusals.snapshot().iter().sum::<u64>(),
                1,
                "the gate must have recorded the version refusal"
            );

            let logs = || String::from_utf8_lossy(&sink.0.lock().expect("sink lock")).into_owned();

            // Before the 60 s period elapses, no summary line is written.
            tokio::time::advance(REFUSAL_SUMMARY_PERIOD - Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            assert_eq!(
                logs().matches("m4r8k2p9").count(),
                0,
                "no summary before 60 s: {}",
                logs()
            );

            // Crossing 60 s writes exactly one summary with the recorded refusal.
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::task::yield_now().await;
            let after_first = logs();
            let summary_lines: Vec<&str> = after_first
                .lines()
                .filter(|line| line.contains("m4r8k2p9"))
                .collect();
            assert_eq!(
                summary_lines.len(),
                1,
                "expected one summary after 60 s: {after_first}"
            );
            assert!(
                summary_lines[0].contains("total=1")
                    && summary_lines[0].contains("gate_other=1")
                    && summary_lines[0].contains("summarised pre-handshake and handshake refusals"),
                "unexpected summary line: {}",
                summary_lines[0]
            );

            // Another 60 s with no new refusals writes no further summary line.
            tokio::time::advance(REFUSAL_SUMMARY_PERIOD + Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            assert_eq!(
                logs().matches("m4r8k2p9").count(),
                1,
                "quiet period must not write a second summary: {}",
                logs()
            );

            trigger.fire();
            assert_eq!(task.await.expect("server task"), Stopped::Shutdown);
        });
    });
}

/// Connects one client (masked when `obf_key` is `Some`, plain QUIC when `None`) to `bound`,
/// accepts it via [`Server::admit`] and [`Server::quic_config_for`], and verifies that:
/// (1) before authentication it is capped at 1 MiB (`INITIAL_CONNECTION_RECEIVE_WINDOW`), and
/// (2) after authentication (`admit_configured_streams`) a single unread stream accepts exactly
/// `expected_stream_window` bytes.
async fn assert_single_stream_windows(
    bound: &Bound,
    obf_key: Option<&crate::config::ObfuscationKey>,
    expected_stream_window: u64,
) {
    let addr = bound.server.local_addr().expect("bound addr");
    let endpoint = crate::quic::client_endpoint(
        Some(addr),
        client_trusting(&bound.minted.cert),
        crate::quic::Datapath::Socket,
        obf_key,
        false,
        Duration::from_millis(50),
        0,
    )
    .expect("build client endpoint");
    let connecting = endpoint.connect(addr, "localhost").expect("start connect");
    let incoming = tokio::time::timeout(Duration::from_secs(5), bound.server.endpoint.accept())
        .await
        .expect("accept arrival in time")
        .expect("server endpoint open");
    let (incoming, live) = bound.server.admit(incoming).expect("server admits arrival");
    let quic_config = bound.server.quic_config_for(&incoming, &live);
    let server_connecting = incoming.accept_with(quic_config).expect("accept_with");
    let (client_conn, server_conn) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(connecting, server_connecting)
    })
    .await
    .expect("handshake finishes in time")
    .expect("handshake succeeds");

    let (mut send, _recv) = client_conn.open_bi().await.expect("open bidi stream");
    let (pre_auth, hit_data_blocked) =
        crate::quic::tests::fill_unread_stream(&client_conn, &mut send, Duration::from_secs(10))
            .await;
    assert!(
        hit_data_blocked,
        "pre-auth single stream must hit DATA_BLOCKED at 1 MiB"
    );
    assert_eq!(
        pre_auth,
        crate::quic::INITIAL_CONNECTION_RECEIVE_WINDOW.into_inner(),
        "pre-auth unread data must stay capped at 1 MiB"
    );

    crate::quic::admit_configured_streams(
        &server_conn,
        bound.server.config().limits.max_streams_bidi,
    );
    let (post_auth_more, hit_data_blocked) =
        crate::quic::tests::fill_unread_stream(&client_conn, &mut send, Duration::from_secs(10))
            .await;
    assert!(
        !hit_data_blocked,
        "authenticated single stream must hit STREAM_DATA_BLOCKED, not DATA_BLOCKED"
    );
    assert_eq!(
        pre_auth + post_auth_more,
        expected_stream_window,
        "authenticated single stream window must match expected value"
    );

    client_conn.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_secs(5), server_conn.closed()).await;
}

/// On a server bound with `obfuscation_key`, a masked client connection receives the 8 MiB
/// [`crate::quic::MASKED_STREAM_RECEIVE_WINDOW`] once authenticated while remaining capped at 1 MiB
/// before authentication, whereas an unmasked client on the very same server stays capped at the
/// 2 MiB [`crate::quic::STREAM_RECEIVE_WINDOW`]; both hold after [`ReloadHandle::reload`].
#[tokio::test]
async fn masked_clients_get_8_mib_stream_window_and_unmasked_stay_at_2_mib_across_reload() {
    let extra = format!(
        "obfuscation_key = {:?}\n",
        crate::config::tests::OBFUSCATION_KEY
    );
    let bound = bound_server(&extra);
    let obf_key = bound
        .server
        .bound
        .server
        .obfuscation_key
        .clone()
        .expect("bound obfuscation key");
    let masked_window = crate::quic::MASKED_STREAM_RECEIVE_WINDOW.into_inner();
    let plain_window = crate::quic::STREAM_RECEIVE_WINDOW.into_inner();

    assert_single_stream_windows(&bound, Some(&obf_key), masked_window).await;
    assert_single_stream_windows(&bound, None, plain_window).await;

    // Reload changing a reloadable limit while omitting `obfuscation_key` in the file: because
    // `obfuscation_key` is a startup-only socket property, `ReloadHandle::reload` still builds
    // `Live::quic_masked` from `self.bound`.
    bound.rewrite("[limits]\nmax_streams_bidi = 128\n");
    bound
        .server
        .reload_handle()
        .reload(&bound.config_path)
        .expect("reload succeeds");

    assert_single_stream_windows(&bound, Some(&obf_key), masked_window).await;
    assert_single_stream_windows(&bound, None, plain_window).await;
}

/// Startup (`77jqt7xj`) logs `session_auth`, and reload (`aie853ib`) logs both `expected_sni` and
/// `session_auth` with the live values installed by each configuration.
#[tokio::test]
async fn startup_and_reload_lines_report_session_auth_and_expected_sni() {
    use tracing::instrument::WithSubscriber as _;
    use tracing_subscriber::layer::SubscriberExt as _;

    // Keep tracing's callsite cache in multi-dispatcher mode (see `logfmt::with_subscriber`).
    let _ = crate::logfmt::captured("info", || {});

    for session_auth in [false, true] {
        let extra = format!("shutdown_grace = 0\nsession_auth = {session_auth}\n");
        let bound = bound_server(&extra);
        let buffer = crate::logfmt::CaptureBuffer::default();
        let targets = crate::config::parse_targets("info").expect("valid test filter");
        let subscriber = tracing_subscriber::registry().with(targets).with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(buffer.clone()),
        );
        let dispatch = tracing::Dispatch::new(subscriber);

        let server = Arc::new(bound.server);
        server.trigger.fire();
        let stopped = async { server.run().await }.with_subscriber(dispatch).await;
        assert_eq!(stopped, Stopped::Shutdown);
        let logs = buffer.contents();
        let start = logs
            .lines()
            .find(|line| line.contains("log_id=\"77jqt7xj\""))
            .unwrap_or_else(|| panic!("missing startup line in:\n{logs}"));
        assert!(
            start.contains(&format!("session_auth={session_auth}")),
            "startup line must report session_auth={session_auth}: {start}"
        );
    }

    let bound = bound_server("");
    bound.rewrite("session_auth = true\n[security]\nexpected_sni = [\"localhost\"]\n");
    let logged = crate::logfmt::captured("info", || {
        bound
            .server
            .reload_handle()
            .reload(&bound.config_path)
            .expect("reload succeeds");
    });
    let reloaded = logged
        .lines()
        .find(|line| line.contains("log_id=\"aie853ib\""))
        .unwrap_or_else(|| panic!("missing reload line in:\n{logged}"));
    assert!(
        reloaded.contains("expected_sni=[\"localhost\"]") && reloaded.contains("session_auth=true"),
        "reload line must report expected_sni and session_auth: {reloaded}"
    );
}

/// `Server::drain` flushes trailing refusal deltas accrued since the last periodic summary tick,
/// and stays silent when no refusals occurred.
#[tokio::test]
async fn drain_flushes_trailing_refusal_summary() {
    use tracing::instrument::WithSubscriber as _;
    use tracing_subscriber::layer::SubscriberExt as _;

    // Keep tracing's callsite cache in multi-dispatcher mode (see `logfmt::with_subscriber`).
    let _ = crate::logfmt::captured("info", || {});

    let bound = bound_server("shutdown_grace = 0\n");
    bound.server.refusals.record_full_refused();
    bound.server.refusals.record_handshake_timeout();

    let buffer = crate::logfmt::CaptureBuffer::default();
    let targets = crate::config::parse_targets("info").expect("valid test filter");
    let subscriber = tracing_subscriber::registry().with(targets).with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(buffer.clone()),
    );
    let dispatch = tracing::Dispatch::new(subscriber);

    let server = Arc::new(bound.server);
    server.trigger.fire();
    let stopped = async { server.run().await }.with_subscriber(dispatch).await;
    assert_eq!(stopped, Stopped::Shutdown);
    let logs = buffer.contents();
    let summary = logs
        .lines()
        .find(|line| line.contains("log_id=\"m4r8k2p9\""))
        .unwrap_or_else(|| panic!("expected trailing refusal summary in:\n{logs}"));
    assert!(
        summary.contains("total=2")
            && summary.contains("full_refused=1")
            && summary.contains("handshake_timeout=1"),
        "unexpected refusal summary fields: {summary}"
    );
}

/// Raising `limits.mtu_upper_bound` across a reload while `server.fec` is enabled emits a
/// `bg9ux69o` warning naming both bounds, while lowering it updates the FEC ceiling quietly.
#[tokio::test]
async fn reload_warns_when_raising_mtu_upper_bound_with_fec_enabled() {
    let key = crate::config::tests::OBFUSCATION_KEY;
    let bound = bound_server(&format!(
        "obfuscation_key = {key:?}\nfec = true\n[limits]\nmtu_upper_bound = 1400\n"
    ));
    let handle = bound.server.reload_handle();

    // Raising above 1400 cannot raise the active FEC ceiling and must warn via `bg9ux69o`.
    bound.rewrite(&format!(
        "obfuscation_key = {key:?}\nfec = true\n[limits]\nmtu_upper_bound = 1450\n"
    ));
    let raised = crate::logfmt::captured("warn", || {
        handle.reload(&bound.config_path).expect("reload applies");
    });
    assert!(
        raised.contains("log_id=\"bg9ux69o\"")
            && raised.contains("limits.mtu_upper_bound was raised to 1450")
            && raised.contains("1400"),
        "expected FEC mtu_upper_bound warning on raise:\n{raised}"
    );
    assert_eq!(
        bound.server.fec.as_ref().expect("fec enabled").largest(),
        1400
    );

    // Lowering to 1350 applies cleanly with no mtu_upper_bound warning.
    bound.rewrite(&format!(
        "obfuscation_key = {key:?}\nfec = true\n[limits]\nmtu_upper_bound = 1350\n"
    ));
    let lowered = crate::logfmt::captured("warn", || {
        handle.reload(&bound.config_path).expect("reload applies");
    });
    assert!(
        !lowered.contains("limits.mtu_upper_bound"),
        "lowering mtu_upper_bound must not warn:\n{lowered}"
    );
    assert_eq!(
        bound.server.fec.as_ref().expect("fec enabled").largest(),
        1350
    );

    // Raising back to 1400 now warns against the lowered 1350 ceiling.
    bound.rewrite(&format!(
        "obfuscation_key = {key:?}\nfec = true\n[limits]\nmtu_upper_bound = 1400\n"
    ));
    let raised_again = crate::logfmt::captured("warn", || {
        handle.reload(&bound.config_path).expect("reload applies");
    });
    assert!(
        raised_again.contains("log_id=\"bg9ux69o\"")
            && raised_again.contains("limits.mtu_upper_bound was raised to 1400")
            && raised_again.contains("1350"),
        "expected FEC mtu_upper_bound warning against lowered ceiling:\n{raised_again}"
    );
}
