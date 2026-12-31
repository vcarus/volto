//! Integration tests for [`volto::client::InProcessClient`] (D172).

mod common;

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use common::{ALLOW_PRIVATE, RFC_ORDER, TIMEOUT, TestServer, bauta};
use serde::Deserialize as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket};
use volto::client::{
    BasicCredentials, DatagramTransport, FecSettings, InProcessCarrier, InProcessClient,
    InProcessConfig, InProcessDatapath, InProcessReload, InProcessTls, MAX_UDP_FLOWS,
    ResolvedRoute, StaticRouteResolver, TargetHost, TcpConnectError, UdpFlowOutcome, UdpOpenError,
};
use volto::config::ObfuscationKey;
use volto::tls::ClientSettings;

fn cert_sha256(server: &TestServer) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, server.ca.as_ref());
    digest.as_ref().try_into().expect("32-byte SHA-256 digest")
}

fn direct_config(server: &TestServer) -> InProcessConfig {
    InProcessConfig {
        server_label: server.addr.to_string(),
        server_port: server.addr.port(),
        sni: "localhost".to_owned(),
        tls: InProcessTls::Pinned(ClientSettings::new(cert_sha256(server))),
        carrier: InProcessCarrier::Direct {
            datapath: InProcessDatapath::Socket,
            resolver: Arc::new(StaticRouteResolver(ResolvedRoute {
                remote: server.addr,
                interface: None,
                interface_name: None,
            })),
            initial_ipv6: server.addr.is_ipv6(),
        },
        obfuscation_key: None,
        fec: None,
        session_auth: true,
        initial_rtt: InProcessConfig::default_initial_rtt(),
        credentials: None,
    }
}

/// Custom [`DatagramTransport`] forwarding QUIC datagrams over a connected loopback `UdpSocket`
/// while counting transmitted and received packets.
struct LoopbackTransport {
    socket: UdpSocket,
    overhead: u16,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
}

impl LoopbackTransport {
    async fn connect(peer: SocketAddr, overhead: u16) -> Arc<Self> {
        let bind_addr: SocketAddr = if peer.is_ipv6() {
            "[::1]:0".parse().expect("ipv6 loopback")
        } else {
            "127.0.0.1:0".parse().expect("ipv4 loopback")
        };
        let socket = UdpSocket::bind(bind_addr).await.expect("bind relay udp");
        socket.connect(peer).await.expect("connect relay udp");
        Arc::new(Self {
            socket,
            overhead,
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
        })
    }
}

impl fmt::Debug for LoopbackTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackTransport")
            .field("overhead", &self.overhead)
            .finish()
    }
}

impl DatagramTransport for LoopbackTransport {
    fn mtu_overhead(&self) -> u16 {
        self.overhead
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }

    fn try_send(&self, datagram: &[u8]) -> io::Result<()> {
        self.socket.try_send(datagram)?;
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut read_buf = tokio::io::ReadBuf::new(buf);
        std::task::ready!(self.socket.poll_recv(cx, &mut read_buf))?;
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(Ok(read_buf.filled().len()))
    }
}

#[tokio::test]
async fn tcp_connect_relays_early_data_bulk_stream_and_clean_eof() {
    let server = TestServer::start().await;
    let target_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target listener");
    let target_addr = target_listener.local_addr().expect("target addr");

    let echo = tokio::spawn(async move {
        let (mut accepted, _) = target_listener.accept().await.expect("accept target");
        let mut received = Vec::new();
        accepted
            .read_to_end(&mut received)
            .await
            .expect("read until clean client FIN");
        accepted
            .write_all(&received)
            .await
            .expect("echo payload back");
        accepted.shutdown().await.expect("shutdown target");
    });

    let client = InProcessClient::new(direct_config(&server)).expect("build InProcessClient");
    let early = b"EARLY-TLS-CLIENT-HELLO:";
    let body = vec![0x5a; 96 * 1024];

    let mut stream =
        tokio::time::timeout(TIMEOUT, client.connect_tcp(&target_addr.to_string(), early))
            .await
            .expect("connect_tcp completes")
            .expect("connect_tcp succeeds");

    stream.write_all(&body).await.expect("write bulk body");
    stream.shutdown().await.expect("clean stream shutdown");

    let mut echoed = Vec::new();
    tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut echoed))
        .await
        .expect("read_to_end completes")
        .expect("read_to_end succeeds");

    let mut expected = Vec::with_capacity(early.len() + body.len());
    expected.extend_from_slice(early);
    expected.extend_from_slice(&body);
    assert_eq!(echoed, expected);

    echo.await.expect("target echo task completes");
    client.close();
    client.closed().await;
}

#[tokio::test]
async fn tcp_connect_reports_preconnect_refusals_and_hot_reloads_credentials() {
    let extra = format!(
        "[auth]\nusers = [{{ username = \"alice\", password = \"correct-horse-battery\" }}]\n\
         [limits]\n{RFC_ORDER}{ALLOW_PRIVATE}"
    );
    let server = TestServer::start_with(&extra).await;
    let target_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target listener");
    let target_addr = target_listener.local_addr().expect("target addr");

    let mut cfg = direct_config(&server);
    let settings = ClientSettings::new(cert_sha256(&server));
    cfg.credentials = Some(BasicCredentials::new("alice", "wrong-password").expect("valid creds"));
    let client = InProcessClient::new(cfg).expect("build InProcessClient");

    let err = client
        .connect_tcp(&target_addr.to_string(), b"early-flight")
        .await
        .expect_err("wrong credentials must fail before 200");
    assert_eq!(err, TcpConnectError::Refused(407));

    client
        .reload(InProcessReload {
            sni: "localhost".to_owned(),
            tls: InProcessTls::Pinned(settings),
            fec: None,
            initial_rtt: InProcessConfig::default_initial_rtt(),
            credentials: Some(
                BasicCredentials::new("alice", "correct-horse-battery").expect("valid creds"),
            ),
        })
        .expect("hot-reload credentials");

    let accept_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.expect("accept after reload");
        let mut buf = [0u8; 12];
        sock.read_exact(&mut buf).await.expect("read early bytes");
        assert_eq!(&buf, b"early-flight");
    });

    let mut stream = client
        .connect_tcp(&target_addr.to_string(), b"early-flight")
        .await
        .expect("reloaded credentials authenticate");
    stream.shutdown().await.expect("clean shutdown");
    accept_task.await.expect("target received early bytes");

    // A server with `allow_private_networks = false` (default) refuses loopback targets with 403.
    let closed_policy_server = TestServer::start_with("").await;
    let policy_client =
        InProcessClient::new(direct_config(&closed_policy_server)).expect("build policy client");
    let forbidden = policy_client
        .connect_tcp(&target_addr.to_string(), b"early")
        .await
        .expect_err("private target refused");
    assert_eq!(forbidden, TcpConnectError::Refused(403));

    client.close();
    policy_client.close();
}

#[tokio::test]
async fn tcp_drop_without_shutdown_resets_target_instead_of_clean_fin() {
    let server = TestServer::start().await;
    let target_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target listener");
    let target_addr = target_listener.local_addr().expect("target addr");

    let client = InProcessClient::new(direct_config(&server)).expect("build InProcessClient");
    let target_check = tokio::spawn(async move {
        let (mut accepted, _) = target_listener.accept().await.expect("accept target");
        let mut first = [0u8; 5];
        accepted.read_exact(&mut first).await.expect("read prefix");
        assert_eq!(&first, b"hello");
        let mut rest = [0u8; 64];
        accepted.read(&mut rest).await
    });

    let mut stream = client
        .connect_tcp(&target_addr.to_string(), b"hello")
        .await
        .expect("connect_tcp succeeds");
    // Wait until the target has read the initial bytes, then drop without `shutdown()` so `Drop`
    // sends `RESET_STREAM(H3_REQUEST_CANCELLED)` and the server resets the target TCP socket.
    tokio::time::sleep(Duration::from_millis(50)).await;
    stream.abort();
    drop(stream);

    let outcome = tokio::time::timeout(TIMEOUT, target_check)
        .await
        .expect("target read finishes promptly")
        .expect("target task does not panic");
    assert!(
        outcome.is_err(),
        "aborted tunnel must reset target socket rather than delivering clean 0-byte EOF: {outcome:?}"
    );
    client.close();
}

#[tokio::test]
async fn udp_flows_relay_datagrams_enforce_lru_eviction_and_hold_refused_targets() {
    let server = TestServer::start().await;
    let udp_target = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp echo target");
    let target_addr = udp_target.local_addr().expect("udp target addr");

    let echo = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, peer)) = udp_target.recv_from(&mut buf).await {
            let _ = udp_target.send_to(&buf[..len], peer).await;
        }
    });

    let client = InProcessClient::new(direct_config(&server)).expect("build InProcessClient");
    let mut flows = Vec::with_capacity(MAX_UDP_FLOWS);
    for idx in 0..MAX_UDP_FLOWS {
        let flow = client
            .open_udp_flow(TargetHost::Ip(target_addr.ip()), target_addr.port())
            .expect("acquire permit within MAX_UDP_FLOWS");
        if idx == 0 {
            flow.send(b"keep-flow-0-hot")
                .await
                .expect("send pre-200 capsule on flow 0");
        }
        flows.push(flow);
    }

    let first_reply = tokio::time::timeout(TIMEOUT, flows[0].recv())
        .await
        .expect("flow 0 reply arrives")
        .expect("flow 0 stays open");
    assert_eq!(&first_reply[..], b"keep-flow-0-hot");

    // Touch flow 0 again after flow 1..127 were opened so flow 1 is guaranteed to be the oldest
    // permit across the pool.
    flows[0]
        .send(b"refresh-flow-0")
        .await
        .expect("touch flow 0");
    let refreshed = tokio::time::timeout(TIMEOUT, flows[0].recv())
        .await
        .expect("refreshed reply arrives")
        .expect("flow 0 open");
    assert_eq!(&refreshed[..], b"refresh-flow-0");

    let mut overflow = client
        .open_udp_flow(TargetHost::Ip(target_addr.ip()), target_addr.port())
        .expect("129th flow evicts oldest permit");
    overflow
        .send(b"from-129")
        .await
        .expect("send on 129th flow");
    let overflow_reply = tokio::time::timeout(TIMEOUT, overflow.recv())
        .await
        .expect("129th flow reply")
        .expect("129th flow open");
    assert_eq!(&overflow_reply[..], b"from-129");

    // Flow 1 was the oldest permit and must terminate with `UdpFlowOutcome::Evicted`.
    let evicted_end = tokio::time::timeout(TIMEOUT, flows[1].recv())
        .await
        .expect("evicted flow closes promptly");
    assert!(evicted_end.is_none());
    assert_eq!(flows[1].outcome(), Some(UdpFlowOutcome::Evicted));

    // Refused target (private network disallowed) enters 60 s `TargetRefused` hold.
    let closed_policy_server = TestServer::start_with("").await;
    let policy_client =
        InProcessClient::new(direct_config(&closed_policy_server)).expect("build policy client");
    let mut refused_flow = policy_client
        .open_udp_flow(TargetHost::Ip(target_addr.ip()), target_addr.port())
        .expect("initial flow opens before server answers 403");
    let closed = tokio::time::timeout(TIMEOUT, refused_flow.recv())
        .await
        .expect("403 closes flow promptly");
    assert!(closed.is_none());
    assert_eq!(refused_flow.outcome(), Some(UdpFlowOutcome::Refused));

    let held_err = policy_client
        .open_udp_flow(TargetHost::Ip(target_addr.ip()), target_addr.port())
        .expect_err("subsequent open_udp_flow hits 4xx refusal hold");
    assert_eq!(held_err, UdpOpenError::TargetRefused);

    echo.abort();
    client.close();
    policy_client.close();
}

#[tokio::test]
async fn custom_datagram_transport_supports_fec_rebind_and_plain_rfc9298_mode() {
    let extra = format!(
        "{}\nfec = true\n{ALLOW_PRIVATE}",
        bauta::obfuscation(bauta::OBFUSCATION_KEY).trim_end()
    );
    let masked_server = TestServer::start_with(&extra).await;
    let target_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target listener");
    let target_addr = target_listener.local_addr().expect("target addr");

    let echo = tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        let _ = sock.shutdown().await;
                        break;
                    }
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let key = ObfuscationKey::deserialize(serde::de::value::StrDeserializer::<
        serde::de::value::Error,
    >::new(bauta::OBFUSCATION_KEY))
    .expect("parse obfuscation key");

    let transport_a = LoopbackTransport::connect(masked_server.addr, 96).await;
    let client = InProcessClient::new(InProcessConfig {
        server_label: "chained-bauta:443".to_owned(),
        server_port: masked_server.addr.port(),
        sni: "localhost".to_owned(),
        tls: InProcessTls::Pinned(ClientSettings::new(cert_sha256(&masked_server))),
        carrier: InProcessCarrier::Transport(transport_a.clone()),
        obfuscation_key: Some(key),
        fec: Some(FecSettings::default()),
        session_auth: true,
        initial_rtt: InProcessConfig::default_initial_rtt(),
        credentials: None,
    })
    .expect("build custom-transport InProcessClient");

    let mut stream = client
        .connect_tcp(&target_addr.to_string(), b"before-rebind")
        .await
        .expect("connect over transport_a");
    let mut reply = [0u8; 13];
    stream
        .read_exact(&mut reply)
        .await
        .expect("read echo over transport_a");
    assert_eq!(&reply, b"before-rebind");
    assert!(transport_a.tx_packets.load(Ordering::Relaxed) > 0);
    assert!(transport_a.rx_packets.load(Ordering::Relaxed) > 0);

    // Rebinding to a transport with larger MTU overhead than startup must be rejected.
    let oversized = LoopbackTransport::connect(masked_server.addr, 128).await;
    assert!(client.rebind_transport(oversized, true).is_err());

    // Rebinding to a replacement transport with <= startup overhead migrates the live connection.
    let transport_b = LoopbackTransport::connect(masked_server.addr, 96).await;
    client
        .rebind_transport(transport_b.clone(), true)
        .expect("rebind to transport_b");
    stream
        .write_all(b"after-rebind")
        .await
        .expect("write over transport_b");
    let mut reply_b = [0u8; 12];
    stream
        .read_exact(&mut reply_b)
        .await
        .expect("read echo over transport_b");
    assert_eq!(&reply_b, b"after-rebind");
    assert!(transport_b.tx_packets.load(Ordering::Relaxed) > 0);
    assert!(transport_b.rx_packets.load(Ordering::Relaxed) > 0);
    stream.shutdown().await.expect("shutdown migrated stream");

    // Plain RFC 9298 mode (`session_auth = false`, `InProcessTls::Custom` via rustls).
    let plain_server = TestServer::start().await;
    let plain_transport = LoopbackTransport::connect(plain_server.addr, 0).await;
    let plain_client = InProcessClient::new(InProcessConfig {
        server_label: plain_server.addr.to_string(),
        server_port: plain_server.addr.port(),
        sni: "localhost".to_owned(),
        tls: InProcessTls::Custom(common::rustls_quic_client_config(&plain_server.ca)),
        carrier: InProcessCarrier::Transport(plain_transport),
        obfuscation_key: None,
        fec: None,
        session_auth: false,
        initial_rtt: InProcessConfig::default_initial_rtt(),
        credentials: None,
    })
    .expect("build plain RFC 9298 client");

    let mut plain_stream = plain_client
        .connect_tcp(&target_addr.to_string(), b"plain-masque")
        .await
        .expect("plain masque connect");
    let mut plain_reply = [0u8; 12];
    plain_stream
        .read_exact(&mut plain_reply)
        .await
        .expect("plain masque echo");
    assert_eq!(&plain_reply, b"plain-masque");
    plain_stream.shutdown().await.expect("plain shutdown");

    echo.abort();
    client.close();
    plain_client.close();
}
