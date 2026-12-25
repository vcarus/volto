use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use super::super::socks5::{self, MAX_UDP_HEADER};
use super::*;
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

#[test]
fn relay_address_substitutes_unspecified_ip_and_refuses_bad_replies() {
    let proxy_v4: SocketAddr = "127.0.0.1:1089".parse().expect("v4");
    let proxy_v6: SocketAddr = "[::1]:1089".parse().expect("v6");

    let unspecified_v4 = Address {
        host: Host::Ip(Ipv4Addr::UNSPECIFIED.into()),
        port: 56115,
    };
    assert_eq!(
        resolve_relay_address(unspecified_v4, proxy_v4).expect("0.0.0.0 takes proxy IP"),
        "127.0.0.1:56115".parse().expect("v4")
    );

    let mapped_v4 = Address {
        host: Host::Ip(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into()),
        port: 56115,
    };
    assert_eq!(
        resolve_relay_address(mapped_v4, proxy_v4).expect("mapped v4 canonicalizes"),
        "127.0.0.1:56115".parse().expect("v4")
    );

    let unspecified_v6 = Address {
        host: Host::Ip(Ipv6Addr::UNSPECIFIED.into()),
        port: 56115,
    };
    assert_eq!(
        resolve_relay_address(unspecified_v6.clone(), proxy_v6).expect(":: takes proxy IP"),
        "[::1]:56115".parse().expect("v6")
    );

    let scoped_proxy: SocketAddr = "[fe80::1%7]:1089".parse().expect("scoped v6");
    let resolved_scoped =
        resolve_relay_address(unspecified_v6, scoped_proxy).expect("preserves scope_id");
    assert_eq!(
        resolved_scoped,
        "[fe80::1%7]:56115".parse().expect("scoped v6")
    );

    let remote_proxy: SocketAddr = "192.0.2.10:1089".parse().expect("remote v4");
    let loopback_redirect = Address {
        host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
        port: 56115,
    };
    assert!(resolve_relay_address(loopback_redirect, remote_proxy).is_err());

    let zero_port = Address {
        host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
        port: 0,
    };
    assert!(resolve_relay_address(zero_port, proxy_v4).is_err());

    let wrong_family = Address {
        host: Host::Ip(Ipv6Addr::LOCALHOST.into()),
        port: 56115,
    };
    assert!(resolve_relay_address(wrong_family, proxy_v4).is_err());

    let domain_bound = Address {
        host: Host::Name("relay.example.com".into()),
        port: 56115,
    };
    assert!(resolve_relay_address(domain_bound, proxy_v4).is_err());
}

#[test]
fn mtu_overhead_covers_short_targets_and_grows_with_long_domains() {
    let v4 = Address {
        host: Host::Ip(Ipv4Addr::new(203, 0, 113, 10).into()),
        port: 443,
    };
    assert_eq!(mtu_overhead(&v4), 80);

    let short_domain = Address {
        host: Host::Name("proxy.example.com".into()),
        port: 443,
    };
    assert_eq!(mtu_overhead(&short_domain), 80);

    let long_domain = Address {
        host: Host::Name("a".repeat(100).into()),
        port: 443,
    };
    assert_eq!(mtu_overhead(&long_domain), 48 + 7 + 100);
}

#[tokio::test]
async fn socks5_socket_wraps_unwraps_full_mtu_and_skips_fragments_and_strangers() {
    let relay = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind relay");
    relay
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("relay read timeout");
    let relay_addr = relay.local_addr().expect("relay addr");
    let stranger = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind stranger");

    let client_raw = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client");
    let runtime = crate::quicapi::default_runtime().expect("runtime");
    let inner = runtime.wrap_udp_socket(client_raw).expect("wrap client");

    let quinn_peer: SocketAddr = "127.0.0.1:1089".parse().expect("peer");
    let longest_name = format!(
        "{}.{}.{}.example",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60)
    );
    let target = Address {
        host: Host::Name(longest_name.clone().into()),
        port: 443,
    };
    let mut header = Vec::new();
    put_udp_header(&mut header, &target);
    let sock = Arc::new(Socks5Socket::new(
        inner,
        relay_addr,
        quinn_peer,
        header.into(),
    ));
    let client_addr = sock.local_addr().expect("client local addr");

    // Send a full-MTU 1436-byte payload out through `Socks5Socket`.
    let outbound = vec![0x42u8; 1436];
    let mut poller = sock.clone().create_io_poller();
    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
        .await
        .expect("writable");
    sock.try_send(&Transmit {
        destination: quinn_peer,
        ecn: None,
        contents: &outbound,
        segment_size: None,
        src_ip: None,
    })
    .expect("send outbound");

    let mut wire = [0u8; 2048];
    let (wire_len, from) = relay.recv_from(&mut wire).expect("relay receives");
    assert_eq!(from, client_addr);
    let (decoded_target, decoded_payload) =
        socks5::udp_header(&wire[..wire_len]).expect("valid SOCKS5 UDP header");
    assert_eq!(decoded_target, target);
    assert_eq!(decoded_payload, outbound.as_slice());

    // Queue three packets to the client socket before polling:
    // 1) a packet from a stranger port,
    // 2) a fragmented SOCKS5 packet (FRAG = 1) from the real relay,
    // 3) a full 1436-byte reply behind a maximum-length 253-byte domain header from the relay,
    //    which exceeds a 1436-byte caller buffer on the wire (1696 bytes) and must arrive
    //    whole once the 260-byte header is stripped.
    stranger
        .send_to(
            b"\x00\x00\x00\x01\x7f\x00\x00\x01\x01\xbbstranger",
            client_addr,
        )
        .expect("stranger send");
    relay
        .send_to(
            b"\x00\x00\x01\x01\x7f\x00\x00\x01\x01\xbbfragment",
            client_addr,
        )
        .expect("fragment send");

    let max_domain = Address {
        host: Host::Name("d".repeat(socks5::MAX_DOMAIN).into()),
        port: 443,
    };
    let mut reply_wire = Vec::new();
    put_udp_header(&mut reply_wire, &max_domain);
    assert_eq!(reply_wire.len(), MAX_UDP_HEADER);
    let inbound = vec![0x99u8; 1436];
    reply_wire.extend_from_slice(&inbound);
    relay
        .send_to(&reply_wire, client_addr)
        .expect("valid reply");

    let mut caller_buf = vec![0u8; 1436];
    let mut metas = [RecvMeta::default()];
    let received = tokio::time::timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|cx| {
            let mut slices = [IoSliceMut::new(&mut caller_buf)];
            sock.poll_recv(cx, &mut slices, &mut metas)
        }),
    )
    .await
    .expect("no timeout")
    .expect("poll_recv succeeds");
    assert_eq!(received, 1);
    assert_eq!(metas[0].addr, quinn_peer);
    assert_eq!(metas[0].len, 1436);
    assert_eq!(metas[0].stride, 1436);
    assert_eq!(caller_buf, inbound);
}

/// Mock UDP socket reporting `max_receive_segments() == 64` that returns one GRO-coalesced buffer
/// containing two datagrams separated by `stride`.
#[derive(Debug)]
struct GroSocket {
    local: SocketAddr,
    from: SocketAddr,
    joined: Mutex<Option<(Vec<u8>, usize)>>,
    polls: std::sync::atomic::AtomicUsize,
}

impl AsyncUdpSocket for GroSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unimplemented!("polled by hand")
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
        Ok(())
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        let Some((bytes, stride)) = self.joined.lock().expect("lock").take() else {
            return Poll::Pending;
        };
        let len = bytes.len().min(bufs[0].len());
        bufs[0][..len].copy_from_slice(&bytes[..len]);
        metas[0] = RecvMeta {
            addr: self.from,
            len,
            stride,
            ..RecvMeta::default()
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_receive_segments(&self) -> usize {
        64
    }
}

/// `Socks5Socket::new` wraps a raw GRO socket (`max_receive_segments() == 64`) in `unbatch` once
/// and delivers both SOCKS5-unwrapped datagrams one per caller buffer.
#[test]
fn socks5_socket_unbatches_gro_socket_once() {
    let relay: SocketAddr = "127.0.0.1:41000".parse().expect("relay");
    let peer: SocketAddr = "127.0.0.1:1089".parse().expect("peer");
    let target = Address {
        host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
        port: 443,
    };
    let mut hdr = Vec::new();
    put_udp_header(&mut hdr, &target);
    let (p1, p2) = (vec![0x11u8; 40], vec![0x22u8; 25]);
    let stride = hdr.len() + p1.len();
    let joined = [hdr.as_slice(), &p1, hdr.as_slice(), &p2].concat();
    let raw = Arc::new(GroSocket {
        local: "127.0.0.1:41001".parse().expect("local"),
        from: relay,
        joined: Mutex::new(Some((joined, stride))),
        polls: std::sync::atomic::AtomicUsize::new(0),
    });
    let sock = Socks5Socket::new(raw.clone(), relay, peer, hdr.into());
    assert_eq!(
        (
            sock.inner.max_receive_segments(),
            sock.max_receive_segments()
        ),
        (1, 1)
    );

    let mut received = Vec::new();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    while received.len() < 2 {
        let (mut b1, mut b2) = ([0u8; 128], [0u8; 128]);
        let mut bufs = [IoSliceMut::new(&mut b1), IoSliceMut::new(&mut b2)];
        let mut metas = [RecvMeta::default(); 2];
        let Poll::Ready(Ok(n)) = sock.poll_recv(&mut cx, &mut bufs, &mut metas) else {
            panic!("expected ready batch");
        };
        for (buf, meta) in bufs.iter().zip(metas).take(n) {
            assert_eq!((meta.addr, meta.stride), (peer, meta.len));
            received.push(buf[..meta.len].to_vec());
        }
    }
    assert_eq!(raw.polls.load(Ordering::Relaxed), 1);
    assert_eq!(received, vec![p1, p2]);
}

/// A `Proxy::heal` caller that waits behind an in-flight `on_control_closed` heal must take that
/// heal's failure instead of running a second full retry cycle.
#[tokio::test]
async fn concurrent_heal_behind_control_closed_does_not_repeat_retry_cycle() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock socks5 proxy");
    let proxy_addr = listener.local_addr().expect("proxy addr");
    let relay = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind relay");
    let relay_addr = relay.local_addr().expect("relay addr");

    let (close_tx, close_rx) = oneshot::channel::<()>();
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempts_task = Arc::clone(&attempts);
    let server = tokio::spawn(async move {
        // First TCP connection succeeds and stays open until `close_tx` fires.
        let (mut control, _) = listener.accept().await.expect("accept initial");
        let mut greeting = [0u8; 3];
        control.read_exact(&mut greeting).await.expect("greeting");
        control.write_all(&[5, 0]).await.expect("method");
        let mut req = [0u8; 10];
        control.read_exact(&mut req).await.expect("udp associate");
        control
            .write_all(&socks5::reply(0, relay_addr))
            .await
            .expect("reply");
        let _ = close_rx.await;
        drop(control);

        // Subsequent connections count heal attempts and refuse `UDP ASSOCIATE`.
        while let Ok((mut conn, _)) = listener.accept().await {
            attempts_task.fetch_add(1, Ordering::SeqCst);
            let mut g = [0u8; 3];
            if conn.read_exact(&mut g).await.is_ok() {
                let _ = conn.write_all(&[5, 0]).await;
                let mut r = [0u8; 10];
                if conn.read_exact(&mut r).await.is_ok() {
                    let _ = conn.write_all(&socks5::reply(1, relay_addr)).await;
                }
            }
        }
    });

    let (_, client_config) =
        crate::quic::tests::loopback_configs(crate::quicapi::TransportConfig::default());
    let endpoint = crate::quic::client_endpoint(
        None,
        client_config,
        crate::quic::Datapath::Socket,
        None,
        false,
        Duration::from_millis(333),
        80,
    )
    .expect("client endpoint");
    let target = Address {
        host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
        port: 443,
    };
    let proxy = Proxy::new(endpoint.proxy_rebinder(), proxy_addr, &target);
    proxy
        .ensure_associated()
        .await
        .expect("initial association");
    assert!(proxy.is_alive());

    // Close the control socket so `on_control_closed` acquires the lock and starts healing.
    let _ = close_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), async {
        while attempts.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("on_control_closed starts healing");

    let outcome = proxy.heal().await;
    assert!(outcome.is_err(), "heal fails while proxy refuses");
    let total = attempts.load(Ordering::SeqCst);
    assert!(
        total <= 2,
        "concurrent on_control_closed + heal must attempt at most 2 times, got {total}"
    );
    server.abort();
}
