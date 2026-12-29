use super::*;

/// The outermost layer reads each datagram as quinn does, over the mask: a masked server's long
/// header counts, though its first byte on the wire has the first bit clear.
#[tokio::test]
async fn the_received_layer_counts_over_the_mask() {
    let keys = Arc::new(obfuscation::Keys::derive(
        &[7; crate::config::OBFUSCATION_KEY_LEN],
    ));
    let sockets =
        ClientSockets::new(Some(keys.clone()), None, SystemClocks::shared()).expect("the sockets");
    let socket = sockets
        .open(Binding {
            ipv6: false,
            interface: None,
        })
        .expect("a socket");
    let mut plain = vec![0x55; 64];
    plain[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
    let body = plain.len() - 16;
    // A tail whose keystream starts with the first bit set. The keystream of a long header is what
    // unmasking zeros under that tail gives, and XORed onto the body it masks it.
    let masked = (0..=u8::MAX)
        .find_map(|seed| {
            let mut stream = vec![0; plain.len()];
            stream[body..].fill(seed);
            keys.unmask(&mut stream);
            (stream[0] & 0x80 != 0).then(|| {
                let mut masked = stream.clone();
                for (byte, plain) in masked[..body].iter_mut().zip(&plain) {
                    *byte ^= plain;
                }
                masked
            })
        })
        .expect("a tail");
    assert_eq!(masked[0] & 0x80, 0, "the first bit is clear on the wire");

    let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("a sender");
    let port = quicapi::AsyncUdpSocket::local_addr(&*socket)
        .expect("the socket's address")
        .port();
    let to = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    sender.send_to(&masked, to).expect("send");
    let mut buffer = vec![0; 2048];
    let mut metas = [quicapi::udp::RecvMeta::default()];
    let entries = tokio::time::timeout(
        Duration::from_secs(10),
        std::future::poll_fn(|cx| {
            let mut buffers = [std::io::IoSliceMut::new(&mut buffer)];
            quicapi::AsyncUdpSocket::poll_recv(&*socket, cx, &mut buffers, &mut metas)
        }),
    )
    .await
    .expect("the datagram arrives")
    .expect("a receive");
    assert_eq!(entries, 1);
    assert_eq!(buffer[..body], plain[..body], "unmasked");
    assert_eq!(sockets.received.long_headers(), 1);
    assert!(sockets.received.stamps().0.is_none());
}

/// Without `fec` a client sends what it did before the layer existed: an initial MTU of 1200 and a
/// search up to 1436. With `fec` or `proxy_overhead` the bound is lowered by those bytes, and the
/// initial MTU stays at QUIC's floor.
#[test]
fn a_client_with_fec_leaves_room_for_the_trailer() {
    for (fec, overhead, upper_bound) in [
        (false, 0, 1436),
        (true, 0, 1422),
        (false, 80, 1356),
        (true, 80, 1342),
        (true, 500, 1200),
    ] {
        let limits = transport::client_limits(fec, overhead);
        assert_eq!(
            (limits.initial_mtu, limits.mtu_upper_bound()),
            (1200, upper_bound)
        );
        let transport = format!(
            "{:?}",
            transport::client_transport_config(Duration::from_millis(150), fec, overhead)
                .expect("the client transport")
        );
        assert!(transport.contains("initial_mtu: 1200,"), "{transport}");
        assert!(
            transport.contains(&format!("upper_bound: {upper_bound},")),
            "{transport}"
        );
        if fec {
            let keys = Arc::new(obfuscation::Keys::derive(
                &[7; crate::config::OBFUSCATION_KEY_LEN],
            ));
            let largest = usize::from(limits.mtu_upper_bound()) + super::super::fec::TRAILER_LEN;
            let flows = Flows::new(keys, largest);
            assert_eq!(flows.largest_source(), usize::from(upper_bound));
        }
    }
    let keys = obfuscation::Keys::derive(&[7; crate::config::OBFUSCATION_KEY_LEN]);
    for (keys, fec, overhead, advertised) in [
        (None, false, 0, 1472),
        (Some(&keys), false, 0, 1472),
        (Some(&keys), true, 0, 1422),
        (None, false, 80, 1356),
        (Some(&keys), true, 80, 1342),
    ] {
        let max_udp_payload = (fec || overhead > 0)
            .then(|| transport::client_limits(fec, overhead).mtu_upper_bound());
        let config = format!(
            "{:?}",
            endpoint_config(keys, max_udp_payload).expect("the configuration")
        );
        assert!(
            config.contains(&format!("max_udp_payload_size: {advertised},")),
            "{config}"
        );
    }
}

/// Masked `ClientEndpoint::connect` unconditionally installs a per-attempt transport config with a
/// randomized `initial_mtu` within `MIN_INITIAL_MTU..=initial_mtu_ceiling`.
#[tokio::test]
async fn masked_connect_randomizes_initial_mtu_within_ceiling() {
    use std::collections::HashSet;

    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind silent peer");
    let addr = silent.local_addr().expect("silent peer address");
    let (_, client_tls) = crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let b64 = crate::base64::encode(&[9; crate::config::OBFUSCATION_KEY_LEN]);
    let key: crate::config::ObfuscationKey = serde::Deserialize::deserialize(
        serde::de::value::StrDeserializer::<serde::de::value::Error>::new(&b64),
    )
    .expect("obfuscation key");
    let endpoint = client_endpoint(
        Some(addr),
        client_tls,
        Datapath::Socket,
        Some(&key),
        false,
        Duration::from_millis(150),
        0,
    )
    .expect("masked client endpoint");
    let ceiling = endpoint
        .connect_config
        .lock()
        .unwrap()
        .randomized_ceiling
        .expect("masked endpoint randomizes initial_mtu");
    assert_eq!(ceiling, transport::MAX_RANDOMIZED_INITIAL_MTU);

    let mut seen_lengths = HashSet::new();
    let mut buf = [0u8; 2048];
    for _ in 0..16 {
        let attempt = endpoint.connect(addr, "localhost").expect("connect");
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), silent.recv_from(&mut buf))
            .await
            .expect("initial datagram arrives")
            .expect("receive initial datagram");
        assert!(
            (usize::from(crate::config::MIN_INITIAL_MTU)..=usize::from(ceiling)).contains(&len),
            "initial datagram length {len} outside {}..={ceiling}",
            crate::config::MIN_INITIAL_MTU
        );
        seen_lengths.insert(len);
        drop(attempt);
    }
    assert!(
        seen_lengths.len() > 1,
        "expected varied initial_mtu across 16 masked attempts, got {seen_lengths:?}"
    );
}

/// When `proxy_overhead` clamps `mtu_upper_bound` to `MIN_INITIAL_MTU`, `ClientEndpoint` leaves
/// `randomized` unset so `connect` uses the default `ClientConfig` directly without rebuilding it.
#[tokio::test]
async fn degenerate_initial_mtu_ceiling_skips_randomized_connect() {
    let b64 = crate::base64::encode(&[9; crate::config::OBFUSCATION_KEY_LEN]);
    let key: crate::config::ObfuscationKey = serde::Deserialize::deserialize(
        serde::de::value::StrDeserializer::<serde::de::value::Error>::new(&b64),
    )
    .expect("obfuscation key");

    let (_, degenerate_tls) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let degenerate = client_endpoint(
        None,
        degenerate_tls,
        Datapath::Socket,
        Some(&key),
        false,
        Duration::from_millis(150),
        500,
    )
    .expect("degenerate masked endpoint");
    assert!(
        degenerate
            .connect_config
            .lock()
            .unwrap()
            .randomized_ceiling
            .is_none(),
        "degenerate 1200..=1200 ceiling must skip per-attempt ClientConfig rebuilds"
    );

    let (_, normal_tls) = crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let normal = client_endpoint(
        None,
        normal_tls,
        Datapath::Socket,
        Some(&key),
        false,
        Duration::from_millis(150),
        0,
    )
    .expect("normal masked endpoint");
    assert!(
        normal
            .connect_config
            .lock()
            .unwrap()
            .randomized_ceiling
            .is_some(),
        "ceiling above MIN_INITIAL_MTU must populate randomized connect parameters"
    );
}

/// `ClientEndpoint::reload` swaps `base_tls` and `initial_rtt` while preserving masked
/// `randomized_ceiling` and `fec`/`proxy_overhead` bounds.
#[tokio::test]
async fn client_endpoint_reload_updates_initial_rtt_and_preserves_randomized_ceiling() {
    let b64 = crate::base64::encode(&[9; crate::config::OBFUSCATION_KEY_LEN]);
    let key: crate::config::ObfuscationKey = serde::Deserialize::deserialize(
        serde::de::value::StrDeserializer::<serde::de::value::Error>::new(&b64),
    )
    .expect("obfuscation key");
    let (_, initial_tls) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let endpoint = client_endpoint(
        None,
        initial_tls,
        Datapath::Socket,
        Some(&key),
        true,
        Duration::from_millis(150),
        0,
    )
    .expect("masked fec endpoint");
    let before_ceiling = endpoint.connect_config.lock().unwrap().randomized_ceiling;
    assert_eq!(before_ceiling, Some(transport::MAX_RANDOMIZED_INITIAL_MTU));

    let (_, rotated_tls) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    endpoint
        .reload(rotated_tls, Duration::from_millis(240))
        .expect("reload endpoint config");
    let guard = endpoint.connect_config.lock().unwrap();
    assert_eq!(guard.initial_rtt, Duration::from_millis(240));
    assert_eq!(guard.randomized_ceiling, before_ceiling);
    assert!(guard.fec);
}

/// `ProxyRebinder::rebind` wraps `path_events` across `u64::MAX -> 0` without panicking.
#[tokio::test]
async fn proxy_rebinder_rebind_wraps_path_events_at_u64_max() {
    let (_, client_tls) = crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let endpoint = client_endpoint(
        None,
        client_tls,
        Datapath::Socket,
        None,
        false,
        Duration::from_millis(150),
        0,
    )
    .expect("client endpoint");
    endpoint.path_event_counter().send_replace(u64::MAX);
    assert_eq!(endpoint.path_events(), u64::MAX);

    let rebinder = endpoint.proxy_rebinder();
    let socket = rebinder
        .open_udp("127.0.0.1:1080".parse().expect("loopback relay"))
        .expect("open loopback UDP socket");
    rebinder
        .rebind(socket, true)
        .expect("rebind wraps path_events without overflowing");
    assert_eq!(endpoint.path_events(), 0);
}

/// The retarget of the plain datapath, and the socket it binds. macOS only, as a server named by a
/// host name is.
#[cfg(target_os = "macos")]
mod plain_retarget {
    use super::*;

    fn index(name: &str) -> NonZeroU32 {
        interface_index(name).expect("an interface")
    }

    /// An interface of this host other than `lo0`. Binding a socket to it needs no address on it,
    /// and the test sends nothing.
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

    /// A new socket has a new local address: a new port, or the other family for a change of
    /// family. So a local address that stays the same is a socket that stayed. The server's address
    /// alone does not matter to a plain socket.
    #[tokio::test]
    async fn the_socket_is_replaced_when_the_family_or_the_interface_changes() {
        let (_, tls) = crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        let endpoint = ClientEndpoint {
            under: Under {
                endpoint: quicapi::Endpoint::client("0.0.0.0:0".parse().expect("an address"))
                    .expect("an endpoint"),
                sockets: ClientSockets::new(None, None, SystemClocks::shared()).expect("a runtime"),
            },
            carrier: Carrier::Socket(std::sync::Mutex::new(Binding {
                ipv6: false,
                interface: None,
            })),
            path_events: watch::Sender::new(0),
            connect_config: std::sync::Mutex::new(ConnectConfig {
                base_tls: tls,
                initial_rtt: Duration::from_millis(150),
                fec: false,
                proxy_overhead: 0,
                randomized_ceiling: None,
            }),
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

    /// The socket a retarget uses is bound to its interface, and one of IPv6 takes IPv6 only.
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
