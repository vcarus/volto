use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use tokio::sync::oneshot;

use super::super::link::tests::loopback_link;
use super::super::socks5::Host;
use super::*;
use crate::quicapi;

/// How long any one step may take before the test fails rather than waits.
const TIMEOUT: Duration = Duration::from_secs(10);

/// Replies in a burst, more than five batches.
const BURST: usize = 41;

/// An association whose client is `client` and whose socket is connected to it, with the receiver
/// of its replies. The link is never asked for a connection, so its server address is never sent
/// to.
async fn association(client: SocketAddr) -> (Association, mpsc::Receiver<Reply>) {
    let (_, tls) = crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let link = loopback_link((Ipv4Addr::LOCALHOST, 9).into(), tls);
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind a socket");
    let (replies, returned) = mpsc::channel(QUEUE);
    let (owner, _) = mpsc::unbounded_channel();
    let mut association = Association::new(
        socket,
        Arc::new(link),
        replies,
        owner,
        Arc::new(Activity::new()),
    );
    association.connect(client);
    assert!(matches!(association.client, Peer::Connected(_)));
    (association, returned)
}

/// [`BURST`] replies of different sizes, under targets whose headers differ in length.
fn burst() -> Vec<Reply> {
    let targets = [
        Host::Ip(Ipv4Addr::LOCALHOST.into()),
        Host::Ip(Ipv6Addr::LOCALHOST.into()),
        Host::Name("example.test".into()),
    ]
    .map(|host| Arc::new(Address { host, port: 53 }));
    (0..BURST)
        .map(|nth| Reply {
            target: targets[nth % targets.len()].clone(),
            payload: Bytes::from(vec![u8::try_from(nth).unwrap(); nth * 37 % 1300]),
        })
        .collect()
}

/// The datagram the client must get for `reply`.
fn datagram(reply: &Reply) -> Vec<u8> {
    let mut datagram = Vec::new();
    socks5::put_udp_header(&mut datagram, &reply.target);
    datagram.extend_from_slice(&reply.payload);
    datagram
}

/// Queues the burst, has `association` give every reply as its loop would, and returns the
/// datagrams `client` received, with the association's count of writes.
async fn carry(
    mut association: Association,
    mut returned: mpsc::Receiver<Reply>,
    client: &UdpSocket,
) -> (Vec<Vec<u8>>, u64) {
    // A batch on a socket that tokio has not yet seen writable goes one reply at a time.
    association.socket.writable().await.expect("writable");
    for reply in burst() {
        association
            .replies
            .try_send(reply)
            .expect("room in the queue");
    }
    while let Ok(first) = returned.try_recv() {
        association.give(first, &mut returned).await;
    }
    (
        receive(&association, client).await,
        association.record.writes,
    )
}

/// The [`BURST`] datagrams `client` receives from `association`.
async fn receive(association: &Association, client: &UdpSocket) -> Vec<Vec<u8>> {
    let from = association.socket.local_addr().expect("an address");
    let mut received = Vec::new();
    let mut buffer = vec![0; 2048];
    while received.len() < BURST {
        let (length, sender) = tokio::time::timeout(TIMEOUT, client.recv_from(&mut buffer))
            .await
            .expect("a datagram must arrive")
            .expect("receive a datagram");
        assert_eq!(sender, from);
        received.push(buffer[..length].to_vec());
    }
    received
}

/// A burst of replies reaches the client whole and in order, each behind the header of its own
/// target. On macOS every wake writes its batch of up to [`BATCH`] in one system call.
#[tokio::test]
async fn a_burst_of_replies_reaches_the_client_whole_and_in_order() {
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
    let (association, returned) = association(client.local_addr().expect("an address")).await;
    let (received, writes) = carry(association, returned, &client).await;
    let expected: Vec<Vec<u8>> = burst().iter().map(datagram).collect();
    assert_eq!(received, expected);
    let calls = if cfg!(target_os = "macos") {
        BURST.div_ceil(BATCH)
    } else {
        BURST
    };
    assert_eq!(writes, u64::try_from(calls).unwrap());
}

/// Without `sendmsg_x`, the association writes each reply with its own `send`, and the client gets
/// the same datagrams as with it.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn without_sendmsg_x_the_client_gets_the_same_datagrams() {
    let expected: Vec<Vec<u8>> = burst().iter().map(datagram).collect();
    let batched = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
    let (association_batched, returned) =
        association(batched.local_addr().expect("an address")).await;
    let (with, with_writes) = carry(association_batched, returned, &batched).await;

    let single = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
    let (mut association_single, _) = association(single.local_addr().expect("an address")).await;
    for reply in &burst() {
        association_single.give_one(reply).await;
    }
    let without = receive(&association_single, &single).await;

    assert_eq!(with, expected);
    assert_eq!(without, expected);
    assert_eq!(with_writes, u64::try_from(BURST.div_ceil(BATCH)).unwrap());
    assert_eq!(
        association_single.record.writes,
        u64::try_from(BURST).unwrap()
    );
}

/// A flow task that panics while a sibling flow remains open returns `(target, id, Failed)` rather
/// than a `JoinError`, releasing its permit and holding off retries without stalling
/// `Association::take` on the sibling flow.
#[tokio::test]
async fn a_panicking_flow_releases_its_permit_without_stalling_a_sibling_flow() {
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
    let client_addr = client.local_addr().expect("an address");
    let (mut association, _returned) = association(client_addr).await;
    let now = Instant::now();

    let sibling_target = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(127, 0, 0, 2).into()),
        port: 53,
    });
    let sibling_permit = association
        .link
        .udp_flows()
        .free(&association.owner, now)
        .expect("sibling permit");
    let (sibling_tx, mut sibling_rx) = mpsc::channel(QUEUE);
    let sibling_id =
        association
            .table
            .open(sibling_target.clone(), sibling_tx, sibling_permit, now);
    association.flows.spawn(run_flow_guarded(
        sibling_target.clone(),
        sibling_id,
        async move {
            while sibling_rx.recv().await.is_some() {}
            flow::Outcome::Ended
        },
    ));

    let broken_target = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(127, 0, 0, 3).into()),
        port: 53,
    });
    let broken_permit = association
        .link
        .udp_flows()
        .free(&association.owner, now)
        .expect("broken permit");
    let (broken_tx, broken_rx) = mpsc::channel(QUEUE);
    let broken_id = association
        .table
        .open(broken_target.clone(), broken_tx, broken_permit, now);
    association.flows.spawn(run_flow_guarded(
        broken_target.clone(),
        broken_id,
        async move {
            drop(broken_rx);
            panic!("simulated flow panic");
        },
    ));

    // Let the panicking task drop `broken_rx` without reaping `association.flows` yet.
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    let mut frame = Vec::new();
    socks5::put_udp_header(&mut frame, &broken_target);
    frame.extend_from_slice(b"probe");

    tokio::time::timeout(
        Duration::from_secs(1),
        association.take(&frame, client_addr),
    )
    .await
    .expect("take must not stall waiting on the live sibling flow");
    assert_eq!(association.record.dropped.refused, 1);
    assert!(
        !association.table.is_open(socks5::AddressRef {
            host: socks5::HostRef::Ip(Ipv4Addr::new(127, 0, 0, 3).into()),
            port: 53,
        }),
        "panicked flow entry must transition out of Open and release its permit"
    );
    assert!(
        association.table.is_open(socks5::AddressRef {
            host: socks5::HostRef::Ip(Ipv4Addr::new(127, 0, 0, 2).into()),
            port: 53,
        }),
        "sibling flow must remain open"
    );
}

/// A flow task that drops its queue receiver and then awaits a barrier cannot stall
/// `Association::take` or a sibling target flow: the stale closed table entry is cleared
/// immediately, a replacement flow opens, and the lagging task's late completion is ignored.
#[tokio::test]
async fn a_lagging_closed_flow_does_not_stall_take_or_sibling_flows() {
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
    let client_addr = client.local_addr().expect("an address");
    let (mut association, _returned) = association(client_addr).await;
    let now = Instant::now();

    let sibling_target = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(127, 0, 0, 4).into()),
        port: 53,
    });
    let sibling_permit = association
        .link
        .udp_flows()
        .free(&association.owner, now)
        .expect("sibling permit");
    let (sibling_tx, mut sibling_rx) = mpsc::channel(QUEUE);
    let _sibling_id =
        association
            .table
            .open(sibling_target.clone(), sibling_tx, sibling_permit, now);

    let lagging_target = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(127, 0, 0, 5).into()),
        port: 53,
    });
    let lagging_permit = association
        .link
        .udp_flows()
        .free(&association.owner, now)
        .expect("lagging permit");
    let (lagging_tx, lagging_rx) = mpsc::channel(QUEUE);
    let lagging_id =
        association
            .table
            .open(lagging_target.clone(), lagging_tx, lagging_permit, now);
    let (release_tx, release_rx) = oneshot::channel::<()>();
    association.flows.spawn(run_flow_guarded(
        lagging_target.clone(),
        lagging_id,
        async move {
            drop(lagging_rx);
            let _ = release_rx.await;
            flow::Outcome::Refused
        },
    ));

    // Let the lagging flow drop `lagging_rx` and park on `release_rx`.
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    let mut lagging_frame = Vec::new();
    socks5::put_udp_header(&mut lagging_frame, &lagging_target);
    lagging_frame.extend_from_slice(b"fresh");

    tokio::time::timeout(
        Duration::from_secs(1),
        association.take(&lagging_frame, client_addr),
    )
    .await
    .expect("take must not stall on a lagging closed flow");
    assert_eq!(
        association.record.flows, 1,
        "a replacement flow opens once the stale closed entry is cleared"
    );
    assert!(
        association.table.is_open(socks5::AddressRef {
            host: socks5::HostRef::Ip(Ipv4Addr::new(127, 0, 0, 5).into()),
            port: 53,
        }),
        "replacement flow must be open"
    );

    // Sibling flow continues to receive datagrams without stalling.
    let mut sibling_frame = Vec::new();
    socks5::put_udp_header(&mut sibling_frame, &sibling_target);
    sibling_frame.extend_from_slice(b"sibling");
    tokio::time::timeout(
        Duration::from_secs(1),
        association.take(&sibling_frame, client_addr),
    )
    .await
    .expect("sibling take must not stall");
    let delivered = sibling_rx.try_recv().expect("sibling receives payload");
    assert_eq!(delivered.payload(), b"sibling");

    // Releasing the lagging flow lets it finish; its stale id must not replace the new flow.
    let _ = release_tx.send(());
    tokio::task::yield_now().await;
    association.reap_finished();
    assert!(
        association.table.is_open(socks5::AddressRef {
            host: socks5::HostRef::Ip(Ipv4Addr::new(127, 0, 0, 5).into()),
            port: 53,
        }),
        "late completion of the stale flow id must not disturb the replacement flow"
    );

    // Tear down spawned flows so the test leaves no lingering tasks.
    association.table = Table::default();
    association.flows.abort_all();
    while association.flows.join_next().await.is_some() {}
}

/// Telemetry counters on `Association::record` saturate at `u64::MAX` instead of panicking under
/// `overflow-checks = true`.
#[tokio::test]
async fn association_record_counters_saturate_at_u64_max() {
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
    let client_addr = client.local_addr().expect("an address");
    let (mut association, _returned) = association(client_addr).await;

    association.record.flows = u64::MAX;
    association.record.evicted.own = u64::MAX;
    association.record.evicted.other = u64::MAX;
    association.record.writes = u64::MAX;
    association.record.sent.datagrams = u64::MAX;
    association.record.sent.bytes = u64::MAX;
    association.record.received.datagrams = u64::MAX;
    association.record.received.bytes = u64::MAX;
    association.record.dropped.foreign = u64::MAX;
    association.record.dropped.fragment = u64::MAX;
    association.record.dropped.malformed = u64::MAX;
    association.record.dropped.full = u64::MAX;
    association.record.dropped.refused = u64::MAX;
    association.record.dropped.no_slot = u64::MAX;
    association.record.dropped.unsent = u64::MAX;

    let foreign: SocketAddr = "127.0.0.2:9".parse().expect("foreign");
    association.take(b"x", foreign).await;
    association
        .take(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53], client_addr)
        .await;
    association.take(&[0, 0], client_addr).await;

    let target = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
        port: 53,
    });
    let mut valid = Vec::new();
    socks5::put_udp_header(&mut valid, &target);
    valid.extend_from_slice(b"hello");
    association.take(&valid, client_addr).await;

    let reply = Reply {
        target,
        payload: Bytes::from_static(b"world"),
    };
    association.give_one(&reply).await;

    assert_eq!(association.record.flows, u64::MAX);
    assert_eq!(association.record.writes, u64::MAX);
    assert_eq!(association.record.sent.datagrams, u64::MAX);
    assert_eq!(association.record.sent.bytes, u64::MAX);
    assert_eq!(association.record.received.datagrams, u64::MAX);
    assert_eq!(association.record.received.bytes, u64::MAX);
    assert_eq!(association.record.dropped.foreign, u64::MAX);
    assert_eq!(association.record.dropped.fragment, u64::MAX);
    assert_eq!(association.record.dropped.malformed, u64::MAX);

    association.table = Table::default();
    association.flows.abort_all();
    while association.flows.join_next().await.is_some() {}
}

/// `touch_batch_targets` collapses consecutive replies sharing one `Arc<Address>` into a single
/// touch while touching every distinct target in a mixed batch.
#[test]
fn touch_batch_targets_deduplicates_consecutive_arc_targets() {
    let a = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(127, 0, 0, 10).into()),
        port: 443,
    });
    let b = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(127, 0, 0, 11).into()),
        port: 443,
    });
    let c = Arc::new(Address {
        host: Host::Name("example.test".into()),
        port: 53,
    });

    // Single-flow burst of 8 replies sharing one `Arc<Address>`: touched once.
    let single_flow: Vec<Reply> = (0..BATCH)
        .map(|_| Reply {
            target: a.clone(),
            payload: Bytes::from_static(b"x"),
        })
        .collect();
    let mut seen = Vec::new();
    let count = touch_batch_targets(&single_flow, |target| seen.push(target.clone()));
    assert_eq!(count, 1);
    assert_eq!(seen, vec![(*a).clone()]);

    // Mixed batch `[A, A, B, B, A, C]`: consecutive duplicates collapse, distinct runs stay.
    let mixed = vec![
        Reply {
            target: a.clone(),
            payload: Bytes::from_static(b"1"),
        },
        Reply {
            target: a.clone(),
            payload: Bytes::from_static(b"2"),
        },
        Reply {
            target: b.clone(),
            payload: Bytes::from_static(b"3"),
        },
        Reply {
            target: b.clone(),
            payload: Bytes::from_static(b"4"),
        },
        Reply {
            target: a.clone(),
            payload: Bytes::from_static(b"5"),
        },
        Reply {
            target: c.clone(),
            payload: Bytes::from_static(b"6"),
        },
    ];
    seen.clear();
    let count = touch_batch_targets(&mixed, |target| seen.push(target.clone()));
    assert_eq!(count, 4);
    assert_eq!(
        seen,
        vec![(*a).clone(), (*b).clone(), (*a).clone(), (*c).clone()]
    );
}

/// `Association::give` refreshes expiry for every distinct target in a mixed batch while leaving
/// untouched flows to expire on schedule.
#[tokio::test(start_paused = true)]
async fn give_refreshes_distinct_targets_in_a_mixed_batch() {
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
    let client_addr = client.local_addr().expect("an address");
    let (mut association, mut returned) = association(client_addr).await;
    let t0 = Instant::now();

    let target_a = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(127, 0, 0, 20).into()),
        port: 53,
    });
    let target_b = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(127, 0, 0, 21).into()),
        port: 53,
    });
    let target_idle = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(127, 0, 0, 22).into()),
        port: 53,
    });

    for target in [&target_a, &target_b, &target_idle] {
        let permit = association
            .link
            .udp_flows()
            .free(&association.owner, t0)
            .expect("permit");
        let (tx, _rx) = mpsc::channel(QUEUE);
        association.table.open(target.clone(), tx, permit, t0);
    }

    tokio::time::advance(FLOW_TIMEOUT / 2).await;

    for target in [&target_a, &target_a, &target_b, &target_b] {
        association
            .replies
            .try_send(Reply {
                target: target.clone(),
                payload: Bytes::from_static(b"ok"),
            })
            .expect("queue reply");
    }
    let first = returned.try_recv().expect("first reply");
    association.give(first, &mut returned).await;

    tokio::time::advance(FLOW_TIMEOUT / 2 + Duration::from_secs(1)).await;
    association.table.expire(Instant::now());

    assert!(association.table.is_open(socks5::AddressRef {
        host: socks5::HostRef::Ip(Ipv4Addr::new(127, 0, 0, 20).into()),
        port: 53,
    }));
    assert!(association.table.is_open(socks5::AddressRef {
        host: socks5::HostRef::Ip(Ipv4Addr::new(127, 0, 0, 21).into()),
        port: 53,
    }));
    assert!(!association.table.is_open(socks5::AddressRef {
        host: socks5::HostRef::Ip(Ipv4Addr::new(127, 0, 0, 22).into()),
        port: 53,
    }));
}

/// `Association::take_batch` drains up to `RECV_BATCH` already-ready uplink SOCKS5 UDP datagrams
/// in one wake, preserves delivery order, counts malformed frames accurately, and leaves datagrams
/// beyond `RECV_BATCH` queued for the next wake.
#[tokio::test]
async fn take_batch_drains_ready_uplink_burst_in_order_and_respects_batch_cap() {
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
    let client_addr = client.local_addr().expect("client addr");
    let (mut association, _returned) = association(client_addr).await;
    let assoc_addr = association.socket.local_addr().expect("association addr");

    let target = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(127, 0, 0, 30).into()),
        port: 53,
    });
    let now = Instant::now();
    let permit = association
        .link
        .udp_flows()
        .free(&association.owner, now)
        .expect("permit");
    let (tx, mut rx) = mpsc::channel(QUEUE);
    association.table.open(target.clone(), tx, permit, now);

    // Queue `RECV_BATCH + 6` frames: 1 malformed frame at index 3, the rest valid payloads.
    let total_frames = RECV_BATCH + 6;
    let mut expected_payloads = Vec::new();
    for seq in 0..total_frames {
        if seq == 3 {
            client
                .send_to(&[0, 0], assoc_addr)
                .await
                .expect("send malformed frame");
            continue;
        }
        let payload = format!("pkt-{seq:02}");
        let mut frame = Vec::new();
        socks5::put_udp_header(&mut frame, &target);
        frame.extend_from_slice(payload.as_bytes());
        client
            .send_to(&frame, assoc_addr)
            .await
            .expect("send valid frame");
        expected_payloads.push(payload.into_bytes());
    }

    let mut buf = vec![0; MAX_UDP_PAYLOAD];

    // First wake: drains exactly `RECV_BATCH` datagrams (31 valid + 1 malformed).
    let (len, from) = tokio::time::timeout(TIMEOUT, association.socket.recv_from(&mut buf))
        .await
        .expect("first datagram arrives")
        .expect("recv_from first");
    association
        .take_batch(&mut buf, len, from)
        .await
        .expect("first take_batch succeeds");
    assert_eq!(association.record.dropped.malformed, 1);
    assert_eq!(
        association.record.sent.datagrams,
        u64::try_from(RECV_BATCH - 1).expect("fits")
    );

    // Second wake: drains the remaining 6 valid datagrams and hits `WouldBlock`.
    let (len, from) = tokio::time::timeout(TIMEOUT, association.socket.recv_from(&mut buf))
        .await
        .expect("remaining datagrams arrive")
        .expect("recv_from remaining");
    association
        .take_batch(&mut buf, len, from)
        .await
        .expect("second take_batch succeeds");
    assert_eq!(
        association.record.sent.datagrams,
        u64::try_from(expected_payloads.len()).expect("fits")
    );
    assert_eq!(association.record.dropped.malformed, 1);
    assert_eq!(
        association
            .socket
            .try_recv_from(&mut buf)
            .unwrap_err()
            .kind(),
        ErrorKind::WouldBlock
    );

    let mut delivered = Vec::new();
    while let Ok(item) = rx.try_recv() {
        delivered.push(item.payload().to_vec());
    }
    assert_eq!(delivered, expected_payloads);
}
