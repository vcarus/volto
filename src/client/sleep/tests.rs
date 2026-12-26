use super::*;
use crate::quic::clocks::tests::at;

type Origin = tokio::time::Instant;

/// What the rule closes on for `heard`, opened at `origin`, with no gap recorded, at `now`.
fn closes(heard: &Heard, origin: Origin, now: Reading) -> Option<Silence> {
    closing(heard, at(origin, 0, 0), None, now)
}

/// Awake, the rule closes nothing, however long the silence: on a live path the connection
/// receives at least once in each keep-alive interval, and on a path that dies the silence passes
/// 30 s and then 40 s with no sleep in it, and quinn's idle timer ends the connection. Less than
/// 10 s of sleep in the silence changes nothing.
#[test]
fn awake_the_rule_closes_nothing() {
    let origin = Origin::now();
    let mut heard = Heard {
        count: 0,
        at: at(origin, 0, 0),
    };
    // A receive at every 10 s, 600 s long, and checks at every 7 s.
    for second in 1..=600 {
        if second % 10 == 0 {
            heard.update(second / 10, Some(at(origin, second, 0)));
        }
        if second % 7 == 0 {
            assert_eq!(
                closes(&heard, origin, at(origin, second, 0)),
                None,
                "at {second} s"
            );
        }
    }
    // The path dies after the receive at 600 s.
    for second in [629, 630, 635, 640, 700, 4000] {
        assert_eq!(
            closes(&heard, origin, at(origin, second, 0)),
            None,
            "at {second} s"
        );
    }
    // Half a second of it slept is no sleep, and 9 s are too few.
    let half = Reading::new(
        origin + Duration::from_millis(639_500),
        Some(Duration::from_secs(640)),
    );
    assert_eq!(closes(&heard, origin, half), None);
    assert_eq!(closes(&heard, origin, at(origin, 631, 9)), None);
    assert_eq!(closes(&heard, origin, at(origin, 640, 9)), None);
}

/// The sleep is summed over the silence: four sleeps of 3 s with awake time between them, in a
/// silence of 30 s or more, close the connection, and three do not.
#[test]
fn short_sleeps_in_one_silence_add_up() {
    let origin = Origin::now();
    let heard = Heard {
        count: 0,
        at: at(origin, 0, 0),
    };
    // 5 s awake, then 3 s asleep, three times: 24 s of silence, 9 s slept.
    for nth in 1..=3 {
        assert_eq!(closes(&heard, origin, at(origin, 5 * nth, 3 * nth)), None);
    }
    // 10 s awake more: 34 s of silence, still 9 s slept.
    assert_eq!(closes(&heard, origin, at(origin, 25, 9)), None);
    // A fourth sleep of 3 s: 37 s of silence, 12 s slept.
    let silence = closes(&heard, origin, at(origin, 25, 12)).expect("the rule closes");
    assert_eq!(silence.slept(), Duration::from_secs(12));
}

/// A sleep counts from the connection's last receive: a short sleep that ends a silence of the
/// timeout closes, and a receive after the wake keeps the connection.
#[test]
fn a_sleep_counts_from_the_last_receive() {
    let origin = Origin::now();
    let mut heard = Heard {
        count: 0,
        at: at(origin, 0, 0),
    };
    heard.update(1, Some(at(origin, 8, 0)));
    // A sleep of 25 s 6 s after that receive: 31 s of silence.
    let silence = closes(&heard, origin, at(origin, 14, 25)).expect("the rule closes");
    assert_eq!(silence.slept(), Duration::from_secs(25));
    // A receive after the wake.
    heard.update(2, Some(at(origin, 14, 25)));
    assert_eq!(closes(&heard, origin, at(origin, 15, 25)), None);
    // Two sleeps separated by a receive do not add up.
    heard.update(3, Some(at(origin, 20, 25)));
    assert_eq!(closes(&heard, origin, at(origin, 25, 40)), None);
    heard.update(4, Some(at(origin, 26, 40)));
    assert_eq!(closes(&heard, origin, at(origin, 27, 60)), None);
    // Two sleeps with no receive between them do.
    let silence = closes(&heard, origin, at(origin, 28, 70)).expect("the rule closes");
    assert_eq!(silence.slept(), Duration::from_secs(30));
}

/// The endpoint's reading moves the time only with the connection's own count: a datagram from
/// elsewhere, or another connection's, keeps a silent connection silent.
#[test]
fn a_receive_the_connection_did_not_count_is_not_taken() {
    let origin = Origin::now();
    let mut heard = Heard {
        count: 5,
        at: at(origin, 0, 0),
    };
    heard.update(5, Some(at(origin, 20, 0)));
    // 25 s awake and 10 s asleep since the last receive the connection counted.
    assert!(closes(&heard, origin, at(origin, 25, 10)).is_some());
    // A reading older than the one held does not move it back.
    heard.update(6, Some(at(origin, 10, 0)));
    heard.update(7, Some(at(origin, 5, 0)));
    heard.update(8, None);
    assert_eq!(heard.at.awake(), origin + Duration::from_secs(10));
}

/// A gap recorded after the connection opened closes it, though the connection's own last receive
/// is the wake. A gap that began before the connection opened counts from the opening.
#[test]
fn a_gap_after_the_opening_closes() {
    let origin = Origin::now();
    let opened = at(origin, 10, 0);
    let mut heard = Heard {
        count: 0,
        at: opened,
    };
    // Received at 12 s, then an hour asleep, and a datagram read at the wake.
    heard.update(1, Some(at(origin, 13, 3600)));
    let gap = Gap {
        began: at(origin, 12, 0),
        ended: at(origin, 13, 3600),
    };
    let now = at(origin, 14, 3600);
    let silence = closing(&heard, opened, Some(gap), now).expect("the rule closes");
    assert_eq!(silence.slept(), Duration::from_secs(3600));
    // The same gap, for a connection opened at its end.
    assert_eq!(closing(&heard, at(origin, 13, 3600), Some(gap), now), None);
    assert_eq!(closing(&heard, opened, None, now), None);
    // A gap that began before the connection opened counts from the opening.
    let early = Gap {
        began: at(origin, 5, 0),
        ended: at(origin, 13, 3600),
    };
    let silence = closing(&heard, opened, Some(early), now).expect("the rule closes");
    assert_eq!(silence.slept(), Duration::from_secs(3600));
    // From the opening, the silence is under the timeout.
    let short = Gap {
        began: at(origin, 5, 0),
        ended: at(origin, 13, 25),
    };
    assert_eq!(closing(&heard, opened, Some(short), now), None);
}

#[tokio::test]
async fn open_silence_ticket_is_not_consumed_by_sleep_check() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut client_transport = quicapi::TransportConfig::default();
    client_transport.congestion_controller_factory(Arc::new(crate::congestion::BbrConfig));
    let (server_config, mut client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    client_config.transport_config(Arc::new(client_transport));
    let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
        .expect("bind server");
    let server_addr = server.local_addr().expect("server addr");
    let accept = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming");
        incoming.await.expect("server handshake")
    });

    // A one-hop UDP forwarder so we can blackhole the path after handshake and fill the client's
    // congestion window (`Silence::full == true`).
    let forward_client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind forwarder");
    let forward_addr = forward_client.local_addr().expect("forwarder addr");
    let forward_server = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind forwarder server leg");
    let cut = Arc::new(AtomicBool::new(false));
    let cut_task = Arc::clone(&cut);
    let proxy_task = tokio::spawn(async move {
        let mut client_peer = None;
        let mut c2s = [0u8; 2048];
        let mut s2c = [0u8; 2048];
        loop {
            tokio::select! {
                Ok((n, from)) = forward_client.recv_from(&mut c2s) => {
                    client_peer = Some(from);
                    if !cut_task.load(Ordering::Relaxed) {
                        let _ = forward_server.send_to(&c2s[..n], server_addr).await;
                    }
                }
                Ok((n, _)) = forward_server.recv_from(&mut s2c) => {
                    if let Some(peer) = client_peer && !cut_task.load(Ordering::Relaxed) {
                        let _ = forward_client.send_to(&s2c[..n], peer).await;
                    }
                }
            }
        }
    });

    let mut client =
        quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("bind client");
    client.set_default_client_config(client_config);
    let quic = client
        .connect(forward_addr, "localhost")
        .expect("connect")
        .await
        .expect("client handshake");
    let _server_conn = accept.await.expect("accept task");

    let watch = crate::congestion::watch_of(&quic).expect("bbr watch");
    let (_, ep_config) = crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let endpoint = crate::quic::client_endpoint(
        None,
        ep_config,
        crate::quic::Datapath::Socket,
        None,
        false,
        Duration::from_millis(333),
        0,
    )
    .expect("client endpoint");
    let rule = SleepRule::new(endpoint.received().clone(), quic.clone(), &quic.stats());

    // Cut the path and fill the client's congestion window so `Silence::full` becomes true.
    cut.store(true, Ordering::Relaxed);
    let mut send = quic.open_uni().await.expect("open uni");
    let filler = tokio::spawn(async move {
        let _ = send.write_all(&vec![0x5a; 256 * 1024]).await;
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while watch.due().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("congestion window fills on blackholed path");

    watch.open_ticket_for_test();
    assert!(watch.has_open_ticket());

    assert!(!rule.check());
    assert!(
        watch.has_open_ticket(),
        "SleepRule::check must not consume an open D158 silence ticket via quic.stats()"
    );
    assert!(!rule.check_with_stats(None));
    assert!(
        watch.has_open_ticket(),
        "SleepRule::check_with_stats(None) must preserve an open D158 silence ticket"
    );
    assert_eq!(
        super::super::link::tx_work(&quic),
        None,
        "tx_work must skip quic.stats() while a D158 silence ticket is open"
    );
    assert!(
        watch.has_open_ticket(),
        "tx_work must not consume an open D158 silence ticket"
    );
    filler.abort();
    proxy_task.abort();
}

#[tokio::test]
async fn check_with_stats_matches_check_for_live_and_slept_connections() {
    use crate::quic::clocks::tests::TestClocks;

    let (server_config, client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
        .expect("bind server");
    let server_addr = server.local_addr().expect("server addr");
    let accept = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming");
        incoming.await.expect("server handshake")
    });

    let clocks = TestClocks::new();
    let endpoint = crate::quic::client_endpoint_reading(
        Some(server_addr),
        client_config,
        crate::quic::Datapath::Socket,
        None,
        false,
        Duration::from_millis(150),
        clocks.clone(),
    )
    .expect("client endpoint");
    let quic = endpoint
        .connect(server_addr, "localhost")
        .expect("connect")
        .await
        .expect("client handshake");
    let _server_conn = accept.await.expect("accept task");

    let stats = quic.stats();
    let rule = SleepRule::new(endpoint.received().clone(), quic.clone(), &stats);
    assert!(!rule.check_with_stats(Some(&stats)));
    assert!(!rule.check());
    assert_eq!(rule.closed(), None);

    clocks.pass(Duration::from_secs(20));
    clocks.sleep(Duration::from_secs(15));
    assert!(rule.check_with_stats(Some(&stats)));
    assert_eq!(
        rule.closed().expect("sleep rule closed").slept(),
        Duration::from_secs(15)
    );
    assert!(rule.check());
}
