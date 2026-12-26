use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;

/// The server's template parser reads back the target the client names, for each kind of host.
#[test]
fn the_server_reads_back_the_target_in_the_path() {
    for (host, path) in [
        (
            Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
            "/.well-known/masque/udp/192.0.2.1/53/",
        ),
        (
            Host::Ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()),
            "/.well-known/masque/udp/2001%3Adb8%3A%3A1/53/",
        ),
        (
            Host::Name("dns.example.test".into()),
            "/.well-known/masque/udp/dns.example.test/53/",
        ),
    ] {
        let target = Address { host, port: 53 };
        assert_eq!(template_path(&target).as_deref(), Some(path), "{target}");
        assert_eq!(
            crate::tunnel::udp::parse_target(path, None),
            Ok((target.host.to_string(), 53))
        );
    }
}

#[test]
fn a_target_with_port_0_has_no_path() {
    let target = Address {
        host: Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
        port: 0,
    };
    assert_eq!(template_path(&target), None);
}

#[test]
fn a_target_with_empty_host_has_no_path() {
    let target = Address {
        host: Host::Name("".into()),
        port: 53,
    };
    assert_eq!(template_path(&target), None);
}

/// Single-allocation `template_path` matches the reference percent-encoded formatting
/// byte-for-byte and pre-sizes capacity exactly across names, IPv4, and IPv6 literals.
#[test]
fn template_path_matches_reference_and_pre_sizes_capacity() {
    let cases = [
        (Host::Name("dns.example.test".into()), 1),
        (Host::Name("AZaz09-._~".into()), 53),
        (Host::Name("a/b c%d:e".into()), 443),
        (Host::Name("café.example".into()), 8443),
        (Host::Ip(Ipv4Addr::LOCALHOST.into()), 53),
        (Host::Ip(Ipv4Addr::BROADCAST.into()), 65535),
        (Host::Ip(Ipv6Addr::LOCALHOST.into()), 53),
        (
            Host::Ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()),
            443,
        ),
        (
            Host::Ip(
                Ipv6Addr::new(
                    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                )
                .into(),
            ),
            65535,
        ),
        (Host::Ip(Ipv4Addr::BROADCAST.to_ipv6_mapped().into()), 12345),
    ];
    for (host, port) in cases {
        let target = Address { host, port };
        let expected = format!(
            "{WELL_KNOWN_PREFIX}{}/{}/",
            crate::percent::encode_template_host(&target.host.to_string()),
            target.port
        );
        let actual = template_path(&target).expect("valid target");
        assert_eq!(actual, expected, "{target}");
        assert_eq!(
            actual.capacity(),
            actual.len(),
            "exact pre-sizing avoids reallocation for {target}"
        );
    }
}

#[test]
fn encoded_template_host_len_matches_percent_encoder() {
    for host in [
        "",
        "AZaz09-._~",
        "dns.example.test",
        "::1",
        "2001:db8::1",
        "a/b c%d:e",
        "café.example",
    ] {
        let encoded = crate::percent::encode_template_host(host).to_string();
        assert_eq!(encoded_template_host_len(host), encoded.len(), "{host:?}");
    }
}

#[test]
fn port_digits_and_template_path_capacity_match_at_decimal_boundaries() {
    let cases = [
        (1u16, 1usize),
        (9, 1),
        (10, 2),
        (99, 2),
        (100, 3),
        (999, 3),
        (1000, 4),
        (9999, 4),
        (10000, 5),
        (65535, 5),
    ];
    for (port, expected_digits) in cases {
        assert_eq!(port_digits(port), expected_digits, "port {port}");
        let target = Address {
            host: Host::Name("example.test".into()),
            port,
        };
        let path = template_path(&target).expect("valid target");
        assert_eq!(
            path.capacity(),
            path.len(),
            "exact capacity for port {port}"
        );
    }
}

#[test]
fn the_request_fields_carry_the_credentials_and_the_capsule_protocol() {
    let mut credentials = Fields::new();
    credentials.append("proxy-authorization", FieldValue::from_static("Basic eDp5"));
    let fields = request_fields(&credentials);
    let lines: Vec<_> = fields
        .iter()
        .map(|(name, value)| (name, value.as_bytes()))
        .collect();
    assert_eq!(
        lines,
        [
            ("proxy-authorization", &b"Basic eDp5"[..]),
            ("capsule-protocol", b"?1"),
        ]
    );
}

/// A status and fields, as a response gives them.
fn response(status: &str, fields: &[(&'static str, &'static str)]) -> (Status, Fields) {
    let status = Status::parse(status.as_bytes()).expect("a status");
    let fields = fields
        .iter()
        .map(|&(name, value)| (name, FieldValue::from_static(value)))
        .collect();
    (status, fields)
}

/// A 2xx opens the tunnel, with or without `capsule-protocol`: RFC 9297 §3.4 makes sending it a
/// SHOULD, not a MUST.
#[test]
fn a_2xx_that_can_start_the_capsule_protocol_opens_the_tunnel() {
    for (status, fields) in [
        response("200", &[("capsule-protocol", "?1")]),
        response("200", &[]),
        response("201", &[("proxy-status", "volto")]),
    ] {
        assert!(opens_tunnel(&status, &fields), "{status} {fields:?}");
    }
}

/// A 4xx will not change, so it is a refusal. Every other status that opens no tunnel may pass,
/// so it is a failure.
#[test]
fn only_a_4xx_is_a_refusal() {
    for status in ["400", "403", "407"] {
        let (status, _) = response(status, &[]);
        assert_eq!(refusal(&status), Outcome::Refused, "{status}");
    }
    for status in ["200", "204", "302", "500", "502", "503", "504"] {
        let (status, _) = response(status, &[]);
        assert_eq!(refusal(&status), Outcome::Failed, "{status}");
    }
}

#[test]
fn a_response_that_cannot_start_the_capsule_protocol_opens_no_tunnel() {
    for (status, fields) in [
        response("204", &[]),
        response("205", &[]),
        response("206", &[]),
        response("200", &[("content-length", "0")]),
        response("200", &[("content-type", "text/plain")]),
        response("403", &[]),
        response("302", &[]),
    ] {
        assert!(!opens_tunnel(&status, &fields), "{status} {fields:?}");
    }
}

/// Reusing one pinned `Sleep` across repeated capsule writes resets its deadline each time,
/// and a stalled write times out at `FLOW_TIMEOUT`.
#[tokio::test(start_paused = true)]
async fn pinned_capsule_sleep_resets_deadline_and_times_out_stalled_writes() {
    use std::time::Duration;

    let mut sleep = std::pin::pin!(tokio::time::sleep(FLOW_TIMEOUT));

    // First write completes near the deadline; total elapsed stays under one FLOW_TIMEOUT.
    let near = FLOW_TIMEOUT - Duration::from_secs(1);
    let first = with_flow_timeout(sleep.as_mut(), async {
        tokio::time::sleep(near).await;
        1usize
    })
    .await;
    assert_eq!(first, Ok(1));

    // Second write also takes `near` seconds, crossing the original deadline and proving
    // `reset` pushed the pinned timer forward cleanly.
    let second = with_flow_timeout(sleep.as_mut(), async {
        tokio::time::sleep(near).await;
        2usize
    })
    .await;
    assert_eq!(second, Ok(2));

    // A stalled write times out at exact `FLOW_TIMEOUT`.
    let started = tokio::time::Instant::now();
    let stalled = with_flow_timeout(sleep.as_mut(), std::future::pending::<()>()).await;
    assert_eq!(stalled, Err(()));
    assert_eq!(started.elapsed(), FLOW_TIMEOUT);
}

#[test]
fn deadline_after_clamps_overflow_to_far_future_without_panicking() {
    use std::time::Duration;

    let now = tokio::time::Instant::now();
    assert_eq!(deadline_after(now, Duration::ZERO), now);
    assert_eq!(
        deadline_after(now, FLOW_TIMEOUT),
        now.checked_add(FLOW_TIMEOUT)
            .expect("FLOW_TIMEOUT fits in Instant")
    );
    assert!(deadline_after(now, Duration::MAX) > now);
}

#[tokio::test]
async fn reply_burst_drains_up_to_burst_in_order_and_leaves_excess_queued() {
    let target = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
        port: 53,
    });
    let (tx, mut rx) = mpsc::channel(BURST + 8);
    let mut queued: std::collections::VecDeque<Bytes> =
        (1u8..=40).map(|n| Bytes::copy_from_slice(&[n])).collect();
    let first = queued.pop_front().expect("first");
    assert!(forward_reply_burst(&target, &tx, first, || queued.pop_front()).await);

    let mut received = Vec::new();
    while let Ok(reply) = rx.try_recv() {
        assert_eq!(reply.target, target);
        received.push(reply.payload[0]);
    }
    let expected: Vec<u8> = (1u8..=u8::try_from(BURST).expect("BURST fits in u8")).collect();
    assert_eq!(received, expected);
    assert_eq!(queued.len(), 40 - BURST);
    assert_eq!(queued.front().map(|b| b[0]), Some(33));
}

#[tokio::test]
async fn reply_burst_awaits_full_fallback_then_yields_without_dropping() {
    let target = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
        port: 53,
    });
    let (tx, mut rx) = mpsc::channel::<Reply>(2);
    let mut queued: std::collections::VecDeque<Bytes> =
        (1u8..=10).map(|n| Bytes::copy_from_slice(&[n])).collect();
    let first = queued.pop_front().expect("first");

    // Receiver drains asynchronously so the 3rd packet hits `TrySendError::Full`, awaits
    // space, delivers packet 3, and stops the burst instead of draining packets 4..=10.
    let consumer = tokio::spawn(async move {
        let mut got = Vec::new();
        for _ in 0..3 {
            let reply = rx.recv().await.expect("reply");
            got.push(reply.payload[0]);
        }
        got
    });

    assert!(forward_reply_burst(&target, &tx, first, || queued.pop_front()).await);
    let got = consumer.await.expect("consumer task");
    assert_eq!(got, vec![1, 2, 3]);
    assert_eq!(queued.front().map(|b| b[0]), Some(4));
    assert_eq!(queued.len(), 7);
}

#[tokio::test]
async fn reply_burst_returns_false_when_replies_channel_is_closed() {
    let target = Arc::new(Address {
        host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
        port: 53,
    });
    let (tx, rx) = mpsc::channel(4);
    drop(rx);
    let mut called = false;
    assert!(
        !forward_reply_burst(&target, &tx, Bytes::from_static(b"a"), || {
            called = true;
            Some(Bytes::from_static(b"b"))
        })
        .await
    );
    assert!(!called);
}
