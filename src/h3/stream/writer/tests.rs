use std::collections::{BTreeSet, VecDeque};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use tokio::net::UdpSocket;

use super::*;
use crate::h3::answers::{ANSWER_ROOM, step_drop, step_start, window_for};
use crate::h3::message::FieldValue;

#[test]
fn static_response_frames_match_dynamic_encoder_byte_for_byte() {
    let cases: [(Status, &[(&str, &str)]); 12] = [
        (Status::OK, &[]),
        (Status::OK, &[("capsule-protocol", "?1")]),
        (Status::BAD_REQUEST, &[]),
        (
            Status::FORBIDDEN,
            &[("proxy-status", "volto; error=destination_ip_prohibited")],
        ),
        (
            Status::FORBIDDEN,
            &[("proxy-status", "volto; error=http_request_denied")],
        ),
        (
            Status::PROXY_AUTHENTICATION_REQUIRED,
            &[("proxy-authenticate", "Basic realm=\"proxy\"")],
        ),
        (Status::REQUEST_HEADER_FIELDS_TOO_LARGE, &[]),
        (
            Status::INTERNAL_SERVER_ERROR,
            &[("proxy-status", "volto; error=proxy_internal_error")],
        ),
        (Status::NOT_IMPLEMENTED, &[]),
        (
            Status::BAD_GATEWAY,
            &[("proxy-status", "volto; error=dns_error")],
        ),
        (
            Status::SERVICE_UNAVAILABLE,
            &[("proxy-status", "volto; error=connection_limit_reached")],
        ),
        (
            Status::GATEWAY_TIMEOUT,
            &[("proxy-status", "volto; error=dns_timeout")],
        ),
    ];

    for (status, pairs) in cases {
        let mut fields = Fields::new();
        for (name, value) in pairs {
            fields.append(*name, FieldValue::parse(value.as_bytes()).expect("valid"));
        }
        let fast = static_response_frame(status, &fields)
            .unwrap_or_else(|| panic!("expected fast path for {status} {pairs:?}"));
        let encoded = headers_frame(
            std::iter::once((&b":status"[..], status.as_str().as_bytes())).chain(
                fields
                    .iter()
                    .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
            ),
        );
        assert_eq!(fast, encoded, "mismatch for {status} {pairs:?}");
    }

    // Non-matching status, dynamic next-hop values, or extra fields fall back to the dynamic
    // encoder.
    assert!(static_response_frame(Status::FORBIDDEN, &Fields::new()).is_none());
    let mut dynamic_hop = Fields::new();
    dynamic_hop.append(
        "proxy-status",
        FieldValue::from_static("volto; error=connection_refused; next-hop=\"192.0.2.1:443\""),
    );
    assert!(static_response_frame(Status::BAD_GATEWAY, &dynamic_hop).is_none());
    let mut two = Fields::new();
    two.append("capsule-protocol", FieldValue::from_static("?1"));
    two.append("x-other", FieldValue::from_static("1"));
    assert!(static_response_frame(Status::OK, &two).is_none());
}

fn data_block(payload_len: usize) -> BytesMut {
    let mut block = BytesMut::zeroed(frame::DATA_HEADER_ROOM + payload_len);
    block[frame::DATA_HEADER_ROOM..].fill(0x5a);
    block
}

/// Loopback QUIC pair fronted by a pausable UDP relay so tests can freeze ACKs and fill
/// `send_window` deterministically without a shaper.
struct PausedPair {
    _client: quicapi::Connection,
    handle: Handle,
    paused: Arc<AtomicBool>,
    tasks: [tokio::task::JoinHandle<()>; 2],
}

impl Drop for PausedPair {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn paused_pair(
    server_send_window: u64,
    client_transport: quicapi::TransportConfig,
) -> PausedPair {
    let mut server_transport = quicapi::TransportConfig::default();
    server_transport.send_window(server_send_window);
    let (server_config, mut client_config) = crate::quic::tests::loopback_configs(server_transport);
    client_config.transport_config(Arc::new(client_transport));

    let bind = "127.0.0.1:0".parse().expect("bind address");
    let server_ep = quicapi::Endpoint::server(server_config, bind).expect("server endpoint");
    let server_addr = server_ep.local_addr().expect("server addr");
    let front = Arc::new(UdpSocket::bind(bind).await.expect("front socket"));
    let back = Arc::new(UdpSocket::bind(bind).await.expect("back socket"));
    let relay_addr = front.local_addr().expect("relay addr");
    let client_addr: Arc<Mutex<Option<std::net::SocketAddr>>> = Arc::new(Mutex::new(None));
    let paused = Arc::new(AtomicBool::new(false));

    let up = tokio::spawn({
        let (front, back, client_addr, paused) = (
            front.clone(),
            back.clone(),
            client_addr.clone(),
            paused.clone(),
        );
        async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = front.recv_from(&mut buf).await {
                *client_addr.lock().expect("client addr") = Some(from);
                if !paused.load(Ordering::Relaxed) {
                    let _ = back.send_to(&buf[..n], server_addr).await;
                }
            }
        }
    });
    let down = tokio::spawn({
        let paused = paused.clone();
        async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, _)) = back.recv_from(&mut buf).await {
                let to = *client_addr.lock().expect("client addr");
                if !paused.load(Ordering::Relaxed)
                    && let Some(to) = to
                {
                    let _ = front.send_to(&buf[..n], to).await;
                }
            }
        }
    });

    let mut client_ep = quicapi::Endpoint::client(bind).expect("client endpoint");
    client_ep.set_default_client_config(client_config);
    let (client, server) = tokio::join!(
        client_ep
            .connect(relay_addr, "localhost")
            .expect("start connecting"),
        async {
            server_ep
                .accept()
                .await
                .expect("incoming")
                .await
                .expect("server handshake")
        }
    );
    let mut handle = Handle::for_tests(server);
    handle.send_window = server_send_window;
    PausedPair {
        _client: client.expect("client handshake"),
        handle,
        paused,
        tasks: [up, down],
    }
}

async fn park_bulk_at_full_send_window(
    pair: &PausedPair,
) -> tokio::task::JoinHandle<Result<(), StreamError>> {
    let (send_a, _recv_a) = pair.handle.quic.open_bi().await.expect("open bulk stream");
    let mut bulk = Writer::new(&pair.handle, send_a);
    pair.paused.store(true, Ordering::Relaxed);
    bulk.send_data_in_place(data_block(16 * 1024))
        .await
        .expect("fill send_window");
    let parked = tokio::spawn(async move { bulk.send_data_in_place(data_block(16 * 1024)).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !parked.is_finished(),
        "bulk relay must block on send_window"
    );
    parked
}

async fn expect_finish(task: tokio::task::JoinHandle<Result<(), StreamError>>, label: &str) {
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap_or_else(|_| panic!("{label} must finish once ACKs arrive"))
        .expect("write task")
        .expect("write result");
}

#[tokio::test]
async fn first_small_data_uses_answer_room_and_second_waits() {
    // Exact encoded size of a 16 KiB DATA frame (5-byte header + 16 KiB payload).
    let pair = paused_pair(16 * 1024 + 5, quicapi::TransportConfig::default()).await;
    let parked_bulk = park_bulk_at_full_send_window(&pair).await;

    let (send_b, _recv_b) = pair.handle.quic.open_bi().await.expect("open probe stream");
    let mut probe = Writer::new(&pair.handle, send_b);
    tokio::time::timeout(
        Duration::from_millis(20),
        probe.send_data_in_place(data_block(16 * 1024)),
    )
    .await
    .expect("first <= 16 KiB DATA frame must use ANSWER_ROOM while send_window is full")
    .expect("first DATA frame write must succeed");
    assert_eq!(*pair.handle.shared.answers.subscribe().borrow(), 0);

    let second = tokio::spawn(async move { probe.send_data_in_place(data_block(1024)).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !second.is_finished(),
        "second DATA must not use ANSWER_ROOM"
    );

    pair.paused.store(false, Ordering::Relaxed);
    expect_finish(parked_bulk, "parked bulk relay").await;
    expect_finish(second, "second write").await;
}

#[tokio::test]
async fn first_oversized_data_does_not_use_answer_room() {
    let pair = paused_pair(16 * 1024 + 5, quicapi::TransportConfig::default()).await;
    let parked_bulk = park_bulk_at_full_send_window(&pair).await;

    let (send_b, _recv_b) = pair.handle.quic.open_bi().await.expect("open probe stream");
    let mut probe = Writer::new(&pair.handle, send_b);
    let oversized =
        tokio::spawn(async move { probe.send_data_in_place(data_block(16 * 1024 + 1)).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!oversized.is_finished(), "first DATA > 16 KiB must block");

    pair.paused.store(false, Ordering::Relaxed);
    expect_finish(oversized, "oversized write").await;
    expect_finish(parked_bulk, "parked bulk relay").await;
}

#[tokio::test]
async fn zero_credit_peer_first_data_does_not_hold_answers_or_sibling_relays() {
    for stream_window in [0u32, 64u32] {
        let mut client_transport = quicapi::TransportConfig::default();
        client_transport.stream_receive_window(stream_window.into());
        let pair = paused_pair(10_000_000, client_transport).await;

        let (send_stalled, _recv) = pair.handle.quic.open_bi().await.expect("open stalled");
        let mut stalled = Writer::new(&pair.handle, send_stalled);
        let mut stalled_fut = Box::pin(stalled.send_data_in_place(data_block(1024)));

        let pending = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(stalled_fut.as_mut().poll(cx).is_pending())
        })
        .await;
        assert!(
            pending,
            "stalled first DATA must stay Pending ({stream_window})"
        );
        assert_eq!(
            *pair.handle.shared.answers.subscribe().borrow(),
            0,
            "Answering must drop immediately on Pending ({stream_window})"
        );

        if stream_window > 0 {
            let (send_sibling, _recv) = pair.handle.quic.open_bi().await.expect("open sibling");
            let mut sibling = Writer::new(&pair.handle, send_sibling);
            tokio::time::timeout(
                Duration::from_millis(200),
                sibling.send_data_in_place(data_block(32)),
            )
            .await
            .expect("sibling relay must not be blocked by stalled first DATA")
            .expect("sibling write");
        }
        drop(stalled_fut);
    }
}

#[tokio::test]
async fn multi_frame_small_burst_uses_answer_room_until_budget_exhausted() {
    let pair = paused_pair(16 * 1024 + 5, quicapi::TransportConfig::default()).await;
    let parked_bulk = park_bulk_at_full_send_window(&pair).await;

    let (send_b, _recv_b) = pair.handle.quic.open_bi().await.expect("open probe stream");
    let mut probe = Writer::new(&pair.handle, send_b);
    for idx in 0..3 {
        tokio::time::timeout(
            Duration::from_millis(20),
            probe.send_data_in_place(data_block(1200)),
        )
        .await
        .unwrap_or_else(|_| panic!("small frame {idx} within budget must use ANSWER_ROOM"))
        .expect("small frame write");
    }
    assert_eq!(*pair.handle.shared.answers.subscribe().borrow(), 0);

    // Remaining budget is 16_389 - 3 * 1203 = 12_780 bytes; a 14 KiB frame exceeds it and waits.
    let over_budget =
        tokio::spawn(async move { probe.send_data_in_place(data_block(14 * 1024)).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !over_budget.is_finished(),
        "frame exceeding remaining first_data_room must wait"
    );

    pair.paused.store(false, Ordering::Relaxed);
    expect_finish(parked_bulk, "parked bulk relay").await;
    expect_finish(over_budget, "over-budget write").await;
}

#[tokio::test]
async fn partial_first_data_poll_disarms_remaining_budget() {
    let mut client_transport = quicapi::TransportConfig::default();
    client_transport.stream_receive_window(64u32.into());
    let pair = paused_pair(10_000_000, client_transport).await;

    let (send_stalled, _recv) = pair.handle.quic.open_bi().await.expect("open stalled");
    let mut stalled = Writer::new(&pair.handle, send_stalled);
    let mut stalled_fut = Box::pin(stalled.send_data_in_place(data_block(1024)));
    let pending = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(stalled_fut.as_mut().poll(cx).is_pending())
    })
    .await;
    assert!(pending);
    drop(stalled_fut);
    assert_eq!(
        stalled.first_data_room, 0,
        "partial synchronous poll must irreversibly disarm first_data_room"
    );
}

/// Exhaustive Tier-1 BFS model check over two concurrent `Writer` instances interleaved with
/// `Answers` (`step_start` / `step_drop` / `window_for`), proving monotonic `first_data_room`
/// budget conservation (`sum(admitted_frame_lens) <= FIRST_DATA_ROOM_BUDGET`), irreversible zero
/// latching on oversize or over-budget writes, and exact send-window conservation across every
/// overlapping `Answering` depth (D136, D169).
#[test]
fn model_check_first_data_room_and_answer_window_conservation() {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    struct State {
        room: [u16; 2],
        admitted_bytes: [u32; 2],
        answers: usize,
        active_window: u64,
    }

    const MAX_ANSWERS: usize = 3;
    const BASES: [u64; 4] = [0, 10_000_000, u64::MAX - ANSWER_ROOM, u64::MAX];
    // (payload_len, frame_len) pairs covering empty, small multi-frame bursts (5_463 * 3 = 16_389),
    // exact single-frame cap (16_384 / 16_389), and oversized writes.
    const WRITES: [(usize, usize); 5] = [
        (0, 0),
        (5_460, 5_463),
        (
            FIRST_DATA_MAX_PAYLOAD,
            FIRST_DATA_MAX_PAYLOAD + frame::DATA_HEADER_ROOM,
        ),
        (
            FIRST_DATA_MAX_PAYLOAD + 1,
            FIRST_DATA_MAX_PAYLOAD + frame::DATA_HEADER_ROOM + 1,
        ),
        (usize::MAX, usize::MAX),
    ];

    for base in BASES {
        let raised = base.saturating_add(ANSWER_ROOM);
        let initial = State {
            room: [FIRST_DATA_ROOM_BUDGET, FIRST_DATA_ROOM_BUDGET],
            admitted_bytes: [0, 0],
            answers: 0,
            active_window: base,
        };
        let mut visited = BTreeSet::from([initial]);
        let mut queue = VecDeque::from([initial]);
        let mut saw_zero_edge = false;
        let mut saw_overlap_edge = false;
        let mut saw_oversized_disable = false;
        let mut saw_multi_frame_budget = false;

        while let Some(state) = queue.pop_front() {
            assert_eq!(state.active_window, window_for(base, state.answers));
            for w in 0..2 {
                assert!(state.admitted_bytes[w] <= u32::from(FIRST_DATA_ROOM_BUDGET));
                assert!(
                    state.admitted_bytes[w] + u32::from(state.room[w])
                        <= u32::from(FIRST_DATA_ROOM_BUDGET)
                );
            }

            // Action 1: concurrent HEADERS `Answering::start`.
            if state.answers < MAX_ANSWERS {
                let mut next_answers = state.answers;
                let emitted = step_start(base, &mut next_answers);
                let next_window = emitted.unwrap_or(state.active_window);
                assert_eq!(next_window, window_for(base, next_answers));
                let next = State {
                    answers: next_answers,
                    active_window: next_window,
                    ..state
                };
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }

            // Action 2: concurrent HEADERS `Answering::drop`.
            if state.answers > 0 {
                let mut next_answers = state.answers;
                let emitted = step_drop(base, &mut next_answers);
                let next_window = emitted.unwrap_or(state.active_window);
                assert_eq!(next_window, window_for(base, next_answers));
                let next = State {
                    answers: next_answers,
                    active_window: next_window,
                    ..state
                };
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }

            // Action 3: either writer calls `send_data_in_place` with a boundary write size.
            for writer in 0..2 {
                for (payload_len, frame_len) in WRITES {
                    let mut next = state;
                    let before_room = next.room[writer];
                    let admitted =
                        take_first_data_room(&mut next.room[writer], payload_len, frame_len);
                    let expected = payload_len > 0
                        && payload_len <= FIRST_DATA_MAX_PAYLOAD
                        && frame_len > 0
                        && frame_len <= usize::from(before_room);
                    assert_eq!(admitted, expected);
                    assert!(next.room[writer] <= before_room);

                    if before_room > 0 && payload_len > FIRST_DATA_MAX_PAYLOAD {
                        assert_eq!(next.room[writer], 0);
                        saw_oversized_disable = true;
                    }

                    if admitted {
                        let frame_u32 = u32::try_from(frame_len).expect("admitted fits u16");
                        next.admitted_bytes[writer] += frame_u32;
                        if next.admitted_bytes[writer] > frame_u32 {
                            saw_multi_frame_budget = true;
                        }
                        assert!(
                            next.admitted_bytes[writer] <= u32::from(FIRST_DATA_ROOM_BUDGET),
                            "total admitted bytes must never exceed FIRST_DATA_ROOM_BUDGET"
                        );

                        // Synchronous single-poll `Answering::start` + immediate `Answering::drop`.
                        let mut count = next.answers;
                        let emitted_start = step_start(base, &mut count);
                        if next.answers == 0 {
                            assert_eq!(emitted_start, Some(raised));
                            saw_zero_edge = true;
                        } else {
                            assert_eq!(emitted_start, None);
                            saw_overlap_edge = true;
                        }
                        assert_eq!(window_for(base, count), raised);

                        let emitted_drop = step_drop(base, &mut count);
                        assert_eq!(count, next.answers);
                        if next.answers == 0 {
                            assert_eq!(emitted_drop, Some(base));
                        } else {
                            assert_eq!(emitted_drop, None);
                        }
                        assert_eq!(window_for(base, count), next.active_window);
                    } else {
                        assert_eq!(next.room[writer], 0);
                    }

                    if visited.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }

        assert!(
            saw_zero_edge && saw_overlap_edge && saw_oversized_disable && saw_multi_frame_budget
        );
        assert!(visited.len() >= 16);
    }
}
