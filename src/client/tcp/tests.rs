use tokio::net::TcpListener;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;

use super::super::link::tests::loopback_link;
use super::*;
use crate::h3api::{Connection, Fields, Violation};
use crate::quic::SEND_WINDOW;
use crate::quicapi;
use crate::tunnel::tcp::RELAY_BLOCK_SIZE;

/// How long any one step may take before the test fails rather than waits.
const TIMEOUT: Duration = Duration::from_secs(10);

/// A link to a server on loopback, the server half of each connection the server accepts, in
/// order, and the server's task.
fn served_link() -> (Link, UnboundedReceiver<Connection>, JoinHandle<()>) {
    let (server_config, client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
        .expect("the server's endpoint");
    let address = server.local_addr().expect("the server's address");
    let (halves, accepted) = tokio::sync::mpsc::unbounded_channel();
    let serving = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let quic = incoming.await.expect("the server side of the handshake");
            let half = Connection::handshake(quic, TIMEOUT, SEND_WINDOW, Arc::default(), false)
                .await
                .expect("the server half's handshake");
            if halves.send(half).is_err() {
                return;
            }
        }
    });
    (loopback_link(address, client_config), accepted, serving)
}

/// The next server half from `accepted`.
async fn next_half(accepted: &mut UnboundedReceiver<Connection>) -> Connection {
    tokio::time::timeout(TIMEOUT, accepted.recv())
        .await
        .expect("the server accepts a connection")
        .expect("the server's accept loop runs")
}

/// A request whose connection received GOAWAY after the link handed it out goes to a second
/// connection, once, and does not fail a tunnel whose SOCKS5 client has already been told it
/// succeeded.
///
/// The window `send_connect` exists for lies between `Link::connection` and the request. The
/// test puts the GOAWAY there: it takes the first connection from the link, has the server half
/// send GOAWAY, and waits until the connection holds the identifier before the request is sent.
#[tokio::test]
async fn a_request_refused_after_goaway_goes_to_a_new_connection() {
    let (link, mut accepted, serving) = served_link();

    let first = link.connection().await.expect("a first connection");
    let mut first_half = next_half(&mut accepted).await;
    first_half.shutdown().await.expect("send GOAWAY");
    let identifier = tokio::time::timeout(TIMEOUT, first.goaway().wait_for(Option::is_some))
        .await
        .expect("the GOAWAY arrives")
        .map(|seen| *seen);
    assert_eq!(identifier.ok(), Some(Some(0)), "no request was accepted");

    let mut connection = first.clone();
    // Held until the end, so that no drop resets the request before the server half reads it.
    let _request = match send_connect(&mut connection, &link, "example.test:443").await {
        Ok(request) => request,
        Err(error) => panic!("the request must go to a second connection: {error}"),
    };
    assert!(
        !Arc::ptr_eq(&connection, &first),
        "the tunnel holds the second connection"
    );
    let mut second_half = next_half(&mut accepted).await;
    tokio::time::timeout(TIMEOUT, second_half.accept())
        .await
        .expect("the request reaches the second connection")
        .expect("the second connection accepts it");

    link.close();
    serving.abort();
}

/// The `first_byte_ms` field of a `tunnel ended` line, the time to the first byte from the
/// server, is no smaller than `response_ms` when the server sent bytes, and absent when it sent
/// none.
#[tokio::test]
async fn the_first_byte_comes_no_sooner_than_the_response() {
    let (link, mut accepted, serving) = served_link();
    let connection = link.connection().await.expect("a connection");
    let mut half = next_half(&mut accepted).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a listener");
    let activity = Activity::new();

    for payload in [&b"a response body"[..], b""] {
        let mut app = TcpStream::connect(listener.local_addr().expect("its address"))
            .await
            .expect("the local client's socket");
        let (mut local, _) = listener.accept().await.expect("the local socket");
        app.shutdown().await.expect("the local client's EOF");
        let mut tunnel = Tunnel::new(&activity);
        let mut connection = connection.clone();
        let carry = tunnel.carry(
            &mut connection,
            &link,
            "example.com:443",
            &mut local,
            Box::new([]),
        );
        let answer = async {
            let request = half.accept().await.expect("a request");
            let (_, mut stream) = request.resolve().await.expect("a CONNECT");
            stream
                .respond_within(Status::OK, Fields::new())
                .await
                .expect("the response");
            let (mut writer, reader) = stream.split();
            if !payload.is_empty() {
                let mut block = BytesMut::zeroed(DATA_HEADER_ROOM);
                block.extend_from_slice(payload);
                writer.send_data_in_place(block).await.expect("the body");
            }
            writer.finish().expect("the end of the body");
            reader
        };
        let (carried, _reader) =
            tokio::time::timeout(TIMEOUT, async { tokio::join!(carry, answer) })
                .await
                .expect("the tunnel ends");
        assert!(carried.is_ok(), "{}", Outcome(&carried));
        assert_eq!(tunnel.down.received.bytes, payload.len());
        let answered = tunnel.down.answered.expect("the response's time");
        if payload.is_empty() {
            assert_eq!(tunnel.down.first_byte, None, "no byte arrived");
        } else {
            let first_byte = tunnel.down.first_byte.expect("the first byte's time");
            assert!(first_byte >= answered, "{first_byte:?} before {answered:?}");
        }
    }

    link.close();
    serving.abort();
}

/// A retry after `H3_REQUEST_REJECTED` counts all delivered bytes in `tunnel.sent.bytes`, even
/// when the initial send on the first connection failed before `sent.add`.
#[tokio::test]
async fn retry_after_rejection_counts_delivered_early_bytes() {
    let (link, mut accepted, serving) = served_link();
    let mut connection = link.connection().await.expect("a first connection");
    let mut first_half = next_half(&mut accepted).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a listener");
    let activity = Activity::new();

    let mut app = TcpStream::connect(listener.local_addr().expect("its address"))
        .await
        .expect("the local client's socket");
    let (mut local, _) = listener.accept().await.expect("the local socket");
    app.shutdown().await.expect("the local client's EOF");

    let mut tunnel = Tunnel::new(&activity);
    let carry = tunnel.carry(
        &mut connection,
        &link,
        "example.com:443",
        &mut local,
        Box::from(&b"hello"[..]),
    );
    let serve = async {
        let rejected_req = first_half.accept().await.expect("first request");
        let (_, stream) = rejected_req.resolve().await.expect("first CONNECT");
        let (mut w, mut r) = stream.split();
        w.reset(Code::H3_REQUEST_REJECTED);
        r.stop_receiving(Code::H3_REQUEST_REJECTED);
        first_half.shutdown().await.expect("send GOAWAY");

        let mut second_half = next_half(&mut accepted).await;
        let req = second_half.accept().await.expect("retried request");
        let (_, mut stream) = req.resolve().await.expect("retried CONNECT");
        stream
            .respond_within(Status::OK, Fields::new())
            .await
            .expect("200 OK");
        let (mut writer, mut reader) = stream.split();
        let mut got = Vec::new();
        while let Some(chunk) = reader.recv_data().await.expect("read body") {
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, b"hello");
        writer.finish().expect("finish response");
        (second_half, reader)
    };
    let (carried, (_second_half, _reader)) =
        tokio::time::timeout(TIMEOUT, async { tokio::join!(carry, serve) })
            .await
            .expect("retry completes");
    assert!(carried.is_ok(), "{}", Outcome(&carried));
    assert_eq!(tunnel.sent.bytes, 5);

    link.close();
    serving.abort();
}

/// The `ended` field of a `tunnel ended` line tells a stream failure as `as_client` does, so it
/// names the client, not a server, as the side that reset the stream or closed the connection.
#[test]
fn a_local_ending_is_told_as_this_clients() {
    let reset = Err(Failure::Stream(StreamError::from(Violation::stream(
        Code::H3_FRAME_UNEXPECTED,
        "a frame out of place",
    ))));
    assert_eq!(
        Outcome(&reset).to_string(),
        "stream failed: stream reset by this client: H3_FRAME_UNEXPECTED: a frame out of place"
    );
}

/// `Replay` respects its cap, frees held bytes on overshoot or `mark_answered`, and yields
/// bytes for at most one retry.
#[test]
fn replay_enforces_cap_answer_drop_and_single_retry() {
    let mut r = Replay::with_cap(b"abc", 8);
    assert_eq!(r.held_len(), 3);
    r.keep_unanswered(b"defgh");
    assert_eq!(r.held_len(), 8);
    let taken = r.take_for_retry().expect("first retry succeeds");
    assert_eq!(&taken[..], b"abcdefgh");
    assert_eq!(r.held_len(), 0);
    assert!(r.take_for_retry().is_none(), "second retry is refused");

    let mut capped = Replay::with_cap(b"1234", 8);
    capped.keep_unanswered(b"56789");
    assert_eq!(capped.held_len(), 0);
    assert!(capped.take_for_retry().is_none());

    let mut answered = Replay::with_cap(b"1234", 8);
    answered.mark_answered();
    assert_eq!(answered.held_len(), 0);
    answered.keep_unanswered(b"56");
    assert_eq!(answered.held_len(), 0);
    assert!(answered.take_for_retry().is_none());

    let mut fixed: Replay<FixedReplayBuf<8>> = Replay::with_storage_cap(b"xy", 8);
    fixed.keep_unanswered(b"zw");
    assert_eq!(&fixed.take_for_retry().expect("fixed retry")[..], b"xyzw");
}

/// `read_local_block` allocates nothing on immediate EOF, reserves `RELAY_BUF_SIZE` (16 KiB)
/// on the first post-early read, and grows to `RELAY_BLOCK_SIZE` (64 KiB) for bulk uploads.
#[tokio::test]
async fn lazy_upload_buffer_defers_and_grows_for_bulk() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let addr = listener.local_addr().expect("addr");

    // Immediate EOF (e.g. `early`-only request): zero post-early buffer bytes allocated.
    let mut app = TcpStream::connect(addr).await.expect("connect");
    let (mut local, _) = listener.accept().await.expect("accept");
    app.shutdown().await.expect("eof");
    let (mut read_half, _) = local.split();
    let mut block = BytesMut::new();
    let mut allocated = false;
    assert_eq!(
        read_local_block(&mut read_half, &mut block, &mut allocated)
            .await
            .expect("eof read"),
        0
    );
    assert_eq!(block.capacity(), 0);
    assert!(!allocated);

    // First post-early read allocates 16 KiB; subsequent bulk chunks transfer 100% cleanly.
    let mut app = TcpStream::connect(addr).await.expect("connect");
    let (mut local, _) = listener.accept().await.expect("accept");
    let (mut read_half, _) = local.split();
    app.write_all(b"small").await.expect("small write");
    let mut block = BytesMut::new();
    let mut allocated = false;
    let n = read_local_block(&mut read_half, &mut block, &mut allocated)
        .await
        .expect("first read");
    assert_eq!(n, 5);
    assert_eq!(block.capacity(), RELAY_BUF_SIZE);
    assert!(block.capacity() < RELAY_BLOCK_SIZE);
    assert_eq!(&block.split()[DATA_HEADER_ROOM..], b"small");

    let bulk = vec![0xab; RELAY_BLOCK_SIZE + 4096];
    let writer = tokio::spawn(async move {
        app.write_all(&bulk).await.expect("bulk write");
        app.shutdown().await.expect("bulk eof");
    });
    let mut got = Vec::new();
    loop {
        let n = read_local_block(&mut read_half, &mut block, &mut allocated)
            .await
            .expect("bulk read");
        if n == 0 {
            break;
        }
        got.extend_from_slice(&block.split()[DATA_HEADER_ROOM..]);
    }
    writer.await.expect("writer task");
    assert_eq!(got.len(), RELAY_BLOCK_SIZE + 4096);
    assert!(got.iter().all(|&b| b == 0xab));
}

#[test]
fn relayed_counter_saturates_instead_of_overflowing() {
    let activity = Activity::new();
    let mut relayed = Relayed {
        bytes: usize::MAX - 4,
        activity: &activity,
    };
    relayed.add(10);
    assert_eq!(relayed.bytes, usize::MAX);
}

/// Single-chunk downloads write directly via `write_single` without ever allocating `batch`, while
/// multi-chunk bursts coalesce into `batch` and deliver every byte in order.
#[tokio::test]
async fn download_skips_batch_allocation_for_single_chunk_and_coalesces_multi_chunk() {
    let (link, mut accepted, serving) = served_link();
    let mut connection = link.connection().await.expect("a connection");
    let mut half = next_half(&mut accepted).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let addr = listener.local_addr().expect("addr");
    let activity = Activity::new();

    // Case 1: single-chunk download leaves `batch.capacity() == 0`.
    {
        let mut app = TcpStream::connect(addr).await.expect("connect");
        let (mut local, _) = listener.accept().await.expect("accept");
        let (_, mut write_half) = local.split();
        let (_client_writer, pending) = send_connect(&mut connection, &link, "example.test:443")
            .await
            .expect("send connect");

        let server = async {
            let req = half.accept().await.expect("request");
            let (_, mut stream) = req.resolve().await.expect("CONNECT");
            stream
                .respond_within(Status::OK, Fields::new())
                .await
                .expect("200 OK");
            let (mut writer, reader) = stream.split();
            let mut block = BytesMut::zeroed(DATA_HEADER_ROOM);
            block.extend_from_slice(b"single-chunk-payload");
            writer.send_data_in_place(block).await.expect("send chunk");
            writer.finish().expect("finish");
            reader
        };
        let client = async {
            let response = pending.response().await.expect("response");
            let mut tunnel = response.tunnel.expect("tunnel");
            let started = Instant::now();
            let mut down = Download {
                answered: Some(Duration::ZERO),
                first_byte: None,
                received: Relayed {
                    bytes: 0,
                    activity: &activity,
                },
            };
            let mut batch = Vec::new();
            drain_tunnel(&mut tunnel, &mut write_half, started, &mut down, &mut batch)
                .await
                .map_err(|failure| Outcome(&Err(failure)).to_string())
                .expect("drain single chunk");
            write_half.shutdown().await.expect("shutdown");
            (batch.capacity(), down.received.bytes, down.first_byte)
        };
        let reader = async {
            let mut got = Vec::new();
            app.read_to_end(&mut got).await.expect("read app");
            got
        };
        let (_server_reader, (cap, bytes, first_byte), got) =
            tokio::time::timeout(TIMEOUT, async { tokio::join!(server, client, reader) })
                .await
                .expect("single-chunk download completes");
        assert_eq!(cap, 0, "single-chunk download must not allocate batch");
        assert_eq!(bytes, b"single-chunk-payload".len());
        assert!(first_byte.is_some());
        assert_eq!(got, b"single-chunk-payload");
    }

    // Case 2: multi-chunk burst sent before draining coalesces into `batch` and preserves order.
    {
        let mut app = TcpStream::connect(addr).await.expect("connect");
        let (mut local, _) = listener.accept().await.expect("accept");
        let (_, mut write_half) = local.split();
        let (_client_writer, pending) = send_connect(&mut connection, &link, "example.test:443")
            .await
            .expect("send connect");

        let (sent_tx, sent_rx) = tokio::sync::oneshot::channel::<()>();
        let mut expected = Vec::new();
        for idx in 0u8..8 {
            expected.extend_from_slice(&vec![idx; 1024]);
        }
        let server = async {
            let req = half.accept().await.expect("request");
            let (_, mut stream) = req.resolve().await.expect("CONNECT");
            stream
                .respond_within(Status::OK, Fields::new())
                .await
                .expect("200 OK");
            let (mut writer, reader) = stream.split();
            for idx in 0u8..8 {
                let mut block = BytesMut::zeroed(DATA_HEADER_ROOM);
                block.extend_from_slice(&vec![idx; 1024]);
                writer.send_data_in_place(block).await.expect("send piece");
            }
            writer.finish().expect("finish");
            let _ = sent_tx.send(());
            reader
        };
        let client = async {
            let response = pending.response().await.expect("response");
            let mut tunnel = response.tunnel.expect("tunnel");
            let _ = sent_rx.await;
            // Give QUIC loopback one brief tick so multiple DATA frames are queued together.
            tokio::time::sleep(Duration::from_millis(20)).await;
            let started = Instant::now();
            let mut down = Download {
                answered: Some(Duration::ZERO),
                first_byte: None,
                received: Relayed {
                    bytes: 0,
                    activity: &activity,
                },
            };
            let mut batch = Vec::new();
            drain_tunnel(&mut tunnel, &mut write_half, started, &mut down, &mut batch)
                .await
                .map_err(|failure| Outcome(&Err(failure)).to_string())
                .expect("drain multi chunk");
            write_half.shutdown().await.expect("shutdown");
            (batch.len(), batch.capacity(), down.received.bytes)
        };
        let reader = async {
            let mut got = Vec::new();
            app.read_to_end(&mut got).await.expect("read app");
            got
        };
        let (_server_reader, (len, cap, bytes), got) =
            tokio::time::timeout(TIMEOUT, async { tokio::join!(server, client, reader) })
                .await
                .expect("multi-chunk download completes");
        assert_eq!(len, 0, "batch must be cleared after write_batch");
        assert!(cap >= 2, "multi-chunk burst should coalesce into batch");
        assert_eq!(bytes, expected.len());
        assert_eq!(got, expected);
    }

    link.close();
    serving.abort();
}

/// `prepare_initial_upload` frames attempt 1 (`first_early`) while leaving `replay` recording,
/// frames attempt 2 from `replay` and releases the retry buffer immediately before any network
/// await, and handles empty and over-cap initial payloads.
#[test]
fn prepare_initial_upload_releases_retry_buffer_and_preserves_recording() {
    let mut replay = Replay::with_cap(b"hello", 16);
    let (block1, len1) =
        prepare_initial_upload(Some(Box::from(&b"hello"[..])), &mut replay).expect("attempt 1");
    assert_eq!(len1, 5);
    assert_eq!(&block1[..DATA_HEADER_ROOM], &[0u8; DATA_HEADER_ROOM]);
    assert_eq!(&block1[DATA_HEADER_ROOM..], b"hello");
    assert_eq!(
        replay.held_len(),
        5,
        "attempt 1 must keep replay recording until answered or retried"
    );

    replay.keep_unanswered(b"-world");
    assert_eq!(replay.held_len(), 11);
    assert!(replay.try_retry(), "first retry transition succeeds");

    let (block2, len2) = prepare_initial_upload(None, &mut replay).expect("attempt 2");
    assert_eq!(len2, 11);
    assert_eq!(&block2[..DATA_HEADER_ROOM], &[0u8; DATA_HEADER_ROOM]);
    assert_eq!(&block2[DATA_HEADER_ROOM..], b"hello-world");
    assert_eq!(
        replay.held_len(),
        0,
        "retry buffer must be released immediately after framing"
    );
    assert!(!replay.try_retry(), "second retry must be refused");

    let mut empty = Replay::with_cap(b"", 16);
    assert!(prepare_initial_upload(Some(Box::new([])), &mut empty).is_none());

    let mut over_cap = Replay::with_cap(b"toolong", 4);
    assert_eq!(over_cap.held_len(), 0);
    let (block3, len3) =
        prepare_initial_upload(Some(Box::from(&b"toolong"[..])), &mut over_cap).expect("over cap");
    assert_eq!(len3, 7);
    assert_eq!(&block3[DATA_HEADER_ROOM..], b"toolong");
    assert!(!over_cap.try_retry());
}

/// A single `H3_REQUEST_REJECTED` retry after both `early` and post-early client bytes replays the
/// full payload in order on the replacement connection.
#[tokio::test]
async fn retry_after_rejection_replays_early_and_post_early_bytes_in_order() {
    let (link, mut accepted, serving) = served_link();
    let mut connection = link.connection().await.expect("a first connection");
    let mut first_half = next_half(&mut accepted).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a listener");
    let activity = Activity::new();

    let mut app = TcpStream::connect(listener.local_addr().expect("its address"))
        .await
        .expect("the local client's socket");
    let (mut local, _) = listener.accept().await.expect("the local socket");
    app.write_all(b" world").await.expect("post-early write");
    app.shutdown().await.expect("the local client's EOF");

    let mut tunnel = Tunnel::new(&activity);
    let carry = tunnel.carry(
        &mut connection,
        &link,
        "example.com:443",
        &mut local,
        Box::from(&b"hello"[..]),
    );
    let serve = async {
        let rejected_req = first_half.accept().await.expect("first request");
        let (_, stream) = rejected_req.resolve().await.expect("first CONNECT");
        let (mut w, mut r) = stream.split();
        let mut first_seen = Vec::new();
        while let Some(chunk) = r.recv_data().await.expect("read first attempt") {
            first_seen.extend_from_slice(&chunk);
            if first_seen.len() >= b"hello world".len() {
                break;
            }
        }
        assert_eq!(first_seen, b"hello world");
        w.reset(Code::H3_REQUEST_REJECTED);
        r.stop_receiving(Code::H3_REQUEST_REJECTED);
        first_half.shutdown().await.expect("send GOAWAY");

        let mut second_half = next_half(&mut accepted).await;
        let req = second_half.accept().await.expect("retried request");
        let (_, mut stream) = req.resolve().await.expect("retried CONNECT");
        stream
            .respond_within(Status::OK, Fields::new())
            .await
            .expect("200 OK");
        let (mut writer, mut reader) = stream.split();
        let mut got = Vec::new();
        while let Some(chunk) = reader.recv_data().await.expect("read body") {
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, b"hello world");
        writer.finish().expect("finish response");
        (second_half, reader)
    };
    let (carried, (_second_half, _reader)) =
        tokio::time::timeout(TIMEOUT, async { tokio::join!(carry, serve) })
            .await
            .expect("retry completes");
    assert!(carried.is_ok(), "{}", Outcome(&carried));
    assert_eq!(tunnel.sent.bytes, b"hello world".len());

    link.close();
    serving.abort();
}
