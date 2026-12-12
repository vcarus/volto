//! TCP CONNECT tunnels (RFC 9114 §4.4) and request dispatch.

mod common;

use std::assert_matches;
use std::net::SocketAddr;
use std::panic::Location;
use std::time::Duration;

use bytes::Bytes;
use common::forwarder::{Direction, half_closed_tunnel};
use common::h3client::{ends_with_no_body, ends_with_reset};
use common::rawstream::{
    FRAME_DATA, FRAME_HEADERS, H3_CONNECT_ERROR, H3_FRAME_UNEXPECTED, H3_MESSAGE_ERROR,
    H3_REQUEST_CANCELLED, close_reason, connect_headers_frame, frame, headers_frame, read_frame,
    status_of, withheld_200_is_reset,
};
use common::{
    ALLOW_PRIVATE, ConnectionEnd, H3Client, IMPATIENT, RFC_ORDER, TIMEOUT, TestServer,
    assert_peer_reset, closed_address, connect_request, connect_until_accepted, echoes,
    finish_connect, h3_server_endpoint, open_tcp_tunnel, proxy_status, read_at_least, read_to_end,
    read_to_end_within, respond_to, send_and_respond, spawn_drain_then_reply_target,
    spawn_echo_target, spawn_end_reporting_target, spawn_flood_then_reset_target,
    spawn_reset_after_read_target, spawn_tcp_target, windowless_connection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use volto::h3api::{FieldValue, Method, Request, Status};
use volto::quicapi;

#[tokio::test]
async fn tunnels_bytes_to_an_echo_target() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    echoes(&mut stream, b"hello volto").await;

    // The tunnel stays usable for a second exchange on the same stream.
    echoes(&mut stream, b"again").await;
}

/// The half-close case: the client finishes its sending side first and must still receive
/// everything the target sends afterwards.
///
/// The target deliberately replies only after it has seen EOF, so it can answer at all only if the
/// client's stream FIN was translated into a shutdown of the *write* side of the target socket
/// rather than a full close.
#[tokio::test]
async fn client_half_close_still_receives_remaining_target_data() {
    let server = TestServer::start().await;
    let target = spawn_drain_then_reply_target("+TAIL").await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    stream
        .send_data(Bytes::from_static(b"ping"))
        .await
        .expect("send payload");

    // Client FIN. The target must see EOF, not a reset.
    stream.finish().expect("finish the sending side");

    // The target's remaining data must arrive, followed by a clean stream end once the target
    // closes (target EOF -> we finish our sending side).
    let received = read_to_end(&mut stream).await;
    assert_eq!(
        &received, b"ping+TAIL",
        "expected the target's post-EOF reply to survive the client's half-close"
    );
}

/// A TCP target that reads slowly and reports the total once it sees EOF.
///
/// The pause on every read is what keeps the proxy's client -> target pump parked in its write
/// while the rest of the client's burst piles up behind it in quinn's receive buffers. That is the
/// state the watcher on the request stream is polled in, and the state a burst-then-FIN client
/// leaves the pump in for many iterations in a row.
///
/// Answering only after EOF makes the whole exchange observable from the client: a byte count that
/// comes back short, or does not come back at all, is a tunnel whose task stopped running part-way.
async fn spawn_slow_counting_target() -> SocketAddr {
    /// Read nothing at all for this long after accepting, so the proxy's write to this socket fills
    /// the kernel buffer and parks. That is what leaves the whole burst -- and the FIN behind it --
    /// sitting in the server's QUIC receive buffers with the pump unable to drain them.
    const BEFORE_FIRST_READ: Duration = Duration::from_millis(400);
    /// Then drain slowly, so the pump stays behind for many iterations rather than catching up in
    /// one.
    const PER_READ: Duration = Duration::from_millis(20);

    spawn_tcp_target(|mut socket| async move {
        let mut buf = vec![0u8; 16 * 1024];
        let mut counted = 0usize;
        tokio::time::sleep(BEFORE_FIRST_READ).await;
        loop {
            match socket.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    counted += n;
                    tokio::time::sleep(PER_READ).await;
                }
                Err(_) => return,
            }
        }
        let _ = socket.write_all(counted.to_string().as_bytes()).await;
    })
    .await
}

/// An upload that arrives faster than the target drains it must still end in a clean half-close.
///
/// The shape is an ordinary one -- a client uploading on a fast link to a slower target, then
/// finishing its sending side -- and it is what puts the request stream into the state the reset
/// watcher has to survive: chunk after chunk already buffered while the pump is parked writing the
/// one before it, then the FIN arriving with the last of them rather than after a pause.
///
/// It pins the watcher on the zero-length read rather than `received_reset`;
/// `Reader::reset_by_peer` in `src/h3/stream/reader.rs` says why. It also pins that a FIN queued
/// behind a parked write is not read as a reset. Multi-threaded, so the server's tasks and the
/// client's run on separate workers.
#[tokio::test(flavor = "multi_thread")]
async fn a_burst_upload_that_outruns_the_target_still_half_closes_cleanly() {
    /// Enough chunks that the pump is parked with more already buffered many times over, which is
    /// what a single-chunk upload never does.
    const FRAMES: usize = 64;
    const FRAME: usize = 16 * 1024;

    let server = TestServer::start().await;
    let target = spawn_slow_counting_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // A burst, with nothing read back in between: the point is for the frames to pile up in the
    // server's receive buffers ahead of the pump.
    let payload = Bytes::from(vec![0x7eu8; FRAME]);
    for _ in 0..FRAMES {
        stream
            .send_data(payload.clone())
            .await
            .expect("send a chunk of the burst");
    }

    // The FIN travels with the bytes already queued, so it lands behind the last chunk rather than
    // after a pause the pump could drain in.
    stream.finish().expect("finish the sending side");

    let reply = tokio::time::timeout(TIMEOUT, read_to_end(&mut stream))
        .await
        .expect("the target's answer must arrive within the bound");
    assert_eq!(
        String::from_utf8_lossy(&reply),
        (FRAMES * FRAME).to_string(),
        "the target must see every byte of the burst and a clean EOF, and its \
         answer must reach the client"
    );
}

/// A TCP target that reads nothing for a while, then reads to EOF and echoes every byte back.
///
/// The pause is what makes the proxy gather: the client's upload piles up in the server's QUIC
/// receive buffers while the relay's write is parked, so each read the relay makes afterwards takes
/// many chunks, and each write it makes to this socket carries many pieces and is cut short by a
/// full buffer.
async fn spawn_late_echo_after_eof_target() -> SocketAddr {
    const BEFORE_FIRST_READ: Duration = Duration::from_millis(300);

    spawn_tcp_target(|mut socket| async move {
        tokio::time::sleep(BEFORE_FIRST_READ).await;
        let mut received = Vec::new();
        if socket.read_to_end(&mut received).await.is_err() {
            return;
        }
        let _ = socket.write_all(&received).await;
    })
    .await
}

/// An upload of many small DATA frames reaches the target whole and in order, and the target sees
/// the client's FIN only after the last byte.
///
/// The relay gathers several pieces into one vectored write and trims the writes the kernel cuts
/// short, so this is the end-to-end check on both: the frames differ in size and content, empty
/// DATA frames sit among them, and the target echoes back exactly what it read before EOF. A piece
/// lost, repeated or reordered, or a FIN written ahead of the last batch, changes what comes back.
#[tokio::test]
async fn an_upload_of_small_frames_reaches_the_target_whole_and_in_order() {
    const FRAMES: usize = 600;

    let server = TestServer::start().await;
    let target = spawn_late_echo_after_eof_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    let mut sent = Vec::new();
    for index in 0..FRAMES {
        let size = 1 + (index * 389) % 1500;
        let piece: Vec<u8> = (0..size)
            .map(|offset| u8::try_from((index + offset) % 251).expect("under 251"))
            .collect();
        sent.extend_from_slice(&piece);
        stream
            .send_data(Bytes::from(piece))
            .await
            .expect("send a frame of the upload");
        if index % 7 == 0 {
            stream
                .send_data(Bytes::new())
                .await
                .expect("send an empty DATA frame");
        }
    }
    stream.finish().expect("finish the sending side");

    let echoed = tokio::time::timeout(TIMEOUT, read_to_end(&mut stream))
        .await
        .expect("the target's echo must arrive within the bound");
    assert_eq!(
        echoed.len(),
        sent.len(),
        "the target read a different length"
    );
    assert!(
        echoed == sent,
        "the target read the upload's bytes in a different order"
    );
}

/// The watcher's drained arm: a stream the peer finished and this end has read out is not a reset,
/// and never becomes one.
///
/// `Reader::reset_by_peer` is what a parked write selects on, and it must resolve for exactly one
/// thing -- a RESET_STREAM from the peer. It watches by asking for a zero-length read, which parks
/// while the stream has nothing to give; the case that needs deciding is the one where the stream
/// *is* over, every byte read and the FIN taken, because there the read returns at once and there
/// is nothing left to be woken by. The answer is that the wait simply never ends: the ending
/// belongs to the reading half, and resolving here would turn a clean FIN into a client abort and
/// cut a tunnel that was still working.
///
/// Pinned over a bare stream pair, because the relay cannot be steered into that state from
/// outside: the relay's last write would have to find the kernel buffers to the target full after
/// it had read the request stream to its end, and the test controls neither the size of those
/// buffers nor where the last write falls in them.
#[tokio::test(flavor = "multi_thread")]
async fn a_drained_stream_is_not_a_reset_to_the_watcher() {
    /// The body, sent up front so it and the FIN are inside quinn before the server-side reader
    /// looks at either.
    const BODY: &[u8] = b"the whole of the upload, and then the end of it";
    /// How long the watcher has to stay parked. Twice the interval the watcher re-checks on when a
    /// stream still has buffered bytes, so an arm that merely takes its time would have resolved by
    /// now.
    const PARKED_FOR: Duration = Duration::from_millis(500);

    let (endpoint, ca) = h3_server_endpoint();
    let addr = endpoint.local_addr().expect("server address");

    let client = tokio::spawn(async move {
        let endpoint = common::client_endpoint(&ca, &["h3"]);
        let connection = finish_connect(&endpoint, addr)
            .await
            .expect("the QUIC handshake");
        let (mut send, recv) = connection.open_bi().await.expect("open a request stream");
        send.write_all(&connect_headers_frame("192.0.2.1:443"))
            .await
            .expect("send the CONNECT request");
        send.write_all(&frame(FRAME_DATA, BODY))
            .await
            .expect("send the body");
        // The FIN. Nothing can follow it, which is the whole point: a stream that ended cleanly can
        // never afterwards be reset.
        send.finish().expect("finish the sending side");

        // Handed back rather than dropped: a client that went away would end the wait below as a
        // lost connection instead of leaving it parked.
        (endpoint, connection, send, recv)
    });

    let quic = endpoint
        .accept()
        .await
        .expect("an incoming connection")
        .await
        .expect("the QUIC handshake");
    let mut connection = volto::h3api::Connection::handshake(
        quic,
        TIMEOUT,
        volto::quic::SEND_WINDOW,
        Default::default(),
        false,
    )
    .await
    .expect("the HTTP/3 handshake");
    let (_request, stream) = connection
        .accept()
        .await
        .expect("accept a request stream")
        .resolve()
        .await
        .expect("the request must be well formed");
    // Splitting is what puts the reader in the mode a live tunnel reads in.
    let (_writer, mut reader) = stream.split();

    let _client = client.await.expect("the client task");

    // Drain to the end of the stream, which is the state under test: the FIN is taken, and quinn
    // has nothing left to hand out.
    let mut received = Vec::new();
    while let Some(chunk) = reader
        .recv_data()
        .await
        .expect("the body must arrive without error")
    {
        received.extend_from_slice(&chunk);
    }
    assert_eq!(received, BODY, "the whole body must be read first");

    assert!(
        tokio::time::timeout(PARKED_FOR, reader.reset_by_peer())
            .await
            .is_err(),
        "a stream the peer finished and this end has drained must leave the watcher parked: \
         resolving it would report a clean FIN as a client abort"
    );
}

/// A target that resets after the tunnel is up must surface as a stream reset with
/// H3_CONNECT_ERROR, not as a clean end of stream.
///
/// This is the case the *read* pump notices, because the client is not uploading and the write pump
/// is parked reading from it. Its sibling below covers the other order, where the write pump is the
/// one that finds the target gone.
#[tokio::test]
async fn target_reset_becomes_h3_connect_error() {
    let server = TestServer::start().await;
    let target = spawn_reset_after_read_target().await;
    let mut client = H3Client::connect(&server).await;

    // The 200 goes out as soon as the TCP connection is established. The target resets only after
    // it has read, so this cannot be overtaken by the reset.
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // Triggers the target's reset.
    stream
        .send_data(Bytes::from_static(b"go"))
        .await
        .expect("send payload");

    ends_with_reset(
        &mut stream,
        H3_CONNECT_ERROR,
        "the tunnel to a reset target",
    )
    .await;
}

/// The same target reset, noticed by the *write* pump instead.
///
/// The client keeps uploading and does not read the tunnel while it does, which parks the write
/// pump in `write_all` and the read pump in `send_data_in_place` — so when the RST lands only the
/// write pump is in a position to see it. A dropped `quinn::SendStream` finishes rather than
/// resets, so a pump that returned here would end the response direction with a clean FIN. That is
/// the truncation shape, and what an upload-shaped protocol through the tunnel would read as a
/// complete response. RFC 9114 §4.4 rules it out: any error on the TCP connection, a received RST
/// included, is a stream error of type H3_CONNECT_ERROR.
#[tokio::test]
async fn target_reset_during_a_client_upload_becomes_h3_connect_error() {
    let server = TestServer::start().await;
    // Comfortably past the client's 1.25 MB stream flow-control window, so the proxy still has
    // unsent target data when the reset arrives.
    let target = spawn_flood_then_reset_target(8 * 1024 * 1024).await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // Pushed from a task so the stream comes back afterwards for the response direction, and
    // deliberately without reading it in the meantime. The byte bound is only a backstop: the
    // upload parks on flow control long before it, because the proxy has stopped reading the
    // stream.
    let payload = Bytes::from(vec![0xa5u8; 64 * 1024]);
    let upload = tokio::spawn(async move {
        let mut sent = 0usize;
        loop {
            if let Err(error) = stream.send_data(payload.clone()).await {
                return (Some(error), stream);
            }
            sent += payload.len();
            if sent > 64 * 1024 * 1024 {
                return (None, stream);
            }
        }
    });

    let (send_error, mut stream) = tokio::time::timeout(TIMEOUT, upload)
        .await
        .expect("the upload must end")
        .expect("the upload task");

    let send_error = send_error.expect("the client's upload must be stopped by the target's reset");
    assert_peer_reset(&send_error, H3_CONNECT_ERROR);

    // What the target managed to send before the reset is read past; the flood is there to pin the
    // read pump, not to be checked.
    ends_with_reset(
        &mut stream,
        H3_CONNECT_ERROR,
        "the tunnel to a reset target",
    )
    .await;
}

/// The same target reset again, read off the *request* direction.
///
/// [`target_reset_becomes_h3_connect_error`] pins the response direction, where the pump that met
/// the reset puts the code on its own writer. The other pump is somewhere else entirely — waiting
/// for the client's next chunk — and learns of the teardown only through the reason the first one
/// raised. What it makes of that reason is the client's STOP_SENDING, and the two directions have
/// to carry the same verdict: a cancellation in its place tells the client the proxy gave up on the
/// request, where what happened is that the target connection failed.
///
/// The client sends once and no more, which is what puts the pumps in those positions: the write to
/// the target has completed by the time the RST lands, so the request pump is back to waiting and
/// only the read pump can notice.
#[tokio::test]
async fn a_target_reset_stops_the_request_direction_with_h3_connect_error() {
    let server = TestServer::start().await;
    let target = spawn_reset_after_read_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    // Taken before the reset can arrive: the future borrows nothing, so waiting on it cannot miss a
    // STOP_SENDING that overtakes this line.
    let stopped = stream.stopped();

    // Triggers the target's reset.
    stream
        .send_data(Bytes::from_static(b"go"))
        .await
        .expect("send payload");

    let code = tokio::time::timeout(TIMEOUT, stopped)
        .await
        .expect("a failed target must stop the client's sending side")
        .expect("the stream must still be open to be stopped");
    assert_eq!(
        code.map(quicapi::VarInt::into_inner),
        Some(H3_CONNECT_ERROR),
        "the request direction must carry the target's failure, not a cancelled request"
    );
}

/// RFC 9114 §4.4: "if the underlying TCP implementation permits it, the proxy SHOULD send a TCP
/// segment with the RST bit set" when the client resets the tunnel. Observable at the target as
/// `ECONNRESET` on a read that would have returned a clean EOF had the proxy closed with a FIN.
#[tokio::test]
async fn client_reset_aborts_the_target_connection() {
    let server = TestServer::start().await;
    let (target, mut ended) = spawn_end_reporting_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // Abruptly reset the request stream instead of finishing it.
    stream.stop_stream(volto::h3api::Code::H3_REQUEST_CANCELLED);
    drop(stream);

    let end = tokio::time::timeout(TIMEOUT, ended.recv())
        .await
        .expect("the target connection must be closed after a client reset")
        .expect("close notification");

    assert_eq!(
        end,
        ConnectionEnd::Failed(std::io::ErrorKind::ConnectionReset),
        "an aborted tunnel must reach the target as a reset, not as a clean EOF"
    );
}

/// A tunnel whose task is ended from outside still resets its target.
///
/// RFC 9114 §4.4: "if a proxy detects an error with the stream or the QUIC connection, it MUST
/// close the TCP connection", with the same section's SHOULD for a segment with the RST bit set.
/// When a connection ends, the server ends that connection's request tasks, and that can reach a
/// tunnel task before the task has seen the lost connection itself. A task dropped there with a
/// plain close would put a FIN on the wire, and the target would read a cut-off upload as a
/// complete one.
///
/// The server runs on a multi-thread runtime of its own here, as it does in production: on the
/// single thread of `#[tokio::test]` each tunnel task happens to run before it is ended, and the
/// plain close never shows. With 48 tunnels on one connection and two workers, most tasks are ended
/// before they run.
#[test]
fn a_tunnel_ended_with_its_connection_resets_its_target() {
    const TUNNELS: usize = 48;
    const ROUNDS: usize = 4;

    let runtime = |workers| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .expect("a runtime")
    };
    let server_runtime = runtime(2);
    let client_runtime = runtime(2);
    let server = TestServer::start_on(server_runtime.handle(), ALLOW_PRIVATE);

    let clean_ends = client_runtime.block_on(async {
        let mut clean_ends = 0;
        for _ in 0..ROUNDS {
            let mut client = H3Client::connect(&server).await;
            let mut tunnels = Vec::new();
            for _ in 0..TUNNELS {
                let (target, ended) = spawn_end_reporting_target().await;
                let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
                stream
                    .send_data(Bytes::from_static(b"the first part of an upload"))
                    .await
                    .expect("the tunnel takes the upload");
                tunnels.push((stream, ended));
            }

            // The server ends the connection itself, on a rule this client breaks: a second control
            // stream (RFC 9114 §6.2.1).
            let mut second_control = client.quic.open_uni().await.expect("a stream");
            second_control
                .write_all(&[0x00])
                .await
                .expect("the stream type goes out");

            for (_stream, ended) in &mut tunnels {
                let end = tokio::time::timeout(TIMEOUT, ended.recv())
                    .await
                    .expect("the target connection must be closed with the client's connection")
                    .expect("close notification");
                if end != ConnectionEnd::Failed(std::io::ErrorKind::ConnectionReset) {
                    clean_ends += 1;
                }
            }
        }
        clean_ends
    });

    assert_eq!(
        clean_ends,
        0,
        "{clean_ends} of {} targets saw something other than a reset when their tunnel's \
         connection ended",
        TUNNELS * ROUNDS
    );
}

/// RFC 9114 §4.4: "If the stream is reset or reading is aborted by the client, a proxy SHOULD
/// perform the same operation on the other direction in order to ensure that both directions of the
/// stream are cancelled."
///
/// The response direction is reset with H3_REQUEST_CANCELLED, RFC 9114 §8.1's "The request or its
/// response (including pushed response) is cancelled", because a dropped `quinn::SendStream` would
/// finish it; and the target still sees the RST the same paragraph of §4.4 asks for.
#[tokio::test]
async fn a_client_reset_cancels_the_response_direction_too() {
    let server = TestServer::start().await;
    let (target, mut ended) = spawn_end_reporting_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // Only the sending side, and the stream is kept rather than dropped: the response direction
    // stays open, which is the half under test.
    stream.stop_stream(volto::h3api::Code::H3_REQUEST_CANCELLED);

    ends_with_reset(
        &mut stream,
        H3_REQUEST_CANCELLED,
        "the response direction of a cancelled request",
    )
    .await;

    // And the other operation §4.4 asks for on a client abort is unchanged.
    let end = tokio::time::timeout(TIMEOUT, ended.recv())
        .await
        .expect("the target connection must be closed after a client reset")
        .expect("close notification");
    assert_eq!(
        end,
        ConnectionEnd::Failed(std::io::ErrorKind::ConnectionReset),
        "an aborted tunnel must still reach the target as a reset"
    );
}

/// The other half of the same sentence: a client that aborts *reading* must have its own sending
/// direction cancelled with an HTTP/3 code.
///
/// Left to the `Reader` being dropped, quinn would stop the peer with code 0. The server notices
/// the client's STOP_SENDING when it next writes to the response direction, which is what the
/// echoed byte below arranges.
///
/// Driven on a raw QUIC stream because the shared client has no way to abort reading while keeping
/// its sending side open, which is precisely the shape under test.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_stop_sending_cancels_the_request_direction_too() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let client = H3Client::connect(&server).await;

    let (mut send, mut recv) = client.quic.open_bi().await.expect("open a request stream");
    send.write_all(&connect_headers_frame(&target.to_string()))
        .await
        .expect("send the CONNECT request");

    let (kind, payload) = read_frame(&mut recv).await;
    assert_eq!(kind, FRAME_HEADERS, "the tunnel must open with a response");
    assert_eq!(status_of(&payload), "200", "the tunnel must be accepted");

    // Abort reading the response direction. The code a client picks is its own business; what is
    // under test is the code the server answers with.
    recv.stop(quicapi::VarInt::from_u32(0))
        .expect("stop reading the response direction");

    // The echo comes back on a direction nobody is reading, which is where the server meets the
    // STOP_SENDING. The write itself may lose a race it cannot win: the server's cancellation of
    // the request direction — the behavior under test — can arrive before the payload leaves, and
    // quinn then refuses the write with the very stop code asserted below.
    match send.write_all(&frame(FRAME_DATA, b"echo me")).await {
        Ok(()) => {}
        Err(quicapi::WriteError::Stopped(code)) if code.into_inner() == H3_REQUEST_CANCELLED => {}
        Err(error) => panic!("send payload: {error}"),
    }

    let stopped = tokio::time::timeout(TIMEOUT, send.stopped())
        .await
        .expect("the server must cancel the request direction")
        .expect("stop code");
    assert_eq!(
        stopped.map(quicapi::VarInt::into_inner),
        Some(H3_REQUEST_CANCELLED),
        "both directions of a cancelled request must carry the same verdict"
    );
}

/// A TCP target that never reads and writes until it cannot, reporting how its connection ended.
///
/// The shape needed to park *both* of the proxy's pumps at once. Never reading fills every buffer
/// between the client and the target, so the proxy's client → target pump ends up inside
/// `write_all`; writing without ever being read — the client under test does not read the tunnel
/// either — fills the other direction, so the target → client pump ends up inside
/// `send_data_in_place`, which is the only place it can notice a client's STOP_SENDING.
///
/// The end is reported from the blocked write rather than from a read, because reading is exactly
/// what this target must not do: an abortive close makes a blocked write fail with
/// `ConnectionReset` or `BrokenPipe`, and a proxy that never closed the socket leaves it blocked
/// for ever, which is the failure this reports by silence.
async fn spawn_deaf_flooding_target()
-> (SocketAddr, tokio::sync::mpsc::Receiver<std::io::ErrorKind>) {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let addr = spawn_tcp_target(move |mut socket| {
        let tx = tx.clone();
        async move {
            let payload = vec![0x5au8; 64 * 1024];
            loop {
                if let Err(error) = socket.write_all(&payload).await {
                    let _ = tx.send(error.kind()).await;
                    return;
                }
            }
        }
    })
    .await;

    (addr, rx)
}

/// How long a target close may take once the client has aborted.
///
/// Two orders of magnitude under the wait a stalled `write_all` or `send_data_in_place` would
/// impose, which is unbounded.
const CLOSE_WITHIN: Duration = Duration::from_secs(2);

/// Opens a tunnel to a deaf, flooding target and uploads into it until the client's own writes
/// stall, which is when both of the proxy's pumps are parked.
///
/// The client → target pump ends up inside `write_all`, because the target never reads and every
/// buffer between here and it is full; the target → client pump ends up inside
/// `send_data_in_place`, because nothing here reads the response direction and its flow-control
/// window is spent. Neither is reading the request stream in that state, which is what the two
/// tests below start from — they differ only in how the client then abandons it.
///
/// One later caller has only one pump to park, its target having ended its own sending side before
/// the upload begins. The upload loop is the same either way: what it needs of a target is that it
/// does not read.
///
/// The two halves of the raw request stream come back still open.
#[track_caller]
fn park_both_pumps(
    connection: &quicapi::Connection,
    target: SocketAddr,
) -> impl Future<Output = (quicapi::SendStream, quicapi::RecvStream)> + '_ {
    let caller = Location::caller();
    let request = connect_headers_frame(&target.to_string());

    async move {
        let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");
        send.write_all(&request)
            .await
            .expect("send the CONNECT request");

        let (kind, payload) = read_frame(&mut recv).await;
        assert_eq!(
            kind, FRAME_HEADERS,
            "at {caller}: the tunnel must open with a response"
        );
        assert_eq!(
            status_of(&payload),
            "200",
            "at {caller}: the tunnel must be accepted"
        );

        // Upload until a write no longer completes. Loopback buffers on macOS are large and the
        // server's own stream window is 2 MB, so the stall is found by writing rather than by
        // predicting how much it takes.
        let chunk = vec![0xa5u8; 64 * 1024];
        let mut stalled = false;
        for _ in 0..512 {
            match tokio::time::timeout(
                Duration::from_millis(200),
                send.write_all(&frame(FRAME_DATA, &chunk)),
            )
            .await
            {
                Ok(result) => result.expect("the upload must not fail before it stalls"),
                Err(_) => {
                    stalled = true;
                    break;
                }
            }
        }
        assert!(
            stalled,
            "at {caller}: the upload never stalled, so the proxy was never parked in its write"
        );

        (send, recv)
    }
}

/// A teardown must not wait behind a write to a target that stopped reading.
///
/// RFC 9114 §4.4: "if a proxy detects an error with the stream or the QUIC connection, it MUST
/// close the TCP connection."
#[tokio::test(flavor = "multi_thread")]
async fn a_client_abort_closes_a_target_that_stopped_reading() {
    let server = TestServer::start().await;
    let (target, mut ended) = spawn_deaf_flooding_target().await;
    let client = H3Client::connect(&server).await;

    let (_send, mut recv) = park_both_pumps(&client.quic, target).await;

    // Abort reading the response direction: the other pump meets this inside `send_data_in_place`
    // and raises the teardown the write pump has to act on.
    recv.stop(quicapi::VarInt::from_u32(0))
        .expect("stop reading the response direction");

    let end = tokio::time::timeout(CLOSE_WITHIN, ended.recv())
        .await
        .expect("the target socket must be closed once the client aborts")
        .expect("close notification");
    assert_matches!(
        end,
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe,
        "the target must see the connection go away, got {end:?}"
    );
}

/// The other way a client abandons a stalled tunnel: RESET_STREAM rather than STOP_SENDING.
///
/// RFC 9114 §4.4 names both in one sentence — "If the proxy detects that the client has reset the
/// stream or aborted reading from the stream, it MUST close the TCP connection". A reset reaches
/// the proxy as an error on a *read* of the request stream, and with both pumps parked in writes
/// nobody is reading: the client → target pump sits in `write_all` on a target that never reads,
/// and the target → client pump sits in `send_data_in_place` on a client that never reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_reset_closes_a_target_that_stopped_reading() {
    let server = TestServer::start().await;
    let (target, mut ended) = spawn_deaf_flooding_target().await;
    let client = H3Client::connect(&server).await;

    let (mut send, _recv) = park_both_pumps(&client.quic, target).await;

    // The sending direction only, and the response direction is left open and unread: the client
    // says "I will send no more" and nothing else. Reading the response would let
    // `send_data_in_place` make progress and hand the other pump a chance to notice something,
    // which is the case already covered above.
    send.reset(quicapi::VarInt::from_u64(H3_REQUEST_CANCELLED).expect("a valid code"))
        .expect("reset the request direction");

    let end = tokio::time::timeout(CLOSE_WITHIN, ended.recv())
        .await
        .expect("the target socket must be closed once the client resets the stream")
        .expect("close notification");
    assert_matches!(
        end,
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe,
        "the target must see the connection go away, got {end:?}"
    );
}

/// A TCP target that accepts a connection and then says nothing at all: it never reads, never
/// writes, and never closes.
///
/// The one shape that leaves the proxy's target → client pump parked in its *read*, which is the
/// third place a client abort can arrive and the one the two tests above cannot reach:
/// [`park_both_pumps`] needs a target that floods, and a target that answers or closes ends the
/// tunnel on its own. Nothing here is ever read from the socket, so the client's FIN reaches it and
/// stops there.
async fn spawn_mute_target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let addr = listener.local_addr().expect("target address");

    tokio::spawn(async move {
        // Held rather than dropped: a closed socket would reach the proxy as the target's own EOF
        // and end the tunnel for it.
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });

    addr
}

/// The third pump position: a client that abandons a tunnel it has already half-closed.
///
/// Dropping a request stream is a FIN plus a `STOP_SENDING`, which is every signal a client has for
/// "I am done with this request". The FIN ends the client → target pump — by design, it raises no
/// teardown — so the only pump left is target → client, parked in a read of a target that will
/// never speak.
///
/// RFC 9114 §4.4: "If the proxy detects that the client has reset the stream or aborted reading
/// from the stream, it MUST close the TCP connection."
///
/// The slot is what the leak is measured by, because it is what a leak costs a real client: with
/// room for one tunnel, the next CONNECT is refused until the abandoned one is closed. The RST the
/// same paragraph asks for is deliberately *not* asserted — the socket is in FIN_WAIT_2 by then,
/// where Linux sends none; `tcp::relay::abort_target` has the platform note.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_abandoned_after_its_own_fin_frees_its_slot() {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = 1\n{ALLOW_PRIVATE}"
    ))
    .await;
    let target = spawn_mute_target().await;
    let mut client = H3Client::connect(&server).await;

    // Opened and then abandoned whole: the drop finishes the sending side and stops the response
    // direction, in that order or the other.
    drop(open_tcp_tunnel(&mut client, &target.to_string()).await);

    connect_until_accepted(&mut client, &target.to_string(), TIMEOUT).await;
}

/// The counterpart, and the regression that stops the reset above from leaking into the normal
/// path: a client that finishes its sending side cleanly must still reach the target as a FIN, i.e.
/// as a clean EOF.
#[tokio::test]
async fn a_clean_client_close_still_reaches_the_target_as_eof() {
    let server = TestServer::start().await;
    let (target, mut ended) = spawn_end_reporting_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    stream
        .send_data(Bytes::from_static(b"hello"))
        .await
        .expect("send payload");
    stream.finish().expect("finish the sending side");

    let end = tokio::time::timeout(TIMEOUT, ended.recv())
        .await
        .expect("the target must see the client's FIN")
        .expect("close notification");

    assert_eq!(
        end,
        ConnectionEnd::Eof,
        "a clean half-close must stay a FIN: RFC 9114 §4.4 half-close semantics \
         depend on the target seeing an ordinary end of stream"
    );
}

/// The one-second bound on a stalled write in a half-closed tunnel, as a duration for the tests
/// that have to out-wait it.
///
/// It is `[limits] udp_session_timeout`, which a CONNECT-UDP session's idle bound also comes from,
/// and `TestServer::start_with_udp_timeout(1)` sets it; one second is the smallest the config layer
/// accepts.
const HALF_CLOSED_BUDGET: Duration = Duration::from_secs(1);

/// How long the tests below give a bound of one second to fire.
///
/// Five times the bound, so only a tunnel that is never cut at all fails — never a slow machine.
const CUT_WITHIN: Duration = Duration::from_secs(5);

/// A per-stream receive window too small to take one relay chunk.
///
/// What it buys the test below is a proxy parked in `send_data_in_place` after a *short* burst from
/// the target, rather than after the megabytes it would take to fill quinn's default 1.25 MB
/// window. Short matters there: the bytes the proxy has not read off the target socket yet are what
/// decide how its close looks on the wire.
const CHUNKLESS_WINDOW: u32 = 4 * 1024;

/// A TCP target that writes one short burst, says nothing more, and reports the first error a read
/// of the socket gives it.
///
/// The shape [`spawn_deaf_flooding_target`] cannot have: it never stops writing, so the proxy's
/// receive queue always holds bytes it has not read, and closing a socket with unread data in that
/// queue sends an RST whether or not anything asked for one (RFC 1122 §4.2.2.13). A test built on
/// it therefore cannot tell the abortive close this server arms from the ordinary close it would
/// fall back to. One burst, sized so the proxy reads all of it and then parks in the write, leaves
/// that queue empty and the close saying only what the proxy meant it to say.
///
/// Reads are polled rather than awaited once, because the half-close under test has already put a
/// FIN on this socket: the first read returns a clean EOF that says nothing about the ending, and
/// what the test is waiting for is the error a later one fails with. A tunnel closed politely never
/// produces that error, and a test hunting an abortive close ends in the timeout it was given. On
/// Linux the report never comes; see the caller.
async fn spawn_quiet_burst_target(
    burst: usize,
) -> (SocketAddr, tokio::sync::mpsc::Receiver<std::io::ErrorKind>) {
    /// Between two polls of a socket that is only ever going to say `Ok(0)`.
    const POLL: Duration = Duration::from_millis(20);

    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let addr = spawn_tcp_target(move |mut socket| {
        let tx = tx.clone();
        async move {
            // One write, so it reaches the proxy as one segment and one read. Nothing follows it:
            // another burst would refill the receive queue this test needs empty.
            if socket.write_all(&vec![0x5au8; burst]).await.is_err() {
                return;
            }

            let mut buf = [0u8; 1024];
            loop {
                match socket.read(&mut buf).await {
                    // The client's own half-close, arriving as it should.
                    Ok(_) => tokio::time::sleep(POLL).await,
                    Err(error) => {
                        let _ = tx.send(error.kind()).await;
                        return;
                    }
                }
            }
        }
    })
    .await;

    (addr, rx)
}

/// A client that finishes its sending side and then stops reading must not hold the tunnel open for
/// the life of the connection.
///
/// The clean FIN ends the client → target pump through the one arm that raises no teardown, which
/// is what leaves the surviving direction unwatched: it parks in `send_data_in_place` as soon as
/// the client's flow-control window is spent, and nothing is left to raise a teardown that would
/// end that wait.
///
/// The client-side reset is asserted everywhere and the target-side reset only where the stack
/// sends one; the comment at the assertion says why. See [`spawn_quiet_burst_target`] for why a
/// flooding target produces a reset by accident and so pins nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_half_closed_tunnel_whose_client_stops_reading_is_cut() {
    /// Over [`CHUNKLESS_WINDOW`] so the write parks, inside one loopback segment and one relay read
    /// so nothing of it is left unread.
    const BURST: usize = 8 * 1024;

    let server = TestServer::start_with_udp_timeout(1).await;
    let (target, mut ended) = spawn_quiet_burst_target(BURST).await;
    let mut transport = quicapi::TransportConfig::default();
    transport.stream_receive_window(CHUNKLESS_WINDOW.into());
    let client = H3Client::connect_with_transport(&server, transport).await;

    // Raw, as in `park_both_pumps`, so that the client's half can be judged by `received_reset`,
    // which reads nothing and so grants no credit.
    let (mut send, mut recv) = client.quic.open_bi().await.expect("open a request stream");
    send.write_all(&connect_headers_frame(&target.to_string()))
        .await
        .expect("send the CONNECT request");
    let (kind, payload) = read_frame(&mut recv).await;
    assert_eq!(kind, FRAME_HEADERS, "the tunnel must open with a response");
    assert_eq!(status_of(&payload), "200", "the tunnel must be accepted");

    // The half-close, and then nothing: the target's burst is more than the window allows, so the
    // proxy is parked in `send_data_in_place`. Reading here is what must not happen — a read would
    // grant credit, the write would complete, and the next one would start on a budget of its own.
    send.finish().expect("finish the sending side");

    // What the cut looks like from the target depends on the kernel. The proxy's clean FIN went out
    // the moment the client half-closed — that is the RFC 9114 §4.4 behaviour — so by cut time its
    // socket is in FIN_WAIT_2, and the armed reset can only chase a FIN the target already has.
    // macOS sends that trailing RST; Linux's `tcp_need_reset()` does not include FIN_WAIT_2, so the
    // close there is silent and the target keeps reading a clean EOF. The proof the cut happened is
    // therefore split: the target-side reset is asserted where the stack can express it, and the
    // client-side reset below is asserted everywhere. Neither wait reads the stream: the client
    // must still not be reading when the bound fires, because a read grants credit, the parked
    // write completes, and the tunnel is legitimately rescued.
    if cfg!(target_os = "macos") {
        let end = tokio::time::timeout(CUT_WITHIN, ended.recv())
            .await
            .expect(
                "a half-closed tunnel whose client stopped reading must be cut, and cut abortively",
            )
            .expect("close notification");
        assert_eq!(
            end,
            std::io::ErrorKind::ConnectionReset,
            "a tunnel cut short must reach the target as a reset, not as a clean end of stream"
        );
    }

    // And the client's own half is cancelled rather than left to a FIN, which a truncated response
    // would otherwise be indistinguishable from. On Linux this is the whole proof.
    let reset = tokio::time::timeout(CUT_WITHIN, recv.received_reset())
        .await
        .expect("a half-closed tunnel whose client stopped reading must be cut")
        .expect("the connection must outlive the abandoned download");
    assert_eq!(
        reset.map(quicapi::VarInt::into_inner),
        Some(H3_REQUEST_CANCELLED),
        "the abandoned download must end in a reset, a cancelled request, not a FIN"
    );
}

/// A TCP target that writes `total` bytes, ends its sending side, and then drains whatever the
/// client sends.
///
/// `total` is meant to be past the client's stream flow-control window, so the proxy is parked in
/// `send_data_in_place` for as long as the client declines to read. Ending its own sending side
/// afterwards is what lets the client tell a tunnel that survived from one that was cut: the bytes
/// all arrive and the stream then ends cleanly.
async fn spawn_bounded_flood_target(total: usize) -> SocketAddr {
    spawn_tcp_target(move |mut socket| async move {
        let payload = vec![0x5au8; 64 * 1024];
        let mut written = 0usize;
        while written < total {
            let take = payload.len().min(total - written);
            if socket.write_all(&payload[..take]).await.is_err() {
                return;
            }
            written += take;
        }
        // EOF on this side only; the read side stays open so the half-close under test is the
        // client's to make.
        let _ = socket.shutdown().await;

        let mut buf = [0u8; 4096];
        while let Ok(read) = socket.read(&mut buf).await {
            if read == 0 {
                return;
            }
        }
    })
    .await
}

/// The pin on the bound above: a tunnel whose client has **not** finished its sending side is left
/// alone, however long a write parks.
///
/// This is the case the bound must not reach, and the reason it is gated on the half-close rather
/// than armed for every write. While both directions are live each pump is the other's watchdog — a
/// client that has abandoned the stream is noticed by the read pump or by the reset watcher beside
/// its write — so a stalled write there is a client that is merely slow, and cutting it would break
/// every tunnel whose client pauses longer than an idle timeout before reading on.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_whose_client_has_not_finished_survives_a_long_stall() {
    /// Comfortably past the client's 1.25 MB stream flow-control window, so the proxy really is
    /// parked in `send_data_in_place` during the stall below.
    const TOTAL: usize = 4 * 1024 * 1024;

    let server = TestServer::start_with_udp_timeout(1).await;
    let target = spawn_bounded_flood_target(TOTAL).await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // Not a byte read for well over the bound, and the sending side left open.
    tokio::time::sleep(Duration::from_millis(2_500)).await;

    // The tunnel must still be there, and must still owe every byte.
    let received = tokio::time::timeout(TIMEOUT, read_to_end(&mut stream))
        .await
        .expect("the download must finish within the bound");
    assert_eq!(
        received.len(),
        TOTAL,
        "a tunnel whose client has not half-closed must survive a stall and finish its download"
    );
}

/// The other half of the bound: every write gets a budget of its own.
///
/// A client that half-closed and then drains a long download slowly is the benign shape the bound
/// must not reach, and it is not covered by the stall test above: that one never lets a write
/// finish at all. What this pins is the rearming. The tunnel spends well over five budgets in the
/// half-closed state, but no single write is outstanding for one of them, and every byte has to
/// arrive.
///
/// It is the mutation that shows what it is worth: turning the per-write sleep into one deadline
/// for the whole half-closed life of the tunnel leaves every other test in the suite green and cuts
/// this download at the first budget.
#[tokio::test(flavor = "multi_thread")]
async fn a_half_closed_tunnel_survives_a_download_taken_in_sips() {
    /// Several times the client's 1.25 MB stream flow-control window, so the proxy is parked in
    /// `send_data_in_place` through every pause below rather than waiting on the target.
    const TOTAL: usize = 4 * 1024 * 1024;
    /// How much is taken before each pause. Comfortably over one relay chunk, so the write the
    /// pause interrupted always completes when reading resumes -- the floor
    /// `src/tunnel/tcp/relay.rs`'s module doc describes.
    const SIP: usize = 256 * 1024;
    /// The pause between sips: under the budget, and sixteen of them are over five of it.
    const PAUSE: Duration = Duration::from_millis(400);

    let server = TestServer::start_with_udp_timeout(1).await;
    let target = spawn_bounded_flood_target(TOTAL).await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    // The half-close, which is what arms the bound at all.
    stream.finish().expect("finish the sending side");

    let started = std::time::Instant::now();
    let mut received = 0usize;
    let mut since_pause = 0usize;

    while let Some(chunk) = tokio::time::timeout(TIMEOUT, stream.recv_data())
        .await
        .expect("the download must keep arriving")
        .expect("a tunnel cut by the bound surfaces here as a reset")
    {
        received += chunk.len();
        since_pause += chunk.len();
        if since_pause >= SIP {
            since_pause = 0;
            tokio::time::sleep(PAUSE).await;
        }
    }

    assert_eq!(
        received, TOTAL,
        "a half-closed tunnel drained in sips must deliver every byte and end cleanly"
    );
    // Without this the test could pass by being too fast to reach the bound at all, which is the
    // one way it would prove nothing.
    assert!(
        started.elapsed() > 5 * HALF_CLOSED_BUDGET,
        "the download must span several budgets to say anything: it took {:?}",
        started.elapsed()
    );
}

/// A TCP target that ends its sending side at once and then stops reading until it is told to look
/// at the socket.
///
/// The mirror of [`spawn_deaf_flooding_target`]: there the *client* makes the clean end and stops
/// reading, here the target does. Reading is deferred rather than merely slow because a read is
/// exactly what must not happen while the proxy's write is meant to be stalling; the deferred read
/// is what makes the end of the connection observable afterwards.
async fn spawn_eof_then_deaf_target() -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::mpsc::Receiver<ConnectionEnd>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let addr = listener.local_addr().expect("target address");
    let (look, told_to_look) = tokio::sync::oneshot::channel();
    let (tx, rx) = tokio::sync::mpsc::channel(1);

    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        // The clean end this test is about: EOF on the target's sending side, with its receiving
        // side still open.
        let _ = socket.shutdown().await;

        if told_to_look.await.is_err() {
            return;
        }

        let mut buf = [0u8; 4096];
        let end = loop {
            match socket.read(&mut buf).await {
                Ok(0) => break ConnectionEnd::Eof,
                Ok(_) => {}
                Err(error) => break ConnectionEnd::Failed(error.kind()),
            }
        };
        let _ = tx.send(end).await;
    });

    (addr, look, rx)
}

/// The mirror of the bound above, in the other direction: a target that reaches EOF and then stops
/// reading must not hold the tunnel open either.
///
/// Target EOF ends the target → client pump through its own no-teardown arm, so the client → target
/// pump is the one left unwatched — parked in `write_all` on a target that has stopped taking
/// bytes, with the client still uploading. The verdict differs from its mirror because the party at
/// fault does: the target is, so the client's sending side is stopped with `H3_CONNECT_ERROR`
/// rather than cancelled, and the target socket is closed with a reset.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_stops_reading_after_its_own_eof_is_cut() {
    let server = TestServer::start_with_udp_timeout(1).await;
    let (target, look, mut ended) = spawn_eof_then_deaf_target().await;
    let client = H3Client::connect(&server).await;

    // Only one pump is left to park: the other returned at the target's EOF.
    let (send, _recv) = park_both_pumps(&client.quic, target).await;

    let stopped = tokio::time::timeout(CUT_WITHIN, send.stopped())
        .await
        .expect("a half-closed tunnel whose target stopped reading must be cut")
        .expect("stop code");
    assert_eq!(
        stopped.map(quicapi::VarInt::into_inner),
        Some(H3_CONNECT_ERROR),
        "a target that stopped taking bytes is a failure of the target connection"
    );

    // The target's own end of it, once it finally looks: a reset rather than the FIN a tunnel that
    // was seen through would leave.
    look.send(()).expect("wake the target");
    let end = tokio::time::timeout(TIMEOUT, ended.recv())
        .await
        .expect("the target socket must not outlive the tunnel")
        .expect("close notification");
    assert_eq!(
        end,
        ConnectionEnd::Failed(std::io::ErrorKind::ConnectionReset),
        "a tunnel cut short must reach the target as a reset, not as a clean end of stream"
    );
}

// -----------------------------------------------------------------------
// The wait for the end of the answer
// -----------------------------------------------------------------------
//
// After the target's EOF the response pump finishes the stream and waits until the client has
// acknowledged the end of the answer (D147). Once the client has finished its own half, that wait
// ends when a whole budget passes in which no acknowledgement arrived from the client. The
// forwarder of `common::forwarder` makes the path slow or silent on purpose.

/// The answer the tests below send: `len` bytes of a pattern that a gap or a reordering would
/// break.
fn answer_of(len: usize) -> Vec<u8> {
    (0..len)
        .map(|at| u8::try_from(at % 251).expect("under 256"))
        .collect()
}

/// A download that is still arriving several budgets after the client's FIN reaches the client
/// whole, with the server's FIN, under the default controller.
#[tokio::test]
async fn a_slow_download_after_the_clients_fin_arrives_whole() {
    slow_download_arrives_whole(TestServer::start_with_udp_timeout(1).await).await;
}

/// The same download under a controller that fills the forwarder's queue.
///
/// Slow start meets no loss on the forwarder, so the server sends the whole answer within about the
/// first half of its delivery and then sends no STREAM frame while the rest drains from the queue.
/// Only the client's acknowledgements say that the answer is still arriving. A wait that also asked
/// for STREAM frames sent resets this stream about one budget after the last one.
#[tokio::test]
async fn a_slow_download_that_waits_in_a_queue_arrives_whole() {
    let server = TestServer::start_with(&format!(
        "[limits]\nudp_session_timeout = 1\ncongestion_control = \"cubic\"\n{ALLOW_PRIVATE}"
    ))
    .await;
    slow_download_arrives_whole(server).await;
}

/// Sends an answer through a tunnel on `server` whose client has finished its half, over a path
/// that carries one datagram per `GAP`, and asserts that it arrives whole with the server's FIN.
///
/// The answer is below the client's stream window and the server's send window, so the relay hands
/// all of it to quinn at once and reaches the target's EOF while almost none of it has been
/// delivered. The delivery then takes about four budgets while something reaches the client in
/// every one of them. A wait bounded by its own length resets this stream after one budget.
///
/// The client reads only once the delivery is over. The forwarder keeps the server's order, so a
/// reset sent after the last STREAM frame arrives behind every byte of the answer, and a client
/// that read as the bytes came would have them all before it. quinn drops what a stream holds
/// unread when its reset arrives, so a client that reads later sees the reset instead.
async fn slow_download_arrives_whole(server: TestServer) {
    const ANSWER: usize = 512 * 1024;
    const GAP: Duration = Duration::from_millis(10);
    /// When the client starts to read. The delivery takes at most 4.4 s, 437 datagrams of the
    /// smallest size QUIC allows at one per `GAP`, so this leaves 3.6 s of margin.
    const READ_AFTER: Duration = Duration::from_secs(8);

    let (_client, mut stream, forwarder, mut target) = half_closed_tunnel(&server).await;
    let to_client = || {
        forwarder
            .recorded()
            .iter()
            .filter(|(direction, _)| *direction == Direction::ToClient)
            .count()
    };

    forwarder.slow_to_client(Some(GAP));
    let before = to_client();
    let answer = answer_of(ANSWER);
    target.write_all(&answer).await.expect("send the answer");
    drop(target);
    tokio::time::sleep(READ_AFTER).await;

    let mut received = Vec::with_capacity(ANSWER);
    let ending = loop {
        match tokio::time::timeout(TIMEOUT, stream.recv_data()).await {
            Ok(Ok(Some(data))) => received.extend_from_slice(&data),
            Ok(Ok(None)) => break None,
            Ok(Err(error)) => break Some(error.to_string()),
            Err(_elapsed) => break Some(format!("nothing more within {TIMEOUT:?}")),
        }
    };
    assert!(
        ending.is_none(),
        "the answer must end with the server's FIN; got {} of {ANSWER} bytes, then: {}",
        received.len(),
        ending.unwrap_or_default()
    );
    assert!(received == answer, "the answer arrived altered");
    // Without this the test could pass by being too fast to reach the bound at all. The forwarder
    // carries one datagram per `GAP`, so their count is the least time the delivery took.
    let took = GAP * u32::try_from(to_client() - before).expect("a few hundred datagrams");
    assert!(
        took > 2 * HALF_CLOSED_BUDGET,
        "the answer must take more than two budgets to arrive to say anything: it took {took:?}"
    );
}

/// A client that has finished its own half and then acknowledges nothing of the answer is cut one
/// budget later, with the answer's stream reset (`Delivery::Stalled`).
///
/// The forwarder loses everything the server sends from a moment after the client's FIN, which the
/// server has acknowledged by then, so the client has nothing to send again and sends nothing while
/// the cut lasts. The cut is lifted after two budgets. A server that has given up by then sends the
/// reset; one still waiting sends the answer and its FIN.
#[tokio::test]
async fn a_client_that_acknowledges_nothing_after_its_fin_is_cut() {
    /// Time for the server's acknowledgement of the client's FIN to reach the client on loopback.
    const SETTLE: Duration = Duration::from_millis(200);

    let server = TestServer::start_with_udp_timeout(1).await;
    let (_client, mut stream, forwarder, mut target) = half_closed_tunnel(&server).await;

    tokio::time::sleep(SETTLE).await;
    forwarder.cut_to_client(true);
    target
        .write_all(&answer_of(64 * 1024))
        .await
        .expect("send the answer");
    drop(target);
    tokio::time::sleep(2 * HALF_CLOSED_BUDGET).await;
    forwarder.cut_to_client(false);

    ends_with_reset(
        &mut stream,
        H3_REQUEST_CANCELLED,
        "an answer the client acknowledged none of",
    )
    .await;
}

/// A STOP_SENDING that arrives while the server waits for the end of the answer to be acknowledged
/// closes the target abortively (`Delivery::Abandoned`).
///
/// The client's upload stays open, so the wait has no bound of its own and only the stop ends it.
/// The forwarder loses everything the server sends once the 200 has arrived, so nothing of the
/// answer is acknowledged when the stop arrives. The target has ended its sending side and the
/// proxy has sent it no FIN, so the proxy's socket closes from CLOSE_WAIT, with a reset on Linux
/// and macOS alike.
///
/// Driven on a raw QUIC stream, because the shared client has no way to stop reading a stream it
/// keeps.
#[tokio::test]
async fn a_stop_sending_during_the_wait_for_the_end_resets_the_target() {
    use common::forwarder::{Forwarder, Loss};

    /// Time for the server to read the target's EOF, finish the stream and start to wait, which on
    /// loopback takes microseconds.
    const SETTLE: Duration = Duration::from_millis(500);

    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    let client = H3Client::connect_via(&server, forwarder.addr).await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the target");
    let authority = listener
        .local_addr()
        .expect("the target's address")
        .to_string();

    let (mut send, mut recv) = client.quic.open_bi().await.expect("open a request stream");
    send.write_all(&connect_headers_frame(&authority))
        .await
        .expect("send the CONNECT request");
    let (mut target, _) = tokio::time::timeout(TIMEOUT, listener.accept())
        .await
        .expect("the server connects to the target")
        .expect("accept the server's connection");
    let (kind, block) = read_frame(&mut recv).await;
    assert_eq!(kind, FRAME_HEADERS);
    assert_eq!(status_of(&block), "200");

    forwarder.cut_to_client(true);
    target
        .write_all(&answer_of(64 * 1024))
        .await
        .expect("send the answer");
    target
        .shutdown()
        .await
        .expect("end the target's sending side");
    tokio::time::sleep(SETTLE).await;
    recv.stop(quicapi::VarInt::from_u64(H3_REQUEST_CANCELLED).expect("a varint"))
        .expect("stop reading the answer");

    let mut buf = [0u8; 64];
    let read = tokio::time::timeout(TIMEOUT, target.read(&mut buf))
        .await
        .expect("the target's connection must be closed once the client stops reading");
    assert_eq!(
        read.map_err(|error| error.kind()),
        Err(std::io::ErrorKind::ConnectionReset),
        "a client that stopped reading must reach the target as a reset"
    );
    drop(send);
}

/// The 200 that opens a tunnel, withheld by a peer that grants no stream window, is reset rather
/// than waited for, and the connection lives (`rawstream::withheld_200_is_reset` says why).
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_200_the_peer_will_not_take_is_reset() {
    let server = TestServer::start_with(&format!("{IMPATIENT}{ALLOW_PRIVATE}")).await;
    let target = spawn_echo_target().await;

    withheld_200_is_reset(&server, connect_headers_frame(&target.to_string())).await;
}

/// With the 200 sent first (D135, the default), a 200 the peer will not take ends the request
/// before any address is dialled: the target never sees a connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_200_the_peer_will_not_take_dials_nothing() {
    let server = TestServer::start_with(&format!("{IMPATIENT}{ALLOW_PRIVATE}")).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let target = listener.local_addr().expect("address");

    withheld_200_is_reset(&server, connect_headers_frame(&target.to_string())).await;

    // The reset is the end of the request, and a dial would come right after the 200 it follows.
    let accepted = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
    assert!(
        accepted.is_err(),
        "a 200 that did not land must dial nothing, but the target was reached"
    );
}

/// The target of a 200 that could not be delivered is closed with a reset, not a FIN.
///
/// The tunnel never opened, so the connection the proxy had already made to the target carries
/// nothing and the client will never hear about it. RFC 9114 §4.4: "if a proxy detects an error
/// with the stream or the QUIC connection, it MUST close the TCP connection", and "In all these
/// cases, if the underlying TCP implementation permits it, the proxy SHOULD send a TCP segment with
/// the RST bit set." Dropping the socket satisfies the MUST on its own; the SHOULD is what stops a
/// target from reading a polite goodbye off a request that was cancelled, and from holding a
/// half-open connection until its own timeout.
///
/// In RFC 9114 §4.4's order, the only one with a target connection before the 200: with the 200
/// sent first, a 200 that does not land dials nothing
/// (`a_200_the_peer_will_not_take_dials_nothing`).
#[tokio::test]
async fn the_target_of_a_200_the_peer_will_not_take_is_reset_too() {
    let server = TestServer::start_with(&format!("{IMPATIENT}{RFC_ORDER}{ALLOW_PRIVATE}")).await;
    let (target, mut ended) = spawn_end_reporting_target().await;

    let (_endpoint, connection) = windowless_connection(&server).await;

    let (mut send, _recv) = connection.open_bi().await.expect("open a request stream");
    send.write_all(&connect_headers_frame(&target.to_string()))
        .await
        .expect("send a CONNECT that will be accepted");

    // No sleep: the wait below is a condition-wait on the very event a sleep would have been
    // sitting out, and nothing here reads the stream, so the window the 200 cannot fit through
    // stays shut throughout.
    let end = tokio::time::timeout(TIMEOUT, ended.recv())
        .await
        .expect("the target socket must not outlive the 200 it was opened for")
        .expect("close notification");
    assert_eq!(
        end,
        ConnectionEnd::Failed(std::io::ErrorKind::ConnectionReset),
        "a target whose tunnel was cancelled must see a reset, not a clean end of stream"
    );
}

/// A 200 that fails outright leaves the same target connection a lapsed one does, and RFC 9114 §4.4
/// covers both with one sentence.
///
/// "Correspondingly, if a proxy detects an error with the stream or the QUIC connection, it MUST
/// close the TCP connection. If the proxy detects that the client has reset the stream or aborted
/// reading from the stream, it MUST close the TCP connection. [...] In all these cases, if the
/// underlying TCP implementation permits it, the proxy SHOULD send a TCP segment with the RST bit
/// set." `the_target_of_a_200_the_peer_will_not_take_is_reset_too` above is the other half, where
/// the write lapses rather than fails.
///
/// Driven on a raw QUIC stream: the shared client has no way to abort reading a response it has not
/// read, and that is what makes the server's write of the 200 fail rather than lapse. The
/// STOP_SENDING is sent before anything is read, so it is processed while the server is still
/// connecting to the target, which is why this is a failure and not a timeout. In RFC 9114 §4.4's
/// order, for the reason the test above gives.
#[tokio::test(flavor = "multi_thread")]
async fn a_200_that_fails_aborts_the_target_connection() {
    let server = TestServer::start_with(&format!("[limits]\n{RFC_ORDER}{ALLOW_PRIVATE}")).await;
    let (target, mut ended) = spawn_end_reporting_target().await;
    let client = H3Client::connect(&server).await;

    let (mut send, mut recv) = client.quic.open_bi().await.expect("open a request stream");
    send.write_all(&connect_headers_frame(&target.to_string()))
        .await
        .expect("send the CONNECT request");
    // The code is the client's own business; what is under test is what the server does with the
    // target once its 200 has nowhere to go.
    recv.stop(quicapi::VarInt::from_u32(0))
        .expect("abort reading the response direction");

    let end = tokio::time::timeout(TIMEOUT, ended.recv())
        .await
        .expect("the target connection must be closed")
        .expect("close notification");

    assert_eq!(
        end,
        ConnectionEnd::Failed(std::io::ErrorKind::ConnectionReset),
        "a 200 that failed must reach the target as a reset, not as a clean EOF"
    );
}

/// A refusal ends the request stream, so a client reading the answer to its end reaches one.
///
/// The response is the whole of what a refused request gets: no tunnel is opened behind it and
/// there is nothing further to send. A stream left open after it puts a client that reads to the
/// end of a message — the ordinary way to read an HTTP response — into a wait that only the idle
/// timeout ends, for a message it already holds in full. Every refusal this server sends is written
/// and closed by the one helper, so any one of them pins the shape for all.
///
/// The refusal here is a connect that fails, which is answered with a status in RFC 9114 §4.4's
/// order only; with the 200 sent first it is a reset
/// (`a_connect_that_fails_after_the_200_is_reset_with_connect_error`).
#[tokio::test]
async fn a_refusal_ends_the_request_stream() {
    let server = TestServer::start_with(&format!("[limits]\n{RFC_ORDER}{ALLOW_PRIVATE}")).await;
    let target = closed_address().await;
    let mut client = H3Client::connect(&server).await;

    let (response, mut stream) =
        send_and_respond(&mut client, connect_request(&target.to_string())).await;

    // RFC 9114 §4.4: failure to establish the connection is reported with a non-2xx status, not a
    // stream reset.
    assert_eq!(response.status, Status::BAD_GATEWAY);

    // RFC 9209 §2.1.2: the refusal names the hop that refused it, as a structured field String.
    // Only failures to reach a target carry it.
    assert_eq!(
        proxy_status(&response),
        Some(format!("volto; error=connection_refused; next-hop=\"{target}\"").as_str()),
        "the refusal must name the address that refused the connection"
    );

    ends_with_no_body(&mut stream, "the 502 for a port nobody listens on").await;
}

/// The test client refuses the malformed responses RFC 9114 names, so a server that wrote one would
/// fail every test that reads it.
///
/// Every response this suite reads through `H3Client` goes through `h3client::response_from`,
/// including the 200 of every tunnel helper and every refusal asserted on by status. A server that
/// put `:status` after `Proxy-Status` or `Capsule-Protocol`, or that added a connection-specific
/// field to a refusal, would otherwise be read as a good response and pass on its status alone. No
/// server here writes such a section, so the sections are handed to the judge directly.
#[test]
fn the_test_client_refuses_a_malformed_response() {
    use std::borrow::Cow;
    use volto::h3::qpack::Field;
    use volto::h3api::{Code, StreamError};

    fn field(name: &'static [u8], value: &'static [u8]) -> Field {
        Field {
            name: Cow::Borrowed(name),
            value: Cow::Borrowed(value),
        }
    }

    let well_formed = common::h3client::response_from(vec![
        field(b":status", b"502"),
        field(b"proxy-status", b"volto; error=connection_refused"),
    ])
    .expect("a status first and a field after it is a response");
    assert_eq!(well_formed.status, Status::BAD_GATEWAY);

    for (what, section) in [
        (
            // RFC 9114 §4.3: a pseudo-header field after a regular field.
            ":status after a regular field",
            vec![
                field(b"proxy-status", b"volto; error=connection_refused"),
                field(b":status", b"502"),
            ],
        ),
        (
            // RFC 9114 §4.2: a connection-specific field.
            "a connection-specific field",
            vec![field(b":status", b"502"), field(b"connection", b"close")],
        ),
        (
            // RFC 9114 §4.5: no 101 in HTTP/3.
            "a 101",
            vec![field(b":status", b"101")],
        ),
    ] {
        match common::h3client::response_from(section) {
            Err(StreamError::Local(violation)) => assert_eq!(
                violation.code(),
                Code::H3_MESSAGE_ERROR,
                "{what}: refused with the wrong code"
            ),
            other => panic!("{what}: the response must be refused as malformed, got {other:?}"),
        }
    }
}

/// A target that swallows SYNs must cost the client its connect budget and then a refusal, rather
/// than holding the tunnel slot for the operating system's own retry schedule — around two minutes
/// on Linux.
///
/// In RFC 9114 §4.4's order, the one where the refusal is a status; the test after this one holds
/// the same budget with the 200 sent first.
#[tokio::test]
async fn a_black_holed_target_is_refused_when_the_connect_budget_expires() {
    let Some((blackhole, _holding, _listener)) = common::arm_a_blackholed_address().await else {
        return;
    };

    let server = TestServer::start_with(&format!(
        "[limits]\nconnect_timeout = 1\n{RFC_ORDER}{ALLOW_PRIVATE}"
    ))
    .await;
    let mut client = H3Client::connect(&server).await;

    let started = std::time::Instant::now();
    let response = respond_to(&mut client, connect_request(&blackhole.to_string())).await;
    let elapsed = started.elapsed();

    // RFC 9209: a target that never answered is a timeout, not an unreachable one, and the status
    // follows the registered type.
    assert_eq!(response.status, Status::GATEWAY_TIMEOUT);
    let reason = proxy_status(&response).expect("a refusal must say why");
    assert!(reason.contains("error=connection_timeout"), "{reason}");
    // And it names the hop it gave up on.
    assert!(reason.contains(&blackhole.to_string()), "{reason}");

    // The budget, not the kernel, decided when to give up.
    assert!(
        elapsed >= Duration::from_millis(800),
        "answered before the budget expired, after {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "the connect was not bounded by the budget: {elapsed:?}"
    );

    // And the tunnel slot went back: the same connection still serves a target that does answer.
    let target = spawn_echo_target().await;
    let mut good = open_tcp_tunnel(&mut client, &target.to_string()).await;
    echoes(&mut good, b"after the timeout").await;
}

/// With the 200 sent first (D135, the default), a target that swallows SYNs is answered at once
/// with the 200, and the budget's end then resets the stream with `H3_CONNECT_ERROR` on both
/// halves.
///
/// The 200 arrives long before the budget ends, so this is also the proof on the wire that the 200
/// does not wait for the connect.
#[tokio::test]
async fn a_black_holed_target_after_the_200_is_reset_when_the_connect_budget_expires() {
    let Some((blackhole, _holding, _listener)) = common::arm_a_blackholed_address().await else {
        return;
    };

    let server =
        TestServer::start_with(&format!("[limits]\nconnect_timeout = 1\n{ALLOW_PRIVATE}")).await;
    let mut client = H3Client::connect(&server).await;

    let started = std::time::Instant::now();
    let (response, mut stream) =
        send_and_respond(&mut client, connect_request(&blackhole.to_string())).await;
    let answered = started.elapsed();
    assert_eq!(response.status, Status::OK);
    assert!(
        answered < Duration::from_millis(800),
        "the 200 waited for the connect: it took {answered:?}"
    );

    let stopped = stream.stopped();
    ends_with_reset(
        &mut stream,
        H3_CONNECT_ERROR,
        "the tunnel whose connect timed out",
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(800),
        "the stream was reset before the budget expired, after {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "the connect was not bounded by the budget: {elapsed:?}"
    );
    let stopped = tokio::time::timeout(TIMEOUT, stopped)
        .await
        .expect("the upload is stopped");
    assert_eq!(
        stopped.ok().flatten().map(quicapi::VarInt::into_inner),
        Some(H3_CONNECT_ERROR),
        "both halves carry the same code"
    );

    // The tunnel slot went back, as it does for a refusal.
    let target = spawn_echo_target().await;
    let mut good = open_tcp_tunnel(&mut client, &target.to_string()).await;
    echoes(&mut good, b"after the timeout").await;
}

/// With the 200 sent first (D135, the default), a target that refuses ends the stream with
/// `H3_CONNECT_ERROR` on both halves, and no status other than the 200 is sent.
///
/// The refusal on loopback is immediate, and a reset discards what is still unsent on the stream,
/// so the 200 may be discarded with it: the client then meets the reset where it waited for the
/// response. Either way the response direction ends with `H3_CONNECT_ERROR` and the upload is
/// stopped with it.
#[tokio::test]
async fn a_connect_that_fails_after_the_200_is_reset_with_connect_error() {
    let server = TestServer::start().await;
    let target = closed_address().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = client
        .send
        .send_request(connect_request(&target.to_string()))
        .await
        .expect("send the request");
    let stopped = stream.stopped();
    match tokio::time::timeout(TIMEOUT, stream.recv_response())
        .await
        .expect("the request is answered")
    {
        Ok(response) => {
            assert_eq!(response.status, Status::OK, "only a 200 may be sent");
            ends_with_reset(&mut stream, H3_CONNECT_ERROR, "the tunnel to a closed port").await;
        }
        Err(error) => assert_eq!(
            volto::h3api::peer_reset_code(&error),
            Some(H3_CONNECT_ERROR),
            "a reset in place of the response carries the connect error: {error:?}"
        ),
    }
    let stopped = tokio::time::timeout(TIMEOUT, stopped)
        .await
        .expect("the upload is stopped");
    assert_eq!(
        stopped.ok().flatten().map(quicapi::VarInt::into_inner),
        Some(H3_CONNECT_ERROR),
        "both halves carry the same code"
    );
}

/// A request task belongs to its connection: when the connection ends, a request that is still
/// connecting to its target ends with it.
///
/// RFC 9114 §4.4 has the proxy close the TCP connection when it "detects an error with the stream
/// or the QUIC connection". A request that is still connecting has no tunnel yet, so nothing in it
/// watches the connection, and only the connection's own task can end it. The budget here is far
/// longer than the test, so only the end of the connection can end the request.
///
/// The proxy runs on a runtime of its own, so that its live tasks are counted apart from the
/// client's and the target's. Held in both orders of the 200 and the connect (D135): in RFC 9114
/// §4.4's order the request is unanswered while it connects, and with the 200 sent first it has its
/// 200 and nothing after it.
#[tokio::test]
async fn a_request_still_connecting_ends_with_its_connection() {
    a_request_still_connecting_ends_with_its_connection_in("").await;
}

/// [`a_request_still_connecting_ends_with_its_connection`] in RFC 9114 §4.4's order.
#[tokio::test]
async fn a_request_still_connecting_ends_with_its_connection_in_rfc_order() {
    a_request_still_connecting_ends_with_its_connection_in(RFC_ORDER).await;
}

/// The test above, with `order` among the server's `[limits]` keys.
async fn a_request_still_connecting_ends_with_its_connection_in(order: &str) {
    let Some((blackhole, _holding, _listener)) = common::arm_a_blackholed_address().await else {
        return;
    };

    let proxy = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build the proxy runtime");
    let server = TestServer::start_on(
        proxy.handle(),
        &format!("[limits]\nconnect_timeout = 60\n{order}{ALLOW_PRIVATE}"),
    );
    let idle = proxy.metrics().num_alive_tasks();

    let mut client = H3Client::connect(&server).await;
    let mut request = client
        .send
        .send_request(connect_request(&blackhole.to_string()))
        .await
        .expect("send the request");

    // An IP literal needs no resolution, so the connect starts as soon as the request arrives,
    // after the 200 when that goes first. Nothing more after this wait means it is still connecting
    // when the connection closes.
    if order.is_empty() {
        let response = tokio::time::timeout(TIMEOUT, request.recv_response())
            .await
            .expect("the 200 does not wait for the connect")
            .expect("the 200");
        assert_eq!(response.status, Status::OK);
        assert!(
            tokio::time::timeout(Duration::from_millis(500), request.recv_data())
                .await
                .is_err(),
            "the request must still be connecting when the connection closes"
        );
    } else {
        assert!(
            tokio::time::timeout(Duration::from_millis(500), request.recv_response())
                .await
                .is_err(),
            "the request must still be connecting when the connection closes"
        );
    }

    client.quic.close(0u32.into(), b"done");

    let patience = Duration::from_secs(5);
    let deadline = std::time::Instant::now() + patience;
    loop {
        let alive = proxy.metrics().num_alive_tasks();
        if alive <= idle {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{} of the proxy's tasks outlived their connection by {patience:?}",
            alive - idle
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    drop(server);
    proxy.shutdown_background();
}

/// A request this proxy will not serve is answered and *finished*, never reset.
///
/// Decision D40, and the reason the second half of this test exists: a status that is immediately
/// followed by a RESET_STREAM is worse than useless, because the client is entitled to read the
/// reset as "the proxy broke" and may retry or fail over instead of surfacing the 400. Only reading
/// past the response to a clean end of stream tells the two apart — `recv_response` succeeds either
/// way.
#[tokio::test]
async fn refuses_an_authority_without_a_port() {
    let server = TestServer::start().await;
    let mut client = H3Client::connect(&server).await;

    let (response, mut stream) =
        send_and_respond(&mut client, connect_request("example.com")).await;

    assert_eq!(response.status, Status::BAD_REQUEST);

    ends_with_no_body(&mut stream, "the 400 for an authority without a port").await;
}

/// A bracket that did not open the authority is not part of a host.
///
/// RFC 3986 gives "[" and "]" to the IP-literal form alone, but they are legal *characters* in an
/// authority, so the codec passes them through and the split is where the shape is judged. Passed
/// through, `127.0.0.1]:P` would reach `127.0.0.1:P`, a target the request log does not name.
#[tokio::test]
async fn refuses_an_authority_with_a_stray_bracket() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    // The same target the tunnel would have reached, so what is under test is the bracket and
    // nothing about the destination.
    let authority = format!("127.0.0.1]:{}", target.port());
    let (response, mut stream) = send_and_respond(&mut client, connect_request(&authority)).await;

    assert_eq!(
        response.status,
        Status::BAD_REQUEST,
        "a host with a stray bracket is not the host without it"
    );

    ends_with_no_body(&mut stream, "the 400 for a stray bracket").await;
}

/// RFC 9114 §4.2: "any message containing connection-specific fields MUST be treated as malformed".
/// The answer is a 400 rather than a reset, which RFC 9114 §4.1.2 allows.
///
/// Table-driven over every route a request can be dispatched to and over every field RFC 9110
/// §7.6.1 names, because the rule is about the *message*: it cannot depend on which tunnel the
/// request asked for, on whether this server implements that tunnel at all, or on whether the
/// sender has authenticated. Each route is exercised with a clean request first, so a 400 cannot be
/// some other refusal wearing the same status.
#[tokio::test]
async fn refuses_connection_specific_fields() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let udp_target = common::spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    // Every route through the dispatcher, with what each answers when there is nothing wrong with
    // the request: a 400 below that came from the wrong place would show up here as the wrong
    // control.
    let routes = [
        ("tcp", Status::OK),
        ("connect-udp", Status::OK),
        ("unknown-protocol", Status::NOT_IMPLEMENTED),
        ("not-connect", Status::NOT_IMPLEMENTED),
    ];

    for (route, accepted) in routes {
        let response =
            respond_to(&mut client, request_on(route, &server, target, udp_target)).await;
        assert_eq!(
            response.status, accepted,
            "{route}: the control request must reach the route it names"
        );

        for (name, value) in [
            ("proxy-connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
        ] {
            let mut request = request_on(route, &server, target, udp_target);
            request.fields.append(name, FieldValue::from_static(value));

            let (response, mut stream) = send_and_respond(&mut client, request).await;
            assert_eq!(
                response.status,
                Status::BAD_REQUEST,
                "{route}: {name}: {value} must be refused"
            );
            ends_with_no_body(&mut stream, &format!("{route}: {name}: the 400")).await;
        }

        // `TE` is the fifth field of RFC 9110 §7.6.1 and the one RFC 9114 §4.2 lets through -- "it
        // MUST NOT contain any value other than 'trailers'". Any other value is malformed too, but
        // the codec catches it while the field section is still being decoded, so the answer is a
        // reset rather than a status. Same rule, different half of the pipeline.
        let mut request = request_on(route, &server, target, udp_target);
        request.fields.append("te", FieldValue::from_static("gzip"));

        let mut stream = client
            .send
            .send_request(request)
            .await
            .expect("send a request carrying TE");
        let error = tokio::time::timeout(TIMEOUT, stream.recv_response())
            .await
            .expect("the server must answer promptly")
            .expect_err("a TE other than trailers must be refused as malformed");
        assert_peer_reset(&error, H3_MESSAGE_ERROR);
    }

    // And before the credentials check, not after it: the rule is about the message, so an
    // unauthenticated peer must be told what is wrong with its request rather than that it should
    // have signed it.
    let guarded = TestServer::start_with(&format!(
        "{ALLOW_PRIVATE}{}",
        common::auth_section(&[("user1", "s3cret")])
    ))
    .await;
    let mut stranger = H3Client::connect(&guarded).await;

    let mut request = connect_request(&target.to_string());
    request
        .fields
        .append("transfer-encoding", FieldValue::from_static("chunked"));
    let response = respond_to(&mut stranger, request).await;
    assert_eq!(
        response.status,
        Status::BAD_REQUEST,
        "a malformed message is malformed whoever sent it"
    );
}

/// One request on each of the routes `conn::handle_request` dispatches to.
///
/// The unknown `:protocol` and the plain GET carry everything RFC 8441 §4 and RFC 9114 §4.3.1 make
/// mandatory, so a refusal can only be the routing arm under test rather than a malformed request
/// short of it.
fn request_on(
    route: &str,
    server: &TestServer,
    tcp_target: SocketAddr,
    udp_target: SocketAddr,
) -> Request {
    match route {
        "tcp" => connect_request(&tcp_target.to_string()),
        "connect-udp" => common::connect_udp_request(server.addr, "127.0.0.1", udp_target.port()),
        "unknown-protocol" => {
            let mut request = Request::new(Method::Connect);
            request.scheme = Some("https".into());
            request.authority = Some(server.addr.to_string().into());
            request.path = Some("/.well-known/masque/ip/*/*/".into());
            request.protocol = Some("connect-ip".into());
            request
        }
        "not-connect" => {
            let mut request = Request::new(Method::Other("GET".into()));
            request.scheme = Some("https".into());
            request.authority = Some(server.addr.to_string().into());
            request.path = Some("/".into());
            request
        }
        other => panic!("no such route: {other}"),
    }
}

/// A TCP target that echoes every read back with `tag` in front of it.
///
/// The tag says which target answered, so a tunnel delivered to another tunnel's target is caught
/// even when the bytes it carries come back intact.
async fn spawn_tagged_echo_target(tag: u8) -> SocketAddr {
    spawn_tcp_target(move |mut socket| async move {
        let mut buf = vec![0u8; 4096];
        while let Ok(read) = socket.read(&mut buf).await {
            if read == 0 {
                return;
            }
            let reply = [&[tag][..], &buf[..read]].concat();
            if socket.write_all(&reply).await.is_err() {
                return;
            }
        }
    })
    .await
}

/// Several tunnels multiplexed on one QUIC connection must stay independent.
///
/// Each tunnel has a target of its own that tags its echo, so a tunnel carried to another tunnel's
/// target fails here even when every stream gets its own bytes back.
#[tokio::test]
async fn concurrent_tunnels_on_one_connection_stay_independent() {
    let server = TestServer::start().await;
    let mut client = H3Client::connect(&server).await;

    let mut streams = Vec::new();
    for i in 0..5u8 {
        let target = spawn_tagged_echo_target(i).await;
        let stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
        streams.push((i, stream));
    }

    // Write a distinct payload per tunnel, then check each one got its own back from its own
    // target.
    for (i, stream) in &mut streams {
        stream
            .send_data(Bytes::from(vec![*i; 8]))
            .await
            .expect("send payload");
    }
    for (i, stream) in &mut streams {
        let echoed = read_at_least(stream, 9).await;
        let expected = [&[*i][..], &[*i; 8][..]].concat();
        assert_eq!(
            echoed, expected,
            "tunnel {i} reached another tunnel's target or received another's bytes"
        );
    }
}

/// RFC 9114 §4.4 permits only DATA on a stream whose CONNECT has completed, and makes any other
/// known frame a connection error — a trailer section included, which is the one an ordinary
/// request would be allowed.
#[tokio::test]
async fn a_trailer_section_on_a_live_tunnel_ends_the_connection() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    // A working tunnel first, so what is refused is a frame on a stream that had completed its
    // CONNECT rather than one that never got that far.
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    echoes(&mut stream, b"hello volto").await;

    stream
        .send_trailers(&[(b"x-trailer", b"volto")])
        .await
        .expect("send a trailer section");

    // A trailer section must end the connection, with the code that tells the peer which rule it
    // broke.
    close_reason(&client.quic, H3_FRAME_UNEXPECTED, TIMEOUT).await;
}

/// The same trailer section, put on the wire *before* the CONNECT is answered.
///
/// §4.4's rule is about the state of the CONNECT, not about the order the bytes reached the socket,
/// and here the two disagree: both frames leave in one write, so the second is already sitting in
/// the request stream's decoder while that decoder is still reading a *request*, where a HEADERS
/// frame is ordinary. What decides the verdict is when the frame is **read**, and nothing reads
/// again until `Stream::split` has narrowed the decoder to a tunnel's rules — so a frame that
/// arrived before the CONNECT completed is judged as one that arrived after it, and the answer is
/// the one above.
///
/// Nothing is asserted about the 200. It is written before the offending frame is reached, but a
/// CONNECT that has been answered is also a tunnel that has been *built*, and the connection error
/// that follows discards whatever quinn had queued: whether the response overtakes the
/// CONNECTION_CLOSE is a race, and the client learns the connection failed either way.
///
/// What is asserted besides the code is that the target connection built in that moment does not
/// survive it — RFC 9114 §4.4's "if a proxy detects an error with the stream or the QUIC
/// connection, it MUST close the TCP connection", on the one path where the tunnel is torn down
/// before it ever carried a byte.
///
/// Two guards answer this, `frame::misplaced` in `src/h3/frame/placement.rs` and the `Item::Frame`
/// arm of `body_piece` in `src/h3/stream/reader.rs`. With the first made to allow HEADERS on a
/// tunnel, the second still gives the same verdict, so the test must not be narrowed to the first.
///
/// Driven on a raw stream because the shared client cannot write a second HEADERS frame before it
/// has read the response.
#[tokio::test]
async fn a_trailer_section_sent_before_the_connect_is_answered_ends_the_connection() {
    let server = TestServer::start().await;
    let (target, mut ended) = spawn_end_reporting_target().await;
    let client = H3Client::connect(&server).await;

    let (mut send, _recv) = client.quic.open_bi().await.expect("open a request stream");

    let mut request = connect_headers_frame(&target.to_string());
    request.extend_from_slice(&headers_frame([(
        b"x-volto-trailer".as_slice(),
        b"1".as_slice(),
    )]));
    send.write_all(&request)
        .await
        .expect("send a CONNECT with a trailer section behind it");

    close_reason(&client.quic, H3_FRAME_UNEXPECTED, TIMEOUT).await;

    let end = tokio::time::timeout(TIMEOUT, ended.recv())
        .await
        .expect("the target connection must not outlive the connection error")
        .expect("close notification");
    assert_eq!(
        end,
        ConnectionEnd::Failed(std::io::ErrorKind::ConnectionReset),
        "a tunnel cut before it carried anything is still cut abortively"
    );
}

/// `read_to_end` gives up on a tunnel that keeps delivering and never ends.
///
/// A harness check: the read is bounded as a whole, so a regression that kept a stream open behind
/// a talkative target fails the test that read it rather than holding it until the target stops.
/// The bound is one second rather than [`TIMEOUT`] (`read_to_end_within`), so the test does not
/// wait out ten; every byte still arrives well inside it, so only a bound on the whole read can end
/// the read.
#[tokio::test]
#[should_panic(expected = "timed out after")]
async fn read_to_end_is_bounded_as_a_whole() {
    const WITHIN: Duration = Duration::from_secs(1);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target = listener.local_addr().expect("target address");
    // One byte every 200 ms, for three times the bound and then no more, so only a bound on the
    // whole read can end the read below in time.
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("the proxy connects");
        for _ in 0..(3 * WITHIN.as_millis() / 200) {
            if socket.write_all(b".").await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });

    let server = TestServer::start().await;
    let mut client = H3Client::connect(&server).await;
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    let outer = tokio::time::timeout(2 * WITHIN, read_to_end_within(&mut stream, WITHIN)).await;
    panic!(
        "read_to_end was not bounded: {} bytes",
        outer.map_or(0, |read| read.len())
    );
}
