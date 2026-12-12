//! Graceful shutdown (RFC 9114 §5.2 GOAWAY plus a bounded grace period).
//!
//! The property under test is not "the process exits" but "it exits without cutting anyone off": a
//! tunnel that is mid-transfer when SIGTERM arrives must be allowed to finish, while new work is
//! turned away immediately.

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::rawstream::{H3_REQUEST_REJECTED, connect_headers_frame};
use common::{
    ALLOW_PRIVATE, H3Client, STOP_TIMEOUT, TIMEOUT, TestServer, close_and_drain, echoes,
    open_tcp_tunnel, open_udp_session, spawn_echo_target, spawn_udp_echo_target, udp_round_trip,
};
use volto::quicapi;

/// The distance between consecutive client-initiated bidirectional stream ids (RFC 9000 §2.1), and
/// so between one request and the next.
const REQUEST_STREAM_STEP: u64 = 4;

/// How long a server whose drain has nothing left to wait for may take to stop: far below the 300 s
/// grace the tests that use it configure.
const PROMPT_STOP: Duration = Duration::from_secs(15);

/// A tunnel that is in use when the signal arrives keeps working, the server waits for it rather
/// than dropping it, and the drain ends when it ends.
///
/// The grace period is 300 s and the stop is allowed 15 s, so a drain that waited out the grace
/// instead of noticing the last tunnel end fails here.
#[tokio::test]
async fn an_established_tunnel_survives_goaway_and_finishes() {
    let mut server =
        TestServer::start_with(&format!("shutdown_grace = 300\n{ALLOW_PRIVATE}")).await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    echoes(&mut stream, b"before").await;

    server.shutdown();

    // The GOAWAY does not touch this tunnel: it must still carry data in both directions
    // afterwards.
    echoes(&mut stream, b"after!").await;

    // Once the client is done, the server finishes its side and stops.
    close_and_drain(&mut stream).await;

    server.wait_until_stopped(PROMPT_STOP).await;
}

/// A UDP session is drained on the same terms as a TCP tunnel, and ends the drain the same way.
#[tokio::test]
async fn an_established_udp_session_survives_goaway() {
    let mut server =
        TestServer::start_with(&format!("shutdown_grace = 300\n{ALLOW_PRIVATE}")).await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;

    server.shutdown();

    // Datagrams still flow: they do not go through the request stream at all, so this is a
    // genuinely separate path from the TCP case above.
    let echoed = udp_round_trip(&client, qsid, b"still here").await;
    assert_eq!(
        &echoed[..],
        b"still here",
        "the session still works after GOAWAY"
    );

    // Closing the stream ends the session, which lets the server finish.
    stream.finish().expect("finish the request stream");
    server.wait_until_stopped(PROMPT_STOP).await;
}

/// The GOAWAY names the first request the server will not serve, and a stream opened past it is
/// rejected on the wire.
///
/// Raw QUIC streams rather than the test client, because that client refuses to open a request once
/// it has seen a GOAWAY. Everything asserted here is the server's: the identifier it chose, and the
/// two error codes it puts on the stream.
///
/// RFC 9114 §5.2: "Requests or pushes with the indicated identifier or greater are rejected
/// (Section 4.1.1) by the sender of the GOAWAY."
#[tokio::test]
async fn a_request_stream_past_the_goaway_identifier_is_rejected() {
    let mut server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    // One tunnel, so the connection has something to drain and stays open while the rejection below
    // is asserted.
    let mut held = open_tcp_tunnel(&mut client, &target.to_string()).await;
    let last_accepted = held.id();

    server.shutdown();

    // The identifier is four past the last request the server accepted: that request is untouched,
    // and everything from the next stream on is refused.
    let identifier = client.await_goaway().await;
    assert_eq!(
        identifier,
        last_accepted + REQUEST_STREAM_STEP,
        "the GOAWAY must name the first request the server will not serve"
    );

    // A request stream at the identifier, carrying a CONNECT the server would otherwise have served
    // -- the same target the tunnel above is using.
    let (mut send, mut recv) = client
        .quic
        .open_bi()
        .await
        .expect("open a request stream past the GOAWAY identifier");
    assert!(
        u64::from(send.id()) >= identifier,
        "stream {} is not past the identifier {identifier}",
        send.id()
    );
    send.write_all(&connect_headers_frame(&target.to_string()))
        .await
        .expect("send the CONNECT request");

    //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1.1
    //# The server SHOULD abort its response stream with the error code
    //# H3_REQUEST_REJECTED.
    let read = tokio::time::timeout(TIMEOUT, recv.read_chunk(64, true))
        .await
        .expect("the server answered the rejected request");
    match read {
        Err(quicapi::ReadError::Reset(code)) => assert_eq!(
            code.into_inner(),
            H3_REQUEST_REJECTED,
            "expected H3_REQUEST_REJECTED (0x10b) on the response side, got {:#x}",
            code.into_inner()
        ),
        other => panic!("expected the response side to be reset, got {other:?}"),
    }

    // And the request side is stopped rather than read, so the client is not left writing a body
    // nobody will look at.
    let stopped = tokio::time::timeout(TIMEOUT, send.stopped())
        .await
        .expect("the server stopped the request side")
        .expect("stop code");
    assert_eq!(
        stopped.map(quicapi::VarInt::into_inner),
        Some(H3_REQUEST_REJECTED),
        "expected STOP_SENDING with H3_REQUEST_REJECTED (0x10b)"
    );

    // Rejecting a late request does not disturb the tunnel that was already open, which is the
    // whole reason a GOAWAY has an identifier at all.
    echoes(&mut held, b"alive").await;

    close_and_drain(&mut held).await;
    server.wait_until_stopped(STOP_TIMEOUT).await;
}

/// A request the GOAWAY promised to serve is still served once its headers arrive.
///
/// RFC 9114 §5.2 makes the identifier the *first* request that will not be served, so everything
/// below it was accepted and must be carried out. The interesting one is a request accepted before
/// the signal whose HEADERS frame only completes after it: it reaches the dispatch path while the
/// connection is already draining, which is the one moment the tunnel quota is asked for a slot
/// mid-drain.
///
/// No sleeps anywhere: quinn hands remote streams to the application in ascending id order, and
/// receiving a frame for one stream implicitly opens every lower-numbered one (RFC 9000 §3.2), so
/// the server answering the *later* stream is proof it accepted the earlier, half-written one
/// first.
#[tokio::test]
async fn a_request_below_the_goaway_identifier_is_served_during_the_drain() {
    use common::rawstream::{read_frame, status_of};

    let mut server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    // Something to drain, so the GOAWAY finds a connection mid-work.
    let held = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // The request under test, opened now and completed later: the HEADERS frame type byte alone,
    // which is enough for the server to accept the stream and not enough for it to read a request
    // off it.
    let request = common::rawstream::connect_headers_frame(&target.to_string());
    let (mut late_send, mut late_recv) = client
        .quic
        .open_bi()
        .await
        .expect("open the half-written request stream");
    let late_id = u64::from(late_send.id());
    late_send
        .write_all(&request[..1])
        .await
        .expect("send the HEADERS frame type");

    // A later stream, written whole: the server's answer to it is what proves the half-written
    // stream above was accepted first.
    let (mut probe_send, mut probe_recv) = client
        .quic
        .open_bi()
        .await
        .expect("open the ordering probe");
    let probe_id = u64::from(probe_send.id());
    probe_send
        .write_all(&request)
        .await
        .expect("send the probe request");
    let (_, block) = read_frame(&mut probe_recv).await;
    assert_eq!(status_of(&block), "200", "the probe tunnel must open");

    server.shutdown();

    let identifier = client.await_goaway().await;
    assert_eq!(
        identifier,
        probe_id + REQUEST_STREAM_STEP,
        "the GOAWAY must name the first request the server will not serve"
    );
    assert!(
        late_id < identifier,
        "stream {late_id} is at or past the GOAWAY identifier {identifier}, \
         so this test is no longer about a promised request"
    );

    // The rest of the request the server has already committed to serving.
    late_send
        .write_all(&request[1..])
        .await
        .expect("finish the HEADERS frame");

    let (_, block) = read_frame(&mut late_recv).await;
    assert_eq!(
        status_of(&block),
        "200",
        "a request below the GOAWAY identifier must still get its tunnel"
    );

    // And it is a working tunnel, not just a 200: the drain must not have left it half-built.
    late_send
        .write_all(&frame_data(b"late"))
        .await
        .expect("send through the late tunnel");
    let (_, echoed) = read_frame(&mut late_recv).await;
    assert_eq!(&echoed, b"late", "the late tunnel must carry data");

    drop(held);
    drop(probe_send);
    drop(late_send);
    server.wait_until_stopped(STOP_TIMEOUT).await;
}

/// The same promise, with no tunnel open to keep the connection alive for it.
///
/// [`a_request_below_the_goaway_identifier_is_served_during_the_drain`] holds a tunnel open
/// throughout. This test is about the interleaving without one: a request stream is accepted the
/// instant the peer opens it, and does not take a tunnel slot until its headers have arrived and
/// its credentials have been checked, so between those two points it is a request the server has
/// committed to and the tunnel count cannot see. A drain that watches only the tunnel count reads
/// "nothing left to do" and closes the connection out from under it.
///
/// The order that breaks it is the last tunnel ending while such a request is still being read —
/// which is not exotic at all, since a client that has been told to take its new work elsewhere is
/// closing its tunnels precisely then.
///
/// The ordering is established without sleeps, exactly as in the test above, and the request that
/// establishes it is one the server answers *without* taking a tunnel slot: a connection-specific
/// field is refused with 400 before the quota is asked for anything (RFC 9110 §7.6.1, judged by
/// `tunnel::route`'s caller). So when the GOAWAY goes out this connection has accepted three
/// requests and holds exactly one tunnel — the one the test then closes.
#[tokio::test]
async fn a_promised_request_outlives_the_last_tunnel_on_the_connection() {
    use common::rawstream::{headers_frame, read_frame, status_of};

    // Long enough that what this test measures is the drain rather than the grace period, and short
    // enough to stay inside `STOP_TIMEOUT`.
    let mut server = TestServer::start_with(&format!("shutdown_grace = 15\n{ALLOW_PRIVATE}")).await;
    let target = spawn_echo_target().await;
    let authority = target.to_string();
    let mut client = H3Client::connect(&server).await;

    // The only tunnel on the connection, and so the whole of what a tunnel-counting drain can see.
    let mut held = open_tcp_tunnel(&mut client, &authority).await;

    // The request under test, opened now and completed later: the HEADERS frame type byte alone,
    // which is enough for the server to accept the stream and not enough for it to read a request
    // off it.
    let request = connect_headers_frame(&authority);
    let (mut late_send, mut late_recv) = client
        .quic
        .open_bi()
        .await
        .expect("open the half-written request stream");
    let late_id = u64::from(late_send.id());
    late_send
        .write_all(&request[..1])
        .await
        .expect("send the HEADERS frame type");

    // The ordering probe: a request the server answers in full and for which it never takes a
    // tunnel slot, so the tunnel count is still one afterwards.
    let refused = headers_frame([
        (b":method".as_slice(), b"CONNECT".as_slice()),
        (b":authority", authority.as_bytes()),
        (b"proxy-connection", b"keep-alive"),
    ]);
    let (mut probe_send, mut probe_recv) = client
        .quic
        .open_bi()
        .await
        .expect("open the ordering probe");
    let probe_id = u64::from(probe_send.id());
    probe_send
        .write_all(&refused)
        .await
        .expect("send the probe request");
    let (_, block) = read_frame(&mut probe_recv).await;
    assert_eq!(
        status_of(&block),
        "400",
        "the probe must be refused before the quota is asked for a slot"
    );

    server.shutdown();

    let identifier = client.await_goaway().await;
    assert_eq!(
        identifier,
        probe_id + REQUEST_STREAM_STEP,
        "the GOAWAY must name the first request the server will not serve"
    );
    assert!(
        late_id < identifier,
        "stream {late_id} is at or past the GOAWAY identifier {identifier}, \
         so this test is no longer about a promised request"
    );

    // The last tunnel goes. What is left on the connection is one request the GOAWAY promised to
    // serve and no tunnel slot anywhere.
    close_and_drain(&mut held).await;

    // The drain must still be waiting. Two seconds is three orders of magnitude over the
    // microseconds a connection with nothing left to do takes to close itself on loopback, so a
    // failure here is the drain having decided it was finished rather than a slow machine.
    let closed = tokio::time::timeout(Duration::from_secs(2), client.quic.closed()).await;
    assert!(
        closed.is_err(),
        "the connection was closed while a request below the GOAWAY identifier \
         was still being read: {closed:?}"
    );

    // And the promise is kept: the request completes and gets its tunnel.
    late_send
        .write_all(&request[1..])
        .await
        .expect("finish the HEADERS frame");
    let (_, block) = read_frame(&mut late_recv).await;
    assert_eq!(
        status_of(&block),
        "200",
        "a request below the GOAWAY identifier must still get its tunnel"
    );

    late_send
        .write_all(&frame_data(b"late"))
        .await
        .expect("send through the late tunnel");
    let (_, echoed) = read_frame(&mut late_recv).await;
    assert_eq!(&echoed, b"late", "the late tunnel must carry data");

    drop(probe_send);
    drop(late_send);
    drop(late_recv);
    server.wait_until_stopped(STOP_TIMEOUT).await;
}

/// The end of the last tunnel's answer reaches the client before the drain closes the connection.
///
/// A drain ends when the last tunnel ends, and closing the connection then stops quinn from sending
/// anything more. So a tunnel that ended as soon as it had handed its last bytes and its FIN to
/// quinn would lose whatever of them was not yet delivered. The forwarder makes that tail certain:
/// while the target sends its answer and closes, nothing the server sends reaches the client. The
/// cut is lifted after one second, three orders of magnitude over what the server takes to relay
/// the answer on loopback. A server that closed in the meantime has lost the answer. A server that
/// waits for the client to acknowledge it sends it again once the cut is lifted.
///
/// The answer is far below the client's stream window and the server's send window, so the relay
/// hands all of it to quinn and reaches the target's EOF during the cut. The initial congestion
/// window is what quinn can send before it needs an acknowledgement, so most of the answer is still
/// unsent when the relay finishes.
#[tokio::test]
async fn the_drain_waits_until_the_last_answer_is_delivered() {
    use common::forwarder::{Forwarder, Loss};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ANSWER: usize = 256 * 1024;
    const CUT: Duration = Duration::from_secs(1);

    let mut server =
        TestServer::start_with(&format!("shutdown_grace = 300\n{ALLOW_PRIVATE}")).await;
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    let mut client = H3Client::connect_via(&server, forwarder.addr).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the target");
    let authority = listener
        .local_addr()
        .expect("the target's address")
        .to_string();
    let mut stream = open_tcp_tunnel(&mut client, &authority).await;
    let (mut target, _) = tokio::time::timeout(TIMEOUT, listener.accept())
        .await
        .expect("the server connects to the target")
        .expect("accept the server's connection");

    server.shutdown();
    client.await_goaway().await;

    // The client finishes its half first, and the target reading that FIN proves the server has
    // carried it. The client -> target direction has then ended cleanly, so what is left of the
    // tunnel is the answer.
    stream.finish().expect("finish the request stream");
    let mut upload = Vec::new();
    tokio::time::timeout(TIMEOUT, target.read_to_end(&mut upload))
        .await
        .expect("the target reads the client's FIN")
        .expect("read the client's upload");
    assert!(upload.is_empty(), "the client sent nothing");

    forwarder.cut_to_client(true);
    let answer: Vec<u8> = (0..ANSWER)
        .map(|at| u8::try_from(at % 251).expect("under 256"))
        .collect();
    target.write_all(&answer).await.expect("send the answer");
    drop(target);
    tokio::time::sleep(CUT).await;
    forwarder.cut_to_client(false);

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

    server.wait_until_stopped(PROMPT_STOP).await;
}

/// A target that resets after it ended its answer cleanly, while the client still uploads, does not
/// cost the client the end of that answer during a drain.
///
/// The target sends its answer and its FIN while the forwarder loses everything the server sends,
/// then resets. The client's next upload meets the reset in the server's write to the target, which
/// fails. The answer is whole on the server, so that failure must not end the wait for its
/// delivery: a tunnel that ended there would let the drain close the connection, and the answer
/// would never reach the client once the cut is lifted, one second later.
///
/// `SETTLE` is the time the server has to read the answer and the target's FIN before the reset,
/// which on loopback takes microseconds.
#[tokio::test]
async fn a_target_that_resets_after_its_answer_does_not_cut_the_answer() {
    use common::forwarder::{Forwarder, Loss};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ANSWER: usize = 256 * 1024;
    const CUT: Duration = Duration::from_secs(1);
    const SETTLE: Duration = Duration::from_millis(500);

    let mut server =
        TestServer::start_with(&format!("shutdown_grace = 300\n{ALLOW_PRIVATE}")).await;
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    let mut client = H3Client::connect_via(&server, forwarder.addr).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the target");
    let authority = listener
        .local_addr()
        .expect("the target's address")
        .to_string();
    let mut stream = open_tcp_tunnel(&mut client, &authority).await;
    let (mut target, _) = tokio::time::timeout(TIMEOUT, listener.accept())
        .await
        .expect("the server connects to the target")
        .expect("accept the server's connection");

    server.shutdown();
    client.await_goaway().await;

    // The upload is open and carried, so the server's write to the target is what meets the reset.
    stream
        .send_data(Bytes::from_static(b"before"))
        .await
        .expect("upload before the answer");
    let mut before = [0u8; 6];
    tokio::time::timeout(TIMEOUT, target.read_exact(&mut before))
        .await
        .expect("the target reads the upload")
        .expect("read the upload");

    forwarder.cut_to_client(true);
    let answer: Vec<u8> = (0..ANSWER)
        .map(|at| u8::try_from(at % 251).expect("under 256"))
        .collect();
    target.write_all(&answer).await.expect("send the answer");
    target.shutdown().await.expect("end the answer");
    tokio::time::sleep(SETTLE).await;
    target.set_zero_linger().expect("arm a reset");
    drop(target);
    stream
        .send_data(Bytes::from_static(b"after"))
        .await
        .expect("upload after the reset");
    tokio::time::sleep(CUT).await;
    forwarder.cut_to_client(false);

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

    server.wait_until_stopped(PROMPT_STOP).await;
}

/// The end of the last UDP session reaches the client before the drain closes the connection.
///
/// The session's counterpart of the test above. The client's FIN ends the session, and the server
/// then finishes the request stream. While that happens the forwarder loses everything the server
/// sends, so the server's FIN can only reach the client if the server sends it again once the cut
/// is lifted, one second later. A session that ended at its `finish` lets the drain close the
/// connection at once, and the client never reads the end of its stream.
#[tokio::test]
async fn the_drain_waits_until_the_end_of_the_last_session_is_delivered() {
    use common::forwarder::{Forwarder, Loss};
    use common::h3client::ends_cleanly;

    const CUT: Duration = Duration::from_secs(1);

    let mut server =
        TestServer::start_with(&format!("shutdown_grace = 300\n{ALLOW_PRIVATE}")).await;
    let target = spawn_udp_echo_target().await;
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    let mut client = H3Client::connect_via(&server, forwarder.addr).await;
    let (_, mut stream) = open_udp_session(&mut client, &server, target).await;

    server.shutdown();
    client.await_goaway().await;

    forwarder.cut_to_client(true);
    stream.finish().expect("finish the request stream");
    tokio::time::sleep(CUT).await;
    forwarder.cut_to_client(false);

    ends_cleanly(&mut stream, "the last session's request stream").await;
    server.wait_until_stopped(PROMPT_STOP).await;
}

/// A DATA frame (RFC 9114 §7.2.1) carrying `payload`.
fn frame_data(payload: &[u8]) -> Vec<u8> {
    common::rawstream::frame(0x00, payload)
}

/// A client that never closes its tunnel must not be able to hold the process open: the grace
/// period expires and the endpoint closes anyway.
#[tokio::test]
async fn the_grace_period_bounds_the_wait() {
    let mut server = TestServer::start_with(&format!("shutdown_grace = 1\n{ALLOW_PRIVATE}")).await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // Deliberately left open, and deliberately still in use.
    stream
        .send_data(Bytes::from_static(b"keeping this open"))
        .await
        .expect("send");

    let started = std::time::Instant::now();
    server.shutdown();

    // The server stops on its own, one second later, without the tunnel ever being closed by the
    // client.
    server.wait_until_stopped(STOP_TIMEOUT).await;

    // Timed, because `STOP_TIMEOUT` is twenty seconds and any stop under it would otherwise pass --
    // including one that ignored `shutdown_grace` altogether. Four seconds is comfortably over the
    // configured one plus the endpoint's close flush, and comfortably under the five-second default
    // this guards against creeping back in, which is the regression its neighbour
    // `a_zero_grace_period_closes_everything_at_once` names on the other side of the same rule.
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(4),
        "a grace period of one second must bound the wait for a tunnel the \
         client never closes; stopping took {elapsed:?}"
    );

    // And the client is told, rather than left to time out: the endpoint sends CONNECTION_CLOSE on
    // the way out.
    tokio::time::timeout(TIMEOUT, client.quic.closed())
        .await
        .expect("the client learns the connection is closed");
}

/// `shutdown_grace = 0` is the documented "close everything at once".
///
/// The other side of [`the_grace_period_bounds_the_wait`]: that one proves the grace period is an
/// upper bound on the wait, this one that it is the whole of it. The tunnel below is held open and
/// in use, so a drain that waited for anything at all would still be waiting -- the endpoint's own
/// close flush is then all that stands between the signal and the process ending, and it is bounded
/// at one second.
#[tokio::test]
async fn a_zero_grace_period_closes_everything_at_once() {
    let mut server = TestServer::start_with(&format!("shutdown_grace = 0\n{ALLOW_PRIVATE}")).await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    echoes(&mut stream, b"unfinished").await;

    let started = std::time::Instant::now();
    server.shutdown();
    server.wait_until_stopped(STOP_TIMEOUT).await;

    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "a zero grace period must not wait for a live tunnel, and the default of \
         five seconds must not creep back in; stopping took {elapsed:?}"
    );

    // And the client is told rather than left to time out.
    tokio::time::timeout(TIMEOUT, client.quic.closed())
        .await
        .expect("the client learns the connection is closed");
}

/// With nothing to drain, shutdown does not wait out the grace period.
#[tokio::test]
async fn an_idle_server_stops_promptly() {
    let mut server =
        TestServer::start_with(&format!("shutdown_grace = 300\n{ALLOW_PRIVATE}")).await;

    // A connected but idle client: no tunnels, so nothing to wait for.
    let _client = H3Client::connect(&server).await;

    server.shutdown();
    // Far below the 300s grace period, which would otherwise be an upper bound on how long an idle
    // process takes to stop.
    server.wait_until_stopped(PROMPT_STOP).await;
}

/// Shutdown before anything ever connects has to work too — the case a failed deployment hits when
/// it starts and stops the service in quick succession.
#[tokio::test]
async fn a_server_with_no_connections_stops() {
    let mut server = TestServer::start_with("shutdown_grace = 300\n").await;
    server.shutdown();
    server.wait_until_stopped(PROMPT_STOP).await;
}

/// A peer that will not take the GOAWAY must not cost the whole grace period.
///
/// The exact twin of [`an_idle_server_stops_promptly`] above: one connection, no tunnels, nothing
/// to drain, a grace period nobody should ever reach. The only difference is the client's
/// flow-control window, which is set to exactly the 19 bytes of the server's own control preface —
/// so the HTTP/3 handshake fits and the GOAWAY behind it does not — and the fact that this client
/// never reads that stream, so the window never reopens.
///
/// The GOAWAY write is a `select!` arm of the connection's accept loop, so a write parked on the
/// peer's flow control parks the loop with it: the drain that would have noticed "no tunnels left,
/// this connection is finished" is never polled again, and the whole process waits out
/// `shutdown_grace` for one peer that is under no obligation to read anything. Every other write in
/// this server that depends on the peer taking it is bounded by one idle timeout
/// (`h3api::Stream::respond_within`); this one is too.
///
/// The connection's closing line grades the ending as a drain: the GOAWAY was given up on, and the
/// connection had nothing left to serve.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_will_not_take_a_goaway_does_not_hold_up_shutdown() {
    let buffer = common::SharedBuffer::shared(FILTER);
    let mut server = TestServer::start_with(&format!(
        "shutdown_grace = 300\n[limits]\nmax_idle_timeout = 1\nkeep_alive_interval = 0\n\
         {ALLOW_PRIVATE}"
    ))
    .await;

    // 19 bytes is the server's control preface exactly. The keep-alive is what makes this a test of
    // the application's own deadline: with it, the QUIC idle timeout can never be the thing that
    // ends the connection.
    let mut transport = quicapi::TransportConfig::default();
    transport.stream_receive_window(19u32.into());
    transport.keep_alive_interval(Some(Duration::from_millis(100)));

    let endpoint = common::client_endpoint_with_transport(&server.ca, &["h3"], transport);
    let quic = common::finish_connect(&endpoint, server.addr)
        .await
        .expect("handshake");

    // A control stream of our own (its type, then an empty SETTINGS), so the server sees an
    // ordinary HTTP/3 peer rather than one it could refuse for something else. Written by hand
    // because this peer must never read the server's control stream, and `H3Client` reads it for
    // the life of the connection.
    let mut control = quic
        .open_uni()
        .await
        .expect("open the client control stream");
    let mut preface = vec![0x00];
    preface.extend_from_slice(&common::rawstream::frame(0x04, &[]));
    control
        .write_all(&preface)
        .await
        .expect("write the client control preface");

    // The server's control stream arriving means its preface has been sent. It is accepted and
    // never read, so the window stays shut; dropping it would stop the stream and fail the GOAWAY
    // write at once.
    let _server_control = tokio::time::timeout(TIMEOUT, quic.accept_uni())
        .await
        .expect("the server opens its control stream")
        .expect("accept the server's control stream");

    let remote = endpoint.local_addr().expect("the client's address");
    let mark = buffer.mark();
    let started = std::time::Instant::now();
    server.shutdown();
    server.wait_until_stopped(STOP_TIMEOUT).await;

    // One idle timeout for the GOAWAY write and the endpoint's close flush come to about two
    // seconds. Five is above that and far below the 300 s grace.
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "a GOAWAY the peer will not take is bounded by one idle timeout; \
         stopping took {elapsed:?}"
    );

    let line = buffer
        .wait_for_line(mark, &["connection closed", &format!("remote={remote} ")])
        .await;
    assert!(
        line.contains(" INFO ") && line.contains("reason=\"drained\""),
        "a GOAWAY given up on is graded as a drain; line was:\n{line}"
    );
}

/// A name lookup parked on the blocking pool does not hold the process past the shutdown bound.
///
/// The mechanism this is about is not the accept loop's, which the cases above cover, but the exit
/// that follows it. Name resolution runs `getaddrinfo` on the runtime's blocking pool and cannot be
/// cancelled, so a thread stays there until the stub resolver gives up, tens of seconds where a
/// nameserver answers nothing (D90). tokio documents dropping a runtime as blocking indefinitely
/// for blocking tasks that have started, so a plain drop would make the exit as long as the slowest
/// lookup a client asked for, and `script/masque.service` turns anything past `TimeoutStopSec` into
/// a SIGKILL.
///
/// What is asserted is [`volto::shutdown::stop_runtime`], the call the binary makes after
/// `block_on` returns, against a blocking task standing in for the resolver: it is spawned the same
/// way, it has genuinely started before the signal, and it outlasts the bound by a wide margin. The
/// stand-in is a sleep rather than a real black-holed lookup because a lookup's duration is the
/// host resolver's to decide and differs between macOS and Linux, while what is under test is the
/// wait, not the resolver.
///
/// The wait measured is the one after the server has stopped, which is
/// `volto::shutdown::EXIT_SLACK` whatever the grace period. The grace period is zero so the drain
/// before it is short.
#[test]
fn a_parked_name_lookup_does_not_hold_the_exit_past_the_bound() {
    /// How long the stand-in for `getaddrinfo` stays on its thread.
    const PARKED: Duration = Duration::from_secs(30);
    /// Scheduling margin on top of the bound, for a loaded test machine.
    const MARGIN: Duration = Duration::from_secs(5);

    let bound = volto::shutdown::EXIT_SLACK;
    assert!(
        bound + MARGIN < PARKED,
        "the bound plus its margin must be well under the parked task, or this \
         measures nothing: {bound:?} + {MARGIN:?} against {PARKED:?}"
    );

    // The runtime `main` serves on, blocking pool included.
    let runtime = volto::shutdown::runtime(volto::config::Limits::default().max_connections)
        .expect("build the runtime the binary serves on");

    runtime.block_on(async {
        let mut server =
            TestServer::start_with(&format!("shutdown_grace = 0\n{ALLOW_PRIVATE}")).await;

        // Started, not merely spawned: tokio waits only for blocking tasks that have begun running,
        // so a task still in the queue would prove nothing.
        let (started, has_started) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            std::thread::sleep(PARKED);
        });
        has_started.await.expect("the blocking task started");

        server.shutdown();
        server.wait_until_stopped(STOP_TIMEOUT).await;
    });

    let began = std::time::Instant::now();
    volto::shutdown::stop_runtime(runtime);
    let waited = began.elapsed();

    assert!(
        waited <= bound + MARGIN,
        "the exit must be bounded by the shutdown budget: waited {waited:?} against \
         a bound of {bound:?}"
    );
}

/// The filter of the tests here that read the server's lines: the shipped one.
const FILTER: &str = "volto=info";

/// A violation that ends a draining connection, and with it the connection's last tunnel, is
/// reported as the violation it is and not as a drain.
///
/// The close wakes two arms of the connection's accept loop at once: the accept, which returns the
/// violation, and the wait for the last tunnel, which the close ends. Whichever the loop takes
/// decides the closing line. Several connections are driven, because the two wake-ups race.
#[tokio::test]
async fn a_violation_during_the_drain_is_not_reported_as_a_drain() {
    let buffer = common::SharedBuffer::shared(FILTER);
    for _ in 0..5 {
        let mut server =
            TestServer::start_with(&format!("shutdown_grace = 300\n{ALLOW_PRIVATE}")).await;
        let target = spawn_echo_target().await;
        let mut client = H3Client::connect(&server).await;
        let remote = client.local_addr().to_string();
        let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
        echoes(&mut stream, b"before").await;

        let mark = buffer.mark();
        server.shutdown();
        client.await_goaway().await;

        // Only a server may open a push stream (RFC 9114 §6.2.2), so the stream type is the whole
        // offence.
        let _push =
            common::rawstream::open_uni_stream(&client.quic, common::rawstream::STREAM_PUSH, &[])
                .await;

        let line = buffer
            .wait_for_line(mark, &["connection closed", &format!("remote={remote} ")])
            .await;
        assert!(
            line.contains(" WARN ") && line.contains("H3_STREAM_CREATION_ERROR"),
            "the violation must be the connection's ending; line was:\n{line}"
        );
        server.wait_until_stopped(PROMPT_STOP).await;
    }
}

/// D127: the two lines a draining connection writes carry its `remote`, the GOAWAY going out and
/// the last tunnel ending.
#[tokio::test]
async fn the_drain_lines_carry_the_remote() {
    let buffer = common::SharedBuffer::shared(FILTER);
    let mut server =
        TestServer::start_with(&format!("shutdown_grace = 300\n{ALLOW_PRIVATE}")).await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let remote = client.local_addr().to_string();
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    let mark = buffer.mark();
    server.shutdown();
    let sent = buffer
        .wait_for_own_line(mark, &remote, &[" INFO ", "sent GOAWAY, draining tunnels"])
        .await;
    assert_eq!(common::field_text(&sent, "remote"), remote, "{sent}");

    close_and_drain(&mut stream).await;
    let finished = buffer
        .wait_for_own_line(
            mark,
            &remote,
            &[" INFO ", "every tunnel finished after GOAWAY"],
        )
        .await;
    assert_eq!(
        common::field_text(&finished, "remote"),
        remote,
        "{finished}"
    );
    server.wait_until_stopped(PROMPT_STOP).await;
}

/// A connection still open when the grace period ends is closed by the server, and its closing line
/// says so: one line, at INFO, with a reason of its own rather than an error or a drain.
///
/// The grace is 2 s, which no other test in this binary uses. The line that says the grace expired
/// names no server, and the log buffer is shared by every test here, so `grace_secs=2` is what
/// makes that line this server's.
#[tokio::test]
async fn a_connection_cut_when_the_grace_ends_is_logged_once_as_cut() {
    let buffer = common::SharedBuffer::shared(FILTER);
    let mut server = TestServer::start_with(&format!("shutdown_grace = 2\n{ALLOW_PRIVATE}")).await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let remote = client.local_addr().to_string();
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    echoes(&mut stream, b"unfinished").await;

    let mark = buffer.mark();
    server.shutdown();
    server.wait_until_stopped(STOP_TIMEOUT).await;

    let closes = buffer.lines_since(mark, &["connection closed", &format!("remote={remote} ")]);
    assert_eq!(
        closes.len(),
        1,
        "a cut connection has one closing line; lines were:\n{closes:#?}"
    );
    let line = &closes[0];
    assert!(
        line.contains(" INFO ") && line.contains("reason=\"grace_expired\""),
        "the closing line must name the cut; line was:\n{line}"
    );
    let logged = buffer.since(mark);
    let expired = logged
        .lines()
        .position(|each| {
            each.contains("grace period expired") && common::field_text(each, "grace_secs") == "2"
        })
        .unwrap_or_else(|| panic!("this server's grace must have expired; log was:\n{logged}"));
    assert!(
        logged
            .lines()
            .position(|each| each == line)
            .is_some_and(|at| expired < at),
        "the cut follows the end of the grace; log was:\n{logged}"
    );
}
