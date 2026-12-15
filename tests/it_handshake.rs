//! The HTTP/3 handshake is bounded, because the peer decides whether it can finish at all.
//!
//! Why that bound has to exist is on `h3api::Connection::handshake`. What this file adds is the
//! proof on the wire, and the reason it is a test rather than a comment: the clients here answer
//! keep-alives, so the QUIC idle timeout never fires and the handshake's own deadline is the only
//! thing that can end the connection.
//!
//! The rest of the file is the other half of the same problem (D76): a peer that completes both
//! handshakes and then says nothing, or sends a request it never finishes. Both are bounded while
//! the connection has never authenticated, and both bounds vanish the moment one has. So does the
//! bound on the bytes such a connection may receive, `UNAUTHENTICATED_RECEIVE_BUDGET`, and the
//! bound on what all of them may receive together, `UNAUTHENTICATED_RECEIVE_TOTAL`.
//!
//! Bounding one connection is not the same as bounding a poolful of them, and the last group of
//! tests is that difference: at `max_connections` the oldest connection that has never
//! authenticated loses its slot to the newcomer, so a peer that keeps handshaking and never sends a
//! credential cannot hold the server shut against clients that have one.

mod common;

use std::assert_matches;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::rawstream::{
    FRAME_HEADERS, H3_NO_ERROR, H3_REQUEST_CANCELLED, H3_REQUEST_INCOMPLETE,
    H3_STREAM_CREATION_ERROR, authenticate, authenticated_connect_headers_frame, close_reason,
    expect_reset, read_frame, server_control_stream, status_of, stays_open, still_serving,
};
use common::{
    ALLOW_PRIVATE, CLIENT_IDLE, H3Client, IMPATIENT, Leg, Offer, Relayed, TIMEOUT, TestServer,
    auth_section, basic_credentials, client_endpoint, client_endpoint_with_transport, echoes,
    endpoint_from, finish_connect, open_tcp_tunnel, open_tcp_tunnel_as, roots_of, rustls_client,
    server_endpoint_with, silent_peer, spawn_echo_target, udp_relay,
};
use rustls::NamedGroup;
use rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, Resumption, Tls12ClientSessionValue,
    Tls13ClientSessionValue,
};
use rustls::pki_types::{CertificateDer, ServerName};
use volto::quic::{
    INITIAL_BIDI_STREAMS, UNAUTHENTICATED_CLOSING_PERIOD, UNAUTHENTICATED_DATAGRAM_CHARGE,
    UNAUTHENTICATED_FRAME_CHARGE, UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR,
    UNAUTHENTICATED_RECEIVE_TOTAL,
};
use volto::quicapi;

/// APPLICATION_ERROR (RFC 9000 §20.1), the transport code a server sends when it closes for an
/// application reason before the handshake has completed (RFC 9000 §10.2.3).
const APPLICATION_ERROR: u64 = 0x0c;

/// Room for two connections at a time.
///
/// A newcomer at the cap is not refused: it is asked for a Retry and then evicts the oldest
/// connection that has never authenticated. So a cap this small makes a held slot visible only as a
/// Retry, or as an eviction, and the tests that use it say which of the two they read.
const TWO_SLOTS: &str = "max_connections = 2\n";

/// Room for one connection at a time.
///
/// As with [`TWO_SLOTS`], a newcomer is never refused at the cap. While the one slot is held, a
/// newcomer draws a Retry and then evicts the holder if the holder never authenticated; once the
/// slot is free, the newcomer draws no Retry.
const ONE_SLOT: &str = "max_connections = 1\n";

/// The credentials the tests that configure authentication use.
const USER: (&str, &str) = ("user1", "s3cret");

/// A client that grants no unidirectional streams must not hold a connection slot indefinitely.
///
/// The keep-alive is the point: without it this would prove nothing, because the 1s idle timeout
/// would close the connection whatever the server did about the handshake.
#[tokio::test]
async fn a_peer_that_permits_no_unidirectional_streams_is_hung_up_on() {
    let server = TestServer::start_with(IMPATIENT).await;

    let mut transport = quicapi::TransportConfig::default();
    // A legal QUIC peer that no HTTP/3 server can complete a handshake with: the control stream can
    // never be opened.
    transport.max_concurrent_uni_streams(0u32.into());
    // Far below the server's 1s idle timeout, so the connection is alive and acknowledged
    // throughout and only the handshake bound can end it.
    transport.keep_alive_interval(Some(Duration::from_millis(100)));

    let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], transport);
    let connection = finish_connect(&endpoint, server.addr)
        .await
        .expect("the QUIC handshake itself must succeed");

    // Generous against the server's 1s bound, and far short of forever. The code is the assertion:
    // the peer has to be told which half of the handshake it failed, rather than merely dropped.
    close_reason(
        &connection,
        H3_STREAM_CREATION_ERROR,
        Duration::from_secs(5),
    )
    .await;
}

/// The deadline must not touch a client that behaves, however tight it is.
///
/// Same 1s bound as above: an ordinary handshake on loopback has three orders of magnitude of room,
/// and a tunnel that carries a payload proves the whole connection was built rather than merely
/// accepted.
#[tokio::test]
async fn an_ordinary_client_is_untouched_by_the_deadline() {
    let server = TestServer::start_with(&format!("{IMPATIENT}{ALLOW_PRIVATE}")).await;
    let echo = spawn_echo_target().await;

    let mut client = H3Client::connect(&server).await;
    let mut tunnel = open_tcp_tunnel(&mut client, &echo.to_string()).await;

    echoes(&mut tunnel, b"payload").await;
}

/// A client that closes the moment its handshake completes is logged as a connection: the line
/// that opens one, and the closing line of a peer's clean close.
///
/// The client's Finished leaves before its close, and the server may read the two in one receive
/// or in two. The test holds in both orders, because the TLS handshake completed in both.
#[tokio::test]
async fn a_client_that_closes_as_its_handshake_completes_is_logged_as_a_connection() {
    let log = common::SharedBuffer::shared("volto=debug");
    let mark = log.mark();
    let server = TestServer::start().await;
    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let connection = finish_connect(&endpoint, server.addr)
        .await
        .expect("the handshake completes");
    connection.close(quicapi::VarInt::from_u32(0), b"");

    let client = endpoint.local_addr().expect("the client's address");
    log.wait_for_own_line(mark, client, &[" INFO ", "connection established"])
        .await;
    log.wait_for_own_line(
        mark,
        client,
        &[" INFO ", "connection closed", "reason=\"peer_close\""],
    )
    .await;
}

// ---------------------------------------------------------------------------
// D76: an unauthenticated connection may not sit on a slot for ever
// ---------------------------------------------------------------------------

/// A peer that completes the handshake and then never asks for anything is closed by the bound.
///
/// Each silent peer is a plain QUIC connection that never opens a request stream and is kept alive
/// by its own stack. The cap is not probed here, because at the cap a newcomer takes a slot by
/// eviction; the last group of tests asserts the cap.
#[tokio::test]
async fn a_peer_that_never_sends_a_request_is_closed_by_the_bound() {
    let server = TestServer::start_with(IMPATIENT).await;

    let first = silent_peer(&server).await;
    let second = silent_peer(&server).await;

    // Two idle timeouts later both are gone, with nothing to report: neither peer broke a rule,
    // they simply had nothing to say.
    close_reason(&first.1, H3_NO_ERROR, Duration::from_secs(8)).await;
    close_reason(&second.1, H3_NO_ERROR, Duration::from_secs(8)).await;

    // And the server is serving afterwards rather than merely reporting the two as closed. This is
    // not a slot check: at the cap a newcomer is admitted by eviction whether or not a slot is
    // held.
    let (_endpoint, admitted) = common::connect_quic(&server).await;
    still_serving(&admitted).await;
}

/// A peer whose only request failed authentication is no better off.
///
/// 407 is not a slot: the connection has still never had an authenticated request on it, so the
/// bound still applies. A peer that answers the challenge by saying nothing at all.
#[tokio::test]
async fn a_peer_that_only_fails_authentication_is_closed_by_the_bound() {
    let server = TestServer::start_with(&format!(
        "{IMPATIENT}{}",
        auth_section(&[(USER.0, "the right password")])
    ))
    .await;

    let (_endpoint, connection) = silent_peer(&server).await;

    let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");
    send.write_all(&authenticated_connect_headers_frame(
        "192.0.2.1:443",
        &basic_credentials(USER.0, "the wrong password"),
    ))
    .await
    .expect("send a CONNECT request");

    let (frame_type, payload) = read_frame(&mut recv).await;
    assert_eq!(frame_type, FRAME_HEADERS);
    assert_eq!(status_of(&payload), "407", "the guess must be refused");

    close_reason(&connection, H3_NO_ERROR, Duration::from_secs(8)).await;
}

/// A connection that has authenticated once may idle for as long as it likes.
///
/// The invariant that makes the bound safe to ship: Surge keeps a connection open between requests,
/// and a proxy that hung up on it every couple of idle timeouts would cost a handshake every time.
/// Here the server's own keep-alive holds the transport open, so the only thing that could close
/// the connection during the wait is the bound — and it must not.
#[tokio::test]
async fn an_authenticated_connection_is_not_bounded() {
    // A 3s idle timeout with keep-alives on, so the transport itself keeps the connection alive
    // while the test waits out more than the 6s bound.
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_idle_timeout = 3\nkeep_alive_interval = 1\n{ALLOW_PRIVATE}{}",
        auth_section(&[USER])
    ))
    .await;
    let echo = spawn_echo_target().await;

    let mut client = H3Client::connect(&server).await;
    let mut tunnel = open_tcp_tunnel_as(&mut client, &echo.to_string(), USER.0, USER.1).await;
    echoes(&mut tunnel, b"payload").await;

    // Longer than the bound (two 3s idle timeouts), with not a byte of HTTP/3 traffic in it.
    tokio::time::sleep(Duration::from_millis(6_500)).await;

    // Still usable, which it would not be if the bound had applied.
    let mut second = open_tcp_tunnel_as(&mut client, &echo.to_string(), USER.0, USER.1).await;
    echoes(&mut second, b"still here").await;
}

/// Opening request streams must not buy a peer more time to authenticate in.
///
/// The bound is a deadline measured from the handshake, not a timer restarted by every wait, and
/// this is the difference between the two. `accept()` returns the moment the peer *opens* a stream,
/// so a peer that opened one every other idle timeout would rearm a restarted timer before it
/// expired and hold its slot indefinitely, which D76 exists to end. Each of those streams carries
/// one byte, never a whole request and never a credential.
///
/// Each of those streams is reset on its own after an idle timeout, and the stream allowance comes
/// back, so the peer can keep this up for nothing.
#[tokio::test]
async fn opening_request_streams_does_not_extend_the_bound() {
    let server = TestServer::start_with(IMPATIENT).await;
    let (_endpoint, connection) = silent_peer(&server).await;

    // 1.2s apart, comfortably inside the 2s bound.
    let poking = tokio::spawn({
        let connection = connection.clone();
        async move {
            // Held open on purpose: a stream that is finished is a request that ended, and what is
            // under test is a stream that merely started.
            let mut open = Vec::new();
            while let Ok((mut send, recv)) = connection.open_bi().await {
                if send.write_all(&[0x01]).await.is_err() {
                    break;
                }
                open.push((send, recv));
                tokio::time::sleep(Duration::from_millis(1_200)).await;
            }
        }
    });

    // Two idle timeouts after the handshake, and not two after the last stream. Nobody else
    // connects while this runs: at the cap a newcomer would take this slot by eviction, which
    // closes the connection with the same code the bound does and would leave the two
    // indistinguishable.
    close_reason(&connection, H3_NO_ERROR, Duration::from_secs(8)).await;
    poking.abort();

    let (_endpoint, admitted) = common::connect_quic(&server).await;
    still_serving(&admitted).await;
}

/// Nor does opening them without pause, which is a different way round the same deadline.
///
/// `opening_request_streams_does_not_extend_the_bound` above spaces its streams out, so between two
/// of them the accept loop has nothing to do, parks, and the deadline is looked at. This one never
/// lets it park. `tokio::time::timeout_at` polls the future it wraps first and returns its value
/// without reading the clock, so a lapsed deadline is noticed only on a poll where nothing was
/// ready, and a peer that always has another stream queued is never measured against it unless the
/// loop reads the clock itself.
///
/// The streams are opened and finished *empty*, which is what makes the supply unbounded: an empty
/// request stream is a stream error apiece (RFC 9114 §4.1's H3_REQUEST_INCOMPLETE, quoted in
/// `h3::stream::read_request`), so the connection survives every one of them and the allowance
/// comes straight back. It is the only shape of stream that is both free to make and not in itself
/// a reason to hang up.
///
/// Threads enough for the churn, the client's endpoint driver and the server's accept loop to run
/// at once, since all three have to make progress for the close to be seen at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unbroken_churn_of_request_streams_does_not_extend_the_bound() {
    // The allowance raised to the ceiling, so the churn never waits for stream credit and the
    // accept loop never parks.
    let server = TestServer::start_with(&format!("{IMPATIENT}max_streams_bidi = 65536\n")).await;
    let (_endpoint, connection) = silent_peer(&server).await;

    let churning = tokio::spawn({
        let connection = connection.clone();
        async move {
            while let Ok((mut send, _recv)) = connection.open_bi().await {
                if send.finish().is_err() {
                    break;
                }
            }
        }
    });

    // Four times the two-second bound: room for a loaded machine, and still nowhere near the defect
    // this pins, which did not overshoot the bound by a margin -- it never reached it.
    let ended = tokio::time::timeout(Duration::from_secs(8), connection.closed())
        .await
        .expect("the bound must close a connection that never authenticates");
    churning.abort();

    match ended {
        quicapi::ConnectionError::ApplicationClosed(close) => assert_eq!(
            close.error_code.into_inner(),
            H3_NO_ERROR,
            "the bound closes with nothing to report"
        ),
        // Also the server having ended it, and the one ending this test cannot rule out: the churn
        // fills both sockets' buffers, so the loopback kernel can drop the CONNECTION_CLOSE itself,
        // after which the client learns only from the stateless reset the endpoint sends for a
        // connection it no longer has. Which code the bound closes with is pinned by
        // `a_peer_that_never_sends_a_request_is_closed_by_the_bound`, where nothing is flooding;
        // what this test is about is *when*.
        quicapi::ConnectionError::Reset => {}
        // An idle timeout would mean the keep-alive stopped working and this test stopped testing
        // what it says it does.
        other => panic!("expected the server to end the connection, got {other}"),
    }
}

/// A request stream that stalls before its HEADERS costs one stream, not the connection.
///
/// `max_streams_bidi` is 1024 by default, and a byte apiece is all it takes to park that many
/// request tasks. The bound is per stream and so is the answer: RFC 9114 §8.1's
/// H3_REQUEST_INCOMPLETE, with everything else on the connection untouched.
#[tokio::test]
async fn a_request_that_stalls_before_its_headers_is_reset() {
    let server = TestServer::start_with(IMPATIENT).await;
    let (_endpoint, connection) = silent_peer(&server).await;

    let (mut stalled_send, mut stalled_recv) =
        connection.open_bi().await.expect("open a request stream");
    // One byte: enough to open the stream at the server, not enough to be a frame header, let alone
    // a request.
    stalled_send
        .write_all(&[0x01])
        .await
        .expect("send one byte of a request");

    expect_reset(
        &mut stalled_recv,
        H3_REQUEST_INCOMPLETE,
        "the stalled stream, whose request never arrived",
    )
    .await;

    // The connection is untouched: another request on it is served normally.
    still_serving(&connection).await;
}

/// A request stream the client resets before its HEADERS is answered with an abort, not with a
/// clean end.
///
/// RFC 9114 §4.1: "If a client-initiated stream terminates without enough of the HTTP message to
/// provide a complete response, the server SHOULD abort its response stream with the error code
/// H3_REQUEST_INCOMPLETE." A reset is such a termination as much as a FIN is, and the FIN case
/// already takes the SHOULD.
///
/// The server runs on the default 60 s idle timeout, which is also the stall deadline of the test
/// above. A stalled stream draws the same code when that deadline lapses, so the wait here,
/// [`TIMEOUT`], has to end well before it: only an answer to the reset itself can arrive in time.
#[tokio::test]
async fn a_request_reset_before_its_headers_draws_an_abort() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = silent_peer(&server).await;

    let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");
    send.write_all(&[0x01])
        .await
        .expect("send one byte of a request");
    send.reset(quicapi::VarInt::from_u64(H3_REQUEST_CANCELLED).expect("a varint"))
        .expect("reset the request stream");

    expect_reset(
        &mut recv,
        H3_REQUEST_INCOMPLETE,
        "the response to a request reset before its HEADERS",
    )
    .await;

    still_serving(&connection).await;
}

/// A batch of stalled requests is reset stream by stream, on a connection nothing else bounds.
///
/// The single-stream test above runs unauthenticated, where D76's absolute deadline would have
/// answered the peer anyway. This one authenticates first, so that deadline is lifted for good and
/// the per-stream bound in `Resolver::resolve` is the only thing standing between an authenticated
/// peer and `max_streams_bidi` parked decoder tasks. Per stream is the design (D76 M2), so the
/// batch is the shape that would catch it quietly becoming per connection: one deadline tearing the
/// connection down, or one reset standing in for the lot. Every stream must draw its own
/// H3_REQUEST_INCOMPLETE, and the connection must come out serving.
#[tokio::test]
async fn a_batch_of_stalled_requests_is_reset_stream_by_stream() {
    /// Enough streams to be a batch rather than a coincidence, well under the 1024 the transport
    /// would grant: what is measured is one reset apiece, not the allowance.
    const STALLED: usize = 32;

    let server = TestServer::start_with(IMPATIENT).await;
    let (_endpoint, connection) = silent_peer(&server).await;

    // Authenticate first -- no `[auth]` section, so any completed request does it, and it is the
    // acceptance of the request rather than its outcome that lifts the connection bound.
    authenticate(&connection, None).await;

    // Every stream gets its byte before any deadline is waited out, so the batch really is
    // concurrent: all of them are mid-request at once, and their deadlines run together rather than
    // one at a time.
    let mut stalled = Vec::new();
    for index in 0..STALLED {
        let (mut send, recv) = connection
            .open_bi()
            .await
            .unwrap_or_else(|error| panic!("stream {index} of {STALLED} was not granted: {error}"));
        // One byte: enough to open the stream at the server, not enough to be a frame header, let
        // alone a request.
        send.write_all(&[0x01])
            .await
            .expect("send one byte of a request");
        // The sending half is held: dropping it would finish the stream and turn a request that
        // stalled into one that ended, which has a verdict of its own.
        stalled.push((send, recv));
    }

    for (index, (_send, mut recv)) in stalled.into_iter().enumerate() {
        let what = format!("stalled stream {index} of {STALLED}");
        expect_reset(&mut recv, H3_REQUEST_INCOMPLETE, &what).await;
    }

    assert!(
        connection.close_reason().is_none(),
        "the bound is per stream: a batch of stalled requests must not cost the connection"
    );
    // And it is a working connection, not merely an unclosed one.
    still_serving(&connection).await;
}

// ---------------------------------------------------------------------------
// What an unauthenticated connection may receive
// ---------------------------------------------------------------------------

/// Sends HTTP Datagrams that no session claims until they count at least `count` at the server,
/// waiting for room as it goes, and stops early if the connection ends.
///
/// Each is as large as the path allows, so it fills a UDP datagram of its own, and counts its
/// payload, [`UNAUTHENTICATED_FRAME_CHARGE`] for its DATAGRAM frame and
/// [`UNAUTHENTICATED_DATAGRAM_CHARGE`] for its UDP datagram. The server counts a little more: each
/// packet's header and AEAD tag, and the handshake. Quarter Stream ID 0, which nothing on these
/// connections claims, so the server drops each one. Datagrams are the plainest way to send without
/// authenticating, since no flow control counts them.
async fn send_unclaimed(connection: &quicapi::Connection, count: u64) {
    let size = connection
        .max_datagram_size()
        .expect("the server takes datagrams");
    let datagram = bytes::Bytes::from(vec![0; size]);
    let each = u64::try_from(size).expect("a datagram size fits")
        + UNAUTHENTICATED_FRAME_CHARGE
        + UNAUTHENTICATED_DATAGRAM_CHARGE;
    let mut sent = 0;
    while sent < count {
        if connection
            .send_datagram_wait(datagram.clone())
            .await
            .is_err()
        {
            return;
        }
        sent += each;
    }
}

/// A connection that has received more than the budget before a request authenticated is closed,
/// with nothing to report, and the server says why in one line.
#[tokio::test]
async fn a_connection_that_receives_more_than_its_budget_unauthenticated_is_closed() {
    let log = common::SharedBuffer::shared("volto=debug");
    let mark = log.mark();
    let server = TestServer::start().await;
    let (endpoint, connection) = silent_peer(&server).await;

    send_unclaimed(&connection, 2 * UNAUTHENTICATED_RECEIVE_BUDGET).await;

    let reason = close_reason(&connection, H3_NO_ERROR, Duration::from_secs(10)).await;
    assert_eq!(reason, "received too much before a request authenticated");
    let client = endpoint.local_addr().expect("the client's address");
    log.wait_for_own_line(
        mark,
        client,
        &["closing a connection that received more than its budget before authenticating"],
    )
    .await;
    log.wait_for_own_line(
        mark,
        client,
        &[" INFO ", "connection closed", "reason=\"receive_budget\""],
    )
    .await;
}

/// A connection that sends its stream data a byte to a frame is closed by the budget once its bytes
/// and [`UNAUTHENTICATED_FRAME_CHARGE`] for each frame pass it, with its bytes far under it.
///
/// Each request stream opens a frame of a reserved type (RFC 9114 §7.2.8) that the server skips by
/// its length without buffering it, and then gets one byte at a time, so each STREAM frame the
/// client sends carries one byte. The client stops at three times the budget in that count, and its
/// bytes are then under a quarter of the budget, so a count of bytes alone would close nothing. The
/// close comes within twice the budget, so a charge much smaller than the client's would fail too.
#[tokio::test]
async fn a_connection_that_sends_a_byte_to_a_frame_is_closed_at_the_count_of_its_frames() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = silent_peer(&server).await;

    // Type 0x21, the first reserved type, and a length of 1 MiB as a four-byte varint.
    const RESERVED_FRAME: [u8; 5] = [0x21, 0x80, 0x10, 0x00, 0x00];
    let mut streams = Vec::new();
    for _ in 0..INITIAL_BIDI_STREAMS {
        let (mut send, _recv) = connection.open_bi().await.expect("open a request stream");
        send.write_all(&RESERVED_FRAME)
            .await
            .expect("open a reserved frame");
        streams.push(send);
    }

    'sending: while client_count(&connection).1 < 3 * UNAUTHENTICATED_RECEIVE_BUDGET {
        for send in &mut streams {
            if send.write_all(&[0]).await.is_err() {
                break 'sending;
            }
        }
        // About 5.2 KB of count a round, 16 frames, a datagram and their bytes, and a round a
        // millisecond or more, so the server's check,
        // every 100 ms, closes the connection well within twice the budget. That bound relies on
        // the test's runtime having one thread: `TestServer::start` runs the server on it, so the
        // server's check and this client share one thread and one timer.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    closed_at_the_count_of_its_frames(&connection).await;
}

/// What `connection` has sent as the server counts it: its bytes, and those bytes with
/// [`UNAUTHENTICATED_DATAGRAM_CHARGE`] for each UDP datagram and [`UNAUTHENTICATED_FRAME_CHARGE`]
/// for each STREAM, CRYPTO and DATAGRAM frame.
fn client_count(connection: &quicapi::Connection) -> (u64, u64) {
    let stats = connection.stats();
    let frames = stats.frame_tx.stream + stats.frame_tx.crypto + stats.frame_tx.datagram;
    (
        stats.udp_tx.bytes,
        stats.udp_tx.bytes
            + stats.udp_tx.datagrams * UNAUTHENTICATED_DATAGRAM_CHARGE
            + frames * UNAUTHENTICATED_FRAME_CHARGE,
    )
}

/// Asserts that the server closed `connection`, which sent its frames small, for its budget, with
/// the client's bytes under a quarter of the budget and its count past the budget and within twice
/// it: a count of bytes alone would have closed nothing, and a charge much smaller than the
/// client's would have closed it later.
async fn closed_at_the_count_of_its_frames(connection: &quicapi::Connection) {
    let reason = close_reason(connection, H3_NO_ERROR, Duration::from_secs(10)).await;
    assert_eq!(reason, "received too much before a request authenticated");
    let (bytes, counted) = client_count(connection);
    assert!(
        bytes < UNAUTHENTICATED_RECEIVE_BUDGET / 4,
        "the client sent {bytes} bytes, too many to show that the frames closed it"
    );
    assert!(
        (UNAUTHENTICATED_RECEIVE_BUDGET..2 * UNAUTHENTICATED_RECEIVE_BUDGET).contains(&counted),
        "closed at a count of {counted}, against a budget of {UNAUTHENTICATED_RECEIVE_BUDGET}"
    );
}

/// A connection that sends one-byte DATAGRAM frames while it holds the server's HTTP/3 handshake
/// back is closed by the budget at the count of its frames, with its bytes far under it.
///
/// The client grants the server no unidirectional stream, so the server cannot open its control
/// stream and nothing reads quinn's DATAGRAM queue until an idle timeout has passed: what quinn
/// holds for these frames is bounded by their charge alone. Each frame is an HTTP Datagram of
/// Quarter Stream ID 0 and no payload, a byte, and quinn packs many into a packet. The client stops
/// at three times the budget in the server's count.
#[tokio::test]
async fn a_connection_that_holds_its_handshake_and_sends_small_datagrams_is_closed_at_their_count()
{
    let server = TestServer::start().await;
    let mut transport = quicapi::TransportConfig::default();
    transport.max_concurrent_uni_streams(0u32.into());
    let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], transport);
    let connection = finish_connect(&endpoint, server.addr)
        .await
        .expect("the handshake");

    let datagram = bytes::Bytes::from_static(&[0]);
    'sending: while client_count(&connection).1 < 3 * UNAUTHENTICATED_RECEIVE_BUDGET {
        for _ in 0..64 {
            if connection
                .send_datagram_wait(datagram.clone())
                .await
                .is_err()
            {
                break 'sending;
            }
        }
        // About 16 KB of count a round and a round a millisecond or more, so the server's check,
        // every 100 ms, closes the connection well within twice the budget. That bound relies on
        // the test's runtime having one thread: `TestServer::start` runs the server on it, so the
        // server's check and this client share one thread and one timer.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    closed_at_the_count_of_its_frames(&connection).await;
}

/// A connection that sends packets with no frame of data in them, PINGs and the acknowledgements
/// its replies draw, is closed by the budget at the count of its datagrams.
///
/// quinn's keep-alive with an interval of a microsecond sends a PING whenever its congestion window
/// allows, and the client sends no frame of data after its handshake but CRYPTO frames of the
/// handshake sent again. Each such datagram is some 30 to 40 bytes and draws a reply the server
/// keeps a record of, which is what [`UNAUTHENTICATED_DATAGRAM_CHARGE`] prices: a count of bytes
/// and frames of data alone would close nothing here. The close comes within twice the budget, so a
/// charge much smaller than the client's would fail too.
#[tokio::test]
async fn a_connection_that_sends_only_pings_is_closed_at_the_count_of_its_datagrams() {
    let server = TestServer::start().await;
    let mut transport = quicapi::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_micros(1)));
    let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], transport);
    let connection = finish_connect(&endpoint, server.addr)
        .await
        .expect("the handshake");

    let reason = close_reason(&connection, H3_NO_ERROR, Duration::from_secs(60)).await;
    assert_eq!(reason, "received too much before a request authenticated");

    let sent = connection.stats().frame_tx;
    assert_eq!(
        (sent.stream, sent.datagram),
        (0, 0),
        "the client sent STREAM or DATAGRAM frames"
    );
    assert!(sent.ping > 1000, "the client sent {} PINGs", sent.ping);
    let (bytes, counted) = client_count(&connection);
    // Its bytes and its CRYPTO frames, the handshake's and any sent again, without the charge for
    // each datagram.
    let without_datagrams = bytes + sent.crypto * UNAUTHENTICATED_FRAME_CHARGE;
    assert!(
        without_datagrams < UNAUTHENTICATED_RECEIVE_BUDGET / 2,
        "the client sent a count of {without_datagrams} without its datagrams, too much to show \
         that its datagrams closed it"
    );
    assert!(
        (UNAUTHENTICATED_RECEIVE_BUDGET..2 * UNAUTHENTICATED_RECEIVE_BUDGET).contains(&counted),
        "closed at a count of {counted}, against a budget of {UNAUTHENTICATED_RECEIVE_BUDGET}"
    );
}

/// A connection that sends packets with neither a PING nor a frame of data in them is closed by the
/// budget at the count of its datagrams too, because the charge is for each datagram and names no
/// frame type.
///
/// Each round raises the client's receive window by a byte, so the client sends a MAX_DATA frame in
/// a packet of its own, and the server acknowledges it. The client's keep-alive is off. A charge on
/// PING frames, or on frames of data, would close nothing here.
#[tokio::test]
async fn a_connection_that_sends_only_max_data_is_closed_at_the_count_of_its_datagrams() {
    let server = TestServer::start().await;
    let endpoint =
        client_endpoint_with_transport(&server.ca, &["h3"], quicapi::TransportConfig::default());
    let connection = finish_connect(&endpoint, server.addr)
        .await
        .expect("the handshake");

    let mut window = 16u32 * 1024 * 1024;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while connection.close_reason().is_none() && tokio::time::Instant::now() < deadline {
        // The raises of a round leave in one packet or a few, and a round takes a millisecond or
        // more: about 1 MB of count a second on the dev host, so the server's check, every 100 ms
        // on the same thread, closes the connection well within twice the budget.
        for _ in 0..4 {
            window += 1;
            connection.set_receive_window(window.into());
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let reason = close_reason(&connection, H3_NO_ERROR, Duration::from_secs(1)).await;
    assert_eq!(reason, "received too much before a request authenticated");

    let sent = connection.stats().frame_tx;
    assert_eq!(
        (sent.stream, sent.datagram),
        (0, 0),
        "the client sent STREAM or DATAGRAM frames"
    );
    assert!(
        sent.max_data > 1000,
        "the client sent {} MAX_DATA frames",
        sent.max_data
    );
    assert!(
        sent.ping < sent.max_data / 100,
        "the client sent {} PINGs, too many to show that datagrams without one closed it",
        sent.ping
    );
    let (bytes, counted) = client_count(&connection);
    // Its bytes and its CRYPTO frames, without the charge for each datagram.
    let without_datagrams = bytes + sent.crypto * UNAUTHENTICATED_FRAME_CHARGE;
    assert!(
        without_datagrams < UNAUTHENTICATED_RECEIVE_BUDGET / 2,
        "the client sent a count of {without_datagrams} without its datagrams, too much to show \
         that its datagrams closed it"
    );
    assert!(
        (UNAUTHENTICATED_RECEIVE_BUDGET..2 * UNAUTHENTICATED_RECEIVE_BUDGET).contains(&counted),
        "closed at a count of {counted}, against a budget of {UNAUTHENTICATED_RECEIVE_BUDGET}"
    );
}

/// Half the budget is no reason to close, however long the connection then waits.
#[tokio::test]
async fn a_connection_under_its_budget_is_not_closed() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = silent_peer(&server).await;

    send_unclaimed(&connection, UNAUTHENTICATED_RECEIVE_BUDGET / 2).await;

    // Ten reads of what the connection has received.
    stays_open(
        &connection,
        Duration::from_secs(1),
        "half the budget is no reason to close",
    )
    .await;
    still_serving(&connection).await;
}

/// The budget is lifted with the first request that authenticates, for the life of the connection.
#[tokio::test]
async fn an_authenticated_connection_is_not_held_to_the_budget() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = silent_peer(&server).await;

    // No `[auth]` section, so any completed request authenticates.
    authenticate(&connection, None).await;
    send_unclaimed(&connection, 3 * UNAUTHENTICATED_RECEIVE_BUDGET).await;

    stays_open(
        &connection,
        Duration::from_secs(1),
        "an authenticated connection has no budget",
    )
    .await;
    still_serving(&connection).await;
}

/// Connections that each stay under their budget and together pass the total.
const ATTACKERS: u64 = 8;

/// What each of [`ATTACKERS`] sends, in the server's count: seven eighths of the budget, so that no
/// budget closes one.
///
/// Together they send a count of 63 MiB, 3.94 times the total. On the loopback of the dev host the
/// server received about four fifths of what six such senders sent at once, so the margin is for
/// loss. Which of them are closed depends on when each one's check falls: every close takes that
/// connection's share off the sum, and a check that then reads the sum under the total closes
/// nothing. So the test asserts that the total closed some and how, not how many.
const EACH: u64 = UNAUTHENTICATED_RECEIVE_BUDGET / 8 * 7;

const _: () = assert!(EACH < UNAUTHENTICATED_RECEIVE_BUDGET);
const _: () = assert!(EACH * ATTACKERS >= UNAUTHENTICATED_RECEIVE_TOTAL / 4 * 7);
// What the authenticated connection sends is far more than the floor.
const _: () = assert!(3 * UNAUTHENTICATED_RECEIVE_BUDGET > 16 * UNAUTHENTICATED_RECEIVE_FLOOR);

/// [`ATTACKERS`] connections that have not authenticated, each sending [`EACH`] at once, and then
/// ten reads of the check.
async fn attack(server: &TestServer) -> Vec<(quicapi::Endpoint, quicapi::Connection)> {
    let mut peers = Vec::new();
    for _ in 0..ATTACKERS {
        peers.push(silent_peer(server).await);
    }
    let mut sending = tokio::task::JoinSet::new();
    for (_, connection) in &peers {
        let connection = connection.clone();
        sending.spawn(async move { send_unclaimed(&connection, EACH).await });
    }
    while sending.join_next().await.is_some() {}
    tokio::time::sleep(Duration::from_secs(1)).await;
    peers
}

/// When the connections that have not authenticated pass the total together, those past the floor
/// are closed, the way the budget closes one, and the DEBUG line names the total. A connection
/// under the floor stays open meanwhile, and its request then authenticates.
#[tokio::test]
async fn connections_past_the_floor_are_closed_when_together_they_pass_the_total() {
    let log = common::SharedBuffer::shared("volto=debug");
    let mark = log.mark();
    let server = TestServer::start().await;
    // Its handshake alone, a few KB: under the floor.
    let (_quiet_endpoint, quiet) = silent_peer(&server).await;

    let peers = attack(&server).await;

    let closed: Vec<_> = peers
        .iter()
        .filter(|(_, connection)| connection.close_reason().is_some())
        .collect();
    let sent: Vec<_> = peers
        .iter()
        .map(|(_, connection)| connection.stats().udp_tx.bytes)
        .collect();
    assert!(
        !closed.is_empty(),
        "none of {ATTACKERS} connections past the floor was closed with the total passed; UDP \
         bytes each sent: {sent:?}"
    );
    for (endpoint, connection) in closed {
        let reason = close_reason(connection, H3_NO_ERROR, Duration::from_secs(1)).await;
        assert_eq!(reason, "received too much before a request authenticated");
        let client = endpoint.local_addr().expect("the client's address");
        log.wait_for_own_line(
            mark,
            client,
            &[
                "closing a connection past the floor while the connections that have not \
                 authenticated received more than their total",
                &format!("total_bytes={UNAUTHENTICATED_RECEIVE_TOTAL}"),
                "unauthenticated_bytes=",
            ],
        )
        .await;
        log.wait_for_own_line(
            mark,
            client,
            &[" INFO ", "connection closed", "reason=\"receive_budget\""],
        )
        .await;
    }

    assert!(
        quiet.close_reason().is_none(),
        "a connection under the floor is not closed by the total"
    );
    authenticate(&quiet, None).await;
    still_serving(&quiet).await;
}

/// The total holds nothing of a connection that has ended: once the connections that passed it
/// are gone, a new connection may receive more than the floor.
#[tokio::test]
async fn the_total_holds_nothing_of_connections_that_ended() {
    let server = TestServer::start().await;

    for (endpoint, connection) in attack(&server).await {
        connection.close(0u32.into(), b"done");
        endpoint.wait_idle().await;
    }

    // More than the floor and less than the budget, so only the total can close this one. The
    // attackers the total left open held close to the total between them when they ended, so a
    // share kept after its connection ended can put the sum over it and close this one.
    let (_endpoint, connection) = silent_peer(&server).await;
    send_unclaimed(&connection, 1024 * 1024).await;
    stays_open(
        &connection,
        Duration::from_secs(1),
        "a new connection past the floor, with every earlier one gone",
    )
    .await;
    still_serving(&connection).await;
}

/// An authenticated connection is neither counted in the total nor closed by it, however much it
/// receives while the connections that have not authenticated are over it.
#[tokio::test]
async fn an_authenticated_connection_is_not_held_to_the_total() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = silent_peer(&server).await;
    // No `[auth]` section, so any completed request authenticates.
    authenticate(&connection, None).await;

    let sending = {
        let connection = connection.clone();
        tokio::spawn(async move {
            send_unclaimed(&connection, 3 * UNAUTHENTICATED_RECEIVE_BUDGET).await;
        })
    };
    let _peers = attack(&server).await;
    sending
        .await
        .expect("the authenticated connection's sender");

    stays_open(
        &connection,
        Duration::from_secs(1),
        "an authenticated connection is not held to the total",
    )
    .await;
    still_serving(&connection).await;
}

/// How long the relay of [`late_peer`] holds each datagram of the client once it is told to. The
/// server's RTT estimate then grows towards it with each acknowledgement it takes a sample from,
/// and quinn's closing period, three probe timeouts, grows faster: after the five seconds the tests
/// wait it is above 10 s, against the [`UNAUTHENTICATED_CLOSING_PERIOD`] of 3 s.
const LATE: Duration = Duration::from_secs(2);

/// What the server may take beyond [`UNAUTHENTICATED_CLOSING_PERIOD`] to forget a connection: its
/// task ends a moment after the close, and the endpoint is told a moment after the state goes.
const SLACK: Duration = Duration::from_millis(1500);

/// The server sends a PING every second, so the client acknowledges something every second and
/// the server takes an RTT sample from each acknowledgement.
const PINGING: &str = "[limits]\nkeep_alive_interval = 1\n";

/// A connection whose datagrams to the server pass a relay that can hold them for [`LATE`], and
/// the last short-header datagram of the client the relay carried.
struct LatePeer {
    endpoint: quicapi::Endpoint,
    connection: quicapi::Connection,
    relay: common::Relay,
    late: Arc<AtomicBool>,
    recorded: Arc<Mutex<Option<Vec<u8>>>>,
}

impl LatePeer {
    /// Sends datagrams that no session claims to a count of `count`, and waits until the client has
    /// sent all of them or the connection has ended, so that none is left to hold up its
    /// CONNECTION_CLOSE behind the congestion window once the relay holds what it sends.
    async fn fill(&self, count: u64) {
        let room = self.connection.datagram_send_buffer_space();
        send_unclaimed(&self.connection, count).await;
        while self.connection.datagram_send_buffer_space() < room
            && self.connection.close_reason().is_none()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// Holds every datagram of the client for [`LATE`] from now on, and waits until the server has
    /// taken samples from several of them.
    async fn acknowledge_late(&self) {
        self.late.store(true, Ordering::SeqCst);
        tokio::time::sleep(LATE + Duration::from_secs(3)).await;
        self.late.store(false, Ordering::SeqCst);
    }

    /// Waits until the server's endpoint holds at most `left` connections, and returns how long
    /// that took from `since`, or `None` if it still held more at `until`.
    async fn forgotten(
        server: &TestServer,
        since: tokio::time::Instant,
        until: Duration,
        left: usize,
    ) -> Option<Duration> {
        while server.open_connections() > left {
            if since.elapsed() > until {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Some(since.elapsed())
    }
}

/// A connection through its own relay of [`late_peer`] on which a request authenticated, so that
/// it keeps quinn's own closing period.
///
/// A test of the period makes the server's RTT estimate long for it as for the connection it
/// tests, at the same time, and closes it at the moment that connection is closed. That it is still
/// held when the window ends shows, in the same run, that quinn's own period under that relay was
/// longer than the window, so the bound is what ended the other connection.
async fn control(server: &TestServer) -> LatePeer {
    let control = late_peer(server).await;
    // No `[auth]` section, so any completed request authenticates.
    authenticate(&control.connection, None).await;
    control
}

/// Asserts that the server forgets one connection between half [`UNAUTHENTICATED_CLOSING_PERIOD`]
/// and the period and [`SLACK`] after `since`, and that it still holds `held` connections when that
/// window ends, among them the [`control`] closed at `since`.
///
/// The lower bound shows that the server's own close had the period to leave: a driver ended at
/// once would forget the connection within a few milliseconds.
async fn forgotten_while_the_control_is_held(
    server: &TestServer,
    since: tokio::time::Instant,
    held: usize,
) {
    let window = UNAUTHENTICATED_CLOSING_PERIOD + SLACK;
    let forgotten = LatePeer::forgotten(server, since, window, held)
        .await
        .unwrap_or_else(|| {
            panic!(
                "the server still holds {} connections {:?} after the close",
                server.open_connections(),
                since.elapsed()
            )
        });
    assert!(
        forgotten > UNAUTHENTICATED_CLOSING_PERIOD / 2,
        "forgotten {forgotten:?} after the close, before the period could end it"
    );
    tokio::time::sleep_until(since + window).await;
    assert_eq!(
        server.open_connections(),
        held,
        "the control was forgotten within the window: quinn's own period was no longer than the \
         window, so this run shows nothing about the bound"
    );
}

/// Connects to `server` through a relay whose holding [`LatePeer::acknowledge_late`] turns on.
async fn late_peer(server: &TestServer) -> LatePeer {
    let late = Arc::new(AtomicBool::new(false));
    let recorded = Arc::new(Mutex::new(None));
    let relay = udp_relay(server.addr, {
        let late = late.clone();
        let recorded = recorded.clone();
        move |leg, datagram| {
            if leg == Leg::FromClient {
                if datagram.first().is_some_and(|first| first & 0x80 == 0) {
                    *recorded.lock().expect("the record") = Some(datagram.to_vec());
                }
                if late.load(Ordering::SeqCst) {
                    return Relayed::ForwardAt(tokio::time::Instant::now() + LATE);
                }
            }
            Relayed::Forward
        }
    })
    .await;
    let mut transport = quicapi::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_millis(500)));
    let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], transport);
    let connection = finish_connect(&endpoint, relay.addr)
        .await
        .expect("a handshake through the relay");
    LatePeer {
        endpoint,
        connection,
        relay,
        late,
        recorded,
    }
}

/// A connection that never authenticated, whose peer made the server's RTT estimate long and then
/// closed it, is forgotten [`UNAUTHENTICATED_CLOSING_PERIOD`] after the close rather than three of
/// its long probe timeouts after. A packet of it that arrives afterwards draws no answer.
#[tokio::test]
async fn a_connection_closed_by_its_unauthenticated_peer_is_forgotten_within_the_period() {
    let server = TestServer::start_with(PINGING).await;
    let control = control(&server).await;
    let peer = late_peer(&server).await;
    peer.fill(512 * 1024).await;
    tokio::join!(peer.acknowledge_late(), control.acknowledge_late());

    peer.connection.close(0u32.into(), b"done");
    control.connection.close(0u32.into(), b"done");
    let closed = tokio::time::Instant::now();
    forgotten_while_the_control_is_held(&server, closed, 1).await;

    let packet = peer
        .recorded
        .lock()
        .expect("the record")
        .clone()
        .expect("the client sent a short-header packet");
    peer.relay.task.abort();
    let _ = peer.relay.socket.send_to(&packet, server.addr).await;
    let mut answer = vec![0u8; usize::from(u16::MAX)];
    let heard = tokio::time::timeout(CLIENT_IDLE, peer.relay.socket.recv_from(&mut answer)).await;
    assert!(
        heard.is_err(),
        "a packet of the forgotten connection drew {heard:?}"
    );
    drop(peer.endpoint);
    drop(control.endpoint);
}

/// A connection that never authenticated, whose peer made the server's RTT estimate long and which
/// the server closed for its budget, is forgotten [`UNAUTHENTICATED_CLOSING_PERIOD`] after the
/// close.
#[tokio::test]
async fn a_connection_closed_for_its_budget_is_forgotten_within_the_period() {
    let server = TestServer::start_with(PINGING).await;
    let control = control(&server).await;
    let peer = late_peer(&server).await;
    peer.fill(UNAUTHENTICATED_RECEIVE_BUDGET / 8 * 7).await;
    tokio::join!(peer.acknowledge_late(), control.acknowledge_late());

    // A whole budget more, and the sending stops at the server's close. A datagram lost on the way
    // is not sent again and is not counted, so a second part that only just passes the budget
    // leaves a slow run, such as the sanitizer's, under it and the connection open.
    peer.fill(UNAUTHENTICATED_RECEIVE_BUDGET).await;
    // The server's CONNECTION_CLOSE has reached the client, which a driver ended at once could
    // prevent; the period is then measured from here.
    let reason = close_reason(&peer.connection, H3_NO_ERROR, TIMEOUT).await;
    assert_eq!(reason, "received too much before a request authenticated");
    control.connection.close(0u32.into(), b"done");
    let closed = tokio::time::Instant::now();
    forgotten_while_the_control_is_held(&server, closed, 1).await;
    drop(peer.endpoint);
    drop(control.endpoint);
}

/// A connection that never authenticated, whose peer made the server's RTT estimate long and which
/// a newcomer evicted at the cap, is forgotten [`UNAUTHENTICATED_CLOSING_PERIOD`] after the close.
#[tokio::test]
async fn an_evicted_connection_is_forgotten_within_the_period() {
    let server = TestServer::start_with(&format!("{PINGING}{TWO_SLOTS}")).await;
    let control = control(&server).await;
    let peer = late_peer(&server).await;
    tokio::join!(peer.acknowledge_late(), control.acknowledge_late());

    // At the cap, so the newcomer draws a Retry and then takes the slot of `peer`, the oldest
    // connection that never authenticated.
    let (_newcomer_endpoint, _newcomer) = silent_peer(&server).await;
    close_reason(&peer.connection, H3_NO_ERROR, TIMEOUT).await;
    control.connection.close(0u32.into(), b"done");
    let closed = tokio::time::Instant::now();
    // The newcomer and the control.
    forgotten_while_the_control_is_held(&server, closed, 2).await;
    drop(peer.endpoint);
    drop(control.endpoint);
}

/// A connection on which a request authenticated keeps quinn's whole closing period, which its
/// peer's late acknowledgements made longer than [`UNAUTHENTICATED_CLOSING_PERIOD`].
#[tokio::test]
async fn an_authenticated_connection_keeps_quinns_closing_period() {
    let server = TestServer::start_with(PINGING).await;
    let peer = late_peer(&server).await;
    // No `[auth]` section, so any completed request authenticates.
    authenticate(&peer.connection, None).await;
    peer.acknowledge_late().await;

    peer.connection.close(0u32.into(), b"done");
    let closed = tokio::time::Instant::now();
    tokio::time::sleep(UNAUTHENTICATED_CLOSING_PERIOD + SLACK).await;
    assert_eq!(
        server.open_connections(),
        1,
        "the server forgot an authenticated connection within the period for those that never \
         authenticated"
    );
    LatePeer::forgotten(&server, closed, Duration::from_secs(60), 0)
        .await
        .expect("quinn's own closing period ends");
    drop(peer.endpoint);
}

/// A QUIC handshake that never finishes must not sit on a connection slot.
///
/// One layer below everything else in this file. The slot is taken when the accept loop spawns the
/// connection task, which is *before* the QUIC and TLS handshake happens, and quinn has no
/// handshake-specific timer — any authenticated packet in any packet number space refreshes its
/// idle timer, so a peer that keeps sending Initials and never completes the handshake keeps the
/// slot.
///
/// The half-finished handshake is produced by relaying the client's packets to the server and
/// dropping the server's answers, which is the shape without writing QUIC packets by hand: the
/// server accepts a well-formed Initial and answers into a void, while the client's retransmissions
/// keep arriving.
///
/// What the second client proves is the whole point, and admission alone does not prove it: at the
/// cap a newcomer is answered with a Retry and then evicts the oldest connection that has never
/// authenticated, and a connection still in its handshake is one of those
/// (`a_connection_still_handshaking_hears_about_its_eviction`). So the second client connects
/// through a relay that counts Retries, once the server's endpoint has forgotten the stalled
/// connection, and must draw none. The server sends a Retry only when living connections fill the
/// cap, so zero Retries means the stalled connection held no living slot when the newcomer arrived:
/// its slot was free, or a closing slot, which a newcomer takes without a Retry.
#[tokio::test]
async fn a_quic_handshake_that_never_completes_gives_its_slot_back() {
    let server = TestServer::start_with(&format!("{IMPATIENT}{ONE_SLOT}")).await;
    let (relay, unanswered) = one_way_relay(server.addr).await;

    let mut transport = quicapi::TransportConfig::default();
    // Retransmit briskly, so the server keeps receiving Initials and its idle timer keeps being
    // refreshed. Without this the transport's own timeout would end the connection at about the
    // same moment the deadline does, and the test would pass whether the deadline existed or not.
    transport.initial_rtt(Duration::from_millis(20));
    let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], transport);

    // Started and deliberately not awaited: this handshake cannot complete. Dropping the
    // `Connecting` would close it, which is exactly what must not happen while the server is being
    // watched.
    let begun = tokio::time::Instant::now();
    let mut stalled = endpoint
        .connect(relay, "localhost")
        .expect("start a handshake that cannot finish");

    // The server's endpoint holds the connection, and then forgets it. The deadline drops the
    // half-built connection at 1 s, which closes the connection and turns its slot into a closing
    // slot, and quinn forgets a closed connection three probe timeouts later; with no RTT sample a
    // probe timeout is about 1 s (`initial_rtt_ms = 333`), and the server ends the closing period
    // 3 s after the task, so the count reads zero at about 4 s. Without the deadline the next thing
    // to end the connection is its idle timeout, which the client's retransmissions push out to
    // about 13 s.
    //
    // So the 7 s bound tells that a handshake deadline exists, that it gives the living slot back,
    // and that it is under about 4 s; it does not tell a 1 s deadline from a 2 s or 3 s one. The
    // deadline's value, one configured idle timeout, is held by the unit test
    // `the_handshake_deadline_is_the_configured_idle_timeout` in `src/quic/server/tests.rs`. The
    // bound also ends before the client's retransmission at about 7.6 s, which would open a new
    // connection under the same connection ID once the first is forgotten.
    let forgotten_by = begun + Duration::from_secs(7);
    while server.open_connections() == 0 {
        assert!(
            tokio::time::Instant::now() < forgotten_by,
            "the server never held the stalled connection"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    while server.open_connections() != 0 {
        assert!(
            tokio::time::Instant::now() < forgotten_by,
            "the server still holds the stalled connection after {:?}",
            begun.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The relay is one way, or the handshake completes and the slot is freed by the idle timeout
    // instead: the server answered the client's Initial, and none of the answer reached the client,
    // whose handshake is still waiting. A zero timeout polls it once.
    assert!(
        unanswered.load(Ordering::Relaxed) > 0,
        "the server must have answered the stalled client into the relay"
    );
    assert!(
        tokio::time::timeout(Duration::ZERO, &mut stalled)
            .await
            .is_err(),
        "the stalled client must have heard nothing from the server"
    );

    let (counted, retries, _) = retry_counting_relay(server.addr).await;
    let admitted = client_endpoint(&server.ca, &["h3"]);
    let _connection = finish_connect(&admitted, counted)
        .await
        .expect("the slot must come back once the stalled handshake is abandoned");
    assert_eq!(
        retries.load(Ordering::Relaxed),
        0,
        "the second client must find the slot free rather than take it by eviction"
    );
}

// ---------------------------------------------------------------------------
// Closing slots: what quinn holds of an ended connection counts under the cap
// ---------------------------------------------------------------------------

/// Room for eight connections, the cap the flood below is measured against.
const EIGHT_SLOTS: &str = "max_connections = 8\n";

/// Sends one attempt that its peer ends with a CONNECTION_CLOSE right behind its first flight, and
/// waits until the server's endpoint holds `held` connections.
async fn one_ended_attempt(server: &TestServer, held: usize) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a socket");
    common::attempts::Attempts::new(&server.ca)
        .send_ended(&socket, server.addr, 1)
        .await;
    let until = tokio::time::Instant::now() + TIMEOUT;
    while server.open_connections() != held {
        assert!(
            tokio::time::Instant::now() < until,
            "the server holds {} connections, not {held}",
            server.open_connections()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The attempt's task ends a moment after quinn holds the connection, and only then is its slot
    // a closing one. A tenth of the period is time enough for that on the loopback.
    tokio::time::sleep(UNAUTHENTICATED_CLOSING_PERIOD / 10).await;
}

/// Waits until the server's endpoint holds `held` connections, for less than half
/// [`UNAUTHENTICATED_CLOSING_PERIOD`]: a closing state the newcomer took is gone well before its
/// period would have ended it.
async fn cut_to(server: &TestServer, held: usize) {
    let until = tokio::time::Instant::now() + UNAUTHENTICATED_CLOSING_PERIOD / 2;
    while server.open_connections() != held {
        assert!(
            tokio::time::Instant::now() < until,
            "the server still holds {} connections: the closing state was not taken",
            server.open_connections()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A flood of attempts that their peer ends itself makes quinn hold no more connections than the
/// roster has slots.
///
/// Each attempt's peer sends a CONNECTION_CLOSE before it acknowledges anything, so quinn keeps
/// each one for about 3 s with no RTT sample. Before closing slots, each attempt gave its slot back
/// when its task ended, and quinn's count reached the rate of attempts times 3 s: lab a29 measured
/// 3,000 to 5,000 such states at the default cap of 256. Here 400 attempts in about a second
/// against a cap of eight would leave hundreds.
///
/// The bound allows one batch of attempts above the cap: the accept loop can accept a batch, each
/// arrival ending a closing slot's driver, before the runtime runs those drivers and quinn drops
/// their states.
#[tokio::test]
async fn a_flood_of_ended_attempts_holds_no_more_states_than_the_slots() {
    const BATCH: usize = 10;
    let server = TestServer::start_with(&format!("[limits]\n{EIGHT_SLOTS}")).await;
    let attempts = common::attempts::Attempts::new(&server.ca);
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a socket");

    let mut peak = 0;
    for _ in 0..40 {
        attempts.send_ended(&socket, server.addr, BATCH).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        peak = peak.max(server.open_connections());
    }
    assert!(
        peak >= 8,
        "the flood never filled the slots ({peak}), so it shows nothing"
    );
    assert!(
        peak <= 8 + BATCH,
        "quinn held {peak} connections against a cap of eight"
    );
}

/// A newcomer that finds the roster full of closing slots only takes one at once: no Retry, and
/// quinn's state of the ended connection is gone well within its period.
#[tokio::test]
async fn a_newcomer_takes_a_closing_slot_at_once() {
    let server = TestServer::start_with(&format!("[limits]\n{ONE_SLOT}")).await;
    one_ended_attempt(&server, 1).await;

    let (counted, retries, _) = retry_counting_relay(server.addr).await;
    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let _connection = finish_connect(&endpoint, counted)
        .await
        .expect("the newcomer takes the closing slot");
    assert_eq!(
        retries.load(Ordering::Relaxed),
        0,
        "a closing slot is taken without a Retry"
    );
    cut_to(&server, 1).await;
}

/// A newcomer that takes a closing slot never takes an authenticated connection's.
#[tokio::test]
async fn a_newcomer_takes_a_closing_slot_and_not_an_authenticated_one() {
    let server = TestServer::start_with(&format!("[limits]\n{TWO_SLOTS}")).await;
    let (_holder_endpoint, holder) = silent_peer(&server).await;
    // No `[auth]` section, so any completed request authenticates.
    authenticate(&holder, None).await;
    one_ended_attempt(&server, 2).await;

    let (counted, retries, _) = retry_counting_relay(server.addr).await;
    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let _connection = finish_connect(&endpoint, counted)
        .await
        .expect("the newcomer takes the closing slot");
    assert_eq!(retries.load(Ordering::Relaxed), 0, "no Retry");
    cut_to(&server, 2).await;
    still_serving(&holder).await;
}

// ---------------------------------------------------------------------------
// A full server takes the slot back rather than refusing the newcomer
// ---------------------------------------------------------------------------

/// At the cap, the connection that has never authenticated is the one that goes.
///
/// Each bound above is a bound on a single connection, and none of them bounds how many slots
/// unauthenticated peers hold between them: a peer that completes a handshake about once a second
/// and never sends a credential keeps every slot occupied for ever, legitimately, while every
/// client that has credentials is refused. Here the parked peer is that peer, at a cap of one.
///
/// The idle timeouts are the shipped ones, so nothing in this test is waiting for a clock: the
/// parked connection is minutes away from any bound of its own, and the only thing that can close
/// it is the newcomer taking its slot.
#[tokio::test]
async fn a_full_server_evicts_the_connection_that_never_authenticated() {
    let server = TestServer::start_with(&format!("[limits]\n{ONE_SLOT}{ALLOW_PRIVATE}")).await;
    let echo = spawn_echo_target().await;

    // Holds the only slot: both handshakes complete, no request ever sent, so nothing on it has
    // been past the credentials check.
    let parked = H3Client::connect(&server).await;

    // The newcomer is admitted, and is a working client rather than merely a completed handshake.
    let mut client = H3Client::connect(&server).await;
    let mut tunnel = open_tcp_tunnel(&mut client, &echo.to_string()).await;
    echoes(&mut tunnel, b"payload").await;

    // And the peer whose slot it took was told, with nothing to report: it broke no rule, it simply
    // had never asked this server for anything.
    close_reason(&parked.quic, H3_NO_ERROR, TIMEOUT).await;
}

/// A connection that has authenticated keeps its slot, and the newcomer is refused exactly as it
/// always was.
///
/// The other half of the rule, and the one that keeps eviction from being a way to knock a paying
/// client off: with no users configured the first request past the door counts as having got past
/// it (D76), so one successful CONNECT is all it takes to stop being a candidate.
#[tokio::test]
async fn an_authenticated_connection_is_never_the_one_evicted() {
    let server = TestServer::start_with(&format!("[limits]\n{ONE_SLOT}{ALLOW_PRIVATE}")).await;
    let echo = spawn_echo_target().await;

    let mut holder = H3Client::connect(&server).await;
    let mut tunnel = open_tcp_tunnel(&mut holder, &echo.to_string()).await;

    let refused = client_endpoint(&server.ca, &["h3"]);
    let error = finish_connect(&refused, server.addr)
        .await
        .expect_err("an authenticated connection must not lose its slot to a newcomer");
    assert_matches!(
        error,
        quicapi::ConnectionError::ConnectionClosed(_) | quicapi::ConnectionError::Reset,
        "expected the connection to be refused, got {error}"
    );

    // The connection that kept its slot is untouched: the tunnel it already had still carries
    // bytes, and it can still open another.
    echoes(&mut tunnel, b"payload").await;

    let mut second = open_tcp_tunnel(&mut holder, &echo.to_string()).await;
    echoes(&mut second, b"still here").await;
}

/// Of two connections that have never authenticated, the older one goes.
///
/// Not a detail: eviction has to walk the pool in accept order, or a peer could keep handshaking
/// and have its own oldest connection spared while the queue churns around it. Two parked peers and
/// one arrival say which of the two was picked, which a single-slot test cannot.
#[tokio::test]
async fn the_oldest_unauthenticated_connection_is_the_one_evicted() {
    let server = TestServer::start_with(&format!("[limits]\n{TWO_SLOTS}{ALLOW_PRIVATE}")).await;
    let echo = spawn_echo_target().await;

    let older = H3Client::connect(&server).await;
    let younger = H3Client::connect(&server).await;

    let mut client = H3Client::connect(&server).await;
    let mut tunnel = open_tcp_tunnel(&mut client, &echo.to_string()).await;
    echoes(&mut tunnel, b"payload").await;

    close_reason(&older.quic, H3_NO_ERROR, TIMEOUT).await;
    // Only one slot was needed. The accept loop decides every eviction an arrival makes before its
    // handshake starts, and a request on an evicted connection is never answered, so an answer
    // here shows that the younger parked connection kept its slot.
    still_serving(&younger.quic).await;
}

/// Lowering `max_connections` under a running roster evicts down to the new cap in one arrival,
/// oldest first.
///
/// The eviction in the accept loop is a `while len >= max` rather than a single step, because the
/// cap it is measured against can move underneath the roster: the cap is read per accepted
/// connection so that a SIGHUP lowering it during an incident takes effect at once
/// (`docs/deployment.md`), and the reload itself touches nobody -- it is applied where arrivals
/// are, so the roster stays over the new cap until somebody arrives. Four parked peers over a cap
/// of two mean the newcomer's arrival must take three victims at once; a single-eviction reading of
/// that loop would admit the newcomer with the roster still over its cap, which is exactly what the
/// one-at-a-time tests above cannot notice (D80).
#[tokio::test]
async fn lowering_the_connection_cap_evicts_down_to_it() {
    let server =
        TestServer::start_with(&format!("[limits]\nmax_connections = 5\n{ALLOW_PRIVATE}")).await;
    let echo = spawn_echo_target().await;

    // Four connections that never authenticate, registered in this order -- which is the order
    // eviction owes them nothing in.
    let parked = [
        H3Client::connect(&server).await,
        H3Client::connect(&server).await,
        H3Client::connect(&server).await,
        H3Client::connect(&server).await,
    ];

    server.rewrite_config(&format!("[limits]\nmax_connections = 2\n{ALLOW_PRIVATE}"));
    server.reload().expect("the lowered cap must load");

    // The reload alone evicts nobody: connections already accepted are promised their
    // configuration, and the squaring below happens at the next arrival. A request would
    // authenticate them, so the four are watched for one window instead.
    let [first, second, third, fourth] = std::array::from_fn(|index| {
        stays_open(
            &parked[index].quic,
            Duration::from_millis(200),
            format!(
                "connection {index}: a reload is applied at arrivals, not to the connections \
                 already accepted"
            ),
        )
    });
    tokio::join!(first, second, third, fourth);

    // The arrival. It is over the cap the moment it knocks, so it pays the validation round trip
    // (quinn answers the Retry without telling anybody) and then takes its slot from the oldest
    // unauthenticated peers -- three of them, because that is how far over the new cap the roster
    // is.
    let mut newcomer = H3Client::connect(&server).await;
    let mut tunnel = open_tcp_tunnel(&mut newcomer, &echo.to_string()).await;
    echoes(&mut tunnel, b"payload").await;

    for victim in &parked[..3] {
        close_reason(&victim.quic, H3_NO_ERROR, TIMEOUT).await;
    }
    // The newcomer and the youngest parked connection fit the new cap of two, so the fourth
    // eviction must not happen. The answer decides it, as in
    // `the_oldest_unauthenticated_connection_is_the_one_evicted`.
    still_serving(&parked[3].quic).await;
}

/// A newcomer may only evict once it has proved it can receive at the address it claims.
///
/// Eviction turns an unverified source address into a way of closing other people's connections,
/// and a spoofed Initial costs an attacker one datagram with no return path. So at the cap the
/// answer to an unvalidated newcomer is a Retry, which takes no slot and no crypto; the token it
/// comes back with is what buys it the right to take somebody else's place.
///
/// Read off the wire rather than out of the server: quinn's client handles a Retry without telling
/// anybody, so the relay in between is what sees it.
#[tokio::test]
async fn a_full_server_makes_a_newcomer_validate_its_address_before_it_evicts() {
    let server = TestServer::start_with(&format!("[limits]\n{ONE_SLOT}")).await;

    // Holds the only slot and has never authenticated, so it is exactly what the newcomer below is
    // entitled to displace.
    let parked = H3Client::connect(&server).await;

    let (relay, retries, unvalidated) = retry_counting_relay(server.addr).await;
    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let _connection = finish_connect(&endpoint, relay)
        .await
        .expect("a client that answers the Retry must still be admitted");

    // The client's ClientHello carries an X25519MLKEM768 share and spans two Initial datagrams,
    // both without a token. quinn holds the second for the first one's `Incoming` while that is
    // still undecided and drops it with the Retry; if the second arrives after the decision it is a
    // new `Incoming` and gets a Retry of its own. So the first flight draws one Retry or two, by
    // timing: through this relay it drew two in 40 of 40 runs on macOS, and one on the Linux CI
    // runner. The client acts on the first (RFC 9000 §17.2.5.2: "A client MUST accept and process
    // at most one Retry packet for each connection attempt"). What comes back with the token draws
    // none, which is what the upper bound holds.
    let (retries, unvalidated) = (
        retries.load(Ordering::Relaxed),
        unvalidated.load(Ordering::Relaxed),
    );
    assert!(
        retries >= 1,
        "a full server must answer an unvalidated newcomer with a Retry"
    );
    assert!(
        retries <= unvalidated,
        "{retries} Retry packets for {unvalidated} Initial datagrams without a token: \
         a datagram that carries the token must not draw another"
    );
    // And the Retry really is a step on the way to eviction rather than a substitute for it: the
    // slot changed hands.
    close_reason(&parked.quic, H3_NO_ERROR, TIMEOUT).await;
}

/// Below the cap the extra round trip must not be charged to anybody.
///
/// The negation of the test above, on the same observation: one of two slots is taken, so there is
/// nothing to evict and nothing to prove, and Surge's handshake has to stay the one round trip it
/// always was.
#[tokio::test]
async fn a_server_with_room_asks_no_newcomer_to_validate_its_address() {
    let server = TestServer::start_with(&format!("[limits]\n{TWO_SLOTS}")).await;

    let parked = H3Client::connect(&server).await;

    let (relay, retries, _) = retry_counting_relay(server.addr).await;
    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let _connection = finish_connect(&endpoint, relay)
        .await
        .expect("there is room, so the newcomer is simply admitted");

    assert_eq!(
        retries.load(Ordering::Relaxed),
        0,
        "a server with a free slot must not make a client pay a round trip for it"
    );
    // With room to spare nobody's slot is taken. The newcomer's handshake is complete, so any
    // eviction it made is decided, and an evicted connection would not be answered.
    still_serving(&parked.quic).await;
}

/// A client that has been here before evicts without paying the round trip.
///
/// A Retry is not the only way an address gets validated. quinn's `bloom` feature is on
/// (`Cargo.toml`), so this server sends NEW_TOKEN frames on every connection whose path it
/// validated — RFC 9000 §8.1 calls that the second way the token is delivered — and quinn's client
/// keeps them. So the client that comes back is already validated when its Initial arrives, and the
/// extra round trip lands only on an address the server holds no token from.
///
/// Both connections go through the same relay so the server sees one address: the token names the
/// IP it was issued for and is refused for any other.
#[tokio::test]
async fn a_client_that_has_connected_before_evicts_without_a_retry() {
    let server = TestServer::start_with(&format!("[limits]\n{ONE_SLOT}")).await;

    let (relay, retries, _) = retry_counting_relay(server.addr).await;
    let endpoint = client_endpoint(&server.ca, &["h3"]);

    // First contact, on a server with its slot free: nothing to evict, no Retry, and the completed
    // handshake is what earns the tokens.
    let first = finish_connect(&endpoint, relay)
        .await
        .expect("the first connection is simply admitted");
    // The NEW_TOKEN frames are queued the moment the server processes the client's Handshake
    // packet, which is before the HTTP/3 layer has opened anything — so the arrival of the server's
    // control stream is proof that the packet carrying them has been processed too.
    let control = server_control_stream(&first).await;
    first.close(0u32.into(), b"");
    drop(control);
    drop(first);

    // Refill the one slot with a peer that has never authenticated, so there is something for the
    // returning client to take.
    let parked = H3Client::connect(&server).await;

    let _second = finish_connect(&endpoint, relay)
        .await
        .expect("a client holding a token must be admitted straight away");

    assert_eq!(
        retries.load(Ordering::Relaxed),
        0,
        "an address the server has already issued a token to must not be asked to prove \
         itself again"
    );
    close_reason(&parked.quic, H3_NO_ERROR, TIMEOUT).await;
}

/// The eviction signal reaches a connection still inside its QUIC handshake.
///
/// The slot is taken before the handshake starts, so a peer that never finishes one is holding a
/// slot that the roster can take back — and the branch that takes it is a `select!` arm racing the
/// handshake itself, on a connection that has no `conn::handle` future to drop yet. Without this
/// test, replacing that arm with `std::future::pending()` leaves every other eviction test green,
/// because the roster frees the slot whether or not the victim hears about it.
///
/// So this watches the victim rather than the newcomer. The relay carries the client's first flight
/// and no more, so the server never sees the client's Finished and stays in `Connecting`, while the
/// client — which completes on the server's flight — is left with a connection to watch. What
/// arrives on it is the close the eviction sends, well inside the handshake deadline of one idle
/// timeout.
///
/// It also settles what that close *is*. An `Incoming` handed to `tokio::time::timeout` has already
/// been accepted, so this is not `Incoming::refuse`'s CONNECTION_REFUSED: it is the application
/// close that dropping a `Connecting` performs, which RFC 9000 §10.2.3 has a server send before the
/// handshake completes as a transport close carrying APPLICATION_ERROR and no reason.
#[tokio::test]
async fn a_connection_still_handshaking_hears_about_its_eviction() {
    let server = TestServer::start_with(&format!("[limits]\n{ONE_SLOT}")).await;

    let relay = deaf_after_the_first_flight(server.addr).await;
    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let stalled = finish_connect(&endpoint, relay)
        .await
        .expect("the client finishes on the server's flight even though the server cannot");

    // The only slot is the stalled peer's, and the newcomer is entitled to it: quinn answers the
    // Retry for it, so it arrives validated.
    let _newcomer = H3Client::connect(&server).await;

    let error = tokio::time::timeout(TIMEOUT, stalled.closed())
        .await
        .expect("an evicted peer must be told at once, not left until the handshake deadline");

    let quicapi::ConnectionError::ConnectionClosed(close) = error else {
        panic!("the eviction must arrive as a transport CONNECTION_CLOSE, got {error:?}");
    };
    assert_eq!(
        u64::from(close.error_code),
        APPLICATION_ERROR,
        "a `Connecting` dropped before the handshake completes closes with APPLICATION_ERROR"
    );
    assert!(
        close.reason.is_empty(),
        "the close carries no reason: {:?}",
        close.reason
    );
}

// ---------------------------------------------------------------------------
// 0-RTT is off, and pinned off rather than inherited
// ---------------------------------------------------------------------------

/// The server must not let a returning client send early data, and it issues no session ticket to
/// return with.
///
/// RFC 9001 §9.2 has the application protocol justify 0-RTT, and this one does not use it; D115
/// item 3 turns resumption off as well, because without 0-RTT it saves no round trip and a ticket
/// links one connection to the next. The server's TLS (`src/tls/awslc/`) therefore issues no
/// ticket, and a returning client has nothing to offer early data on.
///
/// The client is as willing as a client can be: `enable_early_data` and a session store it keeps.
/// It waits for the server's first stream after the handshake. A TLS 1.3 server sends its tickets
/// with the end of its handshake, before any application data, so a ticket would have reached the
/// store by then. The assertion that a ticket, if one were forced on, would still carry no
/// `early_data` extension is a unit test beside the provider
/// (`a_ticket_would_not_offer_early_data_either`), because only the in-memory harness can force
/// tickets on.
#[tokio::test]
async fn the_server_does_not_permit_zero_rtt() {
    let server = TestServer::start().await;
    let (endpoint, tickets) = resuming_client_endpoint(&server.ca);

    // Held open: anything the server sends after its handshake arrives on this connection.
    let first = finish_connect(&endpoint, server.addr)
        .await
        .expect("the first handshake must succeed");
    let _first_control = server_control_stream(&first).await;
    assert_eq!(
        tickets.load(Ordering::Relaxed),
        0,
        "the server issued a session ticket; D115 item 3 turns resumption off"
    );

    let second = endpoint
        .connect(server.addr, "localhost")
        .expect("start the second handshake");
    let Err(second) = second.into_0rtt() else {
        panic!("the server offered 0-RTT: RFC 9001 section 9.2 has this proxy disable it");
    };

    // What was refused is the early data and not the connection: the ordinary handshake still
    // completes.
    let second = tokio::time::timeout(TIMEOUT, second)
        .await
        .expect("the second handshake must not hang")
        .expect("the second handshake must succeed without 0-RTT");
    // The same wait as on the first connection, so that a ticket sent with the end of this
    // handshake would have reached the store before the count is read.
    let _second_control = server_control_stream(&second).await;
    assert_eq!(
        tickets.load(Ordering::Relaxed),
        0,
        "no ticket on the second connection either"
    );
}

/// A client endpoint that keeps session tickets and is willing to use them for early data, with a
/// count of the tickets that reach its store.
///
/// Not `common::client_endpoint`, because rustls leaves `enable_early_data` off and quinn sets it
/// only on the client configs it builds itself, so that client would never offer 0-RTT and would
/// agree with the server for the wrong reason.
fn resuming_client_endpoint(ca: &CertificateDer<'static>) -> (quicapi::Endpoint, Arc<AtomicUsize>) {
    let tickets = Arc::new(AtomicUsize::new(0));
    let store = Arc::new(CountingSessionStore {
        // rustls' own default size, and not a number to shrink for tidiness: its cache divides the
        // figure by the tickets it keeps per server and then evicts when the resulting deque is at
        // capacity, so a small size drops the very entry it has just stored and no resumption is
        // ever possible.
        inner: ClientSessionMemoryCache::new(256),
        tickets: tickets.clone(),
    });

    let mut crypto = rustls_client(&Offer::Plain, None, roots_of(ca), &["h3"]);
    crypto.resumption = Resumption::store(store);
    crypto.enable_early_data = true;

    (endpoint_from(crypto, None), tickets)
}

/// rustls' own in-memory session cache, with a count of the tickets that reach it.
///
/// Every method delegates; the count is the only thing added, and it is what the zero-RTT test
/// reads.
#[derive(Debug)]
struct CountingSessionStore {
    inner: ClientSessionMemoryCache,
    tickets: Arc<AtomicUsize>,
}

impl ClientSessionStore for CountingSessionStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        self.inner.set_tls12_session(server_name, value);
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.inner.remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        self.tickets.fetch_add(1, Ordering::Relaxed);
        self.inner.insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        self.inner.take_tls13_ticket(server_name)
    }
}

/// Carries packets one way only: client to `server`, and nothing back. Also returns how many
/// datagrams the server sent that were not carried.
///
/// The socket hears both ends — the client sends to it, and the server answers to it, since that is
/// the address its packets came from — so the direction is decided by who a packet came from.
async fn one_way_relay(server: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>) {
    let dropped = Arc::new(AtomicUsize::new(0));
    let count = dropped.clone();
    // The server's half of the handshake goes nowhere, which is what leaves it half-finished.
    let relay = udp_relay(server, move |leg, _| match leg {
        Leg::FromClient => Relayed::Forward,
        Leg::FromServer => {
            count.fetch_add(1, Ordering::Relaxed);
            Relayed::Drop
        }
    })
    .await;
    (relay.addr, dropped)
}

/// Carries the client's first flight to `server` and nothing after it, while carrying everything
/// the server sends back.
///
/// The first flight is two datagrams: the test client's ClientHello carries an X25519MLKEM768
/// share, which does not fit one Initial packet, and the server accepts no client whose ClientHello
/// is smaller (D137).
///
/// The asymmetry is the point. The client's Initial gets through, so the server builds a connection
/// and takes a slot for it; the client's Finished does not, so the server's handshake never
/// completes and the slot stays held. The other direction is left open because the client is the
/// observer here — a peer that cannot hear the server cannot report what the server did.
async fn deaf_after_the_first_flight(server: SocketAddr) -> SocketAddr {
    let mut forwarded = 0;
    udp_relay(server, move |leg, _| match leg {
        Leg::FromServer => Relayed::Forward,
        Leg::FromClient if forwarded < 2 => {
            forwarded += 1;
            Relayed::Forward
        }
        Leg::FromClient => Relayed::Drop,
    })
    .await
    .addr
}

/// Carries packets both ways between one client and `server`, counting the Retry packets the server
/// sends and the Initial datagrams the client sends without a token.
///
/// A Retry is the one server packet a test can recognise without any keys, which is what makes this
/// an on-wire observation rather than a reading of the server's own state — and it has to be
/// observed here, because quinn's client answers a Retry without telling the application anything
/// at all.
async fn retry_counting_relay(
    server: SocketAddr,
) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let retries = Arc::new(AtomicUsize::new(0));
    let unvalidated = Arc::new(AtomicUsize::new(0));
    let (retry_counter, unvalidated_counter) = (retries.clone(), unvalidated.clone());
    let relay = udp_relay(server, move |leg, datagram| {
        if leg == Leg::FromServer && is_retry(datagram) {
            retry_counter.fetch_add(1, Ordering::Relaxed);
        }
        if leg == Leg::FromClient && initial_token_length(datagram) == Some(0) {
            unvalidated_counter.fetch_add(1, Ordering::Relaxed);
        }
        Relayed::Forward
    })
    .await;
    (relay.addr, retries, unvalidated)
}

/// The Token Length of the QUIC version 1 Initial packet `datagram` starts with, or `None` when it
/// starts with anything else.
///
/// RFC 9000 §17.2.2 lays an Initial out as the first byte (`0b1100xxxx`: long header, fixed bit,
/// type 0), the version, the two connection IDs each behind a length byte, and then "Token Length
/// (i)", a variable-length integer whose two top bits give its size (§16).
fn initial_token_length(datagram: &[u8]) -> Option<u64> {
    if datagram.first()? & 0xf0 != 0xc0 || datagram.get(1..5)? != [0x00, 0x00, 0x00, 0x01] {
        return None;
    }
    let dcid_len = usize::from(*datagram.get(5)?);
    let scid_len = usize::from(*datagram.get(6 + dcid_len)?);
    let at = 7 + dcid_len + scid_len;
    let first = *datagram.get(at)?;
    let size = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for byte in datagram.get(at + 1..at + size)? {
        value = (value << 8) | u64::from(*byte);
    }
    Some(value)
}

/// Whether `datagram` starts with a QUIC version 1 Retry packet.
///
/// RFC 9000 §17.2.5 gives a Retry a long header — "Header Form (1) = 1, Fixed Bit (1) = 1, Long
/// Packet Type (2) = 3" — with four Unused bits below them, so the first byte is `0b1111xxxx`; the
/// version follows, and the type bits only mean what §17.2's Table 5 says they mean in version 1.
/// RFC 9000 §12.2 puts a Retry last in its datagram, and this server sends it alone, so the first
/// packet is the only one worth looking at.
fn is_retry(datagram: &[u8]) -> bool {
    matches!(datagram.first(), Some(first) if first & 0xf0 == 0xf0)
        && matches!(datagram.get(1..5), Some([0x00, 0x00, 0x00, 0x01]))
}

/// A burst of handshakes whose first flights take two datagrams each is accepted and authenticated
/// with no packet lost, so quinn's limits on what it holds for connection attempts the accept loop
/// has not taken (`UNACCEPTED_BUFFER`, `UNACCEPTED_BUFFER_TOTAL`, `UNACCEPTED_CONNECTIONS`) are not
/// set so low that they drop a datagram of an honest flight.
///
/// Each client's ClientHello carries an ML-KEM key share, so its first flight is two Initial
/// datagrams. The SNI gate is on without an ECH key, so it judges each first datagram on its own
/// and holds nothing. Each client sends through a relay of its own, which counts what it carries,
/// and the accept loop starts only once the relays have carried every datagram of every flight.
/// So quinn holds every attempt and the second datagram of each until the loop takes them. The
/// test fails if the flights have not gone out within a bound, rather than pass while quinn held
/// less. A datagram quinn dropped is one the client declares lost once its later packets are
/// acknowledged, and sends again: on the loopback nothing else loses a packet. The initial RTT of
/// 2 s keeps every client from sending its flight again before the loop starts.
///
/// 48 attempts and about 58 KB are far under the three limits. So this catches a limit set far too
/// low: under one datagram for an attempt, under about 58 KB in all, or under 48 attempts. It does
/// not test the margins of the limits, nor what quinn does at one, which
/// `quinn_drops_a_first_initial_past_max_incoming_without_an_answer` holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_first_flights_is_accepted_and_authenticated_with_no_packet_lost() {
    const CLIENTS: usize = 48;
    const FLIGHT: usize = 2;
    // The gate on, and the default policy, which refuses the loopback target `authenticate` names.
    let mut server = TestServer::bind_with("[security]\nexpected_sni = [\"localhost\"]\n").await;

    let carried = Arc::new(AtomicUsize::new(0));
    let mut burst = tokio::task::JoinSet::new();
    for _ in 0..CLIENTS {
        let counted = carried.clone();
        let relay = udp_relay(server.addr, move |leg, _| {
            if leg == Leg::FromClient {
                counted.fetch_add(1, Ordering::SeqCst);
            }
            Relayed::Forward
        })
        .await;
        let ca = server.ca.clone();
        burst.spawn(async move {
            let mut transport = quicapi::TransportConfig::default();
            transport.initial_rtt(Duration::from_secs(2));
            let endpoint = client_endpoint_with_transport(&ca, &["h3"], transport);
            let connection = finish_connect(&endpoint, relay.addr)
                .await
                .expect("the handshake");
            authenticate(&connection, None).await;
            (endpoint, connection, relay)
        });
    }
    // Every flight is carried within this on the loopback, well before any probe timeout.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while carried.load(Ordering::SeqCst) < CLIENTS * FLIGHT {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the relays carried {} datagrams of the {} in {CLIENTS} first flights before the \
             accept loop was to start",
            carried.load(Ordering::SeqCst),
            CLIENTS * FLIGHT,
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The relays send each datagram once they have counted it; this is time for quinn's endpoint
    // to read the last ones.
    tokio::time::sleep(Duration::from_millis(100)).await;
    server.serve();

    let mut done = Vec::new();
    while let Some(client) = burst.join_next().await {
        done.push(client.expect("a client of the burst"));
    }
    assert_eq!(done.len(), CLIENTS);
    for (_, connection, _) in &done {
        let stats = connection.stats();
        assert_eq!(
            stats.path.lost_packets, 0,
            "a client lost a packet of its handshake, so the server dropped a datagram of its \
             first flight: {stats:?}"
        );
    }
}

/// quinn drops a first Initial that arrives while it holds `max_incoming` attempts, and sends
/// nothing to its sender. `UNACCEPTED_CONNECTIONS` rests on this: passing it must draw no packet to
/// an address that has proved nothing (D106). quinn's documentation calls such an attempt refused,
/// so this pins what its code does, across quinn's updates.
///
/// The endpoint is quinn's own, because the server sets `max_incoming` from a constant. It holds at
/// most one attempt. Two clients' first flights are caught whole at a socket the clients take for
/// the server, and sent to the endpoint from one raw socket, the first client's before the
/// second's. Then the accept loop starts: it accepts an attempt and refuses any other. The first
/// client's attempt is accepted, and its answer to the raw socket is the control that this socket
/// sees what the endpoint sends. Nothing may come to the second client's Source Connection ID: an
/// endpoint that queued the attempt and refused it, or that answered at the limit, fails here.
#[tokio::test]
async fn quinn_drops_a_first_initial_past_max_incoming_without_an_answer() {
    let (server, ca) =
        server_endpoint_with(&["h3"], quicapi::TransportConfig::default(), |config| {
            config.max_incoming(1);
        });
    let server_addr = server.local_addr().expect("the endpoint's address");

    // The clients wait 60 s before they send anything again.
    let catcher = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind the catching socket");
    let mut transport = quicapi::TransportConfig::default();
    transport.initial_rtt(Duration::from_secs(20));
    let client = client_endpoint_with_transport(&ca, &["h3"], transport);
    let catching = catcher.local_addr().expect("the catching socket's address");
    let _first = client
        .connect(catching, "localhost")
        .expect("start the first handshake");
    let _second = client
        .connect(catching, "localhost")
        .expect("start the second handshake");

    // Each flight is one or two datagrams; both are on the loopback well within the quiet period.
    let mut flights: Vec<Flight> = Vec::new();
    let mut buffer = vec![0u8; 2048];
    while let Ok(Ok((read, _))) =
        tokio::time::timeout(Duration::from_millis(300), catcher.recv_from(&mut buffer)).await
    {
        let datagram = buffer[..read].to_vec();
        let (destination, source) = long_header_ids(&datagram).expect("a long-header Initial");
        match flights
            .iter_mut()
            .find(|flight| flight.destination == destination)
        {
            Some(flight) => flight.datagrams.push(datagram),
            None => flights.push(Flight {
                destination,
                source,
                datagrams: vec![datagram],
            }),
        }
    }
    assert_eq!(flights.len(), 2, "two first flights were caught");

    let raw = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind the raw socket");
    for flight in &flights {
        for datagram in &flight.datagrams {
            raw.send_to(datagram, server_addr)
                .await
                .expect("send a datagram of a first flight");
        }
    }
    // Time for the endpoint to read all of them before the accept loop starts.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let accept_loop = tokio::spawn(async move {
        let mut accepted = Vec::new();
        while let Some(incoming) = server.accept().await {
            if accepted.is_empty() {
                accepted.push(incoming.accept().expect("accept the first attempt"));
            } else {
                incoming.refuse();
            }
        }
    });

    let (first_source, second_source) = (&flights[0].source, &flights[1].source);
    let mut answered_first = false;
    while let Ok(Ok((read, _))) =
        tokio::time::timeout(Duration::from_secs(1), raw.recv_from(&mut buffer)).await
    {
        let Some((destination, _)) = long_header_ids(&buffer[..read]) else {
            continue;
        };
        assert_ne!(
            &destination, second_source,
            "the endpoint sent a packet to the attempt past `max_incoming`"
        );
        answered_first |= &destination == first_source;
    }
    assert!(
        answered_first,
        "the accepted attempt was answered, so this socket sees what the endpoint sends"
    );
    accept_loop.abort();
}

/// One client's first flight as it was caught: the connection IDs of its long header and its
/// datagrams.
struct Flight {
    destination: Vec<u8>,
    source: Vec<u8>,
    datagrams: Vec<Vec<u8>>,
}

/// The Destination and Source Connection IDs of a datagram that starts with a version 1 long
/// header.
fn long_header_ids(datagram: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if datagram.first()? & 0x80 == 0 || datagram.get(1..5)? != [0, 0, 0, 1] {
        return None;
    }
    let dcid_len = usize::from(*datagram.get(5)?);
    let dcid = datagram.get(6..6 + dcid_len)?.to_vec();
    let scid_len = usize::from(*datagram.get(6 + dcid_len)?);
    let scid = datagram
        .get(7 + dcid_len..7 + dcid_len + scid_len)?
        .to_vec();
    Some((dcid, scid))
}
