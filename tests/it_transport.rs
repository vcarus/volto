//! The QUIC transport parameters a running server applies: the configured idle
//! timeout, its reload to new connections only, and the stream allowance and
//! receive window that authentication raises. `src/quic/transport/tests.rs`
//! asserts the values in `TransportConfig`; these tests assert what reaches the wire.
//!
//! The reload matters for operations: `docs/deployment.md` tells an operator to
//! lower `keep_alive_interval` when the relay's conntrack timeout is shorter
//! than the default, and `docs/configuration.md` says a reload carries it to
//! new connections.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its
// allow: the transport numbers are ones this file writes out itself.
#![allow(clippy::as_conversions)]

mod common;

use std::assert_matches;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use common::rawstream::{
    FRAME_DATA, FRAME_HEADERS, H3_REQUEST_CANCELLED, connect_headers_frame, read_frame, status_of,
    stays_open,
};
use common::{
    ALLOW_PRIVATE, H3Client, IMPATIENT, RFC_ORDER, TIMEOUT, TestServer, auth_section,
    client_endpoint_with_transport, connect_quic, finish_connect, open_tcp_tunnel, read_at_least,
    spawn_echo_target,
};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use volto::quicapi;
use volto::varint;

/// The longest a connection idle under the configured one second may take to
/// close: the timeout and 750 ms of slack. quinn waits at least three probe
/// timeouts, which on loopback are milliseconds. Twenty runs of each test below
/// on the dev host, with the load average between 20 and 55, closed 9 to 30 ms
/// after the second, so the slack is over twenty times the largest margin seen.
///
/// Under 2 s on purpose: the server's own deadline closes a connection that
/// sends no request two idle timeouts after its handshake, so an idle timeout
/// of twice the configured one is already caught by the kind of the close. An
/// idle timeout between the two is caught only here.
const IDLE_CLOSE_WITHIN: Duration = Duration::from_millis(1_750);

/// The configured idle timeout is the one that applies.
///
/// Asserting both bounds matters: closing within [`IDLE_CLOSE_WITHIN`] proves
/// the value is not quinn's 30s default or our 60s one, and taking about a
/// second proves it closed on the timeout rather than failing outright. The
/// kind of the close tells the transport's timer from the server's own
/// deadline on a connection that sends no request, which is two idle
/// timeouts.
#[tokio::test]
async fn an_idle_connection_is_closed_after_the_configured_timeout() {
    let server = TestServer::start_with(&format!("{IMPATIENT}{ALLOW_PRIVATE}")).await;
    let client = H3Client::connect(&server).await;

    let start = Instant::now();
    let error = tokio::time::timeout(TIMEOUT, client.quic.closed())
        .await
        .expect("a 1s idle timeout must close the connection well within 10s");

    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(750),
        "closed after {elapsed:?}, which is too fast to be the 1s idle timeout: {error}"
    );
    assert!(
        elapsed < IDLE_CLOSE_WITHIN,
        "closed after {elapsed:?}, which is too slow to be the 1s idle timeout: {error}"
    );
    assert_matches!(
        error,
        quicapi::ConnectionError::TimedOut,
        "expected an idle timeout, got {error}"
    );
}

/// A reload carries transport parameters to new connections — and leaves the ones
/// already negotiated alone, because QUIC cannot renegotiate them mid-connection.
#[tokio::test]
async fn reloading_changes_the_transport_parameters_for_new_connections() {
    // Starts with the defaults: a 60s idle timeout and keep-alives on.
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let patient = H3Client::connect(&server).await;

    server.rewrite_config(&format!("{IMPATIENT}{ALLOW_PRIVATE}"));
    server.reload().expect("the reload must apply");

    // A connection accepted after the reload gets the new timeout.
    let impatient = H3Client::connect(&server).await;
    let start = Instant::now();
    let error = tokio::time::timeout(TIMEOUT, impatient.quic.closed())
        .await
        .expect("the reloaded idle timeout must apply to new connections");
    let elapsed = start.elapsed();
    assert!(
        (Duration::from_millis(750)..IDLE_CLOSE_WITHIN).contains(&elapsed),
        "closed after {elapsed:?}, which is not the 1s idle timeout: {error}"
    );
    // The server also closes a connection that sends no request within two
    // idle timeouts, from the same configured value, so only the kind of the
    // close says the transport's own timer ended it.
    assert_matches!(
        error,
        quicapi::ConnectionError::TimedOut,
        "expected an idle timeout, got {error}"
    );

    // The connection that predates the reload kept the 60s timeout it negotiated,
    // so it is still up even though the impatient one has already gone.
    stays_open(
        &patient.quic,
        Duration::from_millis(200),
        "an established connection must keep the transport parameters it negotiated",
    )
    .await;
}

// ---------------------------------------------------------------------------
// The bidirectional stream allowance
// ---------------------------------------------------------------------------

/// Request streams a peer may have open at once before it has authenticated.
///
/// Stated here rather than imported from `quic::INITIAL_BIDI_STREAMS`, for the
/// reason every other on-wire number in this suite is spelled out: a test that
/// took the server's own constant would agree with it whatever it held, and
/// what is under test is the number that reaches the wire.
const INITIAL_STREAMS: usize = 16;

/// What `[limits] max_streams_bidi` is set to below, and so what a connection
/// past the credentials check is worth.
///
/// Neither 16 nor a power of two nor the shipped default, so that a raise to
/// *this* number cannot be confused with a raise to something else — or with no
/// clamp having been applied in the first place.
const CONFIGURED_STREAMS: usize = 24;

/// A peer that has not authenticated gets the clamp, not `max_streams_bidi`.
///
/// The configured allowance is what a connection is worth once a request on it
/// has passed the credentials check; what the transport parameters advertise at
/// the handshake is a small fixed allowance, so a peer that has proved nothing
/// cannot open a thousand request streams and draw a refusal on each. With the
/// clamp gone this connection would be granted all 1024 and the seventeenth
/// below would open at once.
///
/// Credentials are configured and never sent, so nothing here can lift it.
#[tokio::test]
async fn an_unauthenticated_connection_is_held_to_the_initial_stream_allowance() {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_streams_bidi = 1024\n{}",
        auth_section(&[("user1", "s3cret")])
    ))
    .await;
    let (_endpoint, connection) = connect_quic(&server).await;

    // Every one of them granted, and without a wait: the clamp is an allowance,
    // not a rationing of the first request.
    let mut streams = Vec::new();
    for n in 0..INITIAL_STREAMS {
        let (mut send, recv) = tokio::time::timeout(TIMEOUT, connection.open_bi())
            .await
            .unwrap_or_else(|_| panic!("request stream {n} of the initial allowance was refused"))
            .expect("open a request stream");

        // A byte apiece, so the streams exist in the server's stream table and
        // not only in this client's bookkeeping -- it is the server freeing
        // them that returns the credit the last block waits for. One byte is
        // not a frame header, let alone a request, so none of them can
        // authenticate.
        send.write_all(&[0x01])
            .await
            .expect("send a byte of a request");
        streams.push((send, recv));
    }

    // The seventeenth is not refused, it is not granted: there is no credit for
    // it, so it never leaves this client's stack. That is backpressure --
    // STREAMS_BLOCKED, RFC 9000 §4.6 -- and not an error, so the connection is
    // untouched by it.
    assert!(
        tokio::time::timeout(Duration::from_millis(500), connection.open_bi())
            .await
            .is_err(),
        "a request stream past the initial allowance must not be granted before \
         authentication"
    );
    assert!(
        connection.close_reason().is_none(),
        "asking for one stream too many is not a protocol violation"
    );

    // And the allowance bounds streams open at once rather than streams opened
    // ever: giving all sixteen back buys sixteen more, with nothing having
    // authenticated in between. All sixteen rather than one, because quinn
    // announces a raised limit only once an eighth of the window has come back
    // -- which is a detail of when credit is announced and not of whether it is
    // returned, and pinning it here would be pinning quinn rather than this
    // server.
    //
    // Reset rather than dropped: a dropped `SendStream` *finishes* the stream,
    // and a request that ends part-way through a frame is a connection error
    // (H3_FRAME_ERROR) rather than a stream that was given back.
    for (send, _) in &mut streams {
        send.reset(quicapi::VarInt::from_u32(H3_REQUEST_CANCELLED as u32))
            .expect("abandon a request stream");
    }
    drop(streams);

    for n in 0..INITIAL_STREAMS {
        tokio::time::timeout(TIMEOUT, connection.open_bi())
            .await
            .unwrap_or_else(|_| {
                panic!("a closed request stream must return its credit: stream {n} never came back")
            })
            .expect("open a request stream");
    }
}

/// The first request to authenticate raises the allowance to the configured
/// one, for the life of the connection.
///
/// Twenty-four tunnels open at once on a connection whose handshake advertised
/// sixteen: the first CONNECT is what buys the other eight, and it buys them
/// before it has opened a socket, so a client that fires a burst waits at most
/// the round trip it was already waiting for its first answer.
///
/// The count is the configured value exactly, and the assertion has both edges.
/// Reaching twenty-four proves the raise happened at all; a twenty-fifth being
/// refused proves it went to `[limits] max_streams_bidi` rather than to some
/// other number that merely happens to be larger than the clamp.
///
/// No `[auth]` users, so the first completed request is what gets past the door
/// -- the same door, and the same moment, as a server that checks credentials.
#[tokio::test(flavor = "multi_thread")]
async fn authenticating_raises_the_stream_allowance_to_the_configured_one() {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_streams_bidi = {CONFIGURED_STREAMS}\n{ALLOW_PRIVATE}"
    ))
    .await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut tunnels = Vec::new();
    for n in 0..CONFIGURED_STREAMS {
        let tunnel = tokio::time::timeout(
            TIMEOUT,
            open_tcp_tunnel(&mut client, &target.to_string()),
        )
        .await
        .unwrap_or_else(|_| {
            panic!(
                "tunnel {n} was never granted a request stream: the allowance was not raised \
                     past the {INITIAL_STREAMS} an unauthenticated connection gets"
            )
        });
        tunnels.push(tunnel);
    }

    // Held open, not opened and closed in turn: what is measured is
    // concurrency, and a connection that opened them one at a time would need
    // an allowance of one.
    for (n, tunnel) in tunnels.iter_mut().enumerate() {
        let payload = format!("tunnel-{n:02}");
        tunnel
            .send_data(bytes::Bytes::from(payload.clone()))
            .await
            .expect("send through a tunnel");
        assert_eq!(
            read_at_least(tunnel, payload.len()).await,
            payload.as_bytes(),
            "tunnel {n} must still be carrying traffic while the other {} are open",
            CONFIGURED_STREAMS - 1
        );
    }

    // The raise is to the configured allowance and stops there.
    assert!(
        tokio::time::timeout(
            Duration::from_millis(500),
            open_tcp_tunnel(&mut client, &target.to_string())
        )
        .await
        .is_err(),
        "authentication must raise the allowance to limits.max_streams_bidi, not past it"
    );
}

// ---------------------------------------------------------------------------
// The connection receive window
// ---------------------------------------------------------------------------

/// What a connection that has not authenticated may make the server hold in
/// stream data that nothing reads, summed over all of its streams.
///
/// Spelled out rather than imported, for the reason [`INITIAL_STREAMS`] is.
const INITIAL_RECEIVE_WINDOW: u64 = 1024 * 1024;

/// How often [`fill_unread`] reads the client's frame counts while a write
/// waits.
///
/// Only the polling interval: the fill ends on what the counts say, never on
/// how long a write has waited.
const BLOCKED_POLL: Duration = Duration::from_millis(10);

/// Writes on `streams`, opening more of them, until the server's connection
/// credit is spent, and returns the bytes it accepted.
///
/// The end is the client's own DATA_BLOCKED frame. Its QUIC stack sends one
/// when the data it has sent on all streams equals the connection limit the
/// server granted, and once per limit value, so a rise in the count it reports
/// means the credit is spent, and a slow server cannot be mistaken for it.
///
//= https://www.rfc-editor.org/rfc/rfc9000#section-19.12
//# A sender SHOULD send a DATA_BLOCKED frame (type=0x14) when it wishes
//# to send data but is unable to do so due to connection-level flow
//# control; see Section 4.
///
/// A STREAM_DATA_BLOCKED is a stream's own window spent, and the fill moves to
/// a fresh stream. Each stream's window is 2 MiB, so with the connection's at
/// 1 MiB that does not happen, but it keeps the fill from reading a full
/// stream as a full connection.
async fn fill_unread(
    connection: &quicapi::Connection,
    streams: &mut Vec<quicapi::SendStream>,
) -> u64 {
    let chunk = vec![0u8; 64 * 1024];
    let mut accepted = 0;
    let credit_spent_before = connection.stats().frame_tx.data_blocked;

    tokio::time::timeout(TIMEOUT, async {
        loop {
            let (send, _recv) = connection.open_bi().await.expect("open a stream");
            streams.push(send);
            let send = streams.last_mut().expect("the stream just opened");
            let stream_full_before = connection.stats().frame_tx.stream_data_blocked;

            loop {
                tokio::select! {
                    written = send.write(&chunk) => {
                        accepted += written.expect("the server must not refuse the stream") as u64;
                    }
                    () = tokio::time::sleep(BLOCKED_POLL) => {
                        let sent = connection.stats().frame_tx;
                        if sent.data_blocked > credit_spent_before {
                            return;
                        }
                        if sent.stream_data_blocked > stream_full_before {
                            break;
                        }
                    }
                }
            }
        }
    })
    .await
    .expect("the client must report the connection credit spent");

    accepted
}

/// A peer that has proved nothing cannot make the server hold more than
/// 1 MiB of stream data it cannot read (R6-M1).
///
/// The review's form of the attack withholds the first byte of each stream,
/// so that quinn holds everything after the gap and the HTTP/3 layer can read
/// none of it. quinn's client sends a stream in order and cannot leave a gap,
/// so this peer reaches the same state another way: it grants the server no
/// unidirectional streams, the server's HTTP/3 handshake waits to open its
/// control stream, and no request stream is accepted while it waits. Every
/// byte sent on a request stream in that time is held unread, which is the
/// state the gap produces, for up to one idle timeout.
///
/// With the 16 MiB window applied from the handshake this peer was accepted
/// 16 MiB, and 256 of it, the default `max_connections`, 4 GiB.
#[tokio::test]
async fn an_unauthenticated_peer_cannot_make_the_server_hold_more_than_the_initial_window() {
    let server = TestServer::start_with(&auth_section(&[("user1", "s3cret")])).await;

    let mut transport = quicapi::TransportConfig::default();
    transport.max_concurrent_uni_streams(0u32.into());
    let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], transport);
    let connection = finish_connect(&endpoint, server.addr)
        .await
        .expect("handshake");

    let mut streams = Vec::new();
    let held = fill_unread(&connection, &mut streams).await;
    assert_eq!(
        held, INITIAL_RECEIVE_WINDOW,
        "an unauthenticated connection must be held to 1 MiB of unread stream data"
    );
    assert!(
        connection.close_reason().is_none(),
        "running out of credit is backpressure, not an error"
    );
}

/// The raise reaches the client by the time the first answer does.
///
/// The raise is made when the first request authenticates, before its name is
/// resolved. quinn queues a MAX_DATA frame and wakes the connection, so the
/// frame leaves on the next packet, no later than the one carrying the 200. A
/// client that counts no MAX_DATA when it reads the 200 would be uploading on
/// the 1 MiB window until the tunnel's reads returned credit. The value of the
/// raise is what `quic::transport`'s own tests assert; this one asserts its
/// timing on the wire.
///
/// No `[auth]` users, so the first completed request is what authenticates,
/// the same moment as on a server that checks credentials.
#[tokio::test(flavor = "multi_thread")]
async fn the_window_raise_reaches_the_client_with_the_first_answer() {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    assert_eq!(
        client.quic.stats().frame_rx.max_data,
        0,
        "nothing before the first request should have raised the window"
    );

    let _tunnel = open_tcp_tunnel(&mut client, &target.to_string()).await;
    assert!(
        client.quic.stats().frame_rx.max_data >= 1,
        "the raise must have reached the client by the time the 200 did"
    );
}

// ---------------------------------------------------------------------------
// A request stream before its CONNECT completes
// ---------------------------------------------------------------------------

/// What one request stream may make the server hold in stream data it has not
/// read: quinn's per-stream receive window, `quic::STREAM_RECEIVE_WINDOW`.
///
/// Spelled out rather than imported, for the reason [`INITIAL_STREAMS`] is.
const STREAM_RECEIVE_WINDOW: u64 = 2 * 1024 * 1024;

/// Arms an address that black-holes SYNs: a listener with the smallest backlog,
/// whose accept queue is filled and never drained, so the kernel drops further
/// SYNs and a connect to it neither completes nor fails.
///
/// The same arrangement as `it_tcp`'s, which says more about it. Returns the
/// address and what must stay alive for it to keep black-holing; `None` means
/// this kernel refuses rather than drops, and the caller skips.
async fn arm_a_blackholed_address() -> Option<(SocketAddr, Vec<TcpStream>, TcpListener)> {
    let socket = TcpSocket::new_v4().ok()?;
    socket
        .bind("127.0.0.1:0".parse().expect("bind address"))
        .ok()?;
    let listener = socket.listen(1).ok()?;
    let addr = listener.local_addr().ok()?;

    let mut holding = Vec::new();
    for _ in 0..20 {
        match tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
            Ok(Ok(held)) => holding.push(held),
            Ok(Err(_)) => break,
            Err(_) => return Some((addr, holding, listener)),
        }
    }

    eprintln!(
        "skipping: this kernel does not drop SYNs for a full accept queue, so no black-holed \
         address can be arranged"
    );
    None
}

/// DATA that arrives behind a CONNECT is not read until the CONNECT completes,
/// so it costs the server no more than the stream's receive window (D112).
///
/// The request stream reads one chunk at a time until its request is read, and
/// nothing reads it again until `Stream::split` hands it to the tunnel, which
/// happens only once the target has connected. Here the target never connects:
/// its SYNs are dropped, so the request waits out `connect_timeout` and is
/// answered 504 in RFC 9114 §4.4's order, and the split never happens.
/// Meanwhile the client streams a body far larger than the stream window.
///
/// What it is allowed to send is the signal. Bytes the server read off the
/// stream would be credited back to the client in MAX_STREAM_DATA frames, and
/// bytes it held would be the bytes it read. So a request path that read ahead
/// before the split, whether it kept the bytes or dropped them, lets the client
/// send past the window, and one that does not keeps it at the window, with
/// quinn holding what arrived. quinn credits read bytes back once they add up
/// to an eighth of the window, so a read-ahead smaller than 256 KiB is not
/// seen here; it would also hold no more than quinn would have held for it. The client's own STREAM_DATA_BLOCKED, sent when
/// it has used all the credit it was given, proves the window was reached
/// before the answer arrived, so the bound is not met merely by sending little.
#[tokio::test(flavor = "multi_thread")]
async fn data_behind_a_connect_is_not_read_before_the_connect_completes() {
    /// The body the client offers, four stream windows: what it may send of it
    /// is what the server grants.
    const OFFERED: u64 = 4 * STREAM_RECEIVE_WINDOW;

    let Some((blackhole, _holding, _listener)) = arm_a_blackholed_address().await else {
        return;
    };
    let server = TestServer::start_with(&format!(
        "[limits]\nconnect_timeout = 3\n{RFC_ORDER}{ALLOW_PRIVATE}"
    ))
    .await;
    let (_endpoint, connection) = connect_quic(&server).await;
    let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");

    // The CONNECT and the header of one DATA frame that declares the whole
    // body, so everything after it is payload the server could only read.
    let mut opening = BytesMut::from(&connect_headers_frame(&blackhole.to_string())[..]);
    varint::put_varint(&mut opening, FRAME_DATA);
    varint::put_varint(&mut opening, OFFERED);
    let sent = Arc::new(AtomicU64::new(opening.len() as u64));
    let window_reached_before = connection.stats().frame_tx.stream_data_blocked;

    // Writes until the body is out or the stream is stopped, counting what the
    // client's flow control lets through.
    let writer = tokio::spawn({
        let sent = Arc::clone(&sent);
        async move {
            if send.write_all(&opening).await.is_err() {
                return send;
            }
            let chunk = vec![0x5a; 64 * 1024];
            let mut offered = 0;
            while offered < OFFERED {
                match send.write(&chunk).await {
                    Ok(written) => {
                        offered += written as u64;
                        sent.fetch_add(written as u64, Ordering::Relaxed);
                    }
                    Err(_) => break,
                }
            }
            send
        }
    });

    let (frame_type, payload) = read_frame(&mut recv).await;
    let allowed = sent.load(Ordering::Relaxed);
    let window_reached = connection.stats().frame_tx.stream_data_blocked > window_reached_before;
    writer.abort();

    assert_eq!(frame_type, FRAME_HEADERS, "a response begins with HEADERS");
    assert_eq!(
        status_of(&payload),
        "504",
        "the target never connects, so the request is answered when the connect budget ends"
    );
    assert!(
        allowed <= STREAM_RECEIVE_WINDOW,
        "the client was let send {allowed} bytes on a stream whose CONNECT never completed, \
         past the {STREAM_RECEIVE_WINDOW}-byte window: the server read the body before the split"
    );
    assert!(
        window_reached,
        "the client sent {allowed} bytes and never used up its stream credit before the answer, \
         so this measures nothing"
    );
}
