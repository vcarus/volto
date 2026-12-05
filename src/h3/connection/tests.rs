use super::*;
use bytes::{Bytes, BytesMut};

/// The peer writes the reason phrase of its CONNECTION_CLOSE, and the line
/// that reports the end of the datagram loop prints the error. A newline in
/// the phrase must not start a second line in the log.
#[test]
fn a_peer_close_reason_cannot_split_the_datagram_line() {
    let reason = Bytes::from_static(b"goodbye\nWARN forged line");
    let logged = crate::logfmt::captured("debug", || {
        datagrams_stopped(quicapi::application_closed(0x100, reason.clone()));
        datagrams_stopped(quicapi::transport_closed(
            quicapi::TransportErrorCode::NO_ERROR,
            reason,
        ));
    });
    assert_eq!(
        logged.lines().count(),
        2,
        "one line per call, whatever the peer wrote: {logged:?}"
    );
    assert!(
        logged
            .lines()
            .all(|line| line.contains("stopped reading QUIC datagrams")),
        "{logged:?}"
    );
}

/// The stream ids of client-initiated bidirectional streams are multiples
/// of four, so "the next one" is four past the last (RFC 9000 §2.1).
#[test]
fn the_goaway_identifier_is_the_first_request_not_served() {
    assert_eq!(REQUEST_STREAM_STEP, 4);
    assert_eq!(next_request_id(None), 0);
    assert_eq!(next_request_id(Some(0)), 4);
    assert_eq!(next_request_id(Some(16)), 20);
}

/// The identifier is written as a QUIC varint, so the arithmetic must stay
/// inside one however absurd the stream id it starts from. A saturating
/// `u64::MAX` would reach `put_varint`'s assertion instead of the wire.
#[test]
fn the_goaway_identifier_stays_inside_a_varint() {
    let max = crate::varint::VARINT_MAX;

    for last_accepted in [max - REQUEST_STREAM_STEP, max, u64::MAX] {
        let identifier = next_request_id(Some(last_accepted));
        assert!(
            identifier <= max,
            "{last_accepted} produced {identifier}, past the varint maximum"
        );
        // Encodable is the property that matters: this is the call
        // `shutdown` makes.
        let mut buf = BytesMut::new();
        put_varint(&mut buf, identifier);
    }

    assert_eq!(next_request_id(Some(max - REQUEST_STREAM_STEP)), max);
}

/// Two tasks can reach a violation at the same moment; only one of them
/// wins, and the winner has to be the one the close and the report agree
/// on.
#[test]
fn only_the_first_violation_is_kept_and_it_is_the_one_reported() {
    let shared = Shared::default();

    let first = Violation::connection(Code::H3_FRAME_UNEXPECTED, "the first one");
    let second = Violation::connection(Code::H3_ID_ERROR, "the second one");

    assert_eq!(shared.record(first.clone()), first);
    // The second caller is told what will actually be on the wire, not what
    // it asked for.
    let reported = shared.record(second);
    assert_eq!(reported, first);
    assert_eq!(reported.code(), Code::H3_FRAME_UNEXPECTED);
}

/// The usual case, and the one that must cost nothing: the frame was read
/// before the request asked.
#[tokio::test(start_paused = true)]
async fn settings_that_were_read_are_not_waited_for() {
    let shared = Shared::default();
    let start = tokio::time::Instant::now();
    let settings = shared.peer_settings(start + PEER_SETTINGS_WAIT);
    shared.settings_arrived(true);

    settings.read().await;

    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(settings.datagrams());
}

/// The case the wait exists for: the request is here first, and the frame
/// is read a moment later. The wait ends then and not at the bound, and
/// the flag already says what the frame said.
#[tokio::test(start_paused = true)]
async fn the_wait_ends_when_the_settings_are_read() {
    const LATER: Duration = Duration::from_millis(100);

    for datagrams in [true, false] {
        let shared = Arc::new(Shared::default());
        let start = tokio::time::Instant::now();
        let settings = shared.peer_settings(start + PEER_SETTINGS_WAIT);

        let reader = shared.clone();
        tokio::spawn(async move {
            tokio::time::sleep(LATER).await;
            reader.settings_arrived(datagrams);
        });
        settings.read().await;

        assert_eq!(start.elapsed(), LATER, "datagrams: {datagrams}");
        assert_eq!(settings.datagrams(), datagrams);
    }
}

/// A peer that sends no SETTINGS holds a request until the bound and no
/// longer, and the request is then served without datagrams.
#[tokio::test(start_paused = true)]
async fn the_wait_ends_at_the_bound() {
    let shared = Shared::default();
    let start = tokio::time::Instant::now();
    let settings = shared.peer_settings(start + PEER_SETTINGS_WAIT);

    settings.read().await;

    assert_eq!(start.elapsed(), PEER_SETTINGS_WAIT);
    assert!(!settings.datagrams());
}

/// The bound runs from the handshake, so a request that arrives after it
/// does not wait: a peer that never sends SETTINGS pays once per
/// connection and not once per session.
#[tokio::test(start_paused = true)]
async fn a_request_after_the_bound_does_not_wait() {
    let shared = Shared::default();
    let settings = shared.peer_settings(tokio::time::Instant::now() + PEER_SETTINGS_WAIT);
    tokio::time::sleep(PEER_SETTINGS_WAIT * 2).await;

    let asked = tokio::time::Instant::now();
    settings.read().await;

    assert_eq!(asked.elapsed(), Duration::ZERO);
}

/// The connection ending ends the wait: nothing will read the frame.
#[tokio::test(start_paused = true)]
async fn the_wait_ends_with_the_connection() {
    let shared = Shared::default();
    let start = tokio::time::Instant::now();
    let settings = shared.peer_settings(start + PEER_SETTINGS_WAIT);
    drop(shared);

    settings.read().await;

    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// A quiet close after a violation reports the violation, as every other
/// close for a reason of this endpoint's own does.
///
/// The violation closed the connection first, and the quiet close graded
/// as routine would otherwise hide it from the closing log line.
#[tokio::test]
async fn a_quiet_close_does_not_hide_an_earlier_violation() {
    let (_client, server) = crate::quic::tests::default_loopback_pair().await;
    let handle = Handle::for_tests(server.clone());
    let uni = || async { server.open_uni().await.expect("open a stream") };
    let connection = Connection {
        handle,
        control: uni().await,
        _qpack: [uni().await, uni().await],
        peer: tokio::spawn(async {}),
        settings_wait_until: tokio::time::Instant::now(),
        last_accepted: None,
        going_away: None,
    };

    let _ = connection.handle.fail(Violation::connection(
        Code::H3_FRAME_UNEXPECTED,
        "a frame the peer may not send",
    ));
    let ConnectionError::Local(reported) = connection.close_quietly("idle") else {
        panic!("the connection was closed by this endpoint");
    };
    assert_eq!(reported.code(), Code::H3_FRAME_UNEXPECTED, "{reported}");
}

/// A GOAWAY write that fails because a violation already closed the
/// connection reports that violation, and not quinn's "closed".
#[tokio::test]
async fn a_goaway_after_a_violation_reports_the_violation() {
    let (_client, server) = crate::quic::tests::default_loopback_pair().await;
    let handle = Handle::for_tests(server.clone());
    let uni = || async { server.open_uni().await.expect("open a stream") };
    let mut connection = Connection {
        handle,
        control: uni().await,
        _qpack: [uni().await, uni().await],
        peer: tokio::spawn(async {}),
        settings_wait_until: tokio::time::Instant::now(),
        last_accepted: None,
        going_away: None,
    };

    let _ = connection.handle.fail(Violation::connection(
        Code::H3_FRAME_UNEXPECTED,
        "a frame the peer may not send",
    ));
    let Err(ConnectionError::Local(reported)) = connection.shutdown().await else {
        panic!("the GOAWAY write must fail with this endpoint's violation");
    };
    assert_eq!(reported.code(), Code::H3_FRAME_UNEXPECTED, "{reported}");
}

/// A close for a reason of this endpoint's own is the reason reported, even
/// when a task finds a violation afterwards.
///
/// After a local close quinn still hands out stream data it had buffered,
/// so a request stream can find a connection-level violation in it and
/// call [`Handle::fail`]. The connection's error, which the closing log
/// line prints, must still name the close that went out.
#[tokio::test]
async fn a_close_for_a_reason_of_our_own_is_not_renamed_by_a_later_violation() {
    let (client, server) = crate::quic::tests::default_loopback_pair().await;
    let handle = Handle::for_tests(server);

    let _ = handle.close_for(
        Code::H3_REQUEST_REJECTED,
        "too many authentication failures",
    );
    let _ = handle.fail(Violation::connection(
        Code::H3_FRAME_UNEXPECTED,
        "a frame found later in buffered data",
    ));

    let ConnectionError::Local(reported) =
        handle.interpret(quicapi::ConnectionError::LocallyClosed)
    else {
        panic!("the connection was closed by this endpoint");
    };
    assert_eq!(reported.code(), Code::H3_REQUEST_REJECTED, "{reported}");

    // The wire carries the code and the reason phrase as they were given.
    let closed = tokio::time::timeout(Duration::from_secs(5), client.closed())
        .await
        .expect("the client must see the close");
    let quicapi::ConnectionError::ApplicationClosed(close) = closed else {
        panic!("expected an application close, got {closed}");
    };
    assert_eq!(close.error_code.into_inner(), 0x10b);
    assert_eq!(&close.reason[..], b"too many authentication failures");
}

/// One poll of [`serve_peer`] routes at most one cooperative budget of
/// datagrams, however many the peer has queued, and then returns `Pending`.
///
/// A task that the loop wakes waits in the worker's LIFO slot, which no
/// other worker takes from, until the loop returns `Pending`. So without
/// this bound a peer that keeps datagrams queued keeps that task from
/// running.
#[tokio::test]
async fn one_poll_of_the_datagram_loop_routes_at_most_one_budget() {
    // tokio 1.54's `Budget::initial()`: what a task may consume per poll.
    const TOKIO_BUDGET: u64 = 128;
    // Several budgets' worth, and far under the 1.25 MB quinn's default
    // `datagram_receive_buffer_size` holds: 512 datagrams of 3 bytes.
    const SENT: u64 = 4 * TOKIO_BUDGET;

    let (client, server) = crate::quic::tests::default_loopback_pair().await;

    // Quarter Stream ID 0, Context ID 1, one byte of payload. The router
    // drops an unknown Context ID and counts it, so the count of drops is
    // the count of datagrams routed.
    for _ in 0..SENT {
        client
            .send_datagram(Bytes::from_static(&[0x00, 0x01, 0xff]))
            .expect("queue a datagram");
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while server.stats().frame_rx.datagram < SENT {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("every datagram must reach the server");

    let routed = Arc::new(AtomicU64::new(0));
    let handle = Handle {
        quic: server.clone(),
        idle: Duration::from_secs(5),
        send_window: 10_000_000,
        shared: Arc::new(Shared {
            router: Arc::new(Router::new(routed.clone())),
            ..Shared::default()
        }),
    };

    // Inside a task of its own, so the poll runs with a whole budget, as
    // the spawned `serve_peer` does.
    let (first, after_first, second, after_second) = tokio::spawn(async move {
        let mut peer = std::pin::pin!(serve_peer(handle, std::future::pending()));

        let first = std::future::poll_fn(|cx| std::task::Poll::Ready(peer.as_mut().poll(cx))).await;
        let after_first = routed.load(Ordering::Relaxed);
        // A new poll of this task starts with a new budget.
        tokio::task::yield_now().await;
        let second =
            std::future::poll_fn(|cx| std::task::Poll::Ready(peer.as_mut().poll(cx))).await;
        let after_second = routed.load(Ordering::Relaxed);
        (first, after_first, second, after_second)
    })
    .await
    .expect("the polling task");

    assert!(first.is_pending() && second.is_pending());
    assert!(
        after_first > 0,
        "the first poll must route something, or the bound proves nothing"
    );
    assert!(
        after_first <= TOKIO_BUDGET,
        "one poll routed {after_first} of {SENT} queued datagrams"
    );
    assert!(
        after_second > after_first && after_second - after_first <= TOKIO_BUDGET,
        "the second poll must route more, within one budget: {after_first} then {after_second}"
    );
}
