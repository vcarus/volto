//! CONNECT-UDP tunnels (RFC 9298) over QUIC datagrams.

mod common;

use std::collections::HashMap;
use std::panic::Location;
use std::time::Duration;

use bytes::Bytes;
use common::h3client::{ends_cleanly, ends_with_reset, stops_with_no_error_at_once};
use common::rawstream::{
    FRAME_DATA, FRAME_HEADERS, H3_DATAGRAM_ERROR, H3_MESSAGE_ERROR, H3_REQUEST_CANCELLED,
    connect_udp_headers_frame, frame, read_frame, status_of, withheld_200_is_reset,
};
use common::{
    ALLOW_PRIVATE, H3Client, IMPATIENT, TIMEOUT, TestServer, closed_udp_address,
    connect_udp_request, counted_at_least, open_udp_session, open_udp_session_to, respond_to,
    send_udp_payload, spawn_bursting_udp_target, spawn_flooding_udp_target,
    spawn_pushing_udp_target, spawn_silent_udp_target, spawn_tagged_udp_target,
    spawn_udp_echo_target, spawn_udp_target, udp_round_trip,
};
use volto::datagram;
use volto::h3api::{FieldValue, Method, Request, Status};
use volto::quicapi;
use volto::varint;

/// Reads datagrams until one arrives for `quarter_stream_id`, returning its payload.
///
/// Datagrams for other sessions are put aside rather than discarded so a caller interleaving
/// several sessions does not lose data. That putting-aside is the whole reason this exists: a test
/// with one session in flight uses `common::udp_round_trip`, which reads one datagram and asserts
/// it came back on the session it was sent on.
///
/// Shaped as D66 asks, so a datagram that never arrives names the test that waited for it.
#[track_caller]
fn recv_payload_for<'a>(
    quic: &'a quicapi::Connection,
    quarter_stream_id: u64,
    pending: &'a mut HashMap<u64, Vec<Bytes>>,
) -> impl Future<Output = Bytes> + 'a {
    recv_payload_for_at(quic, quarter_stream_id, pending, Location::caller())
}

/// The body behind [`recv_payload_for`], with `caller` already captured.
async fn recv_payload_for_at(
    quic: &quicapi::Connection,
    quarter_stream_id: u64,
    pending: &mut HashMap<u64, Vec<Bytes>>,
    caller: &'static Location<'static>,
) -> Bytes {
    if let Some(queued) = pending.get_mut(&quarter_stream_id)
        && !queued.is_empty()
    {
        return queued.remove(0);
    }

    loop {
        let decoded = common::read_datagram(quic, caller).await;

        if decoded.quarter_stream_id == quarter_stream_id {
            return decoded.payload;
        }

        pending
            .entry(decoded.quarter_stream_id)
            .or_default()
            .push(decoded.payload);
    }
}

/// How many rounds [`no_cross_talk_in_rounds`] sends, as the interop baselines do: a routing fault
/// that shows only on a session's second or later packet needs more than one.
const ROUNDS: u8 = 4;

/// Sends [`ROUNDS`] rounds of one payload per session and asserts that each came back from that
/// session's own target, under its own Quarter Stream ID, and once.
///
/// `sessions` pairs the tag each session's target puts in front of its reply
/// (`spawn_tagged_udp_target`) with the session's Quarter Stream ID. Each round sends on every
/// session before it reads any, so the replies are in flight together and a routing mistake cannot
/// be masked by serialisation. The round number travels in the payload, so a reply left over from
/// an earlier round, or copied into another session, does not match the reply the session waits
/// for. After the last round no reply may be left over or arrive late.
#[track_caller]
fn no_cross_talk_in_rounds<'a>(
    quic: &'a quicapi::Connection,
    sessions: &'a [(u8, u64)],
) -> impl Future<Output = ()> + 'a {
    let caller = Location::caller();
    async move {
        let mut pending = HashMap::new();
        for round in 0..ROUNDS {
            for (tag, qsid) in sessions {
                quic.send_datagram(datagram::encode_udp_payload(*qsid, &[*tag, round, 0xaa]))
                    .unwrap_or_else(|error| {
                        panic!("at {caller}: round {round}: the datagram was not queued: {error}")
                    });
            }

            for (tag, qsid) in sessions {
                let payload = recv_payload_for_at(quic, *qsid, &mut pending, caller).await;
                assert_eq!(
                    &payload[..],
                    &[*tag, *tag, round, 0xaa],
                    "at {caller}: round {round}: session {qsid} received another session's data"
                );
            }
        }

        // The replies above must be the only ones. A routing mistake that copies a datagram into a
        // second session, rather than moving it there, leaves the copy put aside in `pending` or
        // still in flight once that session's own reply has been read.
        let strays: Vec<_> = pending
            .iter()
            .filter(|(_, queued)| !queued.is_empty())
            .collect();
        assert!(
            strays.is_empty(),
            "at {caller}: datagrams arrived beyond each session's one reply a round: {strays:?}"
        );
        let late = tokio::time::timeout(Duration::from_millis(300), quic.read_datagram()).await;
        assert!(
            late.is_err(),
            "at {caller}: a datagram arrived after every session had its last reply: {late:?}"
        );
    }
}

#[tokio::test]
async fn forwards_udp_payloads_to_a_target_and_back() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    let echoed = udp_round_trip(&client, qsid, b"hello udp").await;
    assert_eq!(&echoed[..], b"hello udp");
}

/// The regression that guards against the `h3-datagram` #340 class of bug: several sessions on one
/// QUIC connection must each reach their own target.
///
/// Every target tags its reply, so a misrouted datagram shows up as the wrong tag rather than as a
/// silent pass.
///
/// Twenty rather than a handful, for two reasons. A routing mistake that is off by a small amount,
/// or that folds several sessions onto one bucket, has more room to show itself across twenty
/// adjacent Quarter Stream IDs than across four. And twenty request streams is past what an
/// unauthenticated connection may hold at once (`quic::INITIAL_BIDI_STREAMS`), so this now also
/// carries the routing half of the stream allowance being raised on authentication: were it not,
/// the sessions past the sixteenth would never open at all.
#[tokio::test]
async fn concurrent_sessions_do_not_cross_talk() {
    /// Enough sessions to be past the pre-authentication allowance, and a distinct byte for each of
    /// them.
    const SESSIONS: u8 = 20;

    let server = TestServer::start().await;
    let mut client = H3Client::connect(&server).await;

    let mut sessions = Vec::new();
    for tag in 1..=SESSIONS {
        let target = spawn_tagged_udp_target(tag).await;
        let (qsid, stream) = open_udp_session(&mut client, &server, target).await;
        sessions.push((tag, qsid, stream));
    }

    // Distinct Quarter Stream IDs are the whole point: the bug this guards against encoded every
    // session as zero.
    let ids: std::collections::HashSet<u64> = sessions.iter().map(|(_, qsid, _)| *qsid).collect();
    assert_eq!(
        ids.len(),
        sessions.len(),
        "sessions must have distinct QSIDs"
    );

    // Four rounds, each sending on every session before reading anything, and no reply left over or
    // late after the last (`no_cross_talk_in_rounds`).
    let tagged: Vec<(u8, u64)> = sessions
        .iter()
        .map(|(tag, qsid, _)| (*tag, *qsid))
        .collect();
    no_cross_talk_in_rounds(&client.quic, &tagged).await;
}

/// [`concurrent_sessions_do_not_cross_talk`] with every request sent before any response is read.
///
/// The baseline opens each session and waits for its 200 before it sends the next request, so the
/// server claims the Quarter Stream IDs in ascending order. Here the twenty request tasks run at
/// once, so the claims arrive in whatever order the tasks reach them.
///
/// It cannot wait forever on itself. The requests past the sixteenth wait in `open_bi` for stream
/// credit, and the server grants it when it authenticates the first request
/// (`Context::mark_authenticated`), which needs nothing from this client but the request. The
/// sixteen responses already sent wait on their streams until they are read.
#[tokio::test]
async fn sessions_requested_together_do_not_cross_talk() {
    /// Past the pre-authentication allowance, as in the baseline.
    const SESSIONS: u8 = 20;

    let server = TestServer::start().await;
    let mut client = H3Client::connect(&server).await;

    let mut requested = Vec::new();
    for tag in 1..=SESSIONS {
        let target = spawn_tagged_udp_target(tag).await;
        let request = connect_udp_request(server.addr, "127.0.0.1", target.port());
        let stream = tokio::time::timeout(TIMEOUT, client.send.send_request(request))
            .await
            .unwrap_or_else(|_| panic!("request {tag} was not sent within {TIMEOUT:?}"))
            .unwrap_or_else(|error| panic!("request {tag} failed: {error:?}"));
        requested.push((tag, target, stream));
    }

    let mut sessions = Vec::new();
    for (tag, target, mut stream) in requested {
        let response = tokio::time::timeout(TIMEOUT, stream.recv_response())
            .await
            .unwrap_or_else(|_| panic!("no response to request {tag} within {TIMEOUT:?}"))
            .unwrap_or_else(|error| panic!("the response to request {tag} failed: {error:?}"));
        common::assert_session_accepted(&response, "127.0.0.1", target.port(), Location::caller());
        sessions.push((tag, datagram::quarter_stream_id(stream.id()), stream));
    }

    let ids: std::collections::HashSet<u64> = sessions.iter().map(|(_, qsid, _)| *qsid).collect();
    assert_eq!(
        ids.len(),
        sessions.len(),
        "sessions must have distinct QSIDs"
    );

    let tagged: Vec<(u8, u64)> = sessions
        .iter()
        .map(|(tag, qsid, _)| (*tag, *qsid))
        .collect();
    no_cross_talk_in_rounds(&client.quic, &tagged).await;
}

/// [`concurrent_sessions_do_not_cross_talk`] on Quarter Stream IDs either side of 64, where the
/// variable-length integer that carries one grows from one byte to two (RFC 9000 §16).
///
/// The baseline's sessions sit on IDs 0 to 19 and never leave the one-byte form. Here refused
/// requests use up stream IDs first, each answered 400 at once as in
/// `refuses_an_invalid_port_in_the_template`, so the twenty sessions sit on IDs 54 to 73: ten that
/// take one byte and ten that take two. The interop baseline
/// `TestSessionsPastQuarterStreamID64DoNotCrossTalk` reaches two-byte IDs the same way, with all of
/// its sessions past the boundary.
#[tokio::test]
async fn sessions_either_side_of_a_two_byte_quarter_stream_id_do_not_cross_talk() {
    /// The smallest Quarter Stream ID that takes two bytes on the wire.
    const TWO_BYTES: u64 = 64;
    /// Requests refused first, so the sessions start ten IDs below the boundary.
    const REFUSED: u64 = TWO_BYTES - 10;
    const SESSIONS: u8 = 20;

    let server = TestServer::start().await;
    let mut client = H3Client::connect(&server).await;

    for _ in 0..REFUSED {
        let response = respond_to(
            &mut client,
            connect_udp_request(server.addr, "127.0.0.1", 0),
        )
        .await;
        assert_eq!(response.status, Status::BAD_REQUEST);
    }

    let mut sessions = Vec::new();
    for tag in 1..=SESSIONS {
        let target = spawn_tagged_udp_target(tag).await;
        let (qsid, stream) = open_udp_session(&mut client, &server, target).await;
        sessions.push((tag, qsid, stream));
    }

    // Client request streams are numbered in order from 0, so the IDs follow the refusals without a
    // gap.
    let ids: Vec<u64> = sessions.iter().map(|(_, qsid, _)| *qsid).collect();
    let expected: Vec<u64> = (REFUSED..REFUSED + u64::from(SESSIONS)).collect();
    assert_eq!(
        ids, expected,
        "the sessions must sit on the IDs after the refused requests"
    );
    assert!(
        ids.iter().any(|id| *id < TWO_BYTES) && ids.iter().any(|id| *id >= TWO_BYTES),
        "the sessions must straddle the two-byte boundary: {ids:?}"
    );

    let tagged: Vec<(u8, u64)> = sessions
        .iter()
        .map(|(tag, qsid, _)| (*tag, *qsid))
        .collect();
    no_cross_talk_in_rounds(&client.quic, &tagged).await;
}

/// A session must survive a datagram carrying an unknown context id.
///
/// RFC 9298 §5 says the receiver "SHALL either drop that datagram silently or buffer it
/// temporarily", and this server drops it. Killing the session instead would be a denial-of-service
/// handed to the peer.
#[tokio::test]
async fn unknown_context_ids_are_dropped_without_ending_the_session() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    // Context 9 is not one we registered.
    client
        .quic
        .send_datagram(datagram::encode(qsid, 9, b"ignore me"))
        .expect("send datagram");

    // The session still works.
    let echoed = udp_round_trip(&client, qsid, b"still here").await;
    assert_eq!(&echoed[..], b"still here");
}

/// A datagram for a Quarter Stream ID with no session must be dropped, not treated as a connection
/// error.
///
/// `qsid + 4242` is above every ID claimed so far, so the router holds the datagram for
/// `EARLY_DATAGRAM_HOLD` before it discards it: the path reached here is the hold. The plain drop,
/// for an ID below the highest claim, is reached by `closing_the_request_stream_ends_the_session`
/// and `a_reset_request_stream_ends_its_session`.
#[tokio::test]
async fn datagrams_for_unknown_sessions_are_dropped() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    send_udp_payload(&client.quic, qsid + 4242, b"nowhere");

    let echoed = udp_round_trip(&client, qsid, b"somewhere").await;
    assert_eq!(&echoed[..], b"somewhere");
}

/// The log the test below reads: the debug line a claim writes when it takes held datagrams,
/// through [`common::SharedBuffer::shared`].
const HELD_LOG_FILTER: &str = "volto::h3::handle=debug";

/// A datagram that reaches the server before the request stream it names is held and delivered once
/// the session claims it (D114).
///
/// Sent once and never repeated, so the echo can only come from the held copy, and exactly one echo
/// comes back: a held datagram is delivered once.
///
/// The pause between the datagram and the request is what puts the datagram first. The client
/// cannot see when the server routes a datagram, so the test reads the server's debug line for the
/// claim, found by this client's address: `released=1` says the claim took the datagram from the
/// hold. On a machine slow enough that the stream is claimed first, the test fails there rather
/// than passing on the ordinary path. The pause is well inside `EARLY_DATAGRAM_HOLD`, so the
/// datagram is still held when the session claims its Quarter Stream ID.
#[tokio::test]
async fn a_datagram_sent_before_its_request_reaches_the_target() {
    let log = common::SharedBuffer::shared(HELD_LOG_FILTER);
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let mark = log.mark();

    // The first request stream on a fresh connection is stream 0, and so Quarter Stream ID 0.
    send_udp_payload(&client.quic, 0, b"early");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;
    assert_eq!(qsid, 0, "the session is the connection's first request");

    let answer = common::recv_datagram(&client.quic).await;
    assert_eq!(answer.quarter_stream_id, qsid);
    assert_eq!(
        &answer.payload[..],
        b"early",
        "the datagram sent before the request must reach the target"
    );
    let held = log
        .wait_for_own_line(
            mark,
            client.local_addr(),
            &["delivering datagrams that arrived before their session"],
        )
        .await;
    assert!(
        held.trim_end().ends_with("quarter_stream_id=0 released=1"),
        "the claim must take the one held datagram: {held}"
    );
    let again = tokio::time::timeout(Duration::from_millis(300), client.quic.read_datagram()).await;
    assert!(
        again.is_err(),
        "the held datagram was delivered more than once: {again:?}"
    );

    let echoed = udp_round_trip(&client, qsid, b"later").await;
    assert_eq!(&echoed[..], b"later");
}

/// The order an Apple relay client uses: the request, then at once a datagram for it, before any
/// answer has come back (D114).
///
/// The datagram can reach the router before the request has been decoded and authenticated, so it
/// can arrive before the session has claimed its Quarter Stream ID even though it was sent after
/// the request.
#[tokio::test]
async fn a_datagram_sent_right_after_its_request_reaches_the_target() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let request = connect_udp_request(server.addr, &target.ip().to_string(), target.port());
    let mut stream = tokio::time::timeout(TIMEOUT, client.send.send_request(request))
        .await
        .expect("the request is sent in time")
        .expect("the request is sent");
    let qsid = datagram::quarter_stream_id(stream.id());
    send_udp_payload(&client.quic, qsid, b"with the request");

    let response = tokio::time::timeout(TIMEOUT, stream.recv_response())
        .await
        .expect("the response arrives in time")
        .expect("the response arrives");
    assert_eq!(response.status, Status::OK);

    let answer = common::recv_datagram(&client.quic).await;
    assert_eq!(answer.quarter_stream_id, qsid);
    assert_eq!(
        &answer.payload[..],
        b"with the request",
        "the datagram sent with the request must reach the target"
    );
}

/// A flood of datagrams at one live session costs datagrams, not the session.
///
/// The session's inbound queue is bounded (`INBOUND_QUEUE_DEPTH` in `src/h3/router.rs`) and
/// overflow is dropped rather than buffered or blocked on, so a peer sending faster than the target
/// drains can lose packets -- UDP's own promise -- but must not be able to grow the server's
/// memory, stall the routing task, or take the session down. Which packets drop is scheduling, so
/// nothing here counts them: what is pinned is that the session answers again once the flood stops,
/// on the same connection, with no close of any kind. The unclaimed-id mirror of this flood (a peer
/// filling its allowance with misses) has no queue to overflow -- those datagrams are dropped at
/// the routing table, or held a few at a time for a session that may still claim them (D114) --
/// which is why this test aims at a live session and the drop tests above aim past one.
#[tokio::test]
async fn a_datagram_flood_at_a_live_session_is_survived() {
    /// Well past `INBOUND_QUEUE_DEPTH` (64), so the overflow path is really entered rather than the
    /// queue merely filling.
    const FLOOD: usize = 1024;

    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    // Nothing is read while the flood is queued: reading would drain the client's half and pace the
    // server's, and the case is the unpaced one.
    for _ in 0..FLOOD {
        send_udp_payload(&client.quic, qsid, b"flood");
    }

    // The probe is retried rather than trusted: a probe that lands while the queue is still full is
    // dropped exactly as the flood's own overflow was, and that drop is correct behaviour, not a
    // failure. What would fail this test is the session never answering again -- a routing task
    // that deadlocked, a queue that jammed shut -- which no number of retries inside the deadline
    // would paper over.
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    'probing: loop {
        send_udp_payload(&client.quic, qsid, b"probe");

        let window = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            let Ok(read) = tokio::time::timeout_at(window, client.quic.read_datagram()).await
            else {
                break;
            };
            let raw = read.expect("the connection must survive the flood");
            let decoded = datagram::decode(raw).expect("server datagrams must be well formed");
            assert_eq!(
                decoded.quarter_stream_id, qsid,
                "every answer belongs to the flooded session; there is no other"
            );
            if &decoded.payload[..] == b"probe" {
                break 'probing;
            }
        }

        assert!(
            tokio::time::Instant::now() < deadline,
            "the session never answered once the flood stopped"
        );
    }

    assert!(
        client.quic.close_reason().is_none(),
        "a flood is met with drops, never with a close"
    );
}

/// Packets a target sends back to back all reach the client, in order.
///
/// The session takes up to 32 packets that are already readable per wake rather than one, so this
/// is the shape that exercises the bursts: a hundred numbered replies to one request, sent from a
/// thread with nothing between them, so they queue on the proxy's socket.
#[tokio::test]
async fn packets_a_target_sends_back_to_back_all_reach_the_client_in_order() {
    const REPLIES: u32 = 100;

    let server = TestServer::start().await;
    let target = spawn_bursting_udp_target(REPLIES, 200).await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;
    send_udp_payload(&client.quic, qsid, b"go");

    for nth in 0..REPLIES {
        let decoded = common::recv_datagram(&client.quic).await;
        assert_eq!(decoded.quarter_stream_id, qsid);
        assert_eq!(decoded.payload.len(), 200, "reply {nth} arrived whole");
        assert_eq!(
            decoded.payload[..4],
            nth.to_be_bytes(),
            "reply {nth} out of order or lost"
        );
    }
}

/// Payloads a client sends back to back all reach the target, in order.
///
/// The mirror of the test above: the session forwards up to 32 payloads that are already queued per
/// wake. Fewer than the 64 the inbound queue holds and the default unanswered budget allows, so
/// none of them may be dropped, and numbered, so the echoes show the order the target saw.
#[tokio::test]
async fn payloads_a_client_sends_back_to_back_all_reach_the_target_in_order() {
    const PAYLOADS: u8 = 48;

    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;
    for nth in 0..PAYLOADS {
        send_udp_payload(&client.quic, qsid, &[b'n', nth]);
    }

    for nth in 0..PAYLOADS {
        let decoded = common::recv_datagram(&client.quic).await;
        assert_eq!(decoded.quarter_stream_id, qsid);
        assert_eq!(
            &decoded.payload[..],
            &[b'n', nth],
            "echo {nth} out of order or lost"
        );
    }

    // A burst ends when a source has nothing more ready, and that is not the end of the session.
    assert_eq!(
        &udp_round_trip(&client, qsid, b"still open").await[..],
        b"still open"
    );
}

/// RFC 9297 §2.1: "The largest legal QUIC stream ID value is 2^62-1, so the largest legal value of
/// the Quarter Stream ID field is 2^60-1. Receipt of an HTTP/3 Datagram that includes a larger
/// value MUST be treated as an HTTP/3 connection error of type H3_DATAGRAM_ERROR (0x33)."
///
/// Not the same condition as the test above: a value in range that no session owns is a legitimate
/// drop, while one out of range cannot name a stream at all. Both the first illegal value and the
/// largest a varint can carry are tried, since only the boundary distinguishes the two rules.
#[tokio::test]
async fn an_out_of_range_quarter_stream_id_closes_the_connection() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;

    for quarter_stream_id in [datagram::MAX_QUARTER_STREAM_ID + 1, varint::VARINT_MAX] {
        let mut client = H3Client::connect(&server).await;

        // With a live session on the connection: the datagram must take the whole connection down
        // regardless of what else is running on it.
        let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;
        assert!(qsid <= datagram::MAX_QUARTER_STREAM_ID, "a real session id");

        client
            .quic
            .send_datagram(datagram::encode(quarter_stream_id, 0, b"out of range"))
            .expect("send datagram");

        assert_eq!(
            common::rawstream::application_close(&client.quic, TIMEOUT)
                .await
                .0,
            H3_DATAGRAM_ERROR,
            "quarter stream id {quarter_stream_id} must close the connection"
        );
    }
}

/// RFC 9297 §2.1: "Receipt of a QUIC DATAGRAM frame whose payload is too short to allow parsing the
/// Quarter Stream ID field MUST be treated as an HTTP/3 connection error of type H3_DATAGRAM_ERROR
/// (0x33)."
///
/// Two shapes of "too short": nothing at all, and a first byte announcing an eight-byte varint that
/// never arrives.
#[tokio::test]
async fn a_datagram_without_a_quarter_stream_id_closes_the_connection() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;

    for payload in [Bytes::new(), Bytes::from_static(&[0xc0])] {
        let mut client = H3Client::connect(&server).await;
        let (_qsid, _stream) = open_udp_session(&mut client, &server, target).await;

        client
            .quic
            .send_datagram(payload.clone())
            .expect("send datagram");

        assert_eq!(
            common::rawstream::application_close(&client.quic, TIMEOUT)
                .await
                .0,
            H3_DATAGRAM_ERROR,
            "a {}-byte datagram must close the connection",
            payload.len()
        );
    }
}

/// The other side of the same coin: a datagram whose Quarter Stream ID parses but whose Context ID
/// does not is **dropped**, and the session survives.
///
/// RFC 9297 §2.1 states its two connection errors about the Quarter Stream ID field only, and RFC
/// 9298 §5 says nothing about a truncated Context ID — so escalating this one would let any peer
/// kill every session on a connection with a single one-byte datagram.
#[tokio::test]
async fn a_truncated_context_id_is_dropped_without_closing_the_connection() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    // A well-formed Quarter Stream ID and nothing after it.
    let mut truncated = bytes::BytesMut::new();
    varint::put_varint(&mut truncated, qsid);
    client
        .quic
        .send_datagram(truncated.freeze())
        .expect("send datagram");

    // The connection is still usable and so is the session.
    let echoed = udp_round_trip(&client, qsid, b"still routed").await;
    assert_eq!(&echoed[..], b"still routed");
}

#[tokio::test]
async fn refuses_a_path_that_is_not_the_connect_udp_template() {
    let server = TestServer::start().await;
    let mut client = H3Client::connect(&server).await;

    let mut request = Request::new(Method::Connect);
    request.scheme = Some("https".into());
    request.authority = Some(server.addr.to_string().into());
    request.path = Some("/not-masque/1.2.3.4/53/".into());
    request.protocol = Some(common::CONNECT_UDP.into());

    let response = respond_to(&mut client, request).await;

    assert_eq!(response.status, Status::BAD_REQUEST);
}

#[tokio::test]
async fn refuses_an_invalid_port_in_the_template() {
    let server = TestServer::start().await;
    let mut client = H3Client::connect(&server).await;

    let response = respond_to(
        &mut client,
        connect_udp_request(server.addr, "127.0.0.1", 0),
    )
    .await;

    assert_eq!(response.status, Status::BAD_REQUEST);
}

/// A bracket that is not the enclosing pair is not part of a host.
///
/// RFC 9298 §3 writes an IPv6 literal bare and the bracketed form is accepted only as a courtesy,
/// so a bracket left over once that pair comes off is syntax this template has no use for.
/// `it_tcp::refuses_an_authority_with_a_stray_bracket` pins the same answer on the other route.
#[tokio::test]
async fn refuses_a_target_host_with_a_stray_bracket() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    // The same target the tunnel would otherwise have reached, so what is under test is the bracket
    // and nothing about the destination.
    let response = respond_to(
        &mut client,
        connect_udp_request(server.addr, "127.0.0.1]", target.port()),
    )
    .await;

    assert_eq!(
        response.status,
        Status::BAD_REQUEST,
        "a host with a stray bracket is not the host without it"
    );
}

/// A session ends when the client closes the request stream (RFC 9298 §3.1).
///
/// Observable from outside: once the session is gone its Quarter Stream ID no longer routes, so
/// packets sent afterwards get no reply.
#[tokio::test]
async fn closing_the_request_stream_ends_the_session() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;

    // Confirm it works before closing it.
    assert_eq!(
        &udp_round_trip(&client, qsid, b"before").await[..],
        b"before"
    );

    stream.finish().expect("finish the request stream");

    // Waited on rather than slept through: RFC 9298 §3.1 pairs the two ends of the request stream,
    // so the server finishing its own half is the observable event that says the session loop
    // returned -- which is what the silence below depends on. A fixed sleep only guesses at it.
    ends_cleanly(&mut stream, "the closed session").await;

    // And now nothing is routed any more.
    send_udp_payload(&client.quic, qsid, b"after");

    let stray = tokio::time::timeout(Duration::from_millis(500), client.quic.read_datagram()).await;
    assert!(
        stray.is_err(),
        "a closed session must not forward datagrams any more"
    );
}

/// The other way a session ends: the client resets the request stream instead of finishing it.
///
/// The same requirement as the test above, RFC 9298 §3.1 tying a session's life to its request
/// stream, reached by the client's other gesture. The read fails with `RemoteTerminate`, and the
/// session ends the way a FIN ends it: it stops the request direction and finishes its own, so the
/// client sees a clean end. Making that error arm continue does not keep the session alive, because
/// the next read reports the end of the stream. The `DatagramReceiver` goes with the session (D79).
///
/// The second session is the other half of the assertion, and the half nothing else covers: a reset
/// in the middle of one session must cost nothing outside it, and the new session's answers must
/// come back under the new session's id. The tagged targets are what would catch an answer routed
/// under the old one. Whether the router released the old id is not observable here, because a
/// datagram for a dead session is dropped either way; the router's unit tests pin the release.
#[tokio::test]
async fn a_reset_request_stream_ends_its_session() {
    let server = TestServer::start().await;
    let abandoned_target = spawn_tagged_udp_target(1).await;
    let live_target = spawn_tagged_udp_target(2).await;
    let mut client = H3Client::connect(&server).await;

    let (abandoned, mut stream) = open_udp_session(&mut client, &server, abandoned_target).await;

    // Confirm it works before abandoning it, or the silence below would prove nothing at all.
    let mut pending = HashMap::new();
    send_udp_payload(&client.quic, abandoned, b"live");
    assert_eq!(
        &recv_payload_for(&client.quic, abandoned, &mut pending).await[..],
        b"\x01live"
    );

    // A RESET_STREAM and nothing else. The stream is kept rather than dropped, because dropping it
    // would add a STOP_SENDING, so the read error is the only thing the session is told. The
    // server's end of the stream says the session loop has returned.
    stream.stop_stream(volto::h3api::Code::H3_REQUEST_CANCELLED);
    ends_cleanly(&mut stream, "the reset session").await;

    // Nothing outside the abandoned session was disturbed: a new one opens and answers under its
    // own id.
    let (live, _live_stream) = open_udp_session(&mut client, &server, live_target).await;
    assert_ne!(live, abandoned, "quinn does not reuse a stream id");
    send_udp_payload(&client.quic, live, b"still here");
    assert_eq!(
        &recv_payload_for(&client.quic, live, &mut pending).await[..],
        b"\x02still here"
    );

    // And the abandoned id routes nowhere.
    send_udp_payload(&client.quic, abandoned, b"after");
    let stray = tokio::time::timeout(Duration::from_millis(500), client.quic.read_datagram()).await;
    assert!(
        stray.is_err(),
        "a session its client reset must not forward datagrams any more"
    );
}

/// A zero-length UDP payload is legitimate and must survive the round trip.
#[tokio::test]
async fn empty_payloads_are_forwarded() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    let echoed = udp_round_trip(&client, qsid, b"").await;
    assert!(echoed.is_empty(), "expected an empty payload back");
}

/// With QUIC datagrams unavailable, the session must still work over DATAGRAM capsules on the
/// request stream.
///
/// The client never advertises `SETTINGS_H3_DATAGRAM`, so RFC 9297 §2.1.1 bars the datagram path in
/// both directions and everything has to travel as capsules.
#[tokio::test]
async fn capsules_carry_payloads_when_datagrams_are_unavailable() {
    use volto::capsule::{self, CapsuleDecoder};

    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect_without_datagrams(&server).await;

    let (_, mut stream) = open_udp_session(&mut client, &server, target).await;

    // Send the UDP payload as a DATAGRAM capsule, split across two writes to exercise reassembly on
    // the server side.
    let encoded = capsule::encode_datagram(0, b"over capsules");
    let split = encoded.len() / 2;
    stream
        .send_data(encoded.slice(..split))
        .await
        .expect("send first half");
    stream
        .send_data(encoded.slice(split..))
        .await
        .expect("send second half");

    // The reply comes back as a capsule too, since datagrams are unavailable.
    let mut decoder = CapsuleDecoder::new();
    let payload = loop {
        if let Some(payload) = common::next_udp_payload(&mut decoder) {
            break payload;
        }

        let chunk = tokio::time::timeout(TIMEOUT, stream.recv_data())
            .await
            .expect("a capsule arrived")
            .expect("read succeeded")
            .expect("the stream must not end before the reply");

        decoder.push(Bytes::copy_from_slice(bytes::Buf::chunk(&chunk)));
    };

    assert_eq!(&payload[..], b"over capsules");
}

/// A capsule sequence that stops half-way through is a malformed message.
#[tokio::test]
async fn a_truncated_capsule_is_rejected() {
    use volto::capsule;

    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (_, mut stream) = open_udp_session(&mut client, &server, target).await;

    // Half a capsule, then end the stream.
    let encoded = capsule::encode_datagram(0, b"incomplete");
    stream
        .send_data(encoded.slice(..encoded.len() - 4))
        .await
        .expect("send a partial capsule");
    stream.finish().expect("finish mid-capsule");

    // The server must reset the stream rather than treat this as a clean close.
    ends_with_reset(
        &mut stream,
        H3_MESSAGE_ERROR,
        "the truncated capsule stream",
    )
    .await;
}

/// A DATAGRAM capsule declaring more bytes than a UDP payload can hold breaks this server's own
/// bound, and gets H3_DATAGRAM_ERROR (0x33), which RFC 9297 §5.2 registers for a "Datagram or
/// Capsule Protocol parse error".
///
/// The pair to [`a_truncated_capsule_is_rejected`] and
/// [`a_datagram_capsule_without_a_context_id_is_a_malformed_message`], which RFC 9297 §3.3 makes
/// malformed messages and which get H3_MESSAGE_ERROR (0x10e). Asserting them side by side keeps the
/// codes from collapsing into one the next time this path is touched.
#[tokio::test]
async fn an_oversized_datagram_capsule_is_reset_as_a_parse_error() {
    use volto::capsule;

    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (_, mut stream) = open_udp_session(&mut client, &server, target).await;

    // Only the header: the decoder rejects the declared length before it waits for a single byte of
    // the value, which is the point — buffering 64 KiB to find out it was never valid is exactly
    // what the limit prevents.
    let mut wire = bytes::BytesMut::new();
    varint::put_varint(&mut wire, capsule::CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut wire, capsule::MAX_DATAGRAM_CAPSULE_VALUE + 1);
    stream
        .send_data(wire.freeze())
        .await
        .expect("send an oversized capsule header");

    ends_with_reset(
        &mut stream,
        H3_DATAGRAM_ERROR,
        "the oversized capsule stream",
    )
    .await;
}

/// A DATAGRAM capsule whose value ends before its Context ID is a malformed message, and the stream
/// is reset with H3_MESSAGE_ERROR.
///
/// RFC 9297 §3.3: "a Capsule payload that terminates before the end of the identified fields MUST
/// be treated as it if were a malformed or incomplete message", and RFC 9114 §4.1.2: "Malformed
/// requests or responses that are detected MUST be treated as a stream error of type
/// H3_MESSAGE_ERROR."
#[tokio::test]
async fn a_datagram_capsule_without_a_context_id_is_a_malformed_message() {
    use volto::capsule;

    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (_, mut stream) = open_udp_session(&mut client, &server, target).await;

    // Type DATAGRAM, length 0: the value holds no Context ID.
    let mut wire = bytes::BytesMut::new();
    varint::put_varint(&mut wire, capsule::CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut wire, 0);
    stream
        .send_data(wire.freeze())
        .await
        .expect("send an empty DATAGRAM capsule");

    ends_with_reset(
        &mut stream,
        H3_MESSAGE_ERROR,
        "the malformed capsule stream",
    )
    .await;
}

/// The boundary of the size rule the session applies to what a client sends.
///
/// `MAX_UDP_PAYLOAD` is the largest payload a UDP datagram can carry, so a context-0 payload of
/// exactly that many bytes is one this proxy has to forward; a longer one could not be a UDP
/// datagram at all, which is the malformation the session is aborted for. The two sides of that
/// rule are one byte apart and nothing pinned which side the boundary value itself falls on.
///
/// The target socket refuses this payload — an IPv4 datagram has room for fewer bytes than an HTTP
/// datagram may carry — and RFC 9298 §5 makes a payload the link cannot take a discard rather than
/// a fault, so a session that judged the size correctly is still there afterwards. The second
/// capsule is what shows it: the stream is ordered, so it is forwarded only after the first was
/// judged.
///
/// So what this pins is that the boundary value is not an abort. Whether it was forwarded is not
/// observable here: the target socket refuses it either way, so a session that dropped it silently
/// would pass too. Making the forward observable needs a target that can receive 65527 bytes in one
/// datagram, which IPv4 cannot and the macOS default send buffer does not allow over IPv6.
#[tokio::test]
async fn a_payload_at_the_maximum_size_does_not_abort_the_session() {
    use volto::capsule;

    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;

    // An order of magnitude past any QUIC datagram, so the capsule stream is the only way a payload
    // this size can arrive at all.
    let at_the_limit = vec![0x5c; datagram::MAX_UDP_PAYLOAD];
    stream
        .send_data(capsule::encode_datagram(
            datagram::CONTEXT_ID_UDP_PAYLOAD,
            &at_the_limit,
        ))
        .await
        .expect("send a payload of exactly the maximum size");
    stream
        .send_data(capsule::encode_datagram(
            datagram::CONTEXT_ID_UDP_PAYLOAD,
            b"still open",
        ))
        .await
        .expect("send the payload that answers whether the session survived");

    let mut pending = HashMap::new();
    let echoed = recv_payload_for(&client.quic, qsid, &mut pending).await;
    assert_eq!(
        &echoed[..],
        b"still open",
        "a payload of exactly the maximum size must not abort the session"
    );
}

/// The other side of the boundary above: a payload one byte past the largest a UDP datagram can
/// carry aborts the session, through the real server, and the connection carries on.
///
/// RFC 9298 §5: "An endpoint that receives an HTTP Datagram using Context ID zero whose UDP
/// Proxying Payload field is longer than 65527 MUST abort the corresponding stream." The size is
/// the literal 65528 rather than `datagram::MAX_UDP_PAYLOAD + 1`, so this test pins the number the
/// server uses as well as its side of the boundary. The unit test
/// `an_oversized_capsule_payload_aborts_the_session` checks the reset and the STOP_SENDING on a
/// bare session; this one adds the connection surviving and a second session on it.
#[tokio::test]
async fn a_payload_one_past_the_maximum_aborts_the_session() {
    use volto::capsule;

    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (_, mut stream) = open_udp_session(&mut client, &server, target).await;
    let stopped = stream.stopped();

    let past_the_limit = vec![0x5c; 65528];
    stream
        .send_data(capsule::encode_datagram(
            datagram::CONTEXT_ID_UDP_PAYLOAD,
            &past_the_limit,
        ))
        .await
        .expect("send a payload one byte past the maximum size");

    ends_with_reset(&mut stream, H3_DATAGRAM_ERROR, "the oversized session").await;
    let stopped = tokio::time::timeout(TIMEOUT, stopped)
        .await
        .expect("the server must stop the client's half of the aborted session")
        .expect("a STOP_SENDING, not a stream that ended");
    assert_eq!(
        stopped.map(quicapi::VarInt::into_inner),
        Some(H3_DATAGRAM_ERROR),
        "the abort covers both directions of the request stream"
    );

    // One malformed session is a stream error, not a connection error.
    let echo = spawn_udp_echo_target().await;
    let (qsid, _second) = open_udp_session(&mut client, &server, echo).await;
    let echoed = udp_round_trip(&client, qsid, b"after the abort").await;
    assert_eq!(&echoed[..], b"after the abort");
}

/// A session accepted and closed on the spot asks the client to stop sending with H3_NO_ERROR, at
/// once, on the CONNECT-UDP path as much as on the TCP one (`stops_with_no_error_at_once` says why
/// both halves matter).
///
/// Both callers of the close share one helper, so this is the same wire behaviour `it_policy` pins
/// for a CONNECT. It is checked here because a CONNECT-UDP session reaches it through a different
/// route (the RFC 9298 path template, and a 200 that has to carry the capsule protocol field) and
/// could regress on its own.
#[tokio::test]
async fn a_session_closed_on_the_spot_stops_the_client_with_no_error() {
    let server = TestServer::start().await;
    let mut client = H3Client::connect(&server).await;

    let (_, mut stream) = open_udp_session_to(&mut client, &server, "0.0.0.0", 443).await;

    stops_with_no_error_at_once(&mut stream).await;
}

/// An unknown capsule type must be skipped, leaving the session usable.
#[tokio::test]
async fn unknown_capsule_types_are_skipped() {
    use volto::capsule;

    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;

    // An unknown capsule type, followed by a real one on the same stream. Encoded with the varint
    // codec rather than by hand: 0x41 written as a raw byte would be read as the *first byte of a
    // two-byte varint*, which is a different capsule type entirely.
    let mut wire = bytes::BytesMut::new();
    varint::put_varint(&mut wire, 0x41); // an unknown capsule type
    varint::put_varint(&mut wire, 3); // its value length
    wire.extend_from_slice(b"xyz");
    wire.extend_from_slice(&capsule::encode_datagram(0, b"after unknown"));
    stream
        .send_data(wire.freeze())
        .await
        .expect("send capsules");

    // The payload after the unknown capsule still reaches the target, and the reply arrives as a
    // datagram since this client does support them.
    let mut pending = HashMap::new();
    let echoed = recv_payload_for(&client.quic, qsid, &mut pending).await;
    assert_eq!(&echoed[..], b"after unknown");
}

/// A target packet too large for a QUIC datagram is dropped, not downgraded.
///
/// RFC 9298 §6.1 says a proxy SHOULD NOT fall back to a capsule here: doing so would silently turn
/// a lossy flow into a reliable, head-of-line blocked one. The session must survive the drop: the
/// same session carries the next reply.
#[tokio::test]
async fn oversized_target_packets_are_dropped_not_sent_as_capsules() {
    let server = TestServer::start().await;
    // The first reply is comfortably above any QUIC datagram limit on a 1200-1500 byte path. Every
    // later packet is echoed, so the session that dropped the first reply can show that it still
    // relays.
    let mut answered = false;
    let big_target = spawn_udp_target(move |packet| {
        if std::mem::replace(&mut answered, true) {
            Some(packet.to_vec())
        } else {
            Some(vec![0x5a; 8000])
        }
    })
    .await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, mut stream) = open_udp_session(&mut client, &server, big_target).await;

    let limit = client
        .quic
        .max_datagram_size()
        .expect("the server must accept datagrams");
    assert!(limit < 8000, "the reply must not fit in a datagram");

    send_udp_payload(&client.quic, qsid, b"give me a big one");

    // Nothing must arrive: neither a datagram...
    let stray = tokio::time::timeout(Duration::from_millis(500), client.quic.read_datagram()).await;
    assert!(stray.is_err(), "an oversized packet must not be forwarded");

    // ...nor a capsule on the request stream.
    let capsule = tokio::time::timeout(Duration::from_millis(200), stream.recv_data()).await;
    assert!(
        capsule.is_err(),
        "an oversized packet must not be downgraded to a capsule (RFC 9298 §6.1)"
    );

    // The session that dropped the packet is still alive: a small reply on it still gets through.
    assert_eq!(&udp_round_trip(&client, qsid, b"small").await[..], b"small");
}

/// Bytes that finish no capsule must not postpone the session timeout.
///
/// The idle timeout exists to reclaim a session's socket, buffers and tunnel slot, and "idle" has
/// to mean "no packet crossed the proxy" for it to do that job: a peer dripping one byte of a
/// never-finished capsule every few seconds moves no packet anywhere, and if arrival alone re-armed
/// the clock, that drip would hold the session's resources for ever on an authenticated connection
/// nothing else bounds. So the clock is re-armed by forwarded traffic — a payload that reached the
/// target, a packet that came back — and by nothing less; a session fed only unproductive bytes
/// closes on time, as if they had never come.
#[tokio::test]
async fn bytes_that_finish_no_capsule_do_not_postpone_the_session_timeout() {
    let server = TestServer::start_with_udp_timeout(1).await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (_qsid, mut stream) = open_udp_session(&mut client, &server, target).await;

    // An unknown capsule type declaring a megabyte of value (RFC 9297 §3.2 requires it to be
    // skipped, not refused), so every byte after this header is discarded by the decoder's skip
    // state and completes nothing.
    stream
        .send_data(Bytes::from_static(&[0x29, 0x80, 0x10, 0x00, 0x00]))
        .await
        .expect("send the capsule header");

    // Drip one byte of that value at a fraction of the timeout, forever if the server lets it. The
    // close is observed from the sending half: an idle close stops receiving, and a stopped stream
    // refuses further writes.
    let started = tokio::time::Instant::now();
    let mut dripped = 0u32;
    let closed = loop {
        if started.elapsed() > Duration::from_secs(10) {
            break false;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        if stream.send_data(Bytes::from_static(&[0x00])).await.is_err() {
            break true;
        }
        dripped += 1;
    };
    assert!(
        closed,
        "a drip of unproductive bytes must not hold the session open past its timeout"
    );
    // Several drips landed first, so the close really did cut a stream that was still speaking —
    // and the bytes themselves were legal, since an unknown capsule refused early would have ended
    // the stream on the spot.
    assert!(
        dripped >= 2,
        "the session must have been dripped at while the deadline ran, got {dripped} sends"
    );

    // The response half ends too: socket and request stream close together (RFC 9298 §3.1), exactly
    // as they do for a session that idled silently.
    ends_cleanly(&mut stream, "the drip-fed session").await;
}

/// Nor does a flood of them, which is a different way round the same deadline.
///
/// The drip above spaces its bytes out, so between two of them the session loop has nothing to do,
/// parks on its three sources, and the deadline is looked at. This one never lets it park, because
/// `tokio::time::timeout_at` polls the future it wraps **first** and returns its value without
/// consulting the clock: a lapsed deadline is only ever noticed on a poll where none of the three
/// sources was already ready. A peer that keeps one of them ready is therefore the shape that steps
/// over the branch reading the deadline rather than re-arming it. D92 records the same poll order
/// defeating the connection's silence deadline, which `it_handshake`'s churn test pins.
///
/// The bytes are the fastest unproductive supply a peer has on the stream: an unknown capsule type
/// declaring a gigabyte of value, which RFC 9297 §3.2 requires to be skipped, written as fast as
/// the stream takes it. A regression is a session that outlives its timeout by the length of the
/// flood.
///
/// The stream is only half of it, though, and the quieter half: a chunk of skipped bytes is one
/// pass of the session loop however many bytes it carries, so this flood asks the deadline one
/// question per chunk. The datagram half asks it one per *payload*, and that is where the poll
/// order really did win. The `before_deadline` unit tests in `src/tunnel/udp/session/tests.rs` pin
/// that on a paused clock, and `it_udp_idle` drives the same flood end to end, with the RFC 9298 §7
/// budget dropping every payload after the first.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_skipped_capsule_bytes_does_not_postpone_the_timeout() {
    let server = TestServer::start_with_udp_timeout(1).await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (_qsid, mut stream) = open_udp_session(&mut client, &server, target).await;

    // Type 0x29, length 2^30: every byte after this header is discarded by the decoder's skip state
    // and completes nothing, so none of it re-arms the deadline.
    stream
        .send_data(Bytes::from_static(&[
            0x29, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        ]))
        .await
        .expect("send the capsule header");

    // The close is observed from the sending half: an idle close stops receiving, and a stopped
    // stream refuses further writes.
    let started = tokio::time::Instant::now();
    let chunk = Bytes::from(vec![0u8; 16 * 1024]);
    let mut written = 0usize;
    let closed = loop {
        if started.elapsed() > Duration::from_secs(6) {
            break false;
        }
        if stream.send_data(chunk.clone()).await.is_err() {
            break true;
        }
        written += chunk.len();
    };

    assert!(
        closed,
        "a flood of unproductive bytes must not hold the session open past its \
         timeout; wrote {written} bytes"
    );
    // Several megabytes landed first, so the close really did cut a stream that was still speaking
    // rather than one the server had refused outright.
    assert!(
        written > 1024 * 1024,
        "the session must have been flooded while the deadline ran, got {written} bytes"
    );

    // The response half ends too: socket and request stream close together (RFC 9298 §3.1).
    ends_cleanly(&mut stream, "the flooded session").await;
}

/// Payloads reaching a silent target postpone the session timeout on their own.
///
/// The clock has exactly two re-arm points — a payload reaching the target, the target answering —
/// and an echo target exercises both at once, which would let either quietly stop working behind
/// the other. This target never answers, so outbound progress is the only progress there is: eight
/// sends spanning three timeouts must all reach it, and the session must still be open when they
/// stop. Its mirror below pins the inbound point the same way.
#[tokio::test]
async fn payloads_reaching_a_silent_target_postpone_the_session_timeout() {
    let server = TestServer::start_with_udp_timeout(1).await;
    let (target, received) = spawn_silent_udp_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;

    // Well inside the default unanswered-packet budget (64), so every one of these is forwarded
    // rather than dropped by the amplification cap.
    for round in 0u8..8 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        send_udp_payload(&client.quic, qsid, &[b'o', round]);
    }

    // All eight arrived: the session was alive to forward the last of them, 3.2 s into a 1 s
    // timeout. Waited out rather than asserted immediately, since the sends are fire-and-forget.
    counted_at_least(&received, 8).await;

    // And once the sends stop, the timeout still does its job.
    ends_cleanly(&mut stream, "the quiesced session").await;
}

/// Packets from the target postpone the session timeout on their own.
///
/// The inbound half of the pair above: the client says one word to wake the target and then only
/// listens, so from the second packet on, the target answering is the only progress there is. Eight
/// pushes spanning three timeouts must all come through.
#[tokio::test]
async fn packets_from_the_target_postpone_the_session_timeout() {
    let server = TestServer::start_with_udp_timeout(1).await;
    let target = spawn_pushing_udp_target(Duration::from_millis(400), 8).await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;

    send_udp_payload(&client.quic, qsid, b"wake");

    let mut pending = HashMap::new();
    for index in 0u8..8 {
        assert_eq!(
            recv_payload_for(&client.quic, qsid, &mut pending).await[..],
            [b"push".as_slice(), &[index]].concat()[..],
            "push {index}: a session whose target keeps talking must stay open"
        );
    }

    // The target has said its eight; the session goes quiet and closes.
    ends_cleanly(&mut stream, "the quiesced session").await;
}

/// A client that stops reading the capsule stream gets that stream reset, and the connection
/// carrying it survives.
///
/// Only the capsule fallback can reach this: with QUIC datagrams the target's packets bypass the
/// request stream and its flow control entirely. On the fallback they do not, so a client that
/// stops reading parks the server inside its capsule write with no way to make progress.
///
/// That write is not cancel-safe, so the bound must reset the stream rather than cancel the write
/// and FIN a truncated capsule (RFC 9297 §3.3). A stream error must not take the connection with
/// it, which is why a second session is opened at the end.
///
/// The session is driven raw on the client's connection, because the test must not read: a read
/// would grant credit and let the parked write finish. `received_reset` observes the reset without
/// reading, as in `rawstream::withheld_200_is_reset`, so the test waits for the reset itself rather
/// than sleeping past the bound.
#[tokio::test]
async fn a_client_that_stops_reading_capsules_gets_the_stream_reset() {
    use volto::capsule;

    // Small enough that the target's replies cannot fit, so the server is parked in its write long
    // before the timeout rather than because of it.
    const STREAM_WINDOW: u32 = 64 * 1024;

    let server = TestServer::start_with_udp_timeout(1).await;
    let target = spawn_flooding_udp_target(512, 1200).await;
    let mut client =
        H3Client::connect_without_datagrams_with_stream_window(&server, STREAM_WINDOW).await;

    let (mut send, mut recv) = client.quic.open_bi().await.expect("open a request stream");
    send.write_all(&connect_udp_headers_frame(
        &server.addr.to_string(),
        "127.0.0.1",
        target.port(),
    ))
    .await
    .expect("send the connect-udp request");
    let (kind, payload) = read_frame(&mut recv).await;
    assert_eq!(kind, FRAME_HEADERS, "the session must open with a response");
    assert_eq!(status_of(&payload), "200", "the session must be accepted");

    // One capsule to wake the target, and then nothing: the replies come back as capsules, fill the
    // window, and stay there.
    send.write_all(&frame(FRAME_DATA, &capsule::encode_datagram(0, b"go")))
        .await
        .expect("send the trigger capsule");

    let reset = tokio::time::timeout(TIMEOUT, recv.received_reset())
        .await
        .expect("the stalled capsule stream must not be held open")
        .expect("the connection must outlive the stalled capsule stream");
    assert_eq!(
        reset.map(quicapi::VarInt::into_inner),
        Some(H3_REQUEST_CANCELLED),
        "the stalled capsule stream must end in a reset, a cancelled request, not a FIN"
    );

    // The connection itself must be untouched: one stalled response is a stream error, never a
    // connection error.
    let echo = spawn_udp_echo_target().await;
    let (_, _second) = open_udp_session(&mut client, &server, echo).await;
}

/// A session that has ended and finished its request stream waits for the client to acknowledge
/// that end, and a client that acknowledges nothing for one budget gets the stream reset instead.
///
/// The forwarder loses everything the server sends from a moment after the session opened, once the
/// client has nothing left to send again, so the client sends nothing while the cut lasts. The
/// session idles out one budget after it opened, finishes its stream, and waits. One budget of that
/// wait passes with no acknowledgement, and the server resets the stream. The cut is lifted after
/// three budgets. A server that has given up by then sends the reset; one still waiting sends the
/// FIN.
#[tokio::test]
async fn a_session_end_that_nothing_acknowledges_is_reset() {
    use common::forwarder::{Forwarder, Loss};

    /// The one-second `udp_session_timeout` the server is started with.
    const BUDGET: Duration = Duration::from_secs(1);
    /// Time for the server's acknowledgements of the request to reach the client on loopback.
    const SETTLE: Duration = Duration::from_millis(200);

    let server = TestServer::start_with_udp_timeout(1).await;
    let target = spawn_udp_echo_target().await;
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    let mut client = H3Client::connect_via(&server, forwarder.addr).await;
    let (_, mut stream) = open_udp_session(&mut client, &server, target).await;

    tokio::time::sleep(SETTLE).await;
    forwarder.cut_to_client(true);
    tokio::time::sleep(3 * BUDGET).await;
    forwarder.cut_to_client(false);

    ends_with_reset(
        &mut stream,
        H3_REQUEST_CANCELLED,
        "a session end the client acknowledged none of",
    )
    .await;
}

/// The 200 that opens a session, withheld by a peer that grants no stream window, is reset rather
/// than waited for, and the connection lives (`rawstream::withheld_200_is_reset` says why). Here
/// the request task holds the Quarter Stream ID claim as well as the target socket.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_200_the_peer_will_not_take_is_reset() {
    let server = TestServer::start_with(&format!("{IMPATIENT}{ALLOW_PRIVATE}")).await;
    let target = spawn_udp_echo_target().await;

    withheld_200_is_reset(
        &server,
        connect_udp_headers_frame(&server.addr.to_string(), "127.0.0.1", target.port()),
    )
    .await;
}

/// And no packet is forwarded for a session that 200 was going to open.
///
/// The reset above is what the peer sees. This is what the *target* sees, and it is the other half
/// of the same rule: `tunnel::respond` reports the lapse and answers `false`, and the whole meaning
/// of that `false` is that `udp::run` stops before the session loop. A caller that read the lapse
/// and carried on would open the session anyway, and the only place that shows is a target
/// receiving traffic on behalf of a client that was never told it had a tunnel.
///
/// The datagrams go out after the reset, on the Quarter Stream ID the client computes for itself: a
/// peer sends them whether or not it heard the 200, and with a session running they are relayed
/// (`it_settings` pins that a raw connection which never sent SETTINGS still has its payloads
/// forwarded).
///
/// The control at the end is what makes "nothing arrived" a measurement rather than a broken
/// target: a second, ordinary connection opens a session to the same target and one payload must be
/// counted. The four above have left the client before that connection's handshake begins, which
/// the test checks by the client's count of datagram frames sent. That the server has processed
/// them by then is not checked; on loopback they lead by several round trips.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_whose_200_never_landed_forwards_nothing() {
    let server = TestServer::start_with(&format!("{IMPATIENT}{ALLOW_PRIVATE}")).await;
    let (target, received) = spawn_silent_udp_target().await;

    let (_endpoint, connection) = common::windowless_connection(&server).await;

    let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");
    let quarter_stream_id = datagram::quarter_stream_id(u64::from(send.id()));
    send.write_all(&connect_udp_headers_frame(
        &server.addr.to_string(),
        "127.0.0.1",
        target.port(),
    ))
    .await
    .expect("send a connect-udp request that will be accepted");

    // Waited for rather than slept past: the reset is what says the response deadline (this
    // connection's idle timeout) has lapsed, so the request task has decided by the time the
    // datagrams below go out.
    tokio::time::timeout(TIMEOUT, recv.received_reset())
        .await
        .expect("the server must not wait for a window that is not coming")
        .expect("a 200 the peer would not take must end in a reset");

    // Well inside the unanswered-packet budget, so nothing here could be dropped by the
    // amplification cap instead of by the absent session.
    for round in 0u8..4 {
        send_udp_payload(&connection, quarter_stream_id, &[b'x', round]);
    }
    // Queued is not sent: wait until all four have left in packets, so the control below starts
    // after them. They are the only datagrams this connection sends.
    tokio::time::timeout(TIMEOUT, async {
        while connection.stats().frame_tx.datagram < 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the four datagrams must leave the client");

    let mut client = H3Client::connect(&server).await;
    let (control, _stream) = open_udp_session(&mut client, &server, target).await;
    send_udp_payload(&client.quic, control, b"the control packet");

    counted_at_least(&received, 1).await;

    assert_eq!(
        received.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "only the control session's packet may reach the target: a 200 that never \
         landed must stop `udp::run` before the session loop, so the four payloads \
         sent on the abandoned session are relayed by nobody"
    );
}

/// An unreachable target must close the session, not leave it hanging.
///
/// Sending to a port with nothing bound draws an ICMP port-unreachable, which the kernel reports on
/// the *connected* socket as `ECONNREFUSED`. RFC 9298 §3.1 says that when the OS reports the socket
/// unusable, the request stream must be closed — so the client learns the target is gone instead of
/// waiting out the 180s idle timeout.
#[tokio::test]
async fn an_unreachable_target_closes_the_session() {
    let server = TestServer::start().await;
    // Nothing is bound here, but a *connected* UDP socket still opens, so the session is
    // established and answered with a 200 as RFC 9298 §3.1 requires.
    let closed = closed_udp_address().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, mut stream) = open_udp_session(&mut client, &server, closed).await;

    send_udp_payload(&client.quic, qsid, b"knock knock");

    // The server finishes its side of the request stream, which the client sees as end-of-stream.
    // Nothing at all until the test times out means the ICMP error was swallowed.
    let ended = tokio::time::timeout(TIMEOUT, stream.recv_data()).await;
    match ended {
        Ok(Ok(None)) => {}
        Ok(Ok(Some(_))) => panic!("an unreachable target must not produce data"),
        // A reset of the request stream instead of a clean finish also closes the session, which
        // satisfies the requirement. Any other error is not the session closing: a lost connection
        // is every other session on it closing too.
        Ok(Err(error)) => assert!(
            volto::h3api::peer_reset_code(&error).is_some(),
            "the session must end on its own stream, not with {error:?}"
        ),
        Err(_) => panic!("the request stream was left open after ECONNREFUSED"),
    }

    // RFC 9298 §3.1 closes the request stream, and only that: the connection still serves another
    // session.
    assert!(
        client.quic.close_reason().is_none(),
        "an unreachable target must not close the connection: {:?}",
        client.quic.close_reason()
    );
    let echo = spawn_udp_echo_target().await;
    let (second, _second_stream) = open_udp_session(&mut client, &server, echo).await;
    let echoed = udp_round_trip(&client, second, b"still here").await;
    assert_eq!(&echoed[..], b"still here");
}

/// RFC 9297 §3.2: the body of a CONNECT-UDP request stream is a capsule sequence, so a field that
/// frames HTTP content describes something that cannot be there — "A receiver that observes a
/// violation of these requirements MUST treat the HTTP message as malformed".
///
/// The target is a working echo server and the same request without the offending field is accepted
/// at the end, so the refusals cannot be coming from anything else about the request.
///
/// `Transfer-Encoding` is the third field that paragraph forbids and is not here: it is
/// connection-specific under RFC 9114 §4.2 as well, and is refused for every request before
/// routing, which is where `it_tcp` pins it on this route among others.
#[tokio::test]
async fn refuses_content_framing_fields_on_the_capsule_stream() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    for (name, value) in [
        ("content-length", "0"),
        ("content-length", "42"),
        ("content-type", "application/octet-stream"),
    ] {
        let mut request = connect_udp_request(server.addr, "127.0.0.1", target.port());
        request.fields.append(name, FieldValue::from_static(value));

        let response = respond_to(&mut client, request).await;

        assert_eq!(
            response.status,
            Status::BAD_REQUEST,
            "{name}: {value} must be refused"
        );
    }

    let response = respond_to(
        &mut client,
        connect_udp_request(server.addr, "127.0.0.1", target.port()),
    )
    .await;

    assert_eq!(
        response.status,
        Status::OK,
        "the same request without a framing field must be accepted"
    );
}

/// RFC 9297 §3.4: a `Capsule-Protocol` value that is not a Boolean "MUST be handled as if the field
/// were not present", and a false value "has the same semantics as when the header is not present".
/// None of that is a reason to refuse a tunnel: the `connect-udp` upgrade token is what puts the
/// capsule protocol in use, and this server is the endpoint rather than an intermediary that has to
/// infer it.
///
/// This is a deliberate difference from proxies that reject `?0`, so it gets a test of its own
/// rather than a comment.
#[tokio::test]
async fn any_capsule_protocol_value_still_opens_a_tunnel() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    for value in ["?1", "?0", "not-a-boolean"] {
        let mut request = connect_udp_request(server.addr, "127.0.0.1", target.port());
        request
            .fields
            .append("capsule-protocol", common::field_value(value));

        let response = respond_to(&mut client, request).await;

        assert_eq!(
            response.status,
            Status::OK,
            "capsule-protocol: {value} must not change the outcome"
        );
    }
}
