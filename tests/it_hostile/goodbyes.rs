// ---------------------------------------------------------------------------
// r: goodbyes
// ---------------------------------------------------------------------------

use super::*;

/// A client's GOAWAY is a statement about what it will send, not a request to hang up, and this
/// server treats it as one.
///
/// The second half is the rule that does bite: an identifier that grows is H3_ID_ERROR, because it
/// would raise a limit on server pushes the peer had already lowered. A client's GOAWAY carries a
/// push ID (RFC 9114 §5.2).
#[tokio::test]
async fn a_goaway_from_the_peer_does_not_end_the_connection() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = connect_quic(&server).await;

    let mut control = harmless_settings();
    control.extend_from_slice(&varint_frame(FRAME_GOAWAY, 8));
    // Repeating it with an identifier that has not grown is legal.
    control.extend_from_slice(&varint_frame(FRAME_GOAWAY, 4));
    // And the same identifier once more, which is the boundary the rule turns on: only an
    // identifier *larger* than one already received is refused, so a peer restating the one it just
    // sent has taken nothing back.
    //
    //= https://www.rfc-editor.org/rfc/rfc9114#section-5.2
    //# Receiving a GOAWAY containing a larger identifier than previously
    //# received MUST be treated as a connection error of type H3_ID_ERROR.
    control.extend_from_slice(&varint_frame(FRAME_GOAWAY, 4));
    let mut stream = open_uni_stream(&connection, STREAM_CONTROL, &control).await;

    still_serving(&connection).await;

    // The control stream is read in order, so a close drawn by an earlier GOAWAY would come first
    // and name another identifier.
    stream
        .write_all(&varint_frame(FRAME_GOAWAY, 12))
        .await
        .expect("send a GOAWAY that grows");
    let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
    assert_eq!(
        closed_with, H3_ID_ERROR,
        "a GOAWAY identifier that grows is an ID error; the reason was {reason:?}"
    );
    assert!(
        reason.contains("grew to 12"),
        "the close must come from the GOAWAY that grew, not from an earlier one; the reason \
         was {reason:?}"
    );
}

/// The same GOAWAY, arriving in the middle of a tunnel that is already carrying traffic.
///
/// The test above proves the *connection* is still serving afterwards, by opening a fresh request.
/// What it cannot prove is the request that was already in flight, which is what a client actually
/// loses if this is got wrong: `h3api::Connection::accept` never reports `Ok(None)` precisely so
/// that a client's GOAWAY cannot be read as permission to drop the connection -- and dropping it
/// would cut every tunnel on it mid-sentence.
///
/// Identifier 0 is the strongest thing a client can say here, and in this direction it is a push ID
/// rather than a stream ID (RFC 9114 §5.2), so it names nothing on the request side at all.
#[tokio::test]
async fn a_goaway_from_the_peer_leaves_a_live_tunnel_running() {
    let server = TestServer::start().await;
    let echo = spawn_echo_target().await;
    let (_endpoint, connection) = connect_quic(&server).await;
    let mut control = open_uni_stream(&connection, STREAM_CONTROL, &harmless_settings()).await;

    let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");
    send.write_all(&connect_headers_frame(&echo.to_string()))
        .await
        .expect("send a CONNECT request");
    let (frame_type, payload) = read_frame(&mut recv).await;
    assert_eq!(frame_type, FRAME_HEADERS);
    assert_eq!(status_of(&payload), "200", "the tunnel must open");

    send.write_all(&frame(FRAME_DATA, b"before"))
        .await
        .expect("send payload before the GOAWAY");
    let (frame_type, payload) = read_frame(&mut recv).await;
    assert_eq!(frame_type, FRAME_DATA);
    assert_eq!(payload, b"before");

    control
        .write_all(&varint_frame(FRAME_GOAWAY, 0))
        .await
        .expect("send a GOAWAY mid-tunnel");

    // A whole request served in between, which is the nearest thing to a fence there is: nothing
    // orders a control-stream frame against a request-stream one, so the tunnel below is exercised
    // after the server has been given work to do rather than in the same breath as the GOAWAY.
    still_serving(&connection).await;

    // The tunnel is untouched: the same stream still carries bytes both ways.
    send.write_all(&frame(FRAME_DATA, b"after"))
        .await
        .expect("send payload after the GOAWAY");
    let (frame_type, payload) = read_frame(&mut recv).await;
    assert_eq!(frame_type, FRAME_DATA);
    assert_eq!(
        payload, b"after",
        "a client's GOAWAY must not disturb a tunnel that was already open"
    );
}

/// Two requests arriving a byte at a time, interleaved, must both be served.
///
/// Unit tests and `it_fuzz` feed the decoder a byte at a time; this puts a fragmented request in
/// front of the real accept path. Two of them alternating is what makes it an ordering test rather
/// than a slow one: each stream's decoder holds a half-assembled frame header and a half-charged
/// budget while the other stream's bytes go past it, so any state that leaked between streams -- a
/// shared header buffer, a charge released against the wrong decoder -- turns one of these into a
/// malformed request or a connection error.
///
/// The padding field is there to make the *frame header itself* straddle: it pushes the field
/// section past 63 bytes, so the length is a two-byte varint and the type, the first length byte
/// and the second arrive in three separate reads.
#[tokio::test]
async fn interleaved_requests_delivered_a_byte_at_a_time_are_both_served() {
    let server = TestServer::start().await;
    let echo = spawn_echo_target().await;
    let (_endpoint, connection) = connect_quic(&server).await;
    let _control = open_uni_stream(&connection, STREAM_CONTROL, &harmless_settings()).await;

    let authority = echo.to_string();
    let padding = "x".repeat(64);
    let request = headers_frame([
        (b":method".as_slice(), b"CONNECT".as_slice()),
        (b":authority", authority.as_bytes()),
        (b"x-volto-probe", padding.as_bytes()),
    ]);
    // The type 0x01 is one byte, so `request[1]` opens the length varint, and the prefix 0b01 is
    // the two-byte form (RFC 9000 §16).
    assert_eq!(
        request[1] & 0xc0,
        0x40,
        "the field section must be long enough to need a two-byte length varint"
    );

    let mut streams = Vec::new();
    for _ in 0..2 {
        streams.push(connection.open_bi().await.expect("open a request stream"));
    }

    // One byte to each stream in turn, waiting for quinn to flush each STREAM frame onto the wire
    // so neither request is coalesced and the two-byte frame length header straddles reads.
    let frames_before = connection.stats().frame_tx.stream;
    for byte in &request {
        for (send, _) in &mut streams {
            let before = connection.stats().frame_tx.stream;
            send.write_all(&[*byte]).await.expect("send one byte");
            let deadline = Instant::now() + TIMEOUT;
            while connection.stats().frame_tx.stream == before {
                assert!(
                    Instant::now() < deadline,
                    "quinn did not flush a single-byte STREAM frame within {TIMEOUT:?}"
                );
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }
    let frames_sent = connection.stats().frame_tx.stream - frames_before;
    assert!(
        frames_sent >= (2 * request.len()) as u64,
        "expected at least {} STREAM frames for byte-at-a-time interleaving, got {frames_sent}",
        2 * request.len()
    );

    for (index, (send, recv)) in streams.iter_mut().enumerate() {
        let (frame_type, payload) = read_frame(recv).await;
        assert_eq!(frame_type, FRAME_HEADERS, "stream {index}");
        assert_eq!(
            status_of(&payload),
            "200",
            "stream {index}: a request is a request however it was cut up"
        );

        // And the tunnel behind it really is a tunnel.
        send.write_all(&frame(FRAME_DATA, b"payload"))
            .await
            .expect("send payload");
        let (frame_type, payload) = read_frame(recv).await;
        assert_eq!(frame_type, FRAME_DATA, "stream {index}");
        assert_eq!(payload, b"payload", "stream {index}");
    }
}

/// A peer that closes the moment its QUIC handshake is done -- never a stream, never a byte of
/// HTTP/3 -- must not take its connection slot with it.
///
/// The slot is taken by the accept loop before either handshake and given back by the
/// `Registration` guard when the connection task ends, so the case worth pinning is the one where
/// that task ends without ever having served anything.
///
/// Watching the newcomer cannot pin it: a full server evicts rather than refuses, so a newcomer
/// gets in whether or not the closer's slot came back.
///
/// So what is watched is somebody else. The parked peer below is registered before the closer,
/// which makes it the oldest connection that has never authenticated -- the first thing an eviction
/// reaches for. With two slots and the closer's returned, the newcomer finds room and the parked
/// peer is not touched; with the closer's slot still held, the roster is full when the newcomer
/// arrives and the parked peer is what pays for it.
///
/// The slot comes back a moment after the close lands, and that moment is not observable from out
/// here: a probe that could see the roster would have to arrive at it, and an arrival at a full
/// roster is the very thing that takes the parked peer's slot. So the round below is not waited out
/// with a sleep long enough for the slowest machine -- it is retried, giving the server longer to
/// reap each time, and the next round is started only while its settling still ends inside
/// `TIMEOUT`. One round wins on an unloaded host; a machine slow enough to lose one costs the run a
/// round rather than a failure, and a slot that is never returned loses every round there is.
#[tokio::test]
async fn a_peer_that_closes_before_it_says_anything_frees_its_slot() {
    let deadline = Instant::now() + TIMEOUT;
    let mut settling = Duration::from_millis(50);

    loop {
        // Checked before the round, which costs `settling` and a few loopback round trips.
        assert!(
            Instant::now() + settling < deadline,
            "the closer's slot was never returned: the parked peer lost it to the \
             newcomer in every round"
        );

        if a_newcomer_finds_room(settling).await {
            return;
        }
        settling *= 2;
    }
}

/// One round of it: with a peer parked in front of a connection that closed at once, does the next
/// arrival find room rather than make it?
///
/// `settling` is how long the server is given to reap the closer before the newcomer arrives.
/// `false` means the newcomer found the roster full and the parked peer paid for it -- either the
/// reap had not happened yet, or the slot is never coming back, which is what repeating the round
/// tells apart.
///
/// A fresh server per round, because a round that loses leaves a roster this question cannot be
/// asked of again: the parked peer is gone, and under the failure being hunted the newcomer's own
/// slot is still held too.
async fn a_newcomer_finds_room(settling: Duration) -> bool {
    // Two, so that one slot can be held by the observer and the other is the one that has to come
    // back.
    let server = TestServer::start_with("[limits]\nmax_connections = 2\n").await;

    // First on the roster, and never authenticated: the victim of any eviction the newcomer below
    // turns out to need.
    let mut parked = H3Client::connect(&server).await;

    let (endpoint, connection) = connect_quic(&server).await;
    connection.close(0u32.into(), b"nothing further");
    // Delivers the CONNECTION_CLOSE rather than leaving it to a timeout, so the server has the news
    // before anything below is measured.
    endpoint.wait_idle().await;
    drop(endpoint);

    tokio::time::sleep(settling).await;

    let admitted = client_endpoint(&server.ca, &["h3"]);
    let newcomer = finish_connect(&admitted, server.addr)
        .await
        .expect("the newcomer is admitted whether it finds room or makes it");
    still_serving(&newcomer).await;

    // The observation: the newcomer found room rather than making it. The accept loop decides an
    // eviction before the arrival's handshake starts, and a request on an evicted connection is
    // never answered, so an answer to the parked peer is a survival. Not `still_serving`, because a
    // round that lost is a round to run again rather than a failure to report.
    let Ok(mut request) = parked
        .send
        .send_request(connect_request(DENIED_TARGET))
        .await
    else {
        return false;
    };
    tokio::time::timeout(TIMEOUT, request.recv_response())
        .await
        .is_ok_and(|answer| answer.is_ok())
}
