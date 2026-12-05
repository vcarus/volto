// ---------------------------------------------------------------------------
// h: the peer's unidirectional stream allowance
// ---------------------------------------------------------------------------

use super::*;

/// HTTP/3 needs three unidirectional streams from a client and this server
/// grants sixteen, so the seventeenth is not refused -- it is never granted.
///
/// The allowance is a transport parameter, which means the peer's own stack
/// enforces it and nothing reaches the server at all: there is no stream to
/// abort, no task to park, and nothing to log. That is the whole point of
/// bounding it there, and it is why this test asserts on a stream
/// that does not open rather than on a code.
///
/// The second half is what makes it a limit on what a peer holds at once rather
/// than on what it may ever open: once the streams end, the allowance is back.
#[tokio::test]
async fn sixteen_is_all_the_unidirectional_streams_a_peer_gets() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = connect_quic(&server).await;

    // Not written to: an unwritten stream is one the server has not seen, so
    // nothing here can hand the credit back early.
    let mut open = Vec::new();
    for index in 0..PEER_UNI_STREAMS {
        let stream = tokio::time::timeout(TIMEOUT, connection.open_uni())
            .await
            .unwrap_or_else(|_| panic!("stream {index} of {PEER_UNI_STREAMS} was not granted"))
            .expect("open a unidirectional stream");
        open.push(stream);
    }

    assert!(
        tokio::time::timeout(Duration::from_millis(500), connection.open_uni())
            .await
            .is_err(),
        "a {}th unidirectional stream must not be granted",
        PEER_UNI_STREAMS + 1
    );
    assert!(
        connection.close_reason().is_none(),
        "asking for one stream too many is not a protocol violation"
    );

    // Ending them is what returns the allowance -- it caps what a peer may hold
    // at once, not how many it may ever open. All sixteen go rather than one,
    // because how a peer's stack meters a partial return is quinn's business
    // and not this server's: what the server owes is the allowance back once
    // the streams are gone.
    for stream in &mut open {
        stream.finish().expect("finish a stream");
    }
    let granted = tokio::time::timeout(TIMEOUT, connection.open_uni())
        .await
        .expect("the allowance must come back once the streams end")
        .expect("open a unidirectional stream");
    drop(granted);
}

/// The whole allowance stalled at once: sixteen streams, half a type varint
/// apiece, cost the peer those sixteen streams for one idle timeout and
/// nothing after it.
///
/// Row d2's bound at row h's cap. The single-stream test
/// (`it_hardening::a_unidirectional_stream_that_never_names_its_type_is_abandoned`)
/// pins the deadline and this one pins its arithmetic: the deadlines have to
/// run concurrently -- a server that read for one type at a time would abandon
/// the sixteenth of these sixteen idle timeouts late, not one -- and once the
/// peer answers the STOP_SENDING with the reset RFC 9000 §3.5 requires of it,
/// every abandoned stream hands its credit back. Authenticated first, so what
/// is measured is this bound and not D76's absolute deadline, which would close
/// an unproven connection at about the same moment and swallow the case.
///
/// The bidirectional mirror of this batch is
/// `it_handshake::a_batch_of_stalled_requests_is_reset_stream_by_stream`:
/// request streams stalled the same way draw per-stream resets under their own
/// deadline in `Resolver::resolve`, so each direction has its own pin.
#[tokio::test]
async fn a_stalled_uni_stream_allowance_is_reclaimed() {
    /// [`DELIBERATE`]'s idle timeout, which bounds each type read: long enough
    /// that parking all sixteen streams and asking for a seventeenth fits
    /// before the first deadline fires.
    const IDLE: Duration = Duration::from_secs(2);

    let server = TestServer::start_with(DELIBERATE).await;
    let (_endpoint, connection) = silent_peer(&server).await;

    // No `[auth]` section, so this answered request authenticates the
    // connection and lifts the D76 bound before anything is parked.
    still_serving(&connection).await;

    let mut parked = Vec::new();
    for index in 0..PEER_UNI_STREAMS {
        let mut stream = tokio::time::timeout(TIMEOUT, connection.open_uni())
            .await
            .unwrap_or_else(|_| panic!("stream {index} of {PEER_UNI_STREAMS} was not granted"))
            .expect("open a unidirectional stream");
        // 0x40 opens a two-byte varint (RFC 9000 §16), so the type is one
        // byte short of complete on every one of them.
        stream
            .write_all(&[0x40])
            .await
            .expect("send half a stream type");
        parked.push(stream);
    }
    // One deadline for all sixteen stops. Read concurrently, every type read
    // ends one idle timeout from here. Read one at a time, the stops arrive one
    // idle timeout apart, and the fourth is past this instant.
    let all_stopped_by = tokio::time::Instant::now() + 3 * IDLE;

    // With the whole allowance parked there is no credit for another stream:
    // the seventeenth is not refused, it is never granted (row h).
    assert!(
        tokio::time::timeout(Duration::from_millis(500), connection.open_uni())
            .await
            .is_err(),
        "while sixteen streams are parked there is no credit for a seventeenth"
    );

    // Every stream is abandoned with the code a single one draws, and all of
    // them by the one deadline above.
    for (index, stream) in parked.iter_mut().enumerate() {
        let stopped = tokio::time::timeout_at(all_stopped_by, stream.stopped())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "stream {index} of {PEER_UNI_STREAMS} was not stopped within {:?} of \
                     parking: the server must read the stream types concurrently",
                    3 * IDLE
                )
            })
            .expect("the stalled stream must be stopped, not broken");
        assert_eq!(
            stopped.map(quicapi::VarInt::into_inner),
            Some(H3_STREAM_CREATION_ERROR),
            "stream {index} of {PEER_UNI_STREAMS} is abandoned the way a single one is"
        );
    }

    // The peer answers each STOP_SENDING with the RESET_STREAM RFC 9000 §3.5
    // requires of it -- by hand, because a held `quinn::SendStream` is not
    // reset for its holder -- and the abandoned streams hand their credit
    // back: the allowance is usable again, not merely intact.
    for stream in &mut parked {
        let _ = stream.reset(quicapi::VarInt::from_u32(0));
    }
    let granted = tokio::time::timeout(TIMEOUT, connection.open_uni())
        .await
        .expect("the allowance must come back once the stalled streams are abandoned")
        .expect("open a unidirectional stream");
    drop(granted);

    assert!(
        connection.close_reason().is_none(),
        "sixteen abandoned streams must not add up to a connection error"
    );
    still_serving(&connection).await;
}
