// ---------------------------------------------------------------------------
// j5, j6: a frame's type is judged before its length
// ---------------------------------------------------------------------------

use super::*;

/// The frames that belong on the control stream are a connection error on a
/// request stream, whatever length they declare.
///
/// The declared length is the point. 100000 bytes is past `MAX_BUFFERED_FRAME`,
/// so a decoder that checked the length first would answer with the 431 and the
/// stream reset a field section too large to hold gets -- a nonsensical reply to
/// a frame that is not a field section at all, and one that leaves the
/// connection running after a MUST-close. Not a byte of payload is sent, so the
/// verdict cannot have waited for one. The rows inside the cap show the verdict
/// is the same there; for the PUSH_PROMISE at the largest length the cap allows,
/// a decoder that charged the budget and judged the type once the payload was
/// complete would never answer.
#[tokio::test]
async fn control_stream_frames_on_a_request_stream_end_the_connection() {
    /// Past the largest frame this server will buffer, so the per-frame cap
    /// would have something to say about it.
    const PAST_ONE_FRAME: u64 = 100_000;

    for (name, kind, length) in [
        ("SETTINGS", FRAME_SETTINGS, PAST_ONE_FRAME),
        ("GOAWAY", FRAME_GOAWAY, PAST_ONE_FRAME),
        ("CANCEL_PUSH", FRAME_CANCEL_PUSH, PAST_ONE_FRAME),
        ("MAX_PUSH_ID", FRAME_MAX_PUSH_ID, PAST_ONE_FRAME),
        ("PUSH_PROMISE", FRAME_PUSH_PROMISE, PAST_ONE_FRAME),
        // The same verdict at a length the cap allows: what is judged is the
        // type, and it is judged the same way on either side of the bound.
        ("SETTINGS", FRAME_SETTINGS, 0),
        // Inside the per-frame cap: a decoder that charged the budget for it
        // and waited for the payload would never answer.
        (
            "PUSH_PROMISE",
            FRAME_PUSH_PROMISE,
            volto::h3::MAX_FIELD_SECTION_SIZE,
        ),
    ] {
        let server = TestServer::start().await;
        let (_endpoint, connection) = connect_quic(&server).await;

        // Held rather than dropped: dropping the sending half finishes the
        // stream, and a stream that ends mid-frame has a verdict of its own
        // (H3_FRAME_ERROR) that would race this one.
        let (_held, mut recv) = announce_frame(&connection, kind, length).await;
        // Every byte that arrives before the stream or the connection ends,
        // whether or not the stream is finished.
        let answered = tokio::spawn(async move {
            let mut bytes = Vec::new();
            while bytes.len() < 4096 {
                match recv.read_chunk(4096, true).await {
                    Ok(Some(chunk)) => bytes.extend_from_slice(&chunk.bytes),
                    Ok(None) | Err(_) => break,
                }
            }
            bytes
        });

        let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
        assert_eq!(
            closed_with, H3_FRAME_UNEXPECTED,
            "{name} declaring {length} bytes on a request stream; the reason was {reason:?}"
        );

        // The close code alone passes a decoder that writes a 431 and then
        // closes with the right code. The reader catches such a response when
        // it arrives before the close; the close may discard it otherwise.
        let answered = answered.await.expect("the response reader");
        assert!(
            answered.is_empty(),
            "{name}: a frame that is not a field section must not be answered like one, \
             got {} bytes: {answered:02x?}",
            answered.len()
        );
    }
}

/// A field section announced on an established tunnel is a connection error
/// decided from the frame header, not after payload that never comes.
///
/// RFC 9114 §4.4 permits only DATA once the CONNECT method has completed, and
/// the length here is exactly the largest frame this server will buffer -- inside
/// the per-frame cap, so a decoder that reached the length check would accept the
/// announcement, charge the connection's budget for it and wait. Sixteen tunnels
/// doing that pin the whole budget with five bytes apiece.
#[tokio::test]
async fn a_field_section_on_an_established_tunnel_ends_the_connection() {
    let server = TestServer::start().await;
    let echo = spawn_echo_target().await;
    let (_endpoint, connection) = connect_quic(&server).await;

    let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");
    send.write_all(&connect_headers_frame(&echo.to_string()))
        .await
        .expect("send a CONNECT request");

    let (frame_type, payload) = read_frame(&mut recv).await;
    assert_eq!(frame_type, FRAME_HEADERS);
    assert_eq!(
        status_of(&payload),
        "200",
        "the tunnel must be established before the frame arrives"
    );

    let mut announcement = BytesMut::new();
    varint::put_varint(&mut announcement, FRAME_HEADERS);
    varint::put_varint(&mut announcement, volto::h3::MAX_FIELD_SECTION_SIZE);
    send.write_all(&announcement)
        .await
        .expect("announce a field section on the tunnel");

    let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
    assert_eq!(
        closed_with, H3_FRAME_UNEXPECTED,
        "a HEADERS frame once the CONNECT had completed; the reason was {reason:?}"
    );
}
