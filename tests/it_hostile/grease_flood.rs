// ---------------------------------------------------------------------------
// p2: a flood of reserved or unknown frames
// ---------------------------------------------------------------------------

use super::*;

/// A request stream flooded with grease frames before its HEADERS is refused
/// for excessive load -- with a bare reset, not the 431 an oversized field
/// section draws.
///
/// RFC 9114 §9 has this server skip a frame type it does not know, and §7.2.8
/// makes the reserved grease types padding a peer MAY send; §10.5 then asks an
/// implementation to track and limit that use. `frame::MAX_SKIPPED_FRAMES` is
/// that limit. The flood here is zero-length grease frames -- three wire bytes
/// apiece, declaring no payload -- so it is also the on-wire proof that the
/// bound counts frames rather than the bytes they carry: a byte budget would
/// charge these nothing and never fire.
///
/// The refusal is a bare RESET_STREAM and STOP_SENDING carrying H3_EXCESSIVE_LOAD,
/// with no 431: the peer sent no field section, so telling it to shrink its
/// header fields would be nonsense. The connection carries on -- §10.5's caution
/// about false positives is why this costs one request and not the connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_stream_flooded_with_grease_is_reset() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = connect_quic(&server).await;
    let _control = open_uni_stream(&connection, STREAM_CONTROL, &harmless_settings()).await;

    let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");

    // One frame past the limit, every one declaring no payload.
    let mut flood = BytesMut::new();
    for _ in 0..=SKIPPED_FRAME_LIMIT {
        flood.extend_from_slice(&frame(GREASE, b""));
    }
    // A write that fails is the stream already reset, which is the outcome
    // under test rather than a failure of it.
    let _ = send.write_all(&flood).await;

    // STOP_SENDING on the sending half, carrying the code.
    let stopped = tokio::time::timeout(TIMEOUT, send.stopped())
        .await
        .expect("the server must refuse the flood, not skip frames for ever")
        .expect("the stream is stopped, not broken");
    assert_eq!(
        stopped.map(quicapi::VarInt::into_inner),
        Some(H3_EXCESSIVE_LOAD),
        "a grease flood is excessive load"
    );

    // RESET_STREAM on the receiving half, and never a 431 body: a clean finish
    // -- which is what the 431 path ends with -- would come back as `Ok(bytes)`
    // and fail here instead.
    match recv.read_to_end(4096).await {
        Err(quicapi::ReadToEndError::Read(quicapi::ReadError::Reset(code))) => assert_eq!(
            code.into_inner(),
            H3_EXCESSIVE_LOAD,
            "the response side is reset with the same code, not answered with a 431"
        ),
        other => panic!("expected a bare reset with no 431 body, got {other:?}"),
    }

    assert!(
        connection.close_reason().is_none(),
        "a grease flood costs one request, not the connection"
    );
    still_serving(&connection).await;
}

/// A handful of grease frames before a real CONNECT is exactly what a greasing
/// client sends, and the generous limit leaves it untouched: the tunnel opens.
///
/// The green half of the row above -- the bound must not be reachable by a
/// well-behaved client.
#[tokio::test]
async fn a_few_grease_frames_before_a_connect_still_open_a_tunnel() {
    let server = TestServer::start().await;
    let echo = spawn_echo_target().await;
    let (_endpoint, connection) = connect_quic(&server).await;
    let _control = open_uni_stream(&connection, STREAM_CONTROL, &harmless_settings()).await;

    let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");

    // A few small greases, then the CONNECT they were padding.
    let mut opening = BytesMut::new();
    for _ in 0..8 {
        opening.extend_from_slice(&frame(GREASE, b"pad"));
    }
    opening.extend_from_slice(&connect_headers_frame(&echo.to_string()));
    send.write_all(&opening)
        .await
        .expect("send grease then a CONNECT");

    let (frame_type, payload) = read_frame(&mut recv).await;
    assert_eq!(frame_type, FRAME_HEADERS);
    assert_eq!(
        status_of(&payload),
        "200",
        "a handful of grease frames must not stop the request behind them"
    );

    // And the tunnel really carries traffic.
    send.write_all(&frame(FRAME_DATA, b"payload"))
        .await
        .expect("send payload through the tunnel");
    let (frame_type, payload) = read_frame(&mut recv).await;
    assert_eq!(frame_type, FRAME_DATA);
    assert_eq!(payload, b"payload");
}
