// ---------------------------------------------------------------------------
// j: frames that end the connection
// ---------------------------------------------------------------------------

use super::*;

/// The frame types HTTP/2 used and HTTP/3 does not are a connection error
/// wherever they arrive.
///
/// A peer sending one has mistaken this connection for an HTTP/2 one, and the
/// rule is not about which stream it made the mistake on -- so this drives them
/// onto a *request* stream, where the rest of the suite never looks, and where a
/// decoder that classified them per stream would answer with a reset instead.
#[tokio::test]
async fn frame_types_reserved_for_http2_end_the_connection() {
    for kind in RESERVED_HTTP2_TYPES {
        let server = TestServer::start().await;
        let (_endpoint, connection) = connect_quic(&server).await;

        let (mut send, _recv) = connection.open_bi().await.expect("open a request stream");
        send.write_all(&frame(kind, b"as HTTP/2 would have it"))
            .await
            .expect("send a reserved frame");

        let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
        assert_eq!(
            closed_with, H3_FRAME_UNEXPECTED,
            "frame type {kind:#x} is reserved for HTTP/2; the reason was {reason:?}"
        );
    }
}

/// What the control stream may not carry once SETTINGS has been seen.
///
/// The first-frame rule has its own test in `it_settings`; this is the other
/// half -- the frames that are wrong on this stream whenever they arrive. Each
/// case sends a perfectly good SETTINGS first, so a server that tripped over
/// that instead would fail here with a different code.
#[tokio::test]
async fn frames_the_control_stream_may_not_carry_end_the_connection() {
    for (name, offence) in [
        ("a second SETTINGS frame", harmless_settings()),
        (
            "a HEADERS frame",
            frame(FRAME_HEADERS, b"not on this stream"),
        ),
        ("a DATA frame", frame(FRAME_DATA, b"nor this one")),
        ("a PUSH_PROMISE frame", frame(FRAME_PUSH_PROMISE, b"\x00")),
    ] {
        let server = TestServer::start().await;
        let (_endpoint, connection) = connect_quic(&server).await;

        let mut control = harmless_settings();
        control.extend_from_slice(&offence);
        let _control = open_uni_stream(&connection, STREAM_CONTROL, &control).await;

        let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
        assert_eq!(
            closed_with, H3_FRAME_UNEXPECTED,
            "{name} on the control stream; the reason was {reason:?}"
        );
    }
}

/// A frame the control stream may not carry is refused for its type even when
/// it declares a length past the per-frame cap.
///
/// After SETTINGS, HEADERS is H3_FRAME_UNEXPECTED (RFC 9114 §7.2.2),
/// PUSH_PROMISE is H3_FRAME_UNEXPECTED (§7.2.5) and a second SETTINGS is
/// H3_FRAME_UNEXPECTED (§7.2.4). Each verdict turns on the frame type alone, so
/// the 100000-byte announcement never reaches the cap: a decoder that checked
/// the length first would answer H3_EXCESSIVE_LOAD, which tells the peer it
/// generated load rather than that it sent a frame the RFC forbids there. Not a
/// byte of payload is sent, and the sending half is held open so the stream does
/// not end mid-frame and race H3_FRAME_ERROR.
#[tokio::test]
async fn oversized_control_stream_frames_are_refused_by_type() {
    /// Past the largest frame this server will buffer, so the per-frame cap
    /// would have something to say about it.
    const PAST_ONE_FRAME: u64 = 100_000;

    for (name, kind) in [
        ("a HEADERS frame", FRAME_HEADERS),
        ("a PUSH_PROMISE frame", FRAME_PUSH_PROMISE),
        ("a second SETTINGS frame", FRAME_SETTINGS),
    ] {
        let server = TestServer::start().await;
        let (_endpoint, connection) = connect_quic(&server).await;

        let mut control = BytesMut::new();
        control.extend_from_slice(&harmless_settings());
        varint::put_varint(&mut control, kind);
        varint::put_varint(&mut control, PAST_ONE_FRAME);
        let _control = open_uni_stream(&connection, STREAM_CONTROL, &control).await;

        let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
        assert_eq!(
            closed_with, H3_FRAME_UNEXPECTED,
            "{name} declaring {PAST_ONE_FRAME} bytes on the control stream; the reason was \
             {reason:?}"
        );
    }
}

/// The first-frame rule outranks the control stream's type rules.
///
/// RFC 9114 §6.2.1: "If the first frame of the control stream is any other
/// frame type, this MUST be treated as a connection error of type
/// H3_MISSING_SETTINGS." An oversized HEADERS or PUSH_PROMISE that arrives
/// before SETTINGS is still the first frame, and it is not SETTINGS, so the
/// verdict is H3_MISSING_SETTINGS rather than the H3_FRAME_UNEXPECTED the same
/// type earns after SETTINGS.
#[tokio::test]
async fn an_oversized_frame_before_settings_is_still_missing_settings() {
    /// Past the largest frame this server will buffer.
    const PAST_ONE_FRAME: u64 = 100_000;

    for (name, kind) in [
        ("a HEADERS frame", FRAME_HEADERS),
        ("a PUSH_PROMISE frame", FRAME_PUSH_PROMISE),
    ] {
        let server = TestServer::start().await;
        let (_endpoint, connection) = connect_quic(&server).await;

        let mut first = BytesMut::new();
        varint::put_varint(&mut first, kind);
        varint::put_varint(&mut first, PAST_ONE_FRAME);
        let _control = open_uni_stream(&connection, STREAM_CONTROL, &first).await;

        let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
        assert_eq!(
            closed_with, H3_MISSING_SETTINGS,
            "{name} before SETTINGS; the reason was {reason:?}"
        );
    }
}
