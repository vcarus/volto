// ---------------------------------------------------------------------------
// o: an unknown first frame that never ends
// ---------------------------------------------------------------------------

use super::*;

/// An unknown frame whose declared length never ends, sent first on the
/// control stream, is refused from its header with H3_MISSING_SETTINGS.
///
/// RFC 9114 §9 has the decoder discard an unknown frame's payload as it
/// arrives, so a first-frame verdict that waited for the frame to end would
/// never be reached, and a peer could keep its connection without ever sending
/// SETTINGS. RFC 9114 §6.2.1's rule turns on the type alone, so the frame
/// header decides it (`frame::misplaced`).
///
/// The first half is a peer that has not authenticated: the close is
/// H3_MISSING_SETTINGS, not the H3_NO_ERROR of D76's deadline. The second half
/// authenticates first and then opens its control stream the same way: the
/// credentials do not lift the rule.
#[tokio::test]
async fn an_unfinished_unknown_first_frame_is_refused_from_its_header() {
    /// An unknown frame declaring the largest length a varint can carry
    /// (2^62-1), of which one byte is sent.
    fn endless_unknown_frame() -> Vec<u8> {
        let mut wire = BytesMut::new();
        varint::put_varint(&mut wire, GREASE);
        varint::put_varint(&mut wire, (1u64 << 62) - 1);
        wire.extend_from_slice(b"\x00");
        wire.to_vec()
    }

    let server = TestServer::start_with(&format!("{IMPATIENT}{}", auth_section(&[USER]))).await;

    let (_endpoint, unauthenticated) = silent_peer(&server).await;
    let _control =
        open_uni_stream(&unauthenticated, STREAM_CONTROL, &endless_unknown_frame()).await;
    close_reason(
        &unauthenticated,
        H3_MISSING_SETTINGS,
        Duration::from_secs(6),
    )
    .await;

    let (_endpoint, authenticated) = silent_peer(&server).await;
    let (mut send, mut recv) = authenticated
        .open_bi()
        .await
        .expect("open a request stream");
    send.write_all(&authenticated_connect_headers_frame(
        DENIED_TARGET,
        &basic_credentials(USER.0, USER.1),
    ))
    .await
    .expect("send an authenticated CONNECT request");
    let (frame_type, payload) = read_frame(&mut recv).await;
    assert_eq!(frame_type, FRAME_HEADERS);
    assert_eq!(
        status_of(&payload),
        "403",
        "the credentials must be accepted before the control stream opens"
    );

    let _control = open_uni_stream(&authenticated, STREAM_CONTROL, &endless_unknown_frame()).await;
    close_reason(&authenticated, H3_MISSING_SETTINGS, Duration::from_secs(6)).await;
}
