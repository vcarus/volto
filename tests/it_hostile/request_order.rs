// ---------------------------------------------------------------------------
// j7: a request stream's frames are judged by their order too
// ---------------------------------------------------------------------------

use super::*;

/// A request stream that opens with DATA ends the connection.
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
//# Receipt of an invalid sequence of frames MUST be treated as a
//# connection error of type H3_FRAME_UNEXPECTED. In particular, a
//# DATA frame before any HEADERS frame, or a HEADERS or DATA frame
//# after the trailing HEADERS frame, is considered invalid.
///
/// DATA is what a request body is made of, so nothing about it is out of place on a request stream
/// except its arriving first. The frame decoder settles it from the type all the same, because it
/// reads a request stream under the request's rules only up to the HEADERS. This is the one verdict
/// here a peer can trip without sending a frame that is wrong anywhere.
#[tokio::test]
async fn a_data_frame_before_any_headers_ends_the_connection() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = connect_quic(&server).await;

    // Non-empty: an empty DATA frame carries nothing to hand the reader, and this test is about
    // what the reader does with a body that arrives before the request it belongs to.
    let (mut send, _recv) = connection.open_bi().await.expect("open a request stream");
    send.write_all(&frame(FRAME_DATA, b"a body with no request in front of it"))
        .await
        .expect("send a DATA frame");

    let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
    assert_eq!(
        closed_with, H3_FRAME_UNEXPECTED,
        "a request stream opening with DATA; the reason was {reason:?}"
    );
    assert!(
        reason.contains("does not begin with HEADERS"),
        "the reason {reason:?} does not name the offence"
    );
}

/// The same verdict from the DATA frame's header alone, with no payload byte and the stream left
/// open: the type and the place settle it.
#[tokio::test]
async fn a_data_frame_header_before_any_headers_ends_the_connection() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = connect_quic(&server).await;

    // Held rather than dropped, so the stream is not finished.
    let _held = announce_frame(&connection, FRAME_DATA, 1000).await;

    let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
    assert_eq!(
        closed_with, H3_FRAME_UNEXPECTED,
        "a request stream announcing DATA first; the reason was {reason:?}"
    );
}
