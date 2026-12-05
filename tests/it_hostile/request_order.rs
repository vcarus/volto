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
/// The one rule in this section that a frame *type* cannot settle: DATA is what
/// a request body is made of, so nothing about it is out of place on a request
/// stream except its arriving first. That makes this the only verdict here the
/// reader of the request has to reach rather than the frame decoder, and the
/// only one a peer can trip without sending a frame that is wrong anywhere.
#[tokio::test]
async fn a_data_frame_before_any_headers_ends_the_connection() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = connect_quic(&server).await;

    // Non-empty: an empty DATA frame carries nothing to hand the reader, and
    // this test is about what the reader does with a body that arrives before
    // the request it belongs to.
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
