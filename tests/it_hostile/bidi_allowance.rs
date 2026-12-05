// ---------------------------------------------------------------------------
// n: the request-stream allowance
// ---------------------------------------------------------------------------

use super::*;

/// `max_streams_bidi` is what stops a peer from opening request streams without
/// end, and like the unidirectional allowance it is enforced by the peer's own
/// stack.
///
/// Two is enough to show the shape. What matters is the second half: the streams
/// already open are not disturbed by the peer asking for one too many, so a
/// client that runs into its own allowance loses nothing it already had.
#[tokio::test]
async fn the_bidirectional_stream_limit_caps_what_one_peer_can_open() {
    let server =
        TestServer::start_with(&format!("[limits]\nmax_streams_bidi = 2\n{ALLOW_PRIVATE}")).await;
    let echo = spawn_echo_target().await;
    let (_endpoint, connection) = connect_quic(&server).await;

    let mut tunnels = Vec::new();
    for _ in 0..2 {
        let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");
        send.write_all(&connect_headers_frame(&echo.to_string()))
            .await
            .expect("send a CONNECT request");

        let (frame_type, payload) = read_frame(&mut recv).await;
        assert_eq!(frame_type, FRAME_HEADERS);
        assert_eq!(status_of(&payload), "200", "the tunnel must be opened");
        tunnels.push((send, recv));
    }

    assert!(
        tokio::time::timeout(Duration::from_millis(500), connection.open_bi())
            .await
            .is_err(),
        "a third request stream must not be granted"
    );
    assert!(
        connection.close_reason().is_none(),
        "asking for one stream too many is not a protocol violation"
    );

    // The tunnels that were admitted still carry traffic.
    let (send, recv) = &mut tunnels[0];
    send.write_all(&frame(FRAME_DATA, b"payload"))
        .await
        .expect("send payload through the tunnel");
    let (frame_type, payload) = read_frame(recv).await;
    assert_eq!(frame_type, FRAME_DATA);
    assert_eq!(payload, b"payload");
}
