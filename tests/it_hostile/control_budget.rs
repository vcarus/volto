// ---------------------------------------------------------------------------
// e3: the control stream's own buffering budget
// ---------------------------------------------------------------------------

use super::*;

/// A peer that has filled the connection's HEADERS budget with request streams
/// must still be able to send its own control frames.
///
/// The budget hands out a *stream* error (D77), and there is no such
/// thing on the control stream: RFC 9114 §6.2.1 makes anything that ends it a
/// connection error. So a shared budget would mean a peer could be disconnected
/// for its own well-formed SETTINGS -- which is why the control stream is given
/// a budget of its own (`BufferBudget::unshared`).
///
/// The refusal is what proves the budget really is full at the moment the
/// control frames arrive; which stream is refused is up to the order the
/// server's tasks reach them in, so it is looked for rather than expected on a
/// particular one.
///
/// Filling the budget takes seventeen streams at once, which is one past what
/// an unauthenticated connection may hold (`quic::INITIAL_BIDI_STREAMS`), so
/// the door is walked through first. The control stream's own budget is not a
/// property of who is on the connection, and the state this puts the connection
/// in — request budget full, control frames arriving — is unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn the_control_stream_does_not_share_the_request_buffering_budget() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = connect_quic(&server).await;

    authenticate(&connection, None).await;

    let mut streams = Vec::new();
    for _ in 0..=FULL_SIZED_FRAMES_THAT_FIT {
        streams.push(announce_full_sized_headers(&connection).await);
    }
    // The batch holds the sending halves for the rest of the test, which is what
    // keeps the budget full while the control stream is judged.
    let mut batch = collect_refusals(streams, FULL_SIZED_FRAMES_THAT_FIT + 1);

    let (_, response) = tokio::time::timeout(TIMEOUT, batch.answers.recv())
        .await
        .expect("one request past the budget must be refused")
        .expect("the refusal arrives on a live stream");
    assert_eq!(
        status_of_response(&response),
        "431",
        "the budget is full, which is the state the control stream is judged in"
    );

    // Two frames the control stream is entitled to send, both of them carrying a
    // payload: a zero-length frame would be charged nothing and would prove
    // nothing about whose budget it came out of.
    let mut control = harmless_settings();
    control.extend_from_slice(&varint_frame(FRAME_MAX_PUSH_ID, 8));
    let mut control = open_uni_stream(&connection, STREAM_CONTROL, &control).await;

    stays_open(
        &connection,
        Duration::from_millis(500),
        "well-formed control frames must not be refused while the request budget is full",
    )
    .await;

    // The window alone does not prove the frames were read: a control task
    // scheduled late would pass it. A CANCEL_PUSH behind them is H3_ID_ERROR
    // (RFC 9114 §7.2.3), and its reason names it, so the close it draws can
    // come only from a reader that took the SETTINGS and the MAX_PUSH_ID first.
    control
        .write_all(&varint_frame(FRAME_CANCEL_PUSH, 7))
        .await
        .expect("send a CANCEL_PUSH behind the accepted frames");
    let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
    assert_eq!(
        closed_with, H3_ID_ERROR,
        "the CANCEL_PUSH behind the control frames must be what closes the connection; the \
         reason was {reason:?}"
    );
    assert!(
        reason.contains("CANCEL_PUSH for push ID 7"),
        "the close must come from the CANCEL_PUSH, not from an earlier control frame; the \
         reason was {reason:?}"
    );
}
