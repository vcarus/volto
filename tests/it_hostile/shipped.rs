// ---------------------------------------------------------------------------
// The shipped numbers
// ---------------------------------------------------------------------------

use super::*;

/// The shipped bound on a silent, unauthenticated peer: two 60s idle timeouts.
///
/// Both edges are asserted. That it fires at all is what row (b) is about; that
/// it does not fire *early* is what keeps a client which merely took its time
/// over the first request from being hung up on.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "shipped config: waits out 2 x 60s"]
async fn the_shipped_bound_closes_a_silent_peer() {
    let server = TestServer::start_with("").await;
    let (_endpoint, connection) = silent_peer(&server).await;

    let started = Instant::now();
    close_reason(&connection, H3_NO_ERROR, Duration::from_secs(150)).await;

    let elapsed = started.elapsed();
    assert!(
        elapsed > Duration::from_secs(100) && elapsed < Duration::from_secs(140),
        "the shipped bound is two 60s idle timeouts, and this took {elapsed:?}"
    );
}

/// The shipped bound is absolute: streams opened while it runs do not move it.
///
/// Half an idle timeout apart, which is well inside the window a rearmed timer
/// would keep resetting. The connection still goes at two idle timeouts from the
/// handshake.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "shipped config: waits out 2 x 60s"]
async fn the_shipped_bound_is_not_extended_by_new_streams() {
    let server = TestServer::start_with("").await;
    let (_endpoint, connection) = silent_peer(&server).await;

    let poking = tokio::spawn({
        let connection = connection.clone();
        async move {
            // Held open on purpose: a finished stream is a request that ended,
            // and what is under test is one that merely started.
            let mut open = Vec::new();
            while let Ok((mut send, recv)) = connection.open_bi().await {
                if send.write_all(&[0x01]).await.is_err() {
                    break;
                }
                open.push((send, recv));
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    });

    let started = Instant::now();
    close_reason(&connection, H3_NO_ERROR, Duration::from_secs(150)).await;
    poking.abort();

    let elapsed = started.elapsed();
    assert!(
        elapsed > Duration::from_secs(100) && elapsed < Duration::from_secs(140),
        "opening streams must not extend the bound, and this took {elapsed:?}"
    );
}

/// The shipped deadline on a refusal the peer will not read: one 60s idle
/// timeout, then the request stream is reset.
///
/// No `[auth]` section, so the first request authenticates and the connection
/// bound is out of the way: what is measured is the write deadline alone.
///
/// Not a byte is read, and the reset is watched for with `received_reset`
/// rather than by trying to read the answer: reading is what would grow the
/// window and let the answer through, which is the whole condition being
/// reproduced. Both edges are asserted -- a deadline that fired at once would
/// cut off a client that was merely slow, and one that never fired is the
/// finding this row exists for.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "shipped config: waits out 60s"]
async fn the_shipped_write_deadline_ends_an_unread_refusal() {
    let server = TestServer::start_with("").await;
    let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], windowless_transport());
    let connection = finish_connect(&endpoint, server.addr)
        .await
        .expect("handshake");

    let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");
    let started = Instant::now();
    send.write_all(&connect_headers_frame(DENIED_TARGET))
        .await
        .expect("send a request that will be refused");

    let reset = tokio::time::timeout(Duration::from_secs(120), recv.received_reset())
        .await
        .expect("the server must not wait for a window that is not coming")
        .expect("the request stream must be reset, not broken");
    assert_eq!(
        reset.map(quicapi::VarInt::into_inner),
        Some(H3_REQUEST_CANCELLED),
        "an abandoned answer is a cancelled request"
    );

    let elapsed = started.elapsed();
    assert!(
        elapsed > Duration::from_secs(45) && elapsed < Duration::from_secs(90),
        "the shipped write deadline is one 60s idle timeout, and this took {elapsed:?}"
    );
    stays_open(
        &connection,
        Duration::from_millis(300),
        "the connection must survive a stream it could not answer",
    )
    .await;
}
