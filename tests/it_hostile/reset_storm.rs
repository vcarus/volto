// ---------------------------------------------------------------------------
// p: a storm of resets
// ---------------------------------------------------------------------------

use super::*;

/// Nothing rate-limits how fast a peer may open and reset request streams, and nothing has to: what
/// a stream costs while it lives is bounded, and this is the proof that it costs nothing once it is
/// gone.
///
/// Each round of the storm fills the budget exactly -- sixteen announcements of the largest field
/// section the server will buffer -- and then resets every one of them, so the connection's whole
/// budget passes through the charge path a dozen times. If a single charge were left behind, the
/// sixteen full-sized announcements afterwards could not all fit -- which is exactly what the last
/// block measures.
///
/// A round does not reset until the server has been seen to refuse a seventeenth announcement: that
/// refusal is the only on-wire proof that the sixteen were read and charged before they died.
/// Without it the resets win the race every time -- a `RESET_STREAM` that overtakes three bytes of
/// announcement is read by nobody -- and the storm would pass through the charge path not once.
///
/// The storm runs on an authenticated connection, because seventeen streams at once is one past
/// what an unauthenticated one may hold (`quic::INITIAL_BIDI_STREAMS`) -- and because that is where
/// the property matters: a leaked charge is a leak against the 1024 streams a connection past the
/// door has to spend, not against sixteen.
#[tokio::test(flavor = "multi_thread")]
async fn a_storm_of_reset_requests_leaves_the_budget_where_it_was() {
    /// One leaked charge in any of these is enough to be caught below; the repetitions are for the
    /// leak that only happens on an unlucky interleaving.
    const ROUNDS: usize = 12;

    let server = TestServer::start().await;
    let (_endpoint, connection) = connect_quic(&server).await;

    authenticate(&connection, None).await;

    for _ in 0..ROUNDS {
        let mut streams = Vec::new();
        for _ in 0..=FULL_SIZED_FRAMES_THAT_FIT {
            streams.push(announce_full_sized_headers(&connection).await);
        }
        let mut batch = collect_refusals(streams, FULL_SIZED_FRAMES_THAT_FIT + 1);

        let (_, response) = tokio::time::timeout(TIMEOUT, batch.answers.recv())
            .await
            .expect("one announcement past the budget must be refused")
            .expect("the refusal arrives on a live stream");
        let response = response.expect("the refusal must be a 431 response, not a bare reset");
        assert_eq!(
            status_of_response(&response),
            "431",
            "the budget is full, so every other announcement of this round is charged"
        );

        for mut send in batch.held {
            let _ = send.reset(quicapi::VarInt::from_u32(H3_REQUEST_CANCELLED as u32));
        }
    }

    // Exactly the budget, announced all at once: not one of these may be refused, and a leaked
    // charge is what would refuse one. The server releases the last round's charges a moment after
    // its resets arrive, and that moment is not visible from here, so an attempt that sees a
    // refusal is reset in turn and tried again after a longer settle. A leaked charge is permanent
    // and refuses one announcement in every attempt.
    const ATTEMPTS: u32 = 3;
    let mut settle = Duration::from_millis(200);
    for attempt in 1..=ATTEMPTS {
        stays_open(
            &connection,
            settle,
            "a storm of reset requests must not end the connection",
        )
        .await;

        let mut streams = Vec::new();
        for _ in 0..FULL_SIZED_FRAMES_THAT_FIT {
            streams.push(announce_full_sized_headers(&connection).await);
        }
        let mut batch = collect_refusals(streams, FULL_SIZED_FRAMES_THAT_FIT);

        let response =
            match tokio::time::timeout(Duration::from_secs(1), batch.answers.recv()).await {
                Err(_elapsed) => {
                    // Checked while `batch` still holds the sending halves: a dropped one would end
                    // its stream mid-frame, which is a verdict of its own.
                    stays_open(
                        &connection,
                        Duration::from_millis(200),
                        "a budget that survived the storm must not cost the connection",
                    )
                    .await;
                    return;
                }
                Ok(None) => panic!("every held stream ended unexpectedly without an answer"),
                Ok(Some((index, Err(error)))) => {
                    panic!("held stream {index} was reset unexpectedly: {error}")
                }
                Ok(Some((_, Ok(response)))) => response,
            };
        assert!(
            attempt < ATTEMPTS,
            "the budget did not survive the storm: in each of {ATTEMPTS} attempts a full-sized \
             request was answered {}",
            status_of_response(&response)
        );
        for mut send in batch.held {
            let _ = send.reset(quicapi::VarInt::from_u32(H3_REQUEST_CANCELLED as u32));
        }
        settle *= 2;
    }
}
