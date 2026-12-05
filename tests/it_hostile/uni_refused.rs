// ---------------------------------------------------------------------------
// i: unidirectional streams the server will not serve
// ---------------------------------------------------------------------------

use super::*;

/// A unidirectional stream of a type this server does not know costs that
/// stream and nothing else.
///
/// The rule is RFC 9114 §6.2's: unknown stream types are aborted or discarded
/// and MUST NOT be a connection error of any kind. A greasing client is exactly
/// the peer testing this, and it is a well-behaved one.
#[tokio::test]
async fn a_unidirectional_stream_of_an_unknown_type_costs_one_stream() {
    let server = TestServer::start().await;
    let (_endpoint, connection) = connect_quic(&server).await;

    let greased = open_uni_stream(&connection, GREASE, b"nothing here means anything").await;

    let stopped = tokio::time::timeout(TIMEOUT, greased.stopped())
        .await
        .expect("the server must not read an unknown stream indefinitely")
        .expect("the stream must be stopped, not broken");
    assert_eq!(
        stopped.map(quicapi::VarInt::into_inner),
        Some(H3_STREAM_CREATION_ERROR),
        "an unknown stream type is aborted, and the peer is told which code with"
    );

    assert!(
        connection.close_reason().is_none(),
        "an unknown stream type must not be a connection error of any kind"
    );
    still_serving(&connection).await;
}

/// The three ways a peer can break a critical-stream rule with a stream rather
/// than a frame.
///
/// All three are connection errors, and the code is the assertion: a second
/// control stream and a client-initiated push stream are both
/// H3_STREAM_CREATION_ERROR, while a control stream the peer finishes -- however
/// politely -- is H3_CLOSED_CRITICAL_STREAM. A test client that got these wrong
/// would take the connection down mid-tunnel, so what each one is answered with
/// is worth pinning separately.
#[tokio::test]
async fn unidirectional_streams_that_break_a_critical_stream_rule_end_the_connection() {
    for (name, code, second_stream, finish_control) in [
        (
            "a client-initiated push stream",
            H3_STREAM_CREATION_ERROR,
            Some(STREAM_PUSH),
            false,
        ),
        (
            "a second control stream",
            H3_STREAM_CREATION_ERROR,
            Some(STREAM_CONTROL),
            false,
        ),
        (
            "a control stream the peer closed",
            H3_CLOSED_CRITICAL_STREAM,
            None,
            true,
        ),
    ] {
        let server = TestServer::start().await;
        let (_endpoint, connection) = connect_quic(&server).await;

        // The legitimate control stream first, in every case: two of the
        // offences are about a *second* stream, and the third is about this one
        // ending.
        let mut control = open_uni_stream(&connection, STREAM_CONTROL, &harmless_settings()).await;

        if let Some(stream_type) = second_stream {
            let _second = open_uni_stream(&connection, stream_type, &[]).await;
        }
        if finish_control {
            control.finish().expect("finish the control stream");
        }

        let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
        assert_eq!(
            closed_with, code,
            "{name}: wrong close code; the reason was {reason:?}"
        );
        assert!(
            !reason.is_empty(),
            "{name}: the peer must be told what it did"
        );
    }
}

/// A peer gets one QPACK encoder stream and one decoder stream; a second of
/// either kind ends the connection.
///
//= https://www.rfc-editor.org/rfc/rfc9204#section-4.2
//# Each endpoint MUST initiate, at most, one encoder stream and, at most,
//# one decoder stream.  Receipt of a second instance of either stream type
//# MUST be treated as a connection error of type H3_STREAM_CREATION_ERROR.
///
/// Neither stream carries anything this server acts on -- it advertises a table
/// capacity of zero -- which is exactly why the count needs a test: a duplicate
/// that went unnoticed would cost nothing visible until a peer opened them by
/// the dozen.
#[tokio::test]
async fn a_second_qpack_stream_of_either_kind_ends_the_connection() {
    for (name, stream_type) in [
        ("a second QPACK encoder stream", STREAM_QPACK_ENCODER),
        ("a second QPACK decoder stream", STREAM_QPACK_DECODER),
    ] {
        let server = TestServer::start().await;
        let (_endpoint, connection) = connect_quic(&server).await;

        // Both held rather than dropped: dropping a `quinn::SendStream` finishes
        // it, and the offence is a second stream existing rather than a first
        // one ending.
        let _first = open_uni_stream(&connection, stream_type, &[]).await;
        let _second = open_uni_stream(&connection, stream_type, &[]).await;

        let (closed_with, reason) = application_close(&connection, TIMEOUT).await;
        assert_eq!(
            closed_with, H3_STREAM_CREATION_ERROR,
            "{name}: wrong close code; the reason was {reason:?}"
        );
        assert!(
            reason.contains("a second QPACK stream"),
            "{name}: the reason {reason:?} does not name the offence"
        );
    }
}
