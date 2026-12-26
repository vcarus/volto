use super::*;
use bytes::BytesMut;

use crate::h3::error::Violation;
use crate::h3::handle::{Established, Handle, Shared};
use crate::h3::settings::Settings;

/// The stream ids of client-initiated bidirectional streams are multiples of four, so "the next
/// one" is four past the last (RFC 9000 §2.1).
#[test]
fn the_goaway_identifier_is_the_first_request_not_served() {
    assert_eq!(REQUEST_STREAM_STEP, 4);
    assert_eq!(next_request_id(None), 0);
    assert_eq!(next_request_id(Some(0)), 4);
    assert_eq!(next_request_id(Some(16)), 20);
}

/// The identifier is written as a QUIC varint, so the arithmetic must stay inside one however
/// absurd the stream id it starts from. A saturating `u64::MAX` would reach `put_varint`'s
/// assertion instead of the wire.
#[test]
fn the_goaway_identifier_stays_inside_a_varint() {
    let max = crate::varint::VARINT_MAX;

    for last_accepted in [max - REQUEST_STREAM_STEP, max, u64::MAX] {
        let identifier = next_request_id(Some(last_accepted));
        assert!(
            identifier <= max,
            "{last_accepted} produced {identifier}, past the varint maximum"
        );
        // Encodable is the property that matters: this is the call `shutdown` makes.
        let mut buf = BytesMut::new();
        put_varint(&mut buf, identifier);
    }

    assert_eq!(next_request_id(Some(max - REQUEST_STREAM_STEP)), max);
}

/// Stack-encoded GOAWAY frames match `frame::GOAWAY` + `varint_len(id)` + `id` across all four
/// QUIC varint widths (1, 2, 4, and 8 bytes).
#[test]
fn goaway_encodes_on_the_stack_for_every_varint_width() {
    let cases = [
        (0_u64, 1_usize),
        (63, 1),
        (64, 2),
        (16_383, 2),
        (16_384, 4),
        ((1 << 30) - 1, 4),
        (1 << 30, 8),
        (crate::varint::VARINT_MAX, 8),
    ];

    for (id, expected_id_len) in cases {
        let (buf, len) = encode_goaway(id);
        assert_eq!(len, 2 + expected_id_len, "id = {id}");

        let mut expected = BytesMut::new();
        frame::put_header(&mut expected, frame::GOAWAY, len_u64(varint_len(id)));
        put_varint(&mut expected, id);

        assert_eq!(&buf[..len], &expected[..], "id = {id}");
        assert_eq!(u64::from(buf[0]), frame::GOAWAY, "id = {id}");
        assert_eq!(usize::from(buf[1]), expected_id_len, "id = {id}");
    }
}

/// The usual case, and the one that must cost nothing: the frame was read before the request asked.
#[tokio::test(start_paused = true)]
async fn settings_that_were_read_are_not_waited_for() {
    let shared = Shared::default();
    let start = tokio::time::Instant::now();
    let settings = shared.peer_settings(start + PEER_SETTINGS_WAIT);
    shared.settings_arrived(&Settings {
        datagrams: true,
        ..Settings::default()
    });

    settings.read().await;

    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(settings.datagrams());
}

/// The case the wait exists for: the request is here first, and the frame is read a moment later.
/// The wait ends then and not at the bound, and the flag already says what the frame said.
#[tokio::test(start_paused = true)]
async fn the_wait_ends_when_the_settings_are_read() {
    const LATER: Duration = Duration::from_millis(100);

    for datagrams in [true, false] {
        let shared = Arc::new(Shared::default());
        let start = tokio::time::Instant::now();
        let settings = shared.peer_settings(start + PEER_SETTINGS_WAIT);

        let reader = shared.clone();
        tokio::spawn(async move {
            tokio::time::sleep(LATER).await;
            reader.settings_arrived(&Settings {
                datagrams,
                fec: !datagrams,
                ..Settings::default()
            });
        });
        settings.read().await;

        assert_eq!(start.elapsed(), LATER, "datagrams: {datagrams}");
        assert_eq!(settings.datagrams(), datagrams);
        assert_eq!(settings.fec(), !datagrams);
    }
}

/// A peer that sends no SETTINGS holds a request until the bound and no longer, and the request is
/// then served without datagrams.
#[tokio::test(start_paused = true)]
async fn the_wait_ends_at_the_bound() {
    let shared = Shared::default();
    let start = tokio::time::Instant::now();
    let settings = shared.peer_settings(start + PEER_SETTINGS_WAIT);

    settings.read().await;

    assert_eq!(start.elapsed(), PEER_SETTINGS_WAIT);
    assert!(!settings.datagrams());
}

/// The bound runs from the handshake, so a request that arrives after it does not wait: a peer that
/// never sends SETTINGS pays once per connection and not once per session.
#[tokio::test(start_paused = true)]
async fn a_request_after_the_bound_does_not_wait() {
    let shared = Shared::default();
    let settings = shared.peer_settings(tokio::time::Instant::now() + PEER_SETTINGS_WAIT);
    tokio::time::sleep(PEER_SETTINGS_WAIT * 2).await;

    let asked = tokio::time::Instant::now();
    settings.read().await;

    assert_eq!(asked.elapsed(), Duration::ZERO);
}

/// The connection ending ends the wait: nothing will read the frame.
#[tokio::test(start_paused = true)]
async fn the_wait_ends_with_the_connection() {
    let shared = Shared::default();
    let start = tokio::time::Instant::now();
    let settings = shared.peer_settings(start + PEER_SETTINGS_WAIT);
    drop(shared);

    settings.read().await;

    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// A quiet close after a violation reports the violation, as every other close for a reason of this
/// endpoint's own does.
///
/// The violation closed the connection first, and the quiet close graded as routine would otherwise
/// hide it from the closing log line.
#[tokio::test]
async fn a_quiet_close_does_not_hide_an_earlier_violation() {
    let (_client, server) = crate::quic::tests::default_loopback_pair().await;
    let handle = Handle::for_tests(server.clone());
    let uni = || async { server.open_uni().await.expect("open a stream") };
    let connection = Connection {
        core: Established::for_tests(handle, [uni().await, uni().await, uni().await]),
        last_accepted: None,
        going_away: None,
    };

    let _ = connection.core.handle.fail(Violation::connection(
        Code::H3_FRAME_UNEXPECTED,
        "a frame the peer may not send",
    ));
    let ConnectionError::Local(reported) = connection.close_quietly("idle") else {
        panic!("the connection was closed by this endpoint");
    };
    assert_eq!(reported.code(), Code::H3_FRAME_UNEXPECTED, "{reported}");
}

/// A GOAWAY write that fails because a violation already closed the connection reports that
/// violation, and not quinn's "closed".
#[tokio::test]
async fn a_goaway_after_a_violation_reports_the_violation() {
    let (_client, server) = crate::quic::tests::default_loopback_pair().await;
    let handle = Handle::for_tests(server.clone());
    let uni = || async { server.open_uni().await.expect("open a stream") };
    let mut connection = Connection {
        core: Established::for_tests(handle, [uni().await, uni().await, uni().await]),
        last_accepted: None,
        going_away: None,
    };

    let _ = connection.core.handle.fail(Violation::connection(
        Code::H3_FRAME_UNEXPECTED,
        "a frame the peer may not send",
    ));
    let Err(ConnectionError::Local(reported)) = connection.shutdown().await else {
        panic!("the GOAWAY write must fail with this endpoint's violation");
    };
    assert_eq!(reported.code(), Code::H3_FRAME_UNEXPECTED, "{reported}");
}
