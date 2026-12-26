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
        admission: RequestAdmission::default(),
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
        admission: RequestAdmission::default(),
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

/// Exhaustively BFS-explores reachable `(last_accepted, going_away)` states of
/// [`RequestAdmission`] across out-of-order client bidirectional stream IDs and repeated `GOAWAY`
/// triggers, proving RFC 9114 §5.2 non-increasing GOAWAY IDs, strict rejection of all
/// `id >= going_away` without mutating `last_accepted`, admission of all `id < going_away`, and
/// `goaway_id <= VARINT_MAX` (D169).
#[test]
fn model_check_goaway_request_admission_and_monotonicity() {
    use std::collections::{HashSet, VecDeque};

    use crate::varint::VARINT_MAX;

    let stream_ids = [0, 4, 8, 12, VARINT_MAX - 4, VARINT_MAX];
    let initial = RequestAdmission::default();

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(initial);
    queue.push_back(initial);

    while let Some(state) = queue.pop_front() {
        // State invariant: any active GOAWAY identifier fits in a QUIC varint and stays strictly
        // above every previously accepted stream below `VARINT_MAX`.
        if let Some(goaway) = state.going_away {
            assert!(goaway <= VARINT_MAX);
            if let Some(last) = state.last_accepted
                && last < VARINT_MAX
            {
                assert!(goaway > last);
            }
        }

        // Transition 1: receive a client request stream (including out-of-order arrivals).
        for &id in &stream_ids {
            let mut next = state;
            let admitted = next.accept(id);
            match state.going_away {
                Some(goaway) if id >= goaway => {
                    assert!(!admitted, "stream {id} must be rejected at GOAWAY {goaway}");
                    assert_eq!(
                        next, state,
                        "rejected stream {id} must not mutate admission state"
                    );
                }
                _ => {
                    assert!(admitted, "stream {id} must be admitted before GOAWAY");
                    let expected_last = Some(state.last_accepted.map_or(id, |prev| prev.max(id)));
                    assert_eq!(next.last_accepted, expected_last);
                    assert_eq!(next.going_away, state.going_away);
                }
            }
            if visited.insert(next) {
                queue.push_back(next);
            }
        }

        // Transition 2: trigger GOAWAY (including repeated triggers).
        let mut next = state;
        let goaway_id = next.shutdown();
        assert!(goaway_id <= VARINT_MAX);
        assert_eq!(next.going_away, Some(goaway_id));
        assert_eq!(next.last_accepted, state.last_accepted);
        if let Some(prev_goaway) = state.going_away {
            assert!(
                goaway_id <= prev_goaway,
                "RFC 9114 §5.2: GOAWAY id {goaway_id} exceeded previous {prev_goaway}"
            );
        }
        if let Some(last) = state.last_accepted
            && last < VARINT_MAX
        {
            assert!(
                goaway_id > last,
                "GOAWAY id {goaway_id} must stay above accepted stream {last}"
            );
        }
        if visited.insert(next) {
            queue.push_back(next);
        }
    }

    assert!(
        visited.len() >= 10,
        "BFS must explore non-trivial GOAWAY states, saw {}",
        visited.len()
    );
}
