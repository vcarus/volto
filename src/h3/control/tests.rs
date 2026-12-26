use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::super::router::DatagramDrops;
use std::time::Duration;

use bytes::Bytes;

use super::*;
use crate::h3::handle::Established;

fn settings(datagrams: bool) -> Item {
    Item::Frame(Frame::Settings(crate::h3::settings::Settings {
        datagrams,
        connect_protocol: 0,
        fec: false,
        session: false,
    }))
}

#[test]
fn the_first_frame_must_be_settings() {
    let shared = Shared::default();

    for first in [
        Item::Frame(Frame::Goaway(0)),
        Item::Frame(Frame::MaxPushId(0)),
        Item::Data(Bytes::from_static(b"nope")),
        // A frame carrying nothing, and a frame this server cannot read, are both frames: neither
        // is SETTINGS.
        Item::Data(Bytes::new()),
        Item::Skipped {
            kind: 0x1f * 3 + 0x21,
        },
    ] {
        let error = Control::default()
            .accept(first, false, &shared)
            .expect_err("refused");
        assert_eq!(error.code(), Code::H3_MISSING_SETTINGS);
        assert!(error.is_connection_error());
    }

    assert!(
        Control::default()
            .accept(settings(true), false, &shared)
            .is_ok()
    );
}

/// RFC 9114 §9 once the connection is up: an unknown frame type on the control stream is ignored,
/// and greasing peers send them on purpose.
#[test]
fn an_unknown_frame_after_settings_is_ignored() {
    let shared = Shared::default();
    let mut control = Control::default();
    control
        .accept(settings(true), false, &shared)
        .expect("accepted");

    control
        .accept(
            Item::Skipped {
                kind: 0x1f * 6 + 0x21,
            },
            true,
            &shared,
        )
        .expect("ignored");

    // And the stream carries on working afterwards.
    control
        .accept(Item::Frame(Frame::Goaway(4)), true, &shared)
        .expect("accepted");
}

/// A grease frame is two bytes on the wire and a peer may send them for as long as the connection
/// lives, so a line apiece would be the highest ratio of journal to peer bytes in this server.
///
/// What is asserted here is that every one of them reaches the sampler, which is the half the log
/// cannot show: the schedule's whole point is that most occurrences produce no line, so a test
/// reading lines could not tell "sampled" from "stopped counting". The schedule itself (1, 2, 4, 8,
/// and seventeen lines for sixty-five thousand) is
/// `logfmt::tests::a_sampler_turns_a_flood_into_a_handful_of_lines`.
#[test]
fn every_skipped_frame_is_counted_and_only_a_few_are_said_out_loud() {
    const FLOOD: u64 = 1000;

    let shared = Shared::default();
    let mut control = Control::default();
    control
        .accept(settings(true), false, &shared)
        .expect("accepted");

    for kind in 0..FLOOD {
        control
            .accept(
                Item::Skipped {
                    kind: 0x1f * kind + 0x21,
                },
                true,
                &shared,
            )
            .expect("ignored");
    }

    assert_eq!(
        control.skipped.seen(),
        FLOOD,
        "the sampler has to see every skipped frame, or the count it reports \
             is not the size of the flood"
    );
}

/// The frame's value reaches every holder of the flag.
#[test]
fn the_peers_settings_reach_the_shared_flag() {
    for datagrams in [true, false] {
        let shared = Shared::default();
        let seen_by_a_session = shared.peer_settings(tokio::time::Instant::now());
        assert!(!seen_by_a_session.datagrams(), "nothing yet");
        assert!(!seen_by_a_session.is_read(), "nothing read yet");

        Control::default()
            .accept(settings(datagrams), false, &shared)
            .expect("accepted");

        assert_eq!(seen_by_a_session.datagrams(), datagrams);
        assert!(
            seen_by_a_session.is_read(),
            "the frame counts as read whatever it said, so a request that waits \
                 for it is not held by a peer that turns datagrams down"
        );
    }
}

/// After SETTINGS, every item but the four the stream carries is H3_FRAME_UNEXPECTED. An empty DATA
/// frame is a DATA frame like any other, and RFC 9114 §7.2.1 does not allow one here.
#[test]
fn every_other_frame_after_settings_is_unexpected() {
    let shared = Shared::default();
    for item in [
        Item::Data(Bytes::new()),
        Item::Data(Bytes::from_static(b"nope")),
        settings(true),
        Item::Frame(Frame::Headers(Bytes::new())),
        Item::Frame(Frame::PushPromise),
    ] {
        let mut control = Control::default();
        control
            .accept(settings(true), false, &shared)
            .expect("accepted");

        let error = control.accept(item, true, &shared).expect_err("refused");
        assert_eq!(error.code(), Code::H3_FRAME_UNEXPECTED);
        assert!(error.is_connection_error());
    }
}

/// This server never sends PUSH_PROMISE, so no push ID was ever mentioned and RFC 9114 §7.2.3 makes
/// every CANCEL_PUSH an H3_ID_ERROR.
#[test]
fn a_cancel_push_names_a_push_that_was_never_promised() {
    let shared = Shared::default();
    let mut control = Control::default();
    control
        .accept(settings(true), false, &shared)
        .expect("accepted");

    let error = control
        .accept(Item::Frame(Frame::CancelPush(7)), true, &shared)
        .expect_err("refused");
    assert_eq!(error.code(), Code::H3_ID_ERROR);
}

#[test]
fn a_max_push_id_may_grow_but_not_shrink() {
    let shared = Shared::default();
    let mut control = Control::default();
    control
        .accept(settings(true), false, &shared)
        .expect("accepted");

    for push_id in [9, 9, 12] {
        control
            .accept(Item::Frame(Frame::MaxPushId(push_id)), true, &shared)
            .expect("a push ID that does not shrink is allowed");
    }
    let error = control
        .accept(Item::Frame(Frame::MaxPushId(8)), true, &shared)
        .expect_err("a smaller push ID is refused");
    assert_eq!(error.code(), Code::H3_ID_ERROR);
}

#[test]
fn qpack_encoder_instructions_are_refused_except_a_zero_capacity() {
    for (first, what) in [
        (0b1000_0000, "an Insert with Name Reference"),
        (0b1111_1111, "an Insert with Name Reference, every bit set"),
        (0b0100_0000, "an Insert with Literal Name"),
        (0b0000_0000, "a Duplicate"),
        (0b0010_0001, "a capacity of 1"),
        (0b0011_1111, "a capacity of 31 or more"),
    ] {
        let error = qpack_instruction(QpackStream::Encoder, first).expect_err(what);
        assert_eq!(error.code(), Code::QPACK_ENCODER_STREAM_ERROR, "{what}");
        assert!(error.is_connection_error(), "{what}");
    }

    let more = qpack_instruction(QpackStream::Encoder, 0b0010_0000).expect("a capacity of 0");
    assert!(!more, "a capacity of 0 is complete in its first byte");
}

#[test]
fn qpack_decoder_instructions_are_refused_except_stream_cancellation() {
    for (first, what) in [
        (0b1000_0000, "a Section Acknowledgment"),
        (0b1111_1111, "a Section Acknowledgment, every bit set"),
        (0b0000_0000, "an Insert Count Increment of 0"),
        (0b0000_0001, "an Insert Count Increment of 1"),
        (0b0011_1111, "an Insert Count Increment of 63 or more"),
    ] {
        let error = qpack_instruction(QpackStream::Decoder, first).expect_err(what);
        assert_eq!(error.code(), Code::QPACK_DECODER_STREAM_ERROR, "{what}");
        assert!(error.is_connection_error(), "{what}");
    }

    let more = qpack_instruction(QpackStream::Decoder, 0b0100_0100).expect("cancel stream 4");
    assert!(!more, "a small stream id is complete in its first byte");
    let more = qpack_instruction(QpackStream::Decoder, 0b0111_1111).expect("cancel a big stream");
    assert!(more, "a stream id of 63 or more continues");
}

/// Bytes a QPACK stream can be built from without ending at its first one.
///
/// Unaimed bytes are no test of the state the property below is about: on the decoder stream only
/// `0b01xxxxxx` is an instruction this server accepts, and on the encoder stream only
/// `0b0010_0000`, so a generator that did not aim would compare two runs that had both refused byte
/// one.
///
/// `0x7f` is the Stream Cancellation whose 6-bit prefix is all ones, the one instruction in this
/// server's vocabulary whose integer continues, and it is here twice so that continuations are
/// common. `0xff` and `0x80` carry it on, `0x01` and `0x00` end it, and a long enough run of the
/// first two reaches [`MAX_INTEGER_CONTINUATION`]. `0x40` and `0x20` are the two instructions that
/// are complete in their first byte.
const QPACK_ALPHABET: [u8; 8] = [0x7f, 0x7f, 0xff, 0x80, 0x01, 0x00, 0x40, 0x20];

/// Feeds `chunks` to a fresh [`QpackProgress`] in order and reports what the stream drew.
///
/// The first violation, or the state left behind if there was none. Two runs agree only if they
/// refused at the same point for the same reason, or accepted everything and are equally far
/// through an integer.
fn judge_qpack(kind: QpackStream, chunks: &[&[u8]]) -> Result<QpackProgress, Violation> {
    let mut progress = QpackProgress::default();
    for chunk in chunks {
        for &byte in *chunk {
            progress.take(kind, byte)?;
        }
    }
    Ok(progress)
}

/// The peer chooses where its QPACK stream is cut, and the verdict may not depend on that.
///
/// `serve_qpack` judges whatever `read_chunk` hands it, and a peer may send one instruction a byte
/// at a time or a hundred in one packet. The state that has to survive a cut is an integer still
/// running from the last instruction, which is the only thing an instruction leaves behind.
///
/// Fed as one run and as an arbitrary split of the same bytes, in order. The oracle is the whole
/// run rather than a second implementation, which is what makes this a property of the cutting
/// alone.
#[test]
fn a_qpack_stream_is_judged_the_same_however_it_is_cut() {
    proptest::proptest!(|(shape: Vec<u8>, cuts: Vec<u8>, encoder: bool)| {
        let kind = if encoder {
            QpackStream::Encoder
        } else {
            QpackStream::Decoder
        };

        // Half the bytes are drawn from [`QPACK_ALPHABET`] and half are the generator's own, so
        // this covers both a stream that runs long enough to have a state and one that ends at its
        // first byte.
        let bytes: Vec<u8> = shape
            .iter()
            .map(|byte| {
                if byte & 1 == 0 {
                    QPACK_ALPHABET[usize::from(byte >> 1) % QPACK_ALPHABET.len()]
                } else {
                    *byte
                }
            })
            .collect();

        // Each cut is somewhere in the sequence, including both ends, so an empty fragment is a
        // shape the peer can send and this can produce.
        let mut points: Vec<usize> = cuts
            .iter()
            .map(|cut| usize::from(*cut) % (bytes.len() + 1))
            .collect();
        points.sort_unstable();

        let mut fragments: Vec<&[u8]> = Vec::new();
        let mut at = 0usize;
        for point in points {
            fragments.push(&bytes[at..point]);
            at = point;
        }
        fragments.push(&bytes[at..]);

        proptest::prop_assert_eq!(
            judge_qpack(kind, &fragments),
            judge_qpack(kind, &[&bytes[..]])
        );
    });
}

/// The limit itself, which the property above cannot pin.
///
/// That property compares one run of the bytes against a cut-up run of the same bytes, and the
/// state step is per byte, so the two agree by construction however long the integer is: it pins
/// determinism and nothing else. These two cases are what say where the limit falls.
///
/// RFC 9204 §4.1.1 requires integers "up to and including 62 bits long", which a 6-bit prefix
/// reaches in nine continuation bytes of seven bits each. A tenth is a value no conformant encoder
/// produces.
#[test]
fn a_qpack_integer_past_the_continuation_limit_ends_the_connection() {
    // Stream Cancellation whose 6-bit prefix is all ones, so its stream id continues, and then one
    // continuation byte more than the limit allows, none of them ending the integer.
    let mut stream = vec![0x7f];
    stream.extend_from_slice(&[0xff; MAX_INTEGER_CONTINUATION + 1]);

    let error = judge_qpack(QpackStream::Decoder, &[&stream])
        .expect_err("an integer past 62 bits is a connection error");

    assert_eq!(
        error.code(),
        Code::QPACK_DECODER_STREAM_ERROR,
        "the fault is on the peer's decoder stream, so it carries that stream's code"
    );
    assert!(
        format!("{error}").contains("an integer past 62 bits"),
        "the refusal must say what it refused: {error}"
    );
}

/// The other side of the same boundary: an integer equal to `2^62 - 1` (RFC 9204 §4.1.1's exact
/// 62-bit ceiling) is accepted, while `2^62` in nine continuation bytes and a 10-byte overlong
/// `0x80` chain are both rejected with `QPACK_DECODER_STREAM_ERROR`.
#[test]
fn a_qpack_integer_that_ends_at_the_limit_is_accepted() {
    // 2^62 - 1 = 0x3fff_ffff_ffff_ffff; minus 6-bit prefix 63 = 0x3fff_ffff_ffff_ffc0.
    // Encoded in 9 continuation bytes: 0xc0, 7 x 0xff, 0x3f.
    let max_62_bit = [0x7f, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f];
    let progress = judge_qpack(QpackStream::Decoder, &[&max_62_bit])
        .expect("2^62 - 1 is inside RFC 9204 §4.1.1's 62-bit ceiling");
    assert_eq!(
        progress,
        QpackProgress::Instruction,
        "a continuation byte with its top bit clear ends the integer"
    );

    // 2^62 = 0x4000_0000_0000_0000; minus 63 = 0x3fff_ffff_ffff_ffc1.
    // Still 9 continuation bytes, but the decoded value exceeds 2^62 - 1 by 1.
    let overflow_62_bit = [0x7f, 0xc1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f];
    let error = judge_qpack(QpackStream::Decoder, &[&overflow_62_bit])
        .expect_err("2^62 in 9 continuation bytes exceeds 62 bits");
    assert_eq!(error.code(), Code::QPACK_DECODER_STREAM_ERROR);
    assert!(error.is_connection_error());

    // 10 overlong `0x80` continuation bytes (value stays 63, but exceeds MAX_INTEGER_CONTINUATION).
    let mut overlong = vec![0x7f];
    overlong.extend_from_slice(&[0x80; MAX_INTEGER_CONTINUATION + 1]);
    let error = judge_qpack(QpackStream::Decoder, &[&overlong])
        .expect_err("10 continuation bytes exceed MAX_INTEGER_CONTINUATION");
    assert_eq!(error.code(), Code::QPACK_DECODER_STREAM_ERROR);
    assert!(error.is_connection_error());
}

/// Exhaustive parity check between frame-header placement (`FrameDecoder` / `frame::placement`)
/// and `Control::accept` across all `(Role, StreamKind, settings_seen, frame_type)` combinations
/// for the 7 known frame types, 4 reserved HTTP/2 types, and GREASE types.
#[test]
fn control_accept_matches_frame_placement_exhaustively() {
    use crate::h3::frame::{
        CANCEL_PUSH, DATA, FrameDecoder, GOAWAY, HEADERS, MAX_PUSH_ID, PUSH_PROMISE, SETTINGS,
        StreamKind, put_header,
    };

    let frame_types: &[u64] = &[
        DATA,
        HEADERS,
        CANCEL_PUSH,
        SETTINGS,
        PUSH_PROMISE,
        GOAWAY,
        MAX_PUSH_ID,
        // 4 reserved HTTP/2 frame types (RFC 9114 §7.2.8, §11.2.1).
        0x02,
        0x06,
        0x08,
        0x09,
        // GREASE / unknown frame types (RFC 9114 §7.2.8, §9).
        0x21,
        0x1f * 3 + 0x21,
        0x1f * 100 + 0x21,
    ];

    for (role, stream_kind) in [
        (Role::Server, StreamKind::ServerControl),
        (Role::Client, StreamKind::ClientControl),
    ] {
        for settings_seen in [false, true] {
            for &frame_type in frame_types {
                let mut decoder = FrameDecoder::new(stream_kind, BufferBudget::unshared());
                if settings_seen {
                    decoder.push(Bytes::from_static(&[0x04, 0x00]));
                    let first = decoder.next_item().expect("empty SETTINGS parses");
                    assert!(matches!(first, Some(Item::Frame(Frame::Settings(_)))));
                }

                // Minimal syntactically valid payload for each frame type.
                let payload: &[u8] = match frame_type {
                    CANCEL_PUSH | GOAWAY | MAX_PUSH_ID | PUSH_PROMISE => &[0x00],
                    _ => &[],
                };
                let mut wire = bytes::BytesMut::new();
                put_header(&mut wire, frame_type, crate::varint::len_u64(payload.len()));
                wire.extend_from_slice(payload);
                decoder.push(wire.freeze());
                let decoded = decoder.next_item();

                // Reserved HTTP/2 frame types are rejected at the frame layer before placement and
                // have no `Item` representation.
                if matches!(frame_type, 0x02 | 0x06 | 0x08 | 0x09) {
                    let err = decoded.expect_err("reserved HTTP/2 frame must be rejected");
                    let frame::Error::Protocol(v) = err else {
                        panic!("expected protocol violation for reserved {frame_type:#x}");
                    };
                    assert_eq!(v.code(), Code::H3_FRAME_UNEXPECTED);
                    assert!(v.is_connection_error());
                    continue;
                }

                let item = match frame_type {
                    DATA => Item::Data(Bytes::new()),
                    HEADERS => Item::Frame(Frame::Headers(Bytes::new())),
                    CANCEL_PUSH => Item::Frame(Frame::CancelPush(0)),
                    SETTINGS => settings(false),
                    PUSH_PROMISE => Item::Frame(Frame::PushPromise),
                    GOAWAY => Item::Frame(Frame::Goaway(0)),
                    MAX_PUSH_ID => Item::Frame(Frame::MaxPushId(0)),
                    other => Item::Skipped { kind: other },
                };

                let mut shared = Shared::default();
                shared.role = role;
                let mut control = Control::default();
                let accepted = control.accept(item, settings_seen, &shared);

                match decoded {
                    Err(frame::Error::Protocol(placement_err)) => {
                        let control_err = accepted.expect_err(&format!(
                            "Control::accept must reject {frame_type:#x} for {role:?} \
                             settings_seen={settings_seen} just as placement did"
                        ));
                        assert_eq!(
                            control_err.code(),
                            placement_err.code(),
                            "code mismatch for {role:?} settings_seen={settings_seen} \
                             frame_type={frame_type:#x}"
                        );
                        assert!(control_err.is_connection_error());
                    }
                    Err(frame::Error::Stream(err)) => {
                        panic!("unexpected stream error: {err}");
                    }
                    Ok(Some(_)) => {
                        if frame_type == CANCEL_PUSH {
                            let err = accepted.expect_err("CANCEL_PUSH is H3_ID_ERROR");
                            assert_eq!(err.code(), Code::H3_ID_ERROR);
                            assert!(err.is_connection_error());
                        } else {
                            accepted.unwrap_or_else(|err| {
                                panic!(
                                    "Control::accept rejected {frame_type:#x} for {role:?} \
                                     settings_seen={settings_seen}: {err}"
                                )
                            });
                        }
                    }
                    Ok(None) => panic!("incomplete frame for {frame_type:#x}"),
                }
            }
        }
    }
}

#[test]
fn a_goaway_identifier_may_shrink_but_not_grow() {
    let shared = Shared::default();
    let mut control = Control::default();
    control
        .accept(settings(true), false, &shared)
        .expect("accepted");

    control
        .accept(Item::Frame(Frame::Goaway(12)), true, &shared)
        .expect("accepted");
    control
        .accept(Item::Frame(Frame::Goaway(8)), true, &shared)
        .expect("a smaller identifier is allowed");

    let error = control
        .accept(Item::Frame(Frame::Goaway(9)), true, &shared)
        .expect_err("refused");
    assert_eq!(error.code(), Code::H3_ID_ERROR);
}

/// RFC 9114 §6.2.1 and RFC 9204 §4.2 stand while the connection does; once it is over, the same
/// ending is the peer saying goodbye a packet early.
#[test]
fn a_critical_stream_ending_is_a_fault_only_while_the_connection_lives() {
    let endings = [
        "the peer closed its control stream",
        "the peer reset its control stream: reset by peer: code 0",
        "the peer closed its QPACK encoder stream",
        "the peer reset its QPACK decoder stream: reset by peer: code 0",
    ];

    for ending in endings {
        let violation = critical_stream_closed(ending, None)
            .expect("a live connection must report every one of them");
        assert_eq!(violation.code(), Code::H3_CLOSED_CRITICAL_STREAM);
        assert!(violation.is_connection_error());
        assert!(
            violation.to_string().ends_with(ending),
            "the detail is carried into the message: {violation}"
        );
    }

    for closed in [
        quicapi::application_closed(0, Bytes::new()),
        quicapi::ConnectionError::TimedOut,
        quicapi::ConnectionError::LocallyClosed,
    ] {
        for ending in endings {
            assert!(
                critical_stream_closed(ending, Some(&closed)).is_none(),
                "a connection already closed by {closed} needs no fault report for \
                     {ending:?}"
            );
        }
    }
}

/// One poll of [`serve_qpack`] stops at the task's budget, however much of the stream quinn holds.
///
/// The stream carries 510 KB of one-byte Stream Cancellations and then its FIN, so the loop returns
/// only at the end. Read one chunk of under 1.5 KB at a time, that is far more than the 128 reads
/// of one budget. A loop that did not charge the budget would reach the end in its first poll.
#[tokio::test]
async fn one_poll_of_a_qpack_stream_stops_at_the_budget() {
    let (client, server) = crate::quic::tests::default_loopback_pair().await;
    let mut send = client.open_uni().await.expect("open the stream");
    // Above the barrier stream's default of 0, so quinn sends every byte of this stream before the
    // barrier's byte.
    send.set_priority(1).expect("set the stream priority");
    // Stream Cancellation for stream 0 (RFC 9204 §4.4.2), which this server accepts and reads past.
    send.write_all(&vec![0x40; 510_000])
        .await
        .expect("write the instructions");
    send.finish().expect("finish the stream");
    let recv = server.accept_uni().await.expect("accept the stream");
    // Read nothing, and wait until every byte and the FIN are in quinn.
    let mut barrier = client.open_uni().await.expect("open the barrier");
    barrier.write_all(&[0]).await.expect("write the barrier");
    barrier.finish().expect("finish the barrier");
    let mut seen = server.accept_uni().await.expect("accept the barrier");
    tokio::time::timeout(std::time::Duration::from_secs(5), seen.read_to_end(1))
        .await
        .expect("the barrier must arrive")
        .expect("read the barrier");

    let handle = Handle::for_tests(server.clone());
    // Inside a task of its own, so each poll runs with a whole budget.
    let polls = tokio::spawn(async move {
        let mut serving = std::pin::pin!(serve_qpack(&handle, recv, QpackStream::Decoder));
        let mut polls = 0;
        loop {
            polls += 1;
            let polled =
                std::future::poll_fn(|cx| std::task::Poll::Ready(serving.as_mut().poll(cx))).await;
            if polled.is_ready() || polls == 1000 {
                return polls;
            }
            // A new poll of this task starts with a new budget.
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the serving task");

    assert!(
        polls > 1,
        "one poll read the whole stream, past 510 KB, to its end"
    );
    assert!(
        polls < 1000,
        "the loop must make progress on every poll and reach the end"
    );
}

/// The peer writes the reason phrase of its CONNECTION_CLOSE, and the line that reports the end of
/// the datagram loop prints the error. A newline in the phrase must not start a second line in the
/// log.
#[test]
fn a_peer_close_reason_cannot_split_the_datagram_line() {
    let reason = Bytes::from_static(b"goodbye\nWARN forged line");
    let logged = crate::logfmt::captured("debug", || {
        datagrams_stopped(quicapi::application_closed(0x100, reason.clone()));
        datagrams_stopped(quicapi::transport_closed(
            quicapi::TransportErrorCode::NO_ERROR,
            reason,
        ));
    });
    assert_eq!(
        logged.lines().count(),
        2,
        "one line per call, whatever the peer wrote: {logged:?}"
    );
    assert!(
        logged
            .lines()
            .all(|line| line.contains("stopped reading QUIC datagrams")),
        "{logged:?}"
    );
}

/// One poll of [`route_datagrams`] routes at most one cooperative budget of datagrams, however many
/// the peer has queued, and then returns `Pending`.
///
/// A task that the loop wakes waits in the worker's LIFO slot, which no other worker takes from,
/// until the loop returns `Pending`. So without this bound a peer that keeps datagrams queued keeps
/// that task from running.
#[tokio::test]
async fn one_poll_of_the_datagram_loop_routes_at_most_one_budget() {
    // tokio 1.54's `Budget::initial()`: what a task may consume per poll.
    const TOKIO_BUDGET: u64 = 128;
    // Several budgets' worth, and far under the 1.25 MB quinn's default
    // `datagram_receive_buffer_size` holds: 512 datagrams of 3 bytes.
    const SENT: u64 = 4 * TOKIO_BUDGET;

    let (client, server) = crate::quic::tests::default_loopback_pair().await;

    // Quarter Stream ID 0, Context ID 1, one byte of payload. The router drops an unknown Context
    // ID and counts it, so the count of drops is the count of datagrams routed.
    for _ in 0..SENT {
        client
            .send_datagram(Bytes::from_static(&[0x00, 0x01, 0xff]))
            .expect("queue a datagram");
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while server.stats().frame_rx.datagram < SENT {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("every datagram must reach the server");

    let routed = Arc::new(DatagramDrops::default());
    let handle = Handle::for_tests_counting(server.clone(), routed.clone());

    // Inside a task of its own, so the poll runs with a whole budget, as the spawned
    // `route_datagrams` does.
    let (first, after_first, second, after_second) = tokio::spawn(async move {
        let mut routing = std::pin::pin!(route_datagrams(&handle));

        let first =
            std::future::poll_fn(|cx| std::task::Poll::Ready(routing.as_mut().poll(cx))).await;
        let after_first = routed.read().total();
        // A new poll of this task starts with a new budget.
        tokio::task::yield_now().await;
        let second =
            std::future::poll_fn(|cx| std::task::Poll::Ready(routing.as_mut().poll(cx))).await;
        let after_second = routed.read().total();
        (first, after_first, second, after_second)
    })
    .await
    .expect("the polling task");

    assert!(first.is_pending() && second.is_pending());
    assert!(
        after_first > 0,
        "the first poll must route something, or the bound proves nothing"
    );
    assert!(
        after_first <= TOKIO_BUDGET,
        "one poll routed {after_first} of {SENT} queued datagrams"
    );
    assert!(
        after_second > after_first && after_second - after_first <= TOKIO_BUDGET,
        "the second poll must route more, within one budget: {after_first} then {after_second}"
    );
}

/// How long these tests wait for something the loopback delivers at once.
const PATIENCE: Duration = Duration::from_secs(5);

/// The code and the reason phrase of the CONNECTION_CLOSE `connection` gets.
async fn application_close(connection: &quicapi::Connection) -> (quicapi::VarInt, Bytes) {
    let closed = tokio::time::timeout(PATIENCE, connection.closed())
        .await
        .expect("the connection must close");
    let quicapi::ConnectionError::ApplicationClosed(close) = closed else {
        panic!("expected an application close, got {closed}");
    };
    (close.error_code, close.reason)
}

/// Waits until nothing but `established` holds its connection's state, which is when every task it
/// started has ended.
async fn tasks_ended(established: &Established) {
    tokio::time::timeout(PATIENCE, async {
        while Arc::strong_count(&established.handle.shared) > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{} holders of the connection's state outlived it",
            Arc::strong_count(&established.handle.shared) - 1
        )
    });
}

/// Both tasks that serve the peer end when the connection ends, in both roles, while the
/// `Established` that started them is still held.
///
/// So neither task depends on the abort in `Drop` to end. The count before the close also says that
/// both tasks were started: each holds a handle from the moment it is spawned.
#[tokio::test]
async fn both_tasks_end_when_the_peer_closes_the_connection() {
    for role in [Role::Server, Role::Client] {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        let (ours, theirs) = match role {
            Role::Server => (server, client),
            Role::Client => (client, server),
        };

        let established = Established::start(
            ours,
            PATIENCE,
            10_000_000,
            Arc::new(DatagramDrops::default()),
            role,
            crate::h3::settings::Extensions::default(),
            tokio::time::Instant::now(),
        )
        .await
        .expect("the handshake");
        let holders = Arc::strong_count(&established.handle.shared);
        assert!(
            holders >= 3,
            "{role:?}: the connection's own handle and one per task, not {holders}"
        );

        theirs.close(0u32.into(), b"done");
        tasks_ended(&established).await;
    }
}

/// A STOP_SENDING ends [`serve_peer`] through [`Handle::fail`], and the close that sends ends the
/// datagram task too.
#[tokio::test]
async fn a_stop_request_ends_the_datagram_task_with_the_connection() {
    let (client, server) = crate::quic::tests::default_loopback_pair().await;
    let handle = Handle::for_tests(server);

    let datagrams = tokio::spawn({
        let handle = handle.clone();
        async move { route_datagrams(&handle).await }
    });
    let detail = "the peer stopped this endpoint's control stream (0)";
    tokio::time::timeout(
        PATIENCE,
        serve_peer(&handle, std::future::ready(detail.to_owned())),
    )
    .await
    .expect("a stop request ends the stream task at once");

    tokio::time::timeout(PATIENCE, datagrams)
        .await
        .expect("the datagram task must end with the connection")
        .expect("the datagram task");

    let (code, reason) = application_close(&client).await;
    assert_eq!(code, varint(Code::H3_CLOSED_CRITICAL_STREAM));
    assert!(
        String::from_utf8_lossy(&reason).ends_with(detail),
        "{reason:?}"
    );
}

/// A datagram [`route_datagram`] refuses closes the connection from the datagram task, with the
/// violation's code and text, and ends the task.
///
/// `0xc0` opens an 8-byte varint and ends there, so no Quarter Stream ID can be parsed from it,
/// which RFC 9297 §2.1 makes a connection error.
#[tokio::test]
async fn a_refused_datagram_closes_the_connection_from_the_datagram_task() {
    let (client, server) = crate::quic::tests::default_loopback_pair().await;
    let handle = Handle::for_tests(server);
    let datagrams = tokio::spawn(async move { route_datagrams(&handle).await });

    let unusable = Bytes::from_static(&[0xc0]);
    let expected = route_datagram(&Shared::default().router, unusable.clone())
        .expect_err("the router refuses a datagram with no Quarter Stream ID");
    client.send_datagram(unusable).expect("send the datagram");

    let (code, reason) = application_close(&client).await;
    assert_eq!(code, varint(Code::H3_DATAGRAM_ERROR));
    assert_eq!(code, varint(expected.code()));
    assert_eq!(&reason[..], expected.to_string().as_bytes());

    tokio::time::timeout(PATIENCE, datagrams)
        .await
        .expect("the datagram task must end after the close")
        .expect("the datagram task");
}

/// While the peer keeps sending datagrams, a unidirectional stream it opens is still served: its
/// control stream's SETTINGS are read.
///
/// Through [`Established::start`], so both tasks run as a connection runs them. The datagrams name
/// Context ID 1, which the router drops and counts, so the count shows that they are being routed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unidirectional_stream_is_served_while_datagrams_keep_arriving() {
    let (client, server) = crate::quic::tests::default_loopback_pair().await;
    let routed = Arc::new(DatagramDrops::default());
    let established = Established::start(
        server,
        PATIENCE,
        10_000_000,
        routed.clone(),
        Role::Server,
        crate::h3::settings::Extensions::default(),
        tokio::time::Instant::now(),
    )
    .await
    .expect("the handshake");

    let done = Arc::new(AtomicBool::new(false));
    let flood = tokio::spawn({
        let client = client.clone();
        let done = done.clone();
        async move {
            while !done.load(Ordering::Relaxed) {
                client
                    .send_datagram(Bytes::from_static(&[0x00, 0x01, 0xff]))
                    .expect("queue a datagram");
                tokio::task::yield_now().await;
            }
        }
    });

    tokio::time::timeout(PATIENCE, async {
        while routed.read().total() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the datagrams must be routed");

    // The control stream's type, then a SETTINGS frame with nothing in it.
    let mut control = client.open_uni().await.expect("open the control stream");
    control
        .write_all(&[0x00, 0x04, 0x00])
        .await
        .expect("write SETTINGS");

    let settings = established.peer_settings();
    tokio::time::timeout(PATIENCE, async {
        while !settings.is_read() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the SETTINGS must be read while datagrams arrive");

    let during = routed.read().total();
    tokio::time::timeout(PATIENCE, async {
        while routed.read().total() == during {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the datagrams must still be routed after the stream was served");

    done.store(true, Ordering::Relaxed);
    flood.await.expect("the flood");
    assert!(
        established.handle.quic.close_reason().is_none(),
        "nothing here is a violation"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ControlSpec {
    settings_seen: bool,
    goaway: Option<u64>,
    max_push_id: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
enum ControlOp {
    Settings(u64),
    Goaway(u64),
    MaxPushId(u64),
    CancelPush(u64),
    Grease,
}

fn control_op_item(op: ControlOp) -> Item {
    use super::super::settings::Settings;

    match op {
        ControlOp::Settings(connect_protocol) => Item::Frame(Frame::Settings(Settings {
            connect_protocol,
            ..Settings::default()
        })),
        ControlOp::Goaway(id) => Item::Frame(Frame::Goaway(id)),
        ControlOp::MaxPushId(id) => Item::Frame(Frame::MaxPushId(id)),
        ControlOp::CancelPush(id) => Item::Frame(Frame::CancelPush(id)),
        ControlOp::Grease => Item::Skipped { kind: 0x21 },
    }
}

fn step_control_spec(mut s: ControlSpec, op: ControlOp, client: bool) -> Result<ControlSpec, Code> {
    if !s.settings_seen {
        return match op {
            ControlOp::Settings(connect_protocol) => {
                if client && connect_protocol > 1 {
                    Err(Code::H3_SETTINGS_ERROR)
                } else {
                    s.settings_seen = true;
                    Ok(s)
                }
            }
            _ => Err(Code::H3_MISSING_SETTINGS),
        };
    }

    match op {
        ControlOp::Settings(_) => Err(Code::H3_FRAME_UNEXPECTED),
        ControlOp::Grease => Ok(s),
        ControlOp::Goaway(id) => {
            if client && id % 4 != 0 {
                return Err(Code::H3_ID_ERROR);
            }
            if s.goaway.is_some_and(|prev| id > prev) {
                return Err(Code::H3_ID_ERROR);
            }
            s.goaway = Some(id);
            Ok(s)
        }
        ControlOp::CancelPush(_) => Err(Code::H3_ID_ERROR),
        ControlOp::MaxPushId(id) => {
            if client {
                return Err(Code::H3_FRAME_UNEXPECTED);
            }
            if s.max_push_id.is_some_and(|prev| id < prev) {
                return Err(Code::H3_ID_ERROR);
            }
            s.max_push_id = Some(id);
            Ok(s)
        }
    }
}

fn replay_control_prefix(client: bool, trace: &[ControlOp]) -> (super::Rules, ControlSpec) {
    let mut rules = super::Rules::new(client);
    let mut spec = ControlSpec {
        settings_seen: false,
        goaway: None,
        max_push_id: None,
    };
    for &op in trace {
        let seen_before = spec.settings_seen;
        let next = step_control_spec(spec, op, client).expect("prefix trace must be valid");
        let res = rules.control(control_op_item(op), seen_before);
        assert!(res.is_ok(), "unexpected error on valid prefix: {res:?}");
        spec = next;
        assert_eq!(rules.goaway(), spec.goaway);
        assert_eq!(rules.max_push_id(), spec.max_push_id);
    }
    (rules, spec)
}

/// Exhaustively verifies all `(StreamKind, settings_seen, frame_type)` combinations in
/// `h3::frame::misplaced` against exact RFC 9114 error codes, and runs a bounded BFS over
/// `h3::ControlRules` for both server and client roles across `SETTINGS`, `GOAWAY`, `MAX_PUSH_ID`,
/// `CANCEL_PUSH`, and grease frames (D75, D169).
#[test]
fn model_check_h3_placement_and_control_rules() {
    use std::collections::{BTreeSet, VecDeque};

    use super::super::frame::{
        CANCEL_PUSH, DATA, GOAWAY, HEADERS, MAX_PUSH_ID, PUSH_PROMISE, SETTINGS, StreamKind,
        misplaced,
    };

    let streams = [
        StreamKind::Control,
        StreamKind::ServerControl,
        StreamKind::Request,
        StreamKind::Tunnel,
        StreamKind::ClientControl,
        StreamKind::Response,
    ];
    let frame_types = [
        DATA,
        HEADERS,
        CANCEL_PUSH,
        SETTINGS,
        PUSH_PROMISE,
        GOAWAY,
        MAX_PUSH_ID,
        0x21,
        0x40,
        0x1f * 7 + 0x21,
    ];

    for stream in streams {
        for settings_seen in [false, true] {
            for kind in frame_types {
                let expected = match stream {
                    StreamKind::Control => None,
                    StreamKind::ServerControl => {
                        if !settings_seen && kind != SETTINGS {
                            Some(Code::H3_MISSING_SETTINGS)
                        } else if matches!(kind, DATA | HEADERS | PUSH_PROMISE)
                            || (kind == SETTINGS && settings_seen)
                        {
                            Some(Code::H3_FRAME_UNEXPECTED)
                        } else {
                            None
                        }
                    }
                    StreamKind::ClientControl => {
                        if !settings_seen && kind != SETTINGS {
                            Some(Code::H3_MISSING_SETTINGS)
                        } else if matches!(kind, DATA | HEADERS | PUSH_PROMISE | MAX_PUSH_ID)
                            || (kind == SETTINGS && settings_seen)
                        {
                            Some(Code::H3_FRAME_UNEXPECTED)
                        } else {
                            None
                        }
                    }
                    StreamKind::Request => {
                        if matches!(
                            kind,
                            SETTINGS | CANCEL_PUSH | MAX_PUSH_ID | PUSH_PROMISE | GOAWAY | DATA
                        ) {
                            Some(Code::H3_FRAME_UNEXPECTED)
                        } else {
                            None
                        }
                    }
                    StreamKind::Response => {
                        if kind == PUSH_PROMISE {
                            Some(Code::H3_ID_ERROR)
                        } else if matches!(
                            kind,
                            SETTINGS | CANCEL_PUSH | MAX_PUSH_ID | GOAWAY | DATA
                        ) {
                            Some(Code::H3_FRAME_UNEXPECTED)
                        } else {
                            None
                        }
                    }
                    StreamKind::Tunnel => {
                        if matches!(
                            kind,
                            HEADERS | SETTINGS | GOAWAY | CANCEL_PUSH | MAX_PUSH_ID | PUSH_PROMISE
                        ) {
                            Some(Code::H3_FRAME_UNEXPECTED)
                        } else {
                            None
                        }
                    }
                };
                let got = misplaced(stream, settings_seen, kind).map(|v| v.code());
                assert_eq!(
                    got, expected,
                    "placement mismatch for ({stream:?}, settings_seen={settings_seen}, kind={kind:#x})"
                );
            }
        }
    }

    let ops = [
        ControlOp::Settings(0),
        ControlOp::Settings(1),
        ControlOp::Settings(2),
        ControlOp::Goaway(0),
        ControlOp::Goaway(1),
        ControlOp::Goaway(4),
        ControlOp::Goaway(8),
        ControlOp::MaxPushId(0),
        ControlOp::MaxPushId(1),
        ControlOp::MaxPushId(4),
        ControlOp::CancelPush(0),
        ControlOp::Grease,
    ];

    let mut total_visited = 0usize;
    let mut total_transitions = 0usize;
    for client in [false, true] {
        let init = ControlSpec {
            settings_seen: false,
            goaway: None,
            max_push_id: None,
        };
        let mut visited: BTreeSet<ControlSpec> = BTreeSet::new();
        let mut queue: VecDeque<(ControlSpec, Vec<ControlOp>)> = VecDeque::new();
        visited.insert(init);
        queue.push_back((init, Vec::new()));

        while let Some((state, trace)) = queue.pop_front() {
            for op in ops {
                let (mut rules, spec) = replay_control_prefix(client, &trace);
                assert_eq!(spec, state);
                let expected = step_control_spec(state, op, client);
                let got = rules.control(control_op_item(op), state.settings_seen);
                total_transitions += 1;
                match (expected, got) {
                    (Ok(next), Ok(())) => {
                        assert_eq!(rules.goaway(), next.goaway);
                        assert_eq!(rules.max_push_id(), next.max_push_id);
                        if let (Some(prev), Some(curr)) = (state.goaway, next.goaway) {
                            assert!(curr <= prev, "GOAWAY must be monotonically non-increasing");
                        }
                        if let (Some(prev), Some(curr)) = (state.max_push_id, next.max_push_id) {
                            assert!(
                                curr >= prev,
                                "MAX_PUSH_ID must be monotonically non-decreasing"
                            );
                        }
                        if visited.insert(next) {
                            let mut next_trace = trace.clone();
                            next_trace.push(op);
                            queue.push_back((next, next_trace));
                        }
                    }
                    (Err(expected_code), Err(violation)) => {
                        assert_eq!(
                            violation.code(),
                            expected_code,
                            "wrong error code for client={client} state={state:?} op={op:?}"
                        );
                    }
                    (expected, got) => {
                        panic!(
                            "verdict mismatch for client={client} state={state:?} op={op:?}: \
                             expected {expected:?}, got {got:?}"
                        );
                    }
                }
            }
        }
        total_visited += visited.len();
    }

    assert_eq!(
        total_visited, 26,
        "expected 21 server states + 5 client states"
    );
    assert_eq!(total_transitions, 26 * ops.len());
}

/// Boxing `serve_control` inside `serve_stream` keeps the two long-lived QPACK stream tasks per
/// connection from reserving stack space for `FrameReader` and `Control`.
#[cfg(target_pointer_width = "64")]
#[test]
fn serve_stream_future_stays_compact() {
    fn size_of_2<A, B, Fut: Future>(_: fn(A, B) -> Fut) -> usize {
        std::mem::size_of::<Fut>()
    }

    let size = size_of_2(serve_stream);
    assert!(size <= 384, "serve_stream grew to {size} bytes");
}
