// A test writes the frame lengths and budget arithmetic it is asserting on, and every one of those
// numbers is a literal or a constant of this module: the package-wide `deny` is for the code that
// reads a peer's lengths.
#![allow(clippy::as_conversions)]

use super::*;
use crate::h3::HEADERS_BUFFER_BUDGET;
use bytes::BytesMut;
use std::assert_matches;
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn goaway_carries_exactly_one_varint() {
    assert_eq!(single_varint(GOAWAY, &[0x04]).expect("parses"), 4);
    // Trailing bytes and a truncated varint are both H3_FRAME_ERROR.
    for payload in [&[0x04, 0x00][..], &[][..], &[0xc0][..]] {
        let error = single_varint(GOAWAY, payload).expect_err("refused");
        assert_eq!(error.code(), Code::H3_FRAME_ERROR);
        assert!(error.is_connection_error());
    }
}

/// Encodes a frame with `kind` and `payload` for the decoder tests.
fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    put_header(&mut out, kind, payload.len() as u64);
    out.extend_from_slice(payload);
    out.to_vec()
}

/// A budget of its own, for the tests that are not about the budget.
fn budget() -> Arc<BufferBudget> {
    Arc::new(BufferBudget::default())
}

/// A decoder for `stream` with a budget of its own, for the tests that are not about the budget.
fn fresh_decoder(stream: StreamKind) -> FrameDecoder {
    FrameDecoder::new(stream, budget())
}

/// Feeds `wire` to a decoder for `stream` one byte at a time and collects what comes out.
///
/// A byte at a time on purpose: it is the worst case a real stream can produce, and the only way to
/// prove a frame header straddling chunks is reassembled rather than mis-parsed.
fn decode_bytewise(stream: StreamKind, wire: &[u8]) -> Result<Vec<Item>, Error> {
    let mut decoder = fresh_decoder(stream);
    let mut items = Vec::new();

    for byte in wire {
        decoder.push(Bytes::copy_from_slice(&[*byte]));
        while let Some(item) = decoder.next_item()? {
            items.push(item);
        }
    }
    Ok(items)
}

#[test]
fn a_headers_frame_split_across_chunks_is_reassembled() {
    // A length that needs a two-byte varint, so the header itself straddles.
    let block = vec![0x5au8; 200];
    let items = decode_bytewise(StreamKind::Request, &frame(HEADERS, &block)).expect("decodes");

    assert_eq!(items.len(), 1);
    let Item::Frame(Frame::Headers(decoded)) = &items[0] else {
        panic!("expected HEADERS, got {items:?}")
    };
    assert_eq!(&decoded[..], &block[..]);
}

/// DATA is handed out in the chunks it arrived in, never accumulated.
#[test]
fn data_payload_is_handed_out_as_it_arrives() {
    let items = decode_bytewise(StreamKind::Tunnel, &frame(DATA, b"hello")).expect("decodes");

    let payload: Vec<u8> = items
        .iter()
        .flat_map(|item| match item {
            Item::Data(chunk) => chunk.clone(),
            other => panic!("expected DATA, got {other:?}"),
        })
        .collect();
    assert_eq!(payload, b"hello");
    assert_eq!(items.len(), 5, "one item per arriving byte");
}

/// One chunk holding several frames must produce all of them, and a chunk never spans two frames.
#[test]
fn several_frames_in_one_chunk_all_come_out() {
    let mut wire = frame(DATA, b"abc");
    wire.extend_from_slice(&frame(HEADERS, b"block"));
    wire.extend_from_slice(&frame(DATA, b"de"));

    let mut decoder = fresh_decoder(StreamKind::Control);
    decoder.push(Bytes::from(wire));

    let mut items = Vec::new();
    while let Some(item) = decoder.next_item().expect("decodes") {
        items.push(item);
    }

    assert_matches!(&items[0], Item::Data(chunk) if &chunk[..] == b"abc");
    assert_matches!(&items[1], Item::Frame(Frame::Headers(block)) if &block[..] == b"block");
    assert_matches!(&items[2], Item::Data(chunk) if &chunk[..] == b"de");
    assert_eq!(items.len(), 3);
}

/// RFC 9114 §9: unknown types, grease included, are skipped by their declared length and never
/// buffered, and their arrival is announced.
#[test]
fn unknown_frame_types_are_skipped() {
    for kind in [0x21u64, 0x1f * 7 + 0x21, 0x4242] {
        let mut wire = frame(kind, b"whatever this is");
        wire.extend_from_slice(&frame(DATA, b"body"));

        let items = decode_bytewise(StreamKind::Tunnel, &wire).expect("decodes");
        let (skipped, body) = items.split_first().expect("at least the skipped frame");

        assert_matches!(skipped, Item::Skipped { kind: skipped } if *skipped == kind,
                "grease type {kind:#x} must be announced once, got {items:?}");
        let payload: Vec<u8> = body
            .iter()
            .flat_map(|item| match item {
                Item::Data(chunk) => chunk.clone(),
                other => panic!("expected only DATA after it, got {other:?}"),
            })
            .collect();
        assert_eq!(payload, b"body", "grease type {kind:#x}");
    }
}

/// RFC 9114 §10.5: a request stream may make this server skip only so many reserved or unknown
/// frames before it is a stream error.
///
/// The flood is zero-length grease frames, the input a byte-counting bound could never stop, since
/// two wire bytes declaring no payload are charged nothing. So this proves the count is of frames.
/// The first `MAX_SKIPPED_FRAMES` are skipped and announced; the one past the limit is the refusal.
#[test]
fn a_request_stream_flood_of_skipped_frames_is_refused() {
    let mut wire = BytesMut::new();
    for _ in 0..=MAX_SKIPPED_FRAMES {
        // 0x21 = 0x1f * 0 + 0x21, a reserved grease type, declaring no payload: two bytes, and
        // worth nothing to any byte budget.
        put_header(&mut wire, 0x21, 0);
    }

    let mut decoder = fresh_decoder(StreamKind::Request);
    decoder.push(wire.freeze());

    let mut skipped = 0u32;
    let error = loop {
        match decoder.next_item() {
            Ok(Some(Item::Skipped { kind: 0x21 })) => skipped += 1,
            Ok(Some(other)) => panic!("expected only skips, got {other:?}"),
            Ok(None) => panic!("the flood was exhausted without a refusal"),
            Err(Error::Protocol(violation)) => break violation,
            Err(other) => panic!("expected a protocol violation, got {other:?}"),
        }
    };

    assert_eq!(
        skipped, MAX_SKIPPED_FRAMES,
        "every frame up to the limit is skipped and announced"
    );
    assert_eq!(error.code(), Code::H3_EXCESSIVE_LOAD);
    assert!(
        !error.is_connection_error(),
        "a grease flood costs one request, not the connection"
    );
    assert!(
        !error.is_field_section_too_large(),
        "a grease flood is answered by a bare reset, not the 431 a field \
             section too large gets"
    );
}

/// The generous limit does not touch a real client: a handful of grease frames before the HEADERS
/// is exactly what a greasing client sends, and the request still arrives.
#[test]
fn a_few_skipped_frames_before_headers_are_harmless() {
    let mut wire = BytesMut::new();
    for _ in 0..8 {
        wire.extend_from_slice(&frame(0x1f * 3 + 0x21, b"pad"));
    }
    wire.extend_from_slice(&frame(HEADERS, b"the request"));

    let items =
        decode_bytewise(StreamKind::Request, &wire).expect("a few greases then a request decodes");
    let headers = items
        .iter()
        .filter(|item| matches!(item, Item::Frame(Frame::Headers(_))))
        .count();
    assert_eq!(headers, 1, "the HEADERS frame still arrives, got {items:?}");
}

/// The count is a request stream's alone, as the server reads its request and as the client half
/// reads its response: a tunnel's grease is DATA's equal under RFC 9114 §4.4, and a control
/// stream's is bounded elsewhere, so neither is counted here however much of it there is.
#[test]
fn skipped_frames_are_only_counted_on_a_request_stream() {
    for stream in [
        StreamKind::Tunnel,
        StreamKind::Control,
        StreamKind::ServerControl,
        StreamKind::ClientControl,
        StreamKind::Response,
    ] {
        let control = matches!(
            stream,
            StreamKind::ServerControl | StreamKind::ClientControl
        );
        let mut wire = BytesMut::new();
        // A control stream opens with SETTINGS, or its first grease frame is refused (RFC 9114
        // §6.2.1).
        if control {
            wire.extend_from_slice(&frame(SETTINGS, &[]));
        }
        for _ in 0..=MAX_SKIPPED_FRAMES {
            put_header(&mut wire, 0x21, 0);
        }

        let mut decoder = FrameDecoder::new(stream, Arc::new(BufferBudget::default()));
        decoder.push(wire.freeze());

        let mut skipped = 0u32;
        let refused = loop {
            match decoder.next_item() {
                Ok(Some(Item::Skipped { .. })) => skipped += 1,
                Ok(Some(Item::Frame(Frame::Settings(_)))) if control => {}
                Ok(Some(other)) => panic!("{stream:?}: unexpected {other:?}"),
                Ok(None) => break None,
                Err(error) => break Some(error),
            }
        };

        if stream == StreamKind::Response {
            let Some(Error::Protocol(violation)) = refused else {
                panic!("{stream:?}: grease past the limit must be refused, got {refused:?}")
            };
            assert_eq!(violation.code(), Code::H3_EXCESSIVE_LOAD);
            assert!(!violation.is_connection_error());
            assert_eq!(
                skipped, MAX_SKIPPED_FRAMES,
                "{stream:?}: skipped up to the limit"
            );
            continue;
        }
        assert_matches!(
            refused,
            None,
            "{stream:?}: grease is not counted here, got {refused:?}"
        );
        assert_eq!(
            skipped,
            MAX_SKIPPED_FRAMES + 1,
            "{stream:?}: every grease frame is skipped, none refused"
        );
    }
}

/// The skipped frame is announced once it is *spent*, not when it starts: a reader must not act on
/// a frame whose payload is still arriving.
#[test]
fn a_skipped_frame_is_announced_only_once_it_is_complete() {
    // Type, length and all but the last payload byte: still nothing.
    let wire = frame(0x21, b"payload");
    let mut decoder = fresh_decoder(StreamKind::Request);
    decoder.push(Bytes::copy_from_slice(&wire[..wire.len() - 1]));
    assert!(decoder.next_item().expect("decodes").is_none());
    assert!(!decoder.at_frame_boundary());

    decoder.push(Bytes::copy_from_slice(&wire[wire.len() - 1..]));
    assert_matches!(
        decoder.next_item().expect("decodes"),
        Some(Item::Skipped { kind: 0x21 })
    );
    assert!(decoder.at_frame_boundary());
}

/// An empty frame of either kind must not stall the decoder waiting for a payload that will never
/// come, and must still be reported, so that a caller can tell "a DATA frame arrived" from "nothing
/// arrived".
#[test]
fn zero_length_frames_do_not_stall_the_decoder() {
    let mut wire = frame(DATA, b"");
    wire.extend_from_slice(&frame(0x21, b""));
    wire.extend_from_slice(&frame(HEADERS, b""));

    let items = decode_bytewise(StreamKind::Control, &wire).expect("decodes");
    assert_matches!(
                &items[..],
                [
                    Item::Data(empty),
                    Item::Skipped { kind: 0x21 },
                    Item::Frame(Frame::Headers(block))
                ] if empty.is_empty() && block.is_empty()
            ,
            "got {items:?}");
}

/// RFC 9114 §7.2.8: the types HTTP/2 used and HTTP/3 does not are a connection error, not something
/// to skip.
#[test]
fn reserved_http2_frame_types_end_the_connection() {
    for kind in RESERVED_HTTP2_TYPES {
        let Err(Error::Protocol(violation)) = begin(StreamKind::Control, false, kind, 0, &budget())
        else {
            panic!("frame type {kind:#x} must be refused")
        };
        assert_eq!(violation.code(), Code::H3_FRAME_UNEXPECTED);
        assert!(violation.is_connection_error());
    }
}

#[test]
fn a_frame_past_the_buffer_limit_is_refused_before_it_is_allocated() {
    let Err(Error::Protocol(violation)) = begin(
        StreamKind::Request,
        false,
        HEADERS,
        MAX_BUFFERED_FRAME + 1,
        &budget(),
    ) else {
        panic!("an oversized frame must be refused")
    };
    assert_eq!(violation.code(), Code::H3_EXCESSIVE_LOAD);
    assert!(
        !violation.is_connection_error(),
        "one oversized frame is a stream problem, not a connection one"
    );

    assert!(
        begin(
            StreamKind::Request,
            false,
            HEADERS,
            MAX_BUFFERED_FRAME,
            &budget()
        )
        .is_ok()
    );
    // DATA is never buffered, so no declared length can be too large.
    assert!(
        begin(
            StreamKind::Tunnel,
            false,
            DATA,
            crate::varint::VARINT_MAX,
            &budget()
        )
        .is_ok()
    );
}

/// The whole of [`misplaced`], and the ordering it depends on: a frame type that may not appear on
/// this stream is a connection error at *every* length, including the lengths the per-frame cap
/// would otherwise refuse with a stream error.
#[test]
fn a_frame_types_verdict_comes_before_its_length() {
    /// Nothing, one byte, the largest buffered frame, and one past it.
    const LENGTHS: [u64; 4] = [0, 1, MAX_BUFFERED_FRAME, MAX_BUFFERED_FRAME + 1];

    for (stream, refused, allowed) in [
        (
            StreamKind::Request,
            &[
                DATA,
                SETTINGS,
                GOAWAY,
                CANCEL_PUSH,
                MAX_PUSH_ID,
                PUSH_PROMISE,
            ][..],
            &[HEADERS, 0x1f * 4 + 0x21][..],
        ),
        (
            StreamKind::Tunnel,
            &[
                HEADERS,
                SETTINGS,
                GOAWAY,
                CANCEL_PUSH,
                MAX_PUSH_ID,
                PUSH_PROMISE,
            ][..],
            &[DATA, 0x1f * 4 + 0x21][..],
        ),
        (
            StreamKind::Control,
            &[][..],
            &[
                DATA,
                HEADERS,
                SETTINGS,
                GOAWAY,
                CANCEL_PUSH,
                MAX_PUSH_ID,
                PUSH_PROMISE,
            ][..],
        ),
    ] {
        for kind in refused {
            for length in LENGTHS {
                let Err(Error::Protocol(violation)) =
                    begin(stream, false, *kind, length, &budget())
                else {
                    panic!("{stream:?}: frame type {kind:#x} of {length} bytes must be refused")
                };
                assert_eq!(violation.code(), Code::H3_FRAME_UNEXPECTED, "{stream:?}");
                assert!(
                    violation.is_connection_error(),
                    "{stream:?}: frame type {kind:#x} is a connection error, not a 431"
                );
            }
        }

        for kind in allowed {
            assert!(
                misplaced(stream, false, *kind).is_none(),
                "{stream:?}: frame type {kind:#x} belongs here"
            );
        }
    }
}

/// The control stream's rules that `misplaced` decides from the header, at every length, and where
/// the cap takes over. The comments in the body name each case.
#[test]
fn control_stream_type_rules_are_decided_before_the_cap() {
    /// Nothing, one byte, and the largest buffered frame.
    const BUFFERED: [u64; 3] = [0, 1, MAX_BUFFERED_FRAME];
    /// One past the largest buffered frame.
    const PAST: u64 = MAX_BUFFERED_FRAME + 1;

    // HEADERS and PUSH_PROMISE before SETTINGS: the first-frame rule, from the header at every
    // length.
    for kind in [HEADERS, PUSH_PROMISE] {
        for length in BUFFERED.iter().copied().chain([PAST]) {
            let Err(Error::Protocol(violation)) =
                begin(StreamKind::ServerControl, false, kind, length, &budget())
            else {
                panic!("{kind:#x} of {length} bytes before SETTINGS must be refused")
            };
            assert_eq!(violation.code(), Code::H3_MISSING_SETTINGS);
            assert!(violation.is_connection_error());
        }
    }

    // The same two after SETTINGS, at every length.
    for kind in [HEADERS, PUSH_PROMISE] {
        for length in BUFFERED.iter().copied().chain([PAST]) {
            let Err(Error::Protocol(violation)) =
                begin(StreamKind::ServerControl, true, kind, length, &budget())
            else {
                panic!("{kind:#x} of {length} bytes after SETTINGS must be refused")
            };
            assert_eq!(violation.code(), Code::H3_FRAME_UNEXPECTED);
            assert!(violation.is_connection_error());
        }
    }

    // A second SETTINGS is refused from the header at every length: the type is the offence, so its
    // payload is never parsed.
    for length in BUFFERED.iter().copied().chain([PAST]) {
        let Err(Error::Protocol(violation)) =
            begin(StreamKind::ServerControl, true, SETTINGS, length, &budget())
        else {
            panic!("a second SETTINGS of {length} bytes must be refused")
        };
        assert_eq!(violation.code(), Code::H3_FRAME_UNEXPECTED);
        assert!(violation.is_connection_error());
    }

    // A first GOAWAY, CANCEL_PUSH or MAX_PUSH_ID is the first frame too, so §6.2.1 decides it from
    // the header at every length: its payload is never parsed, and a malformed one does not get a
    // payload verdict.
    for kind in [GOAWAY, CANCEL_PUSH, MAX_PUSH_ID] {
        for length in BUFFERED.iter().copied().chain([PAST]) {
            let Err(Error::Protocol(violation)) =
                begin(StreamKind::ServerControl, false, kind, length, &budget())
            else {
                panic!("{kind:#x} of {length} bytes before SETTINGS must be refused")
            };
            assert_eq!(violation.code(), Code::H3_MISSING_SETTINGS);
            assert!(violation.is_connection_error());
        }
    }

    // Once SETTINGS has opened the stream, those three belong there: under the cap they are
    // buffered and parsed, and past it the cap is their only bound. A payload error can then come
    // before a state rule, because RFC 9114 ranks neither (the ordering `it_fuzz::frameseq`
    // models).
    for kind in [GOAWAY, CANCEL_PUSH, MAX_PUSH_ID] {
        for length in BUFFERED {
            assert_matches!(
                begin(StreamKind::ServerControl, true, kind, length, &budget()),
                Ok(State::Buffering(_)),
                "{kind:#x} of {length} bytes after SETTINGS is parsed"
            );
        }
        assert!(misplaced(StreamKind::ServerControl, true, kind).is_none());
    }

    // The first SETTINGS is the one frame this stream is waiting for, so it is not type-refused:
    // under the cap it is buffered and parsed, and a malformed one keeps its payload verdict; over
    // the cap it keeps the load answer.
    assert_matches!(
        begin(
            StreamKind::ServerControl,
            false,
            SETTINGS,
            MAX_BUFFERED_FRAME,
            &budget()
        ),
        Ok(State::Buffering(_))
    );
    let Err(Error::Protocol(violation)) = begin(
        StreamKind::ServerControl,
        false,
        SETTINGS,
        MAX_BUFFERED_FRAME + 1,
        &budget(),
    ) else {
        panic!("a first SETTINGS past the cap keeps the load answer")
    };
    assert_eq!(violation.code(), Code::H3_EXCESSIVE_LOAD);
    assert!(!violation.is_connection_error());

    // The permissive kind applies no control-stream rule: a HEADERS frame past the cap is still the
    // stream error a 431 answers, which is what the suite's client needs for its own response
    // stream.
    let Err(Error::Protocol(violation)) = begin(
        StreamKind::Control,
        true,
        HEADERS,
        MAX_BUFFERED_FRAME + 1,
        &budget(),
    ) else {
        panic!("the permissive kind still applies the cap")
    };
    assert_eq!(violation.code(), Code::H3_EXCESSIVE_LOAD);
    assert!(!violation.is_connection_error());
}

/// RFC 9114 §6.2.1's first-frame rule turns on the type alone, so DATA and an unknown type sent
/// first are refused from their header like every other type. An unknown first frame declaring
/// 2^62-1 bytes would otherwise be skipped for as long as the peer kept sending, and the rule would
/// never be applied. After SETTINGS, DATA is refused from its header too (§7.2.1), while an unknown
/// type is still skipped (§9).
#[test]
fn a_first_frame_that_is_not_settings_is_refused_from_its_header() {
    fn control_decoder() -> FrameDecoder {
        FrameDecoder::new(StreamKind::ServerControl, Arc::new(BufferBudget::default()))
    }
    let endless = crate::varint::VARINT_MAX;

    for kind in [DATA, 0x21, 0x1f * 4 + 0x21, 0x4242] {
        for length in [0, 1, endless] {
            let mut decoder = control_decoder();
            let mut wire = BytesMut::new();
            put_header(&mut wire, kind, length);
            decoder.push(wire.freeze());

            let Err(Error::Protocol(violation)) = decoder.next_item() else {
                panic!("a first frame of type {kind:#x} and {length} bytes must be refused")
            };
            assert_eq!(violation.code(), Code::H3_MISSING_SETTINGS);
            assert!(violation.is_connection_error());
        }
    }

    // After SETTINGS: DATA is refused with none of its payload sent, and an unknown type is
    // skipped.
    for (kind, refused) in [(DATA, true), (0x21, false)] {
        let mut decoder = control_decoder();
        let mut wire = BytesMut::from(&frame(SETTINGS, &[])[..]);
        put_header(&mut wire, kind, endless);
        decoder.push(wire.freeze());

        assert_matches!(
            decoder.next_item(),
            Ok(Some(Item::Frame(Frame::Settings(_))))
        );
        if refused {
            let Err(Error::Protocol(violation)) = decoder.next_item() else {
                panic!("DATA on the control stream must be refused from its header")
            };
            assert_eq!(violation.code(), Code::H3_FRAME_UNEXPECTED);
            assert!(violation.is_connection_error());
        } else {
            assert_matches!(decoder.next_item(), Ok(None));
        }
    }
}

/// RFC 9114 §4.1: DATA before any HEADERS is refused from its header on a request stream, with no
/// payload byte and no end of the stream to wait for.
#[test]
fn a_data_frame_on_a_request_stream_is_refused_from_its_header() {
    let mut decoder = fresh_decoder(StreamKind::Request);
    let mut wire = BytesMut::new();
    put_header(&mut wire, DATA, 1000);
    decoder.push(wire.freeze());

    let Err(Error::Protocol(violation)) = decoder.next_item() else {
        panic!("DATA before HEADERS must be refused from its header")
    };
    assert_eq!(violation.code(), Code::H3_FRAME_UNEXPECTED);
    assert!(violation.is_connection_error());
}

/// The transition the tunnels make: a stream that accepted a field section while its request was
/// arriving refuses one afterwards.
#[test]
fn answering_the_connect_narrows_what_the_stream_may_carry() {
    let mut decoder = fresh_decoder(StreamKind::Request);
    assert_matches!(
        begin(decoder.stream, false, HEADERS, 200, &budget()),
        Ok(State::Buffering(_))
    );

    decoder.connect_completed();

    let mut wire = BytesMut::new();
    put_header(&mut wire, HEADERS, MAX_BUFFERED_FRAME);
    decoder.push(wire.freeze());

    let Err(Error::Protocol(violation)) = decoder.next_item() else {
        panic!("a field section after the CONNECT completed must be refused")
    };
    assert_eq!(violation.code(), Code::H3_FRAME_UNEXPECTED);
    assert!(violation.is_connection_error());
    assert_eq!(
        decoder.budget.held(),
        0,
        "a refused frame must not have been charged for"
    );
}

/// DATA a client sends right behind its CONNECT, in the same chunk, is the tunnel's first bytes.
///
/// A request stream refuses DATA, so this holds only because the decoder hands out the HEADERS
/// before it reads the next frame's header, and `Stream::split` narrows the rules in between.
#[test]
fn data_in_the_chunk_of_the_connect_is_judged_under_the_tunnels_rules() {
    let mut wire = frame(HEADERS, b"the request");
    wire.extend_from_slice(&frame(DATA, b"sent with the request"));
    let mut decoder = fresh_decoder(StreamKind::Request);
    decoder.push(Bytes::from(wire));

    assert_matches!(
        decoder.next_item(),
        Ok(Some(Item::Frame(Frame::Headers(block)))) if &block[..] == b"the request"
    );
    decoder.connect_completed();
    assert_matches!(
        decoder.next_item(),
        Ok(Some(Item::Data(data))) if &data[..] == b"sent with the request",
        "the DATA must come out whole, with no violation"
    );
    assert_matches!(decoder.next_item(), Ok(None));
    assert!(decoder.at_frame_boundary());
}

/// Feeds a request decoder a HEADERS frame announcing `length` bytes in `chunks`, none of which
/// completes it, and returns the payload buffer's length and capacity after each chunk.
fn capacities(length: usize, chunks: &[usize]) -> (FrameDecoder, Vec<(usize, usize)>) {
    let mut decoder = FrameDecoder::new(StreamKind::Request, budget());
    let mut wire = BytesMut::new();
    put_header(&mut wire, HEADERS, length as u64);
    decoder.push(wire.freeze());
    assert!(decoder.next_item().expect("decodes").is_none());
    let mut seen = Vec::new();
    for &chunk in chunks {
        decoder.push(Bytes::from(vec![0x5a; chunk]));
        assert!(decoder.next_item().expect("decodes").is_none());
        seen.push((buffered(&decoder).len(), buffered(&decoder).capacity()));
    }
    (decoder, seen)
}

/// A frame that announces 64 KiB and sends one byte holds about one byte, not the 64 KiB it
/// announced: the allocation follows what has arrived.
#[test]
fn one_byte_of_a_64_kib_frame_holds_about_one_byte() {
    let (_decoder, seen) = capacities(64 * 1024, &[1]);
    assert_eq!(seen, [(1, 1)]);
}

/// At every step of a frame that arrives a byte at a time, and of one in chunks of odd sizes, the
/// payload buffer is at most twice what has arrived and never past the announced length (which
/// is what the D77 budget was charged). A byte at a time it is grown about as many times as the
/// length has binary digits, not once per byte.
#[test]
fn the_payload_buffer_stays_within_twice_what_arrived_and_the_announced_length() {
    for (length, chunks) in [
        (64 * 1024, vec![1; 64 * 1024 - 1]),
        (38402, vec![1200; 32]),
        (5000, vec![3, 1, 4095, 900]),
    ] {
        let (_decoder, seen) = capacities(length, &chunks);
        for &(len, capacity) in &seen {
            assert!(
                capacity <= 2 * len,
                "{len} bytes of {length} in a buffer of {capacity}"
            );
            assert!(
                capacity <= length,
                "a buffer of {capacity} for a frame of {length}"
            );
        }
        let mut grown = seen
            .iter()
            .map(|&(_, capacity)| capacity)
            .collect::<Vec<_>>();
        grown.dedup();
        assert!(
            grown.len() <= usize::BITS as usize - length.leading_zeros() as usize + 1,
            "the buffer of a {length}-byte frame was grown {} times",
            grown.len()
        );
    }
}

/// A frame whose payload arrives in one chunk is one allocation of exactly its length, so a frame
/// that arrives whole costs no more than it did when the buffer was sized from the header.
#[test]
fn a_frame_that_arrives_whole_is_one_allocation_of_its_length() {
    for length in [1, 1000, 38402, 64 * 1024] {
        let mut decoder = fresh_decoder(StreamKind::Request);
        decoder.push(Bytes::from(frame(HEADERS, &vec![0x5a; length])));
        let Some(Item::Frame(Frame::Headers(block))) = decoder.next_item().expect("decodes") else {
            panic!("a {length}-byte HEADERS frame did not come out whole");
        };
        let block = block
            .try_into_mut()
            .expect("the decoder keeps no reference to the payload");
        assert_eq!((block.len(), block.capacity()), (length, length));
    }
}

/// A frame whose buffer grew several times before its last chunk is handed on as one allocation of
/// exactly its length: the last growth stops at the announced length, so the payload keeps no slack
/// from the doubling. That the capacity read back is the one asked for rests on std's `Vec`, which
/// does not promise it, so this test is what would show a change.
#[test]
fn a_frame_completed_after_several_growths_is_an_allocation_of_its_length() {
    for (length, chunks) in [
        (38402, vec![1200; 32]),
        (64 * 1024, vec![1; 1000]),
        (5000, vec![3, 1, 4095]),
    ] {
        let (mut decoder, seen) = capacities(length, &chunks);
        let mut grown = seen
            .iter()
            .map(|&(_, capacity)| capacity)
            .collect::<Vec<_>>();
        grown.dedup();
        assert!(
            grown.len() >= 3,
            "the buffer of a {length}-byte frame grew {} times before its last chunk",
            grown.len()
        );
        let arrived: usize = chunks.iter().sum();
        decoder.push(Bytes::from(vec![0x5a; length - arrived]));
        let Some(Item::Frame(Frame::Headers(block))) = decoder.next_item().expect("decodes") else {
            panic!("a {length}-byte HEADERS frame did not complete");
        };
        let block = block
            .try_into_mut()
            .expect("the decoder keeps no reference to the payload");
        assert_eq!((block.len(), block.capacity()), (length, length));
    }
}

/// The payload a decoder in the middle of a buffered frame holds.
fn buffered(decoder: &FrameDecoder) -> &Vec<u8> {
    let State::Buffering(buf) = &decoder.state else {
        panic!("the decoder is not buffering a frame: {:?}", decoder.state)
    };
    &buf.payload
}

/// D77: the connection's budget is charged for what a frame *announces*, and given back on both of
/// the ways a frame stops being held: it completes, or the stream carrying it dies half-way
/// through.
#[test]
fn a_buffered_frame_holds_budget_until_it_completes_or_is_dropped() {
    let budget = Arc::new(BufferBudget::default());
    let mut decoder = FrameDecoder::new(StreamKind::Request, budget.clone());

    // The header alone commits the connection to the whole length.
    let mut wire = BytesMut::new();
    put_header(&mut wire, HEADERS, 1000);
    wire.extend_from_slice(&[0x5a; 400]);
    decoder.push(wire.freeze());
    assert!(decoder.next_item().expect("decodes").is_none());
    assert_eq!(
        budget.held(),
        1000,
        "the announced length is charged, not the 400 bytes that have arrived"
    );

    // Completing it hands the payload on and returns every byte.
    decoder.push(Bytes::from(vec![0x5a; 600]));
    assert_matches!(
        decoder.next_item().expect("decodes"),
        Some(Item::Frame(Frame::Headers(block))) if block.len() == 1000
    );
    assert_eq!(budget.held(), 0);

    // A stream abandoned mid-frame returns its share as well, which is the only thing standing
    // between a peer that resets streams in a loop and a connection that has spent its budget on
    // nothing.
    let mut wire = BytesMut::new();
    put_header(&mut wire, HEADERS, 1000);
    decoder.push(wire.freeze());
    assert!(decoder.next_item().expect("decodes").is_none());
    assert_eq!(budget.held(), 1000);

    drop(decoder);
    assert_eq!(budget.held(), 0);
}

/// D77: frames each within [`MAX_BUFFERED_FRAME`] are still refused once their sum is past what one
/// connection may hold.
#[test]
fn frames_past_the_connection_budget_are_refused_one_at_a_time() {
    /// A decoder that has announced a full-sized frame and sent none of it.
    fn announce(budget: &Arc<BufferBudget>) -> (FrameDecoder, Result<Option<Item>, Error>) {
        let mut decoder = FrameDecoder::new(StreamKind::Request, budget.clone());
        let mut wire = BytesMut::new();
        put_header(&mut wire, HEADERS, MAX_BUFFERED_FRAME);
        decoder.push(wire.freeze());
        let outcome = decoder.next_item();
        (decoder, outcome)
    }

    let budget = Arc::new(BufferBudget::default());
    let fits = HEADERS_BUFFER_BUDGET / MAX_BUFFERED_FRAME as usize;

    let mut streams = Vec::new();
    for stream in 0..fits {
        let (decoder, outcome) = announce(&budget);
        assert_matches!(outcome, Ok(None), "stream {stream} is within the budget");
        streams.push(decoder);
    }
    assert_eq!(budget.held(), fits * MAX_BUFFERED_FRAME as usize);

    // One more, and no stream has broken a rule of its own.
    let (_decoder, outcome) = announce(&budget);
    let Err(Error::Protocol(violation)) = outcome else {
        panic!("a frame past the connection budget must be refused")
    };
    assert_eq!(violation.code(), Code::H3_EXCESSIVE_LOAD);
    assert!(
        !violation.is_connection_error(),
        "the arriving request is refused, not the connection carrying it"
    );
    assert_eq!(
        budget.held(),
        fits * MAX_BUFFERED_FRAME as usize,
        "a refused charge must leave the counter where it was"
    );

    // And the connection is whole again once the streams are gone.
    drop(streams);
    assert_eq!(budget.held(), 0);
}

/// The same bound when every stream announces at the same instant.
///
/// Every stream announces at once from a barrier, four times as many as fit, so the count must be
/// exact however the threads interleave; `BufferBudget::charge` says why `try_update`.
#[test]
fn concurrent_charges_hold_the_budget_exactly() {
    let budget = Arc::new(BufferBudget::default());
    let fits = HEADERS_BUFFER_BUDGET / MAX_BUFFERED_FRAME as usize;
    let streams = 4 * fits;

    let start = std::sync::Barrier::new(streams);
    let charged = std::sync::Mutex::new(Vec::new());
    let refused = AtomicUsize::new(0);

    std::thread::scope(|scope| {
        for _ in 0..streams {
            scope.spawn(|| {
                // Everything but the charge itself happens before the barrier, so what the threads
                // contend on is the counter.
                let mut decoder = FrameDecoder::new(StreamKind::Request, budget.clone());
                let mut wire = BytesMut::new();
                put_header(&mut wire, HEADERS, MAX_BUFFERED_FRAME);
                decoder.push(wire.freeze());

                start.wait();
                match decoder.next_item() {
                    // Charged, and the frame is still being held: the decoder goes in the pile
                    // rather than being dropped, which would give the share straight back.
                    Ok(None) => charged.lock().expect("collector").push(decoder),
                    Err(Error::Protocol(violation)) => {
                        assert_eq!(violation.code(), Code::H3_EXCESSIVE_LOAD);
                        assert!(!violation.is_connection_error());
                        refused.fetch_add(1, Ordering::Relaxed);
                    }
                    other => {
                        panic!("a frame that has not arrived cannot be complete: {other:?}")
                    }
                }
            });
        }
    });

    let held = charged.into_inner().expect("collector");
    assert_eq!(
        held.len(),
        fits,
        "{} streams were charged where {fits} fit",
        held.len()
    );
    assert_eq!(refused.load(Ordering::Relaxed), streams - fits);
    assert_eq!(
        budget.held(),
        fits * MAX_BUFFERED_FRAME as usize,
        "the refused charges left bytes behind"
    );

    drop(held);
    assert_eq!(budget.held(), 0, "a share was not given back");
}

/// The counter the bound is read off is never seen above the bound.
///
/// A sampler watches the counter while workers announce and drop frames at the boundary. An
/// add-then-check charge would show a value past the bound for the instant before its rollback;
/// `try_update` never publishes one.
#[test]
fn a_refused_charge_is_never_visible_to_another_stream() {
    /// Announces a full-sized frame, then lets the decoder go.
    fn churn(budget: &Arc<BufferBudget>) {
        let mut decoder = FrameDecoder::new(StreamKind::Request, budget.clone());
        let mut wire = BytesMut::new();
        put_header(&mut wire, HEADERS, MAX_BUFFERED_FRAME);
        decoder.push(wire.freeze());
        let _ = decoder.next_item();
    }

    const WORKERS: usize = 8;
    const ROUNDS: usize = 4096;

    let budget = Arc::new(BufferBudget::default());
    let fits = HEADERS_BUFFER_BUDGET / MAX_BUFFERED_FRAME as usize;

    // Most of the budget pinned, so the churn below sits on the boundary rather than well inside it
    // and every round is a real decision.
    let mut pinned = Vec::new();
    for _ in 0..fits - 1 {
        let mut decoder = FrameDecoder::new(StreamKind::Request, budget.clone());
        let mut wire = BytesMut::new();
        put_header(&mut wire, HEADERS, MAX_BUFFERED_FRAME);
        decoder.push(wire.freeze());
        assert_matches!(decoder.next_item(), Ok(None));
        pinned.push(decoder);
    }

    let stop = std::sync::atomic::AtomicBool::new(false);
    let seen = AtomicUsize::new(0);

    std::thread::scope(|scope| {
        let sampler = scope.spawn(|| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let mut worst = 0;
            while !stop.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
                worst = worst.max(budget.held());
            }
            seen.store(worst, Ordering::Relaxed);
        });

        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..ROUNDS {
                        churn(&budget);
                    }
                })
            })
            .collect();

        for worker in workers {
            worker.join().expect("worker");
        }
        stop.store(true, Ordering::Relaxed);
        sampler.join().expect("sampler");
    });

    assert!(
        seen.load(Ordering::Relaxed) <= HEADERS_BUFFER_BUDGET,
        "the budget was seen holding {} bytes, past the {HEADERS_BUFFER_BUDGET} it may",
        seen.load(Ordering::Relaxed)
    );

    drop(pinned);
    assert_eq!(budget.held(), 0, "the churn left bytes behind");
}

/// RFC 9114 §7.1: a stream that ends inside a frame is an error, and one that ends between them is
/// the ordinary end of a request body.
#[test]
fn a_frame_boundary_is_where_a_stream_may_end() {
    let mut decoder = fresh_decoder(StreamKind::Tunnel);
    assert!(decoder.at_frame_boundary());

    decoder.push(Bytes::from(frame(DATA, b"abcd")));
    assert_matches!(decoder.next_item().expect("decodes"), Some(Item::Data(_)));
    assert!(decoder.at_frame_boundary());

    // Half a frame header, then half a payload: neither is a place to stop.
    let mut decoder = fresh_decoder(StreamKind::Tunnel);
    decoder.push(Bytes::from_static(&[0x00]));
    assert!(decoder.next_item().expect("decodes").is_none());
    assert!(!decoder.at_frame_boundary());

    let mut decoder = fresh_decoder(StreamKind::Tunnel);
    decoder.push(Bytes::from_static(&[0x00, 0x04, b'a']));
    assert!(decoder.next_item().expect("decodes").is_some());
    assert!(!decoder.at_frame_boundary());
}

/// The decoder reads bytes from an unauthenticated peer, so it may reject anything but must never
/// panic.
#[test]
fn arbitrary_bytes_never_panic_the_frame_decoder() {
    proptest::proptest!(|(wire: Vec<u8>)| {
        let mut decoder = fresh_decoder(StreamKind::Request);
        decoder.push(Bytes::from(wire));
        while let Ok(Some(_)) = decoder.next_item() {}
    });
}

#[test]
fn frame_headers_round_trip() {
    for (kind, length) in [(DATA, 0u64), (HEADERS, 63), (SETTINGS, 16_384), (0x1f21, 1)] {
        let mut buf = BytesMut::new();
        put_header(&mut buf, kind, length);

        let (decoded_kind, used) = peek_varint(&buf).expect("type");
        let (decoded_length, used_more) = peek_varint(&buf[used..]).expect("length");
        assert_eq!((decoded_kind, decoded_length), (kind, length));
        assert_eq!(used + used_more, buf.len());
    }
}

/// Consuming a chunk via `advance` in `State::Buffering`, `State::Skipping`, or `State::Header`
/// must release the backing `Bytes` reference as soon as the chunk is empty.
#[test]
fn a_drained_frame_decoder_keeps_no_chunk_alive() {
    // State::Buffering (HEADERS).
    let mut decoder = fresh_decoder(StreamKind::Request);
    let chunk = Bytes::from(frame(HEADERS, &vec![0x5a; 4096]));
    decoder.push(chunk.clone());
    let item = decoder.next_item().expect("decodes");
    assert_matches!(item, Some(Item::Frame(Frame::Headers(_))));
    drop(item);
    assert!(
        chunk.is_unique(),
        "empty chunk stayed pinned after State::Buffering"
    );

    // State::Skipping (unknown/GREASE frame).
    let mut decoder = fresh_decoder(StreamKind::Request);
    let chunk = Bytes::from(frame(0x1f21, &vec![0x5a; 1024]));
    decoder.push(chunk.clone());
    assert_matches!(
        decoder.next_item().expect("decodes"),
        Some(Item::Skipped { kind: 0x1f21 })
    );
    assert!(
        chunk.is_unique(),
        "empty chunk stayed pinned after State::Skipping"
    );

    // State::Header (chunk ending mid-header).
    let mut decoder = fresh_decoder(StreamKind::Request);
    let chunk = Bytes::from(vec![0x40u8]);
    decoder.push(chunk.clone());
    assert!(decoder.next_item().expect("decodes").is_none());
    assert!(
        chunk.is_unique(),
        "empty chunk stayed pinned after partial State::Header"
    );
}

/// Boxing `State::Buffering` keeps `FrameDecoder` compact across every live request and control
/// stream.
#[cfg(target_pointer_width = "64")]
#[test]
fn frame_decoder_state_stays_compact() {
    assert!(
        std::mem::size_of::<State>() <= 24,
        "State grew to {} bytes",
        std::mem::size_of::<State>()
    );
    assert!(
        std::mem::size_of::<FrameDecoder>() <= 96,
        "FrameDecoder grew to {} bytes",
        std::mem::size_of::<FrameDecoder>()
    );
}

/// Exhaustively explores reachable [`FrameDecoder`] states across `Request`, `Tunnel`, and
/// `ServerControl` streams under an 8-byte remaining [`BufferBudget`] (D75, D77, D78, D169),
/// checking both bytewise and full-frame chunking plus `connect_completed()`.
#[test]
fn model_check_frame_decoder_transitions_and_budget_conservation() {
    use std::collections::{BTreeSet, VecDeque};

    /// Remaining connection budget headroom pinned for the model check so 2-byte `HEADERS` fits
    /// while 9-byte `HEADERS` trips `H3_EXCESSIVE_LOAD`.
    const HEADROOM: usize = 8;
    const BASELINE: usize = HEADERS_BUFFER_BUDGET - HEADROOM;
    const GREASE_KIND: u64 = 0x21;
    const RESERVED_H2_KIND: u64 = 0x02;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Step {
        SettingsEmpty,
        ConnectCompleted,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FrameAction {
        DataEmpty,
        DataTwo,
        HeadersTwo,
        HeadersOverBudget,
        SettingsEmpty,
        UnknownTwo,
        ReservedH2,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Chunking {
        Bytewise,
        Whole,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    struct StateKey {
        stream: u8,
        settings_seen: bool,
        narrowed: bool,
    }

    fn stream_tag(stream: StreamKind) -> u8 {
        match stream {
            StreamKind::Request => 0,
            StreamKind::Tunnel => 1,
            StreamKind::ServerControl => 2,
            _ => unreachable!("BFS only seeds Request, Tunnel, and ServerControl"),
        }
    }

    fn encode_action(action: FrameAction) -> Vec<u8> {
        match action {
            FrameAction::DataEmpty => frame(DATA, &[]),
            FrameAction::DataTwo => frame(DATA, &[0x11, 0x22]),
            FrameAction::HeadersTwo => frame(HEADERS, &[0x33, 0x44]),
            FrameAction::HeadersOverBudget => frame(HEADERS, &[0x55; HEADROOM + 1]),
            FrameAction::SettingsEmpty => frame(SETTINGS, &[]),
            FrameAction::UnknownTwo => frame(GREASE_KIND, &[0x66, 0x77]),
            FrameAction::ReservedH2 => frame(RESERVED_H2_KIND, &[0x88, 0x99]),
        }
    }

    fn assert_boundary_invariant(decoder: &FrameDecoder) {
        let expected = matches!(decoder.state, State::Header) && decoder.header.held() == 0;
        assert_eq!(decoder.at_frame_boundary(), expected);
    }

    /// Replays `trace` from `seed` on a fresh decoder sharing a budget pre-charged to `BASELINE`.
    fn replay(
        seed: StreamKind,
        trace: &[Step],
    ) -> (FrameDecoder, Arc<BufferBudget>, budget::Charge) {
        let shared = Arc::new(BufferBudget::default());
        let pre_charge = shared
            .charge(BASELINE)
            .expect("baseline headroom fits HEADERS_BUFFER_BUDGET");
        let mut decoder = FrameDecoder::new(seed, Arc::clone(&shared));
        assert_boundary_invariant(&decoder);
        for &step in trace {
            match step {
                Step::SettingsEmpty => {
                    decoder.push(Bytes::from(frame(SETTINGS, &[])));
                    assert_matches!(
                        decoder.next_item(),
                        Ok(Some(Item::Frame(Frame::Settings(_))))
                    );
                }
                Step::ConnectCompleted => {
                    decoder.connect_completed();
                }
            }
            assert_eq!(shared.held(), BASELINE);
            assert_boundary_invariant(&decoder);
        }
        (decoder, shared, pre_charge)
    }

    const ACTIONS: [FrameAction; 7] = [
        FrameAction::DataEmpty,
        FrameAction::DataTwo,
        FrameAction::HeadersTwo,
        FrameAction::HeadersOverBudget,
        FrameAction::SettingsEmpty,
        FrameAction::UnknownTwo,
        FrameAction::ReservedH2,
    ];

    let mut visited: BTreeSet<StateKey> = BTreeSet::new();
    let mut queue: VecDeque<(StreamKind, Vec<Step>, bool)> = VecDeque::new();
    for seed in [
        StreamKind::Request,
        StreamKind::Tunnel,
        StreamKind::ServerControl,
    ] {
        let key = StateKey {
            stream: stream_tag(seed),
            settings_seen: false,
            narrowed: false,
        };
        visited.insert(key);
        queue.push_back((seed, Vec::new(), false));
    }

    while let Some((seed, trace, narrowed)) = queue.pop_front() {
        let (probe, shared, pre_charge) = replay(seed, &trace);
        let stream = probe.stream;
        let settings_seen = probe.settings_seen;
        drop(probe);
        assert_eq!(shared.held(), BASELINE);
        drop(pre_charge);
        assert_eq!(shared.held(), 0);

        // Explore `connect_completed()` narrowing `Request -> Tunnel` (RFC 9114 §4.4).
        if stream == StreamKind::Request {
            let (mut decoder, shared, pre_charge) = replay(seed, &trace);
            decoder.connect_completed();
            assert_eq!(decoder.stream, StreamKind::Tunnel);
            assert_boundary_invariant(&decoder);
            let mut next_trace = trace.clone();
            next_trace.push(Step::ConnectCompleted);
            let next_key = StateKey {
                stream: stream_tag(StreamKind::Tunnel),
                settings_seen: false,
                narrowed: true,
            };
            if visited.insert(next_key) {
                queue.push_back((seed, next_trace, true));
            }
            drop(decoder);
            assert_eq!(shared.held(), BASELINE);
            drop(pre_charge);
            assert_eq!(shared.held(), 0);
        }

        for action in ACTIONS {
            let wire = encode_action(action);
            for chunking in [Chunking::Bytewise, Chunking::Whole] {
                let (mut decoder, shared, pre_charge) = replay(seed, &trace);
                let mut items = Vec::new();
                let mut error = None;
                let mut saw_buffering_charge = false;

                let chunks: Vec<Bytes> = match chunking {
                    Chunking::Bytewise => {
                        wire.iter().map(|&b| Bytes::copy_from_slice(&[b])).collect()
                    }
                    Chunking::Whole => vec![Bytes::from(wire.clone())],
                };

                'feed: for chunk in chunks {
                    decoder.push(chunk);
                    loop {
                        match decoder.next_item() {
                            Ok(Some(item)) => {
                                items.push(item);
                                assert_boundary_invariant(&decoder);
                                if matches!(action, FrameAction::DataEmpty | FrameAction::DataTwo) {
                                    assert_eq!(
                                        shared.held(),
                                        BASELINE,
                                        "DATA must never charge BufferBudget (D75/D77)"
                                    );
                                }
                            }
                            Ok(None) => {
                                assert_boundary_invariant(&decoder);
                                if matches!(
                                    action,
                                    FrameAction::DataEmpty
                                        | FrameAction::DataTwo
                                        | FrameAction::UnknownTwo
                                ) {
                                    assert_eq!(
                                        shared.held(),
                                        BASELINE,
                                        "DATA and skipped frames must never charge BufferBudget"
                                    );
                                }
                                if matches!(decoder.state, State::Buffering(_)) {
                                    assert_eq!(shared.held(), BASELINE + 2);
                                    saw_buffering_charge = true;
                                }
                                break;
                            }
                            Err(err) => {
                                error = Some(err);
                                assert_eq!(
                                    shared.held(),
                                    BASELINE,
                                    "error must leave BufferBudget uncharged"
                                );
                                break 'feed;
                            }
                        }
                    }
                }

                // Verify expected protocol verdict and state transition against the RFC 9114 model.
                match (stream, settings_seen, action) {
                    (_, _, FrameAction::ReservedH2) => {
                        let Some(Error::Protocol(v)) = error else {
                            panic!("reserved HTTP/2 frame must fail on {stream:?}");
                        };
                        assert_eq!(v.code(), Code::H3_FRAME_UNEXPECTED);
                        assert!(v.is_connection_error());
                    }
                    (StreamKind::ServerControl, false, FrameAction::SettingsEmpty) => {
                        assert!(error.is_none());
                        assert_matches!(&items[..], [Item::Frame(Frame::Settings(_))]);
                        assert!(decoder.settings_seen);
                        assert!(decoder.at_frame_boundary());
                        let mut next_trace = trace.clone();
                        next_trace.push(Step::SettingsEmpty);
                        let next_key = StateKey {
                            stream: stream_tag(StreamKind::ServerControl),
                            settings_seen: true,
                            narrowed,
                        };
                        if visited.insert(next_key) {
                            queue.push_back((seed, next_trace, narrowed));
                        }
                    }
                    (StreamKind::ServerControl, false, _) => {
                        let Some(Error::Protocol(v)) = error else {
                            panic!("{action:?} before SETTINGS on ServerControl must fail");
                        };
                        assert_eq!(v.code(), Code::H3_MISSING_SETTINGS);
                        assert!(v.is_connection_error());
                    }
                    (StreamKind::ServerControl, true, FrameAction::UnknownTwo) => {
                        assert!(error.is_none());
                        assert_matches!(&items[..], [Item::Skipped { kind: GREASE_KIND }]);
                        assert!(decoder.at_frame_boundary());
                    }
                    (StreamKind::ServerControl, true, _) => {
                        let Some(Error::Protocol(v)) = error else {
                            panic!("{action:?} after SETTINGS on ServerControl must fail");
                        };
                        assert_eq!(v.code(), Code::H3_FRAME_UNEXPECTED);
                        assert!(v.is_connection_error());
                    }
                    (StreamKind::Request, _, FrameAction::HeadersTwo) => {
                        assert!(error.is_none());
                        assert_matches!(
                            &items[..],
                            [Item::Frame(Frame::Headers(b))] if b[..] == [0x33, 0x44]
                        );
                        assert!(decoder.at_frame_boundary());
                        if chunking == Chunking::Bytewise {
                            assert!(saw_buffering_charge);
                        }
                    }
                    (StreamKind::Request, _, FrameAction::HeadersOverBudget) => {
                        let Some(Error::Protocol(v)) = error else {
                            panic!("over-budget HEADERS on Request must fail");
                        };
                        assert_eq!(v.code(), Code::H3_EXCESSIVE_LOAD);
                        assert!(!v.is_connection_error());
                    }
                    (StreamKind::Request, _, FrameAction::UnknownTwo) => {
                        assert!(error.is_none());
                        assert_matches!(&items[..], [Item::Skipped { kind: GREASE_KIND }]);
                        assert!(decoder.at_frame_boundary());
                    }
                    (StreamKind::Request, _, _) => {
                        let Some(Error::Protocol(v)) = error else {
                            panic!("{action:?} on Request must fail");
                        };
                        assert_eq!(v.code(), Code::H3_FRAME_UNEXPECTED);
                        assert!(v.is_connection_error());
                    }
                    (StreamKind::Tunnel, _, FrameAction::DataEmpty) => {
                        assert!(error.is_none());
                        assert_matches!(&items[..], [Item::Data(b)] if b.is_empty());
                        assert!(decoder.at_frame_boundary());
                    }
                    (StreamKind::Tunnel, _, FrameAction::DataTwo) => {
                        assert!(error.is_none());
                        let collected: Vec<u8> = items
                            .iter()
                            .flat_map(|item| match item {
                                Item::Data(chunk) => chunk.iter().copied().collect::<Vec<_>>(),
                                other => panic!("expected DATA, got {other:?}"),
                            })
                            .collect();
                        assert_eq!(collected, &[0x11, 0x22]);
                        assert!(decoder.at_frame_boundary());
                    }
                    (StreamKind::Tunnel, _, FrameAction::UnknownTwo) => {
                        assert!(error.is_none());
                        assert_matches!(&items[..], [Item::Skipped { kind: GREASE_KIND }]);
                        assert!(decoder.at_frame_boundary());
                    }
                    (StreamKind::Tunnel, _, _) => {
                        let Some(Error::Protocol(v)) = error else {
                            panic!("{action:?} on Tunnel must fail");
                        };
                        assert_eq!(v.code(), Code::H3_FRAME_UNEXPECTED);
                        assert!(v.is_connection_error());
                    }
                    _ => unreachable!("unexpected stream kind"),
                }

                // Budget returns to baseline on completion/error/drop, and 0 when pre_charge drops.
                assert_eq!(shared.held(), BASELINE);
                drop(decoder);
                assert_eq!(shared.held(), BASELINE);
                drop(pre_charge);
                assert_eq!(shared.held(), 0);
            }
        }
    }

    // Mid-frame drop conservation: dropping a Request decoder while buffering returns its charge.
    let (mut partial, shared, pre_charge) = replay(StreamKind::Request, &[]);
    let wire = encode_action(FrameAction::HeadersTwo);
    partial.push(Bytes::copy_from_slice(&wire[..wire.len() - 1]));
    assert!(partial.next_item().expect("decodes").is_none());
    assert!(!partial.at_frame_boundary());
    assert_eq!(shared.held(), BASELINE + 2);
    drop(partial);
    assert_eq!(shared.held(), BASELINE);
    drop(pre_charge);
    assert_eq!(shared.held(), 0);

    // Every reachable abstract state (Request, fresh Tunnel, narrowed Tunnel, ServerControl before
    // and after SETTINGS) must have been visited.
    assert_eq!(visited.len(), 5);
}
