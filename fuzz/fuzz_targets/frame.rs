//! Coverage-guided companion to the proptest suite in `tests/it_fuzz/`: the same [`FrameDecoder`]
//! state machine, fed arbitrary bytes at arbitrary chunk boundaries on any of the six
//! [`StreamKind`]s, chosen by the fuzzer: the server's reading of a peer's streams and the client
//! half's reading of the server's.
//!
//! The harness respects the decoder's contract (`push` only once `next_item` has returned
//! `Ok(None)`, nothing after an error), so the `debug_assert!` in `push`, enabled in cargo-fuzz
//! builds, checks the decoder, not the harness.

#![no_main]

use std::sync::Arc;

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use volto::h3::error::Code;
use volto::h3::frame::{
    BufferBudget, Error, Frame, FrameDecoder, Item, MAX_BUFFERED_FRAME, StreamKind,
};
use volto::h3::settings::Settings;

/// Canonical stream output for comparing chunk-split decoding against single-chunk decoding.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    /// Coalesced payload bytes from one or more adjacent DATA deliveries.
    Data(Vec<u8>),
    Headers(Bytes),
    Settings(Settings),
    Goaway(u64),
    CancelPush(u64),
    MaxPushId(u64),
    PushPromise,
    Skipped(u64),
}

fn push_event(events: &mut Vec<Event>, item: Item) {
    match item {
        Item::Data(chunk) => {
            if let Some(Event::Data(buf)) = events.last_mut() {
                buf.extend_from_slice(&chunk);
            } else {
                events.push(Event::Data(chunk.to_vec()));
            }
        }
        Item::Frame(Frame::Headers(payload)) => events.push(Event::Headers(payload)),
        Item::Frame(Frame::Settings(settings)) => events.push(Event::Settings(settings)),
        Item::Frame(Frame::Goaway(id)) => events.push(Event::Goaway(id)),
        Item::Frame(Frame::CancelPush(id)) => events.push(Event::CancelPush(id)),
        Item::Frame(Frame::MaxPushId(id)) => events.push(Event::MaxPushId(id)),
        Item::Frame(Frame::PushPromise) => events.push(Event::PushPromise),
        Item::Skipped { kind } => events.push(Event::Skipped(kind)),
    }
}

fn error_code(err: Error) -> Code {
    match err {
        Error::Protocol(violation) => violation.code(),
        Error::Stream(_) => unreachable!("FrameDecoder never yields StreamError"),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&control, rest)) = data.split_first() else {
        return;
    };
    // `ServerControl` is the kind an unauthenticated peer's control stream gets; `ClientControl`
    // and `Response` are how the client half (`h3::client`) reads the server it connected to. The
    // decoder records its own SETTINGS, so no harness state is needed.
    let kind = match control % 6 {
        0 => StreamKind::Control,
        1 => StreamKind::Request,
        2 => StreamKind::Tunnel,
        3 => StreamKind::ServerControl,
        4 => StreamKind::ClientControl,
        _ => StreamKind::Response,
    };
    // On a request stream, optionally narrow to tunnel rules after the first HEADERS, the way
    // `h3::stream::Stream::split` does once a CONNECT is answered. On a response stream the same
    // call is the client half's once it has read a 2xx; without the promotion, every HEADERS stays
    // in `Response`, as interim responses do before the final one.
    let promote = matches!(kind, StreamKind::Request | StreamKind::Response) && control & 0x80 != 0;

    let budget = Arc::new(BufferBudget::default());
    let mut decoder = FrameDecoder::new(kind, Arc::clone(&budget));

    // One copy of the input, sliced per chunk: a `slice` is a refcount bump, where a copy per chunk
    // would allocate per 1..16 input bytes.
    let all = Bytes::copy_from_slice(rest);
    let mut split_events = Vec::new();
    let mut split_err = None;
    let mut chunk_len = 1 + (control as usize) % 16;
    let mut offset = 0;
    'stream: while offset < all.len() {
        let take = chunk_len.min(all.len() - offset);
        let chunk = all.slice(offset..offset + take);
        offset += take;
        // Vary the split points so frame headers and payloads straddle chunks.
        chunk_len = (chunk_len % 16) + 1;

        decoder.push(chunk);
        loop {
            let step = decoder.next_item();
            assert!(
                u64::try_from(budget.held()).is_ok_and(|held| held <= MAX_BUFFERED_FRAME),
                "single FrameDecoder exceeded MAX_BUFFERED_FRAME"
            );
            match step {
                Ok(Some(item)) => {
                    if promote && matches!(item, Item::Frame(Frame::Headers(_))) {
                        decoder.connect_completed();
                    }
                    push_event(&mut split_events, item);
                }
                Ok(None) => break,
                // A violation ends the stream; the real reader stops here too.
                Err(err) => {
                    split_err = Some(error_code(err));
                    break 'stream;
                }
            }
        }
        let _ = decoder.at_frame_boundary();
    }
    let split_boundary = decoder.at_frame_boundary();
    drop(decoder);
    assert_eq!(budget.held(), 0, "FrameDecoder leaked BufferBudget charge");

    // Reference oracle: feed the exact same byte stream in one chunk and assert identical decoded
    // events, error code, frame-boundary state, and zero budget leak.
    let ref_budget = Arc::new(BufferBudget::default());
    let mut ref_decoder = FrameDecoder::new(kind, Arc::clone(&ref_budget));
    let mut ref_events = Vec::new();
    let mut ref_err = None;
    if !all.is_empty() {
        ref_decoder.push(all);
        loop {
            let step = ref_decoder.next_item();
            assert!(
                u64::try_from(ref_budget.held()).is_ok_and(|held| held <= MAX_BUFFERED_FRAME),
                "single-chunk FrameDecoder exceeded MAX_BUFFERED_FRAME"
            );
            match step {
                Ok(Some(item)) => {
                    if promote && matches!(item, Item::Frame(Frame::Headers(_))) {
                        ref_decoder.connect_completed();
                    }
                    push_event(&mut ref_events, item);
                }
                Ok(None) => break,
                Err(err) => {
                    ref_err = Some(error_code(err));
                    break;
                }
            }
        }
    }
    let ref_boundary = ref_decoder.at_frame_boundary();
    drop(ref_decoder);
    assert_eq!(
        ref_budget.held(),
        0,
        "single-chunk FrameDecoder leaked BufferBudget charge"
    );

    assert_eq!(
        split_events, ref_events,
        "chunk-split FrameDecoder events diverged from single-chunk reference"
    );
    assert_eq!(
        split_err, ref_err,
        "chunk-split FrameDecoder error diverged from single-chunk reference"
    );
    if split_err.is_none() {
        assert_eq!(
            split_boundary, ref_boundary,
            "chunk-split at_frame_boundary diverged from single-chunk reference"
        );
    }
});
