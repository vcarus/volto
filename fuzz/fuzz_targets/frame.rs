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
use volto::h3::frame::{BufferBudget, Frame, FrameDecoder, Item, MAX_BUFFERED_FRAME, StreamKind};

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
                    if promote && let Item::Frame(Frame::Headers(_)) = item {
                        decoder.connect_completed();
                    }
                }
                Ok(None) => break,
                // A violation ends the stream; the real reader stops here too.
                Err(_) => break 'stream,
            }
        }
        let _ = decoder.at_frame_boundary();
    }
    drop(decoder);
    assert_eq!(budget.held(), 0, "FrameDecoder leaked BufferBudget charge");
});
