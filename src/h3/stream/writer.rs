//! The sending half of a request stream: a HEADERS frame and a tunnel's DATA frames, written so
//! that an answer on the same connection goes first (D136).

use bytes::{Bytes, BytesMut};
use tokio::sync::watch;

use crate::h3::error::{Code, StreamError, Violation};
use crate::h3::frame::{self, FrameReader};
use crate::h3::handle::Handle;
use crate::h3::message::{Fields, Status};
use crate::h3::{qpack, varint};
use crate::quicapi;

/// Resets `send` (and optionally stops `frames`) with `H3_REQUEST_CANCELLED` if dropped before
/// [`Self::disarm`]. Prevents a cancelled HEADERS write from dropping `SendStream` with a clean
/// FIN mid-frame (`H3_FRAME_ERROR` on the peer).
pub(in crate::h3) struct ResetOnDrop<'a> {
    send: Option<&'a mut quicapi::SendStream>,
    frames: Option<&'a mut FrameReader>,
}

impl<'a> ResetOnDrop<'a> {
    pub(in crate::h3) fn new(
        send: &'a mut quicapi::SendStream,
        frames: Option<&'a mut FrameReader>,
    ) -> Self {
        Self {
            send: Some(send),
            frames,
        }
    }

    pub(in crate::h3) fn send(&mut self) -> &mut quicapi::SendStream {
        self.send.as_deref_mut().expect("armed ResetOnDrop")
    }

    pub(in crate::h3) fn disarm(mut self) {
        self.send = None;
        self.frames = None;
    }
}

impl Drop for ResetOnDrop<'_> {
    fn drop(&mut self) {
        if let Some(send) = self.send.take() {
            let _ = send.reset(varint(Code::H3_REQUEST_CANCELLED));
        }
        if let Some(frames) = self.frames.take() {
            frames.stop(Code::H3_REQUEST_CANCELLED);
        }
    }
}

/// Pre-encoded HTTP/3 HEADERS frames for constant server responses and refusals.
///
/// Each constant matches [`headers_frame`] byte-for-byte (verified by unit test), skipping the
/// 256-byte `BytesMut` allocation and the 99-entry static-table scan on the hot path.
const HEADERS_200: &[u8] = &[0x01, 0x03, 0x00, 0x00, 0xd9];
const HEADERS_200_CAPSULE: &[u8] = &[
    0x01, 0x18, 0x00, 0x00, 0xd9, 0x27, 0x09, b'c', b'a', b'p', b's', b'u', b'l', b'e', b'-', b'p',
    b'r', b'o', b't', b'o', b'c', b'o', b'l', 0x02, b'?', b'1',
];
const HEADERS_400: &[u8] = &[0x01, 0x04, 0x00, 0x00, 0xff, 0x04];
const HEADERS_403_DESTINATION_IP_PROHIBITED: &[u8] = &[
    0x01, 0x39, 0x00, 0x00, 0xff, 0x05, 0x27, 0x05, b'p', b'r', b'o', b'x', b'y', b'-', b's', b't',
    b'a', b't', b'u', b's', 0x26, b'v', b'o', b'l', b't', b'o', b';', b' ', b'e', b'r', b'r', b'o',
    b'r', b'=', b'd', b'e', b's', b't', b'i', b'n', b'a', b't', b'i', b'o', b'n', b'_', b'i', b'p',
    b'_', b'p', b'r', b'o', b'h', b'i', b'b', b'i', b't', b'e', b'd',
];
const HEADERS_403_HTTP_REQUEST_DENIED: &[u8] = &[
    0x01, 0x33, 0x00, 0x00, 0xff, 0x05, 0x27, 0x05, b'p', b'r', b'o', b'x', b'y', b'-', b's', b't',
    b'a', b't', b'u', b's', 0x20, b'v', b'o', b'l', b't', b'o', b';', b' ', b'e', b'r', b'r', b'o',
    b'r', b'=', b'h', b't', b't', b'p', b'_', b'r', b'e', b'q', b'u', b'e', b's', b't', b'_', b'd',
    b'e', b'n', b'i', b'e', b'd',
];
const HEADERS_407_BASIC: &[u8] = &[
    0x01, 0x30, 0x00, 0x00, 0x5f, 0x09, 0x03, b'4', b'0', b'7', 0x27, 0x0b, b'p', b'r', b'o', b'x',
    b'y', b'-', b'a', b'u', b't', b'h', b'e', b'n', b't', b'i', b'c', b'a', b't', b'e', 0x13, b'B',
    b'a', b's', b'i', b'c', b' ', b'r', b'e', b'a', b'l', b'm', b'=', b'"', b'p', b'r', b'o', b'x',
    b'y', b'"',
];
const HEADERS_431: &[u8] = &[0x01, 0x08, 0x00, 0x00, 0x5f, 0x09, 0x03, b'4', b'3', b'1'];
const HEADERS_500_PROXY_INTERNAL_ERROR: &[u8] = &[
    0x01, 0x34, 0x00, 0x00, 0xff, 0x08, 0x27, 0x05, b'p', b'r', b'o', b'x', b'y', b'-', b's', b't',
    b'a', b't', b'u', b's', 0x21, b'v', b'o', b'l', b't', b'o', b';', b' ', b'e', b'r', b'r', b'o',
    b'r', b'=', b'p', b'r', b'o', b'x', b'y', b'_', b'i', b'n', b't', b'e', b'r', b'n', b'a', b'l',
    b'_', b'e', b'r', b'r', b'o', b'r',
];
const HEADERS_501: &[u8] = &[0x01, 0x08, 0x00, 0x00, 0x5f, 0x09, 0x03, b'5', b'0', b'1'];
const HEADERS_502_DNS_ERROR: &[u8] = &[
    0x01, 0x2d, 0x00, 0x00, 0x5f, 0x09, 0x03, b'5', b'0', b'2', 0x27, 0x05, b'p', b'r', b'o', b'x',
    b'y', b'-', b's', b't', b'a', b't', b'u', b's', 0x16, b'v', b'o', b'l', b't', b'o', b';', b' ',
    b'e', b'r', b'r', b'o', b'r', b'=', b'd', b'n', b's', b'_', b'e', b'r', b'r', b'o', b'r',
];
const HEADERS_503_CONNECTION_LIMIT_REACHED: &[u8] = &[
    0x01, 0x37, 0x00, 0x00, 0xdc, 0x27, 0x05, b'p', b'r', b'o', b'x', b'y', b'-', b's', b't', b'a',
    b't', b'u', b's', 0x25, b'v', b'o', b'l', b't', b'o', b';', b' ', b'e', b'r', b'r', b'o', b'r',
    b'=', b'c', b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b'_', b'l', b'i', b'm', b'i',
    b't', b'_', b'r', b'e', b'a', b'c', b'h', b'e', b'd',
];
const HEADERS_504_DNS_TIMEOUT: &[u8] = &[
    0x01, 0x2f, 0x00, 0x00, 0x5f, 0x09, 0x03, b'5', b'0', b'4', 0x27, 0x05, b'p', b'r', b'o', b'x',
    b'y', b'-', b's', b't', b'a', b't', b'u', b's', 0x18, b'v', b'o', b'l', b't', b'o', b';', b' ',
    b'e', b'r', b'r', b'o', b'r', b'=', b'd', b'n', b's', b'_', b't', b'i', b'm', b'e', b'o', b'u',
    b't',
];

/// Returns a pre-encoded `Bytes::from_static` HTTP/3 HEADERS frame for constant server responses
/// and refusals, or `None` for any other `(status, fields)` combination.
pub(super) fn static_response_frame(status: Status, fields: &Fields) -> Option<Bytes> {
    match (status, fields.len(), fields.iter().next()) {
        (Status::OK, 0, None) => Some(Bytes::from_static(HEADERS_200)),
        (Status::OK, 1, Some(("capsule-protocol", value))) if value.as_bytes() == b"?1" => {
            Some(Bytes::from_static(HEADERS_200_CAPSULE))
        }
        (Status::BAD_REQUEST, 0, None) => Some(Bytes::from_static(HEADERS_400)),
        (Status::FORBIDDEN, 1, Some(("proxy-status", value))) => match value.as_bytes() {
            b"volto; error=destination_ip_prohibited" => {
                Some(Bytes::from_static(HEADERS_403_DESTINATION_IP_PROHIBITED))
            }
            b"volto; error=http_request_denied" => {
                Some(Bytes::from_static(HEADERS_403_HTTP_REQUEST_DENIED))
            }
            _ => None,
        },
        (Status::PROXY_AUTHENTICATION_REQUIRED, 1, Some(("proxy-authenticate", value)))
            if value.as_bytes() == b"Basic realm=\"proxy\"" =>
        {
            Some(Bytes::from_static(HEADERS_407_BASIC))
        }
        (Status::REQUEST_HEADER_FIELDS_TOO_LARGE, 0, None) => Some(Bytes::from_static(HEADERS_431)),
        (Status::INTERNAL_SERVER_ERROR, 1, Some(("proxy-status", value)))
            if value.as_bytes() == b"volto; error=proxy_internal_error" =>
        {
            Some(Bytes::from_static(HEADERS_500_PROXY_INTERNAL_ERROR))
        }
        (Status::NOT_IMPLEMENTED, 0, None) => Some(Bytes::from_static(HEADERS_501)),
        (Status::BAD_GATEWAY, 1, Some(("proxy-status", value)))
            if value.as_bytes() == b"volto; error=dns_error" =>
        {
            Some(Bytes::from_static(HEADERS_502_DNS_ERROR))
        }
        (Status::SERVICE_UNAVAILABLE, 1, Some(("proxy-status", value)))
            if value.as_bytes() == b"volto; error=connection_limit_reached" =>
        {
            Some(Bytes::from_static(HEADERS_503_CONNECTION_LIMIT_REACHED))
        }
        (Status::GATEWAY_TIMEOUT, 1, Some(("proxy-status", value)))
            if value.as_bytes() == b"volto; error=dns_timeout" =>
        {
            Some(Bytes::from_static(HEADERS_504_DNS_TIMEOUT))
        }
        _ => None,
    }
}

/// One HEADERS frame carrying the field section `lines`, QPACK-encoded, as one `Bytes`.
///
/// The section is encoded behind [`frame::DATA_HEADER_ROOM`] bytes of room and the frame header is
/// written into that room ([`frame::seal`]), so the frame is one chunk for quinn. Both halves send
/// their HEADERS through here: the server its responses, the client half its requests.
///
/// The first capacity holds what either half sends: a response is a status and at most two short
/// fields, and a request with its `:protocol`, its expanded `:path` and an HTTP Basic credential is
/// usually 140 to 170 bytes. So one allocation serves both, and a longer section grows the buffer
/// as any `BytesMut` does.
pub(in crate::h3) fn headers_frame<'a>(
    lines: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
) -> Bytes {
    let mut block = BytesMut::with_capacity(256);
    block.resize(frame::DATA_HEADER_ROOM, 0);
    qpack::encode(&mut block, lines);
    frame::seal(frame::HEADERS, block)
}

/// One `write_chunks` call on `send`, polled only while no answer is being written on the
/// connection (D136).
///
/// Every poll reads `gate` and keeps its read lock while it polls quinn. An answer raises the
/// window under the write lock of the same count, so a write is never admitted into the room kept
/// for answers. `None` means an answer had started, and nothing of `frame` was written in this
/// call.
///
/// Cancel-safe, as `write_chunks` is: what is left of the frame stays in `frame`.
async fn write_unless_answering(
    send: &mut quicapi::SendStream,
    gate: &watch::Receiver<usize>,
    frame: &mut [Bytes],
) -> Option<Result<(), StreamError>> {
    let mut write = std::pin::pin!(send.write_chunks(frame));
    std::future::poll_fn(|cx| {
        let count = gate.borrow();
        if *count > 0 {
            return std::task::Poll::Ready(None);
        }
        let polled = write.as_mut().poll(cx);
        drop(count);
        polled.map(|written| Some(written.map(drop).map_err(StreamError::from)))
    })
    .await
}

/// Maximum payload length for which a split stream's first DATA frame is offered a single
/// non-blocking poll inside [`ANSWER_ROOM`](crate::h3::answers::ANSWER_ROOM).
///
/// Matches `RELAY_BUF_SIZE` and `MAX_UNANSWERED` (16 KiB) so a new tunnel's initial handshake
/// payload (such as TLS `ClientHello` or `ServerHello`) enters quinn without waiting behind bulk
/// relays on a full `send_window`, while larger first writes fall through to the normal path.
const FIRST_DATA_MAX_PAYLOAD: usize = 16 * 1024;

/// Consumes a writer's one-shot first-DATA flag and reports whether a non-empty payload up to
/// [`FIRST_DATA_MAX_PAYLOAD`] is eligible for a single non-blocking poll inside `ANSWER_ROOM`.
fn take_first_data_room(first_data: &mut bool, payload_len: usize) -> bool {
    std::mem::take(first_data) && payload_len > 0 && payload_len <= FIRST_DATA_MAX_PAYLOAD
}

/// The sending half of a split request stream.
pub struct Writer {
    handle: Handle,
    pub(super) send: quicapi::SendStream,
    /// The count of answers being written on the connection, which [`Self::send_data_in_place`]
    /// waits on and reads to give way to them (D136).
    answers: watch::Receiver<usize>,
    /// Whether the next [`Self::send_data_in_place`] call is the stream's first DATA frame and
    /// therefore eligible for a single non-blocking poll inside `ANSWER_ROOM`.
    first_data: bool,
}

impl Writer {
    /// The sending side of a request stream on the connection of `handle`.
    pub(in crate::h3) fn new(handle: &Handle, send: quicapi::SendStream) -> Self {
        Self {
            handle: handle.clone(),
            send,
            answers: handle.shared.answers.subscribe(),
            first_data: true,
        }
    }

    /// Sends `block` as one DATA frame, applying the peer's flow-control backpressure.
    ///
    /// `block` is [`frame::DATA_HEADER_ROOM`] bytes of room followed by a payload that is not
    /// empty; `frame::seal_data` writes the header into that room. The frame then reaches quinn as
    /// one chunk that shares the buffer the payload was read into: no second `Bytes`, no scratch
    /// block for the header, and no copy.
    ///
    /// Not cancel-safe, unlike [`Reader::recv_data`](super::Reader::recv_data). A peer that grants
    /// no flow-control credit can block this indefinitely, so both tunnels abandon it on a timeout
    /// in the states where nothing else ends the wait. A caller that does may not finish the stream
    /// afterwards. quinn may take a prefix of the frame and wait on the rest, so an abandoned call
    /// can leave a truncated DATA frame, and RFC 9114 §7.1 says what that costs: "When a stream
    /// terminates cleanly, if the last frame on the stream was truncated, this MUST be treated as a
    /// connection error of type H3_FRAME_ERROR. Streams that terminate abruptly may be reset at any
    /// point in a frame." So a reset behind an abandoned send is what makes the truncation legal,
    /// and a FIN in its place is the connection error that sentence names.
    ///
    /// # Giving way to an answer
    ///
    /// While an answer is being written on the same connection, this does not write. The answer has
    /// room above the connection's send window, and a relay that wrote during the answer would take
    /// that room (D136).
    ///
    /// So the frame is written in steps. Each step first waits until no answer is being written,
    /// then polls quinn's `write_chunks`, and before every such poll it reads the count again. If
    /// an answer has started, the step is dropped and the loop waits again. Dropping it is safe:
    /// quinn documents `write_chunks` as cancel-safe ("If this does not resolve, no bytes were
    /// written"), and it keeps what is left of the frame in the frame's own `Bytes`. The steps
    /// change nothing in the paragraph above: a caller that abandons this call may still leave a
    /// truncated frame behind.
    ///
    /// Nothing else has to tell a waiting step that an answer started. A step waits inside quinn
    /// only when the connection has no write budget, and raising the window makes quinn wake every
    /// stream it holds as blocked for that reason. The woken step reads the count before it polls
    /// quinn, and it holds the count's read lock while it does. The raise takes the count's write
    /// lock. So no relay write is admitted once the room is open. Both sides take the count's lock
    /// before quinn's, so the two locks are always taken in the same order. A step that waits for
    /// its stream's own credit is not woken by the raise, and cannot write either.
    ///
    /// # First small DATA frame admission
    ///
    /// A `Writer` exists only for a split tunnel stream whose `HEADERS` already completed. On its
    /// first `send_data_in_place` call, if the payload is at most `FIRST_DATA_MAX_PAYLOAD`
    /// (16 KiB), it acquires `Answering` for a single synchronous poll of
    /// `quinn::SendStream::write_chunks` and drops the guard before any `.await` suspension. When
    /// only `send_window` was full and `ANSWER_ROOM` plus peer flow control have room, the frame
    /// is accepted immediately without waiting behind bulk relays. When peer stream credit or
    /// `ANSWER_ROOM` is exhausted, the guard drops at once without holding sibling relays and any
    /// remaining bytes finish through the normal loop below.
    ///
    /// # Panics
    ///
    /// If `block` holds nothing behind its room: a caller with no payload has reached EOF and has
    /// no frame to send.
    pub async fn send_data_in_place(&mut self, block: BytesMut) -> Result<(), StreamError> {
        let Self {
            handle,
            send,
            answers,
            first_data,
        } = self;
        let payload_len = block.len().saturating_sub(frame::DATA_HEADER_ROOM);
        let mut frame = [frame::seal_data(block)];
        if take_first_data_room(first_data, payload_len) {
            // Single synchronous poll inside `ANSWER_ROOM`: `_answering` drops before any `.await`
            // suspension, so a peer with zero stream credit never holds sibling relays.
            let first_poll = {
                let _answering = crate::h3::answers::Answering::start(handle);
                std::future::poll_fn(|cx| {
                    let mut write = std::pin::pin!(send.write_chunks(&mut frame));
                    std::task::Poll::Ready(write.as_mut().poll(cx))
                })
                .await
            };
            if let std::task::Poll::Ready(Err(error)) = first_poll {
                return Err(handle.interpret_stream(error.into()));
            }
        }
        while !frame[0].is_empty() {
            // Fast path when no answer is in flight: take the watch read lock once instead of
            // calling `wait_for` first. `None` means an answer is in flight, so wait until the
            // count returns to zero before trying again.
            if let Some(written) = write_unless_answering(send, answers, &mut frame).await {
                written.map_err(|error| handle.interpret_stream(error))?;
            } else {
                // An error means the count's sender is gone, so the connection is gone and the
                // count was zero when it went: an answer being written holds the connection's
                // handle. The next write then fails with the connection's error.
                let _ = answers.wait_for(|count| *count == 0).await.map(drop);
            }
        }
        Ok(())
    }

    /// Ends the sending side cleanly (a QUIC stream FIN), without awaiting.
    ///
    /// Synchronous for the reason `Stream::finish` gives.
    pub fn finish(&mut self) -> Result<(), StreamError> {
        self.send.finish()?;
        Ok(())
    }

    /// Resolves when the peer stops this stream, or the connection under it ends.
    ///
    /// The counterpart of [`Reader::reset_by_peer`](super::Reader::reset_by_peer) on the sending
    /// half. [`Self::send_data_in_place`] already reports a `STOP_SENDING` as the error a write
    /// fails with, but only to a caller that is writing. A CONNECT tunnel spends much of its life
    /// not writing: with the client's half of the tunnel finished and a target that has yet to send
    /// anything, the pump waits in a read of the *target*, and nothing there watches the request
    /// stream. Such a read can select on this.
    ///
    /// # Why this one may be held across writes
    ///
    /// The future borrows nothing: [`quinn::SendStream::stopped`] clones the connection handle and
    /// the stream id into an owned future. So a caller builds it once, before its loop, and keeps
    /// polling the same one while writing to the same stream through `&mut self`. A fresh future
    /// per iteration would take the connection lock on every pass, while one that is kept registers
    /// once and is a bare `Notified` poll afterwards.
    ///
    /// This is safe where `quinn::RecvStream::received_reset` is not (see
    /// [`Reader::reset_by_peer`](super::Reader::reset_by_peer)): quinn keeps a `Notify` per stream
    /// rather than a single-slot waker, and removes it only when the peer stops the stream, a
    /// finished stream's data is all acknowledged, or the connection ends. So a stream this
    /// endpoint resets keeps its entry, a map slot and an `Arc<Notify>`, until the connection
    /// closes, and the map grows by one for each such stream; that is quinn's bookkeeping and
    /// cannot be avoided without giving up the `STOP_SENDING` watch.
    ///
    /// Cancel-safe, so a `select!` may poll it and set it aside repeatedly.
    ///
    /// # What it resolves to
    ///
    /// Only endings. `Ok(Some(code))` is the peer's `STOP_SENDING` and is the case this exists for.
    /// A lost connection is reported as such. Quinn's `Ok(None)` means the stream is gone from the
    /// transport: this endpoint finished it and the peer acknowledged every byte, or this endpoint
    /// reset it and the peer acknowledged the reset. It is reported as this endpoint's own ending.
    /// All three mean the same thing to a caller: nothing more will be sent on this stream.
    pub fn stopped(
        &self,
    ) -> impl std::future::Future<Output = StreamError> + Send + 'static + use<> {
        let stopped = self.send.stopped();
        let handle = self.handle.clone();

        async move {
            match stopped.await {
                Ok(Some(code)) => StreamError::RemoteTerminate {
                    code: Code::new(code.into_inner()),
                },
                Ok(None) => StreamError::from(Violation::stream(
                    Code::H3_NO_ERROR,
                    "the response stream is over",
                )),
                Err(quicapi::StoppedError::ConnectionLost(error)) => {
                    StreamError::Connection(handle.interpret(error))
                }
                // 0-RTT, which this server never accepts; see `error::internal`.
                Err(other) => StreamError::from(Violation::stream(
                    Code::H3_INTERNAL_ERROR,
                    other.to_string(),
                )),
            }
        }
    }

    /// Abruptly resets the sending side with an error code.
    pub fn reset(&mut self, code: Code) {
        // Fails only if the stream is already finished or reset, which needs no reporting: either
        // way nothing more will be sent on it.
        let _ = self.send.reset(varint(code));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{FIRST_DATA_MAX_PAYLOAD, take_first_data_room};
    use crate::h3::answers::{ANSWER_ROOM, step_drop, step_start, window_for};

    /// Proves over all symbolic `base: u64`, payload lengths `len1`/`len2`/`len3: usize`, and
    /// overlapping `active_answers <= 16` that `take_first_data_room` consumes `first_data`
    /// unconditionally on the first call, admits iff `1 <= len1 <= FIRST_DATA_MAX_PAYLOAD`, never
    /// admits a second or third write, and that a synchronous `step_start`/`step_drop` pair
    /// restores `window_for(base, active_answers)` identically at every overlap depth (D136,
    /// D169). Kept inside `src/h3/` so HTTP/3 internals stay behind `src/h3api.rs` (D78).
    #[kani::proof]
    fn proof_writer_first_data_room_single_shot_and_conservation() {
        let base: u64 = kani::any();
        let len1: usize = kani::any();
        let len2: usize = kani::any();
        let len3: usize = kani::any();
        let active_answers: usize = kani::any();
        kani::assume(active_answers <= 16);

        let mut first_data = true;
        let admitted1 = take_first_data_room(&mut first_data, len1);
        assert!(!first_data);
        assert!(admitted1 == (len1 > 0 && len1 <= FIRST_DATA_MAX_PAYLOAD));

        if admitted1 {
            let mut count = active_answers;
            let before_window = window_for(base, count);
            let expected_raised = base.saturating_add(ANSWER_ROOM);

            let raised = step_start(base, &mut count);
            assert!(count == active_answers + 1);
            if active_answers == 0 {
                assert!(matches!(raised, Some(window) if window == expected_raised));
            } else {
                assert!(raised.is_none());
            }
            assert!(window_for(base, count) == expected_raised);

            let restored = step_drop(base, &mut count);
            assert!(count == active_answers);
            if active_answers == 0 {
                assert!(matches!(restored, Some(window) if window == base));
            } else {
                assert!(restored.is_none());
            }
            assert!(window_for(base, count) == before_window);
        }

        assert!(!take_first_data_room(&mut first_data, len2));
        assert!(!first_data);
        assert!(!take_first_data_room(&mut first_data, len3));
        assert!(!first_data);
    }
}

#[cfg(test)]
mod tests;
