//! One request stream, from its HEADERS frame to its last byte.
//!
//! # Reading
//!
//! A request stream carries HEADERS and then a body of DATA frames. Only the first is buffered: the
//! body is handed on in the chunks it arrived in, because for this server the body *is* the tunnel
//! and every copy of it would be paid for per packet. A tunnel's reader takes several of those
//! chunks from quinn per read without copying them (`frame::READ_AHEAD_CHUNKS`), and
//! [`Reader::try_recv_data`] is how a caller gathers them into one write. Nothing follows the body:
//! RFC 9114 §4.4 permits only DATA on a stream whose CONNECT has completed, so the trailer section
//! §4.1 allows an ordinary request is never accepted here.
//!
//! # Validating
//!
//! [`Resolver::resolve`] is where a request becomes a [`Request`], and where RFC 9114 §4.1.2's
//! "malformed" verdict is reached. A request that this server accepts is one it will open a socket
//! for.
//!
//! A malformed request is a *stream* error: the stream is reset and stopped with H3_MESSAGE_ERROR
//! and nothing else on the connection is disturbed. A frame sequence that makes no sense is a
//! *connection* error, because after one the stream can no longer be parsed at all.
//!
//! # Writing
//!
//! A response is one HEADERS frame; body bytes are DATA frames, and the payload is never copied to
//! put a header in front of it. A relay block is read in behind [`frame::DATA_HEADER_ROOM`] bytes
//! of room, the header is written into that room, and the frame reaches quinn as one chunk of the
//! allocation it was read into ([`Writer::send_data_in_place`]). Both tunnels send their body this
//! way: the TCP relay and the UDP capsule path.

use super::answers::Answering;
use super::error::{Code, StreamError, Violation};
use super::frame::{self, Frame, FrameReader, Item};
use super::handle::Handle;
use super::message::{Fields, Request, Status};
use super::request::build_request_from_block;
use super::router::DatagramReceiver;
use super::{MAX_FIELD_SECTION_SIZE, varint};
use crate::quicapi;

mod reader;
mod writer;

pub use reader::Reader;
pub(super) use writer::ResetOnDrop;
pub use writer::Writer;
pub(super) use writer::headers_frame;

/// An accepted request stream whose headers have not been read yet.
pub struct Resolver {
    handle: Handle,
    send: quicapi::SendStream,
    frames: FrameReader,
}

impl Resolver {
    pub(crate) fn new(
        handle: Handle,
        send: quicapi::SendStream,
        recv: quicapi::RecvStream,
    ) -> Self {
        let frames = FrameReader::on_request_stream(recv, handle.budget());
        Self {
            handle,
            send,
            frames,
        }
    }

    /// Reads and validates the request headers, giving up after one QUIC idle timeout.
    ///
    /// On failure the stream has already been ended: reset and stopped for a malformed request, or
    /// the whole connection closed for a frame sequence that cannot be parsed. The caller only has
    /// to log it.
    ///
    /// # The deadline
    ///
    /// A peer opens a request stream by sending on it, and may then send one byte and stop. Nothing
    /// in HTTP/3 obliges it to finish the request. Without a deadline each such stream holds a task
    /// until the connection ends: `max_streams_bidi` of them per connection, at a byte apiece, from
    /// a peer that has not authenticated (D76). The bound is the connection's own idle timeout, for
    /// the reason `handle::Handle::idle` gives.
    ///
    /// The stream is the only thing a lapsed deadline ends: it is reset and stopped, and the
    /// connection carries on serving everything else on it.
    ///
    /// # A header section too large
    ///
    /// A 431 tells a client that overshot the advertised limit which of its requests to fix, where
    /// a bare RESET_STREAM leaves it guessing. The receiving side is stopped, because the rest of
    /// the section is what this server has declined to read. The answer then goes out and that side
    /// is finished cleanly.
    ///
    /// The stop comes before the write, as in the other refusal writers
    /// (`tunnel::status::refuse_with` and `accept_then_close`). A peer that grants no window can
    /// hold the write for its whole idle timeout, and until the stop goes out quinn holds
    /// everything that peer sent on the stream, up to `STREAM_RECEIVE_WINDOW` per stream and
    /// `CONNECTION_RECEIVE_WINDOW` in aggregate. Stopping first limits that to the duration of the
    /// parse.
    ///
    /// `Violation::field_section_too_large` marks the violations that get a 431 and lists their
    /// sources. Everything else falls through to the bare reset `answer` gives it,
    /// H3_EXCESSIVE_LOAD from `frame::MAX_SKIPPED_FRAMES` included. An escalated violation is
    /// connection-class, and the test on that arm is then false.
    ///
    /// # The size of the wait
    ///
    /// A peer that has not authenticated can keep a request stream in this wait for one idle
    /// timeout, on every request stream it may open, so the future is kept small: see
    /// [`Self::resolve_then`], which this is.
    pub fn resolve(self) -> impl Future<Output = Result<(Request, Stream), StreamError>> {
        self.resolve_then(std::future::ready)
    }

    /// [`Self::resolve`], and then the future `then` makes of its outcome, in one future.
    ///
    /// For a caller that keeps a task for each request stream. A caller that awaited
    /// [`Self::resolve`] in an `async fn` of its own would keep the resolver twice in its future:
    /// once as its argument, and once inside the future it awaits, because an `async fn` keeps its
    /// argument beside the place the argument is moved to. Here the resolver is taken apart before
    /// the future is built, and the future holds each part once. The 431 write is boxed, so its
    /// state is allocated only for a request that draws one. What `then` returns shares its place
    /// in the future with the wait for the headers, so a caller keeps it small by boxing what it
    /// does not need inline.
    pub fn resolve_then<F, Then>(self, then: F) -> impl Future<Output = Then::Output>
    where
        F: FnOnce(Result<(Request, Stream), StreamError>) -> Then,
        Then: Future,
    {
        let Self {
            handle,
            mut send,
            mut frames,
        } = self;
        async move {
            let resolved = match tokio::time::timeout(handle.idle, read_request(&mut frames)).await
            {
                Ok(Ok(request)) => {
                    let writer = Writer::new(&handle, send);
                    let stream = Stream {
                        handle,
                        writer,
                        frames,
                    };
                    Ok((request, stream))
                }

                //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2.2
                //# A server that receives a larger header section than it is
                //# willing to handle can send an HTTP 431 (Request Header
                //# Fields Too Large) status code ([RFC6585]).
                //
                // "A header section too large" above says which violations get the 431 and why the
                // stop comes before the write.
                Ok(Err(frame::Error::Protocol(violation)))
                    if violation.is_field_section_too_large() =>
                {
                    let writer = Writer::new(&handle, send);
                    let stream = Stream {
                        handle,
                        writer,
                        frames,
                    };
                    Err(Box::pin(answer_too_large(stream, violation)).await)
                }

                //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1.2
                //# Malformed requests or responses that are detected MUST be
                //# treated as a stream error of type H3_MESSAGE_ERROR.
                //
                // The response side is reset as well as the request side stopped: this request will
                // never be answered, and a peer left waiting for a response that is not coming
                // learns nothing. Skipping `Writer::new` avoids cloning `Handle` and subscribing
                // to the `answers` watch only to drop both immediately.
                Ok(Err(error)) => {
                    let resolved = Err(answer(&handle, &mut frames, Some(&mut send), error));
                    // Dropped before `then` runs so the post-resolve future does not retain them.
                    drop(frames);
                    drop(send);
                    drop(handle);
                    resolved
                }

                //= https://www.rfc-editor.org/rfc/rfc9114#section-8.1
                //# H3_REQUEST_INCOMPLETE (0x010d):  The client's stream terminated
                //# without containing a fully formed request.
                //
                // The stream has not terminated but stalled, which no code in §8.1 names. The
                // answer is the same either way: the request will not be served because it never
                // finished arriving. `read_request` uses the same code when the stream does end
                // early.
                Err(_elapsed) => {
                    let violation = Violation::stream(
                        Code::H3_REQUEST_INCOMPLETE,
                        "the request headers did not arrive within one idle timeout",
                    );
                    let _ = send.reset(varint(violation.code()));
                    frames.stop(violation.code());
                    // Dropped before `then` runs, in the order a return here dropped them.
                    drop(frames);
                    drop(send);
                    drop(handle);
                    Err(StreamError::from(violation))
                }
            };
            then(resolved).await
        }
    }
}

/// Answers a header section too large with a 431, as [`Resolver::resolve`]'s "A header section too
/// large" describes, and reports `violation` as the stream's error.
///
/// A function of its own, boxed by its caller, that takes the stream: the future that waits for
/// the headers then holds none of this write's state.
async fn answer_too_large(mut stream: Stream, violation: Violation) -> StreamError {
    stream.stop_receiving(violation.code());

    // Bounded and, when the bound lapses, abandoned with a reset; [`Stream::respond_within`] says
    // why.
    if stream
        .respond_within(Status::REQUEST_HEADER_FIELDS_TOO_LARGE, Fields::new())
        .await
        .is_ok()
    {
        let _ = stream.finish();
    }

    StreamError::from(violation)
}

/// Answers a frame-layer failure and reports it as a stream error.
///
/// A violation that RFC 9114 makes a *connection* error closes the connection, which is what makes
/// every operation on it fail; a stream-class one stops the receiving side, because the rest of
/// what the peer is sending is precisely what has been refused.
///
/// Whether the *sending* side is reset as well is the caller's, which is why it is a parameter: a
/// request that was never understood will never be answered, while a [`Reader`] is only half a
/// stream and the tunnels decide the other half differently for a client abort than for a target
/// failure.
///
/// A `frame::Error::Stream` is the transport already having decided: the peer reset the request
/// stream, or the connection is gone. It is returned as it stands, and the receiving side needs no
/// stop. A sending side passed in is reset with H3_REQUEST_INCOMPLETE, because a request that ended
/// this way never arrived whole, and RFC 9114 §4.1 asks for that abort (quoted in `read_request`).
/// Left to its drop, `quinn::SendStream::drop` would finish it cleanly, and the peer would read an
/// empty response that ended normally. On a lost connection the reset fails, which needs no
/// reporting.
pub(super) fn answer(
    handle: &Handle,
    frames: &mut FrameReader,
    send: Option<&mut quicapi::SendStream>,
    error: frame::Error,
) -> StreamError {
    match error {
        frame::Error::Stream(error) => {
            if let Some(send) = send {
                let _ = send.reset(varint(Code::H3_REQUEST_INCOMPLETE));
            }
            handle.interpret_stream(error)
        }
        frame::Error::Protocol(violation) if violation.is_connection_error() => {
            StreamError::Connection(handle.fail(violation))
        }
        frame::Error::Protocol(violation) => {
            if let Some(send) = send {
                let _ = send.reset(varint(violation.code()));
            }
            frames.stop(violation.code());
            StreamError::from(violation)
        }
    }
}

/// Reads the first frame of a request stream and turns it into a request.
///
/// The frame rules of a request stream ([`FrameReader::on_request_stream`]) leave only HEADERS and
/// unknown frame types to reach this loop: DATA before any HEADERS is refused from its header (RFC
/// 9114 §4.1). What may follow the HEADERS is judged by `Reader::recv_data`, under the stricter
/// rule §4.4 gives a stream whose CONNECT has completed.
async fn read_request(frames: &mut FrameReader) -> Result<Request, frame::Error> {
    let block = loop {
        match frames.next().await? {
            Some(Item::Frame(Frame::Headers(block))) => break block,

            // RFC 9114 §9's rule that unknown values are ignored, quoted in full in `super`. It
            // applies before the request too: a grease frame is skipped rather than counted as the
            // stream's first.
            Some(Item::Skipped { .. }) => {}

            // The frame rules refuse every other frame from its header (§4.1, quoted in
            // `frame::placement`). This arm holds the rule if they ever do not.
            Some(_) => {
                return Err(Violation::connection(
                    Code::H3_FRAME_UNEXPECTED,
                    "a request stream that does not begin with HEADERS",
                )
                .into());
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
            //# If a client-initiated stream terminates without enough of the
            //# HTTP message to provide a complete response, the server SHOULD
            //# abort its response stream with the error code
            //# H3_REQUEST_INCOMPLETE.
            //
            // A SHOULD, and this server takes it: the RESET_STREAM that `Resolver::resolve` sends
            // for a stream-class violation is that abort.
            None => {
                return Err(Violation::stream(
                    Code::H3_REQUEST_INCOMPLETE,
                    "the request stream ended before its HEADERS frame",
                )
                .into());
            }
        }
    };

    Ok(build_request_from_block(&block, MAX_FIELD_SECTION_SIZE)?)
}

/// A bidirectional request stream.
pub struct Stream {
    handle: Handle,
    /// The sending side, already in the form [`Self::split`] hands out.
    writer: Writer,
    frames: FrameReader,
}

impl Stream {
    /// The QUIC stream id.
    ///
    /// The Quarter Stream ID of RFC 9297 is this value divided by four.
    pub fn id(&self) -> u64 {
        u64::from(self.writer.send.id())
    }

    /// Claims this stream's inbound HTTP Datagrams (RFC 9297 §2.1).
    ///
    /// Every datagram on the connection names a request stream by Quarter Stream ID, which is that
    /// stream's id divided by four; this is how the one stream that wants them says so. Until it is
    /// called nothing routes to this stream and it costs nothing, so a TCP tunnel, which has no use
    /// for a datagram, never enters the routing table.
    ///
    /// `None` if they have already been claimed. Only the first caller can be the session, because
    /// the [`DatagramReceiver`] deregisters the stream when it is dropped and a second one would
    /// take the first's entry with it.
    ///
    /// Called *before* the response, not after: RFC 9298 §5 lets a client start sending payloads
    /// before its request is answered, and a claim made here means those land in the session's
    /// queue rather than being dropped as belonging to no one.
    pub fn datagrams(&mut self) -> Option<DatagramReceiver> {
        self.handle
            .register_datagrams(crate::datagram::quarter_stream_id(self.id()))
    }

    /// Closes the whole connection with `code` and `reason`, for a reason of this server's own
    /// rather than a protocol violation by the peer.
    ///
    /// The same CONNECTION_CLOSE as `quinn::Connection::close` with this code and reason, except
    /// that the close is also recorded as the connection's reason. The connection's error then
    /// names this close, even if another task finds a violation afterwards in stream data buffered
    /// before it.
    pub(crate) fn close_connection(&self, code: Code, reason: &'static str) {
        let _ = self.handle.close_for(code, reason);
    }

    /// Sends a response with `fields` and no body.
    ///
    /// Only the field lines given are sent. Nothing synthesises a Content-Length or Content-Type,
    /// both of which RFC 9297 §3.2 forbids on a capsule-carrying response. A 2xx answer to CONNECT
    /// must carry neither Content-Length nor Transfer-Encoding, which a caller meets by passing an
    /// empty [`Fields`]. The two rules are in different places. RFC 9110 §8.6 has the first: "A
    /// server MUST NOT send a Content-Length header field in any 2xx (Successful) response to a
    /// CONNECT request". The second is RFC 9114 §4.1's, and is about every HTTP/3 message rather
    /// than about CONNECT: transfer codings "are not defined for HTTP/3; the Transfer-Encoding
    /// header field MUST NOT be used".
    ///
    /// Private, and deliberately: it waits on the peer's flow-control window with nothing to end
    /// the wait, so [`Self::respond_within`] is the only way out of this module to answer a
    /// request.
    async fn respond_with(&mut self, status: Status, fields: Fields) -> Result<(), StreamError> {
        // RFC 9114 §4.3.2: `:status` is the one pseudo-header a response has, and it comes before
        // every regular field (§4.3). Hot constant responses reuse pre-encoded static frames.
        let frame = writer::static_response_frame(status, &fields).unwrap_or_else(|| {
            headers_frame(
                std::iter::once((&b":status"[..], status.as_str().as_bytes())).chain(
                    fields
                        .iter()
                        .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
                ),
            )
        });
        let mut guard = writer::ResetOnDrop::new(&mut self.writer.send, None);
        let written = guard.send().write_chunk(frame).await;
        guard.disarm();
        written.map_err(|error| self.handle.interpret_stream(error.into()))
    }

    /// Sends a response with `fields`, bounded by the connection's idle timeout.
    ///
    /// # The deadline
    ///
    /// The write is the one step in answering a request that depends on the peer. A client that
    /// grants no flow-control window never takes the fifty-odd bytes of a 407, and without a
    /// deadline the task waits for that window until the connection ends, leaving the request task
    /// and its pending slot pinned until then.
    ///
    /// The bound is the connection's own idle timeout, read from the connection rather than passed
    /// in (see `handle::Handle::idle`).
    ///
    /// The lapsed answer is abandoned with a reset rather than left to a FIN that cannot be sent
    /// either: the request will not be answered, which is what RFC 9114 §8.1 gives
    /// H3_REQUEST_CANCELLED for. "The request or its response (including pushed response) is
    /// cancelled." Only the stream ends; the connection carries on serving everything else on it.
    ///
    /// # Room for the answer
    ///
    /// The answer is counted on its connection for the whole call, the lapsed path included (D136).
    /// While it is counted, the connection's send window has room above what relays may fill, and
    /// relays hold their next write. So the answer does not wait for bulk downloads on the same
    /// connection to free the window. This is the only way out of this module to answer a request,
    /// so every 200 and every refusal is counted.
    pub async fn respond_within(
        &mut self,
        status: Status,
        fields: Fields,
    ) -> Result<(), RespondError> {
        let _answering = Answering::start(&self.handle);
        match tokio::time::timeout(self.handle.idle, self.respond_with(status, fields)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(RespondError::Failed(error)),
            Err(_elapsed) => {
                // Dropping `respond_with` runs `ResetOnDrop`, which already resets the stream.
                Err(RespondError::Expired)
            }
        }
    }

    /// Ends the sending side cleanly (a QUIC stream FIN).
    ///
    /// Not `async`: [`quinn::SendStream::finish`] records that the stream is over and returns, and
    /// the FIN travels with the bytes already queued. There is nothing to wait for, and a caller
    /// that wants the peer's acknowledgement is asking a different question.
    pub(crate) fn finish(&mut self) -> Result<(), StreamError> {
        self.writer.finish()
    }

    /// Asks the peer to stop sending on this stream.
    pub(crate) fn stop_receiving(&mut self, code: Code) {
        self.frames.stop(code);
    }

    /// Abruptly ends the sending side with an error code.
    ///
    /// The counterpart to [`Stream::finish`], and the only one of the two that gets through to a
    /// peer that has stopped granting flow-control credit: a FIN travels at the end of the bytes
    /// already queued and so waits for a window that may never come, while a reset is a frame of
    /// its own and leaves at once. So this is the way to abandon a response nobody is reading.
    /// Abandoning it ends the stream and returns the peer's stream allowance.
    pub(crate) fn reset(&mut self, code: Code) {
        self.writer.reset(code);
    }

    /// Splits the stream so each direction can be pumped independently.
    ///
    /// This is what makes TCP half-close expressible: one direction can finish while the other
    /// keeps flowing.
    ///
    /// Both tunnels call this after answering the CONNECT with a 2xx, before anything reads the
    /// stream again: CONNECT-UDP immediately, and a TCP tunnel once its target has connected,
    /// whether the 2xx went out before the connect (D135) or after it. So this is also where "the
    /// CONNECT method has completed" happens for the reader: from here it applies RFC 9114 §4.4's
    /// rule that only DATA may follow, deciding it from each frame's header rather than after its
    /// payload.
    pub fn split(self) -> (Writer, Reader) {
        (self.writer, Reader::for_tunnel(self.handle, self.frames))
    }
}

/// Why a bounded response never reached the peer.
///
/// The two leave the stream in different states: a failed write is a stream that has already ended,
/// while a lapsed deadline is a peer that is still there and will not read what it asked for.
#[derive(Debug)]
pub enum RespondError {
    /// The write failed: the peer reset or stopped the stream, or the connection ended under it.
    Failed(StreamError),
    /// The deadline lapsed with the response unwritten.
    ///
    /// The stream has already been reset with H3_REQUEST_CANCELLED, so there is nothing left to
    /// send or finish on it.
    Expired,
}

/// The halves [`Stream::split`] hands a tunnel, over the request stream `send` and `recv` of the
/// live QUIC connection `quic`, for the tunnels' unit tests.
///
/// The stream's request is taken as read and answered, so the reader is in the mode a split puts it
/// in: only DATA may follow.
#[cfg(test)]
pub(crate) fn tunnel_halves(
    quic: quicapi::Connection,
    send: quicapi::SendStream,
    recv: quicapi::RecvStream,
) -> (Writer, Reader) {
    read_stream(quic, send, recv).split()
}

/// The [`Stream`] a resolved request hands a tunnel before it is answered, over the request stream
/// `send` and `recv` of the live QUIC connection `quic`, for the tunnels' unit tests.
///
/// The stream's request is taken as read: whatever the client has sent on `recv` is still unread,
/// and the reader decodes it once the stream is split.
#[cfg(test)]
pub(crate) fn read_stream(
    quic: quicapi::Connection,
    send: quicapi::SendStream,
    recv: quicapi::RecvStream,
) -> Stream {
    let handle = Handle::for_tests(quic);
    let frames = FrameReader::on_request_stream(recv, handle.budget());
    let writer = Writer::new(&handle, send);
    Stream {
        handle,
        writer,
        frames,
    }
}
