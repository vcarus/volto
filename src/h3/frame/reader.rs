//! The frame reader: a [`FrameDecoder`] fed from a QUIC receive stream, with the read-ahead of a
//! tunnel, and the loopback stream its tests and the request-stream tests run on.

use std::sync::Arc;

use tokio::task::coop::cooperative;

use super::recv::{Recv, Taken};
use super::{BufferBudget, Error, FrameDecoder, Item, StreamKind};
use crate::h3::error::{Code, Violation};
use crate::quicapi;

/// Most chunks [`FrameReader`] takes from quinn in one read, on a stream that carries a tunnel.
///
/// Every read of a QUIC stream takes the connection's lock, and quinn hands out one chunk per
/// STREAM frame it received, about 1.4 KB each in a bulk upload. At one chunk per read that is
/// about 800 lock acquisitions per MiB, and one `write` to the target per chunk. With up to this
/// many chunks per read, both counts fall by up to this factor: `tunnel::tcp` gathers what is
/// already decoded into one vectored write.
///
/// # What it holds
///
/// The slots are allocated when the CONNECT completes: this many `Bytes` handles of 32 bytes each,
/// 1 KiB per tunnel. The chunks in them are quinn's own buffers, not copies. A read takes only what
/// quinn already has for the stream, and the reader reads again only after every chunk of the
/// previous read has gone through the decoder. So the payload held is at most what quinn had
/// buffered for the stream at one read, which quinn's stream receive window
/// (`crate::quic::STREAM_RECEIVE_WINDOW`) bounds. In an ordinary upload it is this many chunks of
/// about 1.4 KB, some 45 KB. A single `read_chunk` can return that much in one chunk when quinn has
/// merged a stream's fragments, so the read-ahead does not raise the worst case per tunnel. Bytes
/// taken from quinn do not count against its flow-control windows: quinn grants the peer credit for
/// them while they wait here.
///
/// # Why only a tunnel
///
/// A request stream whose CONNECT has not completed, and the peer's control stream, read one chunk
/// at a time. A peer that has not authenticated can send on both, so the read-ahead adds nothing to
/// what such a peer can make this server hold: a request stream becomes a tunnel only once its
/// request has passed the credentials check (`crate::conn`) and been answered with a 2xx. A refused
/// request is stopped first, and `FrameReader::stop` releases the one chunk its stream holds while
/// the refusal is written. [`BufferBudget`] and `MAX_SKIPPED_FRAMES` apply only to streams that
/// read one chunk at a time, since a tunnel buffers no frame and counts no skip.
pub const READ_AHEAD_CHUNKS: usize = 32;

/// How a [`FrameReader`] ended, once it has.
///
/// `Clean` covers a peer FIN at a frame boundary and a local [`FrameReader::stop`] without a heap
/// allocation; only an error ending boxes [`Error`].
enum Ended {
    Open,
    Clean,
    Error(Box<Error>),
}

/// A `FrameDecoder` wired to a QUIC receive stream.
///
/// All of the awaiting happens in one place, the read from quinn ([`quinn::RecvStream::read_chunk`]
/// or, on a tunnel, [`quinn::RecvStream::read_chunks`]). Every byte it produces is accounted for in
/// the decoder or the read-ahead before this returns, which makes [`Self::next`] cancel-safe. Both
/// reads are cancel-safe themselves and write nothing into `self` until they complete.
/// `tunnel::udp` reads request streams inside a `select!` with a timeout, so a dropped read future
/// must never lose a parsed frame header.
///
/// # Order
///
/// The read-ahead ([`READ_AHEAD_CHUNKS`]) is drained before quinn is read again, and quinn is the
/// only source of a stream's ending: its FIN, a reset, or a lost connection. So every byte of every
/// chunk taken before an ending is decoded and handed out before that ending is reported, the same
/// order as reading one chunk at a time. `read_chunks` keeps the stream's order inside one read: it
/// fills the slots in stream order, each chunk starting where the one before it ended.
pub struct FrameReader {
    /// The stream, and from the moment the CONNECT completes its read-ahead and its record of
    /// quinn's wakes ([`super::recv`]).
    ///
    /// Whether it carries a tunnel is what decides how [`Self::next`] reads: one chunk at a time
    /// before, a slot-full at a time after.
    recv: Recv,
    decoder: FrameDecoder,
    /// How the stream ended, once it has: [`Ended::Clean`] for an end with nothing more to read,
    /// [`Ended::Error`] otherwise. The first ending is the answer to every later call, because
    /// quinn answers a read after a reset or a stop as a clean end, and a decoder that refused a
    /// frame is out of step with the stream.
    ended: Ended,
}

impl FrameReader {
    /// A reader for a stream on which every frame type this server parses may appear.
    ///
    /// The permissive constructor ([`StreamKind::Control`]), for the suite's client. The server
    /// reads its streams through the crate-internal `Self::on_server_control` and
    /// `Self::on_request_stream` instead.
    ///
    /// `budget` is the connection's, not this stream's: see [`BufferBudget`].
    pub fn new(recv: quicapi::RecvStream, budget: Arc<BufferBudget>) -> Self {
        Self::with_kind(recv, StreamKind::Control, budget)
    }

    /// A reader for the peer's control stream, with its type rules applied from the frame header
    /// ([`StreamKind::ServerControl`]).
    pub(in crate::h3) fn on_server_control(
        recv: quicapi::RecvStream,
        budget: Arc<BufferBudget>,
    ) -> Self {
        Self::with_kind(recv, StreamKind::ServerControl, budget)
    }

    /// A reader for a request stream whose request has not completed.
    ///
    /// Becomes a tunnel's reader once [`Self::connect_completed`] is called.
    pub(in crate::h3) fn on_request_stream(
        recv: quicapi::RecvStream,
        budget: Arc<BufferBudget>,
    ) -> Self {
        Self::with_kind(recv, StreamKind::Request, budget)
    }

    /// A reader for the server's control stream as the client half reads it
    /// ([`StreamKind::ClientControl`]).
    pub(in crate::h3) fn on_client_control(
        recv: quicapi::RecvStream,
        budget: Arc<BufferBudget>,
    ) -> Self {
        Self::with_kind(recv, StreamKind::ClientControl, budget)
    }

    /// A reader for the response side of a request the client half sent ([`StreamKind::Response`]).
    ///
    /// Becomes a tunnel's reader once [`Self::connect_completed`] is called.
    pub(in crate::h3) fn on_response_stream(
        recv: quicapi::RecvStream,
        budget: Arc<BufferBudget>,
    ) -> Self {
        Self::with_kind(recv, StreamKind::Response, budget)
    }

    /// Whether this stream has handed out a SETTINGS frame that parsed.
    pub(in crate::h3) fn settings_seen(&self) -> bool {
        self.decoder.settings_seen
    }

    fn with_kind(recv: quicapi::RecvStream, stream: StreamKind, budget: Arc<BufferBudget>) -> Self {
        Self {
            recv: Recv::new(recv),
            decoder: FrameDecoder::new(stream, budget),
            ended: Ended::Open,
        }
    }

    /// Narrows the frame rules to RFC 9114 §4.4's, once the CONNECT is answered, and turns on the
    /// read-ahead ([`READ_AHEAD_CHUNKS`]) and the record of quinn's wakes ([`super::recv`]).
    pub(in crate::h3) fn connect_completed(&mut self) {
        self.decoder.connect_completed();
        self.recv.carry_tunnel();
    }

    /// Asks the peer to stop sending on this stream.
    ///
    /// The read-ahead is emptied as well, and so is the rest of the chunk the decoder is working
    /// through. quinn discards a stopped stream's unread bytes, and those are bytes this reader has
    /// not decoded yet, so they go the same way: a stopped stream hands out nothing it had not
    /// already decoded when it was stopped. Dropping them also releases the chunk, which can be as
    /// large as the stream receive window, while the stream lives on to carry a refusal.
    ///
    /// A stream that had not ended yet ends here, and every later read is `None`, inside a frame
    /// too: the stop is this side's, so it is neither a truncated frame nor a reset of the peer's.
    pub(crate) fn stop(&mut self, code: Code) {
        self.recv.stop(super::super::varint(code));
        self.decoder.discard_chunk();
        if matches!(self.ended, Ended::Open) {
            self.ended = Ended::Clean;
        }
    }

    /// Whether quinn has more of this stream to give, without taking it.
    ///
    /// `Ok(true)` means a read from quinn would return data now, `Ok(false)` that the peer finished
    /// and quinn has handed over every byte; a reset arrives as `quinn::ReadError::Reset`. A
    /// zero-length read asks it: quinn returns an empty chunk when it has data and consumes
    /// nothing, so the decoder still sees every byte.
    ///
    /// The question is about quinn alone. Chunks in the read-ahead have already left quinn, so they
    /// are not counted. `Ok(false)` can be the answer while the read-ahead still holds the last of
    /// the body. When the read-ahead holds everything quinn had, the read waits until quinn
    /// receives more, or a reset.
    ///
    /// The one way to wait on a request stream without disturbing it, and the only one
    /// [`super::super::stream::Reader::reset_by_peer`] may use. Its rustdoc says why
    /// `quinn::RecvStream::received_reset` is not used.
    ///
    /// Cancel-safe, like the call underneath.
    pub(in crate::h3) async fn readable(&mut self) -> Result<bool, quicapi::ReadError> {
        self.recv.readable().await
    }

    /// Reads the next item, or `None` once the stream has ended cleanly: the peer's FIN at a frame
    /// boundary, or a stop of this side's (`Self::stop`).
    ///
    /// Once the stream has ended, every later call gives the same answer without reading quinn: a
    /// FIN inside a frame is H3_FRAME_ERROR each time, and a reset, a lost connection and a refused
    /// frame are each repeated as they were first reported.
    ///
    /// Each read is charged to tokio's cooperative budget, as a tokio socket read is: quinn's reads
    /// charge nothing. A peer can keep a stream supplied, since reading it returns flow-control
    /// credit, and a loop over this would then never return `Pending`. A task that loop wakes waits
    /// in the worker's LIFO slot, which no other worker takes from, until it does.
    pub async fn next(&mut self) -> Result<Option<Item>, Error> {
        loop {
            if let Some(item) = self.try_next()? {
                return Ok(Some(item));
            }
            // An error ending has been repeated by `try_next`, so this one is clean.
            if !matches!(self.ended, Ended::Open) {
                return Ok(None);
            }

            // One chunk while the read-ahead is off, which is what every stream read before its
            // request has been accepted gets; a slot-full once it is on. Neither touches `self`
            // until it completes, so dropping this future here loses nothing. Each read is charged
            // to tokio's cooperative budget; the doc above says why.
            self.ended = match cooperative(self.recv.read()).await {
                Ok(Some(Taken::Chunk(chunk))) => {
                    self.decoder.push(chunk);
                    continue;
                }
                Ok(Some(Taken::Ahead)) => continue,
                Ok(None) if self.decoder.at_frame_boundary() => Ended::Clean,
                Ok(None) => Ended::Error(Box::new(
                    Violation::connection(
                        Code::H3_FRAME_ERROR,
                        "the stream ended part-way through a frame",
                    )
                    .into(),
                )),
                Err(error) => Ended::Error(Box::new(error.into())),
            };
        }
    }

    /// The next item that can be decoded from chunks already taken from quinn, without reading
    /// quinn and without waiting.
    ///
    /// `Ok(None)` means only that nothing more is decodable without a read. It is never the end of
    /// the stream, which only [`Self::next`] can report, because only quinn knows it. An error is
    /// one the decoder found in those chunks; the items before it have already been handed out, in
    /// order. Once the stream has ended, an error ending is repeated here as [`Self::next`] repeats
    /// it.
    pub(in crate::h3) fn try_next(&mut self) -> Result<Option<Item>, Error> {
        match &self.ended {
            Ended::Open => {}
            Ended::Clean => return Ok(None),
            Ended::Error(error) => return Err((**error).clone()),
        }
        loop {
            let decoded = self
                .decoder
                .next_item()
                .inspect_err(|error| self.ended = Ended::Error(Box::new(error.clone())))?;
            if let Some(item) = decoded {
                return Ok(Some(item));
            }
            // `next_item` returns `None` only once the chunk it was given is spent, which is the
            // state `push` requires.
            let Some(chunk) = self.recv.take_ahead() else {
                return Ok(None);
            };
            self.decoder.push(chunk);
        }
    }
}

#[cfg(test)]
mod tests;

/// A request stream over a real QUIC connection, for the tests of the readers that sit on one.
///
/// Shared by the reader tests in this module and in `super::stream`. The decoder tests feed bytes
/// by hand; what these pin is how a reader takes bytes from quinn, which only a live stream shows.
#[cfg(test)]
pub(in crate::h3) mod loopback {
    use std::time::Duration;

    use bytes::BytesMut;

    use crate::h3::frame::{DATA, put_header};
    use crate::quicapi;

    /// How long any one step may take before the test fails rather than waits.
    pub(in crate::h3) const TIMEOUT: Duration = Duration::from_secs(5);

    /// One request stream, with the client's sending half and the server's receiving half.
    pub(in crate::h3) struct Upload {
        /// The client's side, kept so the connection stays open until a test closes it.
        pub(in crate::h3) client: quicapi::Connection,
        /// The server's side, for [`Self::settle`] and for the tests that build a connection handle
        /// on it.
        pub(in crate::h3) server: quicapi::Connection,
        /// The client's sending half of the request stream.
        pub(in crate::h3) send: quicapi::SendStream,
        /// The server's receiving half, until a test takes it.
        recv: Option<quicapi::RecvStream>,
    }

    impl Upload {
        /// Opens a request stream, writes `wire` on it, and returns once every byte of it is inside
        /// quinn on the server.
        pub(in crate::h3) async fn start(wire: &[u8]) -> Self {
            let (client, server) = crate::quic::tests::default_loopback_pair().await;

            let (send, _) = client.open_bi().await.expect("open a request stream");
            // Above the barrier stream's default of 0, so quinn sends every byte queued here before
            // the barrier's byte: see `settle`.
            send.set_priority(1).expect("set the stream priority");
            let mut send = send;
            send.write_all(wire).await.expect("write the body");

            let (_, recv) = server.accept_bi().await.expect("accept the request stream");

            let upload = Self {
                client,
                server,
                send,
                recv: Some(recv),
            };
            upload.settle().await;
            upload
        }

        /// The server's receiving half of the request stream.
        pub(in crate::h3) fn take_recv(&mut self) -> quicapi::RecvStream {
            self.recv.take().expect("the receiving half is taken once")
        }

        /// Returns once everything the client has queued so far has been processed by the server's
        /// connection.
        ///
        /// A byte on a fresh unidirectional stream is the barrier. quinn sends a reset ahead of
        /// stream data and the data of a higher-priority stream ahead of a lower one; the loopback
        /// neither reorders nor, at these sizes, drops; and the server's connection processes
        /// packets in the order they arrive. So when the barrier byte is read on the server,
        /// everything sent before it has been processed there.
        pub(in crate::h3) async fn settle(&self) {
            let mut barrier = self.client.open_uni().await.expect("open the barrier");
            barrier.write_all(&[0]).await.expect("write the barrier");
            barrier.finish().expect("finish the barrier");

            let mut seen = self.server.accept_uni().await.expect("accept the barrier");
            let byte = tokio::time::timeout(TIMEOUT, seen.read_to_end(1))
                .await
                .expect("the barrier must arrive")
                .expect("read the barrier");
            assert_eq!(byte, [0]);
        }
    }

    /// `count` DATA frames of `size` bytes each, as the wire carries them and as the payload they
    /// add up to.
    ///
    /// Every byte of frame `i` is `i`, so a piece out of order or a byte lost changes what is read.
    pub(in crate::h3) fn numbered_frames(count: u8, size: usize) -> (Vec<u8>, Vec<u8>) {
        let mut wire = BytesMut::new();
        let mut payload = Vec::new();
        for index in 0..count {
            let body = vec![index; size];
            put_header(&mut wire, DATA, crate::varint::len_u64(size));
            wire.extend_from_slice(&body);
            payload.extend_from_slice(&body);
        }
        (wire.to_vec(), payload)
    }
}
