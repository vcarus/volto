//! The client half of HTTP/3: the handshake as a client, classic CONNECT requests whose tunnel
//! bytes may be written before the response arrives, and extended CONNECT requests whose HTTP
//! Datagrams may be sent before it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::watch;

use crate::datagram::{self, UdpPayloadBuf};
use crate::quicapi;

use super::MAX_FIELD_SECTION_SIZE;
use super::answers::Answering;
use super::error::{Code, ConnectionError, StreamError, Violation};
use super::frame::{self, Frame, FrameReader, Item};
use super::handle::{Established, Handle, PeerSettings, Role};
use super::message::{Fields, Status};
#[cfg(test)]
use super::qpack;
use super::request::uri_authority;
use super::response::build_response_from_block;
use super::router::DatagramReceiver;
use super::settings::Extensions;
use super::stream::{Reader, ResetOnDrop, Writer, headers_frame};
#[cfg(test)]
use super::varint;

/// An HTTP/3 connection on which this endpoint is the client.
pub struct ClientConnection {
    /// What both halves hold. A wait for the server's SETTINGS ends one idle timeout after the
    /// handshake began.
    core: Established,
    /// True when a keep-alive write queued the type byte (`0x21`) before running out of control-
    /// stream flow-control credit, so the next keep-alive resumes with the length byte (`0x00`).
    keep_alive_pending_zero: AtomicBool,
}

impl ClientConnection {
    /// Performs the HTTP/3 handshake as a client on an established QUIC connection.
    ///
    /// From then on the connection is closed on the first bidirectional stream the server opens
    /// (`refuse_server_streams`). With `fec` the SETTINGS offer forward error correction, as the
    /// server's do (`super::connection::Connection::handshake`).
    pub async fn handshake(
        quic: quicapi::Connection,
        within: Duration,
        send_window: u64,
        dropped_datagrams: Arc<super::router::DatagramDrops>,
        fec: bool,
    ) -> Result<Self, ConnectionError> {
        Self::handshake_with(
            quic,
            within,
            send_window,
            dropped_datagrams,
            Extensions {
                fec,
                session: false,
            },
        )
        .await
    }

    /// [`Self::handshake`] with explicit private [`Extensions`] in this client's SETTINGS frame.
    pub async fn handshake_with(
        quic: quicapi::Connection,
        within: Duration,
        send_window: u64,
        dropped_datagrams: Arc<super::router::DatagramDrops>,
        extensions: Extensions,
    ) -> Result<Self, ConnectionError> {
        let settings_wait_until = saturating_deadline(tokio::time::Instant::now(), within);

        let core = Established::start(
            quic,
            within,
            send_window,
            dropped_datagrams,
            Role::Client,
            extensions,
            settings_wait_until,
        )
        .await?;

        Ok(Self {
            core,
            keep_alive_pending_zero: AtomicBool::new(false),
        })
    }

    /// Whether both ends advertised `SETTING_VOLTO_SESSION = 1` and at least one 2xx response has
    /// arrived on this connection, proving the server authenticated it (D139).
    pub(crate) fn session_authenticated(&self) -> bool {
        self.core.handle.shared.is_session_authenticated()
    }

    /// A live view of the server's SETTINGS.
    ///
    /// Its [`PeerSettings::read`] waits until one idle timeout after the handshake at most. That
    /// method says why the bound is this long.
    pub(crate) fn peer_settings(&self) -> PeerSettings {
        self.core.peer_settings()
    }

    /// The QUIC connection this connection runs on. A clone of it keeps quinn's state of the
    /// connection, not the connection open: the drop of this connection closes it.
    pub(crate) fn quic(&self) -> &quicapi::Connection {
        &self.core.handle.quic
    }

    /// What closes this connection from a task that must not keep it: the task holds a handle of
    /// the QUIC connection and not this, so the drop of this connection still closes it.
    pub(crate) fn closer(&self) -> super::connection::Closer {
        super::connection::Closer(self.core.handle.clone())
    }

    /// Whether a new request may be sent: the connection is open, and the server has sent no
    /// GOAWAY.
    pub(crate) fn takes_requests(&self) -> bool {
        self.core.handle.quic.close_reason().is_none()
            && self.core.handle.shared.goaway_received().is_none()
    }

    /// A receiver of the identifier of the server's last GOAWAY.
    pub fn goaway(&self) -> watch::Receiver<Option<u64>> {
        self.core.handle.shared.goaway()
    }

    /// Polls a non-blocking write of a two-byte zero-length reserved HTTP/3 frame (`0x21`, length
    /// `0`) on the client's control stream to keep the QUIC connection and any NAT/relay mapping
    /// alive without ever blocking `client::link::Link::log_end` on exhausted flow control.
    ///
    /// `quinn::Connection` in `quinn` 0.11 does not expose QUIC `PING` directly; RFC 9114 §7.2.8
    /// reserves frame types of the form `0x1f * N + 0x21` (`N = 0` here) with no semantics to be
    /// ignored by receivers on any stream where frames are allowed, so writing `[0x21, 0x00]`
    /// produces an ack-eliciting QUIC `STREAM` frame without affecting HTTP/3 state. Polls with
    /// [`std::task::Waker::noop`] so full flow-control credit never registers a spurious wake on
    /// `Link::log_end`. If only 1 byte of credit was available, [`Self::keep_alive_pending_zero`]
    /// remembers the remaining `0x00` length byte for the next probe so control-stream framing
    /// stays intact.
    pub(crate) fn send_keep_alive(&self) -> bool {
        use std::pin::Pin;
        use std::task::{Context, Poll, Waker};

        let Ok(mut control) = self.core.control.try_lock() else {
            return false;
        };
        let mut cx = Context::from_waker(Waker::noop());
        write_keep_alive_step(&self.keep_alive_pending_zero, |pending| {
            match Pin::new(&mut *control).poll_write(&mut cx, pending) {
                Poll::Ready(Ok(n)) => n,
                _ => 0,
            }
        })
    }

    /// Sends a classic CONNECT for `authority`, with `fields` after the pseudo-header fields.
    ///
    /// Returns once the HEADERS frame is handed to QUIC. The [`Writer`] takes tunnel bytes at once,
    /// before the response has arrived.
    ///
    /// # When the request ends without a tunnel
    ///
    /// A final status that is not 2xx, a malformed response, no response within one idle timeout,
    /// or a [`PendingResponse`] dropped unread all end the request without a tunnel. The
    /// `PendingResponse` then stops the receiving side and does nothing to the sending side. The
    /// caller holds the `Writer` and resets it with [`Writer::reset`].
    ///
    /// A `Writer` that is only dropped is closed by quinn's own drop: it finishes the stream
    /// cleanly, or resets it with the server's code if the server has already stopped it. A clean
    /// finish tells the server that the tunnel's bytes are complete, so a caller that means
    /// "cancelled" resets.
    pub async fn connect(
        &self,
        authority: &str,
        fields: &Fields,
    ) -> Result<(Writer, PendingResponse), StreamError> {
        let authority = uri_authority(authority.as_bytes())?;
        let (send, frames) = self.open_request().await?;

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.4
        //# A CONNECT request MUST be constructed as follows:
        //#
        //# *  The :method pseudo-header field is set to "CONNECT"
        //#
        //# *  The :scheme and :path pseudo-header fields are omitted
        //#
        //# *  The :authority pseudo-header field contains the host and port to
        //#    connect to (equivalent to the authority-form of the request-target
        //#    of CONNECT requests; see Section 7.1 of [HTTP]).
        self.send_request(
            send,
            frames,
            &[
                (b":method", b"CONNECT"),
                (b":authority", authority.as_bytes()),
            ],
            fields,
        )
        .await
    }

    /// Sends an extended CONNECT whose `:protocol` is `protocol`, to `authority` and `path`, with
    /// `fields` after the pseudo-header fields. The request carries HTTP Datagrams.
    ///
    /// This module gives `protocol` and `path` no meaning. The caller builds them, and any field
    /// its protocol needs, such as `capsule-protocol`.
    ///
    /// The request is sent only if the server's SETTINGS allow it. A fresh connection may not have
    /// read them yet, so this waits for them first, within the bound of [`Self::peer_settings`]. If
    /// the connection ends during the wait, the request fails with the connection's error. Without
    /// both settings below the request is refused here, and nothing is sent:
    ///
    //= https://www.rfc-editor.org/rfc/rfc8441#section-3
    //# Upon receipt of SETTINGS_ENABLE_CONNECT_PROTOCOL with a value of 1, a
    //# client MAY use the Extended CONNECT as defined in this document when
    //# creating new streams.
    ///
    /// RFC 9220 §3 carries that rule over to HTTP/3: "The semantics of the pseudo-header fields and
    /// setting are identical to those in HTTP/2 as defined in \[RFC8441\]."
    ///
    //= https://www.rfc-editor.org/rfc/rfc9297#section-2.1.1
    //# QUIC DATAGRAM frames MUST NOT be sent until the SETTINGS_H3_DATAGRAM
    //# setting has been both sent and received with a value of 1.
    ///
    /// The second is required as well, so that every [`DatagramSender`] may send at once. This
    /// client sends `SETTINGS_H3_DATAGRAM = 1` itself.
    ///
    /// The request's datagram route is claimed before its HEADERS frame is sent, so a datagram the
    /// server sends before its response is kept in [`ExtendedConnect::inbound`]. Returns once the
    /// HEADERS frame is handed to QUIC, as [`Self::connect`] does, and the request ends without a
    /// tunnel in the same ways.
    pub(crate) async fn extended_connect(
        &self,
        protocol: &str,
        authority: &str,
        path: &str,
        fields: &Fields,
    ) -> Result<ExtendedConnect, StreamError> {
        let settings = self.peer_settings();
        // The wait on `settings` does not end with the connection, because this connection holds
        // the sender it waits on. So the end of the connection is waited on beside it, and checked
        // first.
        tokio::select! {
            biased;
            error = self.closed() => return Err(StreamError::Connection(error)),
            () = settings.read() => {}
        }
        if !(settings.connect_protocol() && settings.datagrams()) {
            return Err(StreamError::from(Violation::stream(
                Code::H3_REQUEST_REJECTED,
                "the server's SETTINGS do not allow an extended CONNECT with datagrams: it must \
                 send both SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 and SETTINGS_H3_DATAGRAM = 1",
            )));
        }
        let authority = uri_authority(authority.as_bytes())?;

        let (send, frames) = self.open_request().await?;
        let quarter_stream_id = datagram::quarter_stream_id(send.id().into());
        // A stream just opened has no claim on it yet, so this is the first.
        let inbound = self
            .core
            .handle
            .register_datagrams(quarter_stream_id)
            .expect("a new request stream's datagrams are unclaimed");

        //= https://www.rfc-editor.org/rfc/rfc8441#section-4
        //# On requests that contain the :protocol pseudo-header field, the
        //# :scheme and :path pseudo-header fields of the target URI (see
        //# Section 5) MUST also be included.
        let (writer, response) = self
            .send_request(
                send,
                frames,
                &[
                    (b":method", b"CONNECT"),
                    (b":protocol", protocol.as_bytes()),
                    (b":scheme", b"https"),
                    (b":path", path.as_bytes()),
                    (b":authority", authority.as_bytes()),
                ],
                fields,
            )
            .await?;
        Ok(ExtendedConnect {
            writer,
            response,
            inbound,
            outbound: DatagramSender::new(self.core.handle.quic.clone(), quarter_stream_id),
        })
    }

    /// Opens a request stream, within one idle timeout, unless the server has sent GOAWAY.
    async fn open_request(&self) -> Result<(quicapi::SendStream, FrameReader), StreamError> {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-5.2
        //# Endpoints MUST NOT initiate new requests or promise new pushes on the
        //# connection after receipt of a GOAWAY frame from the peer.
        if self.core.handle.shared.goaway_received().is_some() {
            return Err(StreamError::from(goaway_refusal()));
        }

        match tokio::time::timeout(self.core.handle.idle, self.core.handle.quic.open_bi()).await {
            Ok(Ok((send, recv))) => Ok((
                send,
                FrameReader::on_response_stream(recv, self.core.handle.budget()),
            )),
            Ok(Err(error)) => Err(StreamError::Connection(self.core.handle.interpret(error))),
            Err(_elapsed) => Err(StreamError::from(Violation::stream(
                Code::H3_REQUEST_CANCELLED,
                "no request stream could be opened within one idle timeout",
            ))),
        }
    }

    /// Sends a request's HEADERS frame on a stream [`Self::open_request`] opened: `lines`, then the
    /// caller's `fields`, within one idle timeout.
    ///
    /// The caller's fields follow the request's own, which put every pseudo-header field first, as
    /// RFC 9114 §4.3 requires. Credentials are among the caller's fields; this module does not read
    /// them.
    async fn send_request(
        &self,
        mut send: quicapi::SendStream,
        mut frames: FrameReader,
        lines: &[(&[u8], &[u8])],
        fields: &Fields,
    ) -> Result<(Writer, PendingResponse), StreamError> {
        let frame = headers_frame(
            lines.iter().copied().chain(
                fields
                    .iter()
                    .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
            ),
        );

        let _answering = Answering::start(&self.core.handle);
        let mut guard = ResetOnDrop::new(&mut send, Some(&mut frames));
        let written =
            tokio::time::timeout(self.core.handle.idle, guard.send().write_chunk(frame)).await;
        match written {
            Ok(Ok(())) => guard.disarm(),
            Ok(Err(error)) => {
                drop(guard);
                return Err(self.core.handle.interpret_stream(error.into()));
            }
            Err(_elapsed) => {
                drop(guard);
                return Err(StreamError::from(Violation::stream(
                    Code::H3_REQUEST_CANCELLED,
                    "the request headers could not be sent within one idle timeout",
                )));
            }
        }

        let pending = PendingResponse {
            handle: self.core.handle.clone(),
            frames: Some(frames),
        };
        Ok((Writer::new(&self.core.handle, send), pending))
    }

    /// Waits for the connection to end, and says why it ended.
    async fn closed(&self) -> ConnectionError {
        let error = self.core.handle.quic.closed().await;
        self.core.handle.interpret(error)
    }
}

/// The refusal a request gets, with nothing sent, on a connection that has received GOAWAY.
fn goaway_refusal() -> Violation {
    Violation::stream(
        Code::H3_REQUEST_REJECTED,
        "the server has sent GOAWAY, so no new request is sent on this connection",
    )
}

/// Whether `error` is the refusal [`ClientConnection::connect`] and
/// `ClientConnection::extended_connect` give, with nothing sent, on a connection that has received
/// GOAWAY. Such a request may be sent on another connection.
///
/// The error is compared with that refusal whole, code and text. The refusal of `extended_connect`
/// over the server's SETTINGS has the same code and is not this one, and a reset by the server is a
/// `RemoteTerminate`, whatever its code.
pub fn refused_after_goaway(error: &StreamError) -> bool {
    matches!(error, StreamError::Local(violation) if **violation == goaway_refusal())
}

/// A CONNECT request whose response has not been read yet.
pub struct PendingResponse {
    handle: Handle,
    /// The receiving side of the request stream.
    ///
    /// `None` once it has become a tunnel's or been stopped. Until then the drop stops it with
    /// H3_REQUEST_CANCELLED.
    frames: Option<FrameReader>,
}

/// The final response to a CONNECT request.
pub struct ConnectResponse {
    /// The final status.
    pub status: Status,
    /// The fields of the final response.
    pub fields: Fields,
    /// The tunnel's receiving half, for a 2xx and only for a 2xx.
    ///
    /// `None` means the request has ended without a tunnel. The receiving side is already stopped.
    /// The sending side is the caller's to reset with [`Writer::reset`], as
    /// [`ClientConnection::connect`] describes.
    pub tunnel: Option<Reader>,
}

/// An extended CONNECT request whose response has not been read yet
/// ([`ClientConnection::extended_connect`]).
pub(crate) struct ExtendedConnect {
    /// The request stream's sending side.
    pub(crate) writer: Writer,
    /// The response. After a 2xx its tunnel is the stream's receiving side.
    pub(crate) response: PendingResponse,
    /// The HTTP Datagrams the server sends for this request.
    pub(crate) inbound: DatagramReceiver,
    /// Sends HTTP Datagrams for this request.
    pub(crate) outbound: DatagramSender,
}

/// Sends the HTTP Datagrams of one extended CONNECT request, in QUIC DATAGRAM frames (RFC 9297
/// §2.1).
///
/// It sends at once, also before the response has arrived. Whether the protocol allows that is the
/// caller's to know. A request that is then refused has lost them.
pub(crate) struct DatagramSender {
    quic: quicapi::Connection,
    quarter_stream_id: u64,
    prefix_len: usize,
    /// Cached `max_datagram_size()`, or `0` when the peer does not accept datagrams. Refreshed on
    /// oversize sends (to pick up PMTUD growth) and on `SendDatagramError::TooLarge` (shrink).
    limit: AtomicUsize,
}

impl DatagramSender {
    fn new(quic: quicapi::Connection, quarter_stream_id: u64) -> Self {
        let limit = AtomicUsize::new(quic.max_datagram_size().unwrap_or(0));
        Self {
            quic,
            quarter_stream_id,
            prefix_len: datagram::udp_payload_prefix_len(quarter_stream_id),
            limit,
        }
    }

    /// Sends `payload` with Context ID 0 in one QUIC DATAGRAM frame, encoded in its own buffer.
    ///
    /// Gives the buffer back when the datagram does not fit in a frame, or the server's transport
    /// parameters allow none. The caller may then send the payload as a DATAGRAM capsule on the
    /// request stream. These are quinn's own checks, made first because quinn does not give back a
    /// datagram it refuses. It refuses one it has been handed only when the connection has ended,
    /// or when the path's datagram size fell in between. That datagram is lost, as UDP may lose it,
    /// and the request learns of an ended connection from its stream.
    pub(crate) fn send(&self, payload: UdpPayloadBuf) -> Result<(), UdpPayloadBuf> {
        let len = self.prefix_len.saturating_add(payload.payload().len());
        if !check_datagram_limit(&self.limit, len, || {
            self.quic.max_datagram_size().unwrap_or(0)
        }) {
            return Err(payload);
        }
        if let Err(quicapi::SendDatagramError::TooLarge) = self
            .quic
            .send_datagram(payload.encode(self.quarter_stream_id))
        {
            self.limit.store(
                self.quic.max_datagram_size().unwrap_or(0),
                Ordering::Relaxed,
            );
        }
        Ok(())
    }
}

impl PendingResponse {
    /// Reads the response, bounded by one idle timeout.
    ///
    /// If the future is dropped before it completes, the drop of `self` stops the receiving side
    /// with H3_REQUEST_CANCELLED.
    pub async fn response(mut self) -> Result<ConnectResponse, StreamError> {
        // `frames` is `Some` until this function or the drop takes it, and both take `self`.
        let Some(frames) = self.frames.as_mut() else {
            return Err(StreamError::from(Violation::stream(
                Code::H3_INTERNAL_ERROR,
                "the response has already been read",
            )));
        };

        let (status, fields) =
            match tokio::time::timeout(self.handle.idle, read_response(frames)).await {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => {
                    let error = super::stream::answer(&self.handle, frames, None, error);
                    self.frames = None;
                    return Err(error);
                }
                // The drop stops the stream.
                Err(_elapsed) => {
                    return Err(StreamError::from(Violation::stream(
                        Code::H3_REQUEST_CANCELLED,
                        "no final response arrived within one idle timeout",
                    )));
                }
            };

        // Any other final status leaves `frames` for the drop to stop, so its body is not read.
        let tunnel = if status.is_successful() {
            // The server never sends a 2xx without passing credentials and `mark_authenticated`, so
            // any 2xx while both ends advertised `SETTING_VOLTO_SESSION = 1` proves the connection
            // is authenticated on the server (covering FEC flows, TCP CONNECT and CONNECT-UDP).
            self.handle.shared.note_session_authenticated();
            self.frames
                .take()
                .map(|frames| Reader::for_tunnel(self.handle.clone(), frames))
        } else {
            None
        };
        Ok(ConnectResponse {
            status,
            fields,
            tunnel,
        })
    }

    /// Stops the receiving side with `code`, unless it is already gone.
    fn stop(&mut self, code: Code) {
        if let Some(mut frames) = self.frames.take() {
            frames.stop(code);
        }
    }
}

impl Drop for PendingResponse {
    /// Cancels a response that was not read to a tunnel: one dropped unread, one whose `response()`
    /// future was dropped, one that timed out, and a final status that is not 2xx.
    fn drop(&mut self) {
        self.stop(Code::H3_REQUEST_CANCELLED);
    }
}

/// Closes the connection on the first bidirectional stream the server opens.
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-6.1
//# Clients MUST treat
//# receipt of a server-initiated bidirectional stream as a connection
//# error of type H3_STREAM_CREATION_ERROR unless such an extension has
//# been negotiated.
///
/// This client negotiates no such extension. Returns once the connection has ended, for either
/// reason. The client half's peer task runs it beside `serve_peer` ([`Established::start`]).
pub(super) async fn refuse_server_streams(handle: &Handle) {
    if handle.quic.accept_bi().await.is_ok() {
        handle.fail(Violation::connection(
            Code::H3_STREAM_CREATION_ERROR,
            "the server opened a bidirectional stream",
        ));
    }
}

/// Reads frames until a final response arrives, and returns it.
///
/// The frame rules of a response stream ([`FrameReader::on_response_stream`]) leave only HEADERS
/// and unknown frame types to reach this loop. An unknown type is passed over under RFC 9114 §9. An
/// interim response is passed over too:
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
//# A response MAY consist of multiple messages when and only when one or
//# more interim responses (1xx; see Section 15.2 of [HTTP]) precede a
//# final response to the same request.
///
/// The loop has no count of its own. The caller bounds the whole read by one idle timeout, which
/// bounds a server that sends interim responses forever.
async fn read_response(frames: &mut FrameReader) -> Result<(Status, Fields), frame::Error> {
    loop {
        match frames.next().await? {
            Some(Item::Frame(Frame::Headers(block))) => {
                let (status, fields) = build_response_from_block(&block, MAX_FIELD_SECTION_SIZE)?;
                if !status.is_informational() {
                    return Ok((status, fields));
                }
            }
            Some(_) => {}
            None => {
                return Err(Violation::stream(
                    Code::H3_MESSAGE_ERROR,
                    "the response stream ended before its final response",
                )
                .into());
            }
        }
    }
}

/// Adds `within` to `now`, halving `within` on `Instant` overflow so extreme durations clamp to a
/// far-future deadline rather than panicking.
fn saturating_deadline(now: tokio::time::Instant, mut within: Duration) -> tokio::time::Instant {
    if let Some(target) = now.checked_add(within) {
        return target;
    }
    while !within.is_zero() {
        within /= 2;
        if let Some(target) = now.checked_add(within) {
            return target;
        }
    }
    now
}

/// Polls one non-blocking RFC 9114 §7.2.8 `[0x21, 0x00]` keep-alive write through `try_write`,
/// updating `pending_zero` when only the leading `0x21` byte was accepted so the next tick resumes
/// with `0x00` without corrupting control-stream framing.
fn write_keep_alive_step(
    pending_zero: &AtomicBool,
    mut try_write: impl FnMut(&[u8]) -> usize,
) -> bool {
    const KEEP_ALIVE_FRAME: [u8; 2] = [0x21, 0x00];
    let mut pending = if pending_zero.load(Ordering::Relaxed) {
        &KEEP_ALIVE_FRAME[1..]
    } else {
        &KEEP_ALIVE_FRAME[..]
    };
    let mut wrote_any = false;
    while !pending.is_empty() {
        let n = try_write(pending);
        if n == 0 {
            break;
        }
        wrote_any = true;
        pending = &pending[n..];
    }
    pending_zero.store(pending.len() == 1, Ordering::Relaxed);
    wrote_any
}

/// Checks whether `wire_len` fits in `cached`, refreshing from `live_max` on an oversize probe so
/// PMTUD growth is observed immediately while a peer advertising zero datagram size is refused.
fn check_datagram_limit(
    cached: &AtomicUsize,
    wire_len: usize,
    live_max: impl FnOnce() -> usize,
) -> bool {
    let limit = cached.load(Ordering::Relaxed);
    if limit == 0 {
        return false;
    }
    if wire_len > limit {
        let fresh = live_max();
        cached.store(fresh, Ordering::Relaxed);
        if wire_len > fresh {
            return false;
        }
    }
    true
}

#[cfg(kani)]
mod kani_proofs {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::{check_datagram_limit, write_keep_alive_step};

    /// Proves [`write_keep_alive_step`] partial-write `[0x21, 0x00]` framing preservation across
    /// all symbolic `pending_zero` states and per-call write budgets, and [`check_datagram_limit`]
    /// lazy PMTUD refresh and zero-limit refusal across all symbolic `(cached, wire_len, live)`
    /// triples with zero heap allocation (D78, D139, D169).
    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_h3_client_keep_alive_framing_and_datagram_limit() {
        let init_pending: bool = kani::any();
        let b0: usize = kani::any();
        let b1: usize = kani::any();
        kani::assume(b0 <= 2);
        kani::assume(b1 <= 2);

        let pending_zero = AtomicBool::new(init_pending);
        let mut written = [0u8; 2];
        let mut written_len = 0usize;
        let mut calls = 0usize;

        let wrote_any = write_keep_alive_step(&pending_zero, |pending| {
            let budget = if calls == 0 { b0 } else { b1 };
            calls += 1;
            let n = if budget < pending.len() {
                budget
            } else {
                pending.len()
            };
            let mut i = 0usize;
            while i < n {
                written[written_len + i] = pending[i];
                i += 1;
            }
            written_len += n;
            n
        });

        assert!(wrote_any == (written_len > 0));
        let end_pending = pending_zero.load(Ordering::Relaxed);
        if init_pending {
            assert!(written_len <= 1);
            if written_len == 0 {
                assert!(end_pending);
            } else {
                assert!(written[0] == 0x00);
                assert!(!end_pending);
            }
        } else {
            assert!(written_len <= 2);
            if written_len == 0 {
                assert!(!end_pending);
            } else if written_len == 1 {
                assert!(written[0] == 0x21);
                assert!(end_pending);
            } else {
                assert!(written[0] == 0x21 && written[1] == 0x00);
                assert!(!end_pending);
            }
        }

        let cached_init: usize = kani::any();
        let wire_len: usize = kani::any();
        let live_val: usize = kani::any();
        let cached = AtomicUsize::new(cached_init);
        let mut queried = false;
        let allowed = check_datagram_limit(&cached, wire_len, || {
            queried = true;
            live_val
        });
        let cached_after = cached.load(Ordering::Relaxed);

        if cached_init == 0 {
            assert!(!allowed);
            assert!(!queried);
            assert!(cached_after == 0);
        } else if wire_len <= cached_init {
            assert!(allowed);
            assert!(!queried);
            assert!(cached_after == cached_init);
        } else {
            assert!(queried);
            assert!(cached_after == live_val);
            assert!(allowed == (wire_len <= live_val));
        }
    }
}

#[cfg(test)]
mod tests;
