//! The client half of HTTP/3: the handshake as a client, classic CONNECT
//! requests whose tunnel bytes may be written before the response arrives,
//! and extended CONNECT requests whose HTTP Datagrams may be sent before it.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use bytes::BytesMut;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::{datagram, quicapi};

use super::connection::{DatagramReceiver, Handle, PeerSettings, Role, serve_peer, stop_requested};
use super::error::{Code, ConnectionError, StreamError, Violation};
use super::frame::{self, Frame, FrameReader, Item};
use super::message::{Fields, Status};
use super::qpack;
use super::request::uri_authority;
use super::response::build_response;
use super::stream::{Reader, Writer, frame_header};
use super::{MAX_FIELD_SECTION_SIZE, varint};

/// An HTTP/3 connection on which this endpoint is the client.
pub struct ClientConnection {
    handle: Handle,
    /// This endpoint's control stream, held open for the connection's life.
    _control: quicapi::SendStream,
    /// The QPACK encoder and decoder streams, held open for the connection's
    /// life.
    _qpack: [quicapi::SendStream; 2],
    /// The task reading the server's unidirectional streams and datagrams.
    peer: JoinHandle<()>,
    /// When a wait for the server's SETTINGS ends.
    settings_wait_until: tokio::time::Instant,
}

impl ClientConnection {
    /// Performs the HTTP/3 handshake as a client on an established QUIC
    /// connection.
    pub async fn handshake(
        quic: quicapi::Connection,
        within: Duration,
        send_window: u64,
        dropped_datagrams: Arc<AtomicU64>,
    ) -> Result<Self, ConnectionError> {
        let settings_wait_until = tokio::time::Instant::now() + within;

        let (handle, [control, encoder, decoder]) =
            Handle::start(quic, within, send_window, dropped_datagrams, Role::Client).await?;

        let stopped = stop_requested(control.stopped(), encoder.stopped(), decoder.stopped());
        let peer = tokio::spawn({
            let handle = handle.clone();
            async move {
                // Both end only with the connection, so whichever ends first
                // ends the task.
                tokio::select! {
                    () = serve_peer(handle.clone(), stopped) => {}
                    () = refuse_server_streams(&handle) => {}
                }
            }
        });

        Ok(Self {
            handle,
            _control: control,
            _qpack: [encoder, decoder],
            peer,
            settings_wait_until,
        })
    }

    /// A live view of the server's SETTINGS.
    ///
    /// Its [`PeerSettings::read`] waits until one idle timeout after the
    /// handshake at most. That method says why the bound is this long.
    pub fn peer_settings(&self) -> PeerSettings {
        self.handle.shared.peer_settings(self.settings_wait_until)
    }

    /// Whether a new request may be sent: the connection is open, and the
    /// server has sent no GOAWAY.
    pub fn takes_requests(&self) -> bool {
        self.handle.quic.close_reason().is_none() && self.handle.shared.goaway_received().is_none()
    }

    /// A receiver of the identifier of the server's last GOAWAY.
    pub fn goaway(&self) -> watch::Receiver<Option<u64>> {
        self.handle.shared.goaway()
    }

    /// Sends a classic CONNECT for `authority`, with `fields` after the
    /// pseudo-header fields.
    ///
    /// Returns once the HEADERS frame is handed to QUIC. The [`Writer`] takes
    /// tunnel bytes at once, before the response has arrived.
    ///
    /// # When the request ends without a tunnel
    ///
    /// A final status that is not 2xx, a malformed response, no response
    /// within one idle timeout, or a [`PendingResponse`] dropped unread all
    /// end the request without a tunnel. The `PendingResponse` then stops the
    /// receiving side and does nothing to the sending side. The caller holds
    /// the `Writer` and resets it with [`Writer::reset`].
    ///
    /// A `Writer` that is only dropped is closed by quinn's own drop: it
    /// finishes the stream cleanly, or resets it with the server's code if the
    /// server has already stopped it. A clean finish tells the server that
    /// the tunnel's bytes are complete, so a caller that means "cancelled"
    /// resets.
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

    /// Sends an extended CONNECT whose `:protocol` is `protocol`, to
    /// `authority` and `path`, with `fields` after the pseudo-header fields.
    /// The request carries HTTP Datagrams.
    ///
    /// This module gives `protocol` and `path` no meaning. The caller builds
    /// them, and any field its protocol needs, such as `capsule-protocol`.
    ///
    /// The request is sent only if the server's SETTINGS allow it. A fresh
    /// connection may not have read them yet, so this waits for them first,
    /// within the bound of [`Self::peer_settings`]. If the connection ends
    /// during the wait, the request fails with the connection's error.
    /// Without both settings below the request is refused here, and nothing
    /// is sent:
    ///
    //= https://www.rfc-editor.org/rfc/rfc8441#section-3
    //# Upon receipt of SETTINGS_ENABLE_CONNECT_PROTOCOL with a value of 1, a
    //# client MAY use the Extended CONNECT as defined in this document when
    //# creating new streams.
    ///
    /// RFC 9220 §3 carries that rule over to HTTP/3: "The semantics of the
    /// pseudo-header fields and setting are identical to those in HTTP/2 as
    /// defined in \[RFC8441\]."
    ///
    //= https://www.rfc-editor.org/rfc/rfc9297#section-2.1.1
    //# QUIC DATAGRAM frames MUST NOT be sent until the SETTINGS_H3_DATAGRAM
    //# setting has been both sent and received with a value of 1.
    ///
    /// The second is required as well, so that every [`DatagramSender`] may
    /// send at once. This client sends `SETTINGS_H3_DATAGRAM = 1` itself.
    ///
    /// The request's datagram route is claimed before its HEADERS frame is
    /// sent, so a datagram the server sends before its response is kept in
    /// [`ExtendedConnect::inbound`]. Returns once the HEADERS frame is handed
    /// to QUIC, as [`Self::connect`] does, and the request ends without a
    /// tunnel in the same ways.
    pub async fn extended_connect(
        &self,
        protocol: &str,
        authority: &str,
        path: &str,
        fields: &Fields,
    ) -> Result<ExtendedConnect, StreamError> {
        let settings = self.peer_settings();
        // The wait on `settings` does not end with the connection, because
        // this connection holds the sender it waits on. So the end of the
        // connection is waited on beside it, and checked first.
        tokio::select! {
            biased;
            error = self.closed() => return Err(StreamError::Connection(error)),
            () = settings.read() => {}
        }
        if !(settings.connect_protocol() && settings.datagrams()) {
            return Err(StreamError::Local(Violation::stream(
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
            outbound: DatagramSender {
                quic: self.handle.quic.clone(),
                quarter_stream_id,
            },
        })
    }

    /// Opens a request stream, within one idle timeout, unless the server has
    /// sent GOAWAY.
    async fn open_request(&self) -> Result<(quicapi::SendStream, FrameReader), StreamError> {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-5.2
        //# Endpoints MUST NOT initiate new requests or promise new pushes on the
        //# connection after receipt of a GOAWAY frame from the peer.
        if self.handle.shared.goaway_received().is_some() {
            return Err(StreamError::Local(Violation::stream(
                Code::H3_REQUEST_REJECTED,
                "the server has sent GOAWAY, so no new request is sent on this connection",
            )));
        }

        match tokio::time::timeout(self.handle.idle, self.handle.quic.open_bi()).await {
            Ok(Ok((send, recv))) => Ok((
                send,
                FrameReader::on_response_stream(recv, self.handle.budget()),
            )),
            Ok(Err(error)) => Err(StreamError::Connection(self.handle.interpret(error))),
            Err(_elapsed) => Err(StreamError::Local(Violation::stream(
                Code::H3_REQUEST_CANCELLED,
                "no request stream could be opened within one idle timeout",
            ))),
        }
    }

    /// Sends a request's HEADERS frame on a stream [`Self::open_request`]
    /// opened: `lines`, then the caller's `fields`, within one idle timeout.
    ///
    /// The caller's fields follow the request's own, which put every
    /// pseudo-header field first, as RFC 9114 §4.3 requires. Credentials are
    /// among the caller's fields; this module does not read them.
    async fn send_request(
        &self,
        mut send: quicapi::SendStream,
        mut frames: FrameReader,
        lines: &[(&[u8], &[u8])],
        fields: &Fields,
    ) -> Result<(Writer, PendingResponse), StreamError> {
        let mut block = BytesMut::new();
        qpack::encode(
            &mut block,
            lines.iter().copied().chain(
                fields
                    .iter()
                    .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
            ),
        );
        let mut chunks = [frame_header(frame::HEADERS, block.len()), block.freeze()];

        match tokio::time::timeout(self.handle.idle, send.write_all_chunks(&mut chunks)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                frames.stop(Code::H3_REQUEST_CANCELLED);
                return Err(error.into());
            }
            Err(_elapsed) => {
                let _ = send.reset(varint(Code::H3_REQUEST_CANCELLED));
                frames.stop(Code::H3_REQUEST_CANCELLED);
                return Err(StreamError::Local(Violation::stream(
                    Code::H3_REQUEST_CANCELLED,
                    "the request headers could not be sent within one idle timeout",
                )));
            }
        }

        let pending = PendingResponse {
            handle: self.handle.clone(),
            frames: Some(frames),
        };
        Ok((Writer::new(&self.handle, send), pending))
    }

    /// Waits for the connection to end, and says why it ended.
    async fn closed(&self) -> ConnectionError {
        let error = self.handle.quic.closed().await;
        self.handle.interpret(error)
    }

    /// Closes the connection with H3_NO_ERROR.
    pub fn close(&self, reason: &'static str) -> ConnectionError {
        self.handle.close_for(Code::H3_NO_ERROR, reason)
    }
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        self.handle.quic.close(
            varint(Code::H3_NO_ERROR),
            b"connection closed by the client",
        );
        self.peer.abort();
        self.handle.shared.router.close_routes();
    }
}

/// A CONNECT request whose response has not been read yet.
pub struct PendingResponse {
    handle: Handle,
    /// The receiving side of the request stream.
    ///
    /// `None` once it has become a tunnel's or been stopped. Until then the
    /// drop stops it with H3_REQUEST_CANCELLED.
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
    /// `None` means the request has ended without a tunnel. The receiving
    /// side is already stopped. The sending side is the caller's to reset
    /// with [`Writer::reset`], as [`ClientConnection::connect`] describes.
    pub tunnel: Option<Reader>,
}

/// An extended CONNECT request whose response has not been read yet
/// ([`ClientConnection::extended_connect`]).
pub struct ExtendedConnect {
    /// The request stream's sending side.
    pub writer: Writer,
    /// The response. After a 2xx its tunnel is the stream's receiving side.
    pub response: PendingResponse,
    /// The HTTP Datagrams the server sends for this request.
    pub inbound: DatagramReceiver,
    /// Sends HTTP Datagrams for this request.
    pub outbound: DatagramSender,
}

/// Sends the HTTP Datagrams of one extended CONNECT request, in QUIC
/// DATAGRAM frames (RFC 9297 §2.1).
///
/// It sends at once, also before the response has arrived. Whether the
/// protocol allows that is the caller's to know. A request that is then
/// refused has lost them.
pub struct DatagramSender {
    quic: quicapi::Connection,
    quarter_stream_id: u64,
}

impl DatagramSender {
    /// Sends `payload` with Context ID 0 in one QUIC DATAGRAM frame.
    ///
    /// `false` when it was not sent: it does not fit in one, the server's
    /// transport parameters allow no QUIC datagrams, or the connection has
    /// ended. The caller may then send it as a DATAGRAM capsule on the
    /// request stream.
    pub fn send(&self, payload: &[u8]) -> bool {
        self.quic
            .send_datagram(datagram::encode_udp_payload(
                self.quarter_stream_id,
                payload,
            ))
            .is_ok()
    }
}

impl PendingResponse {
    /// Reads the response, bounded by one idle timeout.
    ///
    /// If the future is dropped before it completes, the drop of `self`
    /// stops the receiving side with H3_REQUEST_CANCELLED.
    pub async fn response(mut self) -> Result<ConnectResponse, StreamError> {
        // `frames` is `Some` until this function or the drop takes it, and
        // both take `self`.
        let Some(frames) = self.frames.as_mut() else {
            return Err(StreamError::Local(Violation::stream(
                Code::H3_INTERNAL_ERROR,
                "the response has already been read",
            )));
        };

        let (status, fields) =
            match tokio::time::timeout(self.handle.idle, read_response(frames)).await {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => return Err(self.fail(error)),
                // The drop stops the stream.
                Err(_elapsed) => {
                    return Err(StreamError::Local(Violation::stream(
                        Code::H3_REQUEST_CANCELLED,
                        "no final response arrived within one idle timeout",
                    )));
                }
            };

        // Any other final status leaves `frames` for the drop to stop, so
        // its body is not read.
        let tunnel = if status.is_successful() {
            self.frames.take().map(|mut frames| {
                frames.connect_completed();
                Reader::for_tunnel(self.handle.clone(), frames)
            })
        } else {
            None
        };
        Ok(ConnectResponse {
            status,
            fields,
            tunnel,
        })
    }

    /// Answers a frame-layer failure on the response stream.
    fn fail(&mut self, error: frame::Error) -> StreamError {
        match error {
            // A reset by the server, or the connection's end. The drop's stop
            // after it changes nothing.
            frame::Error::Stream(error) => error,
            frame::Error::Protocol(violation) if violation.is_connection_error() => {
                StreamError::Connection(self.handle.fail(violation))
            }
            frame::Error::Protocol(violation) => {
                self.stop(violation.code());
                StreamError::Local(violation)
            }
        }
    }

    /// Stops the receiving side with `code`, unless it is already gone.
    fn stop(&mut self, code: Code) {
        if let Some(mut frames) = self.frames.take() {
            frames.stop(code);
        }
    }
}

impl Drop for PendingResponse {
    /// Cancels a response that was not read to a tunnel: one dropped unread,
    /// one whose `response()` future was dropped, one that timed out, and a
    /// final status that is not 2xx.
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
/// This client negotiates no such extension. Returns once the connection has
/// ended, for either reason.
async fn refuse_server_streams(handle: &Handle) {
    if handle.quic.accept_bi().await.is_ok() {
        handle.fail(Violation::connection(
            Code::H3_STREAM_CREATION_ERROR,
            "the server opened a bidirectional stream",
        ));
    }
}

/// Reads frames until a final response arrives, and returns it.
///
/// The frame rules of a response stream ([`FrameReader::on_response_stream`])
/// leave only HEADERS and unknown frame types to reach this loop. An unknown
/// type is passed over under RFC 9114 §9. An interim response is passed over
/// too:
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
//# A response MAY consist of multiple messages when and only when one or
//# more interim responses (1xx; see Section 15.2 of [HTTP]) precede a
//# final response to the same request.
///
/// The loop has no count of its own. The caller bounds the whole read by one
/// idle timeout, which bounds a server that sends interim responses forever.
async fn read_response(frames: &mut FrameReader) -> Result<(Status, Fields), frame::Error> {
    loop {
        match frames.next().await? {
            Some(Item::Frame(Frame::Headers(block))) => {
                let section = qpack::decode(&block, MAX_FIELD_SECTION_SIZE)?;
                let (status, fields) = build_response(section)?;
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

#[cfg(test)]
mod tests;
