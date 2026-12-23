//! A minimal HTTP/3 client for driving the server under test.
//!
//! It is built on the same codec the server is: [`volto::h3::frame`] for framing,
//! [`volto::h3::qpack`] for field sections, [`volto::h3::error`] for the codes. Only the client
//! *behaviour* on top of them is written here -- which pseudo-headers a request carries, what a
//! response is decoded into, which streams are opened on connection setup.
//!
//! # What sharing the codec costs
//!
//! A mistake in framing or QPACK is made by both ends and is invisible here. The `interop` job is
//! the independent judge: masque-go for CONNECT-UDP, and aioquic, sing-box and curl for CONNECT-UDP
//! and classic CONNECT (`docs/architecture.md` lists what each asserts). What this suite asserts in
//! full is the behaviour above the codec. `it_settings` decodes the server's SETTINGS from raw
//! bytes with its own reader.
//!
//! # What an abandoned stream puts on the wire
//!
//! Tests pin it, so:
//!
//! * [`ClientStream::stop_stream`] resets the **sending** side only.
//! * [`ClientStream`] has no `Drop`, so a dropped stream does what plain quinn does: the send side
//!   is finished (or, if the peer had stopped it, reset with the peer's code) and the receive side
//!   sends `STOP_SENDING(0)` unless every byte had already been read.
//! * A request whose field section is larger than the server's `SETTINGS_MAX_FIELD_SECTION_SIZE` is
//!   refused *after* its stream has been opened, so the server sees a request stream that ends
//!   before its HEADERS frame. Until the server's SETTINGS arrive, the limit is the one this server
//!   advertises.

#![allow(dead_code)]
// Each integration test binary uses a subset of this.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: a client-side
// encoder, mirroring the server's own byte-level packing.
#![allow(clippy::as_conversions)]

use std::net::SocketAddr;
use std::panic::Location;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::task::{JoinHandle, JoinSet};

use volto::h3::error::Violation;
use volto::h3::frame::{self, BufferBudget, Frame, FrameReader, Item};
use volto::h3::qpack::{self, Field};
use volto::h3::settings::{
    SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_H3_DATAGRAM, SETTING_MAX_FIELD_SECTION_SIZE,
    SETTING_QPACK_BLOCKED_STREAMS, SETTING_QPACK_MAX_TABLE_CAPACITY,
};
use volto::h3::varint;
use volto::h3api::{Code, Fields, Method, Request, Status, StreamError};
use volto::quicapi;
use volto::varint::{peek_varint, put_varint};

mod encode;
mod peer;

use encode::*;
use peer::*;

use super::huffman;
use super::rawstream::{
    RESERVED_HTTP2_TYPES, STREAM_CONTROL, STREAM_PUSH, STREAM_QPACK_DECODER, STREAM_QPACK_ENCODER,
};
use super::{TIMEOUT, TestServer};
use super::{client_endpoint, client_endpoint_with_transport, finish_connect};

/// Largest control-stream frame payload this client will buffer.
///
/// The server's SETTINGS and GOAWAY are a few dozen bytes; anything claiming more is not worth
/// allocating for in a test harness. Spelled as the server's own advertised limit rather than as a
/// second copy of 64 KiB: it is the same bound `volto::h3::frame` puts on every frame it buffers,
/// so a server that outgrew what it will itself accept is refused at both ends.
const MAX_CONTROL_FRAME: u64 = volto::h3::MAX_FIELD_SECTION_SIZE;

/// Sentinel for "the server has not sent GOAWAY yet".
///
/// Safe as a sentinel because it is not a value a QUIC variable-length integer can carry: RFC 9000
/// §16 caps them at 2^62 - 1, so no real identifier can collide with it.
const NO_GOAWAY: u64 = u64::MAX;

/// The `:protocol` token of RFC 9298's CONNECT-UDP.
pub const CONNECT_UDP: &str = "connect-udp";

/// A response: the status, and the field lines that followed it.
///
/// The mirror of [`Request`], which this client sends and the server parses. There is no such type
/// in `volto` itself -- a server reads no responses -- so it lives here, built on the same
/// [`Status`] and [`Fields`] the server writes.
#[derive(Debug, Clone)]
pub struct Response {
    /// The `:status` pseudo-header (RFC 9114 §4.3.2).
    pub status: Status,
    /// The field lines, in the order they arrived.
    pub fields: Fields,
}

/// An HTTP/3 client with its connection driven in the background.
pub struct H3Client {
    /// Handle used to open requests.
    pub send: SendRequest,
    /// The underlying QUIC connection.
    ///
    /// HTTP Datagrams are a QUIC facility rather than an HTTP/3 one, so tests drive them through
    /// quinn directly, exactly as the server does.
    pub quic: quicapi::Connection,
    // Both are kept alive for as long as the client is: dropping the endpoint or stopping the
    // driver would tear the connection down.
    endpoint: quicapi::Endpoint,
    /// This client's control and QPACK streams.
    ///
    /// Held, never written to again. RFC 9114 §6.2.1 makes closing the control stream a connection
    /// error of type H3_CLOSED_CRITICAL_STREAM, and a dropped [`quinn::SendStream`] finishes -- so
    /// letting go of this array is the same thing as breaking the connection.
    _streams: [quicapi::SendStream; 3],
    driver: JoinHandle<()>,
}

impl H3Client {
    /// The client's own address, which is the `remote` the server's lines about this connection
    /// carry.
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.endpoint
            .local_addr()
            .expect("the client endpoint's address")
    }

    /// Connects and completes the HTTP/3 handshake, advertising datagram support.
    pub async fn connect(server: &TestServer) -> Self {
        Self::over(client_endpoint(&server.ca, &["h3"]), server, true).await
    }

    /// [`H3Client::connect`] with every field name and value Huffman-coded.
    ///
    /// The shape of request Surge actually sends, and the only one that reaches the server's
    /// `huffman` module from the wire: this crate's own QPACK encoder always writes `H = 0`, so
    /// without this the decoder would be exercised by unit tests alone.
    pub async fn connect_huffman(server: &TestServer) -> Self {
        let mut client = Self::connect(server).await;
        client.send.huffman = true;
        client
    }

    /// Connects without advertising `SETTINGS_H3_DATAGRAM`.
    ///
    /// RFC 9297 §2.1.1 then forbids the server from sending QUIC datagrams, so the session has to
    /// fall back to DATAGRAM capsules on the request stream.
    pub async fn connect_without_datagrams(server: &TestServer) -> Self {
        Self::over(client_endpoint(&server.ca, &["h3"]), server, false).await
    }

    /// [`H3Client::connect`] on a peer whose transport parameters the test chose.
    ///
    /// The escape hatch for tests whose subject is what the *client's* transport parameters do to
    /// the server -- one that grants a window too small for the answer it asked for, say, which is
    /// a legal QUIC peer and an impossible HTTP client.
    pub async fn connect_with_transport(
        server: &TestServer,
        transport: quicapi::TransportConfig,
    ) -> Self {
        let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], transport);
        Self::over(endpoint, server, true).await
    }

    /// [`H3Client::connect_without_datagrams`] with a per-stream receive window of `window` bytes,
    /// so a server writing capsules blocks after that much.
    ///
    /// quinn's default window is 1.25 MB, which is a lot of data to push through a tunnel before a
    /// write to the client blocks on it: a test that wants the server *parked* on flow control
    /// shrinks the window instead of flooding.
    pub async fn connect_without_datagrams_with_stream_window(
        server: &TestServer,
        window: u32,
    ) -> Self {
        let mut transport = quicapi::TransportConfig::default();
        transport.stream_receive_window(window.into());
        let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], transport);
        Self::over(endpoint, server, false).await
    }

    /// [`H3Client::connect`] through `via`, a relay in front of `server` such as a
    /// [`super::forwarder::Forwarder`], so that the test controls the path.
    pub async fn connect_via(server: &TestServer, via: SocketAddr) -> Self {
        let endpoint = client_endpoint(&server.ca, &["h3"]);
        let connection = finish_connect(&endpoint, via).await.expect("handshake");
        Self::from_quic(endpoint, connection, true).await
    }

    /// [`H3Client::connect`] over an endpoint the caller built: one trusting another CA
    /// (`it_reload`), or a client TLS configuration no constructor here builds (rustls with ECH in
    /// `it_tls`).
    pub async fn connect_on(endpoint: quicapi::Endpoint, server: &TestServer) -> Self {
        Self::over(endpoint, server, true).await
    }

    /// The QUIC handshake over `endpoint`, asking for `localhost`, then the client half of the
    /// HTTP/3 one. Every constructor above ends here.
    async fn over(endpoint: quicapi::Endpoint, server: &TestServer, datagrams: bool) -> Self {
        let connection = finish_connect(&endpoint, server.addr)
            .await
            .expect("handshake");
        Self::from_quic(endpoint, connection, datagrams).await
    }

    /// Moves the client onto a fresh local socket while the connection lives on: the address
    /// change a phone produces when it hops networks. The server must treat it as a QUIC migration
    /// (RFC 9000 §9), not a new peer.
    ///
    /// Returns the new local address, which is what the server sees the peer move to.
    pub fn rebind(&self) -> SocketAddr {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a fresh client socket");
        self.endpoint
            .rebind(socket)
            .expect("rebind the client endpoint");
        self.endpoint
            .local_addr()
            .expect("the rebound endpoint has an address")
    }

    /// The identifier of the server's GOAWAY, if one has arrived.
    ///
    /// RFC 9114 §5.2: "Requests or pushes with the indicated identifier or greater are rejected
    /// (Section 4.1.1) by the sender of the GOAWAY." So it names the first request stream that will
    /// be rejected, and a request stream opened at or past it is rejected -- which is the property
    /// `it_shutdown` puts on the wire.
    pub fn goaway(&self) -> Option<u64> {
        match self.send.peer.goaway.load(Ordering::Relaxed) {
            NO_GOAWAY => None,
            identifier => Some(identifier),
        }
    }

    /// Waits for the server's GOAWAY and returns the identifier it carried.
    ///
    /// Polled rather than notified because the frame arrives on a task of its own.
    #[track_caller]
    pub fn await_goaway(&self) -> impl Future<Output = u64> + '_ {
        let caller = Location::caller();
        async move {
            let deadline = tokio::time::Instant::now() + TIMEOUT;
            loop {
                if let Some(identifier) = self.goaway() {
                    return identifier;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "no GOAWAY within {TIMEOUT:?}; awaited at {caller}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    /// Waits for the server to close the connection, then judges everything the server sent on its
    /// unidirectional streams before the close.
    ///
    /// For a test whose subject is the server ending the connection. The connection must end with
    /// an application CONNECTION_CLOSE within [`TIMEOUT`]; an idle timeout or a transport error
    /// fails the test. Then the connection task must finish within [`TIMEOUT`], which it does once
    /// every stream task has read its stream to the end, and the first fault recorded is raised
    /// with the caller's location.
    ///
    /// Two things it cannot see. Data the server had not sent when it closed is discarded by quinn
    /// at the close. A stream that ends in the same flight as the close is excused, as every stream
    /// ending with its connection is ([`Peer::broke_unless_closed`]).
    #[track_caller]
    pub fn closed_by_server(mut self) -> impl Future<Output = quicapi::ApplicationClose> {
        let caller = Location::caller();
        async move {
            let ended = tokio::time::timeout(TIMEOUT, self.quic.closed())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "the server did not close the connection within {TIMEOUT:?}; \
                         awaited at {caller}"
                    )
                });
            let quicapi::ConnectionError::ApplicationClosed(close) = ended else {
                panic!(
                    "the connection must end with the server's CONNECTION_CLOSE, not \
                     {ended:?}; awaited at {caller}"
                );
            };

            // The connection task returns once `accept_uni` reports the close and every stream task
            // has returned. `drive` itself never panics, so the join result carries nothing to
            // report.
            let _ = tokio::time::timeout(TIMEOUT, &mut self.driver)
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "the server's streams were still being read {TIMEOUT:?} after the close; \
                         awaited at {caller}"
                    )
                });

            self.send.peer.check_at(caller);
            close
        }
    }

    /// Connects, tolerating a server that will not have this connection.
    ///
    /// [`H3Client::connect`] is the right call for a test whose subject is something else: a
    /// handshake that does not happen is then a failure of the test and says so, with the caller's
    /// location on it. This is for the one caller whose subject *is* the handshake population --
    /// `tests/it_replay.rs` on a lossy path, where the server refusing, evicting or simply not
    /// completing a handshake is a result to be counted and reported rather than a fault to abort
    /// on.
    ///
    /// `within` bounds the transport handshake, which is the half that waits on the peer. Datagram
    /// support is advertised, as [`H3Client::connect`] does. Nothing here is retried: one attempt,
    /// one outcome.
    pub async fn try_connect_within(
        server: &TestServer,
        within: Duration,
    ) -> Result<Self, NoClient> {
        Self::try_connect_with_transport_within(server, quicapi::TransportConfig::default(), within)
            .await
    }

    /// Like [`H3Client::try_connect_within`], with a caller-supplied QUIC transport configuration.
    pub async fn try_connect_with_transport_within(
        server: &TestServer,
        transport: quicapi::TransportConfig,
        within: Duration,
    ) -> Result<Self, NoClient> {
        let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], transport);
        let connecting = endpoint
            .connect(server.addr, "localhost")
            .expect("start connecting");

        // Bounded, and safe to bound: giving up here drops a `Connecting`, which closes a
        // connection that has no streams on it yet.
        let connection = match tokio::time::timeout(within, connecting).await {
            Ok(Ok(connection)) => connection,
            Ok(Err(error)) => return Err(NoClient::Lost(error)),
            Err(_elapsed) => return Err(NoClient::TooSlow(within)),
        };

        // Not bounded: nothing here waits on the peer (the server grants 16 unidirectional streams,
        // and the 16 bytes written fit any window), and a bound would have to drop the half-built
        // client, whose control stream would then finish.
        Self::try_from_quic(endpoint, connection, true)
            .await
            .map_err(NoClient::Lost)
    }

    /// Performs the client half of the HTTP/3 handshake on a live connection.
    async fn from_quic(
        endpoint: quicapi::Endpoint,
        connection: quicapi::Connection,
        datagrams: bool,
    ) -> Self {
        Self::try_from_quic(endpoint, connection, datagrams)
            .await
            .expect("the client half of the HTTP/3 handshake")
    }

    /// [`H3Client::from_quic`] for a connection that may not survive it.
    ///
    /// The connection is closed rather than dropped on the way out of a failure, because a dropped
    /// [`quinn::SendStream`] finishes (RFC 9114 §6.2.1, H3_CLOSED_CRITICAL_STREAM) and the server
    /// would rightly report a fault the harness made.
    async fn try_from_quic(
        endpoint: quicapi::Endpoint,
        connection: quicapi::Connection,
        datagrams: bool,
    ) -> Result<Self, quicapi::ConnectionError> {
        // The control stream first, so a server reading streams in the order they arrive sees
        // SETTINGS before anything else.
        let mut control = match connection.open_uni().await {
            Ok(control) => control,
            Err(error) => return Err(abandon(&connection, error)),
        };
        if let Err(error) = control.write_all(&control_preface(datagrams)).await {
            return Err(abandon(&connection, write_error_cause(&connection)(error)));
        }

        // Nothing is ever written to these beyond their type: with a zero table capacity there are
        // no QPACK instructions to send. They exist because every deployed client opens them, so
        // the server is driven the way a real one drives it.
        let encoder = match try_open_typed(&connection, STREAM_QPACK_ENCODER).await {
            Ok(stream) => stream,
            Err(error) => return Err(abandon(&connection, error)),
        };
        let decoder = match try_open_typed(&connection, STREAM_QPACK_DECODER).await {
            Ok(stream) => stream,
            Err(error) => return Err(abandon(&connection, error)),
        };

        let peer = Arc::new(Peer::default());
        let driver = tokio::spawn(drive(connection.clone(), peer.clone()));

        Ok(Self {
            send: SendRequest {
                quic: connection.clone(),
                peer,
                huffman: false,
                budget: Arc::new(BufferBudget::default()),
            },
            quic: connection,
            endpoint,
            _streams: [control, encoder, decoder],
            driver,
        })
    }
}

/// Why [`H3Client::try_connect_within`] produced no client.
///
/// The two are kept apart because they are different findings. `Lost` is the server having decided
/// something -- a refusal at the connection limit, an eviction, a handshake it gave up on -- and
/// carries which. `TooSlow` is the path: nothing was decided, the bytes simply did not get there in
/// time.
#[derive(Debug)]
pub enum NoClient {
    /// The connection ended before there was an HTTP/3 client on it.
    Lost(quicapi::ConnectionError),
    /// Neither handshake finished within the bound.
    TooSlow(Duration),
}

impl std::fmt::Display for NoClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lost(error) => write!(f, "{error}"),
            Self::TooSlow(within) => write!(f, "no handshake within {within:?}"),
        }
    }
}

/// Closes a connection whose HTTP/3 handshake will not be finished, and reports why. See
/// [`H3Client::try_from_quic`].
fn abandon(
    connection: &quicapi::Connection,
    error: quicapi::ConnectionError,
) -> quicapi::ConnectionError {
    // A connection already closed ignores this.
    connection.close(quicapi::VarInt::from_u32(0), b"");
    error
}

impl Drop for H3Client {
    fn drop(&mut self) {
        // Teardown is the last place a recorded fault can fail the test; skipped while unwinding,
        // where a second panic would abort.
        if !std::thread::panicking() {
            self.send.peer.check();
        }
        // Closed before `_streams` drops: a dropped `quinn::SendStream` finishes, and a control
        // stream finished on a live connection is H3_CLOSED_CRITICAL_STREAM (RFC 9114 §6.2.1). Code
        // 0 is the plain ending `abandon` also uses.
        self.quic.close(quicapi::VarInt::from_u32(0), b"");
        self.driver.abort();
    }
}

/// Opens requests on one connection.
///
/// Reached as `client.send.send_request(..)`.
pub struct SendRequest {
    quic: quicapi::Connection,
    peer: Arc<Peer>,
    /// This connection's frame-buffering budget (D77), shared by every request stream opened on it.
    ///
    /// [`FrameReader`] takes one; nothing a response holds comes near it.
    budget: Arc<BufferBudget>,
    /// Whether field names and values go on the wire Huffman-coded.
    ///
    /// Set by [`H3Client::connect_huffman`] and nothing else: the default is the crate encoder's
    /// plain literals, so an existing test's bytes do not change under it.
    huffman: bool,
}

impl SendRequest {
    /// Opens a request stream and sends the request as one HEADERS frame.
    ///
    /// Takes `&mut self` though nothing mutates; every test holds its client mutably.
    ///
    /// Fails without touching the network once the server has sent GOAWAY: RFC 9114 §5.2 says
    /// requests from there on are rejected, and a client that keeps sending them learns nothing.
    pub async fn send_request(&mut self, request: Request) -> Result<ClientStream, StreamError> {
        self.peer.check();

        if self.peer.closing() {
            return Err(StreamError::Local(Violation::stream(
                Code::H3_REQUEST_REJECTED,
                "the server has sent GOAWAY",
            )));
        }

        let fields = request_fields(&request);
        let connect = matches!(request.method, Method::Connect);

        let (mut send, recv) = self
            .quic
            .open_bi()
            .await
            .map_err(|error| StreamError::Connection(error.into()))?;
        let id = u64::from(send.id());

        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
        //# An HTTP implementation MUST NOT send frames or requests that would be
        //# invalid based on its current understanding of the peer's settings.
        //
        // Checked after the stream is opened: the stream is then dropped unsent, and the server has
        // to answer a request stream that ends before its HEADERS frame.
        let size = section_size(&fields);
        let allowed = self.peer.max_field_section_size.load(Ordering::Relaxed);
        if size > allowed {
            return Err(StreamError::Local(Violation::stream(
                Code::H3_EXCESSIVE_LOAD,
                format!("a {size}-byte field section past the advertised {allowed}"),
            )));
        }

        let mut block = BytesMut::new();
        if self.huffman {
            put_huffman_section(&mut block, &fields);
        } else {
            qpack::encode(
                &mut block,
                fields.iter().map(|(name, value)| (&name[..], &value[..])),
            );
        }

        let mut header = BytesMut::new();
        frame::put_header(&mut header, frame::HEADERS, block.len() as u64);
        let mut chunks = [header.freeze(), block.freeze()];
        send.write_all_chunks(&mut chunks).await?;

        Ok(ClientStream {
            send,
            frames: FrameReader::new(recv, self.budget.clone()),
            id,
            header: BytesMut::new(),
            connect,
            tunnel: false,
            trailers: false,
            peer: self.peer.clone(),
        })
    }
}

/// One request stream, from its HEADERS frame to its last byte.
///
/// Deliberately without a `Drop`: see the module documentation.
pub struct ClientStream {
    send: quicapi::SendStream,
    frames: FrameReader,
    id: u64,
    /// Scratch for DATA frame headers, reused across frames.
    header: BytesMut,
    /// Whether the request was a CONNECT, classic or extended.
    connect: bool,
    /// Whether a 2xx has answered that CONNECT, which RFC 9114 §4.4 calls the CONNECT method having
    /// completed. From then on the stream carries only DATA frames, and a HEADERS frame is a fault
    /// rather than a trailer.
    tunnel: bool,
    /// Whether a trailer section has been received (RFC 9114 §4.1).
    trailers: bool,
    /// Shared with the connection task, so [`Self::recv_response`] can report a control-stream rule
    /// the server broke while this request was in flight.
    peer: Arc<Peer>,
}

impl ClientStream {
    /// The QUIC stream id, which `volto::datagram::quarter_stream_id` turns into the Quarter Stream
    /// ID a datagram for this session carries.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Reads the response, which is the first frame the server sends.
    pub async fn recv_response(&mut self) -> Result<Response, StreamError> {
        let block = loop {
            match self.frames.next().await.map_err(convert)? {
                Some(Item::Frame(Frame::Headers(block))) => break block,

                // RFC 9114 §9's rule that unknown values are ignored, quoted in full in
                // `volto::h3`.
                Some(Item::Skipped { .. }) => {}

                // RFC 9114 §4.1's rule about an invalid sequence of frames, quoted in full in
                // `volto::h3::stream`, where the server side of the same rule is judged.
                Some(_) => return Err(unexpected("a response that does not begin with HEADERS")),
                None => return Err(unexpected("a stream that ended before the response")),
            }
        };

        // Checked here as well as before the request: a rule broken while this response was in
        // flight is the server's, and this is the first moment the test's own task can be told
        // about it.
        self.peer.check();

        // No limit: this client advertises none, so nothing the server sends can be too large for
        // it. `MAX_FIELD_SECTION_SIZE` is the *server's* bound and `it_settings` asserts it on the
        // wire rather than through this.
        let fields = qpack::decode(&block, u64::MAX).map_err(StreamError::Local)?;
        let response = response_from(fields)?;
        self.tunnel = self.connect && response.status.as_str().starts_with('2');
        Ok(response)
    }

    /// Reads the next chunk of the response body, or `None` at its end.
    ///
    /// Cancel-safe, because [`FrameReader::next`] is: every byte read is accounted for before this
    /// returns, so the tests may poll it inside a `select!` or a timeout and try again.
    pub async fn recv_data(&mut self) -> Result<Option<Bytes>, StreamError> {
        self.peer.check();
        loop {
            let next = self.frames.next().await;
            // A fault recorded while this read waited has no request or response boundary to catch
            // it, so check here as well.
            self.peer.check();
            match next.map_err(convert)? {
                // RFC 9114 §9's rule that unknown values are ignored, quoted in full in
                // `volto::h3`.
                Some(Item::Skipped { .. }) => {}

                // An empty DATA frame carries nothing, and `Some(empty)` is not how a reader of a
                // tunnel spells that: it keeps reading. The frame is still a DATA frame for the
                // rule below.
                Some(Item::Data(data)) if !self.trailers && data.is_empty() => {}

                Some(Item::Data(data)) if !self.trailers => return Ok(Some(data)),
                Some(Item::Data(_)) => {
                    return Err(unexpected("a DATA frame after the trailer section"));
                }

                //= https://www.rfc-editor.org/rfc/rfc9114#section-4.4
                //# Once the CONNECT method has completed, only DATA frames are
                //# permitted to be sent on the stream. Extension frames MAY be
                //# used if specifically permitted by the definition of the
                //# extension. Receipt of any other known frame type MUST be
                //# treated as a connection error of type H3_FRAME_UNEXPECTED.
                Some(Item::Frame(Frame::Headers(_))) if self.tunnel => {
                    return Err(unexpected(
                        "a HEADERS frame on a tunnel whose CONNECT has completed",
                    ));
                }

                // The trailer section of a response that is not a tunnel, which RFC 9114 §4.1
                // allows. Its fields are dropped, and only the end of the stream may follow.
                Some(Item::Frame(Frame::Headers(_))) if !self.trailers => self.trailers = true,
                Some(Item::Frame(Frame::Headers(_))) => {
                    return Err(unexpected("a second trailer section"));
                }
                Some(Item::Frame(_)) => {
                    return Err(unexpected(
                        "a frame that may not appear on a request stream",
                    ));
                }

                None => return Ok(None),
            }
        }
    }

    /// Reads one frame-layer item and requires it to be the end of the stream.
    ///
    /// [`Self::recv_data`] reads past an empty DATA frame, a trailer section and a frame of unknown
    /// type before it returns. This reads exactly one item, so only a clean finish is `Ok(None)`;
    /// anything else is named in `Ok(Some(..))`.
    pub async fn recv_end(&mut self) -> Result<Option<String>, StreamError> {
        let next = self.frames.next().await;
        self.peer.check();
        Ok(next.map_err(convert)?.map(|item| match item {
            Item::Data(data) => format!("a DATA frame carrying {} bytes", data.len()),
            Item::Frame(frame) => format!("a frame after the response: {frame:?}"),
            Item::Skipped { kind } => format!("a frame of unknown type {kind:#x}"),
        }))
    }

    /// Sends body data as one DATA frame.
    pub async fn send_data(&mut self, data: Bytes) -> Result<(), StreamError> {
        frame::put_header(&mut self.header, frame::DATA, data.len() as u64);
        let mut chunks = [self.header.split().freeze(), data];
        self.send.write_all_chunks(&mut chunks).await?;
        Ok(())
    }

    /// Sends a trailer section: a second HEADERS frame on a live stream.
    ///
    /// Nothing this suite does with a tunnel wants one, and RFC 9114 §4.4 leaves no room for one on
    /// a stream whose CONNECT has completed. It is here so a test can send what the server has to
    /// refuse.
    pub async fn send_trailers(&mut self, fields: &[(&[u8], &[u8])]) -> Result<(), StreamError> {
        let mut block = BytesMut::new();
        qpack::encode(&mut block, fields.iter().copied());

        frame::put_header(&mut self.header, frame::HEADERS, block.len() as u64);
        let mut chunks = [self.header.split().freeze(), block.freeze()];
        self.send.write_all_chunks(&mut chunks).await?;
        Ok(())
    }

    /// Ends the sending side cleanly (a QUIC stream FIN).
    ///
    /// Synchronous for the same reason the server's is: `quinn`'s `finish` records that the stream
    /// is over and returns, with the FIN travelling alongside the bytes already queued.
    pub fn finish(&mut self) -> Result<(), StreamError> {
        self.send.finish()?;
        Ok(())
    }

    /// Resolves when the peer stops this stream, with the code it sent.
    ///
    /// The only reading of a `STOP_SENDING` that does not need a write to carry it:
    /// [`Self::send_data`] reports the same code, but only once there is a write left to meet it,
    /// and a tunnel whose client has said everything it meant to say never issues one. The future
    /// borrows nothing, so a test may take it before the event it is waiting for can happen.
    pub fn stopped(
        &self,
    ) -> impl Future<Output = Result<Option<quicapi::VarInt>, quicapi::StoppedError>> + use<> {
        self.send.stopped()
    }

    /// Abruptly resets the sending side with an error code.
    ///
    /// The receiving side is left alone: dropping the stream is what sends `STOP_SENDING`, and the
    /// tests that reset a tunnel drop it immediately afterwards.
    pub fn stop_stream(&mut self, code: Code) {
        // Fails only if the stream is already finished or reset, which needs no reporting: either
        // way nothing more will be sent on it.
        let _ = self.send.reset(varint(code));
    }
}

/// Drains `stream` until the server ends it, asserting it ended cleanly.
///
/// The judgement a test makes when the *server* is supposed to be the one that closes: whatever is
/// still in flight is read past, and what matters is that the stream ends with an end of stream
/// rather than a reset, within a bound. `what` names the session or tunnel being waited on, so the
/// failure says which one did not end.
#[track_caller]
pub fn ends_cleanly<'a>(
    stream: &'a mut ClientStream,
    what: &'static str,
) -> impl Future<Output = ()> + 'a {
    let caller = Location::caller();
    async move {
        let ended = tokio::time::timeout(super::TIMEOUT, read_into(stream, &mut Vec::new()))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{what}, awaited at {caller}, was still open after {:?}",
                    super::TIMEOUT
                )
            });

        assert!(
            ended.is_ok(),
            "{what}, awaited at {caller}, should end cleanly, got {ended:?}"
        );
    }
}

/// Reads `stream` to its end and asserts that it carried `answer` and ended with the server's FIN.
#[track_caller]
pub fn arrives_whole<'a>(
    stream: &'a mut ClientStream,
    answer: &'a [u8],
    what: &'static str,
) -> impl Future<Output = ()> + 'a {
    let caller = Location::caller();
    async move {
        let mut received = Vec::with_capacity(answer.len());
        let ended = tokio::time::timeout(super::TIMEOUT, read_into(stream, &mut received)).await;
        assert!(
            matches!(ended, Ok(Ok(()))),
            "{what}, awaited at {caller}, must end with the server's FIN; got {} of {} bytes, \
             then: {ended:?}",
            received.len(),
            answer.len()
        );
        assert!(
            received == answer,
            "{what}, awaited at {caller}, arrived altered"
        );
    }
}

/// Reads `stream` until it ends, adding every chunk of data to `received`: `Ok` for a clean end of
/// stream, the error for any other end.
///
/// The read behind [`ends_cleanly`], [`ends_with_reset`] and [`arrives_whole`], which judge the
/// kinds of end.
async fn read_into(stream: &mut ClientStream, received: &mut Vec<u8>) -> Result<(), StreamError> {
    while let Some(data) = stream.recv_data().await? {
        received.extend_from_slice(&data);
    }
    Ok(())
}

/// Asserts that the very first read on `stream` is the end of it.
///
/// The judgement D40 asks a refusal to pass, and the reason the second half of each of these tests
/// exists: a status immediately followed by a RESET_STREAM is worse than useless, because the
/// client is entitled to read the reset as "the proxy broke" and retry or fail over instead of
/// surfacing the status, and `recv_response` succeeds either way. A refusal that then sends
/// anything at all, a body, an empty DATA frame or a trailer section, is not "400 followed by a
/// normal finish". Reading one frame-layer item with [`ClientStream::recv_end`] and requiring the
/// end of the stream catches all of these.
///
/// Not [`ends_cleanly`]: that one reads past whatever is in flight before it judges, which is right
/// for a tunnel the server is closing and wrong here, since a body would be drained rather than
/// reported. `what` names the request being judged, so a table-driven caller can say which row
/// failed.
#[track_caller]
pub fn ends_with_no_body<'a>(
    stream: &'a mut ClientStream,
    what: &'a str,
) -> impl Future<Output = ()> + 'a {
    let caller = Location::caller();
    async move {
        let end = tokio::time::timeout(super::TIMEOUT, stream.recv_end())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{what}, awaited at {caller}, was still open after {:?}",
                    super::TIMEOUT
                )
            })
            .unwrap_or_else(|error| {
                panic!("{what}, awaited at {caller}, must end cleanly, not with {error:?}")
            });

        if let Some(found) = end {
            panic!("{what}, awaited at {caller}, must end after its response, not carry {found}");
        }
    }
}

/// Turns a decoded field section into a response, or refuses it as malformed with H3_MESSAGE_ERROR.
///
/// The judge is `volto::h3::response::build_response`, the one the crate's own client half
/// (`h3api::ClientConnection`, which `bauta` is built on) uses, so this client holds the server to
/// RFC 9114 §4.2, §4.3 and §4.5 as strictly as `bauta` does. That function belongs to the client
/// half only: the server writes its responses with other code, so the judge shares nothing with
/// what it judges. Public so that a test can hand it a section no server here writes
/// (`it_tcp::the_test_client_refuses_a_malformed_response`).
pub fn response_from(section: Vec<Field>) -> Result<Response, StreamError> {
    let (status, fields) =
        volto::h3::response::build_response(section).map_err(StreamError::Local)?;
    Ok(Response { status, fields })
}

/// Opens a unidirectional stream and writes its type (RFC 9114 §6.2).
///
/// Fallible rather than asserting, because the connection may go away underneath it: one evicted
/// between its QUIC handshake and its HTTP/3 one takes these streams with it, which is a result on
/// a path that stretches the gap between the two and not a fault of the client. See
/// [`H3Client::try_connect_within`].
async fn try_open_typed(
    connection: &quicapi::Connection,
    stream_type: u64,
) -> Result<quicapi::SendStream, quicapi::ConnectionError> {
    let mut send = connection.open_uni().await?;

    let mut header = BytesMut::new();
    put_varint(&mut header, stream_type);
    send.write_all(&header)
        .await
        .map_err(write_error_cause(connection))?;

    Ok(send)
}

/// The connection error behind a failed write, or the connection's own.
///
/// `quinn::WriteError` carries `ConnectionLost(ConnectionError)` for the case that matters here --
/// the peer went away mid-handshake -- and several stream-local ones that cannot arise on a stream
/// nothing else has touched. Those fall back to whatever the connection itself reports, and to a
/// locally-closed report if it reports nothing.
fn write_error_cause(
    connection: &quicapi::Connection,
) -> impl FnOnce(quicapi::WriteError) -> quicapi::ConnectionError + '_ {
    move |error| match error {
        quicapi::WriteError::ConnectionLost(error) => error,
        _ => connection
            .close_reason()
            .unwrap_or(quicapi::ConnectionError::LocallyClosed),
    }
}

/// Reports a frame-layer failure as a stream error.
fn convert(error: frame::Error) -> StreamError {
    match error {
        frame::Error::Stream(error) => error,
        frame::Error::Protocol(violation) => StreamError::Local(violation),
    }
}

/// A frame the server may not have sent here (RFC 9114 §4.1).
fn unexpected(detail: &'static str) -> StreamError {
    StreamError::Local(Violation::connection(Code::H3_FRAME_UNEXPECTED, detail))
}

/// Drains `stream` until the server resets it, asserting the reset carries `code`.
///
/// The mirror of [`ends_cleanly`], for a stream the server is supposed to cut: whatever is still in
/// flight is read past, and a clean end is a failure, because a truncated response is
/// indistinguishable from a complete one. `what` names the stream being waited on.
#[track_caller]
pub fn ends_with_reset<'a>(
    stream: &'a mut ClientStream,
    code: u64,
    what: &'static str,
) -> impl Future<Output = ()> + 'a {
    let caller = Location::caller();
    async move {
        let ended = tokio::time::timeout(super::TIMEOUT, read_into(stream, &mut Vec::new()))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{what}, awaited at {caller}, was still open after {:?}",
                    super::TIMEOUT
                )
            });
        let Err(error) = ended else {
            panic!(
                "{what}, awaited at {caller}, ended cleanly: a truncated response is \
                 indistinguishable from a complete one"
            );
        };

        assert_eq!(
            volto::h3api::peer_reset_code(&error),
            Some(code),
            "{what}, awaited at {caller}, should be reset with {code:#x}, got {error:?}"
        );
    }
}

/// Writes to `stream` until the server's STOP_SENDING refuses a write, and asserts that the stop
/// carried H3_NO_ERROR and came at once.
///
/// The shape of a request the server accepts and closes on the spot. The blackhole answer (D49) is
/// "a target that hung up immediately", and a target hanging up is not an error, so any other code
/// would put a fault in the client's log for a request the server treated as fine. The STOP_SENDING
/// goes out before the 200, so the first write that reaches the server's state after the response
/// is refused with the code it carried. quinn surfaces the stop only then, so an earlier write can
/// still be accepted locally, and the loop writes again.
///
/// The time bound is the half that matters. A server that drains the client's stream for a while
/// and stops it only afterwards, the design D59 rejected, satisfies everything else here, seconds
/// later.
#[track_caller]
pub fn stops_with_no_error_at_once(stream: &mut ClientStream) -> impl Future<Output = ()> + '_ {
    let caller = Location::caller();
    async move {
        let started = tokio::time::Instant::now();
        let error = loop {
            match stream
                .send_data(Bytes::from_static(
                    b"the first flight the client had queued",
                ))
                .await
            {
                Ok(()) => {
                    assert!(
                        started.elapsed() < super::TIMEOUT,
                        "the server never stopped the stream awaited at {caller}"
                    );
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(error) => break error,
            }
        };

        assert_eq!(
            volto::h3api::peer_reset_code(&error),
            Some(super::rawstream::H3_NO_ERROR),
            "the stream awaited at {caller} must be stopped with H3_NO_ERROR, got {error:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the stop awaited at {caller} must be asked for up front, not after a wait; it \
             took {:?}",
            started.elapsed()
        );
    }
}
