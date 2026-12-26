//! The core both halves of an HTTP/3 connection share: the connection's state ([`Shared`]), the
//! handle every stream and task holds ([`Handle`]), the view of the peer's SETTINGS
//! ([`PeerSettings`]), and the handshake both halves run ([`Handle::start`]).

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::watch;
use tracing::debug;

use crate::quicapi;
use crate::varint::{len_u64, put_varint, varint_len};

use super::answers::Answers;
#[cfg(doc)]
use super::connection::Connection;
#[cfg(doc)]
use super::control::{serve_stream, stop_requested};
use super::error::{Code, ConnectionError, StreamError, Violation};
use super::frame::{self, BufferBudget};
use super::router::{DatagramDrops, DatagramReceiver, Router};
use super::settings::{Extensions, Settings};
use super::varint;
#[cfg(doc)]
use super::{client, connection};

mod established;
pub use established::PeerSettings;
pub(super) use established::{
    Established, PEER_CONNECT_PROTOCOL, PEER_DATAGRAMS, PEER_FEC, PEER_SESSION, PEER_SETTINGS_READ,
    guarded,
};

/// Control stream (RFC 9114 §6.2.1).
pub(super) const STREAM_CONTROL: u64 = 0x00;
/// Push stream (RFC 9114 §6.2.2), which only a server may open.
pub(super) const STREAM_PUSH: u64 = 0x01;
/// QPACK encoder stream (RFC 9204 §4.2).
pub(super) const STREAM_QPACK_ENCODER: u64 = 0x02;
/// QPACK decoder stream (RFC 9204 §4.2).
pub(super) const STREAM_QPACK_DECODER: u64 = 0x03;

/// Static 1-byte varint prefaces for the QPACK unidirectional streams so opening them allocates no
/// buffer.
const QPACK_ENCODER_PREFACE: [u8; 1] = [0x02];
const QPACK_DECODER_PREFACE: [u8; 1] = [0x03];
const _: () = assert!(STREAM_QPACK_ENCODER == 0x02 && STREAM_QPACK_DECODER == 0x03);

/// Stack buffer size for the control stream preface (stream type + SETTINGS header + payload).
/// Every role and extension combination fits comfortably inside 64 bytes.
const CONTROL_PREFACE_INLINE_CAP: usize = 64;

/// Encoded control stream preface kept on the stack when it fits inside
/// [`CONTROL_PREFACE_INLINE_CAP`] and spilled to the heap only if a larger payload ever appears.
enum ControlPreface {
    Inline {
        buf: [u8; CONTROL_PREFACE_INLINE_CAP],
        len: usize,
    },
    Heap(Vec<u8>),
}

/// Encodes the control stream preface into a fixed stack buffer when it fits inside
/// [`CONTROL_PREFACE_INLINE_CAP`], returning `None` when the payload must spill to the heap.
/// Kept separate from [`ControlPreface::encode`] so the stack path has zero `Vec` reachability.
fn encode_control_preface_inline(
    settings: &[u8],
) -> Option<([u8; CONTROL_PREFACE_INLINE_CAP], usize)> {
    let payload_len = len_u64(settings.len());
    let total_len = varint_len(STREAM_CONTROL)
        + varint_len(frame::SETTINGS)
        + varint_len(payload_len)
        + settings.len();
    if total_len > CONTROL_PREFACE_INLINE_CAP {
        return None;
    }
    let mut buf = [0u8; CONTROL_PREFACE_INLINE_CAP];
    let mut cursor = &mut buf[..];
    put_varint(&mut cursor, STREAM_CONTROL);
    frame::put_header(&mut cursor, frame::SETTINGS, payload_len);
    cursor[..settings.len()].copy_from_slice(settings);
    Some((buf, total_len))
}

impl ControlPreface {
    fn encode(settings: &[u8]) -> Self {
        if let Some((buf, len)) = encode_control_preface_inline(settings) {
            return Self::Inline { buf, len };
        }
        let payload_len = len_u64(settings.len());
        let total_len = varint_len(STREAM_CONTROL)
            + varint_len(frame::SETTINGS)
            + varint_len(payload_len)
            + settings.len();
        let mut buf = Vec::with_capacity(total_len);
        put_varint(&mut buf, STREAM_CONTROL);
        frame::put_header(&mut buf, frame::SETTINGS, payload_len);
        buf.extend_from_slice(settings);
        Self::Heap(buf)
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(buf) => buf,
        }
    }
}

/// Which end of the connection this endpoint is.
///
/// Read at the few places where RFC 9114 gives the two ends different rules: which SETTINGS this
/// endpoint sends, which reader the peer's control stream gets, what a push stream from the peer
/// means, and what CANCEL_PUSH, MAX_PUSH_ID and GOAWAY from the peer may carry (`super::control`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Role {
    /// The server half: [`Connection`].
    #[default]
    Server,
    /// The client half: [`super::client::ClientConnection`].
    Client,
}

/// Connection state that outlives any one stream or task.
#[derive(Default)]
pub(crate) struct Shared {
    /// Which end of the connection this endpoint is. The default is the server.
    pub(super) role: Role,
    /// Private extensions this endpoint sends in its SETTINGS frame (`super::settings`).
    pub(super) extensions: Extensions,
    /// Bitmask of the peer's advertised SETTINGS (`PEER_DATAGRAMS`, `PEER_CONNECT_PROTOCOL`,
    /// `PEER_FEC`, `PEER_SESSION`, `PEER_SETTINGS_READ`). Its own `Arc` because every
    /// [`PeerSettings`] holds it; written once on SETTINGS arrival so readers never observe a
    /// half-published frame.
    pub(super) peer_flags: Arc<AtomicU8>,
    /// Client-side latch set once a 2xx response arrives while both ends advertised
    /// `SETTING_VOLTO_SESSION = 1`, proving the server has authenticated this connection (D139).
    pub(super) session_authenticated: AtomicBool,
    /// The identifier of the last GOAWAY the peer sent, if it sent one.
    ///
    /// The one record of it: the control stream's rule that the identifier never grows reads it
    /// here (`super::control`). A watch, so that the client half can hand out receivers
    /// ([`super::client::ClientConnection::goaway`]).
    peer_goaway: watch::Sender<Option<u64>>,
    /// Wakes tasks waiting in [`PeerSettings::read`] once the peer's SETTINGS frame has been read.
    /// Non-blocking [`PeerSettings::is_read`] reads `PEER_SETTINGS_READ` from `peer_flags` instead.
    settings_read: watch::Sender<bool>,
    /// What this connection may hold in half-received frames at once (D77).
    ///
    /// Its own `Arc` because every request stream's [`FrameReader`](frame::FrameReader) holds it,
    /// which makes the bound a property of the connection rather than of each stream separately.
    /// The peer's control stream is the one reader that does not: see [`BufferBudget::unshared`].
    buffered: Arc<BufferBudget>,
    /// The routing of the peer's HTTP Datagrams, with the hold and the drop counts ([`Router`]).
    ///
    /// Its own `Arc` because every [`DatagramReceiver`] holds it too, to take its entry out of the
    /// routing table when it is dropped.
    pub(super) router: Arc<Router>,
    /// The answers being written on the connection, which open room in its send window and hold its
    /// relays (D136).
    pub(super) answers: Answers,
    /// Why this endpoint closed the connection, if it did.
    local_error: OnceLock<Violation>,
    /// Whether a stream of each [`OnceStream`] kind has already been accepted (RFC 9114 §6.2.1,
    /// RFC 9204 §4.2), indexed by the kind.
    seen: [AtomicBool; 3],
}

impl Shared {
    /// Records why this endpoint is closing the connection, keeping the first reason, and reports
    /// the one that was kept.
    ///
    /// The return value is what the CONNECTION_CLOSE must carry. Two tasks can find a violation at
    /// the same moment, for example the control stream reader and a request stream, and only one of
    /// them sets the `OnceLock`. Closing with the other one's code would contradict the reason
    /// [`Connection::accept`] reports.
    ///
    /// The flag says whether this call stored it. Two calls with equal violations are still two
    /// calls, and only the one that stored it is told so.
    fn record(&self, violation: Violation) -> (Violation, bool) {
        let mut stored_here = false;
        let kept = self.local_error.get_or_init(|| {
            stored_here = true;
            violation
        });
        (kept.clone(), stored_here)
    }

    /// A view of the peer's SETTINGS whose [`PeerSettings::read`] waits until `wait_until` at the
    /// latest.
    pub(super) fn peer_settings(&self, wait_until: tokio::time::Instant) -> PeerSettings {
        PeerSettings {
            flags: self.peer_flags.clone(),
            read: self.settings_read.subscribe(),
            wait_until,
        }
    }

    /// Records the identifier of a GOAWAY the peer sent.
    pub(super) fn goaway_arrived(&self, identifier: u64) {
        self.peer_goaway.send_replace(Some(identifier));
    }

    /// A receiver of the identifier of the peer's last GOAWAY.
    pub(super) fn goaway(&self) -> watch::Receiver<Option<u64>> {
        self.peer_goaway.subscribe()
    }

    /// The identifier of the peer's last GOAWAY, if it has sent one.
    pub(super) fn goaway_received(&self) -> Option<u64> {
        *self.peer_goaway.borrow()
    }

    /// Records the peer's SETTINGS: whether they enabled HTTP Datagrams, extended CONNECT, forward
    /// error correction and session authentication, and then that the frame has been read.
    pub(super) fn settings_arrived(&self, settings: &Settings) {
        let mut flags = PEER_SETTINGS_READ;
        if settings.datagrams {
            flags |= PEER_DATAGRAMS;
        }
        if settings.connect_protocol == 1 {
            flags |= PEER_CONNECT_PROTOCOL;
        }
        if settings.fec {
            flags |= PEER_FEC;
        }
        if settings.session {
            flags |= PEER_SESSION;
        }
        self.peer_flags.store(flags, Ordering::Release);
        // After the Release store so tasks woken by `wait_for` observe the published flags.
        self.settings_read.send_replace(true);
    }

    /// Marks the client connection as session-authenticated if both ends advertised
    /// `SETTING_VOLTO_SESSION = 1`.
    pub(super) fn note_session_authenticated(&self) {
        if self.extensions.session && self.peer_flags.load(Ordering::Acquire) & PEER_SESSION != 0 {
            self.session_authenticated.store(true, Ordering::Release);
        }
    }

    /// Whether connection-level session authentication is active on this client connection.
    pub(super) fn is_session_authenticated(&self) -> bool {
        self.session_authenticated.load(Ordering::Acquire)
    }

    /// Records that the peer opened a stream of `kind`, and says whether it had opened one before.
    ///
    /// One swap, so of two streams of one kind that arrive at once, exactly one is taken for the
    /// first.
    pub(super) fn opened_before(&self, kind: OnceStream) -> bool {
        // A fieldless enum's discriminant, and the three are 0, 1 and 2, so the cast is exact and
        // the index is inside `seen`.
        #[allow(clippy::as_conversions)]
        let index = kind as usize;
        self.seen[index].swap(true, Ordering::Relaxed)
    }
}

/// A kind of unidirectional stream the peer may open only once, for [`Shared::opened_before`].
///
/// The discriminant is the kind's index in `Shared::seen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OnceStream {
    /// The peer's control stream.
    Control = 0,
    /// The peer's QPACK encoder stream.
    QpackEncoder = 1,
    /// The peer's QPACK decoder stream.
    QpackDecoder = 2,
}

/// A cheap handle to the connection, held by every stream and task on it.
///
/// Cloning is two refcount bumps: `quinn::Connection` is itself a handle.
#[derive(Clone)]
pub(crate) struct Handle {
    /// The QUIC connection underneath.
    pub(crate) quic: quicapi::Connection,
    /// The connection's idle timeout, as [`Connection::handshake`] was given it.
    ///
    /// The bound for every wait on the peer that no protocol rule ends: the handshake,
    /// [`serve_stream`], a request's headers and every bounded response write
    /// ([`super::stream::Stream::respond_within`]). quinn's own idle timer does not end those
    /// waits, because [`crate::quic`] enables a keep-alive whose PINGs the peer's stack answers
    /// without any application involved. A peer that cannot finish within the time it may stay
    /// silent will not finish.
    pub(super) idle: Duration,
    /// The connection's send window for relay data, as [`Connection::handshake`] was given it.
    ///
    /// [`super::answers::Answering`] raises the window above this while an answer is being written,
    /// and puts it back to this afterwards.
    pub(super) send_window: u64,
    pub(super) shared: Arc<Shared>,
}

#[cfg(test)]
impl Handle {
    /// A handle on `quic` with nothing registered on it, for the tests of the stream halves that
    /// hold one.
    pub(crate) fn for_tests(quic: quicapi::Connection) -> Self {
        Self {
            quic,
            idle: Duration::from_secs(5),
            // quinn's default, which is the value the server sets.
            send_window: 10_000_000,
            shared: Arc::new(Shared::default()),
        }
    }

    /// A handle like [`Self::for_tests`] whose router counts its drops in `dropped_datagrams`, for
    /// the tests of the datagram loop.
    pub(super) fn for_tests_counting(
        quic: quicapi::Connection,
        dropped_datagrams: Arc<DatagramDrops>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                router: Arc::new(Router::new(dropped_datagrams)),
                ..Shared::default()
            }),
            ..Self::for_tests(quic)
        }
    }
}

impl Handle {
    /// The connection's frame-buffering budget, for a request stream about to start reading frames
    /// (D77).
    ///
    /// The peer's control stream is the one reader that does not draw on it;
    /// [`BufferBudget::unshared`] says why.
    pub(crate) fn budget(&self) -> Arc<BufferBudget> {
        self.shared.buffered.clone()
    }

    /// Claims a Quarter Stream ID for a session on this connection ([`Router::claim`]).
    ///
    /// When the claim takes datagrams that arrived before it, a debug line says how many, with the
    /// peer's address, which is the `remote` of the connection's other lines unless the peer has
    /// migrated since. The address is read only when that line is enabled and written.
    pub(crate) fn register_datagrams(&self, quarter_stream_id: u64) -> Option<DatagramReceiver> {
        let (inbound, released) = self
            .shared
            .router
            .claim(quarter_stream_id, tokio::time::Instant::now)?;
        if released > 0 {
            debug!(
                remote = %self.quic.remote_address(),
                quarter_stream_id,
                released,
                "delivering datagrams that arrived before their session"
            );
        }
        Some(inbound)
    }

    /// Ends the connection because the peer broke a rule (RFC 9114 §8).
    ///
    /// The reason is recorded before the close so that [`Connection::accept`], which will now fail
    /// with quinn's "closed locally", can report what actually happened rather than that this
    /// endpoint hung up.
    pub(crate) fn fail(&self, violation: Violation) -> ConnectionError {
        debug!(%violation, "closing the connection on a protocol violation");

        // The *stored* violation, not the one passed in ([`Shared::record`]), is what goes on the
        // wire and what this returns.
        let (stored, _) = self.shared.record(violation);
        self.quic
            .close(varint(stored.code()), stored.to_string().as_bytes());

        ConnectionError::Local(Box::new(stored))
    }

    /// Translates a [`StreamError`] whose connection error is `LocallyClosed` through
    /// [`Self::interpret`] so a recorded local violation or server close is never reported as a
    /// generic transport close.
    pub(super) fn interpret_stream(&self, error: StreamError) -> StreamError {
        match error {
            StreamError::Connection(ConnectionError::Transport(ref inner))
                if matches!(&**inner, quicapi::ConnectionError::LocallyClosed) =>
            {
                StreamError::Connection(self.interpret(quicapi::ConnectionError::LocallyClosed))
            }
            other => other,
        }
    }

    /// Ends the connection for a reason of this endpoint's own, and records it the way
    /// [`Self::fail`] records a violation.
    ///
    /// `code` and `reason` go on the wire as given. The record is what keeps the connection's error
    /// naming this close: quinn still hands out stream data it buffered before the close, a task
    /// can find a violation in it and call [`Self::fail`], and the first record is the one both
    /// keep. If a violation was recorded first, that one closed the connection, and its code and
    /// text are used here too, as [`Self::fail`] would use them.
    pub(crate) fn close_for(&self, code: Code, reason: &'static str) -> ConnectionError {
        self.close_recording(code, reason).0
    }

    /// [`Self::close_for`], and whether this call's record was the one kept.
    fn close_recording(&self, code: Code, reason: &'static str) -> (ConnectionError, bool) {
        let ours = Violation::connection(code, reason);
        let (stored, first) = self.shared.record(ours.clone());
        let text = if stored == ours {
            Cow::Borrowed(reason)
        } else {
            Cow::Owned(stored.to_string())
        };
        self.quic.close(varint(stored.code()), text.as_bytes());

        (ConnectionError::Local(Box::new(stored)), first)
    }

    /// Interprets a QUIC connection failure, restoring our own reason if the connection ended
    /// because [`Self::fail`] closed it.
    pub(super) fn interpret(&self, error: quicapi::ConnectionError) -> ConnectionError {
        match (&error, self.shared.local_error.get()) {
            (quicapi::ConnectionError::LocallyClosed, Some(violation)) => {
                ConnectionError::Local(Box::new(violation.clone()))
            }
            _ => error.into(),
        }
    }

    /// Answers a failed write to one of this endpoint's critical streams.
    ///
    /// RFC 9114 §6.2.1 forbids a peer from resetting or stopping the control stream, so anything
    /// other than the connection going away is the peer breaking that rule, which is
    /// H3_CLOSED_CRITICAL_STREAM (quoted at [`stop_requested`], which watches for the same
    /// STOP_SENDING without a write).
    ///
    /// The same verdict covers the two QPACK streams this endpoint opens, on the strength of RFC
    /// 9204 §4.2 rather than this sentence (the reasoning is on [`Established::_qpack`]); three of
    /// this endpoint's streams write through here and all three are critical.
    ///
    /// It goes through [`Self::fail`], so the CONNECTION_CLOSE carries the code (RFC 9114 §8); a
    /// returned violation would leave the wire to the H3_NO_ERROR of `Drop`.
    ///
    /// The connection going away is read by [`Self::interpret`], so a write that failed because a
    /// violation had already closed the connection reports that violation.
    pub(super) fn critical_write(&self, error: quicapi::WriteError) -> ConnectionError {
        match error {
            quicapi::WriteError::ConnectionLost(error) => self.interpret(error),
            other => self.fail(Violation::connection(
                Code::H3_CLOSED_CRITICAL_STREAM,
                other.to_string(),
            )),
        }
    }

    /// Opens a unidirectional stream and writes `preface` on it: the stream's type (RFC 9114 §6.2)
    /// and whatever has to follow it at once.
    async fn open_with(&self, preface: &[u8]) -> Result<quicapi::SendStream, ConnectionError> {
        let mut send = self.quic.open_uni().await?;
        send.write_all(preface)
            .await
            .map_err(|error| self.critical_write(error))?;
        Ok(send)
    }

    /// Opens this endpoint's three critical streams: control, then the QPACK pair.
    ///
    /// Every await here is on the peer: `open_uni` waits for the stream credit its transport
    /// parameters grant, and the writes wait for flow control. A peer that grants neither blocks
    /// this forever, which is why [`Connection::handshake`] runs it under a deadline.
    async fn open_critical_streams(&self) -> Result<[quicapi::SendStream; 3], ConnectionError> {
        // The control stream goes out first, so that a peer reading streams in the order they
        // arrive sees SETTINGS before anything else.
        let settings = super::settings::settings_payload(self.shared.role, self.shared.extensions);
        let preface = ControlPreface::encode(&settings);

        let control = self.open_with(preface.as_slice()).await?;

        // The QPACK streams carry their 1-byte varint type and nothing after it.
        let encoder = self.open_with(&QPACK_ENCODER_PREFACE).await?;
        let decoder = self.open_with(&QPACK_DECODER_PREFACE).await?;

        Ok([control, encoder, decoder])
    }

    /// The part of the HTTP/3 handshake that both halves share: a handle with `role` in its state,
    /// and this endpoint's three critical streams opened with the SETTINGS of that role and
    /// `extensions`.
    ///
    /// `within` bounds the opening, for the reason [`Connection::handshake`] gives under "The
    /// deadline", and is the handle's idle bound afterwards. `send_window` and `dropped_datagrams`
    /// are kept on the handle as [`Connection::handshake`] describes them.
    pub(super) async fn start(
        quic: quicapi::Connection,
        within: Duration,
        send_window: u64,
        dropped_datagrams: Arc<DatagramDrops>,
        role: Role,
        extensions: Extensions,
    ) -> Result<(Self, [quicapi::SendStream; 3]), ConnectionError> {
        let handle = Self {
            quic,
            idle: within,
            send_window,
            shared: Arc::new(Shared {
                role,
                extensions,
                router: Arc::new(Router::new(dropped_datagrams)),
                ..Shared::default()
            }),
        };

        let opened = tokio::time::timeout(within, handle.open_critical_streams()).await;

        // A peer that does not let these streams be created breaks this MUST:
        //
        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2
        //# Therefore, the transport parameters sent by both clients
        //# and servers MUST allow the peer to create at least three
        //# unidirectional streams.
        //
        // RFC 9114 names no code for it, so the code is our own choice. §8.1 defines
        // H3_STREAM_CREATION_ERROR for the other direction, a stream the peer created that this
        // endpoint will not accept (quoted on `serve_stream`). It is used here because it is the
        // registered code about stream creation, so it tells the peer which half of the handshake
        // failed.
        let streams = match opened {
            Ok(streams) => streams?,
            Err(_) => {
                return Err(handle.fail(Violation::connection(
                    Code::H3_STREAM_CREATION_ERROR,
                    "the HTTP/3 handshake did not complete within one idle timeout",
                )));
            }
        };

        Ok((handle, streams))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two tasks can reach a violation at the same moment; only one of them wins, and the winner
    /// has to be the one the close and the report agree on.
    #[test]
    fn only_the_first_violation_is_kept_and_it_is_the_one_reported() {
        let shared = Shared::default();

        let first = Violation::connection(Code::H3_FRAME_UNEXPECTED, "the first one");
        let second = Violation::connection(Code::H3_ID_ERROR, "the second one");

        assert_eq!(shared.record(first.clone()), (first.clone(), true));
        // The second caller is told what will actually be on the wire, not what it asked for, and
        // that it did not store it.
        let (reported, stored_here) = shared.record(second);
        assert!(!stored_here);
        assert_eq!(reported, first);
        assert_eq!(reported.code(), Code::H3_FRAME_UNEXPECTED);
    }

    /// A close for a reason of this endpoint's own is the reason reported, even when a task finds a
    /// violation afterwards.
    ///
    /// After a local close quinn still hands out stream data it had buffered, so a request stream
    /// can find a connection-level violation in it and call [`Handle::fail`]. The connection's
    /// error, which the closing log line prints, must still name the close that went out.
    #[tokio::test]
    async fn a_close_for_a_reason_of_our_own_is_not_renamed_by_a_later_violation() {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        let handle = Handle::for_tests(server);

        let _ = handle.close_for(
            Code::H3_REQUEST_REJECTED,
            "too many authentication failures",
        );
        let _ = handle.fail(Violation::connection(
            Code::H3_FRAME_UNEXPECTED,
            "a frame found later in buffered data",
        ));

        let ConnectionError::Local(reported) =
            handle.interpret(quicapi::ConnectionError::LocallyClosed)
        else {
            panic!("the connection was closed by this endpoint");
        };
        assert_eq!(reported.code(), Code::H3_REQUEST_REJECTED, "{reported}");

        // The wire carries the code and the reason phrase as they were given.
        let closed = tokio::time::timeout(Duration::from_secs(5), client.closed())
            .await
            .expect("the client must see the close");
        let quicapi::ConnectionError::ApplicationClosed(close) = closed else {
            panic!("expected an application close, got {closed}");
        };
        assert_eq!(close.error_code.into_inner(), 0x10b);
        assert_eq!(&close.reason[..], b"too many authentication failures");
    }

    /// The control stream preface stays on the stack for every built-in SETTINGS payload, spills to
    /// the heap past [`CONTROL_PREFACE_INLINE_CAP`], and matches the exact varint wire encoding in
    /// both paths alongside the static QPACK stream prefaces.
    #[test]
    fn critical_stream_prefaces_match_wire_encoding() {
        let mut expected_qpack = Vec::new();
        put_varint(&mut expected_qpack, STREAM_QPACK_ENCODER);
        assert_eq!(&QPACK_ENCODER_PREFACE[..], expected_qpack.as_slice());

        expected_qpack.clear();
        put_varint(&mut expected_qpack, STREAM_QPACK_DECODER);
        assert_eq!(&QPACK_DECODER_PREFACE[..], expected_qpack.as_slice());

        for role in [Role::Server, Role::Client] {
            for (fec, session) in [(false, false), (true, false), (false, true), (true, true)] {
                let settings =
                    super::super::settings::settings_payload(role, Extensions { fec, session });
                let preface = ControlPreface::encode(&settings);
                assert!(
                    matches!(preface, ControlPreface::Inline { .. }),
                    "built-in settings payload must stay inline"
                );
                let mut expected = Vec::new();
                put_varint(&mut expected, STREAM_CONTROL);
                frame::put_header(&mut expected, frame::SETTINGS, len_u64(settings.len()));
                expected.extend_from_slice(&settings);
                assert_eq!(preface.as_slice(), expected.as_slice());
            }
        }

        let oversized = vec![0xab; CONTROL_PREFACE_INLINE_CAP];
        let preface = ControlPreface::encode(&oversized);
        assert!(
            matches!(preface, ControlPreface::Heap(_)),
            "payload exceeding inline cap must spill to the heap"
        );
        let mut expected = Vec::new();
        put_varint(&mut expected, STREAM_CONTROL);
        frame::put_header(&mut expected, frame::SETTINGS, len_u64(oversized.len()));
        expected.extend_from_slice(&oversized);
        assert_eq!(preface.as_slice(), expected.as_slice());
    }

    /// `close_recording` reports whether its reason won the slot, borrows its static reason on the
    /// wire when it wins, and falls back to the previously recorded violation when it loses.
    #[tokio::test]
    async fn close_recording_reports_first_win_and_keeps_earlier_violation() {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        let handle = Handle::for_tests(server);

        let (err, first) = handle.close_recording(Code::H3_NO_ERROR, "draining");
        assert!(first);
        let ConnectionError::Local(recorded) = err else {
            panic!("expected local connection error");
        };
        assert_eq!(recorded.code(), Code::H3_NO_ERROR);

        let (second_err, second_first) =
            handle.close_recording(Code::H3_INTERNAL_ERROR, "late close");
        assert!(!second_first);
        let ConnectionError::Local(kept) = second_err else {
            panic!("expected local connection error");
        };
        assert_eq!(kept.code(), Code::H3_NO_ERROR);

        let closed = tokio::time::timeout(Duration::from_secs(5), client.closed())
            .await
            .expect("the client must see the close");
        let quicapi::ConnectionError::ApplicationClosed(close) = closed else {
            panic!("expected an application close, got {closed}");
        };
        assert_eq!(close.error_code.into_inner(), 0x100);
        assert_eq!(&close.reason[..], b"draining");
    }

    /// `Shared::settings_arrived` publishes `PEER_SETTINGS_READ` in the same `Release` store as
    /// the capability bits before waking `PeerSettings::read` waiters, and test helpers that build
    /// already-read views set `PEER_SETTINGS_READ` as well.
    #[tokio::test]
    async fn peer_settings_is_read_publishes_atomically_with_capabilities_and_agrees_with_read() {
        let shared = Shared::default();
        let now = tokio::time::Instant::now();
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap_or(now);
        let peer = shared.peer_settings(deadline);

        assert!(!peer.is_read());
        assert!(!peer.datagrams());
        assert!(!peer.connect_protocol());
        assert!(!peer.fec());
        assert!(!peer.session_auth());

        let waiter_peer = peer.clone();
        let waiter = tokio::spawn(async move {
            waiter_peer.read().await;
            (
                waiter_peer.is_read(),
                waiter_peer.datagrams(),
                waiter_peer.connect_protocol(),
                waiter_peer.fec(),
                waiter_peer.session_auth(),
            )
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        shared.settings_arrived(&Settings {
            datagrams: true,
            connect_protocol: 1,
            fec: true,
            session: true,
        });

        assert!(peer.is_read());
        assert!(peer.datagrams());
        assert!(peer.connect_protocol());
        assert!(peer.fec());
        assert!(peer.session_auth());

        let observed = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("settings_arrived must wake PeerSettings::read")
            .expect("waiter task must not panic");
        assert_eq!(observed, (true, true, true, true, true));

        // Already-read test helpers must agree with `is_read()`.
        let helper = PeerSettings::for_tests(true);
        assert!(helper.is_read());
        assert!(helper.datagrams());
        assert!(!helper.session_auth());

        let session_helper = PeerSettings::for_tests_with(false, true);
        assert!(session_helper.is_read());
        assert!(!session_helper.datagrams());
        assert!(session_helper.session_auth());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{CONTROL_PREFACE_INLINE_CAP, STREAM_CONTROL, encode_control_preface_inline, frame};
    use crate::varint;

    /// Proves over all symbolic settings slices up to 8 bytes and at the exact 61/62-byte inline
    /// capacity boundary that `encode_control_preface_inline` stays heap-free, emits the exact
    /// control stream varint type and SETTINGS frame header, copies every payload byte verbatim,
    /// and returns `None` once the encoded preface exceeds `CONTROL_PREFACE_INLINE_CAP` (D169).
    /// Kept inside `src/h3/` so HTTP/3 internals stay behind `src/h3api.rs` (D78).
    #[kani::proof]
    #[kani::unwind(66)]
    fn proof_control_preface_inline_encode_and_varint_header() {
        let raw: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 8);

        let (buf, total_len) = match encode_control_preface_inline(&raw[..len]) {
            Some(encoded) => encoded,
            None => panic!("settings slice up to 8 bytes must fit inline"),
        };
        assert!(total_len == 3 + len);
        assert!(total_len <= CONTROL_PREFACE_INLINE_CAP);

        match varint::peek_varint(&buf[..total_len]) {
            Some((stream_type, used)) => {
                assert!(stream_type == STREAM_CONTROL);
                assert!(used == 1);
            }
            None => panic!("control stream type varint must decode"),
        }

        match varint::peek_two(&buf[1..total_len]) {
            Some((frame_type, payload_len, used)) => {
                assert!(frame_type == frame::SETTINGS);
                assert!(payload_len == varint::len_u64(len));
                assert!(used == 2);
            }
            None => panic!("SETTINGS frame header must decode"),
        }

        let mut i = 0usize;
        while i < len {
            assert!(buf[3 + i] == raw[i]);
            i += 1;
        }

        let max_inline = [0xABu8; 61];
        match encode_control_preface_inline(&max_inline) {
            Some((_, encoded_len)) => assert!(encoded_len == CONTROL_PREFACE_INLINE_CAP),
            None => panic!("61-byte settings payload must fit inside 64-byte inline preface"),
        }

        let first_spill = [0xABu8; 62];
        assert!(matches!(encode_control_preface_inline(&first_spill), None));
    }
}
