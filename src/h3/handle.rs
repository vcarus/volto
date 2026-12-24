//! The core both halves of an HTTP/3 connection share: the connection's state ([`Shared`]), the
//! handle every stream and task holds ([`Handle`]), the view of the peer's SETTINGS
//! ([`PeerSettings`]), and the handshake both halves run ([`Handle::start`]).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::Duration;

use bytes::BytesMut;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, error};

use crate::quicapi;
use crate::varint::{VARINT_MAX_LEN, len_u64, put_varint, varint_len};

use super::answers::Answers;
use super::client::refuse_server_streams;
#[cfg(doc)]
use super::connection::{Connection, PEER_SETTINGS_WAIT};
#[cfg(doc)]
use super::control::serve_stream;
use super::control::{route_datagrams, serve_peer, stop_requested};
use super::error::{Code, ConnectionError, StreamError, Violation};
use super::frame::{self, BufferBudget};
use super::router::{DatagramDrops, DatagramReceiver, Router};
use super::settings::{Extensions, Settings};
use super::varint;

/// Control stream (RFC 9114 §6.2.1).
pub(super) const STREAM_CONTROL: u64 = 0x00;
/// Push stream (RFC 9114 §6.2.2), which only a server may open.
pub(super) const STREAM_PUSH: u64 = 0x01;
/// QPACK encoder stream (RFC 9204 §4.2).
pub(super) const STREAM_QPACK_ENCODER: u64 = 0x02;
/// QPACK decoder stream (RFC 9204 §4.2).
pub(super) const STREAM_QPACK_DECODER: u64 = 0x03;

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

/// Bit flags in [`Shared::peer_flags`] / [`PeerSettings::flags`].
const PEER_DATAGRAMS: u8 = 1 << 0;
const PEER_CONNECT_PROTOCOL: u8 = 1 << 1;
const PEER_FEC: u8 = 1 << 2;
const PEER_SESSION: u8 = 1 << 3;

/// What the peer's SETTINGS say about HTTP Datagrams and extended CONNECT, and whether the frame
/// has been read.
///
/// A live view, not a copy: the reader of the peer's control stream writes every part of it, and
/// every holder sees them change. The sessions in `tunnel::udp` hold one through their connection's
/// context.
#[derive(Clone, Debug)]
pub struct PeerSettings {
    /// Bitmask of the peer's advertised SETTINGS (`PEER_DATAGRAMS`, `PEER_CONNECT_PROTOCOL`,
    /// `PEER_FEC`, `PEER_SESSION`), shared with [`Shared::peer_flags`].
    flags: Arc<AtomicU8>,
    /// True once the peer's SETTINGS frame has been read, whatever it said.
    read: watch::Receiver<bool>,
    /// When [`Self::read`] stops waiting: [`PEER_SETTINGS_WAIT`] after the handshake.
    wait_until: tokio::time::Instant,
}

impl PeerSettings {
    /// Whether the peer advertised `SETTINGS_H3_DATAGRAM = 1`.
    ///
    /// RFC 9297 §2.1.1 forbids sending HTTP Datagrams before this is true:
    ///
    //= https://www.rfc-editor.org/rfc/rfc9297#section-2.1.1
    //# QUIC DATAGRAM frames MUST NOT be sent until the SETTINGS_H3_DATAGRAM
    //# setting has been both sent and received with a value of 1.
    ///
    /// Until the peer's SETTINGS have been read it is `false`, which is the safe direction to be
    /// wrong in. One atomic load, because a session asks for every packet.
    pub(crate) fn datagrams(&self) -> bool {
        self.flags.load(Ordering::Acquire) & PEER_DATAGRAMS != 0
    }

    /// Whether the peer advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.
    ///
    /// Only a server sends this setting, so only the client half reads it. A client may send an
    /// extended CONNECT only once it is true:
    ///
    //= https://www.rfc-editor.org/rfc/rfc8441#section-3
    //# Upon receipt of SETTINGS_ENABLE_CONNECT_PROTOCOL with a value of 1, a
    //# client MAY use the Extended CONNECT as defined in this document when
    //# creating new streams.
    ///
    /// RFC 9220 §3 applies that rule to HTTP/3: "The semantics of the pseudo-header fields and
    /// setting are identical to those in HTTP/2 as defined in \[RFC8441\]."
    ///
    /// Until the peer's SETTINGS have been read it is `false`, as [`Self::datagrams`] is.
    pub(crate) fn connect_protocol(&self) -> bool {
        self.flags.load(Ordering::Acquire) & PEER_CONNECT_PROTOCOL != 0
    }

    /// Whether the peer advertised our own `SETTING_VOLTO_FEC = 1` (`super::settings`): it takes
    /// forward error correction (D150). Until the peer's SETTINGS have been read it is `false`.
    pub(crate) fn fec(&self) -> bool {
        self.flags.load(Ordering::Acquire) & PEER_FEC != 0
    }

    /// Whether the peer advertised our own `SETTING_VOLTO_SESSION = 1` (`super::settings`): it
    /// negotiates connection-level session authentication and RFC 9114 §4.4 response order (D139).
    /// Until the peer's SETTINGS have been read it is `false`.
    pub(crate) fn session_auth(&self) -> bool {
        self.flags.load(Ordering::Acquire) & PEER_SESSION != 0
    }

    /// Whether the peer's SETTINGS frame has already been read, without waiting.
    pub(crate) fn is_read(&self) -> bool {
        *self.read.borrow()
    }

    /// Waits until the peer's SETTINGS frame has been read, or until the connection's bound on that
    /// wait has passed, whichever comes first.
    ///
    /// The server's bound is [`PEER_SETTINGS_WAIT`] after the handshake. The client's is one idle
    /// timeout after its handshake.
    ///
    /// The client waits longer because it has no way around a missing frame. A server without the
    /// client's SETTINGS can still serve a session, with capsules on the request stream. A client
    /// without the server's SETTINGS cannot send an extended CONNECT at all
    /// ([`super::client::ClientConnection::extended_connect`]). So the client waits as long as this
    /// layer waits for anything the peer must send (`Handle::idle`). That is also enough time for a
    /// lost packet that carried the frame to be sent again.
    ///
    /// Returns at once when either has already happened. It reports nothing: the caller reads
    /// [`Self::datagrams`] afterwards, which says `false` for SETTINGS that did not come in time
    /// just as it does for SETTINGS that do not allow datagrams, and the caller acts the same on
    /// both.
    pub(crate) async fn read(&self) {
        let mut read = self.read.clone();
        // An error means the sender was dropped. At a server that means the connection is gone, and
        // the caller finds that out from the stream it is about to write to. At a client the sender
        // lives as long as the `ClientConnection`, so `extended_connect` waits on the connection's
        // end beside this.
        let _ = tokio::time::timeout_at(self.wait_until, read.wait_for(|read| *read)).await;
    }

    /// A view for tests that build a context without an HTTP/3 connection: the SETTINGS count as
    /// read, with `datagrams` as what they said.
    #[cfg(test)]
    pub(crate) fn for_tests(datagrams: bool) -> Self {
        Self::for_tests_with(datagrams, false)
    }

    /// [`Self::for_tests`] with an explicit `session_auth` bit for tests of connection-level
    /// session authentication and RFC 9114 §4.4 response order.
    #[cfg(test)]
    pub(crate) fn for_tests_with(datagrams: bool, session: bool) -> Self {
        let (_, read) = watch::channel(true);
        let mut flags = 0;
        if datagrams {
            flags |= PEER_DATAGRAMS;
        }
        if session {
            flags |= PEER_SESSION;
        }
        Self {
            flags: Arc::new(AtomicU8::new(flags)),
            read,
            wait_until: tokio::time::Instant::now(),
        }
    }

    /// A view for tests of a connection whose peer SETTINGS frame has not arrived yet and whose
    /// [`Self::read`] wait stays pending for `wait` while the returned sender is held.
    #[cfg(test)]
    pub(crate) fn unread_for_tests(wait: Duration) -> (Self, watch::Sender<bool>) {
        let (tx, read) = watch::channel(false);
        (
            Self {
                flags: Arc::new(AtomicU8::new(0)),
                read,
                wait_until: tokio::time::Instant::now() + wait,
            },
            tx,
        )
    }

    /// Whether the peer's SETTINGS frame has been read, without waiting, for the tests of the
    /// control stream's reader.
    #[cfg(test)]
    pub(super) fn has_been_read(&self) -> bool {
        self.is_read()
    }
}

/// Connection state that outlives any one stream or task.
#[derive(Default)]
pub(crate) struct Shared {
    /// Which end of the connection this endpoint is. The default is the server.
    pub(super) role: Role,
    /// Private extensions this endpoint sends in its SETTINGS frame (`super::settings`).
    pub(super) extensions: Extensions,
    /// Bitmask of the peer's advertised SETTINGS (`PEER_DATAGRAMS`, `PEER_CONNECT_PROTOCOL`,
    /// `PEER_FEC`, `PEER_SESSION`). Its own `Arc` because every [`PeerSettings`] holds it; written
    /// once on SETTINGS arrival so readers never observe a half-published frame.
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
    /// Whether the peer's SETTINGS frame has been read, whatever it said.
    ///
    /// A watch and not a second flag, because a request waits on it ([`PeerSettings::read`]).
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
        let mut flags = 0;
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
        // After the flags, so a request this wakes reads them as the frame set them.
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

        ConnectionError::Local(stored)
    }

    /// Translates a [`StreamError`] whose connection error is `LocallyClosed` through
    /// [`Self::interpret`] so a recorded local violation or server close is never reported as a
    /// generic transport close.
    pub(super) fn interpret_stream(&self, error: StreamError) -> StreamError {
        match error {
            StreamError::Connection(ConnectionError::Transport(
                quicapi::ConnectionError::LocallyClosed,
            )) => StreamError::Connection(self.interpret(quicapi::ConnectionError::LocallyClosed)),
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
            reason.to_owned()
        } else {
            stored.to_string()
        };
        self.quic.close(varint(stored.code()), text.as_bytes());

        (ConnectionError::Local(stored), first)
    }

    /// Interprets a QUIC connection failure, restoring our own reason if the connection ended
    /// because [`Self::fail`] closed it.
    pub(super) fn interpret(&self, error: quicapi::ConnectionError) -> ConnectionError {
        match (&error, self.shared.local_error.get()) {
            (quicapi::ConnectionError::LocallyClosed, Some(violation)) => {
                ConnectionError::Local(violation.clone())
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
        let mut preface = BytesMut::with_capacity(settings.len() + 2 * VARINT_MAX_LEN);
        put_varint(&mut preface, STREAM_CONTROL);
        frame::put_header(&mut preface, frame::SETTINGS, len_u64(settings.len()));
        preface.extend_from_slice(&settings);

        let control = self.open_with(&preface).await?;

        // The QPACK streams carry their type and nothing after it.
        let typed = |stream_type| {
            let mut header = BytesMut::with_capacity(varint_len(stream_type));
            put_varint(&mut header, stream_type);
            header
        };
        let encoder = self.open_with(&typed(STREAM_QPACK_ENCODER)).await?;
        let decoder = self.open_with(&typed(STREAM_QPACK_DECODER)).await?;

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

/// What both halves of an HTTP/3 connection hold once the handshake is done.
///
/// [`super::connection::Connection`] and [`super::client::ClientConnection`] are each this, with
/// what only their half needs beside it. Its `Drop` is the one close of either.
pub(super) struct Established {
    pub(super) handle: Handle,
    /// This endpoint's control stream. The server half writes GOAWAY on it; the client half writes
    /// nothing after SETTINGS.
    pub(super) control: quicapi::SendStream,
    /// The QPACK encoder and decoder streams.
    ///
    /// Never written to again, and never dropped before the connection is: dropping a
    /// [`quinn::SendStream`] finishes it, and RFC 9204 §4.2 makes the closure of either stream a
    /// connection error at the peer. A STOP_SENDING on either is seen by [`stop_requested`].
    _qpack: [quicapi::SendStream; 2],
    /// The task reading the peer's unidirectional streams, and on the client half also refusing the
    /// server's bidirectional streams ([`Established::start`]).
    peer: JoinHandle<()>,
    /// The task routing the peer's HTTP Datagrams ([`route_datagrams`]).
    datagrams: JoinHandle<()>,
    /// When a wait for the peer's SETTINGS ends ([`PeerSettings::read`]).
    settings_wait_until: tokio::time::Instant,
}

impl Established {
    /// The handshake as `role` ([`Handle::start`]), then the two tasks that serve the peer for the
    /// life of the connection.
    ///
    /// One is [`route_datagrams`], the same for both halves. The other, for the server half, is
    /// [`serve_peer`] over this endpoint's three critical streams, and nothing else. For the client
    /// half it runs [`refuse_server_streams`] beside `serve_peer`, and ends when either of the two
    /// ends. Each of the two tasks ends on its own when the connection ends, and `Drop` aborts
    /// both.
    ///
    /// `settings_wait_until` is when a wait for the peer's SETTINGS ends, which each half chooses
    /// for itself. `extensions` selects the private volto settings advertised in SETTINGS.
    pub(super) async fn start(
        quic: quicapi::Connection,
        within: Duration,
        send_window: u64,
        dropped_datagrams: Arc<DatagramDrops>,
        role: Role,
        extensions: Extensions,
        settings_wait_until: tokio::time::Instant,
    ) -> Result<Self, ConnectionError> {
        let (handle, [control, encoder, decoder]) = Handle::start(
            quic,
            within,
            send_window,
            dropped_datagrams,
            role,
            extensions,
        )
        .await?;

        let stopped = stop_requested(control.stopped(), encoder.stopped(), decoder.stopped());
        let peer = match role {
            Role::Server => tokio::spawn(guarded(
                handle.clone(),
                "serve_peer",
                serve_peer(handle.clone(), stopped),
            )),
            Role::Client => tokio::spawn(guarded(handle.clone(), "serve_peer", {
                let handle = handle.clone();
                async move {
                    // Both end only with the connection, so whichever ends first ends the task.
                    tokio::select! {
                        () = serve_peer(handle.clone(), stopped) => {}
                        () = refuse_server_streams(handle) => {}
                    }
                }
            })),
        };

        let datagrams = tokio::spawn(guarded(
            handle.clone(),
            "route_datagrams",
            route_datagrams(handle.clone()),
        ));

        Ok(Self {
            handle,
            control,
            _qpack: [encoder, decoder],
            peer,
            datagrams,
            settings_wait_until,
        })
    }

    /// A live view of the peer's SETTINGS, whose [`PeerSettings::read`] waits until
    /// `settings_wait_until` at the latest.
    pub(super) fn peer_settings(&self) -> PeerSettings {
        self.handle.shared.peer_settings(self.settings_wait_until)
    }
}

/// What the CONNECTION_CLOSE of a connection a panic ended says to the peer: no detail of the
/// fault.
const PANIC_REASON: &str = "an internal error";

/// Runs `task`, one of the tasks that serve the connection of `handle` for its life, and closes the
/// connection with H3_INTERNAL_ERROR if it panics.
///
/// Without this a panic would end the task alone, and nothing joins these tasks: `Established`
/// only aborts them. The connection would stay open without the reader of the peer's control and
/// QPACK streams, or of its HTTP Datagrams. So the panic ends the connection, with one error line
/// that names `task`. The panic hook has already printed the panic's message and place. The line
/// is written only when this call stored the connection's record of why it closed
/// (`Shared::record`), so a connection gets at most one, however many of its tasks panic, and none
/// when it had already been closed for another reason, an equal one among them.
///
/// `AssertUnwindSafe`: after a panic `task` is dropped and never polled again. No allocation: the
/// future is pinned in this one.
/// Process-wide sampler for HTTP/3 connection-task panics (`7dbwuq34`), which can fire before
/// authentication where `crate::subscriber`'s budget does not rate-limit `ERROR` lines (D97).
static H3_PANICS: crate::logfmt::Sampler = crate::logfmt::Sampler::new();

/// Runs `future` as a connection task, closing the connection and logging `7dbwuq34` through
/// [`H3_PANICS`] if it panics.
pub(super) async fn guarded(handle: Handle, task: &'static str, future: impl Future<Output = ()>) {
    guarded_with(handle, task, &H3_PANICS, future).await;
}

/// [`guarded`] parameterized over its [`crate::logfmt::Sampler`] so unit tests do not collide on
/// the process-wide counter.
async fn guarded_with(
    handle: Handle,
    task: &'static str,
    sampler: &crate::logfmt::Sampler,
    future: impl Future<Output = ()>,
) {
    let mut future = std::pin::pin!(future);
    let finished = std::future::poll_fn(|cx| {
        match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(())) => Poll::Ready(true),
            Err(_) => Poll::Ready(false),
        }
    })
    .await;
    if finished {
        return;
    }
    let (_, first) = handle.close_recording(Code::H3_INTERNAL_ERROR, PANIC_REASON);
    if first && let Some(panics) = sampler.record() {
        error!(
            log_id = "7dbwuq34",
            remote = %handle.quic.remote_address(),
            task,
            panics,
            "a task serving the HTTP/3 connection stopped on a panic; closing the connection"
        );
    }
}

#[cfg(test)]
impl Established {
    /// A connection on `handle` with `streams` as this endpoint's control and QPACK streams, no
    /// tasks serving the peer, and no wait for its SETTINGS, for the tests that need no handshake.
    pub(super) fn for_tests(handle: Handle, streams: [quicapi::SendStream; 3]) -> Self {
        let [control, encoder, decoder] = streams;
        Self {
            handle,
            control,
            _qpack: [encoder, decoder],
            peer: tokio::spawn(async {}),
            datagrams: tokio::spawn(async {}),
            settings_wait_until: tokio::time::Instant::now(),
        }
    }
}

impl Drop for Established {
    /// Closes the QUIC connection and stops reading the peer's streams and datagrams.
    ///
    /// H3_NO_ERROR is RFC 9114 §8.1's code for when "the connection or stream needs to be closed,
    /// but there is no error to signal". The reason phrase names the end that closed.
    /// `quic/close.rs` depends on this happening: it is why `quinn::Connection::close_reason()`
    /// cannot be used to grade a connection's closing log line, and why the error *value* returned
    /// by `conn::handle` is graded instead.
    ///
    /// It also lets go of the datagrams held for sessions that never claimed them, and counts them,
    /// here rather than when the last handle goes: `quic/close.rs` writes the closing line, with
    /// the drop count, right after this, while aborted request tasks may still hold a handle.
    fn drop(&mut self) {
        let reason: &[u8] = match self.handle.shared.role {
            Role::Server => b"connection closed by the server",
            Role::Client => b"connection closed by the client",
        };
        self.handle.quic.close(varint(Code::H3_NO_ERROR), reason);
        self.peer.abort();
        self.datagrams.abort();
        self.handle.shared.router.close_routes();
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

    /// A panic in a task that serves the connection closes the connection with H3_INTERNAL_ERROR,
    /// which the peer reads and the connection's own error reports; a task that ends without a
    /// panic closes nothing.
    #[tokio::test]
    async fn a_panic_in_a_task_serving_the_connection_closes_it() {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        let handle = Handle::for_tests(server);
        static TEST_SAMPLER: crate::logfmt::Sampler = crate::logfmt::Sampler::new();

        tokio::spawn(guarded_with(
            handle.clone(),
            "a task that ends",
            &TEST_SAMPLER,
            async {},
        ))
        .await
        .expect("the task ends");
        assert!(handle.quic.close_reason().is_none());

        let task = tokio::spawn(guarded_with(
            handle.clone(),
            "a task that panics",
            &TEST_SAMPLER,
            async {
                panic!("the test's panic in a connection task");
            },
        ));
        assert!(task.await.is_ok(), "the panic is caught inside the task");

        let ConnectionError::Local(reported) =
            handle.interpret(quicapi::ConnectionError::LocallyClosed)
        else {
            panic!("the connection was closed by this endpoint");
        };
        assert_eq!(reported.code(), Code::H3_INTERNAL_ERROR, "{reported}");

        let closed = tokio::time::timeout(Duration::from_secs(5), client.closed())
            .await
            .expect("the client must see the close");
        let quicapi::ConnectionError::ApplicationClosed(close) = closed else {
            panic!("expected an application close, got {closed}");
        };
        assert_eq!(close.error_code.into_inner(), 0x102);
        assert_eq!(&close.reason[..], PANIC_REASON.as_bytes());
    }

    /// The panic line is written once a connection: by the first of two panicking tasks, and by
    /// neither task when the connection was already closed with the same code and text, as the
    /// server's close after a controller panic closes it. Equal records are told apart by which
    /// call stored one, not by their value.
    #[tokio::test]
    async fn a_connection_gets_one_panic_line_however_many_of_its_tasks_panic() {
        fn panics_once(handle: &Handle, sampler: &crate::logfmt::Sampler) {
            let mut task = std::pin::pin!(guarded_with(
                handle.clone(),
                "a task that panics",
                sampler,
                async {
                    panic!("the test's panic in a connection task");
                },
            ));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(
                task.as_mut().poll(&mut cx).is_ready(),
                "the panic is caught"
            );
        }

        let (_client, server) = crate::quic::tests::default_loopback_pair().await;
        let handle = Handle::for_tests(server);
        let sampler = crate::logfmt::Sampler::new();
        let logged = crate::logfmt::captured("volto=error", || {
            panics_once(&handle, &sampler);
            panics_once(&handle, &sampler);
        });
        assert_eq!(logged.matches("7dbwuq34").count(), 1, "{logged}");

        let (_client, server) = crate::quic::tests::default_loopback_pair().await;
        let handle = Handle::for_tests(server);
        let sampler = crate::logfmt::Sampler::new();
        handle.close_for(Code::H3_INTERNAL_ERROR, PANIC_REASON);
        let logged = crate::logfmt::captured("volto=error", || panics_once(&handle, &sampler));
        assert!(!logged.contains("7dbwuq34"), "{logged}");
    }

    /// Across connections, `7dbwuq34` is sampled on powers of two (`panics=1`, `panics=2`, with
    /// count 3 suppressed).
    #[tokio::test]
    async fn panic_lines_across_connections_are_sampled_by_powers_of_two() {
        let sampler = crate::logfmt::Sampler::new();
        let mut handles = Vec::new();
        for _ in 0..3 {
            let (_client, server) = crate::quic::tests::default_loopback_pair().await;
            handles.push(Handle::for_tests(server));
        }

        let logged = crate::logfmt::captured("volto=error", || {
            for handle in &handles {
                let mut task = std::pin::pin!(guarded_with(
                    handle.clone(),
                    "a task that panics",
                    &sampler,
                    async {
                        panic!("the test's panic in a connection task");
                    },
                ));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(task.as_mut().poll(&mut cx).is_ready());
            }
        });
        assert_eq!(logged.matches("7dbwuq34").count(), 2, "{logged}");
        assert!(logged.contains("panics=1"), "{logged}");
        assert!(logged.contains("panics=2"), "{logged}");
        assert!(!logged.contains("panics=3"), "{logged}");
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
}
