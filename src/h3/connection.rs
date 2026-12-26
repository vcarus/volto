//! One server-side HTTP/3 connection: SETTINGS, the control stream, GOAWAY.
//!
//! The connection's state, the handshake and the handle every stream holds are shared with the
//! client half (`super::client`) and live in `super::handle`. The two tasks that serve the peer's
//! unidirectional streams and its datagrams are shared too, and live in `super::control`. The few
//! places where a rule depends on which end this is read `Role` from the connection's shared state.
//!
//! # Shape
//!
//! A connection is four things:
//!
//! * the three unidirectional streams this endpoint opens and then holds open for its lifetime:
//!   control, QPACK encoder, QPACK decoder;
//! * a background task that serves the peer's unidirectional streams, its control stream among
//!   them, and that watches this endpoint's three streams for a STOP_SENDING;
//! * a background task that routes the peer's HTTP Datagrams;
//! * [`Connection::accept`], which hands request streams to the caller.
//!
//! The first background task reads the peer's control stream on its own, so the flag the sessions
//! hold (`Connection::peer_settings`) changes when SETTINGS is read.
//!
//! A request can still be served before that reader has run, although the peer sent its SETTINGS
//! first: the request has a task of its own, and nothing orders the two. A CONNECT-UDP session set
//! up in that window would send its first answers as capsules to a peer that asked for datagrams.
//! So a session waits for the frame to be read before it is set up, within a bound that starts at
//! the handshake (`PeerSettings::read`, [`PEER_SETTINGS_WAIT`], D119).
//!
//! # HTTP Datagrams
//!
//! The second background task routes the peer's HTTP Datagrams (RFC 9297) in this layer, because
//! what a datagram names is a request stream: the first varint of its payload is a Quarter Stream
//! ID, which is a request stream's id divided by four. A session claims one by asking its stream
//! for a [`DatagramReceiver`] ([`Stream::datagrams`](super::stream::Stream::datagrams)) and holds
//! the claim for exactly as long as it holds the receiver. So a stream that ends, on any path,
//! removes its routing entry, and no code has to deregister it (D79).
//!
//! A datagram can arrive before its session has claimed it: a client may send the first payload in
//! the same flight as the request, and the request still has to be decoded and authenticated. Such
//! a datagram is held, a few per connection, and handed to the session if it claims its Quarter
//! Stream ID within a fraction of a second ([`EARLY_DATAGRAMS`], [`EARLY_DATAGRAM_HOLD`], D114).
//!
//! # How a connection error is signalled
//!
//! RFC 9114 §8 defines an HTTP/3 connection error as a QUIC CONNECTION_CLOSE carrying the HTTP/3
//! error code, which is what [`quinn::Connection::close`] sends. So there is no error to propagate
//! between tasks, because closing the connection makes every operation on it fail on its own. Only
//! the *reason* has to be passed on, because quinn replaces it with "closed locally". It is
//! recorded when the connection is closed and read back by [`Connection::accept`].

use std::sync::Arc;
use std::time::Duration;

use bytes::BufMut;
use tracing::debug;

use crate::quicapi;
use crate::varint::{VARINT_MAX_LEN, len_u64, put_varint, varint_len};

use super::error::{Code, ConnectionError};
use super::frame;
pub use super::handle::PeerSettings;
use super::handle::{Established, Handle, Role};
pub use super::router::{
    DatagramDrops, DatagramReceiver, DropCounts, EARLY_DATAGRAM_HOLD, EARLY_DATAGRAMS,
    INBOUND_QUEUE_DEPTH,
};
use super::settings::Extensions;
use super::stream::Resolver;
use super::varint;

/// The distance between consecutive client-initiated bidirectional stream ids.
///
/// RFC 9000 §2.1: the two least significant bits of a stream id encode its initiator and
/// directionality, so each kind of stream is numbered in fours.
const REQUEST_STREAM_STEP: u64 = 4;

/// How long after the handshake a request that needs the peer's SETTINGS waits for them to be read
/// (`PeerSettings::read`, D119).
///
/// The wait is for a frame the peer has to send before anything else:
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
//# Each side MUST initiate a single control stream at the beginning of
//# the connection and send its SETTINGS frame as the first frame on this
//# stream.
///
/// So in the usual case the frame is already here, or in the same flight as the request, and the
/// wait ends as soon as this endpoint's reader of the control stream has run. The bound is for the
/// two other cases. A peer that sends no SETTINGS must not hold a request for good. And when the
/// packet that carried the frame was lost, the request is served without it after the bound.
///
/// The figure is our own choice. It is the one RFC 9002 §6.2.2 gives for a round trip that has not
/// been measured, quoted on [`EARLY_DATAGRAM_HOLD`], which bounds the mirror case of a datagram
/// that arrives ahead of its session.
///
/// The bound runs from the handshake and not from the request, because the beginning of the
/// connection is when the frame is due. A request that arrives later than this after the handshake
/// does not wait at all, so a peer that never sends SETTINGS pays the wait once per connection and
/// not once per session.
pub const PEER_SETTINGS_WAIT: Duration = Duration::from_millis(333);

/// Wakes the task that drives one connection's QUIC state; see [`Connection::driver_waker`].
pub struct DriverWaker(Handle);

impl DriverWaker {
    /// Makes quinn run the connection's driver once, which reads the congestion window. Nothing
    /// the peer can see is queued by the call.
    pub fn wake(&self) {
        super::answers::wake_driver(&self.0);
    }
}

/// Ends one connection from a task that must not hold the connection itself; see
/// `ClientConnection::closer`.
pub struct Closer(pub(super) Handle);

impl Closer {
    /// `Connection::close_internal`, for the connection this was taken from.
    pub fn close_internal(&self, reason: &'static str) -> ConnectionError {
        self.0.close_for(Code::H3_INTERNAL_ERROR, reason)
    }

    /// [`DriverWaker::wake`], for the connection this was taken from.
    pub fn wake_driver(&self) {
        super::answers::wake_driver(&self.0);
    }
}

/// Pure GOAWAY request-stream admission state machine (RFC 9114 §5.2).
///
/// Tracks the highest accepted client request stream id and the GOAWAY boundary sent on the
/// control stream. Extracted so [`Connection`] and the exhaustive BFS model check execute the
/// exact same transition logic (D169).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct RequestAdmission {
    /// The highest request stream id handed to the caller.
    last_accepted: Option<u64>,
    /// The identifier sent in GOAWAY, once [`Connection::shutdown`] has sent one.
    going_away: Option<u64>,
}

impl RequestAdmission {
    /// Admits request stream `id` when it precedes any sent GOAWAY identifier, recording the
    /// highest accepted id; returns `false` without mutating state when `id` must be rejected.
    fn accept(&mut self, id: u64) -> bool {
        if self
            .going_away
            .is_some_and(|first_rejected| id >= first_rejected)
        {
            return false;
        }
        self.last_accepted = Some(self.last_accepted.map_or(id, |prev| prev.max(id)));
        true
    }

    /// Computes and records the next non-increasing GOAWAY identifier (RFC 9114 §5.2).
    fn shutdown(&mut self) -> u64 {
        let next = next_request_id(self.last_accepted);
        let identifier = self.going_away.map_or(next, |sent| sent.min(next));
        self.going_away = Some(identifier);
        identifier
    }
}

/// An accepted HTTP/3 connection.
pub struct Connection {
    /// What both halves hold. Its control stream is kept for the GOAWAY that ends the connection,
    /// and a request stops waiting for the peer's SETTINGS [`PEER_SETTINGS_WAIT`] after
    /// [`Self::handshake`] began.
    core: Established,
    /// Highest accepted request stream id and active GOAWAY boundary.
    admission: RequestAdmission,
}

impl Connection {
    /// Performs the HTTP/3 handshake on an established QUIC connection.
    ///
    /// The SETTINGS this sends are not a preference but a requirement: Surge validates
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` and `SETTINGS_H3_DATAGRAM` during setup and disconnects
    /// if either is missing.
    ///
    /// The two QPACK streams are opened even though RFC 9204 §4.2 permits omitting them ("An
    /// endpoint MAY avoid creating an encoder stream if it will not be used"). Nothing is ever
    /// written to them. They are opened because every deployed stack opens them, and this server
    /// exists to interoperate with one particular client.
    ///
    /// # The deadline
    ///
    /// `within` bounds all of that, because the peer decides whether three unidirectional streams
    /// can be opened. Transport parameters that allow fewer than three of them, or no data on them,
    /// would otherwise hold a `max_connections` slot for as long as the peer keeps the socket open.
    /// The caller passes one idle timeout; `Handle::idle` says why the QUIC idle timeout alone does
    /// not end the wait.
    ///
    /// `dropped_datagrams` is where this connection counts every inbound HTTP Datagram it drops
    /// rather than delivers, by kind. The caller supplies it and keeps a clone, because the counts
    /// are read for the connection's closing log line, which is written after everything
    /// constructed here is gone.
    ///
    /// `send_window` is the send window the transport gave the connection. It is the value the
    /// window returns to after an answer has been written in the room above it (D136).
    ///
    /// With `fec` the SETTINGS also carry our own `SETTING_VOLTO_FEC = 1` (`super::settings`), and
    /// are otherwise the same bytes.
    pub async fn handshake(
        quic: quicapi::Connection,
        within: Duration,
        send_window: u64,
        dropped_datagrams: Arc<DatagramDrops>,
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

    /// [`Self::handshake`] with explicit private [`Extensions`] in this server's SETTINGS frame.
    pub async fn handshake_with(
        quic: quicapi::Connection,
        within: Duration,
        send_window: u64,
        dropped_datagrams: Arc<DatagramDrops>,
        extensions: Extensions,
    ) -> Result<Self, ConnectionError> {
        // The peer's SETTINGS are due from here on: its handshake was over before this endpoint's
        // was.
        let settings_wait_until =
            saturating_add_instant(tokio::time::Instant::now(), PEER_SETTINGS_WAIT);

        let core = Established::start(
            quic,
            within,
            send_window,
            dropped_datagrams,
            Role::Server,
            extensions,
            settings_wait_until,
        )
        .await?;

        Ok(Self {
            core,
            admission: RequestAdmission::default(),
        })
    }

    /// A live view of the peer's SETTINGS: whether they allow HTTP Datagrams, and whether they have
    /// been read yet.
    ///
    /// A CONNECT-UDP session falls back to capsules on the request stream while
    /// [`PeerSettings::datagrams`] is false. The view is handed out rather than sampled, for the
    /// reason the module documentation gives.
    pub(crate) fn peer_settings(&self) -> PeerSettings {
        self.core.peer_settings()
    }

    /// A handle that wakes the task driving this connection's QUIC state, for the congestion
    /// controller's watch of a silence (`congestion::silence`). It holds the connection open no
    /// longer than its holder does.
    pub fn driver_waker(&self) -> DriverWaker {
        DriverWaker(self.core.handle.clone())
    }

    /// Waits for the next request stream.
    ///
    /// Cancel-safe: [`quinn::Connection::accept_bi`] leaves an unaccepted stream queued, so a
    /// caller may poll this inside a `select!`.
    ///
    /// There is no "the peer will send no further requests" outcome. Only a GOAWAY from the client
    /// could mean that, and it promises nothing about the requests already in flight, so reporting
    /// it would invite the caller to drop the connection and cut those requests off mid-tunnel. A
    /// connection therefore ends when the peer closes it or the idle timeout fires, both of which
    /// arrive here as `Err`.
    pub async fn accept(&mut self) -> Result<Resolver, ConnectionError> {
        loop {
            let (send, recv) = self
                .core
                .handle
                .quic
                .accept_bi()
                .await
                .map_err(|error| self.core.handle.interpret(error))?;

            let id = u64::from(send.id());

            //= https://www.rfc-editor.org/rfc/rfc9114#section-5.2
            //# Requests or pushes with the indicated identifier or greater are
            //# rejected (Section 4.1.1) by the sender of the GOAWAY.

            //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1.1
            //# When the server cancels a request without performing any
            //# application processing, the request is considered "rejected".
            //# The server SHOULD abort its response stream with the error code
            //# H3_REQUEST_REJECTED.
            if !self.admission.accept(id) {
                let (mut send, mut recv) = (send, recv);
                let _ = send.reset(varint(Code::H3_REQUEST_REJECTED));
                let _ = recv.stop(varint(Code::H3_REQUEST_REJECTED));
                debug!(
                    stream_id = id,
                    "rejecting a request that arrived after GOAWAY"
                );
                continue;
            }

            return Ok(Resolver::new(self.core.handle.clone(), send, recv));
        }
    }

    /// Starts a graceful shutdown by sending GOAWAY (RFC 9114 §5.2).
    ///
    /// The identifier is the *first* request this connection will not serve: four past the last one
    /// accepted, or zero if none was. So everything already in flight is untouched and the client
    /// knows to take new work elsewhere. Requests arriving past it are rejected in [`Self::accept`]
    /// with H3_REQUEST_REJECTED, the code a client may safely retry on.
    ///
    /// It awaits the GOAWAY write, which the peer's flow control on the control stream can hold, so
    /// a caller bounds it. It is not cancel-safe: the identifier is recorded before the write, so a
    /// cancelled call still rejects later requests the peer may never have been told about, and may
    /// leave part of the frame on the control stream. Both are tolerable, because
    /// H3_REQUEST_REJECTED is safe to retry and nothing writes to the control stream again. The
    /// connection stays usable afterwards, and the caller decides when the existing tunnels are
    /// done.
    pub async fn shutdown(&mut self) -> Result<(), ConnectionError> {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-5.2
        //# An endpoint MAY send multiple GOAWAY frames indicating different
        //# identifiers, but the identifier in each frame MUST NOT be greater
        //# than the identifier in any previous frame, since clients might
        //# already have retried unprocessed requests on another HTTP
        //# connection.
        let identifier = self.admission.shutdown();

        let (goaway, len) = encode_goaway(identifier);

        // Written before the answer is judged, so the borrow of `self.core.control` is over by the
        // time `self.core.handle` is asked what a failure means.
        let written = self
            .core
            .control
            .lock()
            .await
            .write_all(&goaway[..len])
            .await;
        written.map_err(|error| self.core.handle.critical_write(error))
    }

    /// Ends the connection because this endpoint is done with it, not because anything went wrong.
    ///
    /// The counterpart of the violation close. It uses the same mechanism (RFC 9114 §8 makes a
    /// CONNECTION_CLOSE carrying an HTTP/3 code *be* the connection error) with the code §8.1
    /// defines for having nothing to report:
    ///
    //= https://www.rfc-editor.org/rfc/rfc9114#section-8.1
    //# H3_NO_ERROR (0x0100):  No error.  This is used when the connection or
    //# stream needs to be closed, but there is no error to signal.
    ///
    /// `reason` reaches the peer in the CONNECTION_CLOSE frame and comes back in the returned
    /// error, which `quic::graded` grades as a routine ending rather than a fault. So the caller
    /// can `break` on it and the connection's closing line stays at the level an idle timeout gets.
    /// The error is returned rather than logged here to keep that grading in one place (D50).
    ///
    /// It is `Handle::close_for` with that code, so a violation recorded first is what goes on the
    /// wire and what is returned.
    pub(crate) fn close_quietly(&self, reason: &'static str) -> ConnectionError {
        self.core.handle.close_for(Code::H3_NO_ERROR, reason)
    }

    /// Ends the connection because something inside this endpoint failed, with H3_INTERNAL_ERROR,
    /// the code RFC 9114 §8.1 defines for that:
    ///
    //= https://www.rfc-editor.org/rfc/rfc9114#section-8.1
    //# H3_INTERNAL_ERROR (0x0102):  An internal error has occurred in the
    //# HTTP stack.
    ///
    /// `reason` reaches the peer in the CONNECTION_CLOSE frame, so it names no detail of the fault.
    /// It is `Handle::close_for` with that code, as [`Self::close_quietly`] is with its own.
    pub(crate) fn close_internal(&self, reason: &'static str) -> ConnectionError {
        self.core.handle.close_for(Code::H3_INTERNAL_ERROR, reason)
    }
}

/// Maximum encoded wire length of a GOAWAY frame: 1-byte type (`0x07`), 1-byte payload length
/// (`1..=8`), and an at-most 8-byte varint identifier.
const GOAWAY_MAX_LEN: usize = 2 + VARINT_MAX_LEN;
const _: () = assert!(frame::GOAWAY < 64 && VARINT_MAX_LEN < 64);

/// Encodes a GOAWAY frame (RFC 9114 §7.2.6) for `identifier` on the stack with zero heap
/// allocation, returning the buffer and the encoded byte length.
fn encode_goaway(identifier: u64) -> ([u8; GOAWAY_MAX_LEN], usize) {
    let mut buf = [0u8; GOAWAY_MAX_LEN];
    let mut cursor = &mut buf[..];
    frame::put_header(&mut cursor, frame::GOAWAY, len_u64(varint_len(identifier)));
    put_varint(&mut cursor, identifier);
    let len = GOAWAY_MAX_LEN - cursor.remaining_mut();
    (buf, len)
}

/// The stream id four past `last_accepted`, or zero if nothing was accepted.
///
/// The GOAWAY identifier this server sends: the first request it will not serve. Clamped to
/// [`crate::varint::VARINT_MAX`] because the sum is written as a QUIC varint and nothing above that
/// is representable. RFC 9000 §2.1 bounds a stream id by the same value, so no legitimate peer can
/// reach the clamp, and a saturating `u64::MAX` would be an assertion failure rather than a GOAWAY.
fn next_request_id(last_accepted: Option<u64>) -> u64 {
    last_accepted.map_or(0, |id| {
        id.saturating_add(REQUEST_STREAM_STEP)
            .min(crate::varint::VARINT_MAX)
    })
}

#[cfg(kani)]
mod kani_proofs {
    use super::{GOAWAY_MAX_LEN, REQUEST_STREAM_STEP, encode_goaway, frame, next_request_id};
    use crate::varint::{VARINT_MAX, peek_varint};

    /// Proves over symbolic `last_accepted: Option<u64>` and `identifier <= VARINT_MAX` that
    /// `next_request_id` is total, bounded by `VARINT_MAX`, returns `0` for `None`, returns
    /// `id + 4` when `id <= VARINT_MAX - 4`, and is monotone, and that stack-only `encode_goaway`
    /// emits a `3..=GOAWAY_MAX_LEN`-byte frame whose type, length, and decoded varint payload
    /// round-trip identically (D169). Kept inside `src/h3/` so HTTP/3 internals stay behind
    /// `src/h3api.rs` (D78).
    #[kani::proof]
    #[kani::unwind(10)]
    fn proof_h3_goaway_next_request_id_and_stack_encoding() {
        let last_accepted: Option<u64> = kani::any();
        let next = next_request_id(last_accepted);
        assert!(next <= VARINT_MAX);
        match last_accepted {
            None => assert_eq!(next, 0),
            Some(id) if id <= VARINT_MAX - REQUEST_STREAM_STEP => {
                assert_eq!(next, id + REQUEST_STREAM_STEP);
            }
            Some(_) => assert_eq!(next, VARINT_MAX),
        }

        let a: u64 = kani::any();
        let b: u64 = kani::any();
        kani::assume(a <= b);
        assert!(next_request_id(Some(a)) <= next_request_id(Some(b)));

        let identifier: u64 = kani::any();
        kani::assume(identifier <= VARINT_MAX);
        let (buf, len) = encode_goaway(identifier);
        assert!((3..=GOAWAY_MAX_LEN).contains(&len));
        assert_eq!(u64::from(buf[0]), frame::GOAWAY);
        assert_eq!(usize::from(buf[1]), len - 2);
        assert_eq!(peek_varint(&buf[2..len]), Some((identifier, len - 2)));
    }
}

/// Adds `delta` to `now`, clamping by halving `delta` on overflow so `overflow-checks = true`
/// never panics and a saturated deadline stays far in the future instead of firing at `now`.
fn saturating_add_instant(now: tokio::time::Instant, mut delta: Duration) -> tokio::time::Instant {
    if let Some(target) = now.checked_add(delta) {
        return target;
    }
    while !delta.is_zero() {
        delta /= 2;
        if let Some(target) = now.checked_add(delta) {
            return target;
        }
    }
    now
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod deadline_tests {
    use std::time::Duration;

    use super::{PEER_SETTINGS_WAIT, saturating_add_instant};

    #[test]
    fn settings_wait_deadline_saturates_duration_max_without_panicking() {
        let now = tokio::time::Instant::now();
        assert!(saturating_add_instant(now, Duration::MAX) > now);
        assert_eq!(
            saturating_add_instant(now, PEER_SETTINGS_WAIT),
            now.checked_add(PEER_SETTINGS_WAIT).unwrap()
        );
    }
}
