//! The routing of the peer's HTTP Datagrams (RFC 9297) to the request stream
//! each one names, and the hold for datagrams that arrive before their session
//! has claimed its Quarter Stream ID (D79, D114).
//!
//! This is the datagram surface a peer reaches before any request has
//! authenticated. The routing state and the methods that read and write it
//! are both here, in `Router`. The connection's shared state holds one.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::debug;

use crate::datagram;

use super::error::{Code, Violation};

/// Which way an inbound HTTP Datagram was dropped, and so which of [`Router`]'s
/// four samplers keeps its schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropKind {
    /// A Context ID this server has no extension for (RFC 9298 §5).
    UnknownContext,
    /// A Quarter Stream ID no session claims, including a held datagram whose
    /// session never claimed it in time.
    Unroutable,
    /// A session whose inbound queue was full.
    QueueFull,
    /// A datagram cut short of its Context ID.
    Malformed,
}

/// One connection's routing of inbound HTTP Datagrams: the routing table, the
/// hold, and the count of what was dropped.
///
/// The connection's shared state holds it in an `Arc`, and so does every
/// [`DatagramReceiver`], which takes its own entry out of the table when it is
/// dropped.
#[derive(Default)]
pub(super) struct Router {
    /// Where an inbound HTTP Datagram goes, and the datagrams held for a
    /// session that has not claimed its Quarter Stream ID yet.
    ///
    /// Both under one lock, so that "is this id claimed" and "hold this
    /// datagram" are one decision: a claim cannot happen between the router's
    /// lookup and its hold, which would leave the held datagram behind the
    /// claim that should have taken it.
    routes: Mutex<Routes>,
    /// Inbound HTTP Datagrams dropped instead of delivered, every [`DropKind`]
    /// at once. A datagram held for a session that never claimed it counts as
    /// [`DropKind::Unroutable`], when it is let go.
    ///
    /// RFC 9298 §5 and RFC 9297 §2.1 ask for silent drops, so this counter is
    /// the only trace they leave in production. It is read once, by the
    /// closing line in [`crate::quic`], which is written right after the
    /// `Connection` is dropped. This struct may still be alive then: a
    /// [`DatagramReceiver`] holds it, and a request task that was aborted may
    /// not have dropped its receiver yet. So the `Arc` is passed in by
    /// [`Connection::handshake`]'s caller, as that line's `tunnels` counter
    /// is, and the line reads the count without this struct.
    ///
    /// [`Connection::handshake`]: super::connection::Connection::handshake
    dropped_datagrams: Arc<AtomicU64>,
    /// How often each way of dropping has been reported, on a doubling
    /// schedule.
    ///
    /// One [`crate::logfmt::Sampler`] per [`DropKind`], so a flood of one shape
    /// cannot silence the first report of another.
    ///
    /// The closing line's `dropped_datagrams` is still the total across all
    /// four. These bound the debug lines, not the count.
    unknown_context_drops: crate::logfmt::Sampler,
    unroutable_drops: crate::logfmt::Sampler,
    queue_full_drops: crate::logfmt::Sampler,
    malformed_drops: crate::logfmt::Sampler,
}

impl Router {
    /// A router with nothing claimed and nothing held, which counts the
    /// datagrams it drops in `dropped_datagrams`.
    pub(super) fn new(dropped_datagrams: Arc<AtomicU64>) -> Self {
        Self {
            dropped_datagrams,
            ..Self::default()
        }
    }

    /// Claims `quarter_stream_id` for a session, or reports that it is taken,
    /// and says how many held datagrams the claim took.
    ///
    /// `None` means an entry already exists, which is a caller asking twice for
    /// one stream: the receiver was handed out once and a second one would
    /// deregister the first on drop. The map is the guard, so there is no
    /// separate flag to keep in step with it.
    ///
    /// The datagrams held for this Quarter Stream ID go into the new queue
    /// here, in the order they arrived, before the lock is released. So they
    /// are ahead of every datagram the router delivers after the claim. The
    /// count is for the debug line [`Handle::register_datagrams`] writes,
    /// which names the connection as well.
    ///
    /// The clock is passed in, so a test can step it. `now` is read only if
    /// something is held.
    ///
    /// [`Handle::register_datagrams`]: super::handle::Handle::register_datagrams
    pub(super) fn claim(
        self: &Arc<Self>,
        quarter_stream_id: u64,
        now: impl FnOnce() -> Instant,
    ) -> Option<(DatagramReceiver, usize)> {
        let (sink, inbound) = mpsc::channel(INBOUND_QUEUE_DEPTH);

        let mut routes = self.lock();
        match routes.sessions.entry(quarter_stream_id) {
            Entry::Occupied(_) => return None,
            Entry::Vacant(slot) => slot.insert(sink),
        };
        routes.claimed(quarter_stream_id);
        let (expired, released) = if routes.early.is_empty() {
            (Vec::new(), 0)
        } else {
            (routes.expire(now()), routes.release(quarter_stream_id))
        };
        drop(routes);

        self.count_expired(expired);
        Some((
            DatagramReceiver {
                router: Arc::clone(self),
                quarter_stream_id,
                inbound,
            },
            released,
        ))
    }

    /// [`Self::claim`] on the real clock, without the count, for the tests
    /// below.
    #[cfg(test)]
    fn register_datagrams(self: &Arc<Self>, quarter_stream_id: u64) -> Option<DatagramReceiver> {
        self.claim(quarter_stream_id, Instant::now)
            .map(|(inbound, _)| inbound)
    }

    /// Hands one decoded datagram to the session that claimed its Quarter
    /// Stream ID, holds it for a session that may be about to claim it, or
    /// drops it.
    ///
    /// Every outcome here is a drop rather than an error. RFC 9297 §2.1's two
    /// MUST-close conditions are about the Quarter Stream ID *field* and are
    /// settled before this is reached, by [`crate::datagram::decode`]; what is
    /// left is a well-formed datagram with nowhere to go, which happens
    /// routinely when a session closes with packets still in flight.
    fn deliver(&self, decoded: datagram::Datagram) {
        self.deliver_at(decoded, Instant::now);
    }

    /// [`Self::deliver`] with the clock passed in, so a test can step it.
    /// `now` is read only on the way into the hold.
    fn deliver_at(&self, decoded: datagram::Datagram, now: impl FnOnce() -> Instant) {
        if decoded.context_id != datagram::CONTEXT_ID_UDP_PAYLOAD {
            //= https://www.rfc-editor.org/rfc/rfc9298#section-5
            //# If an HTTP/3 Datagram that carries an unknown Context ID is
            //# received, the receiver SHALL either drop that datagram silently
            //# or buffer it temporarily (on the order of a round trip) while
            //# awaiting the registration of the corresponding Context ID.
            //
            // Two ways to comply and this is the first: we drop. RFC 9298 §4
            // reserves Context ID 0 for UDP payloads and leaves every non-zero
            // one to a future extension, and this proxy implements none, so
            // buffering would be holding packets for a registration that has no
            // way to arrive.
            self.count_drop(DropKind::UnknownContext, |drops| {
                debug!(
                    quarter_stream_id = decoded.quarter_stream_id,
                    context_id = decoded.context_id,
                    drops,
                    "dropping datagrams with an unknown context id; further ones are \
                     logged as the count doubles"
                )
            });
            return;
        }

        let quarter_stream_id = decoded.quarter_stream_id;

        // One lock for the lookup and, on a miss, the hold. `try_send` is
        // inside it too: it never waits, and sending inside the guard saves a
        // sender clone (two refcount bumps) on every datagram routed.
        let (routed, expired) = {
            let mut routes = self.lock();
            match routes.sessions.get(&quarter_stream_id) {
                Some(inbound) => {
                    let routed = if enqueue(inbound, decoded.payload) {
                        Routed::Queued
                    } else {
                        Routed::QueueFull
                    };
                    (routed, Vec::new())
                }
                None if routes.may_hold(quarter_stream_id) => {
                    //= https://www.rfc-editor.org/rfc/rfc9297#section-2.1
                    //# If an HTTP/3 Datagram is received and its Quarter Stream ID field
                    //# maps to a stream that has not yet been created, the receiver SHALL
                    //# either drop that datagram silently or buffer it temporarily (on the
                    //# order of a round trip) while awaiting the creation of the
                    //# corresponding stream.
                    //
                    // The second choice, bounded by `EARLY_DATAGRAMS` and
                    // `EARLY_DATAGRAM_HOLD`. Expired entries go first, so a
                    // full hold is full of datagrams that are still current.
                    let now = now();
                    let expired = routes.expire(now);
                    (
                        routes.hold(quarter_stream_id, &decoded.payload, now),
                        expired,
                    )
                }
                None => (Routed::Unroutable, Vec::new()),
            }
        };

        self.count_expired(expired);
        match routed {
            Routed::Queued | Routed::Held => {}
            Routed::Unroutable => self.count_unroutable(quarter_stream_id),
            // Never block the router on one slow session: dropping a UDP
            // packet is legitimate, stalling every other session is not.
            Routed::QueueFull => self.count_drop(DropKind::QueueFull, |drops| {
                debug!(
                    quarter_stream_id,
                    drops,
                    "dropping datagrams a session's full queue cannot take; further ones \
                     are logged as the count doubles"
                )
            }),
        }
    }

    /// Counts one dropped datagram, and lets its shape say so on the doubling
    /// schedule.
    ///
    /// The count is for the closing line in [`crate::quic`]. The reports are
    /// for a debug log, and each carries the running total of its own shape.
    /// Everything is `Relaxed` because nothing is published through either
    /// atomic: each is a single read-modify-write ordered against nothing else.
    fn count_drop(&self, kind: DropKind, report: impl FnOnce(u64)) {
        let sampler = match kind {
            DropKind::UnknownContext => &self.unknown_context_drops,
            DropKind::Unroutable => &self.unroutable_drops,
            DropKind::QueueFull => &self.queue_full_drops,
            DropKind::Malformed => &self.malformed_drops,
        };
        if let Some(drops) = sampler.record() {
            report(drops);
        }
        self.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one datagram for a Quarter Stream ID no session claims.
    fn count_unroutable(&self, quarter_stream_id: u64) {
        self.count_drop(DropKind::Unroutable, |drops| {
            debug!(
                quarter_stream_id,
                drops,
                "dropping datagrams for sessions that do not exist; further ones are \
                 logged as the count doubles"
            )
        });
    }

    /// Counts the held datagrams that were let go unclaimed, expired or
    /// dropped with the connection, after the lock that took them out of the
    /// hold is released.
    ///
    /// Each is a datagram whose session never claimed it, so each is the
    /// unroutable drop it would have been without the hold, only later.
    fn count_expired(&self, expired: impl IntoIterator<Item = Early>) {
        for early in expired {
            self.count_unroutable(early.quarter_stream_id);
        }
    }

    /// Lets go of every held datagram, and holds no more from now on.
    ///
    /// Called when the connection is dropped, so that nothing held outlives
    /// it and every held datagram is counted before the connection's closing
    /// line reads the count. After this a datagram with no session is dropped
    /// at once.
    pub(super) fn close_routes(&self) {
        let held = {
            let mut routes = self.lock();
            routes.closed = true;
            std::mem::take(&mut routes.early)
        };
        self.count_expired(held);
    }

    /// The routing table and the hold, with a poisoned lock treated as an
    /// ordinary one.
    ///
    /// A panic elsewhere in the process says nothing about the state behind
    /// this lock. Each step under it leaves a state the next holder can use:
    /// the claim is inserted before held datagrams are moved into it, so an
    /// interruption between the two leaves a held datagram that waits out its
    /// hold time like any other.
    fn lock(&self) -> std::sync::MutexGuard<'_, Routes> {
        self.routes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What [`Router::deliver`] did with one datagram of Context ID 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Routed {
    /// It is on its session's queue.
    Queued,
    /// Its session's queue was full.
    QueueFull,
    /// It is in the hold, waiting for its session to claim it.
    Held,
    /// No session claims it and none can still come to: dropped.
    Unroutable,
}

/// HTTP Datagrams held per connection for sessions that have not claimed their
/// Quarter Stream ID yet (D114).
///
/// A client may send the first payload of a tunnel in the same flight as the
/// CONNECT-UDP request (RFC 9298 §5 allows it), and the payload can reach the
/// router before the request has been decoded and authenticated. Without a
/// hold that payload is lost, and when it is a tunnelled QUIC Initial the
/// tunnelled handshake waits for its own retransmission, which is one second
/// at the start of a QUIC connection.
///
/// A client's first flight is one tunnelled Initial per tunnel, two when a
/// post-quantum key share does not fit in one, and a client may open a few
/// tunnels at once. Eight covers four tunnels opened together with two
/// Initials each. The hold is per connection and reachable before any request
/// has authenticated, so it is kept small: a full hold drops the newcomer and
/// never evicts a current entry, so a flood of datagrams cannot push out a
/// real first flight that arrived before it.
///
/// Each held payload is a copy of at most `max_udp_payload_size` bytes (1472
/// with quinn's default), never a slice of quinn's receive batch (see
/// `enqueue`), so the hold is at most 8 x 1472 = 11776 bytes of payload per
/// connection, about 11.5 KiB.
pub const EARLY_DATAGRAMS: usize = 8;

/// How long a datagram is held for a session that has not claimed it yet.
///
/// RFC 9297 §2.1 permits holding "on the order of a round trip". A connection
/// that has just been set up has no better figure for a round trip than the
/// one RFC 9002 §6.2.2 gives a QUIC handshake:
///
//= https://www.rfc-editor.org/rfc/rfc9002#section-6.2.2
//# When no previous RTT is available, the initial RTT
//# SHOULD be set to 333 milliseconds.  This results in handshakes
//# starting with a PTO of 1 second, as recommended for TCP's initial
//# RTO; see Section 2 of [RFC6298].
///
/// It covers the decoding and authentication of the request that travels with
/// the datagram, and stays under the 1 s after which a tunnelled QUIC client
/// resends its Initial itself (D114).
///
/// This is how long a held datagram stays deliverable, not how long its memory
/// is kept. Expiry runs when the hold is touched, by another early datagram or
/// by a claim, and never on a timer, so on a connection where neither happens
/// an expired copy stays until the connection is dropped. What bounds the
/// memory in time is therefore the connection's own life, which for a peer
/// that has not authenticated is the bound `crate::conn` sets (D76).
///
/// A fixed figure rather than the connection's RTT estimate: the estimate is
/// quinn's, read per datagram, and the bound has to hold for a peer that has
/// not authenticated whatever its path does.
pub const EARLY_DATAGRAM_HOLD: Duration = Duration::from_millis(333);

// A session's queue takes everything held for it in one step.
const _: () = assert!(EARLY_DATAGRAMS <= INBOUND_QUEUE_DEPTH);

/// The connection's datagram routing table and its hold, which
/// [`Router::lock`] guards together.
#[derive(Default)]
struct Routes {
    /// Where an inbound HTTP Datagram goes, keyed by Quarter Stream ID.
    ///
    /// The whole of the connection's datagram routing: an entry is a live
    /// session's claim on one Quarter Stream ID, put there by
    /// [`Router::claim`] and taken out again when the
    /// [`DatagramReceiver`] it belongs to is dropped. A request stream that
    /// never asks, such as every TCP tunnel, never appears here.
    sessions: HashMap<u64, mpsc::Sender<Bytes>>,
    /// Datagrams waiting for a claim, oldest first, at most
    /// [`EARLY_DATAGRAMS`].
    ///
    /// Arrival order is time order, because only the router adds to it and
    /// reads the clock under this lock, so expiry only ever looks at the
    /// front.
    early: VecDeque<Early>,
    /// The highest Quarter Stream ID any session on this connection has
    /// claimed.
    ///
    /// A datagram at or below it is never held. Its stream has been accepted
    /// already, because quinn hands out request streams in stream id order and
    /// a stream is claimed only after it was accepted. So the stream has
    /// claimed its id, and the datagram was routed, or it has closed, or it
    /// will never claim (a TCP tunnel, a refused request), or it is a
    /// CONNECT-UDP request still on its way to a claim that a later stream
    /// overtook. The last case is the one this mark gives up: such a datagram
    /// is dropped.
    ///
    /// The mark is the claimed one rather than the accepted one, because a
    /// datagram sent with its request can reach the router after the request
    /// was accepted and before it was claimed, and that is a case the hold is
    /// for (D114). The price is that a datagram for a TCP tunnel or a refused
    /// request above the mark is held, then dropped when its hold time ends,
    /// rather than dropped at once.
    highest_claimed: Option<u64>,
    /// Set when the connection is dropped; nothing is held after that.
    closed: bool,
}

/// One datagram in the hold.
struct Early {
    quarter_stream_id: u64,
    arrived: Instant,
    /// A copy, never a slice of quinn's receive batch.
    payload: Bytes,
}

impl Routes {
    /// Whether a datagram for `quarter_stream_id`, which no session claims,
    /// may be held for a session that has yet to claim it.
    fn may_hold(&self, quarter_stream_id: u64) -> bool {
        !self.closed
            && self
                .highest_claimed
                .is_none_or(|highest| quarter_stream_id > highest)
    }

    /// Records a claim, which moves the mark.
    fn claimed(&mut self, quarter_stream_id: u64) {
        // `None` orders below every `Some`.
        self.highest_claimed = self.highest_claimed.max(Some(quarter_stream_id));
    }

    /// Takes out every held datagram that has been held for
    /// [`EARLY_DATAGRAM_HOLD`] or longer, for the caller to count once the
    /// lock is released.
    fn expire(&mut self, now: Instant) -> Vec<Early> {
        let mut expired = Vec::new();
        while self.early.front().is_some_and(|early| {
            now.saturating_duration_since(early.arrived) >= EARLY_DATAGRAM_HOLD
        }) {
            expired.extend(self.early.pop_front());
        }
        expired
    }

    /// Holds a copy of `payload`, or reports that the hold is full.
    fn hold(&mut self, quarter_stream_id: u64, payload: &Bytes, now: Instant) -> Routed {
        if self.early.len() >= EARLY_DATAGRAMS {
            return Routed::Unroutable;
        }
        self.early.push_back(Early {
            quarter_stream_id,
            arrived: now,
            payload: Bytes::copy_from_slice(payload),
        });
        Routed::Held
    }

    /// Moves every datagram held for `quarter_stream_id` onto its session's
    /// queue, oldest first, and says how many there were.
    ///
    /// The queue was created with the claim and holds [`INBOUND_QUEUE_DEPTH`]
    /// payloads, more than the hold can, so every one fits. The payloads are
    /// copies already and go on as they are.
    fn release(&mut self, quarter_stream_id: u64) -> usize {
        let Some(inbound) = self.sessions.get(&quarter_stream_id) else {
            return 0;
        };
        let mut released = 0;
        self.early.retain_mut(|early| {
            if early.quarter_stream_id != quarter_stream_id {
                return true;
            }
            if inbound.try_send(std::mem::take(&mut early.payload)).is_ok() {
                released += 1;
            }
            false
        });
        released
    }
}

/// Puts one payload on a session's queue, and says whether it fit.
///
/// The payload is a slice of the buffer quinn received its whole batch into,
/// up to 64 packets with GRO, and a slice keeps that buffer allocated. So a
/// payload that will wait behind others is copied, at most
/// `max_udp_payload_size` bytes. One that goes into an empty queue is passed on
/// as it is: the copy would cost every datagram of a session that keeps up, and
/// the queue then holds at most one slice. A full queue refuses the payload
/// without a copy. The caller holds the routing lock, the only way into the
/// queue, so the capacity read here is still true at the send, except that the
/// session may take a payload in between, which only makes room.
fn enqueue(inbound: &mpsc::Sender<Bytes>, payload: Bytes) -> bool {
    match inbound.capacity() {
        0 => false,
        free if free == inbound.max_capacity() => inbound.try_send(payload).is_ok(),
        _ => inbound.try_send(Bytes::copy_from_slice(&payload)).is_ok(),
    }
}

/// Inbound datagrams buffered per session before packets start being dropped.
///
/// Bounded on purpose: UDP allows loss, whereas an unbounded queue would let a
/// slow target cause unbounded memory growth. The same queue serves both phases
/// of a session: before the target socket exists, where it holds what RFC 9298
/// §5 calls optimistically sent packets, and while it runs. So this constant is
/// the whole per-session bound on queued datagrams.
///
/// A session holds three buffers: this queue (at most 63 copies and one GRO
/// batch, see `enqueue`), the target receive block of `crate::tunnel`'s UDP
/// path, and one DATAGRAM capsule value
/// ([`crate::capsule::MAX_DATAGRAM_CAPSULE_VALUE`]). All three are released by
/// dropping what owns them
/// (`tests/it_bounds.rs::a_connection_keeps_nothing_for_the_sessions_it_has_closed`).
/// Registering a session before its target socket exists does not raise the
/// bound. D99 holds the ledger and its totals at the shipped limits; the
/// per-connection early-datagram hold is [`EARLY_DATAGRAMS`].
pub const INBOUND_QUEUE_DEPTH: usize = 64;

/// One session's inbound HTTP Datagrams, and its claim on a Quarter Stream ID.
///
/// Obtained from [`Stream::datagrams`](super::stream::Stream::datagrams) and
/// held for the life of the session. Dropping it takes the Quarter Stream ID
/// out of the connection's routing table, so the table does not leak entries.
/// A session can end on several paths (refused before it started, idle, reset,
/// its socket broken), and every one of them drops this.
///
/// Datagrams that arrive after the drop are dropped like any other unknown id,
/// which is exactly what RFC 9297 §2.1 permits for a stream that no longer
/// exists.
pub struct DatagramReceiver {
    router: Arc<Router>,
    quarter_stream_id: u64,
    inbound: mpsc::Receiver<Bytes>,
}

impl DatagramReceiver {
    /// Waits for the next payload routed to this session.
    ///
    /// Never returns `None` while this receiver exists: the sending half is in
    /// the routing table under this receiver's own entry, which only the
    /// receiver's drop removes, and closing the connection leaves it there. So
    /// once the connection has ended this stays pending, and a session learns
    /// of the end from its request stream.
    ///
    /// Cancel-safe ([`tokio::sync::mpsc::Receiver::recv`] is), so a session may
    /// poll it inside a `select!` with a timeout. A UDP session does that with
    /// all three of its sources.
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.inbound.recv().await
    }

    /// Takes the next payload routed to this session if one is already queued,
    /// without waiting.
    ///
    /// `None` means nothing is queued at this moment, so a caller that drains
    /// the queue with this goes back to [`Self::recv`] once it sees `None`.
    pub(crate) fn try_recv(&mut self) -> Option<Bytes> {
        self.inbound.try_recv().ok()
    }
}

impl Drop for DatagramReceiver {
    fn drop(&mut self) {
        self.router.lock().sessions.remove(&self.quarter_stream_id);
    }
}

/// Decodes one QUIC datagram and delivers it, or returns the violation that
/// ends the connection.
///
/// What happens to a datagram that cannot be delivered depends on *why*, and
/// RFC 9297 §2.1 draws the lines:
///
/// * a Quarter Stream ID that cannot be parsed, or one above 2^60-1, is a
///   **connection error** of type H3_DATAGRAM_ERROR. Neither can name a QUIC
///   stream, so there is nothing to drop it *for*;
/// * a Quarter Stream ID with no live session is **held** for a short time if
///   its session may still claim it, and **dropped** otherwise. The RFC permits
///   both for a datagram whose request stream does not exist yet, and permits
///   the drop for one whose stream has closed, which happens routinely when a
///   session closes with packets still in flight;
/// * a datagram whose Context ID is truncated or unknown is likewise dropped.
///
/// One SHOULD is deliberately not implemented: a Quarter Stream ID naming a
/// stream "that cannot be created due to client-initiated bidirectional stream
/// limits" SHOULD draw H3_ID_ERROR. Those are this endpoint's limits, not the
/// peer's, because `initial_max_streams_bidi` is a transport parameter a
/// receiver advertises. RFC 9297 §2.1 grants the exemption this router relies
/// on:
/// "Generating an error is not mandatory because the QUIC stream limit might be
/// unknown to the HTTP/3 layer". It is unknown to this one. The limit is set by
/// [`crate::quic`] from `[limits] max_streams_bidi` and nothing here reads it,
/// so a Quarter Stream ID past it cannot be told apart from a session that has
/// already closed. For the same reason the hold cannot refuse such an id: it
/// is bounded by its count and its hold time instead ([`EARLY_DATAGRAMS`]).
pub(super) fn route_datagram(router: &Router, datagram: Bytes) -> Result<(), Violation> {
    //= https://www.rfc-editor.org/rfc/rfc9297#section-2.1
    //# The largest legal QUIC stream ID value is 2^62-1, so the largest legal
    //# value of the Quarter Stream ID field is 2^60-1. Receipt of an HTTP/3
    //# Datagram that includes a larger value MUST be treated as an HTTP/3
    //# connection error of type H3_DATAGRAM_ERROR (0x33).

    //= https://www.rfc-editor.org/rfc/rfc9297#section-2.1
    //# Receipt of a QUIC DATAGRAM frame whose payload is too short to allow
    //# parsing the Quarter Stream ID field MUST be treated as an HTTP/3
    //# connection error of type H3_DATAGRAM_ERROR (0x33).
    //
    // Both are decided by `datagram::decode` and reported by
    // `DecodeError::is_connection_error`; the arm below is where they are
    // acted on, so this is the one copy of them (D79).
    match datagram::decode(datagram) {
        Ok(decoded) => {
            router.deliver(decoded);
            Ok(())
        }

        Err(error) if error.is_connection_error() => Err(Violation::connection(
            Code::H3_DATAGRAM_ERROR,
            format!("an unusable HTTP datagram: {error}"),
        )),

        Err(error) => {
            // The one malformation §2.1 does not make a connection error: a
            // datagram cut short of its Context ID. Dropped like the routing
            // misses in [`Router::deliver`], and counted with them.
            router.count_drop(DropKind::Malformed, |drops| {
                debug!(
                    %error,
                    drops,
                    "dropping malformed HTTP datagrams; further ones are logged as the \
                     count doubles"
                )
            });
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
