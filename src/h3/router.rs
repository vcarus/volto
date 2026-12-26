//! The routing of the peer's HTTP Datagrams (RFC 9297) to the request stream each one names, and
//! the hold for datagrams that arrive before their session has claimed its Quarter Stream ID (D79,
//! D114).
//!
//! This is the datagram surface a peer reaches before any request has authenticated. The routing
//! state and the methods that read and write it are both here, in `Router`. The connection's shared
//! state holds one.

use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::debug;

use crate::datagram;

use super::error::{Code, Violation};

/// Which way an inbound HTTP Datagram was dropped, and so which of [`Router`]'s samplers keeps its
/// schedule and which count of [`DatagramDrops`] it adds to.
///
/// The discriminant is the kind's index in `Router::drop_samplers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropKind {
    /// A Context ID this server has no extension for (RFC 9298 §5).
    UnknownContext = 0,
    /// A datagram the full hold refused, or one held for a session that did not claim it in time:
    /// expired, or let go with the connection.
    Early = 1,
    /// A Quarter Stream ID at or below the mark that no session has claimed (see
    /// [`Routes::claimed`]): a request a later stream's claim overtook, or one that never claims.
    Unclaimed = 2,
    /// A Quarter Stream ID whose session had claimed it and ended, one further below the mark than
    /// [`window::CLAIMED_WINDOW`], or any datagram with no session once the connection has been
    /// dropped.
    Ended = 3,
    /// A session whose inbound queue was full.
    QueueFull = 4,
    /// A datagram cut short of its Context ID.
    Malformed = 5,
}

/// The inbound HTTP Datagrams one connection dropped, by kind, for the closing line in
/// [`crate::quic`].
///
/// The five counts sum to the total the line has always carried as `dropped_datagrams`. Each is
/// `Relaxed`: each is a single read-modify-write ordered against nothing else, and the line reads
/// them after the connection has ended.
#[derive(Debug, Default)]
pub struct DatagramDrops {
    early: AtomicU64,
    unclaimed: AtomicU64,
    ended: AtomicU64,
    queue_full: AtomicU64,
    other: AtomicU64,
}

/// What [`DatagramDrops::read`] read: the dropped datagrams of one connection, by kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DropCounts {
    /// Held for a session that did not claim them in time: the hold was full, the hold time
    /// passed, or the connection ended. A payload sent at the start of a flow, or one for a
    /// request that never claims.
    pub early: u64,
    /// For a request that had not claimed its stream when a later request had claimed its own.
    /// Also a payload sent at the start of a flow, or one for a request that never claims.
    pub unclaimed: u64,
    /// For a session that had ended, a CONNECT-UDP request refused after its claim, an id more
    /// than 4096 below the highest claimed, or after the connection ended. Traffic in flight at a
    /// session's close lands here.
    pub ended: u64,
    /// For a session whose inbound queue was full.
    pub queue_full: u64,
    /// With a Context ID this server does not know, or cut short of its Context ID.
    pub other: u64,
}

impl DropCounts {
    /// Every dropped datagram, of every kind, saturating at `u64::MAX`.
    pub fn total(&self) -> u64 {
        self.early
            .saturating_add(self.unclaimed)
            .saturating_add(self.ended)
            .saturating_add(self.queue_full)
            .saturating_add(self.other)
    }
}

impl DatagramDrops {
    /// The counts as they stand.
    pub fn read(&self) -> DropCounts {
        DropCounts {
            early: self.early.load(Ordering::Relaxed),
            unclaimed: self.unclaimed.load(Ordering::Relaxed),
            ended: self.ended.load(Ordering::Relaxed),
            queue_full: self.queue_full.load(Ordering::Relaxed),
            other: self.other.load(Ordering::Relaxed),
        }
    }

    /// The count `kind` adds to.
    fn of(&self, kind: DropKind) -> &AtomicU64 {
        match kind {
            DropKind::Early => &self.early,
            DropKind::Unclaimed => &self.unclaimed,
            DropKind::Ended => &self.ended,
            DropKind::QueueFull => &self.queue_full,
            DropKind::UnknownContext | DropKind::Malformed => &self.other,
        }
    }
}

/// One connection's routing of inbound HTTP Datagrams: the routing table, the hold, and the count
/// of what was dropped.
///
/// The connection's shared state holds it in an `Arc`, and so does every [`DatagramReceiver`],
/// which takes its own entry out of the table when it is dropped.
#[derive(Default)]
pub(super) struct Router {
    /// Where an inbound HTTP Datagram goes, and the datagrams held for a session that has not
    /// claimed its Quarter Stream ID yet.
    ///
    /// Both under one lock, so that "is this id claimed" and "hold this datagram" are one decision:
    /// a claim cannot happen between the router's lookup and its hold, which would leave the held
    /// datagram behind the claim that should have taken it.
    routes: Mutex<Routes>,
    /// Inbound HTTP Datagrams dropped instead of delivered, by kind. A datagram held for a session
    /// that never claimed it counts as [`DropKind::Early`], when it is let go.
    ///
    /// RFC 9298 §5 and RFC 9297 §2.1 ask for silent drops, so this counter is the only trace they
    /// leave in production. It is read once, by the closing line in [`crate::quic`], which is
    /// written right after the `Connection` is dropped. This struct may still be alive then: a
    /// [`DatagramReceiver`] holds it, and a request task that was aborted may not have dropped its
    /// receiver yet. So the `Arc` is passed in by [`Connection::handshake`]'s caller, as that
    /// line's `tunnels` counter is, and the line reads the count without this struct.
    ///
    /// [`Connection::handshake`]: super::connection::Connection::handshake
    drops: Arc<DatagramDrops>,
    /// How often each way of dropping has been reported, on a doubling schedule.
    ///
    /// One [`crate::logfmt::Sampler`] per [`DropKind`], indexed by the kind, so a flood of one
    /// shape cannot silence the first report of another. These bound the debug lines, not the
    /// counts.
    drop_samplers: [crate::logfmt::Sampler; 6],
}

impl Router {
    /// A router with nothing claimed and nothing held, which counts the datagrams it drops in
    /// `drops`.
    pub(super) fn new(drops: Arc<DatagramDrops>) -> Self {
        Self {
            drops,
            ..Self::default()
        }
    }

    /// Claims `quarter_stream_id` for a session, or reports that it is taken, and says how many
    /// held datagrams the claim took.
    ///
    /// `None` means an entry already exists, which is a caller asking twice for one stream: the
    /// receiver was handed out once and a second one would deregister the first on drop. The map is
    /// the guard, so there is no separate flag to keep in step with it.
    ///
    /// The datagrams held for this Quarter Stream ID go into the new queue here, in the order they
    /// arrived, before the lock is released. So they are ahead of every datagram the router
    /// delivers after the claim. The count is for the debug line [`Handle::register_datagrams`]
    /// writes, which names the connection as well.
    ///
    /// The clock is passed in, so a test can step it. `now` is read only if something is held.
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
        // Only materialize the 464-byte `Expired` collector when early datagrams actually exist.
        let released = if routes.has_early() {
            let expired = routes.expire(now());
            let released = routes.release(quarter_stream_id);
            drop(routes);
            self.count_expired(expired);
            released
        } else {
            drop(routes);
            0
        };

        Some((
            DatagramReceiver {
                router: Arc::clone(self),
                quarter_stream_id,
                inbound,
            },
            released,
        ))
    }

    /// [`Self::claim`] on the real clock, without the count, for the tests below.
    #[cfg(test)]
    fn register_datagrams(self: &Arc<Self>, quarter_stream_id: u64) -> Option<DatagramReceiver> {
        self.claim(quarter_stream_id, Instant::now)
            .map(|(inbound, _)| inbound)
    }

    /// Hands one decoded datagram to the session that claimed its Quarter Stream ID, holds it for a
    /// session that may be about to claim it, or drops it.
    ///
    /// Every outcome here is a drop rather than an error. RFC 9297 §2.1's two MUST-close conditions
    /// are about the Quarter Stream ID *field* and are settled before this is reached, by
    /// [`crate::datagram::decode`]; what is left is a well-formed datagram with nowhere to go,
    /// which happens routinely when a session closes with packets still in flight.
    fn deliver(&self, decoded: datagram::Datagram) {
        self.deliver_at(decoded, Instant::now);
    }

    /// [`Self::deliver`] with the clock passed in, so a test can step it. `now` is read only on the
    /// way into the hold.
    fn deliver_at(&self, decoded: datagram::Datagram, now: impl FnOnce() -> Instant) {
        if decoded.context_id != datagram::CONTEXT_ID_UDP_PAYLOAD {
            //= https://www.rfc-editor.org/rfc/rfc9298#section-5
            //# If an HTTP/3 Datagram that carries an unknown Context ID is
            //# received, the receiver SHALL either drop that datagram silently
            //# or buffer it temporarily (on the order of a round trip) while
            //# awaiting the registration of the corresponding Context ID.
            //
            // Two ways to comply and this is the first: we drop. RFC 9298 §4 reserves Context ID 0
            // for UDP payloads and leaves every non-zero one to a future extension, and this proxy
            // implements none, so buffering would be holding packets for a registration that has no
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

        // One lock for the lookup and, on a miss, the hold. `try_send` is inside it too: it never
        // waits, and sending inside the guard saves a sender clone (two refcount bumps) on every
        // datagram routed. Returning on a session hit keeps the 464-byte `Expired` collector off
        // the steady-state datagram path.
        let routed = {
            let mut routes = self.lock();
            match routes.sessions.get(&quarter_stream_id) {
                Some(inbound) => {
                    let queued = enqueue(inbound, decoded.payload);
                    drop(routes);
                    if !queued {
                        // Never block the router on one slow session: dropping a UDP packet is
                        // legitimate, stalling every other session is not.
                        self.count_drop(DropKind::QueueFull, |drops| {
                            debug!(
                                quarter_stream_id,
                                drops,
                                "dropping datagrams a session's full queue cannot take; further \
                                 ones are logged as the count doubles"
                            )
                        });
                    }
                    return;
                }
                None if routes.may_hold(quarter_stream_id) => {
                    //= https://www.rfc-editor.org/rfc/rfc9297#section-2.1
                    //# If an HTTP/3 Datagram is received and its Quarter Stream ID field
                    //# maps to a stream that has not yet been created, the receiver SHALL
                    //# either drop that datagram silently or buffer it temporarily (on the
                    //# order of a round trip) while awaiting the creation of the
                    //# corresponding stream.
                    //
                    // The second choice, bounded by `EARLY_DATAGRAMS` and `EARLY_DATAGRAM_HOLD`.
                    // Expired entries go first, so a full hold is full of datagrams that are still
                    // current. Only materialize the 464-byte `Expired` collector when early
                    // datagrams already exist.
                    let now = now();
                    if routes.has_early() {
                        let expired = routes.expire(now);
                        let routed = routes.hold(quarter_stream_id, &decoded.payload, now);
                        drop(routes);
                        self.count_expired(expired);
                        routed
                    } else {
                        let routed = routes.hold(quarter_stream_id, &decoded.payload, now);
                        drop(routes);
                        routed
                    }
                }
                None => {
                    let routed = routes.unroutable(quarter_stream_id);
                    drop(routes);
                    routed
                }
            }
        };

        match routed {
            Routed::Held => {}
            Routed::HoldFull => self.count_early(quarter_stream_id),
            Routed::Unclaimed => self.count_drop(DropKind::Unclaimed, |drops| {
                debug!(
                    quarter_stream_id,
                    drops,
                    "dropping datagrams for requests a later request's claim overtook, or that \
                     never claim; further ones are logged as the count doubles"
                )
            }),
            Routed::Ended => self.count_drop(DropKind::Ended, |drops| {
                debug!(
                    quarter_stream_id,
                    drops,
                    "dropping datagrams for sessions that have ended; further ones are logged as \
                     the count doubles"
                )
            }),
        }
    }

    /// Counts one dropped datagram under its kind, and lets its kind say so on the doubling
    /// schedule.
    ///
    /// The counts are for the closing line in [`crate::quic`]. The reports are for a debug log, and
    /// each carries the running total of its own kind. Everything is `Relaxed` because nothing is
    /// published through either atomic: each is a single read-modify-write ordered against nothing
    /// else.
    fn count_drop(&self, kind: DropKind, report: impl FnOnce(u64)) {
        // A fieldless enum's discriminant in `0..6`, so the cast is exact and in bounds.
        #[allow(clippy::as_conversions)]
        let sampler = &self.drop_samplers[kind as usize];
        if let Some(drops) = sampler.record() {
            report(drops);
        }
        let _ = self
            .drops
            .of(kind)
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1));
    }

    /// Counts one datagram the hold refused or let go.
    fn count_early(&self, quarter_stream_id: u64) {
        self.count_drop(DropKind::Early, |drops| {
            debug!(
                quarter_stream_id,
                drops,
                "dropping datagrams held for sessions that did not claim them in time; further \
                 ones are logged as the count doubles"
            )
        });
    }

    /// Counts the held datagrams that were let go unclaimed, expired or dropped with the
    /// connection, after the lock that took them out of the hold is released.
    fn count_expired(&self, expired: impl IntoIterator<Item = Early>) {
        for early in expired {
            self.count_early(early.quarter_stream_id);
        }
    }

    /// Lets go of every held datagram, and holds no more from now on.
    ///
    /// Called when the connection is dropped, so that nothing held outlives it and every held
    /// datagram is counted before the connection's closing line reads the count. After this a
    /// datagram with no session is dropped at once.
    pub(super) fn close_routes(&self) {
        let held = self.lock().close();
        self.count_expired(held);
    }

    /// The routing table and the hold, with a poisoned lock treated as an ordinary one.
    ///
    /// A panic elsewhere in the process says nothing about the state behind this lock. Each step
    /// under it leaves a state the next holder can use: the claim is inserted before held datagrams
    /// are moved into it, so an interruption between the two leaves a held datagram that waits out
    /// its hold time like any other.
    fn lock(&self) -> std::sync::MutexGuard<'_, Routes> {
        self.routes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Puts one payload on a session's queue, and says whether it fit.
///
/// The payload is a slice of the datagram quinn received it in, and a slice keeps that datagram
/// allocated with whatever else it carried. So a payload that will wait behind others is copied, at
/// most `max_udp_payload_size` bytes. One that goes into an empty queue is passed on as it is: the
/// copy would cost every datagram of a session that keeps up, and the queue then holds at most one
/// slice. A full queue refuses the payload without a copy. The caller holds the routing lock, the
/// only way into the queue, so the capacity read here is still true at the send, except that the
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
/// Bounded on purpose: UDP allows loss, whereas an unbounded queue would let a slow target cause
/// unbounded memory growth. The same queue serves both phases of a session: before the target
/// socket exists, where it holds what RFC 9298 §5 calls optimistically sent packets, and while it
/// runs. So this constant is the whole per-session bound on queued datagrams.
///
/// A session holds four buffers: this queue (at most 63 copies and one slice, see `enqueue`), the
/// payload it is sending to the target, the target receive block of `crate::tunnel`'s UDP path,
/// and one DATAGRAM capsule value ([`crate::capsule::MAX_DATAGRAM_CAPSULE_VALUE`]). The payload in
/// hand can be a slice, and the queue it left empty takes another uncopied while the send waits, so
/// a session keeps at most two received datagrams. All four are released by dropping what owns them
/// (`tests/it_bounds.rs::a_connection_keeps_nothing_for_the_sessions_it_has_closed`). Registering
/// a session before its target socket exists does not raise the bound. D99 holds the ledger and
/// its totals at the shipped limits; the per-connection early-datagram hold is [`EARLY_DATAGRAMS`].
pub const INBOUND_QUEUE_DEPTH: usize = 64;

/// One session's inbound HTTP Datagrams, and its claim on a Quarter Stream ID.
///
/// Obtained from [`Stream::datagrams`](super::stream::Stream::datagrams) and held for the life of
/// the session. Dropping it takes the Quarter Stream ID out of the connection's routing table, so
/// the table does not leak entries. A session can end on several paths (refused before it started,
/// idle, reset, its socket broken), and every one of them drops this.
///
/// Datagrams that arrive after the drop are dropped like any other unknown id, which is exactly
/// what RFC 9297 §2.1 permits for a stream that no longer exists.
pub struct DatagramReceiver {
    router: Arc<Router>,
    quarter_stream_id: u64,
    inbound: mpsc::Receiver<Bytes>,
}

impl DatagramReceiver {
    /// Waits for the next payload routed to this session.
    ///
    /// Never returns `None` while this receiver exists: the sending half is in the routing table
    /// under this receiver's own entry, which only the receiver's drop removes, and closing the
    /// connection leaves it there. So once the connection has ended this stays pending, and a
    /// session learns of the end from its request stream.
    ///
    /// Cancel-safe ([`tokio::sync::mpsc::Receiver::recv`] is), so a session may poll it inside a
    /// `select!` with a timeout. A UDP session does that with all three of its sources.
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.inbound.recv().await
    }

    /// Takes the next payload routed to this session if one is already queued, without waiting.
    ///
    /// `None` means nothing is queued at this moment, so a caller that drains the queue with this
    /// goes back to [`Self::recv`] once it sees `None`.
    pub(crate) fn try_recv(&mut self) -> Option<Bytes> {
        self.inbound.try_recv().ok()
    }
}

impl Drop for DatagramReceiver {
    fn drop(&mut self) {
        self.router.lock().sessions.remove(&self.quarter_stream_id);
    }
}

/// Decodes one QUIC datagram and delivers it, or returns the violation that ends the connection.
///
/// What happens to a datagram that cannot be delivered depends on *why*, and RFC 9297 §2.1 draws
/// the lines:
///
/// * a Quarter Stream ID that cannot be parsed, or one above 2^60-1, is a **connection error** of
///   type H3_DATAGRAM_ERROR. Neither can name a QUIC stream, so there is nothing to drop it *for*;
/// * a Quarter Stream ID with no live session is **held** for a short time if its session may still
///   claim it, and **dropped** otherwise. The RFC permits both for a datagram whose request stream
///   does not exist yet, and permits the drop for one whose stream has closed, which happens
///   routinely when a session closes with packets still in flight;
/// * a datagram whose Context ID is truncated or unknown is likewise dropped.
///
/// One SHOULD is deliberately not implemented: a Quarter Stream ID naming a stream "that cannot be
/// created due to client-initiated bidirectional stream limits" SHOULD draw H3_ID_ERROR. Those are
/// this endpoint's limits, not the peer's, because `initial_max_streams_bidi` is a transport
/// parameter a receiver advertises. RFC 9297 §2.1 grants the exemption this router relies on:
/// "Generating an error is not mandatory because the QUIC stream limit might be unknown to the
/// HTTP/3 layer". It is unknown to this one. The limit is set by [`crate::quic`] from
/// `[limits] max_streams_bidi` and nothing here reads it, so a Quarter Stream ID past it cannot be
/// told apart from a session that has already closed. For the same reason the hold cannot refuse
/// such an id: it is bounded by its count and its hold time instead ([`EARLY_DATAGRAMS`]).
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
    // Both are decided by `datagram::decode` and reported by `DecodeError::is_connection_error`;
    // the arm below is where they are acted on, so this is the one copy of them (D79).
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
            // The one malformation §2.1 does not make a connection error: a datagram cut short of
            // its Context ID. Dropped like the routing misses in [`Router::deliver`], and counted
            // with them.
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

mod routes;
pub use routes::{EARLY_DATAGRAM_HOLD, EARLY_DATAGRAMS};
use routes::{Early, Routed, Routes};

mod window;

#[cfg(test)]
mod tests;
