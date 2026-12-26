//! Pure routing-table and early-datagram hold state machine for [`super::Router`] (D114).

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::INBOUND_QUEUE_DEPTH;
use super::window::ClaimedWindow;

/// What [`super::Router::deliver`] did with one datagram of Context ID 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Routed {
    /// It is on its session's queue.
    Queued,
    /// Its session's queue was full.
    QueueFull,
    /// It is in the hold, waiting for its session to claim it.
    Held,
    /// Its session could still claim it, but the hold was full: dropped.
    HoldFull,
    /// At or below the mark, for a Quarter Stream ID no session has claimed: dropped.
    Unclaimed,
    /// For a session that has ended, or after the connection was dropped: dropped.
    Ended,
}

/// HTTP Datagrams held per connection for sessions that have not claimed their Quarter Stream ID
/// yet (D114).
///
/// A client may send the first payload of a tunnel in the same flight as the CONNECT-UDP request
/// (RFC 9298 §5 allows it), and the payload can reach the router before the request has been
/// decoded and authenticated. Without a hold that payload is lost, and when it is a tunnelled QUIC
/// Initial the tunnelled handshake waits for its own retransmission, which is one second at the
/// start of a QUIC connection.
///
/// A client's first flight is one tunnelled Initial per tunnel, two when a post-quantum key share
/// does not fit in one, and a client may open a few tunnels at once. Eight covers four tunnels
/// opened together with two Initials each. The hold is per connection and reachable before any
/// request has authenticated, so it is kept small: a full hold drops the newcomer and never evicts
/// a current entry, so a flood of datagrams cannot push out a real first flight that arrived before
/// it.
///
/// Each held payload is a copy of at most `max_udp_payload_size` bytes (1472 with quinn's default),
/// never a slice of quinn's receive batch (see `enqueue`), so the hold is at most 8 x 1472 = 11776
/// bytes of payload per connection, about 11.5 KiB.
pub const EARLY_DATAGRAMS: usize = 8;

/// How long a datagram is held for a session that has not claimed it yet.
///
/// RFC 9297 §2.1 permits holding "on the order of a round trip". A connection that has just been
/// set up has no better figure for a round trip than the one RFC 9002 §6.2.2 gives a QUIC
/// handshake:
///
//= https://www.rfc-editor.org/rfc/rfc9002#section-6.2.2
//# When no previous RTT is available, the initial RTT
//# SHOULD be set to 333 milliseconds.  This results in handshakes
//# starting with a PTO of 1 second, as recommended for TCP's initial
//# RTO; see Section 2 of [RFC6298].
///
/// It covers the decoding and authentication of the request that travels with the datagram, and
/// stays under the 1 s after which a tunnelled QUIC client resends its Initial itself (D114).
///
/// This is how long a held datagram stays deliverable, not how long its memory is kept. Expiry runs
/// when the hold is touched, by another early datagram or by a claim, and never on a timer, so on a
/// connection where neither happens an expired copy stays until the connection is dropped. What
/// bounds the memory in time is therefore the connection's own life, which for a peer that has not
/// authenticated is the bound `crate::conn` sets (D76).
///
/// A fixed figure rather than the connection's RTT estimate: the estimate is quinn's, read per
/// datagram, and the bound has to hold for a peer that has not authenticated whatever its path
/// does.
pub const EARLY_DATAGRAM_HOLD: Duration = Duration::from_millis(333);

// A session's queue takes everything held for it in one step.
const _: () = assert!(EARLY_DATAGRAMS <= INBOUND_QUEUE_DEPTH);

/// The connection's datagram routing table and its hold, which [`super::Router::lock`] guards
/// together.
#[cfg_attr(not(test), derive(Default))]
pub(super) struct Routes {
    /// Where an inbound HTTP Datagram goes, keyed by Quarter Stream ID.
    ///
    /// The whole of the connection's datagram routing: an entry is a live session's claim on one
    /// Quarter Stream ID, put there by [`super::Router::claim`] and taken out again when the
    /// [`super::DatagramReceiver`] it belongs to is dropped. A request stream that never asks, such
    /// as every TCP tunnel, never appears here.
    pub(super) sessions: HashMap<u64, mpsc::Sender<Bytes>>,
    /// The early-datagram hold and claimed-id window while the connection is open, or
    /// [`Hold::Closed`] once [`super::Router::close_routes`] has dropped them.
    pub(super) hold: Hold,
    /// Per-instance hold capacity override for small-bound model checks (always `<=
    /// EARLY_DATAGRAMS`).
    #[cfg(test)]
    hold_cap: usize,
}

#[cfg(test)]
impl Default for Routes {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
            hold: Hold::default(),
            hold_cap: EARLY_DATAGRAMS,
        }
    }
}

/// Early-datagram hold state of [`Routes`]: either open with a bounded hold queue and claimed-id
/// window, or closed with neither.
pub(super) enum Hold {
    Open {
        /// Datagrams waiting for a claim, oldest first, at most [`EARLY_DATAGRAMS`].
        ///
        /// Arrival order is time order, because only the router adds to it and reads the clock
        /// under this lock, so expiry only ever looks at the front.
        early: VecDeque<Early>,
        /// The highest Quarter Stream ID any session on this connection has claimed, together with
        /// the [`super::window::CLAIMED_WINDOW`] bitmap at or below that mark (`None` until the
        /// first claim).
        ///
        /// A datagram at or below the mark is never held. Its stream has been accepted already,
        /// because quinn hands out request streams in stream id order and a stream is claimed only
        /// after it was accepted. So the stream has claimed its id, and the datagram was routed,
        /// or it has closed, or it will never claim (a TCP tunnel, a refused request), or it is a
        /// CONNECT-UDP request still on its way to a claim that a later stream overtook. The last
        /// case is the one this mark gives up: such a datagram is dropped.
        ///
        /// The mark is the claimed one rather than the accepted one, because a datagram sent with
        /// its request can reach the router after the request was accepted and before it was
        /// claimed, and that is a case the hold is for (D114). The price is that a datagram for a
        /// TCP tunnel or a refused request above the mark is held, then dropped when its hold time
        /// ends, rather than dropped at once.
        claimed: Option<Box<ClaimedWindow>>,
    },
    /// Set when the connection is dropped; nothing is held or remembered after that.
    Closed,
}

impl Default for Hold {
    fn default() -> Self {
        Self::Open {
            early: VecDeque::new(),
            claimed: None,
        }
    }
}

/// One datagram in the hold.
pub(super) struct Early {
    pub(super) quarter_stream_id: u64,
    pub(super) arrived: Instant,
    /// A copy, never a slice of quinn's receive batch.
    pub(super) payload: Bytes,
}

/// Fixed-capacity stack collector returned by [`Routes::expire`] so expired early datagrams are
/// dropped and counted outside [`super::Router`]'s mutex without heap allocation.
pub(super) struct Expired {
    items: [Option<Early>; EARLY_DATAGRAMS],
    len: usize,
    next: usize,
}

impl Expired {
    /// An empty collector carrying no expired datagrams.
    pub(super) fn empty() -> Self {
        Self {
            items: [const { None }; EARLY_DATAGRAMS],
            len: 0,
            next: 0,
        }
    }

    /// Appends one expired datagram; the hold never exceeds [`EARLY_DATAGRAMS`].
    fn push(&mut self, item: Early) {
        debug_assert!(self.len < EARLY_DATAGRAMS);
        if self.len < EARLY_DATAGRAMS {
            self.items[self.len] = Some(item);
            self.len += 1;
        }
    }
}

impl Iterator for Expired {
    type Item = Early;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.len {
            return None;
        }
        let item = self.items[self.next].take();
        self.next += 1;
        item
    }
}

impl Routes {
    /// A routing table with a smaller hold capacity (`<= EARLY_DATAGRAMS`) for bounded model
    /// checks.
    #[cfg(test)]
    pub(super) fn with_hold_cap(hold_cap: usize) -> Self {
        assert!(hold_cap <= EARLY_DATAGRAMS);
        Self {
            sessions: HashMap::new(),
            hold: Hold::default(),
            hold_cap,
        }
    }

    #[cfg(test)]
    fn hold_cap(&self) -> usize {
        self.hold_cap
    }

    #[cfg(not(test))]
    const fn hold_cap(&self) -> usize {
        EARLY_DATAGRAMS
    }

    /// Whether any datagram is currently waiting in the hold.
    pub(super) fn has_early(&self) -> bool {
        matches!(&self.hold, Hold::Open { early, .. } if !early.is_empty())
    }

    /// Whether a datagram for `quarter_stream_id`, which no session claims, may be held for a
    /// session that has yet to claim it.
    pub(super) fn may_hold(&self, quarter_stream_id: u64) -> bool {
        match &self.hold {
            Hold::Open { claimed, .. } => claimed
                .as_deref()
                .is_none_or(|window| quarter_stream_id > window.highest),
            Hold::Closed => false,
        }
    }

    /// Records a claim, which moves the mark while the hold is open.
    pub(super) fn claimed(&mut self, quarter_stream_id: u64) {
        let Hold::Open { claimed, .. } = &mut self.hold else {
            return;
        };
        match claimed {
            Some(window) => window.record(quarter_stream_id),
            None => *claimed = Some(ClaimedWindow::first(quarter_stream_id)),
        }
    }

    /// What becomes of a datagram for `quarter_stream_id` that no session claims and that may not
    /// be held: which kind of drop it is.
    pub(super) fn unroutable(&self, quarter_stream_id: u64) -> Routed {
        match &self.hold {
            Hold::Open {
                claimed: Some(window),
                ..
            } if quarter_stream_id <= window.highest && !window.was_claimed(quarter_stream_id) => {
                Routed::Unclaimed
            }
            _ => Routed::Ended,
        }
    }

    /// Takes out every held datagram that has been held for [`EARLY_DATAGRAM_HOLD`] or longer, for
    /// the caller to count once the lock is released.
    pub(super) fn expire(&mut self, now: Instant) -> Expired {
        let Hold::Open { early, .. } = &mut self.hold else {
            return Expired::empty();
        };
        let mut expired = Expired::empty();
        while early
            .front()
            .is_some_and(|item| now.saturating_duration_since(item.arrived) >= EARLY_DATAGRAM_HOLD)
        {
            if let Some(item) = early.pop_front() {
                expired.push(item);
            }
        }
        expired
    }

    /// Holds a copy of `payload`, or reports that the hold is full.
    pub(super) fn hold(&mut self, quarter_stream_id: u64, payload: &Bytes, now: Instant) -> Routed {
        let cap = self.hold_cap();
        let Hold::Open { early, .. } = &mut self.hold else {
            return Routed::Ended;
        };
        if early.len() >= cap {
            return Routed::HoldFull;
        }
        early.push_back(Early {
            quarter_stream_id,
            arrived: now,
            payload: Bytes::copy_from_slice(payload),
        });
        Routed::Held
    }

    /// Moves every datagram held for `quarter_stream_id` onto its session's queue, oldest first,
    /// and says how many there were.
    ///
    /// The queue was created with the claim and holds [`INBOUND_QUEUE_DEPTH`] payloads, more than
    /// the hold can, so every one fits. The payloads are copies already and go on as they are.
    pub(super) fn release(&mut self, quarter_stream_id: u64) -> usize {
        let Hold::Open { early, .. } = &mut self.hold else {
            return 0;
        };
        let Some(inbound) = self.sessions.get(&quarter_stream_id) else {
            return 0;
        };
        let mut released = 0;
        early.retain_mut(|item| {
            if item.quarter_stream_id != quarter_stream_id {
                return true;
            }
            if inbound.try_send(std::mem::take(&mut item.payload)).is_ok() {
                released += 1;
            }
            false
        });
        released
    }

    /// Transitions the hold to [`Hold::Closed`] and returns every datagram that was still waiting
    /// in it, for the caller to drop and count outside the lock.
    pub(super) fn close(&mut self) -> VecDeque<Early> {
        match std::mem::replace(&mut self.hold, Hold::Closed) {
            Hold::Open { early, .. } => early,
            Hold::Closed => VecDeque::new(),
        }
    }
}
