//! The two per-connection budgets only the UDP sessions spend: the unanswered-packet allowance (RFC
//! 9298 §7) and the bound on the room in quinn's datagram queue. [`crate::tunnel::Context`] holds
//! one of each.

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// How many times over a connection may spend `unanswered_packet_budget` before its sessions are
/// closed instead of muted.
///
/// The per-session budget is the RFC 9298 §7 mitigation and it is the right unit for one
/// conversation: a handshake that legitimately needs several packets before the first reply must
/// not break, and the default of 64 is generous for exactly that reason. What it does not bound is
/// how many conversations a connection may start, so this multiplier is what turns the mitigation
/// into a bound.
///
/// Eight, because a client with several targets that are slow or unreachable at once is ordinary (a
/// resolver that is down, a peer-to-peer application probing a stale address list), and one that
/// has spent eight full session budgets without a single target ever answering is not doing that
/// any more. The product is what a connection can reflect at silent targets in its whole life: 512
/// packets at the defaults, where the per-session budget alone sets no limit. A client that wants
/// another allowance pays for another handshake, which is the price this server charges everywhere
/// else.
///
/// Not a configuration key. `unanswered_packet_budget` already carries the meaning "how much this
/// proxy will send into silence", an operator who changes it moves both halves together, and zero
/// switches both off. A second key would be a second thing to get wrong for a bound that is a
/// multiple of the first (D86 counts the configuration surface as a cost).
pub const CONNECTION_UNANSWERED_MULTIPLIER: u32 = 8;

// A multiplier of one would make the connection's allowance the session's, so a client could
// reflect its whole budget again at every new session and the bound this constant exists to add
// would not exist.
const _: () = assert!(CONNECTION_UNANSWERED_MULTIPLIER >= 2);

// The product is taken with `saturating_mul`, which is right for a value an operator chose but
// would be silent for the shipped one: a default that saturated would mean the connection budget is
// `u32::MAX` rather than eight session budgets, and the arithmetic in the constant's doc above
// would be wrong.
const _: () = assert!(
    crate::config::DEFAULT_UNANSWERED_PACKET_BUDGET
        .checked_mul(CONNECTION_UNANSWERED_MULTIPLIER)
        .is_some()
);

/// Packets one connection's UDP sessions may send towards targets that have never answered (RFC
/// 9298 §7).
///
/// Two halves from one number, `[security] unanswered_packet_budget`. The per-session half
/// ([`Self::per_session`]) is what RFC 9298 §7 asks for, and it is recreated by opening a session;
/// the connection's half, [`CONNECTION_UNANSWERED_MULTIPLIER`] session budgets created with the
/// connection, is the bound.
///
/// **A session whose target answers repays what that session spent**, and nothing else does (D84,
/// the 2026-09-05 addendum). The repayment is that session's own `charged` count, kept while its
/// target has not answered, and it is capped at the total the connection was created with, so no
/// sequence of sessions can lift the counter above where it started. A client cannot keep one
/// consenting target on the side to buy back, packet for packet, the allowance it spends on a
/// silent one: the refund is per session, so a silent session's spend stays spent, and the bound on
/// packets to targets that never answer holds.
///
/// A connection that spends the total with nothing outstanding to repay it keeps it spent for its
/// own life, and a client that wants another allowance pays for another handshake (D84, the
/// 2026-09-07 addendum).
///
/// Zero switches both halves off: the operator switched the mitigation off, and a session that is
/// never capped must never be closed for having reached a cap.
///
/// `Relaxed` throughout: the counter is ordered against nothing but itself, and `try_update`'s
/// compare-and-swap is what makes two sessions racing for the last packet give it to exactly one of
/// them.
pub(crate) struct Unanswered {
    /// Packets one session may send before its target has answered.
    per_session: u32,
    /// Packets the connection may still send, across every session it opens.
    remaining: AtomicU32,
    /// What `remaining` was created with, which is the ceiling every refund is capped at. Stored
    /// once, so the seed and the cap are one number.
    total: u32,
}

impl Unanswered {
    /// The allowance of a connection whose sessions may each send `per_session` unanswered packets.
    pub(crate) fn new(per_session: u32) -> Self {
        // Saturating for a value an operator chose; the shipped default is asserted not to saturate
        // beside the multiplier.
        let total = per_session.saturating_mul(CONNECTION_UNANSWERED_MULTIPLIER);
        Self {
            per_session,
            remaining: AtomicU32::new(total),
            total,
        }
    }

    /// Packets one session may send before its target has answered. Zero means they are not
    /// counted.
    pub(crate) fn per_session(&self) -> u32 {
        self.per_session
    }

    /// Spends one packet of the connection's allowance, reporting whether there was one to spend.
    ///
    /// `false` is the end of the session that asked, not of the packet: a session that finds this
    /// empty is closed rather than muted. Muting it would leave a socket, a routing entry and a
    /// stream in place until the idle timeout for a client that has already shown what it is doing
    /// with them, and it would let the next session pay nothing to be created.
    ///
    /// Charged only where the per-session budget is charged, so a session whose target has answered
    /// spends nothing here, and neither does a session whose own budget is already spent: a muted
    /// session attempts no packet, and this counts packets a session attempted towards a target
    /// that had not answered. Attempted rather than sent, deliberately: the charge is taken before
    /// `sendto`, so a payload the socket refuses per packet (EMSGSIZE, EPERM, EACCES, ENOBUFS) is
    /// counted without leaving the host. The direction is the safe one for a counter that bounds
    /// reflection.
    pub(crate) fn charge(&self) -> bool {
        if self.per_session == 0 {
            return true;
        }

        self.remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
    }

    /// Gives back what one session charged, once its target has answered.
    ///
    /// The total bounds packets sent to targets that never answer. A session whose target did
    /// answer was not one of those, so what it spent on the way there is returned, and only that.
    /// Without the refund every session's first packet is a charge that nothing repays, and a
    /// long-lived connection opening short answered sessions one after another, which is what DNS
    /// through the tunnel is, spends the total by session count alone.
    ///
    /// Capped at the connection's total so a refund can never exceed what was created with the
    /// connection, whatever the caller's count.
    pub(crate) fn refund(&self, charged: u32) {
        if self.per_session == 0 || charged == 0 {
            return;
        }

        let total = self.total;
        let _ = self
            .remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                Some(remaining.saturating_add(charged).min(total))
            });
    }

    /// The remaining connection-wide unanswered-packet allowance, for tests and Kani proofs.
    #[cfg(any(test, kani))]
    pub(crate) fn remaining(&self) -> u32 {
        self.remaining.load(Ordering::Relaxed)
    }

    /// The initial connection-wide unanswered-packet ceiling, for tests and Kani proofs.
    #[cfg(any(test, kani))]
    pub(crate) fn total(&self) -> u32 {
        self.total
    }
}

/// What one queued datagram costs quinn's datagram send buffer beyond its own bytes, or more.
///
/// quinn charges `size_of` its frame struct per queued datagram, which wraps one `Bytes` and is 32
/// bytes on a 64-bit target. The struct is private to quinn, so twice that is used: a cost counted
/// too high leaves [`DatagramRoom::claim`]'s bound lower than the room, which costs a reading and
/// never a wrong grade.
pub(crate) const QUEUED_DATAGRAM_COST: usize = 2 * std::mem::size_of::<bytes::Bytes>();

/// A lower bound of the room left in quinn's outgoing datagram queue, in the units
/// `quinn::Connection::datagram_send_buffer_space` reports.
///
/// The UDP path reads that room only to say when a send evicts older datagrams
/// (`udp::DatagramPath`), and reading it takes the connection's lock. This holds the last reading
/// less what every session on the connection has queued since, which stays a lower bound because
/// quinn only ever adds room: by sending, by evicting, or by dropping what no longer fits the path.
/// A datagram the bound already covers fits, so it is graded without a reading. Starts at zero, so
/// the first datagram reads.
#[derive(Default)]
pub(crate) struct DatagramRoom(AtomicUsize);

impl DatagramRoom {
    /// Counts a datagram of `len` bytes against the bound if the bound shows room for it, reporting
    /// whether it did.
    ///
    /// `true` means quinn's queue has room for the datagram, by the same `len <= space` comparison
    /// quinn makes, and the bound is lowered by what queuing it costs. `false` changes nothing: the
    /// caller reads the real room and hands the reading to [`Self::reset`].
    ///
    /// `Relaxed`, for the reason [`Unanswered`] gives: the bound is ordered against nothing but
    /// itself, and the compare-and-swap is what makes two sessions' claims both count.
    pub(crate) fn claim(&self, len: usize) -> bool {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |room| {
                (len <= room).then(|| room.saturating_sub(len.saturating_add(QUEUED_DATAGRAM_COST)))
            })
            .is_ok()
    }

    /// Replaces the bound with `space`, read from quinn just before a datagram of `len` bytes is
    /// queued, less what queuing it costs.
    ///
    /// One reading and one queued datagram are not one step, here or in quinn's own API, so a
    /// datagram another session queues between this session's reading and its store is not counted.
    /// The bound can then be that datagram's cost too high, and a later datagram can be graded as
    /// fitting by that much when it did not. A single session is exact. Two separate lock
    /// acquisitions for the reading and the send would have the same interleaving.
    pub(crate) fn reset(&self, space: usize, len: usize) {
        self.0.store(
            space.saturating_sub(len.saturating_add(QUEUED_DATAGRAM_COST)),
            Ordering::Relaxed,
        );
    }

    /// The current lower bound, for tests and Kani proofs.
    #[cfg(any(test, kani))]
    pub(crate) fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests;
