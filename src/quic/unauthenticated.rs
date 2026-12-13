//! The state a connection carries from its accept until a request on it authenticates: the gate
//! that records the authentication, the eviction signal, and the receive budget with the total of
//! one endpoint.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Notify;
use tracing::debug;

use crate::{h3api, quicapi};

#[cfg(doc)]
use super::close::CloseReason;
#[cfg(doc)]
use super::transport::{
    INITIAL_BIDI_STREAMS, INITIAL_CONNECTION_RECEIVE_WINDOW, MAX_PEER_UNI_STREAMS,
};

/// Whether a request on a connection has passed the credentials check, shared by everything that
/// asks.
///
/// One cell with three states and two transitions. Its readers are in three modules: the accept
/// loop's eviction candidacy (D80), the bound on how long a connection may say nothing (D76), and
/// the stream allowance of `transport` (D98). A request opens the gate with [`AuthGate::mark`], and
/// the accept loop claims it for eviction with `AuthGate::evict`; both are a compare-and-swap from
/// `UNKNOWN`, so whichever wins is the only transition. That is the whole point: an eviction cannot
/// take a connection whose request has just authenticated, and a request cannot proceed on a
/// connection the accept loop has already taken.
///
/// The two transitions are deliberately not one `store`. `mark` reports which of the three outcomes
/// it got, because the unknown-to-authenticated edge is what raises the stream allowance and must
/// happen exactly once however many requests authenticate at the same moment; `evict` reports
/// whether it won, because only a winning eviction may remove the slot and notify the connection. A
/// newtype rather than the atomic it wraps, because that invariant cannot survive as a convention
/// across three modules: a plain `store` written anywhere in them compiles and silently skips the
/// raise or reopens an evicted connection.
///
/// The gate also holds the connection's share of [`UnauthenticatedTotal`], because the transition
/// to authenticated is the moment the share has to leave the total. `mark` releases it on that
/// transition, and the gate's last clone releases it when it is dropped, however the connection
/// ends.
#[derive(Clone, Debug, Default)]
pub(crate) struct AuthGate(Arc<Cell>);

/// The cell of an [`AuthGate`], the connection's share of the total and its eviction signal.
#[derive(Debug, Default)]
struct Cell {
    state: AtomicU8,
    share: Share,
    /// Ends this connection once an eviction has won `state`. `notify_one` leaves a permit behind,
    /// so a connection evicted before its task has run is still ended by it rather than missing the
    /// signal.
    evicted: Notify,
}

/// Nothing has passed through this gate yet.
const UNKNOWN: u8 = 0;
/// A request passed the credentials check; the gate stays open for the connection's life.
const AUTHENTICATED: u8 = 1;
/// An eviction took the connection's slot; no request on it may proceed.
const EVICTED: u8 = 2;

/// What one pass through an [`AuthGate`] found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MarkOutcome {
    /// This call won the transition from unknown to authenticated, so it must raise the
    /// connection's stream allowance.
    First,
    /// The gate was already open; the request proceeds and grants nothing.
    Already,
    /// An eviction won the transition first; the request must not proceed.
    Evicted,
}

impl AuthGate {
    /// A gate nothing has passed yet, whose share counts in a total of its own.
    #[cfg(test)]
    pub(crate) fn closed() -> Self {
        Self::default()
    }

    /// A gate nothing has passed yet, whose share counts in `total`.
    pub(super) fn counted_in(total: &UnauthenticatedTotal) -> Self {
        Self(Arc::new(Cell {
            state: AtomicU8::new(UNKNOWN),
            share: Share {
                total: total.clone(),
                counted: AtomicU64::new(0),
            },
            evicted: Notify::new(),
        }))
    }

    /// Adds `more` received bytes to the connection's share of the total and returns the total,
    /// or `None` once a request has authenticated, which counts nothing.
    ///
    /// The gate is read again after the add. A `mark` that opened the gate before that read is seen
    /// here, and the share is released here. A `mark` after it releases what this call added,
    /// because its release follows its own compare-and-swap. Every operation is `SeqCst`, so the
    /// two orders are the only ones.
    fn count(&self, more: u64) -> Option<u64> {
        if self.is_open() {
            return None;
        }
        let total = self.0.share.add(more);
        if self.is_open() {
            self.0.share.release();
            return None;
        }
        Some(total)
    }

    /// Records that a request passed the credentials check.
    ///
    /// `First` if this call won the transition and so must raise the stream allowance, `Already` if
    /// it was open, `Evicted` if the accept loop had already taken the slot. A compare-and-swap
    /// names exactly one winner however many race. `SeqCst` because the release of the share that
    /// follows a win is ordered against [`AuthGate::count`], which reads this cell around its add.
    pub(crate) fn mark(&self) -> MarkOutcome {
        match self.0.state.compare_exchange(
            UNKNOWN,
            AUTHENTICATED,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => {
                self.0.share.release();
                MarkOutcome::First
            }
            Err(AUTHENTICATED) => MarkOutcome::Already,
            // The failure value is the cell as it stood, and the two states a compare-and-swap from
            // `UNKNOWN` can lose to are authenticated and evicted. Only the latter reaches this
            // arm.
            Err(_) => MarkOutcome::Evicted,
        }
    }

    /// Claims the connection for eviction and, if this call won, ends it through
    /// [`AuthGate::evicted`]. `true` if this call won.
    ///
    /// Only the accept loop's eviction calls this, through [`crate::quic::roster`]: a slot whose
    /// request authenticated first cannot be taken, and the caller must leave it on the roster.
    pub(super) fn evict(&self) -> bool {
        let won = self
            .0
            .state
            .compare_exchange(UNKNOWN, EVICTED, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();
        if won {
            self.0.evicted.notify_one();
        }
        won
    }

    /// Returns once an eviction has won this gate, also when it won before this call.
    pub(super) async fn evicted(&self) {
        self.0.evicted.notified().await;
    }

    /// Whether a request has passed the credentials check.
    ///
    /// True only for the authenticated state: a gate an eviction took answers false, so the
    /// connection stays under every pre-authentication bound for the moment it has left.
    pub(crate) fn is_open(&self) -> bool {
        self.0.state.load(Ordering::SeqCst) == AUTHENTICATED
    }

    /// Closes the connection `quic` when it has not authenticated and has received more than
    /// [`UNAUTHENTICATED_RECEIVE_BUDGET`], or more than [`UNAUTHENTICATED_RECEIVE_FLOOR`] while
    /// every such connection together has received more than [`UNAUTHENTICATED_RECEIVE_TOTAL`], and
    /// returns once it has. Once a request has authenticated it never returns and reads nothing.
    ///
    /// Read on an interval because no event of this crate sees every byte: a datagram quinn cannot
    /// decrypt, or one whose data quinn holds already, wakes nothing here. Each read adds what
    /// arrived since the last one to the connection's share of the total, through this gate, which
    /// takes the share off again when a request authenticates and when the connection ends.
    ///
    /// The total is read in the same atomic add that adds this connection's bytes, so it holds no
    /// share a gate had released before that moment. It can hold a share whose release follows a
    /// moment later, and it lacks what other connections received since their last read. Either way
    /// the error is less than one interval's arrivals, which the bound on the total already allows
    /// for. A close it causes falls only on a connection past the floor, which no client of ours
    /// reaches before its first request authenticates.
    ///
    /// The close is the one D76's silence bound makes, `H3_NO_ERROR` and a DEBUG line, since the
    /// peer broke no rule of the protocol; the closing line names it [`CloseReason::ReceiveBudget`]
    /// for both causes, and the DEBUG line says which. Before the handshake completes quinn sends
    /// it as `APPLICATION_ERROR` with no reason (RFC 9000 §10.2.3).
    ///
    /// The DEBUG lines name the target `volto::quic::server`, the module of the accept loop that
    /// runs this check, which also writes the lines of a handshake that failed, lapsed or was
    /// evicted. A filter that selects that module selects these lines with them.
    pub(super) async fn over_budget(&self, quic: &quicapi::Connection) {
        let mut counted = 0;
        loop {
            let received = quic.stats().udp_rx.bytes;
            let Some(total) = self.count(received.saturating_sub(counted)) else {
                return std::future::pending().await;
            };
            counted = received;
            if received > UNAUTHENTICATED_RECEIVE_BUDGET {
                // One line per connection, which ends here (D97).
                debug!(
                    target: "volto::quic::server",
                    remote = %quic.remote_address(),
                    received_bytes = received,
                    budget_bytes = UNAUTHENTICATED_RECEIVE_BUDGET,
                    "closing a connection that received more than its budget before authenticating"
                );
            } else if total > UNAUTHENTICATED_RECEIVE_TOTAL
                && received > UNAUTHENTICATED_RECEIVE_FLOOR
            {
                debug!(
                    target: "volto::quic::server",
                    remote = %quic.remote_address(),
                    received_bytes = received,
                    floor_bytes = UNAUTHENTICATED_RECEIVE_FLOOR,
                    unauthenticated_bytes = total,
                    total_bytes = UNAUTHENTICATED_RECEIVE_TOTAL,
                    "closing a connection past the floor while the connections that have not \
                     authenticated received more than their total"
                );
            } else {
                tokio::time::sleep(RECEIVE_CHECK_INTERVAL).await;
                continue;
            }
            quic.close(
                h3api::varint(h3api::Code::H3_NO_ERROR),
                b"received too much before a request authenticated",
            );
            return;
        }
    }
}

/// The bytes the receive check last read on every live connection of one endpoint that has not
/// authenticated, summed; see [`UNAUTHENTICATED_RECEIVE_TOTAL`].
///
/// Each connection adds to it through its [`AuthGate`], and only what it added is ever taken off,
/// so the sum never goes below zero and holds nothing of a connection that has ended.
#[derive(Clone, Debug, Default)]
pub(crate) struct UnauthenticatedTotal(Arc<AtomicU64>);

/// One connection's part of an [`UnauthenticatedTotal`].
///
/// The total is raised before `counted` and `counted` is taken before the total is lowered, so at
/// every moment the total is at least the sum of every share's `counted`, and a release cannot
/// take it below zero.
#[derive(Debug, Default)]
struct Share {
    total: UnauthenticatedTotal,
    counted: AtomicU64,
}

impl Share {
    /// Adds `more` and returns the total just after.
    fn add(&self, more: u64) -> u64 {
        let total = self.total.0.fetch_add(more, Ordering::SeqCst) + more;
        self.counted.fetch_add(more, Ordering::SeqCst);
        total
    }

    /// Takes everything this share added off the total. A second call takes nothing.
    fn release(&self) {
        let counted = self.counted.swap(0, Ordering::SeqCst);
        self.total.0.fetch_sub(counted, Ordering::SeqCst);
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.release();
    }
}

/// How often [`AuthGate::over_budget`] reads what a connection has received.
///
/// A connection can receive this long's worth past the budget before it is closed: 2.5 MB at
/// 200 Mbit/s, 12.5 MB at 1 Gbit/s, and the connections arriving on one link share that rate. A
/// read is a lock of the connection's state and a copy of its counts, so `max_connections`
/// unauthenticated connections at the default 256 make 2560 a second.
const RECEIVE_CHECK_INTERVAL: Duration = Duration::from_millis(100);

/// Bytes of UDP datagrams a connection may receive before a request on it authenticates.
///
/// What quinn keeps for a connection is a slice of a datagram routed to it, each datagram in an
/// allocation of its own (`unbatch`). quinn counts every datagram it routes to a connection, whole,
/// in the connection's received bytes: one it cannot decrypt, one whose data it holds already, and
/// the packets coalesced behind the first. Its flow control counts stream data by offset and not
/// the datagrams the data keeps alive, so this count, not a receive window, bounds what a peer that
/// has proved nothing can make the process hold. A connection past it is closed from its accept
/// until its first request passes the credentials check (`AuthGate::over_budget`); an
/// authenticated connection is never counted. A connection can pass it by what arrives in one
/// interval of the check. What all such connections may receive together is
/// [`UNAUTHENTICATED_RECEIVE_TOTAL`].
///
/// What one connection can make the process hold is the datagrams it received and quinn's
/// bookkeeping for the pieces of stream and CRYPTO data it holds, which this count does not see.
/// quinn keeps at most 2048 pieces in one reassembly buffer before it merges them, and a connection
/// has at most 35 such buffers before it authenticates: one per stream it may open
/// ([`INITIAL_BIDI_STREAMS`], [`MAX_PEER_UNI_STREAMS`]) and one for the CRYPTO frames of each
/// packet number space, which quinn keeps after it discards the space's keys. A piece costs 96
/// bytes beyond its datagram, a 56-byte heap entry and the 40-byte shared header of its `Bytes`, so
/// the bookkeeping is at most about 7 MB. With its datagrams, a connection at this budget holds at
/// most about 11.5 MB. A connection whose peer has sent 1-RTT packets also holds about 0.19 MB that
/// does not grow with what it receives. Measured on quinn-proto 0.11.19 (D151).
///
/// A client sends less before its first request authenticates: its handshake flights, a few KB; a
/// SETTINGS frame of at most 64 KiB; the HEADERS of its first requests, within the 1 MiB budget;
/// stream data within [`INITIAL_CONNECTION_RECEIVE_WINDOW`], 1 MiB; and HTTP Datagrams within
/// `DATAGRAM_RECEIVE_BUFFER`, 1.25 MB. That is about 3.4 MB, and 4 MiB leaves a fifth on top for
/// packet headers, AEAD tags and retransmissions. A client authenticates one round trip after its
/// handshake, when its congestion window has let it send a small part of that.
pub const UNAUTHENTICATED_RECEIVE_BUDGET: u64 = 4 * 1024 * 1024;

/// Bytes of UDP datagrams that the connections of one endpoint which have not authenticated may
/// have received together before those past [`UNAUTHENTICATED_RECEIVE_FLOOR`] are closed.
///
/// The sum is of what the receive check last read on each such connection
/// (`AuthGate::over_budget`). A connection's share leaves it when a request on the connection
/// authenticates and when the connection ends, whichever way it ends, because its `AuthGate` takes
/// the share off on both. While the sum is at or under this total, each connection has its
/// [`UNAUTHENTICATED_RECEIVE_BUDGET`]. While the sum is over it, a connection that has not
/// authenticated and has received more than the floor is closed at its next check, the close the
/// budget makes.
///
/// So the sum is at most the larger of this total and `max_connections` times the floor, plus what
/// arrives within one interval of the check. At the default `max_connections` of 256 both terms are
/// 16 MiB. With `max_connections` = 0, which sets no cap, the second term grows with the number of
/// connections.
///
/// A counted byte makes the process hold at most about 4.1 bytes of heap, 4.4 bytes in allocator
/// blocks: that is a piece of one byte in the smallest datagram that leaves a piece held, 31 bytes.
/// So 16 MiB of counted bytes holds at most about 69 MB, 74 MB in allocator blocks, and each
/// connection adds the 0.19 MB that does not grow. Measured on quinn-proto 0.11.19 with the macOS
/// allocator and with mimalloc (D151).
pub const UNAUTHENTICATED_RECEIVE_TOTAL: u64 = 16 * 1024 * 1024;

/// Bytes a connection that has not authenticated may receive whatever the other such connections
/// have received; see [`UNAUTHENTICATED_RECEIVE_TOTAL`].
///
/// A client of ours is far under it when its first request authenticates. Measured at the server at
/// that moment: 3955 bytes in 4 datagrams from `bauta`, and 3940 bytes in 5 datagrams from the test
/// client on rustls that offers ECH with X25519MLKEM768 first. A client sends its first request in
/// its first flight after the handshake, which its initial congestion window limits; RFC 9002 §7.2
/// recommends ten datagrams, about 14 KB. So the floor does not reach a client whose first request
/// authenticates, also while the total is exceeded.
pub const UNAUTHENTICATED_RECEIVE_FLOOR: u64 = 64 * 1024;

const _: () = assert!(UNAUTHENTICATED_RECEIVE_FLOOR < UNAUTHENTICATED_RECEIVE_BUDGET);
const _: () = assert!(UNAUTHENTICATED_RECEIVE_BUDGET < UNAUTHENTICATED_RECEIVE_TOTAL);

#[cfg(test)]
mod tests {
    use super::*;

    /// The gate's three outcomes, and the order they can happen in.
    ///
    /// A fresh gate answers `First` to the request that wins the transition and `Already` to every
    /// later one, which is what makes the stream allowance a property of the connection rather than
    /// of a request.
    #[test]
    fn the_first_pass_is_named_once_and_later_ones_are_already() {
        let gate = AuthGate::closed();

        assert_eq!(gate.mark(), MarkOutcome::First);
        assert_eq!(gate.mark(), MarkOutcome::Already);
        assert!(gate.is_open());
    }

    /// An eviction is terminal: the request that was racing it must not proceed.
    ///
    /// The eviction and the authentication are one compare-and-swap each on the same cell, so
    /// whichever wins is the only transition. Here the eviction won, and `mark` has to report that
    /// rather than opening the gate.
    #[test]
    fn an_evicted_gate_cannot_authenticate() {
        let gate = AuthGate::closed();

        assert!(gate.evict(), "the first eviction of a fresh gate wins");
        assert_eq!(
            gate.mark(),
            MarkOutcome::Evicted,
            "a request that arrives after the eviction must be refused"
        );
        assert!(!gate.is_open(), "an evicted gate is not open");
        assert!(!gate.evict(), "and a second eviction cannot win");
    }

    /// An authenticated gate cannot be evicted.
    ///
    /// The other side of the same swap: once a request has opened the gate, the accept loop must
    /// not be able to take the connection's slot back, because the connection is no longer a
    /// candidate for eviction.
    #[test]
    fn an_authenticated_gate_cannot_be_evicted() {
        let gate = AuthGate::closed();
        assert_eq!(gate.mark(), MarkOutcome::First);

        assert!(
            !gate.evict(),
            "an eviction must lose the compare-and-swap against a mark that won"
        );
        assert!(gate.is_open(), "an authenticated gate stays open");
        assert_eq!(gate.mark(), MarkOutcome::Already);
    }

    /// What the total holds now.
    fn sum(total: &UnauthenticatedTotal) -> u64 {
        total.0.load(Ordering::SeqCst)
    }

    /// A connection's share leaves the total when its gate opens, and later reads add nothing.
    #[test]
    fn a_share_leaves_the_total_when_a_request_authenticates() {
        let total = UnauthenticatedTotal::default();
        let first = AuthGate::counted_in(&total);
        let second = AuthGate::counted_in(&total);

        assert_eq!(first.count(100), Some(100));
        assert_eq!(second.count(50), Some(150));
        assert_eq!(
            first.count(10),
            Some(160),
            "a later read adds what arrived since"
        );

        assert_eq!(first.mark(), MarkOutcome::First);
        assert_eq!(sum(&total), 50, "the opened gate's 110 bytes are gone");
        assert_eq!(
            first.count(1000),
            None,
            "an authenticated connection is not counted"
        );
        assert_eq!(sum(&total), 50);
    }

    /// A connection's share leaves the total when the gate's last clone is dropped, however the
    /// connection ended, and an evicted gate is counted until then.
    #[test]
    fn a_share_leaves_the_total_when_its_last_gate_is_dropped() {
        let total = UnauthenticatedTotal::default();
        let gate = AuthGate::counted_in(&total);
        let clone = gate.clone();
        assert!(gate.evict());
        assert_eq!(
            gate.count(70),
            Some(70),
            "an evicted connection is still counted"
        );

        drop(gate);
        assert_eq!(sum(&total), 70, "a clone still holds the share");
        drop(clone);
        assert_eq!(sum(&total), 0);
    }

    /// Many gates counting, opening and dropping at once leave the total at zero.
    #[test]
    fn concurrent_counts_and_releases_return_the_total_to_zero() {
        let total = UnauthenticatedTotal::default();
        std::thread::scope(|scope| {
            for n in 0..8u64 {
                let total = &total;
                scope.spawn(move || {
                    for round in 0..1000u64 {
                        let gate = AuthGate::counted_in(total);
                        let reader = gate.clone();
                        let counting = std::thread::spawn(move || {
                            for _ in 0..4 {
                                let _ = reader.count(n + round + 1);
                            }
                        });
                        if round % 2 == 0 {
                            let _ = gate.mark();
                        }
                        counting.join().expect("the counting thread");
                        drop(gate);
                    }
                });
            }
        });
        assert_eq!(sum(&total), 0);
    }
}
