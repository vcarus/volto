//! The state a connection carries from its accept until a request on it authenticates: the gate
//! that records the authentication, the eviction signal, and the receive budget with the total of
//! one endpoint. What the budget counts is the bytes of the datagrams a connection received,
//! [`UNAUTHENTICATED_DATAGRAM_CHARGE`] for each of them and [`UNAUTHENTICATED_FRAME_CHARGE`] for
//! each STREAM, CRYPTO and DATAGRAM frame among them, because what quinn holds for such a
//! connection follows its datagrams and frames as much as its bytes.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::Notify;
use tracing::debug;

use crate::{h3api, quicapi};

#[cfg(doc)]
use super::close::CloseReason;
mod limits;

pub use limits::*;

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
#[derive(Clone, Debug)]
pub(crate) struct AuthGate(Arc<Cell>);

/// The cell of an [`AuthGate`], the connection's share of the total and its eviction signal.
#[derive(Debug)]
struct Cell {
    state: AtomicU8,
    share: Share,
    /// Ends this connection once an eviction has won `state`. `notify_one` leaves a permit behind,
    /// so a connection evicted before its task has run is still ended by it rather than missing the
    /// signal.
    evicted: Notify,
    /// What the connection had received when its first request authenticated, read by
    /// [`AuthGate::mark_on`] on the transition and kept for the closing line. Empty on a connection
    /// on which no request authenticated.
    at_first: OnceLock<Received>,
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
        Self::counted_in(&UnauthenticatedTotal::default())
    }

    /// A gate nothing has passed yet, whose share counts in `total`.
    pub(crate) fn counted_in(total: &UnauthenticatedTotal) -> Self {
        Self(Arc::new(Cell {
            state: AtomicU8::new(UNKNOWN),
            share: Share {
                total: total.clone(),
                counted: AtomicU64::new(0),
            },
            evicted: Notify::new(),
            at_first: OnceLock::new(),
        }))
    }

    /// Adds `more` of the receive count to the connection's share of the total and returns the
    /// total, or `None` once a request has authenticated, which counts nothing.
    ///
    /// The gate is read again after the add. A `mark` that opened the gate before that read is seen
    /// here, and the share is released here. A `mark` after it releases what this call added,
    /// because its release follows its own compare-and-swap. Every operation is `SeqCst`, so the
    /// two orders are the only ones.
    pub(crate) fn count(&self, more: u64) -> Option<u64> {
        self.count_between(more, || {})
    }

    fn count_between(&self, more: u64, after_first_read: impl FnOnce()) -> Option<u64> {
        if self.is_open() {
            return None;
        }
        after_first_read();
        if more == 0 {
            let total = self.0.share.total.0.load(Ordering::SeqCst);
            return (!self.is_open()).then_some(total);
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

    /// [`AuthGate::mark`] for a request on the connection `quic`. On `First` it also reads what the
    /// connection has received, once and with the function the receive budget uses, and keeps it
    /// for the closing line ([`AuthGate::received_at_first`]).
    ///
    /// The count is read after the transition, so it holds everything the budget could have
    /// counted. A datagram that quinn processes in the moment between the two is in it too, which
    /// can only raise the figure.
    ///
    /// The connection's closing line can be written between the transition and the stored reading.
    /// `conn::handle` does not wait for its request tasks: it returns, drops their set, and the
    /// connection's own task writes the line, while a request task on another worker can be between
    /// the two. The window is one `stats()` call. A line written in it lacks the four `auth_`
    /// fields of a connection that did authenticate. No lock is taken for it.
    pub(crate) fn mark_on(&self, quic: &quicapi::Connection) -> MarkOutcome {
        let outcome = self.mark();
        if outcome == MarkOutcome::First {
            // Only the call that won the transition gets here, so the cell is empty.
            let _ = self.0.at_first.set(Received::of(&quic.stats()));
        }
        outcome
    }

    /// What the connection had received when its first request authenticated, or `None` if no
    /// request on it has.
    pub(super) fn received_at_first(&self) -> Option<Received> {
        self.0.at_first.get().copied()
    }

    /// Claims the connection for eviction and, if this call won, ends it through
    /// [`AuthGate::evicted`]. `true` if this call won.
    ///
    /// Only the accept loop's eviction calls this, through [`crate::quic::roster`]: a slot whose
    /// request authenticated first cannot be taken, and the caller must leave it on the roster.
    pub(crate) fn evict(&self) -> bool {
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

    /// Closes the connection `quic` when it has not authenticated and its count is more than
    /// [`UNAUTHENTICATED_RECEIVE_BUDGET`], or more than [`UNAUTHENTICATED_RECEIVE_FLOOR`] while the
    /// counts of every such connection together are more than [`UNAUTHENTICATED_RECEIVE_TOTAL`],
    /// and returns once it has. Once a request has authenticated it never returns and reads
    /// nothing.
    ///
    /// A connection's count is the bytes of the UDP datagrams quinn processed for it,
    /// [`UNAUTHENTICATED_DATAGRAM_CHARGE`] for each of them and [`UNAUTHENTICATED_FRAME_CHARGE`]
    /// for each STREAM, CRYPTO and DATAGRAM frame quinn decoded from them, read from one `stats()`
    /// call. It is read on an interval because no event of this crate sees every datagram: one
    /// quinn cannot decrypt, or one whose data quinn holds already, wakes nothing here. Each read
    /// adds what the count grew by since the last one to the connection's share of the total,
    /// through this gate, which takes the share off again when a request authenticates and when the
    /// connection ends.
    ///
    /// The total is read in the same atomic add that adds this connection's count, so it holds no
    /// share a gate had released before that moment. It lacks what other connections received since
    /// their last read, less than one interval's arrivals. It can also hold a share whose release
    /// follows a moment later, and that share can be a whole connection's that is being closed at
    /// that moment, up to its budget and one interval's arrivals. So a check can read the sum over
    /// the total when it is not, and close a connection that a read a moment later would have
    /// left open. Such a close falls only on a connection past the floor, which no client of ours
    /// reaches before its first request authenticates.
    ///
    /// The close is the one D76's silence bound makes, `H3_NO_ERROR` and a DEBUG line, since the
    /// peer broke no rule of the protocol; the closing line names it [`CloseReason::ReceiveBudget`]
    /// for both causes, and the DEBUG line says which. Before the handshake completes quinn sends
    /// it as `APPLICATION_ERROR` with no reason (RFC 9000 §10.2.3).
    ///
    /// The DEBUG lines name the target `volto::quic::server`, the module of the accept loop that
    /// runs this check, which also writes the lines of a handshake that failed, lapsed or was
    /// evicted. A filter that selects that module selects these lines with them. Their
    /// `received_bytes` is the connection's count, its bytes with the charge for its frames, and
    /// `unauthenticated_bytes` the sum of the counts; both are in the unit of the constants they
    /// are printed beside.
    pub(super) async fn over_budget(&self, quic: &quicapi::Connection) {
        let mut counted = 0;
        let sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(sleep);
        loop {
            let received = unauthenticated_count(&quic.stats());
            let Some(total) = self.count(received.saturating_sub(counted)) else {
                return std::future::pending().await;
            };
            counted = received;
            match budget_trip(received, total) {
                Some(BudgetTrip::Connection) => {
                    // One line per connection, which ends here (D97).
                    debug!(
                        target: "volto::quic::server",
                        remote = %quic.remote_address(),
                        received_bytes = received,
                        budget_bytes = UNAUTHENTICATED_RECEIVE_BUDGET,
                        "closing a connection that received more than its budget before authenticating"
                    );
                }
                Some(BudgetTrip::Total) => {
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
                }
                None => {
                    let now = tokio::time::Instant::now();
                    sleep
                        .as_mut()
                        .reset(now.checked_add(RECEIVE_CHECK_INTERVAL).unwrap_or(now));
                    (&mut sleep).await;
                    continue;
                }
            }
            quic.close(
                h3api::varint(h3api::Code::H3_NO_ERROR),
                b"received too much before a request authenticated",
            );
            return;
        }
    }
}

/// What a connection that has not authenticated is held to: the bytes of the UDP datagrams it
/// received, [`UNAUTHENTICATED_DATAGRAM_CHARGE`] for each of those datagrams, and
/// [`UNAUTHENTICATED_FRAME_CHARGE`] for each STREAM, CRYPTO and DATAGRAM frame among them.
fn unauthenticated_count(stats: &quicapi::ConnectionStats) -> u64 {
    Received::of(stats).count()
}

/// The three readings of quinn's counters that the receive count is made of, from one `stats()`
/// call.
///
/// quinn counts a datagram in `udp_rx` when the connection processes it. The datagram the
/// connection was accepted on is not in `udp_rx`, because quinn processes it inside the accept on
/// another path (quinn-proto 0.11.19 `Connection::handle_first_packet`); its frames are counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Received {
    /// The bytes of the UDP datagrams.
    pub(crate) bytes: u64,
    /// The UDP datagrams.
    pub(crate) datagrams: u64,
    /// The STREAM, CRYPTO and DATAGRAM frames among them.
    pub(crate) frames: u64,
}

impl Received {
    /// The readings in `stats`.
    fn of(stats: &quicapi::ConnectionStats) -> Self {
        Self {
            bytes: stats.udp_rx.bytes,
            datagrams: stats.udp_rx.datagrams,
            frames: stats
                .frame_rx
                .stream
                .saturating_add(stats.frame_rx.crypto)
                .saturating_add(stats.frame_rx.datagram),
        }
    }

    /// The receive count: the bytes, [`UNAUTHENTICATED_DATAGRAM_CHARGE`] for each datagram and
    /// [`UNAUTHENTICATED_FRAME_CHARGE`] for each frame.
    pub(crate) fn count(self) -> u64 {
        self.bytes
            .saturating_add(
                self.datagrams
                    .saturating_mul(UNAUTHENTICATED_DATAGRAM_CHARGE),
            )
            .saturating_add(self.frames.saturating_mul(UNAUTHENTICATED_FRAME_CHARGE))
    }
}

/// The counts the receive check last read on every live connection of one endpoint that has not
/// authenticated, summed; see [`UNAUTHENTICATED_RECEIVE_TOTAL`].
///
/// Each connection adds to it through its [`AuthGate`], and only what it added is ever taken off,
/// so the sum never goes below zero and holds nothing of a connection that has ended.
#[derive(Clone, Debug, Default)]
pub(crate) struct UnauthenticatedTotal(Arc<AtomicU64>);

impl UnauthenticatedTotal {
    /// Current receive charge summed across every live unauthenticated connection on this
    /// endpoint.
    pub(crate) fn current_bytes(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// One connection's part of an [`UnauthenticatedTotal`].
///
/// The total is raised before `counted` and `counted` is taken before the total is lowered, so at
/// every moment the total is at least the sum of every share's `counted`, and a release cannot
/// take it below zero.
#[derive(Debug)]
struct Share {
    total: UnauthenticatedTotal,
    counted: AtomicU64,
}

impl Share {
    /// Adds `more` and returns the total just after.
    fn add(&self, more: u64) -> u64 {
        let total = self
            .total
            .0
            .fetch_add(more, Ordering::SeqCst)
            .saturating_add(more);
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

#[cfg(test)]
mod tests;
