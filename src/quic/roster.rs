//! The connections the endpoint is serving, and those that ended without authenticating while
//! quinn still holds them, which the accept loop decides `max_connections` against.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::task::AbortHandle;

use super::UNAUTHENTICATED_CLOSING_PERIOD;
use super::drivers::Driver;
use super::unauthenticated::AuthGate;

/// One connection this endpoint is serving.
struct Slot {
    /// The peer's address, so the eviction can say whose slot was taken.
    remote: SocketAddr,
    /// Whether a request on this connection has passed the credentials check.
    ///
    /// The very gate [`crate::tunnel::Context`] opens (D76), created here and handed down, so that
    /// the accept loop can read it without reaching into a connection it does not own. It is also
    /// the cell the eviction claims, so a slot is removed only if the eviction won that
    /// compare-and-swap, and the signal that ends the connection when it did.
    gate: AuthGate,
}

/// The slots of a [`Roster`]: the connections being served, and the closing ones.
#[derive(Default)]
struct Slots {
    /// The connections whose task is running, keyed by accept sequence, so the first entry is the
    /// oldest connection.
    living: BTreeMap<u64, Slot>,
    /// The connections that ended without a request authenticating, while quinn still holds them:
    /// the task of each one's driver, keyed by the order in which they ended, so the first entry
    /// is the one that has been closing longest. No gate is kept here, so a connection's share of
    /// the total leaves with its task.
    closing: BTreeMap<u64, AbortHandle>,
    /// The key the next closing slot takes.
    next_closing: u64,
}

impl Slots {
    /// Every slot held, living and closing.
    fn len(&self) -> usize {
        self.living.len() + self.closing.len()
    }
}

/// Packs `(living, closing)` slot counts into one `u64` (`living` in the high 32 bits, `closing`
/// in the low 32 bits), saturating each half at `u32::MAX` so [`Roster::counts`] reads both halves
/// tear-free without locking `Slots`.
pub(crate) fn pack_counts(living: usize, closing: usize) -> u64 {
    let living = u32::try_from(living).unwrap_or(u32::MAX);
    let closing = u32::try_from(closing).unwrap_or(u32::MAX);
    (u64::from(living) << 32) | u64::from(closing)
}

/// Unpacks `(living, closing)` slot counts written by [`pack_counts`].
pub(crate) fn unpack_counts(raw: u64) -> (usize, usize) {
    let living = usize::try_from(raw >> 32).unwrap_or(usize::MAX);
    let closing = usize::try_from(raw & u64::from(u32::MAX)).unwrap_or(usize::MAX);
    (living, closing)
}

/// Publishes the exact `(living, closing)` counts of `slots` to `counts` while the caller holds
/// the `Slots` lock so lock-free readers never observe a torn transition.
fn sync_counts(slots: &Slots, counts: &AtomicU64) {
    counts.store(
        pack_counts(slots.living.len(), slots.closing.len()),
        Ordering::Release,
    );
}

/// The connections this endpoint is serving, ordered by accept sequence, and the connections that
/// ended without authenticating while quinn still holds them.
///
/// What `max_connections` is decided against, and the reason it is a roster rather than a count: at
/// the cap the newcomer is not the only candidate for refusal. Every bound an unauthenticated
/// connection is under is a bound on *one* connection: one idle timeout for the QUIC handshake, one
/// for the HTTP/3 handshake, then twice one for the first request to authenticate (D76). None of
/// them bounds how many slots such connections may hold between them. A peer that completes a
/// handshake about once a second and never sends a credential would hold all 256 of the default
/// slots for as long as it likes, each slot legitimately, while every client with credentials is
/// refused.
///
/// So at the cap the oldest connection that has never authenticated loses its slot to the newcomer,
/// and only a server whose every live connection *has* authenticated refuses. A sub-quota for
/// unauthenticated connections would not do: a legitimate client is unauthenticated at accept time
/// too, so it would have to win a place in the same sub-quota that the flood fills. An
/// authenticated connection is never a candidate, and below the cap none of this runs at all.
///
/// # Closing slots
///
/// A connection on which no request authenticated keeps its slot after its task ends, as a closing
/// slot, until quinn's state of it is gone: until its driver's task ends, which it does when quinn
/// has drained the connection, or when the server ends it [`UNAUTHENTICATED_CLOSING_PERIOD`] after
/// the connection's task ended (`super::drivers`). Without that, a peer that opens attempts at the
/// accept rate and ends each one keeps the accept rate times the period of quinn's states, none of
/// them counted (lab a29 on the dev host: 3,000 to 5,000 states, 90 to 140 MB of heap). A
/// newcomer that needs a slot takes a closing one before any living one: the oldest closing slot's
/// driver is ended at once, which drops quinn's state, and the slot is free. A closing slot is the
/// state of a connection that has already ended, so taking it needs no validated address, and no
/// living connection loses anything. A connection on which a request authenticated gives its slot
/// up when its task ends, and quinn keeps it for its own period, outside the roster.
///
/// An evicted connection leaves the roster when the eviction takes its slot, and comes back as a
/// closing slot when its task ends a moment later. So the roster can hold more than the cap by the
/// connections the last admission evicted, until the next admission takes their closing slots or
/// their period ends. That is one slot at a steady cap.
///
/// `max_connections` is a soft cap on tasks, and an exact one on slots at each admission. A victim
/// leaves the roster the moment it is chosen, while its task takes as long to notice as one poll
/// takes, so for that moment the process is running one more connection than the cap names. That
/// is harmless: what a slot rations is the right to sit here unauthenticated, and a connection in
/// that state holds no tunnel, no target socket and no file descriptor beyond the endpoint's. The
/// resources worth rationing are behind [`crate::tunnel::Quota`], which counts per connection and
/// is not touched by any of this.
///
/// The lock is a `std::sync::Mutex` and is never held across an await, only long enough to walk a
/// map that has at most `max_connections` entries.
///
/// One per server, and never cloned. `slots` is behind an `Arc` because every [`Registration`]
/// holds it as well; the counter is read only here.
pub(crate) struct Roster {
    slots: Arc<Mutex<Slots>>,
    /// Packed `(living, closing)` counts mirrored on every `Slots` mutation for lock-free reads.
    counts: Arc<AtomicU64>,
    /// The sequence number the next registration takes.
    next: AtomicU64,
}

impl Roster {
    pub(crate) fn new() -> Self {
        Self {
            slots: Arc::default(),
            counts: Arc::new(AtomicU64::new(0)),
            next: AtomicU64::new(0),
        }
    }

    /// Poisoning would mean a panic while walking the map; every value in it is a handle whose own
    /// state lives elsewhere, so there is nothing to observe half-written.
    fn slots(&self) -> MutexGuard<'_, Slots> {
        lock(&self.slots)
    }

    /// How many slots are held right now, living and closing.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.slots().len()
    }

    /// How many connections are living, and how many slots are held in all, from one lock-free
    /// tear-free read.
    pub(crate) fn counts(&self) -> (usize, usize) {
        let (living, closing) = unpack_counts(self.counts.load(Ordering::Acquire));
        (living, living.saturating_add(closing))
    }

    /// Enters a connection about to be served, with no driver to end: the slot goes when the
    /// registration is dropped.
    #[cfg(test)]
    fn register(&self, remote: SocketAddr, gate: AuthGate) -> Registration {
        self.register_driven(remote, gate, None)
    }

    /// Enters a connection about to be served, returning the guard that takes it off the roster
    /// again, or makes it a closing slot. `driver` is the task quinn drives the connection with,
    /// when `drivers::accepting` found it.
    pub(crate) fn register_driven(
        &self,
        remote: SocketAddr,
        gate: AuthGate,
        driver: Option<Driver>,
    ) -> Registration {
        let sequence = self.next.fetch_add(1, Ordering::Relaxed);

        {
            let mut slots = self.slots();
            slots.living.insert(
                sequence,
                Slot {
                    remote,
                    gate: gate.clone(),
                },
            );
            sync_counts(&slots, &self.counts);
        }

        Registration {
            slots: self.slots.clone(),
            counts: self.counts.clone(),
            sequence,
            gate,
            driver,
        }
    }

    /// Makes the roster smaller than `cap`: takes closing slots, oldest first, then evicts living
    /// connections that never authenticated, oldest first. Names the victims in the order they
    /// were taken, and says how many slots are left.
    ///
    /// A taken closing slot's driver is ended here, so quinn drops that connection's state at the
    /// driver's next poll. Its timer then finds the slot gone and removes nothing.
    ///
    /// A loop rather than a single eviction, because the cap it is measured against can move. One
    /// victim is all a server that has been sitting at a steady cap ever needs; a `SIGHUP` that
    /// lowers `max_connections` below the number of connections already live leaves the roster over
    /// the new cap, and only this brings it back down. Otherwise the reload would apply to the
    /// newcomer and be ignored for everybody already in, for the lifetime of those connections.
    ///
    /// It stops when there is nothing left that may be taken, which is the same condition the
    /// caller's refusal tests: a remainder at the cap means every live connection has
    /// authenticated. The remainder is read under the guard the loop already holds, so the caller
    /// need not take the lock again.
    ///
    /// One guard for the whole loop, so a connection that ends on another thread mid-loop cannot
    /// make a pass evict one connection too many (D96).
    pub(crate) fn evict_until_below(&self, cap: usize) -> (Vec<SocketAddr>, usize) {
        let mut victims = Vec::new();
        let mut slots = self.slots();

        while slots.len() >= cap {
            let Some((_, driver)) = slots.closing.pop_first() else {
                break;
            };
            // The abort may come before the driver has sent the connection's CONNECTION_CLOSE,
            // since tokio drops a task it has not run yet without a poll. That peer then waits
            // for its own timeout. Even the newest closing slot is taken: a slot that cannot be
            // taken for a time is a slot that a peer can hold for that time.
            driver.abort();
        }
        while slots.len() >= cap {
            let Some(victim) = evict_oldest_from(&mut slots) else {
                break;
            };
            victims.push(victim);
        }

        let remaining = slots.len();
        sync_counts(&slots, &self.counts);
        (victims, remaining)
    }
}

/// Takes the oldest never-authenticated living connection out of `slots` and ends it.
///
/// The victim is removed from the roster here rather than by its own task, so that a burst of
/// accepts at the cap evicts successive connections instead of picking the same one over and over
/// while it winds down. `None` means every living entry left has authenticated.
///
/// The candidacy is decided by winning the gate's compare-and-swap, not by reading it and removing
/// afterwards: a request can authenticate between the read and the removal, and that race would end
/// a connection whose request had just authenticated. A slot whose mark won the swap loses here and
/// stays on the roster; only a slot this function claimed is removed and notified. A closing slot
/// is never a candidate: it holds no gate.
///
/// A free function over the guard, so that [`Roster::evict_until_below`] can run it repeatedly
/// under one guard.
fn evict_oldest_from(slots: &mut Slots) -> Option<SocketAddr> {
    let sequence = *slots
        .living
        .iter()
        .find(|(_, slot)| slot.gate.evict())
        .map(|(sequence, _)| sequence)?;

    let slot = slots.living.remove(&sequence)?;

    Some(slot.remote)
}

/// The slots behind `slots`' lock; [`Roster::slots`] says why poisoning is ignored.
fn lock(slots: &Mutex<Slots>) -> MutexGuard<'_, Slots> {
    slots.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A connection's place on the [`Roster`], given up or turned into a closing slot when its task
/// ends.
///
/// A guard rather than a call at the end of the task, because the task has several endings (a
/// refused handshake, an eviction, a panic), and a slot that outlived any one of them would be a
/// slot nothing can ever give back.
///
/// The gate is read once, as the guard drops. A request task that `conn::handle` asked to abort as
/// it returned can still be inside a poll on another thread, and can mark the gate open after that
/// read; that connection then keeps a closing slot and loses quinn's period after the bound, as if
/// it had not authenticated. Such a connection had been closed already, by whatever ended its
/// task: a bound of the server's, the peer, the idle timeout, a violation, or the failure limit a
/// request reached. So only the closing period of a closed connection is cut. An eviction cannot
/// race so, because it and the authentication take the gate by one compare-and-swap.
pub(crate) struct Registration {
    slots: Arc<Mutex<Slots>>,
    counts: Arc<AtomicU64>,
    sequence: u64,
    gate: AuthGate,
    driver: Option<Driver>,
}

impl Registration {
    /// Takes any attached driver handle out so an atomic eviction step in state-machine tests can
    /// drop the victim registration without implicitly adding a closing slot in the same step.
    #[cfg(test)]
    pub(crate) fn detach_driver(&mut self) -> Option<Driver> {
        self.driver.take()
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut slots = lock(&self.slots);
        // Already gone when an eviction took the entry out; sequence numbers are never reused, so
        // this can only ever remove this connection's own slot.
        slots.living.remove(&self.sequence);

        // A connection whose driver was not found keeps quinn's period outside the roster, and so
        // does one on which a request authenticated. A driver that has ended holds nothing.
        let Some(driver) = self.driver.take() else {
            sync_counts(&slots, &self.counts);
            return;
        };
        if self.gate.is_open() || driver.is_finished() {
            sync_counts(&slots, &self.counts);
            return;
        }

        let ticket = slots.next_closing;
        slots.next_closing = slots.next_closing.wrapping_add(1);
        slots.closing.insert(ticket, driver.abort_handle());
        sync_counts(&slots, &self.counts);
        drop(slots);

        let held = self.slots.clone();
        let counts = self.counts.clone();
        driver.end_after(UNAUTHENTICATED_CLOSING_PERIOD, move || {
            let mut slots = lock(&held);
            slots.closing.remove(&ticket);
            sync_counts(&slots, &counts);
        });
    }
}

#[cfg(test)]
mod tests;
