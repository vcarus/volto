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
pub(super) struct Roster {
    slots: Arc<Mutex<Slots>>,
    /// The sequence number the next registration takes.
    next: AtomicU64,
}

impl Roster {
    pub(super) fn new() -> Self {
        Self {
            slots: Arc::default(),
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

    /// How many connections are living, and how many slots are held in all, from one read.
    pub(super) fn counts(&self) -> (usize, usize) {
        let slots = self.slots();
        (slots.living.len(), slots.len())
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
    pub(super) fn register_driven(
        &self,
        remote: SocketAddr,
        gate: AuthGate,
        driver: Option<Driver>,
    ) -> Registration {
        let sequence = self.next.fetch_add(1, Ordering::Relaxed);

        self.slots().living.insert(
            sequence,
            Slot {
                remote,
                gate: gate.clone(),
            },
        );

        Registration {
            slots: self.slots.clone(),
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
    pub(super) fn evict_until_below(&self, cap: usize) -> (Vec<SocketAddr>, usize) {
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
pub(super) struct Registration {
    slots: Arc<Mutex<Slots>>,
    sequence: u64,
    gate: AuthGate,
    driver: Option<Driver>,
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
            return;
        };
        if self.gate.is_open() || driver.is_finished() {
            return;
        }

        let ticket = slots.next_closing;
        slots.next_closing += 1;
        slots.closing.insert(ticket, driver.abort_handle());
        drop(slots);

        let held = self.slots.clone();
        driver.end_after(UNAUTHENTICATED_CLOSING_PERIOD, move || {
            lock(&held).closing.remove(&ticket);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // The roster
    // -----------------------------------------------------------------------

    /// A documentation address (RFC 5737 §3) with `n` in its last octet.
    fn peer(n: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, n], 443))
    }

    /// A gate a request has already passed, for the rosters that are about what an authenticated
    /// connection is owed.
    fn authenticated_gate() -> AuthGate {
        let gate = AuthGate::closed();
        assert_eq!(
            gate.mark(),
            super::super::unauthenticated::MarkOutcome::First,
            "the first pass through a gate is the first"
        );
        gate
    }

    /// Registers `count` connections that have never authenticated, keeping the registrations
    /// alive: dropping one gives its slot straight back.
    fn park(roster: &Roster, count: u8) -> Vec<Registration> {
        (0..count)
            .map(|n| roster.register(peer(n), AuthGate::closed()))
            .collect()
    }

    /// A cap that has just been lowered is caught up with, not lived over.
    ///
    /// Five live and a cap of two leaves room for the newcomer, so four go: the loop stops at one,
    /// and the arrival that runs it makes two.
    #[test]
    fn a_lowered_cap_evicts_until_there_is_room() {
        let roster = Roster::new();
        let _parked = park(&roster, 5);

        let (victims, remaining) = roster.evict_until_below(2);
        assert_eq!(
            victims,
            vec![peer(0), peer(1), peer(2), peer(3)],
            "the victims must be the oldest four, oldest first"
        );
        assert_eq!(roster.len(), 1, "one slot is left for the newcomer");
        assert_eq!(
            remaining,
            roster.len(),
            "the remainder is the roster's length"
        );
    }

    /// The loop stops when there is nothing left it may take, which is what makes the accept loop
    /// refuse rather than spin.
    #[test]
    fn eviction_stops_when_every_connection_has_authenticated() {
        let roster = Roster::new();

        let mut held = Vec::new();
        for n in 0..3 {
            held.push(roster.register(peer(n), authenticated_gate()));
        }

        let (victims, remaining) = roster.evict_until_below(1);
        assert!(
            victims.is_empty(),
            "an authenticated connection must never lose its slot"
        );
        assert_eq!(roster.len(), 3, "and must still be on the roster");
        assert_eq!(remaining, 3, "which is the remainder the caller refuses on");
    }

    /// An authenticated slot is skipped even when the scan reaches it first: the scan walks past it
    /// rather than stopping.
    #[test]
    fn an_authenticated_slot_is_skipped_and_the_next_candidate_is_taken() {
        let roster = Roster::new();
        let mut held = Vec::new();

        held.push(roster.register(peer(0), authenticated_gate()));
        for n in 1..3 {
            held.push(roster.register(peer(n), AuthGate::closed()));
        }

        assert_eq!(
            evict_oldest_from(&mut roster.slots()),
            Some(peer(1)),
            "the oldest never-authenticated connection must be the victim"
        );
        assert_eq!(roster.len(), 2, "the authenticated slot must stay");
        assert_eq!(
            evict_oldest_from(&mut roster.slots()),
            Some(peer(2)),
            "and the next scan must reach the remaining candidate"
        );
        assert_eq!(roster.len(), 1, "only the authenticated connection is left");
        assert_eq!(
            evict_oldest_from(&mut roster.slots()),
            None,
            "with nothing left that may be taken"
        );
    }

    /// Why the accept loop asks whether there is a cap before applying one.
    ///
    /// `max_connections = 0` means "no limit", and the guard in [`Server::admit`] is the whole of
    /// that meaning. Handed to this arithmetic as a number, zero is the harshest cap there could be
    /// -- every roster is at or above it -- so each arrival would empty the roster and then be
    /// refused for finding it still full. The configuration would mean the opposite of what it
    /// says.
    #[test]
    fn a_cap_of_zero_would_empty_the_roster_if_it_were_ever_applied() {
        let roster = Roster::new();
        let _parked = park(&roster, 3);

        let (victims, remaining) = roster.evict_until_below(0);
        assert_eq!(victims, vec![peer(0), peer(1), peer(2)]);
        assert_eq!(remaining, 0);
        assert_eq!(
            roster.len(),
            0,
            "and then there would be nobody left to refuse"
        );
    }

    /// A signal sent before the victim is listening must not be lost.
    ///
    /// A slot is taken in `serve` before the connection's task has polled anything, so an eviction
    /// can arrive between the registration and the `select!` that waits on it. `Notify::notify_one`
    /// leaves a permit behind for exactly that, and the whole pre-handshake eviction path rests on
    /// it: with a plain channel send, or a `Notify` whose permit did not persist, the victim would
    /// wait out its handshake deadline instead.
    #[tokio::test]
    async fn an_eviction_that_arrives_first_is_still_delivered() {
        let roster = Roster::new();
        let gate = AuthGate::closed();
        let _registration = roster.register(peer(0), gate.clone());

        assert_eq!(evict_oldest_from(&mut roster.slots()), Some(peer(0)));

        // Nothing was awaiting the signal when it was sent, and it is still there to be collected.
        tokio::time::timeout(std::time::Duration::from_secs(5), gate.evicted())
            .await
            .expect("the permit `notify_one` stored must outlive the send");
    }

    /// A dropped registration gives the slot back, and takes nobody else's.
    ///
    /// The guard is what makes the cap survive the several ways a connection task can end, and
    /// sequence numbers are never reused, so a late drop can only ever remove its own entry,
    /// including after an eviction has already removed it.
    #[test]
    fn a_registration_gives_back_only_its_own_slot() {
        let roster = Roster::new();
        let mut parked = park(&roster, 3);

        // The middle one leaves of its own accord.
        let middle = parked.remove(1);
        drop(middle);
        assert_eq!(roster.len(), 2);

        // The oldest is evicted, and its guard is dropped afterwards: the entry is already gone,
        // and the drop must not reach the third connection's.
        assert_eq!(evict_oldest_from(&mut roster.slots()), Some(peer(0)));
        drop(parked.remove(0));
        assert_eq!(roster.len(), 1);
        assert_eq!(
            evict_oldest_from(&mut roster.slots()),
            Some(peer(2)),
            "the survivor must be the one nobody gave up"
        );
    }

    // -----------------------------------------------------------------------
    // Closing slots
    // -----------------------------------------------------------------------

    /// A driver whose task runs `future`, as `drivers::accepting` finds one.
    fn driven(future: impl std::future::Future<Output = ()> + Send + 'static) -> Driver {
        use super::super::drivers;
        let runtime = drivers::Runtime::new(crate::quicapi::default_runtime().expect("Tokio"));
        let ((), driver) = drivers::accepting(|| {
            crate::quicapi::Runtime::spawn(&runtime, Box::pin(future));
        });
        driver.expect("one spawn")
    }

    /// Waits until `roster` holds `held` slots, for at most half the closing period, so the timer
    /// cannot be what gave a slot back.
    async fn holds(roster: &Roster, held: usize) {
        let until = tokio::time::Instant::now() + UNAUTHENTICATED_CLOSING_PERIOD / 2;
        while roster.len() != held {
            assert!(
                tokio::time::Instant::now() < until,
                "{} slots",
                roster.len()
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// A connection that ended without authenticating keeps a closing slot while its driver runs,
    /// and the slot goes when the driver ends by itself.
    #[tokio::test]
    async fn a_closing_slot_lasts_as_long_as_the_driver() {
        let roster = Roster::new();
        let (drained, drain) = tokio::sync::oneshot::channel::<()>();
        let driver = driven(async move {
            let _ = drain.await;
        });
        drop(roster.register_driven(peer(0), AuthGate::closed(), Some(driver)));
        assert_eq!(roster.counts(), (0, 1), "a closing slot, and no living one");

        drop(drained);
        holds(&roster, 0).await;
    }

    /// A driver that ends with nothing done to it gives its closing slot back before the timer.
    #[tokio::test]
    async fn a_closing_slot_goes_when_the_driver_ends_by_itself() {
        let roster = Roster::new();
        let driver = driven(tokio::time::sleep(std::time::Duration::from_millis(20)));
        drop(roster.register_driven(peer(0), AuthGate::closed(), Some(driver)));
        assert_eq!(roster.counts(), (0, 1), "a closing slot, and no living one");
        holds(&roster, 0).await;
    }

    /// A newcomer takes the closing slot and ends its driver, and evicts nobody while one is left.
    #[tokio::test]
    async fn a_closing_slot_is_taken_before_a_living_one() {
        let roster = Roster::new();
        let (ended, mut end) = tokio::sync::oneshot::channel::<()>();
        let driver = driven(async move {
            let _ended = ended;
            std::future::pending::<()>().await;
        });
        drop(roster.register_driven(peer(0), AuthGate::closed(), Some(driver)));
        let _living = roster.register(peer(1), AuthGate::closed());

        let (victims, remaining) = roster.evict_until_below(2);
        assert!(
            victims.is_empty(),
            "a living connection was evicted: {victims:?}"
        );
        assert_eq!(remaining, 1, "the living connection is left");
        let ended = tokio::time::timeout(UNAUTHENTICATED_CLOSING_PERIOD / 2, &mut end).await;
        assert!(ended.is_ok(), "the closing slot's driver was not ended");
    }

    /// An authenticated connection gives its slot up at once, and is never taken by a newcomer that
    /// finds only it and a closing slot.
    #[tokio::test]
    async fn an_authenticated_connection_holds_no_closing_slot_and_is_never_taken() {
        let roster = Roster::new();
        let gone = roster.register_driven(
            peer(0),
            authenticated_gate(),
            Some(driven(std::future::pending())),
        );
        drop(gone);
        assert_eq!(roster.len(), 0, "an authenticated connection keeps no slot");

        let _held = roster.register(peer(1), authenticated_gate());
        drop(roster.register_driven(
            peer(2),
            AuthGate::closed(),
            Some(driven(std::future::pending())),
        ));
        let (victims, remaining) = roster.evict_until_below(1);
        assert!(
            victims.is_empty(),
            "the authenticated connection was evicted"
        );
        assert_eq!(remaining, 1, "the authenticated connection keeps its slot");
    }

    /// An evicted connection comes back as a closing slot when its task ends.
    #[tokio::test]
    async fn an_evicted_connection_comes_back_as_a_closing_slot() {
        let roster = Roster::new();
        let victim = roster.register_driven(
            peer(0),
            AuthGate::closed(),
            Some(driven(std::future::pending())),
        );
        assert_eq!(roster.evict_until_below(1), (vec![peer(0)], 0));
        drop(victim);
        assert_eq!(roster.counts(), (0, 1), "the victim is closing");
    }
}
