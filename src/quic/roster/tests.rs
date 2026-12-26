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

/// Packing and unpacking `(living, closing)` round-trips ordinary values and saturates each half
/// at `u32::MAX`.
#[test]
fn packed_counts_round_trip_and_saturate() {
    assert_eq!(unpack_counts(pack_counts(0, 0)), (0, 0));
    assert_eq!(unpack_counts(pack_counts(42, 7)), (42, 7));
    let max_half = usize::try_from(u32::MAX).unwrap_or(usize::MAX);
    assert_eq!(
        unpack_counts(pack_counts(usize::MAX, usize::MAX)),
        (max_half, max_half)
    );
}

/// Lock-free `Roster::counts()` tracks `(living, total)` across registration, transition to a
/// closing slot, grace completion, and eviction without drifting from the locked `Slots` maps.
#[tokio::test]
async fn packed_counts_stay_conserved_across_closing_and_eviction() {
    let roster = Roster::new();
    assert_eq!(roster.counts(), (0, 0));

    let (drained, drain) = tokio::sync::oneshot::channel::<()>();
    let first = roster.register_driven(
        peer(0),
        AuthGate::closed(),
        Some(driven(async move {
            let _ = drain.await;
        })),
    );
    let second = roster.register_driven(
        peer(1),
        AuthGate::closed(),
        Some(driven(std::future::pending())),
    );
    assert_eq!(roster.counts(), (2, 2));

    // Dropping an unauthenticated driven registration moves its slot from living to closing in
    // one packed store, so total stays 2 while living drops to 1.
    drop(first);
    assert_eq!(roster.counts(), (1, 2));

    // When the closing driver finishes, total drops to 1 while living remains 1.
    drop(drained);
    holds(&roster, 1).await;
    assert_eq!(roster.counts(), (1, 1));

    // Evicting the remaining living connection zeroes both counts until its task drops and enters
    // closing, after which evicting the closing slot zeroes both counts again.
    assert_eq!(roster.evict_until_below(1), (vec![peer(1)], 0));
    assert_eq!(roster.counts(), (0, 0));
    drop(second);
    assert_eq!(roster.counts(), (0, 1));
    assert_eq!(roster.evict_until_below(1), (Vec::new(), 0));
    assert_eq!(roster.counts(), (0, 0));
}
