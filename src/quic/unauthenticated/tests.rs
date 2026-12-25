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

/// Many gates counting, opening and dropping at once on one total leave it at zero.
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

/// The count is the bytes received, the charge for each datagram, and the charge for each
/// STREAM, CRYPTO and DATAGRAM frame, each term on its own and all five together.
#[test]
fn the_count_is_the_bytes_and_a_charge_for_each_datagram_and_frame_of_data() {
    let charge = UNAUTHENTICATED_FRAME_CHARGE;
    let per_datagram = UNAUTHENTICATED_DATAGRAM_CHARGE;
    let stats = |bytes, stream, crypto, datagram| {
        let mut stats = quicapi::ConnectionStats::default();
        stats.udp_rx.bytes = bytes;
        stats.frame_rx.stream = stream;
        stats.frame_rx.crypto = crypto;
        stats.frame_rx.datagram = datagram;
        // Frames of other kinds are not charged.
        stats.frame_rx.acks = 1000;
        stats.frame_rx.ping = 1000;
        stats
    };
    assert_eq!(unauthenticated_count(&stats(0, 0, 0, 0)), 0);
    assert_eq!(unauthenticated_count(&stats(1200, 0, 0, 0)), 1200, "bytes");
    let mut datagrams = stats(0, 0, 0, 0);
    datagrams.udp_rx.datagrams = 11;
    assert_eq!(
        unauthenticated_count(&datagrams),
        11 * per_datagram,
        "datagrams"
    );
    assert_eq!(
        unauthenticated_count(&stats(0, 3, 0, 0)),
        3 * charge,
        "STREAM"
    );
    assert_eq!(
        unauthenticated_count(&stats(0, 0, 5, 0)),
        5 * charge,
        "CRYPTO"
    );
    assert_eq!(
        unauthenticated_count(&stats(0, 0, 0, 7)),
        7 * charge,
        "DATAGRAM"
    );
    let mut all = stats(1200, 3, 5, 7);
    all.udp_rx.datagrams = 2;
    assert_eq!(
        unauthenticated_count(&all),
        1200 + 2 * per_datagram + 15 * charge,
        "all five"
    );
    assert_eq!(
        unauthenticated_count(&stats(u64::MAX, u64::MAX, 1, 1)),
        u64::MAX,
        "the count saturates"
    );
}

/// A count that races the request opening the gate leaves nothing in the total once both have
/// returned, and a gate's share leaves it when the gate is dropped.
///
/// The race is a count that reads the gate closed, then the mark's release, then the count's
/// add: the bytes would stay in the total until the connection ended. `count` reads the gate
/// again after its add for that order. Each round has a total of its own, read after both
/// threads have returned and before the gate is dropped, which is the moment the race shows. A
/// barrier starts the counts and the mark together, and the counts run until the gate opens.
#[test]
fn a_count_that_races_the_mark_leaves_nothing_in_the_total() {
    for round in 0..2000u32 {
        let marks = round % 2 == 0;
        let total = UnauthenticatedTotal::default();
        let gate = AuthGate::counted_in(&total);
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let reader = gate.clone();
            let start = &start;
            scope.spawn(move || {
                start.wait();
                for _ in 0..1000 {
                    if reader.count(1).is_none() {
                        break;
                    }
                }
            });
            start.wait();
            if marks {
                assert_eq!(gate.mark(), MarkOutcome::First);
            }
        });
        if marks {
            assert_eq!(
                sum(&total),
                0,
                "round {round}: a count that raced the mark left its bytes in the total"
            );
        }
        drop(gate);
        assert_eq!(
            sum(&total),
            0,
            "round {round}: the dropped gate left its share"
        );
    }
}

/// Exact boundary checks for `budget_trip`: equality is allowed (`None`) and `+ 1` trips the
/// corresponding bound.
#[test]
fn budget_trip_distinguishes_exact_equality_from_overshoot() {
    assert_eq!(budget_trip(UNAUTHENTICATED_RECEIVE_BUDGET, 0), None);
    assert_eq!(
        budget_trip(UNAUTHENTICATED_RECEIVE_BUDGET + 1, 0),
        Some(BudgetTrip::Connection)
    );

    assert_eq!(
        budget_trip(
            UNAUTHENTICATED_RECEIVE_FLOOR,
            UNAUTHENTICATED_RECEIVE_TOTAL + 1
        ),
        None
    );
    assert_eq!(
        budget_trip(
            UNAUTHENTICATED_RECEIVE_FLOOR + 1,
            UNAUTHENTICATED_RECEIVE_TOTAL
        ),
        None
    );
    assert_eq!(
        budget_trip(
            UNAUTHENTICATED_RECEIVE_FLOOR + 1,
            UNAUTHENTICATED_RECEIVE_TOTAL + 1
        ),
        Some(BudgetTrip::Total)
    );
}

/// Pins the D155 2 MiB unaccepted-datagram buffer total.
#[test]
fn unaccepted_buffer_total_is_two_mib() {
    assert_eq!(UNACCEPTED_BUFFER_TOTAL, 2 * 1024 * 1024);
}

/// If `mark()` opens the gate between `count`'s initial `is_open()` check and its read/add of the
/// shared total, both `more == 0` and `more > 0` must return `None` so `over_budget` never closes
/// an already-authenticated connection against the server-wide unauthenticated total.
#[test]
fn zero_delta_and_nonzero_counts_racing_mark_both_return_none_after_release() {
    let total = UnauthenticatedTotal::default();
    let other = AuthGate::counted_in(&total);
    assert_eq!(other.count(200), Some(200));

    let zero_gate = AuthGate::counted_in(&total);
    assert_eq!(zero_gate.count(100), Some(300));
    let zero_out = zero_gate.count_between(0, || {
        assert_eq!(zero_gate.mark(), MarkOutcome::First);
    });
    assert_eq!(
        zero_out, None,
        "zero-delta fast path must recheck is_open() after loading total"
    );
    assert_eq!(sum(&total), 200);

    let add_gate = AuthGate::counted_in(&total);
    assert_eq!(add_gate.count(100), Some(300));
    let add_out = add_gate.count_between(50, || {
        assert_eq!(add_gate.mark(), MarkOutcome::First);
    });
    assert_eq!(add_out, None);
    assert_eq!(sum(&total), 200);
}
