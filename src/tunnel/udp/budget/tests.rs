use super::*;

/// A refund returns exactly what one session charged, and never lifts the
/// counter past the total the connection was created with.
///
/// The three things D84's 2026-09-05 addendum promises, in order: a spent
/// total buys nothing, a refund of two buys two and no third, and a refund
/// of everything an attacker could ask for stops at the total. The last one
/// is the cap `Unanswered::refund` applies; without it a connection could
/// end up with more allowance than it was created with.
#[test]
fn a_refund_returns_a_sessions_own_charge_and_no_more() {
    const BUDGET: u32 = 3;
    const TOTAL: u32 = BUDGET * CONNECTION_UNANSWERED_MULTIPLIER;

    let unanswered = Unanswered::new(BUDGET);
    for _ in 0..TOTAL {
        assert!(unanswered.charge());
    }
    assert!(!unanswered.charge(), "the total is spent");

    // One answered session hands back the two packets it sent into silence
    // before the answer, and exactly two more packets fit.
    unanswered.refund(2);
    assert!(unanswered.charge());
    assert!(unanswered.charge());
    assert!(!unanswered.charge(), "a refund of two must buy exactly two");

    // A refund past the total is capped at it: the counter is what the
    // connection was created with, never more.
    unanswered.refund(u32::MAX);
    for packet in 0..TOTAL {
        assert!(unanswered.charge(), "packet {packet} after a full refund");
    }
    assert!(
        !unanswered.charge(),
        "a refund cannot lift the counter past the connection's total"
    );

    // Uncapped stays uncapped, and a refund of nothing changes nothing.
    let uncapped = Unanswered::new(0);
    uncapped.refund(5);
    assert!(uncapped.charge());
}

/// The connection's allowance is spent once and, with nothing outstanding
/// to repay it, never given back; and the operator's off switch turns it
/// off too.
///
/// Charged one packet at a time because that is how a session spends it, and
/// the number that has to be exact is the last one: the packet after the
/// total is the one whose session is closed.
#[test]
fn the_connections_unanswered_total_is_spent_exactly_once() {
    const BUDGET: u32 = 3;

    let unanswered = Unanswered::new(BUDGET);
    for packet in 0..BUDGET * CONNECTION_UNANSWERED_MULTIPLIER {
        assert!(
            unanswered.charge(),
            "packet {packet} is inside the connection's total"
        );
    }

    assert!(
        !unanswered.charge(),
        "the packet after the total must find nothing left"
    );
    assert!(
        !unanswered.charge(),
        "and a second session opened afterwards finds the same"
    );

    // Zero is the operator switching the mitigation off, which has to switch
    // off both halves of it: a session that is never capped must never be
    // closed for having reached a cap.
    let uncapped = Unanswered::new(0);
    for _ in 0..1000 {
        assert!(uncapped.charge());
    }
}
