use std::time::Duration;

use super::*;

fn path(interface: &str, local: &str) -> Path {
    Path {
        interface: interface.into(),
        local: Some(local.parse().expect("an address")),
        max_datagram: 1472,
    }
}

fn ready_on(interface: &str, local: &str) -> Report {
    Report::Event(Event::Ready(path(interface, local)))
}

// ---------------------------------------------------------------------------
// The supervisor's decisions
// ---------------------------------------------------------------------------

/// A decision state whose first flow is ready on `en0`, and the clock.
fn working() -> (Decide, Instant) {
    let now = Instant::now();
    let mut decide = Decide::new(now);
    assert!(
        decide
            .report(FIRST_FLOW, ready_on("en0", "192.0.2.1:5000"), now)
            .is_empty()
    );
    (decide, now)
}

fn opened(actions: &[Action]) -> Option<FlowId> {
    actions.iter().find_map(|action| match action {
        Action::Open { id, .. } => Some(*id),
        _ => None,
    })
}

fn dropped(actions: &[Action]) -> Option<FlowId> {
    actions.iter().find_map(|action| match action {
        Action::Drop { id, .. } => Some(*id),
        _ => None,
    })
}

fn rebound(actions: &[Action]) -> Option<FlowId> {
    actions.iter().find_map(|action| match action {
        Action::Rebind { id, .. } => Some(*id),
        _ => None,
    })
}

fn fell_back(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|action| matches!(action, Action::FallBack { .. }))
}

/// Ruling 3, for a current flow that has received a datagram (stage 3b).
#[test]
fn a_failed_waiting_or_unviable_flow_gets_one_candidate_at_once() {
    for trouble in [
        Report::Event(Event::Failed(None)),
        Report::Broken("8 drains in a row failed"),
        Report::Event(Event::Waiting(None)),
        Report::Event(Event::Viable(false)),
    ] {
        let (mut decide, now) = working();
        decide.report(FIRST_FLOW, Report::Carried, now);
        let actions = decide.report(FIRST_FLOW, trouble, now);
        assert!(opened(&actions).is_some(), "{actions:?}");
        let again = decide.report(FIRST_FLOW, Report::Event(Event::Waiting(None)), now);
        assert_eq!(opened(&again), None, "one at a time");
    }
}

/// Ruling 3: the change of the better-path flag, not its level.
#[test]
fn a_better_path_opens_a_candidate_on_the_change_to_true() {
    let (mut decide, now) = working();
    let better = || Report::Event(Event::BetterPath(true));
    let id = opened(&decide.report(FIRST_FLOW, better(), now)).expect("a candidate");
    let actions = decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
    assert_eq!(dropped(&actions), Some(id), "same interface and address");
    assert!(
        decide.report(FIRST_FLOW, better(), now).is_empty(),
        "the level again"
    );
    decide.report(FIRST_FLOW, Report::Event(Event::BetterPath(false)), now);
    assert!(opened(&decide.report(FIRST_FLOW, better(), now)).is_some());
}

/// Ruling 4.
#[test]
fn a_ready_candidate_takes_over_when_the_current_flow_is_not_usable() {
    let (mut decide, now) = working();
    let id = opened(&decide.report(FIRST_FLOW, Report::Event(Event::Waiting(None)), now)).unwrap();
    let actions = decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
    assert_eq!(
        actions,
        [Action::Rebind {
            id,
            old: Some(path("en0", "192.0.2.1:5000")),
            new: Some(path("en0", "192.0.2.1:6000")),
        }]
    );
    assert!(
        decide
            .report(FIRST_FLOW, Report::Event(Event::Failed(None)), now)
            .is_empty()
    );
    assert!(opened(&decide.report(id, Report::Event(Event::Waiting(None)), now)).is_some());
}

/// Ruling 4.
#[test]
fn a_ready_candidate_on_another_path_takes_over_a_working_flow() {
    for other in [("en1", "192.0.2.1:6000"), ("en0", "192.0.2.2:6000")] {
        let (mut decide, now) = working();
        let better = Report::Event(Event::BetterPath(true));
        let id = opened(&decide.report(FIRST_FLOW, better, now)).unwrap();
        let actions = decide.report(id, ready_on(other.0, other.1), now);
        assert_eq!(rebound(&actions), Some(id), "{other:?}");
    }
}

/// Stage 3, ruling 2: a candidate opened because the current flow was not
/// usable takes over when it is ready, in whichever order the candidate's
/// ready state and the current flow's recovery come. The rebind is what makes
/// quinn send at once after an outage.
#[test]
fn a_candidate_for_trouble_takes_over_whether_or_not_the_current_flow_recovered() {
    let troubles: [(Event, fn() -> Report); 2] = [
        (Event::Waiting(None), || ready_on("en0", "192.0.2.1:5000")),
        (Event::Viable(false), || Report::Event(Event::Viable(true))),
    ];
    for (trouble, recovery) in troubles {
        for recovered_first in [true, false] {
            let (mut decide, now) = working();
            let id = opened(&decide.report(FIRST_FLOW, Report::Event(trouble.clone()), now))
                .expect("a candidate");
            let recover = |decide: &mut Decide| {
                let recovered = decide.report(FIRST_FLOW, recovery(), now);
                assert_eq!(dropped(&recovered), None, "{trouble:?}");
                recovered
            };
            let mut actions = Vec::new();
            if recovered_first {
                actions.extend(recover(&mut decide));
            }
            actions.extend(decide.report(id, ready_on("en0", "192.0.2.1:6000"), now));
            if !recovered_first {
                actions.extend(recover(&mut decide));
            }
            assert_eq!(rebound(&actions), Some(id), "{trouble:?} {recovered_first}");
        }
    }
}

/// Stage 3, ruling 2: when both reasons applied while a candidate was open,
/// the trouble decides, even on the current flow's interface and address.
#[test]
fn a_better_path_candidate_that_saw_trouble_takes_over() {
    let (mut decide, now) = working();
    let id = opened(&decide.report(FIRST_FLOW, Report::Event(Event::BetterPath(true)), now))
        .expect("a candidate");
    decide.report(FIRST_FLOW, Report::Event(Event::Viable(false)), now);
    decide.report(FIRST_FLOW, Report::Event(Event::Viable(true)), now);
    let actions = decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
    assert_eq!(rebound(&actions), Some(id));
}

/// Ruling 5.
#[test]
fn a_flow_with_no_state_for_3_s_counts_as_failed() {
    let now = Instant::now();
    let mut decide = Decide::new(now);
    assert_eq!(decide.next_tick(), Some(now + SILENT));
    assert!(
        decide
            .tick(now + SILENT - Duration::from_millis(1))
            .is_empty()
    );
    let actions = decide.tick(now + SILENT);
    assert!(
        matches!(actions[0], Action::Fail { id: FIRST_FLOW, .. }),
        "{actions:?}"
    );
    assert_eq!(opened(&actions), None, "it received no datagram");
    let later = now + SILENT + RETRY_FIRST;
    let id = opened(&decide.tick(later)).expect("a candidate after the wait");

    decide.report(id, Report::Event(Event::Waiting(None)), later);
    assert!(
        decide.tick(later + SILENT).is_empty(),
        "a waiting flow is not silent"
    );
}

/// Ruling 6.
#[test]
fn after_a_candidate_fails_the_next_waits_one_to_eight_seconds() {
    let (mut decide, mut now) = working();
    let actions = decide.report(FIRST_FLOW, Report::Event(Event::Waiting(None)), now);
    let mut id = opened(&actions).unwrap();
    for wait in [1, 2, 4, 8, 8] {
        decide.report(FIRST_FLOW, Report::Carried, now);
        let actions = decide.report(id, Report::Event(Event::Failed(None)), now);
        assert_eq!(dropped(&actions), Some(id));
        assert_eq!(opened(&actions), None);
        let wait = Duration::from_secs(wait);
        assert_eq!(decide.next_tick(), Some(now + wait));
        assert!(
            decide
                .tick(now + wait - Duration::from_millis(1))
                .is_empty()
        );
        now += wait;
        id = opened(&decide.tick(now)).expect("a candidate after the wait");
    }
}

/// Ruling 6: the doubled wait belongs to one episode. Once nothing wants a
/// candidate, the next failure waits 1 s again.
#[test]
fn the_retry_wait_starts_again_at_one_second_after_an_episode_ends() {
    let (mut decide, mut now) = working();
    let mut id = opened(&decide.report(FIRST_FLOW, Report::Event(Event::Waiting(None)), now))
        .expect("a candidate");
    for wait in [1, 2, 4] {
        decide.report(id, Report::Event(Event::Failed(None)), now);
        now += Duration::from_secs(wait);
        id = opened(&decide.tick(now)).expect("a candidate after the wait");
    }
    decide.report(FIRST_FLOW, Report::Carried, now);
    let recovered = decide.report(FIRST_FLOW, ready_on("en0", "192.0.2.1:5000"), now);
    assert_eq!(
        dropped(&recovered),
        None,
        "the episode ends; the candidate stays"
    );
    let took = decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
    assert_eq!(rebound(&took), Some(id));

    let id = opened(&decide.report(id, Report::Event(Event::Waiting(None)), now))
        .expect("a candidate at once");
    decide.report(id, Report::Event(Event::Failed(None)), now);
    assert_eq!(decide.next_tick(), Some(now + RETRY_FIRST));
}

/// Stage 3b: after a flow fails that has received no datagram, the next flow
/// opens only after the retry wait, whether the failed flow was the current
/// one or a candidate. After one that has received a datagram, at once.
#[test]
fn the_next_flow_waits_after_a_failure_with_no_datagram_and_not_after_one() {
    let (mut decide, now) = working();
    let actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    assert_eq!(opened(&actions), None, "{actions:?}");
    assert_eq!(decide.next_tick(), Some(now + RETRY_FIRST));
    assert!(
        decide
            .tick(now + RETRY_FIRST - Duration::from_millis(1))
            .is_empty()
    );
    assert!(opened(&decide.tick(now + RETRY_FIRST)).is_some());

    let (mut decide, now) = working();
    decide.report(FIRST_FLOW, Report::Carried, now);
    let actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    assert!(opened(&actions).is_some(), "{actions:?}");
}

/// Stage 3b: flows that are ready and fail at once, as on an address that is
/// going away, reach the fallback no sooner than 15 s after the first failure.
#[test]
fn five_failed_flows_in_a_row_take_at_least_15_s() {
    let (mut decide, start) = working();
    let mut now = start;
    let mut actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    while !fell_back(&actions) {
        if let Some(id) = opened(&actions) {
            decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
            actions = decide.report(id, Report::Event(Event::Failed(None)), now);
        } else {
            now = decide.next_tick().expect("a wait");
            actions = decide.tick(now);
        }
    }
    assert!(now - start >= Duration::from_secs(15), "{:?}", now - start);
}

/// Ruling 7.
#[test]
fn five_failed_flows_fall_back_and_only_a_datagram_resets_the_count() {
    let (mut decide, mut now) = working();
    let mut actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    for failed in 2..=FAILED_FLOWS {
        assert!(!fell_back(&actions), "after {}", failed - 1);
        now = decide.next_tick().expect("the wait");
        let id = opened(&decide.tick(now)).expect("a candidate");
        assert_eq!(
            rebound(&decide.report(id, ready_on("en0", "192.0.2.1:6000"), now)),
            Some(id)
        );
        actions = decide.report(id, Report::Broken("8 drains in a row failed"), now);
    }
    assert!(fell_back(&actions), "{actions:?}");
    assert!(decide.report(FIRST_FLOW, Report::Carried, now).is_empty());

    let (mut decide, mut now) = working();
    let better = Report::Event(Event::BetterPath(true));
    let mut id = opened(&decide.report(FIRST_FLOW, better, now)).unwrap();
    for _ in 0..FAILED_FLOWS {
        let actions = decide.report(id, Report::Event(Event::Failed(None)), now);
        assert!(
            actions.contains(&Action::Watch { id: FIRST_FLOW }),
            "{actions:?}"
        );
        decide.report(FIRST_FLOW, Report::Carried, now);
        now += RETRY_MAX;
        id = opened(&decide.tick(now)).expect("the better path is tried again");
    }

    let (mut decide, now) = working();
    decide.report(FIRST_FLOW, Report::Carried, now);
    let mut actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    for _ in 2..FAILED_FLOWS {
        let id = opened(&actions).unwrap();
        decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
        decide.report(id, Report::Carried, now);
        actions = decide.report(id, Report::Event(Event::Failed(None)), now);
    }
    assert!(!fell_back(&actions), "each flow carried a datagram");
}
