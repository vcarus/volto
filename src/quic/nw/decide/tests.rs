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

/// A ready report and a viable one are each a path event, also from a flow the state does not know.
/// A report that the flow is not viable, that it waits, or that a better path exists is not. The
/// first flow's own first ready and viable reports are not either, until it has been not viable.
#[test]
fn a_ready_or_viable_report_is_a_path_event() {
    let mut decide = Decide::new(Instant::now());
    let unknown = FIRST_FLOW + 1;
    let ready = || Event::Ready(path("lo0", "127.0.0.1:5000"));
    for (id, event, counts) in [
        (FIRST_FLOW, ready(), false),
        (FIRST_FLOW, Event::Viable(true), false),
        (FIRST_FLOW, Event::Viable(false), false),
        (FIRST_FLOW, ready(), true),
        (FIRST_FLOW, Event::Viable(true), true),
        (FIRST_FLOW, Event::Waiting(None), false),
        (FIRST_FLOW, Event::BetterPath(true), false),
        (unknown, Event::Viable(true), true),
    ] {
        let report = Report::Event(event.clone());
        assert_eq!(decide.path_event(id, &report), counts, "{id} {event:?}");
    }
}

/// The ready and viable reports with which a flow a retarget opened begins are no path events. Once
/// that flow has waited, or been not viable, its ready and viable states are path events again.
#[test]
fn a_retargeted_flow_is_no_path_event_until_it_is_not_usable() {
    let now = Instant::now();
    let mut decide = Decide::new(now);
    let ready = || Event::Ready(path("lo0", "127.0.0.1:5000"));
    for reports in [
        vec![
            (ready(), false),
            (Event::Viable(true), false),
            (Event::Waiting(None), false),
            (ready(), true),
            (Event::Viable(false), false),
            (Event::Viable(true), true),
        ],
        vec![
            (Event::Viable(true), false),
            (Event::Viable(false), false),
            (ready(), true),
        ],
    ] {
        let flow = decide.new_id();
        decide.retarget(flow, now);
        for (event, counts) in reports {
            let report = Report::Event(event.clone());
            assert_eq!(decide.path_event(flow, &report), counts, "{event:?}");
        }
    }
}

/// A failed, waiting or unviable current flow that has received a datagram gets one candidate at
/// once, and no second while that one is open (D141 rules 1 and 4).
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

/// A candidate opens on the change of the better-path flag to true, not on its level (D141 rule 1).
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

/// A candidate opened while the current flow waits takes over when it is ready (D141 rule 2). The
/// reports of the flow it replaced are ignored, and the new current flow's trouble opens the next
/// candidate.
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

/// A candidate opened for the better-path flag takes over a working flow when it is ready on
/// another interface or local address (D141 rule 2).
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

/// A candidate opened because the current flow was not usable takes over when it is ready, in
/// whichever order the candidate's ready state and the current flow's recovery come (D141 rule 2).
/// The rebind is what makes quinn send at once after an outage.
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

/// When both reasons applied while a candidate was open, the trouble decides, even on the current
/// flow's interface and address (D141 rule 2).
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

/// A flow with neither a ready nor a waiting state within 3 s counts as failed (D141 rule 3).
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

/// After each candidate that received no datagram fails, the next opens after a wait of 1 s,
/// doubling up to 8 s (D141 rule 4).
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

/// The doubled wait of D141 rule 4 belongs to one episode. Once nothing wants a candidate, the next
/// failure waits 1 s again.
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

/// After a current flow fails that has received no datagram, the next flow opens only after the
/// retry wait (D141 rule 4). After one that has received a datagram it opens at once, as
/// `a_failed_waiting_or_unviable_flow_gets_one_candidate_at_once` shows.
#[test]
fn the_next_flow_waits_after_a_failure_with_no_datagram() {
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
}

/// Five failed flows in a row, with no datagram received between, fall back (D141 rule 5). Flows
/// that are ready and fail at once, as on an address that is going away, reach the fallback no
/// sooner than 15 s after the first failure.
#[test]
fn five_failed_flows_fall_back_and_only_a_datagram_resets_the_count() {
    let (mut decide, start) = working();
    let mut now = start;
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
    assert!(now - start >= Duration::from_secs(15), "{:?}", now - start);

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

/// Extreme failure counts and retry durations saturate cleanly instead of panicking under
/// `overflow-checks = true`.
#[test]
fn failure_count_and_backoff_saturate_without_overflow() {
    let (mut decide, now) = working();
    decide.failed_in_row = u32::MAX;
    decide.retry = Duration::MAX;

    let actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    assert_eq!(decide.failed_in_row, u32::MAX);
    assert_eq!(decide.retry, RETRY_MAX);
    assert!(decide.retry_at.is_some_and(|at| at > now));
    assert!(
        actions.contains(&Action::FallBack { failed: u32::MAX }),
        "{actions:?}"
    );
    assert_eq!(saturating_deadline(now, SILENT), now + SILENT);
    assert!(saturating_deadline(now, Duration::MAX) > now);
}

/// `Decide::new_id` wraps across `FlowId::MAX` cleanly under `overflow-checks = true` and yields
/// distinct consecutive `FlowId`s.
#[test]
fn new_id_wraps_cleanly_across_flow_id_max() {
    let mut decide = Decide::new(Instant::now());
    decide.next_id = FlowId::MAX;

    let max_id = decide.new_id();
    let wrapped_zero = decide.new_id();
    let wrapped_one = decide.new_id();

    assert_eq!(max_id, FlowId::MAX);
    assert_eq!(wrapped_zero, 0);
    assert_eq!(wrapped_one, 1);
    assert_ne!(max_id, wrapped_zero);
    assert_ne!(wrapped_zero, wrapped_one);
}
