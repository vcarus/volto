//! Exhaustive breadth-first model check of `quic::nw::decide::Decide` (D141, D169).
//!
//! `Decide` holds monotonic `FlowId`s and `Instant` timestamps (`silent_until` at `+3 s`,
//! `retry_at` at `+1, +2, +4, +8 s`). Because every timer in `Decide` is an integer number of
//! seconds, projecting timestamps onto a `1 s` discrete tick lattice of remaining ticks,
//! symmetry-reduced route presence (`Flow::differs_from` compares equality of `(interface,
//! local_ip)`), canonicalized flow slots, and an absorbing `FallenBack` terminal state (matching
//! `Supervisor::run` breaking out of `'flows: loop` on `Action::FallBack`) yields an exact finite
//! quotient of `Decide`'s reachable state graph.

use std::collections::{BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::quic::nw::decide::inspect::{FlowView, PhaseView};
use crate::quic::nw::decide::{
    Action, Decide, FAILED_FLOWS, FIRST_FLOW, RETRY_FIRST, RETRY_MAX, SILENT,
};
use crate::quic::nw::{Error, Event, Path, Report};

const ADDR_A: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5000);
const ADDR_B: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 5000);
const SAMPLE_ERR: Error = Error {
    domain: 1,
    code: 61,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PathId {
    A,
    B,
}

impl PathId {
    fn to_path(self) -> Path {
        match self {
            Self::A => Path {
                interface: "en0".into(),
                local: Some(ADDR_A),
                max_datagram: 1472,
            },
            Self::B => Path {
                interface: "en1".into(),
                local: Some(ADDR_B),
                max_datagram: 1472,
            },
        }
    }

    fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    fn from_path(path: &Path) -> Self {
        match path.interface.as_str() {
            "en0" => Self::A,
            "en1" => Self::B,
            other => panic!("unexpected abstract path interface {other:?}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PhaseSpec {
    Opening { silent_rem: u8 },
    Ready,
    Waiting,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowSpec {
    phase: PhaseSpec,
    viable: bool,
    better: bool,
    /// Up to label symmetry (`PathA <-> PathB`), `current` either has a bound path or `None`, and a
    /// settled `candidate` never holds a `Path` (`Ready` candidates are immediately rebound or
    /// dropped).
    has_path: bool,
    carried: bool,
    saw_trouble: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RetargetedSpec {
    None,
    Current,
    Stale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DecideSpec {
    FallenBack,
    Active {
        current: FlowSpec,
        candidate: Option<FlowSpec>,
        better_pending: bool,
        failed_in_row: u8,
        retry_step: u8,
        retry_rem: Option<u8>,
        retargeted: RetargetedSpec,
    },
}

#[derive(Clone, Copy, Debug)]
enum ReportKind {
    /// `Ready` on `current`'s existing path (or `PathA` if `current.path` is `None`).
    ReadySame,
    /// `Ready` on a path distinct from `current`'s existing path.
    ReadyDiff,
    Waiting,
    Failed,
    Viable(bool),
    BetterPath(bool),
    ReceiveError,
    Carried,
    Broken,
}

impl ReportKind {
    const ALL: [Self; 10] = [
        Self::ReadySame,
        Self::ReadyDiff,
        Self::Waiting,
        Self::Failed,
        Self::Viable(true),
        Self::Viable(false),
        Self::BetterPath(true),
        Self::BetterPath(false),
        Self::ReceiveError,
        Self::Carried,
    ];

    fn resolve_path(self, current_path: Option<PathId>) -> Option<PathId> {
        match self {
            Self::ReadySame => Some(current_path.unwrap_or(PathId::A)),
            Self::ReadyDiff => Some(current_path.map_or(PathId::B, PathId::other)),
            _ => None,
        }
    }

    fn to_report(self, current_path: Option<PathId>) -> Report {
        match self {
            Self::ReadySame | Self::ReadyDiff => {
                let pid = self.resolve_path(current_path).expect("Ready path");
                Report::Event(Event::Ready(pid.to_path()))
            }
            Self::Waiting => Report::Event(Event::Waiting(Some(SAMPLE_ERR))),
            Self::Failed => Report::Event(Event::Failed(Some(SAMPLE_ERR))),
            Self::Viable(v) => Report::Event(Event::Viable(v)),
            Self::BetterPath(b) => Report::Event(Event::BetterPath(b)),
            Self::ReceiveError => Report::Event(Event::ReceiveError(Some(SAMPLE_ERR))),
            Self::Carried => Report::Carried,
            Self::Broken => Report::Broken("broken"),
        }
    }

    fn is_failure_signal(self) -> bool {
        matches!(self, Self::Failed | Self::Broken)
    }
}

fn project_flow(view: &FlowView, now: Instant, is_candidate: bool) -> FlowSpec {
    let phase = match view.phase {
        PhaseView::Opening { silent_until } => {
            assert!(
                silent_until > now,
                "settled opening flow must have positive remaining silence ({silent_until:?} <= {now:?})"
            );
            let secs = silent_until.duration_since(now).as_secs();
            assert!((1..=SILENT.as_secs()).contains(&secs));
            PhaseSpec::Opening {
                silent_rem: u8::try_from(secs).expect("fits u8"),
            }
        }
        PhaseView::Ready => {
            assert!(
                !is_candidate,
                "a Ready candidate must be rebound or dropped inside settle()"
            );
            PhaseSpec::Ready
        }
        PhaseView::Waiting => PhaseSpec::Waiting,
        PhaseView::Failed { counted } => {
            assert!(
                !is_candidate,
                "a Failed candidate must be dropped inside settle()"
            );
            assert!(counted, "a settled Failed current flow must be counted");
            PhaseSpec::Failed
        }
    };
    if is_candidate {
        assert!(
            view.path.is_none(),
            "a settled candidate cannot carry a Ready path without rebinding or dropping"
        );
    }
    FlowSpec {
        phase,
        viable: view.viable,
        better: view.better,
        has_path: view.path.as_ref().map(PathId::from_path).is_some(),
        carried: view.carried,
        // `current.saw_trouble` is never read by `Decide`; canonicalize it to `false` so a rebound
        // candidate merges cleanly with an equivalent current flow.
        saw_trouble: is_candidate && view.saw_trouble,
    }
}

fn project_active(decide: &Decide, now: Instant) -> DecideSpec {
    assert!(
        decide.failed_in_row() < FAILED_FLOWS,
        "non-fallback state must keep failed_in_row ({}) < FAILED_FLOWS ({FAILED_FLOWS})",
        decide.failed_in_row()
    );
    let current_view = decide.current_view();
    let candidate_view = decide.candidate_view();
    let current = project_flow(&current_view, now, false);
    let candidate = candidate_view
        .as_ref()
        .map(|cand| project_flow(cand, now, true));

    if let Some(cand) = &candidate_view {
        assert_ne!(
            cand.id, current_view.id,
            "candidate and current flow ids must never collide"
        );
        assert_ne!(
            decide.retargeted_id(),
            Some(cand.id),
            "retargeted id can never point at an unpromoted candidate"
        );
    }

    let retry_secs = decide.retry_secs();
    assert!(
        matches!(retry_secs, 1 | 2 | 4 | 8),
        "unexpected retry backoff {retry_secs}s"
    );
    let retry_rem = decide.retry_at().and_then(|at| {
        if at <= now {
            None
        } else {
            let rem = at.duration_since(now).as_secs();
            assert!((1..=RETRY_MAX.as_secs()).contains(&rem));
            Some(u8::try_from(rem).expect("fits u8"))
        }
    });

    if !decide.is_wanted() && current.carried {
        assert_eq!(decide.retry_at(), None);
        assert_eq!(retry_secs, RETRY_FIRST.as_secs());
    }

    let retargeted = match decide.retargeted_id() {
        None => RetargetedSpec::None,
        Some(id) if id == current_view.id => RetargetedSpec::Current,
        Some(_) => RetargetedSpec::Stale,
    };

    // Verify `next_tick()` equals the exact minimum of active opening deadlines and any actionable
    // retry deadline (`candidate.is_none() && decide.is_wanted()`).
    let expected_min_rem = [
        match current.phase {
            PhaseSpec::Opening { silent_rem } => Some(silent_rem),
            _ => None,
        },
        candidate.and_then(|cand| match cand.phase {
            PhaseSpec::Opening { silent_rem } => Some(silent_rem),
            _ => None,
        }),
        retry_rem.filter(|_| candidate.is_none() && decide.is_wanted()),
    ]
    .into_iter()
    .flatten()
    .min();
    let expected_next_tick = expected_min_rem.map(|rem| now + Duration::from_secs(u64::from(rem)));
    assert_eq!(
        decide.next_tick(),
        expected_next_tick,
        "Decide::next_tick mismatch at now={now:?}"
    );

    DecideSpec::Active {
        current,
        candidate,
        better_pending: decide.better_pending(),
        failed_in_row: u8::try_from(decide.failed_in_row()).expect("fits u8"),
        retry_step: u8::try_from(retry_secs).expect("fits u8"),
        retry_rem,
        retargeted,
    }
}

/// Extracts the `Action::FallBack` count if present, asserting at most one `FallBack` appears and
/// always as the final action of the batch.
fn extract_fallback(actions: &[Action]) -> Option<u32> {
    let mut found = None;
    for (idx, action) in actions.iter().enumerate() {
        if let Action::FallBack { failed } = action {
            assert!(found.is_none(), "at most one FallBack per step");
            assert_eq!(
                idx + 1,
                actions.len(),
                "FallBack must always be the final action of its batch: {actions:?}"
            );
            found = Some(*failed);
        }
    }
    found
}

/// Exhaustively explores the reachable state quotient of [`Decide`] across current/candidate flow
/// reports, stale/unknown flow reports, target retargets, and `1 s` discrete clock advances,
/// proving fallback soundness (`failed == FAILED_FLOWS` on single-flow failure and
/// `FAILED_FLOWS..=FAILED_FLOWS + 1` when `current` and `candidate` expire `3 s` opening silence on
/// the same tick, never on `Waiting` or `Viable(false)`), `Carried` failure-counter and backoff
/// reset, candidate exclusivity and rebind criteria, retarget path-event suppression, and
/// `next_tick()` exactness (D141, D169).
#[test]
fn model_check_nw_decide_supervisor_invariants() {
    assert_eq!((SAMPLE_ERR.domain, SAMPLE_ERR.code), (1, 61));
    let t0 = Instant::now();
    let init_decide = Decide::new(t0);
    assert_eq!(init_decide.current_view().id, FIRST_FLOW);
    let init_spec = project_active(&init_decide, t0);

    let mut visited: BTreeSet<DecideSpec> = BTreeSet::new();
    let mut queue: VecDeque<(DecideSpec, Option<(Decide, Instant)>)> = VecDeque::new();
    visited.insert(init_spec);
    queue.push_back((init_spec, Some((init_decide, t0))));

    let mut transitions = 0usize;
    let mut saw_fallback_exact = false;
    let mut saw_fallback_double_timeout = false;
    let mut saw_rebind = false;

    const ALL_REPORTS: [ReportKind; 11] = [
        ReportKind::ALL[0],
        ReportKind::ALL[1],
        ReportKind::ALL[2],
        ReportKind::ALL[3],
        ReportKind::ALL[4],
        ReportKind::ALL[5],
        ReportKind::ALL[6],
        ReportKind::ALL[7],
        ReportKind::ALL[8],
        ReportKind::ALL[9],
        ReportKind::Broken,
    ];

    while let Some((spec, concrete)) = queue.pop_front() {
        let DecideSpec::Active {
            current,
            candidate,
            failed_in_row,
            retry_rem,
            retargeted,
            ..
        } = spec
        else {
            continue;
        };
        let (base_decide, now) = concrete.expect("active state carries concrete Decide");
        let cur_view = base_decide.current_view();
        let cur_id = cur_view.id;
        let cur_path = cur_view.path.as_ref().map(PathId::from_path);
        let cand_id = base_decide.candidate_view().map(|c| c.id);

        // 1. Stale/unknown flow reports must never mutate `Decide` or emit actions, and
        //    `path_event` must suppress only a stale `retargeted` flow's `Ready`/`Viable(true)`.
        {
            let mut probe = base_decide.clone();
            let unknown_id = u64::MAX - 1;
            assert!(probe.path_event(unknown_id, &ReportKind::ReadySame.to_report(cur_path)));
            assert!(!probe.path_event(unknown_id, &ReportKind::Waiting.to_report(cur_path)));
            assert!(
                probe
                    .report(unknown_id, ReportKind::Broken.to_report(cur_path), now)
                    .is_empty()
            );

            if retargeted == RetargetedSpec::Stale {
                let stale_id = probe.retargeted_id().expect("stale retargeted id");
                assert!(
                    !probe.path_event(stale_id, &ReportKind::ReadySame.to_report(cur_path)),
                    "stale retargeted flow must suppress Ready"
                );
                assert!(
                    !probe.path_event(stale_id, &ReportKind::Waiting.to_report(cur_path)),
                    "Waiting clears stale retargeted suppression"
                );
                assert_eq!(probe.retargeted_id(), None);
                assert!(
                    probe.path_event(stale_id, &ReportKind::Viable(true).to_report(cur_path)),
                    "once cleared by Waiting, Viable(true) counts as a path event"
                );
            }
        }

        // 2. Reports on `current` and (when present) `candidate`, executed in `Supervisor::run`'s
        //    exact order (`path_event` then `report`).
        let mut targets = [(cur_id, true), (0, false)];
        let target_len = if let Some(cid) = cand_id {
            targets[1] = (cid, false);
            2
        } else {
            1
        };
        for &(target_id, is_current) in &targets[..target_len] {
            for kind in ALL_REPORTS {
                // When `current.path` is `None`, `ReadySame` (`PathA`) and `ReadyDiff` (`PathB`)
                // are label-symmetric (`None != Some(PathA)` and `None != Some(PathB)`), so skip
                // the duplicate `ReadyDiff` branch without losing any reachable transition.
                if cur_path.is_none() && matches!(kind, ReportKind::ReadyDiff) {
                    continue;
                }
                let report = kind.to_report(cur_path);
                let mut next_decide = base_decide.clone();
                let is_pe = next_decide.path_event(target_id, &report);
                let expected_pe = matches!(
                    kind,
                    ReportKind::ReadySame | ReportKind::ReadyDiff | ReportKind::Viable(true)
                ) && !(is_current && retargeted == RetargetedSpec::Current);
                assert_eq!(
                    is_pe, expected_pe,
                    "path_event mismatch on is_current={is_current}, retargeted={retargeted:?}, kind={kind:?}"
                );

                let actions = next_decide.report(target_id, report, now);
                transitions += 1;

                if matches!(kind, ReportKind::Carried) {
                    assert_eq!(
                        next_decide.failed_in_row(),
                        0,
                        "Carried must reset failed_in_row to 0"
                    );
                }
                if !kind.is_failure_signal() {
                    assert_ne!(
                        next_decide.failed_in_row(),
                        u32::from(failed_in_row) + 1,
                        "non-failure report {kind:?} must never increment failed_in_row"
                    );
                }

                if !is_current && matches!(kind, ReportKind::ReadySame | ReportKind::ReadyDiff) {
                    let cand_spec = candidate.expect("candidate existed");
                    let cand_pid = kind.resolve_path(cur_path);
                    let should_rebind = cand_spec.saw_trouble || cur_path != cand_pid;
                    let did_rebind = actions
                        .iter()
                        .any(|a| matches!(a, Action::Rebind { id, .. } if *id == target_id));
                    let did_drop = actions
                        .iter()
                        .any(|a| matches!(a, Action::Drop { id, .. } if *id == target_id));
                    assert_eq!(did_rebind, should_rebind, "Rebind decision mismatch");
                    assert_eq!(did_drop, !should_rebind, "Drop decision mismatch");
                    saw_rebind |= did_rebind;
                }

                if let Some(failed) = extract_fallback(&actions) {
                    assert!(
                        kind.is_failure_signal(),
                        "report-triggered FallBack may only occur on Failed or Broken, got {kind:?}"
                    );
                    assert_eq!(
                        failed, FAILED_FLOWS,
                        "single-flow report FallBack must fire at FAILED_FLOWS ({FAILED_FLOWS})"
                    );
                    saw_fallback_exact = true;
                    if visited.insert(DecideSpec::FallenBack) {
                        queue.push_back((DecideSpec::FallenBack, None));
                    }
                } else {
                    let next_spec = project_active(&next_decide, now);
                    if visited.insert(next_spec) {
                        queue.push_back((next_spec, Some((next_decide, now))));
                    }
                }
            }
        }

        // 3. `retarget` to a newly allocated flow id.
        {
            let mut next_decide = base_decide.clone();
            let new_id = next_decide.new_id();
            let action = next_decide.retarget(new_id, now);
            transitions += 1;
            match (cand_id, action) {
                (Some(cid), Some(Action::Drop { id, .. })) => assert_eq!(id, cid),
                (None, None) => {}
                other => panic!("unexpected retarget action: {other:?}"),
            }
            assert_eq!(next_decide.failed_in_row(), u32::from(failed_in_row));
            let next_spec = project_active(&next_decide, now);
            if visited.insert(next_spec) {
                queue.push_back((next_spec, Some((next_decide, now))));
            }
        }

        // 4. `1 s` discrete clock advance while any timer (opening silence or retry backoff) is
        //    pending; runs `Decide::tick(now + 1 s)` when `next_tick()` is due at `now + 1 s`.
        let cur_opening = matches!(current.phase, PhaseSpec::Opening { .. });
        let cand_opening = candidate.is_some_and(|c| matches!(c.phase, PhaseSpec::Opening { .. }));
        if cur_opening || cand_opening || retry_rem.is_some() {
            let mut next_decide = base_decide.clone();
            let next_now = now + Duration::from_secs(1);
            let due = next_decide.next_tick().is_some_and(|t| next_now >= t);
            let actions = if due {
                next_decide.tick(next_now)
            } else {
                Vec::new()
            };
            transitions += 1;

            if let Some(failed) = extract_fallback(&actions) {
                assert!(due, "FallBack on clock advance requires tick() firing");
                if failed == FAILED_FLOWS {
                    saw_fallback_exact = true;
                } else {
                    assert_eq!(
                        failed,
                        FAILED_FLOWS + 1,
                        "tick FallBack must be FAILED_FLOWS or FAILED_FLOWS + 1, got {failed}"
                    );
                    assert!(
                        failed_in_row + 1 == u8::try_from(FAILED_FLOWS).expect("fits u8")
                            && cur_opening
                            && cand_opening,
                        "FAILED_FLOWS + 1 occurs iff current and candidate time out on the same tick"
                    );
                    saw_fallback_double_timeout = true;
                }
                if visited.insert(DecideSpec::FallenBack) {
                    queue.push_back((DecideSpec::FallenBack, None));
                }
            } else {
                let next_spec = project_active(&next_decide, next_now);
                if visited.insert(next_spec) {
                    queue.push_back((next_spec, Some((next_decide, next_now))));
                }
            }
        }

        assert!(
            visited.len() <= 100_000,
            "DecideSpec state graph exceeded 100,000 states ({})",
            visited.len()
        );
    }

    assert!(saw_fallback_exact, "BFS must reach exact 5-flow FallBack");
    assert!(
        saw_fallback_double_timeout,
        "BFS must reach simultaneous current+candidate opening-timeout 6-flow FallBack"
    );
    assert!(saw_rebind, "BFS must reach Rebind");
    assert!(
        visited.len() >= 1_000 && transitions >= 10_000,
        "unexpectedly small Decide state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}
