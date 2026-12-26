//! The supervisor's decisions: a plain state that takes the flows' reports and the time, and
//! returns what the supervisor is to do, and which reports are path events.
//!
//! There is one current flow, the one under the endpoint, and at most one candidate. A candidate is
//! wanted while the current flow is failed, waiting or not viable, or after the framework's
//! better-path flag of the current flow changes to true. A ready candidate takes over if the
//! current flow was not usable at any time while it was open, because the rebind is what makes
//! quinn send at once after an outage; otherwise only if its path differs. A candidate ends by
//! being ready, by failing, or by a retarget.

use std::time::{Duration, Instant};

use super::{Event, FlowId, Path, Report};

// The four numbers below were chosen from what the first trials saw of the framework. They are not
// measured optima.

/// How long a flow may go with neither a ready nor a waiting state before it counts as failed: the
/// framework reported every state within 8 ms of opening a flow, so 3 s of silence is not a slow
/// start.
pub(crate) const SILENT: Duration = Duration::from_secs(3);

/// The wait before the next flow after one fails that has received no datagram, current or
/// candidate, doubled after each such failure up to [`RETRY_MAX`], so that a network that refuses
/// every flow is asked again within seconds and not many times a second. The wait is back to 1 s
/// once the current flow is usable and has received a datagram.
pub(crate) const RETRY_FIRST: Duration = Duration::from_secs(1);
pub(crate) const RETRY_MAX: Duration = Duration::from_secs(8);

/// Flows that fail in a row, with no datagram received between, before the endpoint moves to the
/// plain socket for good: with the waits above, five take at least 15 s.
pub(crate) const FAILED_FLOWS: u32 = 5;

/// The id of the flow the endpoint is built on.
pub(crate) const FIRST_FLOW: FlowId = 0;

/// What the supervisor is to do.
#[derive(Debug, PartialEq)]
pub(crate) enum Action {
    /// Open a candidate flow.
    Open { id: FlowId, why: &'static str },
    /// Close the candidate.
    Drop { id: FlowId, why: &'static str },
    /// Count the current flow as failed and stop sending on it.
    Fail { id: FlowId, why: &'static str },
    /// Move the endpoint to the candidate, which becomes the current flow.
    Rebind {
        id: FlowId,
        old: Option<Path>,
        new: Option<Path>,
    },
    /// Have the current flow report its next datagram, so that a flow that still carries ends the
    /// run of failed flows.
    Watch { id: FlowId },
    /// Move the endpoint to the plain socket for good.
    FallBack { failed: u32 },
}

/// Lifecycle phase of one flow as the supervisor's decisions see it.
#[cfg_attr(test, derive(Clone))]
enum FlowPhase {
    /// Opened and waiting for its first ready or waiting state before `silent_until`.
    Opening { silent_until: Instant },
    /// Usable unless `viable` is false.
    Ready,
    /// Waiting for a path.
    Waiting,
    /// Permanently failed for `why`; `counted` tracks whether `failed_in_row` already counted it.
    Failed { why: &'static str, counted: bool },
}

/// One flow as the decisions see it.
#[cfg_attr(test, derive(Clone))]
struct Flow {
    id: FlowId,
    phase: FlowPhase,
    viable: bool,
    better: bool,
    path: Option<Path>,
    /// The flow has received a datagram.
    carried: bool,
    /// For a candidate: the current flow was not usable while it was open.
    saw_trouble: bool,
}

/// Adds `delta` to `base`, clamping cleanly when `base + delta` overflows `Instant`'s range.
///
/// Halving `delta` until `checked_add` succeeds keeps opening-silence and retry deadlines
/// monotonic and far in the future without panicking under `overflow-checks = true`.
fn saturating_deadline(base: Instant, mut delta: Duration) -> Instant {
    if let Some(target) = base.checked_add(delta) {
        return target;
    }
    while !delta.is_zero() {
        delta /= 2;
        if let Some(target) = base.checked_add(delta) {
            return target;
        }
    }
    base
}

impl Flow {
    fn new(id: FlowId, now: Instant) -> Self {
        Self {
            id,
            phase: FlowPhase::Opening {
                silent_until: saturating_deadline(now, SILENT),
            },
            viable: true,
            better: false,
            path: None,
            carried: false,
            saw_trouble: false,
        }
    }

    fn silent_until(&self) -> Option<Instant> {
        match self.phase {
            FlowPhase::Opening { silent_until } => Some(silent_until),
            _ => None,
        }
    }

    fn is_failed(&self) -> bool {
        matches!(self.phase, FlowPhase::Failed { .. })
    }

    fn fail(&mut self, why: &'static str) {
        if !self.is_failed() {
            self.phase = FlowPhase::Failed {
                why,
                counted: false,
            };
        }
    }

    /// Why the flow is not usable, if it is not: failed, waiting or not viable.
    fn trouble(&self) -> Option<&'static str> {
        match self.phase {
            FlowPhase::Failed { why, .. } => Some(why),
            FlowPhase::Waiting => Some("the current flow is waiting"),
            FlowPhase::Opening { .. } | FlowPhase::Ready => {
                (!self.viable).then_some("the current flow is not viable")
            }
        }
    }

    /// Whether the flow runs on another interface or local address than `path`.
    fn differs_from(&self, path: Option<&Path>) -> bool {
        fn key(path: &Path) -> (&str, Option<std::net::IpAddr>) {
            (path.interface.as_str(), path.local.map(|local| local.ip()))
        }
        self.path.as_ref().map(key) != path.map(key)
    }
}

/// The supervisor's state.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct Decide {
    current: Flow,
    candidate: Option<Flow>,
    next_id: FlowId,
    /// The current flow's better-path flag changed to true, and no candidate has answered it yet.
    better_pending: bool,
    /// Flows failed since a flow last received a datagram.
    failed_in_row: u32,
    retry: Duration,
    /// No candidate is opened before this.
    retry_at: Option<Instant>,
    /// The first flow, or the flow the last retarget opened, while it has been usable since it
    /// opened.
    retargeted: Option<FlowId>,
}

impl Decide {
    /// The state for an endpoint whose first flow was opened at `now`.
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            current: Flow::new(FIRST_FLOW, now),
            candidate: None,
            next_id: FIRST_FLOW + 1,
            better_pending: false,
            failed_in_row: 0,
            retry: RETRY_FIRST,
            retry_at: None,
            // The first flow opens with the endpoint or with its first retarget, so its first ready
            // and viable reports follow from that and not from a change of the path.
            retargeted: Some(FIRST_FLOW),
        }
    }

    /// When [`Decide::tick`] is next due, if ever.
    pub(crate) fn next_tick(&self) -> Option<Instant> {
        let retry = self
            .retry_at
            .filter(|_| self.candidate.is_none() && self.wanted().is_some());
        [
            self.current.silent_until(),
            self.candidate.as_ref().and_then(Flow::silent_until),
            retry,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Whether flow `id`'s `report` is a path event (`ClientEndpoint::path_events`): a report that
    /// the flow is ready or viable, from any flow, one this state ignores too.
    ///
    /// The exception is the first flow and the flow the last retarget opened, until it has waited
    /// or been not viable. The link retargets inside its attempt, so the ready and viable reports
    /// with which the flow opens follow from the attempt and not from a change of the path.
    /// Counted, they would void the wait after every attempt that Surge sends to a new address, and
    /// have every first attempt send a second first flight. The first flow opens with the endpoint,
    /// as the first attempt begins, or with the first retarget.
    pub(crate) fn path_event(&mut self, id: FlowId, report: &Report) -> bool {
        let Report::Event(event) = report else {
            return false;
        };
        match event {
            Event::Ready(_) | Event::Viable(true) => self.retargeted != Some(id),
            Event::Waiting(_) | Event::Viable(false) => {
                self.retargeted.take_if(|flow| *flow == id);
                false
            }
            _ => false,
        }
    }

    /// What flow `id` reported. Reports of any other flow are ignored.
    pub(crate) fn report(&mut self, id: FlowId, report: Report, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let is_current = id == self.current.id;
        let flow = if is_current {
            &mut self.current
        } else {
            match self
                .candidate
                .as_mut()
                .filter(|candidate| candidate.id == id)
            {
                Some(candidate) => candidate,
                None => return actions,
            }
        };
        let mut better_rose = None;
        match report {
            Report::Carried => {
                flow.carried = true;
                self.failed_in_row = 0;
            }
            Report::Broken(why) => flow.fail(why),
            Report::Event(event) => match event {
                Event::Ready(path) => {
                    if !flow.is_failed() {
                        flow.phase = FlowPhase::Ready;
                    }
                    flow.path = Some(path);
                }
                Event::Waiting(_) => {
                    if !flow.is_failed() {
                        flow.phase = FlowPhase::Waiting;
                    }
                }
                Event::Failed(_) => flow.fail("the framework failed the flow"),
                Event::Viable(viable) => flow.viable = viable,
                Event::BetterPath(better) => {
                    better_rose = Some(better && !flow.better);
                    flow.better = better;
                }
                Event::ReceiveError(_) => {}
            },
        }
        if is_current && let Some(rose) = better_rose {
            self.better_pending = rose || (self.better_pending && self.current.better);
        }
        self.settle(now, &mut actions);
        actions
    }

    /// Fails the flows that stayed silent too long, and opens the candidate a retry wait held back.
    pub(crate) fn tick(&mut self, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let why = "no ready or waiting state within 3 s";
        if self
            .current
            .silent_until()
            .is_some_and(|until| now >= until)
        {
            self.current.fail(why);
            actions.push(Action::Fail {
                id: self.current.id,
                why,
            });
        }
        if let Some(candidate) = &mut self.candidate
            && candidate.silent_until().is_some_and(|until| now >= until)
        {
            candidate.fail(why);
        }
        self.settle(now, &mut actions);
        actions
    }

    /// Returns the next flow id, wrapping across `FlowId::MAX` without panicking under
    /// `overflow-checks = true`. `FIRST_FLOW` (`0`) is a valid flow id rather than a sentinel, so
    /// plain `wrapping_add(1)` preserves distinct consecutive ids across the wrap boundary.
    pub(crate) fn new_id(&mut self) -> FlowId {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    /// The endpoint moved to flow `id`, opened at `now` to a new target, which is now the current
    /// flow. The candidate goes to the old target, so it is dropped.
    pub(crate) fn retarget(&mut self, id: FlowId, now: Instant) -> Option<Action> {
        self.current = Flow::new(id, now);
        self.retargeted = Some(id);
        self.better_pending = false;
        self.candidate.take().map(|candidate| Action::Drop {
            id: candidate.id,
            why: "the endpoint moved to a new target",
        })
    }

    /// Why a candidate is wanted, if it is.
    fn wanted(&self) -> Option<&'static str> {
        self.current.trouble().or(self
            .better_pending
            .then_some("the framework offers a better path"))
    }

    /// Acts on the state as it now is.
    fn settle(&mut self, now: Instant, actions: &mut Vec<Action>) {
        if let FlowPhase::Failed { counted, .. } = &mut self.current.phase
            && !*counted
        {
            *counted = true;
            self.count_failure(self.current.carried, now);
        }
        if let Some(candidate) = self.candidate.take_if(|candidate| candidate.is_failed()) {
            let why = match candidate.phase {
                FlowPhase::Failed { why, .. } => why,
                _ => "it failed",
            };
            actions.push(Action::Drop {
                id: candidate.id,
                why,
            });
            self.count_failure(candidate.carried, now);
            if !self.current.is_failed() {
                actions.push(Action::Watch {
                    id: self.current.id,
                });
            }
        }
        if self.failed_in_row >= FAILED_FLOWS {
            if let Some(candidate) = self.candidate.take() {
                actions.push(Action::Drop {
                    id: candidate.id,
                    why: "the endpoint falls back to the plain socket",
                });
            }
            actions.push(Action::FallBack {
                failed: self.failed_in_row,
            });
            return;
        }
        if let Some(candidate) = self
            .candidate
            .take_if(|candidate| matches!(candidate.phase, FlowPhase::Ready))
        {
            self.better_pending = false;
            if candidate.saw_trouble || candidate.differs_from(self.current.path.as_ref()) {
                actions.push(Action::Rebind {
                    id: candidate.id,
                    old: self.current.path.clone(),
                    new: candidate.path.clone(),
                });
                self.current = candidate;
            } else {
                actions.push(Action::Drop {
                    id: candidate.id,
                    why: "it is on the current flow's interface and address",
                });
            }
        }
        let wanted = self.wanted();
        if self.candidate.is_none()
            && let Some(why) = wanted
            && self.retry_at.is_none_or(|at| now >= at)
        {
            let id = self.new_id();
            self.candidate = Some(Flow::new(id, now));
            actions.push(Action::Open { id, why });
        }
        if let Some(candidate) = &mut self.candidate {
            candidate.saw_trouble |= self.current.trouble().is_some();
        }
        if wanted.is_none() && self.current.carried {
            self.retry_at = None;
            self.retry = RETRY_FIRST;
        }
    }

    /// Counts one failed flow. After a flow that received a datagram the next flow is opened at
    /// once, and after one that received none only after the retry wait.
    fn count_failure(&mut self, carried: bool, now: Instant) {
        self.failed_in_row = self.failed_in_row.saturating_add(1);
        if carried {
            self.retry_at = None;
        } else {
            self.retry_at = Some(saturating_deadline(now, self.retry));
            self.retry = self.retry.saturating_mul(2).min(RETRY_MAX);
        }
    }
}

#[cfg(test)]
pub(crate) mod inspect {
    use std::time::Instant;

    use super::{Decide, Flow, FlowId, FlowPhase, Path};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum PhaseView {
        Opening { silent_until: Instant },
        Ready,
        Waiting,
        Failed { counted: bool },
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct FlowView {
        pub(crate) id: FlowId,
        pub(crate) phase: PhaseView,
        pub(crate) viable: bool,
        pub(crate) better: bool,
        pub(crate) path: Option<Path>,
        pub(crate) carried: bool,
        pub(crate) saw_trouble: bool,
    }

    fn flow_view(flow: &Flow) -> FlowView {
        let phase = match flow.phase {
            FlowPhase::Opening { silent_until } => PhaseView::Opening { silent_until },
            FlowPhase::Ready => PhaseView::Ready,
            FlowPhase::Waiting => PhaseView::Waiting,
            FlowPhase::Failed { counted, .. } => PhaseView::Failed { counted },
        };
        FlowView {
            id: flow.id,
            phase,
            viable: flow.viable,
            better: flow.better,
            path: flow.path.clone(),
            carried: flow.carried,
            saw_trouble: flow.saw_trouble,
        }
    }

    impl Decide {
        pub(crate) fn current_view(&self) -> FlowView {
            flow_view(&self.current)
        }

        pub(crate) fn candidate_view(&self) -> Option<FlowView> {
            self.candidate.as_ref().map(flow_view)
        }

        pub(crate) fn better_pending(&self) -> bool {
            self.better_pending
        }

        pub(crate) fn failed_in_row(&self) -> u32 {
            self.failed_in_row
        }

        pub(crate) fn retry_secs(&self) -> u64 {
            self.retry.as_secs()
        }

        pub(crate) fn retry_at(&self) -> Option<Instant> {
            self.retry_at
        }

        pub(crate) fn retargeted_id(&self) -> Option<FlowId> {
            self.retargeted
        }

        pub(crate) fn is_wanted(&self) -> bool {
            self.wanted().is_some()
        }
    }
}

#[cfg(test)]
mod tests;
