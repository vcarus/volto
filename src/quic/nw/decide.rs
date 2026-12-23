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

use volto_nwflow::{Event, Path};

use super::{FlowId, Phase, Report};

// The four numbers below were chosen from what the first trials saw of the framework. They are not
// measured optima.

/// How long a flow may go with neither a ready nor a waiting state before it counts as failed: the
/// framework reported every state within 8 ms of opening a flow, so 3 s of silence is not a slow
/// start.
pub(super) const SILENT: Duration = Duration::from_secs(3);

/// The wait before the next flow after one fails that has received no datagram, current or
/// candidate, doubled after each such failure up to [`RETRY_MAX`], so that a network that refuses
/// every flow is asked again within seconds and not many times a second. The wait is back to 1 s
/// once the current flow is usable and has received a datagram.
pub(super) const RETRY_FIRST: Duration = Duration::from_secs(1);
pub(super) const RETRY_MAX: Duration = Duration::from_secs(8);

/// Flows that fail in a row, with no datagram received between, before the endpoint moves to the
/// plain socket for good: with the waits above, five take at least 15 s.
pub(super) const FAILED_FLOWS: u32 = 5;

/// The id of the flow the endpoint is built on.
pub(super) const FIRST_FLOW: FlowId = 0;

/// What the supervisor is to do.
#[derive(Debug, PartialEq)]
pub(super) enum Action {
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

/// One flow as the decisions see it.
struct Flow {
    id: FlowId,
    /// When the flow counts as failed if it has reported neither ready nor waiting by then.
    silent_until: Option<Instant>,
    phase: Phase,
    viable: bool,
    better: bool,
    /// Why the flow failed.
    failed: Option<&'static str>,
    /// Whether the failure is in the count of failed flows.
    counted: bool,
    path: Option<Path>,
    /// The flow has received a datagram.
    carried: bool,
    /// For a candidate: the current flow was not usable while it was open.
    saw_trouble: bool,
}

impl Flow {
    fn new(id: FlowId, now: Instant) -> Self {
        Self {
            id,
            silent_until: Some(now + SILENT),
            phase: Phase::Opening,
            viable: true,
            better: false,
            failed: None,
            counted: false,
            path: None,
            carried: false,
            saw_trouble: false,
        }
    }

    /// Why the flow is not usable, if it is not: failed, waiting or not viable.
    fn trouble(&self) -> Option<&'static str> {
        self.failed
            .or((self.phase == Phase::Waiting).then_some("the current flow is waiting"))
            .or((!self.viable).then_some("the current flow is not viable"))
    }

    /// Whether the flow runs on another interface or local address than `path`.
    fn differs_from(&self, path: Option<&Path>) -> bool {
        let key = |path: &Path| (path.interface.clone(), path.local.map(|local| local.ip()));
        self.path.as_ref().map(key) != path.map(key)
    }
}

/// The supervisor's state.
pub(super) struct Decide {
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
    pub(super) fn new(now: Instant) -> Self {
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
    pub(super) fn next_tick(&self) -> Option<Instant> {
        let retry = self
            .retry_at
            .filter(|_| self.candidate.is_none() && self.wanted().is_some());
        [
            self.current.silent_until,
            self.candidate.as_ref().and_then(|c| c.silent_until),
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
    pub(super) fn path_event(&mut self, id: FlowId, report: &Report) -> bool {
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
    pub(super) fn report(&mut self, id: FlowId, report: Report, now: Instant) -> Vec<Action> {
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
            Report::Broken(why) => {
                flow.silent_until = None;
                flow.failed.get_or_insert(why);
            }
            Report::Event(event) => match event {
                Event::Ready(path) => {
                    flow.phase = Phase::Ready;
                    flow.silent_until = None;
                    flow.path = Some(path);
                }
                Event::Waiting(_) => {
                    flow.phase = Phase::Waiting;
                    flow.silent_until = None;
                }
                Event::Failed(_) => {
                    flow.silent_until = None;
                    flow.failed.get_or_insert("the framework failed the flow");
                }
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
    pub(super) fn tick(&mut self, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let why = "no ready or waiting state within 3 s";
        for flow in [Some(&mut self.current), self.candidate.as_mut()]
            .into_iter()
            .flatten()
        {
            if flow.silent_until.is_some_and(|until| now >= until) {
                flow.silent_until = None;
                flow.failed.get_or_insert(why);
            }
        }
        if self.current.failed == Some(why) && !self.current.counted {
            actions.push(Action::Fail {
                id: self.current.id,
                why,
            });
        }
        self.settle(now, &mut actions);
        actions
    }

    /// An id no flow has had.
    pub(super) fn new_id(&mut self) -> FlowId {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// The endpoint moved to flow `id`, opened at `now` to a new target, which is now the current
    /// flow. The candidate goes to the old target, so it is dropped.
    pub(super) fn retarget(&mut self, id: FlowId, now: Instant) -> Option<Action> {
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
        if self.current.failed.is_some() && !self.current.counted {
            self.current.counted = true;
            self.count_failure(self.current.carried, now);
        }
        if let Some(candidate) = self
            .candidate
            .take_if(|candidate| candidate.failed.is_some())
        {
            actions.push(Action::Drop {
                id: candidate.id,
                why: candidate.failed.unwrap_or("it failed"),
            });
            self.count_failure(candidate.carried, now);
            if self.current.failed.is_none() {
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
            .take_if(|candidate| candidate.phase == Phase::Ready)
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
        self.failed_in_row += 1;
        if carried {
            self.retry_at = None;
        } else {
            self.retry_at = Some(now + self.retry);
            self.retry = (self.retry * 2).min(RETRY_MAX);
        }
    }
}

#[cfg(test)]
mod tests;
