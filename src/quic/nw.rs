//! The client's QUIC socket over Network.framework, the datapath
//! `[server] datapath = "network-framework"` chooses, which is the default on Apple platforms.
//!
//! An [`NwSocket`] is one flow to a [`Target`] for its whole life: the server's address, and the
//! interface the flow is held to, if any. A flow held to no interface is kept off the loopback
//! interface unless the server's address is a loopback address, so with no network it waits. An
//! IPv4-mapped address in 127.0.0.0/8 counts as loopback there, as the address it carries does.
//! `try_send` copies a datagram into a bounded queue and returns; a drain on the flow's queue sends
//! what is queued in one batch, so no send runs under quinn's connection lock. The flow's queue
//! copies each received datagram into a bounded ring, and `poll_recv` copies it out. A datagram for
//! any address but the target's is dropped. One datagram per transmit and per receive, no ECN
//! either way.
//!
//! The endpoint is built on a plain socket, and a first flow takes over by `rebind_abstract`: at
//! once for a server given as an IP address, and at the first retarget for a server named by a host
//! name, because only that names an address. A retarget to another address or interface puts a new
//! flow under the endpoint at once in the same way. It need not be ready, because a socket holds
//! datagrams until its flow's first ready state.
//!
//! A retarget to another server address ends what a connection still open to the old address can
//! send. quinn moves every connection to the new flow, including one that received GOAWAY and still
//! carries tunnels, and `State::queue` drops every transmit whose destination is not the flow's
//! target, so that connection's tunnels stall until its idle timeout ends it. On the plain
//! datapath, and here after the fallback, the socket is not connected, and such a connection keeps
//! sending to the old address while the new address has the old one's family. A new address of the
//! other family puts a socket of that family under the endpoint, an IPv6 one taking IPv6 only. The
//! system refuses each send to the old address from it, and quinn-udp logs the failed send and
//! drops the datagram, so that connection's tunnels stall there too.
//!
//! Each socket reports its flow's events to a supervisor task, which makes every decision about
//! flows ([`decide`]) and acts through the endpoint. A new flow takes over by `rebind_abstract`, so
//! quinn moves to an unused connection ID, probes the new path, and reads the old socket until the
//! new one carries. After [`decide::FAILED_FLOWS`] flows fail in a row with no datagram received,
//! the supervisor moves the endpoint for good to a plain UDP socket bound for the target, and from
//! then on a retarget moves it as on the plain datapath. Only failures lead there, never waiting: a
//! flow that waits has no network, and the plain socket would have none either, so a fallback on
//! waiting would end the datapath after every outage. When the plain socket cannot be opened, the
//! endpoint stays on the last flow, and the next retarget opens it, to the same target too. The
//! link retargets before every connection attempt, so a server given as an address gets that retry
//! as well.
//!
//! The supervisor also counts each report that a flow is ready or viable as a path event of the
//! endpoint (`ClientEndpoint::path_events`), except the reports with which the first flow, or a
//! flow a retarget opened, begins. A path event ends the link's wait after a failed connection
//! attempt, and during an attempt it has the link send one more first flight. The count is a watch
//! channel, so the attempt learns of the event when it comes, without polling.
//!
//! * [`socket`]: the socket over one flow.
//! * [`decide`]: the supervisor's decisions.

pub(crate) mod decide;
#[cfg(target_vendor = "apple")]
mod socket;

#[cfg(all(target_vendor = "apple", test))]
pub(crate) use volto_nwflow::Error;
#[cfg(target_vendor = "apple")]
pub(crate) use volto_nwflow::{Event, Path};

#[cfg(not(target_vendor = "apple"))]
mod platform_types {
    use std::net::SocketAddr;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Error {
        pub domain: i32,
        pub code: i32,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct Path {
        pub interface: String,
        pub local: Option<SocketAddr>,
        pub max_datagram: usize,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum Event {
        Ready(Path),
        Waiting(Option<Error>),
        Failed(Option<Error>),
        Viable(bool),
        BetterPath(bool),
        ReceiveError(Option<Error>),
    }
}
#[cfg(not(target_vendor = "apple"))]
pub(crate) use platform_types::{Error, Event, Path};

pub(crate) type FlowId = u64;

/// What a socket tells the supervisor about its flow.
#[derive(Debug)]
pub(crate) enum Report {
    /// An event of the flow, other than a failed receive.
    Event(Event),
    /// The flow's first datagram arrived.
    Carried,
    /// The socket gave up on the flow, for the reason given.
    Broken(&'static str),
}

#[cfg(target_vendor = "apple")]
use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

#[cfg(target_vendor = "apple")]
use anyhow::{Context as _, anyhow};
#[cfg(target_vendor = "apple")]
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::AbortHandle,
};
#[cfg(target_vendor = "apple")]
use tracing::{debug, warn};

#[cfg(target_vendor = "apple")]
use self::decide::{Action, Decide, FIRST_FLOW};
#[cfg(target_vendor = "apple")]
use self::socket::NwSocket;
#[cfg(target_vendor = "apple")]
use crate::logfmt::or_dash;
#[cfg(target_vendor = "apple")]
use crate::quic::{Binding, Datapath, Target, Under};

/// Where a flow is between the framework's ready and waiting states.
#[cfg(target_vendor = "apple")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Neither state has come yet.
    Opening,
    Ready,
    Waiting,
}

/// The channel to the supervisor. A send never blocks, and fails only once the supervisor has
/// fallen back or ended, when nobody needs the report.
#[cfg(target_vendor = "apple")]
type Reports = mpsc::UnboundedSender<(FlowId, Report)>;

/// A target for the supervisor, and where its answer goes.
#[cfg(target_vendor = "apple")]
type Retarget = (Target, oneshot::Sender<anyhow::Result<()>>);

/// The Network.framework datapath of a client endpoint: the supervisor, once the endpoint is on a
/// first flow.
#[cfg(target_vendor = "apple")]
pub(super) struct Flows {
    under: Under,
    /// The endpoint's count of path events, which the supervisor advances.
    path_events: watch::Sender<u64>,
    supervised: Mutex<Option<Supervised>>,
}

#[cfg(target_vendor = "apple")]
impl Flows {
    /// The datapath of `under`'s endpoint, on a first flow to `server` at once. For a server named
    /// by a host name, `None`, the endpoint stays on its plain socket until the first
    /// [`Flows::retarget`] names an address. The supervisor advances `path_events`.
    pub(super) fn new(
        under: &Under,
        path_events: &watch::Sender<u64>,
        server: Option<SocketAddr>,
    ) -> io::Result<Self> {
        let supervised = server
            .map(|remote| {
                let target = Target {
                    remote,
                    interface: None,
                };
                // The one test seam of the datapath, compiled only into the unit tests: see
                // `tests::FAILED_FALLBACK`.
                #[cfg(test)]
                if let Some(fallen_back) = tests::FAILED_FALLBACK.take() {
                    return tests::after_a_failed_fallback(under, target, fallen_back);
                }
                supervise(under, path_events, target)
            })
            .transpose()?;
        Ok(Self {
            under: under.clone(),
            path_events: path_events.clone(),
            supervised: Mutex::new(supervised),
        })
    }

    /// Moves the endpoint to a first flow to `target` if it has none, and otherwise has the
    /// supervisor move it.
    pub(super) async fn retarget(&self, target: Target) -> anyhow::Result<()> {
        let targets = {
            let mut supervised = self
                .supervised
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match &*supervised {
                Some(supervised) => supervised.targets.clone(),
                None => {
                    *supervised = Some(supervise(&self.under, &self.path_events, target)?);
                    return Ok(());
                }
            }
        };
        let ended = || anyhow!("the Network.framework supervisor has ended");
        let (answer, answered) = oneshot::channel();
        targets.send((target, answer)).map_err(|_| ended())?;
        answered.await.map_err(|_| ended())?
    }

    /// The socket after the fallback, and Network.framework before it and while the fallback has
    /// not opened its socket.
    pub(super) fn datapath(&self) -> Datapath {
        let supervised = self
            .supervised
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match &*supervised {
            Some(supervised) if supervised.fallen_back.load(Ordering::Relaxed) => Datapath::Socket,
            _ => Datapath::NetworkFramework,
        }
    }
}

/// The supervisor's task, aborted when this is dropped: it holds a clone of the endpoint, so it
/// would otherwise keep the endpoint open.
#[cfg(target_vendor = "apple")]
struct Supervised {
    targets: mpsc::UnboundedSender<Retarget>,
    task: AbortHandle,
    /// Set by the supervisor once the endpoint is on a plain socket for good.
    fallen_back: Arc<AtomicBool>,
}

#[cfg(target_vendor = "apple")]
impl Drop for Supervised {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Moves the endpoint to a first flow to `target`, and starts the supervisor that moves it from
/// then on and advances `path_events`.
#[cfg(target_vendor = "apple")]
fn supervise(
    under: &Under,
    path_events: &watch::Sender<u64>,
    target: Target,
) -> io::Result<Supervised> {
    let (reports, inbox) = mpsc::unbounded_channel();
    let supervisor = Supervisor::new(under, target, reports, path_events.clone())?;
    let (targets, retargets) = mpsc::unbounded_channel();
    let fallen_back = supervisor.fallen_back.clone();
    let task = tokio::spawn(supervisor.run(inbox, retargets));
    Ok(Supervised {
        targets,
        task: task.abort_handle(),
        fallen_back,
    })
}

#[cfg(target_vendor = "apple")]
impl Under {
    /// Moves the endpoint to `flow`.
    fn flow(&self, flow: &Arc<NwSocket>) -> io::Result<()> {
        self.endpoint
            .rebind_abstract(self.sockets.wrap(flow.clone()))
    }
}

/// The task that carries out [`Decide`]'s actions.
#[cfg(target_vendor = "apple")]
struct Supervisor {
    under: Under,
    reports: Reports,
    /// The flow under the endpoint. Every candidate goes to its target.
    current: Arc<NwSocket>,
    candidate: Option<Arc<NwSocket>>,
    decide: Decide,
    /// Set once the endpoint is on a plain socket for good.
    fallen_back: Arc<AtomicBool>,
    /// The endpoint's count of path events (`ClientEndpoint::path_events`).
    path_events: watch::Sender<u64>,
}

#[cfg(target_vendor = "apple")]
impl Supervisor {
    /// Moves the endpoint to a first flow to `target`, whose socket reports to `reports`.
    fn new(
        under: &Under,
        target: Target,
        reports: Reports,
        path_events: watch::Sender<u64>,
    ) -> io::Result<Self> {
        let first = NwSocket::open(target, FIRST_FLOW, reports.clone())?;
        under.flow(&first)?;
        Ok(Self {
            under: under.clone(),
            reports,
            current: first,
            candidate: None,
            decide: Decide::new(Instant::now()),
            fallen_back: Arc::default(),
            path_events,
        })
    }

    /// Runs until it is aborted. After the fallback the flows are closed, and a target moves the
    /// endpoint as on the plain datapath ([`Fallen`]).
    async fn run(
        mut self,
        mut inbox: mpsc::UnboundedReceiver<(FlowId, Report)>,
        mut retargets: mpsc::UnboundedReceiver<Retarget>,
    ) {
        // Reuse one pinned `Sleep` across iterations so flow reports and retargets do not register
        // a new timer-wheel entry when `next_tick()` is unchanged or `None`.
        let sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(sleep);
        let mut armed_tick: Option<Instant> = None;

        let mut fallen = 'flows: loop {
            let tick = self.decide.next_tick();
            match tick {
                Some(due) if armed_tick != Some(due) => {
                    sleep.as_mut().reset(due.into());
                    armed_tick = Some(due);
                }
                None => armed_tick = None,
                Some(_) => {}
            }
            let actions = tokio::select! {
                Some((id, report)) = inbox.recv() => {
                    if self.decide.path_event(id, &report) {
                        // Wrapping preserves equality-based retry invalidation (`Retry::holds`)
                        // without panicking under `overflow-checks = true`.
                        self.path_events
                            .send_modify(|count| *count = count.wrapping_add(1));
                    }
                    self.decide.report(id, report, Instant::now())
                }
                Some((target, answer)) = retargets.recv() => {
                    let _ = answer.send(self.retarget(target));
                    continue;
                }
                () = &mut sleep, if tick.is_some() => {
                    // Clear before `tick()` so a later identical `Instant` (e.g. under a paused
                    // clock) always re-arms the elapsed `Sleep`.
                    armed_tick = None;
                    self.decide.tick(Instant::now())
                }
            };
            for action in actions {
                if let Some(fallen) = self.act(action) {
                    // `FallBack` is the last action of its batch, and `Decide` keeps no state for
                    // after it, so nothing may reach `self.decide` from here on.
                    break 'flows fallen;
                }
            }
        };
        drop(self);
        // The flows quinn still holds go on reporting, and nothing reads a report from here on.
        drop(inbox);
        while let Some((target, answer)) = retargets.recv().await {
            let _ = answer.send(fallen.retarget(target));
        }
    }

    /// Moves the endpoint to a new current flow to `target`, unless its flow goes there already. A
    /// candidate to the old target is dropped.
    fn retarget(&mut self, target: Target) -> anyhow::Result<()> {
        if target == self.current.shared.target {
            return Ok(());
        }
        let id = self.decide.new_id();
        let next = NwSocket::open(target, id, self.reports.clone()).with_context(|| {
            format!(
                "failed to open a Network.framework flow to {} on interface {}",
                target.remote,
                or_dash(target.interface)
            )
        })?;
        self.under.flow(&next)?;
        debug!(
            flow = id,
            remote = %target.remote,
            interface = %or_dash(target.interface),
            "the endpoint moved to a Network.framework flow to a new target"
        );
        self.current = next;
        if let Some(drop) = self.decide.retarget(id, Instant::now()) {
            self.act(drop);
        }
        Ok(())
    }

    /// Carries out one action; the endpoint's state after the fallback, once it has fallen back.
    fn act(&mut self, action: Action) -> Option<Fallen> {
        match action {
            Action::Open { id, why } => {
                debug!(
                    flow = id,
                    why, "a candidate Network.framework flow is opened"
                );
                match NwSocket::open(self.current.shared.target, id, self.reports.clone()) {
                    Ok(socket) => self.candidate = Some(socket),
                    Err(error) => {
                        debug!(flow = id, %error, "the candidate flow could not be opened");
                        let _ = self
                            .reports
                            .send((id, Report::Broken("the flow could not be opened")));
                    }
                }
            }
            Action::Drop { id, why } => {
                debug!(
                    flow = id,
                    why, "a candidate Network.framework flow is dropped"
                );
                self.candidate = None;
            }
            Action::Watch { .. } => self.current.watch(),
            Action::Fail { id, why } => {
                debug!(
                    flow = id,
                    why, "the current Network.framework flow counts as failed"
                );
                self.current.fail();
            }
            Action::Rebind { id, old, new } => {
                let next = self.candidate.take()?;
                fn interface(path: &Option<volto_nwflow::Path>) -> Option<&str> {
                    path.as_ref().map(|path| path.interface.as_str())
                }
                let local =
                    |path: &Option<volto_nwflow::Path>| path.as_ref().and_then(|path| path.local);
                let max_datagram =
                    |path: &Option<volto_nwflow::Path>| path.as_ref().map(|path| path.max_datagram);
                // The rebind fails only when the new socket's `local_addr` fails, which cannot
                // happen: `NwSocket::local_addr` always returns an address, and the mask's wrapper
                // returns its socket's.
                if let Err(error) = self.under.flow(&next) {
                    debug!(flow = id, %error, "the endpoint could not move to the new flow");
                    return None;
                }
                debug!(
                    flow = id,
                    old_interface = %or_dash(interface(&old)),
                    old_local = %or_dash(local(&old)),
                    old_max_datagram = %or_dash(max_datagram(&old)),
                    new_interface = %or_dash(interface(&new)),
                    new_local = %or_dash(local(&new)),
                    new_max_datagram = %or_dash(max_datagram(&new)),
                    "the endpoint moved to a new Network.framework flow"
                );
                self.current = next;
            }
            Action::FallBack { failed } => {
                let mut fallen = Fallen {
                    under: self.under.clone(),
                    bound: None,
                    fallen_back: self.fallen_back.clone(),
                };
                let opened = fallen.retarget(self.current.shared.target);
                match opened.and_then(|()| Ok(self.under.endpoint.local_addr()?)) {
                    Ok(local) => warn!(
                        log_id = "n4w8fb2k",
                        failed_flows = failed,
                        local = %local,
                        "Network.framework flows kept failing, so the client sends over a plain UDP socket from now on"
                    ),
                    Err(error) => warn!(
                        log_id = "v7k2q9mx",
                        error = %format!("{error:#}"),
                        "the plain UDP socket could not take over from the failed Network.framework flows, so the client carries nothing until a connection attempt opens it"
                    ),
                }
                return Some(fallen);
            }
        }
        None
    }
}

/// The endpoint after the fallback: on a plain UDP socket bound for the target, or still on the
/// last flow when no socket could be opened.
#[cfg(target_vendor = "apple")]
struct Fallen {
    under: Under,
    /// The binding of the plain socket under the endpoint, `None` while there is none.
    bound: Option<Binding>,
    fallen_back: Arc<AtomicBool>,
}

#[cfg(target_vendor = "apple")]
impl Fallen {
    /// Moves the endpoint to a plain socket for `target`, as on the plain datapath. With no socket
    /// under the endpoint yet, because the fallback could not open one, it opens one now, also for
    /// the target it had. On a failure the endpoint stays where it is.
    fn retarget(&mut self, target: Target) -> anyhow::Result<()> {
        let wanted = Binding::of(target);
        if self.bound != Some(wanted) {
            self.under.socket(wanted)?;
            self.bound = Some(wanted);
            self.fallen_back.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
}

#[cfg(all(test, target_vendor = "apple"))]
mod tests;
