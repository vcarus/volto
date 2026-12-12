//! The client's QUIC socket over Network.framework, the datapath
//! `[server] datapath = "network-framework"` chooses, which is macOS's default.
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
//! The endpoint is built on a plain socket, and a first flow takes over by
//! `rebind_abstract`: at once for a server given as an IP address, and at the
//! first retarget for a server named by a host name, because only that names
//! an address. A retarget to another address or interface puts a new flow
//! under the endpoint at once in the same way. It need not be ready, because
//! a socket holds datagrams until its flow's first ready state.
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
//! endpoint (`ClientEndpoint::path_events`), except the reports with which a flow a retarget opened
//! begins. A path event ends the link's wait after a failed connection attempt.
//!
//! * [`socket`]: the socket over one flow.
//! * [`decide`]: the supervisor's decisions.

mod decide;
mod socket;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use anyhow::{Context as _, anyhow};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tracing::{debug, warn};
use volto_nwflow::Event;

use self::decide::{Action, Decide, FIRST_FLOW};
use self::socket::NwSocket;
use super::{Binding, ClientSockets, Datapath, Target};
use crate::logfmt::or_dash;
use crate::quicapi;

type FlowId = u64;

/// What a socket tells the supervisor about its flow.
#[derive(Debug)]
enum Report {
    /// An event of the flow, other than a failed receive.
    Event(Event),
    /// The flow's first datagram arrived.
    Carried,
    /// The socket gave up on the flow, for the reason given.
    Broken(&'static str),
}

/// The channel to the supervisor. A send never blocks, and fails only once the supervisor has
/// ended, when nobody needs the report.
type Reports = mpsc::UnboundedSender<(FlowId, Report)>;

/// A target for the supervisor, and where its answer goes.
type Retarget = (Target, oneshot::Sender<anyhow::Result<()>>);

/// The Network.framework datapath of a client endpoint: the supervisor, once the endpoint is on a
/// first flow.
pub(crate) struct Flows(Mutex<Option<Supervised>>);

impl Flows {
    /// The datapath of `endpoint`, on a first flow to `server` at once. For a server named by a
    /// host name, `None`, the endpoint stays on its plain socket until the first
    /// [`Flows::retarget`] names an address. Every flow and the fallback's socket go under the
    /// endpoint through `sockets`. The supervisor advances `path_events`.
    pub(crate) fn new(
        endpoint: &quicapi::Endpoint,
        sockets: &ClientSockets,
        path_events: &Arc<AtomicU64>,
        server: Option<SocketAddr>,
    ) -> io::Result<Self> {
        let first = server.map(|remote| Target {
            remote,
            interface: None,
        });
        let supervised = first
            .map(|target| {
                // The one test seam of the datapath, compiled only into the unit tests: see
                // `tests::FAILED_FALLBACK`.
                #[cfg(test)]
                if let Some(fallen_back) = tests::FAILED_FALLBACK.take() {
                    return tests::after_a_failed_fallback(endpoint, sockets, target, fallen_back);
                }
                supervise(endpoint, sockets, path_events, target)
            })
            .transpose()?;
        Ok(Self(Mutex::new(supervised)))
    }

    /// Moves `endpoint` to a first flow to `target` if it has none, and otherwise has the
    /// supervisor move it.
    pub(crate) async fn retarget(
        &self,
        endpoint: &quicapi::Endpoint,
        sockets: &ClientSockets,
        path_events: &Arc<AtomicU64>,
        target: Target,
    ) -> anyhow::Result<()> {
        let targets = {
            let mut supervised = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            match &*supervised {
                Some(supervised) => supervised.targets.clone(),
                None => {
                    *supervised = Some(supervise(endpoint, sockets, path_events, target)?);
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
    pub(crate) fn datapath(&self) -> Datapath {
        let supervised = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match &*supervised {
            Some(supervised) if supervised.fallen_back.load(Ordering::Relaxed) => Datapath::Socket,
            _ => Datapath::NetworkFramework,
        }
    }
}

/// The supervisor's task, aborted when this is dropped: it holds a clone of the endpoint, so it
/// would otherwise keep the endpoint open.
struct Supervised {
    targets: mpsc::UnboundedSender<Retarget>,
    task: AbortHandle,
    /// Set by the supervisor once the endpoint is on a plain socket for good.
    fallen_back: Arc<AtomicBool>,
}

impl Drop for Supervised {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Moves `endpoint` to a first flow to `target`, and starts the supervisor that moves it from then
/// on and advances `path_events`.
fn supervise(
    endpoint: &quicapi::Endpoint,
    sockets: &ClientSockets,
    path_events: &Arc<AtomicU64>,
    target: Target,
) -> io::Result<Supervised> {
    let (reports, inbox) = mpsc::unbounded_channel();
    let supervisor = Supervisor::new(endpoint, sockets, target, reports, path_events.clone())?;
    let (targets, retargets) = mpsc::unbounded_channel();
    let fallen_back = supervisor.fallen_back.clone();
    let task = tokio::spawn(supervisor.run(inbox, retargets));
    Ok(Supervised {
        targets,
        task: task.abort_handle(),
        fallen_back,
    })
}

/// The task that carries out [`Decide`]'s actions.
struct Supervisor {
    endpoint: quicapi::Endpoint,
    /// What every flow and the fallback's socket go under the endpoint through.
    sockets: ClientSockets,
    /// Where the current flow and every candidate go.
    target: Target,
    reports: Reports,
    current: Arc<NwSocket>,
    candidate: Option<Arc<NwSocket>>,
    decide: Decide,
    /// Set once the endpoint is on a plain socket for good.
    fallen_back: Arc<AtomicBool>,
    /// The endpoint's count of path events (`ClientEndpoint::path_events`).
    path_events: Arc<AtomicU64>,
    /// The flow the last retarget opened, while it has been usable since it opened.
    retargeted: Option<FlowId>,
}

impl Supervisor {
    /// Moves `endpoint` to a first flow to `target`, whose socket reports to `reports`.
    fn new(
        endpoint: &quicapi::Endpoint,
        sockets: &ClientSockets,
        target: Target,
        reports: Reports,
        path_events: Arc<AtomicU64>,
    ) -> io::Result<Self> {
        let first = NwSocket::open(target, FIRST_FLOW, reports.clone())?;
        endpoint.rebind_abstract(sockets.wrap(first.clone()))?;
        Ok(Self {
            endpoint: endpoint.clone(),
            sockets: sockets.clone(),
            target,
            reports,
            current: first,
            candidate: None,
            decide: Decide::new(Instant::now()),
            fallen_back: Arc::default(),
            path_events,
            retargeted: None,
        })
    }

    /// Runs until it is aborted. After the fallback the flows are closed, and a target moves the
    /// endpoint as on the plain datapath ([`Fallen`]).
    async fn run(
        mut self,
        mut inbox: mpsc::UnboundedReceiver<(FlowId, Report)>,
        mut retargets: mpsc::UnboundedReceiver<Retarget>,
    ) {
        let mut fallen = 'flows: loop {
            let tick = self.decide.next_tick();
            let actions = tokio::select! {
                Some((id, report)) = inbox.recv() => self.report(id, report),
                Some((target, answer)) = retargets.recv() => {
                    let _ = answer.send(self.retarget(target));
                    continue;
                }
                () = sleep_until(tick) => self.decide.tick(Instant::now()),
            };
            for action in actions {
                if let Some(fallen) = self.act(action) {
                    break 'flows fallen;
                }
            }
        };
        drop(self);
        while let Some((target, answer)) = retargets.recv().await {
            let _ = answer.send(fallen.retarget(target));
        }
    }

    /// What flow `id` reported, and what to do about it. A report that the flow is ready or viable
    /// advances the endpoint's count of path events.
    ///
    /// The exception is a flow a retarget opened, until it has waited or been not viable. The link
    /// retargets inside its attempt, so the ready and viable reports with which the flow opens
    /// follow from the attempt and not from a change of the path. Counted, they would void the wait
    /// after every attempt that Surge sends to a new address.
    fn report(&mut self, id: FlowId, report: Report) -> Vec<Action> {
        let opening = self.retargeted == Some(id);
        match &report {
            Report::Event(Event::Ready(_) | Event::Viable(true)) if !opening => {
                self.path_events.fetch_add(1, Ordering::Relaxed);
            }
            Report::Event(Event::Waiting(_) | Event::Viable(false)) if opening => {
                self.retargeted = None;
            }
            _ => {}
        }
        self.decide.report(id, report, Instant::now())
    }

    /// Moves the endpoint to a new current flow to `target`, unless its flow goes there already. A
    /// candidate to the old target is dropped.
    fn retarget(&mut self, target: Target) -> anyhow::Result<()> {
        if target == self.target {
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
        self.endpoint
            .rebind_abstract(self.sockets.wrap(next.clone()))?;
        debug!(
            flow = id,
            remote = %target.remote,
            interface = %or_dash(target.interface),
            "the endpoint moved to a Network.framework flow to a new target"
        );
        self.target = target;
        self.current = next;
        self.retargeted = Some(id);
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
                match NwSocket::open(self.target, id, self.reports.clone()) {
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
                let interface = |path: &Option<volto_nwflow::Path>| {
                    path.as_ref().map(|path| path.interface.clone())
                };
                let local =
                    |path: &Option<volto_nwflow::Path>| path.as_ref().and_then(|path| path.local);
                // An `NwSocket` always has a local address, the one thing `rebind_abstract` can
                // fail on.
                if let Err(error) = self
                    .endpoint
                    .rebind_abstract(self.sockets.wrap(next.clone()))
                {
                    debug!(flow = id, %error, "the endpoint could not move to the new flow");
                    return None;
                }
                debug!(
                    flow = id,
                    old_interface = %or_dash(interface(&old)),
                    old_local = %or_dash(local(&old)),
                    new_interface = %or_dash(interface(&new)),
                    new_local = %or_dash(local(&new)),
                    "the endpoint moved to a new Network.framework flow"
                );
                self.current = next;
            }
            Action::FallBack { failed } => {
                let mut fallen = Fallen {
                    endpoint: self.endpoint.clone(),
                    sockets: self.sockets.clone(),
                    target: self.target,
                    bound: None,
                    fallen_back: self.fallen_back.clone(),
                };
                match fallen.open() {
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
struct Fallen {
    endpoint: quicapi::Endpoint,
    sockets: ClientSockets,
    target: Target,
    /// The binding of the plain socket under the endpoint, `None` while there is none.
    bound: Option<Binding>,
    fallen_back: Arc<AtomicBool>,
}

impl Fallen {
    /// Moves the endpoint to a plain UDP socket bound for the target, and returns its local
    /// address.
    ///
    /// On a failure the endpoint stays where it is, on the last flow, and nothing records a socket,
    /// so the next [`Fallen::retarget`] tries again.
    fn open(&mut self) -> anyhow::Result<SocketAddr> {
        let wanted = Binding::of(self.target);
        self.endpoint.rebind_abstract(self.sockets.open(wanted)?)?;
        self.bound = Some(wanted);
        self.fallen_back.store(true, Ordering::Relaxed);
        Ok(self.endpoint.local_addr()?)
    }

    /// Moves the endpoint to a plain socket for `target`, as on the plain datapath. With no socket
    /// under the endpoint yet, because the fallback could not open one, it opens one now, also for
    /// the target it had.
    fn retarget(&mut self, target: Target) -> anyhow::Result<()> {
        self.target = target;
        match &mut self.bound {
            Some(bound) => {
                super::rebind_socket(&self.endpoint, &self.sockets, bound, Binding::of(target))
            }
            None => self.open().map(drop),
        }
    }
}

/// Sleeps until `tick`, or for ever when there is none.
async fn sleep_until(tick: Option<Instant>) {
    match tick {
        Some(tick) => tokio::time::sleep_until(tick.into()).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;
