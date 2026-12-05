//! The client's QUIC socket over Network.framework, the datapath
//! `[server] datapath = "network-framework"` chooses, which is macOS's default.
//!
//! An [`NwSocket`] is one flow to a [`Target`] for its whole life: the
//! server's address, and the interface the flow is held to, if any.
//! `try_send` copies a datagram into a bounded queue and returns; a drain on
//! the flow's queue sends what is queued in one batch, so no send runs under
//! quinn's connection lock. The flow's queue copies each received datagram
//! into a bounded ring, and `poll_recv` copies it out. A datagram for any
//! address but the target's is dropped. One datagram per transmit and per
//! receive, no ECN either way.
//!
//! The endpoint is built on a plain socket, and a first flow takes over by
//! `rebind_abstract`: at once for a server given as an IP address, and at the
//! first retarget for a server named by a host name, because only that names
//! an address. A retarget to another address or interface puts a new flow
//! under the endpoint at once in the same way. It need not be ready, because
//! a socket holds datagrams until its flow's first ready state.
//!
//! A retarget to another server address ends what a connection still open to
//! the old address can send. quinn moves every connection to the new flow,
//! including one that received GOAWAY and still carries tunnels, and
//! `State::queue` drops every transmit whose destination is not the flow's
//! target, so that connection's tunnels stall until its idle timeout ends it.
//! On the plain datapath the socket is not connected, and such a connection
//! keeps sending to the old address.
//!
//! Each socket reports its flow's events to a supervisor task, which makes
//! every decision about flows ([`decide`]) and acts through the endpoint. A new
//! flow takes over by `rebind_abstract`, so quinn moves to an unused
//! connection ID, probes the new path, and reads the old socket until the new
//! one carries. After [`decide::FAILED_FLOWS`] flows fail in a row with no
//! datagram received, the supervisor moves the endpoint for good to a plain
//! UDP socket bound for the target, and from then on a retarget moves it as on
//! the plain datapath. Only failures lead there, never waiting: a flow that
//! waits has no network, and the plain socket would have none either, so a
//! fallback on waiting would end the datapath after every outage. When the
//! plain socket cannot be opened, the endpoint stays on the last flow, and the
//! next retarget opens it, to the same target too. The link retargets before
//! every connection attempt, so a server given as an address gets that retry
//! as well.

mod decide;

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::mem;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use anyhow::{Context as _, anyhow};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tracing::{debug, warn};
use volto_nwflow::{Error, Event, Flow, Handler, Sender};

use self::decide::{Action, Decide, FIRST_FLOW};
use super::{Binding, ClientSockets, Datapath, Target};
use crate::logfmt::or_dash;
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{self, AsyncUdpSocket, UdpPoller};

/// Datagrams quinn has handed over that no drain has taken yet. A drain runs
/// soon after the first is queued, and quinn sends at most 20 datagrams per
/// connection in one pass, so a full queue means the flow's queue has fallen
/// behind, or the flow is not ready yet; quinn then waits for room.
const SEND_QUEUE: usize = 256;

/// Datagrams handed to the framework whose completion has not come. The
/// framework queues sends without a bound, so this bound holds its queue near
/// what the plain socket's 2 MiB send buffer holds (1024 of 1400 bytes).
const IN_FLIGHT: usize = 1024;

/// Received datagrams quinn has not read yet, near what the plain socket's
/// 2 MiB receive buffer holds (1024 of 1400 bytes).
const RECV_RING: usize = 1024;

/// Receives kept posted. On loopback 16 and 32 cost the same CPU per datagram
/// and 64 cost 4 % more.
const RECEIVES: u32 = 32;

// The two numbers below were chosen from what the first trials saw of the
// framework. They are not measured optima.

/// Failed receives in a row, with no datagram between, that count as the flow
/// failing: one or a few are a passing fault, and 32 say the flow no longer
/// receives. The shim posts a failed receive again only after a datagram
/// arrives, so at most [`RECEIVES`] fail in a row, and this must not be more.
const FAILED_RECEIVES: u32 = 32;
const _: () = assert!(FAILED_RECEIVES <= RECEIVES);

/// Drains in a row whose completion reports an error that count as the flow
/// failing: one error is a lost datagram, and eight with no success between
/// them are a path that no longer sends.
const FAILED_DRAINS: u32 = 8;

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

/// The channel to the supervisor. A send never blocks, and fails only once
/// the supervisor has ended, when nobody needs the report.
type Reports = mpsc::UnboundedSender<(FlowId, Report)>;

/// A target for the supervisor, and where its answer goes.
type Retarget = (Target, oneshot::Sender<anyhow::Result<()>>);

/// The Network.framework datapath of a client endpoint: the supervisor, once
/// the endpoint is on a first flow.
pub(crate) struct Flows(Mutex<Option<Supervised>>);

impl Flows {
    /// The datapath of `endpoint`, on a first flow to `server` at once. For a
    /// server named by a host name, `None`, the endpoint stays on its plain
    /// socket until the first [`Flows::retarget`] names an address. Every
    /// flow and the fallback's socket go under the endpoint through
    /// `sockets`.
    pub(crate) fn new(
        endpoint: &quicapi::Endpoint,
        sockets: &ClientSockets,
        server: Option<SocketAddr>,
    ) -> io::Result<Self> {
        let first = server.map(|remote| Target {
            remote,
            interface: None,
        });
        let supervised = first
            .map(|target| supervise(endpoint, sockets, target))
            .transpose()?;
        Ok(Self(Mutex::new(supervised)))
    }

    /// Moves `endpoint` to a first flow to `target` if it has none, and
    /// otherwise has the supervisor move it.
    pub(crate) async fn retarget(
        &self,
        endpoint: &quicapi::Endpoint,
        sockets: &ClientSockets,
        target: Target,
    ) -> anyhow::Result<()> {
        let targets = {
            let mut supervised = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            match &*supervised {
                Some(supervised) => supervised.targets.clone(),
                None => {
                    *supervised = Some(supervise(endpoint, sockets, target)?);
                    return Ok(());
                }
            }
        };
        let ended = || anyhow!("the Network.framework supervisor has ended");
        let (answer, answered) = oneshot::channel();
        targets.send((target, answer)).map_err(|_| ended())?;
        answered.await.map_err(|_| ended())?
    }

    /// The socket after the fallback, and Network.framework before it and
    /// while the fallback has not opened its socket.
    pub(crate) fn datapath(&self) -> Datapath {
        let supervised = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match &*supervised {
            Some(supervised) if supervised.fallen_back.load(Ordering::Relaxed) => Datapath::Socket,
            _ => Datapath::NetworkFramework,
        }
    }
}

/// The supervisor's task, aborted when this is dropped: it holds a clone of
/// the endpoint, so it would otherwise keep the endpoint open.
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

/// Moves `endpoint` to a first flow to `target`, and starts the supervisor
/// that moves it from then on.
fn supervise(
    endpoint: &quicapi::Endpoint,
    sockets: &ClientSockets,
    target: Target,
) -> io::Result<Supervised> {
    let (reports, inbox) = mpsc::unbounded_channel();
    let supervisor = Supervisor::new(endpoint, sockets, target, reports)?;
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
    /// What every flow and the fallback's socket go under the endpoint
    /// through.
    sockets: ClientSockets,
    /// Where the current flow and every candidate go.
    target: Target,
    reports: Reports,
    current: Arc<NwSocket>,
    candidate: Option<Arc<NwSocket>>,
    decide: Decide,
    /// Set once the endpoint is on a plain socket for good.
    fallen_back: Arc<AtomicBool>,
}

impl Supervisor {
    /// Moves `endpoint` to a first flow to `target`, whose socket reports to
    /// `reports`.
    fn new(
        endpoint: &quicapi::Endpoint,
        sockets: &ClientSockets,
        target: Target,
        reports: Reports,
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
        })
    }

    /// Runs until it is aborted. After the fallback the flows are closed,
    /// and a target moves the endpoint as on the plain datapath ([`Fallen`]).
    async fn run(
        mut self,
        mut inbox: mpsc::UnboundedReceiver<(FlowId, Report)>,
        mut retargets: mpsc::UnboundedReceiver<Retarget>,
    ) {
        let mut fallen = 'flows: loop {
            let tick = self.decide.next_tick();
            let actions = tokio::select! {
                Some((id, report)) = inbox.recv() => self.decide.report(id, report, Instant::now()),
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

    /// Moves the endpoint to a new current flow to `target`, unless its flow
    /// goes there already. A candidate to the old target is dropped.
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
        if let Some(drop) = self.decide.retarget(id, Instant::now()) {
            self.act(drop);
        }
        Ok(())
    }

    /// Carries out one action; the endpoint's state after the fallback, once
    /// it has fallen back.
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
                let Some(next) = self.candidate.take() else {
                    return None;
                };
                let interface = |path: &Option<volto_nwflow::Path>| {
                    path.as_ref().map(|path| path.interface.clone())
                };
                let local =
                    |path: &Option<volto_nwflow::Path>| path.as_ref().and_then(|path| path.local);
                // An `NwSocket` always has a local address, the one thing
                // `rebind_abstract` can fail on.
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

/// The endpoint after the fallback: on a plain UDP socket bound for the
/// target, or still on the last flow when no socket could be opened.
struct Fallen {
    endpoint: quicapi::Endpoint,
    sockets: ClientSockets,
    target: Target,
    /// The binding of the plain socket under the endpoint, `None` while there
    /// is none.
    bound: Option<Binding>,
    fallen_back: Arc<AtomicBool>,
}

impl Fallen {
    /// Moves the endpoint to a plain UDP socket bound for the target, and
    /// returns its local address.
    ///
    /// On a failure the endpoint stays where it is, on the last flow, and
    /// nothing records a socket, so the next [`Fallen::retarget`] tries again.
    fn open(&mut self) -> anyhow::Result<SocketAddr> {
        let wanted = Binding::of(self.target);
        self.endpoint.rebind_abstract(self.sockets.open(wanted)?)?;
        self.bound = Some(wanted);
        self.fallen_back.store(true, Ordering::Relaxed);
        Ok(self.endpoint.local_addr()?)
    }

    /// Moves the endpoint to a plain socket for `target`, as on the plain
    /// datapath. With no socket under the endpoint yet, because the fallback
    /// could not open one, it opens one now, also for the target it had.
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

/// A QUIC socket over one Network.framework flow to a target. Dropping it
/// closes the flow.
pub(crate) struct NwSocket {
    shared: Arc<Shared>,
    flow: Flow<Shared>,
}

impl NwSocket {
    fn open(target: Target, id: FlowId, reports: Reports) -> io::Result<Arc<Self>> {
        let shared = Arc::new(Shared {
            id,
            target,
            state: Mutex::new(State::new()),
            reports,
        });
        let flow = Flow::open(target.remote, target.interface, RECEIVES, shared.clone())?;
        Ok(Arc::new(Self { shared, flow }))
    }

    /// Reports the flow's next datagram, as it reported its first.
    fn watch(&self) {
        self.shared.lock().carried = false;
    }

    /// Stops sending on a flow the supervisor counts as failed.
    fn fail(&self) {
        let writers = self.shared.lock().fail();
        writers.into_iter().for_each(Waker::wake);
    }
}

impl fmt::Debug for NwSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NwSocket")
            .field("flow", &self.shared.id)
            .field("target", &self.shared.target)
            .finish_non_exhaustive()
    }
}

impl Drop for NwSocket {
    fn drop(&mut self) {
        let (in_flight, queued, counts) = {
            let state = self.shared.lock();
            (state.in_flight, state.outbound.len(), state.counts)
        };
        let Counts {
            no_path,
            other_address,
            ring_full,
            send_errors,
            too_big,
            receive_errors,
        } = counts;
        debug!(
            flow = self.shared.id,
            in_flight,
            queued,
            dropped_no_path = no_path,
            dropped_other_address = other_address,
            dropped_ring_full = ring_full,
            send_errors,
            too_big,
            receive_errors,
            "the Network.framework flow closed"
        );
    }
}

impl AsyncUdpSocket for NwSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self.shared.clone()))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if self
            .shared
            .lock()
            .queue(self.shared.target.remote, transmit)?
        {
            self.flow.drain_soon();
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.shared.lock();
        match state.read(self.shared.target.remote, bufs, metas) {
            0 => {
                state.reader = Some(cx.waker().clone());
                Poll::Pending
            }
            count => Poll::Ready(Ok(count)),
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let remote = self.shared.target.remote;
        Ok(self
            .shared
            .lock()
            .local
            .unwrap_or_else(|| SocketAddr::new(unspecified(remote), 0)))
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// The wildcard address of `remote`'s family.
fn unspecified(remote: SocketAddr) -> std::net::IpAddr {
    if remote.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    }
}

/// Wakes a connection that found the send queue full.
struct Writable(Arc<Shared>);

impl fmt::Debug for Writable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writable").finish_non_exhaustive()
    }
}

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        if self.0.lock().writable(cx.waker()) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

/// What the socket and its flow's callbacks share.
struct Shared {
    id: FlowId,
    target: Target,
    state: Mutex<State>,
    reports: Reports,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic in a callback aborts the process, so a poisoned lock is taken
        // as it is: every update behind it leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn report(&self, report: Option<Report>) {
        if let Some(report) = report {
            let _ = self.reports.send((self.id, report));
        }
    }

    /// Settles the state after a callback changed it: reports, wakes the
    /// writers, and returns whether to drain.
    fn settle(&self, change: impl FnOnce(&mut State) -> Option<Report>) -> bool {
        let (report, drain, writers) = {
            let mut state = self.lock();
            let report = change(&mut state);
            let (drain, writers) = state.settle();
            (report, drain, writers)
        };
        self.report(report);
        writers.into_iter().for_each(Waker::wake);
        drain
    }
}

impl Handler for Shared {
    fn received(&self, datagram: &[u8]) {
        let report = self.lock().received(datagram);
        self.report(report);
    }

    fn received_all(&self) {
        let reader = self.lock().reader.take();
        if let Some(reader) = reader {
            reader.wake();
        }
    }

    /// Logs what reaches the supervisor, and the flow's first failed receive.
    fn event(&self, event: Event) -> bool {
        self.settle(|state| {
            if let Event::ReceiveError(error) = &event
                && state.counts.receive_errors == 0
            {
                debug!(
                    flow = self.id,
                    ?error,
                    "a receive of a Network.framework flow failed; later failures are only counted"
                );
            }
            let report = state.event(event);
            if let Some(Report::Event(event)) = &report {
                debug!(
                    flow = self.id,
                    ?event,
                    in_flight = state.in_flight,
                    "a Network.framework flow reported an event"
                );
            }
            report
        })
    }

    fn drain(&self, out: &mut Sender<'_>) {
        let (batch, writers) = self.lock().take();
        for datagram in &batch {
            out.send(datagram);
        }
        writers.into_iter().for_each(Waker::wake);
    }

    fn sent(&self, count: usize, error: Option<Error>) -> bool {
        self.settle(|state| state.sent(count, error))
    }
}

/// What happens to a datagram quinn sends now.
#[derive(Debug, PartialEq, Eq)]
enum Mode {
    /// The flow is ready: queue it and drain.
    Send,
    /// The flow has not been ready yet, and is not waiting or failed: queue it
    /// until it is.
    Hold,
    /// The flow cannot carry it: drop it and count it.
    Drop,
}

#[derive(Clone, Copy, Default)]
struct Counts {
    no_path: u64,
    other_address: u64,
    ring_full: u64,
    send_errors: u64,
    too_big: u64,
    receive_errors: u64,
}

/// The socket's queues and its flow's state, behind [`Shared`]'s lock.
struct State {
    ever_ready: bool,
    ready: bool,
    waiting: bool,
    viable: bool,
    failed: bool,
    local: Option<SocketAddr>,
    outbound: VecDeque<Vec<u8>>,
    drain_scheduled: bool,
    /// Datagrams handed to the flow whose completion has not come.
    in_flight: usize,
    writers: Vec<Waker>,
    inbound: VecDeque<Vec<u8>>,
    reader: Option<Waker>,
    carried: bool,
    receive_failures: u32,
    drain_failures: u32,
    counts: Counts,
}

impl State {
    fn new() -> Self {
        Self {
            ever_ready: false,
            ready: false,
            waiting: false,
            viable: true,
            failed: false,
            local: None,
            outbound: VecDeque::new(),
            drain_scheduled: false,
            in_flight: 0,
            writers: Vec::new(),
            inbound: VecDeque::new(),
            reader: None,
            carried: false,
            receive_failures: 0,
            drain_failures: 0,
            counts: Counts::default(),
        }
    }

    fn mode(&self) -> Mode {
        if self.failed || !self.viable {
            Mode::Drop
        } else if self.ready {
            Mode::Send
        } else if !self.ever_ready && !self.waiting {
            Mode::Hold
        } else {
            Mode::Drop
        }
    }

    /// Takes one transmit for `remote` and returns whether to drain. A
    /// transmit for another address, or one the flow cannot carry, is dropped
    /// and counted. `WouldBlock` when the queue is full.
    fn queue(&mut self, remote: SocketAddr, transmit: &Transmit) -> io::Result<bool> {
        if transmit.destination != remote {
            self.counts.other_address += 1;
            return Ok(false);
        }
        if self.mode() == Mode::Drop {
            self.counts.no_path += 1;
            return Ok(false);
        }
        if self.outbound.len() >= SEND_QUEUE {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.outbound.push_back(transmit.contents.to_vec());
        Ok(self.ask_drain())
    }

    /// Whether the queue has room, registering `waker` for room if not.
    fn writable(&mut self, waker: &Waker) -> bool {
        if self.outbound.len() < SEND_QUEUE {
            return true;
        }
        if !self.writers.iter().any(|w| w.will_wake(waker)) {
            self.writers.push(waker.clone());
        }
        false
    }

    /// One drain: the queued datagrams [`IN_FLIGHT`] leaves room for, and the
    /// writers to wake if the queue now has room.
    fn take(&mut self) -> (Vec<Vec<u8>>, Vec<Waker>) {
        self.drain_scheduled = false;
        if self.mode() != Mode::Send {
            return (Vec::new(), Vec::new());
        }
        let count = self
            .outbound
            .len()
            .min(IN_FLIGHT.saturating_sub(self.in_flight));
        self.in_flight += count;
        let batch = self.outbound.drain(..count).collect();
        let writers = if self.outbound.len() < SEND_QUEUE {
            mem::take(&mut self.writers)
        } else {
            Vec::new()
        };
        (batch, writers)
    }

    /// `count` datagrams of one drain completed. An error is counted, and is
    /// never taken as the path working. A datagram too big for the path fails
    /// alone, so it does not count towards [`FAILED_DRAINS`].
    fn sent(&mut self, count: usize, error: Option<Error>) -> Option<Report> {
        self.in_flight = self.in_flight.saturating_sub(count);
        match error {
            None => self.drain_failures = 0,
            Some(error) if error.posix() == Some(rustix::io::Errno::MSGSIZE.raw_os_error()) => {
                self.counts.too_big += 1;
            }
            Some(_) => {
                self.counts.send_errors += 1;
                self.drain_failures += 1;
                if self.drain_failures >= FAILED_DRAINS {
                    return self.give_up("8 drains in a row failed");
                }
            }
        }
        None
    }

    fn received(&mut self, datagram: &[u8]) -> Option<Report> {
        self.receive_failures = 0;
        if self.inbound.len() >= RECV_RING {
            self.counts.ring_full += 1;
        } else {
            self.inbound.push_back(datagram.to_vec());
        }
        (!self.failed && !mem::replace(&mut self.carried, true)).then_some(Report::Carried)
    }

    /// Moves received datagrams into `bufs`, one each, and returns how many.
    /// A datagram longer than its buffer is cut, and quinn drops it.
    fn read(
        &mut self,
        from: SocketAddr,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> usize {
        let mut count = 0;
        for (buf, meta) in bufs.iter_mut().zip(metas.iter_mut()) {
            let Some(datagram) = self.inbound.pop_front() else {
                break;
            };
            let len = datagram.len().min(buf.len());
            buf[..len].copy_from_slice(&datagram[..len]);
            *meta = RecvMeta {
                addr: from,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            count += 1;
        }
        count
    }

    /// What the flow reported, and what the supervisor is to hear of it.
    /// Takes one event of the flow, and returns what to report. A failed flow
    /// reports nothing more.
    fn event(&mut self, event: Event) -> Option<Report> {
        if let Event::ReceiveError(_) = event {
            self.counts.receive_errors += 1;
            self.receive_failures += 1;
            return if self.receive_failures >= FAILED_RECEIVES {
                self.give_up("32 receives in a row failed")
            } else {
                None
            };
        }
        if self.failed {
            return None;
        }
        match &event {
            Event::Ready(path) => {
                self.ever_ready = true;
                self.ready = true;
                self.waiting = false;
                self.local = path.local;
            }
            Event::Waiting(_) => {
                self.ready = false;
                self.waiting = true;
            }
            Event::Failed(_) => self.failed = true,
            Event::Viable(viable) => self.viable = *viable,
            Event::BetterPath(_) | Event::ReceiveError(_) => {}
        }
        Some(Report::Event(event))
    }

    /// Stops sending on the flow and returns the writers to wake.
    fn fail(&mut self) -> Vec<Waker> {
        self.failed = true;
        self.settle().1
    }

    /// Gives up on the flow once, for `why`.
    fn give_up(&mut self, why: &'static str) -> Option<Report> {
        (!mem::replace(&mut self.failed, true)).then_some(Report::Broken(why))
    }

    /// Brings the queue in line with the mode: whether to drain, and the
    /// writers to wake because the queue was dropped.
    fn settle(&mut self) -> (bool, Vec<Waker>) {
        match self.mode() {
            Mode::Drop if !self.outbound.is_empty() => {
                self.counts.no_path += u64::try_from(self.outbound.len()).unwrap_or(u64::MAX);
                self.outbound.clear();
                (false, mem::take(&mut self.writers))
            }
            Mode::Send => (self.ask_drain(), Vec::new()),
            _ => (false, Vec::new()),
        }
    }

    /// Asks for a drain if none is pending, the flow can take more, and
    /// something is queued.
    fn ask_drain(&mut self) -> bool {
        let ask = self.mode() == Mode::Send
            && !self.drain_scheduled
            && self.in_flight < IN_FLIGHT
            && !self.outbound.is_empty();
        self.drain_scheduled |= ask;
        ask
    }
}

#[cfg(test)]
mod tests;
