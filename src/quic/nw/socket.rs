//! The QUIC socket over one Network.framework flow ([`NwSocket`]): its send queue and receive ring,
//! and the flow's state as its callbacks report it. It reports to the supervisor in `nw.rs`, which
//! decides what to do.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::mem;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use tracing::debug;
use volto_nwflow::{Error, Event, Flow, Handler, Sender};

use super::{FlowId, Phase, Report, Reports};
use crate::quic::Target;
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

/// Datagrams quinn has handed over that no drain has taken yet. A drain runs soon after the first
/// is queued, and quinn sends at most 20 datagrams per connection in one pass, so a full queue
/// means the flow's queue has fallen behind, or the flow is not ready yet; quinn then waits for
/// room.
const SEND_QUEUE: usize = 256;

/// Datagrams handed to the framework whose completion has not come. The framework queues sends
/// without a bound, so this bound holds its queue near what the plain socket's 2 MiB send buffer
/// holds (1024 of 1400 bytes).
const IN_FLIGHT: usize = 1024;

/// Received datagrams quinn has not read yet, near what the plain socket's 2 MiB receive buffer
/// holds (1024 of 1400 bytes).
const RECV_RING: usize = 1024;

/// Receives kept posted. On loopback 16 and 32 cost the same CPU per datagram and 64 cost 4 % more.
const RECEIVES: u32 = 32;

// The two numbers below were chosen from what the first trials saw of the framework. They are not
// measured optima.

/// Failed receives in a row, with no datagram between, that count as the flow failing: one or a few
/// are a passing fault, and 32 say the flow no longer receives. The shim posts a failed receive
/// again only after a datagram arrives, so at most [`RECEIVES`] fail in a row, and this must not be
/// more.
const FAILED_RECEIVES: u32 = 32;
const _: () = assert!(FAILED_RECEIVES <= RECEIVES);

/// Drains in a row whose completion reports an error that count as the flow failing: one error is a
/// lost datagram, and eight with no success between them are a path that no longer sends.
const FAILED_DRAINS: u32 = 8;

/// A QUIC socket over one Network.framework flow to a target. Dropping it closes the flow.
pub(crate) struct NwSocket {
    pub(super) shared: Arc<Shared>,
    flow: Flow<Shared>,
}

impl NwSocket {
    pub(super) fn open(target: Target, id: FlowId, reports: Reports) -> io::Result<Arc<Self>> {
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
    pub(super) fn watch(&self) {
        self.shared.lock().carried = false;
    }

    /// Stops sending on a flow the supervisor counts as failed.
    pub(super) fn fail(&self) {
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
pub(super) struct Shared {
    pub(super) id: FlowId,
    pub(super) target: Target,
    state: Mutex<State>,
    reports: Reports,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic in a callback aborts the process, so a poisoned lock is taken as it is: every
        // update behind it leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn report(&self, report: Option<Report>) {
        if let Some(report) = report {
            let _ = self.reports.send((self.id, report));
        }
    }

    /// Settles the state after a callback changed it: reports, wakes the writers, and returns
    /// whether to drain.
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
    /// The flow has not been ready yet, and is not waiting or failed: queue it until it is.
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

/// The flow's link state: active with a phase and viability flag, or permanently failed.
enum Link {
    Active { phase: Phase, viable: bool },
    Failed,
}

/// The socket's queues and its flow's state, behind [`Shared`]'s lock.
struct State {
    link: Link,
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
            link: Link::Active {
                phase: Phase::Opening,
                viable: true,
            },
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
        match self.link {
            Link::Active {
                phase: Phase::Ready,
                viable: true,
            } => Mode::Send,
            Link::Active {
                phase: Phase::Opening,
                viable: true,
            } => Mode::Hold,
            Link::Active { .. } | Link::Failed => Mode::Drop,
        }
    }

    /// Takes one transmit for `remote` and returns whether to drain. A transmit for another
    /// address, or one the flow cannot carry, is dropped and counted. `WouldBlock` when the queue
    /// is full.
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

    /// One drain: the queued datagrams [`IN_FLIGHT`] leaves room for, and the writers to wake if
    /// the queue now has room.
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

    /// `count` datagrams of one drain completed. An error is counted, and is never taken as the
    /// path working. A datagram too big for the path fails alone, so it does not count towards
    /// [`FAILED_DRAINS`].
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
        (!matches!(self.link, Link::Failed) && !mem::replace(&mut self.carried, true))
            .then_some(Report::Carried)
    }

    /// Moves received datagrams into `bufs`, one each, and returns how many. A datagram longer than
    /// its buffer is cut, and quinn drops it.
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

    /// What the flow reported, and what the supervisor is to hear of it. Takes one event of the
    /// flow, and returns what to report. A failed flow reports nothing more.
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
        let Link::Active { phase, viable } = &mut self.link else {
            return None;
        };
        match &event {
            Event::Ready(path) => {
                *phase = Phase::Ready;
                self.local = path.local;
            }
            Event::Waiting(_) => *phase = Phase::Waiting,
            Event::Failed(_) => self.link = Link::Failed,
            Event::Viable(is_viable) => *viable = *is_viable,
            Event::BetterPath(_) => {}
            Event::ReceiveError(_) => unreachable!("handled above"),
        }
        Some(Report::Event(event))
    }

    /// Stops sending on the flow and returns the writers to wake.
    fn fail(&mut self) -> Vec<Waker> {
        self.link = Link::Failed;
        self.settle().1
    }

    /// Gives up on the flow once, for `why`.
    fn give_up(&mut self, why: &'static str) -> Option<Report> {
        (!matches!(mem::replace(&mut self.link, Link::Failed), Link::Failed))
            .then_some(Report::Broken(why))
    }

    /// Brings the queue in line with the mode: whether to drain, and the writers to wake because
    /// the queue was dropped.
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

    /// Asks for a drain if none is pending, the flow can take more, and something is queued.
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
