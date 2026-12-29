//! The QUIC socket over one Network.framework flow ([`NwSocket`]): its send queue and receive ring,
//! and the flow's state as its callbacks report it. It reports to the supervisor in `nw.rs`, which
//! decides what to do.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::mem;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use tracing::{debug, error};
use volto_nwflow::{Error, Event, Flow, Handler, Sender};

use super::{FlowId, Phase, Report, Reports};
use crate::logfmt::Sampler;
use crate::quic::Target;
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

/// Power-of-two sampler for panics caught at the `volto_nwflow` FFI callback boundary (D97, D161).
static NW_FLOW_PANICS: Sampler = Sampler::new();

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

/// Maximum datagrams moved out of [`RecvState`] per lock acquisition in [`NwSocket::poll_recv`],
/// matching quinn's receive batch so a normal poll takes the receive lock once and copies payload
/// bytes after releasing it.
const RECV_POP_BATCH: usize = 32;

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

/// Places `T` on its own 128-byte cache sector so send and receive locks do not share a coherence
/// unit between Tokio workers and the flow's dispatch queue.
#[repr(align(128))]
struct CachePadded<T>(T);

/// A QUIC socket over one Network.framework flow to a target. Dropping it closes the flow.
pub(crate) struct NwSocket {
    pub(super) shared: Arc<Shared>,
    flow: Flow<Shared>,
}

impl NwSocket {
    pub(super) fn open(target: Target, id: FlowId, reports: Reports) -> io::Result<Arc<Self>> {
        let shared = Arc::new(Shared::new(id, target, reports));
        let flow = Flow::open(target.remote, target.interface, RECEIVES, shared.clone())?;
        Ok(Arc::new(Self { shared, flow }))
    }

    /// Reports the flow's next datagram, as it reported its first.
    pub(super) fn watch(&self) {
        self.shared.watch();
    }

    /// Stops sending on a flow the supervisor counts as failed.
    pub(super) fn fail(&self) {
        let writers = self.shared.with_send(SendState::fail);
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
        let (in_flight, queued, counts) = self
            .shared
            .with_send(|send| (send.in_flight, send.outbound.len(), send.counts));
        let ring_full = self.shared.with_recv(|recv| recv.ring_full);
        let receive_errors = self.shared.receive_errors.load(Ordering::Relaxed);
        let SendCounts {
            no_path,
            other_address,
            send_errors,
            too_big,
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
        if self.shared.queue(transmit)? {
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
        match self.shared.read(bufs, metas, Some(cx.waker())) {
            0 => Poll::Pending,
            count => Poll::Ready(Ok(count)),
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let remote = self.shared.target.remote;
        Ok(self
            .shared
            .with_send(|send| send.local)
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
        if self.0.writable(cx.waker()) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

/// Outbound queue, flow link state, and relaxed pre-allocation hints on one cache sector.
struct SendSlot {
    state: Mutex<SendState>,
    outbound_len: AtomicUsize,
    dropping: AtomicBool,
}

impl SendSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(SendState::new()),
            outbound_len: AtomicUsize::new(0),
            dropping: AtomicBool::new(false),
        }
    }
}

/// Inbound datagram ring, reader waker, and relaxed ring-occupancy hint on one cache sector.
struct RecvSlot {
    state: Mutex<RecvState>,
    inbound_len: AtomicUsize,
}

impl RecvSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(RecvState::new()),
            inbound_len: AtomicUsize::new(0),
        }
    }
}

/// What the socket and its flow's callbacks share.
///
/// Send and receive state sit behind separate cache-padded locks and are never locked together:
/// every critical section is a leaf lock that moves `Vec<u8>` handles or updates counters, while
/// payload copies, heap allocations, deallocations, channel sends, and `Waker::wake` calls run
/// outside both locks. Strict lock order is `drain_batch -> send` with `recv` independent:
/// `drain_batch` is acquired only in [`Shared::drain_with`] to preserve serial `emit` order and
/// reuse the outer `Vec<Vec<u8>>` allocation across drains without pooling datagram buffers
/// (D141), while `send` is released before waking parked writers or running `emit`.
pub(super) struct Shared {
    pub(super) id: FlowId,
    pub(super) target: Target,
    send: CachePadded<SendSlot>,
    recv: CachePadded<RecvSlot>,
    drain_batch: Mutex<Vec<Vec<u8>>>,
    carried: AtomicBool,
    failed: AtomicBool,
    receive_failures: AtomicU32,
    receive_errors: AtomicU64,
    reports: Reports,
}

impl Shared {
    fn new(id: FlowId, target: Target, reports: Reports) -> Self {
        Self {
            id,
            target,
            send: CachePadded(SendSlot::new()),
            recv: CachePadded(RecvSlot::new()),
            drain_batch: Mutex::new(Vec::new()),
            carried: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            receive_failures: AtomicU32::new(0),
            receive_errors: AtomicU64::new(0),
            reports,
        }
    }

    /// Runs `f` under the send lock and refreshes the send hints and `failed` flag before unlock.
    fn with_send<R>(&self, f: impl FnOnce(&mut SendState) -> R) -> R {
        // A callback panic caught by `volto_nwflow` can leave either lock poisoned; `panicked()`
        // immediately fails the flow so no partial state is used to send again, and recovering the
        // guard lets `settle` and `Drop` run cleanly.
        let mut send = self
            .send
            .0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let out = f(&mut send);
        self.send
            .0
            .outbound_len
            .store(send.outbound.len(), Ordering::Relaxed);
        self.send
            .0
            .dropping
            .store(send.mode() == Mode::Drop, Ordering::Relaxed);
        if matches!(send.link, Link::Failed) && !self.failed.load(Ordering::Relaxed) {
            self.failed.store(true, Ordering::Release);
        }
        out
    }

    /// Runs `f` under the receive lock and refreshes `inbound_len` before unlock.
    fn with_recv<R>(&self, f: impl FnOnce(&mut RecvState) -> R) -> R {
        let mut recv = self
            .recv
            .0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let out = f(&mut recv);
        self.recv
            .0
            .inbound_len
            .store(recv.inbound.len(), Ordering::Relaxed);
        out
    }

    fn watch(&self) {
        self.carried.store(false, Ordering::Release);
    }

    fn report(&self, report: Option<Report>) {
        if let Some(report) = report {
            let _ = self.reports.send((self.id, report));
        }
    }

    /// Settles send state after a callback changed it: reports, wakes writers, and returns whether
    /// to schedule a drain.
    fn settle(&self, change: impl FnOnce(&mut SendState) -> Option<Report>) -> bool {
        let (report, drain, writers) = self.with_send(|send| {
            let report = change(send);
            let (drain, writers) = send.settle();
            (report, drain, writers)
        });
        self.report(report);
        writers.into_iter().for_each(Waker::wake);
        drain
    }

    /// Queues one transmit for `self.target.remote` and returns whether to ask for a drain. Copies
    /// the payload before locking when the relaxed hints show an active path with queue room, and
    /// drops any unused buffer after releasing the send lock.
    fn queue(&self, transmit: &Transmit) -> io::Result<bool> {
        let remote = self.target.remote;
        if transmit.destination != remote {
            self.with_send(|send| {
                send.counts.other_address = send.counts.other_address.saturating_add(1);
            });
            return Ok(false);
        }
        let can_prepare = !self.send.0.dropping.load(Ordering::Relaxed)
            && self.send.0.outbound_len.load(Ordering::Relaxed) < SEND_QUEUE;
        let mut prepared = can_prepare.then(|| transmit.contents.to_vec());
        let result = self.with_send(|send| send.queue(transmit.contents, &mut prepared));
        drop(prepared);
        result
    }

    /// Whether the send queue has room, registering `waker` for room if not.
    fn writable(&self, waker: &Waker) -> bool {
        self.with_send(|send| send.writable(waker))
    }

    /// Moves up to `bufs.len().min(metas.len())` received datagrams into `bufs`, copying payload
    /// bytes and freeing datagram buffers outside the receive lock. Registers `park_on_empty` when
    /// no datagram is available.
    fn read(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
        park_on_empty: Option<&Waker>,
    ) -> usize {
        let limit = bufs.len().min(metas.len());
        if limit == 0 {
            return 0;
        }
        let from = self.target.remote;
        let mut total = 0;
        while total < limit {
            let want = (limit - total).min(RECV_POP_BATCH);
            let mut taken: [Vec<u8>; RECV_POP_BATCH] = [const { Vec::new() }; RECV_POP_BATCH];
            let got = self.with_recv(|recv| {
                let got = recv.pop_batch(&mut taken[..want]);
                if got == 0
                    && total == 0
                    && let Some(waker) = park_on_empty
                {
                    recv.park(waker);
                }
                got
            });
            if got == 0 {
                return total;
            }
            for ((buf, meta), datagram) in bufs[total..total + got]
                .iter_mut()
                .zip(metas[total..total + got].iter_mut())
                .zip(taken.into_iter().take(got))
            {
                let len = datagram.len().min(buf.len());
                buf[..len].copy_from_slice(&datagram[..len]);
                *meta = RecvMeta {
                    addr: from,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
            }
            total = total.saturating_add(got);
            if got < want {
                break;
            }
        }
        total
    }
}

impl Handler for Shared {
    fn received(&self, datagram: &[u8]) {
        if self.receive_failures.load(Ordering::Relaxed) != 0 {
            self.receive_failures.store(0, Ordering::Relaxed);
        }
        let mut prepared = (self.recv.0.inbound_len.load(Ordering::Relaxed) < RECV_RING)
            .then(|| datagram.to_vec());
        self.with_recv(|recv| recv.push(datagram, &mut prepared));
        drop(prepared);
        let report = (!self.carried.load(Ordering::Acquire)
            && !self.failed.load(Ordering::Acquire)
            && !self.carried.swap(true, Ordering::AcqRel)
            && !self.failed.load(Ordering::Acquire))
        .then_some(Report::Carried);
        self.report(report);
    }

    fn received_all(&self) {
        let reader = self.with_recv(|recv| recv.reader.take());
        if let Some(reader) = reader {
            reader.wake();
        }
    }

    /// Logs what reaches the supervisor, and the flow's first failed receive.
    fn event(&self, event: Event) -> bool {
        if let Event::ReceiveError(error) = &event {
            if matches!(
                self.receive_errors
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1)),
                Ok(0)
            ) {
                debug!(
                    flow = self.id,
                    ?error,
                    "a receive of a Network.framework flow failed; later failures are only counted"
                );
            }
            let failures = self
                .receive_failures
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
                .map_or(u32::MAX, |prev| prev.saturating_add(1));
            if failures < FAILED_RECEIVES {
                return false;
            }
            return self.settle(|send| send.give_up("32 receives in a row failed"));
        }
        self.settle(|send| {
            let report = send.event(event);
            if let Some(Report::Event(event)) = &report {
                debug!(
                    flow = self.id,
                    ?event,
                    in_flight = send.in_flight,
                    "a Network.framework flow reported an event"
                );
            }
            report
        })
    }

    fn drain(&self, out: &mut Sender<'_>) {
        self.drain_with(|datagram| out.send(datagram));
    }

    fn sent(&self, count: usize, error: Option<Error>) -> bool {
        self.settle(|send| send.sent(count, error))
    }

    fn panicked(&self) {
        self.panicked_with(&NW_FLOW_PANICS);
    }
}

impl Shared {
    /// Drains ready outbound datagrams through `emit` using the reused serial `drain_batch`
    /// buffer, freeing each inner `Vec<u8>` immediately while keeping the outer pointer-array
    /// capacity for subsequent drains. Parked writers are woken immediately after releasing the
    /// `send` lock and before the serial `emit` loop so producers can refill `outbound`
    /// concurrently; `drain_batch` remains held solely to preserve serial `emit` order and never
    /// conflicts with writers because writers acquire only `send`, never `drain_batch`.
    fn drain_with(&self, mut emit: impl FnMut(&[u8])) {
        let hint = self
            .send
            .0
            .outbound_len
            .load(Ordering::Relaxed)
            .saturating_add(32)
            .min(SEND_QUEUE);
        let mut batch = self
            .drain_batch
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        batch.clear();
        if batch.capacity() < hint {
            batch.reserve(hint);
        }
        let writers = self.with_send(|send| send.take_into(&mut batch));
        writers.into_iter().for_each(Waker::wake);
        for datagram in batch.drain(..) {
            emit(&datagram);
        }
        drop(batch);
    }
    /// Fails the flow after a callback panic, sampling the error line through `sampler` and waking
    /// any parked writers or reader so the supervisor replaces the broken flow promptly.
    fn panicked_with(&self, sampler: &Sampler) {
        if let Some(panics) = sampler.record() {
            error!(
                log_id = "k8n3w5p2",
                flow = self.id,
                remote = %self.target.remote,
                panics,
                "a Network.framework flow callback stopped on a panic; the flow fails, further \
                 ones are logged as the count doubles"
            );
        }
        let _ = self.settle(|send| send.give_up("a flow callback panicked"));
        let reader = self.with_recv(|recv| recv.reader.take());
        if let Some(reader) = reader {
            reader.wake();
        }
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
struct SendCounts {
    no_path: u64,
    other_address: u64,
    send_errors: u64,
    too_big: u64,
}

/// The flow's link state: active with a phase and viability flag, or permanently failed.
enum Link {
    Active { phase: Phase, viable: bool },
    Failed,
}

/// The socket's outbound queue and flow link state, behind [`Shared`]'s send lock.
struct SendState {
    link: Link,
    local: Option<SocketAddr>,
    outbound: VecDeque<Vec<u8>>,
    drain_scheduled: bool,
    /// Datagrams handed to the flow whose completion has not come.
    in_flight: usize,
    writers: Vec<Waker>,
    drain_failures: u32,
    counts: SendCounts,
}

impl SendState {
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
            drain_failures: 0,
            counts: SendCounts::default(),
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

    /// Queues `contents` (taking `prepared` when already copied outside the lock) and returns
    /// whether to drain. `WouldBlock` when the queue is full.
    fn queue(&mut self, contents: &[u8], prepared: &mut Option<Vec<u8>>) -> io::Result<bool> {
        if self.mode() == Mode::Drop {
            self.counts.no_path = self.counts.no_path.saturating_add(1);
            return Ok(false);
        }
        if self.outbound.len() >= SEND_QUEUE {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let datagram = prepared.take().unwrap_or_else(|| contents.to_vec());
        self.outbound.push_back(datagram);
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

    /// Moves the queued datagrams [`IN_FLIGHT`] leaves room for into `batch` and returns the
    /// writers to wake if the queue now has room.
    fn take_into(&mut self, batch: &mut Vec<Vec<u8>>) -> Vec<Waker> {
        self.drain_scheduled = false;
        if self.mode() != Mode::Send {
            return Vec::new();
        }
        let count = self
            .outbound
            .len()
            .min(IN_FLIGHT.saturating_sub(self.in_flight));
        self.in_flight = self.in_flight.saturating_add(count);
        batch.extend(self.outbound.drain(..count));
        if self.outbound.len() < SEND_QUEUE {
            mem::take(&mut self.writers)
        } else {
            Vec::new()
        }
    }

    /// `count` datagrams of one drain completed. An error is counted, and is never taken as the
    /// path working. A datagram too big for the path fails alone, so it does not count towards
    /// [`FAILED_DRAINS`].
    fn sent(&mut self, count: usize, error: Option<Error>) -> Option<Report> {
        self.in_flight = self.in_flight.saturating_sub(count);
        match error {
            None => self.drain_failures = 0,
            Some(error) if error.posix() == Some(rustix::io::Errno::MSGSIZE.raw_os_error()) => {
                self.counts.too_big = self.counts.too_big.saturating_add(1);
            }
            Some(_) => {
                self.counts.send_errors = self.counts.send_errors.saturating_add(1);
                self.drain_failures = self.drain_failures.saturating_add(1);
                if self.drain_failures >= FAILED_DRAINS {
                    return self.give_up("8 drains in a row failed");
                }
            }
        }
        None
    }

    /// Applies one non-`ReceiveError` flow event and returns what to report. A failed flow reports
    /// nothing more.
    fn event(&mut self, event: Event) -> Option<Report> {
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
            Event::BetterPath(_) | Event::ReceiveError(_) => {}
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
                let dropped = u64::try_from(self.outbound.len()).unwrap_or(u64::MAX);
                self.counts.no_path = self.counts.no_path.saturating_add(dropped);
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

/// The socket's inbound ring and reader waker, behind [`Shared`]'s receive lock.
struct RecvState {
    inbound: VecDeque<Vec<u8>>,
    reader: Option<Waker>,
    ring_full: u64,
}

impl RecvState {
    fn new() -> Self {
        Self {
            inbound: VecDeque::new(),
            reader: None,
            ring_full: 0,
        }
    }

    fn push(&mut self, datagram: &[u8], prepared: &mut Option<Vec<u8>>) {
        if self.inbound.len() >= RECV_RING {
            self.ring_full = self.ring_full.saturating_add(1);
        } else {
            let copy = prepared.take().unwrap_or_else(|| datagram.to_vec());
            self.inbound.push_back(copy);
        }
    }

    fn pop_batch(&mut self, out: &mut [Vec<u8>]) -> usize {
        let mut count = 0usize;
        for slot in out {
            let Some(datagram) = self.inbound.pop_front() else {
                break;
            };
            *slot = datagram;
            count = count.saturating_add(1);
        }
        count
    }

    fn park(&mut self, waker: &Waker) {
        if !self.reader.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.reader = Some(waker.clone());
        }
    }
}

#[cfg(test)]
mod tests;
