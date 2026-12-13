//! The receive cost of the server's socket layers in their order (D151): `unbatch` directly over
//! the socket, the mask with FEC over it, the gate over the mask. The stack with `unbatch` at the
//! top is gone from the tree, so each cell is printed beside the figures run 49131130787 measured
//! for both orders on the two Linux runners.
//!
//! The stack is built by `volto::quic::ReceiveStack` in the order `Server::bind` builds it, over a
//! stand-in for the kernel's socket that returns what a Linux kernel with GRO returns under
//! load: per call [`BATCH_SIZE`] buffers, each [`SEGMENTS`] datagrams of one size joined, with
//! `stride` set to that size. The consumer stands in for quinn's endpoint driver
//! (`RecvState::poll_socket` in quinn 0.11.12): [`BATCH_SIZE`] buffers of [`QUINN_SLOT`] bytes,
//! because the top of the stack answers 1 to `max_receive_segments`, polled again after every
//! `Ready`, reading the first bytes of each datagram.
//!
//! Every datagram is a short-header packet of an established connection. Each layer takes its
//! common path for one:
//!
//! * the gate, with an ECH key and `require_ech` on, passes a short header on its first byte
//!   (`gate::judge::classify`) under the lock it takes once per receive call;
//! * the mask finds the first bytes masked, unmasks a copy of the head, finds a short header
//!   addressed to one of the server's own connection IDs, and unmasks the head in place;
//! * FEC with a flow reads each datagram's trailer, finds the registered flow, verifies the check,
//!   hands the source to the flow's decoder under the next sequence number, and takes the trailer
//!   off; with no flow it hands the caller's buffers to the socket below.
//!
//! The datagrams are made by `bauta`'s own send path (`ClientSender`): the mask, and with a flow
//! the framing under the next sequence number. With a flow that happens inside the stand-in's
//! receive call, for every datagram, so the decoder never sees a sequence number twice. The
//! stand-in's time is measured on every call and taken out of every figure but its own column.
//!
//! The reference is quinn's own cost: a quinn server endpoint over a socket that replays 1-RTT
//! datagrams of a real loopback connection, one per buffer. A replayed datagram is routed by the
//! endpoint, sent to the connection's task, has its header protection removed and its payload
//! decrypted, and is then dropped as a duplicate, or as unauthenticated when its truncated packet
//! number expands to another one. The frames are not processed, so the figure is a floor of what
//! quinn spends on one datagram.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use volto::gate::{Names, Policy};
use volto::quic::{ClientSender, Fec, ReceiveStack};
use volto::quicapi::udp::{BATCH_SIZE, RecvMeta, Transmit};
use volto::quicapi::{
    self, AsyncUdpSocket, ConnectionIdGenerator, HashedConnectionIdGenerator, UdpPoller,
};
use volto::tls::{EchKey, EchKeySet};

use crate::common;
use crate::measure::load_average;
use crate::{begin, env_u64};

/// The datagrams Linux joins into one buffer at most (`UDP_GRO_CNT_MAX`), which quinn-udp asks for.
const SEGMENTS: usize = 64;

/// One of quinn's receive buffers when the socket answers 1 segment: quinn's default
/// `max_udp_payload_size`, which the server keeps.
const QUINN_SLOT: usize = 1472;

/// The bytes an FEC trailer adds to a source (`TRAILER_LEN` in `src/quic/fec/trailer.rs`).
const TRAILER: usize = 14;

/// Measured repetitions of each cell.
const REPS: usize = 5;

/// The server's address on the stand-in, and the client's.
const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);

/// The datagram sizes on the wire.
const SIZES: [usize; 2] = [1200, 80];

// ---------------------------------------------------------------------------
// Sockets
// ---------------------------------------------------------------------------

/// A poller that is always writable; no socket here ever blocks a send.
#[derive(Debug)]
struct Writable;

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The wire under `bauta`'s send path: it keeps the last datagram sent.
#[derive(Debug, Default)]
struct Wire {
    last: Mutex<Vec<u8>>,
}

impl AsyncUdpSocket for Wire {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut last = locked(&self.last);
        last.clear();
        last.extend_from_slice(transmit.contents);
        Ok(())
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        _: &mut [IoSliceMut<'_>],
        _: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(CLIENT)
    }
}

/// Where the stand-in's datagrams come from.
enum Source {
    /// Every datagram is these bytes: without a flow, the mask's output does not change between
    /// datagrams that are the same.
    Fixed(Vec<u8>),
    /// `bauta`'s send path framing `quic` as the flow's next source each time, onto `wire`.
    Framed {
        sender: ClientSender,
        wire: Arc<Wire>,
        quic: Vec<u8>,
    },
}

/// The stand-in's state, under one lock.
struct Fill {
    source: Source,
    /// The time spent inside the stand-in's receive calls.
    spent: Duration,
}

/// The kernel's socket with GRO under load: every receive call fills every buffer it is given, up
/// to [`BATCH_SIZE`], each with as many datagrams of `wire` bytes as fit, up to [`SEGMENTS`].
struct Kernel {
    wire: usize,
    fill: Mutex<Fill>,
    calls: AtomicU64,
}

impl fmt::Debug for Kernel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kernel").field("wire", &self.wire).finish()
    }
}

impl Kernel {
    fn spent(&self) -> Duration {
        locked(&self.fill).spent
    }
}

impl AsyncUdpSocket for Kernel {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
        Ok(())
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let started = Instant::now();
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut fill = locked(&self.fill);
        let count = bufs.len().min(metas.len()).min(BATCH_SIZE);
        for (buf, meta) in bufs.iter_mut().zip(metas.iter_mut()).take(count) {
            let joined = (buf.len() / self.wire).min(SEGMENTS);
            for datagram in buf[..joined * self.wire].chunks_mut(self.wire) {
                match &fill.source {
                    Source::Fixed(bytes) => datagram.copy_from_slice(bytes),
                    Source::Framed { sender, wire, quic } => {
                        sender.send(quic).expect("the wire takes every datagram");
                        datagram.copy_from_slice(&locked(&wire.last));
                    }
                }
            }
            *meta = RecvMeta {
                addr: CLIENT,
                len: joined * self.wire,
                stride: self.wire,
                dst_ip: Some(SERVER.ip()),
                ..RecvMeta::default()
            };
        }
        fill.spent += started.elapsed();
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SERVER)
    }

    fn max_receive_segments(&self) -> usize {
        SEGMENTS
    }
}

/// A layer with a count of the receive calls into it, and of those that returned `Ready`.
#[derive(Debug)]
struct Counted {
    inner: Arc<dyn AsyncUdpSocket>,
    calls: AtomicU64,
    ready: AtomicU64,
}

impl AsyncUdpSocket for Counted {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let received = self.inner.poll_recv(cx, bufs, metas);
        if matches!(received, Poll::Ready(Ok(_))) {
            self.ready.fetch_add(1, Ordering::Relaxed);
        }
        received
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

// ---------------------------------------------------------------------------
// The stacks
// ---------------------------------------------------------------------------

/// One configuration of the layers.
struct Case {
    name: &'static str,
    gate: bool,
    mask: bool,
    fec: Fec,
}

const CASES: [Case; 5] = [
    Case {
        name: "gate off",
        gate: false,
        mask: false,
        fec: Fec::Off,
    },
    Case {
        name: "gate",
        gate: true,
        mask: false,
        fec: Fec::Off,
    },
    Case {
        name: "gate, mask",
        gate: true,
        mask: true,
        fec: Fec::Off,
    },
    Case {
        name: "gate, mask, FEC without a flow",
        gate: true,
        mask: true,
        fec: Fec::NoFlow,
    },
    Case {
        name: "gate, mask, FEC with one flow",
        gate: true,
        mask: true,
        fec: Fec::OneFlow,
    },
];

/// What run 49131130787 measured on one runner for one datagram size, in ns per datagram: the
/// quinn floor, and for each of [`CASES`] the stack with `unbatch` at the top (`today` then) and
/// the stack with `unbatch` over the socket before the FEC layer was simplified (`new` then).
struct Logged {
    arch: &'static str,
    wire: usize,
    quinn: f64,
    cases: [(f64, f64); 5],
}

const LOGGED: [Logged; 4] = [
    Logged {
        arch: "aarch64",
        wire: 1200,
        quinn: 1275.4,
        cases: [
            (41.2, 40.2),
            (49.0, 49.5),
            (91.4, 90.3),
            (91.3, 90.9),
            (371.5, 363.8),
        ],
    },
    Logged {
        arch: "aarch64",
        wire: 80,
        quinn: 545.7,
        cases: [
            (10.2, 10.3),
            (16.5, 18.0),
            (60.2, 64.9),
            (60.2, 65.3),
            (199.6, 261.6),
        ],
    },
    Logged {
        arch: "x86_64",
        wire: 1200,
        quinn: 1086.8,
        cases: [
            (37.0, 37.8),
            (44.2, 46.8),
            (101.9, 102.3),
            (101.8, 101.6),
            (336.8, 345.2),
        ],
    },
    Logged {
        arch: "x86_64",
        wire: 80,
        quinn: 559.5,
        cases: [
            (11.8, 11.8),
            (19.1, 20.5),
            (72.7, 81.2),
            (72.5, 79.6),
            (220.5, 263.7),
        ],
    },
];

/// The gate's policy: off, or what production runs, an ECH key with `require_ech` on.
fn policy(on: bool) -> Policy {
    if !on {
        return Policy::new(Names::new(&[]), None, false);
    }
    let key = Arc::new(EchKey::generate("public.example", 7, 0).expect("an ECH key"));
    Policy::new(Names::new(&[]), Some(Arc::new(EchKeySet::new(key))), true)
}

/// A short-header packet of `len` bytes addressed to `cid`, the rest of it bytes that stand for
/// the packet's protected part.
fn short_header(len: usize, cid: &[u8]) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    std::iter::once(0x41)
        .chain(cid.iter().copied())
        .chain(std::iter::repeat_with(|| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        }))
        .take(len)
        .collect()
}

/// One stack, the stand-in under it, and the counting layers in it when it was built to count.
struct Built {
    stack: ReceiveStack,
    kernel: Arc<Kernel>,
    counted: Vec<(&'static str, Arc<Counted>)>,
    /// The datagram quinn is to receive.
    quic: Vec<u8>,
}

fn build(case: &Case, wire: usize, counting: bool) -> Built {
    let kernel = Arc::new(Kernel {
        wire,
        fill: Mutex::new(Fill {
            source: Source::Fixed(Vec::new()),
            spent: Duration::ZERO,
        }),
        calls: AtomicU64::new(0),
    });
    let counted = Mutex::new(Vec::new());
    let shim = |layer: Arc<dyn AsyncUdpSocket>, name: &'static str| -> Arc<dyn AsyncUdpSocket> {
        if !counting {
            return layer;
        }
        let layer = Arc::new(Counted {
            inner: layer,
            calls: AtomicU64::new(0),
            ready: AtomicU64::new(0),
        });
        locked(&counted).push((name, layer.clone()));
        layer
    };
    let stack = ReceiveStack::build(
        kernel.clone(),
        case.mask,
        case.fec,
        policy(case.gate),
        &shim,
    )
    .expect("a stack");
    assert_eq!(
        stack.top().max_receive_segments(),
        1,
        "quinn sees one datagram per buffer"
    );

    let cid = match stack.own_cid_key() {
        Some(key) => HashedConnectionIdGenerator::from_key(key)
            .generate_cid()
            .to_vec(),
        None => vec![0x5a; 8],
    };
    let framed = case.fec == Fec::OneFlow;
    let quic = short_header(if framed { wire - TRAILER } else { wire }, &cid);
    let on_wire = Arc::new(Wire::default());
    let sender = stack.client(on_wire.clone(), SERVER);
    sender.send(&quic).expect("the wire takes every datagram");
    let first = locked(&on_wire.last).clone();
    assert_eq!(first.len(), wire, "{}: the datagram on the wire", case.name);
    assert_eq!(first != quic, case.mask, "{}: masked or not", case.name);
    locked(&kernel.fill).source = if framed {
        Source::Framed {
            sender,
            wire: on_wire,
            quic: quic.clone(),
        }
    } else {
        Source::Fixed(first)
    };
    Built {
        stack,
        kernel,
        counted: counted.into_inner().unwrap_or_else(PoisonError::into_inner),
        quic,
    }
}

// ---------------------------------------------------------------------------
// The consumer
// ---------------------------------------------------------------------------

/// quinn's receive buffers and the loop of its endpoint driver.
struct Quinn {
    buffers: Vec<u8>,
    metas: [RecvMeta; BATCH_SIZE],
}

impl Quinn {
    fn new() -> Self {
        Self {
            buffers: vec![0; QUINN_SLOT * BATCH_SIZE],
            metas: [RecvMeta::default(); BATCH_SIZE],
        }
    }

    /// Receives from `top` until `datagrams` arrived, reading the first eight bytes of each, and
    /// compares each with `check` when given. Returns the datagrams and the calls.
    fn receive(
        &mut self,
        top: &dyn AsyncUdpSocket,
        datagrams: u64,
        check: Option<&[u8]>,
    ) -> (u64, u64) {
        let Self { buffers, metas } = self;
        let mut chunks = buffers.chunks_mut(QUINN_SLOT);
        let mut bufs: [IoSliceMut<'_>; BATCH_SIZE] =
            std::array::from_fn(|_| IoSliceMut::new(chunks.next().expect("BATCH_SIZE buffers")));
        let mut cx = Context::from_waker(Waker::noop());
        let (mut got, mut calls, mut read) = (0u64, 0u64, 0u64);
        while got < datagrams {
            calls += 1;
            let Poll::Ready(Ok(count)) = top.poll_recv(&mut cx, &mut bufs, metas) else {
                panic!("the stand-in is always ready");
            };
            for (meta, buf) in metas.iter().zip(bufs.iter()).take(count) {
                for datagram in buf[..meta.len].chunks(meta.stride.max(1)) {
                    let mut head = [0; 8];
                    let n = datagram.len().min(8);
                    head[..n].copy_from_slice(&datagram[..n]);
                    read = read.wrapping_add(u64::from_le_bytes(head));
                    if let Some(check) = check {
                        assert_eq!(datagram, check, "quinn receives what was sent");
                    }
                    got += 1;
                }
            }
        }
        std::hint::black_box(read);
        (got, calls)
    }
}

// ---------------------------------------------------------------------------
// Figures
// ---------------------------------------------------------------------------

/// The minimum of `values`, and their spread over it in percent.
fn min_spread(values: &[f64]) -> (f64, f64) {
    let min = values.iter().copied().fold(f64::INFINITY, f64::min);
    let max = values.iter().copied().fold(0.0, f64::max);
    (min, (max - min) / min * 100.0)
}

/// What one counting pass of 8 kernel batches saw, per 2048 datagrams.
struct Counts {
    quinn: f64,
    unbatch: f64,
    gate: f64,
    mask: f64,
    kernel: f64,
    gate_locks: f64,
}

/// Counts the calls into each layer over 8 kernel batches, checking every datagram quinn receives.
fn count(case: &Case, wire: usize) -> Counts {
    const BATCHES: u64 = 8;
    let batch = u64::try_from(BATCH_SIZE * SEGMENTS).expect("small");
    let built = build(case, wire, true);
    let (got, calls) =
        Quinn::new().receive(&*built.stack.top(), BATCHES * batch, Some(&built.quic));
    assert_eq!(got, BATCHES * batch);
    // Per 2048 datagrams, which is one kernel batch where `BATCH_SIZE` is 32 (Linux) and 32 where
    // it is 1 (macOS without quinn-udp's fast path).
    let per = |n: u64| n as f64 * 2048.0 / got as f64;
    let layer = |name: &str| {
        built
            .counted
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, counted)| counted.clone())
    };
    let calls_of = |name: &str| layer(name).map_or(0.0, |c| per(c.calls.load(Ordering::Relaxed)));
    let kernel = built.kernel.calls.load(Ordering::Relaxed);
    // The gate takes its lock once in every call in which the layer under it returned `Ready`
    // (`Gate::poll_recv`, when the policy is on, the gate is not closed and nothing is released).
    let under_gate =
        layer(if case.mask { "mask" } else { "unbatch" }).map(|c| c.ready.load(Ordering::Relaxed));
    Counts {
        quinn: per(calls),
        unbatch: calls_of("unbatch"),
        gate: calls_of("gate"),
        mask: calls_of("mask"),
        kernel: per(kernel),
        gate_locks: if case.gate {
            per(under_gate.unwrap_or(0))
        } else {
            0.0
        },
    }
}

/// One measured repetition: the nanoseconds per datagram above the stand-in, and the stand-in's.
fn rep(built: &Built, quinn: &mut Quinn, datagrams: u64) -> (f64, f64) {
    let spent = built.kernel.spent();
    let started = Instant::now();
    let (got, _) = quinn.receive(&*built.stack.top(), datagrams, None);
    let wall = started.elapsed();
    let kernel = built.kernel.spent() - spent;
    let per = |d: Duration| d.as_nanos() as f64 / got as f64;
    (per(wall - kernel), per(kernel))
}

// ---------------------------------------------------------------------------
// quinn's own cost
// ---------------------------------------------------------------------------

/// What the replaying socket keeps.
#[derive(Default)]
struct Tape {
    /// Whether the client's short-header datagrams are recorded.
    recording: bool,
    recorded: Vec<(Vec<u8>, RecvMeta)>,
    /// How many recorded datagrams are still to be handed out.
    replay: u64,
    next: usize,
    waker: Option<Waker>,
    spent: Duration,
}

/// A real socket under a quinn server endpoint that records the client's short-header datagrams
/// and later hands them out again, one per buffer, instead of reading the socket.
struct Replaying {
    inner: Arc<dyn AsyncUdpSocket>,
    tape: Mutex<Tape>,
}

impl fmt::Debug for Replaying {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replaying")
            .field("inner", &self.inner)
            .finish()
    }
}

impl Replaying {
    /// Keeps only the recorded datagrams of the length most of them have, and returns it.
    fn keep_one_length(&self) -> (usize, usize) {
        let mut tape = locked(&self.tape);
        tape.recording = false;
        let mut lengths = std::collections::HashMap::<usize, usize>::new();
        for (datagram, _) in &tape.recorded {
            *lengths.entry(datagram.len()).or_default() += 1;
        }
        let (length, _) = lengths
            .into_iter()
            .max_by_key(|&(length, count)| (count, length))
            .expect("recorded datagrams");
        tape.recorded
            .retain(|(datagram, _)| datagram.len() == length);
        (length, tape.recorded.len())
    }

    fn replay(&self, datagrams: u64) {
        let mut tape = locked(&self.tape);
        tape.replay = datagrams;
        if let Some(waker) = tape.waker.take() {
            waker.wake();
        }
    }
}

impl AsyncUdpSocket for Replaying {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut tape = locked(&self.tape);
        if !tape.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            tape.waker = Some(cx.waker().clone());
        }
        if tape.replay > 0 {
            let started = Instant::now();
            let room = bufs.len().min(metas.len());
            let count = usize::try_from(tape.replay).map_or(room, |left| left.min(room));
            let Tape { recorded, next, .. } = &mut *tape;
            for (buf, meta) in bufs.iter_mut().zip(metas.iter_mut()).take(count) {
                let (datagram, kept) = &recorded[*next];
                buf[..datagram.len()].copy_from_slice(datagram);
                *meta = RecvMeta {
                    len: datagram.len(),
                    stride: datagram.len(),
                    ..*kept
                };
                *next = (*next + 1) % recorded.len();
            }
            tape.replay -= u64::try_from(count).expect("at most BATCH_SIZE");
            tape.spent += started.elapsed();
            return Poll::Ready(Ok(count));
        }
        let count = std::task::ready!(self.inner.poll_recv(cx, bufs, metas))?;
        if tape.recording {
            for (meta, buf) in metas.iter().zip(bufs.iter()).take(count) {
                for datagram in buf[..meta.len].chunks(meta.stride.max(1)) {
                    if datagram.first().is_some_and(|first| first & 0x80 == 0) {
                        let one = RecvMeta {
                            len: datagram.len(),
                            stride: datagram.len(),
                            ..*meta
                        };
                        tape.recorded.push((datagram.to_vec(), one));
                    }
                }
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// quinn's nanoseconds per replayed datagram of about `wire` bytes, one figure per repetition, and
/// the length the datagrams had.
async fn quinn_reference(wire: usize, datagrams: u64) -> (Vec<f64>, usize) {
    let mut transport = quicapi::TransportConfig::default();
    transport.max_idle_timeout(None);
    let (config, certificate) = common::server_config(&["h3"], transport);
    let runtime = quicapi::default_runtime().expect("a tokio runtime");
    let socket = runtime
        .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").expect("bind"))
        .expect("wrap");
    let replaying = Arc::new(Replaying {
        inner: socket,
        tape: Mutex::default(),
    });
    let server = quicapi::Endpoint::new_with_abstract_socket(
        quicapi::EndpointConfig::default(),
        Some(config),
        replaying.clone(),
        runtime,
    )
    .expect("a server endpoint");
    let address = server.local_addr().expect("an address");

    let mut transport = quicapi::TransportConfig::default();
    transport.max_idle_timeout(None);
    let client = common::client_endpoint_with_transport(&certificate, &["h3"], transport);
    let connecting = client.connect(address, "localhost").expect("connect");
    let (client_side, server_side) = tokio::join!(connecting, async {
        server
            .accept()
            .await
            .expect("an incoming connection")
            .await
            .expect("a handshake")
    });
    let client_side = client_side.expect("a handshake");

    // Datagrams of one DATAGRAM frame each, sent one at a time, so most packets are of one length.
    locked(&replaying.tape).recording = true;
    let payload = wire.saturating_sub(29);
    for _ in 0..4096 {
        let largest = client_side.max_datagram_size().expect("datagrams are on");
        client_side
            .send_datagram(Bytes::from(vec![0xab; payload.min(largest)]))
            .expect("a datagram");
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (length, kept) = replaying.keep_one_length();
    assert!(
        kept >= 256,
        "only {kept} datagrams of {length} bytes were recorded"
    );

    let mut figures = Vec::new();
    for rep in 0..=REPS {
        let base = server_side.stats().udp_rx.datagrams;
        let spent = locked(&replaying.tape).spent;
        let deadline = Instant::now() + Duration::from_secs(120);
        let started = Instant::now();
        replaying.replay(datagrams);
        while server_side.stats().udp_rx.datagrams < base + datagrams {
            assert!(
                Instant::now() < deadline,
                "quinn did not take every datagram"
            );
            tokio::task::yield_now().await;
        }
        let wall = started.elapsed() - (locked(&replaying.tape).spent - spent);
        if rep > 0 {
            figures.push(wall.as_nanos() as f64 / datagrams as f64);
        }
    }
    client_side.close(0u32.into(), b"");
    server.close(0u32.into(), b"");
    (figures, length)
}

// ---------------------------------------------------------------------------
// The benchmark
// ---------------------------------------------------------------------------

/// The receive cost per datagram of the server's socket layers, with the calls into each layer and
/// the gate's lock acquisitions per 2048 datagrams, beside quinn's own cost and the figures of run
/// 49131130787 for both orders.
///
/// Every figure but the stand-in's is wall time on one thread with the stand-in's own time taken
/// out, so it is CPU time of the layers and of the consumer's loop.
#[tokio::test]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_unbatch_order() {
    let _bench = begin("unbatch_order");
    let batch = u64::try_from(BATCH_SIZE * SEGMENTS).expect("small");
    let datagrams = env_u64("VOLTO_BENCH_ORDER_BATCHES", 200) * batch;
    let replayed = env_u64("VOLTO_BENCH_ORDER_REPLAYED", 200_000);
    let [one, five, fifteen] = load_average();
    println!(
        "bench unbatch_order: {} {}, BATCH_SIZE {BATCH_SIZE}, {SEGMENTS} datagrams per kernel \
         buffer, quinn buffers of {QUINN_SLOT} bytes, {datagrams} datagrams per repetition, \
         {REPS} repetitions per cell after one warm-up, load average {one:.2} {five:.2} \
         {fifteen:.2}",
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    println!(
        "bench unbatch_order: ns/dgram is the minimum over the repetitions, spread is (max - \
         min) / min; stand-in is the time inside the kernel stand-in, which every other figure \
         leaves out; calls and gate locks are per 2048 datagrams; \"then\" is run 49131130787's \
         ns/dgram on that runner, unbatch at the top / unbatch over the socket before FEC took \
         one datagram per buffer"
    );

    for wire in SIZES {
        let (quinn, length) = quinn_reference(wire, replayed).await;
        let (quinn_min, quinn_spread) = min_spread(&quinn);
        println!(
            "bench unbatch_order {wire} B: quinn floor (routing, header protection, AEAD open; \
             frames not processed), {length}-byte 1-RTT datagrams: {quinn_min:.1} ns/dgram, \
             spread {quinn_spread:.1}%"
        );
        let logged = |arch: &str| {
            LOGGED
                .iter()
                .find(|logged| logged.arch == arch && logged.wire == wire)
                .expect("both runners logged both sizes")
        };
        let (arm, x86) = (logged("aarch64"), logged("x86_64"));
        println!(
            "bench unbatch_order {wire} B: run 49131130787 quinn floor: aarch64 {:.1}, x86_64 {:.1} \
             ns/dgram",
            arm.quinn, x86.quinn
        );
        println!(
            "bench unbatch_order {wire} B: {:<32} {:>9} {:>7} {:>9} {:>9} | {:>6} {:>7} {:>6} \
             {:>6} {:>6} {:>10} | {:>15} {:>15}",
            "case",
            "ns/dgram",
            "spread",
            "Mdgram/s",
            "stand-in",
            "quinn",
            "unbatch",
            "gate",
            "mask",
            "kernel",
            "gate locks",
            "aarch64 then",
            "x86_64 then",
        );
        for (index, case) in CASES.iter().enumerate() {
            let built = build(case, wire, false);
            let mut quinn = Quinn::new();
            let (mut layers, mut kernels) = (Vec::new(), Vec::new());
            // One warm-up, then the repetitions.
            for rep_index in 0..=REPS {
                let (layer, kernel) = rep(&built, &mut quinn, datagrams);
                if rep_index > 0 {
                    layers.push(layer);
                    kernels.push(kernel);
                }
            }
            let (min, spread) = min_spread(&layers);
            let (kernel, _) = min_spread(&kernels);
            let counts = count(case, wire);
            let then = |logged: &Logged| {
                let (today, new) = logged.cases[index];
                format!("{today:.1} / {new:.1}")
            };
            println!(
                "bench unbatch_order {wire} B: {:<32} {min:>9.1} {spread:>6.1}% {:>9.2} \
                 {kernel:>9.1} | {:>6.0} {:>7.0} {:>6.0} {:>6.0} {:>6.0} {:>10.0} | {:>15} {:>15}",
                case.name,
                1e3 / min,
                counts.quinn,
                counts.unbatch,
                counts.gate,
                counts.mask,
                counts.kernel,
                counts.gate_locks,
                then(arm),
                then(x86),
            );
        }
    }
}
