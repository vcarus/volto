//! The layer's receive path for the fuzz target `fec`, and one flow with both paths for the test
//! that weighs it.
//!
//! Every item here exists for `fuzz/` and `tests/`. Each is public and hidden, and `crate::quic`
//! re-exports it, so its path is `volto::quic::<name>`. [`FecReceiving`] runs the function
//! `poll_recv` calls for every datagram the socket hands up, then the queue's delivery, on a table
//! with one registered flow. The socket is what is left out. [`FecFlow`] adds the send path.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use super::ceiling::{MOST_DEPTH, MOST_RATE};
use super::flows::{Flow, Flows};
use super::queue::{Queue, RECOVERED};
use super::trailer::{Direction, Fields, Kind, NONCE_LEN, Origin, TRAILER_LEN, frame};
use super::{Protected, SLOT, hand_up, receive, receive_cached};
use crate::fec::MAX_DATAGRAM;
use crate::quic::obfuscation::Keys;
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

/// The address every datagram comes from.
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);

/// Runtime and derived keys shared across every [`FecReceiving`] instance, avoiding per-iteration
/// runtime construction and HKDF derivation in the `fec` fuzz target.
struct SharedFixture {
    runtime: tokio::runtime::Runtime,
    keys: Arc<Keys>,
    server: Direction,
}

fn shared_fixture() -> &'static SharedFixture {
    static FIXTURE: OnceLock<SharedFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        let key = std::array::from_fn(|i| u8::try_from(i).unwrap_or_default());
        let keys = Arc::new(Keys::derive(&key));
        let server = Direction::new(&keys, FecReceiving::SALT, Origin::Server);
        SharedFixture {
            runtime,
            keys,
            server,
        }
    })
}

/// One layer's receive path under a fixed key, with flow [`FecReceiving::FLOW`] registered as
/// `bauta` registers it.
#[doc(hidden)]
pub struct FecReceiving {
    /// Dropped in [`Drop`] before yielding on the shared runtime so any aborted cleanup task runs
    /// immediately and releases `Arc<Shared>`.
    flow: Option<Flow>,
    flows: Flows,
    /// The keys the server frames the flow's datagrams under.
    server: &'static Direction,
    queue: Queue,
    /// Reusable scratch storage for caller receive buffers across calls.
    slot: Vec<u8>,
    runtime: &'static tokio::runtime::Runtime,
}

impl FecReceiving {
    /// The registered flow's number.
    pub const FLOW: u16 = 7;
    /// The registered flow's salt.
    const SALT: u64 = 0x1234_5678_9abc;
    /// The shortest source the layer frames.
    pub const NONCE_LEN: usize = NONCE_LEN;
    /// The shortest symbol the layer frames: its length field and a body of a nonce.
    pub const REPAIR_MIN: usize = 2 + NONCE_LEN;
    /// The inner socket receive slot size (`MAX_DATAGRAM + TRAILER_LEN`, 1514 bytes).
    pub const SLOT: usize = SLOT;
    /// The longest datagram the FEC code accepts (1500 bytes).
    pub const MAX_DATAGRAM: usize = MAX_DATAGRAM;
    /// The trailer size appended to every framed datagram (14 bytes).
    pub const TRAILER_LEN: usize = TRAILER_LEN;
    /// The maximum number of recovered datagrams held in the queue before the oldest is dropped.
    pub const RECOVERED: usize = RECOVERED;

    /// The layer with its flow, under the key of the bytes 0 to 31. The flow's timer is spawned on
    /// a shared runtime that is yielded on [`Drop`] so aborted tasks do not accumulate.
    pub fn new() -> Self {
        let fixture = shared_fixture();
        let flows = Flows::new(fixture.keys.clone(), SLOT);
        let flow = {
            let _entered = fixture.runtime.enter();
            flows.join(Self::FLOW, Self::SALT).expect("an empty table")
        };
        Self {
            flow: Some(flow),
            flows,
            server: &fixture.server,
            queue: Queue::default(),
            slot: Vec::new(),
            runtime: &fixture.runtime,
        }
    }

    /// `body`, of at least [`NONCE_LEN`] bytes, framed as source `seq` of the flow, as the server
    /// sends it.
    pub fn source(&self, seq: u32, body: &[u8]) -> Vec<u8> {
        self.framed(body, seq, Kind::Source)
    }

    /// `symbol`, of at least [`FecReceiving::REPAIR_MIN`] bytes, framed as repair `index` of the
    /// flow over the window of `size` sources from `first`, as the server sends it; the size is 1
    /// to 64 and the index below 32.
    pub fn repair(&self, first: u32, size: u8, index: u8, symbol: &[u8]) -> Vec<u8> {
        let (length, body) = symbol.split_at(2);
        let length = [length[0], length[1]];
        let kind = Kind::Repair {
            size,
            index,
            length,
        };
        self.framed(body, first, kind)
    }

    fn framed(&self, body: &[u8], seq: u32, kind: Kind) -> Vec<u8> {
        let fields = Fields {
            flow: Self::FLOW,
            seq,
            kind,
        };
        let mut framed = Vec::new();
        frame(self.flows.keys(), self.server, body, fields, &mut framed);
        framed
    }

    /// Receives one `datagram` into a caller buffer of [`MAX_DATAGRAM`] bytes, returning what goes
    /// up: the datagram if kept, followed by any recovered datagrams the queue delivers.
    pub fn receive(&mut self, datagram: &[u8]) -> Vec<Vec<u8>> {
        self.receive_batch(&[datagram], MAX_DATAGRAM)
    }

    /// Receives a batch of `datagrams` as `Protected::poll_recv` does: when `buf_len` fits
    /// `Flows::receive_slot`, copies each datagram directly into its `buf_len`-byte caller buffer
    /// and runs `receive_cached` in place; otherwise clips to a [`SLOT`]-byte inner buffer and
    /// applies `receive_cached` and `hand_up` into caller buffers of `buf_len` bytes. In both
    /// branches, backfills empty batch slots with [`Queue::deliver`] and drains remaining queued
    /// recoveries into follow-up `buf_len`-byte slots.
    pub fn receive_batch(&mut self, datagrams: &[&[u8]], buf_len: usize) -> Vec<Vec<u8>> {
        let count = datagrams.len();
        let slots = count.max(1);
        let total = slots.saturating_mul(buf_len);
        if self.slot.len() < total {
            self.slot.resize(total, 0);
        }
        let mut bufs: Vec<IoSliceMut<'_>> = if buf_len == 0 {
            (0..slots).map(|_| IoSliceMut::new(&mut [])).collect()
        } else {
            self.slot[..total]
                .chunks_mut(buf_len)
                .map(IoSliceMut::new)
                .collect()
        };
        let mut metas = vec![RecvMeta::default(); slots];
        let mut clock = None;
        let mut cached = None;
        if buf_len >= self.flows.receive_slot() {
            for ((meta, datagram), buf) in
                metas.iter_mut().zip(datagrams.iter()).zip(bufs.iter_mut())
            {
                let len = datagram.len().min(buf.len());
                buf[..len].copy_from_slice(&datagram[..len]);
                *meta = RecvMeta {
                    addr: PEER,
                    len,
                    stride: len,
                    ..RecvMeta::default()
                };
                receive_cached(
                    &self.flows,
                    &mut self.queue,
                    meta,
                    buf,
                    &mut clock,
                    &mut cached,
                );
            }
        } else {
            for ((meta, datagram), buf) in
                metas.iter_mut().zip(datagrams.iter()).zip(bufs.iter_mut())
            {
                let own = &datagram[..datagram.len().min(SLOT)];
                *meta = RecvMeta {
                    addr: PEER,
                    len: own.len(),
                    stride: own.len(),
                    ..RecvMeta::default()
                };
                let framed = receive_cached(
                    &self.flows,
                    &mut self.queue,
                    meta,
                    own,
                    &mut clock,
                    &mut cached,
                );
                hand_up(meta, own, buf, framed);
            }
        }
        let filled = self.queue.deliver(&mut bufs, &mut metas, count);
        let mut up = Vec::new();
        for (buf, meta) in bufs.iter().zip(metas.iter()).take(filled) {
            if meta.len > 0 {
                up.push(buf[..meta.len].to_vec());
            }
        }
        drop(bufs);
        while !self.queue.is_empty() {
            let mut meta = [RecvMeta::default()];
            let mut one = if buf_len == 0 {
                [IoSliceMut::new(&mut [])]
            } else {
                [IoSliceMut::new(&mut self.slot[..buf_len])]
            };
            if self.queue.deliver(&mut one, &mut meta, 0) == 1 && meta[0].len > 0 {
                up.push(one[0][..meta[0].len].to_vec());
            }
        }
        up
    }
}

impl Drop for FecReceiving {
    fn drop(&mut self) {
        self.flow = None;
        self.runtime.block_on(tokio::task::yield_now());
    }
}

impl Default for FecReceiving {
    fn default() -> Self {
        Self::new()
    }
}

/// A server's table with one flow and both of its paths, for `tests/it_weights.rs`, which weighs
/// what a flow holds.
///
/// [`FecFlow::new`] builds what is shared by every flow of an endpoint: the table, the layer, the
/// queue and the runtime the flow's timer is spawned on, which is never driven. The flow itself is
/// made by [`FecFlow::register`] and dropped by [`FecFlow::end`], so a measurement taken around
/// those two sees the flow alone.
///
/// Its sends go through the layer's send path ([`Protected::try_send`]) to a socket that takes
/// every transmit and keeps nothing, with the flow planning 32 repairs per full burst and the
/// largest ceiling a server sets. What it receives goes through the function `poll_recv` calls for
/// every buffer, framed as the client frames it. The client's keys are made by the first datagram
/// framed, so that a measurement around [`FecFlow::register`] does not count them.
#[doc(hidden)]
pub struct FecFlow {
    flow: Option<Flow>,
    /// The keys the client frames the flow's datagrams under, from the first framed on.
    client: Option<Direction>,
    flows: Flows,
    layer: Protected,
    queue: Queue,
    /// The buffer a send is framed in, and the slot a queued datagram is delivered into.
    spare: Vec<u8>,
    slot: Vec<u8>,
    runtime: tokio::runtime::Runtime,
}

impl FecFlow {
    /// The table under the key of the bytes 0 to 31, with no flow.
    pub fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        let key = std::array::from_fn(|i| u8::try_from(i).unwrap_or_default());
        let flows = Flows::new(Arc::new(Keys::derive(&key)), MAX_DATAGRAM + TRAILER_LEN);
        Self {
            flow: None,
            client: None,
            layer: Protected::new(Arc::new(Sink), flows.clone()),
            flows,
            queue: Queue::default(),
            spare: Vec::with_capacity(MAX_DATAGRAM + TRAILER_LEN),
            slot: vec![0; MAX_DATAGRAM],
            runtime,
        }
    }

    /// Registers the flow as the server does for an authenticated request, with the peer address
    /// every datagram goes to and comes from, 32 repairs per full burst and the largest ceiling.
    pub fn register(&mut self) {
        let flow = {
            let _entered = self.runtime.enter();
            self.flows.assign().expect("an empty table")
        };
        flow.set_peer(PEER);
        flow.set_repairs(32);
        flow.set_ceiling(MOST_DEPTH, MOST_RATE);
        self.flow = Some(flow);
    }

    /// The room the flow's buffers have grown to, read from its sender and its receiver.
    pub fn room(&self) -> FecRoom {
        let shared = self.flow.as_ref().expect("a registered flow").shared();
        let (encoder_symbols, framing) = shared.sender().room();
        let ((ring, equations), (fates, batches)) = shared.receiver().room();
        FecRoom {
            encoder_symbols,
            framing,
            ring,
            equations,
            fates,
            batches,
        }
    }

    /// Sets the repairs a full burst plans from now on, as a REPORT of the peer does.
    pub fn set_repairs(&self, repairs: u8) {
        self.flow
            .as_ref()
            .expect("a registered flow")
            .set_repairs(repairs);
    }

    /// Drops the flow, and lets the runtime drop its timer task, which the drop aborted.
    pub fn end(&mut self) {
        self.client = None;
        self.flow = None;
        self.runtime.block_on(tokio::task::yield_now());
    }

    /// Sends `datagram`, of [`FecReceiving::NONCE_LEN`] to 1500 bytes, to the flow's peer.
    pub fn send(&mut self, datagram: &[u8]) {
        let transmit = Transmit {
            destination: PEER,
            ecn: None,
            contents: datagram,
            segment_size: None,
            src_ip: None,
        };
        let sent = self.layer.try_send(&transmit, |_| {}, &mut self.spare);
        assert!(matches!(sent, Some(Ok(()))), "the flow frames it");
    }

    /// `body`, of [`FecReceiving::NONCE_LEN`] to 1500 bytes, framed as source `seq` of the flow,
    /// as the client sends it.
    pub fn source(&mut self, seq: u32, body: &[u8]) -> Vec<u8> {
        self.framed(body, seq, Kind::Source)
    }

    /// `symbol`, of [`FecReceiving::REPAIR_MIN`] to 1502 bytes, framed as repair `index` of the
    /// flow over the window of `size` sources from `first`, as the client sends it.
    pub fn repair(&mut self, first: u32, size: u8, index: u8, symbol: &[u8]) -> Vec<u8> {
        let (length, body) = symbol.split_at(2);
        let kind = Kind::Repair {
            size,
            index,
            length: [length[0], length[1]],
        };
        self.framed(body, first, kind)
    }

    fn framed(&mut self, body: &[u8], seq: u32, kind: Kind) -> Vec<u8> {
        let flow = self.flow.as_ref().expect("a registered flow");
        let client = self
            .client
            .get_or_insert_with(|| Direction::new(self.flows.keys(), flow.salt(), Origin::Client));
        let fields = Fields {
            flow: flow.number(),
            seq,
            kind,
        };
        let mut framed = Vec::new();
        frame(self.flows.keys(), client, body, fields, &mut framed);
        framed
    }

    /// Receives `datagram`, one framed datagram as one buffer, and returns how many datagrams the
    /// queue delivered after it: those it recovered.
    pub fn receive(&mut self, datagram: &mut [u8]) -> usize {
        let mut meta = RecvMeta {
            addr: PEER,
            len: datagram.len(),
            stride: datagram.len(),
            ..RecvMeta::default()
        };
        receive(&self.flows, &mut self.queue, &mut meta, datagram, &mut None);
        let mut delivered = 0;
        while !self.queue.is_empty() {
            let mut metas = [RecvMeta::default()];
            let mut bufs = [std::io::IoSliceMut::new(&mut self.slot)];
            delivered += self.queue.deliver(&mut bufs, &mut metas, 0);
        }
        delivered
    }
}

/// The room a flow's buffers have grown to, as [`FecFlow::room`] reads it: the parts the flow's
/// weight is made of, each apart from the others.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecRoom {
    /// Bytes of room in the encoder's source and repair symbols.
    pub encoder_symbols: usize,
    /// Bytes of room in the buffer a close frames its repairs in.
    pub framing: usize,
    /// Bytes of room in the source symbols of the decoder's ring.
    pub ring: usize,
    /// Bytes of room in the symbols of the decoder's equations.
    pub equations: usize,
    /// Entries of room in the queue of fates.
    pub fates: usize,
    /// Entries of room in the queue of the fates' batches.
    pub batches: usize,
}

impl Default for FecFlow {
    fn default() -> Self {
        Self::new()
    }
}

/// The socket under [`FecFlow`]'s layer: it takes every transmit and keeps nothing, and never
/// receives.
#[derive(Debug)]
struct Sink;

impl AsyncUdpSocket for Sink {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unreachable!("nothing polls the socket of a layer that is driven by hand")
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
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
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443))
    }
}
