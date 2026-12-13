//! The layer's receive path for the fuzz target `fec`.
//!
//! Every item here exists for `fuzz/`. It is public and hidden, and `crate::quic` re-exports it, so
//! its path is `volto::quic::FecReceiving`. [`FecReceiving`] runs the function `poll_recv` calls
//! for every datagram the socket hands up, then the queue's delivery, on a table with one
//! registered flow. The socket is what is left out.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use super::flows::{Flow, Flows};
use super::queue::Queue;
use super::receive;
use super::trailer::{Direction, Fields, Kind, NONCE_LEN, Origin, TRAILER_LEN, frame};
use crate::fec::MAX_DATAGRAM;
use crate::quic::obfuscation::Keys;
use crate::quicapi::udp::RecvMeta;

/// The address every datagram comes from.
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);

/// One layer's receive path under a fixed key, with flow [`FecReceiving::FLOW`] registered as
/// `bauta` registers it.
#[doc(hidden)]
pub struct FecReceiving {
    /// Dropped before the runtime it was registered in.
    _flow: Flow,
    flows: Flows,
    /// The keys the server frames the flow's datagrams under.
    server: Direction,
    queue: Queue,
    _runtime: tokio::runtime::Runtime,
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

    /// The layer with its flow, under the key of the bytes 0 to 31. The flow's timer is spawned on
    /// a runtime that is never driven, since the receive path does not close bursts.
    pub fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        let key = std::array::from_fn(|i| u8::try_from(i).unwrap_or_default());
        let keys = Arc::new(Keys::derive(&key));
        let flows = Flows::new(keys.clone(), MAX_DATAGRAM + TRAILER_LEN);
        let flow = {
            let _entered = runtime.enter();
            flows.join(Self::FLOW, Self::SALT).expect("an empty table")
        };
        Self {
            _flow: flow,
            flows,
            server: Direction::new(&keys, Self::SALT, Origin::Server),
            queue: Queue::default(),
            _runtime: runtime,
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
        frame(self.flows.keys(), &self.server, body, fields, &mut framed);
        framed
    }

    /// Receives `buf`, the datagrams of one receive call `stride` bytes apart, each as the layer
    /// receives it, in a buffer of its own, and returns what goes up: each datagram the layer
    /// kept, in order, then those the queue delivers.
    pub fn receive(&mut self, buf: &mut [u8], stride: usize) -> Vec<Vec<u8>> {
        let mut up = Vec::new();
        let mut clock = None;
        for datagram in buf.chunks(stride.max(1)) {
            let mut meta = RecvMeta {
                addr: PEER,
                len: datagram.len(),
                stride: datagram.len(),
                ..RecvMeta::default()
            };
            receive(
                &self.flows,
                &mut self.queue,
                &mut meta,
                datagram,
                &mut clock,
            );
            if meta.len > 0 {
                up.push(datagram[..meta.len].to_vec());
            }
        }
        let mut slot = vec![0; 1 << 16];
        while !self.queue.is_empty() {
            let mut metas = [RecvMeta::default()];
            let mut bufs = [std::io::IoSliceMut::new(&mut slot)];
            if self.queue.deliver(&mut bufs, &mut metas, 0) == 1 {
                up.push(bufs[0][..metas[0].len].to_vec());
            }
        }
        up
    }
}

impl Default for FecReceiving {
    fn default() -> Self {
        Self::new()
    }
}
