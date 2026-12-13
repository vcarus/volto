//! The server's receive stack in either order of its layers, for the benchmark of that order in
//! `tests/bench/unbatch_order.rs`.
//!
//! Every item here exists for that benchmark. It is public and hidden, and `crate::quic`
//! re-exports it, so its path is `volto::quic::ReceiveStack`. The stack is built from the
//! constructors `Server::bind` calls, over a socket the caller gives in place of the runtime's,
//! and nothing about how the server is wired changes.

use std::any::Any;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Result, ensure};

use super::fec::{Flows, TRAILER_LEN};
use super::obfuscation::{Keys, Obfuscated};
use super::unbatch::unbatched;
use crate::config::OBFUSCATION_KEY_LEN;
use crate::fec::MAX_DATAGRAM;
use crate::gate::{Expected, Gate, Policy};
use crate::quicapi::AsyncUdpSocket;
use crate::quicapi::udp::Transmit;

/// The obfuscation key both ends of the stack use.
const KEY: [u8; OBFUSCATION_KEY_LEN] = [7; OBFUSCATION_KEY_LEN];

/// Where the layer of `unbatch` sits.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// As `Server::bind` builds it today: the mask with FEC over the runtime's socket, the gate over
    /// the mask, and `unbatch` over the gate.
    Today,
    /// `unbatch` over the runtime's socket, the mask with FEC over it, and the gate over the mask.
    UnbatchedFirst,
}

/// What forward error correction the stack has. It needs the mask, as the server's configuration
/// does.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fec {
    /// No layer, as without `[server] fec`.
    Off,
    /// The layer, with no flow registered.
    NoFlow,
    /// The layer, with one flow registered by `Flows::assign`, as the server registers one.
    OneFlow,
}

/// The server's receive stack over a caller's socket, and what a client needs to send datagrams
/// the stack takes as an established `bauta` connection's.
#[doc(hidden)]
pub struct ReceiveStack {
    top: Arc<dyn AsyncUdpSocket>,
    keys: Option<Arc<Keys>>,
    own: Option<u64>,
    /// The number and the salt of the registered flow.
    flow: Option<(u16, u64)>,
    /// The registered flow, dropped with the stack. Its type is private to `fec`.
    _held: Vec<Box<dyn Any + Send + Sync>>,
}

impl ReceiveStack {
    /// The stack over `kernel` in `order`, with the mask when `mask` is set and the FEC of `fec`,
    /// and the gate judging under `policy`.
    ///
    /// `shim` is called on each layer as it is built, with the layer's name (`mask`, `gate` or
    /// `unbatch`), and what it returns is what the next layer is built over. A caller that counts
    /// the calls into each layer returns a counting wrapper; one that times the stack returns the
    /// layer itself. `unbatch` is not built when `kernel` joins no datagrams, as on the server.
    ///
    /// With a flow, this needs a tokio runtime, which the flow's timer is spawned on.
    pub fn build(
        kernel: Arc<dyn AsyncUdpSocket>,
        order: Order,
        mask: bool,
        fec: Fec,
        policy: Policy,
        shim: &dyn Fn(Arc<dyn AsyncUdpSocket>, &'static str) -> Arc<dyn AsyncUdpSocket>,
    ) -> Result<Self> {
        ensure!(mask || fec == Fec::Off, "FEC needs the mask");
        let keys = mask.then(|| Arc::new(Keys::derive(&KEY)));
        let flows = keys
            .as_ref()
            .filter(|_| fec != Fec::Off)
            .map(|keys| Flows::new(keys.clone(), MAX_DATAGRAM + TRAILER_LEN));
        let mut held: Vec<Box<dyn Any + Send + Sync>> = Vec::new();
        let mut flow = None;
        if let Some(flows) = flows.as_ref().filter(|_| fec == Fec::OneFlow) {
            let assigned = flows.assign().expect("an empty table has a free number");
            flow = Some((assigned.number(), assigned.salt()));
            held.push(Box::new(assigned));
        }
        let expected = Expected::new(policy);
        let mut own = None;
        let mut masked = |socket: Arc<dyn AsyncUdpSocket>| -> Result<Arc<dyn AsyncUdpSocket>> {
            Ok(match &keys {
                None => socket,
                Some(keys) => {
                    let (layer, key) = Obfuscated::server(socket, keys.clone(), flows.clone())?;
                    own = Some(key);
                    shim(Arc::new(layer), "mask")
                }
            })
        };
        let top = match order {
            Order::Today => {
                let socket = masked(kernel)?;
                let gate = shim(Arc::new(Gate::new(socket, expected)), "gate");
                shim(unbatched(gate), "unbatch")
            }
            Order::UnbatchedFirst => {
                let socket = masked(shim(unbatched(kernel), "unbatch"))?;
                shim(Arc::new(Gate::new(socket, expected)), "gate")
            }
        };
        Ok(Self {
            top,
            keys,
            own,
            flow,
            _held: held,
        })
    }

    /// The socket quinn would be given.
    pub fn top(&self) -> Arc<dyn AsyncUdpSocket> {
        self.top.clone()
    }

    /// The key of the server's connection ID generator, with the mask: a short header addressed to
    /// an ID `HashedConnectionIdGenerator::from_key` of it makes is one of the server's own.
    pub fn own_cid_key(&self) -> Option<u64> {
        self.own
    }

    /// `bauta`'s send path towards the stack, over `wire`, which takes what `bauta` would put on the
    /// wire towards `server`. With the mask it is `bauta`'s mask, and with a flow it frames each
    /// datagram as a source of the flow, under the next sequence number. Without the mask it is
    /// `wire` itself.
    ///
    /// With a flow, this needs a tokio runtime, which the client's flow timer is spawned on.
    pub fn client(&self, wire: Arc<dyn AsyncUdpSocket>, server: SocketAddr) -> ClientSender {
        let Some(keys) = &self.keys else {
            return ClientSender {
                socket: wire,
                server,
                _held: Vec::new(),
            };
        };
        let mut held: Vec<Box<dyn Any + Send + Sync>> = Vec::new();
        let flows = self.flow.map(|(number, salt)| {
            let flows = Flows::new(keys.clone(), MAX_DATAGRAM + TRAILER_LEN);
            let joined = flows.join(number, salt).expect("an empty table");
            joined.set_peer(server);
            held.push(Box::new(joined));
            flows
        });
        ClientSender {
            socket: Arc::new(Obfuscated::client(wire, keys.clone(), flows)),
            server,
            _held: held,
        }
    }
}

/// `bauta`'s send path towards a [`ReceiveStack`].
#[doc(hidden)]
pub struct ClientSender {
    socket: Arc<dyn AsyncUdpSocket>,
    server: SocketAddr,
    /// The client's flow, dropped with the sender.
    _held: Vec<Box<dyn Any + Send + Sync>>,
}

impl ClientSender {
    /// Sends `datagram`, one QUIC datagram as quinn would hand it to `bauta`'s socket.
    pub fn send(&self, datagram: &[u8]) -> io::Result<()> {
        self.socket.try_send(&Transmit {
            destination: self.server,
            ecn: None,
            contents: datagram,
            segment_size: None,
            src_ip: None,
        })
    }
}
