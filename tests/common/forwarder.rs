//! A UDP forwarder between one client and a server, which records every
//! datagram it carries in both directions and can lose some of them once.
//!
//! A [`super::udp_relay`] with a hook that records and loses. The client sends
//! to [`Forwarder::addr`]. The relay sends what it gets there to the server
//! from the same socket, and sends what the server answers to the address the
//! client last sent from. The server sees that socket as its peer, so a line
//! the server logs for it names [`Forwarder::server_side`], which is
//! [`Forwarder::addr`].

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{Leg, Relayed, udp_relay};

/// Which way a recorded datagram went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ToServer,
    ToClient,
}

/// What the forwarder loses, once. A lost datagram is recorded and not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loss {
    Nothing,
    /// The first datagram from the client.
    FirstToServer,
    /// Every datagram from the server within [`FLIGHT`] of its first: the
    /// server's first flight.
    FirstFlightToClient,
}

/// How long after its first datagram an endpoint's first flight has been
/// sent. quinn sends a flight at once, and sends nothing again before a probe
/// timeout, which starts at three times its initial RTT estimate of 333 ms.
const FLIGHT: Duration = Duration::from_millis(100);

/// Every datagram the forwarder read, with the way it went.
type Record = Arc<Mutex<Vec<(Direction, Vec<u8>)>>>;

/// A running forwarder, stopped when dropped.
pub struct Forwarder {
    /// Where the client sends.
    pub addr: SocketAddr,
    /// The address the server sees the forwarder at: the relay's one socket,
    /// so the same as [`Self::addr`].
    pub server_side: SocketAddr,
    record: Record,
    task: JoinHandle<()>,
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Forwarder {
    /// A forwarder on loopback to `server` that loses what `loss` names.
    pub async fn start(server: SocketAddr, loss: Loss) -> Self {
        let record: Record = Arc::new(Mutex::new(Vec::new()));
        let relay = udp_relay(server, {
            let record = record.clone();
            let mut first_to_client: Option<Instant> = None;
            let mut sent_to_server = 0_usize;
            move |leg, datagram| {
                let direction = match leg {
                    Leg::FromClient => Direction::ToServer,
                    Leg::FromServer => Direction::ToClient,
                };
                record
                    .lock()
                    .expect("the record")
                    .push((direction, datagram.to_vec()));
                let lost = match leg {
                    Leg::FromClient => {
                        sent_to_server += 1;
                        loss == Loss::FirstToServer && sent_to_server == 1
                    }
                    Leg::FromServer => {
                        let first = *first_to_client.get_or_insert_with(Instant::now);
                        loss == Loss::FirstFlightToClient && first.elapsed() < FLIGHT
                    }
                };
                if lost {
                    Relayed::Drop
                } else {
                    Relayed::Forward
                }
            }
        })
        .await;
        Self {
            addr: relay.addr,
            server_side: relay.addr,
            record,
            task: relay.task,
        }
    }

    /// Every datagram so far, in the order the forwarder read them.
    pub fn recorded(&self) -> Vec<(Direction, Vec<u8>)> {
        self.record.lock().expect("the record").clone()
    }

    /// The datagrams the client sent before the server's first: the client's
    /// first flight.
    pub fn first_flight(&self) -> Vec<Vec<u8>> {
        self.recorded()
            .into_iter()
            .take_while(|(direction, _)| *direction == Direction::ToServer)
            .map(|(_, datagram)| datagram)
            .collect()
    }
}
