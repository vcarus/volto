//! A UDP forwarder between one client and a server, which records every
//! datagram it carries in both directions and can lose some of them once.
//!
//! The client sends to [`Forwarder::addr`]. The forwarder sends what it gets
//! there to the server from a socket of its own, and sends what the server
//! answers to the address the client last sent from. The server sees that
//! socket as its peer, so a line the server logs for it names
//! [`Forwarder::server_side`].

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::Instant;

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
    /// The address the server sees the forwarder at.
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
        let front = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let back = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        back.connect(server).await.expect("connect");
        let addr = front.local_addr().expect("an address");
        let server_side = back.local_addr().expect("an address");
        let record = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(forward(front, back, loss, record.clone()));
        Self {
            addr,
            server_side,
            record,
            task,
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

/// Carries datagrams between `front`, the client's side, and `back`, the
/// server's, until the task is aborted.
async fn forward(front: UdpSocket, back: UdpSocket, loss: Loss, record: Record) {
    let mut client = None;
    let mut first_to_client: Option<Instant> = None;
    let mut sent_to_server = 0_usize;
    let (mut from_client, mut from_server) = (vec![0; 65536], vec![0; 65536]);
    loop {
        tokio::select! {
            received = front.recv_from(&mut from_client) => {
                let (length, source) = received.expect("receive from the client");
                let datagram = &from_client[..length];
                record.lock().expect("the record").push((Direction::ToServer, datagram.to_vec()));
                client = Some(source);
                sent_to_server += 1;
                if !(loss == Loss::FirstToServer && sent_to_server == 1) {
                    let _ = back.send(datagram).await;
                }
            }
            received = back.recv(&mut from_server) => {
                let Ok(length) = received else { continue };
                let datagram = &from_server[..length];
                record.lock().expect("the record").push((Direction::ToClient, datagram.to_vec()));
                let first = *first_to_client.get_or_insert_with(Instant::now);
                let lost = loss == Loss::FirstFlightToClient && first.elapsed() < FLIGHT;
                if let (Some(client), false) = (client, lost) {
                    let _ = front.send_to(datagram, client).await;
                }
            }
        }
    }
}
