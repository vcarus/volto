//! A UDP forwarder between one client and a server, which records every datagram it carries in both
//! directions, can lose some of them once, and can lose everything the server sends, or carry it at
//! no more than one datagram per interval, for as long as a test asks it to.
//!
//! A [`super::udp_relay`] with a hook that records and loses. The client sends to
//! [`Forwarder::addr`]. The relay sends what it gets there to the server from the same socket, and
//! sends what the server answers to the address the client last sent from. The server sees that
//! socket as its peer, so a line the server logs for it names [`Forwarder::server_side`], which is
//! [`Forwarder::addr`].
//!
//! [`half_closed_tunnel`] opens a TCP tunnel through a forwarder, for the tests of how its end is
//! delivered.

use std::net::SocketAddr;
use std::panic::Location;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{
    ClientStream, H3Client, Leg, Relayed, TIMEOUT, TestServer, open_tcp_tunnel_at, udp_relay,
};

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
    /// Every datagram from the server within [`FLIGHT`] of its first: the server's first flight.
    FirstFlightToClient,
}

/// How long after its first datagram an endpoint's first flight has been sent. quinn sends a flight
/// at once, and sends nothing again before a probe timeout, which starts at three times its initial
/// RTT estimate of 333 ms.
const FLIGHT: Duration = Duration::from_millis(100);

/// Every datagram the forwarder read, with the way it went.
type Record = Arc<Mutex<Vec<(Direction, Vec<u8>)>>>;

/// A running forwarder, stopped when dropped.
pub struct Forwarder {
    /// Where the client sends.
    pub addr: SocketAddr,
    /// The address the server sees the forwarder at: the relay's one socket, so the same as
    /// [`Self::addr`].
    pub server_side: SocketAddr,
    record: Record,
    /// Whether every datagram from the server is lost; see [`Forwarder::cut_to_client`].
    cut: Arc<AtomicBool>,
    /// The least time in microseconds between two datagrams from the server as they are carried, or
    /// 0 for no such limit; see [`Forwarder::slow_to_client`].
    gap_micros: Arc<AtomicU64>,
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
        let cut = Arc::new(AtomicBool::new(false));
        let gap_micros = Arc::new(AtomicU64::new(0));
        let relay = udp_relay(server, {
            let record = record.clone();
            let cut = cut.clone();
            let gap_micros = gap_micros.clone();
            let mut first_to_client: Option<Instant> = None;
            // When the last datagram held back by `slow_to_client` is carried.
            let mut last_release: Option<Instant> = None;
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
                        (loss == Loss::FirstFlightToClient && first.elapsed() < FLIGHT)
                            || cut.load(Ordering::Relaxed)
                    }
                };
                let gap = Duration::from_micros(gap_micros.load(Ordering::Relaxed));
                if lost {
                    Relayed::Drop
                } else if leg == Leg::FromServer && !gap.is_zero() {
                    let now = Instant::now();
                    let at = last_release.map_or(now, |last| (last + gap).max(now));
                    last_release = Some(at);
                    Relayed::ForwardAt(at)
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
            cut,
            gap_micros,
            task: relay.task,
        }
    }

    /// Loses every datagram from the server while `cut` is set, on top of what the [`Loss`] names.
    ///
    /// The client's way to the server stays open, so the server still hears the client while the
    /// client hears nothing. What the server sends during the cut reaches the client only if the
    /// server sends it again once the cut is lifted.
    pub fn cut_to_client(&self, cut: bool) {
        self.cut.store(cut, Ordering::Relaxed);
    }

    /// Carries the datagrams from the server at no more than one per `gap`, in order, holding back
    /// the ones that come faster, until called again with `None`.
    ///
    /// A slow path with a long queue in front of it: nothing is lost, and every byte arrives in the
    /// end, at about one datagram per `gap`.
    pub fn slow_to_client(&self, gap: Option<Duration>) {
        let micros = gap.map_or(0, |gap| u64::try_from(gap.as_micros()).unwrap_or(u64::MAX));
        self.gap_micros.store(micros, Ordering::Relaxed);
    }

    /// Every datagram so far, in the order the forwarder read them.
    pub fn recorded(&self) -> Vec<(Direction, Vec<u8>)> {
        self.record.lock().expect("the record").clone()
    }

    /// The datagrams the client sent before the server's first: the client's first flight.
    pub fn first_flight(&self) -> Vec<Vec<u8>> {
        self.recorded()
            .into_iter()
            .take_while(|(direction, _)| *direction == Direction::ToServer)
            .map(|(_, datagram)| datagram)
            .collect()
    }
}

/// A TCP tunnel on `server` through a new forwarder, with the client's FIN already carried to the
/// target: the client, its request stream, the forwarder, and the target's end of the connection.
///
/// The target reading the client's FIN proves the server has carried it, so the client -> target
/// direction has ended cleanly and the bound on the wait for the end of the answer is armed.
#[track_caller]
pub fn half_closed_tunnel(
    server: &TestServer,
) -> impl Future<Output = (H3Client, ClientStream, Forwarder, TcpStream)> + '_ {
    let caller = Location::caller();
    async move {
        let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
        let mut client = H3Client::connect_via(server, forwarder.addr).await;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the target");
        let authority = listener
            .local_addr()
            .expect("the target's address")
            .to_string();
        let mut stream = open_tcp_tunnel_at(&mut client, &authority, caller).await;
        let (mut target, _) = tokio::time::timeout(TIMEOUT, listener.accept())
            .await
            .unwrap_or_else(|_| panic!("the server connects to the target, at {caller}"))
            .expect("accept the server's connection");

        stream.finish().expect("finish the request stream");
        let mut upload = Vec::new();
        tokio::time::timeout(TIMEOUT, target.read_to_end(&mut upload))
            .await
            .unwrap_or_else(|_| panic!("the target reads the client's FIN, at {caller}"))
            .expect("read the client's upload");
        assert!(upload.is_empty(), "the client sent nothing, at {caller}");

        (client, stream, forwarder, target)
    }
}
