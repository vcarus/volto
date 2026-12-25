//! A UDP forwarder between one client and a server, which records every datagram it carries in both
//! directions, can lose some of them once, and can lose everything the server sends or everything
//! the client sends, or carry what the server sends at no more than one datagram per interval, for
//! as long as a test asks it to.
//!
//! A [`super::udp_relay`] with a hook that records and loses. The client sends to
//! [`Forwarder::addr`]. The relay sends what it gets there to the server from the same socket, and
//! sends what the server answers to the address the client last sent from. The server sees that
//! socket as its peer, so a line the server logs for it names [`Forwarder::server_side`], which is
//! [`Forwarder::addr`].
//!
//! [`tunnel_via`] opens a TCP tunnel through a forwarder, and [`half_closed_tunnel`] one whose
//! client has finished its half, for the tests of how its end is delivered.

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
    /// Every datagram from the server after its first, until this long after the first.
    AfterFirstToClient(Duration),
}

/// How long after its first datagram an endpoint's first flight has been sent. quinn sends a flight
/// at once, and sends nothing again before a probe timeout, which starts at three times its initial
/// RTT estimate of 333 ms.
const FLIGHT: Duration = Duration::from_millis(100);

/// Every datagram the forwarder read, with the way it went, when it was read, and whether it was
/// carried.
type Record = Arc<Mutex<Vec<Recorded>>>;

/// One datagram the forwarder read.
#[derive(Debug, Clone)]
pub struct Recorded {
    pub direction: Direction,
    pub datagram: Vec<u8>,
    /// When the forwarder read it.
    pub at: Instant,
    /// Whether the forwarder carried it, at once or later, rather than lost it.
    pub carried: bool,
}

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
    /// Whether every datagram from the client is lost; see [`Forwarder::cut_to_server`].
    cut_to_server: Arc<AtomicBool>,
    /// The least time in microseconds between two datagrams from the server as they are carried, or
    /// 0 for no such limit; see [`Forwarder::slow_to_client`].
    gap_micros: Arc<AtomicU64>,
    /// The longest time in microseconds `slow_to_client` held a datagram back.
    longest_hold_micros: Arc<AtomicU64>,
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
        let cut_to_server = Arc::new(AtomicBool::new(false));
        let gap_micros = Arc::new(AtomicU64::new(0));
        let longest_hold_micros = Arc::new(AtomicU64::new(0));
        let relay = udp_relay(server, {
            let record = record.clone();
            let cut = cut.clone();
            let cut_to_server = cut_to_server.clone();
            let gap_micros = gap_micros.clone();
            let longest_hold_micros = longest_hold_micros.clone();
            let mut first_to_client: Option<Instant> = None;
            // When the last datagram held back by `slow_to_client` is carried.
            let mut last_release: Option<Instant> = None;
            let mut sent_to_server = 0_usize;
            let mut sent_to_client = 0_usize;
            move |leg, datagram| {
                let direction = match leg {
                    Leg::FromClient => Direction::ToServer,
                    Leg::FromServer => Direction::ToClient,
                };
                let lost = match leg {
                    Leg::FromClient => {
                        sent_to_server += 1;
                        (loss == Loss::FirstToServer && sent_to_server == 1)
                            || cut_to_server.load(Ordering::Relaxed)
                    }
                    Leg::FromServer => {
                        let first = *first_to_client.get_or_insert_with(Instant::now);
                        sent_to_client += 1;
                        let after_first = match loss {
                            Loss::AfterFirstToClient(lasting) => {
                                sent_to_client > 1 && first.elapsed() < lasting
                            }
                            _ => false,
                        };
                        (loss == Loss::FirstFlightToClient && first.elapsed() < FLIGHT)
                            || after_first
                            || cut.load(Ordering::Relaxed)
                    }
                };
                record.lock().expect("the record").push(Recorded {
                    direction,
                    datagram: datagram.to_vec(),
                    at: Instant::now(),
                    carried: !lost,
                });
                let gap = Duration::from_micros(gap_micros.load(Ordering::Relaxed));
                if lost {
                    Relayed::Drop
                } else if leg == Leg::FromServer && !gap.is_zero() {
                    let now = Instant::now();
                    let at = last_release.map_or(now, |last| (last + gap).max(now));
                    last_release = Some(at);
                    let hold = u64::try_from((at - now).as_micros()).unwrap_or(u64::MAX);
                    longest_hold_micros.fetch_max(hold, Ordering::Relaxed);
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
            cut_to_server,
            gap_micros,
            longest_hold_micros,
            task: relay.into_task(),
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

    /// Loses every datagram from the client while `cut` is set, on top of what the [`Loss`] names.
    /// With [`Forwarder::cut_to_client`] as well, the path is dead both ways.
    pub fn cut_to_server(&self, cut: bool) {
        self.cut_to_server.store(cut, Ordering::Relaxed);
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

    /// The longest time a datagram from the server waited in the queue of
    /// [`Forwarder::slow_to_client`] before it was carried.
    pub fn longest_hold(&self) -> Duration {
        Duration::from_micros(self.longest_hold_micros.load(Ordering::Relaxed))
    }

    /// Every datagram so far, in the order the forwarder read them, with the way it went.
    pub fn recorded(&self) -> Vec<(Direction, Vec<u8>)> {
        self.record
            .lock()
            .expect("the record")
            .iter()
            .map(|recorded| (recorded.direction, recorded.datagram.clone()))
            .collect()
    }

    /// Every datagram so far, in the order the forwarder read them, with when it was read and
    /// whether it was carried.
    pub fn recorded_in_full(&self) -> Vec<Recorded> {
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

/// A TCP tunnel on `server` through a new forwarder: the client, its request stream, the
/// forwarder, and the target's end of the connection.
#[track_caller]
pub fn tunnel_via(
    server: &TestServer,
) -> impl Future<Output = (H3Client, ClientStream, Forwarder, TcpStream)> + '_ {
    tunnel_via_at(server, Location::caller())
}

async fn tunnel_via_at(
    server: &TestServer,
    caller: &'static Location<'static>,
) -> (H3Client, ClientStream, Forwarder, TcpStream) {
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    let mut client = H3Client::connect_via(server, forwarder.addr).await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the target");
    let authority = listener
        .local_addr()
        .expect("the target's address")
        .to_string();
    let stream = open_tcp_tunnel_at(&mut client, &authority, caller).await;
    let (target, _) = tokio::time::timeout(TIMEOUT, listener.accept())
        .await
        .unwrap_or_else(|_| panic!("the server connects to the target, at {caller}"))
        .expect("accept the server's connection");
    (client, stream, forwarder, target)
}

/// Finishes the client's half of `stream`, which has sent nothing, and returns once the `target`
/// has read the FIN and the server has acknowledged it.
///
/// The target reading the FIN proves the server has carried it, so the client -> target direction
/// has ended cleanly and the bound on the wait for the end of the answer is armed. Once the server
/// has acknowledged the FIN, the client has nothing left to send again.
#[track_caller]
pub fn finish_carried<'a>(
    stream: &'a mut ClientStream,
    target: &'a mut TcpStream,
) -> impl Future<Output = ()> + 'a {
    finish_carried_at(stream, target, Location::caller())
}

async fn finish_carried_at(
    stream: &mut ClientStream,
    target: &mut TcpStream,
    caller: &'static Location<'static>,
) {
    stream.finish().expect("finish the request stream");
    let mut upload = Vec::new();
    tokio::time::timeout(TIMEOUT, target.read_to_end(&mut upload))
        .await
        .unwrap_or_else(|_| panic!("the target reads the client's FIN, at {caller}"))
        .expect("read the client's upload");
    assert!(upload.is_empty(), "the client sent nothing, at {caller}");

    // quinn's `Ok(None)`: the server acknowledged every byte and the FIN.
    let acknowledged = tokio::time::timeout(TIMEOUT, stream.stopped())
        .await
        .unwrap_or_else(|_| panic!("the server acknowledges the client's FIN, at {caller}"));
    assert!(
        matches!(acknowledged, Ok(None)),
        "the server must acknowledge the client's FIN, not {acknowledged:?}, at {caller}"
    );
}

/// A [`tunnel_via`] whose client has finished its half ([`finish_carried`]).
#[track_caller]
pub fn half_closed_tunnel(
    server: &TestServer,
) -> impl Future<Output = (H3Client, ClientStream, Forwarder, TcpStream)> + '_ {
    let caller = Location::caller();
    async move {
        let (client, mut stream, forwarder, mut target) = tunnel_via_at(server, caller).await;
        finish_carried_at(&mut stream, &mut target, caller).await;
        (client, stream, forwarder, target)
    }
}
