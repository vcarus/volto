//! Replays the *shape* of production traffic against a lab server.
//!
//! # The gap this closes
//!
//! Every other binary in this suite drives the server the way a script drives
//! it: open a tunnel, use it, close it, assert. Production drives it the way an
//! application does -- dozens of connections at once, hundreds of tunnels on
//! each, targets that repeat, a client that vanishes mid-transfer and comes back
//! with a new connection a second later, and a link with 80-95 ms of round trip
//! under all of it. A whole class of question has therefore only ever been
//! askable of production, and the standing example is a protocol-violation
//! investigation that was closed as "not reproducible in the lab" when the lab
//! was never shaped like the thing it was trying to reproduce.
//!
//! This binary takes a shape profile -- what `tests/replay/shape_extract.py`
//! distils out of the server's own log -- and drives a lab server with it:
//! connections arriving on the measured interarrival distribution, living for
//! measured lifetimes, carrying measured numbers of tunnels at measured
//! spacings, split between TCP and UDP in the measured proportion, going to a
//! target set with the measured fan-out, ending in the measured mix of idle
//! timeouts, clean closes and protocol violations, and restarting in bursts
//! that abort whatever was in flight.
//!
//! # What the run is worth, and what it is not
//!
//! What it reproduces:
//!
//! * **Arrival and departure structure.** Interarrival, lifetime, concurrency
//!   and the close-reason mix all come from the capture.
//! * **Tunnel structure.** Count per connection, spacing, TCP/UDP split,
//!   address-literal share (which decides whether a request costs a name
//!   lookup at all -- D90), blackholed share, and fan-out over distinct
//!   targets.
//! * **Asynchrony.** Tunnels overlap, connections overlap, and restart bursts
//!   kill live connections with transfers still running.
//! * **The server's own accounting.** The lab server writes the same log lines
//!   production does, so the same extractor reads both and the two profiles are
//!   comparable field by field.
//!
//! What it cannot reproduce, and no amount of tuning here will:
//!
//! * **The path -- unless one is injected.** By default everything is loopback:
//!   sub-millisecond RTT against production's 80-95 ms, and no loss at all
//!   against a link whose p90 connection loses 13% of its packets. Congestion
//!   control, MTU discovery and the loss-driven half of the server's behaviour
//!   are then not under test at all. `initial_rtt_ms` is set to the production
//!   value so the server's own timers start where production's do, which is as
//!   close as loopback gets.
//!
//!   `VOLTO_REPLAY_NETEM` removes that limit where the host allows it: on Linux
//!   with `CAP_NET_ADMIN` it puts a real qdisc on the QUIC four-tuple -- 90 ms
//!   round trip, per-packet loss, a rate and a 1500-byte device MTU -- and
//!   leaves the server-to-target hop alone. See `replay/netem.rs` for what it
//!   shapes and why, and `replay/lossy-lab.sh` for the container that can run
//!   it. A shaped run checks itself: it asserts that the server independently
//!   measured the round trip it was given, because a replay that believes it is
//!   lossy and is not would file a loopback result under a lossy heading.
//! * **Payload sizes.** The log records transport bytes per connection, not
//!   payload per tunnel, so a tunnel's transfer size is derived from
//!   `tx_bytes + rx_bytes` divided by the connection's tunnel count. That
//!   over-counts (it includes QUIC framing, ACKs, retransmissions) and it
//!   flattens the variation between tunnels on one connection.
//! * **Tunnel lifetime.** Nothing at INFO level records when a tunnel *ends*,
//!   so a replayed tunnel lives exactly as long as its transfer takes.
//! * **Time, and with it connection lifetime.** Wall-clock hours are compressed
//!   by a configurable factor. What compression preserves is every *ratio* --
//!   tunnels per connection, the close-reason mix, the arrival-to-lifetime
//!   relationship -- because arrivals, lifetimes and spacings are all divided
//!   by the same number.
//!
//!   A connection's quiet time cannot be replayed: the keep-alive that carries
//!   production connections through long gaps would also stop an idle-ended
//!   connection from ever timing out.
//!
//!   So the planner shortens what it cannot hold: a gap longer than the lab's
//!   idle timeout, and the quiet tail after a connection's last tunnel. Both
//!   are counted and printed. The consequence is that a replayed connection
//!   lives for its working time plus one idle timeout and no more, and
//!   **lifetime and concurrency are the two rows a comparison should not
//!   believe**. They read high at strong compression, where one idle timeout
//!   dwarfs a working phase compressed to milliseconds, and low at weak
//!   compression, where the clamped tail is shorter than production's. Every
//!   other row is unaffected.
//!
//! # Running it
//!
//! ```sh
//! cargo test --release --test it_replay -- --ignored --nocapture
//! ```
//!
//! Every knob is an environment variable, so a heavier run needs no rebuild:
//!
//! | Variable | Default | Meaning |
//! |---|---|---|
//! | `VOLTO_REPLAY_PROFILE` | `tests/replay/profiles/host-b.json` | the shape to replay |
//! | `VOLTO_REPLAY_SECONDS` | `30` | wall-clock seconds of load |
//! | `VOLTO_REPLAY_COMPRESSION` | `1000` | production seconds per wall second |
//! | `VOLTO_REPLAY_SEED` | `24061` | the whole run is a function of this |
//! | `VOLTO_REPLAY_IDLE_SECS` | `2` | the lab server's idle timeout |
//! | `VOLTO_REPLAY_MAX_TRANSFER` | `65536` | ceiling on one tunnel's transfer |
//! | `VOLTO_REPLAY_MAX_TUNNELS` | `512` | ceiling on one connection's tunnels |
//! | `VOLTO_REPLAY_TARGETS` | `64` | distinct lab targets to spread over |
//! | `VOLTO_REPLAY_LOG` | a temp file | where the server's own log is written |
//! | `VOLTO_REPLAY_NETEM` | `off` | the path to put the connection on: `off`, a preset (`clean`, `steady`, `spike`, `severe`) or a spec such as `spike,rtt=80,downloss=20` |
//!
//! The run prints the log's path. Feeding that file back through
//! `shape_extract.py` produces a lab profile in the same schema as the
//! production one, which is what makes the comparison a comparison rather than
//! two lists of numbers.
//!
//! # What is asserted
//!
//! Almost nothing, on purpose: this is a measurement, and a measurement that
//! fails the build when production shifts is worse than no measurement. The
//! assertions that are here are the ones a replay is uniquely able to make,
//! and none of them is about a rate:
//!
//! * **No close this server decided on.** The plan closes some connections with
//!   H3_GENERAL_PROTOCOL_ERROR on purpose, because production does. A close the
//!   *server* decided on is different in kind: it means it found fault with a
//!   client that commits no offence, and that is exactly the signal this
//!   harness exists to catch. A close the peer decided on with a code the plan
//!   never sends fails too, as the harness misreporting what it drove, and so
//!   does a transport error either end found in the other: every transport
//!   ending but a stateless reset, which the harness's own endpoint churn causes.
//! * **No dropped datagrams.** Every UDP session's datagrams must reach it. A
//!   datagram for a Quarter Stream ID no session claims, or one a full queue
//!   could not take, shows up here. A Quarter-Stream-ID mix-up in the server's
//!   answers does not, and the cross-talk check below is what catches it.
//!
//!   The path relaxes this assertion, to the shape the path can cause and no
//!   further. A session sends its next packet only
//!   once the last was answered and gives up on the first answer that does not
//!   come back, so a lossy path can cost each session exactly one drop -- the
//!   packet it gets away after the server's `udp_session_timeout` has reclaimed
//!   the session. A shaped run is therefore held to one drop per session where
//!   an unshaped one is still held to zero. Production's own 0.038 drops per
//!   connection are this phenomenon.
//! * **No cross-talk.** Every tunnel's echo carries that tunnel's own tag, and
//!   no answer arrives under a Quarter Stream ID no session of its connection
//!   ever claimed (see `Router`): a misrouted answer lands on another session
//!   or, far more often with UDP this rare, on an id nothing holds.
//! * **No lost UDP answer on an unshaped run.** Loopback loses nothing, so a
//!   session left waiting for an answer is the server's doing. This is the
//!   other assertion the path relaxes: a shaped run is not held to it.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its
// allow: the capture arithmetic is over numbers this file counted itself.
#![allow(clippy::as_conversions)]

mod common;

#[path = "replay/netem.rs"]
mod netem;

#[path = "replay/shape.rs"]
mod shape;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::h3client::NoClient;
use common::{
    ClientStream, H3Client, SharedBuffer, TestServer, basic_credentials, spawn_echo_target,
    spawn_udp_echo_target,
};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{Instant, sleep_until, timeout};
use volto::datagram;
use volto::h3api::{Request, Status};
use volto::quicapi;

use shape::{Ending, Json, TunnelKind};

/// The credentials the replayed client presents on every request.
///
/// Production authenticates every CONNECT, so a replay that skipped it would
/// leave out a field decode and a constant-time comparison per tunnel.
const USER: &str = "replay";
const PASSWORD: &str = "replay-password";

/// How long one request may take to be answered before the tunnel is written
/// off. Generous: this is loopback, and the interesting case is a request that
/// is never answered at all.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a connection may take to be established before it is written off.
///
/// The same bound the rest of the harness uses, and on a shaped path it is
/// reached: at the severe tier's 42% per-packet loss a QUIC handshake needs
/// several flights that mostly do not arrive, and the server has meanwhile given
/// up on it at its own `max_idle_timeout`. What matters is that reaching it is a
/// *result* -- one counted handshake that did not happen -- rather than the end
/// of the run.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The lab server's `max_connections`, written into its config rather than
/// left to the default so that [`CONNECTION_CEILING_SHARE`] has something to be
/// a share *of*. The value is the program default, which is what the captured
/// hosts run.
const LAB_MAX_CONNECTIONS: usize = 256;

/// How much of the server's own connection limit this harness will occupy.
///
/// A guard rail, not a shaper. At the cap the server does two correct things --
/// it evicts the oldest connection that has never authenticated (D76) and
/// refuses what it cannot make room for -- and a run that reached them would be
/// measuring its own scheduling rather than the path: the numbers would carry a
/// population of connections that never ran, and the log would carry closes that
/// look like the server finding fault. So the harness stops short of the cap by
/// a quarter, which is far above anything the plan asks for (its own peak
/// concurrency is in the low tens) and so never binds on a path that can execute
/// the plan. When it does bind the run says so, in `arrivals that waited` and
/// `never started`, and those two numbers are the signal that a tier's shortfall
/// is the harness's and not the server's.
const CONNECTION_CEILING_SHARE: (usize, usize) = (3, 4);

/// How long a transfer may take.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(20);

/// Bytes written to a tunnel in one go.
const CHUNK: usize = 4096;

// --------------------------------------------------------------------------
// Settings
// --------------------------------------------------------------------------

struct Settings {
    profile: String,
    seed: u64,
    wall_seconds: u64,
    compression: f64,
    idle_seconds: u64,
    max_transfer: u32,
    max_tunnels: u64,
    targets: usize,
    log_path: std::path::PathBuf,
    /// The path to put the QUIC connection on, or `None` for loopback.
    netem: Option<netem::Spec>,
}

/// The variable `name` parsed, or `fallback` when it is unset.
///
/// A value that is set and does not parse stops the run with the variable's
/// name: `VOLTO_REPLAY_SECONDS=3O` is a typing error, not a request for the
/// default.
fn env_or<T: std::str::FromStr>(name: &str, fallback: T) -> T {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .unwrap_or_else(|_| panic!("{name}={value:?} does not parse")),
        Err(std::env::VarError::NotPresent) => fallback,
        Err(std::env::VarError::NotUnicode(value)) => {
            panic!("{name}={value:?} is not UTF-8")
        }
    }
}

impl Settings {
    fn from_env() -> Self {
        let default_profile = format!(
            "{}/tests/replay/profiles/host-b.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let default_log = common::scratch_path("replay-server").with_extension("log");

        Self {
            profile: std::env::var("VOLTO_REPLAY_PROFILE").unwrap_or(default_profile),
            seed: env_or("VOLTO_REPLAY_SEED", 24_061u64),
            wall_seconds: env_or("VOLTO_REPLAY_SECONDS", 30u64),
            compression: env_or("VOLTO_REPLAY_COMPRESSION", 1000.0f64),
            idle_seconds: env_or("VOLTO_REPLAY_IDLE_SECS", 2u64),
            max_transfer: env_or("VOLTO_REPLAY_MAX_TRANSFER", 65_536u32),
            max_tunnels: env_or("VOLTO_REPLAY_MAX_TUNNELS", 512u64),
            targets: env_or("VOLTO_REPLAY_TARGETS", 64usize),
            log_path: std::env::var("VOLTO_REPLAY_LOG")
                .map(std::path::PathBuf::from)
                .unwrap_or(default_log),
            netem: netem::Spec::parse(&std::env::var("VOLTO_REPLAY_NETEM").unwrap_or_default())
                .unwrap_or_else(|error| panic!("{error}")),
        }
    }

    /// The lab server's configuration.
    ///
    /// The MTU and initial-RTT keys are the values the captured hosts ran with
    /// when the profiles were taken, so the server's own timers and packet sizes
    /// start where production's did. `mtu_upper_bound = 1464` is what
    /// `script/config.example.toml` shipped up to v1.1.1; the example and the
    /// hosts have since moved to 1436 (D81), and the profiles were not
    /// recaptured, so the harness keeps the value they were taken under.
    /// Everything else is the program default, which is what those hosts use --
    /// including `max_connections`, spelled out here rather than left implicit
    /// only because [`CONNECTION_CEILING_SHARE`] is a share of it and a default
    /// that moved would silently move the harness's own ceiling with it.
    fn config(&self) -> String {
        format!(
            "[auth]\n\
             users = [{{ username = \"{USER}\", password = \"{PASSWORD}\" }}]\n\
             [limits]\n\
             max_connections = {max_connections}\n\
             max_idle_timeout = {idle}\n\
             keep_alive_interval = 0\n\
             udp_session_timeout = {udp}\n\
             initial_mtu = 1242\n\
             mtu_upper_bound = 1464\n\
             initial_rtt_ms = 150\n\
             [security]\n\
             allow_private_networks = true\n",
            max_connections = LAB_MAX_CONNECTIONS,
            idle = self.idle_seconds,
            // The production 180s scaled the same way everything else is, with
            // the config's own floor of one second under it.
            udp = ((180.0 / self.compression).round() as u64).max(1),
        )
    }
}

// --------------------------------------------------------------------------
// Counters
// --------------------------------------------------------------------------

#[derive(Default)]
struct Tally {
    connections_started: AtomicU64,
    handshakes_failed: AtomicU64,

    /// Connections that never got a slot under the harness's own ceiling.
    ///
    /// Zero on any path that can execute the plan. Non-zero means the run
    /// stopped short of [`CONNECTION_CEILING_SHARE`] of the server's cap, and
    /// so that this tier's connection count is short by the harness's doing and
    /// not the server's. See [`Slots`].
    connections_never_started: AtomicU64,
    /// Arrivals that had to wait for one, and how long they waited in total.
    arrivals_delayed: AtomicU64,
    arrival_delay_ms: AtomicU64,

    /// Connections holding a slot right now, and the most there have ever been.
    ///
    /// The peak is the number that says whether a run came anywhere near the
    /// server's admission control, and it is the honest measure of the
    /// concurrency a path produced: it counts a connection from the moment its
    /// handshake starts to the moment the transport is genuinely over, which is
    /// exactly the span the server holds a roster slot for.
    live_now: AtomicU64,
    live_peak: AtomicU64,

    /// Connections still working when their planned active window closed.
    ///
    /// The plan gives every connection a working phase and the driver waits out
    /// exactly that; on loopback the tunnels are long finished by the end of it.
    /// Under loss they are not, and the connection goes on holding its slot
    /// while its transfers run down their own timeouts. Counted rather than cut
    /// short: cutting would change what every tier executes, and the point of
    /// the number is to say how far a path pushed a connection past the
    /// lifetime it was planned for.
    connections_overrunning: AtomicU64,

    ended_idle: AtomicU64,
    ended_peer_close: AtomicU64,
    ended_violation: AtomicU64,
    ended_outlive: AtomicU64,
    /// `Outlive` connections still open when their plan ran out, which the
    /// server's shutdown then ends. An unshaped run asserts that the log calls
    /// exactly this many `drained`.
    outlived: AtomicU64,
    aborted_by_burst: AtomicU64,

    /// Connections whose transport was still live when their plan ran out,
    /// `Outlive` ones apart: those are kept open on purpose, and counted in
    /// `outlived`.
    ///
    /// Zero on loopback, where a connection has always finished and idled out
    /// before the run's release instants come round. Non-zero once the path has
    /// a round trip in it, which is what makes it worth counting: it is the
    /// population that must not be dropped outright, and the size of the
    /// difference between the two kinds of path.
    handed_over_live: AtomicU64,

    tunnels_requested: AtomicU64,
    tunnels_skipped: AtomicU64,
    tunnels_opened: AtomicU64,
    tunnels_refused: AtomicU64,
    tunnels_failed: AtomicU64,
    tunnels_aborted: AtomicU64,
    tunnels_transferred: AtomicU64,
    blackholes_closed_empty: AtomicU64,
    blackholes_unexpected: AtomicU64,
    udp_sessions: AtomicU64,
    udp_round_trips: AtomicU64,
    udp_lost: AtomicU64,
    /// Answers for a session that had already been released. See [`Router`].
    udp_late: AtomicU64,
    crosstalk: AtomicU64,
    bytes_echoed: AtomicU64,

    /// How the refusals were spelled, and how many of each.
    ///
    /// Status plus the RFC 9209 `Proxy-Status` reason, because a bare count of
    /// refusals is not usable: production refuses tunnels too -- a name its
    /// resolver will not answer, a port its policy denies -- and a refusal is
    /// only news once it is clear which refusal it is and whether the lab
    /// produced a kind production does not.
    refusals: Mutex<BTreeMap<String, u64>>,

    /// How the handshakes that produced no client ended, and how many of each.
    ///
    /// The same reasoning as `refusals`, one layer down. A bare count would say
    /// nothing: a handshake the *server* refused because it was full, one it
    /// evicted to make room, and one whose packets simply never arrived are
    /// three different findings, and only the last is the path. So each is named
    /// by what ended it.
    handshake_endings: Mutex<BTreeMap<String, u64>>,
}

impl Tally {
    fn bump(&self, counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a handshake that produced no client, by what ended it.
    ///
    /// The peer's own reason phrase is deliberately left out of the key: a
    /// refusal carries none, and a key that carried arbitrary text would give
    /// the table a row per connection instead of a row per kind. The transport
    /// code is spelled with `Debug`, which quinn defines as the RFC 9000 §20.1
    /// name (`CONNECTION_REFUSED`) where `Display` gives it a sentence.
    fn no_client(&self, error: &NoClient) {
        let kind = match error {
            NoClient::TooSlow(within) => format!("no handshake within {}s", within.as_secs()),
            NoClient::Lost(quicapi::ConnectionError::ConnectionClosed(close)) => {
                format!("transport close: {:?}", close.error_code)
            }
            NoClient::Lost(quicapi::ConnectionError::ApplicationClosed(close)) => {
                format!("application close: {:#x}", close.error_code.into_inner())
            }
            NoClient::Lost(other) => other.to_string(),
        };
        self.no_client_named(kind);
    }

    /// Records a handshake that produced no client under `kind`.
    fn no_client_named(&self, kind: String) {
        *self
            .handshake_endings
            .lock()
            .expect("handshake lock")
            .entry(kind)
            .or_default() += 1;
    }

    /// Notes that a connection has taken a slot, keeping the high-water mark.
    fn slot_taken(&self) {
        let live = self.live_now.fetch_add(1, Ordering::Relaxed) + 1;
        self.live_peak.fetch_max(live, Ordering::Relaxed);
    }

    fn slot_given_back(&self) {
        self.live_now.fetch_sub(1, Ordering::Relaxed);
    }

    fn refused(&self, response: &common::Response) {
        let reason = response
            .fields
            .get("proxy-status")
            .and_then(volto::h3api::FieldValue::to_str)
            .unwrap_or("no Proxy-Status")
            .to_owned();

        *self
            .refusals
            .lock()
            .expect("refusal lock")
            .entry(format!("{} {reason}", response.status))
            .or_default() += 1;
    }
}

// --------------------------------------------------------------------------
// Per-connection datagram routing
// --------------------------------------------------------------------------

/// Demultiplexes one connection's inbound HTTP Datagrams by Quarter Stream ID.
///
/// A connection may hold several CONNECT-UDP sessions at once, and
/// `quinn::Connection::read_datagram` is one queue for all of them: sessions
/// reading it directly would steal each other's packets and every answer would
/// look like cross-talk. So each replayed connection runs one reader that routes
/// by Quarter Stream ID, exactly as the server's own `serve_peer` does.
///
/// The router also tells a misrouted answer from a late one. An answer for a
/// session that has been released is late, which is normal. An answer for a
/// Quarter Stream ID no session of this connection ever claimed was sent under
/// the wrong id, and is counted as cross-talk: with UDP under one percent of
/// tunnels, two sessions are rarely open on one connection at once, so a
/// misroute usually lands on an id nothing holds rather than on another
/// session.
#[derive(Clone)]
struct Router {
    routes: Arc<Mutex<Routes>>,
}

#[derive(Default)]
struct Routes {
    /// The sessions open now.
    sessions: HashMap<u64, mpsc::Sender<Bytes>>,
    /// Every Quarter Stream ID a session of this connection has claimed.
    claimed: HashSet<u64>,
}

impl Router {
    fn new() -> Self {
        Self {
            routes: Arc::new(Mutex::new(Routes::default())),
        }
    }

    fn spawn(quic: quicapi::Connection, tally: Arc<Tally>) -> Self {
        let router = Self::new();
        let reader = router.clone();

        tokio::spawn(async move {
            while let Ok(raw) = quic.read_datagram().await {
                let Ok(decoded) = datagram::decode(raw) else {
                    tally.bump(&tally.udp_lost);
                    continue;
                };
                if decoded.context_id != datagram::CONTEXT_ID_UDP_PAYLOAD {
                    continue;
                }
                reader.route(decoded.quarter_stream_id, decoded.payload, &tally);
            }
        });

        router
    }

    /// Hands one arriving payload to the session that claimed its Quarter
    /// Stream ID, or counts it as late or misrouted.
    fn route(&self, quarter_stream_id: u64, payload: Bytes, tally: &Tally) {
        let sender = {
            let routes = self.routes.lock().expect("router lock");
            match routes.sessions.get(&quarter_stream_id) {
                Some(sender) => sender.clone(),
                None if routes.claimed.contains(&quarter_stream_id) => {
                    tally.bump(&tally.udp_late);
                    return;
                }
                None => {
                    tally.bump(&tally.crosstalk);
                    return;
                }
            }
        };
        let _ = sender.try_send(payload);
    }

    fn claim(&self, quarter_stream_id: u64) -> mpsc::Receiver<Bytes> {
        let (sender, receiver) = mpsc::channel(16);
        let mut routes = self.routes.lock().expect("router lock");
        routes.sessions.insert(quarter_stream_id, sender);
        routes.claimed.insert(quarter_stream_id);
        receiver
    }

    fn release(&self, quarter_stream_id: u64) {
        self.routes
            .lock()
            .expect("router lock")
            .sessions
            .remove(&quarter_stream_id);
    }
}

/// An answer under a Quarter Stream ID no session of the connection ever
/// claimed is a misroute, and counts as cross-talk. One for a session that has
/// been released is a late answer, and does not.
#[test]
fn the_router_counts_an_answer_for_an_id_never_claimed_as_crosstalk() {
    let tally = Tally::default();
    let router = Router::new();

    let mut inbound = router.claim(1);
    router.route(1, Bytes::from_static(b"answer"), &tally);
    assert_eq!(inbound.try_recv().ok(), Some(Bytes::from_static(b"answer")));

    router.release(1);
    router.route(1, Bytes::from_static(b"late"), &tally);
    assert_eq!(tally.crosstalk.load(Ordering::Relaxed), 0, "a late answer");
    assert_eq!(tally.udp_late.load(Ordering::Relaxed), 1);

    router.route(2, Bytes::from_static(b"misrouted"), &tally);
    assert_eq!(
        tally.crosstalk.load(Ordering::Relaxed),
        1,
        "an answer for an id no session claimed"
    );
}

// --------------------------------------------------------------------------
// Targets
// --------------------------------------------------------------------------

/// The lab's stand-ins for the targets production reached.
///
/// Names rather than addresses wherever the profile says production used a
/// name: `getaddrinfo` runs for a name and not for a literal, so a replay whose
/// targets were all literals would leave the resolver budget (D90) untouched.
/// `localhost` is the only name a dev host is guaranteed to resolve without
/// touching its DNS, so the distinct-target axis is carried by the port instead
/// -- distinct authorities, one lookup each, which is what the budget counts.
struct Targets {
    echo: Vec<SocketAddr>,
    udp: Vec<SocketAddr>,
}

impl Targets {
    async fn spawn(count: usize) -> Self {
        let mut echo = Vec::with_capacity(count);
        for _ in 0..count {
            echo.push(spawn_echo_target().await);
        }

        // Fewer UDP targets: they carry under one percent of production's
        // tunnels, so a wide pool would only cost sockets.
        let mut udp = Vec::with_capacity(count.div_ceil(8).max(1));
        for _ in 0..count.div_ceil(8).max(1) {
            udp.push(spawn_udp_echo_target().await);
        }

        Self { echo, udp }
    }

    /// The authority a planned tunnel asks for.
    fn authority(&self, kind: TunnelKind, index: usize) -> String {
        match kind {
            TunnelKind::Tcp => {
                format!("localhost:{}", self.echo[index % self.echo.len()].port())
            }
            TunnelKind::TcpLiteral => self.echo[index % self.echo.len()].to_string(),
            // Every address of the unspecified target is the unspecified one,
            // which is the shape a resolver that blackholed a name returns
            // (D49). The port is carried along so the request is otherwise
            // ordinary.
            TunnelKind::Blackhole => {
                format!("0.0.0.0:{}", self.echo[index % self.echo.len()].port())
            }
            TunnelKind::Udp => self.udp[index % self.udp.len()].to_string(),
        }
    }
}

// --------------------------------------------------------------------------
// Driving one tunnel
// --------------------------------------------------------------------------

/// The credentials every request carries, encoded once for the whole run.
///
/// `basic_credentials` base64-encodes the pair, and the replay sends thousands
/// of requests: this is harness cost competing with the server it measures, so
/// it is paid once. The CONNECT-UDP requests take it from here; the classic
/// CONNECT ones go through `common::authorized_connect`, which encodes the pair
/// itself, and having one shared constructor is worth more than that encode.
static CREDENTIALS: LazyLock<String> = LazyLock::new(|| basic_credentials(USER, PASSWORD));

/// A CONNECT-UDP request for `target`, carrying this run's credentials.
///
fn connect_udp_request(proxy: SocketAddr, target: SocketAddr) -> Request {
    let mut request = common::connect_udp_request(proxy, &target.ip().to_string(), target.port());
    common::authorize(&mut request, &CREDENTIALS);
    request
}

/// How a transfer through a TCP tunnel ended.
///
/// The two failures are kept apart deliberately. A connection torn down under a
/// transfer is a *result* of this run -- restart bursts do exactly that, several
/// times a run, on purpose -- while a tunnel handed the wrong bytes is a fault
/// of the server, and the only one of the two worth failing the run over.
enum Transferred {
    /// The echo came back, all of it this tunnel's own bytes.
    Echoed(u64),
    /// The tunnel or the connection under it went away.
    Aborted,
    /// The echo carried some other tunnel's bytes.
    CrossTalk,
}

/// Pushes `bytes` through an accepted TCP tunnel and checks what comes back.
///
/// The payload is this tunnel's own eight-byte tag, repeated, and every byte of
/// the echo has to match the payload byte at the same offset. That is the whole
/// cross-talk check: a tunnel handed another tunnel's data at any point of the
/// transfer fails it, whatever else is true of the run.
async fn run_transfer(stream: &mut ClientStream, bytes: u32, tag: u64) -> Transferred {
    use bytes::Buf;

    // One allocation for the whole transfer: `Bytes::slice` hands each chunk out
    // as a view of it, where copying every 4096-byte chunk out of a buffer this
    // function already owns is harness cost competing with the server it
    // measures.
    let payload: Bytes = {
        let mut buffer = vec![0u8; bytes as usize];
        let tag = tag.to_be_bytes();
        for (slot, byte) in buffer.iter_mut().zip(tag.iter().cycle()) {
            *slot = *byte;
        }
        Bytes::from(buffer)
    };

    let mut at = 0;
    while at < payload.len() {
        let end = (at + CHUNK).min(payload.len());
        if stream.send_data(payload.slice(at..end)).await.is_err() {
            return Transferred::Aborted;
        }
        at = end;
    }
    if stream.finish().is_err() {
        return Transferred::Aborted;
    }

    let mut echoed = Vec::with_capacity(payload.len());
    let mut ended_early = false;
    while echoed.len() < payload.len() {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => {
                echoed.extend_from_slice(chunk.copy_to_bytes(chunk.remaining()).as_ref())
            }
            // The target hung up early, or the connection went away underneath.
            Ok(None) | Err(_) => {
                ended_early = true;
                break;
            }
        }
    }

    // Checked on whatever arrived, aborted or not: bytes that reached this
    // tunnel from somewhere else are wrong however the tunnel then ended. The
    // whole echo is compared, because a relay fault that mixes buffers after
    // the first chunk leaves the first eight bytes intact.
    if echoed.len() > payload.len() || echoed[..] != payload[..echoed.len()] {
        return Transferred::CrossTalk;
    }
    if ended_early {
        return Transferred::Aborted;
    }
    Transferred::Echoed(echoed.len() as u64)
}

/// Drives one planned tunnel to whatever end it reaches.
///
/// Nothing here panics on a failure of the tunnel: a connection aborted
/// mid-transfer by a restart burst is a *result* of this run, not a fault of it,
/// and the whole point of the harness is that those happen.
async fn run_tunnel(
    mut stream: ClientStream,
    plan: shape::TunnelPlan,
    tag: u64,
    tally: Arc<Tally>,
    router: Option<(Router, quicapi::Connection)>,
) {
    let response = match timeout(RESPONSE_TIMEOUT, stream.recv_response()).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) | Err(_) => {
            tally.bump(&tally.tunnels_failed);
            return;
        }
    };

    if response.status != Status::OK {
        tally.bump(&tally.tunnels_refused);
        tally.refused(&response);
        return;
    }
    tally.bump(&tally.tunnels_opened);

    match plan.kind {
        TunnelKind::Blackhole => {
            // D49: accepted, then closed at once with nothing sent. Reading must
            // reach end of stream rather than fail.
            let mut seen = 0usize;
            loop {
                match timeout(RESPONSE_TIMEOUT, stream.recv_data()).await {
                    Ok(Ok(Some(chunk))) => seen += chunk.len(),
                    Ok(Ok(None)) => break,
                    Ok(Err(_)) | Err(_) => {
                        tally.bump(&tally.tunnels_failed);
                        return;
                    }
                }
            }
            if seen == 0 {
                tally.bump(&tally.blackholes_closed_empty);
            } else {
                tally.bump(&tally.blackholes_unexpected);
            }
        }

        TunnelKind::Udp => {
            let Some((router, quic)) = router else {
                tally.bump(&tally.tunnels_failed);
                return;
            };
            tally.bump(&tally.udp_sessions);

            let quarter = datagram::quarter_stream_id(stream.id());
            let mut inbound = router.claim(quarter);

            // A packet per kilobyte the plan asked for, capped: a UDP session in
            // this data is a handful of DNS-sized exchanges, not a transfer.
            let packets = (plan.bytes / 1024).clamp(1, 8);
            for index in 0..packets {
                let payload = [&tag.to_be_bytes()[..], &index.to_be_bytes()[..]].concat();
                if quic
                    .send_datagram(datagram::encode_udp_payload(quarter, &payload))
                    .is_err()
                {
                    break;
                }
                match timeout(Duration::from_secs(5), inbound.recv()).await {
                    Ok(Some(answer)) => {
                        // The target echoes, so the answer is the payload,
                        // tag and index both.
                        if answer[..] != payload[..] {
                            tally.bump(&tally.crosstalk);
                        } else {
                            tally.bump(&tally.udp_round_trips);
                        }
                    }
                    // A connection that went away under the session, by a
                    // restart burst or by its own planned close, is counted
                    // as a TCP transfer cut short is. Only an answer missing
                    // on a connection that is still open is lost.
                    Ok(None) | Err(_) if quic.close_reason().is_some() => {
                        tally.bump(&tally.tunnels_aborted);
                        break;
                    }
                    Ok(None) | Err(_) => {
                        tally.bump(&tally.udp_lost);
                        break;
                    }
                }
            }

            router.release(quarter);
            let _ = stream.finish();
        }

        TunnelKind::Tcp | TunnelKind::TcpLiteral => {
            match timeout(TRANSFER_TIMEOUT, run_transfer(&mut stream, plan.bytes, tag)).await {
                Ok(Transferred::Echoed(echoed)) => {
                    tally.bump(&tally.tunnels_transferred);
                    tally.bytes_echoed.fetch_add(echoed, Ordering::Relaxed);
                }
                Ok(Transferred::Aborted) => tally.bump(&tally.tunnels_aborted),
                Ok(Transferred::CrossTalk) => tally.bump(&tally.crosstalk),
                Err(_) => tally.bump(&tally.tunnels_failed),
            }
        }
    }
}

// --------------------------------------------------------------------------
// Driving one connection
// --------------------------------------------------------------------------

/// Connections still open, so a restart burst has something to abort.
type Live = Arc<Mutex<Vec<quicapi::Connection>>>;

/// The harness's own ceiling on how many connections it holds open at once.
///
/// One permit is a connection's right to exist, taken before its handshake
/// starts and given back the moment its transport is genuinely over -- the same
/// span the server holds a roster slot for, so what this counts is what the
/// server's `max_connections` counts. See [`CONNECTION_CEILING_SHARE`] for why
/// there is a ceiling at all.
#[derive(Clone)]
struct Slots {
    permits: Arc<Semaphore>,
    ceiling: usize,
}

impl Slots {
    fn new(ceiling: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(ceiling)),
            ceiling,
        }
    }

    /// Takes a slot, waiting no later than `until` for one.
    ///
    /// `None` means the harness was at its ceiling for the whole of what was
    /// left of the run window, so this connection is not opened at all. Waiting
    /// happens inside the spawned driver rather than in the arrival loop on
    /// purpose: a blocked arrival must not push every later arrival back with it
    /// and turn one congested moment into a shifted schedule.
    async fn take(
        &self,
        until: Instant,
        tally: &Tally,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        if let Ok(permit) = self.permits.clone().try_acquire_owned() {
            tally.slot_taken();
            return Some(permit);
        }

        tally.bump(&tally.arrivals_delayed);
        let waited_from = Instant::now();
        let permit = timeout(
            until.saturating_duration_since(waited_from),
            self.permits.clone().acquire_owned(),
        )
        .await
        .ok()?
        .ok()?;
        tally
            .arrival_delay_ms
            .fetch_add(waited_from.elapsed().as_millis() as u64, Ordering::Relaxed);
        tally.slot_taken();
        Some(permit)
    }
}

/// Adds every tunnel a connection will now never ask for to the skipped count.
fn skip_remaining(tally: &Tally, plan: &shape::ConnectionPlan, done: usize) {
    tally
        .tunnels_skipped
        .fetch_add((plan.tunnels.len() - done) as u64, Ordering::Relaxed);
}

/// What every connection driver shares: the server, its targets, the counters,
/// the connections a burst may abort, the slots, the run's three instants, and
/// the keep-alive an `Outlive` connection's client sends.
#[derive(Clone)]
struct Run {
    server: Arc<TestServer>,
    targets: Arc<Targets>,
    tally: Arc<Tally>,
    live: Live,
    slots: Slots,
    run_end: Instant,
    idle_release: Instant,
    outlive_release: Instant,
    keep_alive: Duration,
}

/// A client whose transport sends a keep-alive every `interval`, for a
/// connection planned to outlive the run.
///
/// [`Ending::Outlive`] is a connection still open when the server shuts down.
/// The replay's other clients use quinn's default transport, which sends no
/// keep-alive, and the lab server sends none (`keep_alive_interval = 0`), so
/// without one the server's idle timer ends the connection one lab idle
/// timeout after its last tunnel, long before the shutdown, and the log calls
/// it idle.
///
/// `tests/common` has no constructor that both takes a transport and returns
/// a failed handshake as a value, so `H3Client::connect_on`, which panics on
/// one, runs in a task of its own under the bound every handshake here has. A
/// panic or the bound is a handshake that produced no client. A handshake
/// still running at the bound is left to finish in its task, whose client then
/// closes with code 0 as it drops.
async fn connect_kept_alive(
    server: &Arc<TestServer>,
    interval: Duration,
) -> Result<H3Client, String> {
    let mut transport = quicapi::TransportConfig::default();
    transport.keep_alive_interval(Some(interval));
    let endpoint = common::client_endpoint_with_transport(&server.ca, &["h3"], transport);
    let server = server.clone();
    let handshake = tokio::spawn(async move { H3Client::connect_on(endpoint, &server).await });
    match timeout(HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(client)) => Ok(client),
        Ok(Err(_panicked)) => Err("kept-alive client: handshake failed".to_owned()),
        Err(_elapsed) => Err(format!(
            "kept-alive client: no handshake within {}s",
            HANDSHAKE_TIMEOUT.as_secs()
        )),
    }
}

async fn run_connection(run: Run, plan: shape::ConnectionPlan, connection_tag: u64) {
    let Run {
        server,
        targets,
        tally,
        live,
        slots,
        run_end,
        idle_release,
        outlive_release,
        keep_alive,
    } = run;

    // A restart burst is a client that came back: whatever it was holding is
    // gone. Aborting a predecessor here rather than at plan time is what puts a
    // transfer genuinely in flight when the abort lands. Before the slot is
    // taken, so the burst's own victim is what makes room for it.
    if plan.in_burst {
        let victim = live.lock().expect("live lock").pop();
        if let Some(victim) = victim {
            victim.close(quicapi::VarInt::from_u32(0), b"");
            tally.bump(&tally.aborted_by_burst);
        }
    }

    let Some(permit) = slots.take(run_end, &tally).await else {
        tally.bump(&tally.connections_never_started);
        skip_remaining(&tally, &plan, 0);
        return;
    };

    // Not a panic, on any path. A handshake the server refused because it was
    // full, one it evicted to make room (D76), and one whose packets never got
    // there are all outcomes a lossy run is entitled to produce. Which one it
    // was is kept, because only the last of the three is the path.
    let connected = if plan.ending == Ending::Outlive {
        connect_kept_alive(&server, keep_alive).await
    } else {
        H3Client::try_connect_within(&server, HANDSHAKE_TIMEOUT)
            .await
            .map_err(|error| {
                tally.no_client(&error);
                String::new()
            })
    };
    let mut client = match connected {
        Ok(client) => client,
        Err(kind) => {
            tally.bump(&tally.handshakes_failed);
            if !kind.is_empty() {
                tally.no_client_named(kind);
            }
            skip_remaining(&tally, &plan, 0);
            tally.slot_given_back();
            return;
        }
    };
    tally.bump(&tally.connections_started);

    let quic = client.quic.clone();
    live.lock().expect("live lock").push(quic.clone());
    let router = Router::spawn(quic.clone(), tally.clone());

    // The slot goes back when the transport is over, which is not when the
    // driver below stops using it: a connection whose plan ends in silence is
    // reclaimed by the server's idle timer long before the run's release
    // instants come round, and holding its slot until then would have the
    // harness counting connections the server has already let go of.
    tokio::spawn({
        let quic = quic.clone();
        let tally = tally.clone();
        async move {
            quic.closed().await;
            tally.slot_given_back();
            drop(permit);
        }
    });

    let mut bodies = Vec::new();
    let started = Instant::now();

    for (index, tunnel) in plan.tunnels.iter().enumerate() {
        sleep_until(started + Duration::from_millis(tunnel.at_ms)).await;

        // A connection's target slot maps straight onto the pool, without a
        // per-connection offset. Offsetting would spread the load evenly and
        // that is the wrong shape: the capture is one device's traffic, so its
        // popular targets are popular on *every* connection -- one target takes
        // a seventh of all tunnels and ten take two thirds. Spreading would
        // turn that into a flat scan and lose the per-target socket pressure
        // that goes with concentration.
        let slot = tunnel.target;
        let request = match tunnel.kind {
            TunnelKind::Udp => {
                connect_udp_request(server.addr, targets.udp[slot % targets.udp.len()])
            }
            other => common::authorized_connect(&targets.authority(other, slot), USER, PASSWORD),
        };

        tally.bump(&tally.tunnels_requested);
        let stream = match client.send.send_request(request).await {
            Ok(stream) => stream,
            // The connection is gone -- aborted by a burst, or closed under us.
            // Everything this connection had left to do goes with it, which is
            // counted rather than left as a gap between what was planned and
            // what the server saw: a burst that lands on a connection carrying
            // hundreds of tunnels takes all of them, and that is a real effect
            // worth being able to see in the numbers.
            Err(_) => {
                tally.bump(&tally.tunnels_failed);
                skip_remaining(&tally, &plan, index + 1);
                break;
            }
        };

        let tag = connection_tag
            .wrapping_mul(1_000_003)
            .wrapping_add(index as u64);
        bodies.push(tokio::spawn(run_tunnel(
            stream,
            tunnel.clone(),
            tag,
            tally.clone(),
            Some((router.clone(), quic.clone())),
        )));
    }

    // Let the transfers finish, but no longer than the connection was planned
    // to be active: a connection that ends mid-transfer is exactly what a
    // restart looks like from the server's side.
    //
    // The transfers are not cut short when the window closes, and that is a
    // decision rather than an oversight: cutting them would change what every
    // tier executes, and this run's whole premise is that the tiers differ only
    // in the path. So a connection that is still working is counted instead --
    // it goes on holding its slot while its tunnels run down their own timeouts,
    // and `overran their window` is what says how far a path pushed one past the
    // lifetime it was planned for.
    let deadline = started + Duration::from_millis(plan.active_ms);
    let finished = timeout(
        deadline.saturating_duration_since(Instant::now()),
        join_all(bodies, false),
    )
    .await;
    if finished.is_err() {
        tally.bump(&tally.connections_overrunning);
    }

    // The connection is no longer a candidate for a burst to abort.
    {
        let mut held = live.lock().expect("live lock");
        if let Some(position) = held
            .iter()
            .position(|other| other.stable_id() == quic.stable_id())
        {
            held.remove(position);
        }
    }

    match plan.ending {
        Ending::PeerClose => {
            quic.close(quicapi::VarInt::from_u32(0), b"");
            tally.bump(&tally.ended_peer_close);
        }
        Ending::ProtocolViolation => {
            // H3_GENERAL_PROTOCOL_ERROR: what a client sends when it decides the
            // server broke the protocol. The reason is left empty, so the
            // server's log line names the code and nothing this test invented.
            quic.close(quicapi::VarInt::from_u32(0x101), b"");
            tally.bump(&tally.ended_violation);
        }
        Ending::Idle => {
            // Say nothing at all and hold the connection open: the server's idle
            // timer is what ends it, which is how a client that switched
            // networks or exited leaves.
            tally.bump(&tally.ended_idle);
            sleep_until(idle_release).await;
        }
        Ending::Outlive => {
            // Held open by its keep-alive until the server's shutdown ends it.
            tally.bump(&tally.ended_outlive);
            sleep_until(outlive_release).await;
            if quic.close_reason().is_none() {
                tally.bump(&tally.outlived);
            }
        }
    }

    // Letting go of the client is not a neutral act. Dropping an `H3Client`
    // closes its connection with code 0, so the server sees a peer close. A
    // client that has merely gone quiet sends no such thing; it stops sending,
    // and nothing else.
    //
    // On a path with a round trip the release instants above can come while
    // the connection still works.
    //
    // So the client is handed to a task that lets go of it only once the
    // connection is genuinely over, however it ends -- the close above, the
    // server's idle timer, or the server's shutdown at the end of the run. For
    // the two endings that close explicitly this resolves at once and nothing
    // changes. The endpoint goes with it, which is also why a quiet client keeps
    // its socket for as long as production's would.
    if plan.ending != Ending::Outlive && quic.close_reason().is_none() {
        tally.bump(&tally.handed_over_live);
    }
    tokio::spawn(async move {
        quic.closed().await;
        drop(client);
    });
}

/// Awaits every handle in order, so all of them are finished before the caller
/// moves on: `futures::future::join_all` without the dependency.
///
/// With `resume_panics`, a task's panic is resumed here. tokio catches a panic
/// inside a spawned task and leaves it in the `JoinHandle`, so without this the
/// only trace is a message on stderr and a run that quietly did less than it
/// planned, which is indistinguishable from a finding. The connection drivers
/// are joined that way. The tunnel bodies are not: they are supposed to be
/// torn down mid-flight.
async fn join_all(handles: Vec<tokio::task::JoinHandle<()>>, resume_panics: bool) {
    for handle in handles {
        if let Err(error) = handle.await
            && resume_panics
            && let Ok(panic) = error.try_into_panic()
        {
            std::panic::resume_unwind(panic);
        }
    }
}

// --------------------------------------------------------------------------
// Reading the lab's own log
// --------------------------------------------------------------------------

/// What the server said about itself, read back off its own log lines.
///
/// The same lines production writes, read the same way: this is a Rust-side
/// summary for the assertions, and the log is written out whole so
/// `shape_extract.py` can build a full profile from it and put that beside the
/// production one.
#[derive(Default, Debug)]
struct LabLog {
    established: u64,
    closed: u64,
    by_reason: HashMap<String, u64>,
    /// The peer's application closes with H3_GENERAL_PROTOCOL_ERROR: the ones
    /// the plan injects.
    violations: u64,
    /// Closes this server decided on: a protocol violation it detected, or the
    /// authentication budget. The only kind that would be news.
    server_decided: Vec<String>,
    /// Closes the peer decided on with some code the plan never sends.
    unexpected_peer_codes: Vec<String>,
    /// Everything else the transport reported, counted by text.
    ///
    /// A stateless reset lands here, and one shows up every few hundred
    /// connections: the replay opens a client endpoint per connection and lets
    /// it go when the connection ends, so an ephemeral port comes back round to
    /// a fresh endpoint that answers a straggling packet the way RFC 9000 §10.3
    /// says an endpoint with no matching connection should. It is the harness's
    /// churn, not the server's doing, so the run lets it pass. Every other text
    /// here fails the run ([`Self::transport_endings_that_are_news`]).
    transport_endings: BTreeMap<String, u64>,
    tunnels: u64,
    dropped_datagrams: u64,
    lost_packets: u64,
    sent_packets: u64,

    /// The round trip the server itself measured, one sample per closing line.
    ///
    /// This is the check on the injection, and the reason it is collected at
    /// all: the shaping is done by the kernel, outside this process, on a device
    /// the harness cannot see the state of once the run is under way. What it
    /// *can* see is that the server's own smoothed round trip came out where the
    /// qdisc was told to put it. On loopback these are zero; if they are still
    /// zero with netem installed, the run measured nothing and says so.
    rtt_ms: Vec<u64>,
    /// The path MTU each connection settled on.
    mtu: Vec<u64>,
    /// How often quinn's black-hole detector fired, summed over connections.
    ///
    /// The path this harness builds has no black hole -- `lo` carries 1500 and
    /// the server probes to 1464 -- so on a lossy run this is the D81 question
    /// asked directly: does loss alone make the detector give up an MTU that was
    /// never actually unreachable?
    mtu_black_holes: u64,
    /// Connections that saw at least one, so the sum is readable.
    connections_with_black_holes: u64,
}

impl LabLog {
    /// Takes the per-connection totals off a closing line of either kind.
    fn absorb(&mut self, line: &str) {
        self.closed += 1;
        self.tunnels += number(line, "tunnels");
        self.dropped_datagrams += number(line, "dropped_datagrams");
        self.lost_packets += number(line, "lost_packets");
        self.sent_packets += number(line, "sent_packets");
        self.rtt_ms.push(number(line, "rtt_ms"));
        self.mtu.push(number(line, "mtu"));
        let black_holes = number(line, "mtu_black_holes");
        self.mtu_black_holes += black_holes;
        if black_holes > 0 {
            self.connections_with_black_holes += 1;
        }
    }

    /// The transport endings that neither end of a replay should cause: every
    /// one but the stateless reset [`Self::transport_endings`] explains.
    ///
    /// `aborted by peer: ...` is the client's QUIC stack closing because it
    /// found fault with the server, and a transport error the server raised
    /// itself is its QUIC stack finding fault with the client. Either is the
    /// news this run exists to catch.
    fn transport_endings_that_are_news(&self) -> Vec<String> {
        self.transport_endings
            .keys()
            .filter(|ending| ending.as_str() != "reset by peer")
            .cloned()
            .collect()
    }

    /// The middle of a set of samples, or zero if there are none.
    fn median(samples: &[u64]) -> u64 {
        if samples.is_empty() {
            return 0;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        sorted[sorted.len() / 2]
    }
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!(" {key}=");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    Some(rest.split(' ').next().unwrap_or(rest))
}

fn number(line: &str, key: &str) -> u64 {
    field(line, key)
        .and_then(|value| value.trim_matches('"').parse().ok())
        .unwrap_or(0)
}

fn read_log(text: &str) -> LabLog {
    let mut log = LabLog::default();

    for line in text.lines() {
        if line.contains("connection established") {
            log.established += 1;
        } else if line.contains("connection closed with error") {
            log.absorb(line);

            let error = line
                .split(" error=")
                .nth(1)
                .map(|rest| rest.split(" rtt_ms=").next().unwrap_or(rest).to_owned())
                .unwrap_or_default();
            // Which end decided this, and on what. The cases are kept apart
            // because only a close this server decided on is ever its fault.
            // That is tested first: such a close may carry
            // H3_GENERAL_PROTOCOL_ERROR too, and it must not be counted with
            // the closes the plan injects, which are the peer's application
            // close with exactly that code.
            if error.starts_with("closed by this server:") {
                log.server_decided.push(error);
            } else if error == "ApplicationClose: H3_GENERAL_PROTOCOL_ERROR" {
                log.violations += 1;
            } else if error.starts_with("ApplicationClose:") {
                log.unexpected_peer_codes.push(error);
            } else {
                *log.transport_endings.entry(error).or_default() += 1;
            }
        } else if line.contains("connection closed") {
            log.absorb(line);
            let reason = field(line, "reason")
                .unwrap_or("?")
                .trim_matches('"')
                .to_owned();
            *log.by_reason.entry(reason).or_default() += 1;
        }
    }

    log
}

/// Closing lines in the shape `src/quic/close.rs` writes them, one per bucket
/// `read_log` files them in. The addresses are documentation ones.
const CLOSING_LINES: &str = "\
2026-12-05T10:00:01.000000Z  INFO volto::quic::close: connection closed log_id=\"8ro19wv6\" remote=192.0.2.1:51001 remote_now=192.0.2.1:51001 reason=\"idle\" rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=3 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:02.000000Z  INFO volto::quic::close: connection closed log_id=\"8ro19wv6\" remote=192.0.2.2:40002 remote_now=192.0.2.2:40002 reason=\"grace_expired\" rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=1 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:03.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.3:40003 remote_now=192.0.2.3:40003 error=closed by this server: H3_FRAME_UNEXPECTED: a frame a request stream may not carry rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:04.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.4:40004 remote_now=192.0.2.4:40004 error=ApplicationClose: H3_GENERAL_PROTOCOL_ERROR rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:05.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.5:40005 remote_now=192.0.2.5:40005 error=ApplicationClose: H3_REQUEST_CANCELLED rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:06.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.6:40006 remote_now=192.0.2.6:40006 error=reset by peer rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:07.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.7:40007 remote_now=192.0.2.7:40007 error=aborted by peer: received more data than permitted in advertised data limits rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
";

/// Each closing line lands in its own bucket, and only the stateless reset
/// is a transport ending the run lets pass.
#[test]
fn read_log_files_each_closing_line_by_who_decided_it() {
    let log = read_log(CLOSING_LINES);

    assert_eq!(log.closed, 7);
    assert_eq!(log.tunnels, 4);
    let mut reasons: Vec<_> = log.by_reason.iter().collect();
    reasons.sort();
    assert_eq!(
        reasons,
        [(&"grace_expired".to_owned(), &1), (&"idle".to_owned(), &1)]
    );
    assert_eq!(
        log.server_decided,
        ["closed by this server: H3_FRAME_UNEXPECTED: a frame a request stream may not carry"]
    );
    assert_eq!(log.violations, 1);
    assert_eq!(
        log.unexpected_peer_codes,
        ["ApplicationClose: H3_REQUEST_CANCELLED"]
    );
    assert_eq!(
        log.transport_endings.keys().collect::<Vec<_>>(),
        [
            "aborted by peer: received more data than permitted in advertised data limits",
            "reset by peer"
        ]
    );
    assert_eq!(
        log.transport_endings_that_are_news(),
        ["aborted by peer: received more data than permitted in advertised data limits"]
    );
}

/// `shape_extract.py` still reads the log lines the server writes now.
///
/// `tests/replay/shape_extract_test.py` holds the fixture lines and the checks.
/// It is run from here so that `cargo test`, locally and in CI, runs it. `-I`
/// keeps the environment and the working directory out of the interpreter's
/// import path, and `-B` writes no bytecode into the checkout. When no
/// `python3` is on `PATH` the test is skipped with the reason printed, except
/// under CI (the `CI` variable set), where the run must have it and the test
/// fails.
#[test]
fn the_shape_extractor_reads_the_current_log_lines() {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/replay/shape_extract_test.py"
    );
    let output = match std::process::Command::new("python3")
        .args(["-I", "-B", script])
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                std::env::var_os("CI").is_none(),
                "no python3 on PATH to run {script}, and CI must run it"
            );
            eprintln!("skipped: no python3 on PATH to run {script}");
            return;
        }
        Err(error) => panic!("python3 must be runnable: {error}"),
    };
    assert!(
        output.status.success(),
        "{script} failed with {}:\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// --------------------------------------------------------------------------
// The run
// --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[ignore = "replay: minutes of shaped load; run it with --release --nocapture"]
async fn production_shapes_are_replayed() {
    let settings = Settings::from_env();

    let text = std::fs::read_to_string(&settings.profile).unwrap_or_else(|error| {
        panic!(
            "the shape profile {} must be readable: {error}",
            settings.profile
        )
    });
    let profile = Json::parse(&text).expect("the shape profile must be valid JSON");

    let scaling = shape::Scaling {
        wall_seconds: settings.wall_seconds,
        compression: settings.compression,
        // The idle timeout that was in force when the capture was taken. The
        // server configures 60 seconds and both captured hosts run that
        // default, but RFC 9000 §10.1 makes the effective value the smaller of
        // the two advertisements and the client advertises 30 -- so 30 is what
        // an idle-ended connection in the capture actually waited out. See
        // `DEFAULT_MAX_IDLE_TIMEOUT` in `src/config/mod.rs`.
        production_idle_seconds: 30,
        max_transfer: settings.max_transfer,
        max_tunnels: settings.max_tunnels,
        // Three quarters of the idle timeout: far enough under it that a gap
        // planned to the millisecond cannot become a timeout in practice.
        max_gap_ms: (settings.idle_seconds * 1000) * 3 / 4,
    };
    let plan = shape::plan(&profile, scaling, settings.seed);

    let buffer = SharedBuffer::shared("info");
    let server = Arc::new(TestServer::start_with(&settings.config()).await);

    // After the server has a port and before any client has used it. The guard
    // is held for the whole run and takes the qdisc tree down with it, including
    // on the way out of a panic.
    let shaper = settings
        .netem
        .clone()
        .map(|spec| netem::Shaper::install(spec, server.addr.port()));

    let targets = Arc::new(Targets::spawn(settings.targets).await);
    let tally = Arc::new(Tally::default());
    let live: Live = Arc::new(Mutex::new(Vec::new()));
    let slots =
        Slots::new(LAB_MAX_CONNECTIONS * CONNECTION_CEILING_SHARE.0 / CONNECTION_CEILING_SHARE.1);

    let planned_tunnels: usize = plan.connections.iter().map(|c| c.tunnels.len()).sum();
    println!(
        "\n--- replay plan ---\n\
         profile               {}\n\
         seed                  {}\n\
         wall seconds          {}\n\
         compression           {:.0}x  ({:.2} production hours in {} seconds)\n\
         lab idle timeout      {}s = {:.0} production-seconds against production's {}s,\n\
         \x20                     so an idle-ended connection holds its slot {:.0}x too long\n\
         \x20                     and measured lifetime and concurrency read high by about that\n\
         connections planned   {}\n\
         tunnels planned       {}\n\
         lab targets           {} TCP, {} UDP\n\
         harness ceiling       {} connections at once, against the server's own {}\n\
         from joint table      {} of {} connections\n\
         capped tunnel counts  {}\n\
         capped transfers      {}\n\
         collapsed spacings    {}\n\
         shortened gaps        {}  (a silence the lab idle timer would have ended)\n\
         shortened tails       {}  (the same, after a connection's last tunnel)\n\
         tunnels past window   {}\n",
        settings.profile,
        settings.seed,
        settings.wall_seconds,
        settings.compression,
        settings.wall_seconds as f64 * settings.compression / 3600.0,
        settings.wall_seconds,
        settings.idle_seconds,
        settings.idle_seconds as f64 * settings.compression,
        scaling.production_idle_seconds,
        settings.idle_seconds as f64 * settings.compression
            / scaling.production_idle_seconds as f64,
        plan.connections.len(),
        planned_tunnels,
        targets.echo.len(),
        targets.udp.len(),
        slots.ceiling,
        LAB_MAX_CONNECTIONS,
        plan.compromises.from_joint_table,
        plan.connections.len(),
        plan.compromises.tunnel_counts_capped,
        plan.compromises.transfers_capped,
        plan.compromises.spacings_collapsed,
        plan.compromises.gaps_shortened,
        plan.compromises.active_windows_shortened,
        plan.compromises.tunnels_past_window,
    );

    match &shaper {
        None => println!(
            "--- path ---\n\
             loopback, unshaped. Sub-millisecond round trip, no loss: the\n\
             loss-driven half of the server is not under test in this run.\n"
        ),
        Some(shaper) => {
            let spec = shaper.spec();
            println!(
                "--- path ---\n\
                 spec                  {}\n\
                 round trip            {:.0} ms  ({:.0} up + {:.0} down, jitter {:.0} ms each)\n\
                 loss                  {}% up, {}% down  (independent per packet)\n\
                 rate                  {} up, {} down\n\
                 device MTU            {}   (the server probes up to mtu_upper_bound)\n\
                 netem backlog         {} packets each way\n",
                spec.name,
                spec.round_trip_ms(),
                spec.up.delay_ms,
                spec.down.delay_ms,
                spec.up.jitter_ms,
                spec.up.loss_percent,
                spec.down.loss_percent,
                spec.up.rate,
                spec.down.rate,
                spec.mtu,
                spec.limit,
            );
        }
    }

    let start = Instant::now();
    let run_end = start + Duration::from_secs(settings.wall_seconds);
    let idle_release = run_end + Duration::from_secs(settings.idle_seconds + 3);
    let outlive_release = idle_release + Duration::from_secs(5);

    let run = Run {
        server: server.clone(),
        targets: targets.clone(),
        tally: tally.clone(),
        live: live.clone(),
        slots: slots.clone(),
        run_end,
        idle_release,
        outlive_release,
        // A third of the lab idle timeout, so two keep-alives can go missing
        // before the server's timer fires.
        keep_alive: Duration::from_millis(settings.idle_seconds * 1000 / 3),
    };
    let mut drivers = Vec::with_capacity(plan.connections.len());
    for (index, connection) in plan.connections.into_iter().enumerate() {
        sleep_until(start + Duration::from_millis(connection.start_ms)).await;
        drivers.push(tokio::spawn(run_connection(
            run.clone(),
            connection,
            index as u64,
        )));
    }
    drop(run);

    // Every driver returns once its connection has ended the way its plan said,
    // which for an idle ending is after the server's timer has had time to fire.
    join_all(drivers, true).await;

    // Nothing is left driving. Wait one lab idle timeout and a second more
    // past the last driver, or to `outlive_release` if that is later, so the
    // server's idle timer has ended every connection whose plan ends in
    // silence and the last closing lines are written. What is open then is the
    // `Outlive` connections, which their keep-alive holds. Then take the server
    // down. A connection still open is logged with `reason="drained"` when its
    // drain completes inside the grace, and with `reason="grace_expired"` when
    // the grace runs out first; an `Outlive` connection has no tunnel left, so
    // its drain completes.
    let settled = Instant::now() + Duration::from_secs(settings.idle_seconds + 1);
    sleep_until(outlive_release.max(settled)).await;
    let mut server =
        Arc::try_unwrap(server).unwrap_or_else(|_| panic!("the server outlived every driver"));
    server.shutdown();
    server.wait_until_stopped(Duration::from_secs(30)).await;

    let log = buffer.contents();
    std::fs::write(&settings.log_path, &log).expect("write the server log");
    let summary = read_log(&log);

    let elapsed = start.elapsed();
    println!(
        "--- client side ---\n\
         wall clock            {:.1}s\n\
         connections started   {} ({} handshakes produced no client)\n\
         no client, by ending  {:?}\n\
         peak connections      {} at once, against a ceiling of {} and the server's {}\n\
         arrivals that waited  {} for a slot ({} ms in total)\n\
         never started         {}  (at the ceiling for the rest of the window)\n\
         overran their window  {}  (still working when their planned active window\n\
         \x20                     closed, so they held their slot past it)\n\
         endings driven        idle {}, peer_close {}, protocol_violation {}, outlive {}\n\
         outlived the run      {}  (outlive connections still open at the shutdown)\n\
         burst aborts          {}\n\
         still live at hand-off {}  (kept until the connection ended, never dropped live)\n\
         tunnels requested     {} ({} never asked for: the connection went first)\n\
         tunnels opened (200)  {}\n\
         tunnels refused       {} {:?}\n\
         tunnels failed        {}\n\
         transfers aborted     {}  (the connection closed under one: a restart burst, or its own\n\
         \x20                     planned close while a transfer or a UDP exchange ran)\n\
         transfers completed   {} ({} bytes echoed)\n\
         blackholes            {} closed empty, {} carried data\n\
         udp sessions          {} ({} round trips, {} lost, {} late answers)\n\
         cross-talk            {}\n",
        elapsed.as_secs_f64(),
        tally.connections_started.load(Ordering::Relaxed),
        tally.handshakes_failed.load(Ordering::Relaxed),
        tally.handshake_endings.lock().expect("handshake lock"),
        tally.live_peak.load(Ordering::Relaxed),
        slots.ceiling,
        LAB_MAX_CONNECTIONS,
        tally.arrivals_delayed.load(Ordering::Relaxed),
        tally.arrival_delay_ms.load(Ordering::Relaxed),
        tally.connections_never_started.load(Ordering::Relaxed),
        tally.connections_overrunning.load(Ordering::Relaxed),
        tally.ended_idle.load(Ordering::Relaxed),
        tally.ended_peer_close.load(Ordering::Relaxed),
        tally.ended_violation.load(Ordering::Relaxed),
        tally.ended_outlive.load(Ordering::Relaxed),
        tally.outlived.load(Ordering::Relaxed),
        tally.aborted_by_burst.load(Ordering::Relaxed),
        tally.handed_over_live.load(Ordering::Relaxed),
        tally.tunnels_requested.load(Ordering::Relaxed),
        tally.tunnels_skipped.load(Ordering::Relaxed),
        tally.tunnels_opened.load(Ordering::Relaxed),
        tally.tunnels_refused.load(Ordering::Relaxed),
        tally.refusals.lock().expect("refusal lock"),
        tally.tunnels_failed.load(Ordering::Relaxed),
        tally.tunnels_aborted.load(Ordering::Relaxed),
        tally.tunnels_transferred.load(Ordering::Relaxed),
        tally.bytes_echoed.load(Ordering::Relaxed),
        tally.blackholes_closed_empty.load(Ordering::Relaxed),
        tally.blackholes_unexpected.load(Ordering::Relaxed),
        tally.udp_sessions.load(Ordering::Relaxed),
        tally.udp_round_trips.load(Ordering::Relaxed),
        tally.udp_lost.load(Ordering::Relaxed),
        tally.udp_late.load(Ordering::Relaxed),
        tally.crosstalk.load(Ordering::Relaxed),
    );

    let mut reasons: Vec<_> = summary.by_reason.iter().collect();
    reasons.sort();
    println!(
        "--- server side, off its own log ---\n\
         established           {}\n\
         closed                {}\n\
         close reasons         {:?}\n\
         protocol violations   {}  ({:.4} per 1000 connections, {:.4} per 1000 tunnels)\n\
         decided by the server {} {:?}\n\
         unexpected peer codes {} {:?}\n\
         transport endings     {:?}\n\
         tunnels reported      {}\n\
         dropped datagrams     {}\n\
         packets               {} sent, {} lost\n\
         log written to        {}\n",
        summary.established,
        summary.closed,
        reasons,
        summary.violations,
        1000.0 * summary.violations as f64 / summary.established.max(1) as f64,
        1000.0 * summary.violations as f64 / summary.tunnels.max(1) as f64,
        summary.server_decided.len(),
        summary.server_decided,
        summary.unexpected_peer_codes.len(),
        summary.unexpected_peer_codes,
        summary.transport_endings,
        summary.tunnels,
        summary.dropped_datagrams,
        summary.sent_packets,
        summary.lost_packets,
        settings.log_path.display(),
    );

    // What the path actually did, from both ends of it: the qdisc's own
    // counters, and the numbers the server independently arrived at. They are
    // printed together because either alone is easy to misread -- the qdisc
    // counts what it was handed, the server counts what it concluded, and the
    // two agreeing is the evidence that the run was shaped at all.
    let median_rtt = LabLog::median(&summary.rtt_ms);
    let median_mtu = LabLog::median(&summary.mtu);
    let loss_permille = 1000.0 * summary.lost_packets as f64 / summary.sent_packets.max(1) as f64;
    println!(
        "--- path, as measured ---\n\
         server's own rtt      {} ms median over {} closes\n\
         server's own loss     {:.3} per 1000 packets sent  ({} of {})\n\
         path mtu settled at   {} median\n\
         mtu black holes       {} over {} connections\n",
        median_rtt,
        summary.rtt_ms.len(),
        loss_permille,
        summary.lost_packets,
        summary.sent_packets,
        median_mtu,
        summary.mtu_black_holes,
        summary.connections_with_black_holes,
    );

    if let Some(shaper) = &shaper {
        let (up, down) = shaper.counters();

        // The independent measurement of the downlink, and the one to quote: the
        // server counted what it sent and the kernel counted what came out the
        // far side, with nothing in common between the two counters. The qdisc's
        // own two numbers are in different units and cannot be divided -- see
        // `netem::Counters` -- so they are printed as what they are.
        let downlink_lost = summary.sent_packets.saturating_sub(down.delivered);
        let downlink_loss = 100.0 * downlink_lost as f64 / summary.sent_packets.max(1) as f64;
        let batch = if down.loss_draws == 0 {
            0.0
        } else {
            downlink_lost as f64 / down.loss_draws as f64
        };

        println!(
            "--- path, as the qdisc saw it ---\n\
             client to server      {} datagrams delivered, {} loss draws\n\
             server to client      {} datagrams delivered, {} loss draws\n\
             downlink loss         {:.2}% against {}% asked\n\
             \x20                     ({} sent by the server, {} never delivered;\n\
             \x20                      a draw took {:.2} datagrams, which is the GSO batch)\n",
            up.delivered,
            up.loss_draws,
            down.delivered,
            down.loss_draws,
            downlink_loss,
            shaper.spec().down.loss_percent,
            summary.sent_packets,
            downlink_lost,
            batch,
        );

        // The whole run is worthless if the shaping was not live, and a qdisc
        // that failed to attach fails silently as far as the sockets on it are
        // concerned. So the run refuses to report a finding it cannot stand
        // behind: the server must independently have measured a round trip in
        // the neighbourhood of the one that was asked for, and the qdisc must
        // have carried the traffic. Half the configured round trip is the
        // threshold, which no loopback run has ever come near.
        let floor = (shaper.spec().round_trip_ms() / 2.0) as u64;
        assert!(
            median_rtt >= floor,
            "netem was installed but the server measured a {median_rtt} ms median \
             round trip, under the {floor} ms this run needs to be believable. \
             The shaping did not reach the connection: nothing in this run is \
             evidence about a lossy path."
        );
        assert!(
            up.delivered > 0 && down.delivered > 0,
            "netem was installed but carried no packets ({up:?} up, {down:?} down): \
             the filters did not match the connection's four-tuple."
        );

        // Delay and delivery do not show that the loss was applied: a qdisc
        // built without its `loss` argument still delays and delivers. A tier
        // that asks for loss has to show netem deleting something. The loss
        // model draws once per packet the qdisc holds, and one packet can be a
        // whole GSO batch (see `netem::Counters`), so the deletions to expect
        // are counted in batches. Taking every batch as 128 segments, twice the
        // UDP GSO limit Linux long had, underestimates them. Below 20 expected
        // deletions a run may lose nothing by chance, and the check is skipped
        // there rather than made flaky.
        let asked = shaper.spec().down.loss_percent;
        let expected_deletions = summary.sent_packets as f64 / 128.0 * asked / 100.0;
        if expected_deletions >= 20.0 {
            assert!(
                down.loss_draws > 0,
                "netem was asked for {asked}% downlink loss and deleted nothing over \
                 {} datagrams the server sent: this run carried no loss, and its \
                 results are loopback results under a lossy heading.",
                summary.sent_packets
            );
        }
    }

    // The assertions a replay is uniquely able to make. Everything above is a
    // measurement and is printed rather than asserted; these are about the
    // server having done something wrong under a load nothing else produces.
    //
    // Which end decided a close is the whole distinction here. A close this
    // server decided on -- a protocol violation it detected in the client, or
    // the authentication budget -- is news, because this client commits neither
    // offence. A close the *peer* decided on with a code the plan never sends
    // would be the harness lying about what it drove. A transport ending is
    // news unless it is the stateless reset the harness's own churn causes:
    // see `LabLog::transport_endings`.
    //
    // The floor under all three comes first, and it is here for the reason
    // `it_log_lines` and `it_clock` keep theirs: everything below is satisfied
    // by a `LabLog::default()`, so a log scan that has gone blind reports that
    // the server did nothing wrong while measuring nothing at all. `read_log`
    // recognises a line by three free-text substrings and `number` answers zero
    // for a field it cannot find, so a reworded message or a changed field
    // syntax is enough to empty it -- and `it_log_lines` does not notice,
    // which is keyed by `log_id`.
    assert!(
        summary.established > 0 && summary.closed > 0,
        "the scan of {} found {} established and {} closed connections, which \
         cannot be true of a run whose clients started {} handshakes: the \
         reader is broken, not the run clean",
        settings.log_path.display(),
        summary.established,
        summary.closed,
        tally.connections_started.load(Ordering::Relaxed),
    );
    assert_eq!(
        summary.server_decided,
        Vec::<String>::new(),
        "the server decided to close connections, having found fault with a \
         client that committed none"
    );
    assert_eq!(
        summary.unexpected_peer_codes,
        Vec::<String>::new(),
        "a connection was closed with an application code this run never sends"
    );
    assert_eq!(
        summary.transport_endings_that_are_news(),
        Vec::<String>::new(),
        "a connection ended on a transport error one of its two ends found in the \
         other, which neither end of this run should give cause for"
    );
    // Inbound datagram drops. A shaped lab reproduces them, and the shape is
    // precise enough to bound.
    // A CONNECT-UDP session here sends its next packet only once the last one
    // has been answered, and gives up on the first answer that does not come
    // back -- so a session gets at most one packet away after the server's own
    // `udp_session_timeout` has reclaimed it, and at most one of its datagrams
    // can arrive at a Quarter Stream ID nothing claims any more. One drop per
    // session is therefore the whole of what a path can cause. A routing fault
    // that drops datagrams in proportion to the datagrams sent rather than to
    // the sessions opened stays caught. A Quarter-Stream-ID mix-up in the
    // server's answers is the cross-talk check's to catch, below.
    //
    // The relaxation is the shaping and nothing else: an unshaped run is still
    // held to zero, and to no lost answer, since loopback loses none.
    let udp_sessions = tally.udp_sessions.load(Ordering::Relaxed);
    match &shaper {
        None => assert_eq!(
            summary.dropped_datagrams, 0,
            "the server dropped inbound datagrams instead of delivering them, \
             on a path that cannot lose one"
        ),
        Some(_) => assert!(
            summary.dropped_datagrams <= udp_sessions,
            "the server dropped {} inbound datagrams over {udp_sessions} \
             CONNECT-UDP sessions. A lossy path can cost each session one -- the \
             packet it sends after its answer was lost and the session timed out \
             -- and no more, so this is a routing fault rather than the path.",
            summary.dropped_datagrams,
        ),
    }
    if shaper.is_none() {
        assert_eq!(
            tally.udp_lost.load(Ordering::Relaxed),
            0,
            "a CONNECT-UDP session waited out an answer that never came, on a path \
             that cannot lose one"
        );
        // Every connection planned to outlive the run and still open at its
        // end is the server's to end, and only those: the settle wait above
        // has let every other one go.
        assert_eq!(
            summary.by_reason.get("drained").copied().unwrap_or(0),
            tally.outlived.load(Ordering::Relaxed),
            "the shutdown drained other connections than the {} the plan left open \
             ({} planned to outlive the run)",
            tally.outlived.load(Ordering::Relaxed),
            tally.ended_outlive.load(Ordering::Relaxed),
        );
    }
    // Both a tunnel handed another tunnel's bytes and an answer under an id no
    // session of its connection claimed (`Router::route`).
    assert_eq!(
        tally.crosstalk.load(Ordering::Relaxed),
        0,
        "a tunnel was handed another tunnel's data, or an answer arrived under a \
         Quarter Stream ID no session of its connection claimed"
    );
}
