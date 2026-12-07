//! The replay's drivers: the counters, the per-connection datagram router,
//! the targets, and the tasks that drive one tunnel and one connection.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{Instant, sleep_until, timeout};
use volto::datagram;
use volto::h3api::{Request, Status};
use volto::quicapi;

use crate::common::h3client::NoClient;
use crate::common::{
    self, ClientStream, H3Client, TestServer, basic_credentials, spawn_echo_target,
    spawn_udp_echo_target,
};
use crate::shape::{self, Ending, TunnelKind};
use crate::{CHUNK, HANDSHAKE_TIMEOUT, PASSWORD, RESPONSE_TIMEOUT, TRANSFER_TIMEOUT, USER};

// --------------------------------------------------------------------------
// Counters
// --------------------------------------------------------------------------

#[derive(Default)]
pub(crate) struct Tally {
    pub(crate) connections_started: AtomicU64,
    pub(crate) handshakes_failed: AtomicU64,

    /// Connections that never got a slot under the harness's own ceiling.
    ///
    /// Zero on any path that can execute the plan. Non-zero means the run
    /// stopped short of [`CONNECTION_CEILING_SHARE`] of the server's cap, and
    /// so that this tier's connection count is short by the harness's doing and
    /// not the server's. See [`Slots`].
    pub(crate) connections_never_started: AtomicU64,
    /// Arrivals that had to wait for one, and how long they waited in total.
    pub(crate) arrivals_delayed: AtomicU64,
    pub(crate) arrival_delay_ms: AtomicU64,

    /// Connections holding a slot right now, and the most there have ever been.
    ///
    /// The peak is the number that says whether a run came anywhere near the
    /// server's admission control, and it is the honest measure of the
    /// concurrency a path produced: it counts a connection from the moment its
    /// handshake starts to the moment the transport is genuinely over, which is
    /// exactly the span the server holds a roster slot for.
    live_now: AtomicU64,
    pub(crate) live_peak: AtomicU64,

    /// Connections still working when their planned active window closed.
    ///
    /// The plan gives every connection a working phase and the driver waits out
    /// exactly that; on loopback the tunnels are long finished by the end of it.
    /// Under loss they are not, and the connection goes on holding its slot
    /// while its transfers run down their own timeouts. Counted rather than cut
    /// short: cutting would change what every tier executes, and the point of
    /// the number is to say how far a path pushed a connection past the
    /// lifetime it was planned for.
    pub(crate) connections_overrunning: AtomicU64,

    pub(crate) ended_idle: AtomicU64,
    pub(crate) ended_peer_close: AtomicU64,
    pub(crate) ended_violation: AtomicU64,
    pub(crate) ended_outlive: AtomicU64,
    /// `Outlive` connections still open when their plan ran out, which the
    /// server's shutdown then ends. An unshaped run asserts that the log calls
    /// exactly this many `drained`.
    pub(crate) outlived: AtomicU64,
    pub(crate) aborted_by_burst: AtomicU64,

    /// Connections whose transport was still live when their plan ran out,
    /// `Outlive` ones apart: those are kept open on purpose, and counted in
    /// `outlived`.
    ///
    /// Zero on loopback, where a connection has always finished and idled out
    /// before the run's release instants come round. Non-zero once the path has
    /// a round trip in it, which is what makes it worth counting: it is the
    /// population that must not be dropped outright, and the size of the
    /// difference between the two kinds of path.
    pub(crate) handed_over_live: AtomicU64,

    pub(crate) tunnels_requested: AtomicU64,
    pub(crate) tunnels_skipped: AtomicU64,
    pub(crate) tunnels_opened: AtomicU64,
    pub(crate) tunnels_refused: AtomicU64,
    pub(crate) tunnels_failed: AtomicU64,
    pub(crate) tunnels_aborted: AtomicU64,
    pub(crate) tunnels_transferred: AtomicU64,
    pub(crate) blackholes_closed_empty: AtomicU64,
    pub(crate) blackholes_unexpected: AtomicU64,
    pub(crate) udp_sessions: AtomicU64,
    pub(crate) udp_round_trips: AtomicU64,
    pub(crate) udp_lost: AtomicU64,
    /// Answers for a session that had already been released. See [`Router`].
    pub(crate) udp_late: AtomicU64,
    pub(crate) crosstalk: AtomicU64,
    pub(crate) bytes_echoed: AtomicU64,

    /// How the refusals were spelled, and how many of each.
    ///
    /// Status plus the RFC 9209 `Proxy-Status` reason, because a bare count of
    /// refusals is not usable: production refuses tunnels too -- a name its
    /// resolver will not answer, a port its policy denies -- and a refusal is
    /// only news once it is clear which refusal it is and whether the lab
    /// produced a kind production does not.
    pub(crate) refusals: Mutex<BTreeMap<String, u64>>,

    /// How the handshakes that produced no client ended, and how many of each.
    ///
    /// The same reasoning as `refusals`, one layer down. A bare count would say
    /// nothing: a handshake the *server* refused because it was full, one it
    /// evicted to make room, and one whose packets simply never arrived are
    /// three different findings, and only the last is the path. So each is named
    /// by what ended it.
    pub(crate) handshake_endings: Mutex<BTreeMap<String, u64>>,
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
/// by Quarter Stream ID, exactly as the server's own `route_datagrams` does.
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
pub(crate) struct Targets {
    pub(crate) echo: Vec<SocketAddr>,
    pub(crate) udp: Vec<SocketAddr>,
}

impl Targets {
    pub(crate) async fn spawn(count: usize) -> Self {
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
pub(crate) type Live = Arc<Mutex<Vec<quicapi::Connection>>>;

/// The harness's own ceiling on how many connections it holds open at once.
///
/// One permit is a connection's right to exist, taken before its handshake
/// starts and given back the moment its transport is genuinely over -- the same
/// span the server holds a roster slot for, so what this counts is what the
/// server's `max_connections` counts. See [`CONNECTION_CEILING_SHARE`] for why
/// there is a ceiling at all.
#[derive(Clone)]
pub(crate) struct Slots {
    permits: Arc<Semaphore>,
    pub(crate) ceiling: usize,
}

impl Slots {
    pub(crate) fn new(ceiling: usize) -> Self {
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
pub(crate) struct Run {
    pub(crate) server: Arc<TestServer>,
    pub(crate) targets: Arc<Targets>,
    pub(crate) tally: Arc<Tally>,
    pub(crate) live: Live,
    pub(crate) slots: Slots,
    pub(crate) run_end: Instant,
    pub(crate) idle_release: Instant,
    pub(crate) outlive_release: Instant,
    pub(crate) keep_alive: Duration,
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

pub(crate) async fn run_connection(run: Run, plan: shape::ConnectionPlan, connection_tag: u64) {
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
pub(crate) async fn join_all(handles: Vec<tokio::task::JoinHandle<()>>, resume_panics: bool) {
    for handle in handles {
        if let Err(error) = handle.await
            && resume_panics
            && let Ok(panic) = error.try_into_panic()
        {
            std::panic::resume_unwind(panic);
        }
    }
}
