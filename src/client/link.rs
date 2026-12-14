//! The QUIC connection to the server, and its replacement.
//!
//! The link opens its first connection when the client starts to serve ([`Link::open_at_start`]):
//! Surge starts `bauta` when a request is coming, so the request finds the connection open or being
//! opened. A request that finds no connection that takes requests opens the next one. A server
//! closes a connection on which no request has authenticated once its bound for that has passed,
//! and `bauta` sends no request before its first SOCKS5 client, except the one for forward error
//! correction. Otherwise the connection is kept open by its keep-alive, and every tunnel goes on it.
//!
//! A connection stops taking new tunnels when it ends or when the server sends GOAWAY. The next
//! request then opens a new connection. A connection that ended takes its tunnels with it. A
//! connection that received GOAWAY keeps its tunnels: the link lets go of it when the GOAWAY
//! arrives, so only its tunnels hold it, and the last one to end closes it. Without that, a
//! connection with no tunnel would stay open on its keep-alive, and a server that waits for its
//! clients to close would never finish its drain.
//!
//! With `server.fec`, each connection asks the server for forward error correction once the
//! server's SETTINGS offer it (`crate::quic::fec`). The extension's task ends with the connection,
//! and the connection does not wait on it.
//!
//! When the server's address is a host name, each attempt first asks Surge for the name's address
//! and the interface to send through, and has the endpoint send there. For an IP address each
//! attempt names that address, which moves the endpoint only after a failed fallback (`quic::nw`).
//!
//! An attempt sends one QUIC first flight, and more on two occasions, up to [`MAX_FLIGHTS`] in all.
//! While no datagram has come back from the server, it sends another at each of
//! [`SILENT_FLIGHTS_AT`]. On a path event it sends another, at most [`EVENT_FLIGHTS`] times and
//! [`EVENT_FLIGHT_SPACING`] after the flight before. Each flight is a whole new QUIC connection
//! attempt, like the first, and a separate connection at the server. The first flight whose
//! handshake completes ends the attempt with its connection, and the others are closed. A flight
//! whose handshake fails is dropped while another is in progress, and the attempt fails with the
//! error of the last flight to fail.
//!
//! An attempt sends at most [`MAX_FLIGHTS`] first flights and lasts at most [`HANDSHAKE_TIMEOUT`]
//! of awake time. When the machine has slept for [`ATTEMPT_SLEEP`] or longer since the attempt
//! began, the attempt fails at its next look at the clocks after the wake, its flights are closed,
//! a flight that completed on datagrams held through the sleep among them, and the requests waiting
//! behind it are refused. No sleep gives an attempt more time or more flights.
//!
//! A connection whose silence of the idle timeout had 10 s of sleep in it is closed
//! (`sleep::SleepRule`), and nothing is opened then: the next request opens the next connection.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, error, info};

use super::as_client::AsClient;
use super::config::Address;
use super::sleep::{Silence, SleepRule};
use super::{surge, udp};
use crate::h3api::{self, ClientConnection, Code, Fields};
use crate::logfmt::or_dash;
use crate::quic::clocks::{MEASURABLE_SLEEP, Reading};
use crate::quic::fec::{self, Ceiling};
use crate::quic::{ClientEndpoint, Target};
use crate::quicapi;
use crate::tls::HandshakeData;

/// How long an attempt may take: the questions to Surge for a name, and the QUIC and HTTP/3
/// handshakes.
///
/// A request that finds no connection runs at most one attempt of its own, after the attempts ahead
/// of it, and runs none when one of those fails: it takes that failure (`Link::connection`).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The wait after a failed attempt before the next one, unless a path event has come since the
/// failed attempt began ([`ClientEndpoint::path_events`]), or the machine has slept since it
/// began: then the next attempt starts at once.
const FIRST_RETRY_DELAY: Duration = Duration::from_millis(500);

/// The longest wait between attempts. Each failure doubles the wait up to this. A success resets
/// it, and so do a path event and a sleep.
const LAST_RETRY_DELAY: Duration = Duration::from_secs(10);

/// When an attempt sends another first flight, counted from its first flight, if it has received
/// no datagram from the server by then ([`ClientEndpoint::handshake_datagrams`]).
///
/// With the default `initial_rtt_ms` of 333, quinn sends a first flight again at about 1, 3 and 7
/// s after it: its probe timeout starts near 1 s and doubles each time. A path that was dead when
/// the attempt began and returns between two of those is otherwise used only at the next. Each
/// offset sits between two of them: 1.8 s between 1 and 3 s, and 5.5 s between 3 and 7 s.
///
/// On a path that stays dead for the whole attempt, quinn sends each of the three flights again on
/// its own schedule: the first at 0, 1, 3 and 7 s, the second at 1.8, 2.8, 4.8 and 8.8 s, and the
/// third at 5.5, 6.5 and 8.5 s. That is about 11 sends of a first flight in the 10 s of the
/// attempt, where one flight made 4, each of at least two datagrams of 1200 bytes, and one padded
/// CONNECTION_CLOSE for each flight closed at the end.
///
/// Measured on the plain socket datapath with a loopback forwarder that lost every datagram for
/// the first d seconds of the attempt: the seconds from the return to the connection, without
/// these flights and with them, and the flights of the attempt that connected (2026-12-14, load
/// averages 15 to 6 and 8 to 4). At 8 s the attempt without them ran out of its 10 s, and the 50
/// requests that had waited for it were refused. At 12 s the first attempt ran out of its 10 s with
/// them or without, and so were its 50 requests.
///
/// | d (s) | without | with | flights sent |
/// |---|---|---|---|
/// | 0.5 | 0.62 | 0.62 | 1 |
/// | 1 | 0.21 | 0.12 | 1 |
/// | 2 | 1.12 | 0.92 | 2 |
/// | 3 | 4.11 | 0.12 | 2 |
/// | 5 | 2.11 | 0.62 | 3 |
/// | 8 | 2.12, after a failed attempt | 0.62 | 3 |
/// | 12 | 1.18, after a failed attempt | 0.99, after a failed attempt | 2 |
///
/// While nothing has come back, no server holds state for the flights that are lost, and a flight
/// that arrives costs the server one accept. After a datagram has come back the path works, and a
/// second flight would only add a second handshake on the server.
const SILENT_FLIGHTS_AT: [Duration; 2] = [Duration::from_millis(1800), Duration::from_millis(5500)];

/// The most first flights an attempt sends on path events ([`ClientEndpoint::path_events`]). A
/// path event on the Network.framework datapath says that a flow is ready or viable again, so a
/// flight sent at once takes the path that has just come back. None come on a plain socket.
const EVENT_FLIGHTS: usize = 2;

/// The least time from one flight of an attempt to a flight sent on a path event. A flow reports
/// ready and viable in two reports when its path comes back, and one flight serves both. An event
/// inside the spacing has the flight sent when the spacing ends.
const EVENT_FLIGHT_SPACING: Duration = Duration::from_millis(500);

/// The most first flights one attempt sends: the first, the two of [`SILENT_FLIGHTS_AT`], and one
/// of the [`EVENT_FLIGHTS`]; or the first and three of the others in any mix.
const MAX_FLIGHTS: usize = 4;

/// How often the task that writes a connection's end applies the sleep rule ([`SleepRule`]),
/// whether requests come or not: the keep-alive's interval. A timer on tokio's clock does not run
/// while the machine sleeps, so after a wake the check comes within this much awake time. A
/// request applies the rule at once.
const SLEEP_CHECK_INTERVAL: Duration = Duration::from_secs(10);

/// The time slept since an attempt began after which the attempt fails.
///
/// The server ends a handshake in progress once it has heard nothing for the idle timeout the two
/// ends agree on. quinn takes the client's transport parameters from its first Initial, so that is
/// at most the client's [`crate::quic::CLIENT_IDLE_TIMEOUT`] of 30 s, and less on a server whose
/// `max_idle_timeout` is lower. During an attempt the client sends a few seconds apart at most:
/// quinn resends a first flight at its probe timeouts, about 1, 3 and 7 s after it, and on a dead
/// path the flights of [`SILENT_FLIGHTS_AT`] come between those. So a sleep under 20 s most likely
/// leaves the server holding the flights it received. The 20 s is 30 s less the attempt's
/// [`HANDSHAKE_TIMEOUT`] of 10 s: a margin of our choosing, wider than the gaps between sends.
///
/// After a longer sleep the server may have dropped every flight, and every probe timeout of
/// quinn's flights stood still for the sleep. The SOCKS5 clients of the requests waiting behind the
/// attempt have most likely given up during the sleep, so the attempt fails, and they are refused.
/// Their connection, opened after the wake, would only carry requests that nobody waits for. The
/// wait after the failure holds no request back, because the machine slept since the attempt began
/// ([`FIRST_RETRY_DELAY`]): the next request starts an attempt at once.
///
/// The sleep counts from the attempt's start, the reading [`Retry`] keeps, before the lookup, so
/// shorter sleeps add up. The attempt's [`HANDSHAKE_TIMEOUT`] runs on tokio's clock, which stops
/// during a sleep. The attempt looks at the clocks when its flights begin, at each event of its
/// flights, a completed handshake included, and at least every [`ATTEMPT_CLOCK_CHECK`] of awake
/// time. So an attempt lasts at most 10 s of awake time and under 20 s of sleep, plus at most
/// [`ATTEMPT_CLOCK_CHECK`] of awake time after the wake that reaches 20 s. A sleep during the
/// lookup is seen before the first flight is sent, and a sleep during the HTTP/3 step, which waits
/// for nothing from the server, is not looked for.
const ATTEMPT_SLEEP: Duration = crate::quic::CLIENT_IDLE_TIMEOUT.saturating_sub(HANDSHAKE_TIMEOUT);

/// How often an attempt reads the clocks for [`ATTEMPT_SLEEP`] when nothing else wakes it. After a
/// wake during its flights, the attempt fails within this much awake time.
const ATTEMPT_CLOCK_CHECK: Duration = Duration::from_secs(1);

/// The connection to the server.
pub(super) struct Link {
    endpoint: ClientEndpoint,
    server: Address,
    sni: String,
    /// The server's authority as a UDP proxy, which every CONNECT-UDP request names: the SNI and
    /// the server's port.
    proxy: String,
    /// The fields of every CONNECT and of the request that asks for forward error correction: the
    /// credentials.
    credentials: Fields,
    /// The fields of every CONNECT-UDP request, after the pseudo-header fields.
    udp_fields: Fields,
    /// With `server.fec`, the ceiling the client asks for.
    fec: Option<Ceiling>,
    /// Held across an attempt, so that requests arriving during it wait for its result instead of
    /// starting attempts of their own. Shared with the task [`Link::release_after_goaway`] starts.
    state: Arc<Mutex<State>>,
    /// How many attempts have failed, advanced under `state`'s lock. A request reads it before it
    /// waits for the lock, so it can tell that an attempt failed while it waited.
    failures: AtomicU64,
    /// One permit for each UDP flow that may be open, over every association:
    /// [`super::MAX_UDP_FLOWS`].
    udp_flows: Arc<Semaphore>,
}

/// The connection and the record of failed attempts.
#[derive(Default)]
struct State {
    /// The connection new tunnels go to. A GOAWAY clears it, but a request may arrive before that
    /// has happened, and the connection may also have ended; [`ClientConnection::takes_requests`]
    /// says whether it takes one.
    current: Option<Arc<ClientConnection>>,
    /// The sleep rule of `current`.
    rule: Option<Arc<SleepRule>>,
    /// The wait after a failed attempt.
    retry: Option<Retry>,
    /// The reason of the last failure that was logged. A failure with the same reason is not logged
    /// again until an attempt succeeds.
    logged: Option<String>,
    /// The run of failed attempts since the last attempt that succeeded, while the last attempt
    /// failed.
    outage: Option<Outage>,
}

impl State {
    /// Gives `asker` no connection. A request is counted against the run of failures.
    fn refuse(&mut self, asker: Asker) -> Option<Arc<ClientConnection>> {
        if asker == Asker::Request
            && let Some(outage) = &mut self.outage
        {
            outage.refused += 1;
        }
        None
    }
}

/// The wait after a failed attempt. It holds only while the endpoint's count of path events has
/// not moved and the machine has not slept since the attempt began, because a failure says nothing
/// about a path that came after it.
#[derive(Clone, Copy, Debug)]
struct Retry {
    /// When the next attempt may start.
    at: Instant,
    /// The wait that came before it.
    delay: Duration,
    /// The endpoint's count of path events when the failed attempt began.
    path_events: u64,
    /// The clocks when the failed attempt began.
    began: Reading,
}

/// What asks the link for a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asker {
    /// A tunnel or a UDP flow.
    Request,
    /// The client as it starts to serve ([`Link::open_at_start`]).
    Start,
}

/// A run of failed attempts, which the next connection's line and the line written at the stop
/// report.
#[derive(Clone, Copy, Debug)]
pub(super) struct Outage {
    /// When the first attempt of the run failed.
    since: Instant,
    /// The attempts of the run, all failed.
    pub(super) attempts: u64,
    /// The requests that got no connection during the run.
    pub(super) refused: u64,
}

impl Outage {
    /// The whole seconds from the first failure of the run to now.
    pub(super) fn seconds(&self) -> u64 {
        self.since.elapsed().as_secs()
    }
}

/// The step of an attempt, named on the line its failure writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Step {
    /// Asking Surge for the address of the server's name and the interface to send through.
    #[default]
    Lookup,
    /// Moving the endpoint to the server's address.
    Retarget,
    /// The QUIC handshake until the server's answer has been read: its TLS ServerHello and the
    /// extensions after it, which name the protocol.
    Answer,
    /// The rest of the QUIC handshake: the server's certificate, its check, and the end of TLS.
    Handshake,
    /// The HTTP/3 handshake: opening this end's control stream and QPACK streams. It does not wait
    /// for the server's SETTINGS.
    Http3,
}

impl Step {
    fn name(self) -> &'static str {
        match self {
            Self::Lookup => "lookup",
            Self::Retarget => "retarget",
            Self::Answer => "answer",
            Self::Handshake => "handshake",
            Self::Http3 => "h3",
        }
    }
}

/// How far an attempt has come, read when it fails or runs out of time.
struct Progress {
    step: Step,
    /// The first flights the attempt has sent.
    flights: usize,
    /// The QUIC connection, once the QUIC handshake has completed.
    quic: Option<quicapi::Connection>,
}

/// An attempt that failed.
struct Failed {
    error: anyhow::Error,
    step: Step,
    /// The first flights the attempt sent.
    flights: usize,
    /// What the attempt's QUIC connection received from the server: datagrams and bytes. `None`
    /// before the QUIC handshake completed, since quinn gives no counts for a handshake in progress.
    received: Option<(u64, u64)>,
}

/// Where a first flight of an attempt has got to.
enum Flight {
    /// The server's answer has been read: its TLS ServerHello and the extensions after it.
    Answered(quicapi::Connecting),
    /// The QUIC handshake has ended.
    Done(Result<quicapi::Connection, quicapi::ConnectionError>),
}

/// When an attempt sends its first flights after the first, by the rules of the module
/// documentation.
#[derive(Debug)]
struct Flights {
    /// When the first flight was sent.
    started: Instant,
    /// When the last flight was sent.
    last: Instant,
    /// The flights sent.
    sent: usize,
    /// The offsets of [`SILENT_FLIGHTS_AT`] that have passed.
    passed: usize,
    /// The flights sent on path events.
    on_events: usize,
    /// Whether a path event waits for the spacing to end.
    waiting: bool,
}

impl Flights {
    /// The plan of an attempt whose first flight was sent at `now`.
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            last: now,
            sent: 1,
            passed: 0,
            on_events: 0,
            waiting: false,
        }
    }

    /// When the next offset of [`SILENT_FLIGHTS_AT`] passes, while one is left and a flight may
    /// still be sent.
    fn next_offset(&self) -> Option<Instant> {
        let offset = SILENT_FLIGHTS_AT.get(self.passed)?;
        (self.sent < MAX_FLIGHTS).then(|| self.started + *offset)
    }

    /// The next offset has passed. Whether to send a flight: only when the attempt has received
    /// nothing, as `silent` says.
    fn offset_passed(&mut self, silent: bool) -> bool {
        self.passed += 1;
        silent && self.sent < MAX_FLIGHTS
    }

    /// Whether a path event may lead to a flight.
    fn takes_events(&self) -> bool {
        !self.waiting && self.on_events < EVENT_FLIGHTS && self.sent < MAX_FLIGHTS
    }

    /// A path event has come.
    fn event(&mut self) {
        self.waiting = true;
    }

    /// When the flight of a path event is sent: at once, or when the spacing after the last flight
    /// ends.
    fn event_flight_at(&self) -> Option<Instant> {
        self.waiting.then(|| self.last + EVENT_FLIGHT_SPACING)
    }

    /// A flight was sent at `now`, on a path event when `on_event`. It goes on the path as it is
    /// now, so a path event that waits is served by it.
    fn sent(&mut self, now: Instant, on_event: bool) {
        self.sent += 1;
        self.last = now;
        if on_event {
            self.on_events += 1;
        }
        self.waiting = false;
    }
}

impl Link {
    /// A link to `server` over `endpoint`, sending `sni`, whose requests carry `credentials`, and
    /// which asks for forward error correction under `fec` when the endpoint protects.
    pub(super) fn new(
        endpoint: ClientEndpoint,
        server: Address,
        sni: String,
        credentials: Fields,
        fec: Option<Ceiling>,
    ) -> Self {
        Self {
            endpoint,
            proxy: format!("{sni}:{}", server.port()),
            udp_fields: udp::request_fields(&credentials),
            credentials,
            fec,
            server,
            sni,
            state: Arc::default(),
            failures: AtomicU64::new(0),
            udp_flows: Arc::new(Semaphore::new(super::MAX_UDP_FLOWS)),
        }
    }

    /// A permit to open one UDP flow, or `None` when every flow the link allows is open. The flow
    /// gives it back when the permit is dropped.
    pub(super) fn udp_flow(&self) -> Option<OwnedSemaphorePermit> {
        self.udp_flows.clone().try_acquire_owned().ok()
    }

    /// The fields of every CONNECT: the credentials.
    pub(super) fn credentials(&self) -> &Fields {
        &self.credentials
    }

    /// The server's authority as a UDP proxy.
    pub(super) fn proxy(&self) -> &str {
        &self.proxy
    }

    /// The fields of every CONNECT-UDP request, after the pseudo-header fields.
    pub(super) fn udp_fields(&self) -> &Fields {
        &self.udp_fields
    }

    /// A connection that takes new requests, opened now if there is none.
    ///
    /// `None` when no connection could be opened, or when the last attempt failed, the wait after
    /// it has not passed, and neither a path event nor a sleep has come since that attempt began.
    /// The failure is logged here.
    ///
    /// The count of path events and the clocks are read before the attempt, not at its failure,
    /// because the event or the sleep may come while the attempt is in flight.
    ///
    /// A request that waited for the lock while an attempt failed takes that failure and starts no
    /// attempt, whatever the path did. Only a request that arrives after the failure may use a path
    /// event to try at once. Otherwise, with a path event during every attempt, each request queued
    /// behind a failing attempt would run a whole attempt of its own, one after another, and the
    /// queue would grow for as long as the server stays unreachable.
    pub(super) async fn connection(&self) -> Option<Arc<ClientConnection>> {
        self.connect(Asker::Request).await
    }

    /// Runs the first attempt, as [`Link::connection`] does for a request, so that the first
    /// request finds the connection open or waits for this attempt as for any other. Its failure
    /// is logged and counted as any failure is, and it refuses no request. It starts no wait before
    /// the next attempt: a request that arrives after it makes an attempt of its own at once, as the
    /// first request would if this attempt had not been made.
    pub(super) async fn open_at_start(&self) {
        let _ = self.connect(Asker::Start).await;
    }

    /// [`Link::connection`] for `asker`.
    async fn connect(&self, asker: Asker) -> Option<Arc<ClientConnection>> {
        // Read before the wait. The lock orders the read after the wait with the increment.
        let failures = self.failures.load(Ordering::Relaxed);
        let mut state = self.state.lock().await;
        if let Some(current) = &state.current
            && current.takes_requests()
            // A connection the machine slept through is closed here, and the request goes on to an
            // attempt.
            && !state.rule.as_ref().is_some_and(|rule| rule.check())
        {
            return Some(current.clone());
        }
        if self.failures.load(Ordering::Relaxed) != failures {
            return state.refuse(asker);
        }
        let path_events = self.endpoint.path_events();
        let now = self.endpoint.received().now();
        state.retry = state.retry.filter(|retry| {
            retry.path_events == path_events && retry.began.slept_until(now) < MEASURABLE_SLEEP
        });
        if state.retry.is_some_and(|retry| Instant::now() < retry.at) {
            return state.refuse(asker);
        }

        match self.open(state.outage, now).await {
            Ok(connection) => {
                let rule = Arc::new(SleepRule::new(
                    self.endpoint.received().clone(),
                    connection.quic().clone(),
                ));
                self.log_end(&connection, rule.clone());
                self.release_after_goaway(&connection);
                let connection = Arc::new(connection);
                self.protect(&connection);
                *state = State {
                    current: Some(connection.clone()),
                    rule: Some(rule),
                    ..State::default()
                };
                Some(connection)
            }
            Err(failed) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
                // Surge's first request comes about half a second after the start, inside the
                // first wait, so a failure at the start leaves it to make its own attempt.
                if asker == Asker::Request {
                    let delay = state.retry.map_or(FIRST_RETRY_DELAY, |retry| {
                        (retry.delay * 2).min(LAST_RETRY_DELAY)
                    });
                    state.retry = Some(Retry {
                        at: Instant::now() + delay,
                        delay,
                        path_events,
                        began: now,
                    });
                }
                state
                    .outage
                    .get_or_insert(Outage {
                        since: Instant::now(),
                        attempts: 0,
                        refused: 0,
                    })
                    .attempts += 1;
                let reason = format!("{:#}", failed.error);
                if state.logged.as_ref() != Some(&reason) {
                    let rx_datagrams = failed.received.map(|(datagrams, _)| datagrams);
                    let rx_bytes = failed.received.map(|(_, bytes)| bytes);
                    error!(
                        log_id = "sb751up7",
                        server = %self.server,
                        reason = %reason,
                        step = %failed.step.name(),
                        flights = failed.flights,
                        rx_datagrams,
                        rx_bytes,
                        "cannot connect to the server; further failures are logged only when \
                         the reason changes or after a connection succeeds"
                    );
                    state.logged = Some(reason);
                }
                state.refuse(asker)
            }
        }
    }

    /// The run of failed attempts, while the last attempt failed.
    pub(super) async fn outage(&self) -> Option<Outage> {
        self.state.lock().await.outage
    }

    /// Starts a task that clears [`State::current`] once `connection` has received GOAWAY, if it is
    /// still stored there.
    ///
    /// The task holds no reference to the connection, so after the GOAWAY only the connection's
    /// tunnels hold it. The watch receiver reports its sender gone once the connection and every
    /// stream of it are dropped, so the task ends with the connection.
    fn release_after_goaway(&self, connection: &ClientConnection) {
        let mut goaway = connection.goaway();
        let state = Arc::downgrade(&self.state);
        let server = self.server.to_string();
        tokio::spawn(async move {
            // An identifier, or the sender gone: either way the connection takes no new request.
            let identifier = goaway
                .wait_for(Option::is_some)
                .await
                .ok()
                .and_then(|seen| *seen);
            if let Some(identifier) = identifier {
                debug!(
                    %server,
                    identifier,
                    "the server sent GOAWAY; new requests go to a new connection"
                );
            }
            let Some(state) = state.upgrade() else {
                return;
            };
            let mut state = state.lock().await;
            // A newer connection stored meanwhile takes requests and stays.
            if state
                .current
                .as_ref()
                .is_some_and(|current| !current.takes_requests())
            {
                state.current = None;
                state.rule = None;
            }
        });
    }

    /// Starts a task that writes how `connection` ended, once it has: the reason, the server's
    /// close code, the age in seconds and whether GOAWAY came first, then quinn's counts of the
    /// connection: the datagrams and bytes it sent and received, the packets it declared lost, the
    /// smoothed round trip time, and the ACK frames it sent and received.
    ///
    /// Until then the task applies `rule` every [`SLEEP_CHECK_INTERVAL`]; a close by the rule opens
    /// nothing. When the rule closed the connection, the reason is `slept`, with the whole seconds
    /// slept during the silence in `slept_s`, and there is no code.
    ///
    /// The counts are quinn's, so they count the QUIC datagrams and not what the layers under quinn
    /// add or send of their own: the trailers and the repairs of forward error correction are not
    /// in them.
    ///
    /// The task holds a handle of the QUIC connection and not `connection`, so it keeps nothing
    /// open: the drop of `connection` closes the QUIC connection whatever handles remain.
    fn log_end(&self, connection: &ClientConnection, rule: Arc<SleepRule>) {
        let quic = connection.quic().clone();
        let goaway = connection.goaway();
        let server = self.server.to_string();
        let opened = Instant::now();
        tokio::spawn(async move {
            let closed = quic.closed();
            tokio::pin!(closed);
            let error = loop {
                tokio::select! {
                    biased;
                    error = &mut closed => break error,
                    () = tokio::time::sleep(SLEEP_CHECK_INTERVAL) => {
                        rule.check();
                    }
                }
            };
            let slept = rule.closed().map(Silence::slept);
            let (reason, code) = match slept {
                Some(_) => ("slept", None),
                None => crate::quic::client_ending(error),
            };
            let stats = quic.stats();
            info!(
                log_id = "i5hynbmv",
                %server,
                reason,
                code,
                slept_s = slept.map(|slept| slept.as_secs()),
                age_s = opened.elapsed().as_secs(),
                goaway = goaway.borrow().is_some(),
                tx_datagrams = stats.udp_tx.datagrams,
                tx_bytes = stats.udp_tx.bytes,
                rx_datagrams = stats.udp_rx.datagrams,
                rx_bytes = stats.udp_rx.bytes,
                lost_packets = stats.path.lost_packets,
                rtt_ms = stats.path.rtt.as_millis(),
                acks_sent = stats.frame_tx.acks,
                acks_received = stats.frame_rx.acks,
                "the connection to the server ended"
            );
        });
    }

    /// Starts the task that asks the server to protect `connection`, when the client asks for it
    /// and the endpoint protects.
    fn protect(&self, connection: &Arc<ClientConnection>) {
        if let (Some(flows), Some(ceiling)) = (self.endpoint.fec(), self.fec) {
            tokio::spawn(fec::protect(
                connection.clone(),
                flows.clone(),
                ceiling,
                self.sni.clone(),
                self.credentials.clone(),
            ));
        }
    }

    /// Runs one attempt within [`HANDSHAKE_TIMEOUT`], after the run of failures `outage`, if any,
    /// from the clocks `began` read as it began. A failure says the step it stopped in and what the
    /// server's datagrams had brought by then.
    async fn open(
        &self,
        outage: Option<Outage>,
        began: Reading,
    ) -> Result<ClientConnection, Failed> {
        let progress = std::sync::Mutex::new(Progress {
            step: Step::default(),
            flights: 0,
            quic: None,
        });
        let attempt =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, self.attempt(&progress, outage, began)).await;
        let error = match attempt {
            Ok(Ok(connection)) => return Ok(connection),
            Ok(Err(error)) => error,
            Err(elapsed) => {
                anyhow::Error::new(elapsed).context("the attempt did not finish in time")
            }
        };
        let progress = progress
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let received = progress.quic.map(|quic| {
            let received = quic.stats().udp_rx;
            (received.datagrams, received.bytes)
        });
        Err(Failed {
            error,
            step: progress.step,
            flights: progress.flights,
            received,
        })
    }

    /// The attempt [`Link::open`] runs, which records in `progress` the step it is in. For a name it
    /// asks Surge where the server is and has the endpoint send there through that interface; then
    /// it runs the QUIC and the HTTP/3 handshakes.
    async fn attempt(
        &self,
        progress: &std::sync::Mutex<Progress>,
        outage: Option<Outage>,
        began: Reading,
    ) -> Result<ClientConnection> {
        let progress = || progress.lock().unwrap_or_else(PoisonError::into_inner);
        let (remote, route) = match &self.server {
            Address::Ip(address) => (*address, None),
            Address::Name { name, port, cli } => {
                let route = surge::route(cli, name).await?;
                (SocketAddr::new(route.address, *port), Some(route))
            }
        };
        let interface = route
            .as_ref()
            .map(|route| crate::quic::interface_index(&route.interface))
            .transpose()?;
        progress().step = Step::Retarget;
        // For an IP address the target never changes. On Network.framework, an endpoint whose
        // fallback could not open its socket opens it here; otherwise this moves nothing.
        self.endpoint.retarget(Target { remote, interface }).await?;
        // A flow of an older connection to `remote` may be one the server process there no
        // longer holds, which would then read nothing of this handshake framed under it.
        if let Some(flows) = self.endpoint.fec() {
            flows.forget_peer(remote);
        }
        let started = Instant::now();
        progress().step = Step::Answer;
        let quic = self.flights(remote, &progress, began).await?;
        let flights = {
            let mut progress = progress();
            progress.step = Step::Http3;
            progress.quic = Some(quic.clone());
            progress.flights
        };
        let handshake = quic
            .handshake_data()
            .and_then(|data| data.downcast::<HandshakeData>().ok());
        let connection = ClientConnection::handshake(
            quic.clone(),
            crate::quic::CLIENT_IDLE_TIMEOUT,
            crate::quic::SEND_WINDOW,
            Arc::default(),
            self.endpoint.fec().is_some(),
        )
        .await
        .map_err(AsClient)?;
        let failed_attempts = outage.map(|outage| outage.attempts);
        let refused_requests = outage.map(|outage| outage.refused);
        let failing_for_s = outage.map(|outage| outage.seconds());
        info!(
            log_id = "rz70dow1",
            server = %self.server,
            address = %or_dash(route.as_ref().map(|route| route.address)),
            interface = %or_dash(route.as_ref().map(|route| &route.interface)),
            datapath = %self.endpoint.datapath(),
            handshake_ms = started.elapsed().as_millis(),
            ech = handshake.as_ref().is_some_and(|data| data.ech_accepted),
            group = %or_dash(handshake.as_ref().and_then(|data| data.group)),
            signature = %or_dash(handshake.and_then(|data| data.signature)),
            flights,
            failed_attempts,
            refused_requests,
            failing_for_s,
            "connected to the server"
        );
        Ok(connection)
    }

    /// The QUIC handshake of an attempt to `remote`: its first flights, as the module documentation
    /// says, until one of them completes, the last in progress fails, or the machine has slept for
    /// [`ATTEMPT_SLEEP`] since the attempt began, at `began`. It records in `progress` the step it
    /// is in and the flights it has sent. The other flights are closed before it returns, and so
    /// they are when the attempt is dropped at its deadline: each is a task of a set that aborts its
    /// tasks when it is dropped, and quinn closes a connection whose handle is dropped.
    async fn flights<'p>(
        &self,
        remote: SocketAddr,
        progress: &impl Fn() -> MutexGuard<'p, Progress>,
        began: Reading,
    ) -> Result<quicapi::Connection> {
        let received = self.endpoint.received();
        // [`ATTEMPT_SLEEP`] says why the attempt fails.
        let slept = || began.slept_until(received.now()) >= ATTEMPT_SLEEP;
        let failed_by_sleep = || anyhow::anyhow!("the machine slept during the attempt");
        let mut events = self.endpoint.path_event_receiver();
        let mut flights = JoinSet::new();
        if slept() {
            return Err(failed_by_sleep());
        }
        let heard = self.endpoint.handshake_datagrams();
        events.mark_unchanged();
        self.send_flight(&mut flights, remote)?;
        let mut plan = Flights::new(Instant::now());
        progress().flights = 1;
        let ended = loop {
            if slept() {
                break Err(failed_by_sleep());
            }
            let offset = plan.next_offset();
            let event_flight = plan.event_flight_at();
            let on_event = tokio::select! {
                biased;
                joined = flights.join_next() => {
                    let failed = match joined.context("no flight of the attempt is left")? {
                        Ok(Flight::Answered(connecting)) => {
                            progress().step = Step::Handshake;
                            flights.spawn(async move { Flight::Done(connecting.await) });
                            continue;
                        }
                        // A handshake that completed on datagrams held through such a sleep is one
                        // the server has most likely dropped. Its connection is closed with the
                        // other flights: dropping its only handle closes it.
                        Ok(Flight::Done(Ok(_))) if slept() => break Err(failed_by_sleep()),
                        Ok(Flight::Done(Ok(quic))) => break Ok(quic),
                        Ok(Flight::Done(Err(error))) => anyhow::Error::from(error),
                        Err(error) => anyhow::Error::from(error),
                    };
                    if flights.is_empty() {
                        break Err(failed);
                    }
                    continue;
                }
                changed = events.changed(), if plan.takes_events() => {
                    // The sender lives as long as the endpoint, which outlives the attempt.
                    if changed.is_ok() {
                        plan.event();
                    }
                    continue;
                }
                // Wakes the loop, whose top reads the clocks.
                () = tokio::time::sleep(ATTEMPT_CLOCK_CHECK) => continue,
                () = sleep_until_some(event_flight), if event_flight.is_some() => true,
                () = sleep_until_some(offset), if offset.is_some() => {
                    let silent = self.endpoint.handshake_datagrams() == heard;
                    if !plan.offset_passed(silent) {
                        continue;
                    }
                    false
                }
            };
            self.send_flight(&mut flights, remote)?;
            plan.sent(Instant::now(), on_event);
            // The flight goes on the path as it is now, so an event before it needs no other.
            events.mark_unchanged();
            progress().flights = plan.sent;
        };
        flights.shutdown().await;
        ended
    }

    /// Sends a first flight to `remote`: starts a QUIC connection attempt, in a task of `flights`
    /// that ends when the server's answer has been read.
    fn send_flight(&self, flights: &mut JoinSet<Flight>, remote: SocketAddr) -> Result<()> {
        let mut connecting = self.endpoint.connect(remote, &self.sni)?;
        flights.spawn(async move {
            // Ready once the server's answer has been read, or once the handshake has failed,
            // whose error the handshake's own result then gives.
            let _ = connecting.handshake_data().await;
            Flight::Answered(connecting)
        });
        Ok(())
    }

    /// Closes every connection the link has opened with H3_NO_ERROR: the current one, and any that
    /// received GOAWAY and still carries tunnels.
    ///
    /// Closing the endpoint closes all of them in one call.
    pub(super) fn close(&self) {
        self.endpoint
            .close(h3api::varint(Code::H3_NO_ERROR), b"bauta is stopping");
    }

    /// Waits a moment for the closes [`Link::close`] started to leave.
    pub(super) async fn closed(&self) {
        let _ = tokio::time::timeout(
            crate::shutdown::CLOSE_FLUSH_TIMEOUT,
            self.endpoint.wait_idle(),
        )
        .await;
    }
}

/// Waits until `at`, which the caller has checked is `Some`.
async fn sleep_until_some(at: Option<Instant>) {
    if let Some(at) = at {
        tokio::time::sleep_until(at).await;
    }
}

#[cfg(test)]
pub(super) mod tests;
