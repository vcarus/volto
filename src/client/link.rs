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
//! A request sent before its connection's GOAWAY arrived, on a stream at or past the GOAWAY's
//! identifier, is reset by the server with H3_REQUEST_REJECTED ([`rejected`]).
//! [`Link::after_rejection`] gives it a new connection to be sent on once more.
//!
//! With `server.fec`, each connection asks the server for forward error correction once the
//! server's SETTINGS offer it (`crate::quic::fec`). The extension's task ends with the connection,
//! and the connection does not wait on it.
//!
//! When the server's address is a host name, each attempt first asks Surge for the name's address
//! and the interface to send through, and has the endpoint send there. For an IP address each
//! attempt names that address, which moves the endpoint only after a failed fallback (`quic::nw`).
//!
//! An attempt's QUIC handshake sends one first flight or more, by the rules of [`flights`].
//!
//! An attempt sends at most [`MAX_FLIGHTS`](flights::MAX_FLIGHTS) first flights and lasts at most
//! [`HANDSHAKE_TIMEOUT`] of awake time. When the machine has slept for
//! [`ATTEMPT_SLEEP`](flights::ATTEMPT_SLEEP) or longer since the attempt began, the attempt fails
//! at its next look at the clocks after the wake, its flights are closed, a flight that completed
//! on datagrams held through the sleep among them, and the requests waiting behind it are refused.
//! No sleep gives an attempt more time or more flights.
//!
//! A connection whose silence of the idle timeout had 10 s of sleep in it is closed
//! (`sleep::SleepRule`), and nothing is opened then: the next request opens the next connection.

mod flights;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use anyhow::Result;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::{debug, error, info};

use super::as_client::AsClient;
use super::config::Address;
use super::sleep::{Silence, SleepRule};
use super::stall::{STALL_CHECK_INTERVAL, StallRule};
use super::{surge, udp};
use crate::h3api::{self, ClientConnection, Code, Fields, StreamError};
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

/// The longest wait, after the server rejected a request with H3_REQUEST_REJECTED, for the GOAWAY
/// or the end of the connection that rejected it ([`Link::after_rejection`]).
///
/// Our choice. A server that rejects a request because of its GOAWAY has written the GOAWAY first,
/// so it arrives with the reset, or one probe timeout later when its packet was lost: well under a
/// second on the paths this client serves. A connection that neither sent GOAWAY nor ended within
/// this time still takes requests, and the request is not sent again.
const REJECTION_WAIT: Duration = Duration::from_secs(2);

/// The connection to the server.
pub(super) struct Link {
    endpoint: ClientEndpoint,
    proxy_carrier: Option<super::proxy::Proxy>,
    server: Address,
    sni: String,
    /// The server's authority as a UDP proxy, which every CONNECT-UDP request names: the SNI and
    /// the server's port.
    proxy: String,
    /// The fields of a CONNECT request before session authentication is active, and of the request
    /// that asks for forward error correction: the credentials.
    credentials: Fields,
    /// Empty fields for CONNECT requests once connection-level session authentication is active.
    empty_fields: Fields,
    /// The fields of a CONNECT-UDP request before session authentication is active, after the
    /// pseudo-header fields.
    udp_fields: Fields,
    /// The fields of a CONNECT-UDP request once connection-level session authentication is active,
    /// after the pseudo-header fields (`capsule-protocol` alone).
    udp_session_fields: Fields,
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
    udp_flows: Arc<udp::Permits>,
}

/// The connection and the record of failed attempts.
#[derive(Default)]
enum State {
    /// No active connection and no active outage (initial state or after GOAWAY / close).
    #[default]
    Idle,
    /// An active connection with its sleep rule.
    Connected(Current),
    /// A run of failed attempts since the last attempt that succeeded.
    Failing {
        outage: Outage,
        /// The reason of the last failure that was logged. A failure with the same reason is not
        /// logged again until an attempt succeeds.
        logged: String,
        /// The wait after a failed attempt, or `None` after an `Asker::Start` failure or once the
        /// wait has been cleared.
        retry: Option<Retry>,
    },
}

impl State {
    /// Gives `asker` no connection. A request is counted against the run of failures.
    fn refuse(&mut self, asker: Asker) -> Option<Arc<ClientConnection>> {
        if asker == Asker::Request
            && let Self::Failing { outage, .. } = self
        {
            outage.refused += 1;
        }
        None
    }

    fn outage(&self) -> Option<Outage> {
        match self {
            Self::Failing { outage, .. } => Some(*outage),
            Self::Idle | Self::Connected(_) => None,
        }
    }

    /// Drops any retry wait that no longer holds and returns whether a wait is still active now.
    fn retry_waiting(&mut self, path_events: u64, now: Reading) -> bool {
        let Self::Failing { retry, .. } = self else {
            return false;
        };
        *retry = retry.filter(|wait| wait.holds(path_events, now));
        retry.is_some_and(|wait| Instant::now() < wait.at)
    }

    /// Records a failed attempt and returns `Some(reason)` when the failure should be logged.
    fn record_failure(
        &mut self,
        asker: Asker,
        path_events: u64,
        began: Reading,
        reason: String,
    ) -> Option<&str> {
        match self {
            Self::Failing {
                outage,
                logged,
                retry,
            } => {
                if asker == Asker::Request {
                    *retry = Some(Retry::after(*retry, path_events, began));
                }
                outage.attempts += 1;
                if *logged != reason {
                    *logged = reason;
                    Some(logged.as_str())
                } else {
                    None
                }
            }
            Self::Idle | Self::Connected(_) => {
                let retry =
                    (asker == Asker::Request).then(|| Retry::after(None, path_events, began));
                *self = Self::Failing {
                    outage: Outage {
                        since: Instant::now(),
                        attempts: 1,
                        refused: 0,
                    },
                    logged: reason,
                    retry,
                };
                let Self::Failing { logged, .. } = self else {
                    unreachable!("just assigned Failing");
                };
                Some(logged.as_str())
            }
        }
    }

    #[cfg(test)]
    fn current(&self) -> Option<&Current> {
        match self {
            Self::Connected(current) => Some(current),
            Self::Idle | Self::Failing { .. } => None,
        }
    }

    #[cfg(test)]
    fn logged(&self) -> Option<&str> {
        match self {
            Self::Failing { logged, .. } => Some(logged.as_str()),
            Self::Idle | Self::Connected(_) => None,
        }
    }
}

/// The connection new tunnels go to, the sleep rule that may close it, and the stall rule that may
/// hand new requests to a replacement connection, stored and cleared together.
struct Current {
    connection: Arc<ClientConnection>,
    rule: Arc<SleepRule>,
    stall: Arc<StallRule>,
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

impl Retry {
    /// The wait after an attempt that began at `began`, with the endpoint's count of path events
    /// at `path_events`, and has failed now: twice `before`, the wait that held when the attempt
    /// began, up to [`LAST_RETRY_DELAY`], or [`FIRST_RETRY_DELAY`] when none held. `delay` tracks
    /// the clean doubling ladder so repeated doublings do not drift, while `at` draws uniformly
    /// from `60%..=100%` of `delay`.
    fn after(before: Option<Self>, path_events: u64, began: Reading) -> Self {
        let delay = before.map_or(FIRST_RETRY_DELAY, |retry| {
            (retry.delay * 2).min(LAST_RETRY_DELAY)
        });
        let wait = crate::jitter::between(delay * 3 / 5, delay);
        Self {
            at: Instant::now() + wait,
            delay,
            path_events,
            began,
        }
    }

    /// Whether the wait still holds when the endpoint's count of path events is `path_events` and
    /// the clocks read `now`.
    fn holds(&self, path_events: u64, now: Reading) -> bool {
        self.path_events == path_events && self.began.slept_until(now) < MEASURABLE_SLEEP
    }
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
    /// before the QUIC handshake completed, since quinn gives no counts for a handshake in
    /// progress.
    received: Option<(u64, u64)>,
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
        let proxy_carrier = match &server {
            Address::Proxied { target, proxy } => Some(super::proxy::Proxy::new(
                endpoint.proxy_rebinder(),
                *proxy,
                target,
            )),
            Address::Ip(_) | Address::Name { .. } => None,
        };
        let empty_fields = Fields::new();
        let udp_session_fields = udp::request_fields(&empty_fields);
        Self {
            endpoint,
            proxy_carrier,
            proxy: format!("{sni}:{}", server.port()),
            udp_fields: udp::request_fields(&credentials),
            udp_session_fields,
            credentials,
            empty_fields,
            fec,
            server,
            sni,
            state: Arc::default(),
            failures: AtomicU64::new(0),
            udp_flows: Arc::new(udp::Permits::new(super::MAX_UDP_FLOWS)),
        }
    }

    /// The permits of the UDP flows, one for each flow the link allows open.
    pub(super) fn udp_flows(&self) -> &Arc<udp::Permits> {
        &self.udp_flows
    }

    /// The fields of a CONNECT request on `connection`: empty once connection-level session
    /// authentication is active on `connection`, and the credentials until then.
    pub(super) fn connect_fields(&self, connection: &ClientConnection) -> &Fields {
        if connection.session_authenticated() {
            &self.empty_fields
        } else {
            &self.credentials
        }
    }

    /// The server's authority as a UDP proxy.
    pub(super) fn proxy(&self) -> &str {
        &self.proxy
    }

    /// The fields of a CONNECT-UDP request on `connection`, after the pseudo-header fields:
    /// `capsule-protocol` alone once connection-level session authentication is active on
    /// `connection`, and credentials plus `capsule-protocol` until then.
    pub(super) fn udp_fields_for(&self, connection: &ClientConnection) -> &Fields {
        if connection.session_authenticated() {
            &self.udp_session_fields
        } else {
            &self.udp_fields
        }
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
    /// is logged and counted as any failure is, and the requests that waited behind it take that
    /// failure: they are refused and counted in the run of failures. The start itself is no request
    /// and is not counted. It starts no wait before the next attempt: a request that arrives after
    /// it makes an attempt of its own at once, as the first request would if this attempt had not
    /// been made.
    pub(super) async fn open_at_start(&self) {
        let _ = self.connect(Asker::Start).await;
    }

    /// [`Link::connection`] for `asker`.
    async fn connect(&self, asker: Asker) -> Option<Arc<ClientConnection>> {
        // Read before the wait. The lock orders the read after the wait with the increment.
        let failures = self.failures.load(Ordering::Relaxed);
        let mut state = self.state.lock().await;
        let mut heal_failed = None;
        let mut stalled_previous = None;
        if let State::Connected(current) = &*state {
            // A connection the machine slept through is closed here, and the request goes on to an
            // attempt. A stalled connection is detached for new requests while open tunnels keep
            // it alive. When an upstream SOCKS5 proxy closed its UDP association, `heal` opens a
            // replacement association and moves the connection onto it if the proxy answers now;
            // otherwise the dead connection is closed and the proxy error is reported at once.
            if current.connection.takes_requests() && !current.rule.check() {
                let carrier_ok = match &self.proxy_carrier {
                    None => true,
                    Some(carrier) if carrier.is_alive() => true,
                    Some(carrier) => {
                        let before_heal =
                            (self.endpoint.path_events(), self.endpoint.received().now());
                        match carrier.heal().await {
                            Ok(()) => true,
                            Err(error) => {
                                current.connection.quic().close(
                                    h3api::varint(Code::H3_NO_ERROR),
                                    b"the SOCKS5 proxy ended its UDP association",
                                );
                                heal_failed = Some((
                                    before_heal,
                                    Failed {
                                        error,
                                        step: Step::Retarget,
                                        flights: 0,
                                        received: None,
                                    },
                                ));
                                false
                            }
                        }
                    }
                };
                if carrier_ok {
                    if current.stall.is_stalled() {
                        stalled_previous = Some(Arc::downgrade(&current.connection));
                    } else {
                        return Some(current.connection.clone());
                    }
                }
            }
            *state = State::Idle;
        }
        let ((path_events, now), result) = match heal_failed {
            Some((before_heal, failed)) => (before_heal, Err(failed)),
            None => {
                if self.failures.load(Ordering::Relaxed) != failures {
                    return state.refuse(asker);
                }
                let path_events = self.endpoint.path_events();
                let now = self.endpoint.received().now();
                // A wait that no longer holds is dropped, so the wait after the next failure is
                // the first.
                if state.retry_waiting(path_events, now) {
                    return state.refuse(asker);
                }
                ((path_events, now), self.open(state.outage(), now).await)
            }
        };

        match result {
            Ok(connection) => {
                let rule = Arc::new(SleepRule::new(
                    self.endpoint.received().clone(),
                    connection.quic().clone(),
                ));
                let stall = Arc::new(StallRule::new(connection.quic().clone()));
                let connection = Arc::new(connection);
                self.log_end(&connection, rule.clone(), stall.clone());
                self.release_after_goaway(&connection);
                self.protect(&connection);
                *state = State::Connected(Current {
                    connection: connection.clone(),
                    rule,
                    stall,
                });
                drop(state);
                if let Some(old) = stalled_previous.and_then(|weak| weak.upgrade())
                    && old.takes_requests()
                {
                    // The replacement handshake proved the path is back. Queueing a two-byte
                    // control-stream frame wakes the surviving stalled connection to transmit at
                    // once and trigger RACK recovery on its open tunnels without waiting for its
                    // backed-off PTO.
                    let _ = old.send_keep_alive().await;
                }
                Some(connection)
            }
            Err(failed) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
                // Surge's first request comes about half a second after the start, inside the
                // first wait, so a failure at the start leaves it to make its own attempt.
                let reason = format!("{:#}", failed.error);
                if let Some(reason) = state.record_failure(asker, path_events, now, reason) {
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
                }
                state.refuse(asker)
            }
        }
    }

    /// The run of failed attempts, while the last attempt failed.
    pub(super) async fn outage(&self) -> Option<Outage> {
        self.state.lock().await.outage()
    }

    /// Starts a task that clears [`State::Connected`] once `connection` has received GOAWAY, if it
    /// is still stored there.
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
            if matches!(
                &*state,
                State::Connected(current) if !current.connection.takes_requests()
            ) {
                *state = State::Idle;
            }
        });
    }

    /// Starts a task that writes how `connection` ended, once it has: the reason, the server's
    /// close code, the age in seconds and whether GOAWAY came first, then quinn's counts of the
    /// connection: the datagrams and bytes it sent and received, the packets it declared lost, the
    /// smoothed round trip time, and the ACK frames it sent and received.
    ///
    /// Until then the task wakes on a jittered interval between
    /// [`crate::quic::CLIENT_KEEP_ALIVE_MIN`] and [`crate::quic::CLIENT_KEEP_ALIVE_MAX`], applies
    /// `rule`, and sends a two-byte RFC 9114 §7.2.8 keep-alive frame on the HTTP/3 control stream
    /// when no outbound `STREAM` or `DATAGRAM` frames left since the previous tick. A close by the
    /// rule opens nothing; its reason is `slept`, with the whole seconds slept during the silence
    /// in `slept_s`, and there is no code.
    ///
    /// The counts are quinn's, so they count the QUIC datagrams and not what the layers under quinn
    /// add or send of their own: the trailers and the repairs of forward error correction are not
    /// in them.
    ///
    /// The task also watches the connection's congestion controller, as the server's connection
    /// task does (`congestion::watch_controller`, with silence tickets enabled and waking quinn's
    /// driver through [`h3api::Closer::wake_driver`] for D158 post-outage uplink recovery). When a
    /// panic has failed the controller it writes one error line and closes the connection with
    /// H3_INTERNAL_ERROR, so that the connection does not go on under the failed controller's
    /// window of two packets. The tunnels on it end as on any close by this client, it takes no
    /// more requests ([`ClientConnection::takes_requests`]), and the next request opens a new
    /// connection. Before writing `i5hynbmv`, the task emits [`crate::congestion::Record::log_at_close`]
    /// at `volto::congestion::record` debug level when the controller still has a record.
    ///
    /// The task holds a handle of the QUIC connection and a [`std::sync::Weak`] reference to
    /// `connection`, so it keeps nothing open: the drop of `connection` closes the QUIC connection
    /// whatever handles remain.
    fn log_end(
        &self,
        connection: &Arc<ClientConnection>,
        rule: Arc<SleepRule>,
        stall: Arc<StallRule>,
    ) {
        let quic = connection.quic().clone();
        let weak = Arc::downgrade(connection);
        let closer = connection.closer();
        let waker = connection.closer();
        let goaway = connection.goaway();
        let server = self.server.to_string();
        let opened = Instant::now();
        tokio::spawn(async move {
            let closed = quic.closed();
            tokio::pin!(closed);
            let controller = crate::congestion::watch_controller(quic.clone(), true, move || {
                waker.wake_driver();
            });
            tokio::pin!(controller);
            let tx_work = |q: &quicapi::Connection| {
                let f = q.stats().frame_tx;
                f.stream.saturating_add(f.datagram)
            };
            let mut last_tx_work = tx_work(&quic);
            let mut next_keep_alive = Instant::now()
                + crate::jitter::between(
                    crate::quic::CLIENT_KEEP_ALIVE_MIN,
                    crate::quic::CLIENT_KEEP_ALIVE_MAX,
                );
            let mut stall_tick = tokio::time::interval_at(
                Instant::now() + STALL_CHECK_INTERVAL,
                STALL_CHECK_INTERVAL,
            );
            stall_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut watching = true;
            let error = loop {
                tokio::select! {
                    biased;
                    error = &mut closed => break error,
                    ended = &mut controller, if watching => {
                        watching = false;
                        if let crate::congestion::Ended::Failed(failure) = ended {
                            error!(
                                log_id = "selaej2v",
                                %server,
                                "the congestion controller stopped on a panic; closing the \
                                 connection, and the next request opens a new one"
                            );
                            closer.close_internal("an internal error");
                            failure.release_window();
                            closer.wake_driver();
                        }
                    }
                    _ = stall_tick.tick() => {
                        stall.poll(&weak, &server).await;
                    }
                    () = tokio::time::sleep_until(next_keep_alive) => {
                        next_keep_alive = Instant::now()
                            + crate::jitter::between(
                                crate::quic::CLIENT_KEEP_ALIVE_MIN,
                                crate::quic::CLIENT_KEEP_ALIVE_MAX,
                            );
                        rule.check();
                        if rule.closed().is_none() {
                            let current_work = tx_work(&quic);
                            if current_work <= last_tx_work
                                && let Some(conn) = weak.upgrade()
                                && conn.send_keep_alive().await
                            {
                                last_tx_work = current_work.saturating_add(1);
                            } else {
                                last_tx_work = current_work;
                            }
                        }
                    }
                }
            };
            let slept = rule.closed().map(Silence::slept);
            let (reason, code) = match slept {
                Some(_) => ("slept", None),
                None => crate::quic::client_ending(error),
            };
            let stats = quic.stats();
            if let Ok(controller) = quic
                .congestion_state()
                .into_any()
                .downcast::<crate::congestion::Guarded>()
                && let Some(record) = controller.record()
            {
                record.log_at_close(quic.remote_address());
            }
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

    /// The attempt [`Link::open`] runs, which records in `progress` the step it is in. For a name
    /// it asks Surge where the server is and has the endpoint send there through that interface;
    /// then it runs the QUIC and the HTTP/3 handshakes.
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
            Address::Proxied { .. } => {
                let peer = self
                    .proxy_carrier
                    .as_ref()
                    .expect("Address::Proxied builds a proxy carrier")
                    .quinn_peer();
                (peer, None)
            }
        };
        progress().step = Step::Retarget;
        if let Some(carrier) = &self.proxy_carrier {
            carrier.ensure_associated().await?;
        } else {
            let interface = route
                .as_ref()
                .map(|route| crate::quic::interface_index(&route.interface))
                .transpose()?;
            // For an IP address the target never changes. On Network.framework, an endpoint whose
            // fallback could not open its socket opens it here; otherwise this moves nothing.
            self.endpoint.retarget(Target { remote, interface }).await?;
        }
        // A flow of an older connection to `remote` may be one the server process there no
        // longer holds, which would then read nothing of this handshake framed under it.
        if let Some(flows) = self.endpoint.fec() {
            flows.forget_peer(remote);
        }
        let started = Instant::now();
        progress().step = Step::Answer;
        let quic =
            flights::quic_handshake(&self.endpoint, &self.sni, remote, &progress, began).await?;
        let flights = {
            let mut progress = progress();
            progress.step = Step::Http3;
            progress.quic = Some(quic.clone());
            progress.flights
        };
        let handshake = quic
            .handshake_data()
            .and_then(|data| data.downcast::<HandshakeData>().ok());
        let connection = ClientConnection::handshake_with(
            quic.clone(),
            crate::quic::CLIENT_IDLE_TIMEOUT,
            crate::quic::SEND_WINDOW,
            Arc::default(),
            h3api::Extensions {
                fec: self.endpoint.fec().is_some(),
                session: true,
            },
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

    /// A connection for a request that `rejected` reset with H3_REQUEST_REJECTED ([`rejected`]), or
    /// `None` when the request is not to be sent again.
    ///
    /// The request goes to another connection, as RFC 9114 §5.2 says of a request at or past the
    /// identifier of a GOAWAY:
    ///
    //= https://www.rfc-editor.org/rfc/rfc9114#section-5.2
    //# Clients can safely retry unprocessed requests on a
    //# different HTTP connection.
    ///
    /// So this waits, up to [`REJECTION_WAIT`], until `rejected` has received GOAWAY or has ended,
    /// either of which stops it taking requests, and then asks for a connection as a new request
    /// does. The reset and the GOAWAY come on different streams and are read by different tasks, so
    /// the reset can be read first. A connection that still takes requests after the wait gives
    /// `None`.
    pub(super) async fn after_rejection(
        &self,
        rejected: &ClientConnection,
    ) -> Option<Arc<ClientConnection>> {
        let mut goaway = rejected.goaway();
        let quic = rejected.quic().clone();
        let gone = async {
            tokio::select! {
                // An error is the sender gone, which only the connection's drop does.
                _ = goaway.wait_for(Option::is_some) => {}
                _ = quic.closed() => {}
            }
        };
        tokio::time::timeout(REJECTION_WAIT, gone).await.ok()?;
        self.connection().await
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

    /// Completes once the QUIC endpoint has stopped on a socket panic or fatal
    /// non-`ConnectionReset` receive error.
    pub(super) async fn endpoint_stopped(&self) {
        self.endpoint.stopped().await;
    }

    /// The shared receive/boundary record of the endpoint, for tests that inject endpoint loss.
    #[cfg(test)]
    pub(super) fn received(&self) -> &crate::quic::Received {
        self.endpoint.received()
    }
}

/// Whether the server reset a request with H3_REQUEST_REJECTED, which RFC 9114 §8.1 defines as:
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-8.1
//# H3_REQUEST_REJECTED (0x010b):  A server rejected a request without
//# performing any application processing.
///
/// RFC 9114 §4.1.1 says what the client may then do:
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-4.1.1
//# The client can treat requests rejected by the
//# server as though they had never been sent at all, thereby allowing
//# them to be retried later.
///
/// A volto server resets in this way a request that arrives at or past the identifier of the GOAWAY
/// it sent. A connection the server closes with that code is a connection error, not a reset, and
/// is not this.
pub(super) fn rejected(error: &StreamError) -> bool {
    h3api::peer_reset_code(error) == Some(Code::H3_REQUEST_REJECTED.value())
}

#[cfg(test)]
pub(super) mod tests;
