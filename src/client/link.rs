//! The QUIC connection to the server, and its replacement.
//!
//! The link opens its first connection when the client starts to serve ([`Link::open_at_start`]):
//! Surge starts `bauta` when a request is coming, so the request finds the connection open or being
//! opened. A request that finds no connection that takes requests opens the next one. A server
//! closes a connection on which no request has authenticated once its bound for that has passed,
//! and `bauta` sends no request before its first SOCKS5 client, except the one for forward error
//! correction. Otherwise the connection is kept open by its keep-alive, and every tunnel goes on
//! it.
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
mod state;

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, Weak};
use std::time::Duration;

use anyhow::Result;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::{debug, error, info};

#[cfg(test)]
pub(crate) use self::flights::{
    EVENT_FLIGHT_SPACING, EVENT_FLIGHTS, MAX_FLIGHTS as MAX_HANDSHAKE_FLIGHTS, Plan as FlightPlan,
    SILENT_FLIGHTS_AT,
};
pub(super) use self::state::Outage;
#[cfg(test)]
use self::state::Retry;
use self::state::{Asker, Current, Failed, Progress, State, Step};
#[cfg(test)]
pub(crate) use self::state::{Asker as LinkAsker, State as LinkState};
#[cfg(any(test, kani))]
pub(crate) use self::state::{FIRST_RETRY_DELAY, LAST_RETRY_DELAY};
#[cfg(kani)]
pub(crate) use self::state::{next_retry_delay, retry_jitter_bounds};
use super::as_client::AsClient;
use super::config::Address;
use super::sleep::{Silence, SleepRule};
use super::stall::{STALL_CHECK_INTERVAL, StallRule};
use super::{surge, udp};
use crate::h3api::{self, ClientConnection, Code, Fields, StreamError};
use crate::logfmt::or_dash;
#[cfg(test)]
use crate::quic::clocks::MEASURABLE_SLEEP;
use crate::quic::clocks::Reading;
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

/// The longest wait, after the server rejected a request with H3_REQUEST_REJECTED, for the GOAWAY
/// or the end of the connection that rejected it ([`Link::after_rejection`]).
///
/// Our choice. A server that rejects a request because of its GOAWAY has written the GOAWAY first,
/// so it arrives with the reset, or one probe timeout later when its packet was lost: well under a
/// second on the paths this client serves. A connection that neither sent GOAWAY nor ended within
/// this time still takes requests, and the request is not sent again.
const REJECTION_WAIT: Duration = Duration::from_secs(2);

/// Reloadable link settings read per connection attempt or tunnel setup without holding a lock
/// across `.await` (D22, D139).
pub(super) struct LinkConfig {
    pub(super) sni: String,
    /// The server's authority as a UDP proxy, which every CONNECT-UDP request names: the SNI and
    /// the server's port.
    pub(super) proxy: String,
    /// The fields of a CONNECT request before session authentication is active, and of the request
    /// that asks for forward error correction: the credentials.
    pub(super) credentials: Fields,
    /// The fields of a CONNECT-UDP request before session authentication is active, after the
    /// pseudo-header fields.
    pub(super) udp_fields: Fields,
    /// With `server.fec`, the ceiling the client asks for.
    pub(super) fec: Option<Ceiling>,
    /// Path to `surge-cli` when `server` is [`Address::Name`], reloadable on `SIGHUP`.
    pub(super) surge_cli: Option<PathBuf>,
}

/// How a [`Link`] addresses and routes to its server across `bauta` and [`super::InProcessClient`].
pub(super) enum LinkTarget {
    /// Configured `bauta` address (`Address::Ip`, `Address::Name`, or `Address::Proxied`).
    Config(Address),
    /// Direct OS datapath resolved per connection attempt by an injected [`RouteResolver`].
    ///
    /// [`RouteResolver`]: super::inprocess::RouteResolver
    DirectResolver {
        label: String,
        port: u16,
        resolver: Arc<dyn super::inprocess::RouteResolver>,
    },
    /// Custom in-process [`DatagramTransport`](crate::quic::DatagramTransport) with a fixed
    /// synthetic QUIC peer address.
    CustomTransport {
        label: String,
        port: u16,
        peer: SocketAddr,
    },
}

impl LinkTarget {
    fn port(&self) -> u16 {
        match self {
            Self::Config(address) => address.port(),
            Self::DirectResolver { port, .. } | Self::CustomTransport { port, .. } => *port,
        }
    }
}

impl fmt::Display for LinkTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(address) => address.fmt(f),
            Self::DirectResolver { label, .. } | Self::CustomTransport { label, .. } => {
                f.write_str(label)
            }
        }
    }
}

/// The connection to the server.
pub(super) struct Link {
    endpoint: ClientEndpoint,
    proxy_carrier: Option<super::proxy::Proxy>,
    server: LinkTarget,
    /// Cached formatted `server` label cloned into per-connection background tasks.
    server_label: Arc<str>,
    /// Whether HTTP/3 handshakes advertise connection-level session authentication.
    session_auth: bool,
    /// Hot-reloadable settings swapped atomically on `SIGHUP` (D22).
    config: RwLock<Arc<LinkConfig>>,
    /// Empty fields for CONNECT requests once connection-level session authentication is active.
    empty_fields: Fields,
    /// The fields of a CONNECT-UDP request once connection-level session authentication is active,
    /// after the pseudo-header fields (`capsule-protocol` alone).
    udp_session_fields: Fields,
    /// Held across an attempt, so that requests arriving during it wait for its result instead of
    /// starting attempts of their own. Shared with the task [`Link::release_after_goaway`] starts.
    state: Arc<Mutex<State>>,
    /// How many attempts have failed, advanced under `state`'s lock. A request reads it before it
    /// waits for the lock, so it can tell that an attempt failed while it waited.
    failures: AtomicU64,
    /// One permit for each UDP flow that may be open, over every association:
    /// [`super::MAX_UDP_FLOWS`].
    udp_flows: Arc<udp::Permits>,
    /// Last verified Surge route for `Address::Name`, reused only when a transient lookup fails
    /// while the physical interface still exists on the host (D139).
    route_cache: surge::RouteCache,
}

/// Clears a cached Surge route when an attempt that relied on it returns an error or is cancelled
/// by [`HANDSHAKE_TIMEOUT`], preventing `bauta` from staying pinned to a stale IP or interface.
struct ClearRouteOnFailure<'a> {
    cache: &'a surge::RouteCache,
    armed: bool,
}

impl Drop for ClearRouteOnFailure<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.cache.clear();
        }
    }
}

/// Outcome of inspecting an existing [`State::Connected`] slot in [`Link::connect`].
enum Existing {
    /// Keep using this live connection.
    Reuse(Arc<ClientConnection>),
    /// Drop this slot and open a replacement connection, optionally waking a surviving stalled
    /// connection once the replacement handshake proves the path is back.
    Replace {
        stalled_previous: Option<Weak<ClientConnection>>,
    },
    /// Healing the upstream SOCKS5 UDP association failed; report that failure directly without
    /// opening a fresh attempt.
    HealFailed {
        before: (u64, Reading),
        failed: Failed,
    },
}

/// Sums outbound `STREAM` and `DATAGRAM` frames from a `ConnectionStats` snapshot.
fn tx_work_from_stats(stats: &quicapi::ConnectionStats) -> u64 {
    stats
        .frame_tx
        .stream
        .saturating_add(stats.frame_tx.datagram)
}

/// Counts outbound `STREAM` and `DATAGRAM` frames on `quic`, or returns `None` while an open D158
/// silence ticket is present so `quic.stats()` never consumes the ticket before quinn's driver.
#[cfg(test)]
pub(super) fn tx_work(quic: &quicapi::Connection) -> Option<u64> {
    let stats = crate::congestion::stats_if_no_open_ticket(quic)?;
    Some(tx_work_from_stats(&stats))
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
        Self::new_with_target(
            endpoint,
            LinkTarget::Config(server),
            sni,
            credentials,
            fec,
            true,
        )
    }

    /// Builds a [`Link`] for [`super::InProcessClient`] with explicit `session_auth` control.
    pub(super) fn new_with_target(
        endpoint: ClientEndpoint,
        server: LinkTarget,
        sni: String,
        credentials: Fields,
        fec: Option<Ceiling>,
        session_auth: bool,
    ) -> Self {
        let proxy_carrier = match &server {
            LinkTarget::Config(Address::Proxied { target, proxy }) => Some(
                super::proxy::Proxy::new(endpoint.proxy_rebinder(), *proxy, target),
            ),
            LinkTarget::Config(Address::Ip(_) | Address::Name { .. })
            | LinkTarget::DirectResolver { .. }
            | LinkTarget::CustomTransport { .. } => None,
        };
        let surge_cli = match &server {
            LinkTarget::Config(Address::Name { cli, .. }) => Some(cli.clone()),
            LinkTarget::Config(Address::Ip(_) | Address::Proxied { .. })
            | LinkTarget::DirectResolver { .. }
            | LinkTarget::CustomTransport { .. } => None,
        };
        let empty_fields = Fields::new();
        let udp_session_fields = udp::request_fields(&empty_fields);
        let server_label = Arc::from(server.to_string());
        let config = Arc::new(LinkConfig {
            proxy: format!("{sni}:{}", server.port()),
            udp_fields: udp::request_fields(&credentials),
            sni,
            credentials,
            fec,
            surge_cli,
        });
        Self {
            endpoint,
            proxy_carrier,
            config: RwLock::new(config),
            empty_fields,
            udp_session_fields,
            server,
            server_label,
            session_auth,
            state: Arc::default(),
            failures: AtomicU64::new(0),
            udp_flows: Arc::new(udp::Permits::new(super::MAX_UDP_FLOWS)),
            route_cache: surge::RouteCache::default(),
        }
    }

    /// Snapshots the current reloadable link settings.
    pub(super) fn config(&self) -> Arc<LinkConfig> {
        self.config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Empty fields for CONNECT requests once connection-level session authentication is active.
    pub(super) fn empty_fields(&self) -> &Fields {
        &self.empty_fields
    }

    /// The fields of a CONNECT-UDP request once connection-level session authentication is active
    /// (`capsule-protocol` alone).
    pub(super) fn udp_session_fields(&self) -> &Fields {
        &self.udp_session_fields
    }

    /// Applies reloadable settings on the QUIC endpoint first, then swaps [`LinkConfig`] so an
    /// endpoint error leaves the running link unchanged (D22).
    pub(super) fn reload_endpoint_and_link(&self, config: &super::config::Config) -> Result<()> {
        let tls = config.tls_for_mask(self.endpoint.is_masked())?;
        self.endpoint.reload(tls, config.initial_rtt)?;
        self.reload(config);
        Ok(())
    }

    /// Whether the underlying QUIC endpoint masks wire datagrams.
    pub(super) fn is_masked(&self) -> bool {
        self.endpoint.is_masked()
    }

    /// Hot-reloads TLS, `initial_rtt`, `sni`, `credentials`, and `fec` ceilings for an
    /// [`super::InProcessClient`] without dropping active connections (D22, D172).
    pub(super) fn reload_inprocess(
        &self,
        tls: quicapi::ClientConfig,
        initial_rtt: Duration,
        sni: String,
        credentials: Fields,
        fec: Option<Ceiling>,
    ) -> Result<()> {
        self.endpoint.reload(tls, initial_rtt)?;
        let mut guard = self.config.write().unwrap_or_else(PoisonError::into_inner);
        let effective_fec = match (guard.fec, fec) {
            (Some(_), Some(next)) => Some(next),
            (prev_fec, _) => prev_fec,
        };
        *guard = Arc::new(LinkConfig {
            proxy: format!("{sni}:{}", self.server.port()),
            udp_fields: udp::request_fields(&credentials),
            sni,
            credentials,
            fec: effective_fec,
            surge_cli: guard.surge_cli.clone(),
        });
        Ok(())
    }

    /// Replaces the custom [`crate::quic::DatagramTransport`] under the QUIC endpoint while
    /// preserving live QUIC connections.
    pub(super) fn rebind_transport(
        &self,
        transport: Arc<dyn crate::quic::DatagramTransport>,
        notify: bool,
    ) -> Result<()> {
        self.endpoint.rebind_transport(transport, notify)
    }

    /// Swaps reloadable link settings, preserving startup-only `server.fec` presence and
    /// `server.address` port/kind, and clears [`Self::route_cache`] when `sni` or `surge_cli`
    /// changed.
    fn reload(&self, config: &super::config::Config) {
        let mut guard = self.config.write().unwrap_or_else(PoisonError::into_inner);
        let prev = &*guard;
        let fec = match (prev.fec, config.fec) {
            (Some(_), Some(next)) => Some(next),
            (prev_fec, _) => prev_fec,
        };
        let surge_cli = match (&prev.surge_cli, &config.server) {
            (Some(_), Address::Name { cli, .. }) => Some(cli.clone()),
            (prev_cli, _) => prev_cli.clone(),
        };
        let clear_route = prev.sni != config.sni || prev.surge_cli != surge_cli;
        *guard = Arc::new(LinkConfig {
            proxy: format!("{}:{}", config.sni, self.server.port()),
            udp_fields: udp::request_fields(&config.credentials),
            sni: config.sni.clone(),
            credentials: config.credentials.clone(),
            fec,
            surge_cli,
        });
        drop(guard);
        if clear_route {
            self.route_cache.clear();
        }
    }

    /// The permits of the UDP flows, one for each flow the link allows open.
    pub(super) fn udp_flows(&self) -> &Arc<udp::Permits> {
        &self.udp_flows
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
    /// request finds the connection open or waits for this attempt as for any other. Its failure is
    /// logged and counted as any failure is, and the requests that waited behind it take that
    /// failure: they are refused and counted in the run of failures. The start itself is no request
    /// and is not counted. It starts no wait before the next attempt: a request that arrives after
    /// it makes an attempt of its own at once, as the first request would if this attempt had not
    /// been made.
    pub(super) async fn open_at_start(&self) {
        let _ = self.connect(Asker::Start).await;
    }

    /// Checks whether a [`State::Connected`] slot can still serve new requests, healing a dropped
    /// SOCKS5 proxy association if needed.
    async fn inspect_connected(&self, current: &Current) -> Existing {
        // A connection the machine slept through is closed here, and the request goes on to an
        // attempt. A stalled connection is detached for new requests while open tunnels keep it
        // alive. When an upstream SOCKS5 proxy closed its UDP association, `heal` opens a
        // replacement association and moves the connection onto it if the proxy answers now;
        // otherwise the dead connection is closed and the proxy error is reported at once.
        if !current.connection.takes_requests() || current.rule.check() {
            return Existing::Replace {
                stalled_previous: None,
            };
        }
        if let Some(carrier) = &self.proxy_carrier
            && !carrier.is_alive()
        {
            let before = (self.endpoint.path_events(), self.endpoint.received().now());
            if let Err(error) = carrier.heal().await {
                current.connection.quic().close(
                    h3api::varint(Code::H3_NO_ERROR),
                    b"the SOCKS5 proxy ended its UDP association",
                );
                return Existing::HealFailed {
                    before,
                    failed: Failed {
                        error,
                        step: Step::Retarget,
                        flights: 0,
                        received: None,
                    },
                };
            }
        }
        if current.stall.is_stalled() {
            Existing::Replace {
                stalled_previous: Some(Arc::downgrade(&current.connection)),
            }
        } else {
            Existing::Reuse(current.connection.clone())
        }
    }

    /// [`Link::connection`] for `asker`.
    async fn connect(&self, asker: Asker) -> Option<Arc<ClientConnection>> {
        // Read before the wait. The lock orders the read after the wait with the increment.
        let failures = self.failures.load(Ordering::Relaxed);
        let mut state = self.state.lock().await;
        let existing = match &*state {
            State::Connected(current) => Some(self.inspect_connected(current).await),
            State::Idle | State::Failing { .. } => None,
        };
        let (stalled_previous, ((path_events, now), result)) = match existing {
            Some(Existing::Reuse(connection)) => return Some(connection),
            Some(Existing::HealFailed { before, failed }) => {
                *state = State::Idle;
                (None, (before, Err(failed)))
            }
            other => {
                let stalled_previous = if let Some(Existing::Replace { stalled_previous }) = other {
                    *state = State::Idle;
                    stalled_previous
                } else {
                    None
                };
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
                (
                    stalled_previous,
                    ((path_events, now), self.open(state.outage(), now).await),
                )
            }
        };

        match result {
            Ok(connection) => {
                // Sample stats and awake clock once so SleepRule, StallRule, and log_end share
                // one opening snapshot without redundant QUIC mutex locks or clock syscalls.
                let stats = connection.quic().stats();
                let opened = Instant::now();
                let rule = Arc::new(SleepRule::new(
                    self.endpoint.received().clone(),
                    connection.quic().clone(),
                    &stats,
                ));
                let stall = Arc::new(StallRule::new(connection.quic().clone(), &stats, opened));
                let connection = Arc::new(connection);
                self.log_end(&connection, rule.clone(), stall.clone(), &stats, opened);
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
                    let _ = old.send_keep_alive();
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
        let server = self.server_label.clone();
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
    /// when no outbound `STREAM` or `DATAGRAM` frames left since the previous tick. It also polls
    /// `stall` every [`STALL_CHECK_INTERVAL`] until GOAWAY arrives, so a silent path cut detaches
    /// new requests onto a replacement connection without polling draining connections. A close by
    /// the sleep rule opens nothing; its reason is `slept`, with the whole seconds slept during
    /// the silence in `slept_s`, and there is no code.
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
    /// connection. Before writing `i5hynbmv`, the task emits
    /// [`crate::congestion::Record::log_at_close`] at `volto::congestion::record` debug level when
    /// the controller still has a record.
    ///
    /// The task holds a handle of the QUIC connection and a [`std::sync::Weak`] reference to
    /// `connection`, so it keeps nothing open: the drop of `connection` closes the QUIC connection
    /// whatever handles remain.
    fn log_end(
        &self,
        connection: &Arc<ClientConnection>,
        rule: Arc<SleepRule>,
        stall: Arc<StallRule>,
        stats: &quicapi::ConnectionStats,
        opened: Instant,
    ) {
        let quic = connection.quic().clone();
        let weak = Arc::downgrade(connection);
        let closer = connection.closer();
        let goaway = connection.goaway();
        let server = self.server_label.clone();
        let mut last_tx_work = tx_work_from_stats(stats);
        tokio::spawn(async move {
            let closed = quic.closed();
            tokio::pin!(closed);
            let controller = crate::congestion::watch_controller(quic.clone(), true, || {
                closer.wake_driver();
            });
            tokio::pin!(controller);
            let keep_alive_delay = crate::jitter::between(
                crate::quic::CLIENT_KEEP_ALIVE_MIN,
                crate::quic::CLIENT_KEEP_ALIVE_MAX,
            );
            let keep_alive =
                tokio::time::sleep_until(saturating_deadline(opened, keep_alive_delay));
            tokio::pin!(keep_alive);
            let mut stall_tick = tokio::time::interval_at(
                saturating_deadline(opened, STALL_CHECK_INTERVAL),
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
                    _ = stall_tick.tick(), if goaway.borrow().is_none() => {
                        stall.poll(&weak, &server);
                    }
                    () = &mut keep_alive => {
                        let now = Instant::now();
                        let delay = crate::jitter::between(
                            crate::quic::CLIENT_KEEP_ALIVE_MIN,
                            crate::quic::CLIENT_KEEP_ALIVE_MAX,
                        );
                        let next_keep_alive = saturating_deadline(now, delay);
                        keep_alive.as_mut().reset(next_keep_alive);
                        let stats = crate::congestion::stats_if_no_open_ticket(&quic);
                        rule.check_with_stats(stats.as_ref());
                        if rule.closed().is_none()
                            && let Some(stats) = stats.as_ref()
                        {
                            let current_work = tx_work_from_stats(stats);
                            if current_work <= last_tx_work
                                && let Some(conn) = weak.upgrade()
                                && conn.send_keep_alive()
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
        let cfg = self.config();
        if let (Some(flows), Some(ceiling)) = (self.endpoint.fec(), cfg.fec) {
            tokio::spawn(fec::protect(
                connection.clone(),
                flows.clone(),
                ceiling,
                cfg.sni.clone(),
                cfg.credentials.clone(),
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
        let cfg = self.config();
        let progress = || progress.lock().unwrap_or_else(PoisonError::into_inner);
        let (remote, direct_target, diag_address, diag_interface, used_cached_route) =
            match &self.server {
                LinkTarget::Config(Address::Ip(address)) => (
                    *address,
                    Some(Target {
                        remote: *address,
                        interface: None,
                    }),
                    None,
                    None,
                    false,
                ),
                LinkTarget::Config(Address::Name { name, port, cli }) => {
                    let cli = cfg.surge_cli.as_deref().unwrap_or(cli.as_path());
                    let (route, used_cache) = self.route_cache.route(cli, name).await?;
                    let remote = SocketAddr::new(route.address, *port);
                    let interface = Some(crate::quic::interface_index(&route.interface)?);
                    (
                        remote,
                        Some(Target { remote, interface }),
                        Some(route.address),
                        Some(route.interface),
                        used_cache,
                    )
                }
                LinkTarget::Config(Address::Proxied { .. }) => {
                    let peer = self
                        .proxy_carrier
                        .as_ref()
                        .expect("Address::Proxied builds a proxy carrier")
                        .quinn_peer();
                    (peer, None, None, None, false)
                }
                LinkTarget::DirectResolver { resolver, .. } => {
                    let resolved = resolver.resolve().await?;
                    let remote = super::config::canonical_socket_addr(resolved.remote);
                    (
                        remote,
                        Some(Target {
                            remote,
                            interface: resolved.interface,
                        }),
                        Some(remote.ip()),
                        resolved.interface_name,
                        false,
                    )
                }
                LinkTarget::CustomTransport { peer, .. } => (*peer, None, None, None, false),
            };
        let mut clear_cache = ClearRouteOnFailure {
            cache: &self.route_cache,
            armed: used_cached_route,
        };
        progress().step = Step::Retarget;
        if let Some(carrier) = &self.proxy_carrier {
            carrier.ensure_associated().await?;
        } else if let Some(target) = direct_target {
            // For a static IP address the target never changes. On Network.framework, an endpoint
            // whose fallback could not open its socket opens it here; otherwise this moves
            // nothing.
            self.endpoint.retarget(target).await?;
        }
        // A flow of an older connection to `remote` may be one the server process there no
        // longer holds, which would then read nothing of this handshake framed under it.
        if let Some(flows) = self.endpoint.fec() {
            flows.forget_peer(remote);
        }
        let started = Instant::now();
        progress().step = Step::Answer;
        let quic =
            flights::quic_handshake(&self.endpoint, &cfg.sni, remote, &progress, began).await?;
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
                session: self.session_auth,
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
            address = %or_dash(diag_address),
            interface = %or_dash(diag_interface.as_deref()),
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
        clear_cache.armed = false;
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

/// Clamps `base + dur` to a far-future deadline when `checked_add` overflows so periodic timers
/// never panic or spin on an already-elapsed `Instant`.
pub(super) fn saturating_deadline(base: Instant, mut dur: Duration) -> Instant {
    while dur > Duration::ZERO {
        if let Some(deadline) = base.checked_add(dur) {
            return deadline;
        }
        dur /= 2;
    }
    base
}

#[cfg(test)]
pub(super) mod tests;
