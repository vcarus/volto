//! The QUIC connection to the server, and its replacement.
//!
//! The link opens no connection until the first request needs one. A server
//! may close a connection on which no request has authenticated, and `bauta`
//! has no request to send before its first SOCKS5 client. After that the
//! connection is kept open by its keep-alive, and every tunnel goes on it.
//!
//! A connection stops taking new tunnels when it ends or when the server sends
//! GOAWAY. The next request then opens a new connection. A connection that
//! ended takes its tunnels with it. A connection that received GOAWAY keeps
//! its tunnels: the link lets go of it when the GOAWAY arrives, so only its
//! tunnels hold it, and the last one to end closes it. Without that, a
//! connection with no tunnel would stay open on its keep-alive, and a server
//! that waits for its clients to close would never finish its drain.
//!
//! When the server's address is a host name, each attempt first asks Surge for
//! the name's address and the interface to send through, and has the endpoint
//! send there. For an IP address each attempt names that address, which
//! moves the endpoint only after a failed fallback (`quic::nw`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tracing::{debug, error, info};

use super::as_client::AsClient;
use super::config::Address;
use super::{surge, udp};
use crate::h3api::{self, ClientConnection, Code, Fields};
use crate::logfmt::or_dash;
use crate::quic::{ClientEndpoint, Target};
use crate::tls::HandshakeData;

/// How long an attempt may take: the questions to Surge for a name, and the
/// QUIC and HTTP/3 handshakes.
///
/// A request that finds no connection waits this long at most before its
/// SOCKS5 client is told the server cannot be reached.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The wait after a failed attempt before the next one.
const FIRST_RETRY_DELAY: Duration = Duration::from_millis(500);

/// The longest wait between attempts. Each failure doubles the wait up to
/// this, and a success resets it.
const LAST_RETRY_DELAY: Duration = Duration::from_secs(10);

/// The connection to the server.
pub(super) struct Link {
    endpoint: ClientEndpoint,
    server: Address,
    sni: String,
    /// The server's authority as a UDP proxy, which every CONNECT-UDP request
    /// names: the SNI and the server's port.
    proxy: String,
    /// The fields of every CONNECT-UDP request, after the pseudo-header
    /// fields.
    udp_fields: Fields,
    /// Held across an attempt, so that requests arriving during it wait for
    /// its result instead of starting attempts of their own. Shared with the
    /// task [`Link::release_after_goaway`] starts.
    state: Arc<Mutex<State>>,
    /// One permit for each UDP flow that may be open, over every association:
    /// [`super::MAX_UDP_FLOWS`].
    udp_flows: Arc<Semaphore>,
}

/// The connection and the record of failed attempts.
#[derive(Default)]
struct State {
    /// The connection new tunnels go to. A GOAWAY clears it, but a request
    /// may arrive before that has happened, and the connection may also have
    /// ended; [`ClientConnection::takes_requests`] says whether it takes one.
    current: Option<Arc<ClientConnection>>,
    /// After a failed attempt: when the next may start, and the wait that
    /// came before it.
    retry: Option<(Instant, Duration)>,
    /// The reason of the last failure that was logged. A failure with the same
    /// reason is not logged again until an attempt succeeds.
    logged: Option<String>,
}

impl Link {
    /// A link to `server` over `endpoint`, sending `sni`, whose requests
    /// carry `credentials`.
    pub(super) fn new(
        endpoint: ClientEndpoint,
        server: Address,
        sni: String,
        credentials: &Fields,
    ) -> Self {
        Self {
            endpoint,
            proxy: format!("{sni}:{}", server.port()),
            udp_fields: udp::request_fields(credentials),
            server,
            sni,
            state: Arc::default(),
            udp_flows: Arc::new(Semaphore::new(super::MAX_UDP_FLOWS)),
        }
    }

    /// A permit to open one UDP flow, or `None` when every flow the link
    /// allows is open. The flow gives it back when the permit is dropped.
    pub(super) fn udp_flow(&self) -> Option<OwnedSemaphorePermit> {
        self.udp_flows.clone().try_acquire_owned().ok()
    }

    /// The server's authority as a UDP proxy.
    pub(super) fn proxy(&self) -> &str {
        &self.proxy
    }

    /// The fields of every CONNECT-UDP request, after the pseudo-header
    /// fields.
    pub(super) fn udp_fields(&self) -> &Fields {
        &self.udp_fields
    }

    /// A connection that takes new requests, opened now if there is none.
    ///
    /// `None` when no connection could be opened, or when the last attempt
    /// failed and the wait after it has not passed. The failure is logged
    /// here.
    pub(super) async fn connection(&self) -> Option<Arc<ClientConnection>> {
        let mut state = self.state.lock().await;
        if let Some(current) = &state.current
            && current.takes_requests()
        {
            return Some(current.clone());
        }
        if state.retry.is_some_and(|(at, _)| Instant::now() < at) {
            return None;
        }

        match self.open().await {
            Ok(connection) => {
                self.release_after_goaway(&connection);
                let connection = Arc::new(connection);
                *state = State {
                    current: Some(connection.clone()),
                    ..State::default()
                };
                Some(connection)
            }
            Err(failure) => {
                let delay = state.retry.map_or(FIRST_RETRY_DELAY, |(_, last)| {
                    (last * 2).min(LAST_RETRY_DELAY)
                });
                state.retry = Some((Instant::now() + delay, delay));
                let reason = format!("{failure:#}");
                if state.logged.as_ref() != Some(&reason) {
                    error!(
                        log_id = "sb751up7",
                        server = %self.server,
                        reason = %reason,
                        "cannot connect to the server; further failures are logged only when \
                         the reason changes or after a connection succeeds"
                    );
                    state.logged = Some(reason);
                }
                None
            }
        }
    }

    /// Starts a task that clears [`State::current`] once `connection` has
    /// received GOAWAY, if it is still stored there.
    ///
    /// The task holds no reference to the connection, so after the GOAWAY
    /// only the connection's tunnels hold it. The watch receiver reports its
    /// sender gone once the connection and every stream of it are dropped, so
    /// the task ends with the connection.
    fn release_after_goaway(&self, connection: &ClientConnection) {
        let mut goaway = connection.goaway();
        let state = Arc::downgrade(&self.state);
        let server = self.server.to_string();
        tokio::spawn(async move {
            // An identifier, or the sender gone: either way the connection
            // takes no new request.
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
            }
        });
    }

    /// Runs one attempt within [`HANDSHAKE_TIMEOUT`]. For a name it asks
    /// Surge where the server is and has the endpoint send there through that
    /// interface; then it runs the QUIC and the HTTP/3 handshakes.
    async fn open(&self) -> Result<ClientConnection> {
        let (connection, handshake, route, took) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let (remote, route) = match &self.server {
                // The target never changes. On Network.framework, an
                // endpoint whose fallback could not open its socket opens it
                // here; otherwise this moves nothing.
                Address::Ip(address) => {
                    self.endpoint
                        .retarget(Target {
                            remote: *address,
                            interface: None,
                        })
                        .await?;
                    (*address, None)
                }
                Address::Name { name, port, cli } => {
                    let route = surge::route(cli, name).await?;
                    let remote = SocketAddr::new(route.address, *port);
                    let interface = crate::quic::interface_index(&route.interface)?;
                    self.endpoint
                        .retarget(Target {
                            remote,
                            interface: Some(interface),
                        })
                        .await?;
                    (remote, Some(route))
                }
            };
            let started = Instant::now();
            let quic = self.endpoint.connect(remote, &self.sni)?.await?;
            let handshake = quic
                .handshake_data()
                .and_then(|data| data.downcast::<HandshakeData>().ok());
            let connection = ClientConnection::handshake(
                quic,
                crate::quic::CLIENT_IDLE_TIMEOUT,
                crate::quic::SEND_WINDOW,
                Arc::default(),
            )
            .await
            .map_err(AsClient)?;
            anyhow::Ok((connection, handshake, route, started.elapsed()))
        })
        .await
        .context("the attempt did not finish in time")??;

        info!(
            log_id = "rz70dow1",
            server = %self.server,
            address = %or_dash(route.as_ref().map(|route| route.address)),
            interface = %or_dash(route.as_ref().map(|route| &route.interface)),
            datapath = %self.endpoint.datapath(),
            handshake_ms = took.as_millis(),
            ech = handshake.as_ref().is_some_and(|data| data.ech_accepted),
            group = %or_dash(handshake.and_then(|data| data.group)),
            "connected to the server"
        );
        Ok(connection)
    }

    /// Closes every connection the link has opened with H3_NO_ERROR: the
    /// current one, and any that received GOAWAY and still carries tunnels.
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
