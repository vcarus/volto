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
//! the name's address and the interface to send through, and moves the
//! endpoint to a socket bound to that interface unless it is on one already.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tracing::{error, info};

use super::config::Address;
use super::surge;
use crate::h3api::{self, ClientConnection, Code};
use crate::logfmt::or_dash;
use crate::quicapi;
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
    endpoint: quicapi::Endpoint,
    server: Address,
    sni: String,
    /// The server's authority as a UDP proxy, which every CONNECT-UDP request
    /// names: the SNI and the server's port.
    proxy: String,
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
    /// What the endpoint's socket is bound to, once an attempt for a name has
    /// bound it.
    socket: Option<Binding>,
}

/// The family and the interface of a socket bound to an interface.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    ipv6: bool,
    interface: NonZeroU32,
}

impl Link {
    /// A link to `server` over `endpoint`, sending `sni`.
    pub(super) fn new(endpoint: quicapi::Endpoint, server: Address, sni: String) -> Self {
        Self {
            endpoint,
            proxy: format!("{sni}:{}", server.port()),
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

        match self.open(&mut state.socket).await {
            Ok(connection) => {
                self.release_after_goaway(&connection);
                let connection = Arc::new(connection);
                *state = State {
                    current: Some(connection.clone()),
                    socket: state.socket,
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
        tokio::spawn(async move {
            // An identifier, or the sender gone: either way the connection
            // takes no new request.
            let _ = goaway.wait_for(Option::is_some).await;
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
    /// Surge where the server is and moves the endpoint to a socket on that
    /// interface; then it runs the QUIC and the HTTP/3 handshakes.
    async fn open(&self, socket: &mut Option<Binding>) -> Result<ClientConnection> {
        let (connection, handshake, route, took) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let (remote, route) = match &self.server {
                Address::Ip(address) => (*address, None),
                Address::Name { name, port, cli } => {
                    let route = surge::route(cli, name).await?;
                    let wanted = Binding {
                        ipv6: route.address.is_ipv6(),
                        interface: crate::quic::interface_index(&route.interface)?,
                    };
                    rebind(&self.endpoint, socket, wanted)?;
                    (SocketAddr::new(route.address, *port), Some(route))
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
            .await?;
            anyhow::Ok((connection, handshake, route, started.elapsed()))
        })
        .await
        .context("the attempt did not finish in time")??;

        info!(
            log_id = "rz70dow1",
            server = %self.server,
            address = %or_dash(route.as_ref().map(|route| route.address)),
            interface = %or_dash(route.as_ref().map(|route| &route.interface)),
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

/// Moves `endpoint` to a new socket of `wanted`'s family, bound to `wanted`'s
/// interface, unless `bound` says its socket is one already.
///
/// quinn moves the endpoint's open connections to the new socket with it.
fn rebind(
    endpoint: &quicapi::Endpoint,
    bound: &mut Option<Binding>,
    wanted: Binding,
) -> Result<()> {
    if *bound != Some(wanted) {
        let socket = crate::quic::client_socket(wanted.ipv6, Some(wanted.interface))?;
        endpoint
            .rebind(socket)
            .context("failed to move the endpoint to the new socket")?;
        *bound = Some(wanted);
    }
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn index(name: &str) -> NonZeroU32 {
        crate::quic::interface_index(name).expect("an interface")
    }

    /// An interface of this host other than `lo0`. Binding a socket to it
    /// needs no address on it, and the test sends nothing.
    fn another_interface() -> NonZeroU32 {
        let lo0 = index("lo0").get();
        nix::net::if_::if_nameindex()
            .expect("the list of interfaces")
            .iter()
            .map(|interface| interface.index())
            .find(|&index| index != lo0)
            .and_then(NonZeroU32::new)
            .expect("a second interface")
    }

    /// A new socket has a new local address: a new port, or the other family
    /// for a change of family. So a local address that stays the same is a
    /// socket that stayed.
    #[tokio::test]
    async fn the_socket_is_replaced_when_the_family_or_the_interface_changes() {
        let tls = crate::tls::client_config(crate::tls::ClientSettings::new([0; 32]))
            .expect("a TLS configuration");
        let socket = crate::quic::client_socket(false, None).expect("a socket");
        let endpoint = crate::quic::client_endpoint(socket, tls).expect("an endpoint");
        let (lo0, other) = (index("lo0"), another_interface());
        let mut bound = None;
        let mut before = endpoint.local_addr().expect("the local address");
        for (ipv6, interface, replaced) in [
            (false, lo0, true),
            (false, lo0, false),
            (true, lo0, true),
            (true, lo0, false),
            (true, other, true),
            (false, other, true),
            (false, lo0, true),
        ] {
            let wanted = Binding { ipv6, interface };
            rebind(&endpoint, &mut bound, wanted).expect("the rebind");
            let after = endpoint.local_addr().expect("the local address");
            assert_eq!(after.is_ipv6(), ipv6, "{after}");
            assert_eq!(after != before, replaced, "{before} then {after}");
            assert!(bound == Some(wanted));
            before = after;
        }
    }

    /// The socket a rebind uses is bound to its interface, and one of IPv6
    /// takes IPv6 only.
    #[test]
    fn the_new_socket_is_bound_to_its_interface() {
        let lo0 = index("lo0");
        let v4 = crate::quic::client_socket(false, Some(lo0)).expect("a socket");
        let v4 = socket2::SockRef::from(&v4);
        assert_eq!(v4.device_index_v4().expect("IP_BOUND_IF"), Some(lo0));

        let v6 = crate::quic::client_socket(true, Some(lo0)).expect("a socket");
        let v6 = socket2::SockRef::from(&v6);
        assert_eq!(v6.device_index_v6().expect("IPV6_BOUND_IF"), Some(lo0));
        assert!(v6.only_v6().expect("IPV6_V6ONLY"));

        let unbound = crate::quic::client_socket(false, None).expect("a socket");
        let unbound = socket2::SockRef::from(&unbound);
        assert_eq!(unbound.device_index_v4().expect("IP_BOUND_IF"), None);
    }
}
