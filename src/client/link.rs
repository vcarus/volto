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

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use anyhow::Result;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tracing::{debug, error, info};

use super::as_client::AsClient;
use super::config::Address;
use super::{surge, udp};
use crate::h3api::{self, ClientConnection, Code, Fields};
use crate::logfmt::or_dash;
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
/// failed attempt began ([`ClientEndpoint::path_events`]): then the next attempt starts at once.
const FIRST_RETRY_DELAY: Duration = Duration::from_millis(500);

/// The longest wait between attempts. Each failure doubles the wait up to this. A success resets
/// it, and so does a path event.
const LAST_RETRY_DELAY: Duration = Duration::from_secs(10);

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
    /// After a failed attempt: when the next may start, the wait that came before it, and the
    /// endpoint's count of path events when the failed attempt began. The wait holds only while
    /// that count has not moved, because a failure says nothing about a path that came after it.
    retry: Option<(Instant, Duration, u64)>,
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
#[derive(Default)]
struct Progress {
    step: Step,
    /// The QUIC connection, once the QUIC handshake has completed.
    quic: Option<quicapi::Connection>,
}

/// An attempt that failed.
struct Failed {
    error: anyhow::Error,
    step: Step,
    /// What the attempt's QUIC connection received from the server: datagrams and bytes. `None`
    /// before the QUIC handshake completed, since quinn gives no counts for a handshake in progress.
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
    /// it has not passed and no path event has come since that attempt began. The failure is
    /// logged here.
    ///
    /// The count of path events is read before the attempt, not at its failure, because the event
    /// may come while the attempt is in flight.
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
        {
            return Some(current.clone());
        }
        if self.failures.load(Ordering::Relaxed) != failures {
            return state.refuse(asker);
        }
        let path_events = self.endpoint.path_events();
        state.retry = state.retry.filter(|&(_, _, seen)| seen == path_events);
        if state.retry.is_some_and(|(at, ..)| Instant::now() < at) {
            return state.refuse(asker);
        }

        match self.open(state.outage).await {
            Ok(connection) => {
                self.log_end(&connection);
                self.release_after_goaway(&connection);
                let connection = Arc::new(connection);
                self.protect(&connection);
                *state = State {
                    current: Some(connection.clone()),
                    ..State::default()
                };
                Some(connection)
            }
            Err(failed) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
                // Surge's first request comes about half a second after the start, inside the
                // first wait, so a failure at the start leaves it to make its own attempt.
                if asker == Asker::Request {
                    let delay = state.retry.map_or(FIRST_RETRY_DELAY, |(_, last, _)| {
                        (last * 2).min(LAST_RETRY_DELAY)
                    });
                    state.retry = Some((Instant::now() + delay, delay, path_events));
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
            }
        });
    }

    /// Starts a task that writes how `connection` ended, once it has: the reason, the server's
    /// close code, the age in seconds and whether GOAWAY came first, then quinn's counts of the
    /// connection: the datagrams and bytes it sent and received, the packets it declared lost, the
    /// smoothed round trip time, and the ACK frames it sent and received.
    ///
    /// The counts are quinn's, so they count the QUIC datagrams and not what the layers under quinn
    /// add or send of their own: the trailers and the repairs of forward error correction are not
    /// in them.
    ///
    /// The task holds a handle of the QUIC connection and not `connection`, so it keeps nothing
    /// open: the drop of `connection` closes the QUIC connection whatever handles remain.
    fn log_end(&self, connection: &ClientConnection) {
        let quic = connection.quic().clone();
        let goaway = connection.goaway();
        let server = self.server.to_string();
        let opened = Instant::now();
        tokio::spawn(async move {
            let (reason, code) = crate::quic::client_ending(quic.closed().await);
            let stats = quic.stats();
            info!(
                log_id = "i5hynbmv",
                %server,
                reason,
                code,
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

    /// Runs one attempt within [`HANDSHAKE_TIMEOUT`], after the run of failures `outage`, if any.
    /// A failure says the step it stopped in and what the server's datagrams had brought by then.
    async fn open(&self, outage: Option<Outage>) -> Result<ClientConnection, Failed> {
        let progress = std::sync::Mutex::new(Progress::default());
        let attempt =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, self.attempt(&progress, outage)).await;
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
        let mut connecting = self.endpoint.connect(remote, &self.sni)?;
        // Ready once the server's answer has been read, or once the handshake has failed, whose
        // error the handshake's own result gives below.
        let _ = connecting.handshake_data().await;
        progress().step = Step::Handshake;
        let quic = connecting.await?;
        *progress() = Progress {
            step: Step::Http3,
            quic: Some(quic.clone()),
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
            failed_attempts,
            refused_requests,
            failing_for_s,
            "connected to the server"
        );
        Ok(connection)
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

#[cfg(test)]
pub(super) mod tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use super::*;
    use crate::quic::Datapath;
    use crate::quicapi;

    /// A link on the socket datapath to the server at `server` on loopback, whose certificate `tls`
    /// trusts, with no credentials and no forward error correction.
    pub(in crate::client) fn loopback_link(server: SocketAddr, tls: quicapi::ClientConfig) -> Link {
        let endpoint = crate::quic::client_endpoint(
            Some(server),
            tls,
            Datapath::Socket,
            None,
            false,
            crate::config::Limits::default().initial_rtt(),
        )
        .expect("the client's endpoint");
        Link::new(
            endpoint,
            Address::Ip(server),
            "localhost".to_owned(),
            Fields::new(),
            None,
        )
    }

    /// A link to a server on loopback that refuses every connection, the number of attempts the
    /// server has refused, and the endpoint's count of path events. With `event_during`, the server
    /// advances that count before each refusal, so while the attempt is in flight.
    fn refused_link(event_during: bool) -> (Link, Arc<AtomicUsize>, Arc<AtomicU64>) {
        let (server_config, client_config) =
            crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
            .expect("the server's endpoint");
        let link = loopback_link(
            server.local_addr().expect("the server's address"),
            client_config,
        );
        let path_events = link.endpoint.path_event_counter();
        let attempts = Arc::new(AtomicUsize::new(0));
        refuse(
            server,
            attempts.clone(),
            event_during.then(|| path_events.clone()),
        );
        (link, attempts, path_events)
    }

    /// Refuses every connection `server` receives, and counts each attempt in `attempts`. With
    /// `path_events`, advances that count before each refusal.
    fn refuse(
        server: quicapi::Endpoint,
        attempts: Arc<AtomicUsize>,
        path_events: Option<Arc<AtomicU64>>,
    ) {
        tokio::spawn(async move {
            let mut seen = HashSet::new();
            while let Some(incoming) = server.accept().await {
                // An attempt's first flight may take two datagrams, each its own `Incoming`.
                if seen.insert(incoming.orig_dst_cid()) {
                    if let Some(path_events) = &path_events {
                        path_events.fetch_add(1, Ordering::Relaxed);
                    }
                    attempts.fetch_add(1, Ordering::Relaxed);
                }
                incoming.refuse();
            }
        });
    }

    /// A request inside the wait after a failed attempt starts no attempt. After a path event the
    /// next request starts one at once, and its failure starts the waits again from the first.
    #[tokio::test]
    async fn a_path_event_after_a_failed_attempt_voids_the_wait() {
        let (link, attempts, path_events) = refused_link(false);
        let attempts = || attempts.load(Ordering::Relaxed);
        assert!(link.connection().await.is_none());
        assert_eq!(attempts(), 1);
        assert!(link.connection().await.is_none());
        assert_eq!(attempts(), 1, "no attempt inside the wait");

        path_events.fetch_add(1, Ordering::Relaxed);
        assert!(link.connection().await.is_none());
        assert_eq!(attempts(), 2, "an attempt at once after the path event");
        assert!(link.connection().await.is_none());
        assert_eq!(attempts(), 2, "the new wait holds");

        tokio::time::sleep(FIRST_RETRY_DELAY).await;
        assert!(link.connection().await.is_none());
        assert_eq!(attempts(), 3, "the new wait is the first one");
    }

    /// A path event while the attempt is in flight voids the wait after its failure: the event says
    /// the attempt ran on a path that is no longer the present one.
    #[tokio::test]
    async fn a_path_event_during_a_failed_attempt_voids_its_wait() {
        let (link, attempts, _) = refused_link(true);
        assert!(link.connection().await.is_none());
        assert!(link.connection().await.is_none());
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
    }

    /// Requests that wait behind a failing attempt take its failure, even when a path event came
    /// during it: they start no attempts of their own, one after another.
    #[tokio::test]
    async fn requests_waiting_through_a_failed_attempt_take_its_failure() {
        let (link, attempts, _) = refused_link(true);
        let results = tokio::join!(
            link.connection(),
            link.connection(),
            link.connection(),
            link.connection(),
        );
        assert!(results.0.is_none() && results.1.is_none());
        assert!(results.2.is_none() && results.3.is_none());
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            1,
            "one attempt for four requests that arrived together"
        );
    }

    /// On Network.framework, when Surge answers each attempt with another address, a request inside
    /// the wait after a failed attempt starts no attempt. Each attempt's retarget opens a flow that
    /// is ready during the attempt, and that ready state is no path event.
    ///
    /// The first attempt opens the endpoint's first flow, whose ready state is a path event, so the
    /// second request starts an attempt at once. From the second failure on, the wait holds.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn the_flow_an_attempt_opens_to_a_new_address_keeps_the_wait() {
        use std::net::Ipv6Addr;
        use std::os::unix::fs::PermissionsExt as _;

        let (server_config, client_config) =
            crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        let v4 = quicapi::Endpoint::server(server_config.clone(), "127.0.0.1:0".parse().unwrap())
            .expect("the server's IPv4 endpoint");
        let port = v4.local_addr().expect("the server's address").port();
        let v6 = quicapi::Endpoint::server(server_config, (Ipv6Addr::LOCALHOST, port).into())
            .expect("the server's IPv6 endpoint, on the same port");
        let attempts = Arc::new(AtomicUsize::new(0));
        refuse(v4, attempts.clone(), None);
        refuse(v6, attempts.clone(), None);

        // Odd attempts get 127.0.0.1 and even ones ::1, by the lines the script has written.
        let dir = std::env::temp_dir().join(format!("bauta-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory for the script");
        std::fs::write(dir.join("asked"), "").expect("an empty record");
        let cli = dir.join("surge-cli");
        let script = r#"#!/bin/sh
asked="$(dirname "$0")/asked"
echo "$*" >> "$asked"
case "$*" in
  "dns lookup example.test")
    if [ $(( $(wc -l < "$asked") / 2 % 2 )) -eq 0 ]; then
      printf 'Domain: example.test\nA: 127.0.0.1\nAAAA: (none)\n'
    else
      printf 'Domain: example.test\nA: (none)\nAAAA: ::1\n'
    fi ;;
  "dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n'
    printf '  Primary IPv6 interface: lo0\n' ;;
  *) exit 1 ;;
esac
"#;
        std::fs::write(&cli, script).expect("write the script");
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755))
            .expect("make the script executable");

        let endpoint = crate::quic::client_endpoint(
            None,
            client_config,
            Datapath::NetworkFramework,
            None,
            false,
            crate::config::Limits::default().initial_rtt(),
        )
        .expect("the client's endpoint");
        let link = Link::new(
            endpoint,
            Address::Name {
                name: "example.test".to_owned(),
                port,
                cli,
            },
            "localhost".to_owned(),
            Fields::new(),
            None,
        );
        for (request, expected) in [(1, 1), (2, 2), (3, 2), (4, 2)] {
            assert!(link.connection().await.is_none());
            assert_eq!(
                attempts.load(Ordering::Relaxed),
                expected,
                "attempts after request {request}"
            );
        }
    }
}
