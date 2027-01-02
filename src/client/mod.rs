//! `bauta`, the client (D139): a SOCKS5 listener on loopback that carries each SOCKS5 `CONNECT` as
//! a CONNECT tunnel, and each SOCKS5 UDP association as CONNECT-UDP requests, over one QUIC
//! connection to a `volto` server.
//!
//! * `as_client`: the HTTP/3 errors as the client's log tells them.
//! * [`config`]: the configuration file.
//! * `socks5`: the SOCKS5 wire format.
//! * `handshake`: one SOCKS5 connection, up to its command.
//! * `link`: the QUIC connection to the server, and its replacement.
//! * `proxy`: carrying the QUIC datagrams through an upstream SOCKS5 proxy's `UDP ASSOCIATE`.
//! * `quiet`: when the tunnels last relayed anything, for the stop at a quiet moment.
//! * `sleep`: the rule that closes a connection the machine slept through, on the readings of
//!   `crate::quic::clocks`.
//! * `stall`: the rule that detects an unanswered connection after sending so new requests open a
//!   replacement connection.
//! * `surge`: what the client asks Surge when the server's address is a name.
//! * `tcp`: one tunnel.
//! * `udp`: one UDP association.

mod as_client;
pub mod config;
mod handshake;
mod inprocess;
mod link;
mod proxy;
mod quiet;
mod sleep;
#[doc(hidden)]
pub mod socks5;
mod stall;
mod surge;
mod tcp;
mod udp;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

pub use crate::quic::{DatagramPoller, DatagramTransport, ReadyDatagramPoller};
use config::Config;
pub use inprocess::{
    BasicCredentials, FecSettings, InProcessCarrier, InProcessClient, InProcessConfig,
    InProcessDatapath, InProcessReload, InProcessTcpStream, InProcessTls, InProcessUdpFlow,
    ResolvedRoute, RouteResolver, StaticRouteResolver, TargetHost, TcpConnectError, UdpFlowError,
    UdpFlowOutcome, UdpOpenError, UdpTrySendError,
};
use link::Link;
#[cfg(test)]
pub(crate) use link::{
    EVENT_FLIGHT_SPACING, EVENT_FLIGHTS, FlightPlan, LinkAsker, LinkState, MAX_HANDSHAKE_FLIGHTS,
    SILENT_FLIGHTS_AT,
};
#[cfg(any(test, kani))]
pub(crate) use link::{FIRST_RETRY_DELAY, LAST_RETRY_DELAY};
#[cfg(kani)]
pub(crate) use link::{next_retry_delay, retry_jitter_bounds};
#[cfg(kani)]
pub(crate) use proxy::{mtu_overhead, mtu_overhead_for_header_len};
use quiet::Activity;
#[cfg(any(test, kani))]
pub(crate) use sleep::{Heard as SleepHeard, closing_points as sleep_closing_points};
#[cfg(any(test, kani))]
pub(crate) use stall::{
    Inner as StallInner, STALL_AFTER, STALL_PROBE_AFTER, StepOutcome as StallStepOutcome,
};
#[cfg(any(test, kani))]
pub(crate) use tcp::{FixedReplayBuf, Replay};
#[cfg(test)]
pub(crate) use udp::{
    FLOW_TIMEOUT as UDP_FLOW_TIMEOUT, Outcome as UdpOutcome, Permit as UdpPermit,
    Permits as UdpPermits, RETRY_AFTER as UDP_RETRY_AFTER, Table as UdpTable,
    TestPermits as UdpTestPermits,
};

/// `bauta`'s own version, which follows Semantic Versioning.
///
/// It moves independently of the crate's version, which is the server's. It is never sent to the
/// server.
pub const VERSION: &str = "0.7.7";

/// The pause after a failed accept, so that a listener out of file descriptors does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The most UDP flows the client keeps open at once, over every association together.
///
/// Each flow holds one request stream and one tunnel on the server until it ends, and the TCP
/// tunnels need both as well. A `volto` server allows 256 tunnels on one connection by default
/// (`limits.max_targets_per_conn`) and 1024 streams (`limits.max_streams_bidi`). 128 is half of the
/// smaller, so with the server's defaults the flows leave at least 128 tunnels for `CONNECT`. It is
/// still far more targets than most programs use at once: a resolver, a game server or a QUIC
/// server is one each.
///
/// A server whose limit is 128 or lower can still be filled by flows. Until flows end, a new
/// `CONNECT` then waits up to the client's idle timeout of 30 s for a stream and is reset, or is
/// refused with 503 and reset.
pub const MAX_UDP_FLOWS: usize = 128;

/// What a quiet stop waits for.
#[derive(Clone, Copy, Debug)]
pub struct QuietStop {
    /// How long every tunnel and association must have relayed nothing.
    pub silence: Duration,
    /// The longest wait after the request, whatever the tunnels carry.
    pub limit: Duration,
}

/// The SOCKS5 listener and the link behind it.
pub struct Client {
    listener: TcpListener,
    link: Arc<Link>,
}

/// Handle for applying hot-reloaded configuration settings to a running [`Client`] without
/// dropping active connections or tunnels (D22, D139).
#[derive(Clone)]
pub struct ReloadHandle {
    link: Arc<Link>,
}

impl ReloadHandle {
    /// Applies reloadable settings from `config` for subsequent QUIC connections and HTTP/3
    /// requests. All-or-nothing: an error leaves the running configuration unchanged.
    pub fn apply(&self, config: &Config) -> Result<()> {
        self.link.reload_endpoint_and_link(config)
    }
}

impl Client {
    /// Logs the configuration's warnings, then binds the SOCKS5 listener and the QUIC endpoint, and
    /// logs the listener's address. The first connection to the server is opened by
    /// [`Client::run`].
    ///
    /// The client's own lines are written here, under the `volto` target, so that every log filter
    /// the configuration accepts keeps them.
    pub async fn bind(config: Config) -> Result<Self> {
        for warning in &config.warnings {
            warn!(log_id = "9yb31u25", "{warning}");
        }
        crate::config::copy_hidden_warnings(
            &config.warnings,
            tracing::enabled!(target: "volto", tracing::Level::WARN),
        );
        // A name without a SOCKS5 proxy has no address until an attempt asks Surge, and each
        // attempt then retargets the endpoint to the answer. With `socks5_proxy`, the endpoint
        // binds in the proxy's address family and reserves room below the path MTU ceiling for the
        // outer proxy tunnel.
        let (server, proxy_overhead) = match &config.server {
            config::Address::Ip(address) => (Some(*address), 0),
            config::Address::Name { .. } => (None, 0),
            config::Address::Proxied { target, proxy } => {
                (Some(*proxy), proxy::mtu_overhead(target))
            }
        };
        let obfuscation = config.obfuscation_key.is_some();
        let endpoint = crate::quic::client_endpoint(
            server,
            config.tls,
            config.datapath,
            config.obfuscation_key.as_ref(),
            config.fec.is_some(),
            config.initial_rtt,
            proxy_overhead,
        )?;
        let listener = TcpListener::bind(config.listen)
            .await
            .with_context(|| format!("failed to bind socks5.listen = {}", config.listen))?;
        let client = Self {
            listener,
            link: Arc::new(Link::new(
                endpoint,
                config.server,
                config.sni,
                config.credentials,
                config.fec,
            )),
        };
        info!(
            log_id = "rsrl181d",
            version = VERSION,
            listen = %client.local_addr()?,
            obfuscation,
            fec = config.fec.is_some(),
            "bauta is listening for SOCKS5 clients"
        );
        Ok(client)
    }

    /// The address the SOCKS5 listener is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.listener
            .local_addr()
            .context("failed to read the SOCKS5 listener's address")
    }

    /// Returns a handle that hot-reloads connection and request settings on `SIGHUP` (D22).
    pub fn reload_handle(&self) -> ReloadHandle {
        ReloadHandle {
            link: self.link.clone(),
        }
    }

    /// Serves SOCKS5 clients until it stops, then closes every connection with H3_NO_ERROR and ends
    /// every tunnel and association.
    ///
    /// It starts the first connection attempt at once, in a task of its own, so neither the
    /// listener nor the first accept waits for it. Surge starts `bauta` when a request is coming,
    /// and the request then finds the connection open, or waits for that attempt as a request waits
    /// for any attempt in progress.
    ///
    /// It stops with [`crate::quic::Stopped::Shutdown`] when `stop` completes, or once `quiet` has
    /// completed at the first moment when no SOCKS5 connection is open, when nothing has been
    /// relayed in either direction for the stop's silence, or at the stop's limit. An accepted
    /// SOCKS5 connection counts as a relay at its accept. It stops with
    /// [`crate::quic::Stopped::EndpointLost`] if a socket panic or fatal receive error stops the
    /// QUIC endpoint.
    pub async fn run(
        self,
        stop: impl Future<Output = ()>,
        quiet: impl Future<Output = QuietStop>,
    ) -> crate::quic::Stopped {
        let mut tunnels = JoinSet::new();
        let activity = Arc::new(Activity::new());
        // Once a quiet stop is asked for, its required silence; `stop_deadline` holds its limit
        // when `Instant::now().checked_add(requested.limit)` fits in `Instant`, and `quiet_sleep`
        // is reused across `select!` turns while draining.
        let mut asked: Option<Duration> = None;
        let mut deadline_armed = false;
        let stop_deadline = tokio::time::sleep_until(Instant::now());
        let quiet_sleep = tokio::time::sleep_until(Instant::now());
        let link = self.link.clone();
        let opening = tokio::spawn(async move { link.open_at_start().await });
        tokio::pin!(stop, quiet, stop_deadline, quiet_sleep);
        let stopped = loop {
            // The arms that wait on these are polled only once asked, so the defaults are never
            // waited for.
            let silence = asked.unwrap_or(Duration::ZERO);
            tokio::select! {
                // The accept comes before every arm that ends the wait, so that a connection ready
                // in the same poll as the quiet moment is taken: it is a relay. The reaping comes
                // first, so that clients that connect faster than the loop turns cannot leave
                // finished tunnels unreaped, and the finished tunnels are finite, so it cannot
                // starve the accept.
                biased;
                () = &mut stop => break crate::quic::Stopped::Shutdown,
                () = self.link.endpoint_stopped() => break crate::quic::Stopped::EndpointLost,
                Some(_) = tunnels.join_next(), if !tunnels.is_empty() => {}
                accepted = accept(&self.listener) => match accepted {
                    Ok(local) => {
                        activity.touch();
                        tunnels.spawn(handshake::serve(local, self.link.clone(), activity.clone()));
                    }
                    Err(error) => {
                        debug!(%error, "accepting a SOCKS5 connection failed");
                        tokio::time::sleep(ACCEPT_PAUSE).await;
                    }
                },
                requested = &mut quiet, if asked.is_none() => {
                    info!(
                        log_id = "wqym29sy",
                        quiet_secs = requested.silence.as_secs(),
                        limit_secs = requested.limit.as_secs(),
                        "bauta stops when its tunnels have been quiet, or when the limit has passed"
                    );
                    activity.watch();
                    if let Some(deadline) = Instant::now().checked_add(requested.limit) {
                        stop_deadline.as_mut().reset(deadline);
                        deadline_armed = true;
                    }
                    asked = Some(requested.silence);
                }
                () = std::future::ready(()), if asked.is_some() && tunnels.is_empty() => {
                    break crate::quic::Stopped::Shutdown;
                }
                () = activity.quiet_for_using(silence, quiet_sleep.as_mut()), if asked.is_some() => {
                    break crate::quic::Stopped::Shutdown;
                }
                () = &mut stop_deadline, if deadline_armed => {
                    info!(
                        log_id = "k3v8pq2d",
                        connections = tunnels.len(),
                        "the limit of the quiet stop has passed, so bauta stops with tunnels open"
                    );
                    break crate::quic::Stopped::Shutdown;
                }
            }
        };
        // The listener closes first, so that a SOCKS5 client that connects during the stop is
        // refused at once, and not reset after a wait in the backlog.
        drop(self.listener);
        // A first attempt still running ends here, so the close below does not fail it and write a
        // failure that the stop caused.
        opening.abort();
        let _ = opening.await;
        // The connections close before any task is aborted. An aborted task drops its request
        // stream, and on an open connection that drop finishes the stream: the server would pass a
        // clean end to the target, and a UDP flow could leave half a capsule followed by a FIN.
        self.link.close();
        tunnels.shutdown().await;
        self.link.closed().await;
        // A run of failures still going at the stop: no attempt has succeeded since it began.
        let outage = self.link.outage().await;
        let failed_attempts = outage.map(|outage| outage.attempts);
        let refused_requests = outage.map(|outage| outage.refused);
        let failing_for_s = outage.map(|outage| outage.seconds());
        match stopped {
            crate::quic::Stopped::Shutdown => {
                info!(
                    log_id = "9fl3u4f6",
                    failed_attempts, refused_requests, failing_for_s, "bauta stopped"
                );
            }
            crate::quic::Stopped::EndpointLost => {
                error!(
                    log_id = "c4m9x2p7",
                    failed_attempts,
                    refused_requests,
                    failing_for_s,
                    "the QUIC endpoint stopped without a shutdown; bauta stops with an error"
                );
            }
        }
        stopped
    }
}

/// Accepts one SOCKS5 connection, and turns off Nagle's algorithm on it.
///
/// A response reaches the client in several pieces of stream data, and each piece is written to the
/// SOCKS5 client as it arrives. With Nagle's algorithm on, the kernel holds a piece back until the
/// SOCKS5 client acknowledges the piece before it. That client has nothing to send, so its kernel
/// delays the acknowledgement, by 40 ms on Linux.
///
/// A failure to set the option is logged and the connection is served, as the server does for its
/// target sockets. The option decides when bytes leave, not which bytes leave.
///
/// It is cancel safe, as [`TcpListener::accept`] is.
async fn accept(listener: &TcpListener) -> io::Result<TcpStream> {
    let (local, _) = listener.accept().await?;
    if let Err(error) = local.set_nodelay(true) {
        debug!(%error, "failed to set TCP_NODELAY on a SOCKS5 connection");
    }
    Ok(local)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::sync::oneshot;

    use super::*;
    use crate::h3api::Fields;
    use crate::quic::Datapath;
    use crate::quicapi;

    async fn loopback_client() -> (Client, SocketAddr) {
        let (_, tls) = crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        let config = Config {
            server: config::Address::Ip((Ipv4Addr::LOCALHOST, 9).into()),
            sni: "localhost".to_owned(),
            tls,
            tls_settings: None,
            datapath: Datapath::Socket,
            obfuscation_key: None,
            fec: None,
            initial_rtt: crate::config::Limits::default().initial_rtt(),
            credentials: Fields::new(),
            listen: (Ipv4Addr::LOCALHOST, 0).into(),
            log_level: "info".to_owned(),
            warnings: Vec::new(),
        };
        let client = Client::bind(config).await.expect("bind the client");
        let listen = client.local_addr().expect("the listener's address");
        (client, listen)
    }

    async fn open_udp_association(listen: SocketAddr) -> TcpStream {
        let mut socks = TcpStream::connect(listen)
            .await
            .expect("reach the listener");
        socks
            .write_all(&[5, 1, 0])
            .await
            .expect("send the greeting");
        let mut method = [0; 2];
        socks
            .read_exact(&mut method)
            .await
            .expect("read the method");
        socks
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .expect("send UDP ASSOCIATE");
        let mut reply = [0; 10];
        socks.read_exact(&mut reply).await.expect("read the reply");
        assert_eq!(reply[..2], [5, 0], "an association");
        socks
    }

    /// A quiet stop ends at its limit while a SOCKS5 connection stays open, though its silence has
    /// not come.
    ///
    /// The connection is a UDP association that carries nothing, so the run needs no server. The
    /// clock is paused once the association is open, and moves only when every task waits.
    #[tokio::test]
    async fn a_quiet_stop_ends_at_its_limit() {
        const LIMIT: Duration = Duration::from_secs(3600);
        let (client, listen) = loopback_client().await;
        let (ask, asked) = oneshot::channel();
        let run = tokio::spawn(client.run(std::future::pending(), async {
            asked.await.expect("a quiet stop")
        }));
        let _socks = open_udp_association(listen).await;

        tokio::time::pause();
        let start = Instant::now();
        ask.send(QuietStop {
            silence: LIMIT * 2,
            limit: LIMIT,
        })
        .expect("the client runs");
        assert_eq!(
            run.await.expect("the run ends"),
            crate::quic::Stopped::Shutdown
        );
        // tokio's timer rounds a deadline up to its next millisecond.
        let waited = start.elapsed();
        assert!(
            waited >= LIMIT && waited <= LIMIT + Duration::from_millis(1),
            "{waited:?}"
        );
    }

    /// A quiet stop with `limit: Duration::MAX` leaves the limit deadline disarmed instead of
    /// overflowing `Instant`, and still exits once `silence` elapses.
    #[tokio::test]
    async fn a_quiet_stop_with_max_limit_waits_for_silence_without_overflow() {
        const SILENCE: Duration = Duration::from_secs(3600);
        let (client, listen) = loopback_client().await;
        let (ask, asked) = oneshot::channel();
        let run = tokio::spawn(client.run(std::future::pending(), async {
            asked.await.expect("a quiet stop")
        }));
        let _socks = open_udp_association(listen).await;

        tokio::time::pause();
        let start = Instant::now();
        ask.send(QuietStop {
            silence: SILENCE,
            limit: Duration::MAX,
        })
        .expect("the client runs");
        assert_eq!(
            run.await.expect("the run ends"),
            crate::quic::Stopped::Shutdown
        );
        let waited = start.elapsed();
        assert!(
            waited >= SILENCE && waited <= SILENCE + Duration::from_millis(1),
            "{waited:?}"
        );
    }

    /// A quiet stop resets its silence window when a new SOCKS5 connection opens and closes
    /// mid-drain while an earlier association stays open, and exits only after the full silence
    /// window passes with no further activity.
    #[tokio::test]
    async fn a_quiet_stop_resets_silence_when_tunnels_open_and_close_mid_drain() {
        const SILENCE: Duration = Duration::from_secs(60);
        const MID_DRAIN: Duration = Duration::from_secs(20);
        let (client, listen) = loopback_client().await;
        let (ask, asked) = oneshot::channel();
        let run = tokio::spawn(client.run(std::future::pending(), async {
            asked.await.expect("a quiet stop")
        }));
        // Keep one UDP association open across the entire drain so `tunnels.is_empty()` stays
        // false and the quiet-stop exit is governed by `quiet_sleep`.
        let _socks = open_udp_association(listen).await;

        tokio::time::pause();
        let start = Instant::now();
        ask.send(QuietStop {
            silence: SILENCE,
            limit: SILENCE * 10,
        })
        .expect("the client runs");

        tokio::time::sleep(MID_DRAIN).await;
        // Resume the clock across real loopback I/O: under `tokio::time::pause()`, a task parked
        // on kqueue/epoll lets the runtime auto-advance past `quiet_sleep` or QUIC timers before
        // the handshake finishes.
        tokio::time::resume();
        let before_touch = Instant::now();
        // Open and immediately close a second SOCKS5 connection mid-drain; accepting it touches
        // `Activity` and closing it triggers `tunnels.join_next()`, cancelling and re-entering
        // `quiet_for_using` with the same pinned `quiet_sleep`.
        let mut transient = TcpStream::connect(listen)
            .await
            .expect("reach the listener mid-drain");
        transient
            .write_all(&[5, 1, 0])
            .await
            .expect("send mid-drain greeting");
        let mut method = [0; 2];
        transient
            .read_exact(&mut method)
            .await
            .expect("read mid-drain method");
        drop(transient);
        // Let the loopback FIN reach `handshake::serve` so `tunnels.join_next()` reaps it while
        // still mid-drain.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let after_touch = Instant::now();
        tokio::time::pause();

        assert_eq!(
            run.await.expect("the run ends"),
            crate::quic::Stopped::Shutdown
        );
        let since_start = start.elapsed();
        let since_before = before_touch.elapsed();
        let since_after = after_touch.elapsed();
        assert!(
            since_start >= MID_DRAIN + SILENCE,
            "exited before full silence after mid-drain activity: {since_start:?}"
        );
        assert!(
            since_before >= SILENCE && since_after <= SILENCE + Duration::from_millis(5),
            "unexpected wait after mid-drain activity: before={since_before:?}, after={since_after:?}"
        );
    }

    #[tokio::test]
    async fn an_accepted_connection_has_nagle_off() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a listener");
        let _client = TcpStream::connect(listener.local_addr().expect("an address"))
            .await
            .expect("a connection");
        let local = accept(&listener).await.expect("an accepted connection");
        assert!(local.nodelay().expect("the option reads back"));
    }

    /// When the endpoint's `Received` fails on a socket panic, `Client::run` exits promptly with
    /// `Stopped::EndpointLost`, drops the SOCKS5 listener, and logs `c4m9x2p7`.
    #[test]
    fn endpoint_loss_stops_client_and_closes_listener() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime");
        let logged = crate::logfmt::captured("volto=error", || {
            rt.block_on(async {
                let (client, listen) = loopback_client().await;
                let received = client.link.received().clone();
                let run = tokio::spawn(client.run(std::future::pending(), std::future::pending()));
                // Let `Client::run` enter its select loop before triggering endpoint loss.
                tokio::task::yield_now().await;
                received.fail_receive_for_test();
                let stopped = tokio::time::timeout(Duration::from_secs(5), run)
                    .await
                    .expect("Client::run exits promptly")
                    .expect("Client::run does not panic");
                assert_eq!(stopped, crate::quic::Stopped::EndpointLost);
                assert!(
                    TcpStream::connect(listen).await.is_err(),
                    "SOCKS5 listener was closed on endpoint loss"
                );
            });
        });
        assert!(logged.contains("t4r9w2m7"), "{logged}");
        assert!(logged.contains("c4m9x2p7"), "{logged}");
    }

    #[test]
    fn version_is_three_numbers_without_leading_zeros() {
        let parts: Vec<&str> = VERSION.split('.').collect();
        assert_eq!(parts.len(), 3, "{VERSION}");
        for part in parts {
            assert!(
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
                "{VERSION}"
            );
            assert!(part == "0" || !part.starts_with('0'), "{VERSION}");
        }
    }
}
