//! In-process HTTP/3 MASQUE and `bauta` client API without a loopback SOCKS5 listener (D172).
//!
//! [`InProcessClient`] shares [`Link`], QUIC flight hedging, sleep and stall detection, `GOAWAY`
//! connection rotation, `H3_REQUEST_REJECTED` single-retry semantics, forward error correction,
//! wire obfuscation, and [`super::MAX_UDP_FLOWS`] UDP permit accounting with [`super::Client`],
//! while exposing typed async TCP and UDP streams directly in memory.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use bytes::{Buf as _, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use super::as_client::AsClient;
use super::config::{MEGABIT_PER_SECOND, MEGABYTE, encode_basic_credentials};
use super::link::{Link, LinkTarget, rejected};
use super::socks5::{Address as SocksAddress, Host as SocksHost};
use super::tcp::{MAX_UNANSWERED, frame_data_block, send_connect};
use super::udp::{self, FLOW_TIMEOUT, FlowOutcome, QUEUE, RETRY_AFTER};
use crate::config::{Bound, DEFAULT_INITIAL_RTT_MS, INITIAL_RTT_RANGE_MS, ObfuscationKey};
use crate::datagram::{MAX_UDP_PAYLOAD, UdpPayloadBuf};
use crate::h3api::{ClientConnection, Code, ConnectResponse, Fields, Reader, StreamError, Writer};
use crate::quic::fec::{Ceiling, DEPTH, MOST_DEPTH, MOST_RATE, RATE};
use crate::quic::{DatagramTransport, Datapath, client_endpoint, client_endpoint_with_transport};
use crate::quicapi;
use crate::tls::ClientSettings;
use crate::tunnel::tcp::RELAY_BLOCK_SIZE;

/// Maximum per-target UDP refusal or failure backoff entries retained by an [`InProcessClient`].
const MAX_UDP_BACKOFF_ENTRIES: usize = 256;

/// Synthetic RFC 5737 `TEST-NET-1` IPv4 peer host paired with `server_port` when running over a
/// [`DatagramTransport`], keeping a constant peer address across [`InProcessClient::rebind_transport`].
const SYNTHETIC_TRANSPORT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// Physical route selected for a direct [`InProcessClient`] connection attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRoute {
    /// Destination socket address of the server.
    pub remote: SocketAddr,
    /// Kernel index of the physical interface to bind (`IP_BOUND_IF` / `IPV6_BOUND_IF`), or `None`
    /// when unbound.
    pub interface: Option<NonZeroU32>,
    /// Optional human-readable interface name (for example `"en0"`) recorded on connection
    /// diagnostics.
    pub interface_name: Option<String>,
}

/// Per-attempt route resolver for a direct [`InProcessClient`].
///
/// Supplying the physical interface index even when the server is configured as an IP literal
/// keeps outbound QUIC datagrams off virtual tunnel (`utun`) default routes.
pub trait RouteResolver: Send + Sync + 'static {
    /// Resolves the destination socket address and optional physical interface index for the next
    /// QUIC connection attempt.
    fn resolve(&self) -> Pin<Box<dyn Future<Output = Result<ResolvedRoute>> + Send + '_>>;
}

/// Fixed [`RouteResolver`] returning the same [`ResolvedRoute`] on every attempt.
#[derive(Debug, Clone)]
pub struct StaticRouteResolver(pub ResolvedRoute);

impl RouteResolver for StaticRouteResolver {
    fn resolve(&self) -> Pin<Box<dyn Future<Output = Result<ResolvedRoute>> + Send + '_>> {
        let route = self.0.clone();
        Box::pin(std::future::ready(Ok(route)))
    }
}

/// Direct OS packet datapath for an [`InProcessClient`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InProcessDatapath {
    /// Apple `Network.framework` UDP flows (available on `macos`, `ios`, and `tvos`, and the
    /// default there).
    #[cfg_attr(target_vendor = "apple", default)]
    NetworkFramework,
    /// Plain OS UDP socket (`IP_BOUND_IF` / `IPV6_BOUND_IF` on Apple platforms).
    #[cfg_attr(not(target_vendor = "apple"), default)]
    Socket,
}

impl From<InProcessDatapath> for Datapath {
    fn from(value: InProcessDatapath) -> Self {
        match value {
            InProcessDatapath::NetworkFramework => Self::NetworkFramework,
            InProcessDatapath::Socket => Self::Socket,
        }
    }
}

/// Underlying packet carrier for an [`InProcessClient`].
pub enum InProcessCarrier {
    /// Direct OS datapath resolved per attempt via `resolver`.
    Direct {
        /// Whether to use `Network.framework` flows or a plain UDP socket.
        datapath: InProcessDatapath,
        /// Per-attempt route resolver supplying the remote socket address and physical interface.
        resolver: Arc<dyn RouteResolver>,
        /// Initial address-family hint (`true` for IPv6) before the first attempt resolves.
        initial_ipv6: bool,
    },
    /// Custom in-process datagram transport (for example, an outer proxy relay), opening no OS
    /// UDP socket on the QUIC endpoint.
    Transport(Arc<dyn DatagramTransport>),
}

/// TLS configuration for an [`InProcessClient`].
#[derive(Clone)]
pub enum InProcessTls {
    /// Fingerprint-pinned TLS built on `volto`'s AWS-LC provider ([`ClientSettings`]), toggling
    /// randomized ClientHello padding automatically when `obfuscation_key` is active.
    Pinned(ClientSettings),
    /// Custom QUIC client TLS configuration (for example, a WebPKI verifier for standard RFC 9298
    /// servers).
    Custom(quicapi::ClientConfig),
}

impl InProcessTls {
    fn build(&self, masked: bool) -> Result<quicapi::ClientConfig> {
        match self {
            Self::Pinned(settings) => {
                crate::tls::client_config(settings.clone().with_randomized_padding_set(masked))
                    .context("failed to build client TLS configuration")
            }
            Self::Custom(config) => Ok(config.clone()),
        }
    }
}

/// HTTP Basic credentials (`Proxy-Authorization`) sent on `CONNECT` and `CONNECT-UDP` requests,
/// zeroizing the password on drop.
#[derive(Clone)]
pub struct BasicCredentials {
    username: String,
    password: zeroize::Zeroizing<String>,
}

impl BasicCredentials {
    /// Validates and constructs HTTP Basic credentials (RFC 7617 section 2).
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Result<Self> {
        let username = username.into();
        let password = zeroize::Zeroizing::new(password.into());
        let _ = encode_basic_credentials(&username, &password)?;
        Ok(Self { username, password })
    }

    fn to_fields(&self) -> Result<Fields> {
        encode_basic_credentials(&self.username, &self.password)
    }
}

/// Forward error correction repair ceilings requested from a `volto` server (D150).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecSettings {
    /// Repair burst allowance in megabytes (`1..=16`).
    pub burst_mb: u32,
    /// Sustained repair rate ceiling in megabits per second (`1..=100`).
    pub rate_mbps: u32,
}

impl Default for FecSettings {
    fn default() -> Self {
        Self {
            burst_mb: DEPTH / MEGABYTE,
            rate_mbps: RATE / MEGABIT_PER_SECOND,
        }
    }
}

impl FecSettings {
    fn validate_ceiling(self) -> Result<Ceiling> {
        let why = "the server sets no more than that";
        [
            Bound {
                key: "fec.burst_mb",
                value: self.burst_mb.into(),
                range: 1..=(MOST_DEPTH / MEGABYTE).into(),
                unit: " megabytes",
                why,
            },
            Bound {
                key: "fec.rate_mbps",
                value: self.rate_mbps.into(),
                range: 1..=(MOST_RATE / MEGABIT_PER_SECOND).into(),
                unit: " megabits a second",
                why,
            },
        ]
        .iter()
        .try_for_each(Bound::check)?;
        Ok(Ceiling {
            depth: self.burst_mb * MEGABYTE,
            rate: self.rate_mbps * MEGABIT_PER_SECOND,
        })
    }
}

/// Startup configuration for an [`InProcessClient`].
pub struct InProcessConfig {
    /// Diagnostic server label (for example `"proxy.example.com:443"`).
    pub server_label: String,
    /// Server UDP port (`1..=65535`), combined with `sni` to form the `CONNECT-UDP` `:authority`.
    pub server_port: u16,
    /// TLS Server Name Indication and HTTP/3 proxy host name.
    pub sni: String,
    /// Client TLS configuration.
    pub tls: InProcessTls,
    /// Packet carrier (direct OS datapath with [`RouteResolver`], or custom [`DatagramTransport`]).
    pub carrier: InProcessCarrier,
    /// Optional 32-byte wire obfuscation key matching the server's `server.obfuscation_key`.
    pub obfuscation_key: Option<ObfuscationKey>,
    /// Optional forward error correction repair ceilings (requires `obfuscation_key`).
    pub fec: Option<FecSettings>,
    /// Whether HTTP/3 SETTINGS advertise `volto`'s connection-level session authentication
    /// extension (`true` for `bauta` servers, `false` for plain RFC 9298 servers).
    pub session_auth: bool,
    /// Assumed initial round-trip time before the first handshake sample (`10..=10_000` ms).
    pub initial_rtt: Duration,
    /// Optional HTTP Basic credentials sent in `Proxy-Authorization`.
    pub credentials: Option<BasicCredentials>,
}

impl InProcessConfig {
    /// Returns the default `initial_rtt` (`333 ms`).
    pub const fn default_initial_rtt() -> Duration {
        Duration::from_millis(DEFAULT_INITIAL_RTT_MS)
    }
}

/// Hot-reloadable settings applied to a running [`InProcessClient`] via [`InProcessClient::reload`].
#[derive(Clone)]
pub struct InProcessReload {
    /// Updated TLS Server Name Indication and HTTP/3 proxy host name.
    pub sni: String,
    /// Updated client TLS configuration.
    pub tls: InProcessTls,
    /// Updated FEC repair ceilings (applied when FEC was enabled at startup).
    pub fec: Option<FecSettings>,
    /// Updated assumed initial round-trip time (`10..=10_000` ms).
    pub initial_rtt: Duration,
    /// Updated HTTP Basic credentials.
    pub credentials: Option<BasicCredentials>,
}

/// Pre-connect failure returned by [`InProcessClient::connect_tcp`] before HTTP `200` is delivered.
///
/// Every variant occurs before the remote tunnel accepts application traffic, so a caller's policy
/// group can safely fail over to an alternate proxy node without duplicating side effects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpConnectError {
    /// No QUIC/HTTP/3 connection to the proxy server could be opened (or retry backoff is active).
    Unreachable,
    /// The proxy server answered `CONNECT` with a non-2xx HTTP status code (such as `407` or `502`).
    Refused(u16),
    /// The `CONNECT` stream failed before a `200` response arrived.
    PreConnectStream(String),
}

impl fmt::Display for TcpConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable => f.write_str("cannot connect to the HTTP/3 proxy server"),
            Self::Refused(status) => write!(f, "CONNECT refused by proxy with HTTP {status}"),
            Self::PreConnectStream(reason) => {
                write!(f, "CONNECT stream failed before response: {reason}")
            }
        }
    }
}

impl std::error::Error for TcpConnectError {}

/// Target host for [`InProcessClient::open_udp_flow`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetHost {
    /// Literal IPv4 or IPv6 destination address.
    Ip(IpAddr),
    /// DNS host name resolved by the remote proxy server.
    Domain(String),
}

/// Failure returned synchronously by [`InProcessClient::open_udp_flow`] before opening a flow task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpOpenError {
    /// Target port is `0` or domain name is empty / exceeds 255 bytes.
    InvalidTarget,
    /// Target was recently refused with HTTP 4xx and remains in its 60 s refusal hold.
    TargetRefused,
    /// Target recently failed (5xx or unreachable) and remains in its 5 s retry backoff window.
    TargetBackoff,
    /// No UDP flow permit could be acquired or evicted.
    NoPermit,
}

impl fmt::Display for UdpOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidTarget => "invalid CONNECT-UDP target host or port",
            Self::TargetRefused => "CONNECT-UDP target is in its 4xx refusal hold",
            Self::TargetBackoff => "CONNECT-UDP target is in its 5 s failure backoff",
            Self::NoPermit => "no CONNECT-UDP flow permit is available",
        })
    }
}

impl std::error::Error for UdpOpenError {}

/// Terminal outcome of an [`InProcessUdpFlow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpFlowOutcome {
    /// Server refused the target with HTTP 4xx (held in backoff for 60 s).
    Refused,
    /// Request failed before or instead of opening a tunnel (held in backoff for 5 s).
    Failed,
    /// Another UDP flow stole this flow's permit once [`super::MAX_UDP_FLOWS`] was full.
    Evicted,
    /// Flow closed normally, timed out after idle `FLOW_TIMEOUT`, or ended after opening.
    Ended,
}

/// Error returned by [`InProcessUdpFlow::send`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpFlowError {
    /// Payload exceeds [`MAX_UDP_PAYLOAD`] (`65,527` bytes).
    PayloadTooLarge(usize),
    /// The flow has already closed with the reported [`UdpFlowOutcome`] (when known).
    Closed(Option<UdpFlowOutcome>),
}

impl fmt::Display for UdpFlowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge(len) => write!(
                f,
                "UDP payload of {len} bytes exceeds the {MAX_UDP_PAYLOAD}-byte limit"
            ),
            Self::Closed(Some(outcome)) => write!(f, "CONNECT-UDP flow closed ({outcome:?})"),
            Self::Closed(None) => f.write_str("CONNECT-UDP flow closed"),
        }
    }
}

impl std::error::Error for UdpFlowError {}

/// Non-blocking error returned by [`InProcessUdpFlow::try_send`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpTrySendError {
    /// Payload exceeds [`MAX_UDP_PAYLOAD`] (`65,527` bytes).
    PayloadTooLarge(usize),
    /// Per-flow outbound datagram queue (`64` datagrams) is currently full.
    Full,
    /// The flow has already closed with the reported [`UdpFlowOutcome`] (when known).
    Closed(Option<UdpFlowOutcome>),
}

impl fmt::Display for UdpTrySendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge(len) => write!(
                f,
                "UDP payload of {len} bytes exceeds the {MAX_UDP_PAYLOAD}-byte limit"
            ),
            Self::Full => f.write_str("CONNECT-UDP flow send queue is full"),
            Self::Closed(Some(outcome)) => write!(f, "CONNECT-UDP flow closed ({outcome:?})"),
            Self::Closed(None) => f.write_str("CONNECT-UDP flow closed"),
        }
    }
}

impl std::error::Error for UdpTrySendError {}

/// Per-target refusal or failure hold entry in [`UdpBackoffMap`].
#[derive(Clone, Copy)]
struct BackoffHold {
    until: Instant,
    refused_4xx: bool,
}

/// Bounded map of recent CONNECT-UDP target refusals (`FLOW_TIMEOUT`) and transient failures
/// (`RETRY_AFTER`) preventing per-packet stream floods against unreachable or forbidden targets.
#[derive(Default)]
struct UdpBackoffMap {
    holds: HashMap<SocksAddress, BackoffHold>,
}

impl UdpBackoffMap {
    fn check(&mut self, target: &SocksAddress, now: Instant) -> Result<(), UdpOpenError> {
        if let Some(hold) = self.holds.get(target).copied() {
            if now < hold.until {
                return Err(if hold.refused_4xx {
                    UdpOpenError::TargetRefused
                } else {
                    UdpOpenError::TargetBackoff
                });
            }
            self.holds.remove(target);
        }
        Ok(())
    }

    fn record(&mut self, target: SocksAddress, outcome: FlowOutcome, now: Instant) {
        let (duration, refused_4xx) = match outcome {
            FlowOutcome::Refused => (FLOW_TIMEOUT, true),
            FlowOutcome::Failed => (RETRY_AFTER, false),
            FlowOutcome::Ended => {
                self.holds.remove(&target);
                return;
            }
        };
        if self.holds.len() >= MAX_UDP_BACKOFF_ENTRIES && !self.holds.contains_key(&target) {
            self.holds.retain(|_, hold| now < hold.until);
            if self.holds.len() >= MAX_UDP_BACKOFF_ENTRIES
                && let Some(oldest) = self
                    .holds
                    .iter()
                    .min_by_key(|(_, hold)| hold.until)
                    .map(|(addr, _)| addr.clone())
            {
                self.holds.remove(&oldest);
            }
        }
        let until = super::link::saturating_deadline(now, duration);
        self.holds
            .insert(target, BackoffHold { until, refused_4xx });
    }
}

/// Validates common startup and reload parameters (`sni` and `initial_rtt`).
fn validate_sni_and_rtt(sni: &str, initial_rtt: Duration) -> Result<()> {
    ensure!(
        crate::names::host_name(sni).is_some(),
        "sni = {sni:?} is not a DNS host name"
    );
    let rtt_ms = u64::try_from(initial_rtt.as_millis()).unwrap_or(u64::MAX);
    Bound {
        key: "initial_rtt_ms",
        value: rtt_ms,
        range: INITIAL_RTT_RANGE_MS,
        unit: " milliseconds",
        why: "it times the resend of the first flight, and a value below the real round-trip \
              time sends again packets that were not lost",
    }
    .check()
}

/// Embedded HTTP/3 MASQUE and `bauta` client multiplexing TCP `CONNECT` and UDP `CONNECT-UDP`
/// tunnels over a managed QUIC connection pool without binding a loopback SOCKS5 listener (D172).
#[derive(Clone)]
pub struct InProcessClient {
    link: Arc<Link>,
    udp_backoff: Arc<Mutex<UdpBackoffMap>>,
}

impl InProcessClient {
    /// Builds an [`InProcessClient`] from `config`, initializing its QUIC endpoint inside the
    /// active Tokio runtime without opening any connection until [`Self::open_at_start`],
    /// [`Self::connect_tcp`], or [`Self::open_udp_flow`] is called.
    pub fn new(config: InProcessConfig) -> Result<Self> {
        ensure!(
            !config.server_label.trim().is_empty(),
            "server_label must not be empty"
        );
        ensure!(config.server_port != 0, "server_port must be in 1..=65535");
        validate_sni_and_rtt(&config.sni, config.initial_rtt)?;
        crate::config::validate_fec(config.fec.is_some(), config.obfuscation_key.as_ref())?;
        let fec_ceiling = config.fec.map(FecSettings::validate_ceiling).transpose()?;
        let masked = config.obfuscation_key.is_some();
        let tls = config.tls.build(masked)?;
        let credentials = match &config.credentials {
            Some(creds) => creds.to_fields()?,
            None => Fields::new(),
        };

        let (endpoint, target) = match config.carrier {
            InProcessCarrier::Direct {
                datapath,
                resolver,
                initial_ipv6,
            } => {
                let datapath = Datapath::from(datapath);
                ensure!(
                    cfg!(target_vendor = "apple") || datapath == Datapath::Socket,
                    "InProcessDatapath::NetworkFramework requires an Apple platform"
                );
                // Pass a port-bearing seed address only to pick the initial wildcard UDP family on
                // `Datapath::Socket`; on `NetworkFramework` `None` defers flow creation until
                // `resolver` supplies the first route and physical interface.
                let seed = match datapath {
                    Datapath::Socket if initial_ipv6 => Some(SocketAddr::new(
                        Ipv6Addr::LOCALHOST.into(),
                        config.server_port,
                    )),
                    Datapath::Socket => Some(SocketAddr::new(
                        Ipv4Addr::LOCALHOST.into(),
                        config.server_port,
                    )),
                    Datapath::NetworkFramework => None,
                };
                let endpoint = client_endpoint(
                    seed,
                    tls,
                    datapath,
                    config.obfuscation_key.as_ref(),
                    fec_ceiling.is_some(),
                    config.initial_rtt,
                    0,
                )?;
                let target = LinkTarget::DirectResolver {
                    label: config.server_label,
                    port: config.server_port,
                    resolver,
                };
                (endpoint, target)
            }
            InProcessCarrier::Transport(transport) => {
                let peer = SocketAddr::new(SYNTHETIC_TRANSPORT_IP.into(), config.server_port);
                let endpoint = client_endpoint_with_transport(
                    transport,
                    peer,
                    tls,
                    config.obfuscation_key.as_ref(),
                    fec_ceiling.is_some(),
                    config.initial_rtt,
                )?;
                let target = LinkTarget::CustomTransport {
                    label: config.server_label,
                    port: config.server_port,
                    peer,
                };
                (endpoint, target)
            }
        };

        let link = Arc::new(Link::new_with_target(
            endpoint,
            target,
            config.sni,
            credentials,
            fec_ceiling,
            config.session_auth,
        ));
        Ok(Self {
            link,
            udp_backoff: Arc::default(),
        })
    }

    /// Starts an eager first QUIC/HTTP/3 connection attempt so subsequent requests find a warm
    /// connection ready.
    pub async fn open_at_start(&self) {
        self.link.open_at_start().await;
    }

    /// Hot-reloads TLS, SNI, initial RTT, credentials, and FEC repair ceilings for new QUIC
    /// connections and requests without disturbing active tunnels (D22).
    pub fn reload(&self, reload: InProcessReload) -> Result<()> {
        validate_sni_and_rtt(&reload.sni, reload.initial_rtt)?;
        let fec_ceiling = reload.fec.map(FecSettings::validate_ceiling).transpose()?;
        let tls = reload.tls.build(self.link.is_masked())?;
        let credentials = match &reload.credentials {
            Some(creds) => creds.to_fields()?,
            None => Fields::new(),
        };
        self.link.reload_inprocess(
            tls,
            reload.initial_rtt,
            reload.sni,
            credentials,
            fec_ceiling,
        )
    }

    /// Replaces the custom [`DatagramTransport`] under an endpoint built with
    /// [`InProcessCarrier::Transport`], migrating live QUIC connections without dropping open
    /// tunnels and advancing path events when `notify` is `true`.
    pub fn rebind_transport(
        &self,
        transport: Arc<dyn DatagramTransport>,
        notify: bool,
    ) -> Result<()> {
        self.link.rebind_transport(transport, notify)
    }

    /// Completes once a fatal non-`ConnectionReset` receive error or socket callback panic has
    /// permanently stopped the underlying QUIC endpoint.
    pub async fn endpoint_stopped(&self) {
        self.link.endpoint_stopped().await;
    }

    /// Closes every open and draining QUIC connection with `H3_NO_ERROR`.
    pub fn close(&self) {
        self.link.close();
    }

    /// Waits briefly for `CONNECTION_CLOSE` frames queued by [`Self::close`] to flush.
    pub async fn closed(&self) {
        self.link.closed().await;
    }

    /// Opens an HTTP/3 `CONNECT` TCP tunnel to `authority` (`"host:port"` or `"[ipv6]:port"`),
    /// sending `early` immediately behind the `CONNECT` headers when non-empty.
    ///
    /// Every [`TcpConnectError`] returned here occurs before HTTP `200` is handed to the caller;
    /// when `early.len() <= 16 KiB` and the server rejects the request with `H3_REQUEST_REJECTED`
    /// during a `GOAWAY` drain, the request and `early` payload are retried transparently once on a
    /// replacement connection.
    pub async fn connect_tcp(
        &self,
        authority: &str,
        early: &[u8],
    ) -> std::result::Result<InProcessTcpStream, TcpConnectError> {
        let Some(mut connection) = self.link.connection().await else {
            return Err(TcpConnectError::Unreachable);
        };
        let can_retry = early.len() <= MAX_UNANSWERED;
        for attempt in 0..2 {
            let (mut writer, pending) =
                match send_connect(&mut connection, &self.link, authority).await {
                    Ok(pair) => pair,
                    Err(error) => {
                        if attempt == 0
                            && can_retry
                            && rejected(&error)
                            && let Some(next) = self.link.after_rejection(&connection).await
                        {
                            connection = next;
                            continue;
                        }
                        return Err(TcpConnectError::PreConnectStream(format!(
                            "{}",
                            AsClient(&error)
                        )));
                    }
                };

            match establish_tcp_stream(&mut writer, pending, early).await {
                Ok(reader) => {
                    return Ok(InProcessTcpStream::new(connection, reader, writer));
                }
                Err(PreConnectOutcome::Rejected) if attempt == 0 && can_retry => {
                    writer.reset(Code::H3_REQUEST_CANCELLED);
                    let Some(next) = self.link.after_rejection(&connection).await else {
                        return Err(TcpConnectError::Unreachable);
                    };
                    connection = next;
                }
                Err(PreConnectOutcome::Rejected) => {
                    writer.reset(Code::H3_REQUEST_CANCELLED);
                    return Err(TcpConnectError::PreConnectStream(
                        "the server rejected the request".to_owned(),
                    ));
                }
                Err(PreConnectOutcome::Error(err)) => {
                    writer.reset(Code::H3_REQUEST_CANCELLED);
                    return Err(err);
                }
            }
        }
        Err(TcpConnectError::Unreachable)
    }

    /// Opens an HTTP/3 `CONNECT-UDP` datagram flow to `(host, port)`, enforcing per-target refusal
    /// and failure backoffs and acquiring (or LRU-evicting) one of [`super::MAX_UDP_FLOWS`]
    /// permits.
    pub fn open_udp_flow(
        &self,
        host: TargetHost,
        port: u16,
    ) -> std::result::Result<InProcessUdpFlow, UdpOpenError> {
        if port == 0 {
            return Err(UdpOpenError::InvalidTarget);
        }
        let socks_host = match host {
            TargetHost::Ip(ip) => SocksHost::Ip(ip.to_canonical()),
            TargetHost::Domain(domain) => {
                if domain.is_empty() || domain.len() > super::socks5::MAX_DOMAIN {
                    return Err(UdpOpenError::InvalidTarget);
                }
                SocksHost::Name(domain.into_boxed_str())
            }
        };
        let target = SocksAddress {
            host: socks_host,
            port,
        };
        let now = Instant::now();
        {
            let mut backoff = self
                .udp_backoff
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            backoff.check(&target, now)?;
        }

        let (owner, mut evictions) = mpsc::unbounded_channel();
        let permits = self.link.udp_flows();
        let Some(permit) = permits
            .free(&owner, now)
            .or_else(|| permits.take_oldest(&owner, now))
        else {
            return Err(UdpOpenError::NoPermit);
        };
        let permit = Arc::new(permit);
        let permit_for_task = permit.clone();

        let (uplink_tx, uplink_rx) = mpsc::channel(QUEUE);
        let (reply_tx, mut reply_rx) = mpsc::channel(QUEUE);
        let (downlink_tx, downlink_rx) = mpsc::channel(QUEUE);
        let (outcome_tx, outcome_rx) = watch::channel(None);

        let link = self.link.clone();
        let backoff = self.udp_backoff.clone();
        let target_arc = Arc::new(target);

        tokio::spawn(async move {
            let flow_fut = udp::run_flow(link, target_arc.clone(), uplink_rx, reply_tx);
            tokio::pin!(flow_fut);
            let idle_sleep = tokio::time::sleep(FLOW_TIMEOUT);
            tokio::pin!(idle_sleep);

            // Forward inbound replies, refresh `permit` LRU timestamps and idle expiry on traffic,
            // and abort cleanly if another flow steals our permit or `FLOW_TIMEOUT` elapses idle.
            let terminal = loop {
                tokio::select! {
                    biased;
                    Some(_evicted_key) = evictions.recv() => {
                        break UdpFlowOutcome::Evicted;
                    }
                    outcome = &mut flow_fut => {
                        let now = Instant::now();
                        backoff
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .record((*target_arc).clone(), outcome, now);
                        break match outcome {
                            FlowOutcome::Refused => UdpFlowOutcome::Refused,
                            FlowOutcome::Failed => UdpFlowOutcome::Failed,
                            FlowOutcome::Ended => UdpFlowOutcome::Ended,
                        };
                    }
                    maybe_reply = reply_rx.recv() => {
                        let Some(reply) = maybe_reply else {
                            let outcome = flow_fut.await;
                            let now = Instant::now();
                            backoff
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .record((*target_arc).clone(), outcome, now);
                            break match outcome {
                                FlowOutcome::Refused => UdpFlowOutcome::Refused,
                                FlowOutcome::Failed => UdpFlowOutcome::Failed,
                                FlowOutcome::Ended => UdpFlowOutcome::Ended,
                            };
                        };
                        permit_for_task.touch(Instant::now());
                        if downlink_tx.send(reply.payload).await.is_err() {
                            break UdpFlowOutcome::Ended;
                        }
                    }
                    () = &mut idle_sleep => {
                        let deadline = super::link::saturating_deadline(
                            permit_for_task.last_used(),
                            FLOW_TIMEOUT,
                        );
                        if Instant::now() < deadline {
                            idle_sleep.as_mut().reset(deadline);
                            continue;
                        }
                        break UdpFlowOutcome::Ended;
                    }
                }
            };
            drop(permit_for_task);
            let _ = outcome_tx.send(Some(terminal));
        });

        Ok(InProcessUdpFlow {
            uplink: uplink_tx,
            downlink: downlink_rx,
            permit,
            outcome: outcome_rx,
        })
    }
}

/// Internal classification while awaiting `early` transmission and the `CONNECT` response.
enum PreConnectOutcome {
    Rejected,
    Error(TcpConnectError),
}

/// Interprets a `CONNECT` response header block before returning an [`InProcessTcpStream`].
fn classify_connect_response(
    answered: std::result::Result<ConnectResponse, StreamError>,
) -> std::result::Result<Reader, PreConnectOutcome> {
    match answered {
        Ok(ConnectResponse {
            tunnel: Some(reader),
            ..
        }) => Ok(reader),
        Ok(ConnectResponse {
            status,
            tunnel: None,
            ..
        }) => {
            let code = status.as_str().parse::<u16>().unwrap_or(502);
            Err(PreConnectOutcome::Error(TcpConnectError::Refused(code)))
        }
        Err(error) if rejected(&error) => Err(PreConnectOutcome::Rejected),
        Err(error) => Err(PreConnectOutcome::Error(TcpConnectError::PreConnectStream(
            format!("{}", AsClient(&error)),
        ))),
    }
}

/// Sends optional `early` bytes immediately behind `CONNECT` while polling the response concurrently
/// so a `407`/`502` refusal or `H3_REQUEST_REJECTED` reset never deadlocks behind flow control.
async fn establish_tcp_stream(
    writer: &mut Writer,
    pending: crate::h3api::PendingResponse,
    early: &[u8],
) -> std::result::Result<Reader, PreConnectOutcome> {
    let resp = pending.response();
    if early.is_empty() {
        return classify_connect_response(resp.await);
    }
    let block = frame_data_block(early);
    let send_early = writer.send_data_in_place(block);
    tokio::pin!(resp, send_early);
    let mut reader_slot: Option<Reader> = None;
    loop {
        tokio::select! {
            biased;
            answered = &mut resp, if reader_slot.is_none() => {
                reader_slot = Some(classify_connect_response(answered)?);
            }
            sent = &mut send_early => match sent {
                Ok(()) => {
                    return match reader_slot {
                        Some(reader) => Ok(reader),
                        None => classify_connect_response(resp.await),
                    };
                }
                Err(write_err) => {
                    if let Some(mut reader) = reader_slot {
                        reader.stop_receiving(Code::H3_REQUEST_CANCELLED);
                        return Err(PreConnectOutcome::Error(
                            TcpConnectError::PreConnectStream(format!("{}", AsClient(&write_err))),
                        ));
                    }
                    // Read the response when a pre-response write fails so HTTP 407/502 refusals
                    // and H3_REQUEST_REJECTED resets are classified accurately.
                    return match classify_connect_response(resp.await) {
                        Ok(mut reader) => {
                            reader.stop_receiving(Code::H3_REQUEST_CANCELLED);
                            Err(PreConnectOutcome::Error(
                                TcpConnectError::PreConnectStream(format!(
                                    "{}",
                                    AsClient(&write_err)
                                )),
                            ))
                        }
                        Err(outcome) => Err(outcome),
                    };
                }
            }
        }
    }
}

/// Converts a post-`200` [`StreamError`] into `std::io::Error` for [`AsyncRead`] / [`AsyncWrite`].
fn stream_io_error(error: StreamError) -> io::Error {
    let kind = match &error {
        StreamError::RemoteTerminate { .. } => io::ErrorKind::ConnectionReset,
        StreamError::Connection(crate::h3api::ConnectionError::Timeout) => io::ErrorKind::TimedOut,
        StreamError::Connection(_) => io::ErrorKind::BrokenPipe,
        StreamError::Local(_) => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, format!("{}", AsClient(&error)))
}

/// RAII guard inside [`ReadFut`] that sends `STOP_SENDING(H3_REQUEST_CANCELLED)` if the stream is
/// dropped while a `recv_data` future is suspended.
struct ArmedReader(Option<Reader>);

impl Drop for ArmedReader {
    fn drop(&mut self) {
        if let Some(mut reader) = self.0.take() {
            reader.stop_receiving(Code::H3_REQUEST_CANCELLED);
        }
    }
}

/// RAII guard inside [`WriteFut`] and [`InProcessTcpStream`] that resets the sending side with
/// `H3_REQUEST_CANCELLED` whenever dropped before clean `poll_shutdown` completion, preventing
/// `SendStream::drop` from emitting a clean QUIC FIN after an unfinished transfer or truncated
/// `DATA` frame (RFC 9114 section 7.1).
struct ArmedWriter(Option<Writer>);

impl Drop for ArmedWriter {
    fn drop(&mut self) {
        if let Some(mut writer) = self.0.take() {
            writer.reset(Code::H3_REQUEST_CANCELLED);
        }
    }
}

type ReadFut =
    Pin<Box<dyn Future<Output = (ArmedReader, Result<Option<Bytes>, StreamError>)> + Send>>;
type WriteFut = Pin<Box<dyn Future<Output = (ArmedWriter, Result<(), StreamError>)> + Send>>;

enum ReadState {
    Idle(ArmedReader),
    Reading(ReadFut),
    Eof,
    Done,
}

enum WriteState {
    Idle(ArmedWriter),
    Writing { fut: WriteFut, len: usize },
    FlushedPending { fut: WriteFut },
    Finished,
    Failed,
}

/// Authenticated HTTP/3 `CONNECT` TCP tunnel stream implementing [`AsyncRead`] and [`AsyncWrite`].
///
/// Dropping [`InProcessTcpStream`] before `AsyncWrite::poll_shutdown` completes resets the HTTP/3
/// request stream with `H3_REQUEST_CANCELLED` rather than sending a clean FIN, so an aborted local
/// transfer never masquerades as a clean EOF to the remote server.
pub struct InProcessTcpStream {
    /// Retains the owning HTTP/3 connection across `GOAWAY` until this tunnel finishes.
    _connection: Arc<ClientConnection>,
    queued: Option<Bytes>,
    read: ReadState,
    write: WriteState,
}

impl fmt::Debug for InProcessTcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InProcessTcpStream").finish_non_exhaustive()
    }
}

impl InProcessTcpStream {
    fn new(connection: Arc<ClientConnection>, reader: Reader, writer: Writer) -> Self {
        Self {
            _connection: connection,
            queued: None,
            read: ReadState::Idle(ArmedReader(Some(reader))),
            write: WriteState::Idle(ArmedWriter(Some(writer))),
        }
    }

    /// Abruptly aborts both directions of the tunnel stream with `H3_REQUEST_CANCELLED` (for
    /// example, when the local TCP peer sends a `RST`).
    pub fn abort(&mut self) {
        self.queued = None;
        self.read = ReadState::Done;
        self.write = WriteState::Failed;
    }

    fn copy_queued(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let Some(mut chunk) = self.queued.take() else {
            return false;
        };
        let take = chunk.len().min(buf.remaining());
        buf.put_slice(&chunk[..take]);
        chunk.advance(take);
        if !chunk.is_empty() {
            self.queued = Some(chunk);
        }
        true
    }

    /// Drives an in-flight `DATA` frame write to completion so frame boundaries remain intact.
    fn drive_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        let (res, reported_len) = match &mut self.write {
            WriteState::Writing { fut, len } => {
                let len = *len;
                (std::task::ready!(fut.as_mut().poll(cx)), Some(len))
            }
            WriteState::FlushedPending { fut } => (std::task::ready!(fut.as_mut().poll(cx)), None),
            WriteState::Idle(_) | WriteState::Finished | WriteState::Failed => {
                return Poll::Ready(Ok(None));
            }
        };
        let (armed, outcome) = res;
        match outcome {
            Ok(()) => {
                self.write = WriteState::Idle(armed);
                Poll::Ready(Ok(reported_len))
            }
            Err(error) => {
                drop(armed);
                self.write = WriteState::Failed;
                Poll::Ready(Err(stream_io_error(error)))
            }
        }
    }
}

impl AsyncRead for InProcessTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.copy_queued(buf) {
            return Poll::Ready(Ok(()));
        }

        loop {
            match std::mem::replace(&mut self.read, ReadState::Done) {
                ReadState::Eof => {
                    self.read = ReadState::Eof;
                    return Poll::Ready(Ok(()));
                }
                ReadState::Done => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "CONNECT stream read half is closed",
                    )));
                }
                ReadState::Idle(mut armed) => {
                    let reader = armed.0.as_mut().expect("armed reader");
                    // Fast path: drain already-buffered read-ahead chunks synchronously without
                    // allocating a `ReadFut`.
                    if let Some(chunk) = reader.try_recv_data() {
                        self.queued = Some(chunk);
                        self.read = ReadState::Idle(armed);
                        let _ = self.copy_queued(buf);
                        return Poll::Ready(Ok(()));
                    }
                    let fut: ReadFut = Box::pin(async move {
                        let res = armed.0.as_mut().expect("armed reader").recv_data().await;
                        (armed, res)
                    });
                    self.read = ReadState::Reading(fut);
                }
                ReadState::Reading(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.read = ReadState::Reading(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready((armed, Ok(Some(chunk)))) => {
                        self.queued = Some(chunk);
                        self.read = ReadState::Idle(armed);
                        if self.copy_queued(buf) {
                            return Poll::Ready(Ok(()));
                        }
                    }
                    Poll::Ready((mut armed, Ok(None))) => {
                        // Peer sent a clean QUIC FIN; disarm `STOP_SENDING` before dropping.
                        let _ = armed.0.take();
                        self.read = ReadState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready((armed, Err(error))) => {
                        drop(armed);
                        self.read = ReadState::Done;
                        return Poll::Ready(Err(stream_io_error(error)));
                    }
                },
            }
        }
    }
}

impl AsyncWrite for InProcessTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(done_len) = std::task::ready!(self.drive_pending_write(cx))? {
            return Poll::Ready(Ok(done_len));
        }
        match &self.write {
            WriteState::Finished => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "CONNECT stream write half is already shut down",
                )));
            }
            WriteState::Failed => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "CONNECT stream write half failed",
                )));
            }
            WriteState::Idle(_) => {}
            WriteState::Writing { .. } | WriteState::FlushedPending { .. } => {
                unreachable!("drive_pending_write resolved pending states")
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let WriteState::Idle(mut armed) = std::mem::replace(&mut self.write, WriteState::Failed)
        else {
            unreachable!("checked WriteState::Idle above");
        };
        let chunk_len = buf.len().min(RELAY_BLOCK_SIZE);
        let block = frame_data_block(&buf[..chunk_len]);
        let mut fut: WriteFut = Box::pin(async move {
            let res = armed
                .0
                .as_mut()
                .expect("armed writer")
                .send_data_in_place(block)
                .await;
            (armed, res)
        });
        match fut.as_mut().poll(cx) {
            Poll::Ready((armed, Ok(()))) => {
                self.write = WriteState::Idle(armed);
                Poll::Ready(Ok(chunk_len))
            }
            Poll::Ready((armed, Err(error))) => {
                drop(armed);
                self.write = WriteState::Failed;
                Poll::Ready(Err(stream_io_error(error)))
            }
            Poll::Pending => {
                self.write = WriteState::Writing {
                    fut,
                    len: chunk_len,
                };
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let WriteState::Writing { .. } = &self.write {
            let WriteState::Writing { fut, .. } =
                std::mem::replace(&mut self.write, WriteState::Failed)
            else {
                unreachable!();
            };
            self.write = WriteState::FlushedPending { fut };
        }
        let _ = std::task::ready!(self.drive_pending_write(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        match std::mem::replace(&mut self.write, WriteState::Finished) {
            WriteState::Idle(mut armed) => {
                let mut writer = armed.0.take().expect("armed writer");
                match writer.finish() {
                    Ok(()) => Poll::Ready(Ok(())),
                    Err(error) => {
                        writer.reset(Code::H3_REQUEST_CANCELLED);
                        self.write = WriteState::Failed;
                        Poll::Ready(Err(stream_io_error(error)))
                    }
                }
            }
            WriteState::Finished => Poll::Ready(Ok(())),
            WriteState::Failed => {
                self.write = WriteState::Failed;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "CONNECT stream write half failed",
                )))
            }
            WriteState::Writing { .. } | WriteState::FlushedPending { .. } => {
                unreachable!("poll_flush drained pending writes")
            }
        }
    }
}

/// Active HTTP/3 `CONNECT-UDP` datagram flow managed by an [`InProcessClient`].
///
/// Pre-`200` datagrams travel immediately behind the `CONNECT-UDP` request as reliable `DATAGRAM`
/// capsules, switching automatically to QUIC `DATAGRAM` frames (with stream-capsule fallback for
/// oversized payloads) once HTTP `200` arrives. Dropping [`InProcessUdpFlow`] closes its uplink
/// queue, causing the background flow task to finish the stream and release its permit.
pub struct InProcessUdpFlow {
    uplink: mpsc::Sender<UdpPayloadBuf>,
    downlink: mpsc::Receiver<Bytes>,
    permit: Arc<udp::Permit>,
    outcome: watch::Receiver<Option<UdpFlowOutcome>>,
}

impl fmt::Debug for InProcessUdpFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InProcessUdpFlow")
            .field("outcome", &*self.outcome.borrow())
            .finish_non_exhaustive()
    }
}

impl InProcessUdpFlow {
    /// Queues one outbound UDP payload (`<= 65,527` bytes), awaiting queue room if full.
    pub async fn send(&self, payload: &[u8]) -> std::result::Result<(), UdpFlowError> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(UdpFlowError::PayloadTooLarge(payload.len()));
        }
        let buf = UdpPayloadBuf::copy_from(payload);
        self.uplink
            .send(buf)
            .await
            .map_err(|_| UdpFlowError::Closed(*self.outcome.borrow()))?;
        self.permit.touch(Instant::now());
        Ok(())
    }

    /// Queues one outbound UDP payload without blocking.
    pub fn try_send(&self, payload: &[u8]) -> std::result::Result<(), UdpTrySendError> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(UdpTrySendError::PayloadTooLarge(payload.len()));
        }
        let slot = self.uplink.try_reserve().map_err(|err| match err {
            mpsc::error::TrySendError::Full(()) => UdpTrySendError::Full,
            mpsc::error::TrySendError::Closed(()) => {
                UdpTrySendError::Closed(*self.outcome.borrow())
            }
        })?;
        slot.send(UdpPayloadBuf::copy_from(payload));
        self.permit.touch(Instant::now());
        Ok(())
    }

    /// Receives the next inbound UDP payload from the remote target, or `None` once the flow has
    /// ended or been evicted.
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.downlink.recv().await
    }

    /// Polls for the next inbound UDP payload without allocating a future.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        self.downlink.poll_recv(cx)
    }

    /// Returns the terminal [`UdpFlowOutcome`] once the flow has ended, or `None` while active.
    pub fn outcome(&self) -> Option<UdpFlowOutcome> {
        *self.outcome.borrow()
    }
}
