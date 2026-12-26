//! Configuration file loading and validation.
//!
//! The configuration is TOML. Unknown keys are rejected so typos surface at startup instead of
//! being silently ignored. `script/config.example.toml` is an annotated example of every key, and
//! `docs/configuration.md` is the reference.
//!
//! Every section except `[server]` is optional, and every key within them has a default, so a
//! minimal file is four lines. Two consequences of that are worth stating explicitly, because they
//! are the difference between a safe and an unsafe deployment:
//!
//! * an absent or empty `[auth].users` **disables authentication**, and
//! * `[security]` defaults deny private address space and port 25, end an unanswered UDP session
//!   after 64 packets and close a connection at the fifth authentication failure, but leave the SNI
//!   gate open.
//!
//! [`Config::warnings`] reports the first of those at startup.
//!
//! Rejecting unknown keys makes a file forward-only; `docs/configuration.md` (Version
//! compatibility) gives the rollback rule.

mod defaults;
mod filter;
mod parse_error;
mod refused;
mod validate;
mod warnings;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

use defaults::{
    DEFAULT_ALPN, DEFAULT_DENIED_PORTS, DEFAULT_MAX_AUTH_FAILURES, DEFAULT_MAX_STREAMS_BIDI,
    DEFAULT_MAX_TARGETS_PER_CONN, MAX_EXPECTED_SNI, MAX_IDLE_TIMEOUT_CEILING, MAX_SHUTDOWN_GRACE,
    MAX_STREAMS_BIDI_CEILING, MAX_TARGETS_PER_CONN_CEILING,
};
pub(crate) use defaults::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_INITIAL_MTU, DEFAULT_KEEP_ALIVE_INTERVAL, DEFAULT_LOG_LEVEL,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_IDLE_TIMEOUT, DEFAULT_MTU_UPPER_BOUND,
    DEFAULT_SHUTDOWN_GRACE, DEFAULT_UNANSWERED_PACKET_BUDGET, INITIAL_RTT_RANGE_MS,
    MAX_INITIAL_MTU, MAX_MTU_UPPER_BOUND, MAX_SOCKET_BUFFER, MIN_INITIAL_MTU,
};
pub use defaults::{
    DEFAULT_INITIAL_RTT_MS, DEFAULT_SOCKET_RECV_BUFFER, DEFAULT_SOCKET_SEND_BUFFER,
    DEFAULT_UDP_SESSION_TIMEOUT, EXAMPLE_PLACEHOLDER_PASSWORD,
};
pub(crate) use filter::level_filter;
#[doc(hidden)]
pub use filter::parse_targets;
pub(crate) use filter::{
    FilterRefusal, StaticDirective, filter_refusal, normalise_filter, static_directives,
    target_level,
};
pub(crate) use parse_error::parse_error;
pub use refused::is_refused;
pub(crate) use refused::refused;
#[cfg(kani)]
pub(crate) use validate::keep_alive_valid;
pub(crate) use validate::{Bound, validate_fec, validate_log_level};
pub use warnings::copy_hidden_warnings;
pub(crate) use warnings::readable_by_others;

/// The complete server configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Listener, certificate and ALPN settings.
    pub server: Server,
    /// Credentials accepted on CONNECT requests.
    #[serde(default)]
    pub auth: Auth,
    /// Resource limits.
    #[serde(default)]
    pub limits: Limits,
    /// Destination policy and abuse mitigations.
    #[serde(default)]
    pub security: Security,
    /// Logging settings.
    #[serde(default)]
    pub log: Log,
    /// The file [`Config::load`] read this from and its permission bits, on Unix, for the warning
    /// about a file every local user can read.
    #[serde(skip)]
    file_mode: Option<(PathBuf, u32)>,
}

/// `[auth]`: the accepted credentials.
///
/// An empty user list disables authentication entirely, which makes this an open proxy;
/// [`Config::warnings`] says so at startup.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    /// Users allowed to open tunnels, as HTTP Basic credentials.
    #[serde(default)]
    pub users: Vec<User>,
}

/// One set of HTTP Basic credentials.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    /// The user-id, which RFC 7617 §2 forbids from containing a colon.
    pub username: String,
    /// The password, compared in constant time and never logged.
    pub password: String,
}

impl Drop for User {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.password.zeroize();
    }
}

/// Redacts the password.
///
/// `Config` is `Debug`, and a `Debug`-formatted config is exactly the kind of thing that ends up in
/// a log line or a panic message.
impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// QUIC congestion controller, selected by `[limits].congestion_control`.
///
/// The default is BBR, deliberately. This proxy exists to carry traffic over long, often lossy
/// international paths. A loss-based controller reads the non-congestive packet loss of those paths
/// as congestion and keeps the window from opening, and the download direction falls to near zero.
/// BBR models bottleneck bandwidth and RTT instead of reacting to loss, so it holds throughput
/// where CUBIC and NewReno stall, matching what the Linux kernel does for TCP with
/// `net.ipv4.tcp_congestion_control = bbr`.
///
/// `bbr` selects volto's own controller ([`crate::congestion`], D108). quinn's BBR is not offered.
///
/// The other controllers are kept as a fallback, so an operator who hits trouble with the default
/// can switch without recompiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum CongestionControl {
    /// volto's own controller, with its window at most 1.25 times the measured bandwidth-delay
    /// product, plus what the path's own loss takes out of it; see [`crate::congestion`]. The
    /// default.
    Bbr,
    /// CUBIC, quinn's own default. Loss-based; the standard choice on clean paths.
    Cubic,
    /// NewReno. Loss-based and the most conservative; mainly of interest for interop testing.
    NewReno,
}

/// Which address family a target name is tried on first, selected by
/// `[limits].ip_family_preference`.
///
/// The default is IPv4, which is deliberately *not* what the C library hands back. `getaddrinfo`
/// (glibc and musl alike) orders its answers by RFC 6724, and that ordering puts a global IPv6
/// address ahead of every IPv4 one whenever the host has a usable IPv6 route. On a host that is
/// only a client of the internet that is the right answer. On a proxy it is an operator policy made
/// by the resolver. A host whose IPv6 egress is tunnelled, or otherwise weaker than its native IPv4
/// (a common shape on a VPS), would send every dual-stack target down the weaker path first. For a
/// TCP tunnel that costs the whole IPv6 attempt before IPv4 is tried, because
/// [`crate::tunnel::tcp`] walks the address list in order. For a CONNECT-UDP session the choice is
/// final, because its socket is connected to the first address that has a route and there is no
/// failover behind that choice.
///
/// [`System`](Self::System) keeps RFC 6724 ordering, which on glibc an operator can shape further
/// through `gai.conf`.
///
/// How the preference shapes the lookups is in [`crate::net::OtherFamily`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum IpFamilyPreference {
    /// Try IPv4 addresses before IPv6 ones. The default.
    Ipv4,
    /// Try IPv6 addresses before IPv4 ones.
    Ipv6,
    /// Keep the resolver's own order, which on libc means RFC 6724.
    System,
}

/// `[limits]`: resource and lifetime limits.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Seconds a UDP session may sit idle before it is closed.
    ///
    /// It bounds the TCP path too, despite the name: once one direction of a TCP tunnel has ended
    /// cleanly, each write in the surviving direction has this long to complete, which is the only
    /// thing keeping a half-closed tunnel from holding its socket and its slot for as long as the
    /// QUIC connection lasts (`tunnel::tcp` module docs). Both uses reach the tunnel as
    /// [`crate::tunnel::Context::stall_budget`]. A configuration key cannot be renamed without
    /// breaking every deployed file, so the name stays.
    pub(crate) udp_session_timeout: u64,
    /// Concurrent tunnels allowed on one QUIC connection.
    pub(crate) max_targets_per_conn: u32,
    /// Simultaneously open QUIC connections. Zero means no limit.
    ///
    /// At the limit a newcomer whose address is validated evicts the oldest connection that has
    /// never authenticated, an unvalidated one is answered with a Retry, and when nothing can be
    /// evicted the newcomer is refused at the QUIC layer, before any per-connection state is built
    /// (D80).
    pub max_connections: u32,
    /// Seconds allowed for reaching a target. Zero disables the budget.
    ///
    /// See [`DEFAULT_CONNECT_TIMEOUT`].
    pub(crate) connect_timeout: u64,
    /// Which address family a resolved target is tried on first.
    ///
    /// Applied once, at the single point where a name becomes a list of addresses, so both tunnel
    /// kinds see the same order; see [`IpFamilyPreference`] for why the default departs from the
    /// resolver's.
    pub(crate) ip_family_preference: IpFamilyPreference,
    /// Answer a CONNECT's 200 once its target is admitted, before the target connection is made. On
    /// by default (D135).
    ///
    /// A client that sends its first bytes only after the 200 saves the shorter of the target's
    /// connect time and its own round trip on every new TCP tunnel. The cost is the answer to a
    /// connect that fails: with this on it is a stream reset with `H3_CONNECT_ERROR` after the 200,
    /// or `H3_INTERNAL_ERROR` for a failure of this host's own, in place of a 502, 503, 504 or 500
    /// with `Proxy-Status`. `false` is the order RFC 9114 §4.4 describes: "Once this connection is
    /// successfully established, the proxy sends a HEADERS frame containing a 2xx series status
    /// code to the client". CONNECT-UDP is not affected. See `tunnel::tcp`'s `establish`.
    pub(crate) answer_before_connect: bool,
    /// Concurrent client-initiated bidirectional streams per QUIC connection, once a request on it
    /// has passed the credentials check.
    ///
    /// Not what the handshake advertises: a connection is accepted on the smaller
    /// `quic::INITIAL_BIDI_STREAMS` and raised to this by its first authenticated request, so an
    /// unauthenticated peer is never worth the configured value.
    ///
    /// Between 1 and 65536; see `MAX_STREAMS_BIDI_CEILING`.
    pub(crate) max_streams_bidi: u32,
    /// Seconds a QUIC connection may go without traffic before it is closed.
    ///
    /// See [`DEFAULT_MAX_IDLE_TIMEOUT`].
    pub(crate) max_idle_timeout: u64,
    /// Seconds between keep-alive packets. Zero disables them.
    ///
    /// Must be below half of [`Limits::max_idle_timeout`]; see [`DEFAULT_KEEP_ALIVE_INTERVAL`] for
    /// why.
    pub(crate) keep_alive_interval: u64,
    /// Size of the first QUIC packets, in bytes. Between 1200 and 1452.
    ///
    /// A UDP payload size rather than an IP packet size; see [`MAX_INITIAL_MTU`] for where the
    /// upper end of that range comes from.
    pub(crate) initial_mtu: u16,
    /// Probe for a larger path MTU than `initial_mtu` (RFC 8899 DPLPMTUD).
    ///
    /// On by default. Turning it off stops the upward search: packets start at `initial_mtu` and
    /// are never probed larger. It is not a hard pin, though. quinn's black-hole detector still
    /// runs, and if it fires it drops the packet size to the 1200-byte floor for the rest of the
    /// connection, with nothing left to probe it back up. Trades throughput for predictability on a
    /// path that black-holes large packets.
    pub(crate) mtu_discovery: bool,
    /// Ceiling for path MTU discovery, in bytes. Between `initial_mtu` and 1472.
    ///
    /// A UDP payload size like `initial_mtu`; see [`DEFAULT_MTU_UPPER_BOUND`] and
    /// [`MAX_MTU_UPPER_BOUND`]. Moot when `mtu_discovery` is off.
    ///
    /// `None` when the key is absent, which is what lets an absent ceiling follow `initial_mtu` up
    /// while a written one is checked exactly. Read the ceiling in effect through
    /// [`Limits::mtu_upper_bound`].
    pub(crate) mtu_upper_bound: Option<u16>,
    /// QUIC congestion controller. Defaults to `bbr`, volto's own controller; see
    /// [`CongestionControl`].
    pub(crate) congestion_control: CongestionControl,
    /// Whether the `bbr` controller lets a packet past its full window now and then while no ACK
    /// arrives, so that the client hears from the server soon after an outage ends. `true` by
    /// default. `false` issues no ticket for it, and the server keeps to RFC 9002's rule on the
    /// congestion window, under which only quinn's probes go past it. See `congestion::silence`.
    /// No effect under another controller.
    pub(crate) silence_sends: bool,
    /// Milliseconds of round-trip time assumed before the first measurement.
    ///
    /// Seeds the handshake retransmission timers; see [`DEFAULT_INITIAL_RTT_MS`] for the trade-off
    /// and how to pick a value from the connection logs.
    pub initial_rtt_ms: u64,
    /// UDP socket receive buffer to request, in bytes. Zero keeps the OS default.
    ///
    /// Applied to the socket when it is created, which makes this a startup-only setting: a
    /// `SIGHUP` reload does not rebind the socket, so a change here needs a restart. That is the
    /// same class as [`Server::listen`], unlike every key above it. A reload carrying a different
    /// value is accepted, applies nothing, and says so, exactly as one carrying a different
    /// `listen` does.
    ///
    /// What the kernel grants and how it is read back is in [`crate::quic`]'s socket setup; see
    /// [`DEFAULT_SOCKET_RECV_BUFFER`]. At most [`MAX_SOCKET_BUFFER`].
    pub(crate) socket_recv_buffer: usize,
    /// UDP socket send buffer to request, in bytes. Zero keeps the OS default.
    ///
    /// Startup-only, read back, warned about and bounded exactly like
    /// [`Limits::socket_recv_buffer`]; the ceiling on this side is `net.core.wmem_max`. See
    /// [`DEFAULT_SOCKET_SEND_BUFFER`].
    pub(crate) socket_send_buffer: usize,
}

/// `[security]`: destination policy and abuse mitigations.
///
/// The defaults are our rule: private address space is out of reach, the classic relay port is
/// closed, and a session that has not heard from its target can send only a bounded number of
/// packets. RFC 9298 §7 names part of the first, the targets a proxy exposes unless it disallows
/// them: "the UDP proxy's own addresses and localhost, link-local, multicast, and broadcast
/// addresses".
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Security {
    /// Allow tunnels to every range of the policy's private table: loopback, RFC 1918, link-local,
    /// ULA and the other special-purpose ranges that `docs/configuration.md` lists as refused by
    /// default.
    ///
    /// Off by default: the proxy's own source address often carries privileges a remote client must
    /// not borrow.
    pub allow_private_networks: bool,
    /// Target ports that are refused regardless of address.
    pub denied_ports: Vec<u16>,
    /// Packets a UDP session may send before its target has answered.
    ///
    /// Zero disables the mitigation.
    pub unanswered_packet_budget: u32,
    /// Authentication failures tolerated on one connection before it is closed.
    ///
    /// Not a rate limit: it raises the cost of guessing from "one handshake, then unlimited
    /// attempts" to "one handshake per N attempts". Zero disables it.
    pub max_auth_failures: u32,
    /// Host names this server answers to, or an empty list to answer to any.
    ///
    /// Empty is the default: the name a client asks for is logged and otherwise ignored. A
    /// non-empty list turns on the SNI gate (D106): a handshake whose ClientHello does not name one
    /// of these hosts is dropped at the socket, before quinn sees it, so a port scan of this
    /// address gets no answer at all. See [`crate::gate`] for what that covers and what it does
    /// not.
    pub expected_sni: Vec<String>,
    /// Drop every handshake that carries no ECH extension a configured key opens.
    ///
    /// Off by default. With an ECH key configured, the gate already drops a ClientHello whose ECH
    /// extension no configured key opens; this also drops one that carries no ECH extension at all,
    /// silently, so only a client holding the ECHConfigList reaches the TLS layer. Refused without
    /// `server.ech_key`, because it would drop every client. Reloadable, like `expected_sni`. See
    /// [`crate::gate`].
    pub require_ech: bool,
}

/// `[server]`: the QUIC listener and its TLS identity.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// UDP socket address to listen on, e.g. `"0.0.0.0:443"`.
    pub listen: SocketAddr,
    /// PEM file holding the certificate chain (leaf first).
    pub cert: PathBuf,
    /// PEM file holding the private key (PKCS#8, PKCS#1 or SEC1).
    pub key: PathBuf,
    /// PEM file holding a second certificate chain (leaf first), whose leaf has an ML-DSA key, or
    /// none (D146).
    ///
    /// Served only to a client that offers ML-DSA and no signature algorithm the key in
    /// [`Server::key`] signs with; every other client gets [`Server::cert`]. Given together with
    /// `ml_dsa_key` or not at all, and read at the same times as `cert`.
    #[serde(default)]
    pub ml_dsa_cert: Option<PathBuf>,
    /// PEM file holding the private key of [`Server::ml_dsa_cert`], or none.
    #[serde(default)]
    pub ml_dsa_key: Option<PathBuf>,
    /// ALPN identifiers to advertise, in preference order.
    #[serde(default = "default_alpn")]
    pub(crate) alpn: Vec<String>,
    /// Seconds to let existing tunnels finish after SIGTERM, at most an hour.
    ///
    /// Zero closes everything at once. The wait ends early if all tunnels finish sooner, so a
    /// generous value costs nothing in the common case. It is still a bound, which is why it has a
    /// ceiling of its own.
    #[serde(default = "default_shutdown_grace")]
    pub(crate) shutdown_grace: u64,
    /// The ECH key file, or none for plain TLS 1.3.
    ///
    /// Written by `volto ech-keygen`: the X25519 private key and the one ECHConfig made from it, as
    /// two PEM blocks, so the ECHConfigList a client holds is the same on every start and can be
    /// printed again with `volto ech-config`. The file is read at startup, by `--check-config` and
    /// on every reload, and refused whole if anything in it is wrong. See [`crate::tls::EchKey`].
    #[serde(default)]
    pub ech_key: Option<PathBuf>,
    /// The previous ECH key file during a key rotation, or none.
    ///
    /// The same file format as [`Server::ech_key`], read at the same times. The server still
    /// accepts a handshake under this key and no longer hands its ECHConfigList out, so the server
    /// can change before its clients do. Needs `ech_key`, and a config_id other than its key's,
    /// because the config_id a ClientHello names is what picks the key. See
    /// [`crate::tls::EchKeySet`].
    #[serde(default)]
    pub ech_previous_key: Option<PathBuf>,
    /// The key that masks every datagram between `bauta` and this server, or none. Read at startup
    /// only; see [`ObfuscationKey`].
    #[serde(default)]
    pub(crate) obfuscation_key: Option<ObfuscationKey>,
    /// Whether a `bauta` that asks may protect its connection with forward error correction
    /// (`crate::quic::fec`, D150). Off by default, and refused without `obfuscation_key`, from
    /// which the keys of the layer's trailer are derived. Read at startup only, as that key is.
    #[serde(default)]
    pub(crate) fec: bool,
    /// Whether a `bauta` that negotiates `SETTING_VOLTO_SESSION = 1` may omit credentials after one
    /// request on the connection has passed the credentials check, and receive RFC 9114 §4.4's
    /// response order on TCP CONNECT tunnels (D139). Off by default, reloadable for newly accepted
    /// connections, and changes nothing for any client that does not send the setting.
    #[serde(default)]
    pub(crate) session_auth: bool,
}

/// `[server] obfuscation_key`: 32 bytes, written in the file as base64, which the server and
/// `bauta` share.
///
/// With it, the datagrams between the two ends are masked so that a pattern matcher on the path
/// cannot recognise them as QUIC (`crate::quic::obfuscation`). Both configuration files take it
/// under the same name.
///
/// The bytes are cleared when the value is dropped. `Debug` prints none of them, and a value that
/// is not one is refused with an error that names the key and does not quote the value.
#[derive(Clone, PartialEq, Eq)]
pub struct ObfuscationKey(zeroize::Zeroizing<[u8; OBFUSCATION_KEY_LEN]>);

/// The length of [`ObfuscationKey`] in bytes.
pub(crate) const OBFUSCATION_KEY_LEN: usize = 32;

impl ObfuscationKey {
    /// The key's bytes.
    pub(crate) fn bytes(&self) -> &[u8; OBFUSCATION_KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for ObfuscationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ObfuscationKey(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for ObfuscationKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use zeroize::Zeroize as _;

        let mut text = String::deserialize(deserializer)?;
        let decoded = crate::base64::decode(text.as_bytes()).map(zeroize::Zeroizing::new);
        text.zeroize();
        // The message has no quote character in it, because `parse_error` redacts every quoted
        // segment of a parser message.
        let refused = || {
            serde::de::Error::custom(format!(
                "server.obfuscation_key is not base64 of exactly {OBFUSCATION_KEY_LEN} bytes"
            ))
        };
        let decoded = decoded
            .filter(|bytes| bytes.len() == OBFUSCATION_KEY_LEN)
            .ok_or_else(refused)?;
        let mut key = zeroize::Zeroizing::new([0; OBFUSCATION_KEY_LEN]);
        key.copy_from_slice(&decoded);
        Ok(Self(key))
    }
}

/// `[log]`: logging settings.
///
/// `RUST_LOG` takes precedence over [`Log::level`] when set, so an operator can raise verbosity
/// without editing the config file.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
    /// A `tracing_subscriber` filter directive, e.g. `"info"` or `"volto=debug,quinn=info"`.
    pub level: String,
    /// Write TLS secrets to the file named by `SSLKEYLOGFILE`.
    ///
    /// This is the debugging tool that makes the wire readable: with the secrets, Wireshark
    /// decrypts the QUIC and HTTP/3 frames of a real Surge session, so "handshake fine, nothing
    /// flows" can be diagnosed at frame level. It also hands anyone who can read that file the
    /// plaintext of every session, so it is off by default and warned about when on.
    pub(crate) keylog: bool,
}

fn default_alpn() -> Vec<String> {
    DEFAULT_ALPN.iter().map(|s| (*s).to_owned()).collect()
}

fn default_shutdown_grace() -> u64 {
    DEFAULT_SHUTDOWN_GRACE
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            udp_session_timeout: DEFAULT_UDP_SESSION_TIMEOUT,
            max_targets_per_conn: DEFAULT_MAX_TARGETS_PER_CONN,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            ip_family_preference: IpFamilyPreference::Ipv4,
            answer_before_connect: true,
            max_streams_bidi: DEFAULT_MAX_STREAMS_BIDI,
            max_idle_timeout: DEFAULT_MAX_IDLE_TIMEOUT,
            keep_alive_interval: DEFAULT_KEEP_ALIVE_INTERVAL,
            initial_mtu: DEFAULT_INITIAL_MTU,
            mtu_discovery: true,
            mtu_upper_bound: None,
            congestion_control: CongestionControl::Bbr,
            silence_sends: true,
            initial_rtt_ms: DEFAULT_INITIAL_RTT_MS,
            socket_recv_buffer: DEFAULT_SOCKET_RECV_BUFFER,
            socket_send_buffer: DEFAULT_SOCKET_SEND_BUFFER,
        }
    }
}

impl Default for Security {
    fn default() -> Self {
        Self {
            allow_private_networks: false,
            denied_ports: DEFAULT_DENIED_PORTS.to_vec(),
            unanswered_packet_budget: DEFAULT_UNANSWERED_PACKET_BUDGET,
            max_auth_failures: DEFAULT_MAX_AUTH_FAILURES,
            expected_sni: Vec::new(),
            require_ech: false,
        }
    }
}

impl Limits {
    /// The UDP session idle timeout as a duration.
    pub(crate) fn udp_session_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.udp_session_timeout)
    }

    /// The QUIC idle timeout as a duration.
    pub(crate) fn max_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.max_idle_timeout)
    }

    /// The path MTU discovery ceiling in effect, in bytes.
    ///
    /// A ceiling the file sets is used as written; `validate` has already held it to
    /// `initial_mtu..=`[`MAX_MTU_UPPER_BOUND`]. An absent one is [`DEFAULT_MTU_UPPER_BOUND`],
    /// raised to `initial_mtu` when that is larger. The raise lets a file set `initial_mtu` up to
    /// 1452 without a ceiling; quinn would raise a lower ceiling to the starting size anyway, and
    /// this makes the value the logs see the one in use.
    pub(crate) fn mtu_upper_bound(&self) -> u16 {
        self.mtu_upper_bound
            .unwrap_or_else(|| DEFAULT_MTU_UPPER_BOUND.max(self.initial_mtu))
    }

    /// `initial_rtt_ms` as a [`Duration`](std::time::Duration).
    pub(crate) fn initial_rtt(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.initial_rtt_ms)
    }

    /// The budget for reaching a target, or `None` when it is disabled.
    ///
    /// Read once per request rather than baked into the transport, so it is not one of the
    /// parameters a connection is stuck with for its whole life.
    pub(crate) fn connect_timeout(&self) -> Option<std::time::Duration> {
        match self.connect_timeout {
            0 => None,
            seconds => Some(std::time::Duration::from_secs(seconds)),
        }
    }

    /// The keep-alive interval, or `None` when keep-alives are disabled.
    pub(crate) fn keep_alive_interval(&self) -> Option<std::time::Duration> {
        match self.keep_alive_interval {
            0 => None,
            seconds => Some(std::time::Duration::from_secs(seconds)),
        }
    }
}

impl Default for Log {
    fn default() -> Self {
        Self {
            level: DEFAULT_LOG_LEVEL.to_owned(),
            keylog: false,
        }
    }
}

impl Config {
    /// Reads and validates the configuration at `path`.
    ///
    /// A parse failure is rendered by `parse_error` rather than carried in the error chain, because
    /// this file holds passwords and the `toml` crate's own `Display` prints the offending source
    /// line.
    ///
    /// A file that was read and refused, as text that is not UTF-8, TOML that does not parse or a
    /// value that does not validate, gives an error [`is_refused`] answers yes for; a file that could
    /// not be read gives one it answers no for.
    pub fn load(path: &Path) -> Result<Self> {
        use std::io::Read as _;

        let mut file = std::fs::File::open(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        #[cfg(unix)]
        let file_mode = {
            use std::os::unix::fs::PermissionsExt as _;
            file.metadata()
                .ok()
                .map(|metadata| (path.to_owned(), metadata.permissions().mode()))
        };
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let bytes = zeroize::Zeroizing::new(raw);
        let text = std::str::from_utf8(&bytes)
            .map_err(|error| refused(std::io::Error::new(std::io::ErrorKind::InvalidData, error)))
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut config: Config =
            toml::from_str(text).map_err(|error| refused(parse_error(path, text, &error)))?;
        config
            .validate()
            .with_context(|| format!("invalid config file {}", path.display()))?;
        #[cfg(unix)]
        {
            config.file_mode = file_mode;
        }
        Ok(config)
    }
}

impl Server {
    /// The ALPN identifiers as byte vectors, the form the TLS provider takes.
    pub(crate) fn alpn_wire(&self) -> Vec<Vec<u8>> {
        self.alpn.iter().map(|p| p.as_bytes().to_vec()).collect()
    }

    /// The shutdown grace period as a duration.
    pub(crate) fn shutdown_grace(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.shutdown_grace)
    }

    /// Each configured certificate chain with its key file: `cert` and `key`, then
    /// `ml_dsa_cert` and `ml_dsa_key` when both are set (D146).
    pub(crate) fn pairs(&self) -> impl Iterator<Item = (crate::tls::Pair, &Path, &Path)> {
        let ml_dsa = self.ml_dsa_cert.as_deref().zip(self.ml_dsa_key.as_deref());
        std::iter::once((crate::tls::Pair::Classical, &*self.cert, &*self.key))
            .chain(ml_dsa.map(|(cert, key)| (crate::tls::Pair::MlDsa, cert, key)))
    }
}

#[cfg(test)]
pub(crate) mod tests;
