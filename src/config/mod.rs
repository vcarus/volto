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

mod filter;
mod parse_error;
mod refused;
mod validate;
mod warnings;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

pub(crate) use filter::level_filter;
pub(crate) use filter::{FilterRefusal, filter_refusal, normalise_filter};
pub(crate) use parse_error::parse_error;
pub use refused::is_refused;
pub(crate) use refused::refused;
pub(crate) use validate::{Bound, validate_fec, validate_log_level};
pub use warnings::copy_hidden_warnings;
pub(crate) use warnings::readable_by_others;

/// ALPN protocol identifiers advertised when the config does not say otherwise.
///
/// Surge speaks HTTP/3, so `h3` is the only default. It stays configurable because interop
/// debugging occasionally needs a draft identifier.
const DEFAULT_ALPN: &[&str] = &["h3"];

/// Log level used when `[log].level` is absent.
const DEFAULT_LOG_LEVEL: &str = "info";

/// Default grace period for a graceful shutdown, in seconds.
///
/// Long enough for an in-flight page load or API call to finish, and short on purpose. A client
/// that keeps using a connection after GOAWAY instead of opening a fresh one (the Surge client
/// does) has every new request fail for as long as the drain lasts. So the grace period is also a
/// window of failed requests on the client, and it only helps transfers that are already running.
/// Five seconds keeps that window short and still lets short exchanges complete. It is well below a
/// service manager's own kill timeout (systemd's default `TimeoutStopSec` is 90s).
pub(crate) const DEFAULT_SHUTDOWN_GRACE: u64 = 5;

/// Default UDP session idle timeout, in seconds.
///
/// RFC 9298 §3.1 says a proxy SHOULD NOT use a timeout below two minutes, since UDP has no close
/// signal and a short timeout breaks long-lived flows.
pub const DEFAULT_UDP_SESSION_TIMEOUT: u64 = 180;

/// Default cap on simultaneously open QUIC connections.
///
/// What the startup check compares against `RLIMIT_NOFILE` is
/// `max_connections * max_targets_per_conn` plus 64 descriptors of headroom, which is 256 * 256 +
/// 64 = 65600 here, against the `LimitNOFILE=131072` the shipped systemd unit sets. Raising either
/// limit past that point means raising `LimitNOFILE` with it.
pub(crate) const DEFAULT_MAX_CONNECTIONS: u32 = 256;

/// Default budget for reaching a target, in seconds.
///
/// Applied twice per request and separately: once to name resolution, once to the whole list of
/// addresses the name resolved to, whose attempts start `tunnel::CONNECT_ATTEMPT_DELAY` apart and
/// run beside each other (D128). A tunnel slot and the file descriptor behind it are held for the
/// length of both, so without a budget an unreachable target holds them for as long as the
/// operating system waits on a SYN that draws no answer. On Linux that is roughly two minutes, long
/// enough for ordinary browsing to a black-holed address to exhaust `max_targets_per_conn` on its
/// own.
///
/// Five seconds is well past a healthy connect. On a production host the slowest of 21,000 connects
/// that succeeded in two days took 1.3 s, and every connect that ran out of the ten seconds this
/// default had before was to a target that never answered. A shorter wait for those lets the client
/// try again sooner. One lookup of 23,000 that succeeded took longer than five seconds. Zero
/// removes the bound and leaves the wait to the operating system.
pub(crate) const DEFAULT_CONNECT_TIMEOUT: u64 = 5;

/// Default number of authentication failures tolerated on one connection.
const DEFAULT_MAX_AUTH_FAILURES: u32 = 5;

/// Default concurrent client-initiated bidirectional streams per connection.
///
/// One stream per tunnel: Surge multiplexes every proxied TCP connection onto one QUIC connection,
/// so quinn's default of 100 runs out during ordinary browsing.
const DEFAULT_MAX_STREAMS_BIDI: u32 = 1024;

/// Default QUIC idle timeout, in seconds.
///
/// Deliberately longer than a typical relay's 30s UDP conntrack entry, so that the keep-alive
/// below, not the timeout, keeps the connection live.
///
/// Not the value in force on its own: RFC 9000 §10.1 makes the effective idle timeout the minimum
/// of what the two endpoints advertise, and Surge advertises `max_idle_timeout` = 30,000 ms. So the
/// production link times out at 30s however high this is set, which is still comfortably above the
/// keep-alive.
pub(crate) const DEFAULT_MAX_IDLE_TIMEOUT: u64 = 60;

/// Default keep-alive interval, in seconds.
///
/// Well under the 30s UDP conntrack default on a relay, so the NAT mapping is refreshed even when
/// the tunnel is idle. Must stay below half the idle timeout, which [`Config::validate`] enforces:
/// at exactly half, a single lost keep-alive packet is enough to let the connection time out.
///
/// That rule is checked against the configured `max_idle_timeout` rather than the effective one.
/// Against the 30s Surge advertises (see [`DEFAULT_MAX_IDLE_TIMEOUT`]) 20s is past half, leaving
/// one interval of margin instead of two. Left as it is deliberately: the keep-alive is an
/// ack-eliciting server-to-client PING, so a lost one is retransmitted by the PTO timer well inside
/// 30s, whereas halving the interval would double the radio wakeups it costs a mobile client.
pub(crate) const DEFAULT_KEEP_ALIVE_INTERVAL: u64 = 20;

/// Default initial QUIC packet size, in bytes.
///
/// 1200 is the floor QUIC guarantees (RFC 9000 §14) and the conservative choice on a tunnelled
/// path, where anything larger risks a PMTU black hole. Path MTU discovery raises it from here
/// unless `mtu_discovery` is off.
pub(crate) const DEFAULT_INITIAL_MTU: u16 = 1200;

/// The smallest `initial_mtu` QUIC permits (RFC 9000 §14).
pub(crate) const MIN_INITIAL_MTU: u16 = 1200;

/// The largest `initial_mtu` this server accepts, in bytes.
///
/// A *UDP payload* size rather than an IP packet size, which is what makes the ceiling 1452 and not
/// 1500: quinn documents `initial_mtu` as "the initial value to be used as the maximum UDP payload
/// size before running MTU discovery", and Ethernet's 1500-byte MTU leaves 1472 bytes of payload
/// over IPv4 (20-byte header + 8-byte UDP) and 1452 over IPv6 (40 + 8). This value is sent blind in
/// the handshake.
///
/// There is no floor to fall back to if this is wrong. quinn applies the value with a `max()`
/// against the 1200-byte minimum and no `min()` above it, so the handshake flight goes out in
/// packets the path drops and the server is unreachable. Its black-hole detector does not help
/// either: it runs inside an established connection, and with this wrong there is never one. A
/// reload applies the value to connections accepted from then on, which is why the mistake is
/// rejected rather than tolerated: a `SIGHUP` with a typo here leaves a server that still answers
/// `systemctl status` and nothing else.
pub(crate) const MAX_INITIAL_MTU: u16 = 1452;

/// Default ceiling for path MTU discovery, in bytes.
///
/// Below quinn's own default of 1452, which quinn-proto 0.11.x `src/config/transport.rs`,
/// `MtuDiscoveryConfig::upper_bound`, chooses "to stay within Ethernet's MTU when using IPv4 and
/// IPv6" (the IPv6 figure of [`MAX_INITIAL_MTU`]). The same doc comment says "It is safe to use an
/// arbitrarily high upper bound, regardless of the network path's MTU". That holds only on a path
/// that drops a packet it cannot carry.
///
/// An acknowledged probe does not show that the path carries the size under load: 1436 is the
/// largest UDP payload a measured relay path carried with DF set (D81), and it is below 1452, so it
/// holds on either family.
pub(crate) const DEFAULT_MTU_UPPER_BOUND: u16 = 1436;

/// The largest `mtu_upper_bound` this server accepts, in bytes.
///
/// The IPv4 figure of [`MAX_INITIAL_MTU`]'s arithmetic. Nothing on a standard internet path carries
/// more than that, so a higher bound could only spend probes on sizes that cannot exist. The
/// ceiling being *above* [`MAX_INITIAL_MTU`] is deliberate: discovery reaches a size only by
/// probing it, a lost probe is retried, then abandoned, and is never treated as congestion, and the
/// black-hole detector takes an adopted size back down. An upper bound the path cannot carry costs
/// failed probes or lost traffic until the detector fires (see [`DEFAULT_MTU_UPPER_BOUND`]); an
/// `initial_mtu` the path cannot carry makes the server unreachable.
pub(crate) const MAX_MTU_UPPER_BOUND: u16 = 1472;

/// Default round-trip time assumed before the first measurement, in milliseconds.
///
/// quinn's own default, straight from RFC 9002's `kInitialRtt`. It seeds the loss-recovery timers
/// during the handshake, when no RTT sample exists yet: a lost handshake packet waits roughly three
/// times this value before it is resent. The margin is not optional: a value below the real RTT
/// makes the timer fire early and retransmit packets that were never lost.
pub const DEFAULT_INITIAL_RTT_MS: u64 = 333;

/// Accepted range for `initial_rtt_ms`.
///
/// Below 10 ms the timer is tighter than ordinary scheduling jitter even on a LAN; past 10 s the
/// seed is slower than any real path and only delays handshake recovery beyond what the default
/// already risks.
pub(crate) const INITIAL_RTT_RANGE_MS: std::ops::RangeInclusive<u64> = 10..=10_000;

/// Largest accepted `max_idle_timeout`, `udp_session_timeout` and `connect_timeout`, in seconds.
///
/// Not a protocol limit. Past an hour the value stops meaning anything: any relay's conntrack entry
/// will have expired long before, so a larger timeout only delays noticing a peer that is already
/// unreachable.
///
/// For the two application timers it is also a safety bound. They are plain `u64`s added to
/// `Instant::now()` to make deadlines, and an absurd number of seconds would panic that addition.
/// The ceiling keeps every such sum far from the edge.
const MAX_IDLE_TIMEOUT_CEILING: u64 = 3600;

/// Largest accepted `shutdown_grace`, in seconds.
///
/// Past an hour a drain outlives any service manager's stop timeout. Unlike the timers, an absurd
/// value does not panic: `tokio::time::timeout` sets no deadline when `Instant::now() + grace`
/// overflows, so the drain would wait until `SIGKILL`. The ceiling keeps that unreachable.
const MAX_SHUTDOWN_GRACE: u64 = MAX_IDLE_TIMEOUT_CEILING;

/// Default UDP socket receive buffer to request, in bytes.
///
/// Not a size that arrives on its own. quinn never calls `setsockopt(SO_RCVBUF)`, so a QUIC server
/// that does not ask keeps what the kernel hands out: `net.core.rmem_default`, around 208 KiB on a
/// stock Linux. That holds however high `net.core.rmem_max` has been raised, because that sysctl is
/// only a ceiling on what an application may *request*, not an allocation.
///
/// 2 MiB costs nothing until a burst needs it; without it a burst is dropped and counted as
/// `receive buffer errors` in `netstat -su`.
///
/// Requested when the socket is created, so this is a startup-only setting. Zero leaves the
/// operating system's own value alone.
pub const DEFAULT_SOCKET_RECV_BUFFER: usize = 2 * 1024 * 1024;

/// Default UDP socket send buffer to request, in bytes.
///
/// The send side of [`DEFAULT_SOCKET_RECV_BUFFER`]: capped by `net.core.wmem_max` rather than
/// `rmem_max`, and drained by the network interface rather than by this process. It matters on the
/// same bursts, with a milder result. When the endpoint hands the kernel more at once than the
/// buffer holds, the send returns `EAGAIN` and quinn holds the packet until the socket drains. That
/// is a stall rather than a drop, though the kernel still counts each one as a `send buffer error`
/// in `netstat -su`.
///
/// Requested when the socket is created, so this is a startup-only setting. Zero leaves the
/// operating system's own value alone.
pub const DEFAULT_SOCKET_SEND_BUFFER: usize = 2 * 1024 * 1024;

/// The largest socket buffer size this server accepts, in bytes.
///
/// `socket2` passes the value to `setsockopt` as a `c_int`, so a number above `i32::MAX` is
/// truncated before the kernel sees it: 4294967296 becomes 0 and leaves the buffer at the operating
/// system's minimum, and 3000000000 becomes a negative integer the kernel clamps.
/// [`Config::validate`] rejects both socket buffer keys above this instead, naming the API limit,
/// so a typo cannot silently become a different number. `0` still leaves the socket alone.
#[allow(clippy::as_conversions)]
pub(crate) const MAX_SOCKET_BUFFER: usize = i32::MAX as usize;

/// Default number of concurrent tunnels allowed on one QUIC connection.
///
/// Every tunnel costs one file descriptor, so this is also the per-connection share of the process
/// fd budget (see [`crate::net::fd_limits`]).
const DEFAULT_MAX_TARGETS_PER_CONN: u32 = 256;

/// Ports no target may be reached on unless the operator says otherwise.
///
/// 25 is the classic open-relay abuse vector. 53 and 123 are deliberately *not* here. Denying 53
/// refuses every DNS query a client sends through the tunnel, and Surge's UDP relay test is one.
/// Denying 123 refuses the time sync of a device that sends all of its traffic through the tunnel.
const DEFAULT_DENIED_PORTS: &[u16] = &[25];

/// Default number of packets a UDP session may send before the target answers.
///
/// The budget is our rule. RFC 9298 §7 mentions it only as an option with a cost: a proxy "could
/// potentially limit the number of UDP packets it is willing to forward until it has observed a
/// response from the target", and "Such a packet limit could also cause issues for valid traffic."
/// So the default is deliberately generous: handshakes that legitimately need several packets
/// before the first reply (QUIC retransmits, some game protocols) must not break.
pub(crate) const DEFAULT_UNANSWERED_PACKET_BUDGET: u32 = 64;

/// The password `script/config.example.toml` ships, which no running server may keep.
///
/// The example is what `script/install-selfsigned.sh` copies into place and what the manual install
/// in `docs/deployment.md` starts from, and the ACME section of that page leaves the certificate at
/// the paths the example already names. So an unedited copy is a configuration a server starts on,
/// and this password is published in the repository. [`Config::warnings`] reports it, the installer
/// refuses to install a file that still carries it, and
/// `config::tests::the_shipped_example_configuration_is_valid` pins that this is the string the
/// example holds, so the two cannot drift apart. The installer's own copy of the string is pinned
/// to this constant by `it_installer::config::the_placeholder_password_never_survives`.
pub const EXAMPLE_PLACEHOLDER_PASSWORD: &str = "replace-me-with-something-long";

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
    pub(crate) ml_dsa_cert: Option<PathBuf>,
    /// PEM file holding the private key of [`Server::ml_dsa_cert`], or none.
    #[serde(default)]
    pub(crate) ml_dsa_key: Option<PathBuf>,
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
    pub(crate) ech_previous_key: Option<PathBuf>,
    /// The key that masks every datagram between `bauta` and this server, or none. Read at startup
    /// only; see [`ObfuscationKey`].
    #[serde(default)]
    pub(crate) obfuscation_key: Option<ObfuscationKey>,
    /// Whether a `bauta` that asks may protect its connection with forward error correction
    /// (`crate::quic::fec`, D150). Off by default, and refused without `obfuscation_key`, from
    /// which the keys of the layer's trailer are derived. Read at startup only, as that key is.
    #[serde(default)]
    pub(crate) fec: bool,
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
        let decoded = crate::base64::decode(text.as_bytes());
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
        let text = std::fs::read_to_string(path)
            .map_err(|error| match error.kind() {
                // `read_to_string` read the bytes and found that they are not UTF-8.
                std::io::ErrorKind::InvalidData => refused(error),
                _ => error.into(),
            })
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut config: Config =
            toml::from_str(&text).map_err(|error| refused(parse_error(path, &text, &error)))?;
        config
            .validate()
            .with_context(|| format!("invalid config file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            config.file_mode = std::fs::metadata(path)
                .ok()
                .map(|metadata| (path.to_owned(), metadata.permissions().mode()));
        }
        Ok(config)
    }
}

/// Upper bound on `limits.max_targets_per_conn`.
///
/// Not a protocol limit but a sanity limit. A value beyond this cannot be backed by file
/// descriptors on any realistic host, so it is more likely a typo.
const MAX_TARGETS_PER_CONN_CEILING: u32 = 65_536;

/// Upper bound on `limits.max_streams_bidi`.
///
/// The same number as [`MAX_TARGETS_PER_CONN_CEILING`], because one tunnel is one stream: credit
/// past the ceiling on tunnels could not carry one anyway.
///
/// Rejected rather than tolerated: quinn reserves a slot for every unit of credit when the
/// allowance is granted (`StreamsState::ensure_remote_streams`), once per connection at its first
/// authenticated request, and the cost grows with the credit (D86). `u32::MAX` would stall every
/// connection's first request.
const MAX_STREAMS_BIDI_CEILING: u32 = MAX_TARGETS_PER_CONN_CEILING;

/// The longest host name a `server_name` extension can carry, in bytes.
///
/// A fully qualified DNS name is at most 255 bytes on the wire, of which two are the first label's
/// length byte and the root label's zero byte (every later length byte takes the place of a dot),
/// leaving 253 for the presentation form. A configured name longer than that could never be
/// matched, because no client could have asked for it.
const MAX_EXPECTED_SNI: usize = 253;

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
