//! Policy default values and validation bounds for server configuration.

#[cfg(doc)]
use super::Config;

/// ALPN protocol identifiers advertised when the config does not say otherwise.
///
/// Surge speaks HTTP/3, so `h3` is the only default. It stays configurable because interop
/// debugging occasionally needs a draft identifier.
pub(super) const DEFAULT_ALPN: &[&str] = &["h3"];

/// Log level used when `[log].level` is absent.
pub(crate) const DEFAULT_LOG_LEVEL: &str = "info";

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
pub(super) const DEFAULT_MAX_AUTH_FAILURES: u32 = 5;

/// Default concurrent client-initiated bidirectional streams per connection.
///
/// One stream per tunnel: Surge multiplexes every proxied TCP connection onto one QUIC connection,
/// so quinn's default of 100 runs out during ordinary browsing.
pub(super) const DEFAULT_MAX_STREAMS_BIDI: u32 = 1024;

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
pub(super) const MAX_IDLE_TIMEOUT_CEILING: u64 = 3600;

/// Largest accepted `shutdown_grace`, in seconds.
///
/// Past an hour a drain outlives any service manager's stop timeout. Unlike the timers, an absurd
/// value does not panic: `tokio::time::timeout` sets no deadline when `Instant::now() + grace`
/// overflows, so the drain would wait until `SIGKILL`. The ceiling keeps that unreachable.
pub(super) const MAX_SHUTDOWN_GRACE: u64 = MAX_IDLE_TIMEOUT_CEILING;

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
pub(super) const DEFAULT_MAX_TARGETS_PER_CONN: u32 = 256;

/// Ports no target may be reached on unless the operator says otherwise.
///
/// 25 is the classic open-relay abuse vector. 53 and 123 are deliberately *not* here. Denying 53
/// refuses every DNS query a client sends through the tunnel, and Surge's UDP relay test is one.
/// Denying 123 refuses the time sync of a device that sends all of its traffic through the tunnel.
pub(super) const DEFAULT_DENIED_PORTS: &[u16] = &[25];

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

/// Upper bound on `limits.max_targets_per_conn`.
///
/// Not a protocol limit but a sanity limit. A value beyond this cannot be backed by file
/// descriptors on any realistic host, so it is more likely a typo.
pub(super) const MAX_TARGETS_PER_CONN_CEILING: u32 = 65_536;

/// Upper bound on `limits.max_streams_bidi`.
///
/// The same number as [`MAX_TARGETS_PER_CONN_CEILING`], because one tunnel is one stream: credit
/// past the ceiling on tunnels could not carry one anyway.
///
/// Rejected rather than tolerated: quinn reserves a slot for every unit of credit when the
/// allowance is granted (`StreamsState::ensure_remote_streams`), once per connection at its first
/// authenticated request, and the cost grows with the credit (D86). `u32::MAX` would stall every
/// connection's first request.
pub(super) const MAX_STREAMS_BIDI_CEILING: u32 = MAX_TARGETS_PER_CONN_CEILING;

/// The longest host name a `server_name` extension can carry, in bytes.
///
/// A fully qualified DNS name is at most 255 bytes on the wire, of which two are the first label's
/// length byte and the root label's zero byte (every later length byte takes the place of a dot),
/// leaving 253 for the presentation form. A configured name longer than that could never be
/// matched, because no client could have asked for it.
pub(super) const MAX_EXPECTED_SNI: usize = 253;
