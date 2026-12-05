//! The endpoint socket's buffer sizes and the file descriptor budget check.

use std::io;

use socket2::SockRef;
use tracing::{debug, warn};

#[cfg(doc)]
use super::{ReloadHandle, Server};

/// Warns when the fd limit leaves no room for the configured tunnel quota.
///
/// Every tunnel slot stands for one descriptor, and the quota is per
/// connection. A tunnel costs one. A TCP connect with more than one attempt in
/// flight holds one more slot of the same quota for each attempt beyond the
/// first, and starts none beside another while the quota has no slot free
/// (D128).
/// So the budget the process actually has to meet is
/// `max_connections * max_targets_per_conn`, not one connection's share of it.
/// The two keys are halves of one number and only their product can be compared
/// against `RLIMIT_NOFILE`. A client holding credentials may open
/// `max_connections` connections, so one connection's worth is a bound no
/// adversary is under.
///
/// fd exhaustion is not a graceful failure mode. It degrades rather than
/// crashes here (a `socket()` that fails becomes one refused tunnel), but it
/// does so for every connection at once and for anything else the process needs
/// a descriptor for, a certificate reload included (spec §5.2).
pub(super) fn warn_if_fd_budget_is_tight(limits: &crate::config::Limits) {
    // `None` is `RLIM_INFINITY` rather than a failed read (the call cannot
    // fail): no ceiling means no budget to be tight against, so the check has
    // passed rather than been skipped.
    let Some(limit) = crate::net::fd_limits().0 else {
        debug!("RLIMIT_NOFILE is unlimited; the fd budget cannot be exceeded");
        return;
    };

    if fd_budget_is_tight(limit, limits.max_connections, limits.max_targets_per_conn) {
        warn!(
            log_id = "bt1hbfco",
            fd_soft_limit = limit,
            max_connections = limits.max_connections,
            max_targets_per_conn = limits.max_targets_per_conn,
            needed = fd_budget(limits.max_connections, limits.max_targets_per_conn),
            "RLIMIT_NOFILE leaves no room for limits.max_connections x \
             limits.max_targets_per_conn: clients at their quotas can exhaust the \
             process. Raise LimitNOFILE (systemd) or lower either limit."
        );
    }
}

/// Whether `limit` descriptors are too few for every connection at its full
/// quota.
fn fd_budget_is_tight(limit: u64, max_connections: u32, max_targets_per_conn: u32) -> bool {
    limit < fd_budget(max_connections, max_targets_per_conn)
}

/// Descriptors the configured limits allow to be open at once.
///
/// `max_connections = 0` means no cap on connections at all, which makes the
/// product meaningless; the check falls back to one connection's quota there,
/// which is the weakest claim that is still true.
fn fd_budget(max_connections: u32, max_targets_per_conn: u32) -> u64 {
    let connections = u64::from(max_connections.max(1));
    connections * u64::from(max_targets_per_conn) + FD_HEADROOM
}

/// One direction of the endpoint socket's buffer, with the names its messages
/// need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SocketBuffer {
    /// `SO_RCVBUF`: what the kernel holds for us until the endpoint reads it.
    Recv,
    /// `SO_SNDBUF`: what the kernel holds for us until the interface sends it.
    Send,
}

impl SocketBuffer {
    /// The `[limits]` key that asks for this buffer.
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::Recv => "limits.socket_recv_buffer",
            Self::Send => "limits.socket_send_buffer",
        }
    }

    /// The socket option that sets this buffer.
    fn option(self) -> &'static str {
        match self {
            Self::Recv => "SO_RCVBUF",
            Self::Send => "SO_SNDBUF",
        }
    }

    /// The Linux sysctl that caps what may be asked for.
    fn ceiling_sysctl(self) -> &'static str {
        match self {
            Self::Recv => "net.core.rmem_max",
            Self::Send => "net.core.wmem_max",
        }
    }

    /// Asks the kernel for `size` bytes in this direction.
    fn set(self, socket: &SockRef<'_>, size: usize) -> io::Result<()> {
        match self {
            Self::Recv => socket.set_recv_buffer_size(size),
            Self::Send => socket.set_send_buffer_size(size),
        }
    }

    /// Reads back what the kernel holds in this direction.
    fn get(self, socket: &SockRef<'_>) -> io::Result<usize> {
        match self {
            Self::Recv => socket.recv_buffer_size(),
            Self::Send => socket.send_buffer_size(),
        }
    }
}

/// Which end asks for a socket's buffers, which decides what a shortfall is
/// reported as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Asker {
    /// The server, for the sizes `[limits]` names.
    Server,
    /// The client, `bauta`, for the default sizes.
    Client,
}

/// The socket buffer sizes `[limits]` asked for, as configured rather than as
/// granted.
///
/// Kept from [`Server::bind`] to [`ReloadHandle`] for the same reason `listen`
/// is: all three keys are applied to the socket when it is created, a reload
/// never rebinds, and a reload carrying new values for them therefore applies
/// nothing. The operator being told is the whole point, so the reload compares a
/// reloaded file against these and warns per direction that differs. The granted
/// sizes in [`SocketBuffers`] cannot serve here, because Linux reports back
/// double what it granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RequestedBuffers {
    /// `limits.socket_recv_buffer` as the file that bound the socket spelled it.
    pub(super) recv: usize,
    /// `limits.socket_send_buffer`, likewise.
    pub(super) send: usize,
}

/// What the kernel reports the endpoint socket's buffers are, after being asked.
///
/// Carried from [`Server::bind`] to [`Server::run`] for one reason: the startup
/// line prints them.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SocketBuffers {
    /// `SO_RCVBUF` as the kernel reports it, or `None` if it would not say.
    pub(super) recv: Option<usize>,
    /// `SO_SNDBUF` as the kernel reports it, or `None` if it would not say.
    pub(super) send: Option<usize>,
}

impl SocketBuffers {
    /// Asks for the configured sizes and reads back what the kernel granted.
    pub(super) fn request(socket: &std::net::UdpSocket, limits: &crate::config::Limits) -> Self {
        Self::ask(
            socket,
            limits.socket_recv_buffer,
            limits.socket_send_buffer,
            Asker::Server,
        )
    }

    /// The client's: asks for the sizes the server asks for by default
    /// ([`crate::config::DEFAULT_SOCKET_RECV_BUFFER`]), which the client has
    /// no key to change.
    pub(super) fn request_for_client(socket: &std::net::UdpSocket) -> Self {
        Self::ask(
            socket,
            crate::config::DEFAULT_SOCKET_RECV_BUFFER,
            crate::config::DEFAULT_SOCKET_SEND_BUFFER,
            Asker::Client,
        )
    }

    /// Asks for `recv` and `send` bytes on behalf of `asker`.
    fn ask(socket: &std::net::UdpSocket, recv: usize, send: usize, asker: Asker) -> Self {
        let socket = SockRef::from(socket);

        Self {
            recv: request_socket_buffer(&socket, SocketBuffer::Recv, recv, asker),
            send: request_socket_buffer(&socket, SocketBuffer::Send, send, asker),
        }
    }
}

/// Asks the kernel for `requested` bytes of buffer and reports what it granted.
///
/// Nothing here is fatal, and that is deliberate. A refused `setsockopt` leaves
/// the socket exactly where it was, on the operating system's default, so
/// refusing to start over it would trade a working server for a tuning
/// preference.
///
/// Two ways a host can decline. It can clamp, which is what both hosts we build
/// for do: Linux at `net.core.rmem_max`, macOS at `kern.ipc.maxsockbuf` (8 MiB
/// by default). Or it can fail the call outright, which older macOS releases
/// are documented to do above the same ceiling and which costs nothing to
/// handle. Neither ending stops the server or the client. The server warns
/// about both and names the key that asked; the client, which has no key for
/// these sizes, says so at DEBUG and names the host's ceiling alone. `0`
/// asks for nothing at all, for a host whose operator has already sized these
/// elsewhere.
fn request_socket_buffer(
    socket: &SockRef<'_>,
    which: SocketBuffer,
    requested: usize,
    asker: Asker,
) -> Option<usize> {
    let refused = if requested == 0 {
        false
    } else {
        match which.set(socket, requested) {
            Ok(()) => false,
            Err(error) if asker == Asker::Client => {
                debug!(
                    option = which.option(),
                    requested,
                    %error,
                    "the kernel refused the client's UDP socket buffer, so the socket keeps \
                     the operating system default. This host's ceiling is {} on Linux, \
                     kern.ipc.maxsockbuf on macOS.",
                    which.ceiling_sysctl(),
                );
                true
            }
            Err(error) => {
                warn!(
                    log_id = "djabk3lf",
                    key = which.key(),
                    requested,
                    %error,
                    "the kernel refused the UDP socket buffer {} asks for, so the socket \
                     keeps the operating system default. Lower the value, or raise this \
                     host's ceiling ({} on Linux, kern.ipc.maxsockbuf on macOS).",
                    which.key(),
                    which.ceiling_sysctl(),
                );
                true
            }
        }
    };

    let granted = match which.get(socket) {
        Ok(granted) => granted,
        Err(error) => {
            debug!(
                key = which.key(),
                %error,
                "could not read back the UDP socket buffer size"
            );
            return None;
        }
    };

    // Skipped after a refusal: that path has already said its piece, and the
    // read-back would only repeat it in different words.
    let capped = requested > 0 && !refused && socket_buffer_was_capped(requested, granted);
    if capped && asker == Asker::Client {
        // DEBUG, and no key: the client asks for a size no configuration of
        // its own names, and opens a socket on every retarget.
        debug!(
            option = which.option(),
            requested,
            actual = granted,
            "the kernel granted the client's UDP socket less buffer than it asks for. \
             Raise this host's ceiling (sysctl -w {}=<bytes> on Linux, \
             kern.ipc.maxsockbuf on macOS) to give it more.",
            which.ceiling_sysctl(),
        );
    } else if capped {
        warn!(
            log_id = "einsvqj5",
            key = which.key(),
            requested,
            actual = granted,
            "the kernel granted less UDP socket buffer than {} asks for: a burst that \
             outruns this socket is dropped there, silently, and has to be sent again. \
             Raise this host's ceiling (sysctl -w {}=<bytes> on Linux, \
             kern.ipc.maxsockbuf on macOS) or lower {} so it stops asking for more than \
             the host allows.",
            which.key(),
            which.ceiling_sysctl(),
            which.key(),
        );
    }

    Some(granted)
}

/// Whether the kernel granted less buffer than was asked for.
///
/// The read-back convention differs by platform: Linux reports back **twice**
/// the size it granted, because `SO_RCVBUF`'s accounting includes per-packet
/// overhead, while macOS reports the number unchanged. Comparing the two the
/// same way is wrong in one direction or the other. On Linux the kernel clamps
/// to the sysctl and reports double the clamped value, so a request above the
/// ceiling but below twice the ceiling satisfies a plain `<` although the
/// kernel granted only the ceiling. For example, 300 000 bytes against a
/// 212 992-byte ceiling reads back as 425 984. Halving the read-back before
/// the comparison closes that band. Elsewhere the number is reported unchanged
/// and compared directly.
///
/// [`socket_buffer_was_capped_with`] is the same judgement with the convention
/// passed in, so both branches are testable on either host.
fn socket_buffer_was_capped(requested: usize, granted: usize) -> bool {
    socket_buffer_was_capped_with(cfg!(target_os = "linux"), requested, granted)
}

/// The platform's read-back convention as a parameter: `doubled_read_back` is
/// `true` on Linux, where the kernel reports twice what it granted.
fn socket_buffer_was_capped_with(
    doubled_read_back: bool,
    requested: usize,
    granted: usize,
) -> bool {
    if doubled_read_back {
        granted / 2 < requested
    } else {
        granted < requested
    }
}

/// Descriptors assumed to be needed beyond the tunnel quota: the endpoint
/// socket, stdio, and the certificate reads a reload does. A QUIC stream holds
/// no descriptor of its own.
///
/// Not counted here: the resolver sockets of name lookups whose request has
/// given up. Such a lookup releases its tunnel slot when `connect_timeout`
/// expires, while its blocking thread keeps a socket to the nameserver open
/// until `getaddrinfo` returns. The lookup budget bounds those threads at
/// `net::reserved_lookups(max_connections) + net::SHARED_LOOKUPS`, 384 at the
/// defaults (D90), so the process can need that many descriptors more than
/// this check counts.
pub const FD_HEADROOM: u64 = 64;

#[cfg(test)]
mod tests {
    use super::*;

    /// The check has to fire on the configuration that actually bites: a macOS
    /// default limit of 256 with the default quota of 256, where one connection
    /// at its quota consumes every descriptor the process has.
    ///
    /// And on the shipped quotas under a 65536-descriptor limit: 256
    /// connections x 256 tunnels is that limit exactly, so the defaults leave
    /// not one descriptor of headroom. The product landing on the limit is the
    /// tightest case there is.
    #[test]
    fn a_tight_fd_budget_is_recognised() {
        assert!(fd_budget_is_tight(256, 1, 256), "the macOS default pairing");
        assert!(fd_budget_is_tight(1024, 1, 1024));
        assert!(fd_budget_is_tight(64, 1, 1));

        let defaults = crate::config::Limits::default();
        assert!(
            fd_budget_is_tight(
                65536,
                defaults.max_connections,
                defaults.max_targets_per_conn
            ),
            "the shipped quotas against a limit their product meets exactly: {} \
             x {} leaves nothing over",
            defaults.max_connections,
            defaults.max_targets_per_conn
        );
    }

    /// The shipped unit's `LimitNOFILE` passes the startup check at the default
    /// limits.
    #[test]
    fn the_shipped_unit_leaves_room_for_the_default_fd_budget() {
        let limit = crate::shutdown::tests::shipped_unit_value("LimitNOFILE");
        let defaults = crate::config::Limits::default();
        assert!(
            !fd_budget_is_tight(
                limit,
                defaults.max_connections,
                defaults.max_targets_per_conn
            ),
            "script/masque.service sets LimitNOFILE={limit}, below the {} descriptors \
             the startup check computes for the default max_connections ({}) x \
             max_targets_per_conn ({}) + FD_HEADROOM ({FD_HEADROOM})",
            fd_budget(defaults.max_connections, defaults.max_targets_per_conn),
            defaults.max_connections,
            defaults.max_targets_per_conn
        );
    }

    /// `max_connections = 0` is "no cap", which has no product to check, so the
    /// budget falls back to one connection's quota rather than to zero.
    #[test]
    fn an_uncapped_connection_count_falls_back_to_one_connection() {
        assert_eq!(fd_budget(0, 256), fd_budget(1, 256));
        assert!(!fd_budget_is_tight(1024, 0, 256));
        assert!(fd_budget_is_tight(256, 0, 256));
    }

    /// The read-back convention differs by platform, so the judgement takes it
    /// as a parameter and both branches are asserted on any host.
    #[test]
    fn a_capped_socket_buffer_is_recognised() {
        // Linux, request satisfied: doubled on the way back.
        assert!(!socket_buffer_was_capped_with(
            true,
            2 * 1024 * 1024,
            4 * 1024 * 1024
        ));
        // macOS, request satisfied: reported unchanged.
        assert!(!socket_buffer_was_capped_with(
            false,
            2 * 1024 * 1024,
            2 * 1024 * 1024
        ));
        // Linux, clamped at a stock `net.core.rmem_max` of 212992.
        assert!(socket_buffer_was_capped_with(
            true,
            2 * 1024 * 1024,
            425_984
        ));
        // The socket left on an untouched default while a size was asked for:
        // capped under either convention.
        assert!(socket_buffer_was_capped_with(
            true,
            2 * 1024 * 1024,
            212_992
        ));
        assert!(socket_buffer_was_capped_with(
            false,
            2 * 1024 * 1024,
            212_992
        ));
        // The band: the request is above the Linux ceiling (212992) but below
        // twice it, and the read-back is double the ceiling. The kernel granted
        // only the ceiling, so this is capped on Linux; macOS reports the size
        // unchanged and would have granted the whole request, so it is not
        // capped there.
        assert!(socket_buffer_was_capped_with(true, 300_000, 425_984));
        assert!(!socket_buffer_was_capped_with(false, 300_000, 425_984));
    }

    /// A size every host allows is granted, in both directions.
    ///
    /// 128 KiB, not the 2 MiB default, and the difference is the whole point:
    /// GitHub's runners ship `net.core.rmem_max` = 212992, so asserting that the
    /// default is obtained would fail on CI while saying nothing about this code.
    /// What is under test is that a request the host *can* satisfy comes back
    /// classified as satisfied, on either platform's read-back convention.
    #[test]
    fn a_modest_socket_buffer_request_is_granted() {
        const MODEST: usize = 128 * 1024;

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a UDP socket");
        let socket = SockRef::from(&socket);

        for which in [SocketBuffer::Recv, SocketBuffer::Send] {
            let granted = request_socket_buffer(&socket, which, MODEST, Asker::Server)
                .expect("the kernel reports the size");
            assert!(
                !socket_buffer_was_capped(MODEST, granted),
                "{which:?}: 128 KiB is below every stock ceiling, but the kernel \
                 reported {granted}"
            );
        }
    }

    /// A size no host allows is reported as not granted, however it was declined.
    ///
    /// A host may clamp the request (Linux at `net.core.rmem_max`, macOS at
    /// `kern.ipc.maxsockbuf`) or fail the `setsockopt` outright and leave the
    /// default in place, and the assertion deliberately does not say which: that
    /// is a property of the host, not of this code. Both endings must arrive at
    /// "we did not get what we asked for", because that is the one condition the
    /// startup warning is built on.
    #[test]
    fn an_absurd_socket_buffer_request_is_seen_as_capped() {
        const ABSURD: usize = 1024 * 1024 * 1024;

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a UDP socket");
        let socket = SockRef::from(&socket);

        for which in [SocketBuffer::Recv, SocketBuffer::Send] {
            let granted = request_socket_buffer(&socket, which, ABSURD, Asker::Server)
                .expect("the kernel reports the size");
            assert!(
                socket_buffer_was_capped(ABSURD, granted),
                "{which:?}: 1 GiB cannot have been granted, but the kernel reported \
                 {granted}"
            );
        }
    }

    /// `0` is the escape hatch: the socket is left exactly as the OS made it.
    ///
    /// Measured against a second, untouched socket rather than a constant,
    /// because the default is a host property (and a doubled one on Linux).
    #[test]
    fn a_zero_socket_buffer_request_leaves_the_socket_alone() {
        let asked = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a UDP socket");
        let untouched = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a UDP socket");
        let asked = SockRef::from(&asked);
        let untouched = SockRef::from(&untouched);

        assert_eq!(
            request_socket_buffer(&asked, SocketBuffer::Recv, 0, Asker::Server),
            untouched.recv_buffer_size().ok(),
            "a zero receive buffer request must not touch the socket"
        );
        assert_eq!(
            request_socket_buffer(&asked, SocketBuffer::Send, 0, Asker::Server),
            untouched.send_buffer_size().ok(),
            "a zero send buffer request must not touch the socket"
        );
    }

    /// What a buffer the kernel would not grant is reported as, asked for by
    /// `asker`, for each direction.
    fn shortfall_lines(asker: Asker) -> Vec<(SocketBuffer, String)> {
        const ABSURD: usize = 1024 * 1024 * 1024;

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a UDP socket");
        let socket = SockRef::from(&socket);
        [SocketBuffer::Recv, SocketBuffer::Send]
            .into_iter()
            .map(|which| {
                let logged = crate::logfmt::captured("debug", || {
                    request_socket_buffer(&socket, which, ABSURD, asker);
                });
                (which, logged)
            })
            .collect()
    }

    /// The client has no `[limits]`, so a buffer the kernel would not grant
    /// it is reported at DEBUG, naming the host's ceiling and no key.
    #[test]
    fn a_client_shortfall_names_the_ceiling_and_no_server_key() {
        for (which, logged) in shortfall_lines(Asker::Client) {
            assert!(
                logged.contains(which.ceiling_sysctl()),
                "{which:?}: {logged}"
            );
            assert!(!logged.contains("limits."), "{which:?}: {logged}");
            assert!(!logged.contains("WARN"), "{which:?}: {logged}");
        }
    }

    /// The server's shortfall is a WARN that names the key that asked.
    #[test]
    fn a_server_shortfall_warns_and_names_its_key() {
        for (which, logged) in shortfall_lines(Asker::Server) {
            assert!(logged.contains("WARN"), "{which:?}: {logged}");
            assert!(logged.contains(which.key()), "{which:?}: {logged}");
        }
    }

    #[test]
    fn a_roomy_fd_budget_is_left_alone() {
        // The Ubuntu default, and the dev host, against a single connection.
        assert!(!fd_budget_is_tight(1024, 1, 256));
        assert!(!fd_budget_is_tight(1_048_576, 1, 256));
        // Exactly the headroom, and one better.
        assert!(!fd_budget_is_tight(FD_HEADROOM + 8, 1, 8));
        assert!(fd_budget_is_tight(FD_HEADROOM + 7, 1, 8));
        // The product is what the limit is compared against: eight connections
        // of eight tunnels need eight times as many descriptors as one does.
        assert!(!fd_budget_is_tight(FD_HEADROOM + 64, 8, 8));
        assert!(fd_budget_is_tight(FD_HEADROOM + 63, 8, 8));
        // The shipped defaults, with the headroom the docs ask an operator for.
        assert!(!fd_budget_is_tight(131_072, 256, 256));
    }
}
