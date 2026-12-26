//! What is asked of this host: whether it holds an address, its descriptor limits, and a connected
//! UDP socket that does path MTU discovery.

use std::io;
use std::net::SocketAddr;

use tokio::net::UdpSocket;

/// One-shot convenience wrapper around [`AddressProber::holds`] for tests.
#[cfg(test)]
pub(crate) fn holds_address(address: SocketAddr) -> io::Result<bool> {
    AddressProber::new().holds(address)
}

/// Stack-local per-batch probe state for asking whether this host holds each address in a lookup.
///
/// One `bind(2)` of a UDP socket at port 0 answers `Ok(true)` when a socket of this process may be
/// bound to the address, `Ok(false)` when the kernel's refusal says the host cannot hold it, and
/// `Err` when the answer is unknown ([`bind_answer`]). There is no interface enumeration in `std`
/// to ask instead. On Linux the bind takes no ephemeral port ([`no_port`]), so a host whose UDP
/// port range is in use still gets an answer. A kernel that refuses the option leaves the bind to
/// take a port, as on macOS.
///
/// The `SocketAddr` rather than the `IpAddr` is what keeps an IPv6 scope ID: binding a link-local
/// address without the scope that selects its interface fails even when the host holds the address,
/// so the scope has to survive the call.
///
/// D112 forbids caching probe answers because interface addresses can change at runtime, and D89
/// requires descriptor exhaustion (`EMFILE`) to surface when a request probes rather than holding
/// persistent descriptors at rest. On Linux this keeps at most one unbound UDP socket per address
/// family for the lifetime of a single lookup batch, avoiding repeated `socket(2)`,
/// `setsockopt(2)`, and `close(2)` syscalls across non-held addresses, and closes any held
/// descriptors on drop.
///
/// Known limit: on a Linux host with `net.ipv4.ip_nonlocal_bind` or `net.ipv6.ip_nonlocal_bind`
/// set, the kernel accepts a bind to an address it does not hold. This probe then answers `true`
/// for every address of that family, and every tunnel to that family is refused as the proxy's own.
/// The failure is closed: no target is reached that should have been refused.
pub(crate) struct AddressProber {
    #[cfg(target_os = "linux")]
    v4: Option<socket2::Socket>,
    #[cfg(target_os = "linux")]
    v6: Option<socket2::Socket>,
}

impl AddressProber {
    /// Creates an empty prober holding no file descriptors.
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            v4: None,
            #[cfg(target_os = "linux")]
            v6: None,
        }
    }

    /// Whether this host holds `address`, reusing an unbound probe socket of the same family
    /// within this batch on Linux. See [`AddressProber`] for the return semantics and known limits.
    #[cfg(target_os = "linux")]
    pub(crate) fn holds(&mut self, address: SocketAddr) -> io::Result<bool> {
        let slot = match address {
            SocketAddr::V4(_) => &mut self.v4,
            SocketAddr::V6(_) => &mut self.v6,
        };
        holds_with_slot(
            slot,
            || {
                let socket = socket2::Socket::new(
                    socket2::Domain::for_address(address),
                    socket2::Type::DGRAM,
                    None,
                )?;
                no_port(&socket);
                Ok(socket)
            },
            |socket| socket.bind(&address.into()),
        )
    }

    /// Whether this host holds `address`. Non-Linux kernels lack `IP_BIND_ADDRESS_NO_PORT`, so
    /// each probe binds and drops a one-shot socket. See [`AddressProber`] for semantics.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn holds(&mut self, address: SocketAddr) -> io::Result<bool> {
        bind_answer(probe(address).map(drop))
    }
}

/// Runs one slot-reusing probe step on Linux, routing both socket creation and `bind` errors
/// through [`bind_answer`] so `EAFNOSUPPORT` on IPv6-disabled kernels returns `Ok(false)`.
#[cfg(any(target_os = "linux", test))]
fn holds_with_slot<S>(
    slot: &mut Option<S>,
    open: impl FnOnce() -> io::Result<S>,
    bind: impl FnOnce(&S) -> io::Result<()>,
) -> io::Result<bool> {
    let socket = match slot.take() {
        Some(socket) => socket,
        None => match open() {
            Ok(socket) => socket,
            Err(error) => return bind_answer(Err(error)),
        },
    };
    let bound = bind(&socket);
    // In Linux `__inet_bind` and `__inet6_bind`, `EADDRNOTAVAIL` returns from the
    // address-presence check before mutating `inet_sk` or reserving a port, leaving the socket
    // unbound with `IP_BIND_ADDRESS_NO_PORT` intact. On `Ok(())` (the socket is now bound to a
    // local address) or any other error, drop `socket` so the next probe opens a fresh unbound
    // descriptor instead of hitting `EINVAL` on an already-bound fd.
    if let Err(ref error) = bound
        && rustix::io::Errno::from_io_error(error) == Some(rustix::io::Errno::ADDRNOTAVAIL)
    {
        *slot = Some(socket);
    }
    bind_answer(bound)
}

/// A one-shot probe socket for [`AddressProber`], bound to `address`.
#[cfg(any(not(target_os = "linux"), test))]
fn probe(address: SocketAddr) -> io::Result<socket2::Socket> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::DGRAM,
        None,
    )?;
    no_port(&socket);
    socket.bind(&address.into())?;
    Ok(socket)
}

/// What the probe's `socket(2)` and bind say about the address: the host holds it, cannot hold it,
/// or the error when they say neither.
///
/// Only an error about the address itself answers `false`: no interface of this host carries it, or
/// this host cannot reach it at all, so a dial to it reaches nothing of this host. Of the four
/// below, `socket(2)` can answer `EAFNOSUPPORT`, and the other three are the bind's.
///
/// * `EADDRNOTAVAIL`: no interface carries the address. Linux and macOS both answer it.
/// * `EAFNOSUPPORT`: the kernel has no such address family, which Linux answers to `socket(2)` when
///   IPv6 is disabled at boot. A host without the family neither holds nor reaches the address.
/// * `EINVAL`: on a new socket bound at port 0, the address cannot be bound as given. Linux answers
///   it for a link-local IPv6 address without a scope ("Binding to link-local address requires an
///   interface"), and its connect refuses the same address with the same error. macOS answers it
///   for a scope that names no interface, and refuses the connect the same way.
/// * `ENODEV`: Linux's answer for a scope that names no interface.
///
/// Every other error is unknown, `EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM` and `EADDRINUSE` above
/// all: a resource of this host ran short, which says nothing about the address (D89).
///
/// Known limit, on macOS only: XNU's bind answers `EADDRNOTAVAIL` for an exhausted ephemeral port
/// range as well, and for a link-local address without a scope that its connect still reaches.
fn bind_answer(bound: io::Result<()>) -> io::Result<bool> {
    use rustix::io::Errno;

    match bound {
        Ok(()) => Ok(true),
        Err(error)
            if matches!(
                Errno::from_io_error(&error),
                Some(Errno::ADDRNOTAVAIL | Errno::AFNOSUPPORT | Errno::INVAL | Errno::NODEV)
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Sets `IP_BIND_ADDRESS_NO_PORT`, so the probe's bind reserves no ephemeral port.
///
/// Linux's `__inet_bind` and `__inet6_bind` both call `get_port` for port 0 only when the bit is
/// clear, and a UDP socket of either family sets it through `ip_setsockopt`, IPv6 by way of
/// `ipv6_setsockopt`. The address check comes before, so the answer is unchanged.
///
/// A refusal of the option (`ENOPROTOOPT` from a kernel or an emulator without it, `EPERM` from a
/// filter) says nothing about the address, so it is dropped here and the bind answers alone. The
/// bind then takes a port, and a port range in use answers `EADDRINUSE`, which is unknown.
#[cfg(target_os = "linux")]
fn no_port(socket: &socket2::Socket) {
    let _ = nix::sys::socket::setsockopt(
        socket,
        nix::sys::socket::sockopt::IpBindAddressNoPort,
        &true,
    );
}

/// No such option outside Linux: the bind takes a port.
#[cfg(not(target_os = "linux"))]
fn no_port(_socket: &socket2::Socket) {}

/// The process's `RLIMIT_NOFILE`, soft limit first and hard limit second.
///
/// Every tunnel holds a descriptor, so the soft limit is the ceiling the tunnel quota has to fit
/// under, and the startup check in [`crate::quic`] compares it with `limits.max_targets_per_conn`.
/// The pair is what `volto --diagnostics` prints, because the hard limit is what says whether a
/// soft limit that is too low can be raised on this host at all or needs the service manager
/// changed.
///
/// `getrlimit` is POSIX, so this needs no `cfg` split, and it cannot fail for this resource, which
/// is why rustix's wrapper returns no `Result`. So `None` in either place is `RLIM_INFINITY`, not a
/// failed read.
pub fn fd_limits() -> (Option<u64>, Option<u64>) {
    let nofile = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    (nofile.current, nofile.maximum)
}

/// The `Max open files` row of a `/proc/<pid>/limits` file, soft limit first.
///
/// `None` in either position is the file's literal `unlimited`, the same thing [`fd_limits`]
/// reports as `None` for `RLIM_INFINITY`. `None` for the pair means the text carries no
/// `Max open files` row, or carries one that does not have two readable value columns. Those two
/// are not told apart, because the caller has the same thing to say about either: there is no
/// number to print.
///
/// This takes the file's text rather than a pid, which is what makes it testable on the macOS
/// development host where no such file exists. Reading the file, and finding the pid to read it
/// for, belong to the one caller: `volto --diagnostics`, whose `[file descriptors]` section prints
/// the running service's limits beside the ones `getrlimit` reports for itself. The two differ
/// whenever the command is typed into an SSH shell, because the service runs under the unit's
/// `LimitNOFILE` and the shell does not.
///
/// The kernel writes the row in fixed-width columns, and each value column is either a decimal
/// number or the word `unlimited`:
///
/// ```text
/// Limit                     Soft Limit           Hard Limit           Units
/// Max open files            131072               131072               files
/// ```
pub fn max_open_files(limits: &str) -> Option<(Option<u64>, Option<u64>)> {
    // The row name is followed by its padding, so a line that only begins with those words and then
    // continues into a longer name is not this row.
    let row = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))
        .filter(|row| row.starts_with(char::is_whitespace))?;

    let mut columns = row.split_whitespace();
    let soft = limit_column(columns.next()?)?;
    let hard = limit_column(columns.next()?)?;
    Some((soft, hard))
}

/// One value column of a `/proc/<pid>/limits` row.
///
/// `Some(None)` is `unlimited` and the outer `None` is a column that is neither that word nor a
/// number, which is the case [`max_open_files`] reports as having no readable row.
fn limit_column(column: &str) -> Option<Option<u64>> {
    if column == "unlimited" {
        return Some(None);
    }
    column.parse::<u64>().ok().map(Some)
}

/// Binds a UDP socket and connects it to `target`.
///
/// RFC 9298 §3.1: "UDP proxies can use connected UDP sockets if their operating system supports
/// them, as that allows the UDP proxy to rely on the kernel to only send it UDP packets that match
/// the correct 5-tuple." The kernel drops a packet from any other source from the connect on, and
/// [`connect`] discards what the socket received between the bind and the connect. So every packet
/// the session reads is the target's.
pub(crate) async fn connected_udp_socket(target: SocketAddr) -> io::Result<UdpSocket> {
    let bind: SocketAddr = if target.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };

    let socket = UdpSocket::bind(bind).await?;
    set_dont_fragment(&socket, target.is_ipv4());

    // ECN is left alone: an unset codepoint is Not-ECT (RFC 3168), which is what RFC 9298 §6.2 asks
    // a proxy to send.

    connect(socket, target, MAX_DRAIN_READS).await
}

/// The most reads [`connect`] makes to empty a new socket's receive queue.
///
/// A target socket gets `net.core.rmem_default` as its receive buffer, 212992 bytes on a stock
/// Linux. Linux charges each queued datagram the buffer it arrived in, 964 bytes for an empty
/// datagram over loopback, so a full queue holds about 221 datagrams. 384 empties any such queue
/// whose datagrams are charged more than 555 bytes each. macOS charges an empty datagram about 96
/// bytes and its default buffer of 786896 bytes holds about 8000, so there a flood before the
/// connect can reach this bound.
const MAX_DRAIN_READS: usize = 384;

/// Connects `socket` to `target` and discards every datagram it received before.
///
/// Nothing has been sent to `target` yet, so nothing discarded is the target's answer. The reads
/// pass `MSG_DONTWAIT` straight to the kernel: they never wait, and nothing else runs on this task
/// between the connect and the last read. tokio's `try_recv` does not fit, because it answers
/// `WouldBlock` without a read while its reactor has not yet seen the socket readable. When each of
/// `reads` reads finds a datagram, this fails as any other socket error does.
async fn connect(socket: UdpSocket, target: SocketAddr, reads: usize) -> io::Result<UdpSocket> {
    socket.connect(target).await?;
    let mut byte = [0_u8; 1];
    for _ in 0..reads {
        match rustix::net::recv(&socket, &mut byte[..], rustix::net::RecvFlags::DONTWAIT) {
            Ok(_) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => return Ok(socket),
            Err(errno) => return Err(errno.into()),
        }
    }
    Err(io::Error::other(
        "the new target socket's queue did not empty within the read bound",
    ))
}

/// Sets the IP "don't fragment" bit and enables path MTU discovery on a socket of the family
/// `is_ipv4` names.
///
/// A proxy must not let the kernel fragment tunnelled UDP: fragments defeat PMTU discovery end to
/// end and are widely dropped. Failure is logged rather than fatal: the tunnel still works, but it
/// may lose oversized packets silently.
#[cfg(target_os = "linux")]
fn set_dont_fragment(socket: &UdpSocket, is_ipv4: bool) {
    use rustix::net::sockopt::{Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery};
    use tracing::debug;

    // The socket is borrowed as an `AsFd` rather than a raw descriptor, so the setsockopt cannot
    // outlive it. rustix's own `cfg` on these two is `linux_kernel`, which the `cfg` on this
    // function is already inside.
    let result = if is_ipv4 {
        rustix::net::sockopt::set_ip_mtu_discover(socket, Ipv4PathMtuDiscovery::DO)
    } else {
        rustix::net::sockopt::set_ipv6_mtu_discover(socket, Ipv6PathMtuDiscovery::DO)
    };

    if let Err(errno) = result {
        debug!(
            error = %io::Error::from(errno),
            "failed to enable path MTU discovery on the target socket"
        );
    }
}

/// No portable equivalent outside Linux.
///
/// Development happens on macOS, where the tunnel still works; only the DF bit is missing, which
/// matters on the Linux production host.
#[cfg(not(target_os = "linux"))]
fn set_dont_fragment(_socket: &UdpSocket, _is_ipv4: bool) {}

#[cfg(test)]
mod tests;
