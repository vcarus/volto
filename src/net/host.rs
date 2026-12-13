//! What is asked of this host: whether it holds an address, its descriptor limits, and a connected
//! UDP socket that does path MTU discovery.

use std::io;
use std::net::SocketAddr;

use tokio::net::UdpSocket;

/// Whether this host holds `address`, meaning a socket of this process may be bound to it.
///
/// One `bind(2)` on a UDP socket at an ephemeral port, and the socket is dropped on the way out.
/// The kernel answers `EADDRNOTAVAIL` for an address no local interface carries and succeeds for
/// one it does, on both Linux and macOS, so this asks the kernel the question directly. There is no
/// interface enumeration in `std` to ask instead.
///
/// The `SocketAddr` rather than the `IpAddr` is what keeps an IPv6 scope ID: binding a link-local
/// address without the scope that selects its interface fails even when the host holds the address,
/// so the scope has to survive the call.
///
/// Nothing is cached. The call is on the tunnel-open path, which is per request and never per
/// packet, an interface can come and go while the server runs, and a cache would need invalidating
/// by an event this process has no portable way to see.
///
/// An error that is not "this address is not ours", an empty descriptor table or an exhausted
/// ephemeral port range, answers `false` as well. That is D89's rule: local exhaustion is this
/// proxy's own fault and must not turn into a verdict about the target. The tunnel that follows
/// fails on its own socket a moment later and reports `proxy_internal_error`, which is the truthful
/// answer.
///
/// Known limit: on a Linux host with `net.ipv4.ip_nonlocal_bind` or `net.ipv6.ip_nonlocal_bind`
/// set, the kernel accepts a bind to an address it does not hold. This probe then answers `true`
/// for every address of that family, and every tunnel to that family is refused as the proxy's own.
/// The failure is closed: no target is reached that should have been refused.
pub(crate) fn holds_address(address: SocketAddr) -> bool {
    std::net::UdpSocket::bind(address).is_ok()
}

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
///
/// An IPv4-mapped IPv6 target (`::ffff:a.b.c.d`) is connected as the IPv4 address it stands for,
/// which is also how [`crate::policy`] judged it. On an IPv6 socket its packets would leave as IPv4
/// without the IPv4 "don't fragment" setting, and a host with `net.ipv6.bindv6only = 1` would
/// refuse the connect.
pub(crate) async fn connected_udp_socket(target: SocketAddr) -> io::Result<UdpSocket> {
    let target = SocketAddr::new(crate::policy::canonical(target.ip()), target.port());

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
mod tests {
    use super::*;

    /// A `/proc/<pid>/limits` file as Linux writes it, with `soft` and `hard` substituted into the
    /// `Max open files` row.
    ///
    /// The other rows are kept because they are what the parser has to walk past, including
    /// `Max locked memory`, whose name also starts with the word `Max`, and the two priority rows,
    /// which have no unit column.
    fn limits_file(row: &str) -> String {
        format!(
            "Limit                     Soft Limit           Hard Limit           Units\n\
                 Max cpu time              unlimited            unlimited            seconds\n\
                 Max file size             unlimited            unlimited            bytes\n\
                 Max stack size            8388608              unlimited            bytes\n\
                 Max core file size        0                    unlimited            bytes\n\
                 Max processes             15155                15155                processes\n\
                 {row}\
                 Max locked memory         8388608              8388608              bytes\n\
                 Max address space         unlimited            unlimited            bytes\n\
                 Max nice priority         0                    0                    \n\
                 Max realtime timeout      unlimited            unlimited            us\n"
        )
    }

    /// The row as it reads on a host running the shipped unit, whose `LimitNOFILE` is 131072.
    #[test]
    fn the_max_open_files_row_gives_both_of_its_numbers() {
        let text = limits_file(
            "Max open files            131072               131072               files\n",
        );

        assert_eq!(max_open_files(&text), Some((Some(131_072), Some(131_072))));
    }

    /// `unlimited` is a value the file really carries, and it means the same thing `None` means
    /// everywhere else here: no ceiling at all.
    #[test]
    fn unlimited_is_read_as_no_ceiling_rather_than_as_a_failure() {
        let text = limits_file(
            "Max open files            1024                 unlimited            files\n",
        );

        assert_eq!(max_open_files(&text), Some((Some(1024), None)));

        let both = limits_file(
            "Max open files            unlimited            unlimited            files\n",
        );

        assert_eq!(max_open_files(&both), Some((None, None)));
    }

    /// A file without the row answers nothing, which is what a kernel that renamed the row or a
    /// file read from the wrong place would look like.
    #[test]
    fn a_file_without_the_row_has_no_answer() {
        assert_eq!(max_open_files(&limits_file("")), None);
        assert_eq!(max_open_files(""), None);
    }

    /// A row whose columns are not what they should be is reported as no answer, never as a number
    /// nobody wrote down.
    #[test]
    fn a_malformed_row_is_not_guessed_at() {
        for row in [
            // A value column that is neither a number nor `unlimited`.
            "Max open files            many                 131072               files\n",
            "Max open files            131072               many                 files\n",
            // A negative number is not a limit either.
            "Max open files            -1                   131072               files\n",
            // Only one value column.
            "Max open files            131072\n",
            // The name with nothing after it at all.
            "Max open files\n",
        ] {
            assert_eq!(
                max_open_files(&limits_file(row)),
                None,
                "this row has no readable pair of values: {row:?}"
            );
        }
    }

    /// The startup fd check is only useful if the probe works on both hosts.
    ///
    /// `None` is `RLIM_INFINITY`, not a failure to read the limit. Linux never gives it for the
    /// soft limit, because the kernel refuses any `RLIMIT_NOFILE` above `fs.nr_open`, so there a
    /// probe that answered `None` would be wrong and would make the startup check skip. Elsewhere
    /// the only answer that is wrong is a finite ceiling no running process could be under.
    #[test]
    fn the_fd_soft_limit_is_readable() {
        let soft = fd_limits().0;
        #[cfg(target_os = "linux")]
        assert!(
            matches!(soft, Some(limit) if limit > 0),
            "a Linux soft limit is a positive number: {soft:?}"
        );
        #[cfg(not(target_os = "linux"))]
        assert!(
            soft.is_none_or(|limit| limit > 0),
            "a process with no descriptors could not run this"
        );
    }

    /// The two answers the bind probe has to get right, on every host this crate runs on.
    ///
    /// 127.0.0.1 is held by any host that can run this test at all. 192.0.2.1 is RFC 5737's
    /// TEST-NET-1, reserved for documentation, so no interface carries it and `bind` has nothing to
    /// bind to. A host that did carry it would be misconfigured in a way this test is right to
    /// report.
    #[test]
    fn the_bind_probe_tells_this_hosts_addresses_from_everything_else() {
        assert!(
            holds_address("127.0.0.1:0".parse().unwrap()),
            "loopback is held by every host"
        );
        assert!(
            !holds_address("192.0.2.1:0".parse().unwrap()),
            "a documentation address is on no interface"
        );
    }

    #[tokio::test]
    async fn connected_socket_is_bound_to_the_target_family() {
        let socket = connected_udp_socket("127.0.0.1:9".parse().unwrap())
            .await
            .expect("connect udp");
        assert!(socket.local_addr().expect("local addr").is_ipv4());
    }

    /// The target socket of either family has path MTU discovery set to "do", read back with
    /// `getsockopt` through rustix, which set it. Linux only, as the setting is, so CI runs it and
    /// the macOS host does not.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_target_socket_does_path_mtu_discovery() {
        use rustix::net::sockopt::{Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery};

        let v4 = connected_udp_socket("127.0.0.1:9".parse().unwrap())
            .await
            .expect("connect udp");
        assert_eq!(
            rustix::net::sockopt::ip_mtu_discover(&v4).expect("IP_MTU_DISCOVER"),
            Ipv4PathMtuDiscovery::DO
        );

        let v6 = connected_udp_socket("[::1]:9".parse().unwrap())
            .await
            .expect("connect udp");
        assert_eq!(
            rustix::net::sockopt::ipv6_mtu_discover(&v6).expect("IPV6_MTU_DISCOVER"),
            Ipv6PathMtuDiscovery::DO
        );
    }

    /// A target written as an IPv4-mapped IPv6 address is an IPv4 target, as the destination policy
    /// already judges it, and gets an IPv4 socket. On an IPv6 socket the Linux "don't fragment"
    /// setting would be the IPv6 one, which the kernel does not apply to the IPv4 packets it sends.
    #[tokio::test]
    async fn a_mapped_target_gets_an_ipv4_socket() {
        let socket = connected_udp_socket("[::ffff:127.0.0.1]:9".parse().unwrap())
            .await
            .expect("connect udp");

        let local = socket.local_addr().expect("local addr");
        assert!(local.is_ipv4(), "bound as {local}");
        assert_eq!(
            socket.peer_addr().expect("peer addr"),
            "127.0.0.1:9".parse().unwrap()
        );
    }

    /// Sends `count` empty datagrams to `to` from a socket that is not the target, and returns once
    /// all of them are in `to`'s queue. Loopback delivers one sender's packets in order, so the
    /// marker sent after them reaches its own socket only once they have reached `to`.
    async fn queue_foreign(to: SocketAddr, count: usize) {
        let foreign = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let marker = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        for _ in 0..count {
            foreign.send_to(&[], to).await.expect("send to the socket");
        }
        let at = marker.local_addr().expect("marker address");
        foreign.send_to(&[], at).await.expect("send the marker");
        marker.recv(&mut [0; 1]).await.expect("the marker");
    }

    /// Connects a socket that holds `queued` foreign datagrams, with at most `reads` reads.
    async fn connect_holding(queued: usize, reads: usize) -> io::Result<UdpSocket> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        queue_foreign(socket.local_addr().expect("address"), queued).await;
        connect(socket, "127.0.0.1:9".parse().unwrap(), reads).await
    }

    /// A datagram from another source that reached the socket before its connect is not read as
    /// the target's.
    #[tokio::test]
    async fn a_datagram_queued_before_the_connect_is_discarded() {
        let socket = connect_holding(1, MAX_DRAIN_READS).await.expect("connect");

        let flags = rustix::net::RecvFlags::DONTWAIT;
        let read = rustix::net::recv(&socket, &mut [0_u8; 1][..], flags).map(|(length, _)| length);
        assert_eq!(read, Err(rustix::io::Errno::WOULDBLOCK));
    }

    /// A queue that still holds a datagram after the last read fails the connect, and one that
    /// empties before it does not. The bound is small so that no kernel's buffer limits the test.
    #[tokio::test]
    async fn the_read_bound_decides_whether_the_connect_fails() {
        connect_holding(4, 3)
            .await
            .expect_err("the queue outlasts the bound");
        connect_holding(2, 3)
            .await
            .expect("the queue empties inside the bound");
    }
}
