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
    let text =
        limits_file("Max open files            131072               131072               files\n");

    assert_eq!(max_open_files(&text), Some((Some(131_072), Some(131_072))));
}

/// `unlimited` is a value the file really carries, and it means the same thing `None` means
/// everywhere else here: no ceiling at all.
#[test]
fn unlimited_is_read_as_no_ceiling_rather_than_as_a_failure() {
    let text =
        limits_file("Max open files            1024                 unlimited            files\n");

    assert_eq!(max_open_files(&text), Some((Some(1024), None)));

    let both =
        limits_file("Max open files            unlimited            unlimited            files\n");

    assert_eq!(max_open_files(&both), Some((None, None)));
}

/// A file without the row answers nothing, which is what a kernel that renamed the row or a file
/// read from the wrong place would look like.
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
/// `None` is `RLIM_INFINITY`, not a failure to read the limit. Linux never gives it for the soft
/// limit, because the kernel refuses any `RLIMIT_NOFILE` above `fs.nr_open`, so there a probe that
/// answered `None` would be wrong and would make the startup check skip. Elsewhere the only answer
/// that is wrong is a finite ceiling no running process could be under.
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
/// 127.0.0.1 is held by any host that can run this test at all. 192.0.2.1 is RFC 5737's TEST-NET-1,
/// reserved for documentation, so no interface carries it and `bind` has nothing to bind to. A host
/// that did carry it would be misconfigured in a way this test is right to report.
#[test]
fn the_bind_probe_tells_this_hosts_addresses_from_everything_else() {
    assert!(
        holds_address("127.0.0.1:0".parse().unwrap()).expect("an answer"),
        "loopback is held by every host"
    );
    assert!(
        !holds_address("192.0.2.1:0".parse().unwrap()).expect("an answer"),
        "a documentation address is on no interface"
    );
}

/// One `AddressProber` handles a mixed sequence of non-held and held addresses across both
/// families, and discards a bound socket after `Ok(true)` rather than reusing it on the next probe.
#[test]
fn address_prober_handles_mixed_sequence_and_discards_bound_socket() {
    let mut prober = AddressProber::new();

    assert!(
        !prober
            .holds("192.0.2.1:0".parse().unwrap())
            .expect("TEST-NET-1 answer"),
        "TEST-NET-1 is not held"
    );
    #[cfg(target_os = "linux")]
    let first_v4_fd = {
        use std::os::fd::AsRawFd as _;
        prober
            .v4
            .as_ref()
            .expect("EADDRNOTAVAIL keeps the unbound IPv4 socket")
            .as_raw_fd()
    };

    assert!(
        !prober
            .holds("198.51.100.1:0".parse().unwrap())
            .expect("TEST-NET-2 answer"),
        "TEST-NET-2 is not held"
    );
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        assert_eq!(
            prober
                .v4
                .as_ref()
                .expect("second EADDRNOTAVAIL keeps the unbound IPv4 socket")
                .as_raw_fd(),
            first_v4_fd,
            "the same unbound IPv4 socket is reused across non-held probes"
        );
    }

    assert!(
        !prober
            .holds("[2001:db8::1]:0".parse().unwrap())
            .expect("IPv6 documentation address answer"),
        "IPv6 documentation address is not held"
    );

    assert!(
        prober
            .holds("127.0.0.1:0".parse().unwrap())
            .expect("loopback answer"),
        "loopback is held"
    );
    #[cfg(target_os = "linux")]
    assert!(
        prober.v4.is_none(),
        "a bound socket must be discarded rather than kept for reuse"
    );

    assert!(
        !prober
            .holds("192.0.2.1:0".parse().unwrap())
            .expect("TEST-NET-1 after held answer"),
        "non-held probe after a held probe still succeeds"
    );
    assert!(
        prober
            .holds("127.0.0.1:0".parse().unwrap())
            .expect("second loopback answer"),
        "second held probe on the same prober still succeeds"
    );
}

/// A refusal about the address says the host does not hold it. A refusal for want of a resource
/// says nothing, so it is no answer.
#[test]
fn only_a_refusal_about_the_address_answers_not_held() {
    use rustix::io::Errno;

    assert!(bind_answer(Ok(())).expect("an answer"));
    for errno in [
        Errno::ADDRNOTAVAIL,
        Errno::AFNOSUPPORT,
        Errno::INVAL,
        Errno::NODEV,
    ] {
        assert!(
            !bind_answer(Err(errno.into())).expect("an answer"),
            "{errno:?}"
        );
    }
    for errno in [
        Errno::ADDRINUSE,
        Errno::MFILE,
        Errno::NFILE,
        Errno::NOBUFS,
        Errno::NOMEM,
        Errno::ACCESS,
    ] {
        assert!(bind_answer(Err(errno.into())).is_err(), "{errno:?}");
    }
    assert!(bind_answer(Err(io::Error::other("unnamed"))).is_err());
}

/// The probe's bind takes no ephemeral port, in either family, so a host whose UDP port range is in
/// use still answers. Linux only, as the option is.
#[cfg(target_os = "linux")]
#[test]
fn the_probe_binds_without_a_port() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let socket = probe(address.parse().unwrap()).expect("bind the probe");
        let bound = socket.local_addr().expect("getsockname");
        assert_eq!(
            bound.as_socket().map(|bound| bound.port()),
            Some(0),
            "{address}"
        );
    }
}

#[tokio::test]
async fn connected_socket_is_bound_to_the_target_family() {
    for (bind, is_v4) in [("127.0.0.1:0", true), ("[::1]:0", false)] {
        let peer = UdpSocket::bind(bind).await.expect("bind peer");
        let target = peer.local_addr().expect("peer addr");
        let socket = connected_udp_socket(target).await.expect("connect udp");
        let local = socket.local_addr().expect("local addr");
        assert_eq!(local.is_ipv4(), is_v4);
        assert_ne!(local.port(), 0);
        assert_eq!(socket.peer_addr().expect("peer addr"), target);

        socket.send(b"ping").await.expect("send");
        let mut buf = [0_u8; 8];
        let (len, from) = peer.recv_from(&mut buf).await.expect("recv_from");
        assert_eq!(&buf[..len], b"ping");
        assert_eq!(from, local);

        peer.send_to(b"pong", from).await.expect("send_to");
        let len = socket.recv(&mut buf).await.expect("recv");
        assert_eq!(&buf[..len], b"pong");
    }
}

/// The target socket of either family has path MTU discovery set to "do", read back with
/// `getsockopt` through rustix, which set it. Linux only, as the setting is, so CI runs it and the
/// macOS host does not.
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

/// Sends `count` empty datagrams to `to` from a socket that is not the target, and returns once all
/// of them are in `to`'s queue. Loopback delivers one sender's packets in order, so the marker sent
/// after them reaches its own socket only once they have reached `to`.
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
    connect_and_drain(&socket, "127.0.0.1:9".parse().unwrap(), reads)?;
    Ok(socket)
}

/// A datagram from another source that reached the socket before its connect is not read as the
/// target's.
#[tokio::test]
async fn a_datagram_queued_before_the_connect_is_discarded() {
    let socket = connect_holding(1, MAX_DRAIN_READS).await.expect("connect");

    let flags = rustix::net::RecvFlags::DONTWAIT;
    let read = rustix::net::recv(&socket, &mut [0_u8; 1][..], flags).map(|(length, _)| length);
    assert_eq!(read, Err(rustix::io::Errno::WOULDBLOCK));
}

/// A queue that still holds a datagram after the last read fails the connect, and one that empties
/// before it does not. The bound is small so that no kernel's buffer limits the test.
#[tokio::test]
async fn the_read_bound_decides_whether_the_connect_fails() {
    connect_holding(4, 3)
        .await
        .expect_err("the queue outlasts the bound");
    connect_holding(2, 3)
        .await
        .expect("the queue empties inside the bound");
}

/// On a Linux host with IPv6 disabled at boot, `socket(AF_INET6, ...)` fails with `EAFNOSUPPORT`,
/// which must be classified as `Ok(false)` via `bind_answer` rather than propagated as an unknown
/// error.
#[test]
fn holds_with_slot_maps_afnosupport_from_socket_creation_to_false() {
    let mut slot: Option<()> = None;
    let answer = holds_with_slot(
        &mut slot,
        || Err(rustix::io::Errno::AFNOSUPPORT.into()),
        |()| Ok(()),
    )
    .expect("AFNOSUPPORT means the host does not hold the address");
    assert!(!answer);
    assert!(slot.is_none());

    let err = holds_with_slot(
        &mut slot,
        || Err(rustix::io::Errno::MFILE.into()),
        |()| Ok(()),
    )
    .expect_err("EMFILE must still propagate as an unknown error");
    assert_eq!(
        rustix::io::Errno::from_io_error(&err),
        Some(rustix::io::Errno::MFILE)
    );
}
