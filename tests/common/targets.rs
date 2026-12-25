use super::*;

/// A UDP target on an ephemeral loopback port that answers with `reply`.
///
/// `reply` is handed each packet as it arrives and decides what goes back: `Some(bytes)` is sent to
/// the sender, `None` leaves the packet unanswered. A send that fails is dropped, since the
/// loopback losing a reply is not what any test built on this is about.
pub async fn spawn_udp_target(
    reply: impl FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static,
) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp target");
    let addr = socket.local_addr().expect("udp target address");
    spawn_udp_target_on(socket, reply);
    addr
}

/// [`spawn_udp_target`] on a socket that is already bound.
///
/// The variant a caller needs when the address is the point: `it_tcp::family` binds the same port
/// on both loopback families, which no `bind` inside a helper can arrange.
pub fn spawn_udp_target_on(
    socket: UdpSocket,
    mut reply: impl FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static,
) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((length, from)) => {
                    if let Some(answer) = reply(&buf[..length]) {
                        let _ = socket.send_to(&answer, from).await;
                    }
                }
                Err(_) => return,
            }
        }
    });
}

/// A UDP target that echoes each packet back to its sender.
pub async fn spawn_udp_echo_target() -> SocketAddr {
    spawn_udp_target(|packet| Some(packet.to_vec())).await
}

/// A UDP target that echoes each packet back with `tag` prepended.
///
/// The tag makes it possible to tell which target answered, which is how cross-talk between
/// concurrent sessions is detected.
pub async fn spawn_tagged_udp_target(tag: u8) -> SocketAddr {
    spawn_udp_target(move |packet| {
        let mut reply = Vec::with_capacity(packet.len() + 1);
        reply.push(tag);
        reply.extend_from_slice(packet);
        Some(reply)
    })
    .await
}

/// A UDP target that counts the packets it receives and never answers.
///
/// This is the shape of an amplification victim: the proxy keeps forwarding, the target never
/// consents to the conversation. The counter is what the outbound budget is measured against.
pub async fn spawn_silent_udp_target() -> (SocketAddr, Arc<AtomicU64>) {
    let received = Arc::new(AtomicU64::new(0));
    let counter = received.clone();

    let addr = spawn_udp_target(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
        None
    })
    .await;

    (addr, received)
}

/// A UDP target that answers the first packet with `count` replies on its own clock, one every
/// `period`.
///
/// The shape of a subscription: one request, then traffic the target originates. It exists so a
/// test can hold a session open with *inbound* progress alone: the client sends exactly once, and
/// everything after that crosses the proxy in the other direction.
pub async fn spawn_pushing_udp_target(period: Duration, count: usize) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp target");
    let addr = socket.local_addr().expect("udp target address");

    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let Ok((_, from)) = socket.recv_from(&mut buf).await else {
            return;
        };
        for index in 0..count {
            tokio::time::sleep(period).await;
            let payload = [b"push".as_slice(), &[index as u8]].concat();
            if socket.send_to(&payload, from).await.is_err() {
                return;
            }
        }
    });

    addr
}

/// A UDP target that answers the first packet with `count` replies of `size`.
///
/// Enough of them to fill a client's stream flow-control window, so a proxy relaying them over
/// DATAGRAM capsules ends up parked in its write to the client. Sent as fast as the socket takes
/// them, with an occasional yield so the runtime is not starved; a send that fails is left dropped,
/// since UDP loss is not what any test built on this is about.
pub async fn spawn_flooding_udp_target(count: usize, size: usize) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp target");
    let addr = socket.local_addr().expect("udp target address");

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let reply = vec![0x5au8; size];
        let Ok((_, from)) = socket.recv_from(&mut buf).await else {
            return;
        };
        for sent in 0..count {
            let _ = socket.send_to(&reply, from).await;
            if sent % 32 == 31 {
                tokio::task::yield_now().await;
            }
        }
    });

    addr
}

/// A UDP target that answers the first packet with `count` numbered replies of `size` bytes, sent
/// from a thread of its own with no await between them.
///
/// The replies queue on the proxy's socket faster than a session forwards one per wake, which is
/// the shape that makes a session take several per wake. Each reply starts with its index as a
/// big-endian `u32`. The thread waits [`TIMEOUT`] for the first packet and then ends, so a failed
/// test leaves nothing behind.
pub async fn spawn_bursting_udp_target(count: u32, size: usize) -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp target");
    socket
        .set_read_timeout(Some(TIMEOUT))
        .expect("udp target read timeout");
    let addr = socket.local_addr().expect("udp target address");

    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let Ok((_, from)) = socket.recv_from(&mut buf) else {
            return;
        };
        let mut reply = vec![0x5au8; size];
        for index in 0..count {
            reply[..4].copy_from_slice(&index.to_be_bytes());
            let _ = socket.send_to(&reply, from);
        }
    });

    addr
}

/// A TCP target on an ephemeral loopback port that hands every connection it accepts to `handler`,
/// each on a task of its own.
///
/// The TCP twin of [`spawn_udp_target`]: the accept loop every TCP target shares. What the target
/// does with each connection is `handler`. The loop ends when `accept` fails.
pub async fn spawn_tcp_target<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let addr = listener.local_addr().expect("target address");
    spawn_tcp_target_on(listener, handler);
    addr
}

/// [`spawn_tcp_target`] on a listener the caller has bound.
///
/// The TCP twin of [`spawn_udp_target_on`].
pub fn spawn_tcp_target_on<F, Fut>(listener: TcpListener, handler: F)
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(handler(socket));
        }
    });
}

/// A TCP target that echoes every chunk straight back.
pub async fn spawn_echo_target() -> SocketAddr {
    spawn_tcp_target(|mut socket| async move {
        let mut buf = [0u8; 4096];
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if socket.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    })
    .await
}

/// A TCP target that reads until EOF and only *then* replies.
///
/// It can only answer if the client's stream FIN was translated into a TCP FIN on the write side
/// alone, which is exactly the half-close behaviour under test. It appends `suffix` so the reply
/// is distinguishable from an echo.
pub async fn spawn_drain_then_reply_target(suffix: &'static str) -> SocketAddr {
    spawn_tcp_target(move |mut socket| async move {
        let mut received = Vec::new();
        if socket.read_to_end(&mut received).await.is_err() {
            return;
        }
        received.extend_from_slice(suffix.as_bytes());
        let _ = socket.write_all(&received).await;
        // Dropping the socket signals EOF to the proxy.
    })
    .await
}

/// A TCP target that sends a TCP RST once it has received some data.
///
/// `SO_LINGER` at zero turns the close into a reset instead of a FIN, which is what drives the
/// proxy's `H3_CONNECT_ERROR` path. Waiting for data first makes the ordering deterministic: the
/// client only writes after it has seen the 200, so the reset cannot overtake the response.
pub async fn spawn_reset_after_read_target() -> SocketAddr {
    spawn_tcp_target(|mut socket| async move {
        let mut buf = [0u8; 64];
        if socket.read(&mut buf).await.is_err() {
            return;
        }
        let _ = socket.set_zero_linger();
        drop(socket);
    })
    .await
}

/// A TCP target that floods `flood` bytes, never reads, and sends a RST once the client's upload
/// has stalled behind it.
///
/// The sibling of [`spawn_reset_after_read_target`] for the other order of events: the reset has to
/// be noticed by the proxy's *write* pump rather than its read pump.
///
/// Both halves of the proxy have to be pinned for that to be deterministic, because an RST makes
/// the socket fail in both directions at once:
///
/// * the flood (larger than the client's stream flow-control window, and the client under test
///   does not read the tunnel while it lasts) parks the read pump inside `send_data_in_place`,
///   where it cannot see the socket fail at all;
/// * never reading parks the write pump inside `write_all`, once the client's upload has filled
///   every buffer in between.
///
/// The reset waits for that state rather than for a timer: see [`until_stalled`].
pub async fn spawn_flood_then_reset_target(flood: usize) -> SocketAddr {
    spawn_tcp_target(move |mut socket| async move {
        let written = AtomicU64::new(0);
        {
            let (mut reader, mut writer) = socket.split();
            let flooding = async {
                let payload = vec![0x5au8; 64 * 1024];
                while written.load(Ordering::Relaxed) < flood as u64 {
                    if writer.write_all(&payload).await.is_err() {
                        return;
                    }
                    written.fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
                // Written out, and still not reading.
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = flooding => {}
                () = until_stalled(&mut reader, &written) => {}
            }
        }

        let _ = socket.set_zero_linger();
        drop(socket);
    })
    .await
}

/// Resolves once neither direction of the target's socket has moved for 250 ms: the bytes waiting
/// unread in its receive buffer, and `written`.
///
/// Bytes that wait unread and stop growing mean the target's receive window is shut, so the proxy's
/// writes to it queue in its send buffer and then park. `written` standing still means the flood is
/// blocked, so the proxy has stopped reading the target. The unread bytes are counted with `peek`,
/// which reads without consuming and so keeps the window shut. The buffer is larger than any
/// receive buffer either host grants, so the count is never capped by it.
async fn until_stalled(reader: &mut tokio::net::tcp::ReadHalf<'_>, written: &AtomicU64) {
    const QUIET: Duration = Duration::from_millis(250);
    const SAMPLE: Duration = Duration::from_millis(50);

    let mut unread = vec![0u8; 16 * 1024 * 1024];
    let mut last = (0, 0);
    let mut since = Instant::now();
    loop {
        tokio::time::sleep(SAMPLE).await;
        let Ok(waiting) = reader.peek(&mut unread).await else {
            return;
        };
        let now = (waiting, written.load(Ordering::Relaxed));
        if waiting == 0 || now != last {
            last = now;
            since = Instant::now();
        } else if since.elapsed() >= QUIET {
            return;
        }
    }
}

/// How a target connection ended, as seen by the target.
///
/// `Eof` is a clean FIN; `Failed(kind)` is the error a read failed with, which is `ConnectionReset`
/// when the peer aborted the connection with an RST. Telling the two apart from outside the proxy
/// is the only way to observe RFC 9114 §4.4's "SHOULD send a TCP segment with the RST bit set".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionEnd {
    Eof,
    Failed(std::io::ErrorKind),
}

/// A TCP target that reports **how** its connection ended.
///
/// Used to prove the proxy really closes the target socket instead of leaking it (nothing arrives
/// on the receiver if the connection is never torn down) and, beyond that, to tell a clean end of
/// stream from an abortive one rather than collapsing both into "closed".
pub async fn spawn_end_reporting_target() -> (SocketAddr, tokio::sync::mpsc::Receiver<ConnectionEnd>)
{
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let addr = spawn_tcp_target(move |mut socket| {
        let tx = tx.clone();
        async move {
            let mut buf = [0u8; 1024];
            let end = loop {
                match socket.read(&mut buf).await {
                    Ok(0) => break ConnectionEnd::Eof,
                    Ok(_) => {}
                    Err(error) => break ConnectionEnd::Failed(error.kind()),
                }
            };
            let _ = tx.send(end).await;
        }
    })
    .await;

    (addr, rx)
}

/// Picks a loopback port below both Linux's (`32768..60999`) and macOS's (`49152..65535`)
/// ephemeral ranges, advancing per call so parallel tests in one binary neither collide on the
/// same authority string nor lose the port to another test's `bind("127.0.0.1:0")`.
fn next_non_ephemeral_port() -> u16 {
    const BASE: u16 = 20_000;
    const SPAN: u16 = 12_000;
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

    let step = NEXT.fetch_add(1, Ordering::Relaxed);
    let offset = (std::process::id() as u16)
        .wrapping_mul(37)
        .wrapping_add(step)
        % SPAN;
    BASE + offset
}

/// A UDP address with nothing bound to it.
///
/// Sending here draws an ICMP port-unreachable, which a connected socket reports as `ECONNREFUSED`
/// (the OS-level "socket is unusable" that RFC 9298 §3.1 requires the request stream to be closed
/// for).
pub async fn closed_udp_address() -> SocketAddr {
    for _ in 0..1_000 {
        let port = next_non_ephemeral_port();
        if let Ok(socket) = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], port))).await {
            let addr = socket.local_addr().expect("address");
            drop(socket);
            return addr;
        }
    }
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = socket.local_addr().expect("address");
    drop(socket);
    addr
}

/// An address with nothing listening on it.
///
/// Draws from ports below both Linux's and macOS's ephemeral ranges and probes each with a
/// transient bind so no live service is listening there and no parallel test's
/// `bind("127.0.0.1:0")` can claim the port right after we release it.
pub async fn closed_address() -> SocketAddr {
    for _ in 0..1_000 {
        let port = next_non_ephemeral_port();
        if let Ok(listener) = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await {
            let addr = listener.local_addr().expect("address");
            drop(listener);
            return addr;
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    drop(listener);
    addr
}

/// Arms an address that black-holes SYNs, in the only portable way there is.
///
/// A listening socket with the smallest possible backlog whose `accept` is never called: once the
/// accept queue is full the kernel drops further SYNs, which is what a target behind a silently
/// discarding firewall looks like from here. The connect neither completes nor fails. Filling the
/// queue is done by connecting until an attempt stops completing, which is also the proof that the
/// arming worked.
///
/// Returns the address, the connections holding the queue full, and the listener. All three must
/// stay alive for the address to keep black-holing.
///
/// `None` means the address could not be armed: the socket, its bind, its listen or its address
/// failed, or this kernel does not drop SYNs for a full accept queue. The caller then returns
/// without judging anything: a differently tuned host must not make the suite red. That is a pass
/// that tested nothing, so it is allowed only where nobody relies on the run. On macOS, the
/// platform that must stay green, and on a CI runner (`CI=true`), every way of failing to arm is a
/// failure here, with its reason, as `it_tcp::family` treats a host without both loopback
/// families.
pub async fn arm_a_blackholed_address() -> Option<(SocketAddr, Vec<TcpStream>, TcpListener)> {
    let reason = match try_to_arm_a_blackholed_address().await {
        Ok(armed) => return Some(armed),
        Err(reason) => reason,
    };
    assert!(
        !cfg!(target_os = "macos") && !std::env::var("CI").is_ok_and(|ci| ci == "true"),
        "no black-holed address can be arranged: {reason}; on macOS and under CI=true the \
         tests that need one must run"
    );
    eprintln!("skipping: no black-holed address can be arranged: {reason}");
    None
}

/// One attempt of [`arm_a_blackholed_address`], or the reason it failed, naming the step that
/// failed.
async fn try_to_arm_a_blackholed_address()
-> Result<(SocketAddr, Vec<TcpStream>, TcpListener), String> {
    let socket =
        TcpSocket::new_v4().map_err(|error| format!("no TCP socket could be opened: {error}"))?;
    socket
        .bind("127.0.0.1:0".parse().expect("bind address"))
        .map_err(|error| format!("the socket could not be bound to 127.0.0.1: {error}"))?;
    let listener = socket
        .listen(1)
        .map_err(|error| format!("the socket could not listen: {error}"))?;
    let addr = listener
        .local_addr()
        .map_err(|error| format!("the listener's address could not be read: {error}"))?;

    let mut holding = Vec::new();
    for _ in 0..20 {
        match tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
            // The queue has room still; keep the connection so it stays taken.
            Ok(Ok(held)) => holding.push(held),
            // Refused rather than dropped: this kernel does not black-hole.
            Ok(Err(error)) => {
                return Err(format!(
                    "a connect was refused ({error}) and not dropped, so this kernel does not \
                     drop SYNs for a full accept queue"
                ));
            }
            // A SYN that draws no answer at all: the queue is full.
            Err(_) => return Ok((addr, holding, listener)),
        }
    }
    Err(format!(
        "{} connects completed, so the accept queue of backlog 1 never filled",
        holding.len()
    ))
}
