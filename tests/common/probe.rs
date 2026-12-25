use super::*;

/// How long a probing socket stays bound after its probe has returned.
///
/// A server that answered a probe retransmits its flight to the probe's port for several seconds
/// (the last at about 5 s with the default limits). The operating system may hand that port to a
/// later probe, which would then hear those datagrams, so the port is held twelve times as long.
/// The task holding it belongs to the test's runtime and ends with the test.
const PROBE_PORT_HELD: Duration = Duration::from_secs(60);

/// Keeps `socket` bound for [`PROBE_PORT_HELD`] and reads nothing from it.
fn hold_port(socket: UdpSocket) {
    tokio::spawn(async move {
        tokio::time::sleep(PROBE_PORT_HELD).await;
        drop(socket);
    });
}

/// Sends `bytes` once from a fresh socket and returns the first datagram back, or `None` if nothing
/// arrives within `patience`.
///
/// Returns as soon as one datagram lands, so a server that answers is a fast answer; only a server
/// that does not costs the whole wait. The socket's port stays taken afterwards
/// ([`PROBE_PORT_HELD`]).
pub async fn udp_answer(addr: SocketAddr, bytes: &[u8], patience: Duration) -> Option<Vec<u8>> {
    udp_first_answer(addr, &[bytes.to_vec()], patience).await
}

/// A 1200-byte long-header packet naming a QUIC version nobody speaks.
///
/// The version is one RFC 9000 §15 sets aside for this: "Versions that follow the pattern
/// 0x?a?a?a?a are reserved for use in forcing version negotiation to be exercised -- that is, any
/// version number where the low four bits of all bytes is 1010 (in binary)." The size is the 1200
/// bytes below which quinn-proto drops an unsupported version without an answer, and RFC 9000
/// §5.2.2 says of a packet that size: "If a server receives a packet that indicates an unsupported
/// version and if the packet is large enough to initiate a new connection for any supported
/// version, the server SHOULD send a Version Negotiation packet as described in Section 6.1."
/// Everything before the version field is well formed, because quinn reads the connection IDs out
/// before it looks at the version.
pub fn version_probe() -> Vec<u8> {
    let mut packet = vec![0xc0]; // long header, fixed bit, Initial type
    packet.extend_from_slice(&0x1a2a_3a4au32.to_be_bytes());
    packet.push(8); // Destination Connection ID length
    packet.extend_from_slice(&[0xab; 8]);
    packet.push(0); // Source Connection ID length
    packet.resize(1200, 0);
    packet
}

/// Whether `datagram` is a Version Negotiation packet: RFC 9000 §17.2.1 gives it a long header and
/// a Version field of zero.
pub fn is_version_negotiation(datagram: &[u8]) -> bool {
    matches!(datagram.first(), Some(first) if first & 0x80 != 0)
        && matches!(datagram.get(1..5), Some([0, 0, 0, 0]))
}

/// Sends each of `datagrams` once, in order, from a fresh socket and collects every datagram that
/// arrives within `patience`.
///
/// Every datagram rather than the first, because "the server answered" and "the server answered
/// twice" are different facts about how loud a shape is, and because proving silence takes the
/// whole wait. The socket's port stays taken afterwards ([`PROBE_PORT_HELD`]), so that a later
/// probe is not given it and does not hear what a server still sends to this one.
pub async fn udp_answers(
    addr: SocketAddr,
    datagrams: &[Vec<u8>],
    patience: Duration,
) -> Vec<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind a probing socket");
    let heard = udp_answers_on(&socket, addr, datagrams, patience).await;
    hold_port(socket);
    heard
}

/// [`udp_answers`] from `socket`, so that a test can send more than once from one address, or from
/// an address the server already knows.
pub async fn udp_answers_on(
    socket: &UdpSocket,
    addr: SocketAddr,
    datagrams: &[Vec<u8>],
    patience: Duration,
) -> Vec<Vec<u8>> {
    for datagram in datagrams {
        socket
            .send_to(datagram, addr)
            .await
            .expect("send the probe");
    }

    let deadline = Instant::now() + patience;
    let mut heard = Vec::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        let mut buffer = vec![0u8; usize::from(u16::MAX)];
        match tokio::time::timeout(left, socket.recv(&mut buffer)).await {
            Ok(Ok(read)) => {
                buffer.truncate(read);
                heard.push(buffer);
            }
            Ok(Err(error)) => panic!("the probing socket failed: {error}"),
            Err(_elapsed) => break,
        }
    }
    heard
}

/// Sends each of `datagrams` once, in order, from a fresh socket and returns the first datagram
/// that comes back, or `None` if nothing arrives within `patience`.
///
/// For a test that needs "answered at all": it returns as soon as one datagram lands, where
/// [`udp_answers`] spends the whole wait collecting. The socket's port stays taken afterwards
/// ([`PROBE_PORT_HELD`]).
pub async fn udp_first_answer(
    addr: SocketAddr,
    datagrams: &[Vec<u8>],
    patience: Duration,
) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind a probing socket");
    let answer = udp_first_answer_on(&socket, addr, datagrams, patience).await;
    hold_port(socket);
    answer
}

/// [`udp_first_answer`] from `socket`, so that a test can send from an address the server already
/// knows.
pub async fn udp_first_answer_on(
    socket: &UdpSocket,
    addr: SocketAddr,
    datagrams: &[Vec<u8>],
    patience: Duration,
) -> Option<Vec<u8>> {
    for datagram in datagrams {
        socket
            .send_to(datagram, addr)
            .await
            .expect("send the probe");
    }

    let mut buffer = vec![0u8; usize::from(u16::MAX)];
    match tokio::time::timeout(patience, socket.recv(&mut buffer)).await {
        Ok(Ok(read)) => {
            buffer.truncate(read);
            Some(buffer)
        }
        Ok(Err(error)) => panic!("the probing socket failed: {error}"),
        Err(_elapsed) => None,
    }
}

/// Which way a datagram is crossing a [`udp_relay`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leg {
    /// From the client, on its way to the server.
    FromClient,
    /// From the server, on its way to the client.
    FromServer,
}

/// What a [`udp_relay`]'s hook does with one datagram.
pub enum Relayed {
    /// Carries it on.
    Forward,
    /// Drops it.
    Drop,
    /// Carries it on, then sends these bytes to the server from the same socket, right behind it.
    ForwardThenToServer(Vec<u8>),
    /// Carries it on at this instant, without holding up the datagrams behind it.
    ForwardAt(tokio::time::Instant),
}

struct AbortOnDrop(Option<tokio::task::AbortHandle>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// A running [`udp_relay`].
pub struct Relay {
    /// Where the client sends.
    pub addr: SocketAddr,
    /// The relay's one socket: the server sees the client at its address, so a test can send from
    /// there once `task` has stopped.
    pub socket: Arc<UdpSocket>,
    /// The loop carrying datagrams, aborted automatically on drop unless taken with
    /// [`Self::into_task`].
    pub task: JoinHandle<()>,
    _abort: AbortOnDrop,
}

impl Relay {
    /// Transfers ownership of the forwarding task without aborting it on drop.
    pub fn into_task(mut self) -> JoinHandle<()> {
        self._abort.0 = None;
        self.task
    }
}

/// A UDP relay between one client and `server`, on one loopback socket, with `hook` deciding the
/// fate of every datagram.
///
/// The direction is decided by the source address: a datagram from `server` is on its way to the
/// client, and any other is the client's. The client is the source of the latest datagram that was
/// not the server's, so nothing from the server goes anywhere before the client has sent once.
pub async fn udp_relay(
    server: SocketAddr,
    mut hook: impl FnMut(Leg, &[u8]) -> Relayed + Send + 'static,
) -> Relay {
    let socket = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind the relay socket"),
    );
    let addr = socket.local_addr().expect("the relay's address");
    let task = tokio::spawn({
        let socket = socket.clone();
        async move {
            let mut buffer = vec![0u8; usize::from(u16::MAX)];
            let mut client: Option<SocketAddr> = None;
            while let Ok((read, from)) = socket.recv_from(&mut buffer).await {
                let datagram = &buffer[..read];
                let (leg, to) = if from == server {
                    (Leg::FromServer, client)
                } else {
                    client = Some(from);
                    (Leg::FromClient, Some(server))
                };
                let then = match hook(leg, datagram) {
                    Relayed::Drop => continue,
                    Relayed::Forward => None,
                    Relayed::ForwardThenToServer(bytes) => Some(bytes),
                    Relayed::ForwardAt(at) => {
                        if let Some(to) = to {
                            let socket = socket.clone();
                            let datagram = datagram.to_vec();
                            tokio::spawn(async move {
                                tokio::time::sleep_until(at).await;
                                let _ = socket.send_to(&datagram, to).await;
                            });
                        }
                        continue;
                    }
                };
                if let Some(to) = to {
                    let _ = socket.send_to(datagram, to).await;
                }
                if let Some(bytes) = then {
                    let _ = socket.send_to(&bytes, server).await;
                }
            }
        }
    });
    let abort = AbortOnDrop(Some(task.abort_handle()));
    Relay {
        addr,
        socket,
        task,
        _abort: abort,
    }
}
