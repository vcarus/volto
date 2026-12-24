//! Carrying `bauta`'s QUIC datagrams through an upstream SOCKS5 proxy's `UDP ASSOCIATE`.
//!
//! With `[server] socks5_proxy` set, `bauta` opens a TCP control connection to that proxy, runs
//! the SOCKS5 greeting and a `UDP ASSOCIATE` request (RFC 1928 section 6), binds a local UDP
//! socket in the relay address's family, wraps it in [`Socks5Socket`], and puts that socket under
//! the QUIC endpoint through [`ProxyRebinder::rebind`]. `ClientSockets::wrap` sits above
//! [`Socks5Socket`], so obfuscation (D142), forward error correction (D150), ECH (D115), ML-DSA
//! (D146) and 0-RTT request data (D139) run end to end over the relayed UDP datagrams unchanged.
//!
//! Every connection attempt addresses the QUIC peer by the configured `socks5_proxy` socket
//! address, which never changes across associations. [`Socks5Socket`] rewrites outgoing transmits
//! to the association's UDP relay port with the pre-encoded SOCKS5 UDP header for `server.address`
//! prepended, and strips the incoming SOCKS5 UDP header from datagrams arriving from that relay
//! port, presenting `socks5_proxy` as `RecvMeta::addr` to the layers above. When `server.address`
//! is a host name, the name goes verbatim into the SOCKS5 UDP header (`ATYP = 0x03`), so the
//! upstream proxy resolves it and `bauta` never resolves DNS locally.
//!
//! Per RFC 1928 section 6, a UDP association ends when its TCP control connection ends. A
//! background task watches the TCP control connection for EOF, unexpected bytes, or a read error.
//! When it closes, as happens across a Surge reload, the watcher marks the association dead and
//! tries at once (and once more after [`QUICK_RETRY_DELAY`]) to open a replacement `UDP ASSOCIATE`
//! and rebind the endpoint to it. Because `quinn` sees the same peer address, an open QUIC
//! connection migrates onto the new association without dropping its tunnels. If the proxy stays
//! down, the watcher stops without looping, and the next request runs [`Proxy::heal`] or a new
//! attempt that reports the proxy failure in `step=retarget`.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};
use tracing::debug;

use super::socks5::{
    Address, CLIENT_GREETING, Host, MAX_REPLY, MAX_UDP_HEADER, MethodRefusal, ReplyRefusal,
    method_reply, parse_reply, put_udp_header, udp_associate_request, udp_header_ref,
};
use crate::quic::ProxyRebinder;
use crate::quicapi::udp::{BATCH_SIZE, RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

/// Minimum bytes reserved below `DEFAULT_MTU_UPPER_BOUND` (1436, D81) in both directions so the
/// outer proxy tunnel (for example Shadowsocks AEAD or SS-2022 with 32-byte salt, 19-byte target
/// address and 16-byte tag, over a 1492-byte PPPoE or 1464-byte relay path) does not exceed the
/// outer path's DF ceiling.
const MIN_PROXY_OVERHEAD: usize = 80;

/// Fixed cryptographic framing added around the SOCKS5 address on the forward leg when the target
/// is a long domain name (32-byte salt plus 16-byte AEAD tag).
const CRYPTO_FRAMING_OVERHEAD: usize = 48;

/// How long one SOCKS5 `UDP ASSOCIATE` TCP handshake with `server.socks5_proxy` may take.
const ASSOCIATE_TIMEOUT: Duration = Duration::from_secs(5);

/// Second background retry delay after the proxy closes its control TCP connection, covering the
/// brief listener reopen gap of a local proxy reload.
const QUICK_RETRY_DELAY: Duration = Duration::from_millis(200);

/// Bytes to subtract from the client's QUIC MTU upper bound and `max_udp_payload_size` when sending
/// through a SOCKS5 proxy for `target`.
pub(super) fn mtu_overhead(target: &Address) -> u16 {
    let mut header = Vec::new();
    put_udp_header(&mut header, target);
    let bytes = MIN_PROXY_OVERHEAD.max(CRYPTO_FRAMING_OVERHEAD + header.len());
    u16::try_from(bytes).unwrap_or(u16::MAX)
}

/// Manages the SOCKS5 `UDP ASSOCIATE` control connection and its UDP relay socket under the client
/// endpoint.
#[derive(Clone)]
pub(super) struct Proxy {
    inner: Arc<Inner>,
    _shutdown: Arc<Shutdown>,
}

/// Signals any in-flight reload sleep to stop as soon as [`Proxy`] drops.
struct Shutdown(watch::Sender<bool>);

impl Drop for Shutdown {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

struct Inner {
    rebinder: ProxyRebinder,
    proxy: SocketAddr,
    header: Arc<[u8]>,
    alive: AtomicBool,
    next_generation: AtomicU64,
    shutdown: watch::Receiver<bool>,
    active: tokio::sync::Mutex<Option<Active>>,
}

/// One live `UDP ASSOCIATE` watcher task; dropping `stop` ends a watcher still waiting on its TCP
/// control socket without aborting a watcher already running `on_control_closed`.
struct Active {
    generation: u64,
    _stop: oneshot::Sender<()>,
}

impl Proxy {
    /// A SOCKS5 UDP carrier speaking to `proxy` and addressing every datagram to `target`.
    pub(super) fn new(rebinder: ProxyRebinder, proxy: SocketAddr, target: &Address) -> Self {
        let mut header = Vec::new();
        put_udp_header(&mut header, target);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Self {
            inner: Arc::new(Inner {
                rebinder,
                proxy,
                header: header.into(),
                alive: AtomicBool::new(false),
                next_generation: AtomicU64::new(0),
                shutdown: shutdown_rx,
                active: tokio::sync::Mutex::new(None),
            }),
            _shutdown: Arc::new(Shutdown(shutdown_tx)),
        }
    }

    /// The fixed peer `SocketAddr` `quinn` dials and matches incoming packets against.
    pub(super) fn quinn_peer(&self) -> SocketAddr {
        self.inner.proxy
    }

    /// Whether the current SOCKS5 `UDP ASSOCIATE` TCP control stream is still open.
    pub(super) fn is_alive(&self) -> bool {
        self.inner.alive.load(Ordering::Acquire)
    }

    /// Ensures a live SOCKS5 `UDP ASSOCIATE` is bound under the endpoint before a handshake
    /// attempt.
    pub(super) async fn ensure_associated(&self) -> Result<()> {
        if self.is_alive() {
            return Ok(());
        }
        let mut active = self.inner.active.lock().await;
        self.inner.associate_locked(&mut active, false).await
    }

    /// Re-establishes a broken SOCKS5 `UDP ASSOCIATE` under an already-open QUIC connection,
    /// retrying once after [`QUICK_RETRY_DELAY`] under `active`'s lock so a concurrent request
    /// arriving during a proxy reload waits for the listener to reopen rather than tearing down
    /// the live QUIC connection.
    pub(super) async fn heal(&self) -> Result<()> {
        if self.is_alive() {
            return Ok(());
        }
        let mut active = self.inner.active.lock().await;
        self.inner.heal_locked(&mut active).await
    }
}

impl Inner {
    /// Opens a fresh `UDP ASSOCIATE` and rebinds the endpoint while holding `active`'s lock, if no
    /// concurrent caller has already restored `alive`.
    async fn associate_locked(
        self: &Arc<Self>,
        active: &mut Option<Active>,
        notify: bool,
    ) -> Result<()> {
        if self.alive.load(Ordering::Acquire) {
            return Ok(());
        }
        let control = self.open_and_rebind(notify).await?;
        self.install(active, control);
        Ok(())
    }

    /// Tries once at once, and on failure once more after [`QUICK_RETRY_DELAY`] while holding
    /// `active`'s lock, cancelling immediately if [`Proxy`] drops.
    async fn heal_locked(self: &Arc<Self>, active: &mut Option<Active>) -> Result<()> {
        if self.alive.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Ok(control) = self.open_and_rebind(true).await {
            self.install(active, control);
            return Ok(());
        }
        let mut shutdown = self.shutdown.clone();
        if *shutdown.borrow() {
            bail!("bauta is stopping");
        }
        tokio::select! {
            _ = shutdown.changed() => bail!("bauta is stopping"),
            () = tokio::time::sleep(QUICK_RETRY_DELAY) => {}
        }
        let control = self.open_and_rebind(true).await?;
        self.install(active, control);
        Ok(())
    }

    /// Performs the SOCKS5 `UDP ASSOCIATE` handshake, opens the local UDP socket, and moves the
    /// QUIC endpoint onto it.
    async fn open_and_rebind(&self, notify: bool) -> Result<TcpStream> {
        let (control, relay_addr) = tokio::time::timeout(ASSOCIATE_TIMEOUT, handshake(self.proxy))
            .await
            .map_err(|_| {
                anyhow!(
                    "timed out opening a SOCKS5 UDP association on server.socks5_proxy = {}",
                    self.proxy
                )
            })??;
        let raw = self.rebinder.open_udp(relay_addr)?;
        let socket = Arc::new(Socks5Socket::new(
            raw,
            relay_addr,
            self.proxy,
            self.header.clone(),
        ));
        self.rebinder.rebind(socket, notify)?;
        Ok(control)
    }

    /// Marks the new association live and spawns the task that watches `control` for closure.
    fn install(self: &Arc<Self>, active: &mut Option<Active>, mut control: TcpStream) {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        self.alive.store(true, Ordering::Release);
        let (stop, mut stopped) = oneshot::channel();
        let weak: Weak<Self> = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut buf = [0u8; 1];
            tokio::select! {
                _ = &mut stopped => return,
                _ = control.read(&mut buf) => {}
            }
            drop(control);
            on_control_closed(weak, generation).await;
        });
        *active = Some(Active {
            generation,
            _stop: stop,
        });
    }
}

/// Marks `generation` dead once its control TCP connection ends, and runs [`Inner::heal_locked`]
/// under `active`'s lock so concurrent requests during a brief proxy reload wait behind the
/// replacement `UDP ASSOCIATE`.
async fn on_control_closed(weak: Weak<Inner>, generation: u64) {
    let Some(inner) = weak.upgrade() else {
        return;
    };
    let mut active = inner.active.lock().await;
    if active
        .as_ref()
        .is_none_or(|current| current.generation != generation)
    {
        return;
    }
    *active = None;
    inner.alive.store(false, Ordering::Release);
    debug!(
        proxy = %inner.proxy,
        "the SOCKS5 proxy closed its UDP association; opening a new one"
    );
    let _ = inner.heal_locked(&mut active).await;
}

/// Runs the client half of a SOCKS5 no-auth greeting and `UDP ASSOCIATE` with `proxy`, returning
/// the open TCP control connection and the UDP relay socket address to send to.
async fn handshake(proxy: SocketAddr) -> Result<(TcpStream, SocketAddr)> {
    let mut stream = TcpStream::connect(proxy)
        .await
        .with_context(|| format!("failed to connect to server.socks5_proxy = {proxy}"))?;
    if let Err(error) = stream.set_nodelay(true) {
        debug!(%error, "failed to set TCP_NODELAY on the SOCKS5 proxy connection");
    }

    stream
        .write_all(&CLIENT_GREETING)
        .await
        .with_context(|| format!("failed to greet server.socks5_proxy = {proxy}"))?;

    let mut method_buf = [0u8; 2];
    stream.read_exact(&mut method_buf).await.with_context(|| {
        format!("failed to read method choice from server.socks5_proxy = {proxy}")
    })?;
    match method_reply(&method_buf) {
        Ok(Some(_)) => {}
        Ok(None) => unreachable!("read_exact filled 2 bytes"),
        Err(MethodRefusal::Version(version)) => {
            bail!("server.socks5_proxy = {proxy} answered with version {version}, not SOCKS5")
        }
        Err(MethodRefusal::Rejected(_)) => bail!(
            "server.socks5_proxy = {proxy} requires authentication, which bauta does not support"
        ),
    }

    let request = udp_associate_request(proxy.is_ipv6());
    stream.write_all(&request).await.with_context(|| {
        format!("failed to send UDP ASSOCIATE to server.socks5_proxy = {proxy}")
    })?;

    let mut reply_buf = [0u8; MAX_REPLY];
    let mut filled = 0;
    let bound = loop {
        let read = stream
            .read(&mut reply_buf[filled..])
            .await
            .with_context(|| {
                format!("failed to read UDP ASSOCIATE reply from server.socks5_proxy = {proxy}")
            })?;
        if read == 0 {
            bail!(
                "server.socks5_proxy = {proxy} closed the connection before answering UDP ASSOCIATE"
            );
        }
        filled += read;
        match parse_reply(&reply_buf[..filled]) {
            Ok(Some((bound, length))) => {
                ensure!(
                    length == filled,
                    "server.socks5_proxy = {proxy} sent trailing bytes after its \
                     UDP ASSOCIATE reply"
                );
                break bound;
            }
            Ok(None) if filled < MAX_REPLY => continue,
            Ok(None) | Err(ReplyRefusal::MalformedAddress) => {
                bail!("server.socks5_proxy = {proxy} sent a malformed UDP ASSOCIATE reply")
            }
            Err(ReplyRefusal::Version(version)) => {
                bail!("server.socks5_proxy = {proxy} answered UDP ASSOCIATE with version {version}")
            }
            Err(ReplyRefusal::Failed(code)) => {
                bail!("server.socks5_proxy = {proxy} refused UDP ASSOCIATE (reply code {code})")
            }
        }
    };

    let relay_addr = resolve_relay_address(bound, proxy)?;
    Ok((stream, relay_addr))
}

/// Resolves the `BND.ADDR` and `BND.PORT` of a `UDP ASSOCIATE` reply from `proxy` into the UDP
/// socket address `bauta` sends datagrams to. An unspecified `BND.ADDR` (`0.0.0.0` or `::`) means
/// the host of the TCP control connection `proxy`, preserving any IPv6 link-local scope ID.
fn resolve_relay_address(bound: Address, proxy: SocketAddr) -> Result<SocketAddr> {
    ensure!(
        bound.port != 0,
        "server.socks5_proxy = {proxy} gave port 0 for its UDP relay"
    );
    let ip = match bound.host {
        Host::Ip(ip) => {
            let canonical = ip.to_canonical();
            if canonical.is_unspecified() {
                let mut inherited = proxy;
                inherited.set_port(bound.port);
                return Ok(inherited);
            }
            canonical
        }
        Host::Name(name) => bail!(
            "server.socks5_proxy = {proxy} gave a host name ({name}) instead of an IP address for \
             its UDP relay"
        ),
    };
    ensure!(
        ip.is_ipv6() == proxy.is_ipv6(),
        "server.socks5_proxy = {proxy} gave a UDP relay address ({ip}:{}) of another IP family",
        bound.port
    );
    ensure!(
        !ip.is_loopback() || proxy.ip().is_loopback(),
        "server.socks5_proxy = {proxy} gave a loopback UDP relay address ({ip}:{}) for a \
         non-loopback proxy",
        bound.port
    );
    Ok(SocketAddr::new(ip, bound.port))
}

/// Reusable scratch buffer for outgoing SOCKS5-encapsulated datagrams; lock is held only to take
/// and return the `Vec`, never across `try_send`.
#[derive(Default)]
struct Spare(Mutex<Vec<u8>>);

impl Spare {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn put(&self, buf: Vec<u8>) {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if buf.capacity() > kept.capacity() {
            *kept = buf;
        }
    }
}

/// Reusable receive scratch sized for the caller's payload buffer plus [`MAX_UDP_HEADER`], so a
/// full-size packet behind a SOCKS5 UDP header is never truncated before the header is stripped.
struct RecvScratch {
    buffers: Vec<u8>,
    metas: [RecvMeta; BATCH_SIZE],
}

impl Default for RecvScratch {
    fn default() -> Self {
        Self {
            buffers: Vec::new(),
            metas: [RecvMeta::default(); BATCH_SIZE],
        }
    }
}

/// `AsyncUdpSocket` over one SOCKS5 `UDP ASSOCIATE` relay port.
struct Socks5Socket {
    inner: Arc<dyn AsyncUdpSocket>,
    relay_addr: SocketAddr,
    quinn_peer: SocketAddr,
    header: Arc<[u8]>,
    spare: Spare,
    recv: Mutex<RecvScratch>,
}

impl Socks5Socket {
    fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        relay_addr: SocketAddr,
        quinn_peer: SocketAddr,
        header: Arc<[u8]>,
    ) -> Self {
        let inner = crate::quic::unbatched(inner);
        debug_assert_eq!(
            inner.max_receive_segments(),
            1,
            "Socks5Socket expects one datagram per receive buffer"
        );
        Self {
            inner,
            relay_addr,
            quinn_peer,
            header,
            spare: Spare::default(),
            recv: Mutex::default(),
        }
    }
}

impl fmt::Debug for Socks5Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5Socket")
            .field("relay_addr", &self.relay_addr)
            .field("quinn_peer", &self.quinn_peer)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Socks5Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut buf = self.spare.take();
        buf.clear();
        let segment_size = if transmit.contents.is_empty() {
            buf.extend_from_slice(&self.header);
            None
        } else {
            let seg = transmit
                .segment_size
                .unwrap_or(transmit.contents.len())
                .max(1);
            let count = transmit.contents.len().div_ceil(seg);
            buf.reserve(transmit.contents.len() + count * self.header.len());
            for chunk in transmit.contents.chunks(seg) {
                buf.extend_from_slice(&self.header);
                buf.extend_from_slice(chunk);
            }
            transmit.segment_size.map(|size| size + self.header.len())
        };
        let sent = self.inner.try_send(&Transmit {
            destination: self.relay_addr,
            ecn: transmit.ecn,
            contents: &buf,
            segment_size,
            src_ip: None,
        });
        self.spare.put(buf);
        sent
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let room = bufs.len().min(metas.len()).min(BATCH_SIZE);
        if room == 0 {
            return Poll::Ready(Ok(0));
        }
        let caller_slot = bufs[..room].iter().map(|buf| buf.len()).max().unwrap_or(0);
        let slot = (caller_slot + MAX_UDP_HEADER).max(1);
        let mut scratch = self.recv.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let RecvScratch {
                buffers,
                metas: raw_metas,
            } = &mut *scratch;
            if buffers.len() < slot * room {
                buffers.resize(slot * BATCH_SIZE, 0);
            }
            let count = {
                let mut chunks = buffers[..slot * room].chunks_mut(slot);
                let mut slices: [IoSliceMut<'_>; BATCH_SIZE] = std::array::from_fn(|idx| {
                    if idx < room {
                        IoSliceMut::new(chunks.next().unwrap_or_default())
                    } else {
                        IoSliceMut::new(&mut [])
                    }
                });
                std::task::ready!(self.inner.poll_recv(
                    cx,
                    &mut slices[..room],
                    &mut raw_metas[..room],
                ))?
                .min(room)
            };
            if count == 0 {
                return Poll::Ready(Ok(0));
            }
            let mut handed = 0;
            for (idx, &raw_meta) in raw_metas[..count].iter().enumerate() {
                if raw_meta.addr != self.relay_addr {
                    continue;
                }
                let start = idx * slot;
                let datagram = &buffers[start..start + raw_meta.len.min(slot)];
                let Ok((_, payload)) = udp_header_ref(datagram) else {
                    continue;
                };
                let len = payload.len().min(bufs[handed].len());
                bufs[handed][..len].copy_from_slice(&payload[..len]);
                metas[handed] = RecvMeta {
                    addr: self.quinn_peer,
                    len,
                    stride: len,
                    ecn: raw_meta.ecn,
                    dst_ip: None,
                };
                handed += 1;
            }
            if handed > 0 {
                return Poll::Ready(Ok(handed));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::super::socks5;
    use super::*;

    #[test]
    fn relay_address_substitutes_unspecified_ip_and_refuses_bad_replies() {
        let proxy_v4: SocketAddr = "127.0.0.1:1089".parse().expect("v4");
        let proxy_v6: SocketAddr = "[::1]:1089".parse().expect("v6");

        let unspecified_v4 = Address {
            host: Host::Ip(Ipv4Addr::UNSPECIFIED.into()),
            port: 56115,
        };
        assert_eq!(
            resolve_relay_address(unspecified_v4, proxy_v4).expect("0.0.0.0 takes proxy IP"),
            "127.0.0.1:56115".parse().expect("v4")
        );

        let mapped_v4 = Address {
            host: Host::Ip(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into()),
            port: 56115,
        };
        assert_eq!(
            resolve_relay_address(mapped_v4, proxy_v4).expect("mapped v4 canonicalizes"),
            "127.0.0.1:56115".parse().expect("v4")
        );

        let unspecified_v6 = Address {
            host: Host::Ip(Ipv6Addr::UNSPECIFIED.into()),
            port: 56115,
        };
        assert_eq!(
            resolve_relay_address(unspecified_v6.clone(), proxy_v6).expect(":: takes proxy IP"),
            "[::1]:56115".parse().expect("v6")
        );

        let scoped_proxy: SocketAddr = "[fe80::1%7]:1089".parse().expect("scoped v6");
        let resolved_scoped =
            resolve_relay_address(unspecified_v6, scoped_proxy).expect("preserves scope_id");
        assert_eq!(
            resolved_scoped,
            "[fe80::1%7]:56115".parse().expect("scoped v6")
        );

        let remote_proxy: SocketAddr = "192.0.2.10:1089".parse().expect("remote v4");
        let loopback_redirect = Address {
            host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
            port: 56115,
        };
        assert!(resolve_relay_address(loopback_redirect, remote_proxy).is_err());

        let zero_port = Address {
            host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
            port: 0,
        };
        assert!(resolve_relay_address(zero_port, proxy_v4).is_err());

        let wrong_family = Address {
            host: Host::Ip(Ipv6Addr::LOCALHOST.into()),
            port: 56115,
        };
        assert!(resolve_relay_address(wrong_family, proxy_v4).is_err());

        let domain_bound = Address {
            host: Host::Name("relay.example.com".into()),
            port: 56115,
        };
        assert!(resolve_relay_address(domain_bound, proxy_v4).is_err());
    }

    #[test]
    fn mtu_overhead_covers_short_targets_and_grows_with_long_domains() {
        let v4 = Address {
            host: Host::Ip(Ipv4Addr::new(203, 0, 113, 10).into()),
            port: 443,
        };
        assert_eq!(mtu_overhead(&v4), 80);

        let short_domain = Address {
            host: Host::Name("proxy.example.com".into()),
            port: 443,
        };
        assert_eq!(mtu_overhead(&short_domain), 80);

        let long_domain = Address {
            host: Host::Name("a".repeat(100).into()),
            port: 443,
        };
        assert_eq!(mtu_overhead(&long_domain), 48 + 7 + 100);
    }

    #[tokio::test]
    async fn socks5_socket_wraps_unwraps_full_mtu_and_skips_fragments_and_strangers() {
        let relay = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind relay");
        relay
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("relay read timeout");
        let relay_addr = relay.local_addr().expect("relay addr");
        let stranger = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind stranger");

        let client_raw = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client");
        let runtime = crate::quicapi::default_runtime().expect("runtime");
        let inner = runtime.wrap_udp_socket(client_raw).expect("wrap client");

        let quinn_peer: SocketAddr = "127.0.0.1:1089".parse().expect("peer");
        let longest_name = format!(
            "{}.{}.{}.example",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60)
        );
        let target = Address {
            host: Host::Name(longest_name.clone().into()),
            port: 443,
        };
        let mut header = Vec::new();
        put_udp_header(&mut header, &target);
        let sock = Arc::new(Socks5Socket::new(
            inner,
            relay_addr,
            quinn_peer,
            header.into(),
        ));
        let client_addr = sock.local_addr().expect("client local addr");

        // Send a full-MTU 1436-byte payload out through `Socks5Socket`.
        let outbound = vec![0x42u8; 1436];
        let mut poller = sock.clone().create_io_poller();
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .expect("writable");
        sock.try_send(&Transmit {
            destination: quinn_peer,
            ecn: None,
            contents: &outbound,
            segment_size: None,
            src_ip: None,
        })
        .expect("send outbound");

        let mut wire = [0u8; 2048];
        let (wire_len, from) = relay.recv_from(&mut wire).expect("relay receives");
        assert_eq!(from, client_addr);
        let (decoded_target, decoded_payload) =
            socks5::udp_header(&wire[..wire_len]).expect("valid SOCKS5 UDP header");
        assert_eq!(decoded_target, target);
        assert_eq!(decoded_payload, outbound.as_slice());

        // Queue three packets to the client socket before polling:
        // 1) a packet from a stranger port,
        // 2) a fragmented SOCKS5 packet (FRAG = 1) from the real relay,
        // 3) a full 1436-byte reply behind a maximum-length 253-byte domain header from the relay,
        //    which exceeds a 1436-byte caller buffer on the wire (1696 bytes) and must arrive
        //    whole once the 260-byte header is stripped.
        stranger
            .send_to(
                b"\x00\x00\x00\x01\x7f\x00\x00\x01\x01\xbbstranger",
                client_addr,
            )
            .expect("stranger send");
        relay
            .send_to(
                b"\x00\x00\x01\x01\x7f\x00\x00\x01\x01\xbbfragment",
                client_addr,
            )
            .expect("fragment send");

        let max_domain = Address {
            host: Host::Name("d".repeat(socks5::MAX_DOMAIN).into()),
            port: 443,
        };
        let mut reply_wire = Vec::new();
        put_udp_header(&mut reply_wire, &max_domain);
        assert_eq!(reply_wire.len(), MAX_UDP_HEADER);
        let inbound = vec![0x99u8; 1436];
        reply_wire.extend_from_slice(&inbound);
        relay
            .send_to(&reply_wire, client_addr)
            .expect("valid reply");

        let mut caller_buf = vec![0u8; 1436];
        let mut metas = [RecvMeta::default()];
        let received = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| {
                let mut slices = [IoSliceMut::new(&mut caller_buf)];
                sock.poll_recv(cx, &mut slices, &mut metas)
            }),
        )
        .await
        .expect("no timeout")
        .expect("poll_recv succeeds");
        assert_eq!(received, 1);
        assert_eq!(metas[0].addr, quinn_peer);
        assert_eq!(metas[0].len, 1436);
        assert_eq!(metas[0].stride, 1436);
        assert_eq!(caller_buf, inbound);
    }

    /// Mock UDP socket reporting `max_receive_segments() == 64` that returns one GRO-coalesced
    /// buffer containing two datagrams separated by `stride`.
    #[derive(Debug)]
    struct GroSocket {
        local: SocketAddr,
        from: SocketAddr,
        joined: Mutex<Option<(Vec<u8>, usize)>>,
        polls: std::sync::atomic::AtomicUsize,
    }

    impl AsyncUdpSocket for GroSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unimplemented!("polled by hand")
        }

        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            Ok(())
        }

        fn poll_recv(
            &self,
            _: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            metas: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            self.polls.fetch_add(1, Ordering::Relaxed);
            let Some((bytes, stride)) = self.joined.lock().expect("lock").take() else {
                return Poll::Pending;
            };
            let len = bytes.len().min(bufs[0].len());
            bufs[0][..len].copy_from_slice(&bytes[..len]);
            metas[0] = RecvMeta {
                addr: self.from,
                len,
                stride,
                ..RecvMeta::default()
            };
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
        }

        fn max_receive_segments(&self) -> usize {
            64
        }
    }

    /// `Socks5Socket::new` wraps a raw GRO socket (`max_receive_segments() == 64`) in `unbatch`
    /// once and delivers both SOCKS5-unwrapped datagrams one per caller buffer.
    #[test]
    fn socks5_socket_unbatches_gro_socket_once() {
        let relay: SocketAddr = "127.0.0.1:41000".parse().expect("relay");
        let peer: SocketAddr = "127.0.0.1:1089".parse().expect("peer");
        let target = Address {
            host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
            port: 443,
        };
        let mut hdr = Vec::new();
        put_udp_header(&mut hdr, &target);
        let (p1, p2) = (vec![0x11u8; 40], vec![0x22u8; 25]);
        let stride = hdr.len() + p1.len();
        let joined = [hdr.as_slice(), &p1, hdr.as_slice(), &p2].concat();
        let raw = Arc::new(GroSocket {
            local: "127.0.0.1:41001".parse().expect("local"),
            from: relay,
            joined: Mutex::new(Some((joined, stride))),
            polls: std::sync::atomic::AtomicUsize::new(0),
        });
        let sock = Socks5Socket::new(raw.clone(), relay, peer, hdr.into());
        assert_eq!(
            (
                sock.inner.max_receive_segments(),
                sock.max_receive_segments()
            ),
            (1, 1)
        );

        let mut received = Vec::new();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        while received.len() < 2 {
            let (mut b1, mut b2) = ([0u8; 128], [0u8; 128]);
            let mut bufs = [IoSliceMut::new(&mut b1), IoSliceMut::new(&mut b2)];
            let mut metas = [RecvMeta::default(); 2];
            let Poll::Ready(Ok(n)) = sock.poll_recv(&mut cx, &mut bufs, &mut metas) else {
                panic!("expected ready batch");
            };
            for (buf, meta) in bufs.iter().zip(metas).take(n) {
                assert_eq!((meta.addr, meta.stride), (peer, meta.len));
                received.push(buf[..meta.len].to_vec());
            }
        }
        assert_eq!(raw.polls.load(Ordering::Relaxed), 1);
        assert_eq!(received, vec![p1, p2]);
    }
}
