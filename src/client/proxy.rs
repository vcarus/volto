//! Carrying `bauta`'s QUIC datagrams through an upstream SOCKS5 proxy's `UDP ASSOCIATE`.
//!
//! With `[server] socks5_proxy` set, `bauta` opens a TCP control connection to that proxy, runs the
//! SOCKS5 greeting and a `UDP ASSOCIATE` request (RFC 1928 section 6), binds a local UDP socket in
//! the relay address's family, wraps it in [`Socks5Socket`], and puts that socket under the QUIC
//! endpoint through [`ProxyRebinder::rebind`]. `ClientSockets::wrap` sits above [`Socks5Socket`],
//! so obfuscation (D142), forward error correction (D150), ECH (D115), ML-DSA (D146) and early
//! request data (D139) run end to end over the relayed UDP datagrams unchanged.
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

mod socket;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};
use tracing::debug;

use self::socket::Socks5Socket;
use super::socks5::{
    Address, CLIENT_GREETING, Host, MAX_REPLY, MethodRefusal, ReplyRefusal, method_reply,
    parse_reply, put_udp_header, udp_associate_request_buf,
};
use crate::quic::ProxyRebinder;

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

/// Pure MTU overhead in bytes for a SOCKS5 UDP header of `header_len` bytes.
pub(crate) fn mtu_overhead_for_header_len(header_len: usize) -> u16 {
    let bytes = CRYPTO_FRAMING_OVERHEAD
        .saturating_add(header_len)
        .max(MIN_PROXY_OVERHEAD);
    u16::try_from(bytes).unwrap_or(u16::MAX)
}

/// Bytes to subtract from the client's QUIC MTU upper bound and `max_udp_payload_size` when sending
/// through a SOCKS5 proxy for `target`.
pub(crate) fn mtu_overhead(target: &Address) -> u16 {
    mtu_overhead_for_header_len(target.udp_header_len())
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

/// Association lifecycle state guarded together by [`Inner::state`].
#[derive(Default)]
struct State {
    generation: u64,
    active: Option<Active>,
    /// Reason from the most recent failed heal, handed to callers that waited behind it.
    last_heal_error: Option<String>,
}

struct Inner {
    rebinder: ProxyRebinder,
    proxy: SocketAddr,
    header: Arc<[u8]>,
    alive: AtomicBool,
    /// Monotonic counter incremented under [`Self::state`]'s lock whenever a heal attempt fails, so
    /// a [`Proxy::heal`] caller that waited behind an in-flight failed heal does not repeat it.
    heal_failures: AtomicU64,
    shutdown: watch::Receiver<bool>,
    state: tokio::sync::Mutex<State>,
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
        let mut header = Vec::with_capacity(target.udp_header_len());
        put_udp_header(&mut header, target);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Self {
            inner: Arc::new(Inner {
                rebinder,
                proxy,
                header: header.into(),
                alive: AtomicBool::new(false),
                heal_failures: AtomicU64::new(0),
                shutdown: shutdown_rx,
                state: tokio::sync::Mutex::new(State::default()),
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
        let mut state = self.inner.state.lock().await;
        self.inner.ensure_locked(&mut state, false, false).await
    }

    /// Re-establishes a broken SOCKS5 `UDP ASSOCIATE` under an already-open QUIC connection,
    /// retrying once after [`QUICK_RETRY_DELAY`] under `state`'s lock so a concurrent request
    /// arriving during a proxy reload waits for the listener to reopen rather than tearing down the
    /// live QUIC connection. A caller that waited behind an in-flight heal that just failed takes
    /// that failure instead of repeating a second retry cycle.
    pub(super) async fn heal(&self) -> Result<()> {
        if self.is_alive() {
            return Ok(());
        }
        let failed_before = self.inner.heal_failures.load(Ordering::Acquire);
        let mut state = self.inner.state.lock().await;
        if self.inner.alive.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.inner.heal_failures.load(Ordering::Acquire) != failed_before {
            let reason = state
                .last_heal_error
                .as_deref()
                .unwrap_or("a concurrent SOCKS5 UDP association heal failed");
            bail!("{reason}");
        }
        self.inner.ensure_locked(&mut state, true, true).await
    }
}

impl Inner {
    /// Opens a fresh `UDP ASSOCIATE` and rebinds the endpoint while holding `state`'s lock, if no
    /// concurrent caller has already restored `alive`. With `retry_once`, retries once after
    /// [`QUICK_RETRY_DELAY`] (cancelling immediately if [`Proxy`] drops) and records any failure in
    /// `heal_failures` so callers queued behind this heal take its outcome.
    async fn ensure_locked(
        self: &Arc<Self>,
        state: &mut State,
        notify: bool,
        retry_once: bool,
    ) -> Result<()> {
        if self.alive.load(Ordering::Acquire) {
            return Ok(());
        }
        if *self.shutdown.borrow() {
            return Err(anyhow!("bauta is stopping"));
        }
        let first = self.open_until_shutdown(notify).await;
        match first {
            Ok(control) => {
                self.install(state, control);
                return Ok(());
            }
            Err(error) if !retry_once => return Err(error),
            Err(_) => {}
        }

        let mut shutdown = self.shutdown.clone();
        let stopped = *shutdown.borrow()
            || tokio::select! {
                _ = shutdown.changed() => true,
                () = tokio::time::sleep(QUICK_RETRY_DELAY) => false,
            };
        let second = if stopped {
            Err(anyhow!("bauta is stopping"))
        } else {
            self.open_until_shutdown(notify).await
        };
        match second {
            Ok(control) => {
                self.install(state, control);
                Ok(())
            }
            Err(error) => {
                state.last_heal_error = Some(format!("{error:#}"));
                let _ = self
                    .heal_failures
                    .try_update(Ordering::Release, Ordering::Relaxed, |n| n.checked_add(1));
                Err(error)
            }
        }
    }

    /// Runs [`Self::open_and_rebind`] until it completes or [`Proxy`] signals shutdown, so a
    /// stalled `ASSOCIATE_TIMEOUT` handshake cancels immediately when `bauta` stops.
    async fn open_until_shutdown(&self, notify: bool) -> Result<TcpStream> {
        let mut shutdown = self.shutdown.clone();
        if *shutdown.borrow() {
            return Err(anyhow!("bauta is stopping"));
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => Err(anyhow!("bauta is stopping")),
            result = self.open_and_rebind(notify) => result,
        }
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
    fn install(self: &Arc<Self>, state: &mut State, mut control: TcpStream) {
        state.generation = state.generation.wrapping_add(1);
        let generation = state.generation;
        state.last_heal_error = None;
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
        state.active = Some(Active {
            generation,
            _stop: stop,
        });
    }
}

/// Marks `generation` dead once its control TCP connection ends, and runs [`Inner::ensure_locked`]
/// under `state`'s lock so concurrent requests during a brief proxy reload wait behind the
/// replacement `UDP ASSOCIATE`.
async fn on_control_closed(weak: Weak<Inner>, generation: u64) {
    let Some(inner) = weak.upgrade() else {
        return;
    };
    let mut state = inner.state.lock().await;
    if state
        .active
        .as_ref()
        .is_none_or(|current| current.generation != generation)
    {
        return;
    }
    state.active = None;
    inner.alive.store(false, Ordering::Release);
    debug!(
        proxy = %inner.proxy,
        "the SOCKS5 proxy closed its UDP association; opening a new one"
    );
    if let Err(error) = inner.ensure_locked(&mut state, true, true).await
        && !*inner.shutdown.borrow()
    {
        debug!(
            proxy = %inner.proxy,
            %error,
            "failed to reopen the SOCKS5 UDP association"
        );
    }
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

    let request = udp_associate_request_buf(proxy.is_ipv6());
    stream
        .write_all(request.as_slice())
        .await
        .with_context(|| {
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
        filled = filled.saturating_add(read);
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
