//! The QUIC endpoint: transport parameters, the accept loop and peer metadata.

mod cid;
#[cfg(target_os = "macos")]
mod nw;
mod obfuscation;
mod reload;
mod roster;
mod socket;
mod transport;

use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError, RwLock};
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::gate::{Expected, Gate};
use crate::quicapi::{self, VarInt};
use crate::shutdown::{self, Shutdown, Trigger};
use crate::tls::HandshakeData;
use crate::{conn, h3api, tunnel};

pub use reload::ReloadHandle;
pub use socket::FD_HEADROOM;
pub use transport::{
    AuthGate, BLACK_HOLE_COOLDOWN, CONNECTION_RECEIVE_WINDOW, INITIAL_BIDI_STREAMS,
    INITIAL_CONNECTION_RECEIVE_WINDOW, MAX_PEER_UNI_STREAMS, MarkOutcome, SEND_WINDOW,
    STREAM_RECEIVE_WINDOW,
};
pub(crate) use transport::{CLIENT_IDLE_TIMEOUT, admit_configured_streams};

use reload::{ConfigSwap, Live, LiveSlot, server_config};
use roster::Roster;
use socket::{RequestedBuffers, SocketBuffers, warn_if_fd_budget_is_tight};

/// What the handshake revealed about a peer, for logging.
#[derive(Debug, Clone)]
struct PeerInfo {
    /// The peer's address. Behind a UDP relay this is the relay's address.
    remote: SocketAddr,
    /// The negotiated ALPN identifier, lossily decoded for display.
    alpn: Option<String>,
    /// The SNI the client sent. The inner name when ECH was accepted.
    server_name: Option<String>,
    /// Whether the handshake ran on an accepted ECH extension.
    ech: bool,
    /// The key exchange group the handshake used.
    group: Option<&'static str>,
}

/// Extracts loggable handshake metadata from an established connection.
fn peer_info(conn: &quicapi::Connection) -> PeerInfo {
    let handshake = conn
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok());

    let (alpn, server_name, ech, group) = match handshake {
        Some(data) => (
            data.protocol
                .as_deref()
                .map(|p| String::from_utf8_lossy(p).into_owned()),
            data.server_name,
            data.ech_accepted,
            data.group,
        ),
        None => (None, None, false, None),
    };

    PeerInfo {
        remote: conn.remote_address(),
        alpn,
        server_name,
        ech,
        group,
    }
}

/// Starting one arriving connection's handshake on a stated configuration.
///
/// One method, so that [`Server::accept_on_one_generation`] can be exercised with
/// no peer on the other end. What the regression test has to observe is the
/// server configuration argument, and `IntoFuture::into_future` takes none.
trait AcceptWith {
    /// The handshake, once started.
    type Accepted;

    /// Answers the peer's Initial and starts the handshake on `server_config`.
    fn accept_with(self, server_config: Arc<quicapi::ServerConfig>) -> Self::Accepted;
}

impl AcceptWith for quicapi::Incoming {
    type Accepted = Handshake;

    fn accept_with(self, server_config: Arc<quicapi::ServerConfig>) -> Handshake {
        // quinn's own inherent method of the same name, which a path call
        // reaches ahead of this trait's.
        Handshake(quicapi::Incoming::accept_with(self, server_config))
    }
}

/// A handshake `quinn::Incoming::accept_with` has started, awaited like a
/// `Connecting`.
///
/// quinn's `IncomingFuture` is exactly this and cannot be built from outside:
/// its field is private and `IntoFuture for Incoming`, which takes no server
/// configuration, is the only way to reach it. The `Result` is resolved before the
/// future exists, and that is what keeps the accept eager: by the time anything
/// polls this, quinn has answered the client's Initial and the TLS server flight
/// is on its way. [`Server::serve`] depends on that and says so.
struct Handshake(Result<quicapi::Connecting, quicapi::ConnectionError>);

impl std::future::Future for Handshake {
    type Output = Result<quicapi::Connection, quicapi::ConnectionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        match &mut self.0 {
            // `Connecting` is `Unpin`, which is how quinn polls it inside
            // `IncomingFuture` as well.
            Ok(connecting) => Pin::new(connecting).poll(cx),
            // Cloned rather than taken, so that a second poll answers the same
            // error instead of panicking. Nothing here polls twice; this is the
            // shape quinn's own adapter has.
            Err(error) => Poll::Ready(Err(error.clone())),
        }
    }
}

/// How [`Server::run`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "an endpoint that stopped on its own is a failure the caller has to report"]
pub enum Stopped {
    /// The shutdown trigger fired, and the drain ran.
    Shutdown,
    /// `quinn::Endpoint::accept` returned `None` while the trigger had not fired.
    ///
    /// quinn's endpoint driver ends when the socket's receive call returns any
    /// error but `ConnectionReset`, and from then on `accept` returns `None`
    /// (quinn 0.11 `src/endpoint.rs`: `State::drive_recv`, `Drop for
    /// EndpointDriver`, `Accept::poll`). No connection can be accepted or
    /// served after that, and the tasks of the ones still open have been
    /// dropped without a drain. The caller has to end the process with an
    /// error, so that the service manager starts it again (D124).
    EndpointLost,
}

/// A bound QUIC endpoint ready to accept connections.
pub struct Server {
    endpoint: quicapi::Endpoint,
    /// What the kernel granted for the endpoint socket's buffers, for the
    /// startup line. Fixed at bind time: nothing reloadable can change it.
    socket_buffers: SocketBuffers,
    /// The socket buffer sizes `[limits]` asked for at bind, for the one thing
    /// a reload has to say about them; see [`RequestedBuffers`].
    requested_buffers: RequestedBuffers,
    /// The configuration generation an accept runs a connection on, both
    /// halves in one value; see [`Live`].
    live: LiveSlot,
    /// The connections being served, in accept order, and what the accept loop
    /// decides `max_connections` against; see [`Roster`].
    roster: Roster,
    /// The blocking-pool allowance every connection's name lookups draw on.
    ///
    /// Server-wide because the pool is: what one connection may hold at once is
    /// bounded here so that a client whose targets never resolve cannot park
    /// every thread the process has and starve the rest (D90). Built at bind
    /// time and never reloaded, because it is sized against the runtime the
    /// process was started with, which a `SIGHUP` cannot resize.
    resolver: crate::net::ResolverBudget,
    /// The target addresses that recently did not answer a connect attempt,
    /// which every connection's TCP tunnels try after a target's others.
    ///
    /// Server-wide because what it records is this host's route to an
    /// address, and a client spreads its requests over many connections
    /// (D134). Built at bind time and never reloaded: no configuration key
    /// shapes it.
    slow_addresses: Arc<crate::tunnel::SlowAddresses>,
    /// The host names the SNI gate admits, shared with the socket wrapper.
    ///
    /// Held here so [`Server::reload_handle`] can hand it on: the gate lives
    /// under the endpoint, on a socket that a reload cannot rebind, so the list
    /// is the only part of it a `SIGHUP` can move (D106).
    expected: Expected,
    /// Orders a reload against the drain; see [`ConfigSwap`].
    swap: ConfigSwap,
    /// Fires the graceful shutdown. Handed to whoever watches for signals.
    trigger: Trigger,
    /// The other end of the same latch, cloned into every connection.
    shutdown: Shutdown,
    /// The `[server] listen` this endpoint was bound with.
    ///
    /// Kept beside the endpoint rather than read back off it, because the two
    /// are not the same answer: `local_addr()` reports the port the kernel
    /// chose, so a configured `:0` would never compare equal to itself. It is
    /// the *configured* address a reload has to be judged against, and it
    /// cannot come from the live configuration either. A reload swaps that
    /// whole value in, so the second reload naming a new address would find
    /// the first one's already there and say nothing.
    listen: SocketAddr,
    /// The ECH keys the server was bound with, for the startup line. A reload
    /// reports its own in the reload line.
    ech: Option<Arc<crate::tls::EchKeySet>>,
    /// The `[server] obfuscation_key` the socket was built with, for the
    /// startup line and for the reload, which cannot change it.
    obfuscation: Option<crate::config::ObfuscationKey>,
    /// What that key expands into, shared with the socket's layer, for
    /// [`Server::admitted_by_obfuscation`].
    obfuscation_keys: Option<Arc<obfuscation::Keys>>,
}

impl Server {
    /// Binds the UDP socket and prepares the QUIC server configuration.
    ///
    /// `quinn::Endpoint::server` is expanded by hand here, because the socket has
    /// to be reachable between the bind and the endpoint: quinn's own helper is a
    /// bare `std::net::UdpSocket::bind` and never touches `SO_RCVBUF`/`SO_SNDBUF`,
    /// so the socket would keep the kernel's default (D56; see
    /// [`crate::config::DEFAULT_SOCKET_RECV_BUFFER`]). Everything passed to
    /// [`quinn::Endpoint::new_with_abstract_socket`] below is what the helper
    /// passes internally, and none of it may be dropped. The one difference is
    /// the endpoint configuration, which is quinn's default with the connection
    /// ID generator of `cid`, so that the endpoint never sends a Stateless
    /// Reset.
    ///
    /// The second reason for expanding it is [`Gate`], which wraps the socket
    /// the runtime hands back so that a datagram quinn would *answer* can be
    /// refused before quinn sees it (D106). The wrapper is installed whether or
    /// not `[security] expected_sni` is set, because the list is reloadable and
    /// the socket is not: with an empty list every datagram passes through
    /// untouched, and a `SIGHUP` can then turn the gate on without a restart.
    ///
    /// With `[server] obfuscation_key`, the layer of `obfuscation` sits
    /// between the runtime's socket and the gate, and the endpoint's
    /// connection ID generator is keyed with the value that layer tells the
    /// server's own connection IDs by. Without the key neither is built.
    pub fn bind(config: Arc<Config>) -> Result<Self> {
        let (quic_config, ech, policy) = server_config(&config)?;
        // The other copy, the one every accept runs a connection on. Taken here
        // so the slot and the endpoint start on the same generation, which is
        // the invariant `reload` then maintains. `quinn::ServerConfig` is a set
        // of `Arc`s, so this is a few reference counts and the two copies share
        // the transport parameters, the certificate and the token key.
        let live = Arc::new(Live {
            generation: Arc::new(tunnel::Generation::new(config.clone())),
            quic: Arc::new(quic_config.clone()),
        });

        let socket = std::net::UdpSocket::bind(config.server.listen)
            .with_context(|| format!("failed to bind UDP socket {}", config.server.listen))?;

        let socket_buffers = SocketBuffers::request(&socket, &config.limits);

        let runtime = quicapi::default_runtime()
            .ok_or_else(|| anyhow!("no async runtime is available for the QUIC endpoint"))?;
        let socket = runtime
            .wrap_udp_socket(socket)
            .context("failed to hand the UDP socket to the async runtime")?;

        // The mask sits under the gate, so the gate judges unmasked
        // datagrams. Without the key there is no layer.
        let obfuscation = config.server.obfuscation_key.clone();
        let obfuscation_keys = obfuscation
            .as_ref()
            .map(|key| Arc::new(obfuscation::Keys::new(key)));
        let (socket, own_cids): (Arc<dyn quicapi::AsyncUdpSocket>, _) = match &obfuscation_keys {
            None => (socket, None),
            Some(keys) => {
                let (masked, own_cids) = obfuscation::Obfuscated::server(socket, keys.clone())?;
                (Arc::new(masked), Some(own_cids))
            }
        };

        let expected = Expected::new(policy);
        let socket = Arc::new(Gate::new(socket, expected.clone()));

        // quinn's default endpoint configuration, with the one change that
        // the endpoint never sends a Stateless Reset; `cid` says why and how.
        let endpoint = quicapi::Endpoint::new_with_abstract_socket(
            cid::endpoint_config(own_cids),
            Some(quic_config),
            socket,
            runtime,
        )
        .context("failed to build the QUIC endpoint over the gated socket")?;

        warn_if_fd_budget_is_tight(&config.limits);

        let (trigger, shutdown) = shutdown::channel();

        // Sized from the same number `main` sized the blocking pool from,
        // before the configuration moves into its lock.
        let resolver = crate::net::ResolverBudget::new(config.limits.max_connections);

        Ok(Self {
            endpoint,
            socket_buffers,
            requested_buffers: RequestedBuffers {
                recv: config.limits.socket_recv_buffer,
                send: config.limits.socket_send_buffer,
            },
            listen: config.server.listen,
            ech,
            obfuscation,
            obfuscation_keys,
            live: Arc::new(RwLock::new(live)),
            roster: Roster::new(),
            resolver,
            slow_addresses: Arc::default(),
            expected,
            swap: ConfigSwap::new(),
            trigger,
            shutdown,
        })
    }

    /// A handle that starts the graceful shutdown.
    ///
    /// The binary hands this to its signal handler; tests fire it directly.
    pub fn shutdown_trigger(&self) -> Trigger {
        self.trigger.clone()
    }

    /// The `server.shutdown_grace` in force now, which a reload may have moved.
    ///
    /// Read from the live configuration rather than from a copy taken at bind,
    /// because `server.shutdown_grace` is a reloadable key: `Server::drain`
    /// bounds the drain with the value in force when the drain starts.
    pub fn shutdown_grace(&self) -> Duration {
        self.config().server.shutdown_grace()
    }

    /// A handle that replaces the running configuration.
    ///
    /// The binary hands this to its `SIGHUP` handler; tests call it directly.
    pub fn reload_handle(&self) -> ReloadHandle {
        ReloadHandle {
            endpoint: self.endpoint.clone(),
            live: self.live.clone(),
            shutdown: self.shutdown.clone(),
            expected: self.expected.clone(),
            swap: self.swap.clone(),
            requested_buffers: self.requested_buffers,
            listen: self.listen,
            obfuscation: self.obfuscation.clone(),
        }
    }

    /// A snapshot of the generation currently in force.
    fn live(&self) -> Arc<Live> {
        // Poisoning would mean a panic while swapping the generation; the value
        // itself is an immutable `Arc`, so it cannot be observed half-written.
        self.live
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// A snapshot of the configuration currently in force.
    fn config(&self) -> Arc<Config> {
        self.live().generation.config.clone()
    }

    /// The address the endpoint is actually bound to.
    ///
    /// Useful when the configured port is 0.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.endpoint
            .local_addr()
            .context("failed to read the local address of the QUIC endpoint")
    }

    /// A reader of how many connections the endpoint still holds, for the
    /// tests.
    ///
    /// This is quinn's `Endpoint::open_connections`: a connection counts from
    /// its first packet until quinn has drained it and removed its connection
    /// IDs from the endpoint's index. So a count of zero says that a packet of
    /// a finished connection no longer reaches it. The reader holds a clone of
    /// the endpoint, so it can be taken before the server moves into its task.
    /// Nothing in the crate calls it.
    #[doc(hidden)]
    pub fn open_connections(&self) -> impl Fn() -> usize + Send + Sync + 'static {
        let endpoint = self.endpoint.clone();
        move || endpoint.open_connections()
    }

    /// Accepts connections until the endpoint closes or shutdown is triggered,
    /// and says which of the two ended it.
    ///
    /// Each connection is handled in its own task, so a failure only ever affects
    /// that connection. The tasks are tracked in a `JoinSet` rather than detached,
    /// because the shutdown path needs to know when they are finished, and
    /// because dropping the set is what cuts off anything still running once
    /// the grace period is over.
    pub async fn run(&self) -> Stopped {
        let config = self.config();
        info!(
            log_id = "77jqt7xj",
            // The binary's own version, so a journal read after an upgrade
            // says which build produced the lines that follow without having
            // to be matched against the deploy log or a checksum.
            version = env!("CARGO_PKG_VERSION"),
            listen = %config.server.listen,
            alpn = ?config.server.alpn,
            // Empty when the SNI gate is off, which is the shipped default
            // (D106).
            expected_sni = ?config.security.expected_sni,
            grace_secs = config.server.shutdown_grace,
            // The kernel's numbers, not the configured ones: these are what
            // `ss -uanpm` prints as `rb` and `tb`, so a log line and an `ss`
            // reading can be put side by side. Absent when the kernel would not
            // say, which is why they are `Option`s rather than a sentinel.
            so_rcvbuf = self.socket_buffers.recv,
            so_sndbuf = self.socket_buffers.send,
            // Whether ECH is on, under which config_id and public name, and
            // the config_id of the previous key a rotation still accepts.
            // Nothing secret: each is in the ECHConfigList a client holds and
            // in every ClientHello it sends. The public name passed the key
            // file's LDH check, so `Display` is safe.
            ech = self.ech.is_some(),
            ech_config_id = %crate::logfmt::or_dash(self.ech.as_ref().map(|e| e.current().config_id())),
            ech_previous_config_id = %crate::logfmt::or_dash(
                self.ech.as_ref().and_then(|e| e.previous()).map(|e| e.config_id())
            ),
            ech_public_name = %crate::logfmt::or_dash(self.ech.as_ref().map(|e| e.current().public_name())),
            // Whether the gate drops every handshake without ECH (D115).
            require_ech = config.security.require_ech,
            // Whether the datagrams of `bauta` are masked (`obfuscation`).
            obfuscation = self.obfuscation.is_some(),
            "accepting QUIC connections"
        );

        let mut shutdown = self.shutdown.clone();
        let mut connections = JoinSet::new();

        loop {
            // Reap eagerly rather than only in the select below: with `biased`
            // ordering a steady stream of new connections would starve that
            // branch, and finished tasks would pile up in the set for as long as
            // the stream lasted. The cap does not depend on this (it is decided
            // against the roster, in [`Self::admit`]), so what is at stake is
            // the memory of the join handles and the length of the walk `drain`
            // does at shutdown.
            while connections.try_join_next().is_some() {}

            tokio::select! {
                // Shutdown wins any tie: no point starting work that is about to
                // be torn down.
                biased;

                () = shutdown.fired() => break,

                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        // The endpoint stopped without the trigger; see
                        // `Stopped::EndpointLost` for how.
                        break;
                    };

                    let Some(incoming) = self.admit(incoming) else {
                        continue;
                    };

                    connections.spawn(self.serve(incoming));
                }

                // Cancel-safe, so losing this race costs nothing; the eager drain
                // above is what actually keeps the set trimmed.
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }

        if shutdown.is_fired() {
            self.drain(&mut connections).await;
            Stopped::Shutdown
        } else {
            Stopped::EndpointLost
        }
    }

    /// Decides whether an arriving connection may have a slot, and answers
    /// it itself when it may not.
    ///
    /// `Some` is a connection the accept loop should go on and serve. `None`
    /// means this arrival has already been dealt with (asked for a Retry, or
    /// refused), and there is nothing left for the caller to do with it.
    ///
    /// Below the cap this is a configuration read and a length read and
    /// nothing else: every branch past the first belongs to a full server.
    fn admit(&self, incoming: quicapi::Incoming) -> Option<quicapi::Incoming> {
        // Read per accepted connection rather than snapshotted before the
        // loop: `docs/deployment.md#reloading` promises a reload applies to
        // connections accepted from then on, and lowering this cap during an
        // incident is exactly the sort of thing that promise is for. Read
        // under the slot's read lock, which clones nothing, because a flood
        // takes this path once per arrival.
        let max_connections = self
            .live
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .generation
            .config
            .limits
            .max_connections;

        // Zero is no cap at all, so nothing below is measured and the roster is
        // not even asked for its length.
        if max_connections == 0 {
            return Some(incoming);
        }
        // The roster counts in `usize`. A `u32` always fits on the supported
        // targets, so the saturation is never reached.
        let ceiling = usize::try_from(max_connections).unwrap_or(usize::MAX);

        // The roster rather than the `JoinSet`: a slot is entered before the
        // QUIC handshake starts and given up by a guard, so the roster counts
        // exactly the connections that hold one. The set is kept for draining,
        // and its length *leads* the roster rather than trailing it. A task
        // that has finished but not been reaped has already dropped its
        // registration, and an evicted one leaves the roster before its task
        // ends, so the set holds everything the roster does and sometimes
        // more.
        let live = self.roster.len();
        if live < ceiling {
            return Some(incoming);
        }

        // Taking somebody else's slot is a privilege, and a source address
        // that has proved nothing does not have it; [`retry_or_refuse`] says
        // why. A first datagram the obfuscation layer admitted has proved what
        // a Retry would; [`Self::admitted_by_obfuscation`] says why.
        if !incoming.remote_address_validated() && !self.admitted_by_obfuscation(&incoming) {
            retry_or_refuse(incoming, live, max_connections);
            return None;
        }

        // Read before `refuse()` consumes the `Incoming`, so the lines below
        // can still name the peer.
        let remote = incoming.remote_address();

        // Evict the oldest connections that have never authenticated;
        // [`Roster::evict_until_below`] says why it loops.
        let (victims, remaining) = self.roster.evict_until_below(ceiling);
        for victim in victims {
            // DEBUG: once per arrival during a flood. The victim's own closing
            // line is INFO.
            debug!(
                evicted = %victim,
                %remote,
                max_connections,
                "the server is full: evicting the oldest connection that has \
                 not authenticated"
            );
        }

        // Still full, so every live connection has authenticated and there is
        // nothing to take a slot from. Refused at the QUIC layer: the peer is
        // told immediately instead of timing out, and nothing per-connection
        // is built on our side. Logged at DEBUG because a flood is exactly
        // when this fires.
        if remaining >= ceiling {
            debug!(
                %remote,
                live = remaining,
                max_connections,
                "refusing a connection: the server is at its connection limit"
            );
            incoming.refuse();
            return None;
        }
        Some(incoming)
    }

    /// Whether `incoming` starts with a first datagram of `bauta`, which a
    /// full server treats as coming from a validated address.
    ///
    /// The obfuscation layer admitted that datagram as fresh, from a holder
    /// of the key, and once (`obfuscation`), which is what a Retry would
    /// establish. A Retry would also add a packet the layer cannot judge:
    /// `bauta`'s next Initial would be addressed to a connection ID the server
    /// made, which the layer does not judge, so a replay of it would draw an
    /// answer. The original Destination Connection ID tells such an arrival,
    /// because only a holder of the key can write one whose tag verifies.
    /// Without `[server] obfuscation_key` this is always false.
    fn admitted_by_obfuscation(&self, incoming: &quicapi::Incoming) -> bool {
        self.obfuscation_keys
            .as_ref()
            .is_some_and(|keys| keys.is_first_id(&incoming.orig_dst_cid()))
    }

    /// The generation one new connection runs on, and the handshake that runs
    /// it, from one read of [`Live`], so the pair cannot straddle a `SIGHUP`
    /// (D22).
    ///
    /// The quinn half is handed to `Incoming::accept_with` rather than left to
    /// quinn, because quinn would otherwise use the copy quinn-proto 0.11.x
    /// took from the endpoint when this connection's first Initial arrived,
    /// which a `SIGHUP` in between makes a generation old: `Incoming::accept()`
    /// passes no configuration, and `proto::Endpoint::accept` then falls back
    /// to `incoming_buffer.server_config` (`src/endpoint.rs`,
    /// `Endpoint::accept`, `server_config.unwrap_or_else(..)`).
    ///
    /// Synchronous and lock-free apart from the slot's read lock:
    /// `Incoming::accept_with` answers the client's Initial before it returns,
    /// which [`Self::serve`] depends on. Generic over [`AcceptWith`] so a test
    /// can read back what the accept was handed with no peer on the other end.
    fn accept_on_one_generation<I: AcceptWith>(
        &self,
        incoming: I,
    ) -> (Arc<tunnel::Generation>, I::Accepted) {
        let live = self.live();
        (
            live.generation.clone(),
            incoming.accept_with(live.quic.clone()),
        )
    }

    /// Runs one accepted connection to completion.
    ///
    /// Split out of the accept loop so it can be a `'static` future for the
    /// `JoinSet`: everything it needs is cloned up front.
    ///
    /// # The handshake deadline
    ///
    /// The `max_connections` slot is taken by the roster registration below,
    /// before the QUIC and TLS handshake this starts with has happened. So the
    /// cap counts handshakes in progress as well as connections, and something
    /// has to bound the first of those. quinn has no handshake-specific timer: its idle
    /// timeout is reset by any authenticated packet in any packet number space,
    /// so a peer that sends an Initial-space PING every `max_idle_timeout` and
    /// never completes the handshake holds a slot for as long as it likes, and
    /// makes this endpoint retransmit its handshake flight on every PTO
    /// meanwhile. `Connection::handshake`'s deadline does not help either: it
    /// starts one layer later, once there is a connection at all.
    ///
    /// One idle timeout bounds it, for the same reason it bounds the HTTP/3
    /// handshake: a peer that cannot finish a handshake in the time it is
    /// allowed to say nothing at all is not going to finish it. Dropping the
    /// future ends the connection and frees the slot with it.
    ///
    /// The drop is not a refusal: by then quinn has answered the Initial
    /// ([`Self::accept_on_one_generation`]), so dropping the `Connecting` sends
    /// CONNECTION_CLOSE with APPLICATION_ERROR and an empty reason (RFC 9000
    /// §10.2.3), not CONNECTION_REFUSED.
    ///
    /// # Eviction
    ///
    /// The same drop is what an eviction uses. A connection that has never
    /// authenticated may have its slot taken by a newcomer once the server is
    /// full ([`Roster`]), and the signal reaches it here: whichever stage it is
    /// in, its work is dropped. Before the handshake completes that is the
    /// `Connecting` close described above; after it, dropping `conn::handle`'s
    /// future drops the HTTP/3 connection, whose own `Drop` closes the QUIC
    /// connection with H3_NO_ERROR. Nothing went wrong; the slot was owed to
    /// somebody else.
    fn serve(&self, incoming: quicapi::Incoming) -> impl std::future::Future<Output = ()> + use<> {
        let remote = incoming.remote_address();

        // Snapshotted per connection, not read live: a reload changes what new
        // connections get, while a connection already running keeps the
        // credentials and policy it started with for its whole life. Anything else
        // would mean a tunnel's rules changing under it mid-transfer.
        let (generation, accepted) = self.accept_on_one_generation(incoming);

        let shutdown = self.shutdown.clone();
        let resolver = self.resolver.per_connection();
        let slow_addresses = self.slow_addresses.clone();

        let handshake_deadline = generation.config.limits.max_idle_timeout();

        // Entered here rather than inside the future: the accept loop decides
        // on the roster's length, and a slot that only appeared when the task
        // was first polled would let a burst of accepts all pass the same
        // check and overshoot the cap.
        let authenticated = AuthGate::closed();
        let (evicted, registration) = self.roster.register(remote, authenticated.clone());

        async move {
            // Held for the whole connection: dropping it takes the slot off the
            // roster, however this task ends.
            let _registration = registration;

            // Created here rather than inside the connection so they survive
            // it: `conn::handle` hands them to the requests and to the HTTP/3
            // datagram router, and they are read below, once, after the
            // connection is over.
            let counts = conn::Counts::default();

            // Set once the handshake completes: the closing line reads the path
            // from it, and its absence marks an eviction during the handshake.
            // `remote_now` differing from `remote` is the only trace of a
            // migration.
            let mut established: Option<(SocketAddr, quicapi::Connection)> = None;

            // One wait on the eviction for the whole connection, handshake and
            // all. `select!` drops the connection's future before it runs the
            // eviction arm, so the borrow of `established` has ended there.
            let closed = tokio::select! {
                // The newcomer that took this slot is already being served; all
                // that is left here is to stop. Before the handshake completes,
                // dropping the half-built connection ends it with the
                // `CONNECTION_CLOSE(APPLICATION_ERROR)` this function's
                // documentation describes. After it, the close is graded with
                // the idle endings rather than as an error, because nothing
                // about this connection failed.
                () = evicted.notified() => Some(Ok(CloseReason::Evicted)),

                closed = async {
                    let (peer, quic) = establish(accepted, handshake_deadline, remote).await?;
                    established = Some((peer, quic.clone()));

                    let handled = conn::handle(
                        quic,
                        generation,
                        shutdown,
                        resolver,
                        slow_addresses,
                        counts.clone(),
                        authenticated,
                    )
                    .await;
                    Some(match handled {
                        // The accept loop ended on its own terms: the GOAWAY
                        // drain completed.
                        Ok(()) => Ok(CloseReason::Drained),
                        Err(error) => graded(error),
                    })
                } => closed,
            };

            // `None` is a handshake that failed or lapsed, already logged where
            // it was decided.
            let Some(closed) = closed else { return };
            match established {
                // Only an eviction ends a connection before its handshake has
                // completed. DEBUG rather than the INFO the established case
                // gets: there is no connection yet, so there is nothing to
                // report about one.
                None => debug!(
                    %remote,
                    "evicted before its QUIC handshake completed: the server is full"
                ),
                Some((remote, rtt_probe)) => log_connection_closed(
                    remote,
                    &rtt_probe,
                    closed,
                    counts.tunnels.load(Ordering::Relaxed),
                    counts.failed_setups.read(),
                    counts.dropped_datagrams.load(Ordering::Relaxed),
                ),
            }
        }
    }

    /// Winds the endpoint down: no new connections, then a bounded wait, then
    /// close regardless.
    ///
    /// The GOAWAY frames are not sent from here. Every connection watches the
    /// same signal and sends its own, so a connection starts draining the
    /// instant the signal fires rather than waiting to be told.
    async fn drain(&self, connections: &mut JoinSet<()>) {
        // Stop new handshakes at the source. Packets for existing connections are
        // unaffected. A client that arrives now hears nothing and gives up at
        // its own handshake timeout: the gate is closed first, so the Stateless
        // Reset quinn would send an Initial once the server configuration is
        // gone is never drawn (D106). The order of the two calls is
        // load-bearing and `Expected::close` says why.
        //
        // Under the swap, because the latch this drain runs on is read by
        // `ReloadHandle::reload` as a plain predicate: without it a reload that
        // had already passed that read would install a server configuration
        // after this line and re-open the listener for the whole grace period.
        // Dropped explicitly and at once: it is a `std::sync::Mutex` guard and
        // the wait below is an await, so it must not still be alive there.
        let swapping = self.swap.hold();
        self.expected.close();
        self.endpoint.set_server_config(None);
        drop(swapping);

        let grace = self.shutdown_grace();
        info!(
            log_id = "7x7xt92f",
            open_connections = self.endpoint.open_connections(),
            grace_secs = grace.as_secs(),
            "shutting down: no new connections, letting existing tunnels finish"
        );

        let drained = tokio::time::timeout(grace, async {
            while connections.join_next().await.is_some() {}
        })
        .await
        .is_ok();

        if drained {
            info!(
                log_id = "85kda9tt",
                "every connection finished within the grace period"
            );
        } else {
            warn!(
                log_id = "89143be4",
                open_connections = self.endpoint.open_connections(),
                grace_secs = grace.as_secs(),
                "grace period expired, closing the remaining connections"
            );
        }

        // Unconditional: a tunnel that never ends must not keep the process alive.
        // `Endpoint::close` tells every peer why, rather than going silent and
        // leaving them to time out.
        self.endpoint
            .close(VarInt::from_u32(0), b"server shutting down");

        // Give the CONNECTION_CLOSE frames a moment to leave the socket. Bounded,
        // because this is the last thing standing between us and exiting.
        let _ =
            tokio::time::timeout(shutdown::CLOSE_FLUSH_TIMEOUT, self.endpoint.wait_idle()).await;
    }
}

/// Unmasks `datagram` in place as `bauta` and the server unmask what they
/// receive under `key` (`obfuscation`), for the tests that read the wire
/// between them. Nothing in the crate calls it.
#[doc(hidden)]
pub fn unmask(key: &crate::config::ObfuscationKey, datagram: &mut [u8]) {
    obfuscation::Keys::new(key).unmask(datagram);
}

/// A QUIC client endpoint for a server at `server`, or for a server named by
/// a host name when it is `None`, with the client's transport parameters and
/// `tls`, whose packets `datapath` carries.
///
/// It starts on a [`client_socket`] of `server`'s family, IPv4 for a name, on
/// no interface. It has no SNI gate, which is the server's. Without
/// `obfuscation` the endpoint configuration is quinn's default: the reason the
/// server's differs is the server's (`cid`). With it, every socket under the
/// endpoint is masked, the configuration is the one
/// `obfuscation::Keys::client_endpoint_config` gives, and the connection ID of
/// a first Initial is the one `obfuscation::Keys::first_ids` makes.
pub(crate) fn client_endpoint(
    server: Option<SocketAddr>,
    mut tls: quicapi::ClientConfig,
    datapath: Datapath,
    obfuscation: Option<&crate::config::ObfuscationKey>,
) -> Result<ClientEndpoint> {
    let bound = Binding {
        ipv6: server.is_some_and(|server| server.is_ipv6()),
        interface: None,
    };
    let sockets = ClientSockets::new(obfuscation.map(|key| Arc::new(obfuscation::Keys::new(key))))?;
    let config = sockets.keys.as_deref().map_or_else(
        quicapi::EndpointConfig::default,
        obfuscation::Keys::client_endpoint_config,
    );
    let socket = sockets.wrap_std(client_socket(bound.ipv6, bound.interface)?)?;
    let mut endpoint =
        quicapi::Endpoint::new_with_abstract_socket(config, None, socket, sockets.runtime.clone())
            .context("failed to build the client's QUIC endpoint")?;
    tls.transport_config(Arc::new(transport::client_transport_config()?));
    if let Some(keys) = &sockets.keys {
        tls.initial_dst_cid_provider(keys.first_ids());
    }
    endpoint.set_default_client_config(tls);
    let carrier = match datapath {
        Datapath::Socket => Carrier::Socket(std::sync::Mutex::new(bound)),
        #[cfg(target_os = "macos")]
        Datapath::NetworkFramework => Carrier::Flows(
            nw::Flows::new(&endpoint, &sockets, server)
                .context("failed to open the client's first Network.framework flow")?,
        ),
        #[cfg(not(target_os = "macos"))]
        Datapath::NetworkFramework => anyhow::bail!("the Network.framework datapath needs macOS"),
    };
    Ok(ClientEndpoint {
        endpoint,
        sockets,
        carrier,
    })
}

/// The one place that puts a socket under the client's endpoint, masked by
/// `obfuscation` when `[server] obfuscation_key` is set, and as it is
/// otherwise.
///
/// Every socket the endpoint takes comes through it: the first one, the new
/// socket of a retarget ([`rebind_socket`]), each Network.framework flow and
/// the socket of the fallback (`nw`). Without the key it changes nothing that
/// quinn would do: `Endpoint::new` and `Endpoint::rebind` are
/// `runtime.wrap_udp_socket` followed by `new_with_abstract_socket` and
/// `rebind_abstract` (quinn 0.11.12 `src/endpoint.rs`), and this is the same
/// runtime the endpoint runs on.
#[derive(Clone)]
pub(crate) struct ClientSockets {
    runtime: Arc<dyn quicapi::Runtime>,
    keys: Option<Arc<obfuscation::Keys>>,
}

impl ClientSockets {
    /// On quinn's runtime, masking under `keys` if there are any.
    fn new(keys: Option<Arc<obfuscation::Keys>>) -> Result<Self> {
        let runtime = quicapi::default_runtime()
            .ok_or_else(|| anyhow!("no async runtime is available for the QUIC endpoint"))?;
        Ok(Self { runtime, keys })
    }

    /// `socket`, masked if the client masks.
    fn wrap(&self, socket: Arc<dyn quicapi::AsyncUdpSocket>) -> Arc<dyn quicapi::AsyncUdpSocket> {
        match &self.keys {
            None => socket,
            Some(keys) => Arc::new(obfuscation::Obfuscated::client(socket, keys.clone())),
        }
    }

    /// A std `socket` on the runtime, masked if the client masks.
    fn wrap_std(
        &self,
        socket: std::net::UdpSocket,
    ) -> std::io::Result<Arc<dyn quicapi::AsyncUdpSocket>> {
        Ok(self.wrap(self.runtime.wrap_udp_socket(socket)?))
    }
}

/// What carries a client endpoint's packets, as `[server] datapath` names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Datapath {
    /// Network.framework flows (`nw.rs`), on macOS only, and its default.
    #[cfg_attr(target_os = "macos", default)]
    NetworkFramework,
    /// A plain UDP socket, the default everywhere else.
    #[cfg_attr(not(target_os = "macos"), default)]
    Socket,
}

/// As the configuration names it.
impl fmt::Display for Datapath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NetworkFramework => "network-framework",
            Self::Socket => "socket",
        })
    }
}

/// Where the client endpoint's packets go: the server's address, and the
/// interface they are held to, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) remote: SocketAddr,
    pub(crate) interface: Option<NonZeroU32>,
}

/// The client's endpoint, and the one owner of what carries its packets.
pub(crate) struct ClientEndpoint {
    endpoint: quicapi::Endpoint,
    sockets: ClientSockets,
    carrier: Carrier,
}

/// What carries a client endpoint's packets, as built.
enum Carrier {
    /// A plain UDP socket, bound as this says.
    Socket(std::sync::Mutex<Binding>),
    /// Network.framework flows (`nw.rs`).
    #[cfg(target_os = "macos")]
    Flows(nw::Flows),
}

impl ClientEndpoint {
    /// Has the endpoint's packets go to `target` from now on. The link calls
    /// it before each connect to a server named by a host name.
    ///
    /// A plain socket is replaced when `target` has another family or
    /// interface, and a Network.framework flow when it has another address or
    /// interface; quinn moves the open connections to the replacement.
    pub(crate) async fn retarget(&self, target: Target) -> Result<()> {
        match &self.carrier {
            Carrier::Socket(bound) => {
                let mut bound = bound.lock().unwrap_or_else(PoisonError::into_inner);
                rebind_socket(
                    &self.endpoint,
                    &self.sockets,
                    &mut bound,
                    Binding::of(target),
                )
            }
            #[cfg(target_os = "macos")]
            Carrier::Flows(flows) => flows.retarget(&self.endpoint, &self.sockets, target).await,
        }
    }

    /// What carries the endpoint's packets now: the socket after a fallback
    /// from Network.framework.
    pub(crate) fn datapath(&self) -> Datapath {
        match &self.carrier {
            Carrier::Socket(_) => Datapath::Socket,
            #[cfg(target_os = "macos")]
            Carrier::Flows(flows) => flows.datapath(),
        }
    }
}

impl std::ops::Deref for ClientEndpoint {
    type Target = quicapi::Endpoint;

    fn deref(&self) -> &quicapi::Endpoint {
        &self.endpoint
    }
}

/// The family and the interface of a plain socket.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    ipv6: bool,
    interface: Option<NonZeroU32>,
}

impl Binding {
    /// The plain socket that sends to `target`.
    fn of(target: Target) -> Self {
        Self {
            ipv6: target.remote.is_ipv6(),
            interface: target.interface,
        }
    }
}

/// Moves `endpoint` to a new [`client_socket`] bound as `wanted` says, through
/// `sockets`, unless `bound` says its socket is one already.
fn rebind_socket(
    endpoint: &quicapi::Endpoint,
    sockets: &ClientSockets,
    bound: &mut Binding,
    wanted: Binding,
) -> Result<()> {
    if *bound != wanted {
        let socket = client_socket(wanted.ipv6, wanted.interface)?;
        // `Endpoint::rebind` wraps the socket and moves the endpoint in one
        // call, and so does this, with one context for either failure.
        sockets
            .wrap_std(socket)
            .and_then(|socket| endpoint.rebind_abstract(socket))
            .context("failed to move the endpoint to the new socket")?;
        *bound = wanted;
    }
    Ok(())
}

/// A UDP socket for the client, on the wildcard address of IPv6 or of IPv4,
/// asking for the buffer sizes the server's socket asks for (D56).
///
/// With `interface`, the socket sends and receives through that interface
/// alone (`IP_BOUND_IF` or `IPV6_BOUND_IF` on macOS), whatever the routing
/// table says. An IPv6 socket takes IPv6 only.
pub(crate) fn client_socket(
    ipv6: bool,
    interface: Option<NonZeroU32>,
) -> Result<std::net::UdpSocket> {
    use socket2::{Domain, Socket, Type};

    let (domain, wildcard) = if ipv6 {
        (Domain::IPV6, std::net::Ipv6Addr::UNSPECIFIED.into())
    } else {
        (Domain::IPV4, std::net::Ipv4Addr::UNSPECIFIED.into())
    };
    let socket =
        Socket::new(domain, Type::DGRAM, None).context("failed to open the client's UDP socket")?;
    if ipv6 {
        socket
            .set_only_v6(true)
            .context("failed to make the client's UDP socket IPv6 only")?;
    }
    if interface.is_some() {
        if ipv6 {
            socket.bind_device_by_index_v6(interface)
        } else {
            socket.bind_device_by_index_v4(interface)
        }
        .context("failed to bind the client's UDP socket to its interface")?;
    }
    socket
        .bind(&SocketAddr::new(wildcard, 0).into())
        .context("failed to bind the client's UDP socket")?;
    let socket = std::net::UdpSocket::from(socket);
    SocketBuffers::request(&socket, &crate::config::Limits::default());
    Ok(socket)
}

/// The index of the network interface called `name`.
#[cfg(target_os = "macos")]
pub(crate) fn interface_index(name: &str) -> Result<NonZeroU32> {
    nix::net::if_::if_nametoindex(name)
        .ok()
        .and_then(NonZeroU32::new)
        .with_context(|| format!("this host has no network interface called {name}"))
}

/// Never called: only macOS accepts a server address that is a host name,
/// which is what an interface is looked up for.
#[cfg(not(target_os = "macos"))]
pub(crate) fn interface_index(name: &str) -> Result<NonZeroU32> {
    anyhow::bail!("looking up the network interface {name} needs macOS")
}

/// Completes one connection's QUIC handshake within `deadline`, and says so
/// in the line that opens the connection.
///
/// Returns the peer's address with the connection, or `None` for a handshake
/// that failed or lapsed, which is logged here. [`Server::serve`] says why the
/// deadline is one idle timeout.
async fn establish(
    accepted: Handshake,
    deadline: Duration,
    remote: SocketAddr,
) -> Option<(SocketAddr, quicapi::Connection)> {
    let quic = match tokio::time::timeout(deadline, accepted).await {
        Ok(Ok(quic)) => quic,
        Ok(Err(error)) => {
            // A failed handshake is routine on a public port: scanners,
            // version negotiation, stale retries.
            //
            // Through `peer_error` because a peer that closes during the
            // handshake writes the reason phrase inside this error, and
            // `Display` escapes nothing.
            debug!(
                %remote,
                error = %crate::logfmt::peer_error(error),
                "QUIC handshake failed"
            );
            return None;
        }
        // Equally routine, and logged at the same level for the same reason:
        // a flood is exactly when this fires.
        Err(_elapsed) => {
            debug!(
                %remote,
                timeout_secs = deadline.as_secs(),
                "QUIC handshake did not complete in time"
            );
            return None;
        }
    };

    let peer = peer_info(&quic);
    info!(
        log_id = "7l4svyo3",
        remote = %peer.remote,
        alpn = %crate::logfmt::or_dash(peer.alpn.as_deref()),
        server_name = %crate::logfmt::or_dash(peer.server_name.as_deref()),
        // Whether this handshake used ECH. The startup line's `ech=` says
        // whether a key is loaded.
        ech = peer.ech,
        // Every group the server accepts is post-quantum (D137), so this
        // says which one a client chose.
        group = %crate::logfmt::or_dash(peer.group),
        // At this point the estimate comes from the handshake samples alone;
        // the close logs carry the lifetime smoothed value.
        rtt_ms = quic.rtt().as_millis(),
        "connection established"
    );
    Some((peer.remote, quic))
}

/// Answers an unvalidated arrival at a full server: a Retry, or a refusal
/// when quinn cannot send one.
///
/// An unvalidated address may not evict. Otherwise one spoofed Initial per
/// datagram, from addresses that never have to receive anything, could evict
/// every connection on the roster, and every one of those datagrams would
/// start a TLS server flight, since [`Server::serve`] accepts the connection
/// eagerly. So the newcomer is asked to come back with a token instead, which
/// costs this server no crypto and no slot, and is what QUIC provides for the
/// purpose.
///
/// `live` and `max_connections` are for the log lines.
fn retry_or_refuse(incoming: quicapi::Incoming, live: usize, max_connections: u32) {
    //= https://www.rfc-editor.org/rfc/rfc9000#section-8.1
    //# A server might wish to validate the client address
    //# before starting the cryptographic handshake.  QUIC
    //# uses a token in the Initial packet to provide
    //# address validation prior to completing the
    //# handshake.  This token is delivered to the client
    //# during connection establishment with a Retry packet
    //# (see Section 8.1.2) or in a previous connection
    //# using the NEW_TOKEN frame (see Section 8.1.3).
    //
    // With quinn's `bloom` feature (on, see `Cargo.toml`) the server sends
    // two NEW_TOKEN frames per validated connection, so a returning client
    // arrives validated and evicts without a Retry. The round trip falls on
    // first contacts and on expired or foreign tokens, and only while the
    // server is full. A Retry that crosses a `SIGHUP` fails to decode,
    // because `with_crypto` draws a fresh token key per configuration (D31).

    // Read before `retry()` or `refuse()` consumes the `Incoming`, so either
    // branch can still name the peer.
    let remote = incoming.remote_address();

    let incoming = match incoming.retry() {
        Ok(()) => {
            // DEBUG for the same reason the refusal below is: a flood is
            // exactly when this fires.
            debug!(
                %remote,
                live,
                max_connections,
                "the server is full: asking an unvalidated address \
                 to prove itself before it may take a slot"
            );
            return;
        }
        // Unreachable as quinn stands: `retry` fails only when `may_retry()`
        // is false, and quinn documents `may_retry()` as true whenever the
        // address is unvalidated. Handled rather than unwrapped because the
        // fallback is the safe one either way.
        //
        //= https://www.rfc-editor.org/rfc/rfc9000#section-8.1.2
        //# In response to processing an Initial packet
        //# containing a token that was provided in a Retry
        //# packet, a server cannot send another Retry
        //# packet; it can only refuse the connection or
        //# permit it to proceed.
        Err(error) => error.into_incoming(),
    };

    debug!(
        %remote,
        live,
        max_connections,
        "refusing a connection: the server is full and this address \
         cannot be asked to validate itself"
    );
    incoming.refuse();
}

/// Why a connection ended without an error, as the closing line reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseReason {
    /// A newcomer took this connection's slot on a full roster.
    Evicted,
    /// The accept loop ended on its own terms: the GOAWAY drain completed.
    Drained,
    /// The peer went silent and the idle timeout expired.
    Idle,
    /// The peer closed the connection cleanly: an application close with code
    /// 0 or `H3_NO_ERROR`, or a transport close with `NO_ERROR`.
    PeerClosed,
}

/// How a connection that `conn::handle` ended with `error` is reported: an
/// ordinary goodbye as the [`CloseReason`] the INFO line names, anything else
/// as the error the WARN line carries.
///
/// The judgement is made on the error *value* on purpose. Asking
/// `quinn::Connection::close_reason()` afterwards cannot work: returning from
/// `conn::handle` drops the HTTP/3 connection, whose `Drop` closes the QUIC
/// connection with H3_NO_ERROR, and quinn's close path unconditionally
/// overwrites whatever reason was stored with `LocallyClosed`. An idle timeout
/// would then be logged as an error. An error value is immutable and
/// independent of drop order.
fn graded(error: h3api::ConnectionError) -> Result<CloseReason, h3api::ConnectionError> {
    use h3api::{Code, ConnectionError};
    match error {
        // The QUIC idle timeout, and nothing else. Clients that abandon a
        // connection without a CONNECTION_CLOSE, as Surge does on a network
        // switch or app exit, all end up here.
        ConnectionError::Timeout => Ok(CloseReason::Idle),

        // 0x0 is the application error code Surge actually sends when it closes
        // a connection cleanly; H3_NO_ERROR (0x100) is what RFC 9114 §8.1
        // defines for the same intent. Both mean the peer simply left. Any other
        // code is the peer reporting a problem and stays a warning.
        ConnectionError::ApplicationClose { code }
            if code.value() == 0 || code == Code::H3_NO_ERROR =>
        {
            Ok(CloseReason::PeerClosed)
        }

        // The same goodbye said at the transport level: a CONNECTION_CLOSE of
        // the QUIC layer's own type with the code RFC 9000 §20.1 defines for
        // it, "NO_ERROR (0x00): An endpoint uses this with CONNECTION_CLOSE to
        // signal that the connection is being closed abruptly in the absence
        // of any error." curl on ngtcp2 ends every connection this way. Any
        // other transport code is the peer's QUIC stack reporting a problem
        // and stays a warning.
        ConnectionError::Transport(quicapi::ConnectionError::ConnectionClosed(ref close))
            if close.error_code == quicapi::TransportErrorCode::NO_ERROR =>
        {
            Ok(CloseReason::PeerClosed)
        }

        // This endpoint closed the connection with nothing to report, which is
        // what `Connection::close_quietly` does when a peer that never
        // authenticated has gone silent for too long (D76). The peer was idle;
        // that an application timer rather than the transport's own noticed it
        // does not make it a fault.
        ConnectionError::Local(ref violation) if violation.code() == Code::H3_NO_ERROR => {
            Ok(CloseReason::Idle)
        }

        error => Err(error),
    }
}

impl CloseReason {
    /// The value of the `reason` field on log line `8ro19wv6`.
    ///
    /// Tests and operations scripts match these strings, so each one stays
    /// exactly as it is.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Evicted => "evicted",
            Self::Drained => "drained",
            Self::Idle => "idle",
            Self::PeerClosed => "peer_close",
        }
    }
}

/// The line one connection ends on: INFO with the reason it stopped, WARN with
/// the error that stopped it.
///
/// The two lines share 14 fields: 11 transport and count fields and 3
/// failed-setup counts ([`tunnel::FailedSetups`]). They differ in the value of
/// `log_id` and in `reason` against `error`, so an operator can grep one
/// journal for both. Under `bbr` the controller's readings come first, on a
/// DEBUG line of their own ([`crate::congestion::Record::log_at_close`]).
/// Each statement spells its field list out, because `it_log_lines` reads log
/// statements out of the source text and does not see through a wrapper. So a
/// field added to one list has to be added to the other by hand. `it_close_log`
/// fails unless the WARN line carries the INFO line's fields in the same order.
///
/// `closed` is graded from the error *value* rather than from
/// `Connection::close_reason()`, for the reason [`graded`] gives.
///
/// Each field is described for operators in `docs/configuration.md`.
fn log_connection_closed(
    remote: SocketAddr,
    quic: &quicapi::Connection,
    closed: Result<CloseReason, h3api::ConnectionError>,
    tunnels: u64,
    (failed_resolves, failed_connects, failed_setup_ms): (u64, u64, u64),
    dropped_datagrams: u64,
) {
    // One snapshot for every transport field below, so they all describe the
    // same instant. It is also the only read of them, so the counters cost
    // nothing while the connection runs.
    let stats = quic.stats();
    let path = stats.path;

    // The controller's record, read once as the connection ends, and written
    // before the close line at DEBUG under its own target. Only `bbr` keeps
    // one, so under `cubic` or `newreno` there is no line.
    if let Ok(controller) = quic
        .congestion_state()
        .into_any()
        .downcast::<crate::congestion::Bbr>()
    {
        controller.record().log_at_close(remote);
    }

    match closed {
        Ok(reason) => {
            info!(
                log_id = "8ro19wv6",
                remote = %remote,
                remote_now = %quic.remote_address(),
                reason = reason.as_str(),
                rtt_ms = quic.rtt().as_millis(),
                mtu = path.current_mtu,
                mtu_black_holes = path.black_holes_detected,
                tunnels,
                dropped_datagrams,
                tx_bytes = stats.udp_tx.bytes,
                rx_bytes = stats.udp_rx.bytes,
                sent_packets = path.sent_packets,
                lost_packets = path.lost_packets,
                failed_resolves,
                failed_connects,
                failed_setup_ms,
                "connection closed"
            );
        }
        Err(error) => {
            warn!(
                log_id = "9pds6tk6",
                remote = %remote,
                remote_now = %quic.remote_address(),
                %error,
                rtt_ms = quic.rtt().as_millis(),
                mtu = path.current_mtu,
                mtu_black_holes = path.black_holes_detected,
                tunnels,
                dropped_datagrams,
                tx_bytes = stats.udp_tx.bytes,
                rx_bytes = stats.udp_rx.bytes,
                sent_packets = path.sent_packets,
                lost_packets = path.lost_packets,
                failed_resolves,
                failed_connects,
                failed_setup_ms,
                "connection closed with error"
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
