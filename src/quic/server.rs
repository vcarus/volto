//! The server's endpoint: binding it, the accept loop, each connection's handshake and task, and
//! the drain at shutdown.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

use super::close::{CloseReason, cut_by_the_grace, graded, log_connection_closed};
use super::drivers;
use super::fec::Flows;
use super::reload::{Built, Live, LiveSlot, server_config};
use super::roster::Roster;
use super::socket::{SocketBuffers, warn_if_fd_budget_is_tight};
use super::status::{REFUSAL_SUMMARY_PERIOD, Refusals, StatusHandle};
use super::unauthenticated::UnauthenticatedTotal;
use super::{AuthGate, ReloadHandle, Stopped, cid, obfuscation, unbatch};
use crate::config::{Config, Limits};
use crate::conn;
use crate::gate::{Expected, Gate};
use crate::logfmt::Sampler;
use crate::quicapi::{self, VarInt};
use crate::shutdown::{self, Shutdown, Trigger};
use crate::tls::HandshakeData;
use crate::tunnel;

#[cfg(doc)]
use super::{
    UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR, UNAUTHENTICATED_RECEIVE_TOTAL,
};

/// A bound QUIC endpoint ready to accept connections.
pub struct Server {
    endpoint: quicapi::Endpoint,
    /// What the kernel granted for the endpoint socket's buffers, for the startup line. Fixed at
    /// bind time: nothing reloadable can change it.
    socket_buffers: SocketBuffers,
    /// The configuration the socket was bound with, for the startup line and for the startup-only
    /// keys a reload has to say it is ignoring.
    ///
    /// Kept apart from the live configuration, which a reload replaces whole, so that a second
    /// reload naming the same new `listen` still finds the bound one to compare with. Not read
    /// back off the endpoint either: `local_addr()` reports the port the kernel chose, so a
    /// configured `:0` would never compare equal to itself.
    bound: Arc<Config>,
    /// The configuration generation an accept runs a connection on, both halves in one value,
    /// behind the lock that also orders a reload against the drain; see [`LiveSlot`].
    live: LiveSlot,
    /// The connections being served, in accept order, and what the accept loop decides
    /// `max_connections` against; see [`Roster`].
    roster: Arc<Roster>,
    /// The blocking-pool allowance every connection's name lookups draw on.
    ///
    /// Server-wide because the pool is: what one connection may hold at once is bounded here so
    /// that a client whose targets never resolve cannot park every thread the process has and
    /// starve the rest (D90). Built at bind time and never reloaded, because it is sized against
    /// the runtime the process was started with, which a `SIGHUP` cannot resize.
    resolver: crate::net::ResolverBudget,
    /// The target addresses that recently did not answer a connect attempt, which every
    /// connection's TCP tunnels try after a target's others.
    ///
    /// Server-wide because what it records is this host's route to an address, and a client spreads
    /// its requests over many connections (D134). Built at bind time and never reloaded: no
    /// configuration key shapes it.
    slow_addresses: Arc<crate::tunnel::SlowAddresses>,
    /// The host names the SNI gate admits, shared with the socket wrapper.
    ///
    /// Held here so [`Server::reload_handle`] can hand it on: the gate lives under the endpoint, on
    /// a socket that a reload cannot rebind, so the list is the only part of it a `SIGHUP` can move
    /// (D106).
    expected: Expected,
    /// Fires the graceful shutdown. Handed to whoever watches for signals.
    trigger: Trigger,
    /// The other end of the same latch, cloned into every connection.
    shutdown: Shutdown,
    /// Set by [`Self::drain`] when the grace period ends with connections still open, just before
    /// it closes them, and read by each connection's task to grade its ending
    /// ([`cut_by_the_grace`]).
    grace_expired: Arc<AtomicBool>,
    /// The ECH keys the server was bound with, for the startup line. A reload reports its own in
    /// the reload line.
    ech: Option<Arc<crate::tls::EchKeySet>>,
    /// What the bound `[server] obfuscation_key` expands into, shared with the socket's layer, for
    /// [`Server::admitted_by_obfuscation`].
    obfuscation_keys: Option<Arc<obfuscation::Keys>>,
    /// The flows of forward error correction, shared with the socket's layer, with `[server]
    /// fec`. Taken at bind, as the layer is, so a reload cannot change it.
    fec: Option<Flows>,
    /// What every connection that has not authenticated has received, summed, for
    /// [`AuthGate::over_budget`]. Endpoint-wide and never reloaded: it bounds this process's
    /// memory, not a generation's.
    unauthenticated: UnauthenticatedTotal,
    /// Per-endpoint counters for pre-handshake and handshake refusals, shared with the socket
    /// layers and summarised periodically by [`Server::run`].
    refusals: Arc<Refusals>,
}

/// The server's socket layers over the runtime's `socket`, from the bottom up, and the key of the
/// endpoint's connection ID generator when there is a mask.
///
/// * `unbatch`, where the socket joins datagrams, so every layer over it and quinn receive one
///   datagram per buffer. What quinn keeps of one datagram then keeps no other alive.
/// * With `[server] obfuscation_key`, the mask of `obfuscation`, which tells the server's own
///   connection IDs by the key it returns, so that the endpoint's generator is built with it. With
///   `[server] fec` as well, the mask holds the layer of `fec` under it and hands it only the
///   datagrams it masked: the layer adds its trailer to a masked datagram, and the trailer masks
///   its own fields.
/// * The gate (`crate::gate`), over the mask so that it judges unmasked datagrams, which refuses a
///   datagram quinn would *answer* before quinn sees it (D106). It is built whether or not it has
///   a policy to enforce, because the policy is reloadable and the socket is not: with none every
///   datagram passes through untouched, and a `SIGHUP` can then turn the gate on without a
///   restart.
fn layered(
    socket: Arc<dyn quicapi::AsyncUdpSocket>,
    obfuscation_keys: Option<&Arc<obfuscation::Keys>>,
    fec: Option<Flows>,
    expected: Expected,
    refusals: Arc<Refusals>,
) -> Result<(Arc<dyn quicapi::AsyncUdpSocket>, Option<u64>)> {
    let socket = unbatch::unbatched(socket);
    let (gate, own_cids) = match obfuscation_keys {
        None => (Gate::new(socket, expected).with_refusals(refusals), None),
        Some(keys) => {
            let (masked, own_cids) = obfuscation::Obfuscated::server(socket, keys.clone(), fec)?;
            let masked = masked.with_refusals(refusals.clone());
            (
                Gate::with_server_socket(Arc::new(masked), expected).with_refusals(refusals),
                Some(own_cids),
            )
        }
    };
    Ok((Arc::new(gate), own_cids))
}

impl Server {
    /// Binds the UDP socket and prepares the QUIC server configuration.
    ///
    /// `quinn::Endpoint::server` is expanded by hand here, because the socket has to be reachable
    /// between the bind and the endpoint: quinn's own helper is a bare `std::net::UdpSocket::bind`
    /// and never touches `SO_RCVBUF`/`SO_SNDBUF`, so the socket would keep the kernel's default
    /// (D56; see [`crate::config::DEFAULT_SOCKET_RECV_BUFFER`]). Everything passed to
    /// [`quinn::Endpoint::new_with_abstract_socket`] below is what the helper passes internally,
    /// and none of it may be dropped. The one difference is the endpoint configuration, which is
    /// quinn's default with the connection ID generator of `cid`, so that the endpoint never sends
    /// a Stateless Reset.
    ///
    /// The second reason for expanding it is the socket layers between the runtime's socket and
    /// quinn, which `layered` builds.
    pub fn bind(config: Arc<Config>) -> Result<Self> {
        let Built { live, ech, policy } = server_config(&config)?;

        let socket = std::net::UdpSocket::bind(config.server.listen)
            .with_context(|| format!("failed to bind UDP socket {}", config.server.listen))?;

        let socket_buffers = SocketBuffers::request(&socket, &config.limits);

        let runtime = quicapi::default_runtime()
            .ok_or_else(|| anyhow!("no async runtime is available for the QUIC endpoint"))?;
        let socket = runtime
            .wrap_udp_socket(socket)
            .context("failed to hand the UDP socket to the async runtime")?;

        let obfuscation_keys = config
            .server
            .obfuscation_key
            .as_ref()
            .map(|key| Arc::new(obfuscation::Keys::new(key)));
        // Validation refuses `fec` without the key, so the layer exists only under a mask. Its
        // datagrams stay within `mtu_upper_bound` with the trailer, and a reload can only lower
        // that bound.
        let fec = obfuscation_keys
            .as_ref()
            .filter(|_| config.server.fec)
            .map(|keys| Flows::new(keys.clone(), config.limits.mtu_upper_bound().into()));
        let expected = Expected::new(policy);
        let refusals = Arc::new(Refusals::default());
        let (socket, own_cids) = layered(
            socket,
            obfuscation_keys.as_ref(),
            fec.clone(),
            expected.clone(),
            refusals.clone(),
        )?;

        // quinn's default endpoint configuration, with the one change that the endpoint never sends
        // a Stateless Reset; `cid` says why and how. The endpoint and the slot start on the same
        // generation, which is the invariant `reload` then maintains.
        //
        // quinn's runtime, which also keeps the task of each accepted connection's driver, so that
        // `serve` can end quinn's state of a connection that never authenticated; `drivers` says
        // why.
        let endpoint = quicapi::Endpoint::new_with_abstract_socket(
            cid::endpoint_config(own_cids),
            Some((*live.quic).clone()),
            socket,
            Arc::new(drivers::Runtime::new(runtime)),
        )
        .context("failed to build the QUIC endpoint over the gated socket")?;

        warn_if_fd_budget_is_tight(&config.limits);

        let (trigger, shutdown) = shutdown::channel();

        // Sized from the same number `main` sized the blocking pool from.
        let resolver = crate::net::ResolverBudget::new(config.limits.max_connections);

        Ok(Self {
            endpoint,
            socket_buffers,
            bound: config,
            ech,
            obfuscation_keys,
            fec,
            live: LiveSlot::new(live),
            roster: Arc::new(Roster::new()),
            resolver,
            slow_addresses: Arc::default(),
            expected,
            trigger,
            shutdown,
            grace_expired: Arc::default(),
            unauthenticated: UnauthenticatedTotal::default(),
            refusals,
        })
    }

    /// Reads and judges every file [`Server::bind`] reads, by the same code, and binds nothing.
    ///
    /// These are the certificates, the keys and the ECH key files that `config` names; `bind`
    /// builds its TLS and QUIC configuration from them before it binds the socket. The binary
    /// calls this for its second reading of a start's files, after a start refused one of them,
    /// while another process may already hold the address `bind` would take.
    pub fn read_files(config: &Arc<Config>) -> Result<()> {
        server_config(config).map(drop)
    }

    /// A handle that starts the graceful shutdown.
    ///
    /// The binary hands this to its signal handler; tests fire it directly.
    pub fn shutdown_trigger(&self) -> Trigger {
        self.trigger.clone()
    }

    /// The `server.shutdown_grace` in force now, which a reload may have moved.
    ///
    /// Read from the live configuration rather than from a copy taken at bind, because
    /// `server.shutdown_grace` is a reloadable key: `Server::drain` bounds the drain with the value
    /// in force when the drain starts.
    fn shutdown_grace(&self) -> Duration {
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
            bound: self.bound.clone(),
            fec: self.fec.clone(),
        }
    }

    /// A handle that logs a live status snapshot of this endpoint on demand.
    ///
    /// The binary hands this to its `SIGUSR1` handler; tests call it directly.
    pub fn status_handle(&self) -> StatusHandle {
        StatusHandle::new(
            self.endpoint.clone(),
            self.roster.clone(),
            self.unauthenticated.clone(),
            self.fec.clone(),
            self.refusals.clone(),
        )
    }

    /// A snapshot of the generation currently in force.
    fn live(&self) -> Arc<Live> {
        self.live.hold().clone()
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

    /// A reader of how many connections the endpoint still holds.
    ///
    /// This is quinn's `Endpoint::open_connections`: a connection counts from its first packet
    /// until quinn has drained it and removed its connection IDs from the endpoint's index. So a
    /// count of zero says that a packet of a finished connection no longer reaches it. The reader
    /// holds a clone of the endpoint, so it can be taken before the server moves into its task.
    /// The tests read the count. The binary's watchdog keep-alive calls it for the endpoint's lock,
    /// which the read takes (`volto::systemd::with_keep_alive`).
    #[doc(hidden)]
    pub fn open_connections(&self) -> impl Fn() -> usize + Send + Sync + 'static {
        let endpoint = self.endpoint.clone();
        move || endpoint.open_connections()
    }

    /// Accepts connections until the endpoint closes or shutdown is triggered, and says which of
    /// the two ended it.
    ///
    /// Each connection is handled in its own task, so a failure only ever affects that connection.
    /// The tasks are tracked in a `JoinSet` rather than detached, because the shutdown path needs
    /// to know when they are finished, and because dropping the set is what cuts off anything still
    /// running once the grace period is over.
    pub async fn run(&self) -> Stopped {
        let config = self.config();
        info!(
            log_id = "77jqt7xj",
            // The binary's own version, so a journal read after an upgrade says which build
            // produced the lines that follow without having to be matched against the deploy log or
            // a checksum.
            version = env!("CARGO_PKG_VERSION"),
            // The address the socket was bound with. A reload before this line may have put another
            // `listen` in the live configuration, which the socket does not follow.
            listen = %self.bound.server.listen,
            alpn = ?config.server.alpn,
            // Empty when the SNI gate is off, which is the shipped default (D106).
            expected_sni = ?config.security.expected_sni,
            grace_secs = config.server.shutdown_grace,
            // The kernel's numbers, not the configured ones: these are what `ss -uanpm` prints as
            // `rb` and `tb`, so a log line and an `ss` reading can be put side by side. Absent when
            // the kernel would not say, which is why they are `Option`s rather than a sentinel.
            so_rcvbuf = self.socket_buffers.recv,
            so_sndbuf = self.socket_buffers.send,
            // The chains in force, as the reload line names them: a start is how a deploy loads the
            // second chain, and only a client that pins it would otherwise show that it is there.
            cert = %config.server.cert.display(),
            ml_dsa_cert = %crate::logfmt::or_dash(
                config.server.ml_dsa_cert.as_deref().map(std::path::Path::display)
            ),
            // Whether ECH is on, under which config_id and public name, and the config_id of the
            // previous key a rotation still accepts. Nothing secret: each is in the ECHConfigList a
            // client holds and in every ClientHello it sends. The public name passed the key file's
            // LDH check, so `Display` is safe.
            ech = self.ech.is_some(),
            ech_config_id = %crate::logfmt::or_dash(self.ech.as_ref().map(|e| e.current().config_id())),
            ech_previous_config_id = %crate::logfmt::or_dash(
                self.ech.as_ref().and_then(|e| e.previous()).map(|e| e.config_id())
            ),
            ech_public_name = %crate::logfmt::or_dash(self.ech.as_ref().map(|e| e.current().public_name())),
            // Whether the gate drops every handshake without ECH (D115).
            require_ech = config.security.require_ech,
            // Whether the datagrams of `bauta` are masked (`obfuscation`).
            obfuscation = self.bound.server.obfuscation_key.is_some(),
            // Whether a `bauta` may protect its connection with forward error correction (`fec`).
            fec = self.fec.is_some(),
            "accepting QUIC connections"
        );

        let mut shutdown = self.shutdown.clone();
        let mut connections = JoinSet::new();
        let mut summary_ticks = tokio::time::interval(REFUSAL_SUMMARY_PERIOD);
        summary_ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so the first summary fires after one full period.
        summary_ticks.tick().await;

        loop {
            // Reap eagerly rather than only in the select below: with `biased` ordering a steady
            // stream of new connections would starve that branch, and finished tasks would pile up
            // in the set for as long as the stream lasted. The cap does not depend on this (it is
            // decided against the roster, in [`Self::admit`]), so what is at stake is the memory of
            // the join handles and the length of the walk `drain` does at shutdown.
            while connections.try_join_next().is_some() {}

            tokio::select! {
                // Shutdown wins any tie: no point starting work that is about to be torn down.
                biased;

                () = shutdown.fired() => break,

                // Ahead of `accept` so a sustained arrival flood cannot starve periodic refusal
                // summaries.
                _ = summary_ticks.tick() => self.refusals.summarise_interval(),

                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        // The endpoint stopped without the trigger; see `Stopped::EndpointLost` for
                        // how.
                        break;
                    };

                    let Some((incoming, live)) = self.admit(incoming) else {
                        continue;
                    };

                    connections.spawn(self.serve(incoming, live));
                }

                // Cancel-safe, so losing this race costs nothing; the eager drain above is what
                // actually keeps the set trimmed.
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

    /// Decides whether an arriving connection may have a slot, and answers it itself when it may
    /// not.
    ///
    /// `Some` is a connection the accept loop should go on and serve. `None` means this arrival has
    /// already been dealt with (asked for a Retry, or refused), and there is nothing left for the
    /// caller to do with it.
    ///
    /// Below the cap this is a configuration read and a length read and nothing else: every branch
    /// past the first belongs to a full server.
    ///
    /// # The count
    ///
    /// The roster rather than the `JoinSet`: a slot is entered before the QUIC handshake starts and
    /// given up by a guard, so the roster counts exactly the connections that hold one, and the
    /// connections that ended without authenticating while quinn still holds them ([`Roster`],
    /// "Closing slots"). The set is kept for draining and counts tasks only.
    ///
    /// # Closing slots first
    ///
    /// When the closing slots alone stand between the living connections and the cap, the newcomer
    /// takes closing slots and no address validation is asked for: a closing slot is a connection
    /// that has already ended, so nobody loses a slot to the newcomer. Only when the living
    /// connections fill the cap do the rules for taking a living connection's slot apply.
    ///
    /// # Why the eviction comes before the accept
    ///
    /// A victim is evicted here, before `Incoming::accept_with` in [`Self::serve`], so a newcomer
    /// whose accept then fails has cost a victim its slot and holds none itself. Evicting after the
    /// accept would leave a moment where the roster holds more than `max_connections`: the
    /// candidate found here can authenticate before the eviction runs, and the newcomer, already
    /// accepted, would then take a slot with nobody to give one up. A claim that held the victim's
    /// gate across the accept and released it on a failure would refuse a request that
    /// authenticated in between on a connection that then lives on. An accept fails only on a first
    /// packet quinn refuses, and a peer that could send one could as well connect, so the order
    /// stays.
    fn admit(&self, incoming: quicapi::Incoming) -> Option<(quicapi::Incoming, Arc<Live>)> {
        // Read per accepted connection rather than snapshotted before the loop:
        // `docs/deployment.md#reloading` promises a reload applies to connections accepted from
        // then on, and lowering this cap during an incident is exactly the sort of thing that
        // promise is for. Held under the slot's lock without cloning until admission succeeds, so
        // a refused flood clones nothing and an accepted connection takes one snapshot for both
        // `max_connections` and `serve`.
        let live_guard = self.live.hold();
        let max_connections = live_guard.generation.config.limits.max_connections;

        // Zero is no cap at all, so nothing below is measured and the roster is not even asked for
        // its length.
        if max_connections == 0 {
            let live = Arc::clone(&live_guard);
            drop(live_guard);
            return Some((incoming, live));
        }
        // The roster counts in `usize`. A `u32` always fits on the supported targets, so the
        // saturation is never reached.
        let ceiling = usize::try_from(max_connections).unwrap_or(usize::MAX);

        // The roster counts exactly the slots held, living and closing; "The count" above says
        // why the `JoinSet` is not asked. Both from one read.
        let (living, live) = self.roster.counts();
        if live < ceiling {
            let live = Arc::clone(&live_guard);
            drop(live_guard);
            return Some((incoming, live));
        }

        // Closing slots alone are over the cap, so taking them makes room; "Closing slots first"
        // above. Living connections are added only by this loop, so the count read above cannot
        // grow before the call.
        if living < ceiling {
            self.roster.evict_until_below(ceiling);
            let live = Arc::clone(&live_guard);
            drop(live_guard);
            return Some((incoming, live));
        }

        // Taking somebody else's slot is a privilege, and a source address that has proved nothing
        // does not have it; [`retry_or_refuse`] says why. A first datagram the obfuscation layer
        // admitted has proved what a Retry would; [`Self::admitted_by_obfuscation`] says why.
        if !incoming.remote_address_validated() && !self.admitted_by_obfuscation(&incoming) {
            drop(live_guard);
            retry_or_refuse(incoming, live, max_connections, &self.refusals);
            return None;
        }

        // Read before `refuse()` consumes the `Incoming`, so the lines below can still name the
        // peer.
        let remote = incoming.remote_address();

        // Take every closing slot, then evict the oldest connections that have never
        // authenticated; [`Roster::evict_until_below`] says why it loops, and "Why the eviction
        // comes before the accept" above why it is here.
        let (victims, remaining) = self.roster.evict_until_below(ceiling);
        for victim in victims {
            // DEBUG: once per arrival during a flood. The victim's own closing line is INFO.
            debug!(
                evicted = %victim,
                %remote,
                max_connections,
                "the server is full: evicting the oldest connection that has \
                 not authenticated"
            );
        }

        // Still full, so every live connection has authenticated and there is nothing to take a
        // slot from. Refused at the QUIC layer: the peer is told immediately instead of timing out,
        // and nothing per-connection is built on our side. Logged at DEBUG because a flood is
        // exactly when this fires.
        if remaining >= ceiling {
            drop(live_guard);
            self.refusals.record_full_refused();
            debug!(
                %remote,
                live = remaining,
                max_connections,
                "refusing a connection: the server is at its connection limit"
            );
            incoming.refuse();
            return None;
        }
        let live = Arc::clone(&live_guard);
        drop(live_guard);
        Some((incoming, live))
    }

    /// Whether `incoming` starts with a first datagram of `bauta`, which a full server treats as
    /// coming from a validated address.
    ///
    /// The obfuscation layer admitted that datagram as fresh, from a holder of the key, and once
    /// (`obfuscation`), which is what a Retry would establish. A Retry would also add a packet the
    /// layer cannot judge: `bauta`'s next Initial would be addressed to a connection ID the server
    /// made, which the layer does not judge, so a replay of it would draw an answer. The original
    /// Destination Connection ID tells such an arrival, because only a holder of the key can write
    /// one whose tag verifies. Without `[server] obfuscation_key` this is always false.
    fn admitted_by_obfuscation(&self, incoming: &quicapi::Incoming) -> bool {
        self.obfuscation_keys
            .as_ref()
            .is_some_and(|keys| keys.is_first_id(&incoming.orig_dst_cid()))
    }

    /// Runs one accepted connection to completion.
    ///
    /// Split out of the accept loop so it can be a `'static` future for the `JoinSet`: everything
    /// it needs is cloned up front.
    ///
    /// # The handshake deadline
    ///
    /// The `max_connections` slot is taken by the roster registration below, before the QUIC and
    /// TLS handshake this starts with has happened. So the cap counts handshakes in progress as
    /// well as connections, and something has to bound the first of those. quinn has no
    /// handshake-specific timer: its idle timeout is reset by any authenticated packet in any
    /// packet number space, so a peer that sends an Initial-space PING every `max_idle_timeout` and
    /// never completes the handshake holds a slot for as long as it likes, and makes this endpoint
    /// retransmit its handshake flight on every PTO meanwhile. `Connection::handshake`'s deadline
    /// does not help either: it starts one layer later, once there is a connection at all.
    ///
    /// One idle timeout bounds it, for the same reason it bounds the HTTP/3 handshake: a peer that
    /// cannot finish a handshake in the time it is allowed to say nothing at all is not going to
    /// finish it. The task then ends, and dropping the connection ends it. The slot is then a
    /// closing one until quinn has let the connection go ([`Roster`]).
    ///
    /// The drop is not a refusal: by then quinn has answered the Initial (the accept below is
    /// eager), so dropping the half-built connection sends CONNECTION_CLOSE with APPLICATION_ERROR
    /// and an empty reason (RFC 9000 §10.2.3), not CONNECTION_REFUSED.
    ///
    /// # Eviction
    ///
    /// The same drop is what an eviction uses. A connection that has never authenticated may have
    /// its slot taken by a newcomer once the server is full ([`Roster`]), and the signal reaches it
    /// here: whichever stage it is in, its work is dropped. Before the QUIC handshake completes
    /// that is the close of the half-built connection described above. After it and before the
    /// HTTP/3 handshake has completed, there is no HTTP/3 connection yet, and the close is quinn's
    /// own when this task lets go of the connection: application code 0 with an empty reason. Once
    /// the HTTP/3 handshake has completed, dropping `conn::handle`'s future drops the HTTP/3
    /// connection, whose own `Drop` closes the QUIC connection with H3_NO_ERROR. Nothing went
    /// wrong; the slot was owed to somebody else.
    ///
    /// # The receive budget
    ///
    /// From the accept until a request authenticates, a connection whose receive count passes
    /// [`UNAUTHENTICATED_RECEIVE_BUDGET`] is closed, and so is one past
    /// [`UNAUTHENTICATED_RECEIVE_FLOOR`] while the counts of the connections that have not
    /// authenticated pass [`UNAUTHENTICATED_RECEIVE_TOTAL`] together ([`AuthGate::over_budget`],
    /// which says what is counted). The connection is taken out of the `Connecting` at once for
    /// that, so that the handshake is counted as well.
    ///
    /// # The configuration snapshot
    ///
    /// Snapshotted per connection, not read live: a reload changes what new connections get, while
    /// a connection already running keeps the credentials and policy it started with for its whole
    /// life. Anything else would mean a tunnel's rules changing under it mid-transfer.
    ///
    /// The generation and the handshake's configuration come from one read of `Live`, so the pair
    /// cannot straddle a `SIGHUP` (D22). The quinn half is handed to `Incoming::accept_with` rather
    /// than left to quinn, because quinn would otherwise use the copy quinn-proto 0.11.x took from
    /// the endpoint when this connection's first Initial arrived, which a `SIGHUP` in between makes
    /// a generation old: `Incoming::accept()` passes no configuration, and
    /// `proto::Endpoint::accept` then falls back to `incoming_buffer.server_config`
    /// (`src/endpoint.rs`, `Endpoint::accept`, `server_config.unwrap_or_else(..)`).
    ///
    /// The accept is called before the task exists, and lock-free apart from the slot's lock:
    /// `Incoming::accept_with` answers the client's Initial before it returns, which the handshake
    /// deadline above depends on.
    ///
    /// # Grading a close
    ///
    /// The grace flag is read once the connection has ended, so a connection that ended after the
    /// drain closed it is graded as cut. An ending read after the flag counts as cut, whenever it
    /// happened: a connection whose last tunnel ended by itself a moment before the grace ran out,
    /// and whose task reads the flag after `drain` set it, is logged `grace_expired` too. Its
    /// completed drain cannot be told from the one the endpoint's close causes without more state,
    /// because both reach this task as the same `Ok(())`.
    fn serve(
        &self,
        incoming: quicapi::Incoming,
        live: Arc<Live>,
    ) -> impl std::future::Future<Output = ()> + use<> {
        let remote = incoming.remote_address();

        // Snapshotted per connection in [`Self::admit`] from one read of `Live` (D22), and
        // accepted here, before the task exists; "The configuration snapshot" above says why.
        let generation = live.generation.clone();
        let (accepted, driver) = drivers::accepting(|| incoming.accept_with(live.quic.clone()));

        let shutdown = self.shutdown.clone();
        let grace_expired = self.grace_expired.clone();
        let fec = self.fec.clone();
        let refusals = self.refusals.clone();

        let handshake_deadline = handshake_deadline(&generation.config.limits);

        // Entered here rather than inside the future: the accept loop decides on the roster's
        // length, and a slot that only appeared when the task was first polled would let a burst of
        // accepts all pass the same check and overshoot the cap.
        let gate = AuthGate::counted_in(&self.unauthenticated);
        // It also keeps the slot as a closing one once the task ends, while quinn holds a
        // connection on which no request authenticated, and ends quinn's task for it a period
        // after this one ended (`Roster`).
        let registration = self.roster.register_driven(remote, gate.clone(), driver);

        let shares = tunnel::Shares {
            generation,
            resolver: self.resolver.per_connection(),
            slow_addresses: self.slow_addresses.clone(),
            authenticated: gate.clone(),
        };

        async move {
            // The task's first local, so dropped after the task's other locals. Held for the whole
            // connection: dropping it takes the slot off the roster or makes it a closing one,
            // however this task ends.
            let _registration = registration;

            // The connection from the accept on, so that its received bytes are counted during the
            // handshake too. The server sends nothing on it before the handshake completes.
            let (quic, handshaken) = match accepted.map(quicapi::Connecting::into_0rtt) {
                Ok(Ok(half_open)) => half_open,
                // Unreachable as quinn stands: it refuses only a client's connection.
                Ok(Err(_connecting)) => return,
                Err(error) => return handshake_failed(remote, error, &refusals),
            };

            // Created here rather than inside the connection so they survive it: `conn::handle`
            // hands them to the requests and to the HTTP/3 datagram router, and they are read
            // below, once, after the connection is over.
            let counts = conn::Counts::default();

            // The peer's address once the handshake completes: the closing line reads the path from
            // it, and its absence marks an ending during the handshake. `remote_now` differing from
            // `remote` is the only trace of a migration.
            let mut established = None;

            // One wait on the eviction and on the budget for the whole connection, handshake and
            // all. `select!` drops the connection's future before it runs another arm, so the
            // borrow of `established` has ended there.
            let closed = tokio::select! {
                // The newcomer that took this slot is already being served; all that is left here
                // is to stop. Before the QUIC handshake completes, dropping the half-built
                // connection ends it with the `CONNECTION_CLOSE(APPLICATION_ERROR)` this function's
                // documentation describes; before the HTTP/3 handshake completes, with quinn's
                // close of code 0; after it, with H3_NO_ERROR. Once the QUIC handshake has
                // completed, the close is graded with the idle endings rather than as an error,
                // because nothing about this connection failed.
                () = gate.evicted() => Some(Ok(CloseReason::Evicted)),

                // During the handshake there is no connection to report on, and the line
                // `over_budget` writes is the only one.
                () = gate.over_budget(&quic) => {
                    established.map(|_| Ok(CloseReason::ReceiveBudget))
                }

                closed = async {
                    let peer =
                        establish(&quic, handshaken, handshake_deadline, remote, &refusals).await?;
                    established = Some(peer);

                    let handled =
                        conn::handle(quic.clone(), shares, shutdown, counts.clone(), fec).await;
                    let closed = match handled {
                        // The accept loop ended on its own terms: the GOAWAY drain completed.
                        Ok(()) => Ok(CloseReason::Drained),
                        Err(error) => graded(error),
                    };
                    // Read once the connection has ended, so a connection that ended after the
                    // drain closed it is graded as cut; "Grading a close" above says which others
                    // are.
                    Some(if grace_expired.load(Ordering::Acquire) {
                        cut_by_the_grace(closed)
                    } else {
                        closed
                    })
                } => closed,
            };

            // `None` is a handshake that failed, lapsed or overspent, already logged where it was
            // decided.
            let Some(closed) = closed else { return };
            match established {
                // Only an eviction reaches here before the handshake has completed. DEBUG rather
                // than the INFO the established case gets: there is no connection yet, so there is
                // nothing to report about one.
                None => debug!(
                    %remote,
                    "evicted before its QUIC handshake completed: the server is full"
                ),
                Some(remote) => log_connection_closed(
                    remote,
                    &quic,
                    closed,
                    &counts,
                    gate.received_at_first(),
                    gate.is_open(),
                ),
            }
        }
    }

    /// Winds the endpoint down: no new connections, then a bounded wait, then close regardless.
    ///
    /// The GOAWAY frames are not sent from here. Every connection watches the same signal and sends
    /// its own, so a connection starts draining the instant the signal fires rather than waiting to
    /// be told.
    ///
    /// A connection still open when the grace period ends is closed with the endpoint, and its task
    /// is then given the flush bound to write its closing line, which names the cut
    /// ([`CloseReason::GraceExpired`]).
    ///
    /// # Closing the listener
    ///
    /// New handshakes are stopped at the source. Packets for existing connections are unaffected. A
    /// client that arrives now hears nothing and gives up at its own handshake timeout: the gate is
    /// closed first, so the Stateless Reset quinn would send an Initial once the server
    /// configuration is gone is never drawn (D106). The order of the two calls is load-bearing and
    /// `Expected::close` says why.
    ///
    /// Both are made under the slot's lock, because the latch this drain runs on is read by
    /// `ReloadHandle::reload` as a plain predicate: without it a reload that had already passed
    /// that read would install a server configuration after the drain's and re-open the listener
    /// for the whole grace period. The guard is dropped explicitly and at once: it is a
    /// `std::sync::Mutex` guard, the wait for the connections is an await, and the grace is read
    /// under the same lock.
    async fn drain(&self, connections: &mut JoinSet<()>) {
        // Stop new handshakes at the source; "Closing the listener" above gives the order. Under
        // the slot's lock, so a reload cannot install a server configuration after this.
        let slot = self.live.hold();
        // The gate first (D106).
        self.expected.close();
        // The server configuration second.
        self.endpoint.set_server_config(None);
        // At once: the guard must not be alive at the await below, nor when the grace is read.
        drop(slot);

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
            // Before the close, so that every connection the close ends finds it set when its task
            // grades the ending.
            self.grace_expired.store(true, Ordering::Release);
        }

        // Unconditional: a tunnel that never ends must not keep the process alive.
        // `Endpoint::close` tells every peer why, rather than going silent and leaving them to time
        // out.
        self.endpoint
            .close(VarInt::from_u32(0), b"server shutting down");

        // Give the CONNECTION_CLOSE frames a moment to leave the socket, and the tasks of the
        // connections just closed the same moment to write their closing lines: a task dropped
        // unpolled writes none. Bounded, because this is the last thing standing between us and
        // exiting.
        let _ = tokio::time::timeout(shutdown::CLOSE_FLUSH_TIMEOUT, async {
            while connections.join_next().await.is_some() {}
            self.endpoint.wait_idle().await;
        })
        .await;
    }
}

/// The time a peer that has not authenticated has to finish its QUIC and TLS handshake once it
/// holds a `max_connections` slot: one idle timeout of `limits`. [`Server::serve`] says why.
fn handshake_deadline(limits: &Limits) -> Duration {
    limits.max_idle_timeout()
}

/// Waits for the QUIC handshake of `quic` to complete within `deadline`, and says so in the line
/// that opens the connection.
///
/// Returns the peer's address, or `None` for a handshake that failed or lapsed, which is logged
/// here. [`Server::serve`] says why the deadline is one idle timeout. A handshake that completed is
/// served as one even when the peer has closed the connection already ([`completed`]): its closing
/// line then reports the close.
async fn establish(
    quic: &quicapi::Connection,
    handshaken: quicapi::ZeroRttAccepted,
    deadline: Duration,
    remote: SocketAddr,
    refusals: &Refusals,
) -> Option<SocketAddr> {
    // `handshaken` resolves when the handshake ends either way, to `false` for a completed one too,
    // since the server accepts no 0-RTT.
    if tokio::time::timeout(deadline, handshaken).await.is_err() {
        refusals.record_handshake_timeout();
        // Routine, and logged at DEBUG like a failed handshake: a flood is exactly when this fires.
        debug!(
            %remote,
            timeout_secs = deadline.as_secs(),
            "QUIC handshake did not complete in time"
        );
        return None;
    }
    let Some(handshake) = completed(quic) else {
        // The handshake ended without completing, so the connection is closed and has a reason.
        if let Some(error) = quic.close_reason() {
            handshake_failed(remote, error, refusals);
        }
        return None;
    };

    // Behind a UDP relay this is the relay's address.
    let peer = quic.remote_address();
    let alpn = handshake.protocol.as_deref().map(String::from_utf8_lossy);
    // The inner name when ECH was accepted.
    let server_name = handshake.server_name.as_deref();
    // No request has been made yet, so the line draws on the budget of `crate::subscriber`.
    info!(
        log_id = "7l4svyo3",
        remote = %peer,
        alpn = %crate::logfmt::or_dash(alpn),
        server_name = %crate::logfmt::or_dash(server_name),
        // Whether this handshake used ECH. The startup line's `ech=` says whether a key is loaded.
        ech = handshake.ech_accepted,
        // Every group the server accepts is post-quantum (D137), so this says which one a client
        // chose.
        group = %crate::logfmt::or_dash(handshake.group),
        // At this point the estimate comes from the handshake samples alone; the close logs carry
        // the lifetime smoothed value.
        rtt_ms = quic.rtt().as_millis(),
        "connection established"
    );
    Some(peer)
}

/// What the TLS handshake of `quic` reports, once it has completed.
///
/// `None` until the server has verified the client's Finished, and for a handshake that failed.
/// Read from the TLS session, whose completion a close does not undo, and not from the close
/// reason: a client that connects and closes at once sends its Finished and its close together, and
/// both can be read before the connection's task runs. A key export would not do either: libssl
/// allows one from the server's Finished on, a round trip before the client's.
fn completed(quic: &quicapi::Connection) -> Option<Box<HandshakeData>> {
    quic.handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .filter(|data| data.complete)
}

/// What the doubling schedule of the line for a panic in a TLS callback counts (D97).
static TLS_PANICS: Sampler = Sampler::new();

/// Logs a QUIC handshake that failed.
///
/// DEBUG: a failed handshake is routine on a public port, from scanners, version negotiation and
/// stale retries. Through `peer_error` because a peer that closes during the handshake writes the
/// reason phrase inside this error, and `Display` escapes nothing.
///
/// A handshake that a panic in a TLS callback ended (`tls::ended_on_panic`) also writes an error
/// line that names the peer, which the panic hook's message does not. A panic a peer could repeat
/// would repeat it once per handshake, before authentication, and the budget of
/// `crate::subscriber` leaves an ERROR line alone, so it goes through [`TLS_PANICS`] as the gate's
/// line for a panic while sending does.
fn handshake_failed(remote: SocketAddr, error: quicapi::ConnectionError, refusals: &Refusals) {
    refusals.record_handshake_failed();
    if crate::tls::ended_on_panic(&error)
        && let Some(panics) = TLS_PANICS.record()
    {
        error!(
            log_id = "q3v8ktd2",
            %remote,
            panics,
            "a TLS callback stopped on a panic; the handshake failed, the server goes on, \
             further ones are logged as the count doubles"
        );
    }
    debug!(
        %remote,
        error = %crate::logfmt::peer_error(error),
        "QUIC handshake failed"
    );
}

/// Answers an unvalidated arrival at a full server: a Retry, or a refusal when quinn cannot send
/// one.
///
/// An unvalidated address may not evict. Otherwise one spoofed Initial per datagram, from addresses
/// that never have to receive anything, could evict every connection on the roster, and every one
/// of those datagrams would start a TLS server flight, since [`Server::serve`] accepts the
/// connection eagerly. So the newcomer is asked to come back with a token instead, which costs this
/// server no crypto and no slot, and is what QUIC provides for the purpose.
///
/// With quinn's `bloom` feature (on, see `Cargo.toml`) the server sends two NEW_TOKEN frames per
/// validated connection, so a returning client arrives validated and evicts without a Retry. The
/// round trip falls on first contacts and on expired or foreign tokens, and only while the server
/// is full. A Retry that crosses a `SIGHUP` fails to decode, because `with_crypto` draws a fresh
/// token key per configuration (D31).
///
/// `live` and `max_connections` are for the log lines.
fn retry_or_refuse(
    incoming: quicapi::Incoming,
    live: usize,
    max_connections: u32,
    refusals: &Refusals,
) {
    //= https://www.rfc-editor.org/rfc/rfc9000#section-8.1
    //# A server might wish to validate the client address
    //# before starting the cryptographic handshake.  QUIC
    //# uses a token in the Initial packet to provide
    //# address validation prior to completing the
    //# handshake.  This token is delivered to the client
    //# during connection establishment with a Retry packet
    //# (see Section 8.1.2) or in a previous connection
    //# using the NEW_TOKEN frame (see Section 8.1.3).

    // Read before `retry()` or `refuse()` consumes the `Incoming`, so either branch can still name
    // the peer.
    let remote = incoming.remote_address();

    let incoming = match incoming.retry() {
        Ok(()) => {
            // DEBUG for the same reason the refusal below is: a flood is exactly when this fires.
            debug!(
                %remote,
                live,
                max_connections,
                "the server is full: asking an unvalidated address \
                 to prove itself before it may take a slot"
            );
            return;
        }
        // Unreachable as quinn stands: `retry` fails only when `may_retry()` is false, and quinn
        // documents `may_retry()` as true whenever the address is unvalidated. Handled rather than
        // unwrapped because the fallback is the safe one either way.
        //
        //= https://www.rfc-editor.org/rfc/rfc9000#section-8.1.2
        //# In response to processing an Initial packet
        //# containing a token that was provided in a Retry
        //# packet, a server cannot send another Retry
        //# packet; it can only refuse the connection or
        //# permit it to proceed.
        Err(error) => error.into_incoming(),
    };

    refusals.record_full_refused();
    debug!(
        %remote,
        live,
        max_connections,
        "refusing a connection: the server is full and this address \
         cannot be asked to validate itself"
    );
    incoming.refuse();
}

#[cfg(test)]
mod tests;
