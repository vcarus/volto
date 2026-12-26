//! The server's endpoint: binding it, the accept loop, each connection's handshake and task, and
//! the drain at shutdown.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::task::JoinSet;
use tracing::{info, warn};

#[cfg(doc)]
use super::AuthGate;
#[cfg(doc)]
use super::close::{CloseReason, cut_by_the_grace};
use super::drivers;
use super::fec::Flows;
use super::reload::{Built, Live, LiveSlot, server_config};
use super::roster::Roster;
use super::socket::{SocketBuffers, warn_if_fd_budget_is_tight};
use super::status::{REFUSAL_SUMMARY_PERIOD, Refusals, StatusHandle};
use super::unauthenticated::UnauthenticatedTotal;
use super::{ReloadHandle, Stopped, cid, obfuscation, unbatch};
use crate::config::Config;
#[cfg(test)]
use crate::config::Limits;
use crate::gate::{Expected, Gate};
use crate::quicapi::{self, VarInt};
use crate::shutdown::{self, Shutdown, Trigger};

mod serve;
#[cfg(test)]
use serve::{completed, handshake_deadline, handshake_failed};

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
        let Built { live, ech, policy } =
            server_config(&config, config.server.obfuscation_key.is_some())?;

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
        server_config(config, config.server.obfuscation_key.is_some()).map(drop)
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
            // Whether `bauta` may authenticate once per QUIC connection (`session_auth`).
            session_auth = config.server.session_auth,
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

                    if let Some(connection) = self.serve(incoming, live) {
                        connections.spawn(connection);
                    }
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

        // Flush any pre-handshake or handshake refusal deltas recorded since the last periodic
        // summary tick, including failures recorded by tasks that just finished draining.
        self.refusals.summarise_interval();
    }
}

#[cfg(test)]
mod tests;
