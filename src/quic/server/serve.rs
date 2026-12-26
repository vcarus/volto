//! Connection admission, handshake, and per-connection serving task for [`Server`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tracing::{debug, error, info};

use super::super::AuthGate;
use super::super::close::{CloseReason, cut_by_the_grace, graded, log_connection_closed};
use super::super::drivers;
use super::super::reload::Live;
#[cfg(doc)]
use super::super::roster::Roster;
use super::super::status::Refusals;
#[cfg(doc)]
use super::super::{
    UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR, UNAUTHENTICATED_RECEIVE_TOTAL,
};
use super::Server;
use crate::config::Limits;
use crate::conn;
use crate::logfmt::Sampler;
use crate::quicapi;
use crate::tls::HandshakeData;
use crate::tunnel;

/// Snapshot and admission metadata carried from [`Server::admit`] to [`Server::serve`].
pub(super) struct Admitted {
    live: Arc<Live>,
    /// `Some(true)` when [`Server::admit`] already verified `admitted_by_obfuscation` on this
    /// `Incoming`, avoiding a second HMAC-SHA256 in [`Server::quic_config_for`].
    obfuscated: Option<bool>,
}

impl Server {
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
    pub(super) fn admit(
        &self,
        incoming: quicapi::Incoming,
    ) -> Option<(quicapi::Incoming, Admitted)> {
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
            return Some((
                incoming,
                Admitted {
                    live,
                    obfuscated: None,
                },
            ));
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
            return Some((
                incoming,
                Admitted {
                    live,
                    obfuscated: None,
                },
            ));
        }

        // Closing slots alone are over the cap, so taking them makes room; "Closing slots first"
        // above. Living connections are added only by this loop, so the count read above cannot
        // grow before the call.
        if living < ceiling {
            self.roster.evict_until_below(ceiling);
            let live = Arc::clone(&live_guard);
            drop(live_guard);
            return Some((
                incoming,
                Admitted {
                    live,
                    obfuscated: None,
                },
            ));
        }

        // Taking somebody else's slot is a privilege, and a source address that has proved nothing
        // does not have it; [`retry_or_refuse`] says why. A first datagram the obfuscation layer
        // admitted has proved what a Retry would; [`Self::admitted_by_obfuscation`] says why.
        let obfuscated = if incoming.remote_address_validated() {
            None
        } else if self.admitted_by_obfuscation(&incoming) {
            Some(true)
        } else {
            drop(live_guard);
            retry_or_refuse(incoming, live, max_connections, &self.refusals);
            return None;
        };

        // Read before `refuse()` consumes the `Incoming`, so the lines below can still name the
        // peer.
        let remote = incoming.remote_address();

        // Take every closing slot, then evict the oldest connections that have never authenticated;
        // [`Roster::evict_until_below`] says why it loops, and "Why the eviction comes before the
        // accept" above why it is here.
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
        Some((incoming, Admitted { live, obfuscated }))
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

    /// The `quinn::ServerConfig` [`Self::serve`] accepts `incoming` with: `live.quic_masked` (8 MiB
    /// per-stream receive window, D47/D139) when `incoming` was admitted by `obfuscation_key`, and
    /// `live.quic` (2 MiB) for every other peer.
    pub(super) fn quic_config_for(
        &self,
        incoming: &quicapi::Incoming,
        admitted: &Admitted,
    ) -> Arc<quicapi::ServerConfig> {
        let obfuscated = admitted
            .obfuscated
            .unwrap_or_else(|| self.admitted_by_obfuscation(incoming));
        if obfuscated {
            admitted
                .live
                .quic_masked
                .as_ref()
                .unwrap_or(&admitted.live.quic)
                .clone()
        } else {
            admitted.live.quic.clone()
        }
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
    pub(super) fn serve(
        &self,
        incoming: quicapi::Incoming,
        admitted: Admitted,
    ) -> Option<impl std::future::Future<Output = ()> + use<>> {
        let remote = incoming.remote_address();

        // Snapshotted per connection in [`Self::admit`] from one read of `Live` (D22), and
        // accepted here, before the task exists; "The configuration snapshot" above says why.
        let quic_config = self.quic_config_for(&incoming, &admitted);
        let (accepted, driver) = drivers::accepting(|| incoming.accept_with(quic_config));

        // Match synchronously before allocating per-connection state or a roster slot, so a first
        // packet that fails accept does not spawn a task or occupy a closing slot. The connection
        // is taken out of `Connecting` here so received bytes are counted during the handshake too;
        // the server sends nothing on it before the handshake completes.
        let (quic, handshaken) = match accepted.map(quicapi::Connecting::into_0rtt) {
            Ok(Ok(half_open)) => half_open,
            // Unreachable as quinn stands: it refuses only a client's connection.
            Ok(Err(_connecting)) => {
                if let Some(driver) = driver {
                    driver.abort_handle().abort();
                }
                return None;
            }
            Err(error) => {
                if let Some(driver) = driver {
                    driver.abort_handle().abort();
                }
                handshake_failed(remote, error, &self.refusals);
                return None;
            }
        };

        let generation = admitted.live.generation.clone();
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

        Some(async move {
            // The task's first local, so dropped after the task's other locals. Held for the whole
            // connection: dropping it takes the slot off the roster or makes it a closing one,
            // however this task ends.
            let _registration = registration;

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
        })
    }
}

/// The time a peer that has not authenticated has to finish its QUIC and TLS handshake once it
/// holds a `max_connections` slot: one idle timeout of `limits`. [`Server::serve`] says why.
pub(super) fn handshake_deadline(limits: &Limits) -> Duration {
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
pub(super) fn completed(quic: &quicapi::Connection) -> Option<Box<HandshakeData>> {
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
pub(super) fn handshake_failed(
    remote: SocketAddr,
    error: quicapi::ConnectionError,
    refusals: &Refusals,
) {
    refusals.record_handshake_failed(&error);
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
