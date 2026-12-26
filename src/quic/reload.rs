//! Reloading a running server: the live configuration generation an accept runs a connection on,
//! and the lock that orders a reload against the drain.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result, bail};
use tracing::{info, warn};

use crate::config::Config;
use crate::gate::{Expected, Policy};
use crate::names::Names;
use crate::quicapi;
use crate::shutdown::Shutdown;
use crate::{tls, tunnel};

#[cfg(doc)]
use super::Server;
use super::socket::{SocketBuffer, warn_if_fd_budget_is_tight};
use super::transport::{masked_transport_config, transport_config};
use super::{UNACCEPTED_BUFFER, UNACCEPTED_BUFFER_TOTAL, UNACCEPTED_CONNECTIONS};

/// Builds the generation `config` makes: the quinn server configuration (TLS identity plus
/// transport parameters) beside the configuration with its credentials and destination rules.
///
/// Shared by [`Server::bind`] and [`ReloadHandle::reload`] so the two cannot drift apart. A reload
/// that quietly dropped the stream limit or the keep-alive would be hard to find, since everything
/// would work until the connection went idle behind a relay. It is also what makes every value
/// below reloadable: a `SIGHUP` rebuilds this, writes it into the slot [`Server::serve`] reads and
/// hands a clone of its quinn half to `Endpoint::set_server_config`, so the new numbers apply to
/// every connection this process accepts from then on. `quinn::ServerConfig` is a set of `Arc`s,
/// so the clone is a few reference counts and shares the certificate and the token key.
///
/// The endpoint's copy governs the pending path: quinn-proto reads it as a connection's first
/// Initial arrives, for the Initial keys, token validation and the Retry seal. The handshake runs
/// on the generation's copy instead; see [`Server::serve`].
///
/// Connections already open keep the transport parameters they negotiated at handshake time. QUIC
/// has no way to renegotiate them mid-connection, so this is a property of the protocol rather than
/// a shortcut.
pub(super) fn server_config(config: &Arc<Config>, masked: bool) -> Result<Built> {
    let crypto = tls::server_config(config)?;
    let ech = crypto.ech().cloned();
    let crypto: Arc<dyn quicapi::crypto::ServerConfig> = Arc::new(crypto);
    let policy = Policy::new(
        Names::new(&config.security.expected_sni),
        ech.clone(),
        config.security.require_ech,
    );
    let build_quic = |transport: quicapi::TransportConfig| {
        let mut quic = quicapi::ServerConfig::with_crypto(Arc::clone(&crypto));
        quic.transport_config(Arc::new(transport));
        // What quinn holds for connection attempts the accept loop has not taken; each constant
        // says why its value is ours and not quinn's default.
        quic.max_incoming(UNACCEPTED_CONNECTIONS)
            .incoming_buffer_size(UNACCEPTED_BUFFER)
            .incoming_buffer_size_total(UNACCEPTED_BUFFER_TOTAL);
        Arc::new(quic)
    };
    let quic = build_quic(transport_config(&config.limits)?);
    let quic_masked = if masked {
        Some(build_quic(masked_transport_config(&config.limits)?))
    } else {
        None
    };
    let live = Arc::new(Live {
        generation: Arc::new(tunnel::Generation::new(config.clone())),
        quic,
        quic_masked,
    });

    Ok(Built { live, ech, policy })
}

/// What [`server_config`] builds.
///
/// The ECH keys and the gate's policy are taken from the TLS configuration that was built rather
/// than from the files again, so the startup and reload lines report the keys in force and the
/// socket gate opens ECH extensions with the very keys libssl holds.
pub(super) struct Built {
    /// The generation, for the slot and, through a clone of its quinn half, for the endpoint.
    pub(super) live: Arc<Live>,
    /// The ECH keys the TLS layer was built with, for the startup and reload lines.
    pub(super) ech: Option<Arc<tls::EchKeySet>>,
    /// The SNI gate's list and ECH keys.
    pub(super) policy: Policy,
}

/// What a new connection is accepted with, one value per configuration generation, so one read gets
/// a matching pair (D22).
pub(super) struct Live {
    /// The configuration, with the credentials and destination rules built from it, shared by every
    /// connection of the generation.
    pub(super) generation: Arc<tunnel::Generation>,
    /// The transport parameters and the TLS identity, kept beside the endpoint's own copy rather
    /// than read back out of it, because quinn exposes no getter and because the endpoint's copy
    /// may be a generation old by the time a connection is accepted ([`Server::serve`] says why).
    pub(super) quic: Arc<quicapi::ServerConfig>,
    /// Server configuration for connections admitted by `[server] obfuscation_key`, sharing
    /// `quic`'s TLS identity and incoming buffer limits with the 8 MiB per-stream receive window
    /// ([`super::MASKED_STREAM_RECEIVE_WINDOW`]). `Some` iff the socket was bound with
    /// `obfuscation_key`.
    pub(super) quic_masked: Option<Arc<quicapi::ServerConfig>>,
}

/// The live generation, replaced whole on reload, behind the one lock that also orders a reload
/// against the drain.
///
/// [`ReloadHandle::reload`] reads the shutdown latch and then re-opens the listener, so a `SIGTERM`
/// landing between the two would put the endpoint back to accepting handshakes [`Server::drain`]
/// has just refused, and quinn's unaccepted `Incoming` queue would grow for the whole grace period.
/// D22 states that this must not happen. `reload` holds the guard across the latch read and its
/// writes, `drain` across its own `expected.close()` and `set_server_config(None)`.
///
/// A `std::sync::Mutex` rather than a read-write lock, because every reader runs on the accept
/// loop's task and so never contends with another. The guard is never held across an await:
/// `reload` is synchronous throughout, `drain` holds it for those two calls, and a reader holds it
/// to clone the `Arc` or read one key. The slow half of a reload, parsing the file and the
/// certificate, happens before it is taken.
#[derive(Clone)]
pub(super) struct LiveSlot(Arc<Mutex<Arc<Live>>>);

impl LiveSlot {
    pub(super) fn new(live: Arc<Live>) -> Self {
        Self(Arc::new(Mutex::new(live)))
    }

    /// Holds the slot for as long as the returned guard lives.
    ///
    /// Poisoning would mean a panic between two of a reload's writes, which is a half-applied
    /// reload however the lock is treated; taking the guard anyway leaves the next reload able to
    /// finish the job, where refusing would freeze the configuration for the life of the process.
    /// The value is an immutable `Arc`, so it cannot be observed half-written.
    pub(super) fn hold(&self) -> MutexGuard<'_, Arc<Live>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Replaces the configuration of a running server.
///
/// The point of this type is a guarantee: a `SIGHUP` with a broken configuration file (a typo, a
/// half-written certificate mid-renewal) must leave the server running exactly as it was. A proxy
/// that exits when handed a bad config would turn a typo into an outage, and
/// `certbot --deploy-hook` sends `SIGHUP` with nobody watching.
///
/// So nothing is applied until everything has been parsed and validated: the file is read, the new
/// certificate and key are loaded, and only then is anything swapped. There is no intermediate
/// state where the endpoint has the new certificate but the old users, or vice versa.
#[derive(Clone)]
pub struct ReloadHandle {
    pub(super) endpoint: quicapi::Endpoint,
    /// The server's own slot, whose lock this holds across every write; see [`LiveSlot`].
    pub(super) live: LiveSlot,
    pub(super) shutdown: Shutdown,
    /// The SNI gate's list, which is swapped with the rest (D106).
    pub(super) expected: Expected,
    /// The configuration the socket was bound with, which no reload replaces; see [`Server`].
    pub(super) bound: Arc<Config>,
    /// The flows of the layer of `[server] fec`, if the socket was built with it, which a reload
    /// cannot change either. A reload that lowers `mtu_upper_bound` lowers the largest datagram the
    /// layer puts on the wire with it ([`super::fec::Flows::lower_largest`]).
    pub(super) fec: Option<super::fec::Flows>,
}

impl ReloadHandle {
    /// Re-reads the configuration file and applies it, or changes nothing.
    ///
    /// Returns the newly applied configuration, or an error describing why the old one is still in
    /// force. Existing connections are deliberately unaffected: they keep the configuration they
    /// were accepted with (see `Server::serve`).
    ///
    /// # The order of the swaps
    ///
    /// An accept reads the slot under the lock this holds across every write, so it runs a
    /// connection wholly on the old generation or wholly on the new one. The order of the writes
    /// matters to the endpoint driver, which reads two of them without the lock: the gate's list on
    /// every receive batch, and the endpoint's copy when a connection's first Initial arrives.
    ///
    /// The gate's policy goes first, and deliberately. A flight it admits while the guard is held
    /// is accepted once the guard is gone, on the new generation. So in that window the new list
    /// admits the names the new certificate is for and drops a name only the old list knew. The
    /// other order would let the old list admit such a name, and its handshake would get as far as
    /// the TLS layer and fail there: a reply to a name the gate exists to leave without one (D106).
    /// ECH keys follow the same rule: in that window the new policy opens a flight under the new
    /// key, which then meets a libssl that holds it, and drops a flight under a key the reload
    /// removes. `set_server_config` goes last, so the endpoint never holds a configuration the slot
    /// does not hold yet; an accept then states the new configuration over an `Incoming` the
    /// endpoint's old copy may have opened, as for any handshake queued before a reload.
    ///
    /// One flight can still be answered across a reload. A flight the gate admitted before it under
    /// a key this reload removes, and accepted after it, reaches a libssl that no longer holds that
    /// key. libssl does not accept its ECH and the ClientHello callback refuses it with an alert.
    /// The peer held a key the server accepted a moment earlier, and the alert carries no
    /// ECHConfigList.
    pub fn reload(&self, path: &Path) -> Result<Arc<Config>> {
        // Parses, validates, and checks that the certificate files are readable.
        let config = Arc::new(Config::load(path)?);

        // Loads and parses the certificate and key, which is the step most likely to fail during a
        // renewal, and the ECH key. Done before anything is swapped. `obfuscation_key` is a
        // startup-only socket property, so the masked variant tracks `self.bound`.
        let Built { live, ech, policy } =
            server_config(&config, self.bound.server.obfuscation_key.is_some())
                .context("the new configuration's certificate and key are not usable")?;

        // Rendered before the guard is taken, because it opens and parses the certificate chains a
        // second time (see `Config::warnings`), and the drain and every accept wait for the guard.
        // Reuses `ech` so the ECH key files are not re-opened from disk. The strings are logged
        // after the swap.
        let mut warnings = config.warnings_with_ech(ech.as_deref());

        // Held from the latch read through the last write, because reading the latch and then
        // re-opening the listener is the race D22 forbids. Every parse is before it and every
        // report after it, so neither a large certificate nor a blocked log sink can delay a drain
        // or an accept that waits for it.
        let mut slot = self.live.hold();

        // A reload during shutdown must not re-open the listener that `drain` just closed. Refusing
        // is safer than racing it.
        if self.shutdown.is_fired() {
            bail!("the server is shutting down; the configuration was not reloaded");
        }

        // Past this point nothing can fail, so the swaps cannot half-apply. The gate's policy goes
        // first; "The order of the swaps" above says why each goes where it does. The bound of the
        // FEC layer goes before them all: lowered early, it only frames less. Format any ceiling
        // warning after releasing `LiveSlot` so no heap allocation happens under the lock.
        let raised_fec_ceiling = self.fec.as_ref().and_then(|flows| {
            let configured = usize::from(config.limits.mtu_upper_bound());
            let active = flows.largest();
            flows.lower_largest(configured);
            (configured > active).then_some((configured, active))
        });
        self.expected.set(policy);
        *slot = live;
        // The endpoint's copy goes last, so it never holds a configuration the slot does not hold.
        self.endpoint.set_server_config(Some((*slot.quic).clone()));
        drop(slot);

        if let Some((configured, active)) = raised_fec_ceiling {
            warnings.push(fec_ceiling_raised_warning(configured, active));
        }

        self.report(path, &config, ech.as_ref(), warnings);
        Ok(config)
    }

    /// The lines a reload that has been applied writes: what is now in force, then each
    /// startup-only key the file changed, the configuration's own warnings, and the descriptor
    /// budget.
    ///
    /// Each one reports what was swapped and decides nothing, which is why [`Self::reload`] calls
    /// this after it has let go of the slot.
    fn report(
        &self,
        path: &Path,
        config: &Config,
        ech: Option<&Arc<tls::EchKeySet>>,
        warnings: Vec<String>,
    ) {
        info!(
            log_id = "aie853ib",
            path = %path.display(),
            users = config.auth.users.len(),
            cert = %config.server.cert.display(),
            // The second chain, served only to a client that offers ML-DSA alone, so this field is
            // the operator's one sign that a reload loaded it.
            ml_dsa_cert = %crate::logfmt::or_dash(
                config.server.ml_dsa_cert.as_deref().map(Path::display)
            ),
            // The ECH keys in force from now on: the current key, and the previous key a rotation
            // still accepts. The public name is one the key file's check accepted, an LDH host
            // name, so `Display` is safe.
            ech = ech.is_some(),
            ech_config_id = %crate::logfmt::or_dash(ech.map(|e| e.current().config_id())),
            ech_previous_config_id = %crate::logfmt::or_dash(
                ech.and_then(|e| e.previous()).map(|e| e.config_id())
            ),
            ech_public_name = %crate::logfmt::or_dash(ech.map(|e| e.current().public_name())),
            // Whether the gate drops every handshake without ECH (D115).
            require_ech = config.security.require_ech,
            // Empty when the SNI gate is off, which is the shipped default (D106).
            expected_sni = ?config.security.expected_sni,
            // Whether `bauta` may authenticate once per QUIC connection (`session_auth`).
            session_auth = config.server.session_auth,
            "configuration reloaded; new connections will use it"
        );

        // Said rather than done. A reload never rebinds: `docs/configuration.md` and
        // `docs/deployment.md` both promise that, because the usual sender of SIGHUP is a renewal
        // hook that rewrites the whole file, and a rebind would take the proxy offline over a key
        // nobody meant to change. This line tells the operator that the rest of the file applied
        // and this one key did not.
        if config.server.listen != self.bound.server.listen {
            warn!(
                log_id = "amplq5bv",
                bound = %self.bound.server.listen,
                configured = %config.server.listen,
                "server.listen changed, but a reload cannot move the listening socket; \
                 the server is still bound where it started. Restart to apply it."
            );
        }

        // The same no-op as `listen`: the layer that masks is built with the socket, and the
        // endpoint's connection ID generator with it. Only whether a key is set is logged; a key is
        // never written.
        if config.server.obfuscation_key != self.bound.server.obfuscation_key {
            warn!(
                log_id = "q3vx8n2d",
                bound = self.bound.server.obfuscation_key.is_some(),
                configured = config.server.obfuscation_key.is_some(),
                "server.obfuscation_key changed, but a reload cannot change the key the \
                 socket was built with; the server keeps the key it started with. Restart \
                 to apply it."
            );
        }

        // The same again: the layer of forward error correction is built with the socket.
        if config.server.fec != self.bound.server.fec {
            warn!(
                log_id = "c7nw2ref",
                bound = self.bound.server.fec,
                configured = config.server.fec,
                "server.fec changed, but a reload cannot add or remove the layer the socket \
                 was built with; the server keeps what it started with. Restart to apply it."
            );
        }

        // `log.level` is not this library's to apply: the subscriber belongs to the binary, which
        // replaces its filter once `reload` has returned. So the filter these lines and the check
        // below are judged by is the one in force before this reload. Both orders reach the
        // operator, through the log or through stderr.
        for warning in &warnings {
            warn!(log_id = "bg9ux69o", "{warning}");
        }
        crate::config::copy_hidden_warnings(&warnings, tracing::enabled!(tracing::Level::WARN));

        // The same no-op as `listen` above, for the same reason and with the same remedy: the sizes
        // are asked of the socket when it is created and a reload does not rebind it, so a changed
        // value applies nothing. The configured number is compared rather than the granted one,
        // because Linux reports back double what it granted.
        for (which, bound, configured) in [
            (
                SocketBuffer::Recv,
                self.bound.limits.socket_recv_buffer,
                config.limits.socket_recv_buffer,
            ),
            (
                SocketBuffer::Send,
                self.bound.limits.socket_send_buffer,
                config.limits.socket_send_buffer,
            ),
        ] {
            if configured != bound {
                warn!(
                    log_id = "om0np2q6",
                    key = which.key(),
                    bound,
                    configured,
                    "a startup-only socket buffer changed, but a reload cannot resize the \
                     socket the endpoint is bound to; it keeps the size it started with. \
                     Restart to apply it."
                );
            }
        }

        // Both halves of the product are reloadable, and `docs/deployment.md` says a reload applies
        // a raised `limits.max_connections`, so the check `Server::bind` runs belongs here too. An
        // operator raising a quota during an incident is the case D19 wrote it for.
        warn_if_fd_budget_is_tight(&config.limits);
    }
}

/// Formats the warning emitted when a reload raises `limits.mtu_upper_bound` above the active FEC
/// layer ceiling.
fn fec_ceiling_raised_warning(configured: usize, active: usize) -> String {
    format!(
        "limits.mtu_upper_bound was raised to {configured} above the active FEC \
         layer ceiling {active}; a reload cannot raise the FEC ceiling while \
         server.fec is enabled. Restart to apply the higher ceiling."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fec_ceiling_raised_warning_names_configured_and_active_bounds() {
        let warning = fec_ceiling_raised_warning(1450, 1350);
        assert!(
            warning.contains("1450")
                && warning.contains("1350")
                && warning.contains("server.fec is enabled"),
            "{warning}"
        );
    }

    #[tokio::test]
    async fn reload_lowers_fec_ceiling_and_refuses_to_raise_it() {
        let minted =
            crate::config::tests::Minted::new(&["localhost"], &rcgen::PKCS_ECDSA_P256_SHA256);
        let config_path = minted.dir.join("volto.toml");
        let key_line = format!("obfuscation_key = \"{}=\"\n", "A".repeat(43));
        let write_config = |mtu_upper_bound: u16| {
            std::fs::write(
                &config_path,
                format!(
                    "[server]\nlisten = \"127.0.0.1:0\"\ncert = {:?}\nkey = {:?}\n\
                     {key_line}fec = true\n[limits]\nmtu_upper_bound = {mtu_upper_bound}\n",
                    minted.cert.display().to_string(),
                    minted.key.display().to_string(),
                ),
            )
            .expect("write config");
        };

        write_config(1400);
        let initial = Arc::new(Config::load(&config_path).expect("load initial config"));
        let server = super::super::Server::bind(initial).expect("bind server with fec");
        let handle = server.reload_handle();
        let flows = handle.fec.as_ref().expect("fec flows active");
        assert_eq!(flows.largest(), 1400);

        // Lowering `mtu_upper_bound` shrinks the active FEC ceiling.
        write_config(1350);
        handle.reload(&config_path).expect("reload lowering mtu");
        assert_eq!(flows.largest(), 1350);

        // Raising `mtu_upper_bound` succeeds but cannot raise the active FEC ceiling.
        write_config(1450);
        let reloaded = handle.reload(&config_path).expect("reload raising mtu");
        assert_eq!(reloaded.limits.mtu_upper_bound(), 1450);
        assert_eq!(flows.largest(), 1350);
    }
}
