use std::path::Path;

use super::{Config, DEFAULT_KEEP_ALIVE_INTERVAL, EXAMPLE_PLACEHOLDER_PASSWORD, Limits};

impl Limits {
    /// Configured UDP socket receive buffer size in bytes, or `0` to keep the OS default.
    pub fn socket_recv_buffer(&self) -> usize {
        self.socket_recv_buffer
    }

    /// Configured UDP socket send buffer size in bytes, or `0` to keep the OS default.
    pub fn socket_send_buffer(&self) -> usize {
        self.socket_send_buffer
    }
}

/// Ports that `security.denied_ports` may hold but that clients depend on.
///
/// Each row is a port and the reason the warning gives for it. A port on this list in
/// `denied_ports` draws one warning with its own reason.
const PORTS_CLIENTS_NEED: &[(u16, &str)] = &[
    (
        53,
        "every DNS query a client sends through the proxy is refused, which breaks name \
         resolution for a client that resolves names through the tunnel. Surge's UDP relay \
         test is such a query, so Surge will report the policy's UDP relay as failing",
    ),
    (
        123,
        "every NTP query a client sends through the proxy is refused, and a device that \
         sends all of its traffic through the tunnel sets its clock with one",
    ),
];

impl Config {
    /// Settings that are legal but that an operator should be told about.
    ///
    /// Returned rather than logged, so the caller can emit them *after* the tracing subscriber
    /// exists and so they can be asserted on in tests. A warning logged during `load()` would be
    /// written to a subscriber that has not been installed yet, which is nowhere.
    ///
    /// On Unix this calls `std::fs::metadata` on up to four configured private key paths, and it
    /// also opens and inspects each configured certificate/key pair and (when
    /// `security.expected_sni` is non-empty) each configured ECH key file to check SNI coverage,
    /// certificate validity-window ordering, private-key pairing, and ECH public-name overlap, so
    /// it performs blocking filesystem I/O and not only a walk over the parsed configuration.
    /// `ReloadHandle::reload` calls it before it takes the lock on the live generation for that
    /// reason.
    ///
    /// The warnings come in groups, each from its own function, in this order.
    pub fn warnings(&self) -> Vec<String> {
        let (ech_key, ech_previous_key) = if self.security.expected_sni.is_empty() {
            (None, None)
        } else {
            (
                self.server
                    .ech_key
                    .as_deref()
                    .and_then(|path| crate::tls::EchKey::load(path).ok()),
                self.server
                    .ech_previous_key
                    .as_deref()
                    .and_then(|path| crate::tls::EchKey::load(path).ok()),
            )
        };
        self.warnings_with_ech_keys(ech_key.as_ref(), ech_previous_key.as_ref())
    }

    /// [`Self::warnings`] reusing an [`crate::tls::EchKeySet`] the caller already loaded, so
    /// `SIGHUP` does not re-open the ECH key files from disk after `server_config` builds TLS.
    pub(crate) fn warnings_with_ech(&self, ech: Option<&crate::tls::EchKeySet>) -> Vec<String> {
        self.warnings_with_ech_keys(
            ech.map(|set| set.current().as_ref()),
            ech.and_then(|set| set.previous().map(std::sync::Arc::as_ref)),
        )
    }

    /// Inspects the configured TLS chains and runs the warning checks with caller-supplied ECH
    /// keys.
    fn warnings_with_ech_keys(
        &self,
        ech_key: Option<&crate::tls::EchKey>,
        ech_previous_key: Option<&crate::tls::EchKey>,
    ) -> Vec<String> {
        let classical = crate::tls::inspect_classical_identity(
            &self.server.cert,
            &self.server.key,
            &self.security.expected_sni,
        )
        .ok();
        let ml_dsa = match (&self.server.ml_dsa_cert, &self.server.ml_dsa_key) {
            (Some(cert), Some(key)) => crate::tls::inspect_ml_dsa_identity(cert, key).ok(),
            _ => None,
        };
        self.warnings_with_inspections(
            classical.as_ref(),
            ml_dsa.as_ref(),
            ech_key,
            ech_previous_key,
        )
    }

    /// [`Self::warnings`] reusing preflight TLS and ECH inspections the caller already loaded, so
    /// `--diagnostics` parses each PEM file once.
    #[doc(hidden)]
    pub fn warnings_with_inspections(
        &self,
        classical: Option<&crate::tls::IdentityInspection>,
        ml_dsa: Option<&crate::tls::IdentityInspection>,
        ech_key: Option<&crate::tls::EchKey>,
        ech_previous_key: Option<&crate::tls::EchKey>,
    ) -> Vec<String> {
        let mut warnings = Vec::new();
        self.access_warnings(&mut warnings);
        #[cfg(unix)]
        self.key_file_warnings(&mut warnings);
        self.handshake_warnings(&mut warnings, classical, ml_dsa, ech_key, ech_previous_key);
        self.tunnel_warnings(&mut warnings);
        self.unbounded_peer_warnings(&mut warnings);
        self.path_warnings(&mut warnings);
        self.disabled_safeguard_warnings(&mut warnings);
        warnings
    }

    /// Who can use this server, and who can read its passwords.
    fn access_warnings(&self, warnings: &mut Vec<String>) {
        if self.auth.users.is_empty() {
            warnings.push(
                "[auth].users is empty, so authentication is DISABLED: this is an open proxy and \
                 anyone who can reach the port can use it. Add users before exposing it."
                    .to_owned(),
            );
        }

        // The sibling of the warning above, for a table that is not empty and admits everybody
        // anyway. The example is meant to be edited and is startable unedited, so this is the one
        // mistake that leaves a server authenticating against a secret published in the repository.
        // The entries are named by index and the password is not printed, for the reason
        // `parse_error` gives: nothing out of `[auth]` goes to stderr.
        let placeholders: Vec<String> = self
            .auth
            .users
            .iter()
            .enumerate()
            .filter(|(_, user)| user.password == EXAMPLE_PLACEHOLDER_PASSWORD)
            .map(|(i, _)| format!("auth.users[{i}]"))
            .collect();
        if !placeholders.is_empty() {
            warnings.push(format!(
                "{} still carries the placeholder password shipped in \
                 script/config.example.toml, which is published with the source: anyone who \
                 can reach the port can authenticate. Replace it with a long random secret \
                 and reload.",
                placeholders.join(", ")
            ));
        }

        // The file holds every password and the obfuscation key in clear text. Group-readable
        // (0640) is the installed state, where the service reads it through its group; a file
        // readable by others is usually a copy made under a permissive umask. A file with neither
        // secret draws no read-only warning, but a world-writable file always warns because any
        // local user could overwrite security policy before the next reload. `file_mode` is set by
        // `load`, on Unix only.
        let secrets = match (
            !self.auth.users.is_empty(),
            self.server.obfuscation_key.is_some(),
        ) {
            (true, false) => Some("the [auth] passwords"),
            (true, true) => Some("the [auth] passwords and server.obfuscation_key"),
            (false, true) => Some("server.obfuscation_key"),
            (false, false) => None,
        };
        if let Some((path, mode)) = &self.file_mode {
            if let Some(secrets) = secrets {
                if let Some(warning) = readable_by_others(path, *mode, secrets) {
                    warnings.push(warning);
                }
            } else if mode & 0o002 != 0 {
                let access = if mode & 0o004 != 0 {
                    "read and write"
                } else {
                    "write"
                };
                warnings.push(format!(
                    "the configuration file {} has mode {:04o}, so every user on this host can \
                     {access} it. Run chmod o= {} to keep it to its owner and group.",
                    path.display(),
                    mode & 0o7777,
                    path.display()
                ));
            }
        }
    }

    /// Private key files that every user on the host can read or write.
    ///
    /// A warning and never a refusal, so that a host that starts today still starts. Group access
    /// draws nothing: the installer gives each key mode 0640 under the group `volto`, through which
    /// the service reads it. A file whose mode cannot be read draws nothing either; reading it is
    /// what startup or the reload then refuses, with the reason. Only the mode is read, never the
    /// file.
    #[cfg(unix)]
    fn key_file_warnings(&self, warnings: &mut Vec<String>) {
        use std::os::unix::fs::PermissionsExt as _;

        let server = &self.server;
        let tls_keys = server.pairs().map(|(pair, _, key)| (pair.key(), key));
        let ech_keys = [
            ("server.ech_key", server.ech_key.as_deref()),
            (
                "server.ech_previous_key",
                server.ech_previous_key.as_deref(),
            ),
        ]
        .into_iter()
        .filter_map(|(setting, path)| Some((setting, path?)));
        for (setting, path) in tls_keys.chain(ech_keys) {
            // `metadata` follows a symbolic link, so the mode judged is the one of the file the
            // server reads.
            if let Ok(metadata) = std::fs::metadata(path)
                && let Some(warning) =
                    key_open_to_others(setting, path, metadata.permissions().mode())
            {
                warnings.push(warning);
            }
        }
    }

    /// Settings under which every client, or every client but those sending one name, fails its
    /// handshake with no explanation.
    ///
    /// A typo in `expected_sni` makes the server silent, and silence is what the gate is for, so
    /// this is the one place the mistake can be noticed. The classical leaf certificate is read
    /// here because this runs before the TLS configuration exists; one that cannot be read is left
    /// for the bind to refuse, loudly. The ML-DSA chain is not judged: only a client that offers
    /// ML-DSA alone gets it (D146), and `bauta` checks the leaf's fingerprint and no name, so a
    /// name that chain does not cover fails no handshake.
    fn handshake_warnings(
        &self,
        warnings: &mut Vec<String>,
        classical: Option<&crate::tls::IdentityInspection>,
        ml_dsa: Option<&crate::tls::IdentityInspection>,
        ech_key: Option<&crate::tls::EchKey>,
        ech_previous_key: Option<&crate::tls::EchKey>,
    ) {
        // `h3` is the identifier a client offers for HTTP/3 unless it is configured with another,
        // and this server speaks HTTP/3 under whichever identifier the handshake picks. A list
        // without `h3` is legal (the key exists for interop debugging), and a client configured
        // with one of its identifiers is served. Every other client is refused in the handshake,
        // which is the mistake this warning names.
        if !self.server.alpn.iter().any(|id| id == "h3") {
            warnings.push(format!(
                "server.alpn = [{}] does not offer \"h3\", the identifier a client offers \
                 unless it is configured with another. Such a client is refused during the \
                 TLS handshake with no_application_protocol, an alert that carries no \
                 explanation of its own, so to it the server reads as unreachable rather \
                 than as misconfigured. A client configured to offer one of the listed \
                 identifiers is served",
                self.server.alpn.join(", ")
            ));
        }

        if self.server.alpn.len() > 1 {
            let mut seen_alpn = std::collections::HashSet::with_capacity(self.server.alpn.len());
            let mut warned_alpn = std::collections::HashSet::new();
            for id in &self.server.alpn {
                if !seen_alpn.insert(id.as_str()) && warned_alpn.insert(id.as_str()) {
                    warnings.push(format!(
                        "server.alpn lists \"{id}\" more than once; duplicate ALPN entries have \
                         no effect and usually indicate a copy-paste mistake."
                    ));
                }
            }
        }

        // Deduplicate after root-relative ASCII case-folding so duplicate entries warn once each
        // and do not emit duplicate ECH public_name overlap warnings for the same normalized name.
        // Skip map and vector allocations when `expected_sni` is empty (the default) or singleton.
        let mut unique_sni: Vec<&str> = Vec::new();
        if self.security.expected_sni.len() == 1 {
            unique_sni.push(self.security.expected_sni[0].as_str());
        } else if self.security.expected_sni.len() > 1 {
            let mut seen_sni: std::collections::HashMap<String, &str> =
                std::collections::HashMap::with_capacity(self.security.expected_sni.len());
            unique_sni.reserve(self.security.expected_sni.len());
            for entry in &self.security.expected_sni {
                let normalized = crate::names::root_relative(entry).to_ascii_lowercase();
                if let Some(earlier) = seen_sni.get(&normalized) {
                    warnings.push(format!(
                        "security.expected_sni lists \"{entry}\", which duplicates earlier entry \
                         \"{earlier}\" (SNI matching is ASCII case-insensitive and ignores a \
                         trailing root dot); remove the duplicate entry."
                    ));
                } else {
                    seen_sni.insert(normalized, entry.as_str());
                    unique_sni.push(entry.as_str());
                }
            }
        }

        // Reuse the single inspection of each configured certificate/key pair for SAN coverage
        // (classical only, D146), validity-window ordering, and private-key pairing. Unreadable
        // keys stay silent so unprivileged `--check-config` runs on `0640 root:volto` keys draw no
        // spurious warning.
        for (pair, cert_path, key_path) in self.server.pairs() {
            let inspection = match pair {
                crate::tls::Pair::Classical => classical,
                crate::tls::Pair::MlDsa => ml_dsa,
            };
            let Some(info) = inspection else {
                continue;
            };
            if pair == crate::tls::Pair::Classical {
                for name in &info.uncovered_sni {
                    warnings.push(format!(
                        "security.expected_sni names \"{name}\", which {} = {} does not \
                         cover: a client that verifies the certificate by that name fails its \
                         handshake, and one that sends any other name is dropped by the SNI \
                         gate without a reply. Check the name for a typo, or that the \
                         certificate was issued for it.",
                        pair.cert(),
                        cert_path.display()
                    ));
                }
            }
            if !info.window_ordered {
                warnings.push(format!(
                    "{} = {} has an invalid validity window: not_before ({}) is not before \
                     not_after ({}): every client that checks certificate validity will refuse \
                     the handshake.",
                    pair.cert(),
                    cert_path.display(),
                    info.not_before,
                    info.not_after
                ));
            }
            if let crate::tls::KeyMatch::Mismatched(reason) = &info.key_match {
                warnings.push(format!(
                    "{} = {} does not match {} = {} ({reason}): startup and reload will refuse \
                     this certificate/key pair.",
                    pair.cert(),
                    cert_path.display(),
                    pair.key(),
                    key_path.display()
                ));
            }
        }

        if !unique_sni.is_empty() {
            for (setting, key) in [
                ("server.ech_key", ech_key),
                ("server.ech_previous_key", ech_previous_key),
            ] {
                let Some(key) = key else {
                    continue;
                };
                let public_name = crate::names::root_relative(key.public_name());
                for entry in &unique_sni {
                    if crate::names::root_relative(entry).eq_ignore_ascii_case(public_name) {
                        warnings.push(format!(
                            "security.expected_sni contains \"{entry}\", which matches the ECH \
                             public_name \"{}\" of {setting}: placing the outer ECH cover name in \
                             security.expected_sni admits unencrypted probes carrying the public \
                             name when security.require_ech = false and never matches the \
                             encrypted inner SNI when security.require_ech = true. List only the \
                             inner proxy host names in security.expected_sni.",
                            key.public_name()
                        ));
                    }
                }
            }
        }
    }

    /// How long a tunnel lasts and what it may reach.
    fn tunnel_warnings(&self, warnings: &mut Vec<String>) {
        if self.limits.udp_session_timeout < 120 {
            warnings.push(format!(
                "limits.udp_session_timeout = {} is below the two minutes RFC 9298 §3.1 \
                 recommends; long-lived UDP flows may be cut off, and it is also how long \
                 a write in a half-closed TCP tunnel has to complete in before that tunnel \
                 is cut",
                self.limits.udp_session_timeout
            ));
        }

        if self.security.allow_private_networks {
            warnings.push(
                "security.allow_private_networks is on: clients can reach loopback, RFC 1918, \
                 link-local, unique local and the other special-purpose ranges that are refused \
                 by default (docs/configuration.md lists them) through this proxy, including \
                 services that trust 127.0.0.1"
                    .to_owned(),
            );
        }

        for (port, reason) in PORTS_CLIENTS_NEED {
            if self.security.denied_ports.contains(port) {
                warnings.push(format!("security.denied_ports contains {port}: {reason}"));
            }
        }

        let mut seen_ports =
            std::collections::HashSet::with_capacity(self.security.denied_ports.len());
        let mut warned_ports = std::collections::HashSet::new();
        for &port in &self.security.denied_ports {
            if !seen_ports.insert(port) && warned_ports.insert(port) {
                warnings.push(format!(
                    "security.denied_ports lists port {port} more than once; duplicate port \
                     entries have no effect."
                ));
            }
        }

        if self.limits.max_targets_per_conn > self.limits.max_streams_bidi {
            warnings.push(format!(
                "limits.max_targets_per_conn = {} exceeds limits.max_streams_bidi = {}: every \
                 TCP CONNECT and CONNECT-UDP tunnel occupies one bidirectional HTTP/3 stream, so \
                 a connection can never use more than {} concurrent tunnels while fd_budget still \
                 reserves descriptors for max_targets_per_conn. Raise limits.max_streams_bidi or \
                 lower limits.max_targets_per_conn.",
                self.limits.max_targets_per_conn,
                self.limits.max_streams_bidi,
                self.limits.max_streams_bidi
            ));
        }
    }

    /// A cap on what a peer can try that has been removed.
    fn unbounded_peer_warnings(&self, warnings: &mut Vec<String>) {
        if self.limits.max_connections == 0 {
            warnings.push(
                "limits.max_connections = 0 removes the cap on simultaneous connections: \
                 an unauthenticated peer can open as many as it likes, each with its own \
                 receive buffers"
                    .to_owned(),
            );
        }

        if self.security.max_auth_failures == 0 && !self.auth.users.is_empty() {
            warnings.push(
                "security.max_auth_failures = 0 lets one connection retry credentials \
                 without limit; guessing then costs a single QUIC handshake"
                    .to_owned(),
            );
        }
    }

    /// What keeps an idle connection alive on the path, and the packet size.
    fn path_warnings(&self, warnings: &mut Vec<String>) {
        if self.limits.keep_alive_interval == 0 {
            const BASE: &str = "limits.keep_alive_interval = 0 disables QUIC keep-alives: \
                                behind a relay doing UDP DNAT, an idle connection will be \
                                dropped when the relay's conntrack entry expires (30s by \
                                default)";
            // At 30 or below the idle timeout fires first, and both ends know.
            let warning = if self.limits.max_idle_timeout > 30 {
                format!(
                    "{BASE} even though both ends still believe it is alive, since \
                     limits.max_idle_timeout is {}s",
                    self.limits.max_idle_timeout
                )
            } else {
                BASE.to_owned()
            };
            warnings.push(warning);
        } else if self.limits.keep_alive_interval >= 30 {
            warnings.push(format!(
                "limits.keep_alive_interval = {}s meets or exceeds the typical 30s UDP conntrack \
                 timeout of NATs and relays doing UDP DNAT: an idle connection can be dropped \
                 silently even though limits.max_idle_timeout is {}s; keep it below 30s \
                 ({} by default)",
                self.limits.keep_alive_interval,
                self.limits.max_idle_timeout,
                DEFAULT_KEEP_ALIVE_INTERVAL,
            ));
        }

        if !self.limits.mtu_discovery {
            warnings.push(format!(
                "limits.mtu_discovery is off: the packet size starts at \
                 limits.initial_mtu = {} bytes and is never probed larger; it can still \
                 fall to 1200 if quinn's black-hole detector fires, and nothing brings it \
                 back up. Deliberate on a path that black-holes large packets, a throughput \
                 loss anywhere else",
                self.limits.initial_mtu
            ));

            if let Some(upper_bound) = self.limits.mtu_upper_bound {
                warnings.push(format!(
                    "limits.mtu_upper_bound = {} has no effect while limits.mtu_discovery \
                     is off: the value is a ceiling for the upward search, and there is no \
                     search to bound",
                    upper_bound
                ));
            }
        }
    }

    /// A protection that is on by default and has been switched off.
    fn disabled_safeguard_warnings(&self, warnings: &mut Vec<String>) {
        if self.log.keylog {
            warnings.push(
                "log.keylog is on: TLS secrets are being written to the file named by \
                 SSLKEYLOGFILE, which lets anyone holding that file decrypt every session \
                 through this proxy. Never leave this on in production."
                    .to_owned(),
            );
        }

        if self.security.unanswered_packet_budget == 0 {
            warnings.push(
                "security.unanswered_packet_budget = 0 disables the RFC 9298 §7 amplification \
                 mitigation: a client can make this proxy flood a target that never answers"
                    .to_owned(),
            );
        }

        if self.limits.connect_timeout == 0 {
            warnings.push(
                "limits.connect_timeout = 0 hands the connect wait back to the operating \
                 system: a request for a target that drops SYNs holds its tunnel slot until \
                 the kernel gives up (about two minutes on Linux), and a client that resets \
                 the request stream in the meantime does not shorten that, so a burst of \
                 black-holed targets can spend a connection's whole max_targets_per_conn"
                    .to_owned(),
            );
        }
    }
}

/// Writes the configuration warnings to stderr when the log filter hides them, so that they reach
/// the operator whatever the filter.
///
/// `shown` is whether the filter enables WARN at the target the caller's own warning lines carry.
/// The caller asks, because `tracing::enabled!` judges the target of the place it is written. On a
/// reload the filter is the one in force before the reload, because the binary applies a reloaded
/// `log.level` only after the reload has returned. The warnings say such things as "authentication
/// is DISABLED", and an accepted filter such as `log.level = "error"` hides WARN, so without this
/// copy a file that opens the proxy would leave no line anywhere.
///
/// One line each, `warning: ` first as `--check-config` writes them, and the warning priority `<4>`
/// before that when journald reads stderr.
pub fn copy_hidden_warnings(warnings: &[String], shown: bool) {
    if shown || warnings.is_empty() {
        return;
    }
    // Each warning contributes `"warning: "` (9 bytes) plus one `'\n'` separator.
    let cap: usize = warnings.iter().map(|w| w.len() + 10).sum();
    let mut out = String::with_capacity(cap);
    for (i, w) in warnings.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str("warning: ");
        out.push_str(w);
    }
    crate::systemd::write_to_stderr(&out, &tracing::Level::WARN);
}

/// The warning for a configuration file at `path` with permission bits `mode` that every user on
/// the host can read or write, or `None` when others can do neither.
///
/// `secrets` names what the file holds in clear text. The server's file and the client's file are
/// judged by this one rule.
pub(crate) fn readable_by_others(path: &Path, mode: u32, secrets: &str) -> Option<String> {
    let (access, fix) = match (mode & 0o004 != 0, mode & 0o002 != 0) {
        (true, false) => ("read", "chmod o-r"),
        (false, true) => ("write", "chmod o="),
        (true, true) => ("read and write", "chmod o="),
        (false, false) => return None,
    };
    Some(format!(
        "the configuration file {} has mode {:04o}, so every user on this host can {access} \
         it, and it holds {secrets} in clear text. Run {fix} {} to keep it to its \
         owner and group.",
        path.display(),
        mode & 0o7777,
        path.display()
    ))
}

/// The warning for the private key file at `path`, which the configuration key `setting` names,
/// with permission bits `mode` that let every user on the host read or write it, or `None` when
/// they let others do neither.
#[cfg(unix)]
fn key_open_to_others(setting: &str, path: &Path, mode: u32) -> Option<String> {
    let access = match (mode & 0o004 != 0, mode & 0o002 != 0) {
        (true, true) => "read and write",
        (true, false) => "read",
        (false, true) => "write",
        (false, false) => return None,
    };
    Some(format!(
        "{setting} = {} has mode {:04o}, so every user on this host can {access} it, and it \
         holds a private key. Run chmod o= {} to keep it to its owner and group.",
        path.display(),
        mode & 0o7777,
        path.display()
    ))
}

#[cfg(test)]
mod tests;
