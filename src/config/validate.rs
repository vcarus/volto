use std::ops::RangeInclusive;

use anyhow::{Result, bail};

use super::filter::{filter_refusal, level_filter, normalise_filter};
use super::refused;
use super::{
    Auth, Config, INITIAL_RTT_RANGE_MS, Limits, MAX_EXPECTED_SNI, MAX_IDLE_TIMEOUT_CEILING,
    MAX_INITIAL_MTU, MAX_MTU_UPPER_BOUND, MAX_SHUTDOWN_GRACE, MAX_SOCKET_BUFFER,
    MAX_STREAMS_BIDI_CEILING, MAX_TARGETS_PER_CONN_CEILING, MIN_INITIAL_MTU, ObfuscationKey,
    Security, Server,
};

impl Config {
    /// Checks everything that TOML deserialization cannot express.
    ///
    /// Every error names the offending field so the operator does not have to guess which key is
    /// wrong. Startup, `--check-config` and a reload all call this, so each of them refuses what it
    /// refuses. Checks are ordered cheapest first, so a syntactic mistake is reported without
    /// touching the filesystem.
    ///
    /// Every refusal of a value is marked as a refusal of the file (`config::refused`). Of the
    /// checks on the files the configuration names, a path that is not a file is not marked, since
    /// it may be one at the next start; what those files hold is marked where it is refused.
    pub fn validate(&self) -> Result<()> {
        self.validate_values().map_err(refused)?;
        validate_certificate_paths(&self.server)
    }

    /// Every check of [`Config::validate`] that reads no file.
    fn validate_values(&self) -> Result<()> {
        validate_log_level(&self.log.level)?;
        validate_server(&self.server)?;
        validate_limits(&self.limits)?;
        validate_auth(&self.auth)?;
        validate_security(&self.security)?;
        validate_require_ech(&self.security, &self.server)?;
        validate_fec(self.server.fec, self.server.obfuscation_key.as_ref())?;
        validate_ech_previous_key(&self.server)?;
        validate_ml_dsa_pair(&self.server)
    }
}

/// `security.require_ech` needs `server.ech_key`.
///
/// Without a key no ClientHello can open, so the gate would drop every client without a word, which
/// is the silent misconfiguration D106's validation exists to refuse.
fn validate_require_ech(security: &Security, server: &Server) -> Result<()> {
    if security.require_ech && server.ech_key.is_none() {
        bail!(
            "security.require_ech = true needs server.ech_key: without an ECH key no \
             handshake can carry ECH, so every client would be dropped without a reply"
        );
    }
    Ok(())
}

/// `server.fec` needs `server.obfuscation_key`, from which the keys of the layer's trailer are
/// derived. The server's file and `bauta`'s name the two keys alike.
pub(crate) fn validate_fec(fec: bool, obfuscation_key: Option<&ObfuscationKey>) -> Result<()> {
    if fec && obfuscation_key.is_none() {
        bail!(
            "server.fec = true needs server.obfuscation_key: the trailer that forward error \
             correction adds to each datagram is sealed under keys derived from it"
        );
    }
    Ok(())
}

/// `server.ech_previous_key` needs `server.ech_key`.
///
/// The previous key is the one a rotation still accepts beside the current one, so without a
/// current key there is nothing for clients to move to. That the two keys differ in config_id needs
/// both files, and [`validate_certificate_paths`] checks it with them (`EchKeySet::load`).
fn validate_ech_previous_key(server: &Server) -> Result<()> {
    if server.ech_previous_key.is_some() && server.ech_key.is_none() {
        bail!(
            "server.ech_previous_key needs server.ech_key: the previous key is accepted beside \
             the current one during a rotation, and there is no current key"
        );
    }
    Ok(())
}

/// `server.ml_dsa_cert` and `server.ml_dsa_key` are set together or not at all (D146).
///
/// One without the other is a chain with no key or a key with no chain, which the server could
/// only ignore.
fn validate_ml_dsa_pair(server: &Server) -> Result<()> {
    match (&server.ml_dsa_cert, &server.ml_dsa_key) {
        (Some(_), None) => bail!(
            "server.ml_dsa_cert needs server.ml_dsa_key: the ML-DSA certificate chain and its \
             private key are set together or not at all"
        ),
        (None, Some(_)) => bail!(
            "server.ml_dsa_key needs server.ml_dsa_cert: the ML-DSA certificate chain and its \
             private key are set together or not at all"
        ),
        _ => Ok(()),
    }
}

/// Validates `[server]` apart from the certificate and key paths, which
/// [`validate_certificate_paths`] checks last.
fn validate_server(server: &Server) -> Result<()> {
    if server.alpn.is_empty() {
        bail!("server.alpn must list at least one protocol identifier");
    }
    for (i, id) in server.alpn.iter().enumerate() {
        if id.is_empty() {
            bail!("server.alpn[{i}] is empty");
        }
        // An ALPN identifier is length-prefixed with a single byte on the wire, so it cannot exceed
        // 255 bytes.
        if id.len() > 255 {
            bail!(
                "server.alpn[{i}] is {} bytes, the wire format allows at most 255",
                id.len()
            );
        }
    }

    Bound {
        key: "server.shutdown_grace",
        value: server.shutdown_grace,
        range: 0..=MAX_SHUTDOWN_GRACE,
        unit: " seconds",
        why: "a longer drain outlives the service manager's own kill timeout, and 0 \
              closes every tunnel at once",
    }
    .check()?;

    Ok(())
}

/// An integer key, the inclusive range its value must fall in, and why the range ends where it
/// does.
pub(crate) struct Bound {
    pub(crate) key: &'static str,
    pub(crate) value: u64,
    pub(crate) range: RangeInclusive<u64>,
    /// Appended to both ends of the range, e.g. `" seconds"`; empty for a count.
    pub(crate) unit: &'static str,
    pub(crate) why: &'static str,
}

impl Bound {
    /// The one refusal every range in the configuration shares, `bauta`'s included.
    pub(crate) fn check(&self) -> Result<()> {
        if !self.range.contains(&self.value) {
            bail!(
                "{} = {} must be between {} and {}{}; {}",
                self.key,
                self.value,
                self.range.start(),
                self.range.end(),
                self.unit,
                self.why
            );
        }
        Ok(())
    }
}

/// A socket buffer size as a [`Bound`] value. `usize` is never wider than 64 bits on a target this
/// builds for, and a value that did not fit would still be refused as past the ceiling.
fn wide(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// Validates `[limits]`.
///
/// Every numeric key is a [`Bound`] except two. `max_connections` has no range, since `0` removes
/// the cap and every other value is a count. `keep_alive_interval` is judged against
/// `max_idle_timeout` by [`validate_keep_alive`]. The enum and boolean keys are not checked here,
/// because parsing admits only their valid values. The keys are checked in the order listed, the
/// keep-alive after the idle timeout it depends on.
fn validate_limits(limits: &Limits) -> Result<()> {
    let timers_and_counts = [
        Bound {
            key: "limits.udp_session_timeout",
            value: limits.udp_session_timeout,
            range: 1..=MAX_IDLE_TIMEOUT_CEILING,
            unit: " seconds",
            why: "0 is not a timeout, and the value is added to the clock to make a deadline",
        },
        Bound {
            key: "limits.connect_timeout",
            value: limits.connect_timeout,
            range: 0..=MAX_IDLE_TIMEOUT_CEILING,
            unit: " seconds",
            why: "the value is added to the clock to make a deadline, and 0 disables the budget",
        },
        Bound {
            key: "limits.max_targets_per_conn",
            value: limits.max_targets_per_conn.into(),
            range: 1..=MAX_TARGETS_PER_CONN_CEILING.into(),
            unit: "",
            why: "0 refuses every tunnel, and every tunnel costs a file descriptor",
        },
        Bound {
            key: "limits.max_streams_bidi",
            value: limits.max_streams_bidi.into(),
            range: 1..=MAX_STREAMS_BIDI_CEILING.into(),
            unit: "",
            why: "0 lets no tunnel open, and a stream slot is reserved for every unit of \
                  the credit when it is granted, so the whole value is paid by a \
                  connection's first authenticated request",
        },
        Bound {
            key: "limits.max_idle_timeout",
            value: limits.max_idle_timeout,
            range: 1..=MAX_IDLE_TIMEOUT_CEILING,
            unit: " seconds",
            why: "0 is not a timeout, and past an hour any relay's conntrack entry has \
                  expired long before",
        },
    ];
    let sizes = [
        Bound {
            key: "limits.initial_mtu",
            value: limits.initial_mtu.into(),
            range: MIN_INITIAL_MTU.into()..=MAX_INITIAL_MTU.into(),
            unit: " bytes",
            why: "QUIC needs at least the lower end (RFC 9000 §14), and the value is a UDP \
                  payload size, of which an Ethernet frame leaves at most the upper end \
                  over IPv6, so a larger handshake packet is dropped by the path with \
                  nothing to fall back to",
        },
        // The ceiling in effect. An absent key resolves to a value in this range by construction
        // (`Limits::mtu_upper_bound`), once `initial_mtu` is in its own, so only a ceiling the file
        // writes can be refused.
        Bound {
            key: "limits.mtu_upper_bound",
            value: limits.mtu_upper_bound().into(),
            range: limits.initial_mtu.into()..=MAX_MTU_UPPER_BOUND.into(),
            unit: " bytes",
            why: "discovery searches upward from limits.initial_mtu, so a ceiling below \
                  it describes a search that cannot happen, and an Ethernet frame leaves \
                  at most the upper end of UDP payload over IPv4",
        },
        Bound {
            key: "limits.initial_rtt_ms",
            value: limits.initial_rtt_ms,
            range: INITIAL_RTT_RANGE_MS,
            unit: " milliseconds",
            why: "it seeds the handshake retransmission timers, and a value below the real \
                  path RTT retransmits packets that were never lost",
        },
        // Refused rather than truncated on the way to the kernel; see `MAX_SOCKET_BUFFER`.
        Bound {
            key: "limits.socket_recv_buffer",
            value: wide(limits.socket_recv_buffer),
            range: 0..=wide(MAX_SOCKET_BUFFER),
            unit: " bytes",
            why: SOCKET_BUFFER_WHY,
        },
        Bound {
            key: "limits.socket_send_buffer",
            value: wide(limits.socket_send_buffer),
            range: 0..=wide(MAX_SOCKET_BUFFER),
            unit: " bytes",
            why: SOCKET_BUFFER_WHY,
        },
    ];

    timers_and_counts.iter().try_for_each(Bound::check)?;
    validate_keep_alive(limits)?;
    sizes.iter().try_for_each(Bound::check)
}

/// The reason both socket buffer keys share.
const SOCKET_BUFFER_WHY: &str = "the value is passed to setsockopt as a signed 32-bit \
                                 integer, so a larger one is truncated before the kernel \
                                 sees it, and 0 keeps the operating system default";

/// Whether `keep_alive_interval` is strictly below half of `max_idle_timeout` (or disabled with
/// `0`).
///
/// Written as `interval < ceil(idle / 2)` rather than the more obvious `interval * 2 < idle`: both
/// admit the same pairs of integers, and this form cannot overflow. The doubling overflows above
/// `u64::MAX / 2`, which the file can hold, and the release profile keeps overflow checks on (D86,
/// D169).
pub(crate) fn keep_alive_valid(keep_alive_interval: u64, max_idle_timeout: u64) -> bool {
    keep_alive_interval == 0 || keep_alive_interval < max_idle_timeout.div_ceil(2)
}

/// `limits.keep_alive_interval` against `limits.max_idle_timeout`, the one `[limits]` rule that is
/// not a fixed range.
fn validate_keep_alive(limits: &Limits) -> Result<()> {
    // Strictly below half; see `DEFAULT_KEEP_ALIVE_INTERVAL`.
    if !keep_alive_valid(limits.keep_alive_interval, limits.max_idle_timeout) {
        // The ceiling on this field is 3600 seconds, so the halving is always exact in an `f64`;
        // `From` has no `u64` impl to say so.
        #[allow(clippy::as_conversions)]
        let half = limits.max_idle_timeout as f64 / 2.0;
        bail!(
            "limits.keep_alive_interval = {} must be less than half of \
             limits.max_idle_timeout = {} (i.e. below {}), so that a lost keep-alive \
             packet cannot let the connection time out",
            limits.keep_alive_interval,
            limits.max_idle_timeout,
            half
        );
    }

    Ok(())
}

/// Validates `[auth]`.
fn validate_auth(auth: &Auth) -> Result<()> {
    for (i, user) in auth.users.iter().enumerate() {
        if user.username.is_empty() {
            bail!("auth.users[{i}].username is empty");
        }
        if user.username.contains(':') {
            // RFC 7617 §2: the colon separates user-id from password inside the credentials, so a
            // user-id containing one is unusable.
            bail!(
                "auth.users[{i}].username contains a colon, which RFC 7617 §2 does not allow \
                 in HTTP Basic credentials"
            );
        }
        if user.username.len() > crate::logfmt::MAX_TOKEN {
            // Over `logfmt::MAX_TOKEN` a name could never clear its own failures (see `MAX_TOKEN`).
            // The name is not echoed: nothing out of `[auth]` goes to stderr.
            bail!(
                "auth.users[{i}].username is {} bytes, over the {}-byte limit a user-id has \
                 to stay within to be told apart in the logs and in the authentication \
                 failure counters",
                user.username.len(),
                crate::logfmt::MAX_TOKEN
            );
        }
        if user.password.is_empty() {
            bail!("auth.users[{i}].password is empty");
        }
        if let Some(first) = auth.users[..i]
            .iter()
            .position(|other| other.username == user.username)
        {
            // Not echoed either, for the reason given above: the two indices name both entries,
            // which is what it takes to find and fix them.
            bail!("auth.users[{i}].username duplicates auth.users[{first}].username");
        }
    }

    Ok(())
}

/// Validates `[security]`.
fn validate_security(security: &Security) -> Result<()> {
    if let Some(i) = security.denied_ports.iter().position(|port| *port == 0) {
        bail!("security.denied_ports[{i}] is 0, which is not a usable port");
    }

    for (i, name) in security.expected_sni.iter().enumerate() {
        validate_expected_sni(i, name)?;
    }

    Ok(())
}

/// Checks that each certificate chain and key (`server.cert` and `server.key`, and the ML-DSA pair
/// when set) name files, that each leaf certificate is one the server's TLS takes, and that
/// `server.ech_key` and `server.ech_previous_key`, when set, are usable ECH key files with
/// different config_ids. The only check that touches the filesystem, so [`Config::validate`] runs
/// it last.
///
/// A path that is not a file is not marked as a refusal of a file's content: a file system mounted
/// late, or a permission on a directory, makes a file that exists read as none here. `check_leaf`
/// and the ECH key's loader mark their own refusals.
fn validate_certificate_paths(server: &Server) -> Result<()> {
    for (pair, cert, key) in server.pairs() {
        if !cert.is_file() {
            bail!("{} = {} is not a file", pair.cert(), cert.display());
        }
        if !key.is_file() {
            bail!("{} = {} is not a file", pair.key(), key.display());
        }
        // A leaf the server's TLS would refuse at startup is refused here too, in the same words
        // (`tls::check_leaf`). A file that does not read as a certificate chain at all is left to
        // startup, which reports it.
        if let Ok(certs) = crate::tls::load_certs(pair, cert)
            && let Some(leaf) = certs.first()
        {
            crate::tls::check_leaf(pair, leaf)?;
        }
    }
    // Read and checked whole, not only found: the private key, the ECHConfig, the public name and
    // that the two halves belong together. A client holds this ECHConfigList as typed in, so a file
    // the server would refuse at startup is refused here too, which is what `--check-config` and a
    // reload promise.
    if let Some(path) = &server.ech_key {
        crate::tls::EchKeySet::load(path, server.ech_previous_key.as_deref())?;
    }

    Ok(())
}

/// Validates `log.level`.
///
/// The value is normalised by [`normalise_filter`], which is also what the server installs. A
/// directive list's syntax is judged first, by building the filter the server would install
/// ([`level_filter`]); a bare word needs no build, since [`filter_refusal`] judges it whole. Then
/// the normalised value is held to [`filter_refusal`], the rule `RUST_LOG` is held to as well.
pub(crate) fn validate_log_level(level: &str) -> Result<()> {
    let level = normalise_filter(level);
    if level.contains([',', '=', '[', ']', '{', '}']) {
        level_filter(&level)?;
    }
    match filter_refusal("log.level", &level) {
        Some(refusal) => bail!("{}", refusal.message()),
        None => Ok(()),
    }
}

/// Validates one `security.expected_sni` entry.
///
/// Rejected rather than normalised away, because every one of these is a name an operator meant to
/// type and none of them can ever match: a name that cannot appear in a ClientHello turns the gate
/// into a server nobody can reach. That failure is silent by construction: the gate gives a refused
/// handshake no answer, so the operator would see a working service that no client can open.
///
//= https://www.rfc-editor.org/rfc/rfc6066#section-3
//# The hostname is represented as a byte
//# string using ASCII encoding without a trailing dot.
fn validate_expected_sni(index: usize, name: &str) -> Result<()> {
    let bare = crate::names::root_relative(name);

    if bare.is_empty() {
        bail!("security.expected_sni[{index}] is empty, which is not a host name");
    }

    // One trailing dot spells the root and is stripped above; any other empty label is refused
    // here, because no ClientHello carries that form and `ServerName::try_from` would catch it only
    // in a warning.
    if bare.split('.').any(str::is_empty) {
        bail!(
            "security.expected_sni[{index}] = {name:?} has an empty label; a host name \
             has no leading dot and no two dots in a row, and only one trailing dot, \
             which spells the root"
        );
    }

    if bare.len() > MAX_EXPECTED_SNI {
        bail!(
            "security.expected_sni[{index}] is {} bytes; a DNS host name is at most \
             {MAX_EXPECTED_SNI}, so no ClientHello could ever carry it",
            bare.len()
        );
    }

    if bare.contains('*') {
        bail!(
            "security.expected_sni[{index}] = {name:?} looks like a wildcard, and this \
             list is matched name for name: write out each host it should accept"
        );
    }

    if let Some(bad) = bare
        .chars()
        .find(|c| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '.' | '_'))
    {
        bail!(
            "security.expected_sni[{index}] = {name:?} contains {bad:?}; a server_name \
             carries an ASCII DNS host name, so an internationalized domain goes here \
             in its A-label form (xn--...)"
        );
    }

    // IPv6 literals already fail the character set above.
    //
    //= https://www.rfc-editor.org/rfc/rfc6066#section-3
    //# Literal IPv4 and IPv6 addresses are not permitted in "HostName".
    if bare.parse::<std::net::Ipv4Addr>().is_ok() {
        bail!(
            "security.expected_sni[{index}] = {name:?} is an IP address literal, which \
             RFC 6066 §3 does not permit in a server_name, so no conforming client can \
             send it and the gate would refuse every handshake without a reply. Name the \
             host the certificate is issued for instead"
        );
    }

    // The second SNI gate reads the client's name through `names::host_name` and treats a name it
    // refuses as no name, so an entry that judge refuses admits no client. The checks above refuse
    // a subset of what it refuses and keep their own messages; this is the judge itself, so the two
    // cannot disagree. What it adds: a label is at most 63 bytes, no label starts or ends with `-`,
    // and the last label is not a number (all digits, or `0x` and hex digits).
    if crate::names::host_name(bare).is_none() {
        bail!(
            "security.expected_sni[{index}] = {name:?} is not a DNS host name the server's \
             TLS accepts, so the gate would refuse every handshake that names it: a label \
             is at most 63 bytes and does not start or end with '-', and the last label is \
             not a number"
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests;
