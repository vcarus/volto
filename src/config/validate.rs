use std::ops::RangeInclusive;

use anyhow::{Context, Result, bail};

use super::{
    Auth, Config, INITIAL_RTT_RANGE_MS, Limits, MAX_EXPECTED_SNI, MAX_IDLE_TIMEOUT_CEILING,
    MAX_INITIAL_MTU, MAX_MTU_UPPER_BOUND, MAX_SHUTDOWN_GRACE, MAX_SOCKET_BUFFER,
    MAX_STREAMS_BIDI_CEILING, MAX_TARGETS_PER_CONN_CEILING, MIN_INITIAL_MTU, Security, Server,
};

impl Config {
    /// Checks everything that TOML deserialization cannot express.
    ///
    /// Every error names the offending field so the operator does not have to
    /// guess which key is wrong. Startup, `--check-config` and a reload all
    /// call this, so each of them refuses what it refuses.
    /// Checks are ordered cheapest first, so a syntactic mistake is reported
    /// without touching the filesystem.
    pub fn validate(&self) -> Result<()> {
        validate_log_level(&self.log.level)?;
        validate_server(&self.server)?;
        validate_limits(&self.limits)?;
        validate_auth(&self.auth)?;
        validate_security(&self.security)?;
        validate_require_ech(&self.security, &self.server)?;
        validate_ech_previous_key(&self.server)?;
        validate_certificate_paths(&self.server)?;

        Ok(())
    }
}

/// `security.require_ech` needs `server.ech_key`.
///
/// Without a key no ClientHello can open, so the gate would drop every client
/// without a word, which is the silent misconfiguration D106's validation
/// exists to refuse.
fn validate_require_ech(security: &Security, server: &Server) -> Result<()> {
    if security.require_ech && server.ech_key.is_none() {
        bail!(
            "security.require_ech = true needs server.ech_key: without an ECH key no \
             handshake can carry ECH, so every client would be dropped without a reply"
        );
    }
    Ok(())
}

/// `server.ech_previous_key` needs `server.ech_key`.
///
/// The previous key is the one a rotation still accepts beside the current
/// one, so without a current key there is nothing for the clients to move to
/// and no ECHConfigList to send as retry configs. That the two keys differ in
/// config_id needs both files, and [`validate_certificate_paths`]
/// checks it with them (`EchKeySet::load`).
fn validate_ech_previous_key(server: &Server) -> Result<()> {
    if server.ech_previous_key.is_some() && server.ech_key.is_none() {
        bail!(
            "server.ech_previous_key needs server.ech_key: the previous key is accepted beside \
             the current one during a rotation, and there is no current key"
        );
    }
    Ok(())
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
        // An ALPN identifier is length-prefixed with a single byte on the
        // wire, so it cannot exceed 255 bytes.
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

/// An integer key, the inclusive range its value must fall in, and why the
/// range ends where it does.
struct Bound {
    key: &'static str,
    value: u64,
    range: RangeInclusive<u64>,
    /// Appended to both ends of the range, e.g. `" seconds"`; empty for a count.
    unit: &'static str,
    why: &'static str,
}

impl Bound {
    /// The one refusal every range in the configuration shares.
    fn check(&self) -> Result<()> {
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

/// A socket buffer size as a [`Bound`] value. `usize` is never wider than 64
/// bits on a target this builds for, and a value that did not fit would still
/// be refused as past the ceiling.
fn wide(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// Validates `[limits]`.
///
/// Every numeric key is a [`Bound`] except two. `max_connections` has no
/// range, since `0` removes the cap and every other value is a count.
/// `keep_alive_interval` is judged against `max_idle_timeout` by
/// [`validate_keep_alive`]. The enum and boolean keys are not checked here,
/// because parsing admits only their valid values. The keys are checked in the
/// order listed, the keep-alive after the idle timeout it depends on.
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
        // The ceiling in effect. An absent key resolves to a value in this range
        // by construction (`Limits::mtu_upper_bound`), once `initial_mtu` is in
        // its own, so only a ceiling the file writes can be refused.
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
        // Refused rather than truncated on the way to the kernel; see
        // `MAX_SOCKET_BUFFER`.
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

/// `limits.keep_alive_interval` against `limits.max_idle_timeout`, the one
/// `[limits]` rule that is not a fixed range.
fn validate_keep_alive(limits: &Limits) -> Result<()> {
    // Strictly below half; see `DEFAULT_KEEP_ALIVE_INTERVAL`.
    //
    // Written as `interval >= ceil(idle / 2)` rather than the more obvious
    // `interval * 2 >= idle`: the two reject exactly the same pairs of
    // integers, and this one cannot overflow. The doubling overflows above
    // `u64::MAX / 2`, which the file can hold, and the release profile keeps
    // overflow checks on (D86).
    if limits.keep_alive_interval > 0
        && limits.keep_alive_interval >= limits.max_idle_timeout.div_ceil(2)
    {
        // The ceiling on this field is 3600 seconds, so the halving is
        // always exact in an `f64`; `From` has no `u64` impl to say so.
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
            // RFC 7617 §2: the colon separates user-id from password inside
            // the credentials, so a user-id containing one is unusable.
            bail!(
                "auth.users[{i}].username contains a colon, which RFC 7617 §2 does not allow \
                 in HTTP Basic credentials"
            );
        }
        if user.username.len() > crate::logfmt::MAX_TOKEN {
            // Over `logfmt::MAX_TOKEN` a name could never clear its own
            // failures (see `MAX_TOKEN`). The name is not echoed: nothing out
            // of `[auth]` goes to stderr.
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
            // Not echoed either, for the reason given above: the two
            // indices name both entries, which is what it takes to find
            // and fix them.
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

/// Checks that `server.cert` and `server.key` name files, that the leaf
/// certificate is one the server's TLS takes, and that `server.ech_key` and
/// `server.ech_previous_key`, when set, are usable ECH key files with
/// different config_ids. The only check that touches the filesystem, so
/// [`Config::validate`] runs it last.
fn validate_certificate_paths(server: &Server) -> Result<()> {
    if !server.cert.is_file() {
        bail!("server.cert = {} is not a file", server.cert.display());
    }
    if !server.key.is_file() {
        bail!("server.key = {} is not a file", server.key.display());
    }
    // A leaf the server's TLS would refuse at startup is refused here too, in
    // the same words (`tls::check_leaf`). A file that does not read as a
    // certificate chain at all is left to startup, which reports it.
    if let Ok(certs) = crate::tls::load_certs(&server.cert)
        && let Some(leaf) = certs.first()
    {
        crate::tls::check_leaf(leaf)?;
    }
    // Read and checked whole, not only found: the private key, the ECHConfig,
    // the public name and that the two halves belong together. A client holds
    // this ECHConfigList as typed in, so a file the server would refuse at
    // startup is refused here too, which is what `--check-config` and a
    // reload promise.
    if let Some(path) = &server.ech_key {
        crate::tls::EchKeySet::load(path, server.ech_previous_key.as_deref())?;
    }

    Ok(())
}

/// Levels accepted as a bare `log.level` or `RUST_LOG`.
const LOG_LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];

/// The target of this server's own log lines. Every module's target is this
/// followed by `::`.
const OWN_TARGET: &str = "volto";

/// Validates `log.level`.
///
/// The value is normalised by [`normalise_filter`], which is also what the
/// server installs. Filter syntax is handed to `EnvFilter` first, then the
/// normalised value is held to [`filter_refusal`], the rule `RUST_LOG` is held
/// to as well.
pub(crate) fn validate_log_level(level: &str) -> Result<()> {
    let level = normalise_filter(level);
    if level.contains([',', '=', '[']) {
        tracing_subscriber::EnvFilter::try_new(&level)
            .with_context(|| format!("log.level = {level:?} is not a valid filter"))?;
    }
    match filter_refusal("log.level", &level) {
        Some(refusal) => bail!("{}", refusal.message()),
        None => Ok(()),
    }
}

/// Why [`filter_refusal`] refuses a log filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterRefusal {
    /// The filter turns this server's own lines off, and with them every
    /// configuration warning, the open-proxy warning among them. Refused at
    /// startup from either source, so the log cannot be switched off without
    /// an error.
    Silences(String),
    /// Empty, or a single word that is not one of the five level names: a
    /// typo such as `warning` is read by `EnvFilter` as a target name, and the
    /// digits `1` to `5` are left to the directive form (`volto=3`).
    /// `log.level` refuses it; a `RUST_LOG` of this kind is ignored with a
    /// warning and `log.level` applies.
    NotALevel(String),
}

impl FilterRefusal {
    /// The refusal, naming the source, the value and the accepted values.
    pub fn message(&self) -> &str {
        match self {
            Self::Silences(message) | Self::NotALevel(message) => message,
        }
    }
}

/// A log filter as both [`filter_refusal`] and the installed `EnvFilter` see
/// it: the whole value and each comma-separated directive trimmed, and empty
/// directives dropped.
///
/// `EnvFilter` does not trim (tracing-subscriber 0.3.23, `Directive::parse`
/// keeps the spaces around a directive in its target), so `" info"` is the
/// target `" info"` at TRACE, which matches no event. Judging a trimmed copy
/// while installing the raw text would accept a value that silences the
/// server. So both callers normalise once, judge the result, and install the
/// same result. `EnvFilter` splits on every comma and drops empty pieces as
/// well, so rejoining the trimmed pieces with commas changes nothing else.
pub fn normalise_filter(filter: &str) -> String {
    filter
        .split(',')
        .map(str::trim)
        .filter(|directive| !directive.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

/// The rule `log.level` and `RUST_LOG` share, or `None` for a filter it
/// accepts. `source` names the key or the variable in the message.
///
/// `filter` is judged as given, so a caller passes what [`normalise_filter`]
/// returned and installs that same text.
///
/// A single word must be one of the five level names, in any letter case.
/// `off` and `0` are [`FilterRefusal::Silences`]; any other word is
/// [`FilterRefusal::NotALevel`]. A directive list is refused when it turns this
/// server's own lines off (`silences_own_lines`). The list's syntax is not
/// judged here: both callers ask `EnvFilter` first.
pub fn filter_refusal(source: &str, filter: &str) -> Option<FilterRefusal> {
    let bare = !filter.contains([',', '=', '[']);
    if bare && filter.is_empty() {
        return Some(FilterRefusal::NotALevel(format!(
            "{source} is empty, which enables no log line; use one of {LOG_LEVELS:?}"
        )));
    }
    if bare
        && LOG_LEVELS
            .iter()
            .any(|name| filter.eq_ignore_ascii_case(name))
    {
        return None;
    }
    if silences_own_lines(filter) && (!bare || is_off(filter)) {
        return Some(FilterRefusal::Silences(format!(
            "{source} = {filter:?} turns off this server's own log lines, and with them \
             every configuration warning, the open-proxy warning among them; use one of \
             {LOG_LEVELS:?}, or a directive list that leaves the {OWN_TARGET} target on, \
             such as \"info,quinn=off\""
        )));
    }
    if bare {
        return Some(FilterRefusal::NotALevel(format!(
            "{source} = {filter:?} is not one of {LOG_LEVELS:?}; for anything more \
             specific use a filter directive such as \"volto=debug,quinn=info\""
        )));
    }
    None
}

/// Whether a filter `EnvFilter` accepts disables an ERROR event at
/// [`OWN_TARGET`] or at one of its modules.
///
/// Follows `EnvFilter`'s static directives (tracing-subscriber 0.3.23,
/// `filter/env/directive.rs` and `filter/directive.rs`): a directive matches an
/// event whose target starts with the directive's target, the most specific
/// match decides (a longer target over a shorter one over none, and the later
/// of two equal ones), and an event that no directive matches is disabled. So
/// a list that names only other targets, such as a lone `quinn=off`, silences
/// this server as surely as `volto=off`. A directive with a span or field
/// filter (`[...]`) is not judged.
fn silences_own_lines(filter: &str) -> bool {
    // The specificity and the verdict of the directive that decides for
    // `OWN_TARGET` itself; `None` when no directive matches it yet.
    let mut deciding: Option<(Option<usize>, bool)> = None;
    for directive in filter.split(',').filter(|d| !d.is_empty()) {
        if directive.contains('[') {
            continue;
        }
        let (target, off) = match directive.split_once('=') {
            Some((target, level)) => (Some(target), is_off(level)),
            None if directive
                .parse::<tracing::level_filters::LevelFilter>()
                .is_ok() =>
            {
                (None, is_off(directive))
            }
            // A bare target, at every level.
            None => (Some(directive), false),
        };
        match target {
            // More specific than any directive that matches `OWN_TARGET`, so it
            // decides for the modules it matches.
            Some(target) if target.starts_with("volto:") => {
                if off {
                    return true;
                }
            }
            Some(target) if !OWN_TARGET.starts_with(target) => {}
            _ => {
                let specificity = target.map(str::len);
                if deciding.is_none_or(|(current, _)| specificity >= current) {
                    deciding = Some((specificity, off));
                }
            }
        }
    }
    deciding.is_none_or(|(_, off)| off)
}

/// Whether a level, as written in a filter, is `off`: the word in any letter
/// case, or a number `LevelFilter` reads as 0. An empty level is `trace`.
fn is_off(level: &str) -> bool {
    !level.is_empty()
        && level
            .parse::<tracing::level_filters::LevelFilter>()
            .is_ok_and(|parsed| parsed == tracing::level_filters::LevelFilter::OFF)
}

/// Validates one `security.expected_sni` entry.
///
/// Rejected rather than normalised away, because every one of these is a name an
/// operator meant to type and none of them can ever match: a name that cannot
/// appear in a ClientHello turns the gate into a server nobody can reach. That
/// failure is silent by construction: the gate gives a refused handshake no
/// answer, so the operator would see a working service that no client can open.
///
//= https://www.rfc-editor.org/rfc/rfc6066#section-3
//# The hostname is represented as a byte
//# string using ASCII encoding without a trailing dot.
fn validate_expected_sni(index: usize, name: &str) -> Result<()> {
    let bare = crate::names::root_relative(name);

    if bare.is_empty() {
        bail!("security.expected_sni[{index}] is empty, which is not a host name");
    }

    // One trailing dot spells the root and is stripped above; any other empty
    // label is refused here, because no ClientHello carries that form and
    // `ServerName::try_from` would catch it only in a warning.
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

    // The second SNI gate reads the client's name through `names::host_name`
    // and treats a name it refuses as no name, so an entry that judge refuses
    // admits no client. The checks above refuse a subset of what it refuses and
    // keep their own messages; this is the judge itself, so the two cannot
    // disagree. What it adds: a label is at most 63 bytes, no label starts or
    // ends with `-`, and the last label is not a number (all digits, or `0x`
    // and hex digits).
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
