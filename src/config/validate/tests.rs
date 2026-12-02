use super::*;

use proptest::prelude::*;

use crate::config::Limits;
use crate::config::tests::{any_limits, around, assert_valid_apart_from_certs, config_with, parse};
use crate::quicapi::IdleTimeout;

/// Asserts that `body` is refused by [`Config::validate`], that the refusal
/// names `key`, and returns the whole message.
fn rejected(body: &str, key: &str) -> String {
    let message = parse(body)
        .validate()
        .expect_err("must be rejected")
        .to_string();
    assert!(message.contains(key), "{key} must be named: {message}");
    message
}

/// `require_ech` without a key would drop every client, so it is refused,
/// naming both keys; off, or with a key, it is not.
#[test]
fn require_ech_without_an_ech_key_is_refused() {
    let message = rejected("[security]\nrequire_ech = true", "security.require_ech");
    assert!(message.contains("server.ech_key"), "{message}");

    assert_valid_apart_from_certs(&parse("[security]\nrequire_ech = false"), "require_ech off");
    assert_valid_apart_from_certs(
        &parse("ech_key = \"/tmp/ech.pem\"\n[security]\nrequire_ech = true"),
        "require_ech with a key",
    );
}

/// A previous ECH key without a current one is refused, naming both keys;
/// beside a current key it is not.
#[test]
fn a_previous_ech_key_without_a_current_one_is_refused() {
    let message = rejected(
        "ech_previous_key = \"/tmp/ech-old.pem\"",
        "server.ech_previous_key",
    );
    assert!(message.contains("server.ech_key"), "{message}");

    assert_valid_apart_from_certs(
        &parse("ech_key = \"/tmp/ech.pem\"\nech_previous_key = \"/tmp/ech-old.pem\""),
        "a previous key beside a current one",
    );
}

#[test]
fn malformed_users_are_rejected_with_their_index() {
    let cases = [
        (
            r#"[auth]
                   users = [{ username = "", password = "p" }]"#,
            "auth.users[0].username",
        ),
        (
            r#"[auth]
                   users = [{ username = "a:b", password = "p" }]"#,
            "auth.users[0].username",
        ),
        (
            r#"[auth]
                   users = [{ username = "u", password = "" }]"#,
            "auth.users[0].password",
        ),
        (
            r#"[auth]
                   users = [
                     { username = "u", password = "p" },
                     { username = "u", password = "q" },
                   ]"#,
            "auth.users[1].username",
        ),
    ];

    for (body, expected) in cases {
        rejected(body, expected);
    }

    // The duplicate branch names both entries and echoes neither name, the
    // same rule the over-long branch beside it follows.
    let duplicate = rejected(
        r#"[auth]
               users = [
                 { username = "greppable", password = "p" },
                 { username = "greppable", password = "q" },
               ]"#,
        "auth.users[0].username",
    );
    assert!(duplicate.contains("auth.users[1].username"), "{duplicate}");
    assert!(
        !duplicate.contains("greppable"),
        "nothing out of [auth] goes to stderr: {duplicate}"
    );
}

/// A user-id longer than a log line carries whole is refused at load.
///
/// The limit is exactly the log format's, and the message must name it
/// without echoing the user-id.
#[test]
fn an_over_long_username_is_rejected_without_echoing_it() {
    let username = "u".repeat(crate::logfmt::MAX_TOKEN + 1);
    // The entry it is, which the operator has to be told.
    let rendered = rejected(
        &format!("[auth]\nusers = [{{ username = \"{username}\", password = \"p\" }}]"),
        "auth.users[0].username",
    );

    assert!(
        rendered.contains(&crate::logfmt::MAX_TOKEN.to_string()),
        "the message has to name the limit: {rendered}"
    );
    assert!(
        !rendered.contains(&username),
        "the name itself must not be echoed: {rendered}"
    );

    // The limit itself is legal, so the rejection is of what is past it
    // rather than of a length that merely approaches it.
    let cfg = parse(&format!(
        "[auth]\nusers = [{{ username = \"{}\", password = \"p\" }}]",
        "u".repeat(crate::logfmt::MAX_TOKEN)
    ));
    assert_valid_apart_from_certs(&cfg, "a user-id exactly at the log bound");
}

/// Zero disables the connect budget rather than meaning "give up at once",
/// which is the same shape `keep_alive_interval = 0` has.
#[test]
fn a_zero_connect_timeout_disables_the_budget() {
    let cfg = parse("[limits]\nconnect_timeout = 0");
    assert_valid_apart_from_certs(&cfg, "connect_timeout = 0");
    assert_eq!(cfg.limits.connect_timeout, 0);
    assert_eq!(cfg.limits.connect_timeout(), None);

    // And an ordinary value is carried through as a duration.
    let cfg = parse("[limits]\nconnect_timeout = 3");
    assert_valid_apart_from_certs(&cfg, "connect_timeout = 3");
    assert_eq!(
        cfg.limits.connect_timeout(),
        Some(std::time::Duration::from_secs(3))
    );
}

/// The rule that exists because of the relay: a keep-alive at or above half the
/// idle timeout cannot survive losing a single packet.
#[test]
fn a_keep_alive_at_or_above_half_the_idle_timeout_is_rejected() {
    // Exactly half, and above it.
    for (idle, keepalive) in [(40, 20), (60, 30), (60, 45), (10, 5)] {
        let msg = rejected(
            &format!("[limits]\nmax_idle_timeout = {idle}\nkeep_alive_interval = {keepalive}"),
            "keep_alive_interval",
        );
        // The message has to say what to compare against, not just complain.
        assert!(msg.contains("max_idle_timeout"), "{msg}");
    }

    // Just below half is fine.
    for (idle, keepalive) in [(41, 20), (60, 20), (60, 29), (1, 0)] {
        let cfg = parse(&format!(
            "[limits]\nmax_idle_timeout = {idle}\nkeep_alive_interval = {keepalive}"
        ));
        assert_valid_apart_from_certs(&cfg, &format!("idle={idle} keepalive={keepalive}"));
    }
}

/// The ratio check must survive the interval it is checking (D86).
///
/// TOML integers deserialize across the whole of the target type, so every
/// `u64` here is something an operator can write in the file, `u64::MAX`
/// included, and doubling one above `u64::MAX / 2` overflows.
#[test]
fn an_overflowing_keep_alive_interval_is_rejected_rather_than_panicking() {
    for keepalive in [u64::MAX, u64::MAX - 1, u64::MAX / 2 + 1, 1u64 << 63] {
        rejected(
            &format!("[limits]\nkeep_alive_interval = {keepalive}"),
            "keep_alive_interval",
        );
    }
}

/// A ceiling below the start describes a search that cannot happen, and the
/// operator meant *something*, so the mistake is reported rather than
/// silently reduced to "no discovery". Equal is fine: it pins the search's
/// destination to its start, which is a coherent (if pointless) request.
#[test]
fn an_mtu_upper_bound_below_the_initial_mtu_is_rejected() {
    let msg = rejected(
        "[limits]\ninitial_mtu = 1350\nmtu_upper_bound = 1300",
        "mtu_upper_bound",
    );
    assert!(msg.contains("initial_mtu"), "{msg}");

    for body in [
        "[limits]\ninitial_mtu = 1350\nmtu_upper_bound = 1350",
        "[limits]\nmtu_upper_bound = 1452",
        // The example shipped 1464 from v0.4.5 to v1.1.1, so a host installed
        // from it carries that value, and an upgrade must still load it. The
        // ceiling is the IPv4 Ethernet limit.
        "[limits]\nmtu_upper_bound = 1464",
        "[limits]\nmtu_upper_bound = 1472",
    ] {
        assert_valid_apart_from_certs(&parse(body), body);
    }
}

/// A file that sets only `initial_mtu`, above the default ceiling, still
/// loads: an absent ceiling follows `initial_mtu` up.
#[test]
fn an_initial_mtu_above_the_default_ceiling_loads_without_a_ceiling() {
    let cfg = parse("[limits]\ninitial_mtu = 1452");
    assert_valid_apart_from_certs(&cfg, "initial_mtu = 1452 alone");
    assert_eq!(cfg.limits.mtu_upper_bound, None);
    assert_eq!(cfg.limits.mtu_upper_bound(), 1452);
}

/// The same pair with the ceiling written out is still the operator's
/// mistake, and is still reported: the exemption is for an absent key only.
#[test]
fn an_explicit_default_ceiling_below_the_initial_mtu_is_rejected() {
    let msg = rejected(
        "[limits]\ninitial_mtu = 1440\nmtu_upper_bound = 1436",
        "mtu_upper_bound",
    );
    assert!(msg.contains("initial_mtu"), "{msg}");
}

/// The positive half of D86: the largest legal configuration is one every
/// deadline in this server can actually be built from.
///
/// The largest legal values must still build every deadline; `Duration` and
/// `Instant` arithmetic panics on overflow, so a ceiling raised too far fails
/// here.
#[test]
fn every_deadline_can_be_built_from_the_largest_legal_configuration() {
    let cfg = parse(&format!(
        "[limits]\nmax_idle_timeout = {MAX_IDLE_TIMEOUT_CEILING}\n\
             udp_session_timeout = {MAX_IDLE_TIMEOUT_CEILING}\n\
             connect_timeout = {MAX_IDLE_TIMEOUT_CEILING}\n\
             keep_alive_interval = {}",
        MAX_IDLE_TIMEOUT_CEILING / 2 - 1
    ));
    assert_valid_apart_from_certs(&cfg, "every timer at exactly the ceiling");

    let now = tokio::time::Instant::now();

    // `crate::conn`: D76's absolute deadline, the idle timeout times
    // `SILENCE_FACTOR`.
    let silence = cfg.limits.max_idle_timeout() * crate::conn::SILENCE_FACTOR;
    let deadline = now + silence;
    assert!(deadline > now, "the D76 deadline did not move forward");

    // `crate::tunnel::udp`: the session deadline, armed at setup and pushed
    // out by every packet that crosses.
    assert!(now + cfg.limits.udp_session_timeout() > now);

    // `crate::tunnel::tcp`: the connect budget, and the same budget spent a
    // second time on the address list -- one request can hold both.
    let connect = cfg.limits.connect_timeout().expect("the ceiling is not 0");
    assert!(now + connect + connect > now);

    // `crate::quic`: the drain, and the transport parameters quinn is given.
    assert!(now + cfg.server.shutdown_grace() >= now);
    assert!(
        IdleTimeout::try_from(cfg.limits.max_idle_timeout()).is_ok(),
        "the ceiling is past what a QUIC idle timeout can carry"
    );

    // And the whole of it together, which is what a single unauthenticated
    // connection can spend: one idle timeout for the QUIC handshake, one for
    // the HTTP/3 handshake, then D76's two.
    let lifetime = cfg.limits.max_idle_timeout() * 2 + silence;
    assert!(
        now + lifetime > now,
        "an unauthenticated connection's whole lifetime overflows the clock"
    );
}

/// Both ends of the grace range are read as that many seconds: zero closes
/// everything at once, and the ceiling is a legal drain.
#[test]
fn the_shutdown_grace_is_read_as_seconds() {
    for grace in [0, MAX_SHUTDOWN_GRACE] {
        let cfg = parse(&format!("shutdown_grace = {grace}"));
        assert_eq!(
            cfg.server.shutdown_grace(),
            std::time::Duration::from_secs(grace)
        );
    }
}

#[test]
fn port_zero_cannot_be_denied() {
    rejected(
        "[security]\ndenied_ports = [25, 0]",
        "security.denied_ports[1]",
    );
}

/// A list of names parses, and the trailing dot a client may or may not send
/// is accepted on the configuration side too.
#[test]
fn expected_sni_accepts_the_names_a_client_hello_can_carry() {
    let cfg = parse(
        "[security]\nexpected_sni = [\"proxy.example\", \"alt.example.\", \"xn--80ak6aa92e.example\"]",
    );
    assert_eq!(cfg.security.expected_sni.len(), 3);
    assert_valid_apart_from_certs(&cfg, "a list of expected SNI names");

    // Names the TLS layer's `DnsName` accepts, at the edges of its rules:
    // `_` anywhere in a label, an inner `-`, a 63-byte label, an all-digit
    // label that is not the last, and a last label that starts like a hex
    // number but is not one.
    let label = "a".repeat(63);
    for name in [
        "_acme.example",
        "host_.example",
        "a-b.example",
        &format!("{label}.example"),
        "123.example",
        "host.0xg",
    ] {
        assert!(
            rustls_pki_types::DnsName::try_from(name).is_ok(),
            "{name} is a premise of this test"
        );
        let cfg = parse(&format!("[security]\nexpected_sni = [\"{name}\"]"));
        assert_valid_apart_from_certs(&cfg, name);
    }
}

/// Every rejection names the entry, because a gate misconfigured this way
/// fails silently by design: the server starts and no client can open it.
#[test]
fn expected_sni_rejects_names_no_client_hello_could_carry() {
    let long_label = format!("\"{}.example\"", "a".repeat(64));
    for (entry, wanted) in [
        ("\"\"", "is empty"),
        ("\".\"", "is empty"),
        // One trailing dot spells the root and is accepted above; a second
        // is an empty label, and the gate would hold the name in a form no
        // ClientHello can carry while the certificate check read it as the
        // name without either dot. Refused here instead (D106).
        ("\"host.tw..\"", "empty label"),
        ("\"host..\"", "empty label"),
        ("\"host..tw\"", "empty label"),
        ("\".host.tw\"", "empty label"),
        ("\"*.example\"", "wildcard"),
        ("\"proxy example\"", "contains"),
        ("\"[2001:db8::1]\"", "contains"),
        // RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted
        // in "HostName"." The dotted-quad passes the character class, so it
        // needs the rule of its own; the IPv6 forms are refused by the class
        // and are here to say that the rule covers them too.
        ("\"192.0.2.1\"", "IP address literal"),
        ("\"192.0.2.1.\"", "IP address literal"),
        ("\"2001:db8::1\"", "contains"),
        ("\"::1\"", "contains"),
        // What the TLS layer's `DnsName` refuses and the checks above do
        // not: such a name never reaches the second SNI gate as a name, so
        // the gate admits no client for it.
        ("\"proxy-.example\"", "not a DNS host name"),
        ("\"-proxy.example\"", "not a DNS host name"),
        ("\"host.123\"", "not a DNS host name"),
        ("\"host.0\"", "not a DNS host name"),
        ("\"host.0x1f\"", "not a DNS host name"),
        (long_label.as_str(), "not a DNS host name"),
    ] {
        let message = rejected(
            &format!("[security]\nexpected_sni = [{entry}]"),
            "security.expected_sni[0]",
        );
        assert!(message.contains(wanted), "{entry}: {message}");
    }

    let long = "a".repeat(MAX_EXPECTED_SNI + 1);
    rejected(
        &format!("[security]\nexpected_sni = [\"{long}\"]"),
        "security.expected_sni[0]",
    );
}

/// The length rule's own boundary, which the case above only reaches from
/// the far side.
///
/// [`MAX_EXPECTED_SNI`] bytes in labels of at most 63 is the longest name a
/// ClientHello can carry, so it has to be accepted; one more byte has to be
/// refused, and the refusal has to print both the length it got and the
/// limit, because that pair is what tells an operator whether the entry is a
/// typo or a name no client could ever send.
#[test]
fn the_longest_expected_sni_is_accepted_and_one_byte_more_is_not() {
    let label = |len: usize| "a".repeat(len);
    let longest = [label(63), label(63), label(63), label(61)].join(".");
    assert_eq!(longest.len(), MAX_EXPECTED_SNI);
    let cfg = parse(&format!("[security]\nexpected_sni = [\"{longest}\"]"));
    assert_valid_apart_from_certs(&cfg, "a name of exactly the maximum length");

    let over = [label(63), label(63), label(63), label(62)].join(".");
    let message = rejected(
        &format!("[security]\nexpected_sni = [\"{over}\"]"),
        "security.expected_sni[0]",
    );
    assert!(
        message.contains(&format!("is {} bytes", MAX_EXPECTED_SNI + 1)),
        "the refusal must print the length it was given: {message}"
    );
    assert!(
        message.contains(&format!("at most {MAX_EXPECTED_SNI}")),
        "and the limit it broke: {message}"
    );
}

/// Every range in the configuration, end by end: each end is accepted, the
/// integer past it is refused in the one shared wording, naming the key and
/// both ends. Each row also names values inside the range that must load,
/// and values far outside it that must be refused the same way.
///
/// The ranges are written out here rather than read from the table in
/// `validate_limits`, so a row that moved is caught rather than followed.
#[test]
fn every_range_accepts_its_ends_and_refuses_one_past_each() {
    /// One range, as the file sees it.
    struct Range {
        table: &'static str,
        key: &'static str,
        low: u64,
        high: u64,
        /// Values inside the range, besides its ends.
        inside: &'static [u64],
        /// Values outside the range, besides one past each end.
        outside: &'static [u64],
        /// A line the lower end needs.
        companion: &'static str,
    }

    let ceiling = MAX_IDLE_TIMEOUT_CEILING;
    let buffer = u64::try_from(MAX_SOCKET_BUFFER).expect("fits");
    let ranges = [
        Range {
            table: "[server]",
            key: "shutdown_grace",
            low: 0,
            high: MAX_SHUTDOWN_GRACE,
            inside: &[],
            // An absurd grace removes the bound on the drain without a panic.
            outside: &[u64::MAX],
            companion: "",
        },
        Range {
            table: "[limits]",
            key: "udp_session_timeout",
            low: 1,
            high: ceiling,
            inside: &[],
            // The `Instant` addition the ceiling keeps from panicking.
            outside: &[9_300_000_000_000_000_000],
            companion: "",
        },
        Range {
            table: "[limits]",
            key: "connect_timeout",
            low: 0,
            high: ceiling,
            inside: &[],
            outside: &[],
            companion: "",
        },
        Range {
            table: "[limits]",
            key: "max_targets_per_conn",
            low: 1,
            high: MAX_TARGETS_PER_CONN_CEILING.into(),
            inside: &[],
            outside: &[70_000],
            companion: "",
        },
        // The credit is paid in one go by a connection's first
        // authenticated request (D86).
        Range {
            table: "[limits]",
            key: "max_streams_bidi",
            low: 1,
            high: MAX_STREAMS_BIDI_CEILING.into(),
            inside: &[],
            outside: &[4_294_967_295],
            companion: "",
        },
        // An idle timeout of 1 leaves room for no keep-alive but none.
        Range {
            table: "[limits]",
            key: "max_idle_timeout",
            low: 1,
            high: ceiling,
            inside: &[],
            outside: &[4000],
            companion: "keep_alive_interval = 0",
        },
        // 1500 is the number the mistake reaches for: an Ethernet frame's
        // 1500 bytes is an IP packet, and this is a UDP payload size.
        Range {
            table: "[limits]",
            key: "initial_mtu",
            low: MIN_INITIAL_MTU.into(),
            high: MAX_INITIAL_MTU.into(),
            inside: &[1350],
            outside: &[0, 1, 576, 1500, 9000, 65_535],
            companion: "",
        },
        // The lower end is the default `initial_mtu`.
        Range {
            table: "[limits]",
            key: "mtu_upper_bound",
            low: crate::config::DEFAULT_INITIAL_MTU.into(),
            high: MAX_MTU_UPPER_BOUND.into(),
            inside: &[],
            outside: &[1500, 9000, 65_535],
            companion: "",
        },
        // The default and a tuned long-haul value load.
        Range {
            table: "[limits]",
            key: "initial_rtt_ms",
            low: *INITIAL_RTT_RANGE_MS.start(),
            high: *INITIAL_RTT_RANGE_MS.end(),
            inside: &[150, 333],
            outside: &[0],
            companion: "",
        },
        Range {
            table: "[limits]",
            key: "socket_recv_buffer",
            low: 0,
            high: buffer,
            inside: &[],
            outside: &[],
            companion: "",
        },
        Range {
            table: "[limits]",
            key: "socket_send_buffer",
            low: 0,
            high: buffer,
            inside: &[],
            outside: &[],
            companion: "",
        },
    ];

    for range in ranges {
        let Range {
            table,
            key,
            low,
            high,
            ..
        } = range;
        // `parse` opens the body inside `[server]`, so a `[server]` key
        // goes in bare. The companion goes with the lower end and below.
        let body = |value: u64| {
            let header = if table == "[server]" { "" } else { table };
            let companion = if value <= low { range.companion } else { "" };
            format!("{header}\n{key} = {value}\n{companion}")
        };
        for &value in [low, high].iter().chain(range.inside) {
            assert_valid_apart_from_certs(&parse(&body(value)), &body(value));
        }
        let past = low.checked_sub(1).into_iter().chain([high + 1]);
        for value in past.chain(range.outside.iter().copied()) {
            let message = rejected(&body(value), key);
            let section = &table[1..table.len() - 1];
            assert!(
                message.starts_with(&format!(
                    "{section}.{key} = {value} must be between {low} and {high}"
                )),
                "one wording for every range: {message}"
            );
        }
    }
}

#[test]
fn empty_alpn_is_rejected() {
    rejected("alpn = []", "server.alpn");
}

/// An ALPN identifier is length-prefixed with a single byte, so 255 bytes is
/// the longest one the wire format can count -- and the longest is legal.
/// The first identifier that cannot be sent at all is the one after it.
#[test]
fn an_alpn_identifier_is_capped_at_what_its_length_prefix_can_count() {
    let cfg = parse(&format!("alpn = [\"{}\"]", "h".repeat(255)));
    assert_valid_apart_from_certs(&cfg, "an ALPN identifier of exactly 255 bytes");

    let msg = rejected(
        &format!("alpn = [\"{}\"]", "h".repeat(256)),
        "server.alpn[0]",
    );
    assert!(msg.contains("255"), "the limit must be named: {msg}");
}

#[test]
fn missing_cert_file_is_reported_with_the_path() {
    let cfg: Config = toml::from_str(
        r#"
            [server]
            listen = "127.0.0.1:4433"
            cert = "/nonexistent/volto/cert.pem"
            key = "/nonexistent/volto/key.pem"
            "#,
    )
    .expect("parses");
    let err = cfg.validate().expect_err("missing cert must be rejected");
    let msg = err.to_string();
    assert!(msg.contains("server.cert"), "{msg}");
    assert!(msg.contains("/nonexistent/volto/cert.pem"), "{msg}");
}

#[test]
fn plain_log_levels_are_accepted() {
    for level in ["trace", "debug", "info", "warn", "error", "INFO"] {
        validate_log_level(level).unwrap_or_else(|e| panic!("{level} should be valid: {e}"));
    }
}

#[test]
fn filter_directives_are_accepted() {
    validate_log_level("volto=debug,quinn=info").expect("directive list is valid");
}

#[test]
fn a_level_typo_is_rejected_rather_than_silently_disabling_logs() {
    // EnvFilter would accept these as target names and then log nothing.
    for level in ["warning", "verbose", "definitely not a level"] {
        let err = validate_log_level(level).expect_err("{level} must be rejected");
        assert!(err.to_string().contains("log.level"), "{err}");
    }
}

#[test]
fn a_malformed_filter_directive_is_rejected() {
    let err = validate_log_level("volto=notalevel").expect_err("must be rejected");
    assert!(err.to_string().contains("log.level"), "{err}");
}

/// The server's own log cannot be switched off: not as a bare level, not
/// for the `volto` target or a module of it, and not by a list that
/// matches none of this server's lines. Another crate may be turned off
/// beside a level that keeps this server on.
#[test]
fn a_filter_that_silences_this_server_is_refused() {
    for level in [
        "off",
        "OFF",
        "Off",
        "0",
        "00",
        "volto=off",
        "volto=OFF",
        "volto=0",
        "vol=off",
        "volto::quic=off",
        "info,volto=off",
        "volto=info,volto::tunnel=off",
        "volto=off,volto::quic=info",
        "off,quinn=info",
        "quinn=off",
        "quinn=debug,rustls=info",
        "[handshake]=info",
    ] {
        let err = validate_log_level(level)
            .err()
            .unwrap_or_else(|| panic!("{level:?} must be refused"));
        std::assert_matches!(
            filter_refusal("log.level", level),
            Some(FilterRefusal::Silences(_)),
            "{level}"
        );
        let message = err.to_string();
        assert!(message.contains("log.level"), "{message}");
        assert!(message.contains(&format!("{level:?}")), "{message}");
        assert!(
            message.contains(&format!("{LOG_LEVELS:?}")),
            "the accepted values must be named: {message}"
        );
    }

    for level in [
        "info,quinn=off",
        "off,volto=info",
        "volto=info,quinn=off",
        "volto=",
        "volto,quinn=off",
        "volto=3",
        "warn,volto::tunnel=error",
        "info,[handshake]=off",
        "volto_other=off,info",
    ] {
        assert_eq!(filter_refusal("log.level", level), None, "{level}");
    }
}

/// Spaces around the value or around a directive are removed before the
/// rule judges it, and the same text is what the server installs, so the
/// verdict is the verdict on the filter that applies.
#[test]
fn a_filter_is_judged_without_the_spaces_the_filter_would_keep() {
    for (written, normalised) in [
        (" info", "info"),
        ("INFO ", "INFO"),
        ("quinn=info, info", "quinn=info,info"),
        (" volto=debug , quinn=info ,", "volto=debug,quinn=info"),
        (",,info,,", "info"),
        ("  ", ""),
    ] {
        assert_eq!(normalise_filter(written), normalised, "{written:?}");
    }

    for level in [" info", "quinn=info, info", " volto=debug , quinn=info"] {
        validate_log_level(level).unwrap_or_else(|e| panic!("{level:?} should be valid: {e}"));
    }
    for level in [" off", "quinn=info, ", " quinn=debug ,rustls=info"] {
        let err = validate_log_level(level)
            .err()
            .unwrap_or_else(|| panic!("{level:?} must be refused"));
        assert!(err.to_string().contains("turns off"), "{err}");
    }
}

/// The rule `log.level` and `RUST_LOG` share reads a filter's text, and
/// `EnvFilter` is what applies it, so the two have to agree on the question the
/// rule asks: whether an ERROR line of this server still gets through, at the
/// crate's own target and at its modules'.
///
/// A filter the rule refuses as silencing has to drop one of those lines, and
/// a filter it accepts has to let every one through. A filter refused as not a
/// level name is refused either way, so only the other two verdicts are held
/// to the real filter here. Each filter is first normalised, as both callers
/// do before they judge and install it.
#[test]
fn the_shared_log_rule_agrees_with_the_filter_that_applies_it() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let filters = [
        "off",
        "OFF",
        "0",
        "info",
        "WARN",
        "error",
        "trace",
        "volto=off",
        "volto=0",
        "vol=off",
        "volto::quic=off",
        "volto::quic::reload=off",
        "info,volto=off",
        "volto=info,volto::tunnel=off",
        "volto=off,volto::quic=info",
        "off,quinn=info",
        "off,volto=info",
        "quinn=off",
        "quinn=debug,rustls=info",
        "info,quinn=off",
        "volto=info,quinn=off",
        "volto=debug,quinn=info",
        "volto=",
        "volto,quinn=off",
        "volto=3",
        "volto=info,volto=off",
        "volto=off,volto=info",
        "warn,volto::tunnel=error",
        "[handshake]=info",
        "info,[handshake]=off",
        "volto_other=off,info",
        "volto_other=info",
        // Spaces around the value or a directive: `EnvFilter` keeps them in
        // the target, so each is judged and installed after normalisation.
        " info",
        "info ",
        " INFO ",
        " off",
        "quinn=info, info",
        "quinn=info ,info",
        " volto=off",
        "info, volto=off",
        "quinn=debug, ",
    ];

    for written in filters {
        // What both callers do: normalise once, judge that text, install it.
        let filter = normalise_filter(written);
        let filter = filter.as_str();
        let env_filter = tracing_subscriber::EnvFilter::try_new(filter)
            .unwrap_or_else(|error| panic!("{filter:?} must parse: {error}"));
        let subscriber = tracing_subscriber::registry().with(env_filter);
        // A callsite's target is a literal, so the modules are a fixed few:
        // every module a filter below names, and one below it.
        let through = tracing::subscriber::with_default(subscriber, || {
            [
                tracing::enabled!(target: "volto", tracing::Level::ERROR),
                tracing::enabled!(target: "volto::quic", tracing::Level::ERROR),
                tracing::enabled!(target: "volto::quic::reload", tracing::Level::ERROR),
                tracing::enabled!(target: "volto::tunnel", tracing::Level::ERROR),
            ]
        });
        let silenced = through.contains(&false);

        match filter_refusal("RUST_LOG", filter) {
            Some(FilterRefusal::Silences(_)) => assert!(
                silenced,
                "{written:?} is refused as silencing, but the filter lets both lines through"
            ),
            None => assert!(
                !silenced,
                "{written:?} is accepted, but the filter drops a line of this server: \
                     {through:?} for volto, volto::quic, volto::quic::reload, volto::tunnel"
            ),
            Some(FilterRefusal::NotALevel(_)) => {}
        }
    }
}

/// The digits `LevelFilter` reads are refused as a bare `log.level`, as
/// they were before the rule was shared with `RUST_LOG`; `0` is refused as
/// `off`, and the others as words that are not level names.
#[test]
fn a_bare_digit_is_not_a_level_name() {
    std::assert_matches!(
        filter_refusal("log.level", "0"),
        Some(FilterRefusal::Silences(_))
    );
    for digit in ["1", "2", "3", "4", "5", "6"] {
        std::assert_matches!(
            filter_refusal("log.level", digit),
            Some(FilterRefusal::NotALevel(_)),
            "{digit}"
        );
    }
}

proptest! {
    /// Property 1: validation answers. It never panics (D86).
    ///
    /// Every integer here is reachable from the file — TOML deserializes
    /// across the whole of each target type — so a `u64` that breaks the
    /// arithmetic *inside* `validate` is an operator's typo turning startup
    /// into an abort, and a `SIGHUP` into one on a running server. The
    /// property is weak on purpose: `Ok` or `Err`, but a third
    /// outcome is not allowed to exist.
    #[test]
    fn validation_of_any_limits_answers_rather_than_panicking(limits in any_limits()) {
        let config = config_with(limits);
        let _ = config.validate();
        // The warnings run over the same values, and are rendered on the
        // startup path right after validation.
        let _ = config.warnings();
    }

    /// The rewritten keep-alive comparison is the doubling it replaced.
    ///
    /// Same accept/reject boundary for every pair of integers, computed in
    /// arithmetic wide enough to hold the product the check no longer takes
    /// (D86). The idle timeout is generated inside its own range so that
    /// this is the only check that can object.
    #[test]
    fn the_keep_alive_ratio_keeps_the_boundary_its_doubling_had(
        max_idle_timeout in 1..=MAX_IDLE_TIMEOUT_CEILING,
        keep_alive_interval in around(MAX_IDLE_TIMEOUT_CEILING / 2),
    ) {
        let limits = Limits {
            max_idle_timeout,
            keep_alive_interval,
            ..Limits::default()
        };

        let rejected = config_with(limits)
            .validate()
            .is_err_and(|error| error.to_string().contains("keep_alive_interval"));

        let doubling = keep_alive_interval > 0
            && u128::from(keep_alive_interval) * 2 >= u128::from(max_idle_timeout);

        prop_assert_eq!(rejected, doubling);
    }
}
