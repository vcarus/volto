use super::*;

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

#[test]
fn defaults_are_applied() {
    let cfg = parse("");
    assert_eq!(cfg.server.alpn, vec!["h3".to_string()]);
    assert_eq!(cfg.log.level, "info");
    assert!(!cfg.log.keylog, "keylog must be opt-in");
    assert_eq!(cfg.limits.udp_session_timeout, 180);
    assert_eq!(cfg.limits.max_targets_per_conn, 256);
    assert_eq!(cfg.limits.max_connections, 256);
    assert_eq!(cfg.limits.connect_timeout, 5);
    assert_eq!(
        cfg.limits.connect_timeout(),
        Some(std::time::Duration::from_secs(5))
    );
    assert_eq!(cfg.limits.max_streams_bidi, 1024);
    assert_eq!(cfg.security.max_auth_failures, 5);
    // The connection cap and the tunnel quota multiply out to the product the startup fd check adds
    // its headroom to.
    assert_eq!(
        u64::from(cfg.limits.max_connections) * u64::from(cfg.limits.max_targets_per_conn),
        65536
    );
    assert_eq!(cfg.limits.max_idle_timeout, 60);
    assert_eq!(cfg.limits.keep_alive_interval, 20);
    assert_eq!(cfg.limits.initial_mtu, 1200);
    assert!(cfg.limits.mtu_discovery);
    // Below quinn's 1452: the largest size a measured relay path carried with DF set (D81). Raising
    // it is a per-path measurement, not a default. Absent from the file, so the field is `None` and
    // the accessor answers.
    assert_eq!(cfg.limits.mtu_upper_bound, None);
    assert_eq!(cfg.limits.mtu_upper_bound(), 1436);
    // The socket buffers are asked for, not inherited: quinn never calls setsockopt, so an absent
    // key would leave `net.core.rmem_default`.
    assert_eq!(cfg.limits.socket_recv_buffer, DEFAULT_SOCKET_RECV_BUFFER);
    assert_eq!(cfg.limits.socket_send_buffer, DEFAULT_SOCKET_SEND_BUFFER);
    assert_eq!(cfg.limits.socket_recv_buffer, 2 * 1024 * 1024);
    assert_eq!(cfg.limits.socket_send_buffer, 2 * 1024 * 1024);
    // BBR by default: the point of the proxy is lossy long-haul paths.
    assert_eq!(cfg.limits.congestion_control, CongestionControl::Bbr);
    // Sends past a full window during a silence by default; `false` is RFC 9002's behaviour.
    assert!(cfg.limits.silence_sends);
    // IPv4 first by default, which is not what the resolver would have ordered on a dual-stack host
    // (decision D58).
    assert_eq!(
        cfg.limits.ip_family_preference,
        IpFamilyPreference::Ipv4,
        "the default must put IPv4 first"
    );
    // A CONNECT's 200 goes out before the target connects unless the file asks for RFC 9114 §4.4's
    // order (D135).
    assert!(
        cfg.limits.answer_before_connect,
        "the default must answer before the connect"
    );
    // The defaults must themselves satisfy the keep-alive rule.
    assert!(cfg.limits.keep_alive_interval * 2 < cfg.limits.max_idle_timeout);
    assert_eq!(cfg.server.shutdown_grace, 5);
    assert_eq!(cfg.server.alpn_wire(), vec![b"h3".to_vec()]);
    assert!(!cfg.server.session_auth, "session_auth must default off");

    // Security defaults: private space closed and port 25 closed. Port 53 stays open for DNS
    // through the tunnel, which Surge's UDP relay test is too, and port 123 stays open for a
    // device's time sync.
    assert!(!cfg.security.allow_private_networks);
    assert_eq!(cfg.security.denied_ports, vec![25]);
    assert!(!cfg.security.denied_ports.contains(&53));
    assert!(!cfg.security.denied_ports.contains(&123));
    assert_eq!(cfg.security.unanswered_packet_budget, 64);
    // The SNI gate is off, which is what makes an absent key change nothing.
    assert!(cfg.security.expected_sni.is_empty());

    // No users at all is legal and means "no authentication".
    assert!(cfg.auth.users.is_empty());
}

/// `body` after the smallest `[server]` table, whose certificate paths do not exist (so only `body`
/// is under test). A bare key in `body` lands inside `[server]`.
fn with_server(body: &str) -> String {
    format!(
        "[server]\n\
             listen = \"127.0.0.1:4433\"\n\
             cert = \"/tmp/c.pem\"\n\
             key = \"/tmp/k.pem\"\n\
             {body}\n"
    )
}

/// The parsed config for `body`; see [`with_server`].
pub(super) fn parse(body: &str) -> Config {
    toml::from_str(&with_server(body)).expect("parses")
}

/// The error the parser refuses `body` with; see [`with_server`].
fn parse_err(body: &str) -> toml::de::Error {
    toml::from_str::<Config>(&with_server(body)).expect_err("must be refused")
}

/// Asserts that everything about `cfg` is valid *except* its certificate paths, which `parse`
/// deliberately points at files that do not exist.
///
/// The certificate check is the last thing `validate` does, so any other complaint surfaces first
/// and fails this.
pub(super) fn assert_valid_apart_from_certs(cfg: &Config, context: &str) {
    assert!(
        valid_apart_from_certs(cfg),
        "{context} should be valid, but: {}",
        cfg.validate()
            .expect_err("only a complaint can make the predicate false")
    );
}

/// A self-signed certificate and its key as `cert.pem` and `key.pem`, in a directory of their own
/// that is removed with everything in it when this is dropped, however the test ends.
pub(crate) struct Minted {
    pub(crate) dir: std::path::PathBuf,
    pub(crate) cert: std::path::PathBuf,
    pub(crate) key: std::path::PathBuf,
}

impl Minted {
    /// A certificate for `names` on a new key of `alg`.
    pub(crate) fn new(names: &[&str], alg: &'static rcgen::SignatureAlgorithm) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};

        let key = rcgen::KeyPair::generate_for(alg).expect("a key");
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let cert = rcgen::CertificateParams::new(names)
            .expect("certificate parameters")
            .self_signed(&key)
            .expect("a self-signed certificate");

        // Distinct per call, not per instant: two tests minting in the same microsecond would
        // otherwise share a directory and read each other's certificate.
        static MINTED: AtomicU64 = AtomicU64::new(0);
        let serial = MINTED.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("volto-minted-{}-{serial}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the directory");
        // Built before the writes, so a failed write still removes the directory.
        let minted = Self {
            cert: dir.join("cert.pem"),
            key: dir.join("key.pem"),
            dir,
        };
        std::fs::write(&minted.cert, cert.pem()).expect("write the certificate");
        std::fs::write(&minted.key, key.serialize_pem()).expect("write the key");
        // The mode of a real key, so that no test sees the warning about a key others can read
        // unless it sets a mode for it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&minted.key, std::fs::Permissions::from_mode(0o600))
                .expect("set the key's mode");
        }
        minted
    }
}

impl Drop for Minted {
    fn drop(&mut self) {
        // A failure leaves a directory behind and nothing else, so it is not worth failing a test
        // over.
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn users_are_parsed() {
    let cfg = parse(
        r#"
            [auth]
            users = [
              { username = "user1", password = "s3cret" },
              { username = "user2", password = "other" },
            ]
            "#,
    );
    assert_eq!(cfg.auth.users.len(), 2);
    assert_eq!(cfg.auth.users[0].username, "user1");
    assert_eq!(cfg.auth.users[0].password, "s3cret");
}

/// A `Debug`-formatted config must not leak passwords: it is one panic message or one stray log
/// line away from being written down.
#[test]
fn debug_output_redacts_passwords() {
    let cfg = parse(
        r#"
            [auth]
            users = [{ username = "user1", password = "s3cret" }]
            "#,
    );

    let rendered = format!("{cfg:?}");
    assert!(
        !rendered.contains("s3cret"),
        "the password must be redacted; got:\n{rendered}"
    );
    assert!(rendered.contains("<redacted>"), "{rendered}");
    // The username is not a secret and stays visible for diagnosis.
    assert!(rendered.contains("user1"), "{rendered}");
}

/// The base64 of the bytes 0 to 31, a well-formed `obfuscation_key`, and the one the crate's unit
/// tests mask under.
pub(crate) const OBFUSCATION_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// The value `script/config.example.toml` writes for `obfuscation_key`.
const EXAMPLE_PLACEHOLDER_OBFUSCATION_KEY: &str = "replace-me-with-the-output-of-openssl-rand";

/// A well-formed `obfuscation_key` loads as its 32 bytes, and `Debug` shows none of it.
#[test]
fn an_obfuscation_key_loads_and_debug_hides_it() {
    assert_eq!(parse("").server.obfuscation_key, None);
    let cfg = parse(&format!("obfuscation_key = \"{OBFUSCATION_KEY}\""));
    let key = cfg.server.obfuscation_key.as_ref().expect("a key");
    let expected: Vec<u8> = (0..32).collect();
    assert_eq!(key.bytes()[..], expected[..]);
    let rendered = format!("{cfg:?}");
    assert!(!rendered.contains(OBFUSCATION_KEY), "{rendered}");
    assert!(
        rendered.contains("ObfuscationKey(<redacted>)"),
        "{rendered}"
    );
}

/// `fec` is off by default, and on it needs `obfuscation_key`, with an error that says why.
#[test]
fn fec_needs_an_obfuscation_key() {
    assert!(!parse("").server.fec);
    let refused = parse("fec = true")
        .validate()
        .expect_err("fec without a key is refused")
        .to_string();
    assert!(
        refused.contains("server.fec = true needs server.obfuscation_key")
            && refused.contains("derived from it"),
        "{refused}"
    );
    let cfg = parse(&format!(
        "fec = true\nobfuscation_key = \"{OBFUSCATION_KEY}\""
    ));
    assert!(cfg.server.fec);
    assert_valid_apart_from_certs(&cfg, "fec with a key");
    assert_valid_apart_from_certs(&parse("fec = false"), "fec off without a key");
}

/// `session_auth` is off by default, selectable on or off, and requires no `obfuscation_key`.
#[test]
fn session_auth_defaults_off_and_is_selectable() {
    assert!(!parse("").server.session_auth);
    for (value, expected) in [("false", false), ("true", true)] {
        let cfg = parse(&format!("session_auth = {value}"));
        assert_eq!(cfg.server.session_auth, expected, "{value}");
        assert_valid_apart_from_certs(&cfg, value);
    }
}

/// A value that is not base64 of exactly 32 bytes is refused with an error that names the key and
/// does not quote the value.
#[test]
fn a_malformed_obfuscation_key_is_refused_without_quoting_it() {
    for value in [
        "not base64!",
        // 31 and 33 zero bytes.
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "",
    ] {
        let text = with_server(&format!("obfuscation_key = \"{value}\""));
        let err = toml::from_str::<Config>(&text).expect_err("must be refused");
        let rendered = format!("{:#}", parse_error(Path::new("c.toml"), &text, &err));
        assert!(
            rendered.contains("server.obfuscation_key is not base64 of exactly 32 bytes"),
            "{rendered}"
        );
        assert!(value.is_empty() || !rendered.contains(value), "{rendered}");
    }
}

/// A budget that is not a whole number of seconds is a typo, and must fail at startup rather than
/// silently becoming a default.
#[test]
fn a_malformed_connect_timeout_is_rejected() {
    for value in ["-1", "\"10\"", "1.5", "true"] {
        let err = parse_err(&format!("[limits]\nconnect_timeout = {value}"));
        assert!(err.to_string().contains("connect_timeout"), "{err}");
    }
}

#[test]
fn congestion_control_is_selectable() {
    for (value, expected) in [
        ("bbr", CongestionControl::Bbr),
        ("cubic", CongestionControl::Cubic),
        ("newreno", CongestionControl::NewReno),
    ] {
        let cfg = parse(&format!("[limits]\ncongestion_control = \"{value}\""));
        assert_eq!(cfg.limits.congestion_control, expected, "{value}");
        assert_valid_apart_from_certs(&cfg, value);
    }
}

/// A controller name that is not offered is refused, naming the key, the value and the accepted
/// values, so the fix is in the message.
///
/// `bbr-capped` and `bbr-uncapped` are names older releases accepted (D108). The parser's own error
/// names the accepted values; the startup error redacts them and keeps the line and column.
#[test]
fn a_congestion_controller_that_is_not_offered_is_refused() {
    for value in ["bbr-capped", "bbr-uncapped", "reno"] {
        let err = parse_err(&format!("[limits]\ncongestion_control = \"{value}\"")).to_string();
        for named in ["congestion_control", value, "`bbr`", "`cubic`", "`newreno`"] {
            assert!(err.contains(named), "{value}: {named} is named: {err}");
        }
    }
}

#[test]
fn the_ip_family_preference_is_selectable() {
    for (value, expected) in [
        ("ipv4", IpFamilyPreference::Ipv4),
        ("ipv6", IpFamilyPreference::Ipv6),
        ("system", IpFamilyPreference::System),
    ] {
        let cfg = parse(&format!("[limits]\nip_family_preference = \"{value}\""));
        assert_eq!(cfg.limits.ip_family_preference, expected, "{value}");
        assert_valid_apart_from_certs(&cfg, value);
    }
}

/// `false` keeps RFC 9002's rule on the congestion window, and both values are valid.
#[test]
fn silence_sends_can_be_turned_off() {
    for (value, expected) in [("false", false), ("true", true)] {
        let cfg = parse(&format!("[limits]\nsilence_sends = {value}"));
        assert_eq!(cfg.limits.silence_sends, expected, "{value}");
        assert_valid_apart_from_certs(&cfg, value);
    }
}

/// `false` selects the order of RFC 9114 §4.4, and both values are valid.
#[test]
fn answer_before_connect_can_be_turned_off() {
    for (value, expected) in [("false", false), ("true", true)] {
        let cfg = parse(&format!("[limits]\nanswer_before_connect = {value}"));
        assert_eq!(cfg.limits.answer_before_connect, expected, "{value}");
        assert_valid_apart_from_certs(&cfg, value);
    }
}

/// A typo must name the key it was made in, since that is all an operator reading a failed startup
/// has to go on.
#[test]
fn an_unknown_ip_family_preference_is_rejected() {
    let err = parse_err("[limits]\nip_family_preference = \"v4\"");
    assert!(err.to_string().contains("ip_family_preference"), "{err}");
}

/// The shipped example configuration must stay in step with the code.
///
/// `deny_unknown_fields` makes this a real test: a key renamed here without updating
/// `script/config.example.toml`, or a typo introduced in the example, fails the build rather than
/// the operator's first startup.
#[test]
fn the_shipped_example_configuration_is_valid() {
    let text = example_text();

    let cfg: Config = toml::from_str(&text).expect("the example config must parse");
    assert_eq!(cfg.server.listen.port(), 443);
    assert_eq!(cfg.auth.users.len(), 1, "the example must show a user");
    assert_eq!(
        cfg.auth.users[0].password, EXAMPLE_PLACEHOLDER_PASSWORD,
        "the example's password is the string `Config::warnings` looks for and the \
             installer refuses; changing one without the other leaves both silent"
    );
    assert_eq!(cfg.log.level, "info");

    // Everything except the certificate paths, which do not exist in a checkout, must pass
    // validation.
    let error = cfg
        .validate()
        .expect_err("the example points at paths that do not exist here")
        .to_string();
    assert!(
        error.contains("server.cert"),
        "the example must be valid apart from its certificate paths, got: {error}"
    );
}

/// The shipped example configuration, as text.
fn example_text() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/script/config.example.toml");
    std::fs::read_to_string(path).expect("the example config must exist")
}

/// The key a line assigns, if it is a top-level assignment.
///
/// Column zero and a bare `lower_snake` identifier, which is what keeps the
/// `# { username = "user2", ... }` inside the example's `users` array -- indented, and inside a
/// value besides -- from being read as a key of the table it sits in.
fn assigned_key(line: &str) -> Option<&str> {
    let (name, _) = line.split_once(" = ")?;
    let plausible = !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_');
    plausible.then_some(name)
}

/// A deserializer that records the field names a derived `Deserialize` passes to
/// `deserialize_struct`, and then returns an error.
struct FieldNames<'a>(&'a mut &'static [&'static str]);

impl<'de> serde::Deserializer<'de> for FieldNames<'_> {
    type Error = serde::de::value::Error;

    fn deserialize_any<V: serde::de::Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(serde::de::Error::custom("only a struct has field names"))
    }

    fn deserialize_struct<V: serde::de::Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        *self.0 = fields;
        Err(serde::de::Error::custom("field names recorded"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map enum identifier ignored_any
    }
}

/// The keys serde accepts in the table `T` is read from.
fn field_names<T: serde::de::DeserializeOwned>() -> &'static [&'static str] {
    let mut fields: &'static [&'static str] = &[];
    let _ = T::deserialize(FieldNames(&mut fields));
    assert!(
        !fields.is_empty(),
        "{} passed no field names to deserialize_struct",
        std::any::type_name::<T>()
    );
    fields
}

/// Every key the example must document, section by section: the field names serde accepts for each
/// table.
///
/// Read from the structs, so a field added to `Server`, `Limits`, `Security` or `Log` is a key
/// [`the_example_documents_every_key_and_pins_every_default`] requires the example to carry. That
/// is the half a value assertion cannot do: a key left out of the example parses to exactly the
/// default the assertion compares against, so only the key set can catch it.
///
/// `[auth]` is not here: `users` is the operator's own and has no default.
fn documented_keys() -> [(&'static str, &'static [&'static str]); 4] {
    [
        ("server", field_names::<Server>()),
        ("limits", field_names::<Limits>()),
        ("security", field_names::<Security>()),
        ("log", field_names::<Log>()),
    ]
}

/// The example with every commented-out key uncommented, and the keys it documents in each section.
///
/// The file writes an optional key as `#key = value` -- the `#` hard against the key -- and prose
/// as `# sentence`, with a space. That whole convention is one character wide, so it is checked
/// rather than trusted: a `#` followed by anything that is not a space and not an assignment panics
/// here, instead of quietly leaving a key commented out and letting the default it was supposed to
/// pin answer for itself.
fn example_with_every_key_uncommented() -> (String, BTreeMap<String, BTreeSet<String>>) {
    let mut uncommented = String::new();
    let mut documented: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut section = String::new();

    for line in example_text().lines() {
        let code = match line.strip_prefix('#') {
            Some(rest) if rest.starts_with(' ') || rest.is_empty() => line,
            Some(rest) => {
                assert!(
                    assigned_key(rest).is_some(),
                    "script/config.example.toml writes an optional key as \
                         `#key = value` and prose as `# sentence`; this line is \
                         neither: {line}"
                );
                rest
            }
            None => line,
        };

        if let Some(name) = code.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            section = name.to_owned();
        } else if let Some(key) = assigned_key(code) {
            documented
                .entry(section.clone())
                .or_default()
                .insert(key.to_owned());
        }

        uncommented.push_str(code);
        uncommented.push('\n');
    }

    (uncommented, documented)
}

/// Uncommented, the example equals the defaults key for key, except `initial_mtu = 1242` and
/// `initial_rtt_ms = 150`, which it raises for the reasons it gives, and the live keys
/// `mtu_upper_bound = 1436` and `level = "info"`, which equal their defaults. Each exception is
/// asserted to stay what it is, so a fifth one cannot arrive unnoticed.
///
/// [`the_shipped_example_configuration_is_valid`] only proves the file parses: every table but
/// `[server]` carries `#[serde(default)]`, so a key dropped from the example would leave that test
/// green.
#[test]
fn the_example_documents_every_key_and_pins_every_default() {
    let (text, documented) = example_with_every_key_uncommented();

    for (section, keys) in documented_keys() {
        let found = documented
            .get(section)
            .unwrap_or_else(|| panic!("the example must have a [{section}] section"));
        let expected: BTreeSet<String> = keys.iter().map(|key| (*key).to_owned()).collect();
        assert_eq!(
            found, &expected,
            "[{section}] in script/config.example.toml documents the wrong set of keys"
        );
    }

    // The example's `obfuscation_key` is a placeholder the server refuses, so that no copy of the
    // file carries a usable key.
    let refused = toml::from_str::<Config>(&text).expect_err("the placeholder is refused");
    assert!(
        refused.to_string().contains("server.obfuscation_key"),
        "{refused}"
    );
    let text = text.replace(EXAMPLE_PLACEHOLDER_OBFUSCATION_KEY, OBFUSCATION_KEY);
    let cfg: Config =
        toml::from_str(&text).expect("the example with every key uncommented must still parse");
    assert_valid_apart_from_certs(&cfg, "the example with every key uncommented");

    // Destructured rather than read field by field: this stops compiling when a field is added,
    // which forces the new key's value to be answered here. `documented_keys` already requires the
    // example to carry it.
    let Limits {
        udp_session_timeout,
        max_targets_per_conn,
        max_connections,
        connect_timeout,
        ip_family_preference,
        answer_before_connect,
        max_streams_bidi,
        max_idle_timeout,
        keep_alive_interval,
        initial_mtu,
        mtu_discovery,
        mtu_upper_bound,
        congestion_control,
        silence_sends,
        initial_rtt_ms,
        socket_recv_buffer,
        socket_send_buffer,
    } = cfg.limits.clone();
    let limits = Limits::default();

    assert_eq!(udp_session_timeout, limits.udp_session_timeout);
    assert_eq!(max_targets_per_conn, limits.max_targets_per_conn);
    assert_eq!(max_connections, limits.max_connections);
    assert_eq!(connect_timeout, limits.connect_timeout);
    assert_eq!(ip_family_preference, limits.ip_family_preference);
    assert_eq!(answer_before_connect, limits.answer_before_connect);
    assert_eq!(max_streams_bidi, limits.max_streams_bidi);
    assert_eq!(max_idle_timeout, limits.max_idle_timeout);
    assert_eq!(keep_alive_interval, limits.keep_alive_interval);
    assert_eq!(mtu_discovery, limits.mtu_discovery);
    assert_eq!(congestion_control, limits.congestion_control);
    assert_eq!(silence_sends, limits.silence_sends);
    assert_eq!(socket_recv_buffer, limits.socket_recv_buffer);
    assert_eq!(socket_send_buffer, limits.socket_send_buffer);

    // The two deviations, each still a deviation.
    assert_eq!(initial_mtu, 1242);
    assert_ne!(initial_mtu, DEFAULT_INITIAL_MTU);
    assert_eq!(initial_rtt_ms, 150);
    assert_ne!(initial_rtt_ms, DEFAULT_INITIAL_RTT_MS);

    // The live key at its default, still at its default.
    assert_eq!(mtu_upper_bound, Some(1436));
    assert_eq!(mtu_upper_bound, Some(DEFAULT_MTU_UPPER_BOUND));

    let Security {
        allow_private_networks,
        denied_ports,
        unanswered_packet_budget,
        max_auth_failures,
        expected_sni,
        require_ech,
    } = cfg.security.clone();
    let security = Security::default();

    assert_eq!(allow_private_networks, security.allow_private_networks);
    assert_eq!(denied_ports, security.denied_ports);
    assert_eq!(unanswered_packet_budget, security.unanswered_packet_budget);
    assert_eq!(max_auth_failures, security.max_auth_failures);
    assert_eq!(expected_sni, security.expected_sni);
    assert_eq!(require_ech, security.require_ech);

    let Log { level, keylog } = cfg.log.clone();
    let log = Log::default();

    assert_eq!(level, log.level);
    assert_eq!(keylog, log.keylog);

    // `listen`, `cert` and `key` are the operator's own and have no default to be compared against;
    // `alpn`, `shutdown_grace`, `fec` and `session_auth` do, and `ml_dsa_cert`, `ml_dsa_key`,
    // `ech_key`, `ech_previous_key` and `obfuscation_key` default to none.
    let Server {
        listen: _,
        cert: _,
        key: _,
        ml_dsa_cert,
        ml_dsa_key,
        alpn,
        shutdown_grace,
        ech_key,
        ech_previous_key,
        obfuscation_key,
        fec,
        session_auth,
    } = cfg.server.clone();

    assert_eq!(alpn, default_alpn());
    assert_eq!(shutdown_grace, DEFAULT_SHUTDOWN_GRACE);
    assert!(!fec, "the example writes fec off, as the default is");
    assert!(
        !session_auth,
        "the example writes session_auth off, as the default is"
    );
    // No default to compare a path against: the example names a path and the default is none. What
    // is pinned is that the key exists at all.
    assert!(
        ech_key.is_some(),
        "the example documents server.ech_key with a path"
    );
    assert!(
        ech_previous_key.is_some() && ech_previous_key != ech_key,
        "the example documents server.ech_previous_key with a path of its own"
    );
    assert!(
        obfuscation_key.is_some(),
        "the example documents server.obfuscation_key with a value"
    );
    assert!(
        ml_dsa_cert.is_some() && ml_dsa_key.is_some() && ml_dsa_cert != ml_dsa_key,
        "the example documents server.ml_dsa_cert and server.ml_dsa_key with a path each"
    );
}

/// Both socket buffer keys parse, and `0` is a legal value rather than a number to be validated
/// away.
///
/// `0` is the escape hatch that hands the size back to the operating system, so it has to survive
/// parsing untouched; every other value is judged by the kernel at bind time and reported as a
/// startup warning if it was capped. The one range check, the 32-bit ceiling of the socket API, is
/// tested by `every_range_accepts_its_ends_and_refuses_one_past_each` in `validate/tests.rs`.
#[test]
fn socket_buffer_sizes_parse_and_zero_is_accepted() {
    let cfg = parse("[limits]\nsocket_recv_buffer = 4194304\nsocket_send_buffer = 1048576");
    assert_eq!(cfg.limits.socket_recv_buffer, 4 * 1024 * 1024);
    assert_eq!(cfg.limits.socket_send_buffer, 1024 * 1024);
    assert_valid_apart_from_certs(&cfg, "explicit socket buffer sizes");

    let cfg = parse("[limits]\nsocket_recv_buffer = 0\nsocket_send_buffer = 0");
    assert_eq!(cfg.limits.socket_recv_buffer, 0);
    assert_eq!(cfg.limits.socket_send_buffer, 0);
    assert_valid_apart_from_certs(&cfg, "socket buffers left to the OS");
}

/// The rejection is the policy of *every* table, not a property of `[server]`.
///
/// Each table carries its own `deny_unknown_fields`, and a missing one on `[auth]` would turn
/// `uesrs = [...]` into an open proxy. The refusal names the key.
#[test]
fn every_table_rejects_unknown_keys() {
    // Whole documents rather than fragments appended to a `[server]` table: a bare key written
    // after one lands *inside* it, so a fragment could only ever exercise `Server`'s attribute
    // however it was spelled.
    const SERVER: &str = "[server]\n\
                              listen = \"127.0.0.1:4433\"\n\
                              cert = \"/tmp/c.pem\"\n\
                              key = \"/tmp/k.pem\"\n";

    // One unknown key per table, each spelled as a plausible typo or as something a later release
    // might add.
    for (table, unknown, text) in [
        (
            "top level (key)",
            "stray_key",
            format!("stray_key = 1\n{SERVER}"),
        ),
        (
            "top level (table)",
            "metrics",
            format!("{SERVER}\n[metrics]\nlisten = \"\""),
        ),
        ("[server]", "lisen", format!("{SERVER}lisen = \"typo\"")),
        ("[auth]", "uesrs", format!("{SERVER}\n[auth]\nuesrs = []")),
        (
            "[auth.users]",
            "role",
            format!(
                "{SERVER}\n[auth]\nusers = [{{ username = \"u\", password = \"p\", role = \"admin\" }}]"
            ),
        ),
        (
            "[limits]",
            "max_connection",
            format!("{SERVER}\n[limits]\nmax_connection = 8"),
        ),
        (
            "[security]",
            "denied_port",
            format!("{SERVER}\n[security]\ndenied_port = [25]"),
        ),
        ("[log]", "levl", format!("{SERVER}\n[log]\nlevl = \"info\"")),
    ] {
        match toml::from_str::<Config>(&text) {
            Ok(accepted) => panic!(
                "{table} must reject unknown keys, but the file parsed: {accepted:?}\n{text}"
            ),
            Err(error) => {
                let error = error.to_string();
                assert!(
                    error.contains("unknown field"),
                    "{table}: the refusal must be an unknown-field one, got: {error}"
                );
                assert!(
                    error.contains(unknown),
                    "{table}: {unknown} is named: {error}"
                );
            }
        }
    }
}

/// A configuration file is forward-only: one written for this version does not load on a version
/// that predates any key in it.
#[test]
fn a_config_that_names_a_key_from_the_future_is_refused_whole() {
    // The whole file is refused, not the one key: nothing else in it takes effect, which is why
    // this is a startup failure rather than a warning.
    let err = parse_err("[limits]\ninitial_mtu = 1242\na_key_a_later_release_added = 2");
    assert!(
        err.to_string().contains("unknown field"),
        "the refusal must name the shape of the problem: {err}"
    );

    // And the position is the operator's only thread back to the offending key, because
    // `parse_error` redacts every quoted segment of the message, the key name included. Rolling
    // back turns on that span still being there.
    assert!(
        err.span().is_some(),
        "the error must carry a span: it is what names the line to comment out"
    );
}

/// The other direction has no exceptions: a file written for an older release must load on this
/// one, with every key added since taking its documented default.
///
/// The body is every key as of v0.4.3, so every key added since is absent.
#[test]
fn a_config_from_an_older_release_still_loads_with_defaults_for_what_it_lacks() {
    let cfg: Config = toml::from_str(
        r#"
            [server]
            listen = "127.0.0.1:4433"
            cert = "/tmp/c.pem"
            key = "/tmp/k.pem"
            alpn = ["h3"]
            shutdown_grace = 5

            [auth]
            users = [{ username = "u", password = "p" }]

            [limits]
            udp_session_timeout = 180
            max_targets_per_conn = 256
            max_connections = 256
            connect_timeout = 10
            ip_family_preference = "ipv4"
            max_streams_bidi = 1024
            max_idle_timeout = 60
            keep_alive_interval = 20
            initial_mtu = 1200
            mtu_discovery = true
            congestion_control = "bbr"
            initial_rtt_ms = 150
            socket_recv_buffer = 2097152
            socket_send_buffer = 2097152

            [security]
            allow_private_networks = false
            denied_ports = [25]
            unanswered_packet_budget = 64
            max_auth_failures = 5

            [log]
            level = "info"
            keylog = false
            "#,
    )
    .expect("a configuration file from v0.4.3 must still parse");

    // The keys added since are absent, so they take their compiled-in defaults rather than leaving
    // the file half-applied.
    assert!(cfg.security.expected_sni.is_empty());
    assert!(!cfg.security.require_ech);
    assert!(cfg.limits.answer_before_connect);
    assert!(cfg.limits.silence_sends);
    assert_eq!(cfg.server.ech_key, None);
    assert_eq!(cfg.server.ech_previous_key, None);
    assert_eq!(cfg.limits.mtu_upper_bound, None);
    assert_eq!(cfg.limits.mtu_upper_bound(), DEFAULT_MTU_UPPER_BOUND);
    assert_eq!(cfg.limits.mtu_upper_bound(), 1436);

    // `bbr` in an old file selects today's default controller with no edit.
    assert_eq!(cfg.limits.congestion_control, CongestionControl::Bbr);
    assert_eq!(
        cfg.limits.congestion_control,
        Limits::default().congestion_control
    );

    // And the default has to be consistent with what the old file *does* say, or an upgrade would
    // fail validation on a file that was fine.
    assert!(cfg.limits.mtu_upper_bound() >= cfg.limits.initial_mtu);
    assert_valid_apart_from_certs(&cfg, "a v0.4.3-era configuration file");
}

#[test]
fn bad_listen_address_names_the_field() {
    let err = toml::from_str::<Config>(
        r#"
            [server]
            listen = "not-an-address"
            cert = "/tmp/c.pem"
            key = "/tmp/k.pem"
            "#,
    )
    .expect_err("must reject a malformed listen address");
    assert!(err.to_string().contains("listen"), "{err}");
}

/// `u64`s worth generating for a key whose accepted range ends at `edge`.
///
/// A uniform `u64` would spend essentially every case in the astronomically invalid region, where
/// each key's first range check answers and nothing downstream is ever reached; a uniform value
/// inside the range would never reach the arithmetic that only the far end can break. So the mix is
/// deliberate: values around the range, the exact boundaries, the halves of `u64` that a doubling
/// straddles, and the whole domain.
pub(super) fn around(edge: u64) -> BoxedStrategy<u64> {
    prop_oneof![
        4 => 0..=edge.saturating_mul(2).max(4),
        3 => prop::sample::select(vec![
            0,
            1,
            edge.saturating_sub(1),
            edge,
            edge.saturating_add(1),
        ]),
        2 => prop::sample::select(vec![
            u64::MAX,
            u64::MAX - 1,
            u64::MAX / 2,
            u64::MAX / 2 + 1,
            1 << 62,
            1 << 63,
        ]),
        1 => any::<u64>(),
    ]
    .boxed()
}

/// [`Limits`] over the whole of every field's integer domain.
///
/// Shared with the transport-config property in [`crate::quic`], which is the other half of the
/// same invariant: this module decides what is accepted, that one has to build a
/// `quinn::TransportConfig` out of everything that was.
pub(crate) fn any_limits() -> impl Strategy<Value = Limits> {
    // Saturating rather than truncating, so that "absurdly large" stays absurdly large in the
    // narrower types instead of wrapping to something ordinary.
    fn narrow_u32(value: u64) -> u32 {
        u32::try_from(value).unwrap_or(u32::MAX)
    }
    fn narrow_u16(value: u64) -> u16 {
        u16::try_from(value).unwrap_or(u16::MAX)
    }

    // Byte counts widening exactly into the `u64` this strategy takes, which `From` has no `usize`
    // impl to express.
    #[allow(clippy::as_conversions)]
    let recv_buffer = DEFAULT_SOCKET_RECV_BUFFER as u64;
    #[allow(clippy::as_conversions)]
    let send_buffer = DEFAULT_SOCKET_SEND_BUFFER as u64;

    (
        (
            around(MAX_IDLE_TIMEOUT_CEILING),
            around(u64::from(MAX_TARGETS_PER_CONN_CEILING)),
            around(u64::from(DEFAULT_MAX_CONNECTIONS)),
            around(MAX_IDLE_TIMEOUT_CEILING),
            around(u64::from(MAX_STREAMS_BIDI_CEILING)),
            around(MAX_IDLE_TIMEOUT_CEILING),
            around(MAX_IDLE_TIMEOUT_CEILING / 2),
        ),
        (
            around(u64::from(MAX_INITIAL_MTU)),
            // `None` too: an absent ceiling is the case every file that leaves the key out takes.
            proptest::option::of(around(u64::from(MAX_MTU_UPPER_BOUND))),
            around(*INITIAL_RTT_RANGE_MS.end()),
            around(recv_buffer),
            around(send_buffer),
            any::<bool>(),
            prop::sample::select(vec![
                CongestionControl::Bbr,
                CongestionControl::Cubic,
                CongestionControl::NewReno,
            ]),
            prop::sample::select(vec![
                IpFamilyPreference::Ipv4,
                IpFamilyPreference::Ipv6,
                IpFamilyPreference::System,
            ]),
            any::<bool>(),
            any::<bool>(),
        ),
    )
        .prop_map(
            |(
                (
                    udp_session_timeout,
                    max_targets_per_conn,
                    max_connections,
                    connect_timeout,
                    max_streams_bidi,
                    max_idle_timeout,
                    keep_alive_interval,
                ),
                (
                    initial_mtu,
                    mtu_upper_bound,
                    initial_rtt_ms,
                    socket_recv_buffer,
                    socket_send_buffer,
                    mtu_discovery,
                    congestion_control,
                    ip_family_preference,
                    answer_before_connect,
                    silence_sends,
                ),
            )| Limits {
                udp_session_timeout,
                max_targets_per_conn: narrow_u32(max_targets_per_conn),
                max_connections: narrow_u32(max_connections),
                connect_timeout,
                ip_family_preference,
                answer_before_connect,
                max_streams_bidi: narrow_u32(max_streams_bidi),
                max_idle_timeout,
                keep_alive_interval,
                initial_mtu: narrow_u16(initial_mtu),
                mtu_discovery,
                mtu_upper_bound: mtu_upper_bound.map(narrow_u16),
                congestion_control,
                silence_sends,
                initial_rtt_ms,
                socket_recv_buffer: usize::try_from(socket_recv_buffer).unwrap_or(usize::MAX),
                socket_send_buffer: usize::try_from(socket_send_buffer).unwrap_or(usize::MAX),
            },
        )
}

/// [`Limits`] that [`Config::validate`] accepts.
///
/// [`any_limits`] folded into the accepted space rather than filtered down to it: a filter would
/// reject essentially every case, since a value is only legal when all seventeen of its
/// independently generated fields are, while clamping maps the whole invalid region onto the
/// boundaries, which is where a transport parameter is most likely to be the one that cannot be
/// built. The folding is a second statement of the ranges `validate` enforces, so the property that
/// uses it checks that claim rather than trusting it.
pub(crate) fn valid_limits() -> impl Strategy<Value = Limits> {
    any_limits().prop_map(|limits| {
        let max_idle_timeout = limits.max_idle_timeout.clamp(1, MAX_IDLE_TIMEOUT_CEILING);
        // Strictly below half, and 0 is always legal: an idle timeout of 1 or 2 seconds leaves no
        // interval that is.
        let half = max_idle_timeout.div_ceil(2);
        let keep_alive_interval = match (limits.keep_alive_interval, half) {
            (0, _) | (_, 0..=1) => 0,
            (interval, half) => 1 + interval % (half - 1),
        };
        let initial_mtu = limits.initial_mtu.clamp(MIN_INITIAL_MTU, MAX_INITIAL_MTU);

        Limits {
            udp_session_timeout: limits
                .udp_session_timeout
                .clamp(1, MAX_IDLE_TIMEOUT_CEILING),
            max_targets_per_conn: limits
                .max_targets_per_conn
                .clamp(1, MAX_TARGETS_PER_CONN_CEILING),
            connect_timeout: limits.connect_timeout.min(MAX_IDLE_TIMEOUT_CEILING),
            max_streams_bidi: limits.max_streams_bidi.clamp(1, MAX_STREAMS_BIDI_CEILING),
            max_idle_timeout,
            keep_alive_interval,
            initial_mtu,
            mtu_upper_bound: limits
                .mtu_upper_bound
                .map(|upper_bound| upper_bound.clamp(initial_mtu, MAX_MTU_UPPER_BOUND)),
            initial_rtt_ms: limits
                .initial_rtt_ms
                .clamp(*INITIAL_RTT_RANGE_MS.start(), *INITIAL_RTT_RANGE_MS.end()),
            // Both are a request the kernel answers, so validation only bounds them by the socket
            // API's signed 32-bit argument.
            socket_recv_buffer: limits.socket_recv_buffer.min(MAX_SOCKET_BUFFER),
            socket_send_buffer: limits.socket_send_buffer.min(MAX_SOCKET_BUFFER),
            // Unbounded by `validate` and left that way here: `max_connections` = 0 means no cap at
            // all.
            ..limits
        }
    })
}

/// A config carrying `limits`, with everything else at its default.
///
/// Its certificate paths do not exist, so a config whose limits are all legal still fails
/// validation on the certificate check, which is the last thing `validate` does and hence the
/// marker that everything before it passed.
pub(crate) fn config_with(limits: Limits) -> Config {
    let mut config = parse("");
    config.limits = limits;
    config
}

/// Whether `validate` found nothing wrong except the missing certificates.
pub(crate) fn valid_apart_from_certs(config: &Config) -> bool {
    match config.validate() {
        Ok(()) => true,
        Err(error) => {
            let message = error.to_string();
            message.contains("server.cert") || message.contains("server.key")
        }
    }
}
