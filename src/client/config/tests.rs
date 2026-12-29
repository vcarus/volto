use super::*;

/// A fingerprint in the form `openssl` prints.
const FINGERPRINT: &str = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:\
                           00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";

/// A file with every key, with `ech_config` set to `ech`, and `extra` appended.
fn file(ech: &str, extra: &str) -> String {
    format!(
        "[server]\n\
         address = \"192.0.2.1:443\"\n\
         sni = \"proxy.example.com\"\n\
         certificate_sha256 = \"{FINGERPRINT}\"\n\
         {ech}\n\
         [auth]\n\
         username = \"user1\"\n\
         password = \"s3cret\"\n\
         [socks5]\n\
         listen = \"127.0.0.1:1080\"\n\
         [log]\n\
         level = \"debug\"\n\
         {extra}"
    )
}

fn parse(text: &str) -> Result<Config> {
    Config::parse(Path::new("bauta.toml"), text)
}

/// The error of `text`, with its whole chain.
fn refusal(text: &str) -> String {
    match parse(text) {
        Ok(_) => panic!("the file must be refused:\n{text}"),
        Err(error) => format!("{error:#}"),
    }
}

/// An ECHConfigList in base64, as `volto ech-config` prints it.
fn ech_config() -> String {
    crate::tls::EchKey::generate("public.example", 7, 0)
        .expect("a key")
        .config_list_base64()
}

#[test]
fn every_key_reaches_the_configuration() {
    let ech = format!("ech_config = \"{}\"", ech_config());
    let config = parse(&file(&ech, "")).expect("a valid file");
    assert!(
        matches!(config.server, Address::Ip(address) if address.to_string() == "192.0.2.1:443")
    );
    assert_eq!(config.sni, "proxy.example.com");
    assert_eq!(config.listen, "127.0.0.1:1080".parse().expect("an address"));
    assert_eq!(config.log_level, "debug");
    // base64("user1:s3cret")
    assert_eq!(
        config
            .credentials
            .get("proxy-authorization")
            .map(FieldValue::as_bytes),
        Some(&b"Basic dXNlcjE6czNjcmV0"[..])
    );
    assert!(config.warnings.is_empty());
    assert!(config.obfuscation_key.is_none());
}

#[test]
fn the_datapath_is_the_framework_on_macos_and_the_socket_elsewhere() {
    let default = parse(&file("", "")).expect("a valid file").datapath;
    let expected = if cfg!(target_os = "macos") {
        Datapath::NetworkFramework
    } else {
        Datapath::Socket
    };
    assert_eq!(default, expected);
    let socket = parse(&file("datapath = \"socket\"", "")).expect("a valid file");
    assert_eq!(socket.datapath, Datapath::Socket);
    assert!(refusal(&file("datapath = \"nw\"", "")).contains("unknown variant"));
}

#[cfg(target_os = "macos")]
#[test]
fn network_framework_is_a_datapath_on_macos() {
    let text = file("datapath = \"network-framework\"", "");
    let config = parse(&text).expect("a valid file");
    assert_eq!(config.datapath, Datapath::NetworkFramework);
}

#[cfg(not(target_os = "macos"))]
#[test]
fn network_framework_is_refused_away_from_macos() {
    let error = refusal(&file("datapath = \"network-framework\"", ""));
    assert!(error.contains("needs macOS"), "{error}");
}

/// `server.initial_rtt_ms` is the server's default when left out, reaches the configuration when
/// set, and is held to the server's range.
#[test]
fn the_initial_rtt_is_the_default_or_a_value_in_the_servers_range() {
    use std::time::Duration;

    let initial_rtt = |line: &str| parse(&file(line, "")).expect("a valid file").initial_rtt;
    assert_eq!(
        initial_rtt(""),
        Duration::from_millis(crate::config::DEFAULT_INITIAL_RTT_MS)
    );
    assert_eq!(
        initial_rtt("initial_rtt_ms = 150"),
        Duration::from_millis(150)
    );

    for outside in [9, 10_001] {
        let error = refusal(&file(&format!("initial_rtt_ms = {outside}"), ""));
        assert!(
            error.contains(&format!(
                "server.initial_rtt_ms = {outside} must be between 10 and 10000 milliseconds"
            )),
            "{error}"
        );
    }
}

#[test]
fn the_log_table_and_ech_may_be_left_out() {
    let text = file("", "").replace("[log]\nlevel = \"debug\"\n", "");
    let config = parse(&text).expect("a valid file");
    assert_eq!(config.log_level, "info");
}

#[test]
fn an_unknown_key_is_refused_in_every_table() {
    for table in ["[server]", "[auth]", "[socks5]", "[log]"] {
        let text = file("", "").replace(table, &format!("{table}\ntypo = 1"));
        assert!(refusal(&text).contains("unknown field"), "{table}");
    }
    assert!(refusal(&file("", "[extra]\n")).contains("unknown field"));
}

/// `file` with `server.address` set to `address`, and `extra` appended.
fn file_at(address: &str, extra: &str) -> String {
    file("", extra).replace("192.0.2.1:443", address)
}

/// An IPv4-mapped address is the IPv4 address it carries, with its port. A real IPv6 address keeps
/// its scope.
#[test]
fn a_mapped_server_address_is_its_ipv4_address() {
    for (written, held) in [
        ("[::ffff:192.0.2.1]:8443", "192.0.2.1:8443"),
        ("[2001:db8::1]:443", "[2001:db8::1]:443"),
        ("[fe80::1%7]:443", "[fe80::1%7]:443"),
    ] {
        let config = parse(&file_at(written, "")).expect("a valid file");
        let Address::Ip(address) = config.server else {
            panic!("{written} is read as an address");
        };
        assert_eq!(address, held.parse().expect("an address"), "{written}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn a_host_name_is_a_server_address() {
    let config = parse(&file_at("proxy.example.com:8443", "")).expect("a valid file");
    let Address::Name { name, port, cli } = &config.server else {
        panic!("a name is read as a name");
    };
    assert_eq!(name, "proxy.example.com");
    assert_eq!(*port, 8443);
    assert_eq!(cli, Path::new(DEFAULT_SURGE_CLI));
    assert_eq!(config.server.to_string(), "proxy.example.com:8443");
}

#[cfg(not(target_os = "macos"))]
#[test]
fn a_host_name_is_refused_away_from_macos() {
    let error = refusal(&file_at("proxy.example.com:8443", ""));
    assert!(error.contains("needs macOS"), "{error}");
}

#[test]
fn an_address_that_is_neither_an_ip_nor_a_name_is_refused() {
    for address in ["proxy.example.com", "proxy.example.com:https", "192.0.2.1"] {
        let error = refusal(&file_at(address, ""));
        assert!(
            error.contains("neither an IP address and a port nor a host name and a port"),
            "{address}: {error}"
        );
    }
    for address in [
        ":443",
        "not a name:443",
        "-proxy.example.com:443",
        "proxy..example.com:443",
    ] {
        let error = refusal(&file_at(address, ""));
        assert!(
            error.contains("not start with a DNS host name"),
            "{address}: {error}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn the_surge_table_names_the_program() {
    let text = file_at(
        "proxy.example.com:443",
        "[surge]\ncli = \"/opt/surge-cli\"\n",
    );
    let config = parse(&text).expect("a valid file");
    let Address::Name { cli, .. } = &config.server else {
        panic!("a name is read as a name");
    };
    assert_eq!(cli, Path::new("/opt/surge-cli"));
}

#[test]
fn the_surge_table_is_held_to_its_keys() {
    let error = refusal(&file("", "[surge]\ntypo = 1\n"));
    assert!(error.contains("unknown field"), "{error}");
    let error = refusal(&file("", "[surge]\n"));
    assert!(error.contains("missing field"), "{error}");
}

#[test]
fn the_listener_must_be_on_loopback() {
    for listen in ["0.0.0.0:1080", "192.0.2.7:1080", "[::]:1080"] {
        let text = file("", "").replace("127.0.0.1:1080", listen);
        assert!(
            refusal(&text).contains("not a loopback address"),
            "{listen}"
        );
    }
    let text = file("", "").replace("127.0.0.1:1080", "[::1]:1080");
    parse(&text).expect("IPv6 loopback is loopback");
}

#[test]
fn a_fingerprint_is_read_with_or_without_colons_in_either_case() {
    let bare = FINGERPRINT.replace(':', "");
    for written in [
        FINGERPRINT.to_owned(),
        FINGERPRINT.to_lowercase(),
        bare.clone(),
        bare.to_lowercase(),
    ] {
        let parsed = parse_fingerprint(&written).expect("a fingerprint");
        assert_eq!(parsed[..2], [0x00, 0x11], "{written}");
        assert_eq!(parsed[31], 0xff, "{written}");
    }
}

#[test]
fn a_malformed_fingerprint_is_refused() {
    let bare = FINGERPRINT.replace(':', "");
    // Misplaced colon keeping exact length 95: swaps colon with following hex digit.
    let mut swapped_colon = FINGERPRINT.as_bytes().to_vec();
    swapped_colon.swap(2, 3);
    let swapped_colon = String::from_utf8(swapped_colon).expect("ascii");
    for written in [
        String::new(),
        bare[..62].to_owned(),
        format!("{bare}00"),
        bare.replacen('0', "g", 1),
        format!("+{}", &bare[1..]),
        FINGERPRINT.replacen(':', "", 1),
        format!("{FINGERPRINT}:"),
        format!(":{FINGERPRINT}"),
        swapped_colon,
        format!("{}é", &bare[..62]),
        format!("{}é", &FINGERPRINT[..93]),
        format!("é{}", &bare[2..]),
    ] {
        assert_eq!(parse_fingerprint(&written), None, "{written}");
    }
    let text = file("", "").replace(FINGERPRINT, &bare[..62]);
    assert!(refusal(&text).contains("not a SHA-256 fingerprint"));
}

/// Exactly one of the two fingerprint keys: either alone loads, both or neither is refused with its
/// own words, and a malformed ML-DSA fingerprint names its key (D146).
#[test]
fn exactly_one_fingerprint_key_is_set() {
    let ml_dsa = |text: &str| {
        file("", "").replace(
            &format!("certificate_sha256 = \"{FINGERPRINT}\""),
            &format!("ml_dsa_certificate_sha256 = \"{text}\""),
        )
    };
    parse(&ml_dsa(FINGERPRINT)).expect("the ML-DSA key alone is valid");

    let both = file(
        &format!("ml_dsa_certificate_sha256 = \"{FINGERPRINT}\""),
        "",
    );
    let error = refusal(&both);
    assert!(
        error.contains(
            "server.certificate_sha256 and server.ml_dsa_certificate_sha256 are both set"
        ),
        "{error}"
    );
    let neither = file("", "").replace(&format!("certificate_sha256 = \"{FINGERPRINT}\""), "");
    let error = refusal(&neither);
    assert!(
        error.contains(
            "[server] needs server.certificate_sha256, or server.ml_dsa_certificate_sha256"
        ),
        "{error}"
    );
    let error = refusal(&ml_dsa(&FINGERPRINT[3..]));
    assert!(
        error.contains("server.ml_dsa_certificate_sha256 is not a SHA-256 fingerprint"),
        "{error}"
    );
}

/// `server.ml_dsa_algorithm` accepts the three ML-DSA levels with `ml_dsa_certificate_sha256`,
/// refuses unknown values, and refuses pairing with `certificate_sha256`.
#[test]
fn ml_dsa_algorithm_parses_three_levels_and_needs_ml_dsa_fingerprint() {
    let with_ml_dsa = |extra: &str| {
        file(extra, "").replace(
            &format!("certificate_sha256 = \"{FINGERPRINT}\""),
            &format!("ml_dsa_certificate_sha256 = \"{FINGERPRINT}\""),
        )
    };
    for alg in ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] {
        parse(&with_ml_dsa(&format!("ml_dsa_algorithm = \"{alg}\"")))
            .unwrap_or_else(|err| panic!("{alg} must parse: {err:#}"));
    }

    let unknown = refusal(&with_ml_dsa("ml_dsa_algorithm = \"ml-dsa-99\""));
    assert!(unknown.contains("unknown variant"), "{unknown}");

    let classical = refusal(&file("ml_dsa_algorithm = \"ml-dsa-44\"", ""));
    assert!(
        classical.contains("server.ml_dsa_algorithm needs server.ml_dsa_certificate_sha256"),
        "{classical}"
    );
}

#[test]
fn a_malformed_ech_config_is_refused() {
    let error = refusal(&file("ech_config = \"not base64!\"", ""));
    assert!(error.contains("not base64"), "{error}");

    // Base64 that decodes to no ECHConfigList libssl reads.
    let error = refusal(&file("ech_config = \"AAAA\"", ""));
    assert!(
        error.contains("the TLS configuration cannot be built from [server]"),
        "{error}"
    );
    assert!(error.contains("ech_config_list"), "{error}");
}

#[test]
fn the_sni_must_be_a_host_name() {
    for sni in ["192.0.2.1", "not a name", ""] {
        let text = file("", "").replace("proxy.example.com\"", &format!("{sni}\""));
        assert!(refusal(&text).contains("server.sni"), "{sni}");
    }
}

#[test]
fn a_user_id_with_a_colon_is_refused() {
    let text = file("", "").replace("\"user1\"", "\"user:1\"");
    assert!(refusal(&text).contains("colon"));
}

#[test]
fn a_log_level_the_server_refuses_is_refused() {
    let text = file("", "").replace("\"debug\"", "\"warning\"");
    assert!(refusal(&text).contains("log.level"));
}

#[test]
fn an_obfuscation_key_loads_and_a_malformed_one_is_refused_unquoted() {
    let key = crate::config::tests::OBFUSCATION_KEY;
    let config = parse(&file(&format!("obfuscation_key = \"{key}\""), "")).expect("valid");
    assert_eq!(config.obfuscation_key.expect("a key").bytes()[31], 31);
    for value in ["not base64!", &key[4..]] {
        let error = refusal(&file(&format!("obfuscation_key = \"{value}\""), ""));
        assert!(error.contains("obfuscation_key is not base64"), "{error}");
        assert!(!error.contains(value), "{error}");
    }
}

/// `fec` is off by default. On, it needs `obfuscation_key`, and its two keys default to the layer's
/// own ceiling: 4 MB and 8 Mbit/s.
#[test]
fn fec_is_off_by_default_and_on_needs_the_key() {
    assert!(parse(&file("", "")).expect("valid").fec.is_none());
    let key = crate::config::tests::OBFUSCATION_KEY;
    let masked = |extra: &str| file(&format!("obfuscation_key = \"{key}\"\n{extra}"), "");
    let ceiling = parse(&masked("fec = true")).expect("valid").fec;
    assert_eq!(
        ceiling,
        Some(Ceiling {
            depth: 4_000_000,
            rate: 1_000_000
        })
    );
    let ceiling = parse(&masked("fec = true\nfec_burst_mb = 16\nfec_rate_mbps = 1"))
        .expect("valid")
        .fec;
    assert_eq!(
        ceiling,
        Some(Ceiling {
            depth: 16_000_000,
            rate: 125_000
        })
    );
    assert!(parse(&masked("fec = false")).expect("valid").fec.is_none());
    let error = refusal(&file("fec = true", ""));
    assert!(
        error.contains("server.fec = true needs server.obfuscation_key"),
        "{error}"
    );
}

/// The two ceiling keys need `fec`, and each is a whole number from 1 to what the server would set.
#[test]
fn the_fec_ceiling_keys_are_refused_out_of_range_or_without_fec() {
    let key = crate::config::tests::OBFUSCATION_KEY;
    let masked = |extra: &str| file(&format!("obfuscation_key = \"{key}\"\n{extra}"), "");
    for extra in ["fec_burst_mb = 4", "fec = false\nfec_rate_mbps = 8"] {
        let error = refusal(&masked(extra));
        assert!(
            error.contains("needs server.fec = true"),
            "{extra}: {error}"
        );
    }
    for (extra, expected) in [
        (
            "fec_burst_mb = 0",
            "server.fec_burst_mb = 0 must be between 1 and 16",
        ),
        (
            "fec_burst_mb = 17",
            "server.fec_burst_mb = 17 must be between 1 and 16",
        ),
        ("fec_burst_mb = 4294967295", "between 1 and 16"),
        (
            "fec_rate_mbps = 0",
            "server.fec_rate_mbps = 0 must be between 1 and 32",
        ),
        (
            "fec_rate_mbps = 33",
            "server.fec_rate_mbps = 33 must be between 1 and 32",
        ),
    ] {
        let error = refusal(&masked(&format!("fec = true\n{extra}")));
        assert!(error.contains(expected), "{extra}: {error}");
    }
    // Not a whole number of the type: refused by the parser.
    refusal(&masked("fec = true\nfec_rate_mbps = -1"));
    refusal(&masked("fec = true\nfec_rate_mbps = 1.5"));
}

#[test]
fn a_parse_error_does_not_quote_the_password() {
    let text = file("", "").replace("\"s3cret\"", "s3cret");
    assert!(!refusal(&text).contains("s3cret"));
}

#[test]
fn server_address_port_zero_is_refused() {
    for address in ["192.0.2.1:0", "[2001:db8::1]:0", "proxy.example.com:0"] {
        let text = file("", "").replace("192.0.2.1:443", address);
        let error = refusal(&text);
        assert!(error.contains("port 0"), "{address}: {error}");
    }
}

/// The warning names each secret the file holds: the password always, and the obfuscation key
/// when it is set.
#[cfg(unix)]
#[test]
fn a_file_others_can_read_is_warned_about() {
    use std::os::unix::fs::PermissionsExt as _;

    let key = format!(
        "obfuscation_key = \"{}\"",
        crate::config::tests::OBFUSCATION_KEY
    );
    for (server, secrets) in [
        ("", "the [auth] password in clear text"),
        (
            key.as_str(),
            "the [auth] password and server.obfuscation_key in clear text",
        ),
    ] {
        let path = std::env::temp_dir().join(format!("bauta-config-{}.toml", std::process::id()));
        std::fs::write(&path, file(server, "")).expect("write the file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("open the file to others");
        let open = Config::load(&path).expect("a valid file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("close the file to others");
        let closed = Config::load(&path).expect("a valid file");
        std::fs::remove_file(&path).expect("clean up");

        assert_eq!(open.warnings.len(), 1);
        assert!(open.warnings[0].contains(secrets), "{}", open.warnings[0]);
        assert!(closed.warnings.is_empty());
    }
}

#[test]
fn socks5_proxy_accepts_ip_and_host_name_targets_on_every_platform_and_defaults_to_socket() {
    use crate::client::socks5::Host;

    let with_ip = parse(&file("socks5_proxy = \"127.0.0.1:1089\"", "")).expect("valid ip target");
    assert_eq!(with_ip.datapath, Datapath::Socket);
    match &with_ip.server {
        Address::Proxied { target, proxy } => {
            assert_eq!(*proxy, "127.0.0.1:1089".parse().expect("proxy"));
            assert_eq!(target.to_string(), "192.0.2.1:443");
        }
        _ => panic!("expected Address::Proxied"),
    }

    let explicit_socket = parse(&file(
        "socks5_proxy = \"[::ffff:127.0.0.1]:1089\"\ndatapath = \"socket\"",
        "",
    ))
    .expect("mapped ipv4 proxy canonicalizes");
    match &explicit_socket.server {
        Address::Proxied { proxy, .. } => {
            assert_eq!(*proxy, "127.0.0.1:1089".parse().expect("canonical v4"));
        }
        _ => panic!("expected Address::Proxied"),
    }

    // A host name with a trailing root dot is accepted on Linux and macOS alike when
    // `socks5_proxy` is set, and its root dot is stripped for the SOCKS5 UDP header.
    let domain_toml = file_at("proxy.example.com.:8443", "").replace(
        "[server]\n",
        "[server]\nsocks5_proxy = \"127.0.0.1:1089\"\n",
    );
    let with_domain = parse(&domain_toml).expect("domain target allowed with socks5_proxy");
    assert_eq!(with_domain.datapath, Datapath::Socket);
    assert_eq!(with_domain.server.to_string(), "proxy.example.com:8443");
    match &with_domain.server {
        Address::Proxied { target, proxy } => {
            assert_eq!(*proxy, "127.0.0.1:1089".parse().expect("proxy"));
            assert_eq!(target.host, Host::Name("proxy.example.com".into()));
            assert_eq!(target.port, 8443);
        }
        _ => panic!("expected Address::Proxied"),
    }

    // Cross-family target (IPv6 server behind an IPv4 SOCKS5 proxy) loads cleanly.
    let v6_over_v4 = file_at("[2001:db8::1]:443", "").replace(
        "[server]\n",
        "[server]\nsocks5_proxy = \"127.0.0.1:1089\"\n",
    );
    let parsed = parse(&v6_over_v4).expect("IPv6 server over IPv4 SOCKS5 proxy");
    assert_eq!(parsed.server.to_string(), "[2001:db8::1]:443");
}

#[test]
fn socks5_proxy_refuses_port_zero_unspecified_self_loop_and_network_framework() {
    let port_zero = refusal(&file("socks5_proxy = \"127.0.0.1:0\"", ""));
    assert!(port_zero.contains("port 0"), "{port_zero}");

    for unspecified in ["0.0.0.0:1089", "[::]:1089", "[::ffff:0.0.0.0]:1089"] {
        let error = refusal(&file(&format!("socks5_proxy = \"{unspecified}\""), ""));
        assert!(
            error.contains("unspecified address"),
            "{unspecified}: {error}"
        );
    }

    for self_loop in ["127.0.0.1:1080", "[::ffff:127.0.0.1]:1080"] {
        let error = refusal(&file(&format!("socks5_proxy = \"{self_loop}\""), ""));
        assert!(error.contains("is socks5.listen"), "{self_loop}: {error}");
    }

    let v6_loop = file("socks5_proxy = \"[::1]:1080\"", "").replace("127.0.0.1:1080", "[::1]:1080");
    let error = refusal(&v6_loop);
    assert!(error.contains("is socks5.listen"), "{error}");

    let nw_conflict = refusal(&file(
        "socks5_proxy = \"127.0.0.1:1089\"\ndatapath = \"network-framework\"",
        "",
    ));
    assert!(
        nw_conflict.contains("cannot be used with server.socks5_proxy"),
        "{nw_conflict}"
    );
}

#[test]
fn diagnostics_summarizes_multi_entry_ech_config_list_and_unknown_versions() {
    let key = crate::tls::EchKey::generate("cover.example", 42, 12).expect("generate ECH key");
    let single = key.config_list();
    let config_body = &single[2..];
    // Prepend an unknown ECHConfig version entry (0xfe0c, 4-byte payload) before the real 0xfe0d
    // entry so AWS-LC accepts the list and the summary renders both entries cleanly.
    let unknown: [u8; 8] = [0xfe, 0x0c, 0x00, 0x04, 1, 2, 3, 4];
    let total_len = u16::try_from(unknown.len() + config_body.len()).expect("fits in u16");
    let mut combined = Vec::with_capacity(2 + usize::from(total_len));
    combined.extend_from_slice(&total_len.to_be_bytes());
    combined.extend_from_slice(&unknown);
    combined.extend_from_slice(config_body);
    let ech_b64 = crate::base64::encode(&combined);

    let loaded = Loaded::parse(
        Path::new("bauta.toml"),
        &file(&format!("ech_config = \"{ech_b64}\""), ""),
    )
    .expect("AWS-LC accepts a list containing an unknown version plus a valid 0xfe0d entry");
    let entries = loaded.diagnostics.ech.expect("ech summary present");
    assert_eq!(
        entries,
        vec![
            crate::tls::EchConfigEntry::Unknown { version: 0xfe0c },
            crate::tls::EchConfigEntry::Supported {
                config_id: 42,
                kem: 0x0020,
                public_name: "cover.example".to_owned(),
                max_name_length: 12,
            },
        ]
    );
}

#[test]
fn credentials_field_values_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}

    let loaded = Loaded::parse(Path::new("bauta.toml"), &file("", "")).expect("valid config");
    let auth = loaded
        .config
        .credentials
        .get("proxy-authorization")
        .expect("proxy-authorization header present");
    assert_zeroize_on_drop(auth);
}

#[test]
fn unspecified_server_address_is_refused() {
    for unspecified in ["0.0.0.0:443", "[::]:443", "[::ffff:0.0.0.0]:443"] {
        let error = refusal(&file_at(unspecified, ""));
        assert!(
            error.contains("unspecified address"),
            "{unspecified}: {error}"
        );
    }
}

#[test]
fn empty_auth_username_or_password_is_refused() {
    let empty_user = file("", "").replace("username = \"user1\"", "username = \"\"");
    let error = refusal(&empty_user);
    assert!(error.contains("auth.username must not be empty"), "{error}");

    let empty_pass = file("", "").replace("password = \"s3cret\"", "password = \"\"");
    let error = refusal(&empty_pass);
    assert!(error.contains("auth.password must not be empty"), "{error}");
}

#[test]
fn placeholder_password_and_overlong_username_warn_without_leaking_secrets() {
    let placeholder_pw = crate::config::EXAMPLE_PLACEHOLDER_PASSWORD;
    let overlong_user = "u".repeat(crate::logfmt::MAX_TOKEN + 1);
    let text = file("", "")
        .replace(
            "username = \"user1\"",
            &format!("username = \"{overlong_user}\""),
        )
        .replace(
            "password = \"s3cret\"",
            &format!("password = \"{placeholder_pw}\""),
        );
    let loaded = Loaded::parse(Path::new("bauta.toml"), &text).expect("valid with warnings");
    assert_eq!(loaded.diagnostics.warnings, loaded.config.warnings);
    assert!(
        loaded
            .config
            .warnings
            .iter()
            .any(|w| w.contains("placeholder password") && !w.contains(placeholder_pw)),
        "placeholder password warning must not echo password: {:?}",
        loaded.config.warnings
    );
    assert!(
        loaded
            .config
            .warnings
            .iter()
            .any(|w| w.contains("auth.username is 33 bytes long") && w.contains("32 byte")),
        "overlong username must warn: {:?}",
        loaded.config.warnings
    );

    // Exactly MAX_TOKEN bytes draws no length warning.
    let exact_user = "u".repeat(crate::logfmt::MAX_TOKEN);
    let exact = file("", "").replace(
        "username = \"user1\"",
        &format!("username = \"{exact_user}\""),
    );
    let loaded = Loaded::parse(Path::new("bauta.toml"), &exact).expect("valid");
    assert!(
        loaded.config.warnings.is_empty(),
        "{:?}",
        loaded.config.warnings
    );
    assert!(loaded.diagnostics.warnings.is_empty());
}

#[test]
fn ech_public_name_matching_sni_warns_case_insensitively_with_root_dot() {
    let ech = format!("ech_config = \"{}\"", ech_config());
    let text = file(&ech, "").replace("sni = \"proxy.example.com\"", "sni = \"PUBLIC.EXAMPLE.\"");
    let loaded = Loaded::parse(Path::new("bauta.toml"), &text).expect("valid with warning");
    assert_eq!(loaded.diagnostics.warnings, loaded.config.warnings);
    assert!(
        loaded.config.warnings.iter().any(|w| {
            w.contains("PUBLIC.EXAMPLE.")
                && w.contains("public.example")
                && w.contains("inner SNI gate")
        }),
        "{:?}",
        loaded.config.warnings
    );
}

#[cfg(target_os = "macos")]
#[test]
fn missing_surge_cli_warns_for_hostname_address() {
    let missing_path = "/nonexistent/volto-test-surge-cli";
    let text = file_at(
        "proxy.example.com:443",
        &format!("[surge]\ncli = \"{missing_path}\"\n"),
    );
    let loaded = Loaded::parse(Path::new("bauta.toml"), &text).expect("valid with warning");
    assert_eq!(loaded.diagnostics.warnings, loaded.config.warnings);
    assert!(
        loaded
            .config
            .warnings
            .iter()
            .any(|w| w.contains(missing_path) && w.contains("does not exist as a file")),
        "{:?}",
        loaded.config.warnings
    );

    // An existing file draws no missing-CLI warning.
    let existing = std::env::temp_dir().join(format!("bauta-surge-cli-{}", std::process::id()));
    std::fs::write(&existing, "").expect("create dummy cli");
    let text = file_at(
        "proxy.example.com:443",
        &format!("[surge]\ncli = {:?}\n", existing.display().to_string()),
    );
    let loaded = Loaded::parse(Path::new("bauta.toml"), &text).expect("valid");
    let _ = std::fs::remove_file(&existing);
    assert!(
        !loaded
            .config
            .warnings
            .iter()
            .any(|w| w.contains("does not exist as a file")),
        "{:?}",
        loaded.config.warnings
    );
    assert_eq!(loaded.diagnostics.warnings, loaded.config.warnings);
}

#[test]
fn ignored_surge_table_warns_for_ip_and_socks5_proxy_only_when_present() {
    // Absent [surge] with an IP address draws no warning.
    let no_surge_ip = Loaded::parse(Path::new("bauta.toml"), &file("", "")).expect("valid");
    assert!(
        no_surge_ip.config.warnings.is_empty(),
        "{:?}",
        no_surge_ip.config.warnings
    );

    // Explicit [surge] with an IP literal warns that [surge] is ignored.
    let ip_with_surge = Loaded::parse(
        Path::new("bauta.toml"),
        &file("", "[surge]\ncli = \"/opt/surge-cli\"\n"),
    )
    .expect("valid with warning");
    assert_eq!(
        ip_with_surge.diagnostics.warnings,
        ip_with_surge.config.warnings
    );
    assert!(
        ip_with_surge
            .config
            .warnings
            .iter()
            .any(|w| w.contains("[surge] is ignored") && w.contains("IP literal")),
        "{:?}",
        ip_with_surge.config.warnings
    );

    // Explicit [surge] with server.socks5_proxy (even on a hostname) warns that [surge] is ignored.
    let proxied_with_surge = Loaded::parse(
        Path::new("bauta.toml"),
        &file_at(
            "proxy.example.com:443",
            "[surge]\ncli = \"/opt/surge-cli\"\n",
        )
        .replace(
            "[server]\n",
            "[server]\ndatapath = \"socket\"\nsocks5_proxy = \"127.0.0.1:1089\"\n",
        ),
    )
    .expect("valid with warning");
    assert_eq!(
        proxied_with_surge.diagnostics.warnings,
        proxied_with_surge.config.warnings
    );
    assert!(
        proxied_with_surge
            .config
            .warnings
            .iter()
            .any(|w| w.contains("[surge] is ignored") && w.contains("server.socks5_proxy")),
        "{:?}",
        proxied_with_surge.config.warnings
    );
}

#[cfg(all(unix, target_os = "macos"))]
#[test]
fn non_executable_surge_cli_warns_until_execute_bit_is_set() {
    use std::os::unix::fs::PermissionsExt as _;

    let path = std::env::temp_dir().join(format!("bauta-surge-cli-exec-{}", std::process::id()));
    std::fs::write(&path, "#!/bin/sh\n").expect("create dummy cli");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let text = file_at(
        "proxy.example.com:443",
        &format!("[surge]\ncli = {:?}\n", path.display().to_string()),
    );
    let non_exec = Loaded::parse(Path::new("bauta.toml"), &text).expect("valid with warning");
    assert_eq!(non_exec.diagnostics.warnings, non_exec.config.warnings);
    assert!(
        non_exec
            .config
            .warnings
            .iter()
            .any(|w| w.contains("is not executable") && w.contains("0644")),
        "{:?}",
        non_exec.config.warnings
    );

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    let exec = Loaded::parse(Path::new("bauta.toml"), &text).expect("valid");
    let _ = std::fs::remove_file(&path);
    assert!(
        exec.config.warnings.is_empty(),
        "{:?}",
        exec.config.warnings
    );
    assert!(exec.diagnostics.warnings.is_empty());
}

#[test]
fn startup_stamp_changed_keys_detects_every_non_log_field_without_exposing_secrets() {
    let load = |text: &str| Loaded::parse(Path::new("bauta.toml"), text).expect("valid config");
    let obf_key = crate::config::tests::OBFUSCATION_KEY;
    let base_text = file(
        &format!("datapath = \"socket\"\nobfuscation_key = \"{obf_key}\""),
        "",
    );
    let base = load(&base_text).stamp;
    assert!(base.matches(&load(&base_text).stamp));
    assert!(base.changed_keys(&load(&base_text).stamp).is_empty());

    // Changing only [log].level produces no changed startup keys.
    let log_only = load(&base_text.replace("level = \"debug\"", "level = \"warn\"")).stamp;
    assert!(base.matches(&log_only));
    assert!(base.changed_keys(&log_only).is_empty());

    // server.address
    let diff_addr = load(&base_text.replace("192.0.2.1:443", "192.0.2.2:443")).stamp;
    assert_eq!(base.changed_keys(&diff_addr), vec!["server.address"]);

    // server.socks5_proxy added while server.address stays the same
    let with_proxy = load(&base_text.replace(
        "[server]\n",
        "[server]\nsocks5_proxy = \"127.0.0.1:1089\"\n",
    ))
    .stamp;
    assert_eq!(base.changed_keys(&with_proxy), vec!["server.socks5_proxy"]);
    let diff_proxy = load(&base_text.replace(
        "[server]\n",
        "[server]\nsocks5_proxy = \"127.0.0.1:1090\"\n",
    ))
    .stamp;
    assert_eq!(
        with_proxy.changed_keys(&diff_proxy),
        vec!["server.socks5_proxy"]
    );

    // server.sni
    let diff_sni = load(&base_text.replace("proxy.example.com", "other.example.com")).stamp;
    assert_eq!(base.changed_keys(&diff_sni), vec!["server.sni"]);

    // server.certificate_sha256, server.ml_dsa_certificate_sha256, and server.ml_dsa_algorithm
    let other_fp = FINGERPRINT.replacen("00", "FF", 1);
    let diff_sha = load(&base_text.replace(FINGERPRINT, &other_fp)).stamp;
    assert_eq!(
        base.changed_keys(&diff_sha),
        vec!["server.certificate_sha256"]
    );

    let ml_dsa_any = load(&base_text.replace(
        &format!("certificate_sha256 = \"{FINGERPRINT}\""),
        &format!("ml_dsa_certificate_sha256 = \"{FINGERPRINT}\""),
    ))
    .stamp;
    assert_eq!(
        base.changed_keys(&ml_dsa_any),
        vec![
            "server.certificate_sha256",
            "server.ml_dsa_certificate_sha256"
        ]
    );

    let ml_dsa_other_fp = load(&base_text.replace(
        &format!("certificate_sha256 = \"{FINGERPRINT}\""),
        &format!("ml_dsa_certificate_sha256 = \"{other_fp}\""),
    ))
    .stamp;
    assert_eq!(
        ml_dsa_any.changed_keys(&ml_dsa_other_fp),
        vec!["server.ml_dsa_certificate_sha256"]
    );

    let ml_dsa_44 = load(&base_text.replace(
        &format!("certificate_sha256 = \"{FINGERPRINT}\""),
        &format!("ml_dsa_certificate_sha256 = \"{FINGERPRINT}\"\nml_dsa_algorithm = \"ml-dsa-44\""),
    ))
    .stamp;
    assert_eq!(
        ml_dsa_any.changed_keys(&ml_dsa_44),
        vec!["server.ml_dsa_algorithm"]
    );
    assert_eq!(
        base.changed_keys(&ml_dsa_44),
        vec![
            "server.certificate_sha256",
            "server.ml_dsa_certificate_sha256",
            "server.ml_dsa_algorithm"
        ]
    );

    let ml_dsa_65_other = load(&base_text.replace(
        &format!("certificate_sha256 = \"{FINGERPRINT}\""),
        &format!("ml_dsa_certificate_sha256 = \"{other_fp}\"\nml_dsa_algorithm = \"ml-dsa-65\""),
    ))
    .stamp;
    assert_eq!(
        ml_dsa_44.changed_keys(&ml_dsa_65_other),
        vec![
            "server.ml_dsa_certificate_sha256",
            "server.ml_dsa_algorithm"
        ]
    );

    // server.ech_config
    let with_ech = load(&base_text.replace(
        "[server]\n",
        &format!("[server]\nech_config = \"{}\"\n", ech_config()),
    ))
    .stamp;
    assert_eq!(base.changed_keys(&with_ech), vec!["server.ech_config"]);

    // server.obfuscation_key (constant-time, no secret value in output)
    let without_obf =
        load(&base_text.replace(&format!("obfuscation_key = \"{obf_key}\"\n"), "")).stamp;
    let obf_changed = base.changed_keys(&without_obf);
    assert_eq!(obf_changed, vec!["server.obfuscation_key"]);
    assert!(!obf_changed.join(",").contains(obf_key));

    // server.fec, server.fec_burst_mb, and server.fec_rate_mbps
    let with_fec = load(&base_text.replace("[server]\n", "[server]\nfec = true\n")).stamp;
    assert_eq!(base.changed_keys(&with_fec), vec!["server.fec"]);
    assert_eq!(with_fec.changed_keys(&base), vec!["server.fec"]);
    assert!(with_fec.changed_keys(&with_fec).is_empty());

    let diff_fec_burst =
        load(&base_text.replace("[server]\n", "[server]\nfec = true\nfec_burst_mb = 8\n")).stamp;
    assert_eq!(
        with_fec.changed_keys(&diff_fec_burst),
        vec!["server.fec_burst_mb"]
    );

    let diff_fec_rate =
        load(&base_text.replace("[server]\n", "[server]\nfec = true\nfec_rate_mbps = 16\n")).stamp;
    assert_eq!(
        with_fec.changed_keys(&diff_fec_rate),
        vec!["server.fec_rate_mbps"]
    );

    let diff_fec_both = load(&base_text.replace(
        "[server]\n",
        "[server]\nfec = true\nfec_burst_mb = 8\nfec_rate_mbps = 16\n",
    ))
    .stamp;
    assert_eq!(
        with_fec.changed_keys(&diff_fec_both),
        vec!["server.fec_burst_mb", "server.fec_rate_mbps"]
    );

    // server.initial_rtt_ms
    let diff_rtt = load(&base_text.replace("[server]\n", "[server]\ninitial_rtt_ms = 150\n")).stamp;
    assert_eq!(base.changed_keys(&diff_rtt), vec!["server.initial_rtt_ms"]);

    // auth (constant-time, no secret value in output)
    let diff_pass =
        load(&base_text.replace("password = \"s3cret\"", "password = \"other-pw\"")).stamp;
    let auth_changed = base.changed_keys(&diff_pass);
    assert_eq!(auth_changed, vec!["auth"]);
    assert!(!auth_changed.join(",").contains("s3cret"));
    assert!(!auth_changed.join(",").contains("other-pw"));

    // socks5.listen
    let diff_listen = load(&base_text.replace("127.0.0.1:1080", "127.0.0.1:1081")).stamp;
    assert_eq!(base.changed_keys(&diff_listen), vec!["socks5.listen"]);

    // Multiple fields changed at once
    let multi = load(
        &base_text
            .replace("proxy.example.com", "other.example.com")
            .replace("127.0.0.1:1080", "127.0.0.1:1081"),
    )
    .stamp;
    assert_eq!(
        base.changed_keys(&multi),
        vec!["server.sni", "socks5.listen"]
    );
    assert!(!base.matches(&multi));

    #[cfg(target_os = "macos")]
    {
        let diff_datapath =
            load(&base_text.replace("datapath = \"socket\"", "datapath = \"network-framework\""))
                .stamp;
        assert_eq!(base.changed_keys(&diff_datapath), vec!["server.datapath"]);

        let name_a = load(&file_at(
            "proxy.example.com:443",
            "[surge]\ncli = \"/opt/surge-a\"\n",
        ))
        .stamp;
        let name_b = load(&file_at(
            "proxy.example.com:443",
            "[surge]\ncli = \"/opt/surge-b\"\n",
        ))
        .stamp;
        assert_eq!(name_a.changed_keys(&name_b), vec!["surge.cli"]);

        let dotted_direct = load(
            &file_at("proxy.example.com.:443", "")
                .replace("[server]\n", "[server]\ndatapath = \"socket\"\n"),
        )
        .stamp;
        let dotted_proxied = load(&file_at("proxy.example.com.:443", "").replace(
            "[server]\n",
            "[server]\ndatapath = \"socket\"\nsocks5_proxy = \"127.0.0.1:1089\"\n",
        ))
        .stamp;
        assert_eq!(
            dotted_direct.changed_keys(&dotted_proxied),
            vec!["server.socks5_proxy"]
        );
    }
}

#[test]
fn startup_stamp_partition_changes_and_advance_reloaded_separate_reloadable_from_startup_only() {
    let load = |text: &str| Loaded::parse(Path::new("bauta.toml"), text).expect("valid config");
    let obf_key = crate::config::tests::OBFUSCATION_KEY;
    let base_text = file(
        &format!("datapath = \"socket\"\nobfuscation_key = \"{obf_key}\"\nfec = true"),
        "",
    );
    let mut active = load(&base_text).stamp;
    let other_fp = FINGERPRINT.replacen("00", "FF", 1);

    // Edit both reloadable keys and startup-only keys together.
    let edited_text = base_text
        .replace("proxy.example.com", "rotated.example.com")
        .replace(FINGERPRINT, &other_fp)
        .replace(
            "fec = true",
            &format!(
                "fec = true\nfec_burst_mb = 8\nfec_rate_mbps = 16\ninitial_rtt_ms = 200\nech_config = \"{}\"",
                ech_config()
            ),
        )
        .replace("password = \"s3cret\"", "password = \"rotated-pw\"")
        .replace("127.0.0.1:1080", "127.0.0.1:1081")
        .replace(&format!("obfuscation_key = \"{obf_key}\"\n"), "")
        // Removing obfuscation_key requires fec = false, exercising startup-only server.fec too.
        .replace("fec = true\nfec_burst_mb = 8\nfec_rate_mbps = 16\n", "");
    let loaded_edited = load(&edited_text);
    // `tls_for_mask` rebuilds a `ClientConfig` matching the running endpoint's startup masking
    // mode when a mixed reload also edited startup-only `server.obfuscation_key` (Fresh-Eyes M-2).
    assert!(loaded_edited.config.tls_for_mask(true).is_ok());
    assert!(loaded_edited.config.tls_for_mask(false).is_ok());
    let edited = loaded_edited.stamp;

    let (reloaded, startup_only) = active.partition_changes(&edited);
    assert_eq!(
        reloaded,
        vec![
            "server.sni",
            "server.certificate_sha256",
            "server.ech_config",
            "server.initial_rtt_ms",
            "auth",
        ]
    );
    assert_eq!(
        startup_only,
        vec!["server.obfuscation_key", "server.fec", "socks5.listen"]
    );

    // After advancing reloaded fields, a second comparison against the same config must report
    // zero reloaded keys while keeping every unapplied startup-only key warning.
    active.advance_reloaded(&edited);
    let (reloaded_again, startup_only_again) = active.partition_changes(&edited);
    assert!(reloaded_again.is_empty(), "{reloaded_again:?}");
    assert_eq!(
        startup_only_again,
        vec!["server.obfuscation_key", "server.fec", "socks5.listen"]
    );

    // FEC burst/rate changes reload and stop repeating once advanced while FEC remains enabled.
    let mut fec_active = load(&base_text).stamp;
    let fec_tuned = load(&base_text.replace(
        "fec = true",
        "fec = true\nfec_burst_mb = 8\nfec_rate_mbps = 16",
    ))
    .stamp;
    let (reloaded, startup_only) = fec_active.partition_changes(&fec_tuned);
    assert_eq!(
        reloaded,
        vec!["server.fec_burst_mb", "server.fec_rate_mbps"]
    );
    assert!(startup_only.is_empty(), "{startup_only:?}");
    fec_active.advance_reloaded(&fec_tuned);
    let (reloaded, startup_only) = fec_active.partition_changes(&fec_tuned);
    assert!(reloaded.is_empty(), "{reloaded:?}");
    assert!(startup_only.is_empty(), "{startup_only:?}");

    #[cfg(target_os = "macos")]
    {
        let mut name_active = load(&file_at(
            "proxy.example.com:443",
            "[surge]\ncli = \"/opt/surge-a\"\n",
        ))
        .stamp;
        let name_edited = load(&file_at(
            "other.example.com:443",
            "[surge]\ncli = \"/opt/surge-b\"\n",
        ))
        .stamp;
        let (reloaded, startup_only) = name_active.partition_changes(&name_edited);
        assert_eq!(reloaded, vec!["surge.cli"]);
        assert_eq!(startup_only, vec!["server.address"]);

        name_active.advance_reloaded(&name_edited);
        let (reloaded, startup_only) = name_active.partition_changes(&name_edited);
        assert!(reloaded.is_empty(), "{reloaded:?}");
        assert_eq!(startup_only, vec!["server.address"]);
    }
}
