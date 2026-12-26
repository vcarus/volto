use super::*;

use crate::config::tests::{Minted, assert_valid_apart_from_certs, parse};

/// Zero disables keep-alives rather than failing the ratio check, but it is warned about because
/// behind a relay it is how idle connections die.
#[test]
fn disabling_keep_alives_is_allowed_but_warned_about() {
    let cfg = parse("[limits]\nkeep_alive_interval = 0");
    assert_valid_apart_from_certs(&cfg, "keep_alive_interval = 0");
    assert_eq!(cfg.limits.keep_alive_interval(), None);
    assert!(
        cfg.warnings()
            .iter()
            .any(|w| w.contains("keep_alive_interval") && w.contains("conntrack")),
        "{:?}",
        cfg.warnings()
    );
}

/// The reason the keep-alive warning gives holds only when the idle timeout outlasts the relay's 30
/// s conntrack expiry. At 30 or below the idle timeout fires first and both ends know the
/// connection is gone, so the warning stops before the reason; above 30 it is the whole text.
#[test]
fn the_keep_alive_warning_gives_its_reason_only_where_it_holds() {
    const WARNING: &str = "limits.keep_alive_interval = 0 disables QUIC keep-alives: \
                               behind a relay doing UDP DNAT, an idle connection will be \
                               dropped when the relay's conntrack entry expires (30s by \
                               default)";
    let warning_for = |idle: u64| {
        parse(&format!(
            "[limits]\nkeep_alive_interval = 0\nmax_idle_timeout = {idle}"
        ))
        .warnings()
        .into_iter()
        .find(|w| w.starts_with("limits.keep_alive_interval"))
        .unwrap_or_else(|| panic!("no keep-alive warning at max_idle_timeout = {idle}"))
    };

    for idle in [1, 30] {
        assert_eq!(warning_for(idle), WARNING, "max_idle_timeout = {idle}");
    }
    for idle in [31, 60] {
        assert_eq!(
            warning_for(idle),
            format!(
                "{WARNING} even though both ends still believe it is alive, since \
                     limits.max_idle_timeout is {idle}s"
            ),
            "max_idle_timeout = {idle}"
        );
    }
}

/// Raising `max_idle_timeout` above 60 s lets `keep_alive_interval >= 30` pass the half-idle ratio
/// check, while still risking silent drops behind NATs and relays whose UDP conntrack entries
/// expire at 30 s. 29 s is the highest interval that stays quiet; 30 s and above warn.
#[test]
fn keep_alive_interval_at_or_above_30s_warns_about_udp_conntrack_expiry() {
    let quiet = parse("[limits]\nmax_idle_timeout = 120\nkeep_alive_interval = 29");
    assert_valid_apart_from_certs(&quiet, "keep_alive_interval = 29");
    assert!(
        !quiet
            .warnings()
            .iter()
            .any(|w| w.contains("keep_alive_interval")),
        "29s must not warn: {:?}",
        quiet.warnings()
    );

    for interval in [30, 45] {
        let cfg = parse(&format!(
            "[limits]\nmax_idle_timeout = 120\nkeep_alive_interval = {interval}"
        ));
        assert_valid_apart_from_certs(&cfg, &format!("keep_alive_interval = {interval}"));
        let warnings = cfg.warnings();
        let warning = warnings
            .iter()
            .find(|w| w.starts_with(&format!("limits.keep_alive_interval = {interval}s")))
            .unwrap_or_else(|| {
                panic!(
                    "expected conntrack warning at keep_alive_interval = {interval}: {warnings:?}"
                )
            });
        assert!(
            warning.contains("30s UDP conntrack")
                && warning.contains("limits.max_idle_timeout is 120s")
                && warning.contains("below 30s (20 by default)"),
            "unexpected warning text: {warning}"
        );
    }
}

/// With discovery off there is no search to bound, and a key the operator wrote deserves a word
/// about why nothing changed. That holds for a written value equal to the default too: the operator
/// still set it.
#[test]
fn an_mtu_upper_bound_without_discovery_is_allowed_but_warned_about() {
    let cfg = parse("[limits]\nmtu_discovery = false\nmtu_upper_bound = 1464");
    assert_valid_apart_from_certs(&cfg, "mtu_discovery = false");
    assert!(
        cfg.warnings()
            .iter()
            .any(|w| w.contains("mtu_upper_bound") && w.contains("1464")),
        "{:?}",
        cfg.warnings()
    );

    let cfg = parse("[limits]\nmtu_discovery = false\nmtu_upper_bound = 1436");
    assert!(
        cfg.warnings()
            .iter()
            .any(|w| w.contains("mtu_upper_bound") && w.contains("1436")),
        "{:?}",
        cfg.warnings()
    );

    // An absent key draws no warning: nothing was configured away.
    let cfg = parse("[limits]\nmtu_discovery = false");
    assert!(
        !cfg.warnings().iter().any(|w| w.contains("mtu_upper_bound")),
        "{:?}",
        cfg.warnings()
    );
}

#[test]
fn pinning_the_mtu_is_allowed_but_warned_about() {
    let cfg = parse("[limits]\nmtu_discovery = false\ninitial_mtu = 1350");
    assert_valid_apart_from_certs(&cfg, "mtu_discovery = false");
    assert!(
        cfg.warnings()
            .iter()
            .any(|w| w.contains("mtu_discovery") && w.contains("1350")),
        "{:?}",
        cfg.warnings()
    );
}

/// The open-proxy warning is the single most important thing an operator can be told at startup, so
/// it is asserted rather than assumed.
#[test]
fn an_empty_user_list_warns_about_being_an_open_proxy() {
    let warnings = parse("").warnings();
    assert!(
        warnings.iter().any(|w| w.contains("open proxy")),
        "{warnings:?}"
    );
}

#[test]
fn configured_users_produce_no_open_proxy_warning() {
    let warnings = parse(
        r#"
            [auth]
            users = [{ username = "u", password = "p" }]
            "#,
    )
    .warnings();
    assert!(
        !warnings.iter().any(|w| w.contains("open proxy")),
        "{warnings:?}"
    );
}

/// The example's password is startable, published, and warned about.
#[test]
fn the_example_placeholder_password_warns() {
    let warnings = parse(&format!(
        r#"
            [auth]
            users = [
                {{ username = "u", password = "a long secret nobody published" }},
                {{ username = "v", password = "{EXAMPLE_PLACEHOLDER_PASSWORD}" }},
            ]
            "#
    ))
    .warnings();

    let found = warnings
        .iter()
        .find(|w| w.contains("placeholder password"))
        .unwrap_or_else(|| panic!("no placeholder warning in {warnings:?}"));
    assert!(
        found.contains("auth.users[1]"),
        "the warning names the entry that carries it: {found}"
    );
    assert!(
        !found.contains("auth.users[0]"),
        "and only that one: {found}"
    );
    assert!(
        !found.contains(EXAMPLE_PLACEHOLDER_PASSWORD),
        "a password is never echoed, not even this one: {found}"
    );
}

/// The other half: a table with no placeholder in it draws nothing.
#[test]
fn a_replaced_password_draws_no_placeholder_warning() {
    let warnings = parse(
        r#"
            [auth]
            users = [{ username = "u", password = "a long secret nobody published" }]
            "#,
    )
    .warnings();
    assert!(
        !warnings.iter().any(|w| w.contains("placeholder password")),
        "{warnings:?}"
    );
}

fn parse_with_certificate(cert: &std::path::Path, key: &std::path::Path, body: &str) -> Config {
    toml::from_str(&format!(
        r#"
            [server]
            listen = "127.0.0.1:4433"
            cert = {cert:?}
            key = {key:?}
            {body}
            "#,
        cert = cert.display().to_string(),
        key = key.display().to_string(),
    ))
    .expect("parses")
}

/// A configuration file every local user can read is warned about, naming the file, its mode and
/// the fix; a group-readable or private one is not. The mode is read by `load`, so the file is
/// loaded the way the server loads it.
#[cfg(unix)]
#[test]
fn a_configuration_file_readable_by_others_is_warned_about() {
    use std::os::unix::fs::PermissionsExt as _;

    let Minted { dir, cert, key } =
        &Minted::new(&["proxy.example"], &rcgen::PKCS_ECDSA_P256_SHA256);
    for (mode, warns) in [(0o644, true), (0o604, true), (0o640, false), (0o600, false)] {
        let path = dir.join(format!("config-{mode:o}.toml"));
        std::fs::write(
            &path,
            format!(
                "[server]\nlisten = \"127.0.0.1:4433\"\ncert = {:?}\nkey = {:?}\n\
                     [auth]\nusers = [{{ username = \"u\", password = \"a long secret\" }}]\n",
                cert.display().to_string(),
                key.display().to_string(),
            ),
        )
        .expect("write the configuration");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("set the mode");

        let warnings = Config::load(&path).expect("the file loads").warnings();
        let about_mode: Vec<_> = warnings.iter().filter(|w| w.contains("chmod")).collect();
        if warns {
            assert_eq!(about_mode.len(), 1, "{mode:o}: {warnings:?}");
            let warning = about_mode[0];
            assert!(warning.contains(&path.display().to_string()), "{warning}");
            assert!(warning.contains(&format!("mode 0{mode:o}")), "{warning}");
            assert!(warning.contains("chmod o-r"), "{warning}");
            assert!(warning.contains("passwords in clear text"), "{warning}");
        } else {
            assert!(about_mode.is_empty(), "{mode:o}: {warnings:?}");
        }
    }
}

/// A world-writable configuration file (`mode & 0o002 != 0`) is warned about with `chmod o=`,
/// both when it holds secrets (`0o602`, `0o642`, `0o666`) and when it holds none (`0o602`,
/// `0o666`), because any local user can overwrite security policy before the next reload (K-B2).
#[cfg(unix)]
#[test]
fn a_world_writable_configuration_file_is_warned_about() {
    use std::os::unix::fs::PermissionsExt as _;

    let Minted { dir, cert, key } =
        &Minted::new(&["proxy.example"], &rcgen::PKCS_ECDSA_P256_SHA256);
    let with_users = format!(
        "[server]\nlisten = \"127.0.0.1:4433\"\ncert = {:?}\nkey = {:?}\n\
         [auth]\nusers = [{{ username = \"u\", password = \"a long secret\" }}]\n",
        cert.display().to_string(),
        key.display().to_string(),
    );
    let without_secrets = format!(
        "[server]\nlisten = \"127.0.0.1:4433\"\ncert = {:?}\nkey = {:?}\n",
        cert.display().to_string(),
        key.display().to_string(),
    );

    for (mode, access) in [
        (0o602, "write"),
        (0o642, "write"),
        (0o666, "read and write"),
    ] {
        let path = dir.join(format!("config-secrets-{mode:o}.toml"));
        std::fs::write(&path, &with_users).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        let warnings = Config::load(&path).expect("load").warnings();
        let about_mode: Vec<_> = warnings.iter().filter(|w| w.contains("chmod")).collect();
        assert_eq!(about_mode.len(), 1, "{mode:o}: {warnings:?}");
        let warning = about_mode[0];
        assert!(warning.contains(&format!("mode 0{mode:o}")), "{warning}");
        assert!(warning.contains(&format!("can {access} it")), "{warning}");
        assert!(
            warning.contains(&format!("chmod o= {}", path.display())),
            "{warning}"
        );
    }

    for (mode, access) in [(0o602, "write"), (0o666, "read and write")] {
        let path = dir.join(format!("config-open-{mode:o}.toml"));
        std::fs::write(&path, &without_secrets).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        let warnings = Config::load(&path).expect("load").warnings();
        let about_mode: Vec<_> = warnings.iter().filter(|w| w.contains("chmod")).collect();
        assert_eq!(about_mode.len(), 1, "no-secrets {mode:o}: {warnings:?}");
        let warning = about_mode[0];
        assert!(warning.contains(&format!("mode 0{mode:o}")), "{warning}");
        assert!(warning.contains(&format!("can {access} it")), "{warning}");
        assert!(
            warning.contains(&format!("chmod o= {}", path.display())),
            "{warning}"
        );
    }
}

/// The warning about a file every local user can read names the secrets the file holds, and a file
/// that holds none draws no such warning.
#[cfg(unix)]
#[test]
fn the_readable_file_warning_names_the_secrets_the_file_holds() {
    use std::os::unix::fs::PermissionsExt as _;

    // The base64 of 32 zero bytes, a well-formed `obfuscation_key`.
    let key_line = format!("obfuscation_key = \"{}=\"\n", "A".repeat(43));
    let users = "[auth]\nusers = [{ username = \"u\", password = \"a long secret\" }]\n";
    let Minted { dir, cert, key } =
        &Minted::new(&["proxy.example"], &rcgen::PKCS_ECDSA_P256_SHA256);
    for (name, server_extra, auth, secrets) in [
        (
            "users",
            "",
            users,
            Some("the [auth] passwords in clear text"),
        ),
        (
            "both",
            key_line.as_str(),
            users,
            Some("the [auth] passwords and server.obfuscation_key in clear text"),
        ),
        (
            "key",
            key_line.as_str(),
            "",
            Some("it holds server.obfuscation_key in clear text"),
        ),
        ("neither", "", "", None),
    ] {
        let path = dir.join(format!("config-{name}.toml"));
        std::fs::write(
            &path,
            format!(
                "[server]\nlisten = \"127.0.0.1:4433\"\ncert = {:?}\nkey = {:?}\n{server_extra}{auth}",
                cert.display().to_string(),
                key.display().to_string(),
            ),
        )
        .expect("write the configuration");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("set the mode");

        let warnings = Config::load(&path).expect("the file loads").warnings();
        let about_mode: Vec<_> = warnings.iter().filter(|w| w.contains("chmod")).collect();
        match secrets {
            Some(secrets) => {
                assert_eq!(about_mode.len(), 1, "{name}: {warnings:?}");
                assert!(about_mode[0].contains(secrets), "{name}: {}", about_mode[0]);
            }
            None => assert!(about_mode.is_empty(), "{name}: {warnings:?}"),
        }
    }
}

/// Each private key file whose mode lets every user read or write it draws one warning naming its
/// configuration key, its path and its mode, and a key file open to its group alone draws none.
/// The four keys are the TLS key, the ML-DSA key and the two ECH keys.
#[cfg(unix)]
#[test]
fn a_key_file_others_can_read_or_write_is_warned_about() {
    use std::os::unix::fs::PermissionsExt as _;

    let classical = &Minted::new(&["proxy.example"], &rcgen::PKCS_ECDSA_P256_SHA256);
    let dir = &classical.dir;
    let identity = crate::tls::MlDsaIdentity::generate("proxy.example", 1).expect("a certificate");
    let (ml_dsa_cert, ml_dsa_key) = (dir.join("ml-dsa-cert.pem"), dir.join("ml-dsa-key.pem"));
    crate::tls::write_new_ml_dsa_files(&ml_dsa_cert, &ml_dsa_key, &identity)
        .expect("write the ML-DSA pair");
    let (ech, ech_previous) = (dir.join("ech.pem"), dir.join("ech-previous.pem"));
    for (path, config_id) in [(&ech, 1), (&ech_previous, 2)] {
        let key = crate::tls::EchKey::generate("public.example", config_id, 0).expect("a key");
        crate::tls::write_new_key_file(path, &key).expect("write the ECH key");
    }
    let config = parse_with_certificate(
        &classical.cert,
        &classical.key,
        &format!(
            "ml_dsa_cert = {:?}\nml_dsa_key = {:?}\nech_key = {:?}\nech_previous_key = {:?}",
            ml_dsa_cert.display().to_string(),
            ml_dsa_key.display().to_string(),
            ech.display().to_string(),
            ech_previous.display().to_string(),
        ),
    );
    let keys = [
        ("server.key", &classical.key),
        ("server.ml_dsa_key", &ml_dsa_key),
        ("server.ech_key", &ech),
        ("server.ech_previous_key", &ech_previous),
    ];
    let about_keys = |config: &Config| -> Vec<String> {
        config
            .warnings()
            .into_iter()
            .filter(|w| w.contains("holds a private key"))
            .collect()
    };

    assert_eq!(
        about_keys(&config),
        Vec::<String>::new(),
        "every key is 0600"
    );

    for (mode, access) in [
        (0o644, Some("read")),
        (0o604, Some("read")),
        (0o602, Some("write")),
        (0o666, Some("read and write")),
        (0o640, None),
        (0o660, None),
        (0o600, None),
        (0o601, None),
    ] {
        for (setting, path) in keys {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .expect("set the mode");
            let warnings = about_keys(&config);
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .expect("set the mode back");

            let Some(access) = access else {
                assert!(warnings.is_empty(), "{setting} at {mode:o}: {warnings:?}");
                continue;
            };
            assert_eq!(
                warnings,
                [format!(
                    "{setting} = {} has mode 0{mode:o}, so every user on this host can {access} \
                     it, and it holds a private key. Run chmod o= {} to keep it to its owner and \
                     group.",
                    path.display(),
                    path.display()
                )],
                "{setting} at {mode:o}"
            );
        }
    }
}

/// A key file that is not there draws no warning about its mode: reading it is what the start
/// refuses, with the reason.
#[cfg(unix)]
#[test]
fn a_missing_key_file_draws_no_warning_about_its_mode() {
    let warnings = parse("ech_key = \"/nonexistent/ech.pem\"").warnings();
    assert!(
        !warnings.iter().any(|w| w.contains("holds a private key")),
        "{warnings:?}"
    );
}

/// The gate's one failure mode is silence, so the misconfiguration that causes it -- a name the
/// certificate cannot vouch for -- is the one warning that has to be there.
#[test]
fn an_expected_name_the_certificate_does_not_cover_is_warned_about() {
    let Minted { cert, key, .. } = &Minted::new(&["proxy.example"], &rcgen::PKCS_ECDSA_P256_SHA256);
    let warnings = parse_with_certificate(
        cert,
        key,
        "[security]\nexpected_sni = [\"proxy.example\", \"porxy.example\"]",
    )
    .warnings();
    let about_names: Vec<_> = warnings
        .iter()
        .filter(|w| w.contains("does not cover"))
        .collect();
    assert_eq!(about_names.len(), 1, "{warnings:?}");
    assert!(
        about_names[0].contains("\"porxy.example\"") && about_names[0].contains("cert.pem"),
        "{warnings:?}"
    );
}

/// A name the ML-DSA chain does not cover draws no warning, while the same name missing from the
/// classical chain still does. Only `bauta` asks for the ML-DSA chain, and it checks a fingerprint
/// and no name (D146).
#[test]
fn a_name_the_ml_dsa_chain_does_not_cover_is_not_warned_about() {
    let classical = &Minted::new(&["proxy.example"], &rcgen::PKCS_ECDSA_P256_SHA256);
    let identity = crate::tls::MlDsaIdentity::generate("other.example", 1).expect("a certificate");
    let ml_dsa_cert = classical.dir.join("ml-dsa-cert.pem");
    let ml_dsa_key = classical.dir.join("ml-dsa-key.pem");
    crate::tls::write_new_ml_dsa_files(&ml_dsa_cert, &ml_dsa_key, &identity)
        .expect("write the ML-DSA pair");
    let warnings = parse_with_certificate(
        &classical.cert,
        &classical.key,
        &format!(
            "ml_dsa_cert = {:?}\nml_dsa_key = {:?}\n\
             [security]\nexpected_sni = [\"proxy.example\", \"porxy.example\"]",
            ml_dsa_cert.display().to_string(),
            ml_dsa_key.display().to_string(),
        ),
    )
    .warnings();
    let about_names: Vec<_> = warnings
        .iter()
        .filter(|w| w.contains("does not cover"))
        .collect();
    assert_eq!(about_names.len(), 1, "{warnings:?}");
    assert!(
        about_names[0].contains("\"porxy.example\"") && about_names[0].contains("server.cert ="),
        "{warnings:?}"
    );
}

/// Covered names, in any case and with the root dot the gate also ignores, draw nothing; and a
/// certificate that is not there is the bind's complaint, not this one's.
#[test]
fn covered_expected_names_draw_no_warning() {
    let Minted { cert, key, .. } = &Minted::new(
        &["proxy.example", "localhost"],
        &rcgen::PKCS_ECDSA_P256_SHA256,
    );
    let warnings = parse_with_certificate(
        cert,
        key,
        "[security]\nexpected_sni = [\"PROXY.example.\", \"localhost\"]",
    )
    .warnings();
    assert!(
        !warnings.iter().any(|w| w.contains("does not cover")),
        "{warnings:?}"
    );

    let warnings = parse("[security]\nexpected_sni = [\"proxy.example\"]").warnings();
    assert!(
        !warnings.iter().any(|w| w.contains("does not cover")),
        "{warnings:?}"
    );
}

#[test]
fn risky_but_legal_settings_are_warned_about() {
    let cfg = parse(
        r#"
            [auth]
            users = [{ username = "u", password = "p" }]

            [limits]
            udp_session_timeout = 30
            connect_timeout = 0

            [security]
            allow_private_networks = true
            denied_ports = [25, 53]
            unanswered_packet_budget = 0

            [log]
            keylog = true
            "#,
    );

    let warnings = cfg.warnings();
    // One per risky setting, and nothing else.
    assert_eq!(warnings.len(), 6, "{warnings:?}");
    for expected in [
        "udp_session_timeout",
        "connect_timeout = 0",
        "allow_private_networks",
        "denied_ports contains 53",
        "unanswered_packet_budget",
        "log.keylog",
    ] {
        assert!(
            warnings.iter().any(|w| w.contains(expected)),
            "missing a warning about {expected}: {warnings:?}"
        );
    }
}

/// Each port in the table draws its own warning with its own reason, and a port outside the table
/// draws none of them.
#[test]
fn denying_a_port_clients_need_is_warned_about_by_port() {
    let ntp = parse("[security]\ndenied_ports = [25, 123]").warnings();
    assert!(
        ntp.iter()
            .any(|w| w.contains("denied_ports contains 123") && w.contains("NTP query")),
        "{ntp:?}"
    );
    assert!(
        !ntp.iter().any(|w| w.contains("denied_ports contains 53")),
        "{ntp:?}"
    );

    let dns = parse("[security]\ndenied_ports = [53]").warnings();
    assert!(
        dns.iter()
            .any(|w| w.contains("denied_ports contains 53") && w.contains("DNS query")),
        "{dns:?}"
    );
    assert!(
        !dns.iter().any(|w| w.contains("denied_ports contains 123")),
        "{dns:?}"
    );

    let unrelated = parse("[security]\ndenied_ports = [25, 8080]").warnings();
    assert!(
        !unrelated
            .iter()
            .any(|w| w.contains("denied_ports contains")),
        "{unrelated:?}"
    );
}

/// RFC 9298 §3.1 recommends two minutes, and a configuration that meets the recommendation exactly
/// has nothing to be told about: 120 is the first value that draws no warning, 119 the last that
/// does.
#[test]
fn the_udp_session_timeout_warning_stops_at_the_recommended_two_minutes() {
    let warned = parse("[limits]\nudp_session_timeout = 119").warnings();
    assert!(
        warned.iter().any(|w| w.contains("udp_session_timeout")),
        "{warned:?}"
    );

    let quiet = parse("[limits]\nudp_session_timeout = 120").warnings();
    assert!(
        !quiet.iter().any(|w| w.contains("udp_session_timeout")),
        "{quiet:?}"
    );
}

/// An unlimited retry budget is a warning about guessing configured credentials, so it belongs to a
/// configuration that has some. With no users there is nothing to guess and no counter to exhaust,
/// and repeating it under the open-proxy warning would only dilute that one.
#[test]
fn an_unlimited_auth_failure_budget_warns_only_where_there_are_credentials() {
    let with_users = parse(
        r#"
            [auth]
            users = [{ username = "u", password = "p" }]

            [security]
            max_auth_failures = 0
            "#,
    )
    .warnings();
    assert!(
        with_users.iter().any(|w| w.contains("max_auth_failures")),
        "{with_users:?}"
    );

    let without_users = parse("[security]\nmax_auth_failures = 0").warnings();
    assert!(
        !without_users
            .iter()
            .any(|w| w.contains("max_auth_failures")),
        "{without_users:?}"
    );
}

/// An ALPN list without `h3` is legal and starts a server that refuses every client offering `h3`
/// alone: TLS ends the handshake with `no_application_protocol`, which says nothing about why, so
/// without the warning the only trace is a handshake error at each end. A client that offers a
/// listed identifier is served, which `tests/it_settings.rs` shows.
#[test]
fn an_alpn_list_without_h3_is_allowed_but_warned_about() {
    let cfg = parse(r#"alpn = ["h3-29"]"#);
    assert_valid_apart_from_certs(&cfg, "an ALPN list without h3");
    assert!(
        cfg.warnings()
            .iter()
            .any(|w| w.contains("server.alpn") && w.contains("h3-29")),
        "{:?}",
        cfg.warnings()
    );

    // A list that still offers h3 alongside another identifier is exactly what the key is for, and
    // draws nothing.
    let quiet = parse(r#"alpn = ["h3", "h3-29"]"#).warnings();
    assert!(
        !quiet.iter().any(|w| w.contains("server.alpn")),
        "{quiet:?}"
    );

    let default = parse("").warnings();
    assert!(
        !default.iter().any(|w| w.contains("server.alpn")),
        "the default list must draw no warning: {default:?}"
    );
}

/// A certificate whose `not_after` is not strictly after `not_before` draws a handshake warning
/// naming the setting, file path, and both timestamps, without reading the wall clock.
#[test]
fn an_inverted_or_zero_length_certificate_validity_window_warns() {
    let dir = std::env::temp_dir().join(format!(
        "volto-warning-validity-window-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");

    for (label, before, after, expects_warning) in [
        (
            "inverted",
            rcgen::date_time_ymd(2030, 6, 1),
            rcgen::date_time_ymd(2025, 6, 1),
            true,
        ),
        (
            "zero-length",
            rcgen::date_time_ymd(2028, 3, 15),
            rcgen::date_time_ymd(2028, 3, 15),
            true,
        ),
        (
            "ordered",
            rcgen::date_time_ymd(2025, 1, 1),
            rcgen::date_time_ymd(2030, 1, 1),
            false,
        ),
    ] {
        let mut params =
            rcgen::CertificateParams::new(vec!["proxy.example".to_owned()]).expect("params");
        params.not_before = before;
        params.not_after = after;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        let cert = params.self_signed(&key).expect("self-signed");

        let cert_path = dir.join(format!("{label}-cert.pem"));
        let key_path = dir.join(format!("{label}-key.pem"));
        std::fs::write(&cert_path, cert.pem()).expect("write cert");
        std::fs::write(&key_path, key.serialize_pem()).expect("write key");

        let mut cfg = parse("");
        cfg.server.cert = cert_path.clone();
        cfg.server.key = key_path;

        let warnings = cfg.warnings();
        let validity = warnings
            .iter()
            .find(|w| w.contains("invalid validity window"));
        if expects_warning {
            let warning = validity.unwrap_or_else(|| {
                panic!("{label}: expected validity window warning, got {warnings:?}")
            });
            assert!(
                warning.contains("server.cert")
                    && warning.contains(&cert_path.display().to_string())
                    && warning.contains("not_before")
                    && warning.contains("not_after"),
                "{label}: {warning}"
            );
        } else {
            assert!(
                validity.is_none(),
                "{label}: unexpected validity warning: {warnings:?}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// A private key that does not match its leaf certificate draws a warning naming both keys, for
/// both the classical pair and the ML-DSA pair, while an unreadable key stays silent so
/// unprivileged `--check-config` runs on `0640 root:volto` keys draw no spurious warning.
#[test]
fn a_mismatched_key_pair_warns_while_an_unreadable_key_stays_silent() {
    let classical_a = Minted::new(&["proxy.example"], &rcgen::PKCS_ECDSA_P256_SHA256);
    let classical_b = Minted::new(&["proxy.example"], &rcgen::PKCS_ECDSA_P256_SHA256);

    let mismatched_classical = parse_with_certificate(&classical_a.cert, &classical_b.key, "");
    let warnings = mismatched_classical.warnings();
    assert!(
        warnings.iter().any(|w| {
            w.contains("server.cert") && w.contains("server.key") && w.contains("does not match")
        }),
        "expected classical mismatch warning, got {warnings:?}"
    );

    let ml_a = crate::tls::MlDsaIdentity::generate("proxy.example", 1).expect("ml-dsa a");
    let ml_b = crate::tls::MlDsaIdentity::generate("proxy.example", 1).expect("ml-dsa b");
    let ml_cert_a = classical_a.dir.join("ml-a-cert.pem");
    let ml_key_a = classical_a.dir.join("ml-a-key.pem");
    let ml_cert_b = classical_a.dir.join("ml-b-cert.pem");
    let ml_key_b = classical_a.dir.join("ml-b-key.pem");
    crate::tls::write_new_ml_dsa_files(&ml_cert_a, &ml_key_a, &ml_a).expect("write ml-dsa a");
    crate::tls::write_new_ml_dsa_files(&ml_cert_b, &ml_key_b, &ml_b).expect("write ml-dsa b");

    let mismatched_ml_dsa = parse_with_certificate(
        &classical_a.cert,
        &classical_a.key,
        &format!(
            "ml_dsa_cert = {:?}\nml_dsa_key = {:?}",
            ml_cert_a.display().to_string(),
            ml_key_b.display().to_string(),
        ),
    );
    let warnings = mismatched_ml_dsa.warnings();
    assert!(
        warnings.iter().any(|w| {
            w.contains("server.ml_dsa_cert")
                && w.contains("server.ml_dsa_key")
                && w.contains("does not match")
        }),
        "expected ML-DSA mismatch warning, got {warnings:?}"
    );
    assert!(
        !warnings
            .iter()
            .any(|w| w.contains("server.cert") && w.contains("does not match")),
        "matched classical pair must not warn: {warnings:?}"
    );

    // An unreadable private key (for example a missing file or a 0640 root:volto key checked by an
    // unprivileged user) must not emit a mismatch warning.
    let missing_key = classical_a.dir.join("unreadable-key.pem");
    let unreadable = parse_with_certificate(&classical_a.cert, &missing_key, "");
    let warnings = unreadable.warnings();
    assert!(
        !warnings.iter().any(|w| w.contains("does not match")),
        "unreadable key must stay silent: {warnings:?}"
    );
}

/// Placing an ECH key's outer `public_name` in `security.expected_sni` draws a warning regardless
/// of ASCII letter case or a trailing root dot, for both `server.ech_key` and
/// `server.ech_previous_key`.
#[test]
fn ech_public_name_in_expected_sni_warns_case_insensitively_with_root_dot() {
    let classical = Minted::new(
        &["proxy.example", "cover.example", "old-cover.example"],
        &rcgen::PKCS_ECDSA_P256_SHA256,
    );
    let ech_path = classical.dir.join("ech.pem");
    let ech_prev_path = classical.dir.join("ech-prev.pem");
    let ech = crate::tls::EchKey::generate("cover.example", 1, 0).expect("ech");
    let ech_prev = crate::tls::EchKey::generate("old-cover.example", 2, 0).expect("ech prev");
    crate::tls::write_new_key_file(&ech_path, &ech).expect("write ech");
    crate::tls::write_new_key_file(&ech_prev_path, &ech_prev).expect("write ech prev");

    let cfg = parse_with_certificate(
        &classical.cert,
        &classical.key,
        &format!(
            "ech_key = {:?}\nech_previous_key = {:?}\n\
             [security]\nexpected_sni = [\"proxy.example\", \"COVER.EXAMPLE.\", \"Old-Cover.Example\"]",
            ech_path.display().to_string(),
            ech_prev_path.display().to_string(),
        ),
    );
    let warnings = cfg.warnings();
    assert!(
        warnings.iter().any(|w| {
            w.contains("COVER.EXAMPLE.")
                && w.contains("server.ech_key")
                && w.contains("security.require_ech = false")
                && w.contains("security.require_ech = true")
        }),
        "expected ech_key public_name warning, got {warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| { w.contains("Old-Cover.Example") && w.contains("server.ech_previous_key") }),
        "expected ech_previous_key public_name warning, got {warnings:?}"
    );

    let clean = parse_with_certificate(
        &classical.cert,
        &classical.key,
        &format!(
            "ech_key = {:?}\n[security]\nexpected_sni = [\"proxy.example\"]",
            ech_path.display().to_string(),
        ),
    );
    assert!(
        !clean
            .warnings()
            .iter()
            .any(|w| w.contains("ECH public_name")),
        "distinct inner SNI must not warn: {:?}",
        clean.warnings()
    );
}

/// Duplicate `security.expected_sni` entries after root-dot stripping and ASCII case-folding draw
/// one warning per duplicate naming both spellings, and do not duplicate ECH `public_name` overlap
/// warnings for the same normalized name.
#[test]
fn duplicate_expected_sni_entries_warn_and_deduplicate_ech_overlap() {
    let classical = Minted::new(
        &["proxy.example", "cover.example"],
        &rcgen::PKCS_ECDSA_P256_SHA256,
    );
    let ech_path = classical.dir.join("ech.pem");
    let ech = crate::tls::EchKey::generate("cover.example", 1, 0).expect("ech");
    crate::tls::write_new_key_file(&ech_path, &ech).expect("write ech");

    let cfg = parse_with_certificate(
        &classical.cert,
        &classical.key,
        &format!(
            "ech_key = {:?}\n[security]\nexpected_sni = [\
             \"proxy.example\", \"PROXY.EXAMPLE.\", \"proxy.example.\", \
             \"cover.example\", \"COVER.EXAMPLE.\"]",
            ech_path.display().to_string(),
        ),
    );
    let warnings = cfg.warnings();

    let dup_warnings: Vec<_> = warnings
        .iter()
        .filter(|w| w.contains("duplicates earlier entry"))
        .collect();
    assert_eq!(dup_warnings.len(), 3, "{warnings:?}");
    assert!(
        dup_warnings[0].contains("\"PROXY.EXAMPLE.\"")
            && dup_warnings[0].contains("\"proxy.example\""),
        "{:?}",
        dup_warnings[0]
    );
    assert!(
        dup_warnings[1].contains("\"proxy.example.\"")
            && dup_warnings[1].contains("\"proxy.example\""),
        "{:?}",
        dup_warnings[1]
    );
    assert!(
        dup_warnings[2].contains("\"COVER.EXAMPLE.\"")
            && dup_warnings[2].contains("\"cover.example\""),
        "{:?}",
        dup_warnings[2]
    );

    let ech_overlaps: Vec<_> = warnings
        .iter()
        .filter(|w| w.contains("ECH public_name"))
        .collect();
    assert_eq!(
        ech_overlaps.len(),
        1,
        "duplicate expected_sni entries must not emit duplicate ECH overlap warnings: {warnings:?}"
    );
}

/// Duplicate `server.alpn` entries warn once per duplicated identifier, while distinct entries
/// draw no duplicate warning.
#[test]
fn duplicate_alpn_entries_warn_once_per_identifier() {
    let warnings = parse(r#"alpn = ["h3", "h3", "h3-29", "h3"]"#).warnings();
    let dup: Vec<_> = warnings
        .iter()
        .filter(|w| w.contains("server.alpn lists") && w.contains("more than once"))
        .collect();
    assert_eq!(dup.len(), 1, "{warnings:?}");
    assert!(dup[0].contains("\"h3\""), "{:?}", dup[0]);

    let clean = parse(r#"alpn = ["h3", "h3-29"]"#).warnings();
    assert!(
        !clean.iter().any(|w| w.contains("more than once")),
        "{clean:?}"
    );

    // Singleton ALPN lists skip duplicate-tracking allocations and draw no duplicate warning.
    let single_h3 = parse(r#"alpn = ["h3"]"#).warnings();
    assert!(
        !single_h3.iter().any(|w| w.contains("more than once")),
        "{single_h3:?}"
    );
    let single_other = parse(r#"alpn = ["h3-29"]"#).warnings();
    assert!(
        !single_other.iter().any(|w| w.contains("more than once")),
        "{single_other:?}"
    );
    assert!(
        single_other
            .iter()
            .any(|w| w.contains("does not offer \"h3\"")),
        "{single_other:?}"
    );
}

/// Empty and singleton `security.expected_sni` lists skip duplicate-map allocations while keeping
/// empty lists quiet and checking singleton entries against ECH `public_name`.
#[test]
fn empty_and_single_expected_sni_behave_identically_without_dedup_map() {
    let classical = Minted::new(&["cover.example"], &rcgen::PKCS_ECDSA_P256_SHA256);
    let ech_path = classical.dir.join("ech.pem");
    let ech = crate::tls::EchKey::generate("cover.example", 1, 0).expect("ech");
    crate::tls::write_new_key_file(&ech_path, &ech).expect("write ech");

    let empty = parse_with_certificate(
        &classical.cert,
        &classical.key,
        &format!(
            "ech_key = {:?}\n[security]\nexpected_sni = []",
            ech_path.display().to_string(),
        ),
    )
    .warnings();
    assert!(
        !empty
            .iter()
            .any(|w| w.contains("duplicates earlier entry") || w.contains("ECH public_name")),
        "{empty:?}"
    );

    let single = parse_with_certificate(
        &classical.cert,
        &classical.key,
        &format!(
            "ech_key = {:?}\n[security]\nexpected_sni = [\"COVER.EXAMPLE.\"]",
            ech_path.display().to_string(),
        ),
    )
    .warnings();
    assert!(
        !single
            .iter()
            .any(|w| w.contains("duplicates earlier entry")),
        "{single:?}"
    );
    assert_eq!(
        single
            .iter()
            .filter(|w| w.contains("ECH public_name"))
            .count(),
        1,
        "singleton expected_sni must still detect ECH public_name overlap: {single:?}"
    );
}

/// Duplicate `security.denied_ports` entries warn once per duplicated port.
#[test]
fn duplicate_denied_ports_warn_once_per_port() {
    let warnings = parse("[security]\ndenied_ports = [25, 25, 8080, 25]").warnings();
    let dup: Vec<_> = warnings
        .iter()
        .filter(|w| w.contains("security.denied_ports lists port"))
        .collect();
    assert_eq!(dup.len(), 1, "{warnings:?}");
    assert!(dup[0].contains("port 25"), "{:?}", dup[0]);

    let clean = parse("[security]\ndenied_ports = [25, 8080]").warnings();
    assert!(
        !clean
            .iter()
            .any(|w| w.contains("security.denied_ports lists port")),
        "{clean:?}"
    );
}

/// `limits.max_targets_per_conn` exceeding `limits.max_streams_bidi` draws a warning because each
/// tunnel consumes one bidirectional stream while `fd_budget` still reserves descriptors for
/// `max_targets_per_conn`; equality draws no warning.
#[test]
fn max_targets_per_conn_exceeding_max_streams_bidi_warns() {
    let exceeds = parse("[limits]\nmax_targets_per_conn = 512\nmax_streams_bidi = 256").warnings();
    let found = exceeds
        .iter()
        .find(|w| {
            w.contains("limits.max_targets_per_conn = 512 exceeds limits.max_streams_bidi = 256")
        })
        .unwrap_or_else(|| panic!("expected unreachable target limit warning: {exceeds:?}"));
    assert!(
        found.contains("bidirectional HTTP/3 stream") && found.contains("fd_budget"),
        "{found}"
    );

    let equal = parse("[limits]\nmax_targets_per_conn = 256\nmax_streams_bidi = 256").warnings();
    assert!(
        !equal
            .iter()
            .any(|w| w.contains("exceeds limits.max_streams_bidi")),
        "equal limits must not warn: {equal:?}"
    );
}

/// `warnings_with_ech` produces the same warnings as `warnings` while reusing the pre-loaded
/// `EchKeySet` without re-opening ECH files from disk.
#[test]
fn warnings_with_ech_matches_warnings_and_reuses_loaded_key_set() {
    use std::sync::Arc;

    let classical = Minted::new(
        &["proxy.example", "cover.example", "old-cover.example"],
        &rcgen::PKCS_ECDSA_P256_SHA256,
    );
    let ech_path = classical.dir.join("ech.pem");
    let ech_prev_path = classical.dir.join("ech-prev.pem");
    let ech = Arc::new(crate::tls::EchKey::generate("cover.example", 1, 0).expect("ech"));
    let ech_prev =
        Arc::new(crate::tls::EchKey::generate("old-cover.example", 2, 0).expect("ech prev"));
    crate::tls::write_new_key_file(&ech_path, &ech).expect("write ech");
    crate::tls::write_new_key_file(&ech_prev_path, &ech_prev).expect("write ech prev");

    let cfg = parse_with_certificate(
        &classical.cert,
        &classical.key,
        &format!(
            "ech_key = {:?}\nech_previous_key = {:?}\n\
             [security]\nexpected_sni = [\"proxy.example\", \"cover.example\", \"old-cover.example\"]",
            ech_path.display().to_string(),
            ech_prev_path.display().to_string(),
        ),
    );
    let key_set = crate::tls::EchKeySet::new(ech)
        .with_previous(ech_prev)
        .expect("distinct config_ids");

    let from_disk = cfg.warnings();
    assert_eq!(cfg.warnings_with_ech(Some(&key_set)), from_disk);

    // Pointing the config at nonexistent ECH paths proves `warnings_with_ech` uses the passed
    // `EchKeySet` rather than reading disk again.
    let mut moved = cfg;
    moved.server.ech_key = Some(classical.dir.join("missing-ech.pem"));
    moved.server.ech_previous_key = Some(classical.dir.join("missing-ech-prev.pem"));
    let reused = moved.warnings_with_ech(Some(&key_set));
    assert!(
        reused
            .iter()
            .any(|w| w.contains("cover.example") && w.contains("server.ech_key")),
        "{reused:?}"
    );
    assert!(
        reused
            .iter()
            .any(|w| w.contains("old-cover.example") && w.contains("server.ech_previous_key")),
        "{reused:?}"
    );
}
