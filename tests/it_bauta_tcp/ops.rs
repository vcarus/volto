//! Operational CLI and signal tests for `bauta`: `--diagnostics` and `SIGHUP`.

use super::*;

/// `--diagnostics` prints effective settings, ECH summary, ML-DSA pin, derived MTU limits, and
/// file-permission warnings, while never leaking `auth.password`, its HTTP Basic token, or
/// `server.obfuscation_key`.
#[cfg(unix)]
#[test]
fn diagnostics_prints_redacted_effective_settings_and_derived_mtu() {
    use std::os::unix::fs::PermissionsExt as _;

    const CANARY_PASSWORD: &str = "canary-pw-secret-8841";
    // base64("user1:canary-pw-secret-8841")
    const CANARY_BASIC_TOKEN: &str = "dXNlcjE6Y2FuYXJ5LXB3LXNlY3JldC04ODQx";
    const CANARY_OBF_KEY: &str = "Y2FuYXJ5LW9iZnVzY2F0aW9uLWtleS0zMmJ5dGVzISE=";

    let ech = volto::tls::EchKey::generate("cover.example", 42, 12)
        .expect("generate ECH key")
        .config_list_base64();
    let fp = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:\
              aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
    let dir = TempDir::new("bauta-diag");
    let rich = write_config(
        &dir,
        &format!(
            "[server]\n\
             address = \"127.0.0.1:9\"\n\
             socks5_proxy = \"127.0.0.1:1089\"\n\
             sni = \"proxy.example.com\"\n\
             ml_dsa_certificate_sha256 = \"{fp}\"\n\
             ml_dsa_algorithm = \"ml-dsa-44\"\n\
             ech_config = \"{ech}\"\n\
             obfuscation_key = \"{CANARY_OBF_KEY}\"\n\
             fec = true\n\
             fec_burst_mb = 6\n\
             fec_rate_mbps = 12\n\
             initial_rtt_ms = 180\n\
             [auth]\n\
             username = \"user1\"\n\
             password = \"{CANARY_PASSWORD}\"\n\
             [socks5]\n\
             listen = \"127.0.0.1:0\"\n\
             [log]\n\
             level = \"info\"\n"
        ),
    );
    std::fs::set_permissions(&rich, std::fs::Permissions::from_mode(0o644))
        .expect("open the file to others");

    let output = run_bauta(&["--config", path(&rich), "--diagnostics"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    for expected in [
        &format!("bauta {VERSION} diagnostics"),
        "address_mode = socks5_proxy",
        "socks5_proxy = 127.0.0.1:1089",
        "ml-dsa-44",
        "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99",
        "config_id=42",
        "public_name=cover.example",
        "max_name_length=12",
        "obfuscation_key = set",
        "fec = on (burst_mb = 6, rate_mbps = 12)",
        "proxy_overhead=80",
        "initial_mtu=1200",
        "mtu_upper_bound=1342",
        "max_udp_payload_size=1342",
        "username = user1",
        "password = \"<redacted>\"",
        "[derived budgets]",
        "max_udp_flows = 128",
        "stream_receive_window_bytes = 16777216",
        "connection_receive_window_bytes = 67108864",
        "send_window_bytes = 10000000",
        "idle_timeout_secs = 30",
        "stall_probe_ms = 1500",
        "stall_detach_ms = 4000",
        "randomized_initial_mtu_range = 1200..=1342",
        "RLIMIT_NOFILE",
        "the [auth] password and server.obfuscation_key in clear text",
    ] {
        assert!(
            stdout.contains(expected),
            "missing {expected:?} in stdout:\n{stdout}"
        );
    }

    for secret in [CANARY_PASSWORD, CANARY_BASIC_TOKEN, CANARY_OBF_KEY] {
        assert!(
            !stdout.contains(secret),
            "secret {secret:?} leaked to stdout:\n{stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "secret {secret:?} leaked to stderr:\n{stderr}"
        );
    }

    // Plain config without FEC or socks5_proxy reports the default 1436 / 1472 bounds.
    let plain_dir = TempDir::new("bauta-diag-plain");
    let plain = write_config(&plain_dir, &serverless_config_text());
    let output = run_bauta(&["--config", path(&plain), "--diagnostics"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "address_mode = direct_ip",
        "socks5_proxy = none",
        "ech = none",
        "obfuscation_key = none",
        "fec = off",
        "proxy_overhead=0",
        "initial_mtu=1200",
        "mtu_upper_bound=1436",
        "max_udp_payload_size=1472",
        "[derived budgets]",
        "max_udp_flows = 128",
        "stream_receive_window_bytes = 16777216",
        "connection_receive_window_bytes = 67108864",
        "send_window_bytes = 10000000",
        "idle_timeout_secs = 30",
        "stall_probe_ms = 1500",
        "stall_detach_ms = 4000",
    ] {
        assert!(
            stdout.contains(expected),
            "missing {expected:?} in plain stdout:\n{stdout}"
        );
    }
    assert!(
        !stdout.contains("randomized_initial_mtu_range"),
        "unmasked config must not report randomized_initial_mtu_range:\n{stdout}"
    );

    // An invalid `RUST_LOG` that would stop startup still leaves `--diagnostics` exiting 0 and
    // reports the refusal under `[log]` and `[warnings]`, matching `volto --diagnostics`.
    let invalid = Command::new(env!("CARGO_BIN_EXE_bauta"))
        .env_remove("JOURNAL_STREAM")
        .env("RUST_LOG", "off")
        .args(["--config", path(&plain), "--diagnostics"])
        .output()
        .expect("run bauta with RUST_LOG=off");
    assert!(invalid.status.success(), "{invalid:?}");
    let invalid_stdout = String::from_utf8_lossy(&invalid.stdout);
    assert!(
        invalid_stdout.contains("rust_log = invalid ("),
        "{invalid_stdout}"
    );
    assert!(
        invalid_stdout.contains("RUST_LOG would refuse startup:"),
        "{invalid_stdout}"
    );
}

/// `--diagnostics` conflicts with `--check-config`, refuses invalid configuration files, and exits
/// `0` without panicking when its stdout pipe is already closed.
#[cfg(unix)]
#[test]
fn diagnostics_conflicts_with_check_config_refuses_bad_files_and_tolerates_closed_pipes() {
    let dir = TempDir::new("bauta-diag-edge");
    let good = write_config(&dir, &serverless_config_text());

    let conflict = run_bauta(&["--config", path(&good), "--diagnostics", "--check-config"]);
    assert!(!conflict.status.success(), "{conflict:?}");

    let bad_dir = TempDir::new("bauta-diag-edge-bad");
    let bad = write_config(
        &bad_dir,
        &serverless_config_text().replace("127.0.0.1:0", "0.0.0.0:1080"),
    );
    let refused = run_bauta(&["--config", path(&bad), "--diagnostics"]);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("not a loopback address"),
        "{refused:?}"
    );

    let closed = run_bauta_with_a_closed("stdout", &["--config", path(&good), "--diagnostics"]);
    assert_eq!(closed.status.code(), Some(0), "{closed:?}");
    assert!(
        !String::from_utf8_lossy(&closed.stderr).contains("panicked"),
        "{closed:?}"
    );
}

/// `SIGHUP` reloads `log.level` without dropping open tunnels, warns when settings outside `[log]`
/// changed, and ignores an invalid configuration file while keeping the running filter and tunnels
/// intact.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sighup_reloads_log_level_without_cutting_open_tunnels_and_ignores_bad_files() {
    use rustix::process::Signal;

    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let dir = TempDir::new("bauta-sighup");
    let base = config_text(server.addr, &server.ca, "unused", "127.0.0.1:0");
    let info_cfg = base.replacen("level = \"debug\"", "level = \"info\"", 1);
    let config_path = write_config(&dir, &info_cfg);

    let mut bauta = Process::start(&config_path);
    let listen = bauta.listen();

    // Open a long-lived tunnel that must survive both SIGHUP reloads.
    let (mut kept, reply) = connect_to(listen, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut kept, b"before-sighup").await, b"before-sighup");

    // Open and finish a short tunnel at `info`; DEBUG "tunnel ended" must not be logged yet.
    let (mut probe, reply) = connect_to(listen, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut probe, b"probe").await, b"probe");
    finish(&mut probe).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    while let Ok(line) = bauta.lines.try_recv() {
        bauta.log.push_str(&line);
        bauta.log.push('\n');
    }
    assert!(
        !bauta.log.contains("tunnel ended"),
        "DEBUG line must not appear at info:\n{}",
        bauta.log
    );

    // Rewrite bauta.toml with `log.level = "volto=debug"`, a hot-reloadable key
    // (`server.initial_rtt_ms`), and a startup-only key (`socks5.listen`).
    let debug_cfg = base
        .replacen("level = \"debug\"", "level = \"volto=debug\"", 1)
        .replacen("[server]\n", "[server]\ninitial_rtt_ms = 220\n", 1)
        .replacen("listen = \"127.0.0.1:0\"", "listen = \"127.0.0.1:1089\"", 1);
    std::fs::write(&config_path, &debug_cfg).expect("rewrite config");
    bauta.signal(Signal::HUP);
    bauta.wait_for("log.level changed, and the new filter is in force");
    bauta.wait_for("applied reloaded settings for new connections");
    assert!(
        bauta.log.contains("reloaded=server.initial_rtt_ms"),
        "expected reloaded=server.initial_rtt_ms on h8m4p2v7:\n{}",
        bauta.log
    );
    bauta.wait_for("startup-only settings changed and were not reloaded");
    assert!(
        bauta.log.contains("changed=socks5.listen"),
        "expected changed=socks5.listen on g5y1z4s8:\n{}",
        bauta.log
    );

    // Under `log.level = "error"`, SIGHUP still copies config warnings (mode 0644) to stderr.
    let error_cfg = debug_cfg.replacen("level = \"volto=debug\"", "level = \"error\"", 1);
    std::fs::write(&config_path, &error_cfg).expect("write error-level warning config");
    bauta.signal(Signal::HUP);
    bauta.wait_for_stderr("warning: the configuration file");
    std::fs::write(&config_path, &debug_cfg).expect("restore debug config");
    bauta.signal(Signal::HUP);
    bauta.wait_for("log.level changed, and the new filter is in force");

    // The open tunnel still carries traffic uninterrupted, and closing it now logs "tunnel ended".
    assert_eq!(echo(&mut kept, b"after-sighup").await, b"after-sighup");
    finish(&mut kept).await;
    bauta.wait_for("tunnel ended");

    // Overwrite bauta.toml with invalid TOML and send SIGHUP: bauta logs the failure, stays alive,
    // and keeps the `volto=debug` filter in force.
    std::fs::write(&config_path, "[server\nnot valid toml =\n").expect("write invalid config");
    bauta.signal(Signal::HUP);
    bauta.wait_for("configuration reload failed; the running configuration is unchanged");
    assert!(bauta.running(), "bauta must survive a bad SIGHUP reload");

    let (mut after_bad, reply) = connect_to(listen, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut after_bad, b"still-alive").await, b"still-alive");
    finish(&mut after_bad).await;
    bauta.wait_for("tunnel ended");

    bauta.signal(Signal::TERM);
    let log = bauta.exited(TIMEOUT);
    assert!(log.contains("bauta stopped"), "{log}");
}

/// `Client::reload_handle().apply` hot-reloads `[auth]`, `server.sni`, and
/// `server.certificate_sha256` for subsequent requests and connections while an active SOCKS5
/// tunnel continues relaying bytes without interruption (D22, D139).
#[tokio::test]
async fn reload_handle_swaps_auth_sni_and_certificate_pin_without_interrupting_active_tunnels() {
    use common::DELIBERATE;
    use tokio::sync::oneshot;
    use volto::client::Client;
    use volto::client::config::Config;

    let initial_extra = format!(
        "{DELIBERATE}{}[security]\nallow_private_networks = true\nexpected_sni = [\"localhost\"]\n",
        auth_section(&[("user1", "old-password")])
    );
    let server = TestServer::start_with(&initial_extra).await;
    let target = spawn_echo_target().await;

    let dir = TempDir::new("bauta-reload-handle");
    let initial_cfg_text = config_text_on(
        server.addr,
        &server.ca,
        "old-password",
        "127.0.0.1:0",
        Some("socket"),
    );
    let cfg_path = write_config(&dir, &initial_cfg_text);
    let client = Client::bind(Config::load(&cfg_path).expect("load initial bauta config"))
        .await
        .expect("bind bauta client");
    let listen = client.local_addr().expect("bauta listen addr");
    let reload = client.reload_handle();
    let (stop_tx, stop_rx) = oneshot::channel();
    let client_task = tokio::spawn(async move {
        client
            .run(
                async move {
                    let _ = stop_rx.await;
                },
                std::future::pending(),
            )
            .await
    });

    // Open a long-lived tunnel before rotating server and client settings.
    let (mut kept, reply) = connect_to(listen, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut kept, b"before-reload").await, b"before-reload");

    // Rotate the server's certificate, SNI gate, and password, then reload the server.
    let rotated = rcgen::generate_simple_self_signed(vec!["rotated.example".to_owned()])
        .expect("generate rotated certificate");
    std::fs::write(server.dir().join("cert.pem"), rotated.cert.pem()).expect("write rotated cert");
    std::fs::write(
        server.dir().join("key.pem"),
        rotated.signing_key.serialize_pem(),
    )
    .expect("write rotated key");
    let rotated_ca = rotated.cert.der().clone();
    let rotated_extra = format!(
        "{DELIBERATE}{}[security]\nallow_private_networks = true\nexpected_sni = [\"rotated.example\"]\n",
        auth_section(&[("user1", "new-password")])
    );
    server.rewrite_config(&rotated_extra);
    server
        .reload()
        .expect("reload server with rotated cert, SNI, and auth");

    // Apply the matching rotated configuration on the running bauta client.
    let rotated_cfg_text = config_text_on(
        server.addr,
        &rotated_ca,
        "new-password",
        "127.0.0.1:0",
        Some("socket"),
    )
    .replacen("sni = \"localhost\"", "sni = \"rotated.example\"", 1);
    let rotated_cfg_path = write_config(&dir, &rotated_cfg_text);
    reload
        .apply(&Config::load(&rotated_cfg_path).expect("load rotated bauta config"))
        .expect("apply rotated bauta config");

    // The active tunnel opened before reload continues relaying uninterrupted.
    assert_eq!(
        echo(&mut kept, b"after-reload-on-existing-tunnel").await,
        b"after-reload-on-existing-tunnel"
    );

    // A new tunnel on the pre-reload QUIC connection immediately sends the reloaded password,
    // which the server's pre-reload connection (still holding the old auth table) rejects with
    // 407, surfacing as a local reset without disturbing `kept`.
    let (mut same_conn, reply) = connect_to(listen, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_reset(&mut same_conn).await;
    assert_eq!(
        echo(&mut kept, b"still-alive-after-407").await,
        b"still-alive-after-407"
    );
    finish(&mut kept).await;

    // Wait for the old QUIC connection to close on idle so the next tunnel must open a fresh QUIC
    // handshake using the reloaded SNI, rotated certificate pin, and rotated password.
    until("old connection closes on idle", || {
        server.open_connections() == 0
    })
    .await;

    let (mut fresh_conn, reply) = connect_to(listen, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(
        echo(&mut fresh_conn, b"rotated-cert-and-sni").await,
        b"rotated-cert-and-sni"
    );
    finish(&mut fresh_conn).await;

    let _ = stop_tx.send(());
    let stopped = tokio::time::timeout(TIMEOUT, client_task)
        .await
        .expect("client stops")
        .expect("client task did not panic");
    assert_eq!(stopped, volto::quic::Stopped::Shutdown);
}
