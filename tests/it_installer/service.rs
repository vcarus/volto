//! The service on a first install, a rerun and `--replace-binary`, the health check and the
//! rollback of the binary and unit.

use super::*;

/// A service that failed to start must turn the install into a failure.
///
/// A port already bound leaves the host without a proxy while the installer reports success. The
/// report and the security notes still print, so the operator has the fingerprint and the policy
/// line before the refusal.
#[test]
fn an_install_whose_service_failed_is_not_reported_as_success() {
    let root = host_root("service-failed");

    let output = run_full_install(&root, "failed");

    assert!(
        !output.status.success(),
        "an install that leaves the service not running must fail: {}",
        stdout_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("volto is failed after the install"),
        "the refusal must name the status: {stderr}"
    );
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("==> done"),
        "the report must print before the refusal, so the fingerprint and the \
         policy line reach the operator: {stdout}"
    );
}

/// A first install whose `systemctl start` fails still prints the report before it fails.
///
/// Under `Type=notify` the start fails at once when the binary cannot be executed, and after
/// `TimeoutStartSec=` when the server never reports ready. Without a guard on that call `set -e`
/// would end the run there, and the operator would get neither the fingerprint nor the policy line.
#[test]
fn a_first_install_whose_start_fails_still_prints_the_report() {
    let root = host_root("start-fails");
    let stubs = plant_root_stubs(&root, 0, "failed");
    plant_systemctl(
        &stubs,
        Service {
            start: 1,
            ..Service::steady("failed")
        },
    );

    let output = run_full_install_with_stubs(&root, &stubs, &[]);

    let stdout = stdout_of(&output);
    assert!(!output.status.success(), "{stdout}");
    assert!(
        stdout.contains("systemctl start volto failed")
            && stdout.contains("certificate: ")
            && stdout.contains("server-cert-fingerprint-sha256="),
        "the fingerprint and the policy line must print before the failure: {stdout}"
    );
    assert!(
        stderr_of(&output).contains("volto is failed after the install"),
        "{}",
        stderr_of(&output)
    );
}

/// And a service that is active still succeeds, with the report printed, the binary and the unit
/// installed and the service enabled before it starts.
#[test]
fn an_install_whose_service_is_active_reports_success() {
    let root = host_root("service-active");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &[]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        stdout_of(&output).contains("==> done"),
        "the report must print: {}",
        stdout_of(&output)
    );
    assert_eq!(
        fs::read(root.join("usr/local/bin/volto")).ok(),
        fs::read(real_binary()).ok(),
        "the binary must be installed"
    );
    assert_eq!(
        fs::read(root.join("etc/systemd/system/volto.service")).ok(),
        fs::read(repo_root().join("script/masque.service")).ok(),
        "the shipped unit must be installed"
    );
    let calls = systemctl_calls(&stubs);
    assert!(
        calls.starts_with("daemon-reload\nenable volto\n"),
        "systemd must read the unit and enable the service, so it comes back after a reboot: {calls}"
    );
}

/// A re-run on a host that already has a config leaves the binary and the unit alone and does not
/// restart the service, so a re-run to regenerate a certificate from a checkout holding an older
/// build cannot downgrade the binary. With `--force` the certificate is regenerated and the running
/// service reloaded, which keeps its tunnels.
#[test]
fn a_rerun_on_a_configured_host_keeps_the_binary_and_the_unit() {
    for (name, args) in [
        ("rerun-plain", &[][..]),
        ("rerun-force", &["--force", "--sni", "volto.test"][..]),
    ] {
        let root = configured_root(name, "");
        let stubs = plant_root_stubs(&root, 0, "active");

        let output = run_full_install_with_stubs(&root, &stubs, args);

        let stderr = stderr_of(&output);
        assert!(output.status.success(), "{name}: {stderr}");
        assert_eq!(
            fs::read_to_string(root.join("usr/local/bin/volto"))
                .ok()
                .as_deref(),
            Some(OLD_BINARY),
            "{name}: the installed binary must be kept: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/systemd/system/volto.service"))
                .ok()
                .as_deref(),
            Some(OLD_UNIT),
            "{name}: the installed unit must be kept: {stderr}"
        );
        assert!(
            !root.join("usr/local/bin/volto.prev").exists(),
            "{name}: nothing was replaced, so nothing is kept as .prev"
        );
        let calls = systemctl_calls(&stubs);
        assert!(
            !calls.contains("restart")
                && !calls.contains("start volto")
                && !calls.contains("daemon-reload"),
            "{name}: the service must not be restarted: {calls}"
        );
        assert_eq!(
            calls.contains("reload volto"),
            name == "rerun-force",
            "{name}: only a regenerated certificate reloads the service: {calls}"
        );
        assert!(
            stdout_of(&output).contains("kept the installed binary and unit"),
            "{name}: the run must say what it kept: {}",
            stdout_of(&output)
        );
    }
}

/// `--replace-binary` asks the new binary about the existing config before anything moves, and a
/// refusal leaves the host as it was.
#[test]
fn replacing_the_binary_is_refused_when_it_cannot_load_the_existing_config() {
    let root = configured_root(
        "replace-refused",
        "\n[limits]\na_key_a_later_release_added = 2\n",
    );
    let stubs = plant_root_stubs(&root, 0, "active");
    let old_cert = fs::read(root.join("etc/volto/cert.pem")).expect("the certificate");

    let output = run_full_install_with_stubs(&root, &stubs, &["--replace-binary", "--force"]);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("unknown field") && stderr.contains("over a config it cannot load"),
        "the binary's own refusal must reach the operator: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(root.join("usr/local/bin/volto"))
            .ok()
            .as_deref(),
        Some(OLD_BINARY),
        "the installed binary must be untouched: {stderr}"
    );
    assert_eq!(
        fs::read(root.join("etc/volto/cert.pem")).ok(),
        Some(old_cert),
        "the refusal comes before the certificate step: {stderr}"
    );
    assert!(!root.join("usr/local/bin/volto.prev").exists());
    assert_eq!(
        systemctl_calls(&stubs),
        "",
        "the service must be left alone"
    );
}

/// `--replace-binary` asks the new binary with the `RUST_LOG` the installed unit sets, as
/// `deploy.sh` does, so a value the binary refuses at startup stops the run before anything moves,
/// and one it accepts does not. The binary is the real one, so its own rule judges the value.
#[test]
fn replacing_the_binary_is_checked_with_the_units_rust_log() {
    for (name, environment, refused) in [
        ("replace-rust-log-refused", "RUST_LOG=quinn=debug", true),
        (
            "replace-rust-log-accepted",
            "RUST_LOG=info,quinn=debug",
            false,
        ),
    ] {
        let root = configured_root(name, "");
        let stubs = plant_root_stubs(&root, 0, "active");
        fs::write(stubs.join("unit-environment"), format!("{environment}\n"))
            .expect("the unit's environment must be writable");

        let output = run_full_install_with_stubs(&root, &stubs, &["--replace-binary"]);

        let stderr = stderr_of(&output);
        let installed = fs::read_to_string(root.join("usr/local/bin/volto")).ok();
        if refused {
            assert!(!output.status.success(), "{name}: {}", stdout_of(&output));
            assert!(
                stderr.contains("RUST_LOG = \"quinn=debug\" turns off")
                    && stderr.contains("over a config it cannot load")
                    && stderr.contains("the volto unit's RUST_LOG=quinn=debug"),
                "{name}: the binary's own refusal must reach the operator: {stderr}"
            );
            assert_eq!(
                installed.as_deref(),
                Some(OLD_BINARY),
                "{name}: the installed binary must be untouched: {stderr}"
            );
            assert!(!root.join("usr/local/bin/volto.prev").exists(), "{name}");
            assert_eq!(
                systemctl_calls(&stubs),
                "",
                "{name}: the service must be left alone"
            );
        } else {
            assert!(output.status.success(), "{name}: {stderr}");
            assert_eq!(
                fs::read(root.join("usr/local/bin/volto")).ok(),
                fs::read(real_binary()).ok(),
                "{name}: the new binary must be installed"
            );
        }
    }
}

/// `--replace-binary` with a binary that loads the config keeps the previous binary and unit as
/// `.prev`, the way `deploy.sh` does, and restarts.
#[test]
fn replacing_the_binary_keeps_the_previous_one_and_restarts() {
    let root = configured_root("replace-accepted", "");
    let stubs = plant_root_stubs(&root, 0, "active");
    fs::write(
        root.join("usr/local/bin/volto.prev"),
        "a stale previous binary\n",
    )
    .expect("the stale .prev must be writable");

    let output = run_full_install_with_stubs(&root, &stubs, &["--replace-binary"]);

    let stderr = stderr_of(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(
        fs::read(root.join("usr/local/bin/volto")).ok(),
        fs::read(real_binary()).ok(),
        "the new binary must be installed"
    );
    assert_eq!(
        fs::read_to_string(root.join("usr/local/bin/volto.prev"))
            .ok()
            .as_deref(),
        Some(OLD_BINARY),
        "the previous binary must be kept, not a stale .prev: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(root.join("etc/systemd/system/volto.service.prev"))
            .ok()
            .as_deref(),
        Some(OLD_UNIT),
        "the previous unit must be kept"
    );
    assert_eq!(
        fs::read(root.join("etc/systemd/system/volto.service")).ok(),
        fs::read(repo_root().join("script/masque.service")).ok(),
        "the shipped unit must be installed"
    );
    let calls = systemctl_calls(&stubs);
    assert!(
        calls.starts_with("daemon-reload\nenable volto\nis-active --quiet volto\nrestart volto\n"),
        "systemd must read the new unit before the service restarts on it: {calls}"
    );
}

/// A failed restart after `--replace-binary` puts the previous binary and unit back and starts the
/// service on them.
#[test]
fn a_replaced_binary_that_fails_to_restart_is_rolled_back() {
    let root = configured_root("replace-rollback", "");
    let stubs = plant_root_stubs(&root, 0, "active");
    restart_fails(&stubs);

    let output = run_full_install_with_stubs(&root, &stubs, &["--replace-binary"]);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("restored the previous binary and unit"),
        "the run must say what it restored: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(root.join("usr/local/bin/volto"))
            .ok()
            .as_deref(),
        Some(OLD_BINARY),
        "the previous binary must be back: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(root.join("etc/systemd/system/volto.service"))
            .ok()
            .as_deref(),
        Some(OLD_UNIT),
        "the previous unit must be back: {stderr}"
    );
    assert!(
        systemctl_calls(&stubs).ends_with("restart volto\ndaemon-reload\nstart volto\n"),
        "the rollback reloads systemd and starts the service: {}",
        systemctl_calls(&stubs)
    );
}

/// A replaced binary that comes up and then is not active at the health check is rolled back, as a
/// failed restart is: the previous binary and unit go back and the service is restarted on them.
///
/// The health check is the `is-active` after the installer's wait. Two services reach it: one that
/// was active, is restarted and then dies, and one that was not active, so the installer takes its
/// `start` arm, and that never comes up.
#[test]
fn a_replaced_binary_that_is_down_at_the_health_check_is_rolled_back() {
    for (name, service, calls) in [
        (
            "replace-dies-after-restart",
            Service {
                after_start: Some("failed"),
                ..Service::steady("active")
            },
            "daemon-reload\nenable volto\nis-active --quiet volto\nrestart volto\n\
             is-active --quiet volto\ndaemon-reload\nrestart volto\n",
        ),
        (
            "replace-never-starts",
            Service::steady("inactive"),
            "daemon-reload\nenable volto\nis-active --quiet volto\nstart volto\n\
             is-active --quiet volto\ndaemon-reload\nrestart volto\n",
        ),
    ] {
        let root = configured_root(name, "");
        let stubs = plant_root_stubs(&root, 0, "active");
        plant_systemctl(&stubs, service);

        let output = run_full_install_with_stubs(&root, &stubs, &["--replace-binary"]);

        let stderr = stderr_of(&output);
        assert!(!output.status.success(), "{name}: {}", stdout_of(&output));
        assert!(
            stderr.contains(
                "replacing the binary and unit failed; restored the previous binary and unit"
            ),
            "{name}: the run must say what it restored: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(root.join("usr/local/bin/volto"))
                .ok()
                .as_deref(),
            Some(OLD_BINARY),
            "{name}: the previous binary must be back: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/systemd/system/volto.service"))
                .ok()
                .as_deref(),
            Some(OLD_UNIT),
            "{name}: the previous unit must be back: {stderr}"
        );
        assert_eq!(
            systemctl_calls(&stubs),
            calls,
            "{name}: the health check must fail and the rollback restart the service: {stderr}"
        );
    }
}

/// A new certificate on a configured host whose service is not running is not reloaded: there is
/// nothing to reload, and `systemctl reload` would fail the run before the report. A service
/// stopped by hand is not started either. The run asks twice and fails at the end on the
/// service's status, after the report.
#[test]
fn a_new_certificate_reloads_only_a_running_service() {
    let root = configured_root("rerun-force-inactive", "");
    let stubs = plant_root_stubs(&root, 0, "inactive");

    let output = run_full_install_with_stubs(&root, &stubs, &["--force", "--sni", "volto.test"]);

    let stdout = stdout_of(&output);
    assert!(!output.status.success(), "{stdout}");
    assert_eq!(
        systemctl_calls(&stubs),
        "is-active --quiet volto\nis-failed --quiet volto\nis-active volto\n",
        "an inactive service must be neither reloaded nor started: {stdout}"
    );
    assert!(!stdout.contains("reloaded volto"), "{stdout}");
    assert!(
        stdout.contains("server-cert-fingerprint-sha256="),
        "the report must print the new fingerprint: {stdout}"
    );
    assert!(
        stderr_of(&output).contains("volto is inactive after the install"),
        "{}",
        stderr_of(&output)
    );
}

/// A new certificate on a configured host whose service failed is started. A service that refused
/// a file at its start exits with status 78, and the unit does not restart it after that status
/// (`RestartPreventExitStatus=78`), so without the start a certificate made to replace a refused
/// one would not be served. The run then succeeds on the service's status.
#[test]
fn a_new_certificate_starts_a_failed_service() {
    let root = configured_root("rerun-force-failed", "");
    let stubs = plant_root_stubs(&root, 0, "failed");
    plant_systemctl(
        &stubs,
        Service {
            after_start: Some("active"),
            ..Service::steady("failed")
        },
    );

    let output = run_full_install_with_stubs(&root, &stubs, &["--force", "--sni", "volto.test"]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{stdout}{}", stderr_of(&output));
    assert_eq!(
        systemctl_calls(&stubs),
        "is-active --quiet volto\nis-failed --quiet volto\nstart volto\nis-active volto\n",
        "a failed service must be started and not reloaded: {stdout}"
    );
    assert!(!stdout.contains("reloaded volto"), "{stdout}");
}

/// The unit is written beside its target and renamed over it, on a first install, on
/// `--replace-binary` and on its rollback.
///
/// Written straight to its name, a full `/etc` or a crash in mid-write would leave a truncated unit
/// that systemd then parses at `daemon-reload`. The stand-in `install` records its arguments
/// already; the stand-in `mv` here records its own and runs the host's.
#[test]
fn the_unit_is_replaced_by_a_rename() {
    for (name, rollback) in [("unit-rename-first", false), ("unit-rename-rollback", true)] {
        let root = if rollback {
            configured_root(name, "")
        } else {
            host_root(name)
        };
        let stubs = plant_root_stubs(&root, 0, "active");
        write_shared_executable(
            &stubs.join("mv"),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${{0%/*}}/mv.log\"\nexec '{}' \"$@\"\n",
                real_tool("mv").display(),
            ),
        );
        if rollback {
            restart_fails(&stubs);
        }

        let args: &[&str] = if rollback { &["--replace-binary"] } else { &[] };
        let output = run_full_install_with_stubs(&root, &stubs, args);

        let stderr = stderr_of(&output);
        let unit = root.join("etc/systemd/system/volto.service");
        let expected = if rollback {
            assert!(!output.status.success(), "{name}: {}", stdout_of(&output));
            OLD_UNIT.to_owned()
        } else {
            assert!(output.status.success(), "{name}: {stderr}");
            fs::read_to_string(repo_root().join("script/masque.service"))
                .expect("the shipped unit must be readable")
        };
        assert_eq!(
            fs::read_to_string(&unit).ok(),
            Some(expected),
            "{name}: the unit must be the one this run leaves in place: {stderr}"
        );
        let installs = fs::read_to_string(stubs.join("install.log")).unwrap_or_default();
        let unit = unit.display().to_string();
        assert!(
            installs
                .lines()
                .all(|line| !line.ends_with(&format!(" {unit}"))),
            "{name}: nothing may be installed straight over {unit}: {installs}"
        );
        let moves = fs::read_to_string(stubs.join("mv.log")).unwrap_or_default();
        let rename = format!("-f {unit}.new {unit}");
        assert_eq!(
            moves.lines().filter(|line| *line == rename).count(),
            if rollback { 2 } else { 1 },
            "{name}: the unit must be written beside itself and renamed over: {moves}"
        );
    }
}

/// A signal while `--replace-binary` swaps the binary and unit rolls them back as a failure there
/// does.
///
/// The stand-in `systemctl` sends the signal to the script on the first `daemon-reload`, before the
/// restart is issued, or on every `restart volto`, the rollback's own included. Before the restart
/// the rollback starts the service, which leaves the old process serving; after it the rollback
/// restarts the service on the restored files, because systemd finishes the restart job without the
/// script.
#[test]
fn a_signal_while_replacing_the_binary_rolls_it_back() {
    for (n, (trigger, signal, expected)) in [
        (
            "daemon-reload",
            "TERM",
            "daemon-reload\ndaemon-reload\nstart volto\n",
        ),
        (
            "restart volto",
            "HUP",
            "daemon-reload\nenable volto\nis-active --quiet volto\nrestart volto\n\
             daemon-reload\nrestart volto\n",
        ),
        (
            "restart volto",
            "INT",
            "daemon-reload\nenable volto\nis-active --quiet volto\nrestart volto\n\
             daemon-reload\nrestart volto\n",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let root = configured_root(&format!("replace-signal-{n}"), "");
        let stubs = plant_root_stubs(&root, 0, "active");
        // `restart volto` is signalled every time, `daemon-reload` once.
        plant_systemctl(
            &stubs,
            Service {
                signal: Some((trigger, signal, trigger == "daemon-reload")),
                ..Service::steady("active")
            },
        );

        let output = run_full_install_with_stubs(&root, &stubs, &["--replace-binary"]);

        let stderr = stderr_of(&output);
        assert_eq!(
            output.status.code(),
            Some(1),
            "case {n}: the run must end through the rollback: {stderr}"
        );
        assert!(
            stderr.contains(
                "replacing the binary and unit was interrupted; restored the previous binary and unit"
            ),
            "case {n}: the run must say it was interrupted and what it restored: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(root.join("usr/local/bin/volto"))
                .ok()
                .as_deref(),
            Some(OLD_BINARY),
            "case {n}: the previous binary must be back: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/systemd/system/volto.service"))
                .ok()
                .as_deref(),
            Some(OLD_UNIT),
            "case {n}: the previous unit must be back: {stderr}"
        );
        assert_eq!(
            systemctl_calls(&stubs),
            expected,
            "case {n}: the rollback must reload systemd and then start or restart: {stderr}"
        );
    }
}

/// A rollback after `--replace-binary` puts the unit back only together with the binary, as
/// `deploy.sh` does.
///
/// The installed binary here is not executable, so no `volto.prev` is made, while
/// `volto.service.prev` is. Restoring that unit alone would put the new binary under the old unit
/// and report a rollback.
#[test]
fn a_rollback_without_a_previous_binary_leaves_the_new_pair() {
    let root = configured_root("replace-no-prev-binary", "");
    fs::set_permissions(
        root.join("usr/local/bin/volto"),
        fs::Permissions::from_mode(0o644),
    )
    .expect("the installed binary's mode must be settable");
    let stubs = plant_root_stubs(&root, 0, "active");
    restart_fails(&stubs);

    let output = run_full_install_with_stubs(&root, &stubs, &["--replace-binary"]);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        root.join("etc/systemd/system/volto.service.prev").exists()
            && !root.join("usr/local/bin/volto.prev").exists(),
        "the case under test: a unit .prev and no binary .prev"
    );
    assert!(
        stderr.contains("there was nothing to restore"),
        "a unit alone is not a rollback: {stderr}"
    );
    assert_eq!(
        fs::read(root.join("usr/local/bin/volto")).ok(),
        fs::read(real_binary()).ok(),
        "the new binary stays: {stderr}"
    );
    assert_eq!(
        fs::read(root.join("etc/systemd/system/volto.service")).ok(),
        fs::read(repo_root().join("script/masque.service")).ok(),
        "the new unit stays with it: {stderr}"
    );
}

/// A first install writes the root-owned layout: `/etc/volto` root:volto 0750, the config and the
/// key root:volto 0640, the certificate root:volto 0644.
///
/// Root writes, renames, chowns and chmods by name inside the directory, which is safe only while
/// the service user cannot change it. The stand-in `chown` and `install` record what they were
/// asked, since this host has no `volto` group.
#[test]
fn a_first_install_writes_the_root_owned_layout() {
    let root = host_root("layout");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &["--sni", "volto.test"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    let dir = root.join("etc/volto");
    let chown = fs::read_to_string(stubs.join("chown.log")).unwrap_or_default();
    assert!(
        chown.contains(&format!("root:volto {}\n", dir.display()))
            && chown.contains(&format!(
                "root:volto {} {}\n",
                dir.join("cert.pem").display(),
                dir.join("key.pem").display()
            ))
            && !chown.contains("volto:volto"),
        "the directory and the pair must go to root:volto: {chown}"
    );
    let install = fs::read_to_string(stubs.join("install.log")).unwrap_or_default();
    assert!(
        install
            .lines()
            .any(|line| line.starts_with("-o root -g volto -m 0640 ")
                && line.ends_with(&format!(" {}", dir.join("config.toml.new").display()))),
        "the config must be staged root:volto 0640 before atomic rename: {install}"
    );
    assert!(!dir.join("config.toml.new").exists());
    assert!(!install.contains("-o volto"), "{install}");
    let mode = |name: &str| {
        fs::metadata(dir.join(name))
            .expect("installed file")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("cert.pem"), 0o644);
    assert_eq!(mode("key.pem"), 0o640);
    assert_eq!(mode("config.toml"), 0o640);
    assert_eq!(
        fs::metadata(&dir)
            .expect("the directory")
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
}
