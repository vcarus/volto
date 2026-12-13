//! Runs of the real install path on a `Host`: the update, the swap and its rollback, the lock, and
//! the first install.

use super::*;

/// A host on the old layout moves to root ownership on the next run of the script, and the run
/// after that changes nothing.
///
/// In the old layout `/etc/volto` and its files belonged to the service user, and root later wrote,
/// renamed and chowned by name inside it, so a process running as that user could point one of
/// those names at a file of root's. The run here is the no-op one (the installed version is the
/// release), which is what a timer run is on most days, so the migration cannot wait for an update.
/// The planted files belong to this test's own user, which `id -u volto` is made to answer.
///
/// A symbolic link and a file with a second name elsewhere are left alone, and the files they point
/// at keep their mode: `chmod` follows a link. The stand-in `chown` changes nothing on disk, so the
/// second run makes `id -u volto` answer another uid, which is what a real host looks like after
/// the first: nothing in the directory belongs to the service user any more.
#[test]
fn an_old_layout_moves_to_root_ownership_on_the_next_run_and_stays_there() {
    use std::os::unix::fs::MetadataExt as _;

    let host = Host::new("ownership", Service::ComesUp);
    host.plant_install();
    let dir = host.root.join("etc/volto");
    let outside = host.logs.join("outside");
    fs::create_dir_all(&outside).expect("the outside directory must be creatable");

    let files = [
        ("config.toml", 0o640),
        ("cert.pem", 0o644),
        ("key.pem", 0o640),
        ("ech.pem", 0o600),
    ];
    for (name, mode) in files {
        if name != "config.toml" {
            fs::write(dir.join(name), format!("{name}\n")).expect("plant the file");
        }
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(mode))
            .expect("set the old mode");
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).expect("set the directory mode");

    let target = outside.join("shadow");
    fs::write(&target, "root's file\n").expect("plant the link target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("target mode");
    std::os::unix::fs::symlink(&target, dir.join("evil.pem")).expect("plant the symbolic link");
    let linked = outside.join("linked");
    fs::write(&linked, "another name\n").expect("plant the hard link target");
    fs::set_permissions(&linked, fs::Permissions::from_mode(0o600)).expect("linked mode");
    fs::hard_link(&linked, dir.join("linked.pem")).expect("plant the hard link");

    host.set_volto_uid(fs::metadata(&dir).expect("the directory").uid());
    let output = host.run(&["--tag", "v1.3.6"]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let mut calls: Vec<String> = host.calls("chown").lines().map(str::to_owned).collect();
    calls.sort();
    let mut expected: Vec<String> = files
        .iter()
        .map(|(name, _)| format!("-h root:volto {}", dir.join(name).display()))
        .chain([format!("root:volto {}", dir.display())])
        .collect();
    expected.sort();
    assert_eq!(
        calls, expected,
        "the directory and its four regular files move to root: {stdout}"
    );
    for (name, mode) in [
        ("config.toml", 0o640),
        ("cert.pem", 0o644),
        ("key.pem", 0o640),
        ("ech.pem", 0o640),
    ] {
        assert_eq!(
            mode_of(&dir.join(name)),
            mode,
            "{name}: the group must read it and nobody else write it"
        );
    }
    assert_eq!(mode_of(&dir), 0o750);
    assert_eq!(
        mode_of(&target),
        0o600,
        "a link's target must not be changed"
    );
    assert_eq!(
        mode_of(&linked),
        0o600,
        "a second name's file must not be changed"
    );
    assert_eq!(
        fs::read_to_string(dir.join("config.toml")).ok().as_deref(),
        Some("# planted\n"),
        "the configuration must be kept"
    );
    assert!(
        stdout.contains("moved") && stdout.contains("evil.pem") && stdout.contains("linked.pem"),
        "the run must say what it moved and name what it left: {stdout}"
    );

    host.set_volto_uid(2_147_483_646);
    let output = host.run(&["--tag", "v1.3.6"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        host.calls("chown").lines().count(),
        expected.len(),
        "a second run must move nothing: {}",
        host.calls("chown")
    );
    assert!(
        !stdout_of(&output).contains("moved"),
        "{}",
        stdout_of(&output)
    );
}

/// The end-to-end harness reaches the end of an update, and an unsigned release leaves the
/// installed copy of this script as it was.
///
/// A release from before signing carries a copy of `deploy.sh` that verifies nothing. Installing
/// that copy as the one the timer runs would end signature checking on this host for every later
/// run. The decision rests on `RELEASE_IS_SIGNED`, which only a verified signature sets, so its
/// default is what this run reads.
#[test]
fn an_unsigned_release_does_not_replace_the_installed_script() {
    let host = Host::new("unsigned", Service::ComesUp);
    host.plant_install();
    let candidate = host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
    let script = fs::read_to_string(deploy_script()).expect("the deploy script must be readable");
    fs::write(host.installed_script(), &script).expect("the installed copy must be writable");

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG, "--enable-timer"]);

    assert!(
        output.status.success(),
        "an unsigned release named with --allow-unsigned must install: {}",
        stderr_of(&output)
    );
    let stdout = stdout_of(&output);
    assert_eq!(
        fs::read_to_string(host.installed_script()).ok(),
        Some(script),
        "the installed copy of the script must stay the script under test, not \
         the copy inside the unsigned archive: {stdout}"
    );
    assert!(
        stdout.contains("keeping this script as it is"),
        "the run must say it kept its own copy: {stdout}"
    );

    // The rest of the update happened, so the run above went through the download, the swap and the
    // timer rather than stopping early.
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(candidate),
        "the release's binary must be installed: {stdout}"
    );
    assert_eq!(
        fs::read_to_string(host.unit()).ok().as_deref(),
        Some("# the unit inside the release archive\n"),
        "the release's unit must be installed: {stdout}"
    );
    let calls = host.calls("systemctl");
    assert!(
        calls.starts_with("daemon-reload\nrestart volto\nis-active --quiet volto\n")
            && calls.contains("enable --now volto-deploy.timer\n"),
        "systemctl must see the update and the timer: {calls}"
    );
}

/// The archive is chosen by `uname -m`: `aarch64` and `arm64` take the aarch64 build, and a machine
/// with no build is refused before the first download.
///
/// The `Host` stand-in reports x86_64 everywhere else, so this is the test of the other arms.
#[test]
fn the_archive_is_the_one_built_for_the_hosts_machine() {
    for machine in ["aarch64", "arm64"] {
        let host = Host::new(&format!("machine-{machine}"), Service::ComesUp);
        host.plant_install();
        host.report_machine(machine);
        let candidate = host.publish_for(
            UNSIGNED_TAG,
            Candidate::LoadsTheConfig,
            0o755,
            "aarch64-unknown-linux-musl",
        );

        let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

        let stdout = stdout_of(&output);
        assert!(output.status.success(), "{machine}: {}", stderr_of(&output));
        assert!(
            stdout.contains("==> downloading volto-1.3.7-aarch64-unknown-linux-musl.tar.gz"),
            "{machine}: the aarch64 archive must be the one fetched: {stdout}"
        );
        assert!(
            host.calls("curl").contains(
                "/releases/download/v1.3.7/volto-1.3.7-aarch64-unknown-linux-musl.tar.gz\n"
            ),
            "{machine}: {}",
            host.calls("curl")
        );
        assert_eq!(
            fs::read_to_string(host.bin()).ok(),
            Some(candidate),
            "{machine}: the aarch64 binary must be installed: {stdout}"
        );
    }

    let host = Host::new("machine-unknown", Service::ComesUp);
    host.plant_install();
    host.report_machine("riscv64");
    host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("no release build for this architecture: riscv64"),
        "{stderr}"
    );
    assert_eq!(
        host.calls("curl"),
        "",
        "nothing may be downloaded: {stderr}"
    );
    assert_eq!(
        host.calls("systemctl"),
        "",
        "the service must be left alone: {stderr}"
    );
}

/// A signed release replaces the installed copy of this script with the copy the release carries.
///
/// The run is of a copy of `script/deploy.sh` that trusts a key made for the test;
/// `Host::script_trusting` changes only the key's value. The unsigned side is
/// `an_unsigned_release_does_not_replace_the_installed_script`.
#[test]
fn a_signed_release_replaces_the_installed_script() {
    let host = Host::new("signed-self", Service::ComesUp);
    host.plant_install();
    let candidate = host.publish("v1.4.0", Candidate::LoadsTheConfig);
    let signer = host.sign_release("v1.4.0");
    let script = host.script_trusting(&signer);
    let installed =
        fs::read_to_string(deploy_script()).expect("the deploy script must be readable");
    fs::write(host.installed_script(), &installed).expect("the installed copy must be writable");

    let output =
        host.run_command(
            host.command_running(&script)
                .args(["--tag", "v1.4.0", "--enable-timer"]),
        );

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{stdout}{}", stderr_of(&output));
    assert!(
        !stdout.contains("keeping this script as it is"),
        "the release must be taken as signed: {stdout}"
    );
    assert_eq!(
        fs::read_to_string(host.installed_script()).ok().as_deref(),
        Some("#!/bin/sh\n# the copy of deploy.sh inside the release archive\nexit 1\n"),
        "the installed copy must be the release's own: {stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "installed this script as {}",
            host.installed_script().display()
        )),
        "{stdout}"
    );
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(candidate),
        "the release's binary must be installed: {stdout}"
    );
}

/// The install path trusts the key the script carries, and verifies the download before it unpacks
/// it.
///
/// `VOLTO_DEPLOY_SIGNER` names the key that really signed this release, and the run is refused all
/// the same: the variable replaces the key for `--verify-signature` alone. A release whose archive
/// does not match its listed digest is refused too. In neither run is the archive unpacked.
#[test]
fn the_install_path_trusts_only_its_own_key_and_verifies_before_it_unpacks() {
    let host = Host::new("environment-signer", Service::ComesUp);
    host.plant_install();
    host.publish("v1.4.0", Candidate::LoadsTheConfig);
    let signer = host.sign_release("v1.4.0");
    host.record_tar();

    let output = host.run_command(
        host.command()
            .args(["--tag", "v1.4.0"])
            .env("VOLTO_DEPLOY_SIGNER", &signer),
    );

    let stderr = stderr_of(&output);
    assert!(
        !output.status.success()
            && stderr.contains("SHA256SUMS in v1.4.0 is not signed by the release key"),
        "the install path must not trust the key in VOLTO_DEPLOY_SIGNER: {stderr}"
    );
    assert_eq!(host.calls("tar"), "", "nothing may be unpacked: {stderr}");

    let host = Host::new("wrong-digest", Service::ComesUp);
    host.plant_install();
    host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
    let sums = host.release.join(UNSIGNED_TAG).join("SHA256SUMS");
    let listed = fs::read_to_string(&sums).expect("the published list");
    fs::write(&sums, format!("{}{}", "0".repeat(64), &listed[64..])).expect("a wrong digest");
    host.record_tar();

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert!(
        !output.status.success() && stderr.contains("checksum mismatch"),
        "an archive that does not match its digest must be refused: {stderr}"
    );
    assert_eq!(host.calls("tar"), "", "nothing may be unpacked: {stderr}");
    assert_eq!(
        fs::read_to_string(host.bin()).ok().as_deref(),
        Some("#!/bin/sh\necho \"volto 1.3.6\"\n")
    );
}

/// A failure inside the swap window puts the previous binary and unit back, reloads systemd and
/// starts the service.
///
/// `put_back start` is armed as an ERR trap once both `.prev` copies exist. Here the restart fails
/// after the new binary and unit are in place, which leaves the old files as the only ones that can
/// serve. Without the trap, `set -e` ends the run with the new files installed and the service
/// down.
///
/// `start` does nothing to an active unit and starts an inactive one, so after a failure before the
/// restart the old process keeps its tunnels, where a `restart` would drop them. `daemon-reload`
/// comes first, or systemd starts the service under the unit it parsed last, the one being rolled
/// back. The files are read back, so a copy in the wrong direction is caught.
#[test]
fn a_failure_inside_the_swap_window_restores_both_files() {
    let host = Host::new("swap-window", Service::RestartFails);
    host.plant_install();
    host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
    let previous_binary =
        fs::read_to_string(host.bin()).expect("the planted binary must be readable");
    let previous_unit = fs::read_to_string(host.unit()).expect("the planted unit must be readable");

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert!(
        !output.status.success(),
        "a failed restart must fail the run: {}",
        stdout_of(&output)
    );
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(previous_binary),
        "the previous binary must be back in place: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(host.unit()).ok(),
        Some(previous_unit),
        "the previous unit must be back in place: {stderr}"
    );
    assert_eq!(
        host.calls("systemctl"),
        "daemon-reload\nrestart volto\ndaemon-reload\nstart volto\n",
        "after the failed restart, systemd must be reloaded and the service \
         started, not restarted: {stderr}"
    );
    assert!(
        stderr.contains("installing volto 1.3.7 failed; restored the previous binary and unit"),
        "the run must say what it restored: {stderr}"
    );
}

/// A release that is not running three seconds after its restart is rolled back: the previous
/// binary and unit go back, systemd reloads, and the service restarts on them.
///
/// This is the branch after the health check, where the ERR trap is not what acts:
/// `systemctl is-active` is the condition of an `if`, so its failure fires no trap.
#[test]
fn a_release_that_does_not_stay_up_is_rolled_back() {
    let host = Host::new("health-check", Service::DiesAfterRestart);
    host.plant_install();
    host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
    let previous_binary =
        fs::read_to_string(host.bin()).expect("the planted binary must be readable");
    let previous_unit = fs::read_to_string(host.unit()).expect("the planted unit must be readable");

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert!(
        !output.status.success(),
        "a release that does not stay up must fail the run: {}",
        stdout_of(&output)
    );
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(previous_binary),
        "the previous binary must be back in place: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(host.unit()).ok(),
        Some(previous_unit),
        "the previous unit must be back in place: {stderr}"
    );
    assert_eq!(
        host.calls("systemctl"),
        "daemon-reload\nrestart volto\nis-active --quiet volto\ndaemon-reload\nrestart volto\n",
        "the rollback must reload systemd before it restarts the service: {stderr}"
    );
    assert!(
        stderr.contains("volto 1.3.7 failed to start; rolled the binary and unit back to 1.3.6"),
        "the run must say what it rolled back and to which version: {stderr}"
    );
}

/// A signal inside the swap window rolls the update back as a failure there does, and the run still
/// ends through its cleanup.
///
/// A Ctrl-C under `sudo volto-deploy`, the SIGHUP that sudo relays when an SSH session drops, and
/// the SIGTERM that systemd sends when it stops the timer's service all reach the script. Without
/// the signal traps, a signal after the binary was moved would end the run through the EXIT trap,
/// which restores nothing, and leave the new release installed with no health check.
///
/// Before the restart is issued the old process still serves, so the rollback starts the service,
/// which leaves an active unit alone. Once the restart is issued, systemd finishes it without the
/// script, and the process it brings up may be the new release, so the rollback restarts the
/// service on the restored files. The stand-in signals the rollback's own restart as well, and the
/// rollback must finish all the same. The exit status is the rollback's own, not a death by the
/// signal, and `TMPDIR` is empty afterwards, so the EXIT trap ran.
#[test]
fn a_signal_inside_the_swap_window_rolls_the_update_back() {
    const BEFORE: &str = "daemon-reload\ndaemon-reload\nstart volto\n";
    const DURING: &str = "daemon-reload\nrestart volto\ndaemon-reload\nrestart volto\n";
    for (n, (service, expected)) in [
        (Service::InterruptedBeforeRestart("TERM"), BEFORE),
        (Service::InterruptedBeforeRestart("INT"), BEFORE),
        (Service::InterruptedDuringRestart("TERM"), DURING),
        (Service::InterruptedDuringRestart("INT"), DURING),
        (Service::InterruptedDuringRestart("HUP"), DURING),
    ]
    .into_iter()
    .enumerate()
    {
        let host = Host::new(&format!("interrupted-{n}"), service);
        host.plant_install();
        host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
        let previous_binary =
            fs::read_to_string(host.bin()).expect("the planted binary must be readable");
        let previous_unit =
            fs::read_to_string(host.unit()).expect("the planted unit must be readable");

        let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

        let stderr = stderr_of(&output);
        assert_eq!(
            output.status.code(),
            Some(1),
            "case {n}: the run must end through the rollback with status 1: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(host.bin()).ok(),
            Some(previous_binary),
            "case {n}: the previous binary must be back in place: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(host.unit()).ok(),
            Some(previous_unit),
            "case {n}: the previous unit must be back in place: {stderr}"
        );
        assert_eq!(
            host.calls("systemctl"),
            expected,
            "case {n}: the rollback must reload systemd and then start or restart: {stderr}"
        );
        assert!(
            stderr.contains(
                "the run was interrupted while installing volto 1.3.7; restored the previous binary and unit"
            ),
            "case {n}: the run must say it was interrupted and what it restored: {stderr}"
        );
        let left: Vec<_> = fs::read_dir(&host.tmp)
            .expect("the run's TMPDIR must be readable")
            .collect();
        assert!(
            left.is_empty(),
            "case {n}: the EXIT trap must remove the download directory: {left:?}"
        );
    }
}

/// The real update path asks the downloaded binary whether it can load this host's config, and a
/// "no" stops the run before anything on the host moves.
///
/// The dry-run tests above reach the same check through the dry run's own call of
/// `check_config_with`. This is the call the real path makes after the archive is unpacked and
/// before the `.prev` copies, which is the D93 guard against a downgrade that cannot read the
/// config it inherits.
#[test]
fn the_real_update_path_refuses_a_release_that_cannot_load_the_config() {
    let host = Host::new("config-check", Service::ComesUp);
    host.plant_install();
    host.publish(UNSIGNED_TAG, Candidate::RefusesTheConfig);
    let previous_binary =
        fs::read_to_string(host.bin()).expect("the planted binary must be readable");
    let previous_unit = fs::read_to_string(host.unit()).expect("the planted unit must be readable");

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert!(
        !output.status.success(),
        "a release that cannot load the config must not be installed: {}",
        stdout_of(&output)
    );
    assert!(
        stderr.contains("refusing to install volto 1.3.7 over a config it cannot load")
            && stderr.contains("unknown field"),
        "the run must pass on the release's own refusal and say what it did: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(previous_binary),
        "the installed binary must be untouched: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(host.unit()).ok(),
        Some(previous_unit),
        "the installed unit must be untouched: {stderr}"
    );
    assert!(
        !host.root.join("usr/local/bin/volto.prev").exists(),
        "the refusal must come before the previous binary is copied aside: {stderr}"
    );
    assert_eq!(
        host.calls("systemctl"),
        "",
        "the running service must be left alone: {stderr}"
    );
}

/// A release whose binary runs but predates `--check-config` is installed as before, unchecked,
/// with the note that says so.
///
/// Its `--help` exits 0 and names no such flag, as clap's does. Refusing it would refuse every
/// rollback to a release older than the flag.
#[test]
fn a_release_that_predates_the_flag_is_installed_unchecked() {
    let host = Host::new("predates-flag", Service::ComesUp);
    host.plant_install();
    let candidate = host.publish(UNSIGNED_TAG, Candidate::PredatesTheFlag);

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{stdout}{}", stderr_of(&output));
    assert!(
        stdout.contains("volto 1.3.7 predates --check-config"),
        "the run must say the release could not be asked: {stdout}"
    );
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(candidate),
        "the release must be installed: {stdout}"
    );
    assert!(
        host.calls("systemctl")
            .starts_with("daemon-reload\nrestart volto\nis-active --quiet volto\n"),
        "the release must be restarted and pass the health check: {}",
        host.calls("systemctl")
    );
}

/// A release whose binary this host cannot execute is refused before anything is swapped, and the
/// run says that it cannot be executed.
///
/// The shell answers such a file with 126 (the kernel refuses its format, as it does a binary of
/// another architecture) or 127. Read as a volto that predates `--check-config`, it was installed,
/// failed its restart and was rolled back, with the service down in between.
#[test]
fn a_release_this_host_cannot_execute_is_refused_before_the_swap() {
    for (name, candidate) in [
        ("cannot-execute-format", Candidate::CannotBeExecuted),
        ("cannot-execute-interpreter", Candidate::HasNoInterpreter),
    ] {
        let host = Host::new(name, Service::ComesUp);
        host.plant_install();
        host.publish(UNSIGNED_TAG, candidate);
        let previous_binary =
            fs::read_to_string(host.bin()).expect("the planted binary must be readable");
        let previous_unit =
            fs::read_to_string(host.unit()).expect("the planted unit must be readable");

        let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

        let stderr = stderr_of(&output);
        assert!(
            !output.status.success(),
            "{name}: a release that cannot be executed must not be installed: {}",
            stdout_of(&output)
        );
        assert!(
            stderr.contains("==> volto 1.3.7 cannot be executed on this host")
                && stderr.contains(
                    "refusing to install volto 1.3.7: its binary cannot be executed here"
                ),
            "{name}: the run must say the binary cannot be executed: {stderr}"
        );
        assert!(
            !stdout_of(&output).contains("predates --check-config"),
            "{name}: the binary must not be taken for an older volto: {}",
            stdout_of(&output)
        );
        assert_eq!(
            fs::read_to_string(host.bin()).ok(),
            Some(previous_binary),
            "{name}: the installed binary must be untouched: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(host.unit()).ok(),
            Some(previous_unit),
            "{name}: the installed unit must be untouched: {stderr}"
        );
        assert!(
            !host.root.join("usr/local/bin/volto.prev").exists(),
            "{name}: the refusal must come before the previous binary is copied aside: {stderr}"
        );
        assert_eq!(
            host.calls("systemctl"),
            "",
            "{name}: the running service must be left alone: {stderr}"
        );
    }
}

/// The update check runs with the `RUST_LOG` the service unit sets, so a value the new release
/// refuses at startup stops the update before the swap, with the old binary still running.
///
/// In the script's own environment the check would pass, and the new binary would be swapped in,
/// refuse to start and be rolled back on every timer run. The unit's value reaches the check from
/// `Environment=` and from an `EnvironmentFile=`, whose assignment overrides `Environment=` as
/// systemd's does.
#[test]
fn a_unit_rust_log_the_release_refuses_stops_the_update_before_the_swap() {
    for (name, environment, file) in [
        (
            "rust-log-refused",
            "LANG=C.UTF-8 RUST_LOG=quinn=debug",
            None,
        ),
        (
            "rust-log-file-refused",
            "RUST_LOG=info",
            Some("# set for a QUIC investigation\nRUST_LOG=\"quinn=debug\"\n"),
        ),
    ] {
        let host = Host::new(name, Service::ComesUp);
        host.plant_install();
        host.publish(UNSIGNED_TAG, Candidate::RefusesASilencingRustLog);
        host.set_unit_environment(environment);
        if let Some(text) = file {
            let path = host.logs.join("volto.env");
            fs::write(&path, text).expect("the environment file must be writable");
            fs::write(
                host.logs.join("unit-environment-files"),
                format!("{} (ignore_errors=no)\n", path.display()),
            )
            .expect("the file list must be writable");
        }
        let previous_binary =
            fs::read_to_string(host.bin()).expect("the planted binary must be readable");
        let previous_unit =
            fs::read_to_string(host.unit()).expect("the planted unit must be readable");

        let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

        let stderr = stderr_of(&output);
        assert!(
            !output.status.success(),
            "{name}: a RUST_LOG the release refuses must stop the update: {}",
            stdout_of(&output)
        );
        assert!(
            stderr.contains("refusing to install volto 1.3.7 over a config it cannot load")
                && stderr.contains("RUST_LOG = \"quinn=debug\"")
                && stderr.contains("the volto unit's RUST_LOG=quinn=debug"),
            "{name}: the run must pass on the refusal and name the unit's value: {stderr}"
        );
        assert_eq!(
            host.calls("check-rust-log"),
            "quinn=debug\n",
            "{name}: the check must run with the unit's RUST_LOG"
        );
        assert_eq!(
            fs::read_to_string(host.bin()).ok(),
            Some(previous_binary),
            "{name}: the installed binary must be untouched: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(host.unit()).ok(),
            Some(previous_unit),
            "{name}: the installed unit must be untouched: {stderr}"
        );
        assert!(
            !host.root.join("usr/local/bin/volto.prev").exists(),
            "{name}: the refusal must come before the previous binary is copied aside"
        );
        assert_eq!(
            host.calls("systemctl"),
            "",
            "{name}: the running service must be left alone: {stderr}"
        );
    }
}

/// A unit `RUST_LOG` the release accepts, or none, lets the update go on, and the check sees the
/// unit's value and never the script's own: the shell that runs the script here sets the refused
/// `RUST_LOG=quinn=debug`. A value systemd had to quote is not read; the check then runs without it
/// and the run says so.
#[test]
fn a_unit_rust_log_the_release_accepts_or_none_lets_the_update_proceed() {
    for (name, environment, checked) in [
        (
            "rust-log-accepted",
            "RUST_LOG=info,quinn=debug",
            "info,quinn=debug",
        ),
        ("rust-log-absent", "", "<unset>"),
        ("rust-log-other", "LANG=C.UTF-8 TZ=UTC", "<unset>"),
        (
            "rust-log-quoted",
            "\"RUST_LOG=info quinn=debug\" LANG=C.UTF-8",
            "<unset>",
        ),
    ] {
        let host = Host::new(name, Service::ComesUp);
        host.plant_install();
        let candidate = host.publish(UNSIGNED_TAG, Candidate::RefusesASilencingRustLog);
        host.set_unit_environment(environment);

        // The script's own environment sets the value the release refuses, as an operator's shell
        // may.
        let output = host.run_command(
            host.command()
                .args(["--allow-unsigned", "--tag", UNSIGNED_TAG])
                .env("RUST_LOG", "quinn=debug"),
        );

        let stdout = stdout_of(&output);
        assert!(
            output.status.success(),
            "{name}: the update must go on: {stdout}{}",
            stderr_of(&output)
        );
        assert_eq!(
            host.calls("check-rust-log"),
            format!("{checked}\n"),
            "{name}: the check must run with the unit's RUST_LOG, not the script's"
        );
        assert_eq!(
            fs::read_to_string(host.bin()).ok(),
            Some(candidate),
            "{name}: the release's binary must be installed: {stdout}"
        );
        assert_eq!(
            stdout.contains("the volto unit's RUST_LOG was not checked"),
            name == "rust-log-quoted",
            "{name}: only a value that cannot be read is reported as not checked: {stdout}"
        );
    }
}

/// A host with no config takes the first-install path on the real run, even with a binary in place:
/// the config is what says an install exists. The bundled installer is run with the release's
/// binary, the relocated root and the first-install arguments, and the update path's swap never
/// happens.
#[test]
fn a_host_without_a_config_runs_the_bundled_installer() {
    let host = Host::new("first-install", Service::ComesUp);
    plant_binary(&host.root, INSTALLED_VERSION);
    plant_unit(&host.root);
    host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
    let previous_binary =
        fs::read_to_string(host.bin()).expect("the planted binary must be readable");

    let output = host.run(&[
        "--allow-unsigned",
        "--tag",
        UNSIGNED_TAG,
        "--sni",
        "volto.test",
        "--ech-public-name",
        "public.example",
    ]);

    let stderr = stderr_of(&output);
    assert!(
        output.status.success(),
        "a first install whose service comes up must succeed: {stderr}"
    );
    let installer = host.calls("installer");
    let expected_start = format!("VOLTO_INSTALL_ROOT={} --binary ", host.root.display());
    assert!(
        installer.starts_with(&expected_start)
            && installer.ends_with(
                "/volto-1.3.7-x86_64-unknown-linux-musl/volto --sni volto.test \
                     --ech-public-name public.example\n"
            )
            && installer.lines().count() == 1,
        "the bundled installer must run once, under the relocated root, with the \
         release's binary and the first-install arguments: {installer:?}\n{stderr}"
    );
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(previous_binary),
        "the update path's swap must not have run: {stderr}"
    );
    let calls = host.calls("systemctl");
    assert!(
        calls.starts_with("is-active --quiet volto\n") && !calls.contains("restart"),
        "the first install must check the service once and restart nothing: {calls}"
    );
}

/// A `.prev` left by an earlier update is never restored as if it were the release this run
/// replaced.
///
/// On a host with a deleted unit or no executable binary, an older run's `.prev` would otherwise be
/// restored by both rollback paths, taking the host back past the release it was running.
#[test]
fn a_stale_prev_from_an_earlier_update_is_never_restored() {
    // The unit was deleted; the ERR path restores the binary only.
    let host = Host::new("stale-unit-prev", Service::RestartFails);
    plant_binary(&host.root, INSTALLED_VERSION);
    plant_config(&host.root);
    fs::write(
        host.root.join("etc/systemd/system/volto.service.prev"),
        "a stale unit\n",
    )
    .expect("plant the stale unit");
    host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert_eq!(
        fs::read_to_string(host.unit()).ok().as_deref(),
        Some("# the unit inside the release archive\n"),
        "the stale unit must not be restored, so the release's unit stays: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(format!("#!/bin/sh\necho \"volto {INSTALLED_VERSION}\"\n")),
        "the previous binary must be back: {stderr}"
    );
    assert!(
        stderr.contains("installing volto 1.3.7 failed; restored the previous binary --"),
        "the run must say it restored the binary alone: {stderr}"
    );
    assert_eq!(
        host.calls("systemctl"),
        "daemon-reload\nrestart volto\ndaemon-reload\nstart volto\n",
        "the failed restart must be followed by one start on the restored binary: {stderr}"
    );

    // No executable binary; the health check finds nothing to roll back to.
    let host = Host::new("stale-binary-prev", Service::DiesAfterRestart);
    plant_config(&host.root);
    plant_unit(&host.root);
    write_executable(
        &host.root.join("usr/local/bin/volto.prev"),
        "#!/bin/sh\necho 'volto 1.0.0'\n",
    );
    let candidate = host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(candidate),
        "the stale binary must not be restored: {stderr}"
    );
    assert!(
        stderr.contains(
            "volto 1.3.7 failed to start and there is no previous binary to roll back to"
        ),
        "{stderr}"
    );
    assert_eq!(
        host.calls("systemctl"),
        "daemon-reload\nrestart volto\nis-active --quiet volto\n",
        "the failed health check must restart nothing: {stderr}"
    );
}

/// The binary, the unit and the two timer units are replaced by a rename, on the update and on the
/// rollback, so no name ever holds a partial copy.
///
/// `install` writes under the name it is given. Over `/usr/local/bin/volto` that would leave the
/// name missing or partial until it finished, which a restart under `Restart=on-failure` in that
/// moment would execute. A unit written straight to its name by a full `/etc` or a crash in
/// mid-write would be parsed truncated at `daemon-reload`. The stand-in `install` and `mv` record
/// their arguments and run the host's own.
#[test]
fn the_binary_the_unit_and_the_timer_units_are_replaced_by_a_rename() {
    let (real_install, real_mv) = (real_tool("install"), real_tool("mv"));

    for (name, service, args) in [
        (
            "atomic-units",
            Service::ComesUp,
            &["--allow-unsigned", "--tag", UNSIGNED_TAG, "--enable-timer"][..],
        ),
        (
            "atomic-unit-rollback",
            Service::DiesAfterRestart,
            &["--allow-unsigned", "--tag", UNSIGNED_TAG][..],
        ),
    ] {
        let host = Host::new(name, service);
        host.plant_install();
        let candidate = host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
        let previous_unit = fs::read_to_string(host.unit()).expect("the planted unit");
        for (tool, path) in [("install", &real_install), ("mv", &real_mv)] {
            write_executable(
                &host.stubs.join(tool),
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
                    host.logs.join(tool).display(),
                    path.display(),
                ),
            );
        }

        let output = host.run(args);

        let stderr = stderr_of(&output);
        let (installs, moves) = (host.calls("install"), host.calls("mv"));
        let (bin, unit) = (
            host.bin().display().to_string(),
            host.unit().display().to_string(),
        );
        for path in [&bin, &unit] {
            assert!(
                installs
                    .lines()
                    .all(|line| !line.ends_with(&format!(" {path}"))),
                "{name}: nothing may be installed straight over {path}: {installs}"
            );
        }
        // The rollback renames the binary and the unit a second time, back to the previous ones.
        let rollback = name == "atomic-unit-rollback";
        let times = if rollback { 2 } else { 1 };
        let mut renamed = vec![(bin, times), (unit, times)];
        if !rollback {
            assert!(output.status.success(), "{name}: {stderr}");
            assert_eq!(fs::read_to_string(host.bin()).ok(), Some(candidate));
            assert_eq!(
                fs::read_to_string(host.unit()).ok().as_deref(),
                Some("# the unit inside the release archive\n"),
                "{name}: the release's unit must be installed: {stderr}"
            );
            for timer in ["volto-deploy.service", "volto-deploy.timer"] {
                let path = host.root.join("etc/systemd/system").join(timer);
                let text = fs::read_to_string(&path).unwrap_or_default();
                assert!(
                    text.starts_with("[Unit]\n") && mode_of(&path) == 0o644,
                    "{name}: {timer} must be written whole, mode 0644: {text}"
                );
                renamed.push((path.display().to_string(), 1));
            }
        } else {
            assert!(!output.status.success(), "{name}: {}", stdout_of(&output));
            assert_eq!(
                fs::read_to_string(host.unit()).ok(),
                Some(previous_unit),
                "{name}: the previous unit must be back in place: {stderr}"
            );
        }
        for (path, times) in renamed {
            let rename = format!("-f {path}.new {path}");
            assert_eq!(
                moves.lines().filter(|line| *line == rename).count(),
                times,
                "{name}: {path} must be written beside itself and renamed over: {moves}"
            );
        }
    }
}

/// A work directory on a `noexec` filesystem is named as the cause, before anything is downloaded.
///
/// Linux reports a file on such a mount as not executable, so `[ -x ]` on the unpacked binary fails
/// and the run would otherwise say the archive held no binary. The stand-in `findmnt` reports the
/// mount the way util-linux prints it.
#[test]
fn a_noexec_work_directory_is_named_as_the_cause() {
    let host = Host::new("noexec", Service::ComesUp);
    host.plant_install();
    host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
    write_executable(
        &host.stubs.join("findmnt"),
        "#!/bin/sh
echo rw,nosuid,nodev,noexec,relatime
",
    );

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("is on a filesystem mounted noexec") && stderr.contains("TMPDIR"),
        "the run must name the mount and the way out: {stderr}"
    );
    assert_eq!(host.calls("curl"), "", "nothing may be downloaded first");
    assert_eq!(
        host.calls("systemctl"),
        "",
        "the service must be left alone"
    );
}

/// A binary that is in the archive and cannot be executed is not reported as missing.
#[test]
fn an_unexecutable_binary_is_not_reported_as_missing() {
    let host = Host::new("unexecutable", Service::ComesUp);
    host.plant_install();
    host.publish_with_mode(UNSIGNED_TAG, Candidate::LoadsTheConfig, 0o644);

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        !stderr.contains("did not contain a volto binary")
            && stderr.contains("cannot be executed where it was unpacked")
            && stderr.contains("noexec"),
        "the run must give both possible causes: {stderr}"
    );
    assert_eq!(
        host.calls("systemctl"),
        "",
        "the service must be left alone"
    );
}

/// A run that finds the lock held stops before it does anything.
///
/// systemd starts no second `volto-deploy.service`, but `sudo volto-deploy` runs outside that
/// service, and two runs inside the same few seconds would copy each other's new binary into
/// `.prev`.
#[test]
fn a_run_stops_when_another_run_holds_the_lock() {
    let host = Host::new("lock-held", Service::ComesUp);
    host.plant_install();
    host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
    write_executable(&host.stubs.join("flock"), "#!/bin/sh\nexit 1\n");

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("another run of this script holds"),
        "the refusal must say why: {stderr}"
    );
    assert_eq!(host.calls("curl"), "", "nothing may be downloaded");
    assert_eq!(
        host.calls("systemctl"),
        "",
        "the service must be left alone"
    );
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(format!("#!/bin/sh\necho \"volto {INSTALLED_VERSION}\"\n")),
        "the binary must be left alone"
    );

    // The same run with the lock free goes ahead.
    write_executable(&host.stubs.join("flock"), "#!/bin/sh\nexit 0\n");
    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG]);
    assert!(output.status.success(), "{}", stderr_of(&output));
}

/// Where `flock` is missing, a directory holding the pid of the run that made it is the lock, and a
/// directory whose run is gone is taken over.
///
/// The function runs with a `PATH` of its own that has no `flock`, which is the only way to reach
/// this branch on a host that has one.
#[test]
fn without_flock_a_directory_with_a_live_pid_is_the_lock() {
    let dir = scratch_tree("deploy", "lock-fallback", &["tools", "run"]);
    let tools = dir.join("tools");
    for tool in ["mkdir", "cat", "rm"] {
        std::os::unix::fs::symlink(real_tool(tool), tools.join(tool)).expect("link the tool");
    }
    let lock = dir.join("run/volto-deploy.lock");
    let held = dir.join("run/volto-deploy.lock.d");
    let acquire = || {
        run_shell_call(
            "script/deploy.sh",
            "acquire_lock",
            "&& echo \"took $LOCK_DIR\"",
            tools.as_os_str(),
            &format!("LOCK='{}'\nLOCK_DIR=", lock.display()),
        )
    };

    // A free lock is taken, and the pid file names the run that took it.
    let output = acquire();
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(stdout_of(&output).contains(&format!("took {}", held.display())));
    assert!(
        fs::read_to_string(held.join("pid")).is_ok_and(|pid| !pid.trim().is_empty()),
        "the pid of the run must be recorded"
    );

    // Held by a live process: refused.
    fs::write(held.join("pid"), format!("{}\n", std::process::id())).expect("plant a live pid");
    let output = acquire();
    assert!(!output.status.success(), "a live holder must stop the run");
    assert!(stderr_of(&output).contains("another run of this script holds"));

    // An empty pid file: a run between mkdir and its pid write. Refused.
    fs::write(held.join("pid"), "").expect("empty the pid file");
    let output = acquire();
    assert!(!output.status.success(), "an empty pid file counts as held");

    // Held by a process that has exited: taken over.
    let mut gone = Command::new("true").spawn().expect("spawn a process");
    let gone_pid = gone.id();
    gone.wait().expect("wait for it");
    fs::write(held.join("pid"), format!("{gone_pid}\n")).expect("plant a dead pid");
    let output = acquire();
    assert!(
        output.status.success(),
        "a lock whose run is gone must be taken over: {}",
        stderr_of(&output)
    );
    assert_ne!(
        fs::read_to_string(held.join("pid")).ok(),
        Some(format!("{gone_pid}\n")),
        "the new run's pid must replace the old one"
    );
    let takeover = dir.join("run/volto-deploy.lock.takeover");
    assert!(!takeover.exists(), "a takeover releases its own lock");

    // A stale lock that another run is taking over: refused, and left to that run. Two runs that
    // found the same dead pid could both remove and re-create the directory, and both go on.
    fs::write(held.join("pid"), format!("{gone_pid}\n")).expect("plant a dead pid");
    fs::create_dir(&takeover).expect("plant a takeover in progress");
    let output = acquire();
    assert!(
        !output.status.success(),
        "a takeover in progress must stop a second one: {}",
        stdout_of(&output)
    );
    assert!(
        stderr_of(&output).contains("is taking over"),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(
        fs::read_to_string(held.join("pid")).ok(),
        Some(format!("{gone_pid}\n")),
        "the refused run must leave the lock to the run taking it over"
    );
}

/// The first-install password reaches the bundled installer in its environment and not on its
/// command line.
///
/// An argument sits in `/proc/<pid>/cmdline`, readable by every local user, for the whole installer
/// run.
#[test]
fn the_first_install_password_reaches_the_installer_outside_its_arguments() {
    const SECRET: &str = "argv-canary-d3p|&";
    let host = Host::new("first-install-password", Service::ComesUp);
    host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);

    let output = host.run(&[
        "--allow-unsigned",
        "--tag",
        UNSIGNED_TAG,
        "--username",
        "alice",
        "--password",
        SECRET,
    ]);

    let stderr = stderr_of(&output);
    assert!(output.status.success(), "{stderr}");
    let installer = host.calls("installer");
    assert!(
        installer.ends_with("/volto --username alice\n") && !installer.contains(SECRET),
        "the installer's arguments must not carry the password: {installer:?}"
    );
    assert_eq!(
        host.calls("installer-password"),
        format!("{SECRET}\n"),
        "the installer must get the password in its environment"
    );
}

/// A run that looked the latest release up, the way the timer does, refuses a release older than
/// the installed one before it downloads anything.
///
/// The run is the real one: the stand-in `curl` answers the lookup with an older tag, and the
/// planted binary reports a newer version. Three more hosts show what arms the refusal and what it
/// can order. One whose latest release is newer goes on to the download, so the refusal is what
/// stopped the first. One told `--tag v1.3.5` goes on to the download too, since a rollback named
/// at the host is not refused. One whose latest release is not three numbers is refused before the
/// download, since the refusal cannot order it.
#[test]
fn a_looked_up_release_older_than_the_install_is_refused_before_the_download() {
    let host = Host::new("latest-older", Service::ComesUp);
    host.plant_install();
    host.publish("v1.3.5", Candidate::LoadsTheConfig);
    host.mark_latest("v1.3.5");
    let previous_binary =
        fs::read_to_string(host.bin()).expect("the planted binary must be readable");

    let output = host.run(&[]);

    let stderr = stderr_of(&output);
    assert!(
        !output.status.success(),
        "an older latest release must be refused: {}",
        stdout_of(&output)
    );
    assert!(
        stderr.contains(
            "the latest release is v1.3.5 and this host runs 1.3.6 -- refusing to go back"
        ),
        "the refusal must name both versions: {stderr}"
    );
    assert_eq!(
        host.calls("curl"),
        "https://github.com/example/volto/releases/latest\n",
        "the lookup must be the only request: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(previous_binary),
        "the installed binary must be untouched: {stderr}"
    );
    assert_eq!(
        host.calls("systemctl"),
        "",
        "the service must be left alone"
    );

    let newer = Host::new("latest-newer", Service::ComesUp);
    newer.plant_install();
    newer.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
    newer.mark_latest(UNSIGNED_TAG);

    let output = newer.run(&[]);

    let stderr = stderr_of(&output);
    assert!(
        !stderr.contains("refusing to go back")
            && stderr
                .contains("carries no SHA256SUMS.sig -- refusing to install an unsigned release"),
        "a newer latest release must pass the refusal and reach the download, \
         where the missing signature stops it: {stderr}"
    );
    assert!(
        newer
            .calls("curl")
            .contains("/releases/download/v1.3.7/volto-1.3.7-x86_64-unknown-linux-musl.tar.gz\n"),
        "the run must have downloaded the release: {}",
        newer.calls("curl")
    );

    let named = Host::new("latest-named-rollback", Service::ComesUp);
    named.plant_install();
    named.publish("v1.3.5", Candidate::LoadsTheConfig);

    let output = named.run(&["--tag", "v1.3.5"]);

    let stderr = stderr_of(&output);
    assert!(
        !stderr.contains("refusing to go back")
            && stderr
                .contains("carries no SHA256SUMS.sig -- refusing to install an unsigned release"),
        "a rollback named with --tag must pass the refusal and reach the download: {stderr}"
    );
    assert!(
        named
            .calls("curl")
            .starts_with("https://github.com/example/volto/releases/download/v1.3.5/"),
        "the named rollback must be downloaded, with no lookup first: {}",
        named.calls("curl")
    );

    let unordered = Host::new("latest-prerelease", Service::ComesUp);
    unordered.plant_install();
    unordered.mark_latest("v1.3.8-rc1");

    let output = unordered.run(&[]);

    let stderr = stderr_of(&output);
    assert!(
        !output.status.success()
            && stderr.contains("the latest release is tagged v1.3.8-rc1, which is not vX.Y.Z"),
        "a latest release the refusal cannot order must not be installed: {stderr}"
    );
    assert_eq!(
        unordered.calls("curl"),
        "https://github.com/example/volto/releases/latest\n",
        "the lookup must be the only request: {stderr}"
    );
}

/// A run the network did not answer ends with status 75, which the timer's service runs again, and
/// it ends before the binary, the config or the units have changed.
///
/// The timer runs once a day, so a host whose network is down at that minute would otherwise wait a
/// day for the release. Two hosts show the two places: one whose latest-release lookup gets no
/// answer, and one told `--tag` whose archive download gets none. A third shows that a refusal is
/// not such a run: the older latest release ends with status 1, which the service does not run
/// again.
#[test]
fn a_run_the_network_did_not_answer_ends_with_the_status_the_timer_retries() {
    let lookup = Host::new("retry-lookup", Service::ComesUp);
    lookup.plant_install();
    lookup.mark_latest(UNSIGNED_TAG);
    lookup.answer("latest", Answer::Nothing);
    let previous_binary =
        fs::read_to_string(lookup.bin()).expect("the planted binary must be readable");

    let output = lookup.run(&[]);

    let stderr = stderr_of(&output);
    assert_eq!(
        output.status.code(),
        Some(75),
        "a failed lookup must end with the status the timer's service retries: {stderr}"
    );
    assert!(
        stderr.contains("the latest-release lookup at github.com failed"),
        "the run must say which request failed: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(lookup.bin()).ok(),
        Some(previous_binary.clone()),
        "the installed binary must be untouched: {stderr}"
    );
    assert_eq!(
        lookup.calls("systemctl"),
        "",
        "the service must be left alone"
    );

    let download = Host::new("retry-download", Service::ComesUp);
    download.plant_install();
    download.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
    download.answer(UNSIGNED_ARCHIVE, Answer::Nothing);

    let output = download.run(&["--tag", UNSIGNED_TAG]);

    let stderr = stderr_of(&output);
    assert_eq!(
        output.status.code(),
        Some(75),
        "a failed download must end with the status the timer's service retries: {stderr}"
    );
    assert!(
        stderr.contains("download failed: "),
        "the run must name the download: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(download.bin()).ok(),
        Some(previous_binary),
        "the installed binary must be untouched: {stderr}"
    );
    assert_eq!(
        download.calls("systemctl"),
        "",
        "the service must be left alone"
    );

    let refused = Host::new("retry-refusal", Service::ComesUp);
    refused.plant_install();
    refused.mark_latest("v1.3.5");

    let output = refused.run(&[]);

    assert_eq!(
        output.status.code(),
        Some(1),
        "a refusal is not a network failure and must not be retried: {}",
        stderr_of(&output)
    );
}

/// A lookup or a download that the server answered with an error ends with status 75 too, a 404
/// included, before the binary, the config or the units have changed.
///
/// For the lookup, the archive and `SHA256SUMS` the run cannot tell a file that is gone for good
/// from one an outage hides, and the start limit of the timer's service ends the runs either way.
/// Only the signature's 404 has a meaning of its own, which the tests below hold.
#[test]
fn a_lookup_or_download_the_server_refused_ends_with_the_status_the_timer_retries() {
    for (index, (file, code)) in [
        ("latest", 404),
        ("latest", 503),
        (UNSIGNED_ARCHIVE, 404),
        (UNSIGNED_ARCHIVE, 503),
        ("SHA256SUMS", 404),
        ("SHA256SUMS", 429),
    ]
    .into_iter()
    .enumerate()
    {
        let host = Host::new(&format!("retry-answer-{index}"), Service::ComesUp);
        host.plant_install();
        host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
        host.mark_latest(UNSIGNED_TAG);
        host.answer(file, Answer::Status(code));
        let previous_binary =
            fs::read_to_string(host.bin()).expect("the planted binary must be readable");

        let output = if file == "latest" {
            host.run(&[])
        } else {
            host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG])
        };

        let stderr = stderr_of(&output);
        assert_eq!(
            output.status.code(),
            Some(75),
            "{code} for {file} must end with the status the timer's service retries: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(host.bin()).ok(),
            Some(previous_binary),
            "{code} for {file}: the installed binary must be untouched: {stderr}"
        );
        assert_eq!(
            host.calls("systemctl"),
            "",
            "{code} for {file}: the service must be left alone"
        );
    }
}

/// Runs an update on a planted host whose signature download the stand-in server answers with
/// `answer`, and returns the host and the run. With `signed` the release is v1.4.0 with a signature,
/// and the run is a copy of the script that trusts its key. Without it the release is
/// [`UNSIGNED_TAG`] and the run carries `--allow-unsigned`, under which a signature read as missing
/// installs the release unverified.
fn run_with_the_signature_answered(name: &str, signed: bool, answer: Answer) -> (Host, Output) {
    let host = Host::new(name, Service::ComesUp);
    host.plant_install();
    let output = if signed {
        host.publish("v1.4.0", Candidate::LoadsTheConfig);
        let signer = host.sign_release("v1.4.0");
        let script = host.script_trusting(&signer);
        host.answer("SHA256SUMS.sig", answer);
        host.run_command(host.command_running(&script).args(["--tag", "v1.4.0"]))
    } else {
        host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
        host.answer("SHA256SUMS.sig", answer);
        host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG])
    };
    (host, output)
}

/// Whether the binary of `host` is still the one [`Host::plant_install`] planted.
fn holds_the_planted_binary(host: &Host) -> bool {
    fs::read_to_string(host.bin())
        .is_ok_and(|binary| binary.contains(&format!("\"volto {INSTALLED_VERSION}\"")))
}

/// Asserts that `output`, a run on `host` whose signature download failed, ended with status 75,
/// named the download, did not call the release unsigned and changed nothing on the host.
fn assert_retried_and_not_read_as_unsigned(host: &Host, output: &Output, case: &str) {
    let stderr = stderr_of(output);
    assert_eq!(
        output.status.code(),
        Some(75),
        "{case}: the run must end with the status the timer's service retries: {stderr}"
    );
    assert!(
        stderr.contains("download failed: ") && stderr.contains("/SHA256SUMS.sig"),
        "{case}: the run must name the download: {stderr}"
    );
    assert!(
        !stderr.contains("carries no SHA256SUMS.sig") && !stderr.contains("unsigned"),
        "{case}: the release must not be called unsigned: {stderr}"
    );
    assert!(
        holds_the_planted_binary(host),
        "{case}: the installed binary must be untouched: {stderr}"
    );
    for planted in [host.unit(), host.root.join("etc/volto/config.toml")] {
        assert_eq!(
            fs::read_to_string(&planted).ok().as_deref(),
            Some("# planted\n"),
            "{case}: {} must be untouched: {stderr}",
            planted.display()
        );
    }
    assert_eq!(
        host.calls("systemctl"),
        "",
        "{case}: the service must be left alone"
    );
    assert!(
        !host.installed_script().exists(),
        "{case}: no copy of the script may be installed"
    );
}

/// A signature download the network did not answer is not read as a release without a signature.
///
/// It ends with status 75 like every other failed download, so the timer's service runs again, and
/// nothing is installed. Under `--allow-unsigned` too, where reading it as a missing signature would
/// install the release unverified. The stand-in server gives no answer, and curl ends with status 7.
#[test]
fn a_signature_download_the_network_did_not_answer_is_retried_and_not_read_as_unsigned() {
    for signed in [true, false] {
        let (host, output) = run_with_the_signature_answered(
            &format!("retry-signature-none-{signed}"),
            signed,
            Answer::Nothing,
        );
        let case = format!("no answer, signed {signed}");
        assert_retried_and_not_read_as_unsigned(&host, &output, &case);
        assert!(
            stderr_of(&output).contains("no complete answer from the server"),
            "{case}: the run must say that no answer came: {}",
            stderr_of(&output)
        );
    }
}

/// A signature download the server answered with an error other than 404 is not read as a release
/// without a signature either.
///
/// curl with `-f` ends with status 22 after every HTTP answer of 400 or above, and with `--retry`
/// also after a 429 or a 5xx that lasted through the retries. Such an answer says nothing about the
/// release, so the run ends with status 75 and says what the server answered.
#[test]
fn a_signature_download_the_server_answered_with_an_error_is_retried_and_not_read_as_unsigned() {
    for (signed, code) in [(true, 503), (true, 429), (false, 503)] {
        let (host, output) = run_with_the_signature_answered(
            &format!("retry-signature-{code}-{signed}"),
            signed,
            Answer::Status(code),
        );
        let case = format!("HTTP {code}, signed {signed}");
        assert_retried_and_not_read_as_unsigned(&host, &output, &case);
        assert!(
            stderr_of(&output).contains(&format!("the server answered HTTP {code}")),
            "{case}: the run must say what the server answered: {}",
            stderr_of(&output)
        );
    }
}

/// A signature the server answers with 404 is a release without a signature. It is refused with
/// status 1, which the timer's service does not run again, and installed only under
/// `--allow-unsigned`, for a release from before signing.
#[test]
fn a_signature_the_server_says_is_not_there_is_an_unsigned_release() {
    let (absent, output) =
        run_with_the_signature_answered("signature-404", true, Answer::Status(404));

    let stderr = stderr_of(&output);
    assert_eq!(
        output.status.code(),
        Some(1),
        "a release whose signature is not there is refused, not retried: {stderr}"
    );
    assert!(
        stderr.contains("carries no SHA256SUMS.sig -- refusing to install an unsigned release"),
        "the refusal must say why: {stderr}"
    );
    assert!(
        holds_the_planted_binary(&absent),
        "the installed binary must be untouched: {stderr}"
    );

    let (allowed, output) =
        run_with_the_signature_answered("signature-404-allowed", false, Answer::Status(404));

    let stdout = stdout_of(&output);
    assert!(
        output.status.success(),
        "--allow-unsigned must install a release without a signature: {}",
        stderr_of(&output)
    );
    assert!(
        stdout.contains("carries no SHA256SUMS.sig; continuing because --allow-unsigned was given"),
        "the run must say that it installs without a signature: {stdout}"
    );
    assert!(
        fs::read_to_string(allowed.bin()).is_ok_and(|binary| binary.contains("volto 1.3.7")),
        "the release's binary must be installed: {stdout}"
    );
}

/// The timer's service that 2.5.0 and 2.6.0 wrote, which systemd 255 and older refuse.
const REFUSED_TIMER_SERVICE: &str = "[Unit]\nDescription=Deploy or update volto from the latest \
     GitHub release\nStartLimitIntervalSec=3h\nStartLimitBurst=6\n\n[Service]\nType=oneshot\n\
     TimeoutStartSec=15min\nExecStart=/usr/local/sbin/volto-deploy\nRestartForceExitStatus=75\n\
     RestartSec=10min\n";

/// The report names the service's state on one line. `systemctl is-active` prints the state and
/// exits nonzero for every state but active, so a fallback that runs on that status would add a
/// second line.
#[test]
fn the_report_names_an_inactive_service_on_one_line() {
    let host = Host::new("report-inactive", Service::DiesAfterRestart);
    host.plant_install();

    let output = host.run(&["--tag", "v1.3.6"]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(stdout.contains("already deployed and intact"), "{stdout}");
    let report: Vec<&str> = stdout
        .lines()
        .skip_while(|line| *line != "==> done")
        .collect();
    assert!(
        report.contains(&"service: volto is failed") && !report.contains(&"unknown"),
        "{stdout}"
    );
}

/// A run with nothing new to install replaces a timer service that systemd refused, and says so.
///
/// On systemd 255 and older the timer cannot start the service 2.5.0 and 2.6.0 wrote, so the one
/// repair is a run by hand, and on most hosts that run has no release to install. The stand-in
/// `systemctl` answers `bad-setting` for that text, as systemd 255 does, and `loaded` for the text
/// the run writes in its place.
#[test]
fn a_run_with_nothing_to_install_replaces_a_refused_timer_service() {
    let host = Host::new("refused-timer", Service::ComesUp);
    host.plant_install();
    let units = host.root.join("etc/systemd/system");
    fs::write(units.join("volto-deploy.service"), REFUSED_TIMER_SERVICE)
        .expect("the refused timer service must be writable");
    fs::write(units.join("volto-deploy.timer"), "[Unit]\n").expect("the timer must be writable");

    let output = host.run(&["--tag", "v1.3.6"]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        stdout.contains("already deployed and intact"),
        "the run must be the one with nothing to install: {stdout}"
    );
    assert!(
        stdout.contains(
            "replaced volto-deploy.service, which systemd had refused (LoadState=bad-setting)"
        ),
        "the run must say that it replaced a refused unit: {stdout}"
    );
    let written = fs::read_to_string(units.join("volto-deploy.service")).unwrap_or_default();
    assert!(
        !written.contains("Type=oneshot") && written.contains("RestartForceExitStatus="),
        "the run must write the service that systemd 255 loads: {written}"
    );
    assert!(stdout.contains("==> done"), "{stdout}");

    // The next run finds the unit loaded and says nothing about it.
    let again = host.run(&["--tag", "v1.3.6"]);
    let stdout = stdout_of(&again);
    assert!(again.status.success(), "{}", stderr_of(&again));
    assert!(!stdout.contains("which systemd had refused"), "{stdout}");
}

/// A run whose timer units systemd does not load fails, and keeps the release it installed.
///
/// The run of 2.5.0 and 2.6.0 on systemd 255 printed `==> done` over a timer that could not start
/// its service. A fault in the timer's text is no fault of the release, so the binary and the
/// unit stay, the service is not restarted again, and the timer is not enabled.
#[test]
fn timer_units_that_do_not_load_fail_the_run_and_keep_the_release() {
    let host = Host::new("timer-not-loaded", Service::ComesUp);
    host.plant_install();
    let candidate = host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
    host.set_load_state("bad-setting");

    let output = host.run(&["--allow-unsigned", "--tag", UNSIGNED_TAG, "--enable-timer"]);

    let (stdout, stderr) = (stdout_of(&output), stderr_of(&output));
    assert_eq!(output.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("systemd does not load volto-deploy.service (LoadState=bad-setting)"),
        "the failure must name the unit and its state: {stderr}"
    );
    assert!(!stdout.contains("==> done"), "{stdout}");
    assert_eq!(
        fs::read_to_string(host.bin()).ok(),
        Some(candidate),
        "the release's binary must stay installed: {stderr}"
    );
    assert_eq!(
        host.calls("systemctl"),
        "daemon-reload\nrestart volto\nis-active --quiet volto\ndaemon-reload\n",
        "the update must not be rolled back and the timer must not be enabled: {stderr}"
    );
}
