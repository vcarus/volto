//! `--help`, `--check-config` and `--diagnostics`: what the binary reports and how it exits.

use super::*;

/// The capability probe `script/deploy.sh` uses to tell a binary that can check a configuration
/// from one that predates the flag.
///
/// It reads `--help` rather than trying the flag and interpreting the failure, so this string is a
/// contract between the two files: rename the flag and the deploy script silently falls back to the
/// advisory it had before, on every host, without a test failing anywhere else.
///
/// The same `--help` is written for an operator: a doc comment's later paragraphs are part of the
/// long help clap prints, so none of them may be about clap.
#[test]
fn the_help_advertises_the_probed_flag_and_says_nothing_about_how_it_is_built() {
    let output = run(&["--help"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    let usage = stdout_of(&output);
    assert!(
        usage.contains("--check-config"),
        "deploy.sh detects the flag by name in --help: {usage}"
    );
    for word in ["clap", "conflicts_with"] {
        assert!(!usage.contains(word), "--help names {word}: {usage}");
    }
}

/// The everyday answer: the file loads, one line says so, nothing is started.
///
/// The port in the file is one this test is already holding, which is what makes "nothing is
/// started" an assertion rather than a claim -- a run that bound the listener would fail with the
/// address in use. The directory is checked afterwards for good measure: a check that writes is not
/// a check.
#[test]
fn a_configuration_that_loads_is_reported_without_binding_anything() {
    let dir = config_dir("valid");

    // Held for the duration of the run, so the address really is taken.
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").expect("an ephemeral port must be free");
    let listen = taken
        .local_addr()
        .expect("the bound address must be readable");

    let path = write_config(&dir, &listen.to_string(), "");
    let output = run(&["--check-config", "--config", path.to_str().unwrap()]);

    assert!(
        output.status.success(),
        "a valid configuration must be accepted: {}",
        stderr_of(&output)
    );
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains(&format!("{}", path.display())),
        "the confirmation must name the file it read: {stdout}"
    );
    assert_eq!(
        stdout.lines().count(),
        1,
        "success is one line, not a report: {stdout}"
    );

    let mut left_behind: Vec<String> = fs::read_dir(&dir)
        .expect("the directory must still be readable")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    left_behind.sort();
    assert_eq!(
        left_behind,
        ["cert.pem", "config.toml", "key.pem"],
        "the check must not write anything"
    );
}

/// The rollback case, which is the reason the flag exists.
///
/// A key from a later release is refused whole, and the refusal has to carry the one thing the
/// operator can act on, the position.
///
/// The password sits three lines above the offending key, and the parser's message names neither
/// line's contents, so the assertion on the secret here cannot fail on its own. The redaction is
/// tested where the error is on the credential line itself, by
/// `a_malformed_credential_line_is_refused_without_the_secret`.
#[test]
fn a_key_from_the_future_is_refused_with_its_position_and_no_secret() {
    let dir = config_dir("future-key");
    let path = write_config(
        &dir,
        "127.0.0.1:4433",
        "\n[limits]\na_key_a_later_release_added = 2\n",
    );

    let output = run(&["--check-config", "--config", path.to_str().unwrap()]);

    assert_eq!(
        output.status.code(),
        Some(1),
        "a configuration this binary cannot load must exit 1, and only clap's own \
         usage errors may exit 2: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("unknown field"),
        "the refusal must say what kind of mistake it is: {stderr}"
    );
    // Computed from the file rather than written down, so the assertion stays exact when the
    // fixture above grows a line.
    let offending = fs::read_to_string(&path)
        .expect("the config must be readable")
        .lines()
        .position(|line| line.starts_with("a_key_a_later_release_added"))
        .expect("the fixture must contain the offending key")
        + 1;
    assert!(
        stderr.contains(&format!("at line {offending},")),
        "the position is the operator's only thread back to the key, since the \
         name itself is redacted: {stderr}"
    );
    assert!(
        !stderr.contains(SECRET) && !stdout_of(&output).contains(SECRET),
        "a configuration error must never echo a credential: {stderr}"
    );
}

/// A parse error on the line that holds the password is reported without the password.
///
/// The `users` entry is a string where a table belongs, so the error is on the credential line. The
/// `toml` crate's own rendering of that error prints the line, and serde's message quotes the value
/// it refused, so either route would put [`SECRET`] on stderr and into the journal on every
/// restart.
#[test]
fn a_malformed_credential_line_is_refused_without_the_secret() {
    let dir = config_dir("malformed-credential");
    let path = dir.join("config.toml");
    write_private(
        &path,
        &format!(
            "{}\n[auth]\nusers = [\"user1:{SECRET}\"]\n",
            server_section(
                &dir.join("cert.pem"),
                &dir.join("key.pem"),
                "127.0.0.1:4433"
            ),
        ),
    );

    let output = run(&["--check-config", "--config", path.to_str().unwrap()]);

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    let credential_line = fs::read_to_string(&path)
        .expect("the config must be readable")
        .lines()
        .position(|line| line.starts_with("users = "))
        .expect("the fixture must contain the users line")
        + 1;
    assert!(
        stderr.contains(&format!("at line {credential_line},")),
        "the error must be the one on the credential line: {stderr}"
    );
    assert!(
        !stderr.contains(SECRET) && !stdout_of(&output).contains(SECRET),
        "a configuration error must never echo a credential: {stderr}"
    );
}

/// The check has to be the same judgement the service makes, or it is worth nothing: a file it
/// accepts must start, and a file it refuses must not.
///
/// The refusal direction is the one a test can take all the way, since it costs no socket: the
/// configuration is loaded before anything is bound, so the process is gone by the time a listener
/// would exist. The acceptance direction is covered by every other integration test in this tree,
/// which builds its server through the same `Config::load`.
///
/// If startup ever accepted the file, the server would run until killed, so the start is bounded by
/// a timeout. The file listens on a port this test holds, so such a server fails to bind and says
/// something other than the check.
#[test]
fn the_check_refuses_exactly_what_the_server_refuses_to_start_on() {
    let dir = config_dir("agreement");

    // Held for the duration of the run, so a server that got as far as binding could not.
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").expect("an ephemeral port must be free");
    let listen = taken
        .local_addr()
        .expect("the bound address must be readable");

    let path = write_config(
        &dir,
        &listen.to_string(),
        "\n[limits]\na_key_a_later_release_added = 2\n",
    );
    let path = path.to_str().unwrap();

    let checked = run(&["--check-config", "--config", path]);
    let started = run_expecting_exit_in(&["--config", path], &[], Duration::from_secs(20));

    // The verdict is the same and the status is each command's own: the check refuses with 1, and a
    // start refused by the file exits with 78, the status the unit does not restart after.
    assert_eq!(
        (checked.status.code(), started.status.code()),
        (Some(1), Some(78)),
        "the check and the startup must agree on the verdict"
    );
    assert_eq!(
        stderr_of(&checked),
        stderr_of(&started),
        "and on the reason, word for word"
    );
}

/// Validation, not only parsing: a key this binary knows can still hold a value it refuses, and
/// that failure is a startup failure like any other.
#[test]
fn a_value_out_of_range_is_refused_by_the_name_of_its_key() {
    let dir = config_dir("out-of-range");
    let path = write_config(&dir, "127.0.0.1:4433", "\n[limits]\nmax_streams_bidi = 0\n");

    let output = run(&["--check-config", "--config", path.to_str().unwrap()]);

    assert_eq!(output.status.code(), Some(1), "{}", stdout_of(&output));
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("limits.max_streams_bidi"),
        "a range failure must name the key: {stderr}"
    );
}

/// A file that is not there is a failure of the same kind, not a panic.
#[test]
fn a_missing_file_is_refused_by_name() {
    let dir = config_dir("missing");
    let path = dir.join("nowhere.toml");

    let output = run(&["--check-config", "--config", path.to_str().unwrap()]);

    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains(&format!("failed to read config file {}", path.display())),
        "the refusal must name the file it could not read: {stderr}"
    );
}

/// The reason a start failed reaches the journal at priority err.
///
/// journald files a line without a `<N>` prefix at the unit's `SyslogLevel=`, which is info, so
/// `journalctl -p warning` would show systemd's exit lines and not the cause. Two failures are run:
/// a missing file, which fails before any subscriber exists, and a certificate that does not parse,
/// which fails in `Server::bind` after the subscriber is installed. Outside the journal the output
/// is what the standard library prints for an error returned from `main`.
#[test]
fn a_failed_start_is_filed_as_an_error_in_the_journal() {
    let dir = config_dir("journal-priority");
    // The planted certificate is not one, so this file loads and fails to bind.
    let unparseable = write_config(&dir, "127.0.0.1:0", "");
    let missing = dir.join("nowhere.toml");

    // A file that could not be read exits 1 and one that was refused 78; `exit_statuses` in
    // `serving` gives the reason.
    for (case, path, status) in [
        ("missing file", &missing, 1),
        ("certificate that does not parse", &unparseable, 78),
    ] {
        let args = ["--config", path.to_str().unwrap()];

        let journal = run_expecting_exit_in(
            &args,
            &[("JOURNAL_STREAM", "8:12345")],
            Duration::from_secs(20),
        );
        let stderr = stderr_of(&journal);
        assert_eq!(journal.status.code(), Some(status), "{case}: {stderr}");
        assert!(
            stderr.contains("Error: "),
            "{case}: the reason must still be there: {stderr}"
        );
        for line in stderr.lines() {
            assert!(
                line.starts_with("<3>"),
                "{case}: every line of the reason must be filed at err, or \
                 `journalctl -p warning` does not show it: {line:?} in\n{stderr}"
            );
        }

        let plain = run_expecting_exit_in(&args, &[], Duration::from_secs(20));
        let stderr = stderr_of(&plain);
        assert_eq!(plain.status.code(), Some(status), "{case}: {stderr}");
        assert!(
            stderr.starts_with("Error: ") && !stderr.lines().any(|line| line.starts_with('<')),
            "{case}: a terminal must see no priority prefix: {stderr}"
        );
    }
}

/// A log filter that would turn this server's own lines off stops the start, from the environment
/// as from the file, so the startup warnings (the open-proxy warning among them) cannot be switched
/// off without an error.
///
/// The planted certificate does not parse, so a start that gets past the log filter fails later, in
/// `Server::bind`, for a reason that does not name `RUST_LOG`. That is what tells the refusal from
/// a start that went on.
#[test]
fn a_log_filter_that_silences_the_server_stops_the_start() {
    let dir = config_dir("silenced-log");
    let path = write_config(&dir, "127.0.0.1:0", "");
    let args = ["--config", path.to_str().unwrap()];
    let limit = Duration::from_secs(20);

    for value in ["off", "OFF", "0", "volto=off", "quinn=off"] {
        let journal = [("RUST_LOG", value), ("JOURNAL_STREAM", "8:12345")];
        let output = run_expecting_exit_in(&args, &journal, limit);
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "RUST_LOG={value}: {stderr}");
        for needle in ["RUST_LOG", &format!("{value:?}"), "\"info\""] {
            assert!(
                stderr.contains(needle),
                "RUST_LOG={value}: the refusal must name the variable, the value and \
                 the accepted values ({needle}): {stderr}"
            );
        }
        assert!(
            stderr.lines().all(|line| line.starts_with("<3>")),
            "RUST_LOG={value}: the refusal is a start failure, filed at err: {stderr}"
        );
    }

    // Another crate turned off beside a level is legal: the start goes on and fails at the
    // certificate, which is a file refused. The refusal of `RUST_LOG` above is not one: the
    // variable belongs to the environment, so it keeps status 1.
    let output = run_expecting_exit_in(&args, &[("RUST_LOG", "info,quinn=off")], limit);
    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(78), "{stderr}");
    assert!(
        !stderr.contains("RUST_LOG"),
        "info,quinn=off must be applied, not refused: {stderr}"
    );

    // The same rule for the key, which `--check-config` reports.
    let dir = config_dir("silenced-level");
    let path = write_config(&dir, "127.0.0.1:0", "\n[log]\nlevel = \"volto=off\"\n");
    let output = run(&["--check-config", "--config", path.to_str().unwrap()]);
    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    for needle in ["log.level", "\"volto=off\"", "\"info\""] {
        assert!(stderr.contains(needle), "{needle}: {stderr}");
    }
}

/// `--check-config` judges `RUST_LOG` when it is set, by the function startup installs the filter
/// with, so a value that would stop the start fails the check with startup's message (F3-M2).
/// `script/deploy.sh` runs the check with the service unit's `RUST_LOG` to see exactly this.
///
/// A value startup would ignore in favour of `log.level` is a warning and leaves the status alone,
/// as it leaves the start alone.
#[test]
fn the_check_judges_rust_log_by_the_rule_startup_applies() {
    let dir = config_dir("check-rust-log");
    let path = write_config(&dir, "127.0.0.1:0", "");
    let args = ["--check-config", "--config", path.to_str().unwrap()];

    for value in ["quinn=debug", "off", " volto=off"] {
        let output = run_in(&args, &[("RUST_LOG", value)]);
        let stderr = stderr_of(&output);
        assert_eq!(
            output.status.code(),
            Some(1),
            "RUST_LOG={value:?}: {stderr}"
        );
        for needle in ["RUST_LOG", &format!("{:?}", value.trim()), "\"info\""] {
            assert!(
                stderr.contains(needle),
                "RUST_LOG={value:?}: the refusal must be startup's ({needle}): {stderr}"
            );
        }
        assert!(
            stdout_of(&output).is_empty(),
            "RUST_LOG={value:?}: a refused check reports no success"
        );
    }

    for value in ["info,quinn=debug", "volto=debug", " info"] {
        let output = run_in(&args, &[("RUST_LOG", value)]);
        assert!(
            output.status.success(),
            "RUST_LOG={value:?} must pass the check: {}",
            stderr_of(&output)
        );
        assert!(
            !stderr_of(&output).contains("RUST_LOG"),
            "RUST_LOG={value:?} applies, so nothing is said about it: {}",
            stderr_of(&output)
        );
    }

    let output = run_in(&args, &[("RUST_LOG", "warning")]);
    let stderr = stderr_of(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("warning: RUST_LOG would be ignored at startup"),
        "a RUST_LOG startup ignores is reported as a warning: {stderr}"
    );
}

/// A legal configuration that deserves a word still passes.
///
/// The warnings are the ones `Config::warnings` already produces at startup; what this pins is that
/// they go to stderr and leave the exit status alone. A check that failed on "authentication is
/// off" would refuse to deploy a configuration the service runs quite happily, and one that
/// swallowed the warning would be a quieter place to hide it than the journal.
#[test]
fn a_warning_is_reported_without_failing_the_check() {
    let dir = config_dir("warned");
    let path = dir.join("config.toml");
    write_private(
        &path,
        &server_section(
            &dir.join("cert.pem"),
            &dir.join("key.pem"),
            "127.0.0.1:4433",
        ),
    );

    let output = run(&["--check-config", "--config", path.to_str().unwrap()]);

    assert!(
        output.status.success(),
        "a warning is not a failure: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("authentication is DISABLED"),
        "an empty user list must still be said out loud: {stderr}"
    );
}

/// A configuration file every local user can read is reported by the check, without failing it; the
/// group-readable mode an install gives it is not.
#[test]
fn a_file_readable_by_others_is_reported_by_the_check() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = config_dir("world-readable");
    let path = write_config(&dir, "127.0.0.1:4433", "");
    for (mode, warns) in [(0o644, true), (0o640, false)] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("set the mode");
        let output = run(&["--check-config", "--config", path.to_str().unwrap()]);
        let stderr = stderr_of(&output);
        assert!(output.status.success(), "{mode:o}: {stderr}");
        assert_eq!(
            stderr.contains(&format!("chmod o-r {}", path.display())),
            warns,
            "{mode:o}: {stderr}"
        );
    }
}

/// The support bundle prints what an issue needs and not what it must not carry.
///
/// The password is the assertion that matters. `--diagnostics` prints the whole parsed
/// configuration, which is exactly the shape that leaks a secret if the redaction is not reached,
/// and the operator this flag is written for is being asked to paste the output somewhere public.
/// [`SECRET`] is distinctive enough that finding it anywhere in either stream is proof, and the run
/// is over a port this test already holds, so a bundle that bound the listener would fail with the
/// address in use rather than pass quietly.
#[test]
fn the_support_bundle_names_the_version_and_redacts_the_password() {
    let dir = config_dir("diagnostics");

    // Held for the duration of the run: nothing here may bind anything.
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").expect("an ephemeral port must be free");
    let listen = taken
        .local_addr()
        .expect("the bound address must be readable");

    let path = write_config(&dir, &listen.to_string(), "");
    let output = run(&["--diagnostics", "--config", path.to_str().unwrap()]);

    assert!(
        output.status.success(),
        "a support bundle over a loadable file must exit 0: {}",
        stderr_of(&output)
    );

    let stdout = stdout_of(&output);
    assert!(
        !stdout.contains(SECRET),
        "the password must not reach the bundle an operator pastes into an \
         issue: {stdout}"
    );
    assert!(
        !stderr_of(&output).contains(SECRET),
        "nor the other stream: {}",
        stderr_of(&output)
    );
    assert!(
        stdout.contains("<redacted>"),
        "and the field has to still be there, so a reader can see there was one: \
         {stdout}"
    );

    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "a bundle that does not say which binary produced it answers nothing: \
         {stdout}"
    );
    assert!(
        stdout.contains(&format!("{}", path.display())),
        "nor one that does not name the file it read: {stdout}"
    );
    for section in [
        "[limits]",
        "[security]",
        "[warnings]",
        "[file descriptors]",
        "[udp socket buffers]",
        "[operating system]",
        "stream_receive_window_bytes = 2097152",
        "masked_stream_receive_window_bytes = -",
    ] {
        assert!(
            stdout.contains(section),
            "the bundle must carry the {section} section: {stdout}"
        );
    }

    // The descriptor limits are read with `getrlimit` on the process running the command, which
    // from an SSH shell is that shell and not the service.
    assert!(
        stdout.contains("not the service's"),
        "the bundle must say whose descriptor limits those two lines are: {stdout}"
    );
    assert!(
        stdout.contains("/proc/<MainPID>/limits"),
        "and name where the service's own figures are: {stdout}"
    );
}

/// The bundle's operating system line is the three words `uname -srm` prints, read without a
/// `uname` program: a minimal container has none on its `PATH`, and the run below has an empty one.
/// The words it is compared with come from the `uname` on the test's own `PATH`, so the test needs
/// one there.
#[test]
fn the_support_bundle_reads_the_kernel_without_a_uname_program() {
    let dir = config_dir("diagnostics-uname");
    let path = write_config(&dir, "127.0.0.1:4433", "");
    let output = Command::new(real_binary())
        .env_remove("JOURNAL_STREAM")
        .env_remove("RUST_LOG")
        .env("PATH", "")
        .args(["--diagnostics", "--config", path.to_str().unwrap()])
        .output()
        .expect("the volto binary must be runnable");
    assert!(output.status.success(), "{}", stderr_of(&output));

    let stdout = stdout_of(&output);
    let line = stdout
        .lines()
        .skip_while(|line| *line != "[operating system]")
        .nth(1)
        .unwrap_or_else(|| panic!("no operating system line: {stdout}"));
    let uname = Command::new("uname")
        .args(["-s", "-r", "-m"])
        .output()
        .expect("the test host has uname");
    assert_eq!(line, String::from_utf8_lossy(&uname.stdout).trim());
}

/// A support bundle whose reader stops after the first line, as `volto --diagnostics | head -n 1`
/// does, ends without a panic.
///
/// Whether the bundle is still being written when the reader goes depends on timing, so this case
/// can pass on a binary that panics. The test after it closes the pipe before the first write,
/// which does not depend on timing.
#[test]
fn a_bundle_whose_reader_stops_early_ends_without_a_panic() {
    use std::io::{BufRead as _, BufReader};

    let dir = config_dir("diagnostics-head");
    let path = write_config(&dir, "127.0.0.1:4433", "");
    let mut child = Command::new(real_binary())
        .env_remove("JOURNAL_STREAM")
        .env_remove("RUST_LOG")
        .args(["--diagnostics", "--config", path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the volto binary must be runnable");
    let mut first = String::new();
    BufReader::new(child.stdout.take().expect("stdout is piped"))
        .read_line(&mut first)
        .expect("the first line must be readable");
    assert!(first.contains("diagnostics"), "{first:?}");

    let output = child
        .wait_with_output()
        .expect("the child must be waitable");
    assert_ne!(output.status.code(), Some(101), "{}", stderr_of(&output));
    assert!(
        !stderr_of(&output).contains("panicked"),
        "{}",
        stderr_of(&output)
    );
}

/// Runs the binary with one of its output streams a pipe whose reading end is already closed, so
/// every write to it fails with a broken pipe, and the other stream captured.
fn run_with_a_closed(stream: &str, args: &[&str]) -> Output {
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let mut command = Command::new(real_binary());
    command
        .env_remove("JOURNAL_STREAM")
        .env_remove("RUST_LOG")
        .args(args);
    match stream {
        "stdout" => command.stdout(writer).stderr(Stdio::piped()),
        "stderr" => command.stdout(Stdio::piped()).stderr(writer),
        _ => unreachable!("{stream}"),
    };
    command
        .spawn()
        .expect("the volto binary must be runnable")
        .wait_with_output()
        .expect("the child must be waitable")
}

/// A reporting command whose reader has gone stops with its normal status and without a panic, and
/// a failed start exits 1 whatever stderr is.
///
/// `println!` and `eprint!` panic when the write fails, and a Rust binary ignores `SIGPIPE`, so a
/// closed pipe is a failed write and not a signal.
#[test]
fn the_reports_end_without_a_panic_when_their_reader_has_gone() {
    let dir = config_dir("reader-gone");
    let path = write_config(&dir, "127.0.0.1:4433", "");
    let path = path.to_str().unwrap();
    let key = dir.join("ech.pem");
    assert!(keygen(&key).status.success());
    let fresh = dir.join("ech-fresh.pem");
    let ml_dsa_cert = dir.join("ml-dsa-cert.pem");
    let ml_dsa_key = dir.join("ml-dsa-key.pem");

    for args in [
        &["--diagnostics", "--config", path][..],
        &["--check-config", "--config", path],
        &["ech-config", key.to_str().unwrap()],
        &[
            "ech-keygen",
            "--public-name",
            "public.example",
            "--out",
            fresh.to_str().unwrap(),
        ],
        &[
            "ml-dsa-keygen",
            "--name",
            "volto.internal",
            "--cert",
            ml_dsa_cert.to_str().unwrap(),
            "--key",
            ml_dsa_key.to_str().unwrap(),
        ],
    ] {
        let output = run_with_a_closed("stdout", args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?}: {}",
            stderr_of(&output)
        );
        assert!(
            !stderr_of(&output).contains("panicked"),
            "{args:?}: {}",
            stderr_of(&output)
        );
    }

    // The check writes its warnings to stderr, and `ech-keygen` the file it wrote. Neither is the
    // command's answer, so neither changes the status.
    let warned_dir = config_dir("reader-gone-warned");
    let warned = write_config(
        &warned_dir,
        "127.0.0.1:4433",
        "[security]\nallow_private_networks = true\n",
    );
    let other = dir.join("ech-other.pem");
    let ml_dsa_cert_err = dir.join("ml-dsa-cert-err.pem");
    let ml_dsa_key_err = dir.join("ml-dsa-key-err.pem");
    for args in [
        &["--check-config", "--config", warned.to_str().unwrap()][..],
        &[
            "ech-keygen",
            "--public-name",
            "public.example",
            "--out",
            other.to_str().unwrap(),
        ],
        &[
            "ml-dsa-keygen",
            "--name",
            "volto.internal",
            "--cert",
            ml_dsa_cert_err.to_str().unwrap(),
            "--key",
            ml_dsa_key_err.to_str().unwrap(),
        ],
    ] {
        let output = run_with_a_closed("stderr", args);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
    }

    let missing = dir.join("nowhere.toml");
    let output = run_with_a_closed("stderr", &["--config", missing.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

/// The two flags answer different questions, so a command line naming both is refused rather than
/// resolved by a precedence nobody would remember.
#[test]
fn the_two_reporting_flags_refuse_to_be_combined() {
    let dir = config_dir("both-flags");
    let path = write_config(&dir, "127.0.0.1:4433", "");

    let output = run(&[
        "--check-config",
        "--diagnostics",
        "--config",
        path.to_str().unwrap(),
    ]);

    assert_eq!(
        output.status.code(),
        Some(2),
        "clap reports a usage error with its own status: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("--check-config") && stderr.contains("--diagnostics"),
        "and it has to name both flags, so the operator knows which to drop: \
         {stderr}"
    );
}

/// The distinction `script/deploy.sh` must never blur.
///
/// An argument the binary does not know is clap's failure, reported in clap's words and with clap's
/// exit status; a key the binary does not know is ours, reported in the parser's words with exit 1.
/// An older volto meeting `--check-config` produces the first, and reading it as the second would
/// abandon a perfectly good rollback for a configuration error that does not exist.
#[test]
fn an_unknown_argument_fails_differently_from_an_unknown_key() {
    let dir = config_dir("unknown-argument");
    let path = write_config(&dir, "127.0.0.1:4433", "");

    let output = run(&[
        "--config",
        path.to_str().unwrap(),
        "--definitely-not-a-flag",
    ]);

    assert_eq!(
        output.status.code(),
        Some(2),
        "clap reports a usage error with its own status: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("unexpected argument"),
        "and in its own words: {stderr}"
    );
    assert!(
        !stderr.contains("config file"),
        "which must not read like a configuration failure: {stderr}"
    );
}

/// `--diagnostics` inspects real ECDSA + ML-DSA-44 + ECH + obfuscation configurations statically,
/// redacts every secret, reports derived budgets, and stays exit 0 even when `RUST_LOG` is invalid.
#[test]
fn the_support_bundle_inspects_real_tls_ech_budgets_and_rust_log() {
    let dir = scratch_tree("cli", "diagnostics-rich", &[]);
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let ml_dsa_cert = dir.join("ml-dsa-cert.pem");
    let ml_dsa_key = dir.join("ml-dsa-key.pem");
    let ech_path = dir.join("ech.pem");

    let mut params =
        rcgen::CertificateParams::new(vec!["proxy.example".to_owned()]).expect("params");
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2030, 1, 1);
    let ecdsa_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("ecdsa");
    let ecdsa_cert = params.self_signed(&ecdsa_key).expect("self-signed");
    write_private(&cert_path, &ecdsa_cert.pem());
    write_private(&key_path, &ecdsa_key.serialize_pem());

    let ml_out = run(&[
        "ml-dsa-keygen",
        "--name",
        "proxy.example",
        "--algorithm",
        "ml-dsa-44",
        "--cert",
        ml_dsa_cert.to_str().unwrap(),
        "--key",
        ml_dsa_key.to_str().unwrap(),
    ]);
    assert!(ml_out.status.success(), "{}", stderr_of(&ml_out));
    let ml_fingerprint = stdout_of(&ml_out).trim().to_owned();

    let ech_out = keygen(&ech_path);
    assert!(ech_out.status.success(), "{}", stderr_of(&ech_out));

    // 32-byte test obfuscation key encoded in standard base64.
    let obfs_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let config_path = dir.join("config.toml");
    write_private(
        &config_path,
        &format!(
            "[server]\n\
             listen = \"127.0.0.1:4433\"\n\
             cert = \"{cert}\"\n\
             key = \"{key}\"\n\
             ml_dsa_cert = \"{ml_cert}\"\n\
             ml_dsa_key = \"{ml_key}\"\n\
             ech_key = \"{ech}\"\n\
             obfuscation_key = \"{obfs}\"\n\
             \n\
             [auth]\n\
             users = [{{ username = \"alice\", password = \"{SECRET}\" }}]\n\
             \n\
             [security]\n\
             expected_sni = [\"proxy.example\"]\n",
            cert = cert_path.display(),
            key = key_path.display(),
            ml_cert = ml_dsa_cert.display(),
            ml_key = ml_dsa_key.display(),
            ech = ech_path.display(),
            obfs = obfs_b64,
        ),
    );

    let output = run(&["--diagnostics", "--config", config_path.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);

    assert!(!stdout.contains(SECRET), "password leaked:\n{stdout}");
    assert!(
        !stdout.contains(obfs_b64),
        "obfuscation key leaked:\n{stdout}"
    );
    for needle in [
        "ObfuscationKey(<redacted>)",
        "rust_log = unset",
        "[tls identity]",
        "chain_len = 1",
        "leaf_algorithm = ECDSA P-384",
        "not_before = 2025-01-01T00:00:00Z",
        "not_after = 2030-01-01T00:00:00Z",
        "window_ordered = true",
        "expected_sni_coverage = covered",
        "key_match = matched",
        &format!("ml_dsa_leaf_sha256 = {ml_fingerprint}"),
        "ml_dsa_leaf_algorithm = ML-DSA-44",
        "ml_dsa_key_match = matched",
        "[ech]",
        "ech_key = config_id=",
        "public_name=public.example",
        "ech_previous_key = none",
        "[derived budgets]",
        "fd_budget = ",
        "stream_receive_window_bytes = 2097152",
        "masked_stream_receive_window_bytes = 8388608",
    ] {
        assert!(
            stdout.contains(needle),
            "missing {needle:?} in diagnostics output:\n{stdout}"
        );
    }

    // Even a `RUST_LOG` that would stop startup leaves `--diagnostics` exiting 0 and reports the
    // refusal under `[log]` and `[warnings]`.
    let invalid = run_in(
        &["--diagnostics", "--config", config_path.to_str().unwrap()],
        &[("RUST_LOG", "off")],
    );
    assert!(invalid.status.success(), "{}", stderr_of(&invalid));
    let invalid_stdout = stdout_of(&invalid);
    assert!(
        invalid_stdout.contains("rust_log = invalid ("),
        "{invalid_stdout}"
    );
    assert!(
        invalid_stdout.contains("RUST_LOG would refuse startup:"),
        "{invalid_stdout}"
    );
}

/// A private key that does not match `server.cert` is reported as `key_match = mismatched` while
/// `--diagnostics` still exits 0, and `--check-config` warns on stderr naming both keys.
#[test]
fn the_support_bundle_reports_a_mismatched_key_without_failing() {
    let dir = scratch_tree("cli", "diagnostics-mismatch", &[]);
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");

    let key_a = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key a");
    let cert_a = rcgen::CertificateParams::new(vec!["proxy.example".to_owned()])
        .expect("params")
        .self_signed(&key_a)
        .expect("cert a");
    let key_b = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key b");

    write_private(&cert_path, &cert_a.pem());
    write_private(&key_path, &key_b.serialize_pem());

    let config_path = write_config(&dir, "127.0.0.1:4433", "");
    let output = run(&["--diagnostics", "--config", config_path.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("key_match = mismatched ("),
        "expected mismatched key diagnostic:\n{stdout}"
    );
    assert!(
        stdout.contains("server.cert") && stdout.contains("does not match"),
        "expected mismatched key warning in bundle:\n{stdout}"
    );

    let checked = run(&["--check-config", "--config", config_path.to_str().unwrap()]);
    assert!(checked.status.success(), "{}", stderr_of(&checked));
    let stderr = stderr_of(&checked);
    assert!(
        stderr.contains("warning:")
            && stderr.contains("server.cert")
            && stderr.contains("server.key")
            && stderr.contains("does not match"),
        "expected mismatched key warning from --check-config:\n{stderr}"
    );
}
