//! Where the password goes: never onto a command line, and printed only on a terminal. Also the
//! rule that every tool is called by its name.

use super::*;

/// The password never appears on the argument vector of a program the installer runs.
///
/// `/proc/<pid>/cmdline` is readable by every local user. Both runs here, `--print-config` and a
/// first install, have the recorders' directory as their whole `PATH`, and every tool they run is
/// recorded. A tool with no recorder is not found and is named in `missing`, which fails the test,
/// so a new tool cannot take the password unseen. A tool called by its absolute path is out of a
/// recorder's reach; `the_installer_calls_no_tool_by_its_path` holds the script to the calls that
/// must be made that way.
#[test]
fn the_password_is_on_no_command_line_the_installer_runs() {
    const SECRET: &str = "argv-canary-4f1e9";
    let root = host_root("argv");
    let stubs = plant_root_stubs(&root, 0, "active");
    // An active firewall, so the run takes the branch that opens the port.
    write_shared_executable(
        &stubs.join("ufw"),
        "#!/bin/sh\n[ \"$1\" = status ] && echo 'Status: active'\nexit 0\n",
    );
    let planted: Vec<&str> = INSTALLER_TOOLS
        .iter()
        .chain(LOOKED_UP_ONLY)
        .copied()
        .collect();
    let recorders = plant_argv_recorders(&root.join("recorders"), &stubs, &planted);
    let missing = root.join("missing");

    // A bash older than 4, such as the 3.2 macOS ships as /bin/bash, runs no handle and records
    // nothing. That fails here, naming the bash, rather than letting the runs below pass with no
    // tool recorded as missing.
    let bash = real_tool("bash");
    let probe = run_within_deadline(
        record_missing_commands(&mut Command::new(&bash), &missing)
            .args(["-c", "a-command-nobody-has 2>/dev/null; true"])
            .env("PATH", &recorders)
            .stdin(Stdio::null()),
    );
    assert!(probe.status.success(), "{}", stderr_of(&probe));
    assert_eq!(
        fs::read_to_string(&missing).ok().as_deref(),
        Some("a-command-nobody-has\n"),
        "this test needs a bash that runs command_not_found_handle (bash 4 or later), and \
         {}, the first bash on PATH, did not run it; put a newer bash ahead of it on PATH",
        bash.display()
    );
    fs::remove_file(&missing).expect("the probe's record must be removable");

    let output = run_within_deadline(
        record_missing_commands(&mut installer(&installer_script()), &missing)
            .args(["--print-config", "-u", "alice", "-w", SECRET])
            .env("PATH", &recorders),
    );
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        stdout_of(&output).contains(SECRET),
        "the generated config must carry the password"
    );

    let output = run_within_deadline(
        record_missing_commands(&mut installer(&installer_script()), &missing)
            .args([
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
                "-u",
                "alice",
            ])
            .env("VOLTO_INSTALL_ROOT", &root)
            .env("PASSWORD", SECRET)
            .env("PATH", &recorders),
    );
    assert!(output.status.success(), "{}", stderr_of(&output));
    let config = fs::read_to_string(root.join("etc/volto/config.toml"))
        .expect("the install must have written a config");
    assert!(
        config.contains(&format!("password = \"{SECRET}\"")),
        "the installed config must carry the password from the environment:\n{config}"
    );

    assert_eq!(
        fs::read_to_string(&missing).unwrap_or_default(),
        "",
        "the installer ran a command that has no recorder; add it to INSTALLER_TOOLS"
    );
    let log = fs::read_to_string(recorders.join("argv.log")).unwrap_or_default();
    let ran: std::collections::BTreeSet<&str> = log
        .lines()
        .filter_map(|line| line.split(' ').next())
        .collect();
    let listed: std::collections::BTreeSet<&str> = INSTALLER_TOOLS.iter().copied().collect();
    assert_eq!(
        ran, listed,
        "INSTALLER_TOOLS must be the tools the two runs call, no more and no fewer"
    );
    assert!(
        log.lines().all(|line| !line.contains(SECRET)),
        "the installer handed the password to another program:\n{log}"
    );
}

/// The installer runs no tool by its absolute path, which a recorder on `PATH` cannot see, except
/// the three that must be: `"$BINARY"`, the volto it was handed, asked for `--help` and
/// `--check-config` and, with `--ech-public-name`, for the ECH key (`ech-keygen`); `"$BIN"`, the
/// installed one, asked for `--version` and for the ECHConfigList of the key the config names
/// (`ech-config`); and `"$1"` in `check_config_as_the_unit`, which is `$BINARY` again. None of the
/// three is given the password.
///
/// This one is a text check, because a run cannot show a call that bypasses
/// `PATH`: the call reaches the real tool, and nothing records it.
#[test]
fn the_installer_calls_no_tool_by_its_path() {
    let text = fs::read_to_string(installer_script()).expect("the installer must be readable");
    let mut heredoc: Option<(String, bool)> = None;
    let mut by_path = std::collections::BTreeSet::new();
    for line in text.lines() {
        if let Some((end, strip_tabs)) = &heredoc {
            let candidate = if *strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if candidate == end {
                heredoc = None;
            }
            continue;
        }
        if line.trim_start().starts_with('#') {
            continue;
        }
        if let Some((_, after)) = line.split_once("<<").filter(|_| !line.contains("<<<")) {
            let (rest, strip_tabs) = match after.strip_prefix('-') {
                Some(rest) => (rest, true),
                None => (after, false),
            };
            let token = rest.split_whitespace().next().unwrap_or("");
            let delim = token.trim_matches(['\'', '"']);
            if !delim.is_empty() {
                heredoc = Some((delim.to_owned(), strip_tabs));
            }
        }
        for word in command_words(line) {
            let unquoted = word.trim_matches(['"', '\'']);
            let variable = unquoted.strip_prefix('$').is_some_and(|name| {
                !name.is_empty()
                    && name
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || "_{}".contains(ch))
            });
            // A path written out, quoted or not, or built from a variable (`"$DIR/tool"`).
            let path = unquoted.starts_with('/')
                || unquoted.starts_with("./")
                || unquoted.starts_with("../")
                || (unquoted.starts_with('$') && unquoted.contains('/'));
            if path || variable {
                by_path.insert(word.to_owned());
            }
        }
        // `command -p` looks the tool up in a default PATH of its own.
        let words: Vec<&str> = line.split_whitespace().collect();
        for pair in words.windows(2) {
            if pair[0].ends_with("command") && pair[1].starts_with('-') && pair[1].contains('p') {
                by_path.insert(format!("{} {}", pair[0], pair[1]));
            }
        }
    }
    assert!(
        heredoc.is_none(),
        "unclosed heredoc in installer script: {heredoc:?}"
    );
    assert_eq!(
        by_path,
        ["\"$1\"", "\"$BIN\"", "\"$BINARY\""]
            .map(str::to_owned)
            .into(),
        "the installer calls a tool by its path, which the argv recorders cannot see"
    );
}

/// Runs the full install path with no password given, so the installer generates one, with stdout a
/// pipe as under the update timer.
fn run_install_generating_the_password(root: &Path, stubs: &Path) -> Output {
    run_within_deadline(
        installer(&installer_script())
            .args([
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
                "--sni",
                "volto.test",
            ])
            .env("VOLTO_INSTALL_ROOT", root)
            .env("PATH", path_with_stubs(stubs)),
    )
}

/// A generated password is not printed when stdout is not a terminal.
///
/// The update timer runs a first install when the config is missing, and its output goes to the
/// journal of `volto-deploy.service`, which the `adm` and `systemd-journal` groups read. The policy
/// line then names the config file in place of the password.
#[test]
fn a_generated_password_is_not_printed_without_a_terminal() {
    let root = host_root("password-pipe");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_install_generating_the_password(&root, &stubs);

    assert!(output.status.success(), "{}", stderr_of(&output));
    let config: Config = toml::from_str(
        &fs::read_to_string(root.join("etc/volto/config.toml")).expect("the installed config"),
    )
    .expect("the installed config parses");
    let password = &config.auth.users[0].password;
    let stdout = stdout_of(&output);
    assert!(
        !stdout.contains(password.as_str()),
        "the generated password reached a stdout that is not a terminal:\n{stdout}"
    );
    assert!(
        stdout.contains("password=<as in "),
        "the policy line must say where the password is: {stdout}"
    );
}

/// A run without a terminal does not replace the password of a host that already has an install.
///
/// Deleting `config.toml` and re-running regenerates the config. When the re-run is the timer's, a
/// generated password would replace every client's credential and be printed only to the journal,
/// so such a run stops before anything changes; with the password given it goes ahead.
#[test]
fn a_run_without_a_terminal_does_not_replace_the_password_silently() {
    let root = host_root("password-silent");
    write_executable(&root.join("usr/local/bin/volto"), OLD_BINARY);
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_install_generating_the_password(&root, &stubs);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("would replace the one the clients use"),
        "the refusal must say why: {stderr}"
    );
    assert!(
        !root.join("etc/volto/config.toml").exists(),
        "no config may be written"
    );
    assert!(
        !root.join("etc/volto/cert.pem").exists(),
        "no certificate may be written"
    );
    assert_eq!(
        fs::read_to_string(root.join("usr/local/bin/volto"))
            .ok()
            .as_deref(),
        Some(OLD_BINARY),
        "the binary must be left alone"
    );

    let output = run_full_install_with_stubs(&root, &stubs, &["--sni", "volto.test"]);
    assert!(
        output.status.success(),
        "with the password given the run goes ahead: {}",
        stderr_of(&output)
    );
}
