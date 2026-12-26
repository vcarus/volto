//! The generated configuration, `--print-config`, `--check-config` and the refusals of values the
//! config cannot carry.

use super::*;

#[test]
fn the_generated_configuration_is_valid() {
    let text = generated_config(&["-p", "4433", "-u", "alice", "-w", "correct-horse-battery"]);

    let config: Config = toml::from_str(&text).unwrap_or_else(|error| {
        panic!("the installer generated a config volto cannot parse: {error}\n{text}")
    });

    // Every substituted value must have landed.
    assert_eq!(config.server.listen.port(), 4433);
    assert_eq!(config.server.cert, PathBuf::from("/etc/volto/cert.pem"));
    assert_eq!(config.server.key, PathBuf::from("/etc/volto/key.pem"));
    assert_eq!(config.auth.users.len(), 1, "exactly one user is installed");
    assert_eq!(config.auth.users[0].username, "alice");
    assert_eq!(config.auth.users[0].password, "correct-horse-battery");

    // And the result must be a configuration volto would actually start on. The certificate paths
    // do not exist here, which is the only complaint allowed.
    let error = config
        .validate()
        .expect_err("the certificate does not exist in a checkout")
        .to_string();
    assert!(
        error.contains("server.cert"),
        "the generated config must be valid apart from its certificate paths: {error}"
    );
}

/// The failure that would matter most: shipping a live config that still carries the example's
/// placeholder password.
#[test]
fn the_placeholder_password_never_survives() {
    let text = generated_config(&[]);

    assert!(
        !text.contains(EXAMPLE_PLACEHOLDER_PASSWORD),
        "the example placeholder password reached the generated config:\n{text}"
    );

    // The installer's own refusal is the second layer. An example that still names the placeholder
    // anywhere, a comment included, must be refused.
    let root = scratch_tree("install", "placeholder", &[]);
    let script = plant_script_dir(&root, &format!("\n# {EXAMPLE_PLACEHOLDER_PASSWORD}\n"));
    let output = run_within_deadline(installer(&script).args(["--print-config", "-w", "hunter2"]));
    assert!(
        !output.status.success()
            && stderr_of(&output).contains("the example placeholder password survived"),
        "an example that names the crate's placeholder password {EXAMPLE_PLACEHOLDER_PASSWORD:?} \
         must be refused: {}",
        stderr_of(&output)
    );

    // With no password given, one is generated, and it is not empty or trivial.
    let config: Config = toml::from_str(&text).expect("parses");
    assert_eq!(config.auth.users.len(), 1);
    let password = &config.auth.users[0].password;
    assert!(
        password.len() >= 16,
        "a generated password must not be trivial, got {} chars",
        password.len()
    );
    assert_eq!(config.auth.users[0].username, "surge", "the default user");
}

/// Two runs must not produce the same generated password.
#[test]
fn generated_passwords_differ_between_runs() {
    let first: Config = toml::from_str(&generated_config(&[])).expect("parses");
    let second: Config = toml::from_str(&generated_config(&[])).expect("parses");

    assert_ne!(
        first.auth.users[0].password, second.auth.users[0].password,
        "each install must get its own password"
    );
}

/// The commented-out second user in the example must stay commented out: the substitution is
/// anchored so it cannot turn a comment into a live credential.
#[test]
fn the_example_comment_does_not_become_a_user() {
    let text = generated_config(&["-u", "bob", "-w", "hunter2"]);
    let config: Config = toml::from_str(&text).expect("parses");

    assert_eq!(config.auth.users.len(), 1, "{text}");
    assert_eq!(config.auth.users[0].username, "bob");
    // The example's second user is still a comment, and still says user2.
    assert!(
        text.contains("# { username = \"user2\""),
        "the commented example user must survive as a comment:\n{text}"
    );
}

/// The shipped config seeds the handshake timers for a long-haul path.
///
/// Decision D43: an install derived from the example ships `initial_rtt_ms = 150`, sized for the
/// ~60-100 ms paths a fronted deployment typically serves, while the compiled-in fallback stays RFC
/// 9002's conservative 333. The pin is here because the installer derives every install from the
/// example file.
#[test]
fn the_shipped_config_seeds_a_long_haul_initial_rtt() {
    let config: Config = toml::from_str(&generated_config(&[])).expect("parses");
    assert_eq!(config.limits.initial_rtt_ms, 150);

    // The server-side default is deliberately not changed with it.
    assert_eq!(volto::config::DEFAULT_INITIAL_RTT_MS, 333);
}

/// Credentials full of characters that mean something to a regular expression, to `sed` or to a
/// shell must reach the config unchanged.
///
/// The generated default is base64, so only an operator who chooses their own credentials ever
/// exercises this, and every one of these characters is ordinary in a password. `generate_config`
/// writes each value with `printf` as data, and `verify_config` must then find the line it just
/// wrote as text, not as a pattern: `*` is the character that would break a pattern match.
#[test]
fn credentials_with_metacharacters_reach_the_config_verbatim() {
    for (username, password) in [
        ("alice", "Pa*ss.w0rd"),
        ("alice", "a+b.c*d"),
        ("alice", "^start$"),
        ("alice", "[brackets]"),
        ("a|b", "hunter2"),
        ("p&ul", "hunter2"),
        ("alice", "a|b|c"),
        ("alice", "p&ss&&word"),
        ("x|&y", "&|&"),
    ] {
        let text = generated_config(&["-u", username, "-w", password]);
        let config: Config = toml::from_str(&text).unwrap_or_else(|error| {
            panic!(
                "{username:?} {password:?} produced a config volto cannot parse: {error}\n{text}"
            )
        });

        assert_eq!(config.auth.users.len(), 1, "{text}");
        assert_eq!(config.auth.users[0].username, username, "{text}");
        assert_eq!(config.auth.users[0].password, password, "{text}");
    }
}

/// The characters a double-quoted TOML string cannot carry as written, and the usernames HTTP Basic
/// cannot carry, must be refused by name.
///
/// A `"` or a `\` in either value would write a config line that is not valid TOML, or one that
/// means something else. A colon in a username cannot be told apart from the separator in an
/// RFC 7617 credential, and an empty username names nobody. Each refusal must come from the check
/// itself, on `--print-config` as on a real install.
#[test]
fn credentials_toml_or_http_basic_cannot_carry_are_refused() {
    for (argument, value, refusal) in [
        ("-w", "pass\"word", "must not contain quotes or backslashes"),
        ("-u", "ali\"ce", "must not contain quotes or backslashes"),
        ("-w", "pass\\word", "must not contain quotes or backslashes"),
        ("-u", "ali\\ce", "must not contain quotes or backslashes"),
        ("-u", "ali:ce", "username must not contain a colon"),
        ("-u", "", "username must not be empty"),
        ("-w", "pass\u{1}word", "must not contain control characters"),
        ("-u", "ali\u{7f}ce", "must not contain control characters"),
    ] {
        let (ok, stdout, stderr) = print_config(&[argument, value]);

        assert!(!ok, "{argument} {value:?} must be refused, got:\n{stdout}");
        assert!(
            stderr.contains(refusal),
            "{argument} {value:?} must be refused with `{refusal}`, got: {stderr}"
        );
    }
}

/// The Surge policy line carries the pair as `username=..., password=...` on one line, so a comma
/// or any whitespace in either value cannot be expressed there. A value the policy line cannot
/// carry would install a proxy Surge cannot reach with the credentials the installer just printed.
#[test]
fn credentials_the_surge_policy_line_cannot_carry_are_refused() {
    for (argument, value) in [
        ("-u", "a,b"),
        ("-u", "a b"),
        ("-w", "pass,word"),
        ("-w", " pass"),
    ] {
        let (ok, stdout, stderr) = print_config(&[argument, value]);

        assert!(!ok, "{argument} {value} must be refused, got:\n{stdout}");
        assert!(
            stderr.contains("must not contain a comma or whitespace"),
            "the refusal must name the characters, got: {stderr}"
        );
    }
}

/// A port the install path would refuse must be refused before the print and check flags return,
/// because those flags print or load the config that names it.
#[test]
fn an_unusable_port_is_refused_before_the_print_and_check_flags() {
    let (ok, stdout, stderr) = print_config(&["-p", "99999"]);
    assert!(
        !ok,
        "--print-config must refuse a port out of range, got:\n{stdout}"
    );
    assert!(
        stderr.contains("port out of range: 99999"),
        "the refusal must name the range: {stderr}"
    );

    let (ok, stdout, stderr) = print_config(&["-p", "abc"]);
    assert!(
        !ok,
        "--print-config must refuse a port that is not a number, got:\n{stdout}"
    );
    assert!(
        stderr.contains("port must be a number"),
        "the refusal must say what is wrong: {stderr}"
    );

    let (ok, _, stderr) = print_config(&["-p", "4433"]);
    assert!(ok, "a usable port must still print a config: {stderr}");
}

/// A port of more than five digits is refused, as an option and from the environment, a number too
/// large for the shell's integers included. For such a number both range comparisons fail with an
/// error, and an `if` over them alone lets it pass.
#[test]
fn a_port_too_long_for_the_shells_integers_is_refused() {
    for port in ["99999999999999999999", "000443"] {
        let (ok, stdout, stderr) = print_config(&["-p", port]);
        assert!(!ok, "-p {port} must be refused, got:\n{stdout}");
        assert!(
            stderr.contains(&format!("port out of range: {port}")),
            "-p {port}: the refusal must name the range: {stderr}"
        );

        let output = run_within_deadline(
            installer(&installer_script())
                .arg("--print-config")
                .env("PORT", port),
        );
        let stderr = stderr_of(&output);
        assert!(
            !output.status.success(),
            "PORT={port} must be refused, got:\n{}",
            stdout_of(&output)
        );
        assert!(
            stderr.contains(&format!("port out of range: {port}")),
            "PORT={port}: the refusal must name the range: {stderr}"
        );
    }
}

/// A port of five digits or fewer with a leading zero is refused. The shell reads it as decimal and
/// would let it pass, and the report prints the port as given into the sing-box outbound, where
/// JSON has no number with a leading zero.
#[test]
fn a_port_with_a_leading_zero_is_refused() {
    for port in ["00443", "09999", "01"] {
        let (ok, stdout, stderr) = print_config(&["-p", port]);
        assert!(!ok, "-p {port} must be refused, got:\n{stdout}");
        assert!(
            stderr.contains(&format!("port must not start with a zero, got: {port}")),
            "-p {port}: the refusal must name the zero: {stderr}"
        );
    }
}

/// The question this crate cannot answer for itself: parsing the generated text here proves *this*
/// build reads it, and the host runs the binary the installer was handed. So the script asks that
/// binary. This is the end-to-end shape of the answer: the generator, the shipped example and a
/// real volto agree that what a first install writes is a file the service can start on.
#[test]
fn the_generated_configuration_is_one_the_binary_can_load() {
    let root = install_root("accepts");
    let script = installer_script();

    let (ok, stdout, stderr) = run_check_config(&root, &script, &real_binary());

    assert!(ok, "the generated config must load: {stderr}");
    assert!(
        stdout.contains("loads on this volto"),
        "the run must say the config was checked: {stdout}"
    );
}

/// The generated config is the shipped example with four values substituted, every table in it is
/// `deny_unknown_fields`, and one key the binary does not know refuses the whole file rather than
/// the key.
///
/// The example is corrupted in a copy of the whole `script/` directory, not in the checkout: the
/// installer resolves its siblings through `SCRIPT_DIR`, so they have to move together.
#[test]
fn an_example_the_binary_cannot_load_is_refused_in_the_binarys_own_words() {
    let root = install_root("refuses");
    let script = plant_script_dir(&root, "\na_key_a_later_release_added = 2\n");

    let (ok, stdout, stderr) = run_check_config(&root, &script, &real_binary());

    assert!(
        !ok,
        "a config volto refuses must not be installed: {stdout}"
    );
    assert!(
        stderr.contains("unknown field"),
        "the binary's own account of the refusal must reach the operator: {stderr}"
    );
    assert!(
        stderr.contains("at line "),
        "including the position, which is the only thread back to the key: {stderr}"
    );
    assert!(
        stderr.contains("refusing to install a config volto cannot load"),
        "and the script must say what it did about it: {stderr}"
    );

    // The check happens before anything is written, so a refusal leaves nothing for the "already
    // exists, keeping it" branch to preserve on a later run.
    assert!(
        !root.join("etc/volto/config.toml").exists(),
        "a refused run must not leave a config behind"
    );
}

/// A binary that is not there must be refused with the flag that gets you out of it, not only with
/// the advice to build one.
///
/// The default `./target/release/volto` is a checkout's path. Run out of an unpacked release
/// tarball, the binary is `./volto` and the way out is `--binary ./volto`, so the message must name
/// the flag. The same text guards the install path a few lines further down, which needs root and
/// so cannot be reached from here; this covers the wording for both.
#[test]
fn a_missing_binary_is_refused_with_the_flag_that_points_at_another_one() {
    let root = install_root("no-binary");
    let script = installer_script();

    let (ok, stdout, stderr) = run_check_config(&root, &script, &root.join("nowhere/volto"));

    assert!(
        !ok,
        "a binary that is not on disk must stop the run: {stdout}"
    );
    assert!(
        stderr.contains("no volto binary at"),
        "the refusal must name the path it looked at: {stderr}"
    );
    assert!(
        stderr.contains("--binary"),
        "and the flag that points it somewhere else: {stderr}"
    );
}

/// The branch that decides whether the check may exist at all: a binary from before the flag.
///
/// Such a volto answers `--check-config` with clap's usage error, and reading that as "your
/// configuration is broken" would turn every install with an older binary into a failure. So the
/// flag is looked for by name in the binary's own `--help` before it is used, and a binary without
/// it leaves the config unchecked.
///
/// The example carries the same unknown key as the test above, so a probe that silently stopped
/// working would show up here as a refusal rather than as a quietly weaker check.
#[test]
fn a_binary_that_predates_the_flag_leaves_the_config_unchecked() {
    let root = install_root("too-old");
    let script = plant_script_dir(&root, "\na_key_a_later_release_added = 2\n");
    let binary = plant_binary_without_the_flag(&root, "volto-old");

    let (ok, stdout, stderr) = run_check_config(&root, &script, &binary);

    assert!(
        ok,
        "a binary that cannot be asked must not be treated as a refusal: {stderr}"
    );
    assert!(
        !stderr.contains("unexpected argument"),
        "the flag must never be tried on a binary whose help does not name it: {stderr}"
    );
    assert!(
        stdout.contains("predates --check-config"),
        "the run must say why the config went unchecked: {stdout}"
    );
}

/// A binary the shell cannot execute at all (exit 126 for wrong architecture / kernel ENOEXEC, or
/// 127 for a missing interpreter) must be refused immediately rather than treated as predating
/// `--check-config`, matching `deploy.sh`'s `check_config_with`.
#[test]
fn a_binary_this_host_cannot_execute_is_refused() {
    let script = installer_script();

    for (name, bytes) in [
        (
            "cannot-execute-format",
            "\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0\nnot a native binary\n",
        ),
        (
            "cannot-execute-interpreter",
            "#!/nonexistent/volto-interpreter\n# missing interpreter\n",
        ),
    ] {
        let root = install_root(name);
        let binary = root.join("volto-broken");
        write_executable(&binary, bytes);

        let (ok, stdout, stderr) = run_check_config(&root, &script, &binary);

        assert!(
            !ok,
            "{name}: an unexecutable binary must be refused, got stdout:\n{stdout}"
        );
        assert!(
            stderr.contains("cannot be executed on this host")
                && stderr.contains("cannot be executed here"),
            "{name}: the refusal must say the binary cannot be executed: {stderr}"
        );
        assert!(
            !stdout.contains("predates --check-config"),
            "{name}: an unexecutable binary must not be taken for an older volto: {stdout}"
        );
        assert!(
            !root.join("etc/volto/config.toml").exists(),
            "{name}: a refused run must not write a config"
        );
    }
}

/// Whether a user-id is short enough is volto's rule, not the installer's, and the installer spells
/// the number out anyway so the refusal arrives before a certificate is generated. This is the only
/// thing tying the two together.
///
/// `logfmt::MAX_TOKEN` is private to the crate, so the limit is asked of the server through
/// `Config::validate` rather than repeated a fourth time. If it ever moves, the script keeps
/// refusing at the old number and this fails, naming the literal to change.
#[test]
fn the_username_limit_is_the_one_the_server_enforces() {
    let limit = longest_username_the_server_accepts();
    assert!(
        (1..256).contains(&limit),
        "the probe must have found a real limit, got {limit}"
    );

    // Exactly at the limit the installer must let the name through.
    let at_limit = "u".repeat(limit);
    let text = generated_config(&["-u", at_limit.as_str(), "-w", "hunter2"]);
    let config: Config = toml::from_str(&text).expect("parses");
    assert_eq!(config.auth.users[0].username.len(), limit);

    // One byte over, and it must refuse in the server's own number.
    let over_limit = "u".repeat(limit + 1);
    let (ok, stdout, stderr) = print_config(&["-u", over_limit.as_str(), "-w", "hunter2"]);
    assert!(!ok, "a user-id over the limit must be refused: {stdout}");
    assert!(
        stderr.contains(&format!("at most {limit} bytes")),
        "the refusal must carry the limit the server enforces: {stderr}"
    );
}

/// The longest user-id `Config::validate` accepts, asked of the server rather than repeated from
/// `logfmt::MAX_TOKEN`, which the test crate cannot see.
fn longest_username_the_server_accepts() -> usize {
    (1..256)
        .take_while(|length| server_accepts_username(&"u".repeat(*length)))
        .count()
}

/// Whether the server's user-id length rule lets `name` through.
///
/// The certificate paths deliberately do not exist, and that complaint comes after the `[auth]`
/// rules, so any error but the length one means the name got past the rule being probed.
fn server_accepts_username(name: &str) -> bool {
    let text = format!(
        "[server]\n\
         listen = \"0.0.0.0:443\"\n\
         cert = \"/nonexistent/cert.pem\"\n\
         key = \"/nonexistent/key.pem\"\n\
         \n\
         [auth]\n\
         users = [{{ username = \"{name}\", password = \"placeholder\" }}]\n"
    );
    let config: Config = toml::from_str(&text).expect("the probe config must parse");

    match config.validate() {
        Ok(()) => true,
        Err(error) => !error.to_string().contains("byte limit"),
    }
}
