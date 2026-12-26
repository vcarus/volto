//! The first-install options `--ml-dsa`, `--obfuscation-key`, `--fec`, `--session-auth`,
//! `--sni-gate` and `--require-ech`:
//! the keys each writes, the binary's verdict on the result, the files a first install makes, the
//! report a `bauta` client reads its values from, and the refusals before anything is written.

use super::*;

/// Every option of this module, with the ECH public name `--require-ech` needs.
const ALL_OPTIONS: &[&str] = &[
    "--sni",
    "volto.test",
    "--ech-public-name",
    ECH_PUBLIC_NAME,
    "--require-ech",
    "--sni-gate",
    "--ml-dsa",
    "--obfuscation-key",
    "--fec",
    "--session-auth",
];

/// Whether `config` has the line `line`, whole.
fn has_line(config: &str, line: &str) -> bool {
    config.lines().any(|candidate| candidate == line)
}

/// The value of the `obfuscation_key = "..."` line of `config`, if it has one.
fn obfuscation_key_of(config: &str) -> Option<String> {
    config.lines().find_map(|line| {
        line.strip_prefix("obfuscation_key = \"")
            .and_then(|rest| rest.strip_suffix('"'))
            .map(str::to_owned)
    })
}

/// Whether `key` is the canonical standard base64 of exactly 32 bytes: 43 characters of the
/// standard alphabet, the last of which carries two trailing zero bits, and one `=`.
fn is_a_32_byte_key(key: &str) -> bool {
    key.len() == 44
        && key.ends_with('=')
        && key[..43]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
        && matches!(
            key.as_bytes()[42],
            b'A' | b'E'
                | b'I'
                | b'M'
                | b'Q'
                | b'U'
                | b'Y'
                | b'c'
                | b'g'
                | b'k'
                | b'o'
                | b's'
                | b'w'
                | b'0'
                | b'4'
                | b'8'
        )
}

/// The SHA-256 fingerprint of the PEM certificate at `path`, as `openssl x509 -fingerprint` prints
/// it after the `=`: uppercase hex pairs joined by colons. Computed here rather than read from the
/// report, so the report is checked against the certificate and not against itself.
fn fingerprint_hex(path: &Path) -> String {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    let der = CertificateDer::from_pem_file(path)
        .unwrap_or_else(|error| panic!("{} must be a PEM certificate: {error}", path.display()));
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// An install root for `--check-config` that holds every file the options' config names: the
/// placeholder certificate pair, an ECH key and an ML-DSA pair, the last two made by the real
/// binary.
fn root_with_every_key(name: &str) -> Scratch {
    let root = install_root(name);
    let dir = root.join("etc/volto");
    for args in [
        vec![
            "ech-keygen".to_owned(),
            "--public-name".to_owned(),
            ECH_PUBLIC_NAME.to_owned(),
            "--out".to_owned(),
            dir.join("ech.pem").display().to_string(),
        ],
        vec![
            "ml-dsa-keygen".to_owned(),
            "--name".to_owned(),
            "volto.test".to_owned(),
            "--cert".to_owned(),
            dir.join("ml-dsa-cert.pem").display().to_string(),
            "--key".to_owned(),
            dir.join("ml-dsa-key.pem").display().to_string(),
        ],
    ] {
        let output = run_within_deadline(Command::new(real_binary()).args(&args));
        assert!(output.status.success(), "{args:?}: {}", stderr_of(&output));
    }
    root
}

/// Runs `--check-config` on the checkout's installer with `args` and the real binary, under `root`.
fn check_config_with(root: &Path, args: &[&str]) -> Output {
    run_within_deadline(
        installer(&installer_script())
            .args([
                "--check-config",
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
                "-u",
                "alice",
                "-w",
                "correct-horse-battery",
            ])
            .args(args)
            .env("VOLTO_INSTALL_ROOT", root),
    )
}

/// Each option turns the example's commented line of its key into the value it sets, alone and all
/// together, and the binary loads every result. Without the options every one of those lines stays
/// a comment.
#[test]
fn each_option_writes_its_key_and_the_binary_loads_the_result() {
    let ml_dsa = [
        "ml_dsa_cert = \"/etc/volto/ml-dsa-cert.pem\"",
        "ml_dsa_key = \"/etc/volto/ml-dsa-key.pem\"",
    ];
    let gate = ["expected_sni = [\"volto.test\"]"];
    let require = ["require_ech = true", "ech_key = \"/etc/volto/ech.pem\""];
    let fec = ["fec = true"];
    let session_auth = ["session_auth = true"];
    let cases: [(&[&str], Vec<&str>); 7] = [
        (&["--ml-dsa"], ml_dsa.to_vec()),
        (&["--obfuscation-key"], vec![]),
        (&["--obfuscation-key", "--fec"], fec.to_vec()),
        (&["--session-auth"], session_auth.to_vec()),
        (&["--sni", "volto.test", "--sni-gate"], gate.to_vec()),
        (
            &["--ech-public-name", ECH_PUBLIC_NAME, "--require-ech"],
            require.to_vec(),
        ),
        (
            ALL_OPTIONS,
            [&ml_dsa[..], &gate, &require, &fec, &session_auth].concat(),
        ),
    ];
    let root = root_with_every_key("options-check");
    for (args, lines) in cases {
        let config = generated_config(args);
        toml::from_str::<Config>(&config)
            .unwrap_or_else(|error| panic!("{args:?}: the config must parse: {error}\n{config}"));
        for line in lines {
            assert!(
                has_line(&config, line),
                "{args:?}: no line {line:?}:\n{config}"
            );
        }
        let key = obfuscation_key_of(&config);
        assert_eq!(
            key.is_some(),
            args.contains(&"--obfuscation-key"),
            "{args:?}: {config}"
        );
        if let Some(key) = key {
            assert!(
                is_a_32_byte_key(&key),
                "{args:?}: not base64 of 32 bytes: {key:?}"
            );
        }

        let output = check_config_with(&root, args);
        assert!(
            output.status.success() && stdout_of(&output).contains("loads on this volto"),
            "{args:?}: the binary must load the config: {}{}",
            stdout_of(&output),
            stderr_of(&output)
        );
    }

    let without = generated_config(&[]);
    for line in [
        "#ml_dsa_cert = \"/etc/volto/ml-dsa-cert.pem\"",
        "#ml_dsa_key = \"/etc/volto/ml-dsa-key.pem\"",
        "#obfuscation_key = \"replace-me-with-the-output-of-openssl-rand\"",
        "#fec = false",
        "#session_auth = false",
        "#expected_sni = []",
        "#require_ech = false",
    ] {
        assert!(has_line(&without, line), "no line {line:?}:\n{without}");
    }
}

/// The environment variables are the options' other form: 1 turns a choice on, 0 or nothing leaves
/// it off, and any other value is refused without being quoted back, since `OBFUSCATION_KEY` may
/// hold a key somebody meant to pass.
#[test]
fn the_environment_gives_the_same_choices() {
    let run = |variables: &[(&str, &str)]| {
        let mut command = installer(&installer_script());
        command.args(["--print-config", "--ech-public-name", ECH_PUBLIC_NAME]);
        for (name, value) in variables {
            command.env(name, value);
        }
        run_within_deadline(&mut command)
    };

    let on = run(&[
        ("ML_DSA", "1"),
        ("OBFUSCATION_KEY", "1"),
        ("FEC", "1"),
        ("SESSION_AUTH", "1"),
        ("SNI_GATE", "1"),
        ("REQUIRE_ECH", "1"),
    ]);
    assert!(on.status.success(), "{}", stderr_of(&on));
    let config = stdout_of(&on);
    for line in [
        "ml_dsa_cert = \"/etc/volto/ml-dsa-cert.pem\"",
        "expected_sni = [\"volto.internal\"]",
        "require_ech = true",
        "fec = true",
        "session_auth = true",
    ] {
        assert!(has_line(&config, line), "no line {line:?}:\n{config}");
    }
    assert!(obfuscation_key_of(&config).is_some(), "{config}");

    let off = run(&[
        ("ML_DSA", "0"),
        ("OBFUSCATION_KEY", "0"),
        ("FEC", "0"),
        ("SESSION_AUTH", "0"),
        ("SNI_GATE", "0"),
        ("REQUIRE_ECH", "0"),
    ]);
    assert!(off.status.success(), "{}", stderr_of(&off));
    let config = stdout_of(&off);
    for line in [
        "#ml_dsa_cert = \"/etc/volto/ml-dsa-cert.pem\"",
        "#obfuscation_key = \"replace-me-with-the-output-of-openssl-rand\"",
        "#fec = false",
        "#session_auth = false",
        "#expected_sni = []",
        "#require_ech = false",
    ] {
        assert!(has_line(&config, line), "0 must leave {line:?}:\n{config}");
    }

    const PASTED_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let refused = run(&[("OBFUSCATION_KEY", PASTED_KEY)]);
    let stderr = stderr_of(&refused);
    assert!(!refused.status.success(), "{}", stdout_of(&refused));
    assert!(
        stderr.contains("OBFUSCATION_KEY must be 1 or 0") && !stderr.contains(PASTED_KEY),
        "the refusal must name the variable and not quote its value: {stderr}"
    );
}

/// Two runs generate two obfuscation keys: each server has a key of its own.
#[test]
fn each_run_generates_its_own_obfuscation_key() {
    let first = obfuscation_key_of(&generated_config(&["--obfuscation-key"]));
    let second = obfuscation_key_of(&generated_config(&["--obfuscation-key"]));
    assert!(first.is_some() && second.is_some());
    assert_ne!(first, second);
}

/// A first install with every option makes every file with its owner and mode, writes a config
/// the binary loads, and ends with a report that carries what a `bauta` client needs: the ML-DSA
/// fingerprint, and a `bauta` configuration file with both pins and the sentence that says which
/// to use. Without a terminal the obfuscation key, the ECHConfigList and the password are pointers,
/// and the key itself is printed nowhere.
#[test]
fn a_first_install_with_every_option_prints_what_bauta_needs() {
    let root = host_root("options-first");
    let stubs = plant_root_stubs(&root, 0, "active");
    let dir = root.join("etc/volto");
    let config_path = dir.join("config.toml");

    let output = run_full_install_with_stubs(&root, &stubs, ALL_OPTIONS);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{stdout}{}", stderr_of(&output));
    let mode = |name: &str| {
        fs::metadata(dir.join(name))
            .unwrap_or_else(|error| panic!("{name}: {error}"))
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("ml-dsa-cert.pem"), 0o644);
    assert_eq!(mode("ml-dsa-key.pem"), 0o640);
    assert_eq!(mode("ech.pem"), 0o640);
    assert_eq!(mode("config.toml"), 0o640);
    let chown = fs::read_to_string(stubs.join("chown.log")).unwrap_or_default();
    assert!(
        chown.contains(&format!(
            "root:volto {} {}\n",
            dir.join("ml-dsa-cert.pem").display(),
            dir.join("ml-dsa-key.pem").display()
        )),
        "the ML-DSA pair must go to root:volto: {chown}"
    );

    let config = fs::read_to_string(&config_path).expect("the installed config");
    let check = run_within_deadline(
        Command::new(real_binary())
            .arg("--check-config")
            .arg("--config")
            .arg(&config_path)
            .env_remove("RUST_LOG"),
    );
    assert!(
        check.status.success(),
        "the binary must load the installed config: {}",
        stderr_of(&check)
    );
    for line in [
        format!(
            "ml_dsa_cert = \"{}\"",
            dir.join("ml-dsa-cert.pem").display()
        ),
        format!("ml_dsa_key = \"{}\"", dir.join("ml-dsa-key.pem").display()),
        "expected_sni = [\"volto.test\"]".to_owned(),
        "require_ech = true".to_owned(),
        "fec = true".to_owned(),
    ] {
        assert!(has_line(&config, &line), "no line {line:?}:\n{config}");
    }
    let key = obfuscation_key_of(&config).expect("the config must hold the key");
    assert_fec_summary(&stdout, true);

    let classical = fingerprint_hex(&dir.join("cert.pem"));
    let ml_dsa = fingerprint_hex(&dir.join("ml-dsa-cert.pem"));
    let pointer = format!("<as in {}>", config_path.display());
    // openssl 3 writes `sha256 Fingerprint=`, and older releases `SHA256 Fingerprint=`.
    assert!(
        stdout
            .lines()
            .any(|line| line
                .eq_ignore_ascii_case(&format!("ml-dsa cert: sha256 Fingerprint={ml_dsa}"))),
        "the report must print the ML-DSA fingerprint {ml_dsa}:\n{stdout}"
    );
    for line in [
        "  [server]".to_owned(),
        "  sni = \"volto.test\"".to_owned(),
        format!("  certificate_sha256 = \"{classical}\""),
        format!("  # ml_dsa_certificate_sha256 = \"{ml_dsa}\""),
        format!(
            "  ech_config = \"<run: volto ech-config {}>\"",
            dir.join("ech.pem").display()
        ),
        format!("  obfuscation_key = \"{pointer}\""),
        "  fec = true".to_owned(),
        "  username = \"alice\"".to_owned(),
        format!("  password = \"{pointer}\""),
        "  listen = \"127.0.0.1:1080\"".to_owned(),
    ] {
        assert!(
            stdout.lines().any(|printed| printed == line),
            "the report must print {line:?}:\n{stdout}"
        );
    }
    assert!(
        stdout.contains("certificate_sha256 pins the classical certificate and is the default")
            && stdout.contains("ML-DSA flight is about twelve datagrams"),
        "the report must say which pin to use when: {stdout}"
    );
    assert!(
        !stdout.contains(&key),
        "the obfuscation key reached a stdout that is not a terminal:\n{stdout}"
    );

    // The block is a TOML file as printed, indentation and pointers included.
    let block = bauta_block(&stdout);
    let parsed: toml::Table = toml::from_str(&block)
        .unwrap_or_else(|error| panic!("the bauta block must be TOML: {error}\n{block}"));
    let mut tables: Vec<&str> = parsed.keys().map(String::as_str).collect();
    tables.sort_unstable();
    assert_eq!(tables, ["auth", "server", "socks5"], "{block}");
}

/// The `bauta` configuration file the report printed: the lines from its `[server]` to its
/// `listen` line. A run on a terminal ends its lines in `\r\n`.
fn bauta_block(stdout: &str) -> String {
    let lines: Vec<&str> = stdout
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    let open = lines
        .iter()
        .position(|line| *line == "  [server]")
        .unwrap_or_else(|| panic!("the report must print a bauta file: {stdout}"));
    let close = open
        + lines[open..]
            .iter()
            .position(|line| line.starts_with("  listen = "))
            .unwrap_or_else(|| panic!("the bauta file must end with its listener: {stdout}"));
    lines[open..=close].join("\n") + "\n"
}

/// On a terminal the `bauta` configuration file carries the obfuscation key, the ECHConfigList and
/// the password, and it is a TOML file of the tables and keys docs/bauta.md names, with one pin set
/// and the other a comment to swap in. The file is not given to `bauta --check-config` here: a test
/// file that runs `bauta` has to run in the macOS job of bauta.yml as well
/// (`every_test_file_that_drives_the_client_runs_in_the_bauta_job`).
#[test]
fn on_a_terminal_the_bauta_file_carries_every_value() {
    if !python3_on_path("on_a_terminal_the_bauta_file_carries_every_value") {
        return;
    }
    let root = host_root("options-terminal");
    let stubs = plant_root_stubs(&root, 0, "active");

    let mut args = vec!["-u", "alice", "-w", "correct-horse-battery"];
    args.extend_from_slice(ALL_OPTIONS);
    let output = run_install_on_a_terminal(&root, &stubs, &args);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{stdout}\n{}", stderr_of(&output));
    let config = fs::read_to_string(root.join("etc/volto/config.toml")).expect("the config");
    let key = obfuscation_key_of(&config).expect("the config must hold the key");
    let list = ech_config_list(&root.join("etc/volto/ech.pem"));
    let block = bauta_block(&stdout);
    for line in [
        format!("  obfuscation_key = \"{key}\""),
        format!("  ech_config = \"{list}\""),
        "  password = \"correct-horse-battery\"".to_owned(),
    ] {
        assert!(
            block.lines().any(|printed| printed == line),
            "a terminal must get {line:?}:\n{block}"
        );
    }

    let parsed: toml::Table = toml::from_str(&block)
        .unwrap_or_else(|error| panic!("the bauta block must be TOML: {error}\n{block}"));
    let keys = |table: &str| -> Vec<&str> {
        let mut keys: Vec<&str> = parsed[table]
            .as_table()
            .unwrap_or_else(|| panic!("[{table}] must be a table:\n{block}"))
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    };
    assert_eq!(
        keys("server"),
        [
            "address",
            "certificate_sha256",
            "ech_config",
            "fec",
            "obfuscation_key",
            "sni"
        ],
        "{block}"
    );
    assert_eq!(keys("auth"), ["password", "username"], "{block}");
    assert_eq!(keys("socks5"), ["listen"], "{block}");
    let ml_dsa = fingerprint_hex(&root.join("etc/volto/ml-dsa-cert.pem"));
    assert!(
        block
            .lines()
            .any(|line| line == format!("  # ml_dsa_certificate_sha256 = \"{ml_dsa}\"")),
        "the ML-DSA pin must be a comment to swap in:\n{block}"
    );
}

/// The obfuscation key never appears on the argument vector of a program the installer runs: it
/// is made by `openssl rand`, read back from its output and written into the config by builtins.
/// The recorders are the run's whole `PATH`, as in
/// [`super::secrets::the_password_is_on_no_command_line_the_installer_runs`].
#[test]
fn the_obfuscation_key_is_on_no_command_line_the_installer_runs() {
    let root = host_root("options-argv");
    let stubs = plant_root_stubs(&root, 0, "active");
    // A firewall that is not active, so a host without ufw can run the recorders too.
    write_shared_executable(&stubs.join("ufw"), "#!/bin/sh\nexit 0\n");
    let planted: Vec<&str> = INSTALLER_TOOLS
        .iter()
        .chain(LOOKED_UP_ONLY)
        .copied()
        .collect();
    let recorders = plant_argv_recorders(&root.join("recorders"), &stubs, &planted);
    let missing = root.join("missing");

    let output = run_within_deadline(
        record_missing_commands(&mut installer(&installer_script()), &missing)
            .args([
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
                "-u",
                "alice",
                "-w",
                "correct-horse-battery",
                "--obfuscation-key",
            ])
            .env("VOLTO_INSTALL_ROOT", &root)
            .env("PATH", &recorders),
    );

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(fs::read_to_string(&missing).unwrap_or_default(), "");
    let key = obfuscation_key_of(
        &fs::read_to_string(root.join("etc/volto/config.toml")).expect("the installed config"),
    )
    .expect("the config must hold the key");
    let log = fs::read_to_string(recorders.join("argv.log")).unwrap_or_default();
    assert!(
        log.contains("openssl rand -base64 32"),
        "the key must come from openssl: {log}"
    );
    assert!(
        log.lines().all(|line| !line.contains(&key)),
        "the installer handed the obfuscation key to another program:\n{log}"
    );
}

/// `--require-ech` without an ECH key is a config the binary refuses, so the installer refuses the
/// combination first, from the option and from the environment, and says what to add. Nothing is
/// written.
#[test]
fn require_ech_without_an_ech_public_name_is_refused_before_anything_is_written() {
    let (ok, config, stderr) = print_config(&["--require-ech"]);
    assert!(
        !ok && config.is_empty() && stderr.contains("add --ech-public-name NAME"),
        "the refusal must say what to add: {stderr}"
    );

    let root = host_root("options-require-ech");
    let stubs = plant_root_stubs(&root, 0, "active");
    for (args, environment) in [(&["--require-ech"][..], None), (&[][..], Some("1"))] {
        let mut command = installer(&installer_script());
        command
            .args([
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
            ])
            .args(args)
            .env("VOLTO_INSTALL_ROOT", &root)
            .env("PATH", path_with_stubs(&stubs));
        if let Some(value) = environment {
            command.env("REQUIRE_ECH", value);
        }
        let output = run_within_deadline(&mut command);

        assert!(!output.status.success(), "{}", stdout_of(&output));
        assert!(
            stderr_of(&output).contains("--require-ech needs --ech-public-name"),
            "{}",
            stderr_of(&output)
        );
        assert_eq!(conf_dir_entries(&root), Vec::<String>::new());
    }
}

/// A volto without `ml-dsa-keygen` cannot make the pair, so the run stops before it writes
/// anything, the certificate included, and names the release that has the subcommand.
#[test]
fn a_binary_without_ml_dsa_keygen_is_refused_before_anything_is_written() {
    let root = host_root("options-old-binary");
    let stubs = plant_root_stubs(&root, 0, "active");
    let old = plant_binary_without_the_flag(&root, "volto-old");

    let output = run_within_deadline(
        installer(&installer_script())
            .args([
                "--binary",
                old.to_str().expect("a UTF-8 path to the binary"),
                "-u",
                "alice",
                "-w",
                "correct-horse-battery",
                "--ml-dsa",
            ])
            .env("VOLTO_INSTALL_ROOT", &root)
            .env("PATH", path_with_stubs(&stubs)),
    );

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("no ml-dsa-keygen subcommand")
            && stderr.contains("needs volto 2.4.0 or newer"),
        "the refusal must name what the binary lacks and the release that has it: {stderr}"
    );
    assert_eq!(conf_dir_entries(&root), Vec::<String>::new());
}

/// On a host that already has a config, every option writes nothing: the config is the
/// operator's, and the run prints the steps that do by hand what each option does on a first
/// install.
#[test]
fn the_options_on_a_configured_host_write_nothing_and_say_what_to_do() {
    let root = configured_root("options-configured", "");
    let stubs = plant_root_stubs(&root, 0, "active");
    let config_path = root.join("etc/volto/config.toml");
    let before = fs::read(&config_path).expect("the planted config");
    let entries = conf_dir_entries(&root);

    let output = run_full_install_with_stubs(&root, &stubs, ALL_OPTIONS);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(fs::read(&config_path).ok(), Some(before));
    assert_eq!(conf_dir_entries(&root), entries, "no file may appear");
    for expected in [
        "--require-ech writes nothing on a host that has a config.",
        "set require_ech = true under [security]",
        "--sni-gate writes nothing on a host that has a config.",
        "set expected_sni = [\"volto.test\"] under [security]",
        "--ml-dsa writes nothing on a host that has a config.",
        "ml-dsa-keygen --name volto.test --cert ",
        "--obfuscation-key writes nothing on a host that has a config.",
        "openssl rand -base64 32",
        "systemctl restart volto (a reload does not change the key)",
        "--fec writes nothing on a host that has a config.",
        "set fec = true under [server] in ",
        "systemctl restart volto (a reload does not change fec)",
        "--session-auth writes nothing on a host that has a config.",
        "set session_auth = true under [server] in ",
        "systemctl reload volto",
    ] {
        assert!(
            stdout.contains(expected),
            "the run must print {expected:?}: {stdout}"
        );
    }
    assert!(
        !stdout.contains("  [server]"),
        "a config without an obfuscation key gives no bauta file: {stdout}"
    );
}

/// The summary line of the report for forward error correction, and the line after it.
const FEC_SUMMARY: &str = "fec:         on, for a bauta that holds the obfuscation key and sets fec = true (docs/configuration.md, Forward error correction)";

/// Asserts that the report `stdout` says that forward error correction is on, when `on`, or says
/// nothing of it. The cost the report gives is one sentence of docs/configuration.md, word for
/// word, so the report states no cost that the reference does not.
fn assert_fec_summary(stdout: &str, on: bool) {
    let lines: Vec<&str> = stdout
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    let at = lines.iter().position(|line| *line == FEC_SUMMARY);
    if !on {
        assert!(
            at.is_none() && !lines.iter().any(|line| line.starts_with("fec:")),
            "the report must not say that FEC is on:\n{stdout}"
        );
        return;
    }
    let at = at.unwrap_or_else(|| panic!("the report must say that FEC is on:\n{stdout}"));
    let cost = lines
        .get(at + 1)
        .map(|line| line.trim_start())
        .unwrap_or_default();
    let reference = fs::read_to_string(repo_root().join("docs/configuration.md"))
        .expect("docs/configuration.md must be readable");
    assert!(
        cost.ends_with('.') && reference.contains(&format!(" {cost} ")),
        "the cost line {cost:?} must be a sentence of docs/configuration.md, word for word"
    );
}

/// `--fec` without an obfuscation key is a config the binary refuses, so the installer refuses the
/// combination first, from the option and from the environment, and says what to add. Nothing is
/// written.
#[test]
fn fec_without_an_obfuscation_key_is_refused_before_anything_is_written() {
    for args in [&["--fec"][..], &["--fec", "--check-config"][..]] {
        let (ok, config, stderr) = print_config(args);
        assert!(
            !ok && config.is_empty() && stderr.contains("so add --obfuscation-key"),
            "{args:?}: the refusal must say what to add: {stderr}"
        );
    }

    let root = host_root("options-fec");
    let stubs = plant_root_stubs(&root, 0, "active");
    for (args, environment) in [(&["--fec"][..], None), (&[][..], Some("1"))] {
        let mut command = installer(&installer_script());
        command
            .args([
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
            ])
            .args(args)
            .env("VOLTO_INSTALL_ROOT", &root)
            .env("PATH", path_with_stubs(&stubs));
        if let Some(value) = environment {
            command.env("FEC", value);
        }
        let output = run_within_deadline(&mut command);

        assert!(!output.status.success(), "{}", stdout_of(&output));
        assert!(
            stderr_of(&output).contains("--fec needs --obfuscation-key"),
            "{}",
            stderr_of(&output)
        );
        assert_eq!(conf_dir_entries(&root), Vec::<String>::new());
    }
}

/// A valid obfuscation key for a planted config. No test reads it back.
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// A configured host whose `[server]` table has `extra` after the certificate pair.
fn configured_root_with(name: &str, extra: &str) -> Scratch {
    let root = configured_root(name, "");
    let path = root.join("etc/volto/config.toml");
    let text = fs::read_to_string(&path).expect("the planted config");
    let at = text
        .find("\n[auth]")
        .expect("the planted config has [auth]");
    fs::write(&path, format!("{}\n{extra}{}", &text[..at], &text[at..]))
        .expect("the planted config must be writable");
    root
}

/// On a host that has a config, `--fec` follows the rule of the other first-install options: the
/// config is never rewritten. A config without `fec = true` gets the steps by hand, which restart
/// the service, since a reload does not change `fec`. A config that sets it gets no step. Every run
/// prints the `bauta` file and the summary from what the config holds, with `--fec` or without it.
/// Without a key in the config or `--obfuscation-key` beside it, `--fec` is refused before
/// anything changes.
#[test]
fn fec_on_a_configured_host_writes_nothing_and_follows_the_config() {
    let keyed = format!("obfuscation_key = \"{KEY}\"\n");
    let on = format!("{keyed}fec = true\n");
    let steps = "--fec writes nothing on a host that has a config.";
    for (name, extra, args, has_steps, fec_on) in [
        ("options-fec-on", on.as_str(), &["--fec"][..], false, true),
        ("options-fec-on-plain", on.as_str(), &[][..], false, true),
        (
            "options-fec-off",
            keyed.as_str(),
            &["--fec"][..],
            true,
            false,
        ),
        (
            "options-fec-off-plain",
            keyed.as_str(),
            &[][..],
            false,
            false,
        ),
    ] {
        let root = configured_root_with(name, extra);
        let stubs = plant_root_stubs(&root, 0, "active");
        let config_path = root.join("etc/volto/config.toml");
        let before = fs::read(&config_path).expect("the planted config");
        let entries = conf_dir_entries(&root);

        let output = run_full_install_with_stubs(&root, &stubs, args);

        let stdout = stdout_of(&output);
        assert!(output.status.success(), "{name}: {}", stderr_of(&output));
        assert_eq!(fs::read(&config_path).ok(), Some(before), "{name}");
        assert_eq!(
            conf_dir_entries(&root),
            entries,
            "{name}: no file may appear"
        );
        assert_eq!(stdout.contains(steps), has_steps, "{name}: {stdout}");
        if has_steps {
            for expected in [
                "set fec = true under [server] in ",
                "systemctl restart volto (a reload does not change fec)",
            ] {
                assert!(stdout.contains(expected), "{name}: {expected:?}: {stdout}");
            }
        }
        assert_eq!(
            stdout.contains("sets fec = true already, so there is nothing to add"),
            fec_on && !args.is_empty(),
            "{name}: {stdout}"
        );
        let block = bauta_block(&stdout);
        assert_eq!(
            block.lines().any(|line| line == "  fec = true"),
            fec_on,
            "{name}: {block}"
        );
        toml::from_str::<toml::Table>(&block)
            .unwrap_or_else(|error| panic!("{name}: the bauta block must be TOML: {error}"));
        assert_fec_summary(&stdout, fec_on);
    }

    let root = configured_root_with("options-fec-no-key", "");
    let stubs = plant_root_stubs(&root, 0, "active");
    let config_path = root.join("etc/volto/config.toml");
    let before = fs::read(&config_path).expect("the planted config");
    let output = run_full_install_with_stubs(&root, &stubs, &["--fec"]);
    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("--fec needs an obfuscation key")
            && stderr.contains("found none in ")
            && stderr.contains("that it can read")
            && stderr.contains("obfuscation_key = \"...\" at the start of its line")
            && stderr.contains("add --obfuscation-key"),
        "{stderr}"
    );
    assert_eq!(fs::read(&config_path).ok(), Some(before));
    assert!(
        !stdout_of(&output).contains("==> installing"),
        "the refusal must come before the run changes anything: {}",
        stdout_of(&output)
    );
}

/// The kept config's `fec` is read from an uncommented `fec = true` alone, a comment after the
/// value included: a commented `#fec = true` and `fec = false` leave the `bauta` file and the
/// summary without FEC, and `fec = true` with a comment after it puts FEC in both.
#[test]
fn a_kept_config_turns_fec_on_only_with_an_uncommented_true() {
    let keyed = format!("obfuscation_key = \"{KEY}\"\n");
    for (name, line, on) in [
        ("options-fec-commented", "#fec = true\n", false),
        ("options-fec-false", "fec = false\n", false),
        ("options-fec-trailing", "fec = true  # on for bauta\n", true),
    ] {
        let root = configured_root_with(name, &format!("{keyed}{line}"));
        let stubs = plant_root_stubs(&root, 0, "active");

        let output = run_full_install_with_stubs(&root, &stubs, &[]);

        let stdout = stdout_of(&output);
        assert!(output.status.success(), "{name}: {}", stderr_of(&output));
        let block = bauta_block(&stdout);
        assert_eq!(
            block.lines().any(|printed| printed == "  fec = true"),
            on,
            "{name}: {block}"
        );
        assert_fec_summary(&stdout, on);
    }
}

/// `--fec` beside `--obfuscation-key` on a host whose config holds no key is not refused: the key
/// the steps add is the one `fec` needs. Both sets of steps are printed, and the config is not
/// changed.
#[test]
fn fec_with_the_key_option_on_a_configured_host_without_a_key_prints_both_steps() {
    let root = configured_root_with("options-fec-both-steps", "");
    let stubs = plant_root_stubs(&root, 0, "active");
    let config_path = root.join("etc/volto/config.toml");
    let before = fs::read(&config_path).expect("the planted config");
    let entries = conf_dir_entries(&root);

    let output = run_full_install_with_stubs(&root, &stubs, &["--fec", "--obfuscation-key"]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(fs::read(&config_path).ok(), Some(before));
    assert_eq!(conf_dir_entries(&root), entries, "no file may appear");
    for expected in [
        "--obfuscation-key writes nothing on a host that has a config.",
        "systemctl restart volto (a reload does not change the key)",
        "--fec writes nothing on a host that has a config.",
        "set fec = true under [server] in ",
        "systemctl restart volto (a reload does not change fec)",
    ] {
        assert!(
            stdout.contains(expected),
            "the run must print {expected:?}: {stdout}"
        );
    }
}

/// On a host that has a config, `--session-auth` writes nothing and prints reload steps only when
/// `session_auth = true` is not already set in the config.
#[test]
fn session_auth_on_a_configured_host_writes_nothing_and_follows_the_config() {
    let steps = "--session-auth writes nothing on a host that has a config.";
    for (name, extra, args, has_steps, already_on) in [
        (
            "options-session-auth-on",
            "session_auth = true\n",
            &["--session-auth"][..],
            false,
            true,
        ),
        (
            "options-session-auth-off",
            "",
            &["--session-auth"][..],
            true,
            false,
        ),
        (
            "options-session-auth-commented",
            "#session_auth = true\n",
            &["--session-auth"][..],
            true,
            false,
        ),
    ] {
        let root = configured_root_with(name, extra);
        let stubs = plant_root_stubs(&root, 0, "active");
        let config_path = root.join("etc/volto/config.toml");
        let before = fs::read(&config_path).expect("the planted config");
        let entries = conf_dir_entries(&root);

        let output = run_full_install_with_stubs(&root, &stubs, args);

        let stdout = stdout_of(&output);
        assert!(output.status.success(), "{name}: {}", stderr_of(&output));
        assert_eq!(fs::read(&config_path).ok(), Some(before), "{name}");
        assert_eq!(
            conf_dir_entries(&root),
            entries,
            "{name}: no file may appear"
        );
        assert_eq!(stdout.contains(steps), has_steps, "{name}: {stdout}");
        if has_steps {
            for expected in [
                "set session_auth = true under [server] in ",
                "systemctl reload volto",
            ] {
                assert!(stdout.contains(expected), "{name}: {expected:?}: {stdout}");
            }
        }
        assert_eq!(
            stdout.contains("sets session_auth = true already, so there is nothing to add"),
            already_on,
            "{name}: {stdout}"
        );
        assert_eq!(
            has_line(
                &stdout,
                "session_auth: on, for a bauta client (authenticate once per QUIC connection)",
            ),
            already_on,
            "{name}: summary line must match config state:\n{stdout}"
        );
    }
}
