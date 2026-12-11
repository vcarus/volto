//! The first-install options `--ml-dsa`, `--obfuscation-key`, `--sni-gate` and `--require-ech`:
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

/// Whether `key` is the base64 of exactly 32 bytes: 43 characters of the standard alphabet, the
/// last of which carries four zero bits, and one `=`.
fn is_a_32_byte_key(key: &str) -> bool {
    key.len() == 44
        && key.ends_with('=')
        && key[..43]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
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
    let cases: [(&[&str], Vec<&str>); 5] = [
        (&["--ml-dsa"], ml_dsa.to_vec()),
        (&["--obfuscation-key"], vec![]),
        (&["--sni", "volto.test", "--sni-gate"], gate.to_vec()),
        (
            &["--ech-public-name", ECH_PUBLIC_NAME, "--require-ech"],
            require.to_vec(),
        ),
        (ALL_OPTIONS, [&ml_dsa[..], &gate, &require].concat()),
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
        ("SNI_GATE", "1"),
        ("REQUIRE_ECH", "1"),
    ]);
    assert!(on.status.success(), "{}", stderr_of(&on));
    let config = stdout_of(&on);
    for line in [
        "ml_dsa_cert = \"/etc/volto/ml-dsa-cert.pem\"",
        "expected_sni = [\"volto.internal\"]",
        "require_ech = true",
    ] {
        assert!(has_line(&config, line), "no line {line:?}:\n{config}");
    }
    assert!(obfuscation_key_of(&config).is_some(), "{config}");

    let off = run(&[
        ("ML_DSA", "0"),
        ("OBFUSCATION_KEY", "0"),
        ("SNI_GATE", "0"),
        ("REQUIRE_ECH", "0"),
    ]);
    assert!(off.status.success(), "{}", stderr_of(&off));
    let config = stdout_of(&off);
    for line in [
        "#ml_dsa_cert = \"/etc/volto/ml-dsa-cert.pem\"",
        "#obfuscation_key = \"replace-me-with-the-output-of-openssl-rand\"",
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
    ] {
        assert!(has_line(&config, &line), "no line {line:?}:\n{config}");
    }
    let key = obfuscation_key_of(&config).expect("the config must hold the key");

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
    write_executable(&stubs.join("ufw"), "#!/bin/sh\nexit 0\n");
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
