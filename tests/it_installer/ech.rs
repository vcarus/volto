//! `--ech-public-name`: the key, the config that names it, and the refusals before
//! anything is written.

use super::*;

/// What is in `root`'s `/etc/volto`, by file name.
fn conf_dir_entries(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(root.join("etc/volto"))
        .expect("the config directory must be readable")
        .map(|entry| {
            entry
                .expect("a directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// `--ech-public-name` turns the example's commented `ech_key` line into one
/// that names the key file the install writes. Without the option the line
/// stays a comment and the config sets no key.
#[test]
fn the_ech_option_points_the_generated_config_at_the_key_file() {
    let with = generated_config(&["--ech-public-name", ECH_PUBLIC_NAME]);
    let config: Config = toml::from_str(&with).expect("the generated config must parse");
    assert_eq!(
        config.server.ech_key.as_deref(),
        Some(Path::new("/etc/volto/ech.pem")),
        "the config must name the key file: {with}"
    );

    let without = generated_config(&[]);
    let config: Config = toml::from_str(&without).expect("the generated config must parse");
    assert_eq!(config.server.ech_key, None);
    assert!(
        without
            .lines()
            .any(|line| line == "#ech_key = \"/etc/volto/ech.pem\""),
        "without the option the example's line must stay a comment: {without}"
    );
}

/// A first install with `--ech-public-name` sets ECH up in one run: the key
/// file beside the certificate, a config that names it and that the binary
/// loads, and `ech-config` on the policy line. A later run without the option
/// reads the key out of the config and prints the line with it again.
///
/// Without a terminal the list is not printed, for the reason the password is
/// not: it is what lets a client in. The line then names the command that
/// prints it.
#[test]
fn a_first_install_with_the_ech_option_sets_up_ech_in_one_run() {
    let root = host_root("ech-first");
    let stubs = plant_root_stubs(&root, 0, "active");
    let key = root.join("etc/volto/ech.pem");
    let config_path = root.join("etc/volto/config.toml");

    let output = run_full_install_with_stubs(
        &root,
        &stubs,
        &["--sni", "volto.test", "--ech-public-name", ECH_PUBLIC_NAME],
    );

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        fs::metadata(&key)
            .expect("the ECH key file must exist")
            .permissions()
            .mode()
            & 0o777,
        0o640,
        "the service reads the key through its group"
    );
    let chown = fs::read_to_string(stubs.join("chown.log")).unwrap_or_default();
    assert!(
        chown.contains(&format!("root:volto {}\n", key.display())),
        "the key must go to root:volto: {chown}"
    );
    let config: Config =
        toml::from_str(&fs::read_to_string(&config_path).expect("the installed config"))
            .expect("the installed config parses");
    assert_eq!(config.server.ech_key.as_deref(), Some(key.as_path()));
    let check = run_within_deadline(
        Command::new(real_binary())
            .arg("--check-config")
            .arg("--config")
            .arg(&config_path)
            .env_remove("RUST_LOG"),
    );
    assert!(
        check.status.success(),
        "the binary must load the installed config with its ECH key: {}",
        stderr_of(&check)
    );
    let list = ech_config_list(&key);
    assert!(list.len() > 40, "an ECHConfigList in base64: {list:?}");
    let placeholder = format!(
        "ech-config=<run: volto ech-config {}>, username=",
        key.display()
    );
    assert!(
        stdout.contains(&placeholder),
        "the policy line must carry ech-config and say where the list comes from: {stdout}"
    );
    assert!(
        !stdout.contains(&list),
        "the list reached a stdout that is not a terminal:\n{stdout}"
    );

    let again = run_full_install_with_stubs(&root, &stubs, &["--sni", "volto.test"]);

    assert!(again.status.success(), "{}", stderr_of(&again));
    assert!(
        stdout_of(&again).contains(&placeholder),
        "a re-run must read the key out of the config: {}",
        stdout_of(&again)
    );
    assert_eq!(ech_config_list(&key), list, "a re-run must keep the key");
}

/// On a terminal the policy line carries the ECHConfigList itself, and the
/// password, ready to paste.
///
/// Every other test here runs the installer on a pipe, where both print as a
/// pointer to where they are. Python's `pty.spawn` gives this run a terminal
/// and copies what it prints. The test is skipped, with the reason printed,
/// only when no `python3` is on `PATH`.
#[test]
fn on_a_terminal_the_policy_line_carries_the_ech_config_list() {
    if !python3_on_path("on_a_terminal_the_policy_line_carries_the_ech_config_list") {
        return;
    }
    let root = host_root("ech-terminal");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_install_on_a_terminal(
        &root,
        &stubs,
        &[
            "-u",
            "alice",
            "-w",
            "correct-horse-battery",
            "--sni",
            "volto.test",
            "--ech-public-name",
            ECH_PUBLIC_NAME,
        ],
    );

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{stdout}\n{}", stderr_of(&output));
    let list = ech_config_list(&root.join("etc/volto/ech.pem"));
    let expected = format!("ech-config={list}, username=alice, password=correct-horse-battery");
    assert!(
        stdout.contains(&expected),
        "a terminal must get the line with the list and the password in it: {stdout}"
    );
}

/// A config regenerated on a host that has an ECH key, without the option,
/// does not name the key, and the run says so: clients that send ECH would
/// otherwise stop connecting with nothing printed about it.
#[test]
fn a_regenerated_config_that_leaves_an_ech_key_unused_is_pointed_out() {
    let root = host_root("ech-unused");
    let stubs = plant_root_stubs(&root, 0, "active");
    let key = root.join("etc/volto/ech.pem");
    fs::write(&key, "a key file from an earlier install\n").expect("the key must be writable");

    let output = run_full_install_with_stubs(&root, &stubs, &["--sni", "volto.test"]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        stdout.contains(&format!(
            "{} exists and the new config will not name it",
            key.display()
        )) && stdout.contains("--ech-public-name"),
        "the run must say that the key is left unused and how to keep it: {stdout}"
    );
    assert!(!stdout.contains("ech-config="), "{stdout}");
}

/// On a host that already has a config, `--ech-public-name` writes nothing:
/// the config is the operator's, and the run says how to add ECH to it.
#[test]
fn the_ech_option_on_a_configured_host_writes_nothing_and_says_what_to_do() {
    let root = configured_root("ech-configured", "");
    let stubs = plant_root_stubs(&root, 0, "active");
    let config_path = root.join("etc/volto/config.toml");
    let before = fs::read(&config_path).expect("the planted config");
    let entries = conf_dir_entries(&root);

    let output =
        run_full_install_with_stubs(&root, &stubs, &["--ech-public-name", ECH_PUBLIC_NAME]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(fs::read(&config_path).ok(), Some(before));
    assert_eq!(conf_dir_entries(&root), entries, "no key file may appear");
    assert!(
        stdout.contains(&format!(
            "ech-keygen --public-name {ECH_PUBLIC_NAME} --out "
        )),
        "the run must give the command that makes the key: {stdout}"
    );
    assert!(
        !stdout.contains("ech-config="),
        "a config without an ECH key gives a policy line without ech-config: {stdout}"
    );
}

/// A public name that is not a host name is refused before anything is
/// generated, by the flags that stop early as well.
#[test]
fn a_public_name_that_is_not_a_host_name_is_refused_before_anything_is_written() {
    for name in ["two words", "a..b", "-a.example", "192.0.2.1", ""] {
        let (ok, config, stderr) = print_config(&["--ech-public-name", name]);
        assert!(
            !ok && config.is_empty() && stderr.contains("ECH public name"),
            "{name:?} must be refused by name, with no config printed: {stderr}"
        );
    }

    let root = host_root("ech-bad-name");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &["--ech-public-name", "a..b"]);

    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("ECH public name"),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(conf_dir_entries(&root), Vec::<String>::new());
}

/// A volto without `ech-keygen` cannot make the key, so the run stops before
/// it writes anything, the certificate included.
#[test]
fn a_binary_without_ech_keygen_is_refused_before_anything_is_written() {
    let root = host_root("ech-old-binary");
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
                "--ech-public-name",
                ECH_PUBLIC_NAME,
            ])
            .env("VOLTO_INSTALL_ROOT", &*root)
            .env("PATH", path_with_stubs(&stubs)),
    );

    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("ech-keygen"),
        "the refusal must name what the binary lacks: {}",
        stderr_of(&output)
    );
    assert_eq!(conf_dir_entries(&root), Vec::<String>::new());
}

/// A symbolic link where the key belongs is refused, and the file it points at
/// is not changed.
///
/// A host on the old layout, where the service user owned `/etc/volto`, may
/// hold such a link to a file of root's. `test -f` follows the link, and the
/// run's `chown` and `chmod` would then act on the link's target.
#[test]
fn a_symbolic_link_in_place_of_the_key_is_refused() {
    let root = scratch_tree(
        "install",
        "key-symlink",
        &[
            "etc/volto",
            "usr/local/bin",
            "etc/systemd/system",
            "outside",
        ],
    );
    let dir = root.join("etc/volto");
    fs::write(dir.join("cert.pem"), "not a certificate\n").expect("plant the certificate");
    let target = root.join("outside/shadow");
    fs::write(&target, "root's file\n").expect("plant the link target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("target mode");
    std::os::unix::fs::symlink(&target, dir.join("key.pem")).expect("plant the link");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &["--sni", "volto.test"]);

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("is a symbolic link; refusing to use it"),
        "the refusal must say why: {stderr}"
    );
    assert_eq!(
        fs::metadata(&target)
            .expect("the target")
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "the link's target must keep its mode: {stderr}"
    );
    let chown = fs::read_to_string(stubs.join("chown.log")).unwrap_or_default();
    assert!(
        !chown.contains("key.pem"),
        "nothing may chown through the link: {chown}"
    );
    assert!(
        !dir.join("config.toml").exists(),
        "no config may be written"
    );
}

/// The certificate name must be a host name before it reaches openssl.
///
/// `--sni 'a.example,IP:192.0.2.1'` would put an IP address into the
/// certificate's subjectAltName, a `/` would add subject fields to `-subj`, and
/// either would go into the printed policy line as well.
#[test]
fn a_certificate_name_that_is_not_a_host_name_is_refused() {
    let long_label = format!("{}.example", "a".repeat(64));
    let too_long = vec!["abcdefghi"; 26].join(".");
    for name in [
        "a.example,IP:192.0.2.1",
        "a.example/O=Somebody",
        "-leading.example",
        "trailing-.example",
        "a..example",
        ".example",
        "example.",
        "192.0.2.1",
        "under_score.example",
        "spa ce.example",
        long_label.as_str(),
        too_long.as_str(),
    ] {
        let root = host_root("bad-sni");
        let stubs = plant_root_stubs(&root, 0, "active");
        let output = run_full_install_with_stubs(&root, &stubs, &["--sni", name]);

        let stderr = stderr_of(&output);
        assert!(
            !output.status.success(),
            "{name:?} must be refused: {}",
            stdout_of(&output)
        );
        assert!(
            stderr.contains("the certificate name must be a host name"),
            "{name:?}: the refusal must say why: {stderr}"
        );
        assert!(
            !root.join("etc/volto/cert.pem").exists(),
            "{name:?}: no certificate may be generated"
        );
    }

    for name in ["volto.test", "a-b.example", "x", "A1.example.org"] {
        let root = host_root("good-sni");
        let stubs = plant_root_stubs(&root, 0, "active");
        let output = run_full_install_with_stubs(&root, &stubs, &["--sni", name]);
        assert!(output.status.success(), "{name:?}: {}", stderr_of(&output));
    }
}

/// The generated EC certificate asserts digitalSignature and not
/// keyEncipherment.
///
/// RFC 8446 section 4.4.2.2 asks that "the digitalSignature bit MUST be set if
/// the Key Usage extension is present". keyEncipherment is the RSA key
/// transport bit, which an EC key cannot perform.
#[test]
fn the_generated_certificate_asserts_only_digital_signature() {
    let root = host_root("key-usage");
    let stubs = plant_root_stubs(&root, 0, "active");
    let output = run_full_install_with_stubs(&root, &stubs, &["--sni", "volto.test"]);
    assert!(output.status.success(), "{}", stderr_of(&output));

    let text = Command::new("openssl")
        .args(["x509", "-noout", "-text", "-in"])
        .arg(root.join("etc/volto/cert.pem"))
        .output()
        .expect("openssl must be runnable");
    let text = stdout_of(&text);
    assert!(
        text.contains("Digital Signature"),
        "the certificate must assert digitalSignature:\n{text}"
    );
    assert!(
        !text.contains("Key Encipherment"),
        "an EC certificate must not assert keyEncipherment:\n{text}"
    );
}
