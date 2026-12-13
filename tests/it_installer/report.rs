//! The report the installer prints: the Surge policy line and the sing-box outbound, with and
//! without a terminal.

use super::*;

/// A run on a host that has a config keeps that config, so the firewall opens and the report names
/// the port it listens on. A config whose port the run cannot read is refused before anything on
/// the host changes, and `--port` gets past that refusal.
#[test]
fn a_run_on_a_configured_host_opens_and_reports_the_port_of_its_config() {
    let root = configured_root("rerun-port", "");
    let config = root.join("etc/volto/config.toml");
    let text = fs::read_to_string(&config).expect("the planted config");
    let listen = |value: &str| {
        let edited = text.replace("listen = \"127.0.0.1:443\"", &format!("listen = {value}"));
        assert_ne!(
            edited, text,
            "the planted listen line must be the one edited"
        );
        fs::write(&config, edited).expect("the config must be writable");
    };
    listen("\"127.0.0.1:4433\"");
    let stubs = plant_root_stubs(&root, 0, "active");
    let opened = stubs.join("ufw.log");
    write_executable(
        &stubs.join("ufw"),
        &format!(
            "#!/bin/sh\n\
             [ \"$1\" = status ] && echo 'Status: active' && exit 0\n\
             printf '%s\\n' \"$*\" >> '{}'\n",
            opened.display()
        ),
    );

    let output = run_full_install_with_stubs(&root, &stubs, &[]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        fs::read_to_string(&opened).unwrap_or_default(),
        "allow 4433/udp\n",
        "{stdout}"
    );
    assert!(
        stdout.contains(", 4433, sni=") && stdout.contains("\"server_port\": 4433,"),
        "the report must name the port of the config: {stdout}"
    );

    listen("'127.0.0.1:4433'");
    fs::write(&opened, "").expect("the log must be writable");

    let output = run_full_install_with_stubs(&root, &stubs, &[]);

    assert!(
        !output.status.success() && !stdout_of(&output).contains("==> installing"),
        "{}",
        stdout_of(&output)
    );
    assert!(
        stderr_of(&output).contains("pass the port it listens on with --port"),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(fs::read_to_string(&opened).unwrap_or_default(), "");

    let output = run_full_install_with_stubs(&root, &stubs, &["--port", "4433"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        fs::read_to_string(&opened).unwrap_or_default(),
        "allow 4433/udp\n"
    );
}

/// An active ufw on a host whose locale is not English is still found and opened. ufw is Python,
/// and Python's gettext takes the first of `LANGUAGE`, `LC_ALL`, `LC_MESSAGES` and `LANG` that is
/// set and not empty; the stand-in answers by that rule. `LANGUAGE` and `LANG` both name French
/// here, so a run that forces only one of `LANGUAGE` and `LC_ALL` still reads the French line.
#[test]
fn an_active_ufw_is_found_whatever_the_locale() {
    let root = configured_root("ufw-locale", "");
    let stubs = plant_root_stubs(&root, 0, "active");
    let opened = stubs.join("ufw.log");
    write_executable(
        &stubs.join("ufw"),
        &format!(
            "#!/bin/sh\n\
             if [ \"$1\" = status ]; then\n\
             \x20 for value in \"$LANGUAGE\" \"$LC_ALL\" \"$LC_MESSAGES\" \"$LANG\"; do\n\
             \x20   [ -n \"$value\" ] && break\n\
             \x20 done\n\
             \x20 case \"$value\" in\n\
             \x20   ''|C|C.*|POSIX) echo 'Status: active' ;;\n\
             \x20   *) echo 'Statut : actif' ;;\n\
             \x20 esac\n\
             \x20 exit 0\n\
             fi\n\
             printf '%s\\n' \"$*\" >> '{}'\n",
            opened.display()
        ),
    );

    let output = run_within_deadline(
        installer(&installer_script())
            .args([
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
                "-u",
                "alice",
                "-w",
                "correct-horse-battery",
            ])
            .env("VOLTO_INSTALL_ROOT", &root)
            .env("PATH", path_with_stubs(&stubs))
            .env("LANGUAGE", "fr")
            .env("LANG", "fr_FR.UTF-8")
            .env_remove("LC_ALL")
            .env_remove("LC_MESSAGES"),
    );

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        fs::read_to_string(&opened).unwrap_or_default(),
        "allow 443/udp\n",
        "the active ufw must be opened: {stdout}"
    );
    assert!(stdout.contains("ufw: allowed 443/udp"), "{stdout}");
}

/// An active ufw whose status is longer than a pipe holds is still found and opened. The stand-in
/// writes about 200 KiB of rules after its status line, and fails when the pipe it writes to is
/// closed, as a writer does that is not the last to read it.
#[test]
fn an_active_ufw_with_a_long_rule_set_is_found() {
    let root = configured_root("ufw-long", "");
    let stubs = plant_root_stubs(&root, 0, "active");
    let opened = stubs.join("ufw.log");
    write_executable(
        &stubs.join("ufw"),
        &format!(
            "#!/bin/sh\n\
             if [ \"$1\" = status ]; then\n\
             \x20 echo 'Status: active'\n\
             \x20 awk 'BEGIN {{ for (i = 0; i < 2500; i++) printf \"%-60s ALLOW IN    Anywhere\\n\", \"10.0.\" i }}' || exit 1\n\
             \x20 exit 0\n\
             fi\n\
             printf '%s\\n' \"$*\" >> '{}'\n",
            opened.display()
        ),
    );

    let output = run_full_install_with_stubs(&root, &stubs, &[]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        fs::read_to_string(&opened).unwrap_or_default(),
        "allow 443/udp\n",
        "the active ufw must be opened: {stdout}"
    );
    assert!(stdout.contains("ufw: allowed 443/udp"), "{stdout}");
}

/// A ufw that is installed and not active is left alone: `Status: inactive` holds the word
/// `active`, and is no active ufw.
#[test]
fn an_inactive_ufw_is_left_alone() {
    let root = configured_root("ufw-inactive", "");
    let stubs = plant_root_stubs(&root, 0, "active");
    let calls = stubs.join("ufw.log");
    write_executable(
        &stubs.join("ufw"),
        &format!(
            "#!/bin/sh\n\
             if [ \"$1\" = status ]; then\n\
             \x20 echo 'Status: inactive'\n\
             \x20 exit 0\n\
             fi\n\
             printf '%s\\n' \"$*\" >> '{}'\n",
            calls.display()
        ),
    );

    let output = run_full_install_with_stubs(&root, &stubs, &[]);

    let (stdout, stderr) = (stdout_of(&output), stderr_of(&output));
    assert!(output.status.success(), "{stderr}");
    assert_eq!(
        fs::read_to_string(&calls).unwrap_or_default(),
        "",
        "an inactive ufw must not be changed: {stdout}{stderr}"
    );
    assert!(
        format!("{stdout}{stderr}").contains("no active ufw detected"),
        "{stdout}{stderr}"
    );
}

/// A run on a host that has a config and keeps its certificate uses the first DNS name of that
/// certificate for its report, and not the default. A certificate it cannot read names the
/// certificate `<unknown>` in the report.
#[test]
fn a_run_that_keeps_the_certificate_reports_the_name_on_it() {
    let root = configured_root("rerun-name", "");
    let dir = root.join("etc/volto");
    plant_certificate_for(&dir, &["host.example", "other.example"]);
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &[]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        stdout.contains(", sni=host.example, ")
            && stdout.contains("\"server_name\": \"host.example\",")
            && !stdout.contains("volto.internal"),
        "the report must name the certificate's name: {stdout}"
    );

    plant_placeholder_certificates(&dir);
    let output = run_full_install_with_stubs(&root, &stubs, &[]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        stdout.contains(", sni=<unknown>, ") && stdout.contains("\"server_name\": \"<unknown>\","),
        "an unreadable certificate's name must print as <unknown>: {stdout}"
    );
}

/// The name of a kept certificate is the first DNS entry of its subjectAltName that the installer
/// accepts, wherever it stands: after an IP address, and after a DNS name that is no host name.
/// The report says where the name came from.
#[test]
fn a_kept_certificate_is_named_by_its_first_dns_name_the_installer_accepts() {
    let root = configured_root("rerun-name-later", "");
    plant_certificate_for(
        &root.join("etc/volto"),
        &[
            "127.0.0.1",
            "*.wild.example",
            "host.example",
            "other.example",
        ],
    );
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &[]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        stdout.contains(", sni=host.example, ")
            && stdout.contains("\"server_name\": \"host.example\",")
            && stdout.contains("name:        host.example  (the first DNS name of ")
            && !stdout.contains("volto.internal"),
        "the report must name the certificate's first DNS name it accepts: {stdout}"
    );
}

/// A run with `--sni-gate` and `--ml-dsa` on a host that keeps a certificate whose name it cannot
/// read, and with no terminal to ask: every place the name goes says `<unknown>` or says which
/// name belongs there, and none prints a default.
#[test]
fn an_unknown_name_without_a_terminal_prints_no_default_anywhere() {
    let root = configured_root("rerun-name-unknown", "");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &["--sni-gate", "--ml-dsa"]);

    let (stdout, stderr) = (stdout_of(&output), stderr_of(&output));
    assert!(output.status.success(), "{stderr}");
    assert!(
        !stdout.contains("volto.internal") && !stderr.contains("volto.internal"),
        "no step may print the default name: {stdout}{stderr}"
    );
    for printed in [
        "==> installing volto (self-signed, sni=<unknown>,",
        "set expected_sni = [\"<the name on ",
        "volto ml-dsa-keygen --name <the name on ",
        ", sni=<unknown>, ",
        "name:        <unknown>  (",
    ] {
        assert!(
            stdout.contains(printed),
            "{printed:?} must be printed: {stdout}"
        );
    }
}

/// A run that writes a config beside a certificate it keeps, as after the config was removed to be
/// made again, writes the name on that certificate into the config.
#[test]
fn a_config_written_beside_a_kept_certificate_names_that_certificate() {
    let root = host_root("regenerate-name");
    plant_certificate_for(&root.join("etc/volto"), &["host.example"]);
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &["--sni-gate"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    let config = fs::read_to_string(root.join("etc/volto/config.toml")).expect("the config");
    assert!(
        config.contains("expected_sni = [\"host.example\"]") && !config.contains("volto.internal"),
        "the config must name the kept certificate's name: {config}"
    );
}

/// The same run beside a kept certificate whose name it cannot read, with no terminal to ask,
/// stops before it changes anything and names `--sni`.
#[test]
fn a_config_beside_a_kept_certificate_with_no_name_is_not_written() {
    let root = host_root("regenerate-name-unknown");
    let dir = root.join("etc/volto");
    plant_placeholder_certificates(&dir);
    let before = conf_dir_entries(&root);
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &["--sni-gate"]);

    let (stdout, stderr) = (stdout_of(&output), stderr_of(&output));
    assert!(!output.status.success(), "{stdout}");
    assert!(
        stderr.contains("could not be read, and this run keeps it, so the new ")
            && stderr.contains("pass the name the clients send as SNI with --sni"),
        "{stderr}"
    );
    assert!(!stdout.contains("==> installing"), "{stdout}");
    assert_eq!(conf_dir_entries(&root), before);
    assert_eq!(
        fs::read_to_string(dir.join("cert.pem")).expect("the certificate"),
        "not a certificate\n"
    );
    assert!(!root.join("usr/local/bin/volto").exists());
    assert!(!root.join("etc/systemd/system/volto.service").exists());
}

/// A `--force` run without `--sni` puts the old certificate's name on the new one, read the way a
/// kept certificate's name is, because the kept config's `expected_sni` and every client hold that
/// name. The report says where the name came from.
#[test]
fn a_forced_run_puts_the_old_certificates_name_on_the_new_one() {
    let root = configured_root("force-name", "");
    let dir = root.join("etc/volto");
    plant_certificate_for(&dir, &["127.0.0.1", "host.example", "other.example"]);
    let old = fs::read(dir.join("cert.pem")).expect("the planted certificate");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &["--force"]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_ne!(
        fs::read(dir.join("cert.pem")).expect("the new certificate"),
        old,
        "--force must regenerate the certificate"
    );
    let text = certificate_text(&dir.join("cert.pem"));
    assert!(
        text.contains("DNS:host.example") && !text.contains("volto.internal"),
        "the new certificate must carry the old one's name: {text}"
    );
    for printed in [
        "==> installing volto (self-signed, sni=host.example,",
        ", sni=host.example, ",
        "\"server_name\": \"host.example\",",
        "name:        host.example  (the first DNS name of ",
        ", which this run replaced)",
    ] {
        assert!(
            stdout.contains(printed),
            "{printed:?} must be printed: {stdout}"
        );
    }
    assert!(!stdout.contains("volto.internal"), "{stdout}");
}

/// A `--force` run without `--sni` over a certificate whose name it cannot read, and with no
/// terminal to ask, stops before it changes anything and names `--sni`: a default name on the new
/// certificate would be one no client sends.
#[test]
fn a_forced_run_over_a_certificate_with_no_name_stops_without_a_terminal() {
    let root = configured_root("force-name-unknown", "");
    let before = conf_dir_entries(&root);
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &["--force"]);

    let (stdout, stderr) = (stdout_of(&output), stderr_of(&output));
    assert!(!output.status.success(), "{stdout}");
    assert!(
        stderr.contains(
            "the new certificate needs a name -- pass the name the clients send as SNI with --sni"
        ),
        "{stderr}"
    );
    assert!(!stdout.contains("==> installing"), "{stdout}");
    assert_eq!(conf_dir_entries(&root), before);
    assert_eq!(
        fs::read_to_string(root.join("etc/volto/cert.pem")).expect("the certificate"),
        "not a certificate\n"
    );
}

/// The report must survive a certificate that openssl cannot read.
///
/// Under `set -euo pipefail` the plain assignments that read the fingerprint and the expiry end the
/// script when `openssl x509` fails. By that point the certificate may have been regenerated and
/// the service restarted, so the exit is silent, prints no fingerprint, and lands exactly when
/// every client's pinned fingerprint has just gone stale. The report is the point of a re-run.
///
/// The run writes a config beside the certificate it keeps, so `--sni` gives the name the
/// certificate cannot.
#[test]
fn an_unreadable_certificate_still_prints_the_report() {
    let root = host_root("corrupt-certificate");
    let conf_dir = root.join("etc/volto");
    fs::write(conf_dir.join("cert.pem"), "not a certificate\n").expect("cert must be writable");
    fs::write(conf_dir.join("key.pem"), "not a key\n").expect("key must be writable");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &["--sni", "volto.test"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("certificate: <unknown>"),
        "an unreadable certificate must print <unknown> rather than end the run: {stdout}"
    );
    assert!(
        stdout.contains("expires:     <unknown>"),
        "an unreadable expiry must print <unknown>: {stdout}"
    );
    assert!(
        stdout.contains("==> done"),
        "the report must print: {stdout}"
    );
}

/// The sing-box outbound the report printed, read by Python's `json` module and written back with
/// its keys sorted and its non-ASCII characters as they are, so a test can compare it with
/// [`expected_sing_box_outbound`].
///
/// The object is the lines from `  {` to `  }` after the report's
/// `sing-box outbound` heading. A run on a terminal ends its lines in `\r\n`.
fn printed_sing_box_outbound(root: &Path, stdout: &str) -> String {
    let lines: Vec<&str> = stdout
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    let heading = lines
        .iter()
        .position(|line| line.starts_with("sing-box outbound"))
        .unwrap_or_else(|| panic!("the report must print a sing-box outbound: {stdout}"));
    let open = heading
        + lines[heading..]
            .iter()
            .position(|line| *line == "  {")
            .unwrap_or_else(|| panic!("the outbound must open with `  {{`: {stdout}"));
    let close = open
        + lines[open..]
            .iter()
            .position(|line| *line == "  }")
            .unwrap_or_else(|| panic!("the outbound must close with `  }}`: {stdout}"));
    let object = root.join("outbound.json");
    fs::write(&object, lines[open..=close].join("\n")).expect("the object must be writable");

    let output = run_within_deadline(
        Command::new("python3")
            .args([
                "-I",
                "-c",
                "import json, sys\n\
                 with open(sys.argv[1], encoding='utf-8') as f:\n\
                 \x20   print(json.dumps(json.load(f), sort_keys=True, ensure_ascii=False))",
            ])
            .arg(&object)
            .stdin(Stdio::null()),
    );
    assert!(
        output.status.success(),
        "the printed outbound must be valid JSON: {}\n{}",
        stderr_of(&output),
        lines[open..=close].join("\n")
    );
    stdout_of(&output).trim_end().to_owned()
}

/// The outbound the report must print, in the form [`printed_sing_box_outbound`] gives. No value
/// here needs a JSON escape: the tests choose them so, and the installer refuses `"` and `\` in a
/// credential.
fn expected_sing_box_outbound(
    server: &str,
    username: &str,
    password: &str,
    pin: &str,
    ech_list: Option<&str>,
) -> String {
    let ech = ech_list.map_or(String::new(), |list| {
        format!(
            "\"ech\": {{\"config\": [\"-----BEGIN ECH CONFIGS-----\", \"{list}\", \
             \"-----END ECH CONFIGS-----\"], \"enabled\": true}}, "
        )
    });
    format!(
        "{{\"disable_version_fallback\": true, \"password\": \"{password}\", \
         \"server\": \"{server}\", \"server_port\": 443, \"tag\": \"volto\", \
         \"tls\": {{\"certificate_sha256\": [\"{pin}\"], {ech}\"enabled\": true, \
         \"server_name\": \"volto.test\"}}, \"type\": \"http\", \
         \"username\": \"{username}\", \"version\": 3}}"
    )
}

/// The address the Surge policy line names, which the outbound names too.
fn policy_line_address(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("volto = masque, "))
        .and_then(|rest| rest.split(", ").next())
        .unwrap_or_else(|| panic!("the report must print the policy line: {stdout}"))
        .to_owned()
}

/// Standard padded base64 (RFC 4648 section 4), written out here so the test does not compute the
/// pin the way the installer does.
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, byte)| n | u32::from(*byte) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                let index = usize::try_from((n >> (18 - 6 * i)) & 63).expect("six bits");
                out.push(char::from(ALPHABET[index]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// sing-box's `certificate_sha256` for the certificate the install wrote: the base64 SHA-256 of its
/// DER encoding.
fn certificate_pin(root: &Path) -> String {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    let der = CertificateDer::from_pem_file(root.join("etc/volto/cert.pem"))
        .expect("the installed certificate must be PEM");
    base64_encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der).as_ref())
}

/// The pin is checked against a known value, so a wrong encoder here cannot agree with a wrong one
/// in the installer.
#[test]
fn the_test_base64_encoder_matches_rfc_4648() {
    for (input, encoded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64_encode(input.as_bytes()), encoded, "{input:?}");
    }
}

/// After the Surge policy line the report prints a sing-box `http` outbound: valid JSON, HTTP/3
/// with no fallback, and the certificate pinned by the base64 SHA-256 sing-box's
/// `certificate_sha256` takes, which is the fingerprint the report prints in hex. Without a
/// terminal the password is a pointer to the config, as on the policy line, and without an ECH key
/// there is no `ech` object.
#[test]
fn the_report_prints_a_sing_box_outbound_that_pins_the_certificate() {
    if !python3_on_path("the_report_prints_a_sing_box_outbound_that_pins_the_certificate") {
        return;
    }
    let root = host_root("sing-box-outbound");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_full_install_with_stubs(&root, &stubs, &["--sni", "volto.test"]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let config = root.join("etc/volto/config.toml");
    assert_eq!(
        printed_sing_box_outbound(&root, &stdout),
        expected_sing_box_outbound(
            &policy_line_address(&stdout),
            "alice",
            &format!("<as in {}>", config.display()),
            &certificate_pin(&root),
            None,
        ),
        "{stdout}"
    );
    assert!(
        !stdout.contains("correct-horse-battery"),
        "the password reached a stdout that is not a terminal:\n{stdout}"
    );
}

/// With an ECH key and no terminal, the outbound's `ech.config` names the command that prints the
/// list, inside the PEM lines sing-box takes, and the list itself is printed nowhere.
#[test]
fn without_a_terminal_the_sing_box_outbound_names_where_the_ech_list_is() {
    if !python3_on_path("without_a_terminal_the_sing_box_outbound_names_where_the_ech_list_is") {
        return;
    }
    let root = host_root("sing-box-ech-pipe");
    let stubs = plant_root_stubs(&root, 0, "active");
    let key = root.join("etc/volto/ech.pem");

    let output = run_full_install_with_stubs(
        &root,
        &stubs,
        &["--sni", "volto.test", "--ech-public-name", ECH_PUBLIC_NAME],
    );

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let config = root.join("etc/volto/config.toml");
    assert_eq!(
        printed_sing_box_outbound(&root, &stdout),
        expected_sing_box_outbound(
            &policy_line_address(&stdout),
            "alice",
            &format!("<as in {}>", config.display()),
            &certificate_pin(&root),
            Some(&format!("<run: volto ech-config {}>", key.display())),
        ),
        "{stdout}"
    );
    assert!(
        !stdout.contains(&ech_config_list(&key)),
        "the list reached a stdout that is not a terminal:\n{stdout}"
    );
}

/// On a terminal the outbound carries the password and the ECHConfigList, and it stays valid JSON
/// for credentials made of the characters the installer accepts that mean something to a shell, to
/// JSON or to a terminal: every printable character but `"`, `\`, a comma and whitespace, and
/// non-ASCII letters.
#[test]
fn on_a_terminal_the_sing_box_outbound_carries_the_secrets_as_valid_json() {
    if !python3_on_path("on_a_terminal_the_sing_box_outbound_carries_the_secrets_as_valid_json") {
        return;
    }
    const USERNAME: &str = "\u{e1}l*ce|&;<>!";
    const PASSWORD: &str = "p@ss/w*rd'$(x)`{}[]#%^~?=+\u{fc}";
    let root = host_root("sing-box-terminal");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_install_on_a_terminal(
        &root,
        &stubs,
        &[
            "-u",
            USERNAME,
            "-w",
            PASSWORD,
            "--sni",
            "volto.test",
            "--ech-public-name",
            ECH_PUBLIC_NAME,
        ],
    );

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{stdout}\n{}", stderr_of(&output));
    let list = ech_config_list(&root.join("etc/volto/ech.pem"));
    assert_eq!(
        printed_sing_box_outbound(&root, &stdout),
        expected_sing_box_outbound(
            &policy_line_address(&stdout),
            USERNAME,
            PASSWORD,
            &certificate_pin(&root),
            Some(&list),
        ),
        "{stdout}"
    );
}

/// A credential read back from a config edited by hand can hold a TOML escape, which the installer
/// does not decode. The Surge policy line and the sing-box outbound then both name the config in
/// its place rather than print a value that is not the credential, on a terminal and on a pipe, and
/// the outbound stays valid JSON.
#[test]
fn a_toml_escape_in_the_config_is_not_copied_into_the_report() {
    if !python3_on_path("a_toml_escape_in_the_config_is_not_copied_into_the_report") {
        return;
    }
    for terminal in [false, true] {
        let name = if terminal {
            "toml-escape-terminal"
        } else {
            "toml-escape-pipe"
        };
        let root = configured_root(name, "");
        let config = root.join("etc/volto/config.toml");
        let text = fs::read_to_string(&config).expect("the planted config");
        let edited = text.replace(
            "{ username = \"user1\", password = \"planted\" }",
            "{ username = \"us\\u0065r1\", password = \"pl\\u0061nted\" }",
        );
        assert_ne!(edited, text, "the planted user line must be the one edited");
        fs::write(&config, edited).expect("the config must be writable");
        let stubs = plant_root_stubs(&root, 0, "active");

        // --force, because the planted certificate is a placeholder with no pin.
        let args = ["--sni", "volto.test", "--force"];
        let output = if terminal {
            run_install_on_a_terminal(&root, &stubs, &args)
        } else {
            run_full_install_with_stubs(&root, &stubs, &args)
        };

        let stdout = stdout_of(&output);
        assert!(output.status.success(), "{name}: {}", stderr_of(&output));
        let placeholder = format!("<as in {}>", config.display());
        assert!(
            stdout.contains(&format!("username={placeholder}, password={placeholder}")),
            "{name}: the policy line must name the config for both credentials: {stdout}"
        );
        assert!(
            !stdout.contains("\\u0065") && !stdout.contains("\\u0061"),
            "{name}: the TOML escape text reached the report: {stdout}"
        );
        assert_eq!(
            printed_sing_box_outbound(&root, &stdout),
            expected_sing_box_outbound(
                &policy_line_address(&stdout),
                &placeholder,
                &placeholder,
                &certificate_pin(&root),
                None,
            ),
            "{name}: {stdout}"
        );
    }
}
