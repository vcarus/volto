//! The self-signed installer must generate a configuration volto accepts.
//!
//! `script/install-selfsigned.sh` builds `/etc/volto/config.toml` by substituting four values into
//! the shipped example. A renamed key or a reflowed example would let the script install a config
//! the server rejects, or one that still carries the example's placeholder password.
//!
//! The script's `--print-config` flag exists for this test: it runs the real generation path,
//! touches nothing, and needs no root. The rest of the script needs root, a Debian host and
//! systemd. The tests that run that install path put stand-ins in front of `PATH`
//! (`plant_root_stubs`): `id`, `apt-get`, `systemctl` and `chown` answer for the host, and
//! `install` and `mv` record their calls, or fail on purpose, and run the host's own. `openssl` is
//! the host's. What the stand-ins replace, the user creation and the package install among them, is
//! covered by shellcheck plus review.
//!
//! `--check-config` is the second seam, and it closes the other half of the same hazard: parsing
//! the generated text here proves this crate can read it, which is not the same question as whether
//! the binary about to be installed can. That one is only answerable by running it, so the script
//! runs `volto --check-config`, the same flag `script/deploy.sh` puts to a release before it swaps
//! a binary (D93, D94). `VOLTO_INSTALL_ROOT` relocates the installer's paths the way
//! `VOLTO_DEPLOY_ROOT` does for `deploy.sh`, so a temporary directory can hold the certificate and
//! key the generated config names.

#[path = "../common/scripts.rs"]
pub(crate) mod scripts;

mod config;
mod deploy;
mod ech;
mod interactive;
mod name;
mod options;
mod report;
mod secrets;
mod service;
mod stubs;
mod swap;
use stubs::*;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use scripts::{
    Scratch, command_words, loadable_config_text, path_with_stubs, plant_binary_without_the_flag,
    plant_placeholder_certificates, real_binary, real_tool, repo_root, run_within_deadline,
    scratch_tree, stderr_of, stdout_of, write_executable, write_shared_executable,
};
use volto::config::{Config, EXAMPLE_PLACEHOLDER_PASSWORD};

/// The installer in the checkout.
fn installer_script() -> PathBuf {
    repo_root().join("script/install-selfsigned.sh")
}

/// `bash script`, run from the checkout with a null stdin and without any variable the installer
/// reads from its environment.
///
/// The installer takes `BINARY`, `SNI`, `PORT`, `USERNAME`, `PASSWORD`, `ECH_PUBLIC_NAME`, `ML_DSA`,
/// `OBFUSCATION_KEY`, `FEC`, `SESSION_AUTH`, `SNI_GATE` and `REQUIRE_ECH` from the environment,
/// `VOLTO_INSTALL_ROOT` relocates it and `VOLTO_TTY` replaces its terminal, so a shell that exports
/// one of them would change every run. A caller sets what it means.
fn installer(script: &Path) -> Command {
    let mut command = Command::new(real_tool("bash"));
    command.arg(script);
    in_the_checkout_without_installer_variables(&mut command);
    command
}

/// Makes `command` run from the checkout with a null stdin and without the variables [`installer`]
/// names.
fn in_the_checkout_without_installer_variables(command: &mut Command) {
    command.current_dir(repo_root()).stdin(Stdio::null());
    for variable in [
        "BINARY",
        "SNI",
        "PORT",
        "USERNAME",
        "PASSWORD",
        "ECH_PUBLIC_NAME",
        "ML_DSA",
        "OBFUSCATION_KEY",
        "FEC",
        "SESSION_AUTH",
        "SNI_GATE",
        "REQUIRE_ECH",
        "VOLTO_INSTALL_ROOT",
        "VOLTO_TTY",
        "RUST_LOG",
        "JOURNAL_STREAM",
    ] {
        command.env_remove(variable);
    }
}

/// A stand-in for the host filesystem the installer writes into, carrying the certificate and key
/// the generated config names.
///
/// Nothing reads them: `Config::validate` insists both paths are files, which is exactly the rule
/// that makes `--check-config` unusable from a bare checkout and the reason this seam exists at
/// all.
fn install_root(name: &str) -> Scratch {
    let root = scratch_tree("install", name, &["etc/volto"]);
    plant_placeholder_certificates(&root.join("etc/volto"));
    root
}

/// A stand-in for a host before its first install: the directories the installer writes into, under
/// a scratch tree of this test's own.
fn host_root(name: &str) -> Scratch {
    scratch_tree(
        "install",
        name,
        &["etc/volto", "usr/local/bin", "etc/systemd/system"],
    )
}

/// Copies the installer, the example config and the unit into `root/script` and appends
/// `example_suffix` to the example config, returning the installer's new path.
///
/// They travel together because the installer resolves the unit and the example through
/// `SCRIPT_DIR`, which is wherever the copy of the script being run sits.
fn plant_script_dir(root: &Path, example_suffix: &str) -> PathBuf {
    let dir = root.join("script");
    fs::create_dir_all(&dir).expect("the script directory must be creatable");

    for asset in [
        "install-selfsigned.sh",
        "config.example.toml",
        "masque.service",
    ] {
        fs::copy(repo_root().join("script").join(asset), dir.join(asset))
            .unwrap_or_else(|error| panic!("{asset} must be a sibling to copy: {error}"));
    }

    let example = dir.join("config.example.toml");
    let mut text = fs::read_to_string(&example).expect("the example must be readable");
    text.push_str(example_suffix);
    fs::write(&example, text).expect("the example copy must be writable");

    dir.join("install-selfsigned.sh")
}

/// Runs `--check-config` on the installer at `script`, with its install paths relocated under
/// `root` and `binary` as the volto being asked.
///
/// The credentials are fixed on purpose: what varies between the tests below is the config the
/// generator produces and the binary asked about it, and a value that changes with neither would
/// only be noise in the failure message.
fn run_check_config(root: &Path, script: &Path, binary: &Path) -> (bool, String, String) {
    let output = run_within_deadline(
        installer(script)
            .args([
                "--check-config",
                "--binary",
                binary.to_str().expect("a UTF-8 path to the binary"),
                "-u",
                "alice",
                "-w",
                "correct-horse-battery",
            ])
            .env("VOLTO_INSTALL_ROOT", root),
    );

    (
        output.status.success(),
        stdout_of(&output),
        stderr_of(&output),
    )
}

/// Runs `--print-config` with the given arguments, returning its exit status, standard output and
/// standard error.
fn print_config(args: &[&str]) -> (bool, String, String) {
    let output = run_within_deadline(
        installer(&installer_script())
            .arg("--print-config")
            .args(args),
    );

    let ok = output.status.success();
    let stderr = stderr_of(&output);

    // Strict here, unlike `run_check_config`'s `stdout_of`: a generated configuration that is not
    // UTF-8 is the failure, and reading it lossily would hide it behind whatever assertion looked
    // at the text next. That choice is why these two runners are two.
    let config = String::from_utf8(output.stdout).expect("the generated config must be UTF-8");

    (ok, config, stderr)
}

/// Runs the installer's config generator with the given arguments.
fn generated_config(args: &[&str]) -> String {
    let (ok, stdout, stderr) = print_config(args);
    assert!(ok, "--print-config failed: {stderr}");
    stdout
}

/// Runs the full install path with the given service status, relocating every install path under
/// `root`.
///
/// The real binary is installed and asked whether it can load the generated config, so this
/// exercises the generator, the certificate, the unit install and the service check as one run.
fn run_full_install(root: &Path, service_status: &str) -> Output {
    let stubs = plant_root_stubs(root, 0, service_status);
    run_full_install_with_stubs(root, &stubs, &[])
}

/// Runs the full install path with `stubs` in front of `PATH`, which a test uses to replace one of
/// the stand-ins the builder wrote.
fn run_full_install_with_stubs(root: &Path, stubs: &Path, extra_args: &[&str]) -> Output {
    run_within_deadline(
        installer(&installer_script())
            .args([
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
                "-u",
                "alice",
                "-w",
                "correct-horse-battery",
            ])
            .args(extra_args)
            .env("VOLTO_INSTALL_ROOT", root)
            .env("PATH", path_with_stubs(stubs)),
    )
}

/// A configured host for the re-run tests: a config the real binary loads with `body` appended, its
/// certificate pair, an installed binary that reports an old version, and an installed unit.
fn configured_root(name: &str, body: &str) -> Scratch {
    let root = host_root(name);
    let dir = root.join("etc/volto");
    let (cert, key) = plant_placeholder_certificates(&dir);
    fs::write(
        dir.join("config.toml"),
        loadable_config_text(&cert, &key, "127.0.0.1:443", "planted", body),
    )
    .expect("config must be writable");
    write_executable(&root.join("usr/local/bin/volto"), OLD_BINARY);
    fs::write(root.join("etc/systemd/system/volto.service"), OLD_UNIT)
        .expect("the unit must be writable");
    root
}

/// Replaces the certificate pair in `dir` with a self-signed one whose subjectAltName lists `names`
/// in order: an IP address for a name that reads as one, a DNS name otherwise.
fn plant_certificate_for(dir: &Path, names: &[&str]) {
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let issued = rcgen::generate_simple_self_signed(names).expect("a certificate");
    fs::write(dir.join("cert.pem"), issued.cert.pem()).expect("cert must be writable");
    fs::write(dir.join("key.pem"), issued.signing_key.serialize_pem())
        .expect("key must be writable");
}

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

/// The text form of the certificate at `path`, as the host's openssl prints it.
fn certificate_text(path: &Path) -> String {
    let output = run_within_deadline(
        Command::new(real_tool("openssl"))
            .args(["x509", "-noout", "-text", "-in"])
            .arg(path),
    );
    assert!(output.status.success(), "{}", stderr_of(&output));
    stdout_of(&output)
}

/// The installed binary and unit [`configured_root`] plants.
const OLD_BINARY: &str = "#!/bin/sh\necho 'volto 0.0.1'\n";
const OLD_UNIT: &str = "# the installed unit\n";

/// What the stand-in `systemctl` was asked, one call per line.
fn systemctl_calls(stubs: &Path) -> String {
    fs::read_to_string(stubs.join("systemctl.log")).unwrap_or_default()
}

/// The public name the ECH tests give the installer.
const ECH_PUBLIC_NAME: &str = "public.example";

/// The ECHConfigList the real binary prints for the key file `key`.
fn ech_config_list(key: &Path) -> String {
    let output = run_within_deadline(Command::new(real_binary()).arg("ech-config").arg(key));
    assert!(
        output.status.success(),
        "volto ech-config must read the key the installer wrote: {}",
        stderr_of(&output)
    );
    stdout_of(&output).trim().to_owned()
}

/// A run that does not end is killed at its deadline and fails the test, rather than holding the
/// test binary. Every runner here goes through [`run_within_deadline`], which is this with a longer
/// limit.
#[test]
fn a_run_that_does_not_end_is_killed_at_its_deadline() {
    let started = std::time::Instant::now();
    let outcome = std::panic::catch_unwind(|| {
        scripts::run_within(
            Command::new("sleep").arg("600").stdin(Stdio::null()),
            std::time::Duration::from_secs(1),
        )
    });
    let message = outcome
        .expect_err("a run past its deadline must panic")
        .downcast::<String>()
        .map(|message| *message)
        .unwrap_or_default();
    assert!(message.contains("was still running after 1s"), "{message}");
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

/// A run whose command exits while a process it started in the background still holds its standard
/// output is killed at the same deadline, and the background process goes with it.
#[test]
fn a_background_process_holding_the_output_is_killed_at_the_deadline() {
    let root = scratch_tree("install", "held-output", &[]);
    let pid_file = root.join("pid");
    let started = std::time::Instant::now();
    let outcome = std::panic::catch_unwind(|| {
        scripts::run_within(
            Command::new("sh")
                .args(["-c", "sleep 600 & echo $! > \"$1\"", "sh"])
                .arg(&pid_file)
                .stdin(Stdio::null()),
            std::time::Duration::from_secs(1),
        )
    });
    let message = outcome
        .expect_err("a run whose output is still held past its deadline must panic")
        .downcast::<String>()
        .map(|message| *message)
        .unwrap_or_default();
    assert!(message.contains("was still running after 1s"), "{message}");
    assert!(started.elapsed() < std::time::Duration::from_secs(10));

    let pid: i32 = fs::read_to_string(&pid_file)
        .expect("the script must have written the background pid")
        .trim()
        .parse()
        .expect("a pid");
    let pid = rustix::process::Pid::from_raw(pid).expect("a positive pid");
    let gone_by = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while rustix::process::test_kill_process(pid).is_ok() {
        assert!(
            std::time::Instant::now() < gone_by,
            "the background process {pid} outlived the deadline's kill"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Two paths written with one text by [`write_shared_executable`] are one file. Writing another
/// text to the first replaces its name and leaves the second as it was, and a stored file whose
/// bytes were damaged is replaced on the next write rather than linked.
///
/// The stand-ins of every test that plants them are written this way, so a write through one name
/// would change the stand-in of tests running at the same time.
#[test]
fn a_shared_script_is_one_file_and_is_never_written_through() {
    use std::os::unix::fs::MetadataExt;

    let root = scratch_tree("install", "shared-scripts", &[]);
    let (first, second, third) = (root.join("first"), root.join("second"), root.join("third"));
    let file = |path: &Path| fs::metadata(path).expect("the script must be there");
    let text_of = |path: &Path| fs::read_to_string(path).expect("the script must be readable");
    // A text of this process's own, so the damage below reaches no file that another test linked.
    let text = format!("#!/bin/sh\necho 'shared {}'\n", std::process::id());
    let other = "#!/bin/sh\necho 'another text'\n";

    write_shared_executable(&first, &text);
    write_shared_executable(&second, &text);
    assert_eq!(
        file(&first).ino(),
        file(&second).ino(),
        "one text is one file"
    );
    assert_eq!(file(&first).mode() & 0o7777, 0o755);

    write_shared_executable(&first, other);
    assert_eq!(text_of(&first), other);
    assert_eq!(
        text_of(&second),
        text,
        "a new text at the first path reached the second"
    );
    assert_eq!(file(&second).mode() & 0o7777, 0o755);

    // The plain writer replaces a shared name too, rather than writing into the stored file.
    write_shared_executable(&first, &text);
    write_executable(&first, other);
    assert_eq!(
        text_of(&second),
        text,
        "the plain writer wrote through a shared file"
    );
    assert_ne!(file(&first).ino(), file(&second).ino());

    // `second` is still the stored file, so this damages the store itself.
    fs::write(&second, "damaged\n").expect("the linked file must be writable");
    write_shared_executable(&third, &text);
    assert_eq!(
        text_of(&third),
        text,
        "a damaged stored file must not be linked"
    );
    assert_ne!(file(&third).ino(), file(&second).ino());
    assert_eq!(file(&third).mode() & 0o7777, 0o755);

    // The text names this process, so its stored file would only accumulate.
    let stored = std::env::temp_dir().join(scripts::SHARED_SCRIPTS);
    let repaired = file(&third).ino();
    for entry in fs::read_dir(&stored).expect("the store must be readable") {
        let entry = entry.expect("a directory entry");
        if entry.metadata().is_ok_and(|found| found.ino() == repaired) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// `-h` must work and describe the safety-relevant flags.
#[test]
fn the_script_documents_itself() {
    let output = run_within_deadline(installer(&installer_script()).arg("-h"));

    assert!(output.status.success());
    let usage = stdout_of(&output);
    for expected in [
        "--force",
        "--sni",
        "--username",
        "--print-config",
        "--check-config",
        "--replace-binary",
        "--ech-public-name",
        "--require-ech",
        "--sni-gate",
        "--ml-dsa",
        "--obfuscation-key",
        "--fec",
        "--session-auth",
        "--interactive",
        "Re-running is safe",
        "sing-box outbound",
        "bauta configuration file",
    ] {
        assert!(
            usage.contains(expected),
            "usage must mention {expected}: {usage}"
        );
    }
}
