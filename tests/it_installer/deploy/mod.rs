//! The release deploy script must stay runnable and honest about its decisions.
//!
//! `script/deploy.sh` is the only channel a release reaches a host through, and it runs unattended
//! from a daily timer. Downloading, verifying and installing needs root, a Linux host and the
//! network, none of which a test should touch. The *decision* in front of all that is pure logic,
//! and two of its branches are fragile: the convergence check ("already deployed and intact") and
//! `refresh_self` under a piped bootstrap, where `$0` is `bash` rather than a file.
//!
//! `--dry-run` exists for this test, in the spirit of the installer's
//! `--print-config`: it skips the preflight, prints the decision it would act on
//! and stops. `VOLTO_DEPLOY_ROOT` prefixes every install path, so a temporary
//! directory stands in for `/usr/local` and `/etc`.
//!
//! The real install path runs as well, end to end and without root: `Host` below puts stand-ins for
//! `id`, `chown`, `uname`, `sleep`, `sha256sum`, `systemctl` and `curl` first on `PATH`, and serves
//! a local archive in place of the release page. It installs a release from before signing with
//! `--allow-unsigned`, because no test holds the release key. The signed half of `verify_release`
//! therefore runs on its own, with a test key, as do `acquire_lock` and
//! `refuse_automatic_downgrade`.

use crate::scripts;

mod decision;
mod functions;
mod host;
mod options;
mod rollout;
mod signature;
mod text;
use host::*;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use scripts::{
    Scratch, command_words, loadable_config_text, path_with_stubs, plant_binary_without_the_flag,
    plant_placeholder_certificates, real_binary, real_tool, repo_root, run_within_deadline,
    scratch_tree, shell_function_body, stderr_of, stdout_of, write_executable,
    write_shared_executable,
};

fn deploy_script() -> PathBuf {
    repo_root().join("script/deploy.sh")
}

/// The variables `deploy.sh` reads from its environment or hands on to the bundled installer, which
/// a run clears so that an operator's shell cannot change it.
const DEPLOY_ENVIRONMENT: [&str; 20] = [
    "TAG",
    "REPO",
    "PASSWORD",
    "SNI",
    "PORT",
    "USERNAME",
    "ECH_PUBLIC_NAME",
    "ML_DSA",
    "OBFUSCATION_KEY",
    "FEC",
    "SESSION_AUTH",
    "SNI_GATE",
    "REQUIRE_ECH",
    "VOLTO_TTY",
    "BINARY",
    "RUST_LOG",
    "JOURNAL_STREAM",
    "VOLTO_DEPLOY_CANDIDATE",
    "VOLTO_DEPLOY_SIGNER",
    "VOLTO_INSTALL_ROOT",
];

/// `bash`, run from the checkout with a null stdin, the variables in [`DEPLOY_ENVIRONMENT`]
/// cleared, `VOLTO_DEPLOY_ROOT` set to `root` and `stubs` first on `PATH`. A caller adds the
/// script, or `-s` to pipe it in.
///
/// `stubs` gets a `curl` and a `systemctl` that fail, unless the caller has planted its own, so a
/// run that gets further than it should reaches neither the network nor the host's systemd.
fn deploy_shell(root: &Path, stubs: &Path) -> Command {
    fs::create_dir_all(stubs).expect("the stub directory must be creatable");
    for tool in ["curl", "systemctl"] {
        let stand_in = stubs.join(tool);
        if !stand_in.exists() {
            write_executable(
                &stand_in,
                &format!("#!/bin/sh\necho \"the test's {tool} refuses: $*\" >&2\nexit 97\n"),
            );
        }
    }
    let mut command = Command::new(real_tool("bash"));
    command
        .current_dir(repo_root())
        .stdin(Stdio::null())
        .env("PATH", path_with_stubs(stubs))
        .env("VOLTO_DEPLOY_ROOT", root);
    for variable in DEPLOY_ENVIRONMENT {
        command.env_remove(variable);
    }
    command
}

/// [`deploy_shell`] running `script/deploy.sh`. Every run of the script starts here; a caller adds
/// the arguments and what it sets.
fn deploy(root: &Path, stubs: &Path) -> Command {
    let mut command = deploy_shell(root, stubs);
    command.arg(deploy_script());
    command
}

/// Runs the script with `args`, its install paths under `root` and the stand-ins in `root/stubs`.
fn run_deploy(root: &Path, args: &[&str]) -> Output {
    run_within_deadline(deploy(root, &root.join("stubs")).args(args))
}

/// Runs the script with a binary standing in for the one a release would carry.
///
/// `VOLTO_DEPLOY_CANDIDATE` is the second test seam, alongside
/// `VOLTO_DEPLOY_ROOT`: in a real run the candidate is the binary just unpacked
/// from the verified tarball, which a dry run never downloads, so a dry run
/// takes it from here instead. The capability probe and the check itself are
/// `check_config_with` either way. The call site is not: the dry run calls it
/// from a branch of its own, and the real path's call is run by
/// `the_real_update_path_refuses_a_release_that_cannot_load_the_config`.
fn run_deploy_with_candidate(root: &Path, candidate: &Path, args: &[&str]) -> Output {
    run_within_deadline(
        deploy(root, &root.join("stubs"))
            .args(args)
            .env("VOLTO_DEPLOY_CANDIDATE", candidate),
    )
}

/// A stand-in for a host's filesystem: the directories a Linux host already has, under a directory
/// of this test's own.
fn install_root(name: &str) -> Scratch {
    scratch_tree(
        "deploy",
        name,
        &[
            "usr/local/bin",
            "usr/local/sbin",
            "etc/volto",
            "etc/systemd/system",
        ],
    )
}

/// Plants an installed binary that answers `--version` like the real one.
fn plant_binary(root: &Path, version: &str) {
    write_executable(
        &root.join("usr/local/bin/volto"),
        &format!("#!/bin/sh\necho \"volto {version}\"\n"),
    );
}

fn plant_config(root: &Path) {
    fs::write(root.join("etc/volto/config.toml"), "# planted\n").expect("config must be writable");
}

fn plant_unit(root: &Path) {
    fs::write(root.join("etc/systemd/system/volto.service"), "# planted\n")
        .expect("the unit must be writable");
}

/// Plants a configuration the real binary can be asked a real question about, with `body` appended
/// verbatim so a test can add a key from the future.
///
/// The certificate pair is planted with it because `Config::validate` insists both paths are files;
/// nothing reads them.
fn plant_loadable_config(root: &Path, body: &str) {
    let dir = root.join("etc/volto");
    let (cert, key) = plant_placeholder_certificates(&dir);
    fs::write(
        dir.join("config.toml"),
        loadable_config_text(&cert, &key, "127.0.0.1:4433", "planted", body),
    )
    .expect("config must be writable");
}

/// `-h` must work and describe the flags the documentation relies on.
#[test]
fn the_script_documents_itself() {
    let output = run_deploy(&install_root("usage"), &["-h"]);

    assert!(output.status.success());
    let usage = stdout_of(&output);
    for expected in [
        "--tag",
        "--enable-timer",
        "--dry-run",
        "--force",
        "--allow-unsigned",
        "--verify-signature",
        "--sni",
        "--ech-public-name",
        "--require-ech",
        "--sni-gate",
        "--ml-dsa",
        "--obfuscation-key",
        "--fec",
        "--session-auth",
        "--interactive",
        "Re-running is safe",
    ] {
        assert!(
            usage.contains(expected),
            "usage must mention {expected}: {usage}"
        );
    }
}

/// Runs the shell function `name` from `script` on its own, with the stubs in `stubs` first on
/// `PATH` and `prelude` run before the call.
///
/// `die` is defined as a recorder that exits nonzero, so a test can read what the function
/// reported. The function runs under `set -eEuo pipefail`, as in the script.
fn run_shell_function(script: &str, name: &str, stubs: &Path, prelude: &str) -> Output {
    run_shell_call(script, name, "", &path_with_stubs(stubs), prelude)
}

/// [`run_shell_function`], with `then` after the function's name in the call and `path` as the
/// whole `PATH`.
fn run_shell_call(script: &str, name: &str, then: &str, path: &OsStr, prelude: &str) -> Output {
    let body = shell_function_body(script, name);
    let program = format!(
        "set -eEuo pipefail\ndie() {{ printf 'die: %s\\n' \"$*\" >&2; exit 1; }}\nnote() {{ printf 'note: %s\\n' \"$*\"; }}\n{body}\n}}\n{prelude}\n{name} {then}\n"
    );

    run_within_deadline(
        Command::new(real_tool("bash"))
            .args(["-c", &program])
            .env("PATH", path)
            .stdin(Stdio::null()),
    )
}

// ---------------------------------------------------------------------------
// The release signature
// ---------------------------------------------------------------------------

/// The sshsig namespace `script/deploy.sh` signs and verifies under.
const SIGN_NAMESPACE: &str = "volto-release";

/// Runs `ssh-keygen`, which the script itself requires on a host.
fn ssh_keygen(args: &[&str]) -> Output {
    Command::new("ssh-keygen")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("ssh-keygen must be runnable: script/deploy.sh verifies releases with it")
}

/// A fresh Ed25519 key pair in `dir`, returning the public key in the two-field form the script
/// carries (key type and base64 data, no comment).
fn generate_key(dir: &Path, name: &str) -> String {
    let path = dir.join(name);
    let output = ssh_keygen(&[
        "-q",
        "-t",
        "ed25519",
        "-N",
        "",
        "-C",
        "",
        "-f",
        path.to_str().expect("a UTF-8 scratch path"),
    ]);
    assert!(
        output.status.success(),
        "generating a test key failed: {}",
        stderr_of(&output)
    );
    let public = fs::read_to_string(path.with_extension("pub")).expect("the public key file");
    let fields: Vec<&str> = public.split_whitespace().take(2).collect();
    fields.join(" ")
}

/// Signs `file` with the private key `name` under `namespace`, leaving `<file>.sig` beside it.
fn sign(dir: &Path, name: &str, namespace: &str, file: &Path) -> PathBuf {
    let output = ssh_keygen(&[
        "-Y",
        "sign",
        "-f",
        dir.join(name).to_str().expect("a UTF-8 scratch path"),
        "-n",
        namespace,
        file.to_str().expect("a UTF-8 scratch path"),
    ]);
    assert!(
        output.status.success(),
        "signing {} failed: {}",
        file.display(),
        stderr_of(&output)
    );
    let mut signature = file.as_os_str().to_owned();
    signature.push(".sig");
    PathBuf::from(signature)
}

fn sha256_hex(path: &Path) -> String {
    let output = Command::new("shasum")
        .args(["-a", "256"])
        .arg(path)
        .output()
        .expect("shasum must be runnable");
    stdout_of(&output)
        .split_whitespace()
        .next()
        .expect("a digest")
        .to_owned()
}
