//! The command line, exercised as a process rather than as a library call.
//!
//! Everything else in this tree tests volto from inside: `tests/common` builds a `Config` and a
//! `Server` in the test process, which is the right level for protocol behaviour and useless for
//! the two questions this file asks. Both are about the binary as `script/deploy.sh` meets it -- a
//! file on disk, run with arguments, judged by its exit status and its two output streams.
//!
//! `--check-config` is the flag that answers "can *this* binary read *that* file", which is the
//! question a rollback turns on (D93): a configuration file is forward-only, because every table is
//! `deny_unknown_fields`, so a host installed at a later release carries keys an earlier binary
//! refuses -- and it refuses the whole file, so the service does not start at all. Answering that
//! before the binary is swapped is what turns a doomed downgrade from something discovered at three
//! in the morning into something refused at the door.
//!
//! What the tests below pin, therefore, is not only that the flag works but the exact shape
//! `deploy.sh` reads it by: the flag is named in `--help` (the capability probe), a refusal exits 1
//! with the reason on stderr, and an unknown *argument* fails a different way than an unknown *key*
//! -- the misreading that would turn "your volto is too old to check" into "your config is broken".
//!
//! The tests are in four modules: [`reports`] for `--help`, `--check-config` and `--diagnostics`,
//! [`ech`] for the ECH subcommands and the checks of the key and certificate files, [`ml_dsa`] for
//! `ml-dsa-keygen`, and [`serving`] for a server that runs, takes signals and talks to the service
//! manager. This file holds what they share.

// For the QUIC client that shows a server started under a notification socket nobody listens on
// still serves.
#[path = "../common/mod.rs"]
mod common;
#[path = "../common/scripts.rs"]
mod scripts;

mod ech;
mod ml_dsa;
mod reports;
mod serving;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use scripts::{
    Scratch, loadable_config_text, plant_placeholder_certificates, real_binary, scratch_tree,
    server_section, stderr_of, stdout_of, write_private,
};

/// A directory of this test's own, standing in for `/etc/volto`.
fn config_dir(name: &str) -> Scratch {
    let dir = scratch_tree("cli", name, &[]);
    plant_placeholder_certificates(&dir);
    dir
}

/// Writes a configuration file naming the certificate pair planted above.
///
/// `listen` is a parameter because one test needs a port it has already taken for itself; `body` is
/// appended verbatim, tables and all.
fn write_config(dir: &Path, listen: &str, body: &str) -> PathBuf {
    let path = dir.join("config.toml");
    let text = loadable_config_text(
        &dir.join("cert.pem"),
        &dir.join("key.pem"),
        listen,
        SECRET,
        body,
    );
    write_private(&path, &text);
    path
}

/// A password distinctive enough that finding it in any output is proof.
const SECRET: &str = "hunter2-TAILSECRET";

/// Runs the binary to its end with `JOURNAL_STREAM` and `RUST_LOG` removed, so the text on stderr
/// does not depend on whether the test runner itself runs under systemd, and `--check-config`,
/// which judges `RUST_LOG`, does not depend on the runner's own value.
fn run(args: &[&str]) -> Output {
    run_in(args, &[])
}

/// [`run`] with `env` set after the two variables are removed.
fn run_in(args: &[&str], env: &[(&str, &str)]) -> Output {
    Command::new(real_binary())
        .env_remove("JOURNAL_STREAM")
        .env_remove("RUST_LOG")
        .envs(env.iter().copied())
        .args(args)
        .output()
        .expect("the volto binary must be runnable")
}

/// [`run_in`] for a command line that would start the server if it accepted the file: the process
/// is killed, and the test fails, if it is still running after `limit`. `JOURNAL_STREAM` and
/// `RUST_LOG` are removed from the environment, then `env` set, so the result depends on neither
/// variable of the test runner's own. Both output pipes are read while it runs, so a run that
/// writes more than a pipe holds is not taken for one that does not stop.
fn run_expecting_exit_in(args: &[&str], env: &[(&str, &str)], limit: Duration) -> Output {
    let mut command = Command::new(real_binary());
    command
        .env_remove("JOURNAL_STREAM")
        .env_remove("RUST_LOG")
        .envs(env.iter().copied())
        .args(args)
        .stdin(Stdio::null());
    scripts::run_within(&mut command, limit)
}

/// `ech-keygen` with the public name `public.example`, writing its key to `out`.
fn keygen(out: &Path) -> Output {
    run(&[
        "ech-keygen",
        "--public-name",
        "public.example",
        "--out",
        out.to_str().unwrap(),
    ])
}
