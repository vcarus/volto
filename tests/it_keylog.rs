//! The `SSLKEYLOGFILE` switch (spec §0, decision D8).
//!
//! Debugging sovereignty sits on the server: Surge cannot export its TLS secrets, so the only way
//! to read a real session's frames is for the server to write the secrets itself. This test proves
//! the switch actually produces a usable file rather than silently doing nothing: the failure mode
//! that would only be discovered while trying to debug something else.
//!
//! Each test re-execs the current test binary with `SSLKEYLOGFILE` set in the child process's
//! environment before `main` starts, avoiding `unsafe { std::env::set_var(...) }` in a
//! multi-threaded test runner.

mod common;

use std::path::Path;
use std::process::Command;

use common::{
    ALLOW_PRIVATE, H3Client, TempDir, TestServer, echoes, open_tcp_tunnel, spawn_echo_target,
};

const CHILD_ENV: &str = "VOLTO_KEYLOG_CHILD";

fn run_in_child(test_name: &str, keylog: &Path) {
    let exe = std::env::current_exe().expect("current test executable");
    let output = Command::new(exe)
        .env(CHILD_ENV, "1")
        .env("SSLKEYLOGFILE", keylog)
        .args(["--exact", test_name, "--nocapture"])
        .output()
        .expect("spawn keylog child test");
    assert!(
        output.status.success(),
        "child test {test_name} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn enabling_keylog_writes_the_tls_secrets() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let dir = TempDir::new("keylog");
        let keylog = dir.path().join("keys.log");
        run_in_child("enabling_keylog_writes_the_tls_secrets", &keylog);
        return;
    }

    let keylog = std::path::PathBuf::from(
        std::env::var_os("SSLKEYLOGFILE").expect("SSLKEYLOGFILE set by parent"),
    );

    let server = TestServer::start_with_log(ALLOW_PRIVATE, "keylog = true\n").await;

    // A complete handshake plus one successful request, so the secrets for both the handshake and
    // the application data have been derived.
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let _stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    let contents = std::fs::read_to_string(&keylog).expect("the keylog file must exist");
    // The file holds every traffic secret, so the server creates it readable by its owner only,
    // whatever the umask lets through.
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&keylog)
            .expect("the keylog file's metadata")
            .permissions(),
    );
    assert_eq!(
        mode & 0o077,
        0,
        "the keylog file is open to group or others: {mode:o}"
    );
    assert!(
        !contents.is_empty(),
        "the keylog file must not be empty once a session has been negotiated"
    );

    // The NSS key log format Wireshark expects: `<LABEL> <client_random> <secret>`. Asserting the
    // shape, not just the size, is what makes this a test of usability rather than of file
    // creation.
    let labels: Vec<&str> = contents
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(
        labels.iter().any(|label| label.contains("TRAFFIC_SECRET")),
        "expected TLS 1.3 traffic secrets, got labels {labels:?}"
    );
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 3, "malformed keylog line: {line:?}");
        // The client random and the secret are lowercase hex.
        for field in &fields[1..] {
            assert!(
                field.chars().all(|c| c.is_ascii_hexdigit()),
                "expected hex in {line:?}"
            );
        }
    }
}

/// With the switch on and an `SSLKEYLOGFILE` that cannot be opened, the server starts and serves,
/// and writes no secrets anywhere: a debugging aid that cannot do its job does not take the server
/// down with it.
#[tokio::test]
async fn a_keylog_file_that_cannot_be_opened_leaves_the_server_serving() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let dir = TempDir::new("keylog-missing");
        let keylog = dir.path().join("no-such-directory").join("keys.log");
        run_in_child(
            "a_keylog_file_that_cannot_be_opened_leaves_the_server_serving",
            &keylog,
        );
        return;
    }

    let keylog = std::path::PathBuf::from(
        std::env::var_os("SSLKEYLOGFILE").expect("SSLKEYLOGFILE set by parent"),
    );

    let server = TestServer::start_with_log(ALLOW_PRIVATE, "keylog = true\n").await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    echoes(&mut stream, b"served without a key log").await;

    assert!(
        !keylog.exists(),
        "a path in a directory that does not exist must stay absent"
    );
}

/// With the switch off (the default), nothing is written even though the environment variable is
/// set.
#[tokio::test]
async fn keylog_is_off_unless_asked_for() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let dir = TempDir::new("keylog-off");
        let keylog = dir.path().join("must-not-appear.log");
        run_in_child("keylog_is_off_unless_asked_for", &keylog);
        return;
    }

    let keylog = std::path::PathBuf::from(
        std::env::var_os("SSLKEYLOGFILE").expect("SSLKEYLOGFILE set by parent"),
    );

    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    // A fully negotiated session, which is what would have produced secrets.
    let _stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    assert!(
        !keylog.exists(),
        "secrets must not be written unless log.keylog is on"
    );
}
