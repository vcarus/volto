//! A server that runs: its readiness and keep-alives, the signals it takes, and its reloads.

use super::*;

/// A loopback UDP address for a server that a test starts as a child process.
///
/// The child binds the port itself, so the test cannot hold it, and the test has to know it
/// beforehand to write it into the configuration. A port the kernel handed out for port 0 and the
/// test let go of can be handed out again before the child binds it, because every socket bound to
/// port 0 on the host draws from the same range, the sockets of this binary's other tests among
/// them. The child then fails to start and its test waits for a server that is not there. Seen once
/// in a full run: `READY=1` had not come after 20 s.
///
/// So the port is taken from below the range a bind to port 0 draws from on both platforms (49152
/// and up on macOS, 32768 and up on Linux). Each call takes the next port of the span, counted from
/// an offset the process id gives, and passes over one that something else holds.
fn a_port_for_a_child() -> std::net::SocketAddr {
    use std::sync::atomic::{AtomicU32, Ordering};

    const FIRST: u32 = 20_000;
    const SPAN: u32 = 10_000;
    static TAKEN: AtomicU32 = AtomicU32::new(0);

    for _ in 0..SPAN {
        let nth = TAKEN.fetch_add(1, Ordering::Relaxed);
        let port = FIRST + (std::process::id().wrapping_add(nth)) % SPAN;
        let port = u16::try_from(port).expect("a port below the ephemeral range");
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if std::net::UdpSocket::bind(addr).is_ok() {
            return addr;
        }
    }
    panic!(
        "no loopback UDP port from {FIRST} to {} is free",
        FIRST + SPAN - 1
    );
}

/// A volto serving a real certificate on a loopback port of its own, with its stdout read line by
/// line.
///
/// `JOURNAL_STREAM`, `RUST_LOG` and the three variables of the notification protocol are removed
/// before `env` is set, so the run depends on none of the test runner's own.
struct Serving {
    child: Reaped,
    lines: std::sync::mpsc::Receiver<String>,
    seen: Vec<String>,
    addr: std::net::SocketAddr,
    ca: rustls::pki_types::CertificateDer<'static>,
}

impl Serving {
    /// Starts the binary on a configuration written into `dir`, with `body` appended to it and
    /// stdin and both output streams piped and nothing reading or writing them yet. Returns the
    /// child, the address it listens on and its certificate.
    fn spawn(
        dir: &Path,
        body: &str,
        env: &[(&str, &std::ffi::OsStr)],
    ) -> (
        Reaped,
        std::net::SocketAddr,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("a self-signed certificate must be generated");
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        fs::write(&cert, issued.cert.pem()).expect("the cert must be writable");
        write_private(&key, &issued.signing_key.serialize_pem());

        let addr = a_port_for_a_child();
        let path = dir.join("config.toml");
        write_private(
            &path,
            &loadable_config_text(&cert, &key, &addr.to_string(), SECRET, body),
        );

        let child = Command::new(real_binary())
            .args(["--config", path.to_str().unwrap()])
            .env_remove("JOURNAL_STREAM")
            .env_remove("RUST_LOG")
            .env_remove("NOTIFY_SOCKET")
            .env_remove("WATCHDOG_USEC")
            .env_remove("WATCHDOG_PID")
            // Plain text, so a line can be matched on its fields.
            .env("NO_COLOR", "1")
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the volto binary must be runnable");
        (Reaped(child), addr, issued.cert.der().clone())
    }

    /// Starts the binary as [`Self::spawn`] does and reads its stdout.
    fn start(dir: &Path, body: &str, env: &[(&str, &std::ffi::OsStr)]) -> Self {
        let (mut child, addr, ca) = Self::spawn(dir, body, env);
        let lines = lines_of(child.0.stdout.take().expect("stdout is piped"));

        Self {
            child,
            lines,
            seen: Vec::new(),
            addr,
            ca,
        }
    }

    /// Reads stdout until a line contains `needle`, failing on an exit or after 20 s.
    #[track_caller]
    fn wait_for(&mut self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.0.try_wait().expect("the child must be waitable") {
                panic!(
                    "volto exited with {status} while waiting for {needle:?}; stdout so far:\n{}",
                    self.seen.join("\n")
                );
            }
            if let Ok(line) = self.lines.recv_timeout(Duration::from_millis(20)) {
                let found = line.contains(needle);
                self.seen.push(line);
                if found {
                    return;
                }
            }
            assert!(
                Instant::now() < deadline,
                "no {needle:?} within 20 s; stdout so far:\n{}",
                self.seen.join("\n")
            );
        }
    }

    /// Stops the server with `SIGTERM` and returns its exit status with every stdout line it wrote.
    fn stop(mut self) -> (std::process::ExitStatus, Vec<String>, String) {
        use rustix::process::{Pid, Signal, kill_process};

        kill_process(Pid::from_child(&self.child.0), Signal::TERM)
            .expect("SIGTERM must be deliverable");
        // Read to the pipe's end, which the exit closes, before the wait, so that a child with a
        // full pipe is not waited for while it waits.
        let mut stderr = Vec::new();
        if let Some(mut pipe) = self.child.0.stderr.take() {
            use std::io::Read as _;
            pipe.read_to_end(&mut stderr)
                .expect("the child's stderr must be readable");
        }
        let status = self.child.0.wait().expect("the child must be waitable");
        // The reader thread ends at the pipe's end, which the exit closes.
        self.seen.extend(self.lines.iter());
        (
            status,
            self.seen,
            String::from_utf8_lossy(&stderr).into_owned(),
        )
    }
}

/// The lines of `pipe`, sent one at a time by a thread that reads it until it closes or nobody
/// receives.
fn lines_of(pipe: impl std::io::Read + Send + 'static) -> std::sync::mpsc::Receiver<String> {
    use std::io::{BufRead, BufReader};

    let (sender, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            let Ok(line) = line else { break };
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    lines
}

/// A child that is killed and reaped when this is dropped, so that a test which fails before it
/// stops its server leaves no process behind.
struct Reaped(std::process::Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A server that can write neither its log nor a complaint about it still starts, and still stops
/// on `SIGTERM`.
///
/// The test closes the reading ends of the server's stdout and stderr, so every write to either
/// fails with a broken pipe. tracing-subscriber's default is to report a log line it could not
/// write with `eprintln!`, and `eprintln!` panics when stderr cannot be written. The server turns
/// that report off (`log_internal_errors(false)`), so a broken pipe costs the line and nothing
/// else. `READY=1` on a notification socket is how the test knows the server is up without reading
/// its output, and the second keep-alive after it is how the test knows the startup line has been
/// written.
#[test]
fn a_server_that_cannot_write_its_log_still_starts_and_stops() {
    use std::os::unix::net::UnixDatagram;

    use rustix::process::{Pid, Signal, kill_process};

    let dir = scratch_tree("cli", "log-closed", &[]);
    let socket = dir.join("notify");
    let receiver = UnixDatagram::bind(&socket).expect("the notification socket must bind");
    receiver
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("a read timeout");
    let (mut child, _addr, _ca) = Serving::spawn(
        &dir,
        "",
        &[
            ("NOTIFY_SOCKET", socket.as_os_str()),
            ("WATCHDOG_USEC", std::ffi::OsStr::new("200000")),
        ],
    );
    drop(child.0.stdout.take());
    drop(child.0.stderr.take());

    let mut buf = [0u8; 64];
    let len = receiver
        .recv(&mut buf)
        .expect("READY=1 must arrive within 20 s from a server that cannot write its log");
    assert_eq!(&buf[..len], b"READY=1");
    // The accept loop writes its startup line, the first write after `READY=1` that has to fail
    // without a panic, before it awaits anything. `with_keep_alive` polls it and the keep-alive in
    // one future, and the keep-alive sends its first `WATCHDOG=1` on its first poll, so a second
    // one is sent only after the accept loop has been polled.
    for keep_alive in 1..=2 {
        let len = receiver
            .recv(&mut buf)
            .unwrap_or_else(|error| panic!("keep-alive {keep_alive} must arrive: {error}"));
        assert_eq!(&buf[..len], b"WATCHDOG=1", "keep-alive {keep_alive}");
    }

    kill_process(Pid::from_child(&child.0), Signal::TERM).expect("SIGTERM must be deliverable");
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("the child must be waitable") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the server was still running 20 s after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        status.success(),
        "the server must stop cleanly on SIGTERM: {status}"
    );
}

/// Under `Type=notify` the server says `READY=1` once its listener is bound, and not before, and
/// under `WatchdogSec=` keep-alives follow.
///
/// The test owns the notification socket, as systemd does. When the message arrives the test tries
/// to bind the server's port itself, and that bind has to fail: the server's socket already holds
/// it. `WATCHDOG_USEC` is 200 ms, so a keep-alive is due every 100 ms, and at least two have to
/// arrive.
#[test]
fn readiness_is_sent_once_the_listener_is_bound_and_keep_alives_follow() {
    use std::os::unix::net::UnixDatagram;

    let dir = scratch_tree("cli", "ready", &[]);
    let socket = dir.join("notify");
    let receiver = UnixDatagram::bind(&socket).expect("the notification socket must bind");
    receiver
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("a read timeout");
    let serving = Serving::start(
        &dir,
        "",
        &[
            ("NOTIFY_SOCKET", socket.as_os_str()),
            ("WATCHDOG_USEC", std::ffi::OsStr::new("200000")),
        ],
    );

    let mut buf = [0u8; 256];
    let len = receiver
        .recv(&mut buf)
        .expect("READY=1 must arrive within 20 s");
    assert_eq!(&buf[..len], b"READY=1");
    let probe = std::net::UdpSocket::bind(serving.addr);
    assert_eq!(
        probe.as_ref().map_err(std::io::Error::kind).err(),
        Some(std::io::ErrorKind::AddrInUse),
        "the listener must be bound by the time READY=1 arrives: {probe:?}"
    );
    for keep_alive in 1..=2 {
        let len = receiver
            .recv(&mut buf)
            .unwrap_or_else(|error| panic!("keep-alive {keep_alive} must arrive: {error}"));
        assert_eq!(&buf[..len], b"WATCHDOG=1", "keep-alive {keep_alive}");
    }

    let (status, lines, stderr) = serving.stop();
    assert!(
        status.success(),
        "volto must stop cleanly on SIGTERM: {status} {stderr}\n{}",
        lines.join("\n")
    );
}

/// A notification socket nobody listens on is one WARN line, and the server starts and serves
/// without notifications.
#[test]
fn a_notification_socket_nobody_listens_on_is_one_warning_and_no_outage() {
    let dir = scratch_tree("cli", "notify-absent", &[]);
    let socket = dir.join("nobody");
    let mut serving = Serving::start(
        &dir,
        "",
        &[
            ("NOTIFY_SOCKET", socket.as_os_str()),
            ("WATCHDOG_USEC", std::ffi::OsStr::new("200000")),
        ],
    );
    serving.wait_for("accepting QUIC connections");

    let runtime = tokio::runtime::Runtime::new().expect("a runtime for the client");
    runtime.block_on(async {
        let endpoint = common::client_endpoint(&serving.ca, &["h3"]);
        let connection = common::finish_connect(&endpoint, serving.addr)
            .await
            .expect("the server must complete a QUIC handshake");
        connection.close(0u32.into(), b"done");
        endpoint.wait_idle().await;
    });

    let (status, lines, stderr) = serving.stop();
    assert!(status.success(), "{status} {stderr}\n{}", lines.join("\n"));
    // Only the lines of `volto::systemd`, by the target the formatter prints, are counted, at every
    // level the shipped filter keeps. Startup has WARN lines of its own that depend on the host,
    // such as a socket buffer the kernel capped, which a Linux runner at its default `rmem_max`
    // writes.
    let warnings: Vec<&String> = lines
        .iter()
        .filter(|line| {
            line.contains(" volto::systemd")
                && [" INFO ", " WARN ", " ERROR "]
                    .iter()
                    .any(|level| line.contains(level))
        })
        .collect();
    assert_eq!(
        warnings.len(),
        1,
        "exactly one line about notifications: {warnings:#?}\n{}",
        lines.join("\n")
    );
    assert!(
        warnings[0].contains("WARN") && warnings[0].contains("log_id=\"h6ro04gv\""),
        "the line is the WARN for a socket that cannot be reached: {}",
        warnings[0]
    );
}

/// A filter that hides WARN for this server still lets the configuration warnings reach the
/// operator: they are written to stderr as well, once each.
///
/// `log.level = "error"` is an accepted value, and the configuration warnings are WARN lines, so
/// without the copy a server whose file switches authentication off would start with no line about
/// it. The copy carries the warning priority when journald reads stderr. Where the filter shows
/// WARN, stderr stays empty and the warning is the log line alone. `READY=1` comes after the
/// warnings, so the server is stopped only once they are written.
#[test]
fn a_filter_that_hides_warnings_does_not_hide_the_configuration_warnings() {
    use std::os::unix::net::UnixDatagram;

    const WARNING: &str = "security.allow_private_networks is on";

    for (name, level, journal, copy) in [
        ("error", "error", None, Some("warning: ")),
        (
            "error-journal",
            "warn,volto=error",
            Some("8:12345"),
            Some("<4>warning: "),
        ),
        ("info", "info", None, None),
    ] {
        let dir = scratch_tree("cli", &format!("hidden-warnings-{name}"), &[]);
        let socket = dir.join("notify");
        let receiver = UnixDatagram::bind(&socket).expect("the notification socket must bind");
        receiver
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("a read timeout");
        let mut env = vec![("NOTIFY_SOCKET", socket.as_os_str())];
        if let Some(value) = journal {
            env.push(("JOURNAL_STREAM", std::ffi::OsStr::new(value)));
        }
        let serving = Serving::start(
            &dir,
            &format!("[security]\nallow_private_networks = true\n[log]\nlevel = \"{level}\"\n"),
            &env,
        );

        let mut buf = [0u8; 64];
        let len = receiver
            .recv(&mut buf)
            .unwrap_or_else(|error| panic!("{name}: READY=1 must arrive within 20 s: {error}"));
        assert_eq!(&buf[..len], b"READY=1", "{name}");

        let (status, lines, stderr) = serving.stop();
        assert!(status.success(), "{name}: {status} {stderr}");
        let copies: Vec<&str> = stderr.lines().filter(|l| l.contains(WARNING)).collect();
        let logged = lines.iter().filter(|l| l.contains(WARNING)).count();
        match copy {
            Some(prefix) => {
                assert_eq!(copies.len(), 1, "{name}: one copy on stderr:\n{stderr}");
                assert!(
                    copies[0].starts_with(&format!("{prefix}{WARNING}")),
                    "{name}: the copy starts with {prefix:?}: {:?}",
                    copies[0]
                );
                assert_eq!(logged, 0, "{name}: the filter hides the log line");
            }
            None => {
                assert!(copies.is_empty(), "{name}: no copy on stderr:\n{stderr}");
                assert_eq!(logged, 1, "{name}: the log line:\n{}", lines.join("\n"));
            }
        }
    }
}

/// A reload's configuration warnings reach stderr as well when the filter in force hides WARN at
/// the target the reload logs from.
///
/// The filter in force is the one before the reload: a reloaded `log.level` is applied only after
/// the reload's own lines are written, and this file keeps the level anyway. A reload that empties
/// `[auth] users` makes the server an open proxy, and under `log.level = "error"` its warning would
/// otherwise be written nowhere. `warn,volto::quic=error` shows WARN at startup and hides it at the
/// reload's target. The test reads stderr until the copy arrives.
#[test]
fn a_filter_that_hides_warnings_does_not_hide_a_reloads_configuration_warnings() {
    use std::os::unix::net::UnixDatagram;

    use rustix::process::{Pid, Signal, kill_process};

    const WARNING: &str = "[auth].users is empty, so authentication is DISABLED";

    for (name, level, journal, prefix) in [
        ("error", "error", None, "warning: "),
        (
            "quic-journal",
            "warn,volto::quic=error",
            Some("8:12345"),
            "<4>warning: ",
        ),
    ] {
        let dir = scratch_tree("cli", &format!("reload-hidden-{name}"), &[]);
        let socket = dir.join("notify");
        let receiver = UnixDatagram::bind(&socket).expect("the notification socket must bind");
        receiver
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("a read timeout");
        let mut env = vec![("NOTIFY_SOCKET", socket.as_os_str())];
        if let Some(value) = journal {
            env.push(("JOURNAL_STREAM", std::ffi::OsStr::new(value)));
        }
        let log = format!("[log]\nlevel = \"{level}\"\n");
        let mut serving = Serving::start(&dir, &log, &env);
        let copies = lines_of(serving.child.0.stderr.take().expect("stderr is piped"));

        let mut buf = [0u8; 64];
        let len = receiver
            .recv(&mut buf)
            .unwrap_or_else(|error| panic!("{name}: READY=1 must arrive within 20 s: {error}"));
        assert_eq!(&buf[..len], b"READY=1", "{name}");

        write_private(
            &dir.join("config.toml"),
            &format!(
                "{}[auth]\nusers = []\n{log}",
                server_section(
                    &dir.join("cert.pem"),
                    &dir.join("key.pem"),
                    &serving.addr.to_string()
                )
            ),
        );
        kill_process(Pid::from_child(&serving.child.0), Signal::HUP)
            .expect("SIGHUP must be deliverable");

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut seen = Vec::new();
        let copy = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match copies.recv_timeout(left) {
                Ok(line) if line.contains(WARNING) => break line,
                Ok(line) => seen.push(line),
                Err(_) => panic!(
                    "{name}: no copy of the reload's warning on stderr within 20 s; \
                     stderr so far:\n{}",
                    seen.join("\n")
                ),
            }
        };
        assert!(
            copy.starts_with(&format!("{prefix}{WARNING}")),
            "{name}: the copy starts with {prefix:?}: {copy:?}"
        );

        let (status, lines, _) = serving.stop();
        assert!(status.success(), "{name}: {status}");
        assert!(
            !lines.iter().any(|l| l.contains(WARNING)),
            "{name}: the filter hides the log line:\n{}",
            lines.join("\n")
        );
    }
}

/// Rewrites the configuration [`Serving::spawn`] wrote into `dir`, with `listen` and `[log] level`
/// given.
fn rewrite_serving_config(dir: &Path, listen: &str, level: &str) {
    write_private(
        &dir.join("config.toml"),
        &loadable_config_text(
            &dir.join("cert.pem"),
            &dir.join("key.pem"),
            listen,
            SECRET,
            &format!("[log]\nlevel = \"{level}\"\n"),
        ),
    );
}

/// A reload applies a changed `log.level` to the server that is running.
///
/// The server starts at `info`, and a reload lowers it to `warn`. The next reload shows that the
/// new filter is in force: its INFO line `received SIGHUP` is not written, while the WARN its
/// changed `server.listen` draws is. A reload back to `info` writes the INFO line that reports the
/// change.
#[test]
fn a_reload_applies_a_changed_log_level() {
    use rustix::process::{Pid, Signal, kill_process};

    let dir = scratch_tree("cli", "reload-level", &[]);
    let mut serving = Serving::start(&dir, "[log]\nlevel = \"info\"\n", &[]);
    serving.wait_for("accepting QUIC connections");
    let pid = Pid::from_child(&serving.child.0);
    let bound = serving.addr.to_string();

    rewrite_serving_config(&dir, &bound, "warn");
    kill_process(pid, Signal::HUP).expect("SIGHUP must be deliverable");
    serving.wait_for("configuration reloaded");

    let mark = serving.seen.len();
    rewrite_serving_config(&dir, "127.0.0.1:1", "warn");
    kill_process(pid, Signal::HUP).expect("SIGHUP must be deliverable");
    serving.wait_for("server.listen changed");
    let since = &serving.seen[mark..];
    assert!(
        !since.iter().any(|line| line.contains("received SIGHUP")),
        "the reload to warn hides INFO lines from then on:\n{}",
        since.join("\n")
    );

    rewrite_serving_config(&dir, &bound, "info");
    kill_process(pid, Signal::HUP).expect("SIGHUP must be deliverable");
    serving.wait_for("log_id=\"retzfd0c\"");
    let line = serving.seen.last().expect("the line just read");
    assert!(
        line.contains(" INFO ") && line.contains("previous=warn level=info"),
        "the change back to info is reported with both levels: {line}"
    );

    let (status, lines, stderr) = serving.stop();
    assert!(status.success(), "{status} {stderr}\n{}", lines.join("\n"));
}

/// A `RUST_LOG` that chose the filter at startup keeps it across a reload that changes `log.level`,
/// and the change is reported once.
///
/// The first reload writes the WARN, and a second reload of the same file does not repeat it. A
/// third reload is sent only so that its INFO line `received SIGHUP`, written after the second
/// reload has applied its level, marks the end of what the second one wrote. That line is also what
/// shows that INFO lines are still written under `RUST_LOG=info` after the file asked for `warn`.
#[test]
fn a_rust_log_keeps_its_filter_when_a_reload_changes_the_level() {
    use rustix::process::{Pid, Signal, kill_process};

    let dir = scratch_tree("cli", "reload-level-rust-log", &[]);
    let mut serving = Serving::start(
        &dir,
        "[log]\nlevel = \"info\"\n",
        &[("RUST_LOG", std::ffi::OsStr::new("info"))],
    );
    serving.wait_for("accepting QUIC connections");
    let pid = Pid::from_child(&serving.child.0);

    rewrite_serving_config(&dir, &serving.addr.to_string(), "warn");
    for _ in 0..2 {
        kill_process(pid, Signal::HUP).expect("SIGHUP must be deliverable");
        serving.wait_for("configuration reloaded");
    }
    kill_process(pid, Signal::HUP).expect("SIGHUP must be deliverable");
    serving.wait_for("received SIGHUP");

    let warnings: Vec<&String> = serving
        .seen
        .iter()
        .filter(|line| line.contains("log_id=\"7xbev1yj\""))
        .collect();
    assert_eq!(
        warnings.len(),
        1,
        "one warning for one change:\n{}",
        serving.seen.join("\n")
    );
    assert!(
        warnings[0].contains(" WARN ")
            && warnings[0].contains("previous=info configured=warn rust_log=info"),
        "the warning names the file's levels and RUST_LOG: {}",
        warnings[0]
    );

    let (status, lines, stderr) = serving.stop();
    assert!(status.success(), "{status} {stderr}\n{}", lines.join("\n"));
}

/// Under `Type=notify` the unit is active only once the server has sent `READY=1`, which is after
/// the handler exists. A `SIGHUP` sent by other means, such as `kill` or a renewal hook that does
/// not go through systemd, can still arrive earlier. Until a handler is installed the signal's
/// default action ends the process, and systemd does not restart a service that died by `SIGHUP`
/// unless the unit says so. The startup warnings are written before `Server::bind`. The handler has
/// to exist by then, so the signal sent at a warning line must come back as a reload, and the
/// process must still stop cleanly on `SIGTERM`.
///
/// Without help the window between the warning line and `Server::bind` lasts microseconds, and the
/// signal sent here reaches the process only after the line has crossed a pipe, a reader thread and
/// a channel; a handler created inside that window would pass. So a debug build run with
/// `VOLTO_DEBUG_PAUSE_AFTER_THE_WARNINGS` waits for a line on stdin after the warnings, the signal
/// is sent during that wait, and the line is written after it. A release build has no such wait
/// (`cfg(debug_assertions)` in `src/bin/volto/main.rs`), so under `cargo test --release` this
/// catches only a handler created after `Server::bind`.
#[test]
fn a_sighup_during_startup_is_taken_as_a_reload() {
    use std::io::Write;

    use rustix::process::{Pid, Signal, kill_process};

    let dir = scratch_tree("cli", "early-sighup", &[]);
    // A keep-alive of 0 draws a startup warning, so there is a line to send the signal at.
    let mut serving = Serving::start(
        &dir,
        "\n[limits]\nkeep_alive_interval = 0\n",
        &[(
            "VOLTO_DEBUG_PAUSE_AFTER_THE_WARNINGS",
            std::ffi::OsStr::new("1"),
        )],
    );
    let pid = Pid::from_child(&serving.child.0);
    let mut stdin = serving.child.0.stdin.take().expect("stdin is piped");

    serving.wait_for("limits.keep_alive_interval = 0");
    // The process is now waiting for this line, before `Server::bind`. A signal whose action is
    // still the default ends it at once, before the line can be read.
    kill_process(pid, Signal::HUP).expect("SIGHUP must be deliverable");
    writeln!(stdin, "go").expect("the paused process must read its stdin");
    serving.wait_for("received SIGHUP");

    let (status, _, stderr) = serving.stop();
    assert!(
        status.success(),
        "volto must stop cleanly on SIGTERM after the reload: {status} {stderr}"
    );
}

// ---------------------------------------------------------------------------
// The exit status of a failed start
// ---------------------------------------------------------------------------

/// Writes a self-signed certificate for `localhost` and its key into `dir` under the names `name`
/// gives, the key with mode 0600, and returns the two paths.
fn write_pair(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("a self-signed certificate must be generated");
    let (cert, key) = (
        dir.join(format!("{name}-cert.pem")),
        dir.join(format!("{name}-key.pem")),
    );
    fs::write(&cert, issued.cert.pem()).expect("the cert must be writable");
    write_private(&key, &issued.signing_key.serialize_pem());
    (cert, key)
}

/// Writes a configuration file `name` into `dir` with the `[server]` table for `cert` and `key` on
/// `listen`, `server_extra` added to that table, and returns its path.
fn write_start_config(
    dir: &Path,
    name: &str,
    (cert, key): (&Path, &Path),
    listen: &str,
    server_extra: &str,
) -> PathBuf {
    let path = dir.join(name);
    write_private(
        &path,
        &format!(
            "{}{server_extra}\n[auth]\nusers = [{{ username = \"user1\", password = \"{SECRET}\" }}]\n",
            server_section(cert, key, listen)
        ),
    );
    path
}

/// The variable that makes the debug binary wait for a line on stdin before it reads the files of
/// a refused start a second time, in place of its 2 s pause.
const PAUSE_BEFORE_THE_SECOND_READING: &str = "VOLTO_DEBUG_PAUSE_BEFORE_THE_SECOND_READING";

/// Starts the binary on the file at `path`, and returns its exit status and stderr.
///
/// Its stdin is closed and [`PAUSE_BEFORE_THE_SECOND_READING`] is set, so a refused start reads
/// its files the second time at once rather than after 2 s.
fn start_status(path: &Path) -> (Option<i32>, String) {
    let output = run_expecting_exit_in(
        &["--config", path.to_str().unwrap()],
        &[(PAUSE_BEFORE_THE_SECOND_READING, "1")],
        Duration::from_secs(20),
    );
    (output.status.code(), stderr_of(&output))
}

/// A start that fails on a file it read and refused twice exits 78, `EX_CONFIG` of `sysexits.h`.
/// The shipped unit does not restart the service after that status
/// (`RestartPreventExitStatus=78`), because no restart can succeed until the file is edited, and
/// the unit reads `failed`. Each case here is refused at both readings.
///
/// One case for each kind of refusal: the configuration's TOML, a value in it, a certificate that
/// does not parse, a key that does not match its certificate, and an ECH key file that is refused.
/// The address is port 0, so a start that wrongly went on would serve until the test kills it,
/// which fails the test.
#[test]
fn a_start_refused_by_a_file_exits_78() {
    let dir = scratch_tree("cli", "exit-refused", &[]);
    let pair = write_pair(&dir, "pair");
    let pair = (pair.0.as_path(), pair.1.as_path());
    let (_, other_key) = write_pair(&dir, "other");
    let (placeholder_cert, placeholder_key) = plant_placeholder_certificates(&dir);
    let ech = dir.join("ech.pem");
    write_private(&ech, "not an ECH key file\n");
    let listen = "127.0.0.1:0";

    let toml = dir.join("toml.toml");
    write_private(&toml, "[server\nlisten = \n");
    let cases = [
        ("TOML that does not parse", toml),
        (
            "a value out of range",
            write_start_config(&dir, "range.toml", pair, listen, "shutdown_grace = 3601\n"),
        ),
        (
            "a certificate that does not parse",
            write_start_config(
                &dir,
                "cert.toml",
                (&placeholder_cert, &placeholder_key),
                listen,
                "",
            ),
        ),
        (
            "a key that does not match its certificate",
            write_start_config(&dir, "mismatch.toml", (pair.0, &other_key), listen, ""),
        ),
        (
            "an ECH key file that is refused",
            write_start_config(
                &dir,
                "ech.toml",
                pair,
                listen,
                &format!("ech_key = \"{}\"\n", ech.display()),
            ),
        ),
    ];
    for (case, path) in cases {
        let (status, stderr) = start_status(&path);
        assert_eq!(status, Some(78), "{case}: {stderr}");
        assert!(stderr.starts_with("Error: "), "{case}: {stderr}");
        assert!(!stderr.contains("read again"), "{case}: {stderr}");
    }
}

/// A start refused at its first reading whose file is corrected before the second exits 1 and not
/// 78, so that the unit starts the server again on the file as it is now. This is a renewal hook
/// caught between its writes, or a file read while it is rewritten in place.
///
/// The binary waits for a line on stdin before the second reading
/// ([`PAUSE_BEFORE_THE_SECOND_READING`]). The test sends it once the first error is on stderr and
/// the file is corrected. The first error is written once, and one more line says that the files
/// changed.
#[test]
fn a_start_whose_file_is_corrected_before_the_second_reading_exits_1() {
    use std::io::{BufRead as _, BufReader, Write as _};

    let dir = scratch_tree("cli", "exit-corrected", &[]);
    let pair = write_pair(&dir, "pair");
    let pair = (pair.0.as_path(), pair.1.as_path());
    let listen = "127.0.0.1:0";
    let path = write_start_config(&dir, "config.toml", pair, listen, "shutdown_grace = 3601\n");

    let mut child = Reaped(
        Command::new(real_binary())
            .env_remove("JOURNAL_STREAM")
            .env_remove("RUST_LOG")
            .env(PAUSE_BEFORE_THE_SECOND_READING, "1")
            .args(["--config", path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the volto binary must be runnable"),
    );
    let mut stdin = child.0.stdin.take().expect("stdin is piped");
    let stderr = child.0.stderr.take().expect("stderr is piped");
    let (lines, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if lines.send(line).is_err() {
                break;
            }
        }
    });

    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !seen.iter().any(|line: &String| line.starts_with("Error: ")) {
        let left = deadline.saturating_duration_since(Instant::now());
        match received.recv_timeout(left) {
            Ok(line) => seen.push(line),
            Err(_) => {
                panic!("no error on stderr within 20 s: {seen:?}");
            }
        }
    }
    write_start_config(&dir, "config.toml", pair, listen, "");
    // Without a second reading the process has exited already, and the write finds no reader.
    let _ = writeln!(stdin, "go");
    drop(stdin);

    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child
            .0
            .try_wait()
            .expect("the child's status must be readable")
        {
            break status;
        }
        if Instant::now() >= deadline {
            panic!("volto had not exited 20 s after the second reading was let go: {seen:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    seen.extend(received.iter());
    let stderr = seen.join("\n");
    assert_eq!(status.code(), Some(1), "{stderr}");
    assert_eq!(stderr.matches("Error: ").count(), 1, "{stderr}");
    assert!(stderr.contains("shutdown_grace"), "{stderr}");
    assert!(
        stderr.contains("the files were read again 2 s later and were not refused"),
        "{stderr}"
    );
}

/// A start that fails because a file could not be read at all exits 1, as every start failure but
/// a refused file does, and the unit restarts the service after it: the file system it is on may
/// be mounted later.
#[test]
fn a_start_that_cannot_read_a_file_exits_1() {
    let dir = scratch_tree("cli", "exit-unreadable", &[]);
    let pair = write_pair(&dir, "pair");
    let pair = (pair.0.as_path(), pair.1.as_path());
    let listen = "127.0.0.1:0";

    let cases = [
        ("a missing configuration file", dir.join("nowhere.toml")),
        (
            "a missing certificate",
            write_start_config(
                &dir,
                "cert.toml",
                (&dir.join("nowhere-cert.pem"), pair.1),
                listen,
                "",
            ),
        ),
        (
            "a missing ECH key file",
            write_start_config(
                &dir,
                "ech.toml",
                pair,
                listen,
                &format!("ech_key = \"{}\"\n", dir.join("nowhere-ech.pem").display()),
            ),
        ),
    ];
    for (case, path) in cases {
        let (status, stderr) = start_status(&path);
        assert_eq!(status, Some(1), "{case}: {stderr}");
        assert!(stderr.contains("nowhere"), "{case}: {stderr}");
    }
}

/// A start whose address is taken exits 1 and not 78: the file is good, and the address can be
/// free at the next start, which the unit makes after `RestartSec=`.
#[test]
fn a_start_whose_port_is_taken_exits_1() {
    let dir = scratch_tree("cli", "exit-port-taken", &[]);
    let pair = write_pair(&dir, "pair");
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").expect("an ephemeral port must be free");
    let listen = taken.local_addr().expect("the bound address").to_string();
    let path = write_start_config(&dir, "config.toml", (&pair.0, &pair.1), &listen, "");

    let (status, stderr) = start_status(&path);
    assert_eq!(status, Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!("failed to bind UDP socket {listen}")),
        "{stderr}"
    );
}

/// Sending `SIGUSR1` to a running `volto` process logs one live status snapshot (`log_id=p6n3v8t4`)
/// with active counts and cumulative refusal counters, and leaves the server running until
/// `SIGTERM`.
#[cfg(unix)]
#[test]
fn sigusr1_logs_live_server_status_and_keeps_serving() {
    use rustix::process::{Pid, Signal, kill_process};

    let dir = scratch_tree("cli", "sigusr1-status", &[]);
    let mut server = Serving::start(&dir, "[security]\nexpected_sni = [\"localhost\"]\n", &[]);
    server.wait_for("accepting QUIC connections");

    // Send a 1200-byte unsupported-version QUIC long header so the SNI gate increments
    // `refused_gate_other` before the snapshot.
    let mut probe = vec![0u8; 1200];
    probe[0] = 0xc0;
    probe[1..5].copy_from_slice(&0x0a0a_0a0au32.to_be_bytes());
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe socket");
    sender
        .send_to(&probe, server.addr)
        .expect("send version probe");
    std::thread::sleep(Duration::from_millis(100));

    kill_process(Pid::from_child(&server.child.0), Signal::USR1)
        .expect("SIGUSR1 must be deliverable");
    server.wait_for("live server status");

    let snapshot = server
        .seen
        .iter()
        .find(|line| line.contains("live server status"))
        .expect("status snapshot line")
        .clone();
    for expected in [
        "log_id=\"p6n3v8t4\"",
        "open_connections=0",
        "living_slots=0",
        "closing_slots=0",
        "unauthenticated_charge=0",
        "fec_flows=0",
        "fec_active_senders=0",
        "fec_active_receivers=0",
        "refused_gate_other=1",
    ] {
        assert!(
            snapshot.contains(expected),
            "missing {expected} in {snapshot}"
        );
    }

    // The server stayed up after SIGUSR1 and exits cleanly on SIGTERM.
    let (status, lines, stderr) = server.stop();
    assert!(
        status.success(),
        "expected clean SIGTERM exit after SIGUSR1, got {status}; stderr:\n{stderr}\nstdout:\n{}",
        lines.join("\n")
    );
}
