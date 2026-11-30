//! `volto`, the MASQUE proxy server binary: CLI, logging, assembly.

// As in `lib.rs`: the binary crate is assembly over the library, and there is
// nothing here that could need `unsafe` either.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use tracing::{Event, Level, Subscriber, error, info, warn};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;
use volto::config::{Config, FilterRefusal};
use volto::quic::{Server, Stopped};
use volto::shutdown::Trigger;
use volto::systemd::{JOURNAL_STREAM, logs_to_journal, syslog_prefix};

// mimalloc on the musl targets, `System` elsewhere. `volto::alloc` says why.
#[global_allocator]
static GLOBAL: volto::alloc::Global = volto::alloc::GLOBAL;

// Serving takes `--config`; the two ECH subcommands take none, because they
// read or write one key file and touch nothing else. `subcommand_negates_reqs`
// is what lets `--config` be required everywhere except there.
/// Command line arguments.
#[derive(Debug, Parser)]
#[command(
    name = "volto",
    version,
    about = "MASQUE proxy server",
    subcommand_negates_reqs = true,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(short, long, value_name = "FILE", required = true)]
    config: Option<PathBuf>,

    /// Load and validate the configuration, then exit without serving.
    ///
    /// Answers whether this binary can read that file, which is the question a
    /// rollback turns on: nothing is bound, started or written.
    #[arg(long)]
    check_config: bool,

    /// Print a support bundle to stdout, then exit without serving.
    // conflicts_with: the two flags answer different questions, so naming both
    // is refused rather than one ignored.
    #[arg(long, conflicts_with = "check_config")]
    diagnostics: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

/// The subcommands, which manage the ECH key file instead of serving.
#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a new ECH key file and print its ECHConfigList.
    ///
    /// The file holds the X25519 private key and the one ECHConfig made from
    /// it, which fixes the config_id, the public name and the HPKE suites. Point
    /// `server.ech_key` at it. The ECHConfigList printed on stdout, in base64,
    /// is the value a client's `ech-config` takes. An existing file is never
    /// overwritten.
    EchKeygen {
        /// The ECHConfig's public name: the name an ECH client sends in the
        /// clear, and checks the certificate against when ECH is rejected.
        /// With `--replaces` it may be left out, and is then that key's.
        #[arg(long, value_name = "NAME", required_unless_present = "replaces")]
        public_name: Option<String>,
        /// Where to write the key file. Created with mode 0600, or 0640 with
        /// the directory's group when root writes it into a directory closed
        /// to other users, such as /etc/volto.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// The ECHConfig's config_id. Random when left out.
        #[arg(long, value_name = "ID")]
        config_id: Option<u8>,
        /// The key file this key replaces in a rotation, the one
        /// `server.ech_key` names now. The new key gets a config_id other
        /// than that key's, which the server needs to hold the two side by
        /// side, and that key's public name and maximum_name_length unless
        /// `--public-name` and `--max-name-length` give others.
        /// The file is only read.
        #[arg(long, value_name = "FILE")]
        replaces: Option<PathBuf>,
        /// The ECHConfig's maximum_name_length, which only steers how much a
        /// client pads its encrypted ClientHello. When left out it is 0, or
        /// with `--replaces` that key's value, so that a rotation does not
        /// change the length of what a client sends.
        #[arg(long, value_name = "N")]
        max_name_length: Option<u8>,
    },
    /// Print the ECHConfigList of an existing ECH key file.
    ///
    /// The same base64 value `ech-keygen` printed when it wrote the file.
    EchConfig {
        /// The key file, as `server.ech_key` names it.
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },
}

/// Runs [`start`] and reports its error the way the standard library would,
/// with a priority prefix on every line when journald reads stderr.
///
/// The standard library prints an error returned from `main` as `Error: {:?}`
/// and exits 1. Under the shipped unit that line goes to the journal, which
/// files a line without a prefix at `SyslogLevel=`, whose default is info, so
/// `journalctl -p warning` would not show why a start failed. The subscriber's
/// [`JournalPriority`] cannot help here: a configuration error happens before
/// the subscriber exists, and nothing else on this path goes through it.
fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let journal = logs_to_journal(std::env::var_os(JOURNAL_STREAM).as_deref());
            eprint!("{}", failure_report(&error, journal));
            ExitCode::FAILURE
        }
    }
}

/// The text `main` writes to stderr for an error, newline included.
///
/// The same text the standard library writes for an error returned from `main`.
/// When `journal` is true each line starts with `<3>`, priority err, because
/// journald reads the prefix per line and the `{:?}` of an `anyhow::Error`
/// spans several lines when the error has causes.
fn failure_report(error: &anyhow::Error, journal: bool) -> String {
    let text = format!("Error: {error:?}");
    if !journal {
        return text + "\n";
    }
    text.lines().fold(String::new(), |mut report, line| {
        use std::fmt::Write as _;
        // Writing into a `String` cannot fail.
        let _ = writeln!(report, "{}{line}", syslog_prefix(&Level::ERROR));
        report
    })
}

/// Everything `main` does, with its error returned for [`main`] to report.
fn start() -> Result<()> {
    let cli = Cli::parse();

    if let Some(command) = &cli.command {
        return run_command(command);
    }
    // clap requires `--config` whenever no subcommand is given.
    let path = cli.config.clone().context("--config is required")?;

    // Loaded and validated before logging exists, so configuration errors are
    // reported by returning them to `main`. It is also before the runtime
    // exists, which the hand-built runtime below needs: the blocking pool is
    // sized from `max_connections` rather than left at tokio's 512, so that
    // every connection's reserved name-lookup slot has a thread to run on
    // (D90). `#[tokio::main]` cannot express that.
    let config = Config::load(&path)?;

    // Deliberately the very next thing, and before the runtime is built: what
    // the flag promises is that nothing happens except reading the file.
    if cli.check_config {
        // `RUST_LOG` belongs to the environment, not the file, but a value
        // that stops the start is a start failure all the same. It is judged
        // by the function startup installs the filter with, so the refusal is
        // the one startup prints.
        let chosen = chosen_filter(std::env::var_os("RUST_LOG").as_deref(), &config.log.level)?;
        report_config_check(&path, &config, chosen.ignored.as_deref());
        return Ok(());
    }

    // The same place and the same promise. The two cannot both be set (clap
    // refuses that command line), so the order between them does not matter.
    if cli.diagnostics {
        report_diagnostics(&path, &config);
        return Ok(());
    }

    let runtime = volto::shutdown::runtime(config.limits.max_connections)
        .context("failed to build the async runtime")?;

    let served = runtime.block_on(run(path, config));

    // Deliberately not an implicit drop: tokio's `Runtime::drop` waits without
    // limit for blocking tasks that have started, and a name lookup is one of
    // those (D90). `volto::shutdown::stop_runtime` gives the bound and why.
    volto::shutdown::stop_runtime(runtime);

    served
}

/// Runs one of the ECH subcommands.
///
/// Like `--check-config`, these come before any runtime or subscriber exists
/// and print to stdout, so nothing goes through `tracing`. The key file's
/// private half is written once, to the file, and never printed.
fn run_command(command: &Command) -> Result<()> {
    match command {
        Command::EchKeygen {
            public_name,
            out,
            config_id,
            replaces,
            max_name_length,
        } => {
            let replaced = replaces
                .as_deref()
                .map(|path| volto::tls::EchKey::load_as("--replaces", path))
                .transpose()?;
            let taken = replaced.as_ref().map(volto::tls::EchKey::config_id);
            let config_id = match *config_id {
                Some(id) => {
                    ensure!(
                        Some(id) != taken,
                        "--config-id {id} is the config_id of the key --replaces names, and the \
                         server picks between the two keys by their config_id: give another \
                         one, or leave --config-id out"
                    );
                    id
                }
                None => loop {
                    let mut byte = [0u8; 1];
                    volto::tls::random_bytes(&mut byte)?;
                    if Some(byte[0]) != taken {
                        break byte[0];
                    }
                },
            };
            // clap requires one of the two, so a missing name is a key to take it from.
            let public_name = match (public_name, &replaced) {
                (Some(name), _) => name.as_str(),
                (None, Some(key)) => key.public_name(),
                (None, None) => bail!("ech-keygen needs --public-name or --replaces"),
            };
            let max_name_length = max_name_length
                .or(replaced.as_ref().map(volto::tls::EchKey::max_name_length))
                .unwrap_or(0);
            let key = volto::tls::EchKey::generate(public_name, config_id, max_name_length)?;
            volto::tls::write_new_key_file(out, &key)?;
            eprintln!(
                "wrote {}: config_id {config_id}, public name {public_name}",
                out.display()
            );
            println!("{}", key.config_list_base64());
        }
        Command::EchConfig { file } => {
            let key = volto::tls::EchKey::load(file)?;
            println!("{}", key.config_list_base64());
        }
    }
    Ok(())
}

/// Says that the file loaded, and repeats what starting on it would warn about.
///
/// Reached only when [`Config::load`] has already succeeded. The failure is
/// the `?` in `start`, which prints the error the service would print at
/// startup on the same file, the answer `script/deploy.sh` relies on (D93, D94).
///
/// What it therefore covers is exactly what `Config::load` covers: the TOML
/// itself, every table's refusal of a key it does not know, and every range and
/// cross-field rule in `Config::validate`, the certificate and key existing as
/// files and the leaf certificate, when the file reads as PEM, being one the
/// server's TLS takes included. What it does not cover is left to startup:
/// whether the port is free, a certificate file that does not read as PEM,
/// whether the private key parses and matches the certificate, and whether
/// `RLIMIT_NOFILE` (a property of the unit, not of the file) leaves room for the
/// configured quotas. `docs/configuration.md` says so to the operator.
///
/// One thing outside the file is judged: `RUST_LOG`, when it is set in this
/// process's environment, by the rule startup holds it to. A value that would
/// stop the start fails the check with startup's message (the `?` in
/// `start`); one that startup would ignore in favour of `log.level` is
/// `rust_log_ignored`, reported here as a warning. `script/deploy.sh` runs the
/// check with the service unit's own `RUST_LOG` for that reason.
///
/// The warnings go to stderr and leave the status alone. They are the ones the
/// service logs at startup on the same file, and none of them describes a
/// configuration that fails to start, so making them fatal here would refuse to
/// deploy a host that runs perfectly well.
fn report_config_check(path: &Path, config: &Config, rust_log_ignored: Option<&str>) {
    for warning in config.warnings() {
        eprintln!("warning: {warning}");
    }
    if let Some(reason) = rust_log_ignored {
        eprintln!("warning: RUST_LOG would be ignored at startup and log.level used: {reason}");
    }

    println!(
        "{}: loads and validates on volto {}",
        path.display(),
        env!("CARGO_PKG_VERSION")
    );
}

/// Prints the support bundle `--diagnostics` promises.
///
/// The version, the file as this binary parsed it, the descriptor limits, the
/// UDP buffer sysctls and the kernel, in one paste.
///
/// What it deliberately does not do bounds the trust it needs. Nothing is bound,
/// connected or resolved, no journal is read, and nothing goes through
/// `tracing`: the subscriber is not installed at this point in `main` and this
/// output is not a log line, so D100's accounted set is untouched. Everything
/// here is either this process's own memory, a `getrlimit` on itself, four files
/// under `/proc/sys`, the `exe` link, `comm` and `limits` of the processes
/// listed under `/proc`, or one `uname` system call. The `/proc/<pid>` reads are
/// Linux only and every one of them is allowed to fail: a refused or missing
/// file becomes a line saying so, never a non-zero exit.
///
/// Passwords are redacted because `Config` is printed through its `Debug`, and
/// `impl Debug for config::User` renders the password as `<redacted>`.
fn report_diagnostics(path: &Path, config: &Config) {
    println!("volto {} diagnostics", env!("CARGO_PKG_VERSION"));
    println!();
    println!("[configuration]");
    println!("path = {}", path.display());
    println!();
    println!("[server]\n{:#?}", config.server);
    println!();
    println!("[auth]\n{:#?}", config.auth);
    println!();
    // After serde's defaults, so these are the values the server would run on
    // and not the subset the file happens to name.
    println!("[limits]\n{:#?}", config.limits);
    println!();
    println!("[security]\n{:#?}", config.security);
    println!();
    println!("[log]\n{:#?}", config.log);
    println!();

    println!("[warnings]");
    let warnings = config.warnings();
    if warnings.is_empty() {
        println!("none");
    }
    for warning in &warnings {
        println!("{warning}");
    }
    println!();

    println!("[file descriptors]");
    let (soft, hard) = volto::net::fd_limits();
    println!("RLIMIT_NOFILE soft = {}", or_unlimited(soft));
    println!("RLIMIT_NOFILE hard = {}", or_unlimited(hard));
    println!(
        "these two are this process's own limits, not the service's \
         (the service's are in /proc/<MainPID>/limits)"
    );
    print_service_fd_limits();
    println!();

    println!("[udp socket buffers]");
    print_udp_buffer_sysctls();
    println!();

    println!("[operating system]");
    println!("{}", uname());
}

/// A `getrlimit` value, where absent means `RLIM_INFINITY`.
fn or_unlimited(limit: Option<u64>) -> String {
    limit.map_or_else(|| "unlimited".to_string(), |value| value.to_string())
}

/// The four `net.core` values `docs/deployment.md` tells an operator to look at.
///
/// Read as files rather than by shelling out to `sysctl`, so the bundle does not
/// depend on a binary being installed, and only on Linux: these keys do not
/// exist on the macOS development host, where the equivalent ceiling is
/// `kern.ipc.maxsockbuf` and the two are not comparable enough to print side by
/// side.
#[cfg(target_os = "linux")]
fn print_udp_buffer_sysctls() {
    for key in ["rmem_default", "rmem_max", "wmem_default", "wmem_max"] {
        let path = format!("/proc/sys/net/core/{key}");
        match std::fs::read_to_string(&path) {
            Ok(value) => println!("net.core.{key} = {}", value.trim()),
            Err(error) => println!("net.core.{key} = unreadable ({error})"),
        }
    }
}

/// The same section where `/proc/sys/net/core` does not exist.
#[cfg(not(target_os = "linux"))]
fn print_udp_buffer_sysctls() {
    println!("not available on this platform (net.core.* is Linux only)");
}

/// The descriptor limits of the running volto service, if one is running.
///
/// The two `getrlimit` lines above are this process's own, usually an SSH
/// shell's, which can differ from the unit's `LimitNOFILE`. The service's
/// figure is in `/proc/<pid>/limits`, so it is read here.
///
/// The pid is found by walking `/proc`, with no process run and no assumption
/// about the unit's name. A process counts as this service when its `comm` is
/// `volto`, or when its `exe` link resolves to this binary. Both tests are
/// needed: `comm` is only a name, and the `exe` link is unreadable without
/// ptrace rights over the target and reads `(deleted)` once the deploy script
/// has replaced the file. Neither is proof, so every match is printed with its
/// pid.
///
/// Nothing here can fail the run: every read that fails is reported as a line
/// of its own.
#[cfg(target_os = "linux")]
fn print_service_fd_limits() {
    let entries = match std::fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(error) => {
            println!("the service's limits could not be looked up (/proc: {error})");
            return;
        }
    };

    let own_pid = std::process::id();
    // `None` when this binary's own path cannot be read, which leaves `comm` as
    // the only test rather than matching every process against nothing.
    // `/proc/self/exe` is what `current_exe` reads on Linux, so the comparison
    // is link target against link target.
    let own_exe = std::env::current_exe().ok();

    let mut pids: Vec<u32> = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            // Everything under /proc that is not a pid, such as `sys` itself.
            continue;
        };
        if pid == own_pid {
            continue;
        }

        let directory = Path::new("/proc").join(pid.to_string());
        let by_name = std::fs::read_to_string(directory.join("comm"))
            .is_ok_and(|comm| comm.trim() == "volto");
        let by_path = || {
            std::fs::read_link(directory.join("exe"))
                .is_ok_and(|exe| own_exe.as_deref() == Some(exe.as_path()))
        };
        if by_name || by_path() {
            pids.push(pid);
        }
    }
    pids.sort_unstable();

    if pids.is_empty() {
        println!("no running volto process was found under /proc");
        return;
    }

    for pid in pids {
        let path = format!("/proc/{pid}/limits");
        match std::fs::read_to_string(&path) {
            Ok(limits) => match volto::net::max_open_files(&limits) {
                Some((soft, hard)) => {
                    println!(
                        "service pid {pid} Max open files soft = {}",
                        or_unlimited(soft)
                    );
                    println!(
                        "service pid {pid} Max open files hard = {}",
                        or_unlimited(hard)
                    );
                }
                None => println!("service pid {pid} has no readable Max open files row in {path}"),
            },
            Err(error) => println!("service pid {pid} limits unreadable ({path}: {error})"),
        }
    }
}

/// The same lines where there is no `/proc` to walk.
#[cfg(not(target_os = "linux"))]
fn print_service_fd_limits() {
    println!("the service's own limits are not available on this platform (/proc is Linux only)");
}

/// The kernel's name, release and machine, the three words `uname -srm`
/// prints, read with the system call so that no `uname` program is needed.
fn uname() -> String {
    let uts = rustix::system::uname();
    format!(
        "{} {} {}",
        uts.sysname().to_string_lossy(),
        uts.release().to_string_lossy(),
        uts.machine().to_string_lossy()
    )
}

/// Everything that needs a runtime, which is everything after the configuration.
///
/// Returns an error when the endpoint stopped without a shutdown; see
/// [`served`].
async fn run(path: PathBuf, config: Config) -> Result<()> {
    // First, and synchronously: a signal stream records a signal from the
    // moment it is created, and until then `SIGHUP` and `SIGTERM` keep their
    // default action, which ends the process. A stream created inside a spawned
    // task would exist only from that task's first poll, after `Server::bind`
    // has read and parsed the certificate.
    #[cfg(unix)]
    let signals = Signals::create();

    #[cfg(unix)]
    let log_filter = init_tracing(&config.log.level)?;
    #[cfg(not(unix))]
    init_tracing(&config.log.level)?;

    // Only now that a subscriber exists: settings that are legal but risky
    // ("authentication is off" above all) are useless if they are logged into a
    // subscriber that has not been installed yet.
    let warnings = config.warnings();
    for warning in &warnings {
        tracing::warn!(log_id = "f9be058r", "{warning}");
    }
    volto::config::copy_hidden_warnings(&warnings, tracing::enabled!(target: "volto", Level::WARN));
    #[cfg(debug_assertions)]
    pause_after_the_warnings();

    let server = Server::bind(Arc::new(config))?;

    // The streams were created at the top, so a signal that arrived since then
    // is waiting in them. A `SIGTERM` that arrived during startup fires the
    // trigger as soon as its watcher task first runs, which may be shortly
    // after the accept loop has started: the stop is graceful either way.
    #[cfg(unix)]
    {
        tokio::spawn(watch_for_signals(
            signals.terminate,
            signals.interrupt,
            server.shutdown_trigger(),
        ));
        tokio::spawn(watch_for_reload(
            signals.hangup,
            server.reload_handle(),
            path.clone(),
            log_filter,
        ));
    }
    #[cfg(not(unix))]
    tokio::spawn(watch_for_signals(server.shutdown_trigger()));

    // `Server::bind` has bound the UDP socket, so the start is done: under
    // `Type=notify` systemd reports it as finished from this message on, and a
    // start that never reaches it fails at `TimeoutStartSec=` (D124). The
    // variables are read here and nowhere else; `volto::systemd` takes values.
    let notifier = volto::systemd::Notifier::connect(&volto::systemd::Environment {
        notify_socket: std::env::var_os("NOTIFY_SOCKET"),
        watchdog_usec: std::env::var_os("WATCHDOG_USEC"),
        watchdog_pid: std::env::var_os("WATCHDOG_PID"),
    });
    if let Some(notifier) = &notifier {
        notifier.ready();
    }

    // The keep-alive is polled in this future, beside the accept loop, and not
    // in a task of its own: `with_keep_alive` says why that is the design.
    let stopped = volto::systemd::with_keep_alive(notifier.as_ref(), server.run()).await;

    served(stopped)
}

/// What [`run`] returns for the way the accept loop ended.
///
/// A shutdown is the clean stop. A lost endpoint is an error, which [`main`]
/// turns into the non-zero exit status a failed start already has, so that
/// `Restart=on-failure` starts the service again. With status 0 systemd would
/// count it as a clean exit and leave the service down (D124).
fn served(stopped: Stopped) -> Result<()> {
    match stopped {
        Stopped::Shutdown => {
            info!(log_id = "fle471bm", "volto stopped");
            Ok(())
        }
        Stopped::EndpointLost => {
            error!(
                log_id = "9lq1eh39",
                "the QUIC endpoint stopped without a shutdown; exiting with an error \
                 so that the service manager starts volto again"
            );
            bail!("the QUIC endpoint stopped without a shutdown, so no connection can be served")
        }
    }
}

/// The variable that makes a debug build wait after its startup warnings.
#[cfg(debug_assertions)]
const PAUSE_AFTER_THE_WARNINGS: &str = "VOLTO_DEBUG_PAUSE_AFTER_THE_WARNINGS";

/// In a debug build, with [`PAUSE_AFTER_THE_WARNINGS`] set, waits for one line
/// on stdin (or its end) after the startup warnings and before
/// `Server::bind`.
///
/// For `tests/it_cli.rs`, which sends `SIGHUP` inside that wait to show that
/// the signal streams exist by the time the warnings are written. Without the
/// wait that window lasts microseconds, and a signal sent when the test reads
/// the warning line arrives after it. A release build compiles neither the
/// variable nor the wait, so the binary that is deployed has no such input.
#[cfg(debug_assertions)]
fn pause_after_the_warnings() {
    if std::env::var_os(PAUSE_AFTER_THE_WARNINGS).is_some() {
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}

/// The signal streams [`run`] creates before it does anything else.
///
/// Each one is the result of creating it, because the reason a stream could not
/// be created is logged by the task that would have used it, and no subscriber
/// exists yet when they are created.
#[cfg(unix)]
struct Signals {
    /// `SIGTERM`, for [`watch_for_signals`].
    terminate: std::io::Result<tokio::signal::unix::Signal>,
    /// `SIGINT`, for [`watch_for_signals`].
    interrupt: std::io::Result<tokio::signal::unix::Signal>,
    /// `SIGHUP`, for [`watch_for_reload`].
    hangup: std::io::Result<tokio::signal::unix::Signal>,
}

#[cfg(unix)]
impl Signals {
    /// Creates the three streams. Must run inside the runtime.
    fn create() -> Self {
        use tokio::signal::unix::{SignalKind, signal};

        Self {
            terminate: signal(SignalKind::terminate()),
            interrupt: signal(SignalKind::interrupt()),
            hangup: signal(SignalKind::hangup()),
        }
    }
}

/// Reloads the configuration on every `SIGHUP`, for as long as the process runs.
///
/// The contract is that a bad configuration is a no-op, not an outage: on any
/// failure the error is logged and the running configuration stays in force. This
/// matters because the usual sender of this signal is unattended (a
/// `certbot --deploy-hook` after a renewal), and a proxy that exited on a
/// half-written certificate file would turn a routine renewal into downtime.
///
/// Only new connections pick up the change; existing ones keep the configuration
/// they were accepted with. For a certificate that is the only sane reading (the
/// old one is still valid for the session that negotiated it), and for credentials
/// it means a revoked user keeps their current tunnels until they reconnect.
///
/// The reload runs on the blocking pool: it reads and parses files, and on a
/// one-worker runtime an inline parse would stop every packet and timer.
///
/// `log.level` is applied here, after a reload that succeeded and only then,
/// because the subscriber is this binary's and the library does not know it;
/// see [`LogFilter::apply`]. A reload that failed leaves the filter as it was,
/// as it leaves the rest of the running configuration.
#[cfg(unix)]
async fn watch_for_reload(
    hangup: std::io::Result<tokio::signal::unix::Signal>,
    handle: volto::quic::ReloadHandle,
    path: PathBuf,
    mut log_filter: LogFilter,
) {
    let mut hangup = match hangup {
        Ok(stream) => stream,
        Err(error) => {
            warn!(
                log_id = "huvnt4b6",
                %error,
                "could not install the SIGHUP handler; reload is unavailable"
            );
            return;
        }
    };

    while hangup.recv().await.is_some() {
        info!(
            log_id = "ihxwv0oi",
            path = %path.display(),
            "received SIGHUP, reloading configuration"
        );

        let reload = handle.clone();
        let reloading = path.clone();
        let result = tokio::task::spawn_blocking(move || reload.reload(&reloading)).await;

        match result {
            Ok(Ok(config)) => log_filter.apply(&config.log.level),
            // `{error:#}` prints the whole anyhow chain, which is where the
            // specific offending field ends up.
            Ok(Err(error)) => error!(
                log_id = "k977pzqe",
                error = format!("{error:#}"),
                "configuration reload failed; the running configuration is unchanged"
            ),
            // The blocking task panicked. Unlike a refused reload, a panic can
            // leave the swap half-applied, so this does not claim the running
            // configuration is unchanged; its own id lets an operator tell the
            // two failures apart in the journal.
            Err(error) => error!(
                log_id = "r7m2xq4p",
                %error,
                "the configuration reload task panicked; the running configuration \
                 may have changed"
            ),
        }
    }
}

/// Turns a termination signal into a graceful shutdown.
///
/// SIGTERM is what a service manager sends (systemd's `stop`, a container
/// runtime's `docker stop`), SIGINT is Ctrl-C in a terminal. Both mean the same
/// thing here: stop taking new work, let the existing tunnels finish, then exit.
///
/// A second signal is not special-cased into an immediate exit: the grace period
/// already bounds the wait, and an operator in a hurry has SIGKILL.
async fn watch_for_signals(
    #[cfg(unix)] terminate: std::io::Result<tokio::signal::unix::Signal>,
    #[cfg(unix)] interrupt: std::io::Result<tokio::signal::unix::Signal>,
    trigger: Trigger,
) {
    #[cfg(unix)]
    {
        // A stream that could not be created is reported, and the watcher goes
        // on with the other one. Giving up on both would leave a signal whose
        // handler is installed waiting in a stream nobody reads, so the process
        // could not be stopped gracefully at all.
        let terminate = terminate
            .inspect_err(|error| {
                warn!(log_id = "kuce6ga8", %error, "could not install the SIGTERM handler");
            })
            .ok();
        let interrupt = interrupt
            .inspect_err(|error| {
                warn!(log_id = "mkf6oai0", %error, "could not wait for SIGINT");
            })
            .ok();

        let Some(signal_name) = first_termination(terminate, interrupt).await else {
            return;
        };

        info!(
            log_id = "osdc324g",
            signal = signal_name,
            "received a termination signal"
        );
    }

    #[cfg(not(unix))]
    {
        if let Err(error) = tokio::signal::ctrl_c().await {
            warn!(log_id = "r387h9om", %error, "could not wait for Ctrl-C");
            return;
        }
        info!(log_id = "rob6myh8", "received Ctrl-C");
    }

    trigger.fire();
}

/// The name of the first of `SIGTERM` and `SIGINT` to arrive, among the streams
/// that exist, or `None` at once when neither does.
#[cfg(unix)]
async fn first_termination(
    mut terminate: Option<tokio::signal::unix::Signal>,
    mut interrupt: Option<tokio::signal::unix::Signal>,
) -> Option<&'static str> {
    /// The next signal on `stream`, or never when there is no stream.
    async fn next(stream: &mut Option<tokio::signal::unix::Signal>) {
        match stream {
            Some(stream) => {
                stream.recv().await;
            }
            None => std::future::pending().await,
        }
    }

    if terminate.is_none() && interrupt.is_none() {
        return None;
    }
    tokio::select! {
        () = next(&mut terminate) => Some("SIGTERM"),
        () = next(&mut interrupt) => Some("SIGINT"),
    }
}

/// Installs the tracing subscriber.
///
/// `RUST_LOG` wins over `log.level`, here and for the life of the process, so
/// a unit can fix the filter without touching the config file. A `RUST_LOG`
/// value that does not parse, or that parses and is
/// [`FilterRefusal::NotALevel`], is not silently treated as absent: the
/// subscriber is installed on `log.level` and the reason is reported
/// immediately after, so the operator can see that the variable did not do what
/// they meant. A value that would turn this server's own lines off
/// ([`FilterRefusal::Silences`]) is an error, returned before any subscriber
/// exists, so startup fails the way a refused configuration does.
///
/// Under systemd each line additionally carries a syslog priority prefix; see
/// [`JournalPriority`]. In a terminal the output is unchanged.
///
/// The filter is installed so that it can be replaced, and the means to
/// replace it is returned for [`watch_for_reload`], which applies a reloaded
/// `log.level` with it. A `RUST_LOG` that chose the filter here keeps it for
/// the life of the process.
fn init_tracing(level: &str) -> Result<LogFilter> {
    let chosen = chosen_filter(std::env::var_os("RUST_LOG").as_deref(), level)?;

    // A log line that cannot be written is dropped and nothing is said about
    // it. tracing-subscriber's default reports the failed write with
    // `eprintln!`, which panics when stderr cannot be written either, and the
    // panic ends the task that logged. Under systemd both streams are the one
    // journal connection, so they fail together. The main future would end the
    // process at its next line, and the signal watcher would end before it
    // fires the shutdown trigger, which leaves a server that ignores `SIGTERM`.
    let builder = tracing_subscriber::fmt()
        .with_env_filter(chosen.filter)
        .log_internal_errors(false);

    // `with_filter_reloading` comes last in each branch, because the handle's
    // type names the whole subscriber, the event format included. The closure
    // is what lets one type leave this function from both.
    let replace: ReplaceFilter = if logs_to_journal(std::env::var_os(JOURNAL_STREAM).as_deref()) {
        let builder = builder
            // The journal stores whatever bytes arrive, and the default ANSI
            // detection only consults NO_COLOR. Without this, colour escapes
            // end up inside journald and the forwarded syslog files.
            .with_ansi(false)
            .event_format(JournalPriority(
                tracing_subscriber::fmt::format::Format::default(),
            ))
            .with_filter_reloading();
        let handle = builder.reload_handle();
        builder.init();
        Box::new(move |filter| handle.reload(filter))
    } else {
        let builder = builder.with_filter_reloading();
        let handle = builder.reload_handle();
        builder.init();
        Box::new(move |filter| handle.reload(filter))
    };

    // After `init`, or the line goes nowhere. `log.level` has already been
    // validated by `Config::validate`, so `level` is the level in force.
    if let Some(error) = chosen.ignored {
        warn!(
            log_id = "c3n8kq2w",
            %error,
            level = %level,
            "RUST_LOG is set but is not a valid filter, so it was ignored; \
             log.level is in force instead. Fix or unset RUST_LOG and restart."
        );
    }

    Ok(LogFilter::new(replace, chosen.rust_log, level))
}

/// Replaces the filter of the subscriber [`init_tracing`] installed.
///
/// tracing-subscriber's `reload::Handle::reload` behind a closure, because the
/// handle's type differs between the journal format and the terminal format.
/// The replacement rebuilds the interest cache of every call site, so a line
/// the new filter enables is written from the next event on.
type ReplaceFilter =
    Box<dyn Fn(EnvFilter) -> Result<(), tracing_subscriber::reload::Error> + Send + Sync>;

/// What a reload needs to apply `log.level` to the installed subscriber.
///
/// Made by [`init_tracing`] and owned by [`watch_for_reload`], which is the
/// only code that replaces the filter. The filter decides which lines are
/// written, and whether a configuration warning is also copied to stderr;
/// nothing that serves a connection reads it (D131).
#[cfg(unix)]
struct LogFilter {
    /// Replaces the installed filter.
    replace: ReplaceFilter,
    /// The `RUST_LOG` text that chose the filter at startup, or `None` when
    /// `log.level` chose it. Fixed for the life of the process, as the
    /// environment is.
    rust_log: Option<String>,
    /// `log.level` as the file last gave it, normalised. When `rust_log` is
    /// `None` this is the text of the filter in force. When it is set, this is
    /// the value a change is judged against, so that a changed level is
    /// reported once and not at every reload.
    level: String,
}

#[cfg(unix)]
impl LogFilter {
    fn new(replace: ReplaceFilter, rust_log: Option<String>, level: &str) -> Self {
        Self {
            replace,
            rust_log,
            level: volto::config::normalise_filter(level),
        }
    }

    /// Applies the `log.level` of a reload that succeeded.
    ///
    /// The normalised text is compared, because it is the text the filter is
    /// built from. When it has not changed nothing happens and nothing is
    /// written. When `log.level` chose the filter at startup, the filter is
    /// rebuilt from the new value as [`chosen_filter`] builds it, replaced, and
    /// the change is reported after the replacement, so the line is judged by
    /// the new filter. When `RUST_LOG` chose it, the filter stays, as it did at
    /// startup, and the change is reported once as a warning.
    ///
    /// The value has passed `Config::validate`, so the filter is not expected
    /// to fail to build. If it fails, or the replacement does, the filter in
    /// force stays and the level kept here does too, so the next reload tries
    /// again.
    fn apply(&mut self, level: &str) {
        let level = volto::config::normalise_filter(level);
        if level == self.level {
            return;
        }

        if let Some(rust_log) = &self.rust_log {
            warn!(
                log_id = "7xbev1yj",
                previous = %self.level,
                configured = %level,
                rust_log = %rust_log,
                "log.level changed, but RUST_LOG is set and overrides it; the filter in \
                 force is unchanged. Unset RUST_LOG in the service environment and restart \
                 for log.level to apply."
            );
            self.level = level;
            return;
        }

        let replaced = level_filter(&level)
            .and_then(|filter| (self.replace)(filter).context("the filter could not be replaced"));
        match replaced {
            Ok(()) => {
                let previous = std::mem::replace(&mut self.level, level);
                info!(
                    log_id = "retzfd0c",
                    previous = %previous,
                    level = %self.level,
                    "log.level changed, and the new filter is in force"
                );
            }
            Err(error) => error!(
                log_id = "u0squu9v",
                error = format!("{error:#}"),
                level = %level,
                "log.level could not be applied; the filter in force is unchanged"
            ),
        }
    }
}

/// Without `SIGHUP` there is no reload to apply a level, so nothing is kept.
#[cfg(not(unix))]
struct LogFilter;

#[cfg(not(unix))]
impl LogFilter {
    fn new(_replace: ReplaceFilter, _rust_log: Option<String>, _level: &str) -> Self {
        Self
    }
}

/// The filter [`chosen_filter`] picked, and what picked it.
struct ChosenFilter {
    /// The filter to install.
    filter: EnvFilter,
    /// The normalised `RUST_LOG` text when `RUST_LOG` supplied the filter, and
    /// `None` when `log.level` did.
    rust_log: Option<String>,
    /// The reason to report when a set `RUST_LOG` was ignored for
    /// `log.level`.
    ignored: Option<String>,
}

/// The filter `log.level` gives: its text as
/// [`volto::config::normalise_filter`] returns it, which is the text the shared
/// rule judged. Startup and a reload build it here, so the two cannot differ.
fn level_filter(level: &str) -> Result<EnvFilter> {
    EnvFilter::try_new(volto::config::normalise_filter(level))
        .with_context(|| format!("log.level = {level:?} is not a valid filter"))
}

/// The filter [`init_tracing`] installs, from `RUST_LOG`'s value and
/// `log.level`, with what chose it and the reason to report when a set
/// `RUST_LOG` was ignored.
///
/// Either text is installed as [`volto::config::normalise_filter`] returns it,
/// which is the text the shared rule judged. Split from [`init_tracing`] so a
/// test can ask the filter what it enables without installing it.
fn chosen_filter(rust_log: Option<&OsStr>, level: &str) -> Result<ChosenFilter> {
    match filter_source(rust_log) {
        FilterSource::Config => Ok(ChosenFilter {
            filter: level_filter(level)?,
            rust_log: None,
            ignored: None,
        }),
        FilterSource::RustLog(text) => Ok(ChosenFilter {
            filter: EnvFilter::try_new(&text)
                .context("RUST_LOG is set and parses, but could not be read back")?,
            rust_log: Some(text),
            ignored: None,
        }),
        FilterSource::InvalidRustLog(error) => Ok(ChosenFilter {
            filter: level_filter(level)?,
            rust_log: None,
            ignored: Some(error),
        }),
        FilterSource::Refused(reason) => bail!("{reason}"),
    }
}

/// What decides the filter [`init_tracing`] installs.
///
/// An unset `RUST_LOG` and a set-but-unparseable one are not the same thing:
/// the first says nothing and `log.level` is the only instruction, while the
/// second is an operator's mistake worth a line in the journal.
/// [`EnvFilter::try_from_default_env`] alone cannot tell them apart, because it
/// returns `Err` for both. That is why the variable's presence is read first.
/// [`FilterSource::Refused`] is the outcome that stops the start.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FilterSource {
    /// `RUST_LOG` is absent: `log.level` applies.
    Config,
    /// `RUST_LOG` is set and parses: it applies, overriding `log.level`. The
    /// text is the normalised value, the one the rule judged.
    RustLog(String),
    /// `RUST_LOG` is set and does not parse, or is
    /// [`FilterRefusal::NotALevel`]: `log.level` applies, and this is the
    /// reason to report once the subscriber exists.
    InvalidRustLog(String),
    /// `RUST_LOG` parses and turns this server's own lines off
    /// ([`FilterRefusal::Silences`]): startup fails with this reason.
    Refused(String),
}

/// Reads `RUST_LOG`'s value, as returned by `std::env::var_os`, into the
/// decision [`init_tracing`] acts on.
///
/// Split out so every outcome is testable without mutating the process
/// environment, which this binary's tests share across threads. The value is
/// taken as an argument rather than read here for the same reason.
///
/// The rule is `volto::config::filter_refusal`, the one `log.level` is held to,
/// so a bare word must be one of the five level names and nothing may turn the
/// `volto` target off. The value is normalised first, as `log.level` is, and
/// the normalised text is what is parsed, judged and installed. One thing
/// differs, because the value comes from the environment: only a value that
/// silences this server stops the start. Any other refusal falls back to
/// `log.level`, which has already passed the same rule.
fn filter_source(rust_log: Option<&OsStr>) -> FilterSource {
    let Some(raw) = rust_log else {
        return FilterSource::Config;
    };
    let Some(text) = raw.to_str() else {
        return FilterSource::InvalidRustLog("RUST_LOG is not valid UTF-8".to_owned());
    };
    let text = volto::config::normalise_filter(text);
    let parsed = tracing_subscriber::EnvFilter::try_new(&text);
    match (volto::config::filter_refusal("RUST_LOG", &text), parsed) {
        (Some(FilterRefusal::NotALevel(reason)), _) => FilterSource::InvalidRustLog(reason),
        (_, Err(error)) => FilterSource::InvalidRustLog(error.to_string()),
        (Some(FilterRefusal::Silences(reason)), Ok(_)) => FilterSource::Refused(reason),
        (None, Ok(_)) => FilterSource::RustLog(text),
    }
}

/// Wraps an event formatter so each line starts with its syslog priority.
///
/// volto writes plain text to stdout, and journald files plain text as PRIORITY=6
/// (info) whatever the line says, so without a prefix `journalctl -u volto -p
/// warning` returns nothing. A leading `<N>` fixes that: journald parses it,
/// strips it, and files the record with that priority. `SyslogLevelPrefix=`
/// defaults to true, so the shipped unit needs no change for this to take
/// effect.
///
/// Only the prefix is ours; everything after it is the wrapped formatter's
/// output, so the log format does not fork into two. The default formatter emits
/// exactly one line per event, which is what makes writing the prefix once per
/// event the same thing as writing it at the start of the line, the only place
/// systemd looks for it.
struct JournalPriority<F>(F);

impl<S, N, F> FormatEvent<S, N> for JournalPriority<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        writer.write_str(syslog_prefix(event.metadata().level()))?;
        self.0.format_event(ctx, writer, event)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tracing_subscriber::Registry;
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::fmt::format::{DefaultFields, Format};

    use super::*;

    /// Collects everything a subscriber writes, so the formatted bytes can be
    /// asserted on directly.
    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl SharedBuffer {
        fn contents(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().expect("buffer lock")).into_owned()
        }
    }

    impl std::io::Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("buffer lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuffer {
        type Writer = SharedBuffer;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// One event per level, captured with the given formatter, newest last.
    fn capture<E>(format: E) -> String
    where
        E: FormatEvent<Registry, DefaultFields> + Send + Sync + 'static,
    {
        let buffer = SharedBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter("trace")
            .with_ansi(false)
            .with_writer(buffer.clone())
            .event_format(format)
            .finish();

        // A scoped subscriber rather than the global one: this binary's tests all
        // share a process, and a global default can only be installed once.
        tracing::subscriber::with_default(subscriber, || {
            error!("an error");
            warn!("a warning");
            info!("some information");
            tracing::debug!("a debug note");
            tracing::trace!("a trace note");
        });

        buffer.contents()
    }

    /// A `SIGINT` stream that could not be created leaves `SIGTERM` watched.
    ///
    /// The signal is raised in this test process, which is safe because the
    /// `SIGTERM` stream exists first, so tokio's handler takes it.
    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_is_still_awaited_without_a_sigint_stream() {
        use rustix::process::{Signal, getpid, kill_process};
        use tokio::signal::unix::{SignalKind, signal};

        let terminate = signal(SignalKind::terminate()).expect("a SIGTERM stream");
        let waiting = tokio::spawn(first_termination(Some(terminate), None));
        // Before any signal the wait is still on: a stream is waited on, not
        // taken as having fired.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !waiting.is_finished(),
            "the wait ended before any signal was sent"
        );

        kill_process(getpid(), Signal::TERM).expect("SIGTERM must be deliverable");

        let name = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("SIGTERM must end the wait")
            .expect("the waiting task");
        assert_eq!(name, Some("SIGTERM"));

        assert_eq!(first_termination(None, None).await, None);
    }

    /// A lost endpoint is an error and a shutdown is not.
    ///
    /// The error is what takes the process to a non-zero exit: `start` returns
    /// it, and `main` maps every error `start` returns to
    /// `ExitCode::FAILURE`, the path `tests/it_cli.rs` already holds to exit
    /// status 1 for a failed start.
    #[test]
    fn a_lost_endpoint_is_an_error_and_a_shutdown_is_not() {
        served(Stopped::Shutdown).expect("a shutdown is a clean stop");
        let error = served(Stopped::EndpointLost)
            .expect_err("a lost endpoint must end the process with an error");
        assert!(
            format!("{error:#}").contains("without a shutdown"),
            "the error says what happened: {error:#}"
        );
    }

    /// An error with a cause spans several lines, and journald reads the
    /// priority per line, so each one carries it. Off the journal the text is
    /// the standard library's own `Error: {:?}`.
    #[test]
    fn a_start_failure_is_prefixed_on_every_line_in_the_journal() {
        let error = anyhow::anyhow!("the root cause").context("failed to start");

        let plain = failure_report(&error, false);
        assert_eq!(plain, format!("Error: {error:?}\n"));
        assert!(
            plain.lines().count() > 1,
            "the cause is on a line of its own"
        );

        let journal = failure_report(&error, true);
        assert_eq!(journal.lines().count(), plain.lines().count());
        for (prefixed, line) in journal.lines().zip(plain.lines()) {
            assert_eq!(prefixed, format!("<3>{line}"));
        }
        assert!(journal.ends_with('\n'));
    }

    /// A `RUST_LOG` that is set but does not parse is not the same as one that
    /// is absent: the first has an error worth reporting, the second does not.
    #[test]
    fn an_invalid_rust_log_is_told_apart_from_an_unset_one() {
        assert_eq!(filter_source(None), FilterSource::Config);
        assert_eq!(
            filter_source(Some(OsStr::new("volto=debug,quinn=info"))),
            FilterSource::RustLog("volto=debug,quinn=info".to_owned())
        );

        match filter_source(Some(OsStr::new("volto=notalevel"))) {
            FilterSource::InvalidRustLog(error) => {
                assert!(
                    !error.trim().is_empty(),
                    "the parse error has to be kept for the warning"
                );
            }
            other => panic!("a set but unparseable RUST_LOG must be invalid: {other:?}"),
        }

        // `EnvFilter` accepts all of these. An empty value is an empty
        // directive set and enables nothing. A bare word that is not a level is
        // read as a target name, so `warning` means "the target named warning,
        // at trace" and enables nothing either. `volto` is a real target, and
        // is refused because the filter cannot tell it from such a typo. A bare
        // digit is a level to the filter, and refused because `log.level`
        // refuses it.
        for value in ["", "  ", "warning", "volto", "3", "5"] {
            match filter_source(Some(OsStr::new(value))) {
                FilterSource::InvalidRustLog(error) => assert!(
                    !error.trim().is_empty(),
                    "the reason has to be kept for the warning: {value:?}"
                ),
                other => panic!("RUST_LOG={value:?} must be reported and ignored: {other:?}"),
            }
        }

        // A bare level name is still a level, in any case. A target directive
        // is still accepted, numeric levels included, which is the reason
        // RUST_LOG is more than a level, and so is one that turns another
        // crate off while a default keeps this server on. Spaces around the
        // value or a directive are removed, and the text without them is the
        // one that applies.
        for (value, applied) in [
            ("warn", "warn"),
            (" INFO ", "INFO"),
            ("volto=debug", "volto=debug"),
            ("volto=3", "volto=3"),
            ("volto=trace,quinn=warn", "volto=trace,quinn=warn"),
            ("info,quinn=off", "info,quinn=off"),
            ("off,volto=info", "off,volto=info"),
            ("quinn=info, info", "quinn=info,info"),
            (" volto=debug ,quinn=info,", "volto=debug,quinn=info"),
        ] {
            assert_eq!(
                filter_source(Some(OsStr::new(value))),
                FilterSource::RustLog(applied.to_owned()),
                "RUST_LOG={value:?} must still apply"
            );
        }

        // A value that turns this server's own lines off stops the start, in
        // any letter case and in tracing's numeric form, and so does a list
        // that turns the `volto` target or one of its modules off, or names
        // only other targets and so matches none of this server's lines.
        for value in [
            "off",
            " OFF",
            "0",
            "volto=off",
            "volto=0",
            "volto::quic=off",
            "info,volto=off",
            "quinn=off",
        ] {
            match filter_source(Some(OsStr::new(value))) {
                FilterSource::Refused(reason) => {
                    assert!(reason.contains("RUST_LOG"), "{reason}");
                    assert!(reason.contains(value.trim()), "{reason}");
                    assert!(reason.contains("\"info\""), "{reason}");
                }
                other => panic!("RUST_LOG={value:?} must stop the start: {other:?}"),
            }
        }

        // Non-UTF-8 is set but unreadable, not unset: the filter parser needs a
        // string, so there is an error to report and `log.level` to fall back to.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert_matches!(
                filter_source(Some(OsStr::from_bytes(b"volto=\xff"))),
                FilterSource::InvalidRustLog(_)
            );
        }
    }

    /// A value the rule accepts is a value whose installed filter lets this
    /// crate's INFO lines through, with spaces around the value or a directive.
    ///
    /// `EnvFilter` does not trim: given `" INFO "` itself it reads the target
    /// `" INFO "` at TRACE and enables none of this server's lines. The filter
    /// is asked here, not the rule, for each source: `RUST_LOG`, and
    /// `log.level` when `RUST_LOG` is unset or ignored.
    #[test]
    fn an_accepted_filter_with_spaces_enables_this_servers_lines() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let enables_own_info = |filter: tracing_subscriber::EnvFilter| {
            let subscriber = tracing_subscriber::registry().with(filter);
            tracing::subscriber::with_default(
                subscriber,
                || tracing::enabled!(target: "volto", tracing::Level::INFO),
            )
        };

        for rust_log in [" INFO ", " info", "info ", "quinn=info, info"] {
            let chosen =
                chosen_filter(Some(OsStr::new(rust_log)), "error").expect("RUST_LOG applies");
            assert_eq!(chosen.ignored, None, "RUST_LOG={rust_log:?}");
            assert_eq!(
                chosen.rust_log.as_deref(),
                Some(volto::config::normalise_filter(rust_log).as_str()),
                "RUST_LOG={rust_log:?} chose the filter"
            );
            assert!(
                enables_own_info(chosen.filter),
                "RUST_LOG={rust_log:?} is accepted but turns this server's INFO lines off"
            );
        }

        for level in [" info", "quinn=info, info"] {
            for rust_log in [None, Some(OsStr::new("warning"))] {
                let chosen = chosen_filter(rust_log, level).expect("log.level applies");
                assert_eq!(
                    chosen.rust_log, None,
                    "log.level = {level:?} chose the filter"
                );
                assert!(
                    enables_own_info(chosen.filter),
                    "log.level = {level:?} is accepted but turns this server's INFO lines off"
                );
            }
        }
    }

    /// A [`LogFilter`] over a reloadable filter that starts on `level`, with
    /// the subscriber it replaces the filter of and the buffer that subscriber
    /// writes to. `rust_log` stands in for a `RUST_LOG` that chose the filter.
    ///
    /// Not the global subscriber: this binary's tests share a process. The
    /// reload layer sits over the registry as `with_filter_reloading` puts it
    /// over the formatter, so the filter judges every line, this test's own
    /// included.
    #[cfg(unix)]
    fn reloadable(
        level: &str,
        rust_log: Option<&str>,
    ) -> (
        LogFilter,
        impl Subscriber + Send + Sync + use<>,
        SharedBuffer,
    ) {
        use tracing_subscriber::layer::SubscriberExt as _;

        let start = match rust_log {
            Some(text) => EnvFilter::try_new(text).expect("a RUST_LOG that parses"),
            None => level_filter(level).expect("a level that parses"),
        };
        let (layer, handle) = tracing_subscriber::reload::Layer::new(start);
        let buffer = SharedBuffer::default();
        let subscriber = tracing_subscriber::registry().with(layer).with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(buffer.clone()),
        );
        let replace: ReplaceFilter = Box::new(move |filter| handle.reload(filter));
        let log_filter = LogFilter::new(replace, rust_log.map(str::to_owned), level);
        (log_filter, subscriber, buffer)
    }

    /// Whether this binary's INFO and WARN lines are enabled, asked at the
    /// binary's own target, the one `LogFilter::apply` writes from.
    #[cfg(unix)]
    fn own_levels() -> (bool, bool) {
        (
            tracing::enabled!(target: "volto", Level::INFO),
            tracing::enabled!(target: "volto", Level::WARN),
        )
    }

    /// When `log.level` chose the filter, a reload with another level
    /// replaces it and says so once, after the replacement; the same level
    /// again changes and writes nothing.
    #[cfg(unix)]
    #[test]
    fn a_reloaded_level_replaces_the_filter_log_level_chose() {
        let (mut log_filter, subscriber, buffer) = reloadable("warn", None);
        tracing::subscriber::with_default(subscriber, || {
            assert_eq!(own_levels(), (false, true), "the filter starts on warn");

            log_filter.apply("info");
            assert_eq!(own_levels(), (true, true), "the filter is now info");
            let logged = buffer.contents();
            let line = logged
                .lines()
                .find(|line| line.contains("log_id=\"retzfd0c\""))
                .unwrap_or_else(|| panic!("the change is reported; log was:\n{logged}"));
            assert!(
                line.contains(" INFO ") && line.contains("previous=warn level=info"),
                "the line names both levels: {line}"
            );

            // Spaces are removed before the comparison, so this is the level
            // in force and nothing is written.
            let before = buffer.contents();
            log_filter.apply(" info ");
            assert_eq!(
                buffer.contents(),
                before,
                "an unchanged level writes nothing"
            );
            assert_eq!(own_levels(), (true, true));

            // The line is judged by the new filter, so going down to error
            // is not reported, and the filter is what shows it.
            log_filter.apply("error");
            assert_eq!(own_levels(), (false, false), "the filter is now error");
            assert_eq!(
                buffer.contents(),
                before,
                "the INFO line is hidden by error"
            );
        });
    }

    /// When `RUST_LOG` chose the filter, a changed level leaves the filter
    /// alone and is reported once per change, not once per reload.
    #[cfg(unix)]
    #[test]
    fn a_reloaded_level_leaves_the_filter_rust_log_chose() {
        let (mut log_filter, subscriber, buffer) = reloadable("info", Some("info"));
        let warnings = || {
            buffer
                .contents()
                .lines()
                .filter(|line| line.contains("log_id=\"7xbev1yj\""))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        tracing::subscriber::with_default(subscriber, || {
            assert_eq!(own_levels(), (true, true));

            log_filter.apply("error");
            assert_eq!(own_levels(), (true, true), "RUST_LOG still decides");
            let seen = warnings();
            assert_eq!(seen.len(), 1, "one warning: {seen:#?}");
            assert!(
                seen[0].contains(" WARN ")
                    && seen[0].contains("previous=info configured=error rust_log=info"),
                "the warning names the file's levels and RUST_LOG: {}",
                seen[0]
            );

            log_filter.apply("error");
            assert_eq!(
                warnings().len(),
                1,
                "the same file again is not reported again"
            );

            log_filter.apply("debug");
            assert_eq!(warnings().len(), 2, "a second change is reported");
            assert_eq!(own_levels(), (true, true));
            assert!(
                !tracing::enabled!(target: "volto", Level::DEBUG),
                "RUST_LOG=info still hides debug"
            );
        });
    }

    /// A filter that cannot be built or replaced leaves the one in force, says
    /// so at ERROR, and is tried again at the next reload.
    #[cfg(unix)]
    #[test]
    fn a_level_that_cannot_be_applied_leaves_the_filter_in_force() {
        // A value `Config::validate` refuses, so it never reaches a real
        // reload; here it stands for a filter that does not build.
        let (mut log_filter, subscriber, buffer) = reloadable("info", None);
        let errors = |buffer: &SharedBuffer| {
            buffer
                .contents()
                .lines()
                .filter(|line| line.contains("log_id=\"u0squu9v\""))
                .count()
        };
        tracing::subscriber::with_default(subscriber, || {
            log_filter.apply("volto=notalevel");
            assert_eq!(own_levels(), (true, true), "the filter in force stays");
            assert_eq!(errors(&buffer), 1, "log was:\n{}", buffer.contents());
            log_filter.apply("volto=notalevel");
            assert_eq!(errors(&buffer), 2, "the level kept is still the old one");
        });

        // A subscriber that is gone refuses the replacement. The lines go to
        // a second subscriber, which is not the one replaced.
        let (mut orphan, subscriber, _) = reloadable("info", None);
        drop(subscriber);
        let (_, witness, buffer) = reloadable("info", None);
        tracing::subscriber::with_default(witness, || orphan.apply("warn"));
        let logged = buffer.contents();
        assert_eq!(errors(&buffer), 1, "log was:\n{logged}");
        assert!(
            logged.contains("the filter could not be replaced") && logged.contains(" ERROR "),
            "the reason is on the line: {logged}"
        );
    }

    /// The prefix has to be the *first* thing on the line, or journald files the
    /// line verbatim at PRIORITY=6 and prints the `<N>` to the operator.
    #[test]
    fn each_line_starts_with_its_priority() {
        let logged = capture(JournalPriority(Format::default()));
        let lines: Vec<&str> = logged.lines().collect();

        // `with_ansi(false)` on the builder must reach the wrapped formatter:
        // these bytes end up inside journald and the forwarded syslog otherwise.
        assert!(
            !logged.contains('\u{1b}'),
            "no ANSI escapes may reach the journal; log was:\n{logged}"
        );
        assert_eq!(lines.len(), 5, "one line per event; log was:\n{logged}");
        for (line, (prefix, message)) in lines.iter().zip([
            ("<3>", "an error"),
            ("<4>", "a warning"),
            ("<6>", "some information"),
            ("<7>", "a debug note"),
            ("<7>", "a trace note"),
        ]) {
            assert!(
                line.starts_with(prefix),
                "{line:?} must start with {prefix}"
            );
            // Everything after the prefix is still the default rendering: the
            // prefix is added to the format, it does not replace it.
            assert!(line.contains(message), "{line:?} must carry its message");
        }
        assert!(lines[0].contains("ERROR"), "log was:\n{logged}");
        assert!(lines[1].contains("WARN"), "log was:\n{logged}");
    }

    /// Off the journal the output is byte-for-byte what it always was.
    #[test]
    fn without_the_wrapper_no_prefix_is_written() {
        let logged = capture(Format::default());

        for line in logged.lines() {
            assert!(
                !line.starts_with('<'),
                "a terminal must not see a priority prefix: {line:?}"
            );
        }
        assert!(logged.contains("a warning"), "log was:\n{logged}");
    }
}
