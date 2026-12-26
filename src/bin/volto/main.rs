//! `volto`, the MASQUE proxy server binary: the command line and the assembly.

// As in `lib.rs`: the binary crate is assembly over the library, and there is nothing here that
// could need `unsafe` either.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod diagnostics;
mod signals;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use tracing::{Level, error, info};
use volto::config::Config;
use volto::logfmt::{RustLogStatus, report_config_check};
use volto::quic::{Server, Stopped};
use volto::subscriber::{chosen_filter, init_tracing};
use volto::systemd::write_to_stderr;

use crate::diagnostics::{report_diagnostics, to_stderr, to_stdout};
use crate::signals::watch_for_signals;
#[cfg(unix)]
use crate::signals::{Signals, watch_for_reload, watch_for_status};

// mimalloc on the musl targets, `System` elsewhere. `volto::alloc` says why.
#[global_allocator]
static GLOBAL: volto::alloc::Global = volto::alloc::GLOBAL;

// Serving takes `--config`; the subcommands take none, because they read or write their own files
// and touch nothing else. `subcommand_negates_reqs` is what lets `--config` be required everywhere
// except there.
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
    /// Answers whether this binary can read that file, which is the question a rollback turns on:
    /// nothing is bound, started or written.
    #[arg(long)]
    check_config: bool,

    /// Print a support bundle to stdout, then exit without serving.
    // conflicts_with: the two flags answer different questions, so naming both is refused rather
    // than one ignored.
    #[arg(long, conflicts_with = "check_config")]
    diagnostics: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

/// The subcommands, which make or read key files instead of serving.
#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a new ECH key file and print its ECHConfigList.
    ///
    /// The file holds the X25519 private key and the one ECHConfig made from it, which fixes the
    /// config_id, the public name and the HPKE suites. Point `server.ech_key` at it. The
    /// ECHConfigList printed on stdout, in base64, is the value a client's `ech-config` takes. An
    /// existing file is never overwritten.
    EchKeygen {
        /// The ECHConfig's public name: the name an ECH client sends in the clear, and checks the
        /// certificate against when ECH is rejected. With `--replaces` it may be left out, and is
        /// then that key's.
        #[arg(long, value_name = "NAME", required_unless_present = "replaces")]
        public_name: Option<String>,
        /// Where to write the key file. Created with mode 0600, or 0640 with the directory's group
        /// when root writes it into a directory closed to other users, such as /etc/volto.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// The ECHConfig's config_id. Random when left out.
        #[arg(long, value_name = "ID")]
        config_id: Option<u8>,
        /// The key file this key replaces in a rotation, the one `server.ech_key` names now. The
        /// new key gets a config_id other than that key's, which the server needs to hold the two
        /// side by side, and that key's public name and maximum_name_length unless `--public-name`
        /// and `--max-name-length` give others. The file is only read.
        #[arg(long, value_name = "FILE")]
        replaces: Option<PathBuf>,
        /// The ECHConfig's maximum_name_length, which only steers how much a client pads its
        /// encrypted ClientHello. When left out it is 0, or with `--replaces` that key's value, so
        /// that a rotation does not change the length of what a client sends.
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
        /// Also write the decoded config_id, KEM, public name, and maximum_name_length to stderr.
        #[arg(long)]
        details: bool,
    },
    /// Generate a self-signed ML-DSA certificate and its private key, and print the certificate's
    /// SHA-256 fingerprint.
    ///
    /// Point `server.ml_dsa_cert` and `server.ml_dsa_key` at the two files. The fingerprint printed
    /// on stdout is the value `bauta`'s `server.ml_dsa_certificate_sha256` takes, and the expiry
    /// goes to stderr. An existing file is never overwritten.
    MlDsaKeygen {
        /// The certificate's subject common name and its one DNS subjectAltName.
        #[arg(long, value_name = "NAME")]
        name: String,
        /// Where to write the certificate, in PEM, with mode 0644.
        #[arg(long, value_name = "FILE")]
        cert: PathBuf,
        /// Where to write the private key, in PEM PKCS#8. Created with mode 0600, or 0640 with the
        /// directory's group when root writes it into a directory closed to other users, such as
        /// /etc/volto.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// How many days from now the certificate is valid for.
        #[arg(
            long,
            value_name = "N",
            default_value_t = 3650,
            value_parser = clap::value_parser!(u16).range(1..)
        )]
        days: u16,
        /// The ML-DSA parameter set of the key (`ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`).
        #[arg(long, value_name = "ALGORITHM", default_value = "ml-dsa-87")]
        algorithm: volto::tls::MlDsaAlgorithm,
    },
}

/// Runs [`start`] and reports its error the way the standard library would, with a priority prefix
/// on every line when journald reads stderr.
///
/// The standard library prints an error returned from `main` as `Error: {:?}` and exits 1. Under
/// the shipped unit that line goes to the journal, which files a line without a prefix at
/// `SyslogLevel=`, whose default is info, so `journalctl -p warning` would not show why a start
/// failed. The subscriber's priority prefix (`volto::subscriber`) cannot help here: a configuration
/// error happens before the subscriber exists, and nothing else on this path goes through it.
///
/// A panic's message has the same problem, so the first thing `main` does is install a hook that
/// writes it through the same writer at ERROR (`volto::systemd::install_panic_hook`).
///
/// The exit status of an error is [`failure_status`]'s, which comes after the error is written.
fn main() -> ExitCode {
    volto::systemd::install_panic_hook(
        std::env::var_os(volto::systemd::JOURNAL_STREAM).as_deref(),
        std::env::var_os("RUST_BACKTRACE").as_deref(),
    );
    let cli = Cli::parse();
    match start(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            write_to_stderr(&failure_report(&error), &Level::ERROR);
            ExitCode::from(failure_status(&cli, &error, wait_before_the_second_reading))
        }
    }
}

/// `EX_CONFIG` of `sysexits.h`: the exit status of a start that failed on a file it read and
/// refused twice, [`SECOND_READING_AFTER`] apart.
///
/// `script/masque.service` names it in `RestartPreventExitStatus=`, so systemd does not restart
/// the service after it and the unit reads `failed`: no restart can succeed until the file is
/// edited. `tests/it_release_assets/` holds the unit's value to this one.
const EX_CONFIG: u8 = 78;

/// How long a start that refused a file waits before it reads the files a second time.
///
/// A file can be refused because a writer is in the middle of it: a renewal hook that copies the
/// certificate and then the key leaves a new certificate beside the old key between its two
/// writes, and a file rewritten in place can be read short. Two copies of a few kilobytes take
/// milliseconds, so 2 s is longer than that moment by far. It is also short against the start's
/// bound in `script/masque.service`: `TimeoutStartSec=15`, which counts from the exec to
/// `READY=1` or to the exit. The unit runs nothing else in that window, no `ExecStartPre=`, and
/// the watchdog's 60 s is longer still.
const SECOND_READING_AFTER: Duration = Duration::from_secs(2);

/// The exit status of an error `start` returned.
///
/// When the server was to serve and the error is a file read and refused
/// (`volto::config::is_refused`: the configuration, a certificate, a key, an ECH key file), this
/// calls `wait` and then reads every file the start reads a second time ([`read_start_files`]).
/// [`EX_CONFIG`] when that reading is refused too: the refusal holds, and only an edit can clear
/// it. 1 when it succeeds or fails on something else, which means the files changed between the
/// two readings, so that `Restart=on-failure` starts the server on the files as they are now.
/// There is no second start inside the process; the restart is the service manager's.
///
/// 1 for every other error, with no second reading, so a file that could not be read at all, a
/// bind error or a lost endpoint is restarted after `RestartSec=` and can clear without an edit: a
/// mount that comes up later, an address configured late at boot. `--check-config`,
/// `--diagnostics` and the subcommands exit 1 on every error, and `docs/configuration.md` gives
/// that status for the check; no service manager restarts them.
fn failure_status(cli: &Cli, error: &anyhow::Error, wait: impl FnOnce()) -> u8 {
    if !(cli.serves() && volto::config::is_refused(error)) {
        return 1;
    }
    wait();
    // clap requires `--config` whenever the server is to serve.
    let second = cli
        .config
        .as_deref()
        .context("--config is required")
        .and_then(read_start_files);
    match second {
        Err(error) if volto::config::is_refused(&error) => EX_CONFIG,
        second => {
            let outcome = match second {
                Ok(()) => "were not refused".to_owned(),
                Err(error) => format!("failed on something else: {error:#}"),
            };
            write_to_stderr(
                &format!(
                    "the files were read again {} s later and {outcome}, so they changed between \
                     the two readings; exiting with status 1 so that the service manager starts \
                     volto again",
                    SECOND_READING_AFTER.as_secs()
                ),
                &Level::WARN,
            );
            1
        }
    }
}

/// Reads every file a start reads, the configuration at `path` and the files it names, and judges
/// them by the same code as the start, binding nothing.
///
/// `--check-config` is not the same judgement: it stops after `Config::load` (which validates leaf
/// certificates when PEM parses and ECH key files) and never parses private keys or checks that a
/// key matches its certificate, which [`Server::bind`] reads.
fn read_start_files(path: &Path) -> Result<()> {
    let config = Config::load(path)?;
    Server::read_files(&Arc::new(config))
}

/// The variable that makes a debug build wait for a line on stdin, in place of
/// [`SECOND_READING_AFTER`], before its second reading.
#[cfg(debug_assertions)]
const PAUSE_BEFORE_THE_SECOND_READING: &str = "VOLTO_DEBUG_PAUSE_BEFORE_THE_SECOND_READING";

/// Waits [`SECOND_READING_AFTER`].
///
/// In a debug build with [`PAUSE_BEFORE_THE_SECOND_READING`] set, it waits for one line on stdin
/// (or its end) instead. For `tests/it_cli/`, which corrects a file inside that wait, or closes
/// stdin to skip it. A release build compiles neither the variable nor that wait.
fn wait_before_the_second_reading() {
    #[cfg(debug_assertions)]
    if std::env::var_os(PAUSE_BEFORE_THE_SECOND_READING).is_some() {
        let _ = std::io::stdin().read_line(&mut String::new());
        return;
    }
    std::thread::sleep(SECOND_READING_AFTER);
}

/// The text the standard library writes for an error returned from `main`, without its final line
/// break. The `{:?}` of an `anyhow::Error` spans several lines when the error has causes.
fn failure_report(error: &anyhow::Error) -> String {
    format!("Error: {error:?}")
}

impl Cli {
    /// Whether this command line starts the server, and not a report or a subcommand.
    fn serves(&self) -> bool {
        self.command.is_none() && !self.check_config && !self.diagnostics
    }
}

/// Everything `main` does after parsing the command line, with its error returned for [`main`] to
/// report.
fn start(cli: &Cli) -> Result<()> {
    if let Some(command) = &cli.command {
        return run_command(command);
    }
    // clap requires `--config` whenever no subcommand is given.
    let path = cli.config.clone().context("--config is required")?;

    // Loaded and validated before logging exists, so configuration errors are reported by returning
    // them to `main`. It is also before the runtime exists, which the hand-built runtime below
    // needs: the blocking pool is sized from `max_connections` rather than left at tokio's 512, so
    // that every connection's reserved name-lookup slot has a thread to run on (D90).
    // `#[tokio::main]` cannot express that.
    let config = Config::load(&path)?;

    // Deliberately the very next thing, and before the runtime is built: what the flag promises is
    // that nothing happens except reading the file.
    if cli.check_config {
        // `RUST_LOG` belongs to the environment, not the file, but a value that stops the start is
        // a start failure all the same. It is judged by the function startup installs the filter
        // with, so the refusal is the one startup prints.
        let chosen = chosen_filter(std::env::var_os("RUST_LOG").as_deref(), &config.log.level)?;
        report_config_check(
            &path,
            "volto",
            env!("CARGO_PKG_VERSION"),
            &config.warnings(),
            chosen.ignored.as_deref(),
        );
        return Ok(());
    }

    // The same place and the same promise. The two cannot both be set (clap refuses that command
    // line), so the order between them does not matter. Unlike `--check-config`, `--diagnostics`
    // exits 0 even when `RUST_LOG` would be refused at startup, reporting the refusal under `[log]`
    // and `[warnings]` instead.
    if cli.diagnostics {
        report_diagnostics(&path, &config, RustLogStatus::from_env(&config.log.level));
        return Ok(());
    }

    let runtime = volto::shutdown::runtime(config.limits.max_connections)
        .context("failed to build the async runtime")?;

    // The runtime is stopped by `volto::shutdown::stop_runtime`, never by an implicit drop: tokio's
    // `Runtime::drop` waits without limit for blocking tasks that have started, and a name lookup
    // is one of those (D90). `block_on_then_stop` makes that stop also when `run` panics, and then
    // lets the panic go on to exit status 101; `volto::shutdown` gives the bound and why.
    volto::shutdown::block_on_then_stop(runtime, run(path, config))
}

/// Runs one of the subcommands.
///
/// Like `--check-config`, these come before any runtime or subscriber exists and print to stdout,
/// so nothing goes through `tracing`. A private key is written once, to its file, and never
/// printed.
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
            to_stderr(|err| {
                writeln!(
                    err,
                    "wrote {}: config_id {config_id}, public name {public_name}",
                    out.display()
                )
            });
            to_stdout(|stdout| writeln!(stdout, "{}", key.config_list_base64()));
        }
        Command::EchConfig { file, details } => {
            let key = volto::tls::EchKey::load(file)?;
            if *details {
                let entries = volto::tls::summarize_ech_config_list(&key.config_list())?;
                let summary = volto::logfmt::format_ech_entries(&entries);
                to_stderr(|err| writeln!(err, "ech_config: {summary}"));
            }
            to_stdout(|stdout| writeln!(stdout, "{}", key.config_list_base64()));
        }
        Command::MlDsaKeygen {
            name,
            cert,
            key,
            days,
            algorithm,
        } => {
            ensure!(cert != key, "--cert and --key name the same file");
            let identity = volto::tls::MlDsaIdentity::generate_with(*algorithm, name, *days)?;
            volto::tls::write_new_ml_dsa_files(cert, key, &identity)?;
            to_stderr(|err| {
                writeln!(
                    err,
                    "wrote {} and {}: {}, DNS name {name}, valid until {}",
                    cert.display(),
                    key.display(),
                    identity.algorithm(),
                    identity.not_after()
                )
            });
            to_stdout(|stdout| writeln!(stdout, "{}", identity.fingerprint()));
        }
    }
    Ok(())
}

/// Everything that needs a runtime, which is everything after the configuration.
///
/// Returns an error when the endpoint stopped without a shutdown; see [`served`].
async fn run(path: PathBuf, config: Config) -> Result<()> {
    // First, and synchronously: a signal stream records a signal from the moment it is created, and
    // until then `SIGHUP` and `SIGTERM` keep their default action, which ends the process. A stream
    // created inside a spawned task would exist only from that task's first poll, after
    // `Server::bind` has read and parsed the certificate.
    #[cfg(unix)]
    let signals = Signals::create();

    let log_filter = init_tracing(&config.log.level)?;
    // The summary of the lines the budget withheld before authentication (`volto::subscriber`).
    tokio::spawn(log_filter.withheld().summarise());

    // Only now that a subscriber exists: settings that are legal but risky ("authentication is off"
    // above all) are useless if they are logged into a subscriber that has not been installed yet.
    let warnings = config.warnings();
    for warning in &warnings {
        tracing::warn!(log_id = "f9be058r", "{warning}");
    }
    volto::config::copy_hidden_warnings(&warnings, tracing::enabled!(target: "volto", Level::WARN));
    #[cfg(debug_assertions)]
    pause_after_the_warnings();

    let server = Server::bind(Arc::new(config))?;

    // The streams were created at the top, so a signal that arrived since then is waiting in them.
    // A `SIGTERM` that arrived during startup fires the trigger as soon as its watcher task first
    // runs, which may be shortly after the accept loop has started: the stop is graceful either
    // way.
    #[cfg(unix)]
    let (reload_task, status_task) = {
        tokio::spawn(watch_for_signals(
            signals.terminate,
            signals.interrupt,
            server.shutdown_trigger(),
        ));
        let reload_task = tokio::spawn(watch_for_reload(
            signals.hangup,
            server.reload_handle(),
            path.clone(),
            log_filter,
        ));
        let status_task = tokio::spawn(watch_for_status(signals.status, server.status_handle()));
        (reload_task, status_task)
    };
    #[cfg(not(unix))]
    tokio::spawn(watch_for_signals(server.shutdown_trigger()));

    // `Server::bind` has bound the UDP socket, so the start is done: under `Type=notify` systemd
    // reports it as finished from this message on, and a start that never reaches it fails at
    // `TimeoutStartSec=` (D124). The variables are read here and nowhere else; `volto::systemd`
    // takes values.
    let notifier = volto::systemd::Notifier::connect(&volto::systemd::Environment {
        notify_socket: std::env::var_os("NOTIFY_SOCKET"),
        watchdog_usec: std::env::var_os("WATCHDOG_USEC"),
        watchdog_pid: std::env::var_os("WATCHDOG_PID"),
    });
    if let Some(notifier) = &notifier {
        notifier.ready().await;
    }

    // The keep-alive is polled in this future, beside the accept loop, and not in a task of its
    // own, and it reads the endpoint before each message: `with_keep_alive` says why that is the
    // design.
    let stopped =
        volto::systemd::with_keep_alive(notifier.as_ref(), server.open_connections(), server.run())
            .await;

    #[cfg(unix)]
    {
        reload_task.abort();
        status_task.abort();
    }

    served(stopped)
}

/// What [`run`] returns for the way the accept loop ended.
///
/// A shutdown is the clean stop. A lost endpoint is an error, which [`main`] turns into the
/// non-zero exit status a failed start already has, so that `Restart=on-failure` starts the service
/// again. With status 0 systemd would count it as a clean exit and leave the service down (D124).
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

/// In a debug build, with [`PAUSE_AFTER_THE_WARNINGS`] set, waits for one line on stdin (or its
/// end) after the startup warnings and before `Server::bind`.
///
/// For `tests/it_cli/`, which sends `SIGHUP` inside that wait to show that the signal streams exist
/// by the time the warnings are written. Without the wait that window lasts microseconds, and a
/// signal sent when the test reads the warning line arrives after it. A release build compiles
/// neither the variable nor the wait, so the binary that is deployed has no such input.
#[cfg(debug_assertions)]
fn pause_after_the_warnings() {
    if std::env::var_os(PAUSE_AFTER_THE_WARNINGS).is_some() {
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use volto::systemd::with_priority;

    /// A lost endpoint is an error and a shutdown is not.
    ///
    /// The error is what takes the process to a non-zero exit: `start` returns it, and `main` exits
    /// with [`failure_status`], which is 1 for it, so that `Restart=on-failure` starts the server
    /// again.
    #[test]
    fn a_lost_endpoint_is_an_error_and_a_shutdown_is_not() {
        served(Stopped::Shutdown).expect("a shutdown is a clean stop");
        let error = served(Stopped::EndpointLost)
            .expect_err("a lost endpoint must end the process with an error");
        assert!(
            format!("{error:#}").contains("without a shutdown"),
            "the error says what happened: {error:#}"
        );
        let serving = Cli::try_parse_from(["volto", "--config", "c.toml"]).expect("a command line");
        assert_eq!(failure_status(&serving, &error, || {}), 1);
    }

    /// Removes a temporary directory when dropped so a panicking test leaves no residue.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("{prefix}-{}", std::process::id()));
            std::fs::create_dir_all(&path).expect("create the directory");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A file read and refused is [`EX_CONFIG`] when the server was to serve and the second
    /// reading refuses it too, and 1 under a report or a subcommand. A file that could not be read
    /// is 1 either way, with no second reading.
    #[test]
    fn a_refused_file_is_ex_config_only_for_a_server() {
        let dir = TempDir::new("volto-exit-status");
        let refused_path = dir.0.join("refused.toml");
        std::fs::write(&refused_path, "this is not toml").expect("write the file");
        let missing_path = dir.0.join("missing.toml");

        let cli = |path: &Path, report: &[&str]| {
            let mut args = vec!["volto", "--config", path.to_str().expect("a UTF-8 path")];
            args.extend(report);
            Cli::try_parse_from(args).expect("a valid command line")
        };
        let refused = Config::load(&refused_path).expect_err("the file does not parse");
        let missing = Config::load(&missing_path).expect_err("there is no file");
        let no_second_reading = || panic!("an error that is not a refusal is not read again");

        let serving = cli(&refused_path, &[]);
        assert_eq!(failure_status(&serving, &refused, || {}), EX_CONFIG);
        let checking = cli(&refused_path, &["--check-config"]);
        assert_eq!(failure_status(&checking, &refused, no_second_reading), 1);
        let serving = cli(&missing_path, &[]);
        assert_eq!(failure_status(&serving, &missing, no_second_reading), 1);
        let checking = cli(&missing_path, &["--check-config"]);
        assert_eq!(failure_status(&checking, &missing, no_second_reading), 1);
    }

    /// A file refused at the first reading and changed before the second is 1, so that the
    /// service manager starts the server again on the file as it is now. Here the change makes
    /// the file parse and leaves a certificate it names missing, an error that is not a refusal;
    /// `tests/it_cli/` has a file corrected whole.
    #[test]
    fn a_file_changed_before_the_second_reading_is_status_1() {
        let dir = TempDir::new("volto-second-reading");
        let path = dir.0.join("config.toml");
        std::fs::write(&path, "this is not toml").expect("write the file");
        let refused = Config::load(&path).expect_err("the file does not parse");
        let serving = Cli::try_parse_from(["volto", "--config", path.to_str().expect("UTF-8")])
            .expect("a valid command line");

        let status = failure_status(&serving, &refused, || {
            let parses = format!(
                "[server]\nlisten = \"127.0.0.1:0\"\ncert = \"{0}/nowhere.pem\"\n\
                 key = \"{0}/nowhere.key\"\n",
                dir.0.display()
            );
            std::fs::write(&path, parses).expect("rewrite the file");
        });
        assert_eq!(status, 1);
    }

    /// The three reporting command lines do not serve; the one with `--config` alone does.
    #[test]
    fn only_a_command_line_without_a_report_or_a_subcommand_serves() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).expect("a valid command line");
        assert!(parse(&["volto", "--config", "c.toml"]).serves());
        assert!(!parse(&["volto", "--config", "c.toml", "--check-config"]).serves());
        assert!(!parse(&["volto", "--config", "c.toml", "--diagnostics"]).serves());
        assert!(!parse(&["volto", "ech-config", "ech.pem"]).serves());
    }

    /// An error with a cause spans several lines, and journald reads the priority per line, so each
    /// one carries it. Off the journal the text is the standard library's own `Error: {:?}`.
    #[test]
    fn a_start_failure_is_prefixed_on_every_line_in_the_journal() {
        let error = anyhow::anyhow!("the root cause").context("failed to start");

        let plain = with_priority(&failure_report(&error), &Level::ERROR, false);
        assert_eq!(plain, format!("Error: {error:?}\n"));
        assert!(
            plain.lines().count() > 1,
            "the cause is on a line of its own"
        );

        let journal = with_priority(&failure_report(&error), &Level::ERROR, true);
        assert_eq!(journal.lines().count(), plain.lines().count());
        for (prefixed, line) in journal.lines().zip(plain.lines()) {
            assert_eq!(prefixed, format!("<3>{line}"));
        }
        assert!(journal.ends_with('\n'));
    }
}
