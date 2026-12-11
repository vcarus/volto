//! `volto`, the MASQUE proxy server binary: the command line and the assembly.

// As in `lib.rs`: the binary crate is assembly over the library, and there is nothing here that
// could need `unsafe` either.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod diagnostics;
mod signals;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use tracing::{Level, error, info};
use volto::config::Config;
use volto::quic::{Server, Stopped};
use volto::subscriber::{chosen_filter, init_tracing};
use volto::systemd::{JOURNAL_STREAM, logs_to_journal, syslog_prefix};

use crate::diagnostics::{report_config_check, report_diagnostics, to_stderr, to_stdout};
use crate::signals::watch_for_signals;
#[cfg(unix)]
use crate::signals::{Signals, watch_for_reload};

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
    },
    /// Generate a self-signed ML-DSA-87 certificate and its private key, and print the
    /// certificate's SHA-256 fingerprint.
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
fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let journal = logs_to_journal(std::env::var_os(JOURNAL_STREAM).as_deref());
            // Not `eprint!`, which panics when stderr cannot be written and would turn this exit
            // status into 101.
            let _ = std::io::Write::write_all(
                &mut std::io::stderr(),
                failure_report(&error, journal).as_bytes(),
            );
            ExitCode::FAILURE
        }
    }
}

/// The text `main` writes to stderr for an error, newline included.
///
/// The same text the standard library writes for an error returned from `main`. When `journal` is
/// true each line starts with `<3>`, priority err, because journald reads the prefix per line and
/// the `{:?}` of an `anyhow::Error` spans several lines when the error has causes.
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
        report_config_check(&path, &config, chosen.ignored.as_deref());
        return Ok(());
    }

    // The same place and the same promise. The two cannot both be set (clap refuses that command
    // line), so the order between them does not matter.
    if cli.diagnostics {
        report_diagnostics(&path, &config);
        return Ok(());
    }

    let runtime = volto::shutdown::runtime(config.limits.max_connections)
        .context("failed to build the async runtime")?;

    let served = runtime.block_on(run(path, config));

    // Deliberately not an implicit drop: tokio's `Runtime::drop` waits without limit for blocking
    // tasks that have started, and a name lookup is one of those (D90).
    // `volto::shutdown::stop_runtime` gives the bound and why.
    volto::shutdown::stop_runtime(runtime);

    served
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
        Command::EchConfig { file } => {
            let key = volto::tls::EchKey::load(file)?;
            to_stdout(|stdout| writeln!(stdout, "{}", key.config_list_base64()));
        }
        Command::MlDsaKeygen {
            name,
            cert,
            key,
            days,
        } => {
            ensure!(cert != key, "--cert and --key name the same file");
            let identity = volto::tls::MlDsaIdentity::generate(name, *days)?;
            volto::tls::write_new_ml_dsa_files(cert, key, &identity)?;
            to_stderr(|err| {
                writeln!(
                    err,
                    "wrote {} and {}: ML-DSA-87, DNS name {name}, valid until {}",
                    cert.display(),
                    key.display(),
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

    #[cfg(unix)]
    let log_filter = init_tracing(&config.log.level)?;
    #[cfg(not(unix))]
    init_tracing(&config.log.level)?;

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
        notifier.ready();
    }

    // The keep-alive is polled in this future, beside the accept loop, and not in a task of its
    // own: `with_keep_alive` says why that is the design.
    let stopped = volto::systemd::with_keep_alive(notifier.as_ref(), server.run()).await;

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

    /// A lost endpoint is an error and a shutdown is not.
    ///
    /// The error is what takes the process to a non-zero exit: `start` returns it, and `main` maps
    /// every error `start` returns to `ExitCode::FAILURE`, the path `tests/it_cli/` already holds
    /// to exit status 1 for a failed start.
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

    /// An error with a cause spans several lines, and journald reads the priority per line, so each
    /// one carries it. Off the journal the text is the standard library's own `Error: {:?}`.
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
}
