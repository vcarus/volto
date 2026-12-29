//! `bauta`, the client of a `volto` server: the command line and the assembly.

// As in `bin/volto/main.rs`: the binary is assembly over the library, and nothing here could need
// `unsafe`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod diagnostics;
mod signals;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context as _, Result};
use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};
use tracing::Level;
use volto::client::config::{Config, Loaded, StartupStamp};
use volto::client::{Client, VERSION};
use volto::logfmt::{RustLogStatus, report_config_check};
use volto::systemd::write_to_stderr;

use crate::diagnostics::report_diagnostics;
use crate::signals::{quiet_stop, termination, watch_for_reload};

/// Command line arguments.
#[derive(Debug, Parser)]
#[command(
    name = "bauta",
    version = VERSION,
    about = "SOCKS5 client that carries each connection as a CONNECT tunnel to a volto server"
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(short, long, value_name = "FILE")]
    config: PathBuf,

    /// Load and check the configuration, then exit without opening a socket.
    #[arg(long)]
    check_config: bool,

    /// Print a redacted support bundle to stdout, then exit without opening a socket.
    #[arg(long, conflicts_with = "check_config")]
    diagnostics: bool,
}

/// Runs [`start`] and writes fatal startup errors through [`write_to_stderr`] so journald logs
/// them at `err` priority when `JOURNAL_STREAM` is set (D124, D139).
fn main() -> ExitCode {
    volto::systemd::install_panic_hook(
        std::env::var_os(volto::systemd::JOURNAL_STREAM).as_deref(),
        std::env::var_os("RUST_BACKTRACE").as_deref(),
    );
    let cli = Cli::parse();
    match start(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            write_to_stderr(&failure_report(&error), &Level::ERROR);
            ExitCode::FAILURE
        }
    }
}

/// Formats a fatal startup error without its trailing newline for [`write_to_stderr`].
fn failure_report(error: &anyhow::Error) -> String {
    format!("Error: {error:#}")
}

/// Everything `main` does after parsing the command line, returning any error to [`main`].
fn start(cli: Cli) -> Result<()> {
    let loaded = Loaded::load(&cli.config)?;

    if cli.check_config {
        let chosen = volto::subscriber::chosen_filter(
            std::env::var_os("RUST_LOG").as_deref(),
            &loaded.config.log_level,
        )?;
        report_config_check(
            &cli.config,
            "bauta",
            VERSION,
            &loaded.config.warnings,
            chosen.ignored.as_deref(),
        );
        return Ok(());
    }

    if cli.diagnostics {
        report_diagnostics(
            &cli.config,
            &loaded.diagnostics,
            RustLogStatus::from_env(&loaded.config.log_level),
        );
        return Ok(());
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()
        .context("failed to build the async runtime")?;
    volto::shutdown::block_on_then_stop(runtime, run(cli.config, loaded.config, loaded.stamp))
}

/// Everything that needs a runtime.
async fn run(config_path: PathBuf, config: Config, startup: StartupStamp) -> Result<()> {
    // First, so that a signal from here on is waiting in a stream rather than ending the process.
    let terminate = signal(SignalKind::terminate()).context("failed to watch for SIGTERM")?;
    let interrupt = signal(SignalKind::interrupt()).context("failed to watch for SIGINT")?;
    let quiet = signal(SignalKind::user_defined1()).context("failed to watch for SIGUSR1")?;
    let hangup = signal(SignalKind::hangup()).context("failed to watch for SIGHUP")?;

    let log_filter = volto::subscriber::init_tracing(&config.log_level)?;
    let client = Client::bind(config).await?;
    let reload = tokio::spawn(watch_for_reload(
        hangup,
        config_path,
        log_filter,
        client.reload_handle(),
        startup,
    ));
    let stopped = client
        .run(termination(terminate, interrupt), quiet_stop(quiet))
        .await;
    reload.abort();
    let _ = reload.await;
    match stopped {
        volto::quic::Stopped::Shutdown => Ok(()),
        volto::quic::Stopped::EndpointLost => {
            anyhow::bail!(
                "the QUIC endpoint stopped without a shutdown, so no connection can be served"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use volto::systemd::with_priority;

    /// Startup failures format the full cause chain with `Error: ` and carry `<3>` on every line
    /// when `JOURNAL_STREAM` is set, matching `volto` (D124, D139).
    #[test]
    fn startup_failure_is_prefixed_on_every_line_in_the_journal() {
        let chained = anyhow::anyhow!("the root cause").context("failed to start");
        let report = failure_report(&chained);
        assert_eq!(report, "Error: failed to start: the root cause");
        assert_eq!(
            with_priority(&report, &Level::ERROR, false),
            "Error: failed to start: the root cause\n"
        );
        assert_eq!(
            with_priority(&report, &Level::ERROR, true),
            "<3>Error: failed to start: the root cause\n"
        );

        let multiline = anyhow::anyhow!("first line\nsecond line");
        let multi_report = failure_report(&multiline);
        assert_eq!(
            with_priority(&multi_report, &Level::ERROR, true),
            "<3>Error: first line\n<3>second line\n"
        );
    }
}
