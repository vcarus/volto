//! `bauta`, the client of a `volto` server: the command line and the assembly.

// As in `bin/volto/main.rs`: the binary is assembly over the library, and nothing here could need
// `unsafe`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod diagnostics;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result};
use clap::Parser;
use tokio::signal::unix::{Signal, SignalKind, signal};
use volto::client::config::{Config, Loaded};
use volto::client::{Client, QuietStop, VERSION};

use crate::diagnostics::{RustLogStatus, report_config_check, report_diagnostics};

/// How long every tunnel and association must have relayed nothing before a SIGUSR1 stops `bauta`.
///
/// Programs hold idle connections open for hours, so a moment with no SOCKS5 connection open may
/// never come. A request that waits for a slow answer is silent too: one that waits longer than
/// this for its first byte, with nothing else moving, is cut.
const QUIET: Duration = Duration::from_secs(30);

/// The longest a quiet stop waits after the SIGUSR1, whatever the tunnels carry.
///
/// A steady flow, such as a keep-alive every 25 s or a stream, may never leave a silence of
/// [`QUIET`], and the old binary would serve on for days with no sign of it. A transfer that runs
/// past the limit is cut once.
const LIMIT: Duration = Duration::from_secs(3600);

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

fn main() -> Result<()> {
    let cli = Cli::parse();
    let loaded = Loaded::load(&cli.config)?;

    if cli.check_config {
        let chosen = volto::subscriber::chosen_filter(
            std::env::var_os("RUST_LOG").as_deref(),
            &loaded.config.log_level,
        )?;
        report_config_check(&cli.config, &loaded.config, chosen.ignored.as_deref());
        return Ok(());
    }

    if cli.diagnostics {
        let rust_log_env = std::env::var_os("RUST_LOG");
        let chosen =
            volto::subscriber::chosen_filter(rust_log_env.as_deref(), &loaded.config.log_level)?;
        let rust_log = match (rust_log_env.is_some(), chosen.ignored.as_deref()) {
            (false, _) => RustLogStatus::Unset,
            (true, Some(reason)) => RustLogStatus::Ignored(reason),
            (true, None) => RustLogStatus::Overrides,
        };
        report_diagnostics(&cli.config, &loaded.diagnostics, rust_log);
        return Ok(());
    }

    tokio::runtime::Runtime::new()
        .context("failed to build the async runtime")?
        .block_on(run(loaded.config))
}

/// Everything that needs a runtime.
async fn run(config: Config) -> Result<()> {
    // First, so that a signal from here on is waiting in a stream rather than ending the process.
    let terminate = signal(SignalKind::terminate()).context("failed to watch for SIGTERM")?;
    let interrupt = signal(SignalKind::interrupt()).context("failed to watch for SIGINT")?;
    let quiet = signal(SignalKind::user_defined1()).context("failed to watch for SIGUSR1")?;

    // `bauta` has no reload, so the means to replace the filter is dropped.
    volto::subscriber::init_tracing(&config.log_level)?;
    Client::bind(config)
        .await?
        .run(termination(terminate, interrupt), quiet_stop(quiet))
        .await;
    Ok(())
}

/// Completes at the first SIGTERM or SIGINT.
async fn termination(mut terminate: Signal, mut interrupt: Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}

/// Completes at the first SIGUSR1, with [`QUIET`] and [`LIMIT`].
///
/// A later SIGUSR1 does not end the process: tokio keeps its handler installed for the life of the
/// process, after `quiet` is dropped.
async fn quiet_stop(mut quiet: Signal) -> QuietStop {
    quiet.recv().await;
    QuietStop {
        silence: QUIET,
        limit: LIMIT,
    }
}
