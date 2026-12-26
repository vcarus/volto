//! `bauta`, the client of a `volto` server: the command line and the assembly.

// As in `bin/volto/main.rs`: the binary is assembly over the library, and nothing here could need
// `unsafe`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod diagnostics;
mod signals;

use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};
use volto::client::config::{Config, Loaded, StartupStamp};
use volto::client::{Client, VERSION};
use volto::logfmt::RustLogStatus;

use crate::diagnostics::{report_config_check, report_diagnostics};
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
    let reload = tokio::spawn(watch_for_reload(hangup, config_path, log_filter, startup));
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
