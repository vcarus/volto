//! `bauta`, the client of a `volto` server: the command line and the assembly.

// As in `bin/volto/main.rs`: the binary is assembly over the library, and
// nothing here could need `unsafe`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clap::Parser;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::{info, warn};
use volto::client::Client;
use volto::client::config::Config;

/// Command line arguments.
#[derive(Debug, Parser)]
#[command(
    name = "bauta",
    version,
    about = "SOCKS5 client that carries each connection as a CONNECT tunnel to a volto server"
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(short, long, value_name = "FILE")]
    config: PathBuf,

    /// Load and check the configuration, then exit without opening a socket.
    #[arg(long)]
    check_config: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;

    if cli.check_config {
        for warning in &config.warnings {
            eprintln!("warning: {warning}");
        }
        println!(
            "{}: loads and validates on bauta {}",
            cli.config.display(),
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    tokio::runtime::Runtime::new()
        .context("failed to build the async runtime")?
        .block_on(run(config))
}

/// Everything that needs a runtime.
async fn run(config: Config) -> Result<()> {
    // First, so that a signal from here on is waiting in a stream rather than
    // ending the process.
    let terminate = signal(SignalKind::terminate()).context("failed to watch for SIGTERM")?;
    let interrupt = signal(SignalKind::interrupt()).context("failed to watch for SIGINT")?;

    // `bauta` has no reload, so the means to replace the filter is dropped.
    volto::subscriber::init_tracing(&config.log_level)?;
    for warning in &config.warnings {
        warn!(log_id = "9yb31u25", "{warning}");
    }

    let client = Client::bind(config).await?;
    info!(
        log_id = "rsrl181d",
        version = env!("CARGO_PKG_VERSION"),
        listen = %client.local_addr()?,
        "bauta is listening for SOCKS5 clients"
    );
    client.run(termination(terminate, interrupt)).await;
    info!(log_id = "9fl3u4f6", "bauta stopped");
    Ok(())
}

/// Completes at the first SIGTERM or SIGINT.
async fn termination(mut terminate: Signal, mut interrupt: Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}
