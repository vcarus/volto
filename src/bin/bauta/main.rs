//! `bauta`, the client of a `volto` server: the command line and the assembly.

// As in `bin/volto/main.rs`: the binary is assembly over the library, and
// nothing here could need `unsafe`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clap::Parser;
use tokio::signal::unix::{Signal, SignalKind, signal};
use volto::client::config::Config;
use volto::client::{Client, VERSION};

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
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;

    if cli.check_config {
        to_stderr(|err| {
            for warning in &config.warnings {
                writeln!(err, "warning: {warning}")?;
            }
            Ok(())
        });
        to_stdout(|out| {
            writeln!(
                out,
                "{}: loads and validates on bauta {VERSION}",
                cli.config.display()
            )
        });
        return Ok(());
    }

    tokio::runtime::Runtime::new()
        .context("failed to build the async runtime")?
        .block_on(run(config))
}

/// Runs `write` on a locked stdout and drops the error it returns.
///
/// The reader of `--check-config`'s answer can go before the answer is
/// written, as `bauta --check-config -c FILE | true` does. A Rust binary
/// ignores `SIGPIPE`, so the write fails with a broken pipe, and `println!`
/// panics on that: status 101 and a panic message where the check promises its
/// own status. Here the first failed write ends the text, and the command
/// keeps the status it has without the output, since nobody reads the rest.
/// `volto` writes its reports the same way (`bin/volto/diagnostics.rs`).
fn to_stdout(write: impl FnOnce(&mut dyn Write) -> io::Result<()>) {
    let _ = write(&mut io::stdout().lock());
}

/// [`to_stdout`] for stderr, which can be closed the same way.
fn to_stderr(write: impl FnOnce(&mut dyn Write) -> io::Result<()>) {
    let _ = write(&mut io::stderr().lock());
}

/// Everything that needs a runtime.
async fn run(config: Config) -> Result<()> {
    // First, so that a signal from here on is waiting in a stream rather than
    // ending the process.
    let terminate = signal(SignalKind::terminate()).context("failed to watch for SIGTERM")?;
    let interrupt = signal(SignalKind::interrupt()).context("failed to watch for SIGINT")?;

    // `bauta` has no reload, so the means to replace the filter is dropped.
    volto::subscriber::init_tracing(&config.log_level)?;
    Client::bind(config)
        .await?
        .run(termination(terminate, interrupt))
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
