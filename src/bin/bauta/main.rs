//! `bauta`, the client of a `volto` server: the command line and the assembly.

// As in `bin/volto/main.rs`: the binary is assembly over the library, and nothing here could need
// `unsafe`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result};
use clap::Parser;
use tokio::signal::unix::{Signal, SignalKind, signal};
use volto::client::config::Config;
use volto::client::{Client, QuietStop, VERSION};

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
/// The reader of `--check-config`'s answer can go before the answer is written, as
/// `bauta --check-config -c FILE | true` does. A Rust binary ignores `SIGPIPE`, so the write fails
/// with a broken pipe, and `println!` panics on that: status 101 and a panic message where the
/// check promises its own status. Here the first failed write ends the text, and the command keeps
/// the status it has without the output, since nobody reads the rest. `volto` writes its reports
/// the same way (`bin/volto/diagnostics.rs`).
fn to_stdout(write: impl FnOnce(&mut dyn Write) -> io::Result<()>) {
    let _ = write(&mut io::stdout().lock());
}

/// [`to_stdout`] for stderr, which can be closed the same way.
fn to_stderr(write: impl FnOnce(&mut dyn Write) -> io::Result<()>) {
    let _ = write(&mut io::stderr().lock());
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
