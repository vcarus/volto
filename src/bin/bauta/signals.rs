//! The signal streams, and the tasks that turn `SIGHUP` into a `log.level` reload, `SIGUSR1` into a
//! quiet stop, and `SIGTERM` or `SIGINT` into an immediate stop.

use std::path::PathBuf;
use std::time::Duration;

use tokio::signal::unix::Signal;
use tracing::{error, info, warn};
use volto::client::QuietStop;
use volto::client::config::{Loaded, StartupStamp};
use volto::subscriber::LogFilter;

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

/// Reloads `log.level` on every `SIGHUP`, for as long as the process runs.
///
/// Open connections and tunnels are never dropped. A bad configuration file is logged and ignored,
/// leaving the running filter unchanged. If any setting outside `[log]` changed relative to
/// `startup`, a warning is logged telling the operator that only `log.level` reloads on `SIGHUP`.
///
/// Every event uses `target: "volto::bauta"` so filters such as `volto=debug` keep these lines and
/// third-party sampling treats them as our own.
pub(super) async fn watch_for_reload(
    mut hangup: Signal,
    path: PathBuf,
    mut log_filter: LogFilter,
    startup: StartupStamp,
) {
    while hangup.recv().await.is_some() {
        info!(
            target: "volto::bauta",
            log_id = "b7h2k9m4",
            path = %path.display(),
            "received SIGHUP, reloading configuration"
        );

        let reloading = path.clone();
        let result = tokio::task::spawn_blocking(move || Loaded::load(&reloading)).await;

        match result {
            Ok(Ok(reloaded)) => {
                log_filter.apply(&reloaded.config.log_level);
                for warning in &reloaded.config.warnings {
                    warn!(target: "volto::bauta", log_id = "f2t6j8r3", "{warning}");
                }
                volto::config::copy_hidden_warnings(
                    &reloaded.config.warnings,
                    tracing::enabled!(target: "volto::bauta", tracing::Level::WARN),
                );
                let changed = startup.changed_keys(&reloaded.stamp);
                if !changed.is_empty() {
                    warn!(
                        target: "volto::bauta",
                        log_id = "g5y1z4s8",
                        changed = %changed.join(", "),
                        "settings outside [log] changed, and SIGHUP reloads log.level alone; \
                         send SIGUSR1 or restart bauta to apply other changes"
                    );
                }
            }
            Ok(Err(error)) => error!(
                target: "volto::bauta",
                log_id = "c4p8v2n6",
                error = format!("{error:#}"),
                "configuration reload failed; the running configuration is unchanged"
            ),
            Err(error) => error!(
                target: "volto::bauta",
                log_id = "d9w3x5q1",
                %error,
                "the configuration reload task panicked; the running configuration is unchanged"
            ),
        }
    }
}

/// Completes at the first SIGTERM or SIGINT.
pub(super) async fn termination(mut terminate: Signal, mut interrupt: Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}

/// Completes at the first SIGUSR1, with [`QUIET`] and [`LIMIT`].
///
/// A later SIGUSR1 does not end the process: tokio keeps its handler installed for the life of the
/// process, after `quiet` is dropped.
pub(super) async fn quiet_stop(mut quiet: Signal) -> QuietStop {
    quiet.recv().await;
    QuietStop {
        silence: QUIET,
        limit: LIMIT,
    }
}
