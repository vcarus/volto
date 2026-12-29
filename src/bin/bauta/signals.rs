//! The signal streams, and the tasks that turn `SIGHUP` into a configuration reload, `SIGUSR1` into
//! a quiet stop, and `SIGTERM` or `SIGINT` into an immediate stop.

use std::path::PathBuf;
use std::time::Duration;

use tokio::signal::unix::Signal;
use tracing::{error, info, warn};
use volto::client::config::{Loaded, StartupStamp};
use volto::client::{QuietStop, ReloadHandle};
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

/// Reloads hot-reloadable configuration settings and `log.level` on every `SIGHUP`, for as long as
/// the process runs (D22).
///
/// Open connections and tunnels are never dropped. A bad configuration file or a failed endpoint
/// update is logged and ignored, leaving both the running client configuration and log filter
/// unchanged. Startup-only settings that differ from `active` log a warning on every reload until
/// `bauta` restarts or stops via `SIGUSR1`.
///
/// Every event uses `target: "volto::bauta"` so filters such as `volto=debug` keep these lines and
/// third-party sampling treats them as our own.
pub(super) async fn watch_for_reload(
    mut hangup: Signal,
    path: PathBuf,
    mut log_filter: LogFilter,
    reload_handle: ReloadHandle,
    mut active: StartupStamp,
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

        let applied = match result {
            Ok(Ok(reloaded)) => {
                let (reloaded_keys, startup_only) = active.partition_changes(&reloaded.stamp);
                if reloaded_keys.is_empty() {
                    Ok((reloaded, reloaded_keys, startup_only))
                } else {
                    reload_handle
                        .apply(&reloaded.config)
                        .map(|()| (reloaded, reloaded_keys, startup_only))
                }
            }
            Ok(Err(error)) => Err(error),
            Err(error) => {
                error!(
                    target: "volto::bauta",
                    log_id = "d9w3x5q1",
                    %error,
                    "the configuration reload task panicked; the running configuration is unchanged"
                );
                continue;
            }
        };

        match applied {
            Ok((reloaded, reloaded_keys, startup_only)) => {
                log_filter.apply(&reloaded.config.log_level);
                active.advance_reloaded(&reloaded.stamp);
                for warning in &reloaded.config.warnings {
                    warn!(target: "volto::bauta", log_id = "f2t6j8r3", "{warning}");
                }
                volto::config::copy_hidden_warnings(
                    &reloaded.config.warnings,
                    tracing::enabled!(target: "volto::bauta", tracing::Level::WARN),
                );
                if !reloaded_keys.is_empty() {
                    info!(
                        target: "volto::bauta",
                        log_id = "h8m4p2v7",
                        reloaded = %reloaded_keys.join(", "),
                        "applied reloaded settings for new connections"
                    );
                }
                if !startup_only.is_empty() {
                    warn!(
                        target: "volto::bauta",
                        log_id = "g5y1z4s8",
                        changed = %startup_only.join(", "),
                        "startup-only settings changed and were not reloaded; send SIGUSR1 or \
                         restart bauta to apply them"
                    );
                }
            }
            Err(error) => error!(
                target: "volto::bauta",
                log_id = "c4p8v2n6",
                error = format!("{error:#}"),
                "configuration reload failed; the running configuration is unchanged"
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
