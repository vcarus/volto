//! The signal streams, and the tasks that turn `SIGHUP` into a reload and `SIGTERM` or `SIGINT`
//! into a graceful shutdown.

#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use tracing::error;
use tracing::{info, warn};
use volto::shutdown::Trigger;

#[cfg(unix)]
use volto::subscriber::LogFilter;

/// Minimum interval between two `SIGUSR1` status snapshots so a burst of signals writes at most
/// one line per second.
#[cfg(unix)]
const STATUS_COOLDOWN: Duration = Duration::from_secs(1);

/// The signal streams [`run`] creates before it does anything else.
///
/// Each one is the result of creating it, because the reason a stream could not be created is
/// logged by the task that would have used it, and no subscriber exists yet when they are created.
///
/// [`run`]: crate::run
#[cfg(unix)]
pub(super) struct Signals {
    /// `SIGTERM`, for [`watch_for_signals`].
    pub(super) terminate: std::io::Result<tokio::signal::unix::Signal>,
    /// `SIGINT`, for [`watch_for_signals`].
    pub(super) interrupt: std::io::Result<tokio::signal::unix::Signal>,
    /// `SIGHUP`, for [`watch_for_reload`].
    pub(super) hangup: std::io::Result<tokio::signal::unix::Signal>,
    /// `SIGUSR1`, for [`watch_for_status`].
    pub(super) status: std::io::Result<tokio::signal::unix::Signal>,
}

#[cfg(unix)]
impl Signals {
    /// Creates the four streams. Must run inside the runtime.
    pub(super) fn create() -> Self {
        use tokio::signal::unix::{SignalKind, signal};

        Self {
            terminate: signal(SignalKind::terminate()),
            interrupt: signal(SignalKind::interrupt()),
            hangup: signal(SignalKind::hangup()),
            status: signal(SignalKind::user_defined1()),
        }
    }
}

/// Reloads the configuration on every `SIGHUP`, for as long as the process runs.
///
/// The contract is that a bad configuration is a no-op, not an outage: on any failure the error is
/// logged and the running configuration stays in force. This matters because the usual sender of
/// this signal is unattended (a `certbot --deploy-hook` after a renewal), and a proxy that exited
/// on a half-written certificate file would turn a routine renewal into downtime.
///
/// Only new connections pick up the change; existing ones keep the configuration they were accepted
/// with. For a certificate that is the only sane reading (the old one is still valid for the
/// session that negotiated it), and for credentials it means a revoked user keeps their current
/// tunnels until they reconnect.
///
/// The reload runs on the blocking pool: it reads and parses files, and on a one-worker runtime an
/// inline parse would stop every packet and timer.
///
/// `log.level` is applied here, after a reload that succeeded and only then, because the subscriber
/// is this binary's and the library does not know it; see [`LogFilter::apply`]. A reload that
/// failed leaves the filter as it was, as it leaves the rest of the running configuration.
#[cfg(unix)]
pub(super) async fn watch_for_reload(
    hangup: std::io::Result<tokio::signal::unix::Signal>,
    handle: volto::quic::ReloadHandle,
    path: PathBuf,
    mut log_filter: LogFilter,
) {
    let mut hangup = match hangup {
        Ok(stream) => stream,
        Err(error) => {
            warn!(
                log_id = "huvnt4b6",
                %error,
                "could not install the SIGHUP handler; reload is unavailable"
            );
            return;
        }
    };

    while hangup.recv().await.is_some() {
        info!(
            log_id = "ihxwv0oi",
            path = %path.display(),
            "received SIGHUP, reloading configuration"
        );

        let reload = handle.clone();
        let reloading = path.clone();
        let result = tokio::task::spawn_blocking(move || reload.reload(&reloading)).await;

        match result {
            Ok(Ok(config)) => log_filter.apply(&config.log.level),
            // `{error:#}` prints the whole anyhow chain, which is where the specific offending
            // field ends up.
            Ok(Err(error)) => error!(
                log_id = "k977pzqe",
                error = format!("{error:#}"),
                "configuration reload failed; the running configuration is unchanged"
            ),
            // The blocking task panicked. Unlike a refused reload, a panic can leave the swap
            // half-applied, so this does not claim the running configuration is unchanged; its own
            // id lets an operator tell the two failures apart in the journal.
            Err(error) => error!(
                log_id = "r7m2xq4p",
                %error,
                "the configuration reload task panicked; the running configuration \
                 may have changed"
            ),
        }
    }
}

/// Logs a live endpoint status snapshot on `SIGUSR1`, at most once per [`STATUS_COOLDOWN`].
///
/// Installing the `SIGUSR1` stream in [`Signals::create`] before startup also prevents POSIX's
/// default action for `SIGUSR1`, which would terminate the process.
#[cfg(unix)]
pub(super) async fn watch_for_status(
    status: std::io::Result<tokio::signal::unix::Signal>,
    handle: volto::quic::StatusHandle,
) {
    watch_for_status_with(status, move || handle.log_snapshot()).await;
}

/// Source of signal notifications for [`watch_for_status_with`].
#[cfg(unix)]
trait SignalStream {
    /// Waits for the next notification, returning `None` if the stream has closed.
    async fn recv(&mut self) -> Option<()>;
}

#[cfg(unix)]
impl SignalStream for tokio::signal::unix::Signal {
    async fn recv(&mut self) -> Option<()> {
        Self::recv(self).await
    }
}

/// Inner loop of [`watch_for_status`], parameterised over the signal stream and snapshot action for
/// deterministic testing.
#[cfg(unix)]
async fn watch_for_status_with<S: SignalStream>(
    status: std::io::Result<S>,
    mut report: impl FnMut(),
) {
    let mut status = match status {
        Ok(stream) => stream,
        Err(error) => {
            warn!(
                log_id = "w2k9x5m7",
                %error,
                "could not install the SIGUSR1 handler; live status is unavailable"
            );
            return;
        }
    };

    let mut last: Option<tokio::time::Instant> = None;
    while status.recv().await.is_some() {
        let now = tokio::time::Instant::now();
        if last.is_some_and(|prev| now.saturating_duration_since(prev) < STATUS_COOLDOWN) {
            continue;
        }
        last = Some(now);
        report();
    }
}

/// Turns a termination signal into a graceful shutdown.
///
/// SIGTERM is what a service manager sends (systemd's `stop`, a container runtime's `docker stop`),
/// SIGINT is Ctrl-C in a terminal. Both mean the same thing here: stop taking new work, let the
/// existing tunnels finish, then exit.
///
/// A second signal is not special-cased into an immediate exit: the grace period already bounds the
/// wait, and an operator in a hurry has SIGKILL.
pub(super) async fn watch_for_signals(
    #[cfg(unix)] terminate: std::io::Result<tokio::signal::unix::Signal>,
    #[cfg(unix)] interrupt: std::io::Result<tokio::signal::unix::Signal>,
    trigger: Trigger,
) {
    #[cfg(unix)]
    {
        // A stream that could not be created is reported, and the watcher goes on with the other
        // one. Giving up on both would leave a signal whose handler is installed waiting in a
        // stream nobody reads, so the process could not be stopped gracefully at all.
        let terminate = terminate
            .inspect_err(|error| {
                warn!(log_id = "kuce6ga8", %error, "could not install the SIGTERM handler");
            })
            .ok();
        let interrupt = interrupt
            .inspect_err(|error| {
                warn!(log_id = "mkf6oai0", %error, "could not wait for SIGINT");
            })
            .ok();

        let Some(signal_name) = first_termination(terminate, interrupt).await else {
            return;
        };

        info!(
            log_id = "osdc324g",
            signal = signal_name,
            "received a termination signal"
        );
    }

    #[cfg(not(unix))]
    {
        if let Err(error) = tokio::signal::ctrl_c().await {
            warn!(log_id = "r387h9om", %error, "could not wait for Ctrl-C");
            return;
        }
        info!(log_id = "rob6myh8", "received Ctrl-C");
    }

    trigger.fire();
}

/// The name of the first of `SIGTERM` and `SIGINT` to arrive, among the streams that exist, or
/// `None` at once when neither does.
#[cfg(unix)]
async fn first_termination(
    mut terminate: Option<tokio::signal::unix::Signal>,
    mut interrupt: Option<tokio::signal::unix::Signal>,
) -> Option<&'static str> {
    /// The next signal on `stream`, or never when there is no stream.
    async fn next(stream: &mut Option<tokio::signal::unix::Signal>) {
        match stream {
            Some(stream) => {
                stream.recv().await;
            }
            None => std::future::pending().await,
        }
    }

    if terminate.is_none() && interrupt.is_none() {
        return None;
    }
    tokio::select! {
        () = next(&mut terminate) => Some("SIGTERM"),
        () = next(&mut interrupt) => Some("SIGINT"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// A `SIGINT` stream that could not be created leaves `SIGTERM` watched.
    ///
    /// The signal is raised in this test process, which is safe because the `SIGTERM` stream exists
    /// first, so tokio's handler takes it.
    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_is_still_awaited_without_a_sigint_stream() {
        use rustix::process::{Signal, getpid, kill_process};
        use tokio::signal::unix::{SignalKind, signal};

        let terminate = signal(SignalKind::terminate()).expect("a SIGTERM stream");
        let mut waiting = std::pin::pin!(first_termination(Some(terminate), None));
        // Before any signal the wait is still on: a stream is waited on, not taken as having fired.
        // One poll decides, because both branches reach their `Pending` without yielding first.
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut waiting)
                .await
                .is_err(),
            "the wait ended before any signal was sent"
        );

        kill_process(getpid(), Signal::TERM).expect("SIGTERM must be deliverable");

        let name = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("SIGTERM must end the wait");
        assert_eq!(name, Some("SIGTERM"));

        assert_eq!(first_termination(None, None).await, None);
    }

    #[cfg(unix)]
    impl SignalStream for tokio::sync::mpsc::UnboundedReceiver<()> {
        async fn recv(&mut self) -> Option<()> {
            Self::recv(self).await
        }
    }

    /// A broken `SIGUSR1` stream returns immediately without panicking or reporting a snapshot.
    #[cfg(unix)]
    #[tokio::test]
    async fn broken_sigusr1_stream_exits_without_reporting() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let broken: std::io::Result<tokio::signal::unix::Signal> =
            Err(std::io::Error::other("simulated"));
        watch_for_status_with(broken, move || {
            calls_ref.fetch_add(1, Ordering::Relaxed);
        })
        .await;

        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    /// A real `SIGUSR1` delivered by the kernel wakes [`watch_for_status_with`] and reports once.
    ///
    /// Runs on an unpaused runtime with a real wall-clock timeout so the reactor parks in OS I/O
    /// until whichever test thread catches `SIGUSR1` writes to tokio's signal self-pipe.
    #[cfg(unix)]
    #[tokio::test]
    async fn sigusr1_delivers_through_unix_signal_stream() {
        use rustix::process::{Signal, getpid, kill_process};
        use tokio::signal::unix::{SignalKind, signal};

        let stream = signal(SignalKind::user_defined1()).expect("a SIGUSR1 stream");
        let (reported_tx, mut reported_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(watch_for_status_with(Ok(stream), move || {
            let _ = reported_tx.send(());
        }));

        kill_process(getpid(), Signal::USR1).expect("SIGUSR1 must be deliverable");

        tokio::time::timeout(Duration::from_secs(5), reported_rx.recv())
            .await
            .expect("SIGUSR1 must reach watch_for_status_with within 5 s")
            .expect("watcher task must still be running");

        task.abort();
    }

    /// A burst of notifications within [`STATUS_COOLDOWN`] writes one snapshot, and another
    /// notification after the cooldown writes the next.
    ///
    /// Uses an in-memory channel under `start_paused = true` so cooldown boundaries are tested
    /// without racing OS thread signal routing against cooperative `yield_now` polls.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn sigusr1_enforces_one_second_cooldown() {
        let (sig_tx, sig_rx) = tokio::sync::mpsc::unbounded_channel();
        let (rep_tx, mut rep_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(watch_for_status_with(Ok(sig_rx), move || {
            let _ = rep_tx.send(tokio::time::Instant::now());
        }));

        let start = tokio::time::Instant::now();
        sig_tx.send(()).expect("first signal");
        let first = rep_rx.recv().await.expect("first signal must report");
        assert_eq!(first, start);

        // Notifications inside the 1 s cooldown are dropped.
        tokio::time::advance(Duration::from_millis(500)).await;
        sig_tx.send(()).expect("second signal within cooldown");
        tokio::time::advance(Duration::from_millis(499)).await;
        sig_tx
            .send(())
            .expect("third signal at 999 ms within cooldown");

        // Once the full 1 s cooldown has elapsed, the next notification reports again, and the two
        // intermediate notifications produced no extra report.
        tokio::time::advance(Duration::from_millis(2)).await;
        sig_tx.send(()).expect("fourth signal after cooldown");
        let second = rep_rx
            .recv()
            .await
            .expect("signal after cooldown must report");
        assert_eq!(second.duration_since(first), Duration::from_millis(1001));
        assert!(
            rep_rx.try_recv().is_err(),
            "no extra snapshot may be queued"
        );

        drop(sig_tx);
        task.await.expect("watcher exits cleanly when stream ends");
    }
}
