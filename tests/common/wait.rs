use super::*;

/// Initial poll interval for [`until`], doubling up to [`MAX_POLL_INTERVAL`] so fast loopback
/// transitions resolve promptly without increasing steady-state poll CPU.
const INITIAL_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Maximum poll interval for [`until`].
const MAX_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Waits until `condition` holds, polling with a 1 ms to 10 ms exponential backoff, and fails
/// after [`TIMEOUT`] with `what` and the caller's location in the message.
///
/// For a state the test can read but nothing signals, such as a counter of the client's QUIC
/// statistics or the server's count of open connections.
#[track_caller]
pub fn until(what: &str, mut condition: impl FnMut() -> bool) -> impl Future<Output = ()> {
    let caller = Location::caller();
    async move {
        let deadline = tokio::time::Instant::now().checked_add(TIMEOUT);
        let sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(sleep);
        let mut interval = INITIAL_POLL_INTERVAL;
        while !condition() {
            let now = tokio::time::Instant::now();
            if let Some(deadline) = deadline {
                assert!(
                    now < deadline,
                    "at {caller}: {what}: not within {TIMEOUT:?}"
                );
            }
            let target = match (now.checked_add(interval), deadline) {
                (Some(next), Some(deadline)) => next.min(deadline),
                (Some(next), None) => next,
                (None, Some(deadline)) => deadline,
                (None, None) => now,
            };
            sleep.as_mut().reset(target);
            sleep.as_mut().await;
            interval = interval.saturating_mul(2).min(MAX_POLL_INTERVAL);
        }
    }
}
