use super::*;

/// Waits until `condition` holds, reading it every 10 ms, and fails after [`TIMEOUT`] with `what`
/// and the caller's location in the message.
///
/// For a state the test can read but nothing signals, such as a counter of the client's QUIC
/// statistics or the server's count of open connections.
#[track_caller]
pub fn until(what: &str, mut condition: impl FnMut() -> bool) -> impl Future<Output = ()> {
    let caller = Location::caller();
    async move {
        let deadline = Instant::now() + TIMEOUT;
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "at {caller}: {what}: not within {TIMEOUT:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
