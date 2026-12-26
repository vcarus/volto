//! The wait at the end of either tunnel kind for the client's acknowledgement, and its bound:
//! whether a client still acknowledges what its connection sends.
//!
//! A tunnel that has finished its side of the request stream waits until the client has
//! acknowledged it (D147), in [`until_delivered`]. `finish` only queues the FIN, and the transport
//! sends nothing more once the connection is closed. A drain closes the connection as soon as its
//! last tunnel ends, so a tunnel that ended at the `finish` could lose the end of what it sent.
//!
//! At the `finish` the stream can still hold as much as the client's credit allowed of data
//! accepted and not yet delivered: up to the connection's send window of 10 MB. On a path that
//! carries less than that per budget, a bound on the length of the whole wait would reset a
//! download that is still arriving. So the wait is bounded by silence instead: it ends once one
//! whole budget has passed in which no acknowledgement arrived.
//!
//! # The signal
//!
//! quinn keeps no count of the bytes the peer acknowledged on one stream. What it keeps per
//! connection is a count of every frame received, by type, in `Connection::stats`, and the count of
//! ACK frames (`frame_rx.acks`) is the one read. A STREAM frame sent is no sign of progress: once
//! every byte of the stream has been sent and none is lost, no STREAM frame is sent while the tail
//! is still on its way through a queue. An ACK frame is the client saying that packets arrive.
//!
//! What that does in the cases that matter:
//!
//! - **The tail is still arriving.** Every packet that reaches the client draws acknowledgements,
//!   so the wait goes on for as long as the delivery takes, through any depth of queue.
//! - **The client acknowledges nothing.** No ACK frame arrives, and the wait ends after one budget.
//! - **The client hears nothing and still sends.** Its packets repeat the ACK ranges it already
//!   sent, and those frames are counted too. The wait then lasts until the client gives up, stops
//!   sending, and the connection's idle timeout ends the connection.
//! - **The client acknowledges other packets and never this stream's.** The PINGs of the server's
//!   keep-alive and the other streams of the connection draw ACK frames, so the wait goes on, and
//!   its tunnel slot is held, while the connection lives. The slot and the connection belong to
//!   the same authenticated client, which could hold the slot as long by leaving its own half of
//!   the stream open.
//! - **The client is gone.** The connection's idle timeout ends the connection, which ends the
//!   wait.
//!
//! The count is read [`READS_PER_BUDGET`] times per budget, and a move is dated at the read that
//! saw it, never earlier than it happened. So the wait ends only after a whole budget of silence,
//! and at most a quarter of a budget after that.

use std::time::Duration;

use tokio::time::Instant;

use crate::h3api::StreamError;
use crate::quicapi;

/// How a wait for the client to acknowledge a finished stream ended.
#[derive(Debug)]
pub(crate) enum Delivery {
    /// The client acknowledged every byte of the stream and its FIN.
    Acknowledged,
    /// The stream ended first in another way: the client's STOP_SENDING or the end of the
    /// connection.
    Stopped(StreamError),
    /// The bound lapsed: a whole budget passed in which no acknowledgement arrived.
    Silent,
}

/// Waits until the client has acknowledged a finished stream, whose `Writer::stopped` future is
/// `stopped`, and says how the wait ended.
///
/// The bound lapses once a whole `budget` has passed in which `quic` received no ACK frame, and the
/// module documentation says why that count. It is armed once `bounded_from` resolves, so a caller
/// can hold it off while something else bounds the tunnel. `stopped` is polled first, so an
/// acknowledgement that arrives with the lapse of the bound counts.
pub(crate) async fn until_delivered(
    stopped: impl Future<Output = StreamError>,
    bounded_from: impl Future<Output = ()>,
    quic: &quicapi::Connection,
    budget: Duration,
) -> Delivery {
    tokio::select! {
        biased;
        error = stopped => match error {
            // What `Writer::stopped` makes of a finished stream that the client acknowledged whole.
            StreamError::Local(_) => Delivery::Acknowledged,
            error => Delivery::Stopped(error),
        },
        () = async {
            bounded_from.await;
            silent(budget, || {
                crate::congestion::stats_if_no_open_ticket(quic).map(|stats| stats.frame_rx.acks)
            })
            .await;
        } => Delivery::Silent,
    }
}

/// How many times per budget [`silent`] reads the count.
///
/// Each read takes the connection's lock once, which costs nothing at four per budget. A lower
/// number lets the wait run on longer past a whole budget of silence.
const READS_PER_BUDGET: u32 = 4;

/// Resolves once a whole `budget` has passed in which the count that `acks` returns did not change,
/// counted from the call. `acks` returns `None` when an open D158 silence ticket defers reading
/// `Connection::stats`, and is a closure so that the tests can move the count by hand.
///
/// The wait sleeps until the read that last saw the count change is a whole budget old, or until
/// the next read is due if that comes first, so a connection on which nothing arrives is cut
/// exactly one budget after the call.
async fn silent(budget: Duration, mut acks: impl FnMut() -> Option<u64>) {
    let interval = budget / READS_PER_BUDGET;
    let mut last = acks();
    let mut acked_at = Instant::now();
    let next_deadline = |now: Instant, acked_at: Instant| match (
        acked_at.checked_add(budget),
        now.checked_add(interval),
    ) {
        (Some(budget_at), Some(poll_at)) => Some(budget_at.min(poll_at)),
        (Some(budget_at), None) => Some(budget_at),
        (None, Some(poll_at)) => Some(poll_at),
        (None, None) => None,
    };

    let Some(first_deadline) = next_deadline(acked_at, acked_at) else {
        std::future::pending::<()>().await;
        return;
    };

    // Pin one `Sleep` for the whole wait and reset it per poll instead of allocating a fresh timer
    // on every `budget / READS_PER_BUDGET` iteration.
    let sleep = tokio::time::sleep_until(first_deadline);
    tokio::pin!(sleep);

    loop {
        sleep.as_mut().await;

        let now = Instant::now();
        if let Some(seen) = acks() {
            match last {
                Some(prev) if prev != seen => {
                    last = Some(seen);
                    acked_at = now;
                }
                // Seeding `last` after an initial `None` without resetting `acked_at` preserves
                // the `budget` liveness bound on a dead peer if open D158 silence tickets defer
                // early reads; a live peer still has the remaining intervals in `budget` to move
                // `seen` and refresh `acked_at` (D158).
                None => {
                    last = Some(seen);
                }
                _ => {}
            }
        }
        if now.saturating_duration_since(acked_at) >= budget {
            return;
        }
        let Some(next) = next_deadline(now, acked_at) else {
            std::future::pending::<()>().await;
            return;
        };
        sleep.as_mut().reset(next);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::h3api::{Code, Violation};
    use crate::tunnel::{poll_once, timed};

    const BUDGET: Duration = Duration::from_secs(180);

    /// How long `wait` took to end, or a failure if it had not ended after twenty budgets, so that
    /// a wait which never ends fails the test rather than holding it.
    async fn time_to_end(wait: impl Future<Output = ()>) -> Duration {
        let ((), took) = tokio::time::timeout(BUDGET * 20, timed(wait))
            .await
            .expect("the wait ends");
        took
    }

    /// A count that grows at every read for as long as `moving` says, and the time of the last read
    /// that saw it grow.
    fn acks(
        moving: impl Fn(Instant) -> bool,
        last_move: &Cell<Option<Instant>>,
    ) -> impl FnMut() -> Option<u64> {
        let mut count = 0;
        move || {
            if moving(Instant::now()) {
                count += 1;
                last_move.set(Some(Instant::now()));
            }
            Some(count)
        }
    }

    /// A connection on which no acknowledgement arrives is cut one budget after the wait began, and
    /// not a read interval later.
    #[tokio::test(start_paused = true)]
    async fn no_acknowledgement_ends_the_wait_after_exactly_one_budget() {
        let last_move = Cell::new(None);
        let took = time_to_end(silent(BUDGET, acks(|_| false, &last_move))).await;
        assert_eq!(took, BUDGET);
    }

    /// A tail that is still being acknowledged is not cut, however long it takes.
    #[tokio::test(start_paused = true)]
    async fn a_wait_on_which_acknowledgements_arrive_goes_on() {
        let last_move = Cell::new(None);
        let wait = silent(BUDGET, acks(|_| true, &last_move));
        assert!(
            tokio::time::timeout(BUDGET * 10, wait).await.is_err(),
            "a transfer that was still acknowledged was cut"
        );
    }

    /// The budget is counted from the last acknowledgement, not from the start of the wait: a
    /// transfer that was acknowledged for a while and then not is cut one whole budget after its
    /// last acknowledgement, and no earlier.
    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_one_budget_after_the_last_acknowledgement() {
        let start = Instant::now();
        let stop = start + BUDGET * 5 / 2;
        let last_move = Cell::new(None);
        let wait = silent(BUDGET, acks(|now| now < stop, &last_move));
        let took = time_to_end(wait).await;

        let last_move = last_move.get().expect("the count moved");
        assert!(
            last_move > start + BUDGET * 2,
            "the count stopped too early"
        );
        assert_eq!(start + took, last_move + BUDGET);
    }

    /// An acknowledgement that is ready in the same poll as the lapse of the bound ends the wait as
    /// acknowledged.
    ///
    /// The count is read from a connection that its peer has closed, so it stands still, and the
    /// clock is paused only once nothing more can arrive. Each wait is polled at its start and once
    /// more a budget later. The second wait shows that the bound has lapsed at that poll.
    #[tokio::test]
    async fn an_acknowledgement_that_arrives_with_the_lapse_of_the_bound_counts() {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        client.close(quicapi::VarInt::from_u32(0), b"");
        server.closed().await;
        tokio::time::pause();

        let acknowledged = async {
            tokio::time::sleep(BUDGET).await;
            StreamError::from(Violation::stream(Code::H3_NO_ERROR, "acknowledged"))
        };
        let with_acknowledgement =
            until_delivered(acknowledged, std::future::ready(()), &server, BUDGET);
        let without = until_delivered(
            std::future::pending(),
            std::future::ready(()),
            &server,
            BUDGET,
        );
        tokio::pin!(with_acknowledgement, without);
        assert!(poll_once(with_acknowledgement.as_mut()).is_none());
        assert!(poll_once(without.as_mut()).is_none());

        tokio::time::sleep(BUDGET).await;

        assert!(matches!(poll_once(without), Some(Delivery::Silent)));
        assert!(matches!(
            poll_once(with_acknowledgement),
            Some(Delivery::Acknowledged)
        ));
    }

    /// A huge silence budget such as `Duration::MAX` must not overflow `Instant` arithmetic or end
    /// the wait early.
    #[tokio::test(start_paused = true)]
    async fn huge_budget_does_not_overflow_or_end_early() {
        let last_move = Cell::new(None);
        let wait = silent(Duration::MAX, acks(|_| false, &last_move));
        assert!(
            tokio::time::timeout(BUDGET, wait).await.is_err(),
            "a Duration::MAX silence budget must not overflow or end early"
        );
    }

    /// Deferred `None` readings from open D158 silence tickets neither reset `acked_at` nor block
    /// `silent` from expiring at `budget` on a dead peer.
    #[tokio::test(start_paused = true)]
    async fn deferred_none_readings_still_expire_at_budget() {
        assert_eq!(time_to_end(silent(BUDGET, || None)).await, BUDGET);

        let mut polls = 0u32;
        let seeded_flat = time_to_end(silent(BUDGET, || {
            polls += 1;
            if polls == 1 { None } else { Some(7) }
        }))
        .await;
        assert_eq!(seeded_flat, BUDGET);

        let mut polls = 0u32;
        let interleaved_none = time_to_end(silent(BUDGET, || {
            polls += 1;
            if polls % 2 == 0 { None } else { Some(7) }
        }))
        .await;
        assert_eq!(interleaved_none, BUDGET);
    }

    /// An initial `None` seeds `last` on the first `Some(x)` without resetting `acked_at`, and a
    /// subsequent `Some(x + 1)` advances `acked_at` to that wake.
    #[tokio::test(start_paused = true)]
    async fn deferred_initial_read_advances_acked_at_on_next_change() {
        let mut reads = [None, Some(10), Some(11)].into_iter();
        let took = time_to_end(silent(BUDGET, || reads.next().unwrap_or(Some(11)))).await;
        assert_eq!(took, (BUDGET / READS_PER_BUDGET) * 2 + BUDGET);
    }

    /// `until_delivered` must skip `Connection::stats` while a D158 silence ticket is open so it
    /// does not steal the probe from quinn's transmit driver.
    #[tokio::test]
    async fn until_delivered_preserves_open_silence_ticket() {
        let mut transport = quicapi::TransportConfig::default();
        transport.congestion_controller_factory(std::sync::Arc::new(crate::congestion::BbrConfig));
        let (client, server) = crate::quic::tests::loopback_pair(transport).await;
        client.close(quicapi::VarInt::from_u32(0), b"");
        server.closed().await;

        let watch = crate::congestion::watch_of(&server).expect("bbr transport provides watch");
        watch.open_ticket_for_test();
        assert!(watch.has_open_ticket());

        tokio::time::pause();
        let wait = until_delivered(
            std::future::pending(),
            std::future::ready(()),
            &server,
            BUDGET,
        );
        tokio::pin!(wait);
        assert!(poll_once(wait.as_mut()).is_none());
        assert!(
            watch.has_open_ticket(),
            "initial until_delivered poll must not consume an open D158 silence ticket"
        );

        tokio::time::sleep(BUDGET).await;
        assert!(matches!(poll_once(wait), Some(Delivery::Silent)));
        assert!(
            watch.has_open_ticket(),
            "periodic until_delivered polls must not consume an open D158 silence ticket"
        );
    }
}
