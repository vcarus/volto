//! Whether a connection is still moving data towards its client, for the wait at the end of a
//! tunnel.
//!
//! A tunnel that has finished its side of the request stream waits until the client has
//! acknowledged it (D147). `finish` only queues the FIN, and at that moment the stream can still
//! hold as much as the client's credit allowed of data accepted and not yet delivered: up to the
//! connection's send window of 10 MB. On a path that carries less than that per budget, a bound on
//! the length of the whole wait would reset a download that is still arriving. So the wait is
//! bounded by silence instead: it ends once one whole budget has passed in which nothing moved
//! towards the client.
//!
//! # The signal
//!
//! quinn keeps no count of the bytes the peer acknowledged on one stream. What it keeps per
//! connection is a count of every frame sent and received, by type, in `Connection::stats`. Two of
//! them are read: the STREAM frames this end sent (`frame_tx.stream`) and the ACK frames it
//! received (`frame_rx.acks`). Data moves towards the client only while both go on: the server puts
//! stream data on the wire and the client says it got packets. So a budget in which either count
//! stood still is silence, and [`silent_for`] resolves at the end of it.
//!
//! What that does in the cases that matter:
//!
//! - **The tail is still being sent on a slow path.** Every round trip sends STREAM frames and
//!   draws ACK frames, so both counts move and the wait goes on for as long as the transfer takes.
//! - **The stream is blocked on the client's flow control, and no other stream is active.** No
//!   STREAM frame is sent, so the wait ends after one budget, although the PINGs of the server's
//!   keep-alive still draw ACK frames. A finished stream does not reach this state through its own
//!   data: quinn accepts a write only within the client's stream and connection credit, so whatever
//!   the stream holds once it is finished can be sent.
//! - **The stream is blocked, and other streams of the connection are active.** Their STREAM frames
//!   and the ACK frames they draw move both counts, so this wait goes on, and its tunnel slot is
//!   held, while the others move. The slot and the connection belong to the same authenticated
//!   client, which could hold the slot as long by leaving its own half of the stream open.
//! - **The client acknowledges nothing.** No ACK frame arrives, and the wait ends after one budget.
//!   A client that still sends but hears nothing repeats the ACK ranges it already sent in some of
//!   its packets, and those frames are counted too. The STREAM count then moves only with quinn's
//!   probe timeouts, whose interval doubles each time, so the wait still ends, at most about three
//!   budgets after the client stopped hearing.
//! - **The client is gone.** The connection's idle timeout ends the connection, which ends the
//!   wait.
//!
//! The counts are read [`READS_PER_BUDGET`] times per budget, and a move is dated at the read that
//! saw it, never earlier than it happened. So the wait ends only after a whole budget of silence,
//! and at most a quarter of a budget after that.

use std::time::Duration;

use tokio::time::Instant;

use crate::quicapi;

/// How many times per budget [`silent_for`] reads the connection's counts.
///
/// Each read takes the connection's lock once, which costs nothing at four per budget. A lower
/// number lets the wait run on longer past a whole budget of silence.
const READS_PER_BUDGET: u32 = 4;

/// The two counts the wait reads, at one moment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Movement {
    /// STREAM frames this end has sent on the connection, on every stream and including resends.
    stream_frames_sent: u64,
    /// ACK frames this end has received on the connection.
    acks_received: u64,
}

impl Movement {
    /// The counts of `quic` now.
    fn of(quic: &quicapi::Connection) -> Self {
        let stats = quic.stats();
        Self {
            stream_frames_sent: stats.frame_tx.stream,
            acks_received: stats.frame_rx.acks,
        }
    }
}

/// Resolves once a whole `budget` has passed in which `quic` sent no STREAM frame or received no
/// ACK frame, counted from the call. The module documentation says why those two.
pub(crate) async fn silent_for(quic: &quicapi::Connection, budget: Duration) {
    silent(budget, || Movement::of(quic)).await;
}

/// [`silent_for`] over any source of counts, so that its tests can move them by hand.
///
/// Each count keeps the time of the read that last saw it change. The wait sleeps until the older
/// of the two is a whole budget old, or until the next read is due if that comes first, so a
/// connection on which nothing moves is cut exactly one budget after the call.
async fn silent(budget: Duration, mut read: impl FnMut() -> Movement) {
    let interval = budget / READS_PER_BUDGET;
    let mut last = read();
    let start = Instant::now();
    let (mut sent_at, mut acked_at) = (start, start);

    loop {
        let quiet_until = sent_at.min(acked_at) + budget;
        tokio::time::sleep_until(quiet_until.min(Instant::now() + interval)).await;

        let now = Instant::now();
        let seen = read();
        if seen.stream_frames_sent != last.stream_frames_sent {
            sent_at = now;
        }
        if seen.acks_received != last.acks_received {
            acked_at = now;
        }
        last = seen;

        if now >= sent_at.min(acked_at) + budget {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::tunnel::timed;

    const BUDGET: Duration = Duration::from_secs(180);

    /// How long `wait` took to end, or a failure if it had not ended after twenty budgets, so that
    /// a wait which never ends fails the test rather than holding it.
    async fn time_to_end(wait: impl Future<Output = ()>) -> Duration {
        let ((), took) = tokio::time::timeout(BUDGET * 20, timed(wait))
            .await
            .expect("the wait ends");
        took
    }

    /// Counts that change at every read for as long as `moving` says, and the time of the last
    /// read that changed them.
    fn counts(
        moving: impl Fn(Instant) -> (bool, bool),
        last_move: &Cell<Option<Instant>>,
    ) -> impl FnMut() -> Movement {
        let mut now = Movement {
            stream_frames_sent: 0,
            acks_received: 0,
        };
        move || {
            let (sent, acked) = moving(Instant::now());
            now.stream_frames_sent += u64::from(sent);
            now.acks_received += u64::from(acked);
            if sent || acked {
                last_move.set(Some(Instant::now()));
            }
            now
        }
    }

    /// A connection on which nothing moves is cut one budget after the wait began, as a wait
    /// bounded by its length alone was.
    #[tokio::test(start_paused = true)]
    async fn nothing_moving_ends_the_wait_after_exactly_one_budget() {
        let last_move = Cell::new(None);
        let took = time_to_end(silent(BUDGET, counts(|_| (false, false), &last_move))).await;
        assert_eq!(took, BUDGET);
    }

    /// A tail that is still being delivered is not cut, however long it takes.
    #[tokio::test(start_paused = true)]
    async fn a_wait_on_which_both_counts_move_goes_on() {
        let last_move = Cell::new(None);
        let wait = silent(BUDGET, counts(|_| (true, true), &last_move));
        assert!(
            tokio::time::timeout(BUDGET * 10, wait).await.is_err(),
            "a transfer that was still moving was cut"
        );
    }

    /// Either count standing still for a whole budget is silence: stream data sent and never
    /// acknowledged, or acknowledgements of something other than stream data, such as the PINGs of
    /// a keep-alive.
    #[tokio::test(start_paused = true)]
    async fn either_count_standing_still_ends_the_wait() {
        for (sent, acked) in [(true, false), (false, true)] {
            let last_move = Cell::new(None);
            let wait = silent(BUDGET, counts(move |_| (sent, acked), &last_move));
            let took = time_to_end(wait).await;
            assert_eq!(took, BUDGET, "sent {sent}, acked {acked}");
        }
    }

    /// The budget is counted from the last move, not from the start of the wait: a transfer that
    /// moved for a while and then stopped is cut one whole budget after its last move, and no
    /// earlier.
    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_one_budget_after_the_last_move() {
        let start = Instant::now();
        let stop = start + BUDGET * 5 / 2;
        let last_move = Cell::new(None);
        let wait = silent(BUDGET, counts(|now| (now < stop, now < stop), &last_move));
        let took = time_to_end(wait).await;

        let last_move = last_move.get().expect("the counts moved");
        assert!(
            last_move > start + BUDGET * 2,
            "the counts stopped too early"
        );
        assert_eq!(start + took, last_move + BUDGET);
    }
}
