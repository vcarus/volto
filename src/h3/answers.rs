//! The answers being written on one connection, and the room in the send window kept for them
//! (D136).
//!
//! # Why an answer needs room of its own
//!
//! quinn admits a stream write only while the connection's one write budget is above zero. That
//! budget is the smaller of the peer's connection credit left and the send window less the bytes
//! the connection already holds. No stream has a share of its own. Bulk relays keep the budget at
//! zero, and an answer of a few dozen bytes then waits with them until acknowledgements free some
//! of it. Measured on loopback, that wait was hundreds of milliseconds; in production it reached
//! seconds.
//!
//! # What this module does
//!
//! It counts the answers being written on the connection. While the count is above zero, the
//! connection's send window is raised by [`ANSWER_ROOM`], so the answers find budget at once.
//! Relays read the same count and hold their next write while it is above zero
//! (`stream::Writer::send_data_in_place`), so the room is used by answers alone.
//!
//! The count and the window change together, inside one `send_modify` of the count's watch. So two
//! tasks cannot interleave a raise and a lowering, and the window is raised exactly while the count
//! is above zero.
//!
//! That closure runs under the watch's write lock. A relay reads the count under the read lock on
//! every poll of its write, and keeps that lock while quinn takes the write. So once the room is
//! open, no relay write gets into it, even a relay that quinn woke before the watch's notice
//! reached it.

use tokio::sync::watch;

use super::handle::Handle;

/// Bytes added to the connection's send window while an answer or a split tunnel stream's first
/// small DATA frame is being admitted.
///
/// An answer is one HEADERS frame. A 200 is tens of bytes, and a refusal that carries a
/// `Proxy-Status` field is a few hundred. A split tunnel stream's first DATA frame up to 16 KiB
/// also takes at most one non-blocking poll inside this room so initial tunnel handshakes do not
/// wait behind bulk relays (`stream::Writer::send_data_in_place`). Ongoing relays do not take any
/// of it: they hold their next write while the room is active.
///
/// It is room above the send window, not a share inside it. Relay data keeps exactly the send
/// window it had (D47). The bound on what one connection holds unacknowledged becomes the send
/// window plus this, for as long as the room is open.
///
/// Public, through `h3api`, so the documentation of the send window can name it.
pub const ANSWER_ROOM: u64 = 64 * 1024;

/// The count of answers being written on one connection.
///
/// Held in the connection's shared state. Every request stream's [`Writer`](super::stream::Writer)
/// holds a receiver of it.
#[derive(Default)]
pub(super) struct Answers {
    count: watch::Sender<usize>,
}

impl Answers {
    /// A receiver of the count, for a writer that gives way to answers.
    pub(super) fn subscribe(&self) -> watch::Receiver<usize> {
        self.count.subscribe()
    }
}

/// One answer being written.
///
/// Made when the answer starts and dropped when it ends, on every path. While at least one exists
/// on a connection, that connection's send window is raised by [`ANSWER_ROOM`] and its relays hold
/// their next write.
///
/// It owns a clone of the connection's handle, two refcount bumps, so it does not borrow the stream
/// whose answer it covers.
pub(super) struct Answering {
    handle: Handle,
}

/// The send window for `base` when `count` answers are in flight (D136).
///
/// Saturates at `u64::MAX` so release builds with `overflow-checks = true` never panic if `base`
/// is within [`ANSWER_ROOM`] of the maximum.
pub(in crate::h3) const fn window_for(base: u64, count: usize) -> u64 {
    if count > 0 {
        base.saturating_add(ANSWER_ROOM)
    } else {
        base
    }
}

/// Counts one more answer in flight and returns the raised send window on the `0 -> 1` edge.
pub(in crate::h3) fn step_start(base: u64, count: &mut usize) -> Option<u64> {
    *count = count.checked_add(1).expect("answer count overflow");
    (*count == 1).then(|| window_for(base, *count))
}

/// Counts one fewer answer in flight and returns `base` on the `1 -> 0` edge.
pub(in crate::h3) fn step_drop(base: u64, count: &mut usize) -> Option<u64> {
    *count = count
        .checked_sub(1)
        .expect("answer count underflow on drop");
    (*count == 0).then_some(base)
}

impl Answering {
    /// Counts one more answer on the connection of `handle`, and raises the send window if it is
    /// the only one.
    pub(super) fn start(handle: &Handle) -> Self {
        handle.shared.answers.count.send_modify(|count| {
            if let Some(window) = step_start(handle.send_window, count) {
                handle.quic.set_send_window(window);
            }
        });
        Self {
            handle: handle.clone(),
        }
    }
}

/// Wakes the task that drives the QUIC connection of `handle`, and changes nothing else.
///
/// quinn's `Connection::set_send_window` stores the value and wakes the driver, and setting the
/// value the window already has changes nothing in quinn. The value is the one [`Answering`] keeps,
/// read under the same lock, so a wake cannot undo a raise or a lowering. The closure returns
/// `false`, so the receivers of the count are not notified.
pub(super) fn wake_driver(handle: &Handle) {
    handle.shared.answers.count.send_if_modified(|count| {
        handle
            .quic
            .set_send_window(window_for(handle.send_window, *count));
        false
    });
}

impl Drop for Answering {
    /// Counts one answer fewer, and puts the send window back if it was the last one.
    ///
    /// The window may then be below what the connection holds. quinn admits no write until enough
    /// is acknowledged, which is what it does whenever the window is full.
    fn drop(&mut self) {
        let handle = &self.handle;
        handle.shared.answers.count.send_modify(|count| {
            if let Some(window) = step_drop(handle.send_window, count) {
                handle.quic.set_send_window(window);
            }
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{ANSWER_ROOM, step_drop, step_start, window_for};

    /// Proves over all `base: u64` (including `base > u64::MAX - ANSWER_ROOM`) and all bounded
    /// overlap sequences that `ANSWER_ROOM` arithmetic never overflows, raises the send window to
    /// `base.saturating_add(ANSWER_ROOM)` only on the `0 -> 1` edge, restores `base` only on the
    /// `1 -> 0` edge, and keeps `window_for` identical to the active window at every depth (D136,
    /// D169). Kept inside `src/h3/` so HTTP/3 internals stay behind `src/h3api.rs` (D78).
    #[kani::proof]
    fn proof_answer_room_window_transitions_and_conservation() {
        let base: u64 = kani::any();
        let raised = base.saturating_add(ANSWER_ROOM);

        let mut count = 0usize;
        let mut active_window = base;
        assert_eq!(window_for(base, count), active_window);

        let apply_start = |count: &mut usize, active: &mut u64| {
            let before = *count;
            let emitted = step_start(base, count);
            assert_eq!(*count, before + 1);
            if before == 0 {
                assert_eq!(emitted, Some(raised));
                *active = raised;
            } else {
                assert_eq!(emitted, None);
                assert_eq!(*active, raised);
            }
            assert_eq!(window_for(base, *count), *active);
        };

        let apply_drop = |count: &mut usize, active: &mut u64| {
            let before = *count;
            let emitted = step_drop(base, count);
            assert_eq!(*count, before - 1);
            if *count == 0 {
                assert_eq!(emitted, Some(base));
                *active = base;
            } else {
                assert_eq!(emitted, None);
                assert_eq!(*active, raised);
            }
            assert_eq!(window_for(base, *count), *active);
        };

        // Four symbolic start/drop steps explore every overlap pattern up to depth 4, including
        // repeated 0 -> 1 -> 0 cycles and 1 -> 2 -> 3 -> 2 -> 1 -> 0 nesting, with zero loops.
        let step1_start: bool = kani::any();
        let step2_start: bool = kani::any();
        let step3_start: bool = kani::any();
        let step4_start: bool = kani::any();

        if step1_start {
            apply_start(&mut count, &mut active_window);
        }
        if step2_start {
            apply_start(&mut count, &mut active_window);
        } else if count > 0 {
            apply_drop(&mut count, &mut active_window);
        }
        if step3_start {
            apply_start(&mut count, &mut active_window);
        } else if count > 0 {
            apply_drop(&mut count, &mut active_window);
        }
        if step4_start {
            apply_start(&mut count, &mut active_window);
        } else if count > 0 {
            apply_drop(&mut count, &mut active_window);
        }

        // Drain all remaining active answers back to zero and confirm exact conservation of `base`.
        if count > 0 {
            apply_drop(&mut count, &mut active_window);
        }
        if count > 0 {
            apply_drop(&mut count, &mut active_window);
        }
        if count > 0 {
            apply_drop(&mut count, &mut active_window);
        }
        if count > 0 {
            apply_drop(&mut count, &mut active_window);
        }

        assert_eq!(count, 0);
        assert_eq!(active_window, base);
        assert_eq!(window_for(base, count), base);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::h3::frame::loopback::TIMEOUT;

    /// Two answers that overlap keep the count above zero until the second ends, and a receiver
    /// waiting on the count sees it rise and fall.
    #[tokio::test]
    async fn the_count_stays_up_until_the_last_answer_ends() {
        let (_client, server) = crate::quic::tests::default_loopback_pair().await;
        let handle = Handle::for_tests(server);
        let mut answers = handle.shared.answers.subscribe();
        assert_eq!(*answers.borrow(), 0, "no answer yet");

        let first = Answering::start(&handle);
        tokio::time::timeout(TIMEOUT, answers.wait_for(|count| *count > 0))
            .await
            .expect("the rise must be seen")
            .expect("the count's sender is alive");

        let second = Answering::start(&handle);
        assert_eq!(*answers.borrow(), 2, "two answers overlap");

        drop(first);
        assert_eq!(*answers.borrow(), 1, "the second answer is still open");

        drop(second);
        tokio::time::timeout(TIMEOUT, answers.wait_for(|count| *count == 0))
            .await
            .expect("the fall must be seen")
            .expect("the count's sender is alive");
    }

    /// A receiver that is already waiting for the count to rise is woken by the first answer, and
    /// one waiting for it to fall is woken by the end of the last.
    #[tokio::test]
    async fn a_waiting_receiver_is_woken_on_both_edges() {
        let (_client, server) = crate::quic::tests::default_loopback_pair().await;
        let handle = Handle::for_tests(server);

        let mut rise = handle.shared.answers.subscribe();
        let waiter =
            tokio::spawn(
                async move { rise.wait_for(|count| *count > 0).await.map(|count| *count) },
            );
        tokio::task::yield_now().await;
        let answering = Answering::start(&handle);
        let seen = tokio::time::timeout(TIMEOUT, waiter)
            .await
            .expect("the rise must wake the waiter")
            .expect("the waiter must not panic")
            .expect("the count's sender is alive");
        assert_eq!(seen, 1);

        let mut fall = handle.shared.answers.subscribe();
        let waiter =
            tokio::spawn(
                async move { fall.wait_for(|count| *count == 0).await.map(|count| *count) },
            );
        tokio::task::yield_now().await;
        drop(answering);
        let seen = tokio::time::timeout(TIMEOUT, waiter)
            .await
            .expect("the fall must wake the waiter")
            .expect("the waiter must not panic")
            .expect("the count's sender is alive");
        assert_eq!(seen, 0);
    }

    /// `window_for`, `step_start`, and `step_drop` saturate near `u64::MAX` and emit window
    /// updates only on the `0 -> 1` and `1 -> 0` edges.
    #[test]
    fn window_transitions_saturate_and_conserve_base() {
        for base in [
            0_u64,
            1024 * 1024,
            u64::MAX - ANSWER_ROOM,
            u64::MAX - ANSWER_ROOM + 1,
            u64::MAX,
        ] {
            let raised = base.saturating_add(ANSWER_ROOM);
            let mut count = 0usize;

            assert_eq!(window_for(base, count), base);
            assert_eq!(step_start(base, &mut count), Some(raised));
            assert_eq!(count, 1);
            assert_eq!(window_for(base, count), raised);

            assert_eq!(step_start(base, &mut count), None);
            assert_eq!(count, 2);
            assert_eq!(window_for(base, count), raised);

            assert_eq!(step_drop(base, &mut count), None);
            assert_eq!(count, 1);
            assert_eq!(window_for(base, count), raised);

            assert_eq!(step_drop(base, &mut count), Some(base));
            assert_eq!(count, 0);
            assert_eq!(window_for(base, count), base);
        }
    }

    /// Exhaustive BFS over D136 `Answers` send-window elevation (`step_start`, `step_drop`,
    /// `window_for`, and `wake_driver` idempotence) across overlap depths `0..=4` and boundary
    /// `base` windows, proving exact `active_window == window_for(base, count)` conservation,
    /// `0 -> 1` raise and `1 -> 0` restore edges, `u64::MAX` saturation, and wake idempotence.
    #[test]
    fn model_check_answers_send_window_elevation_and_wake_idempotence() {
        use std::collections::{HashSet, VecDeque};

        const MAX_DEPTH: usize = 4;
        const BASES: [u64; 5] = [
            0,
            10_000_000,
            u64::MAX - ANSWER_ROOM,
            u64::MAX - 100,
            u64::MAX,
        ];

        for base in BASES {
            let raised = base.saturating_add(ANSWER_ROOM);
            if base >= u64::MAX - ANSWER_ROOM {
                assert_eq!(raised, u64::MAX);
            }

            let initial = (0usize, base);
            assert_eq!(window_for(base, initial.0), initial.1);

            let mut visited = HashSet::from([initial]);
            let mut queue = VecDeque::from([initial]);
            let mut saw_raise_edge = false;
            let mut saw_restore_edge = false;

            while let Some((count, active_window)) = queue.pop_front() {
                assert_eq!(active_window, window_for(base, count));

                // Action 1: `Answering::start` (`step_start`) up to overlap depth `MAX_DEPTH`.
                if count < MAX_DEPTH {
                    let mut next_count = count;
                    let emitted = step_start(base, &mut next_count);
                    assert_eq!(next_count, count + 1);
                    if count == 0 {
                        assert_eq!(emitted, Some(raised));
                        saw_raise_edge = true;
                    } else {
                        assert_eq!(emitted, None);
                    }
                    let next_window = emitted.unwrap_or(active_window);
                    assert_eq!(next_window, raised);
                    assert_eq!(next_window, window_for(base, next_count));
                    if visited.insert((next_count, next_window)) {
                        queue.push_back((next_count, next_window));
                    }
                }

                // Action 2: `Answering::drop` (`step_drop`) whenever an answer is in flight.
                if count > 0 {
                    let mut next_count = count;
                    let emitted = step_drop(base, &mut next_count);
                    assert_eq!(next_count, count - 1);
                    if next_count == 0 {
                        assert_eq!(emitted, Some(base));
                        saw_restore_edge = true;
                    } else {
                        assert_eq!(emitted, None);
                    }
                    let next_window = emitted.unwrap_or(active_window);
                    assert_eq!(next_window, window_for(base, next_count));
                    if visited.insert((next_count, next_window)) {
                        queue.push_back((next_count, next_window));
                    }
                }

                // Action 3: `wake_driver` sets `window_for(base, count)` without mutating state.
                let wake_window = window_for(base, count);
                assert_eq!(wake_window, active_window);
                assert!(visited.contains(&(count, wake_window)));
            }

            assert_eq!(visited.len(), MAX_DEPTH + 1);
            assert!(saw_raise_edge && saw_restore_edge);
        }
    }
}
