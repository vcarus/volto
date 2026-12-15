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

/// Bytes added to the connection's send window while an answer is being written.
///
/// An answer is one HEADERS frame. A 200 is tens of bytes, and a refusal that carries a
/// `Proxy-Status` field is a few hundred. So 64 KiB holds a few hundred answers written at once.
/// Relays do not take any of it: they hold their next write while an answer is being written.
///
/// It is room above the send window, not a share inside it. Relay data keeps exactly the send
/// window it had (D47). The bound on what one connection holds unacknowledged becomes the send
/// window plus this, for as long as an answer is being written.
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

impl Answering {
    /// Counts one more answer on the connection of `handle`, and raises the send window if it is
    /// the only one.
    pub(super) fn start(handle: &Handle) -> Self {
        handle.shared.answers.count.send_modify(|count| {
            *count += 1;
            if *count == 1 {
                handle
                    .quic
                    .set_send_window(handle.send_window + ANSWER_ROOM);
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
        let room = if *count > 0 { ANSWER_ROOM } else { 0 };
        handle.quic.set_send_window(handle.send_window + room);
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
            *count -= 1;
            if *count == 0 {
                handle.quic.set_send_window(handle.send_window);
            }
        });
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
}
