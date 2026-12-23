//! The receiving half of a QUIC stream as [`super::FrameReader`] reads it: quinn's stream and, on a
//! tunnel, the read-ahead and a record of whether quinn has woken the stream's reader since the
//! last read that found nothing.
//!
//! # What the record saves
//!
//! Every read of a quinn stream takes the connection's lock, and so does a read that finds nothing.
//! A UDP session polls its request stream on every wait, beside its socket and its datagram queue,
//! and nearly every one of those polls finds nothing: the session's packets travel in datagrams and
//! its stream carries a capsule now and then. Each such poll took the lock, looked the stream up
//! and stored a waker that was already stored.
//!
//! With the record a poll reads quinn only when quinn has said there may be something to read. A
//! poll in between costs one uncontended lock of the record's own and no lock of the connection's.
//! The measurement is in D143: 64 sessions on one connection, each echoing one packet at a time on
//! loopback. On four worker threads, where the sessions waited for the lock, a round trip used 12
//! percent less CPU and 25 percent more of them completed in a second. On one worker thread nothing
//! waits for the lock and the poll's share of the proxy thread's samples fell from 3.1 to 1.4
//! percent, which a comparison of total CPU does not resolve.
//!
//! # Why a skipped read loses nothing
//!
//! The rule is ours. It rests on how quinn 0.11 keeps a reader's waker, read in quinn's source and
//! pinned by `a_read_dropped_while_it_waits_is_still_woken` and, for a lost connection, by
//! `the_end_of_the_connection_wakes_a_parked_read`:
//!
//! * A read that finds nothing stores the waker it was polled with in the connection, one per
//!   stream (`blocked_readers`, written by `RecvStream::poll_read_generic` in quinn's
//!   `recv_stream.rs`).
//! * quinn wakes and removes that waker when the stream becomes readable or is reset (`wake_stream`
//!   in quinn's `connection.rs`) and when the connection is lost (`wake_all`, the same file).
//! * Nothing else removes it but `RecvStream::stop` and the stream's `Drop`. A read future holds no
//!   registration of its own, so dropping one, as a `select!` does on every turn, leaves the waker
//!   where it is.
//!
//! So once a read polled with the record's waker has returned `Pending`, the stream has nothing to
//! give until that waker fires, and a read before then would return `Pending` again. Two things
//! would break this, and [`Recv`] rules both out by being the only code that touches the stream. A
//! read polled with any other waker would replace the record's waker in quinn, so every read goes
//! through the record once it exists. And `stop` removes the waker without waking it, so
//! [`Recv::stop`] marks the stream as woken.
//!
//! # Why only a tunnel
//!
//! The record is made with the read-ahead, when the CONNECT completes, and shares its allocation;
//! the state the waker points at is a second, small one. A stream a peer has not authenticated on
//! reads quinn directly, as it did before the record existed, and its reader is no larger.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};

use bytes::Bytes;

use super::READ_AHEAD_CHUNKS;
use crate::quicapi;

/// A QUIC receive stream and, once [`Self::carry_tunnel`] has been called, what a tunnel adds to
/// it: the read-ahead, and the record every read then goes through. The module documentation says
/// what the record saves and why it is sound.
pub(super) struct Recv {
    stream: quicapi::RecvStream,
    /// `None`, with no allocation, until the CONNECT completes. Boxed so a reader that never
    /// carries a tunnel pays one pointer for it, and so the request-stream types that hold a reader
    /// do not grow by the slots.
    tunnel: Option<Box<Tunnel>>,
}

/// What a tunnel's stream has and another stream does not.
struct Tunnel {
    woken: Woken,
    ahead: ReadAhead,
}

/// What one [`Recv::read`] took from quinn.
pub(super) enum Taken {
    /// One chunk, from a stream that carries no tunnel.
    Chunk(Bytes),
    /// At least one chunk, now in the read-ahead: [`Recv::take_ahead`] hands them out.
    Ahead,
}

impl Recv {
    pub(super) fn new(stream: quicapi::RecvStream) -> Self {
        Self {
            stream,
            tunnel: None,
        }
    }

    /// Turns the read-ahead and the record of quinn's wakes on. From here on a read asks quinn only
    /// on the first poll and after quinn has woken this stream's reader. Calling it again changes
    /// nothing.
    pub(super) fn carry_tunnel(&mut self) {
        if self.tunnel.is_none() {
            self.tunnel = Some(Box::new(Tunnel {
                woken: Woken::new(),
                ahead: ReadAhead::new(),
            }));
        }
    }

    /// Reads from quinn, in stream order: one chunk of any length while the stream carries no
    /// tunnel, up to [`READ_AHEAD_CHUNKS`] chunks into the read-ahead once it does. `None` is the
    /// peer's FIN.
    ///
    /// Call it on a tunnel only once [`Self::take_ahead`] has returned `None`: a read overwrites
    /// the slots.
    ///
    /// Cancel-safe: quinn's reads are, and they write nothing into the slots until they complete.
    pub(super) async fn read(&mut self) -> Result<Option<Taken>, quicapi::ReadError> {
        let Some(tunnel) = &mut self.tunnel else {
            let chunk = self.stream.read_chunk(usize::MAX, true).await?;
            return Ok(chunk.map(|chunk| Taken::Chunk(chunk.bytes)));
        };

        let Tunnel { woken, ahead } = &mut **tunnel;
        let filled = woken
            .when_woken(self.stream.read_chunks(&mut ahead.slots))
            .await?;
        Ok(filled.map(|filled| {
            ahead.next = 0;
            ahead.filled = filled;
            Taken::Ahead
        }))
    }

    /// The next chunk the last [`Self::read`] put in the read-ahead, or `None` once every one has
    /// been taken, and on a stream that carries no tunnel.
    pub(super) fn take_ahead(&mut self) -> Option<Bytes> {
        self.tunnel.as_mut()?.ahead.take()
    }

    /// Whether quinn has more of this stream to give, without taking it: `false` once the peer has
    /// finished and quinn has handed over every byte. A zero-length read asks it.
    ///
    /// Cancel-safe, as quinn's read is.
    pub(super) async fn readable(&mut self) -> Result<bool, quicapi::ReadError> {
        let read = self.stream.read_chunk(0, true);
        let chunk = match &mut self.tunnel {
            None => read.await,
            Some(tunnel) => tunnel.woken.when_woken(read).await,
        };
        Ok(chunk?.is_some())
    }

    /// Asks the peer to stop sending on this stream, and drops what the read-ahead holds.
    ///
    /// quinn drops the reader's waker here without waking it, so the next read must ask quinn,
    /// which then answers at once that the stream has ended.
    pub(super) fn stop(&mut self, code: quicapi::VarInt) {
        // Fails only if the stream is already closed, which needs no reporting.
        let _ = self.stream.stop(code);
        if let Some(tunnel) = &mut self.tunnel {
            tunnel.ahead.clear();
            tunnel.woken.mark();
        }
    }

    /// Whether the read-ahead of a tunnel's stream holds no chunk.
    #[cfg(test)]
    pub(super) fn ahead_is_empty(&self) -> bool {
        let tunnel = self.tunnel.as_ref().expect("a tunnel reads ahead");
        tunnel.ahead.slots.iter().all(Bytes::is_empty)
    }
}

/// Chunks a tunnel's reader has taken from quinn and not yet pushed to its decoder
/// ([`READ_AHEAD_CHUNKS`]).
struct ReadAhead {
    /// What `quinn::RecvStream::read_chunks` fills, in stream order.
    ///
    /// A slot is emptied as its chunk is pushed, so a chunk that has been decoded is not kept alive
    /// here.
    slots: [Bytes; READ_AHEAD_CHUNKS],
    /// Index of the next slot to push.
    next: usize,
    /// How many slots the last read filled.
    filled: usize,
}

impl ReadAhead {
    /// An empty read-ahead.
    fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| Bytes::new()),
            next: 0,
            filled: 0,
        }
    }

    /// The next chunk the last read filled, or `None` once every one has been taken.
    fn take(&mut self) -> Option<Bytes> {
        let slot = self.slots[..self.filled].get_mut(self.next)?;
        self.next += 1;
        Some(std::mem::take(slot))
    }

    /// Drops every chunk not yet taken.
    fn clear(&mut self) {
        while self.take().is_some() {}
        self.next = 0;
        self.filled = 0;
    }
}

/// Whether quinn has woken a stream's reader since the last read that found nothing, and the waker
/// quinn does it through.
struct Woken {
    signal: Arc<Signal>,
    /// [`Self::signal`] as the waker every read of the stream is polled with. Made once, so a read
    /// clones it and allocates nothing.
    waker: Waker,
    /// The task waker last stored in `signal.task`, cached locally so steady-state polls from the
    /// same task skip the mutex lock and waker clone.
    last: Option<Waker>,
}

/// The state behind a [`Woken`], shared with the waker quinn holds.
struct Signal {
    /// Set by a wake and at the start, cleared by the poll that then reads.
    fired: AtomicBool,
    /// The waker of the task that polled last, which a wake passes on to.
    ///
    /// A mutex, held for a comparison or a clone and never across a wake. It also orders the two
    /// sides: a poll stores the task's waker and then reads `fired`, a wake sets `fired` and then
    /// takes the task's waker. So either the poll sees `fired`, or the wake sees the waker that
    /// poll stored.
    task: Mutex<Option<Waker>>,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.fired.store(true, Ordering::Release);
        let task = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(task) = task {
            task.wake();
        }
    }
}

impl Woken {
    /// A record that counts as woken, so the first read asks quinn.
    fn new() -> Self {
        let signal = Arc::new(Signal {
            fired: AtomicBool::new(true),
            task: Mutex::new(None),
        });
        Self {
            waker: Waker::from(signal.clone()),
            signal,
            last: None,
        }
    }

    /// Makes the next poll read, whatever quinn has said.
    fn mark(&self) {
        self.signal.fired.store(true, Ordering::Release);
    }

    /// `read`, polled only while the record counts as woken.
    async fn when_woken<F: Future>(&mut self, read: F) -> F::Output {
        let mut read = std::pin::pin!(read);
        std::future::poll_fn(|cx| self.poll(cx, read.as_mut())).await
    }

    /// Polls `read` with the record's waker if the record counts as woken, and returns `Pending`
    /// without polling it otherwise.
    ///
    /// A read that completes leaves the record woken: quinn may have more, and only a read that
    /// returns `Pending` has stored the waker in quinn.
    fn poll<F: Future>(&mut self, cx: &mut Context<'_>, read: Pin<&mut F>) -> Poll<F::Output> {
        if !self
            .last
            .as_ref()
            .is_some_and(|known| known.will_wake(cx.waker()))
        {
            let waker = cx.waker().clone();
            *self
                .signal
                .task
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(waker.clone());
            self.last = Some(waker);
        }

        if !self.signal.fired.load(Ordering::Acquire)
            || !self.signal.fired.swap(false, Ordering::AcqRel)
        {
            return Poll::Pending;
        }

        let polled = read.poll(&mut Context::from_waker(&self.waker));
        if polled.is_ready() {
            self.mark();
        }
        polled
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    /// Counts the wakes it receives.
    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A read that counts its polls, keeps the waker of the last one, and completes once `ready` is
    /// set.
    #[derive(Default)]
    struct Read {
        polls: usize,
        ready: bool,
        waker: Option<Waker>,
    }

    impl Future for Read {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            self.polls += 1;
            if self.ready {
                return Poll::Ready(());
            }
            self.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    /// The read is polled on the first poll and after its waker fired, and at no other time. The
    /// wake reaches the task that polled last.
    #[test]
    fn a_read_is_polled_only_after_its_waker_fired() {
        let mut woken = Woken::new();
        let task = Arc::new(Counter::default());
        let task_waker = Waker::from(task.clone());
        let mut cx = Context::from_waker(&task_waker);
        let mut read = std::pin::pin!(Read::default());

        assert!(woken.poll(&mut cx, read.as_mut()).is_pending());
        assert_eq!(read.polls, 1, "the first poll reads");

        assert!(woken.poll(&mut cx, read.as_mut()).is_pending());
        assert!(woken.poll(&mut cx, read.as_mut()).is_pending());
        assert_eq!(read.polls, 1, "a poll before any wake must not read");
        assert_eq!(task.0.load(Ordering::SeqCst), 0);

        read.waker.take().expect("the read kept its waker").wake();
        assert_eq!(
            task.0.load(Ordering::SeqCst),
            1,
            "the wake must reach the task that polled last"
        );

        assert!(woken.poll(&mut cx, read.as_mut()).is_pending());
        assert_eq!(read.polls, 2, "the poll after a wake reads");
        assert!(woken.poll(&mut cx, read.as_mut()).is_pending());
        assert_eq!(read.polls, 2);
    }

    /// A read that completed stored no waker, so the next read is polled without waiting for a
    /// wake.
    #[test]
    fn the_read_after_one_that_completed_is_polled_at_once() {
        let mut woken = Woken::new();
        let task_waker = Waker::from(Arc::new(Counter::default()));
        let mut cx = Context::from_waker(&task_waker);

        let mut first = std::pin::pin!(Read {
            ready: true,
            ..Read::default()
        });
        assert!(woken.poll(&mut cx, first.as_mut()).is_ready());

        let mut second = std::pin::pin!(Read::default());
        assert!(woken.poll(&mut cx, second.as_mut()).is_pending());
        assert_eq!(second.polls, 1);
    }

    /// `mark` is what `Recv::stop` relies on: the next poll reads although no waker fired.
    #[test]
    fn a_marked_record_reads_without_a_wake() {
        let mut woken = Woken::new();
        let task_waker = Waker::from(Arc::new(Counter::default()));
        let mut cx = Context::from_waker(&task_waker);
        let mut read = std::pin::pin!(Read::default());

        assert!(woken.poll(&mut cx, read.as_mut()).is_pending());
        assert!(woken.poll(&mut cx, read.as_mut()).is_pending());
        assert_eq!(read.polls, 1);

        woken.mark();
        assert!(woken.poll(&mut cx, read.as_mut()).is_pending());
        assert_eq!(read.polls, 2);
    }

    /// A wake goes to the task that polled last, not to one that polled earlier with another waker.
    #[test]
    fn a_wake_goes_to_the_task_that_polled_last() {
        let mut woken = Woken::new();
        let first = Arc::new(Counter::default());
        let second = Arc::new(Counter::default());
        let first_waker = Waker::from(first.clone());
        let second_waker = Waker::from(second.clone());
        let mut read = std::pin::pin!(Read::default());

        assert!(
            woken
                .poll(&mut Context::from_waker(&first_waker), read.as_mut())
                .is_pending()
        );
        assert!(
            woken
                .poll(&mut Context::from_waker(&second_waker), read.as_mut())
                .is_pending()
        );
        assert_eq!(read.polls, 1);

        read.waker.take().expect("the read kept its waker").wake();
        assert_eq!(first.0.load(Ordering::SeqCst), 0);
        assert_eq!(second.0.load(Ordering::SeqCst), 1);
    }
}
