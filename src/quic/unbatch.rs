//! The outermost layer of a socket that joins datagrams: it hands quinn each datagram in a buffer
//! of its own.
//!
//! quinn copies each buffer a receive call fills into one allocation and cuts the buffer's
//! datagrams out of it, and the stream and CRYPTO data quinn keeps until it can be read are slices
//! of their datagrams. So one piece of data kept keeps alive every datagram the kernel joined into
//! the same buffer, up to 64 of them on Linux with GRO, and quinn's own accounting counts neither
//! that memory nor those datagrams. Under this layer each of quinn's buffers holds one datagram, so
//! what quinn keeps for a connection is bounded by the bytes of the datagrams routed to that
//! connection, which quinn counts and the server bounds before authentication
//! (`UNAUTHENTICATED_RECEIVE_BUDGET`).
//!
//! The socket under the layer receives as many datagrams per call as it would without it, into
//! buffers of the layer as large as quinn's own, so the kernel's batching and the layers below
//! (the SNI gate, the mask, forward error correction) work on whole buffers. The cost is one copy
//! of each datagram, and one allocation per datagram in quinn rather than one per buffer.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use crate::quicapi::udp::{BATCH_SIZE, RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

/// `inner` under the layer when it joins datagrams, and `inner` itself when it does not.
///
/// A socket whose `max_receive_segments` is 1, as on macOS, puts one datagram in each of quinn's
/// buffers already, so the layer would only add a copy.
pub(super) fn unbatched(inner: Arc<dyn AsyncUdpSocket>) -> Arc<dyn AsyncUdpSocket> {
    if inner.max_receive_segments() > 1 {
        Arc::new(Unbatched {
            inner,
            held: Mutex::new(Held::default()),
        })
    } else {
        inner
    }
}

/// A socket that hands quinn one datagram per buffer, whatever the socket under it joined.
///
/// It answers 1 from `max_receive_segments`, so quinn sizes each of its buffers for its largest
/// datagram, which is the `max_udp_payload_size` this endpoint advertises. Everything but the
/// receive path and that answer is the inner socket's.
struct Unbatched {
    inner: Arc<dyn AsyncUdpSocket>,
    /// Taken by the receive path alone, which quinn polls from one task.
    held: Mutex<Held>,
}

/// What the inner socket received and quinn has not taken yet.
struct Held {
    /// [`BATCH_SIZE`] buffers of `entry` bytes, which the inner socket receives into.
    buffers: Vec<u8>,
    /// One of quinn's buffers times the datagrams the inner socket joins in one: the size quinn
    /// gives its own buffers when it is told the inner socket's segment count.
    entry: usize,
    metas: [RecvMeta; BATCH_SIZE],
    /// How many buffers the last receive filled.
    filled: usize,
    /// The buffer and the offset in it of the next datagram to hand up.
    next: usize,
    offset: usize,
}

impl Default for Held {
    fn default() -> Self {
        Self {
            buffers: Vec::new(),
            entry: 0,
            metas: [RecvMeta::default(); BATCH_SIZE],
            filled: 0,
            next: 0,
            offset: 0,
        }
    }
}

impl Held {
    fn holds(&self) -> bool {
        self.next < self.filled
    }

    /// Receives from `inner` into the layer's buffers, sized from `slot`, the length of one of
    /// quinn's.
    fn receive(
        &mut self,
        cx: &mut Context,
        inner: &dyn AsyncUdpSocket,
        slot: usize,
    ) -> Poll<io::Result<()>> {
        self.entry = (slot * inner.max_receive_segments()).max(1);
        self.buffers.resize(self.entry * BATCH_SIZE, 0);
        let mut chunks = self.buffers.chunks_mut(self.entry);
        let mut bufs: [IoSliceMut<'_>; BATCH_SIZE] =
            std::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap_or_default()));
        // No more than the buffers passed down, since `hand_up` indexes them by this count.
        self.filled =
            std::task::ready!(inner.poll_recv(cx, &mut bufs, &mut self.metas))?.min(bufs.len());
        self.next = 0;
        self.offset = 0;
        Poll::Ready(Ok(()))
    }

    /// Copies held datagrams into `bufs`, one to a buffer and in the order they arrived, and says
    /// how many.
    ///
    /// Every datagram the inner socket received is one entry, so quinn's work limit counts each.
    /// A datagram longer than its buffer is cut to it, as the kernel cuts one on a socket that
    /// joins no datagrams, and quinn then fails to read it there as here. quinn's buffer is the
    /// `max_udp_payload_size` this endpoint advertises, a size RFC 9000 §18.2 has the peer keep to:
    /// "It is expected that this is the space an endpoint dedicates to holding incoming packets." A
    /// datagram of no bytes is an entry of no bytes.
    fn hand_up(&mut self, bufs: &mut [IoSliceMut<'_>], metas: &mut [RecvMeta]) -> usize {
        let room = bufs.len().min(metas.len());
        let mut handed = 0;
        while handed < room && self.holds() {
            let meta = self.metas[self.next];
            let start = self.next * self.entry;
            let received = &self.buffers[start..start + meta.len.min(self.entry)];
            let rest = &received[self.offset.min(received.len())..];
            let stride = if meta.stride == 0 {
                rest.len()
            } else {
                meta.stride
            };
            let datagram = &rest[..stride.min(rest.len())];
            self.offset += datagram.len();
            if self.offset >= received.len() {
                self.next += 1;
                self.offset = 0;
            }
            let len = datagram.len().min(bufs[handed].len());
            bufs[handed][..len].copy_from_slice(&datagram[..len]);
            metas[handed] = RecvMeta {
                len,
                stride: len,
                ..meta
            };
            handed += 1;
        }
        handed
    }
}

impl fmt::Debug for Unbatched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unbatched")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Unbatched {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    /// Receives from the inner socket once when nothing is held, then hands up what is.
    ///
    /// So `Pending` comes only from the inner socket, which has then registered the waker, and a
    /// layer that holds datagrams is always `Ready`: quinn calls again after every `Ready`, until
    /// the socket is `Pending` or its work limiter wakes it to go on (quinn's
    /// `RecvState::poll_socket`). That limiter counts what each call returns and is consulted
    /// between calls, so one call receives at most once and returns every datagram as an entry.
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if !held.holds() {
            let slot = bufs.first().map_or(0, |buf| buf.len());
            std::task::ready!(held.receive(cx, &*self.inner, slot))?;
        }
        Poll::Ready(Ok(held.hand_up(bufs, metas)))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Waker;

    use super::*;
    use crate::quicapi::udp::EcnCodepoint;

    /// How many datagrams the [`Joining`] socket says it joins in one buffer.
    const SEGMENTS: usize = 8;

    /// The length of each of the buffers a test hands the layer, as quinn's are.
    const SLOT: usize = 100;

    /// A socket that receives the buffers a test queues, one per entry, and counts its polls.
    #[derive(Debug, Default)]
    struct Joining {
        incoming: Mutex<VecDeque<(RecvMeta, Vec<u8>)>>,
        polls: AtomicUsize,
    }

    impl Joining {
        /// Queues one received buffer of `datagrams` from `from`, `stride` bytes apart.
        fn arrive(&self, from: SocketAddr, datagrams: &[Vec<u8>]) {
            let stride = datagrams.first().map_or(0, Vec::len);
            let bytes = datagrams.concat();
            let meta = RecvMeta {
                addr: from,
                len: bytes.len(),
                stride,
                ecn: Some(EcnCodepoint::Ect0),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
            };
            self.incoming
                .lock()
                .expect("queue")
                .push_back((meta, bytes));
        }

        fn polls(&self) -> usize {
            self.polls.load(Ordering::Relaxed)
        }
    }

    impl AsyncUdpSocket for Joining {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unimplemented!("the tests poll by hand")
        }

        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            unimplemented!("the tests only receive")
        }

        fn poll_recv(
            &self,
            _: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            metas: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            self.polls.fetch_add(1, Ordering::Relaxed);
            let mut incoming = self.incoming.lock().expect("queue");
            let mut count = 0;
            for (buf, meta) in bufs.iter_mut().zip(metas.iter_mut()) {
                let Some((next, bytes)) = incoming.pop_front() else {
                    break;
                };
                buf[..bytes.len()].copy_from_slice(&bytes);
                *meta = next;
                count += 1;
            }
            if count == 0 {
                Poll::Pending
            } else {
                Poll::Ready(Ok(count))
            }
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 2], 443)))
        }

        fn max_receive_segments(&self) -> usize {
            SEGMENTS
        }
    }

    /// The layer over a fresh [`Joining`], and the socket.
    fn layer() -> (Arc<dyn AsyncUdpSocket>, Arc<Joining>) {
        let joining = Arc::new(Joining::default());
        (unbatched(joining.clone()), joining)
    }

    /// One receive call with `slots` buffers of [`SLOT`] bytes, as quinn makes it: what came up,
    /// each datagram with its metadata, or `None` for `Pending`.
    fn receive(layer: &dyn AsyncUdpSocket, slots: usize) -> Option<Vec<(RecvMeta, Vec<u8>)>> {
        let mut storage = vec![[0u8; SLOT]; slots];
        let mut bufs: Vec<IoSliceMut<'_>> = storage
            .iter_mut()
            .map(|b| IoSliceMut::new(&mut b[..]))
            .collect();
        let mut metas = vec![RecvMeta::default(); slots];
        let mut cx = Context::from_waker(Waker::noop());
        match layer.poll_recv(&mut cx, &mut bufs, &mut metas) {
            Poll::Pending => None,
            Poll::Ready(count) => {
                let count = count.expect("the fake never fails");
                Some(
                    metas
                        .iter()
                        .zip(bufs.iter())
                        .take(count)
                        .map(|(meta, buf)| (*meta, buf[..meta.len].to_vec()))
                        .collect(),
                )
            }
        }
    }

    /// Every datagram the layer hands up before it is `Pending`, `slots` at a time.
    fn drain(layer: &dyn AsyncUdpSocket, slots: usize) -> Vec<(RecvMeta, Vec<u8>)> {
        std::iter::from_fn(|| receive(layer, slots))
            .flatten()
            .collect()
    }

    /// `n` datagrams of `len` bytes, each filled with its own index from `first`.
    fn datagrams(first: u8, n: u8, len: usize) -> Vec<Vec<u8>> {
        (first..first + n).map(|byte| vec![byte; len]).collect()
    }

    fn from(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    #[test]
    fn a_joined_buffer_comes_up_one_datagram_per_buffer() {
        let (layer, joining) = layer();
        let mut sent = datagrams(1, 3, SLOT);
        sent.push(vec![4; 40]);
        joining.arrive(from(1), &sent);

        let up = receive(&*layer, 8).expect("ready");
        assert_eq!(up.len(), 4);
        for ((meta, bytes), sent) in up.iter().zip(&sent) {
            assert_eq!(bytes, sent);
            assert_eq!((meta.len, meta.stride), (sent.len(), sent.len()));
            assert_eq!(meta.addr, from(1));
            assert_eq!(meta.ecn, Some(EcnCodepoint::Ect0));
            assert_eq!(meta.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))));
        }
        assert_eq!(
            layer.max_receive_segments(),
            1,
            "quinn's buffers hold one datagram"
        );
    }

    /// What does not fit in one call waits in the layer and goes up first on the next, and the
    /// socket is not polled again until it has.
    #[test]
    fn a_buffer_larger_than_the_slots_is_carried_over_in_order() {
        let (layer, joining) = layer();
        let sent = datagrams(1, 5, SLOT);
        joining.arrive(from(1), &sent);

        let mut up = Vec::new();
        for expected in [2, 2, 1] {
            let call = receive(&*layer, 2).expect("ready while datagrams are held");
            assert_eq!(call.len(), expected);
            up.extend(call.into_iter().map(|(_, bytes)| bytes));
            assert_eq!(
                joining.polls(),
                1,
                "the socket is polled only once the layer is empty"
            );
        }
        assert_eq!(up, sent, "each once, in order");
    }

    #[test]
    fn two_buffers_from_two_sources_keep_their_sources() {
        let (layer, joining) = layer();
        joining.arrive(from(1), &datagrams(1, 3, SLOT));
        joining.arrive(from(2), &datagrams(4, 2, 60));

        let up = drain(&*layer, 2);
        let sources: Vec<(u8, u16)> = up.iter().map(|(m, b)| (b[0], m.addr.port())).collect();
        assert_eq!(sources, [(1, 1), (2, 1), (3, 1), (4, 2), (5, 2)]);
    }

    /// `Pending` comes from the socket alone, when the layer holds nothing.
    #[test]
    fn the_layer_is_pending_only_when_it_holds_nothing() {
        let (layer, joining) = layer();
        assert!(
            receive(&*layer, 1).is_none(),
            "nothing held, nothing received"
        );
        assert_eq!(joining.polls(), 1);

        joining.arrive(from(1), &datagrams(1, 3, SLOT));
        assert_eq!(receive(&*layer, 1).map(|up| up.len()), Some(1));
        // The socket has nothing more, and the layer still holds two.
        assert_eq!(receive(&*layer, 1).map(|up| up.len()), Some(1));
        assert_eq!(receive(&*layer, 1).map(|up| up.len()), Some(1));
        assert_eq!(joining.polls(), 2);
        assert!(receive(&*layer, 1).is_none());
        assert_eq!(joining.polls(), 3);
    }

    /// Datagrams longer than quinn's buffer go up cut to it, one entry each, from one receive.
    #[test]
    fn datagrams_longer_than_the_slot_go_up_cut_to_it() {
        let (layer, joining) = layer();
        joining.arrive(from(1), &datagrams(1, 3, SLOT + 50));

        let up = receive(&*layer, 4).expect("ready");
        let cut: Vec<Vec<u8>> = up.into_iter().map(|(_, bytes)| bytes).collect();
        assert_eq!(cut, datagrams(1, 3, SLOT));
        assert_eq!(joining.polls(), 1);
    }

    /// A datagram of no bytes goes up as an entry of no bytes.
    #[test]
    fn empty_datagrams_go_up_as_entries_of_no_bytes() {
        let (layer, joining) = layer();
        for _ in 0..3 {
            joining.arrive(from(1), &[Vec::new()]);
        }

        let up = drain(&*layer, 4);
        assert_eq!(up.len(), 3);
        assert!(
            up.iter()
                .all(|(meta, bytes)| meta.len == 0 && bytes.is_empty())
        );
    }

    /// quinn counts what each call returns against its work limit, so a call receives at most
    /// once, whatever the buffers it received hold.
    #[test]
    fn the_socket_is_polled_at_most_once_per_call() {
        let (layer, joining) = layer();
        joining.arrive(from(1), &datagrams(1, 2, SLOT + 1));
        joining.arrive(from(1), &[Vec::new()]);
        joining.arrive(from(1), &datagrams(3, 2, SLOT));

        let mut calls = 0;
        loop {
            calls += 1;
            let up = receive(&*layer, 1);
            assert!(
                joining.polls() <= calls,
                "call {calls} polled the socket twice"
            );
            if up.is_none() {
                break;
            }
        }
    }

    /// A socket that answers more datagrams than the buffers it was given is held to those buffers,
    /// and the next call receives again.
    #[test]
    fn a_count_past_the_buffers_passed_down_is_clamped_to_them() {
        let layer = unbatched(Arc::new(Overcounting));
        for _ in 0..2 {
            let up = receive(&*layer, BATCH_SIZE).expect("ready");
            assert_eq!(up.len(), BATCH_SIZE);
        }
    }

    /// A socket that answers one more datagram than the buffers it is given, and fills none.
    #[derive(Debug)]
    struct Overcounting;

    impl AsyncUdpSocket for Overcounting {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unimplemented!()
        }

        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            unimplemented!()
        }

        fn poll_recv(
            &self,
            _: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bufs.len() + 1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            unimplemented!()
        }

        fn max_receive_segments(&self) -> usize {
            SEGMENTS
        }
    }

    /// A socket that joins nothing is handed back as it is.
    #[test]
    fn a_socket_that_joins_nothing_gets_no_layer() {
        let single: Arc<dyn AsyncUdpSocket> = Arc::new(Single);
        assert!(Arc::ptr_eq(&unbatched(single.clone()), &single));
    }

    #[derive(Debug)]
    struct Single;

    impl AsyncUdpSocket for Single {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unimplemented!()
        }

        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            unimplemented!()
        }

        fn poll_recv(
            &self,
            _: &mut Context,
            _: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            unimplemented!()
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            unimplemented!()
        }
    }
}
