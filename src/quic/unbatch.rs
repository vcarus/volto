//! The lowest layer over a socket that joins datagrams: it hands the layers over it, and quinn,
//! each datagram in a buffer of its own.
//!
//! quinn copies each buffer a receive call fills into one allocation and cuts the buffer's
//! datagrams out of it, and the stream and CRYPTO data quinn keeps until it can be read are slices
//! of their datagrams. So one piece of data kept keeps alive every datagram the kernel joined into
//! the same buffer, up to 64 of them on Linux with GRO, and quinn's own accounting counts neither
//! that memory nor those datagrams. Over this layer each of quinn's buffers holds one datagram, so
//! what quinn keeps for a connection follows the datagrams routed to that connection and the frames
//! they carried, which quinn counts and the server bounds before authentication, in bytes and a
//! charge per datagram and per frame (`UNAUTHENTICATED_RECEIVE_BUDGET`,
//! `UNAUTHENTICATED_DATAGRAM_CHARGE`, `UNAUTHENTICATED_FRAME_CHARGE`).
//!
//! The layer sits directly on the socket, under the mask, forward error correction and the SNI
//! gate, so those receive one datagram per buffer too, on a socket that joins datagrams as on one
//! that joins none. The socket under the layer receives as many datagrams per call as it would
//! without it, into buffers of the layer as large as the caller's times the datagrams the socket
//! joins in one, so the kernel's batching is kept. The cost is one copy of each datagram, one
//! allocation per datagram in quinn rather than one per buffer, and one call into each layer over
//! this one for every call quinn makes, rather than one for every receive call of the kernel.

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
pub(crate) fn unbatched(inner: Arc<dyn AsyncUdpSocket>) -> Arc<dyn AsyncUdpSocket> {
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
/// datagram, which is the `max_udp_payload_size` this endpoint advertises, and the layers between
/// read one datagram per buffer. Everything but the receive path and that answer is the inner
/// socket's.
struct Unbatched {
    inner: Arc<dyn AsyncUdpSocket>,
    /// Taken by the receive path alone, which quinn polls from one task.
    held: Mutex<Held>,
}

/// What the inner socket received and quinn has not taken yet.
pub(crate) struct Held<const SLOTS: usize = BATCH_SIZE> {
    /// `SLOTS` buffers of `entry` bytes, which the inner socket receives into.
    buffers: Vec<u8>,
    /// One of the caller's buffers times the datagrams the inner socket joins in one: the size
    /// quinn gives its own buffers when it is told the inner socket's segment count.
    entry: usize,
    metas: [RecvMeta; SLOTS],
    /// How many buffers the last receive filled.
    filled: usize,
    /// The buffer and the offset in it of the next datagram to hand up.
    next: usize,
    offset: usize,
}

impl<const SLOTS: usize> Default for Held<SLOTS> {
    fn default() -> Self {
        Self {
            buffers: Vec::new(),
            entry: 0,
            metas: [RecvMeta::default(); SLOTS],
            filled: 0,
            next: 0,
            offset: 0,
        }
    }
}

impl<const SLOTS: usize> Held<SLOTS> {
    fn holds(&self) -> bool {
        self.next < self.filled
    }

    /// Receives from `inner` into the layer's buffers, sized from `slot`, the length of one of the
    /// caller's.
    fn receive(
        &mut self,
        cx: &mut Context,
        inner: &dyn AsyncUdpSocket,
        slot: usize,
    ) -> Poll<io::Result<()>> {
        self.entry = slot.saturating_mul(inner.max_receive_segments()).max(1);
        let needed = self.entry.saturating_mul(SLOTS);
        // Grow monotonically so temporary smaller caller slots do not shrink and re-zero the
        // backing buffer on the next larger receive.
        if self.buffers.len() < needed {
            self.buffers.resize(needed, 0);
        }
        let mut chunks = self.buffers[..needed].chunks_exact_mut(self.entry);
        let mut bufs: [IoSliceMut<'_>; SLOTS] =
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
    /// Every datagram the inner socket received is one entry, so quinn's work limit counts each. A
    /// datagram longer than its buffer is cut to it, as the kernel cuts one on a socket that joins
    /// no datagrams. The caller's buffer is quinn's, the `max_udp_payload_size` this endpoint
    /// advertises, a size RFC 9000 §18.2 has the peer keep to: "It is expected that this is the
    /// space an endpoint dedicates to holding incoming packets." quinn reads what it can of a cut
    /// datagram there as here. While a flow of `fec` is registered the caller's buffer is that
    /// layer's, of 1514 bytes, the largest datagram it frames with its trailer. Where that is more
    /// than quinn's buffer, as it is with quinn's 1472 bytes on the server and the 1422 bytes
    /// `bauta` advertises, `fec` cuts what does not fit quinn's buffer further, or drops it when it
    /// is a framed source. A datagram of no bytes is an entry of no bytes.
    fn hand_up(&mut self, bufs: &mut [IoSliceMut<'_>], metas: &mut [RecvMeta]) -> usize {
        let room = bufs.len().min(metas.len());
        let mut handed = 0;
        while handed < room && self.holds() {
            let meta = self.metas[self.next];
            let start = self.next.saturating_mul(self.entry);
            let end = start
                .saturating_add(meta.len.min(self.entry))
                .min(self.buffers.len());
            let received = &self.buffers[start.min(end)..end];
            let rest = &received[self.offset.min(received.len())..];
            let stride = if meta.stride == 0 {
                rest.len()
            } else {
                meta.stride
            };
            let datagram = &rest[..stride.min(rest.len())];
            self.offset = self.offset.saturating_add(datagram.len());
            if self.offset >= received.len() {
                self.next = self.next.saturating_add(1);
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

#[cfg(any(test, kani))]
impl<const SLOTS: usize> Held<SLOTS> {
    /// Seeds a `Held<SLOTS>` directly from pre-populated buffer bytes, entry stride, metadata, and
    /// filled slot count for bounded model checking without a socket (D169).
    pub(crate) fn from_received_for_kani(
        buffers: Vec<u8>,
        entry: usize,
        metas: [RecvMeta; SLOTS],
        filled: usize,
    ) -> Self {
        Self {
            buffers,
            entry,
            metas,
            filled: filled.min(SLOTS),
            next: 0,
            offset: 0,
        }
    }

    /// Exposes [`Held::holds`] to `crate::formal::quic` and `crate::kani` (D169).
    pub(crate) fn holds_for_kani(&self) -> bool {
        self.holds()
    }

    /// Exposes [`Held::hand_up`] to `crate::formal::quic` and `crate::kani` (D169).
    pub(crate) fn hand_up_for_kani(
        &mut self,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> usize {
        self.hand_up(bufs, metas)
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
    /// `RecvState::poll_socket`), and each layer between makes one call here for each of quinn's.
    /// That limiter counts what each call returns and is consulted between calls, so one call
    /// receives at most once and returns every datagram as an entry.
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || metas.is_empty() {
            return Poll::Ready(Ok(0));
        }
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
mod tests;

#[cfg(test)]
mod boundary_tests {
    use std::io::IoSliceMut;

    use super::{Held, RecvMeta};

    #[test]
    fn hand_up_saturates_extreme_entry_and_offset_without_panicking() {
        let metas = [
            RecvMeta {
                len: usize::MAX,
                stride: 2,
                ..RecvMeta::default()
            },
            RecvMeta {
                len: usize::MAX,
                stride: 2,
                ..RecvMeta::default()
            },
        ];
        let mut held =
            Held::<2>::from_received_for_kani(vec![0xaa, 0xbb, 0xcc, 0xdd], usize::MAX, metas, 2);
        let mut s0 = [0u8; 4];
        let mut s1 = [0u8; 4];
        let mut s2 = [0u8; 4];
        let mut bufs = [
            IoSliceMut::new(&mut s0),
            IoSliceMut::new(&mut s1),
            IoSliceMut::new(&mut s2),
        ];
        let mut out_metas = [RecvMeta::default(); 3];
        assert_eq!(held.hand_up(&mut bufs, &mut out_metas), 3);
        assert_eq!(&s0[..out_metas[0].len], &[0xaa, 0xbb]);
        assert_eq!(&s1[..out_metas[1].len], &[0xcc, 0xdd]);
        assert_eq!(out_metas[2].len, 0);
        assert!(!held.holds());

        let mut held = Held::<1>::from_received_for_kani(vec![0x11, 0x22], 2, [metas[0]], 1);
        held.offset = usize::MAX;
        let mut s = [0u8; 4];
        let mut bufs = [IoSliceMut::new(&mut s)];
        let mut out_metas = [RecvMeta::default()];
        assert_eq!(held.hand_up(&mut bufs, &mut out_metas), 1);
        assert_eq!(out_metas[0].len, 0);
        assert!(!held.holds());
    }
}
