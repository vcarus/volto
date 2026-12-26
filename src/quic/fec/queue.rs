//! The recovered datagrams a layer hands up outside the buffers of the datagrams that arrived.

use std::collections::VecDeque;
use std::io::IoSliceMut;

use crate::quicapi::udp::RecvMeta;

/// The most recovered datagrams the queue holds. At the bound the oldest is dropped: it is only
/// redundancy, and QUIC retransmits what it carried. 128 datagrams of at most 1500 bytes, about
/// 188 KiB, as many as a decoder's ring holds.
pub(super) const RECOVERED: usize = 128;

/// Recovered datagrams waiting for a receive slot, one per slot, with a bounded pool of reusable
/// payload buffers so steady-state recovery avoids per-packet heap allocations.
#[derive(Default)]
pub(super) struct Queue {
    recovered: VecDeque<Queued>,
    spare: Vec<Vec<u8>>,
}

struct Queued {
    meta: RecvMeta,
    bytes: Vec<u8>,
}

impl Queue {
    pub(super) fn is_empty(&self) -> bool {
        self.recovered.is_empty()
    }

    /// Queues `bytes`, recovered as from `meta`'s address, dropping the oldest at the bound.
    pub(super) fn recovered(&mut self, mut meta: RecvMeta, bytes: &[u8]) {
        let mut buf = if self.recovered.len() == RECOVERED {
            self.recovered
                .pop_front()
                .map(|q| q.bytes)
                .unwrap_or_default()
        } else {
            self.spare.pop().unwrap_or_default()
        };
        buf.clear();
        buf.reserve_exact(bytes.len());
        buf.extend_from_slice(bytes);
        meta.len = bytes.len();
        meta.stride = bytes.len();
        self.recovered.push_back(Queued { meta, bytes: buf });
    }

    /// Returns `buf` to the spare pool when below the [`RECOVERED`] bound.
    fn recycle(&mut self, mut buf: Vec<u8>) {
        if self.spare.len() < RECOVERED {
            buf.clear();
            self.spare.push(buf);
        }
    }

    /// Moves queued datagrams into the free slots and returns how many slots are filled. The
    /// first `count` hold what the socket gave, and those left as entries of no bytes are free too.
    /// A datagram longer than its slot's buffer is dropped, which a buffer quinn sized for its
    /// largest datagram never makes happen.
    pub(super) fn deliver(
        &mut self,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
        count: usize,
    ) -> usize {
        let mut filled = count;
        for (slot, (buf, meta)) in bufs.iter_mut().zip(metas.iter_mut()).enumerate() {
            if slot < count && meta.len > 0 {
                continue;
            }
            let delivered = loop {
                let Some(next) = self.recovered.pop_front() else {
                    return filled;
                };
                if let Some(room) = buf.get_mut(..next.bytes.len()) {
                    room.copy_from_slice(&next.bytes);
                    self.recycle(next.bytes);
                    break next.meta;
                }
                self.recycle(next.bytes);
            };
            *meta = delivered;
            filled = filled.max(slot + 1);
        }
        filled
    }

    /// How many recovered datagrams the queue holds, for the tests.
    #[cfg(test)]
    pub(super) fn recovered_len(&self) -> usize {
        self.recovered.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_recycles_buffers_across_delivery_and_bounds_spare_pool() {
        let mut queue = Queue::default();
        let payload = vec![0xab; 1200];

        queue.recovered(RecvMeta::default(), &payload);
        let first_ptr = queue.recovered[0].bytes.as_ptr();
        let first_cap = queue.recovered[0].bytes.capacity();

        let mut slot = [0u8; 1500];
        let mut bufs = [IoSliceMut::new(&mut slot)];
        let mut metas = [RecvMeta::default()];
        assert_eq!(queue.deliver(&mut bufs, &mut metas, 0), 1);
        assert_eq!(&bufs[0][..metas[0].len], payload.as_slice());
        assert_eq!(queue.spare.len(), 1);

        // Next recovered packet must reuse the recycled allocation without reallocating.
        let smaller = vec![0xcd; 600];
        queue.recovered(RecvMeta::default(), &smaller);
        assert_eq!(queue.spare.len(), 0);
        assert_eq!(queue.recovered[0].bytes.as_ptr(), first_ptr);
        assert_eq!(queue.recovered[0].bytes.capacity(), first_cap);

        // Oversized payload dropped during deliver still recycles its buffer.
        let mut tiny = [0u8; 16];
        let mut tiny_bufs = [IoSliceMut::new(&mut tiny)];
        let mut tiny_metas = [RecvMeta::default()];
        assert_eq!(queue.deliver(&mut tiny_bufs, &mut tiny_metas, 0), 0);
        assert_eq!(queue.spare.len(), 1);
        assert_eq!(queue.spare[0].as_ptr(), first_ptr);

        // Fill past RECOVERED and drain all: spare pool must stay bounded at RECOVERED.
        for i in 0..(RECOVERED + 16) {
            let byte = u8::try_from(i % 251).expect("below 251");
            queue.recovered(RecvMeta::default(), &[byte; 64]);
        }
        assert_eq!(queue.recovered_len(), RECOVERED);
        let mut drain_buf = [0u8; 128];
        while !queue.is_empty() {
            let mut bufs = [IoSliceMut::new(&mut drain_buf)];
            let mut metas = [RecvMeta::default()];
            assert_eq!(queue.deliver(&mut bufs, &mut metas, 0), 1);
        }
        assert_eq!(queue.spare.len(), RECOVERED);
    }
}
