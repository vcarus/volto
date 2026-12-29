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
#[cfg_attr(not(test), derive(Default))]
pub(crate) struct Queue {
    recovered: VecDeque<Queued>,
    spare: Vec<Vec<u8>>,
    #[cfg(test)]
    cap: usize,
}

#[cfg(test)]
impl Default for Queue {
    fn default() -> Self {
        Self {
            recovered: VecDeque::new(),
            spare: Vec::new(),
            cap: RECOVERED,
        }
    }
}

struct Queued {
    meta: RecvMeta,
    bytes: Vec<u8>,
}

impl Queue {
    /// Builds a queue with a smaller capacity bound for exhaustive BFS model checking (D169).
    #[cfg(test)]
    pub(crate) fn with_capacity_for_tests(cap: usize) -> Self {
        assert!(cap > 0, "queue capacity must be positive");
        Self {
            recovered: VecDeque::new(),
            spare: Vec::new(),
            cap,
        }
    }

    fn cap(&self) -> usize {
        #[cfg(test)]
        {
            self.cap
        }
        #[cfg(not(test))]
        {
            RECOVERED
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.recovered.is_empty()
    }

    /// Queues `bytes`, recovered as from `meta`'s address, dropping the oldest at the bound.
    pub(crate) fn recovered(&mut self, mut meta: RecvMeta, bytes: &[u8]) {
        let mut buf = if self.recovered.len() == self.cap() {
            self.recovered
                .pop_front()
                .map(|q| q.bytes)
                .unwrap_or_default()
        } else {
            self.spare.pop().unwrap_or_default()
        };
        buf.clear();
        // Grow geometrically instead of `reserve_exact` so recycled buffers amortize reallocations
        // to O(log N) across escalating recovered datagram sizes.
        buf.reserve(bytes.len());
        buf.extend_from_slice(bytes);
        meta.len = bytes.len();
        meta.stride = bytes.len();
        self.recovered.push_back(Queued { meta, bytes: buf });
    }

    /// Returns `buf` to the spare pool when below the capacity bound.
    fn recycle(&mut self, mut buf: Vec<u8>) {
        if self.spare.len() < self.cap() {
            buf.clear();
            self.spare.push(buf);
        }
    }

    /// Moves queued datagrams into the free slots and returns how many slots are filled. The
    /// first `count` hold what the socket gave, and those left as entries of no bytes are free too.
    /// A datagram longer than its slot's buffer is dropped, which a buffer quinn sized for its
    /// largest datagram never makes happen.
    pub(crate) fn deliver(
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
            filled = filled.max(slot.saturating_add(1));
        }
        filled
    }

    /// How many recovered datagrams the queue holds, for the tests.
    #[cfg(test)]
    pub(crate) fn recovered_len(&self) -> usize {
        self.recovered.len()
    }

    /// How many recycled payload buffers the spare pool holds, for the tests.
    #[cfg(test)]
    pub(crate) fn spare_len(&self) -> usize {
        self.spare.len()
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

    #[test]
    fn queue_grows_recycled_buffers_geometrically_across_escalating_sizes() {
        let mut queue = Queue::default();
        let mut slot = [0u8; 1500];
        let mut prev_cap = 0usize;
        let mut reallocations = 0usize;
        let sizes = [64, 96, 128, 160, 192, 224, 256, 320, 512, 768, 1024, 1400];

        for (step, &size) in sizes.iter().enumerate() {
            let fill = u8::try_from((step + 1) * 17 % 251).expect("below 251");
            let payload = vec![fill; size];
            queue.recovered(RecvMeta::default(), &payload);
            let cap = queue.recovered[0].bytes.capacity();
            assert!(cap >= size);
            if cap > prev_cap {
                reallocations = reallocations.saturating_add(1);
                prev_cap = cap;
            }
            let mut bufs = [IoSliceMut::new(&mut slot)];
            let mut metas = [RecvMeta::default()];
            assert_eq!(queue.deliver(&mut bufs, &mut metas, 0), 1);
            assert_eq!(&bufs[0][..metas[0].len], payload.as_slice());
            assert!(queue.spare_len() <= RECOVERED);
        }
        assert!(
            reallocations < sizes.len(),
            "geometric reserve must avoid reallocating on every size step-up ({reallocations}/{})",
            sizes.len()
        );
    }
}
