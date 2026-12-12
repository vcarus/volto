//! The datagrams a layer hands up outside the buffers they arrived in.

use std::collections::VecDeque;
use std::io::IoSliceMut;

use crate::quicapi::udp::RecvMeta;

/// The most recovered datagrams the queue holds. At the bound the oldest is dropped: it is only
/// redundancy, and QUIC retransmits what it carried. 128 datagrams of at most 1500 bytes, about
/// 188 KiB, as many as a decoder's ring holds.
pub(super) const RECOVERED: usize = 128;

/// Datagrams waiting for a receive slot, one per slot.
///
/// Those that arrived and did not fit the shape of their buffer are never dropped. They are at
/// most as many as one call's buffers held, because the layer polls its inner socket only when the
/// queue is empty, and they go first.
#[derive(Default)]
pub(super) struct Queue {
    arrived: VecDeque<Queued>,
    recovered: VecDeque<Queued>,
}

struct Queued {
    meta: RecvMeta,
    bytes: Vec<u8>,
}

impl Queue {
    pub(super) fn is_empty(&self) -> bool {
        self.arrived.is_empty() && self.recovered.is_empty()
    }

    /// Queues `bytes`, which arrived as `meta` says.
    pub(super) fn arrived(&mut self, meta: &RecvMeta, bytes: &[u8]) {
        self.arrived.push_back(queued(*meta, bytes));
    }

    /// Queues `bytes`, recovered as from `meta`'s address, dropping the oldest at the bound.
    pub(super) fn recovered(&mut self, meta: RecvMeta, bytes: &[u8]) {
        if self.recovered.len() == RECOVERED {
            self.recovered.pop_front();
        }
        self.recovered.push_back(queued(meta, bytes));
    }

    /// Moves queued datagrams into the free slots and returns how many slots are filled. The
    /// first `count` hold what the socket gave, and those it left empty are free too. A datagram
    /// longer than its slot's buffer is dropped, which a buffer quinn sized for its largest
    /// datagram never makes happen.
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
                let Some(next) = self
                    .arrived
                    .pop_front()
                    .or_else(|| self.recovered.pop_front())
                else {
                    return filled;
                };
                if let Some(room) = buf.get_mut(..next.bytes.len()) {
                    room.copy_from_slice(&next.bytes);
                    break next.meta;
                }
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

fn queued(mut meta: RecvMeta, bytes: &[u8]) -> Queued {
    meta.len = bytes.len();
    meta.stride = bytes.len();
    Queued {
        meta,
        bytes: bytes.to_vec(),
    }
}
