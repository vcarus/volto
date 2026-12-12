//! The receiver's side: the recent sources, the repairs that may complete their blocks, and the
//! recovery of what is missing.

use super::code::{cauchy_inverse, coefficient, length_field};
use super::gf::add_mul;
use super::{MAX_DATAGRAM, MAX_K, MAX_SYMBOL, SEQ_MASK, add, distance, is_after};

/// The sources kept, by sequence number: four blocks of the largest size, so a block's repairs
/// still find its sources while the next block arrives. A power of two that fits a byte, so it
/// divides the sequence space and the low byte of a sequence number picks its slot. At most 128
/// symbols of `MAX_SYMBOL` bytes, about 188 KiB.
const RING: u8 = 128;

/// The repair symbols kept over all blocks: as many as the ring, about 188 KiB more. A block keeps
/// fewer than its k before it decodes, and the ring spans four blocks of the largest k.
const HELD: usize = 128;

/// A block as its repairs name it. The symbol length is part of the name, so repairs that disagree
/// on it never meet in one decoding.
#[derive(Clone, Copy, Default, PartialEq)]
struct Block {
    first: u32,
    k: u8,
    len: usize,
}

impl Block {
    /// The block's sequence numbers, each with its column in the code.
    fn members(self) -> impl Iterator<Item = (u8, u32)> {
        (0..self.k).map(move |i| (i, add(self.first, u32::from(i))))
    }
}

/// A slot of the ring.
#[derive(Default)]
struct Slot {
    seq: u32,
    /// The source's symbol without padding, its length field then the datagram; empty when the
    /// slot holds nothing.
    symbol: Vec<u8>,
}

/// The newest sequence number and the sources at most `RING - 1` before it.
struct Ring {
    newest: Option<u32>,
    slots: Vec<Slot>,
}

impl Ring {
    /// Whether `seq` is at most `RING - 1` before the newest sequence number.
    fn covers(&self, seq: u32) -> bool {
        self.newest
            .is_some_and(|newest| distance(seq, newest) < u32::from(RING))
    }

    /// Makes `seq` the newest if it is after the newest; the sources it passes leave the ring.
    fn advance(&mut self, seq: u32) {
        if self.newest.is_none_or(|newest| is_after(seq, newest)) {
            self.newest = Some(seq);
        }
    }

    fn slot(&mut self, seq: u32) -> &mut Slot {
        &mut self.slots[index(seq)]
    }

    /// The symbol of source `seq`, if the ring holds it.
    fn get(&self, seq: u32) -> Option<&[u8]> {
        let slot = &self.slots[index(seq)];
        (self.covers(seq) && slot.seq == seq && !slot.symbol.is_empty())
            .then_some(slot.symbol.as_slice())
    }
}

/// The slot of `seq` in the ring.
fn index(seq: u32) -> usize {
    usize::from(seq.to_le_bytes()[0] % RING)
}

/// A slot for a repair; its symbol is empty when the slot is free.
#[derive(Default)]
struct Held {
    block: Block,
    index: u8,
    symbol: Vec<u8>,
}

impl Held {
    fn of(&self, block: Block) -> bool {
        !self.symbol.is_empty() && self.block == block
    }
}

/// The receiver of one protected flow.
///
/// It holds at most `RING` sources and `HELD` repairs, each at most `MAX_SYMBOL` bytes. Input is
/// ignored, with no allocation beyond that, when it is malformed: a sequence number outside the
/// sequence space, a datagram of 0 or more than `MAX_DATAGRAM` bytes, k of 0 or more than `MAX_K`,
/// a repair index of `MAX_K` or more, a symbol shorter than 3 bytes or longer than `MAX_SYMBOL`, a
/// source or a repair that is already held, a repair for a complete block or for one that has left
/// the ring. A recovered datagram is handed out once, and only if its length field is at least 1
/// and fits its symbol; a source already held is never recovered. Garbage that passes these checks
/// recovers garbage datagrams; the layer above authenticates what it is handed.
pub struct Decoder {
    ring: Ring,
    held: Vec<Held>,
    /// The sequence numbers the last call recovered, in the ring.
    recovered: Vec<u32>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            ring: Ring {
                newest: None,
                slots: (0..RING).map(|_| Slot::default()).collect(),
            },
            held: (0..HELD).map(|_| Held::default()).collect(),
            recovered: Vec::with_capacity(usize::from(RING)),
        }
    }
}

impl Decoder {
    /// Takes source `seq`, which the caller hands up itself, and returns the datagrams it let the
    /// decoder recover, each with its sequence number.
    pub fn source(&mut self, seq: u32, datagram: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
        self.recovered.clear();
        if seq <= SEQ_MASK && (1..=MAX_DATAGRAM).contains(&datagram.len()) {
            self.ring.advance(seq);
            if self.ring.covers(seq) && self.ring.get(seq).is_none() {
                let slot = self.ring.slot(seq);
                slot.seq = seq;
                store(&mut slot.symbol, &[&length_field(datagram.len()), datagram]);
                for h in 0..HELD {
                    let held = &self.held[h];
                    let block = held.block;
                    if !held.symbol.is_empty()
                        && self.ring.covers(block.first)
                        && distance(block.first, seq) < u32::from(block.k)
                    {
                        self.decode(block);
                    }
                }
            }
        }
        self.recovered()
    }

    /// Takes repair `index` of the block of `k` sources from `first`, and returns the datagrams it
    /// let the decoder recover, each with its sequence number.
    pub fn repair(
        &mut self,
        first: u32,
        k: u8,
        index: u8,
        symbol: &[u8],
    ) -> impl Iterator<Item = (u32, &[u8])> {
        self.recovered.clear();
        let block = Block {
            first,
            k,
            len: symbol.len(),
        };
        if first <= SEQ_MASK
            && (1..=MAX_K).contains(&usize::from(k))
            && usize::from(index) < MAX_K
            && (3..=MAX_SYMBOL).contains(&symbol.len())
        {
            self.ring.advance(add(first, u32::from(k - 1)));
            let fresh = self.ring.covers(first)
                && block.members().any(|(_, seq)| self.ring.get(seq).is_none())
                && !self.held.iter().any(|h| h.of(block) && h.index == index);
            if fresh {
                let h = self.free_slot();
                let held = &mut self.held[h];
                (held.block, held.index) = (block, index);
                store(&mut held.symbol, &[symbol]);
                self.decode(block);
            }
        }
        self.recovered()
    }

    /// A free slot for a repair: an empty one, or one whose block left the ring, or else the one
    /// of the oldest block.
    fn free_slot(&self) -> usize {
        let newest = self.ring.newest.unwrap_or_default();
        (0..HELD)
            .max_by_key(|&h| {
                let held = &self.held[h];
                let first = held.block.first;
                if held.symbol.is_empty() || !self.ring.covers(first) {
                    u32::MAX
                } else {
                    distance(first, newest)
                }
            })
            .unwrap_or_default()
    }

    /// Recovers the missing sources of `block` if it holds enough repairs, which it then drops.
    fn decode(&mut self, block: Block) {
        let mut lost = [0; MAX_K];
        let mut lost_count = 0;
        for (i, seq) in block.members() {
            match self.ring.get(seq) {
                None => {
                    lost[lost_count] = i;
                    lost_count += 1;
                }
                Some(symbol) if symbol.len() > block.len => return self.release(block),
                Some(_) => {}
            }
        }
        if lost_count == 0 {
            return self.release(block);
        }
        let mut rows = [0; MAX_K];
        let mut indices = [0; MAX_K];
        let mut row_count = 0;
        for (h, held) in self.held.iter().enumerate() {
            if row_count < lost_count && held.of(block) {
                rows[row_count] = h;
                indices[row_count] = held.index;
                row_count += 1;
            }
        }
        if row_count < lost_count {
            return;
        }
        let (rows, indices, lost) = (
            &rows[..row_count],
            &indices[..row_count],
            &lost[..lost_count],
        );

        // Each repair becomes the sum of the lost sources' terms alone.
        for (&h, &index) in rows.iter().zip(indices) {
            let repair = &mut self.held[h].symbol;
            for (i, seq) in block.members() {
                if let Some(source) = self.ring.get(seq) {
                    add_mul(&mut repair[..source.len()], coefficient(index, i), source);
                }
            }
        }
        let inverse = cauchy_inverse(indices, lost);
        for (v, &i) in lost.iter().enumerate() {
            let seq = add(block.first, u32::from(i));
            let slot = self.ring.slot(seq);
            slot.seq = seq;
            slot.symbol.clear();
            slot.symbol.reserve_exact(block.len);
            slot.symbol.resize(block.len, 0);
            for (u, &h) in rows.iter().enumerate() {
                add_mul(&mut slot.symbol, inverse[v][u], &self.held[h].symbol);
            }
            let len = usize::from(u16::from_be_bytes([slot.symbol[0], slot.symbol[1]]));
            if (1..=block.len - 2).contains(&len) {
                slot.symbol.truncate(2 + len);
                self.recovered.push(seq);
            } else {
                slot.symbol.clear();
            }
        }
        self.release(block);
    }

    /// Frees the repairs of `block`.
    fn release(&mut self, block: Block) {
        for held in self.held.iter_mut().filter(|h| h.of(block)) {
            held.symbol.clear();
        }
    }

    /// The datagrams the last call recovered, each with its sequence number.
    fn recovered(&self) -> impl Iterator<Item = (u32, &[u8])> {
        self.recovered
            .iter()
            .filter_map(|&seq| Some((seq, self.ring.get(seq)?.get(2..)?)))
    }
}

/// Replaces `buf` with the concatenation of `parts`, growing its capacity only to what it holds.
fn store(buf: &mut Vec<u8>, parts: &[&[u8]]) {
    buf.clear();
    buf.reserve_exact(parts.iter().map(|part| part.len()).sum());
    for part in parts {
        buf.extend_from_slice(part);
    }
}

#[cfg(test)]
mod tests;
