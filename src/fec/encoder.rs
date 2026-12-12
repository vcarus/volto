//! The sender's block.

use super::code::{coefficient, fold};
use super::{MAX_DATAGRAM, MAX_K};

/// The open block of a sender: one accumulator per planned repair.
///
/// Each source is folded into every accumulator as it is pushed, so a block costs `MAX_K` buffers
/// of at most `MAX_SYMBOL` bytes, about 47 KiB, whatever its sources.
pub(crate) struct Encoder {
    /// The repairs the open block plans if it fills, 0..=32; 0 until a block is opened.
    repairs: u8,
    /// The sources pushed into the open block.
    sources: u8,
    /// Repair j's symbol so far, as long as the block's longest symbol; rows past `repairs` are
    /// stale, and a block's first push empties the rows it uses.
    rows: Vec<Vec<u8>>,
}

/// One repair of a closed block.
pub(crate) struct Repair<'a> {
    /// The sources of the block.
    pub(crate) k: u8,
    /// The repair's row of the code, below `k`.
    pub(crate) index: u8,
    /// The repair symbol, as long as the block's longest datagram plus 2.
    pub(crate) symbol: &'a [u8],
}

impl Default for Encoder {
    fn default() -> Self {
        Self {
            repairs: 0,
            sources: 0,
            rows: vec![Vec::new(); MAX_K],
        }
    }
}

impl Encoder {
    /// Opens a block that plans `repairs` repairs, 1 to 32, when full; the open block holds no
    /// source.
    pub(crate) fn open(&mut self, repairs: u8) {
        assert!(self.sources == 0 && (1..=MAX_K).contains(&usize::from(repairs)));
        self.repairs = repairs;
    }

    /// The sources the open block holds.
    #[cfg(test)]
    pub(crate) fn sources(&self) -> u8 {
        self.sources
    }

    /// Whether the open block holds `MAX_K` sources and has to be closed before the next push.
    pub(crate) fn is_full(&self) -> bool {
        usize::from(self.sources) == MAX_K
    }

    /// Adds `datagram`, of 1 to `MAX_DATAGRAM` bytes, to the open block, which is not full.
    pub(crate) fn push(&mut self, datagram: &[u8]) {
        assert!(!self.is_full() && (1..=MAX_DATAGRAM).contains(&datagram.len()));
        let len = datagram.len() + 2;
        for (j, row) in (0..self.repairs).zip(&mut self.rows) {
            if self.sources == 0 {
                row.clear();
            }
            if row.len() < len {
                row.resize(len, 0);
            }
            fold(&mut row[..len], coefficient(j, self.sources), datagram);
        }
        self.sources += 1;
    }

    /// Closes the open block; the next is opened by [`Encoder::open`].
    ///
    /// A block of k sources yields `ceil(repairs * k / 32)` repairs, which is at most k.
    pub(crate) fn close(&mut self) -> impl Iterator<Item = Repair<'_>> {
        let k = std::mem::take(&mut self.sources);
        let count =
            (usize::from(std::mem::take(&mut self.repairs)) * usize::from(k)).div_ceil(MAX_K);
        (0..)
            .zip(&self.rows[..count])
            .map(move |(index, row)| Repair {
                k,
                index,
                symbol: row,
            })
    }
}
