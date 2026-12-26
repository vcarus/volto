//! The receiver's linear system (RFC 8681 section 6.2): the recent sources, the equations the
//! repairs give over the missing ones, and the recovery of a missing source as soon as the
//! equations determine it.

use super::code::{coefficients, key, pad, write_symbol};
#[cfg(test)]
use super::gf::mul;
use super::gf::{add_mul, inverse, scale_in_place};
use super::{
    MAX_BURST, MAX_DATAGRAM, MAX_SYMBOL, MAX_WINDOW, SEQ_MASK, add, distance, is_after, sub,
};

/// The sources kept, by sequence number: twice the largest encoding window, so a window still finds
/// its sources while the next burst arrives. RFC 8681 appendix C.1 asks the same of a receiver,
/// "ls_max_size >= dw_max_size". A power of two below 256, so it divides the sequence space and the
/// low byte of a sequence number picks its slot. At most 128 symbols of `MAX_SYMBOL` bytes, about
/// 188 KiB.
const RING: usize = 128;

/// A slot of the ring.
#[derive(Default)]
struct Slot {
    seq: u32,
    /// The source's symbol without padding, its length field then the datagram; empty when the
    /// slot holds nothing.
    symbol: Vec<u8>,
}

/// One equation over the missing sources of the ring: the sum of `coefficients[slot]` times the
/// symbol of the source in each slot, padded with zeros, is `symbol`.
///
/// The held equations are kept reduced: each has a pivot slot whose coefficient is 1 in it and 0
/// in every other, and names no slot whose source is known or has left the ring.
struct Equation {
    pivot: usize,
    coefficients: [u8; RING],
    symbol: Vec<u8>,
}

impl Equation {
    /// Adds `factor` times `symbol` to this equation's symbol, the shorter padded with zeros.
    fn add_symbol(&mut self, factor: u8, symbol: &[u8]) {
        pad(&mut self.symbol, symbol.len());
        add_mul(&mut self.symbol[..symbol.len()], factor, symbol);
    }

    /// Whether this equation names one slot alone, and so determines its source.
    fn solved(&self) -> bool {
        self.coefficients
            .iter()
            .filter(|&&c| c != 0)
            .nth(1)
            .is_none()
    }
}

/// The receiver of one protected flow.
///
/// It holds at most `RING` sources and `RING` equations of at most `MAX_SYMBOL` bytes each. A held
/// equation has a pivot of its own among the missing sources, and an equation that names no other
/// is solved at once, so fewer than `RING` are held between calls.
///
/// Input is ignored, with no allocation beyond that, when it is malformed: a sequence number
/// outside the sequence space, a datagram of 0 or more than `MAX_DATAGRAM` bytes, a window of 0 or
/// more than `MAX_WINDOW` sources, a repair index of `MAX_BURST` or more, a symbol shorter than 3
/// bytes or longer than `MAX_SYMBOL`. A repair index may be at or past the window's size, since a
/// burst alone in its window, or one after which the flow went quiet, can send more repairs than
/// the window has sources. A repair whose window is not wholly within the ring, or holds no missing
/// source, is dropped before any arithmetic.
///
/// A recovered datagram is handed out once, and only if its length field is at least 1, fits its
/// symbol, and every byte after the datagram is zero. A symbol that fails this was not made from
/// the sources the equations name, and every held equation may rest on the same input, so all are
/// dropped. That bounds the work garbage costs; it is no security check, since the layer above
/// authenticates what it is handed.
///
/// A call's work grows with the equations held and the length of their symbols: a repair is
/// reduced against every held equation, and a source that moves the ring past held equations
/// drops them and pivots each other over the rest. Measured in release on the development host
/// (`fec::tests::decode_cost` and `fec::tests::decode_worst_case`): about 20 us per repair at
/// R = 32 with full windows and 27 percent of the sources missing; under garbage repairs of 1502
/// bytes over windows of missing sources, a median call of 44 to 125 us. The largest call is the
/// source that moves the ring past every held equation when the windows cross the ring's end, so
/// that the oldest sources are not pivots: about 750 us at the median and 1.1 ms at the largest,
/// after 64 repairs over two windows of 64 that meet in one source.
pub struct Decoder {
    newest: Option<u32>,
    slots: Vec<Slot>,
    /// The equations, the `held` first; the rest keep their buffers for reuse.
    equations: Vec<Equation>,
    held: usize,
    /// The sequence numbers the last call recovered, in the ring.
    recovered: Vec<u32>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            newest: None,
            slots: (0..RING).map(|_| Slot::default()).collect(),
            equations: (0..RING)
                .map(|_| Equation {
                    pivot: 0,
                    coefficients: [0; RING],
                    symbol: Vec::new(),
                })
                .collect(),
            held: 0,
            recovered: Vec::with_capacity(RING),
        }
    }
}

impl Decoder {
    /// The bytes of room in the ring's source symbols, then in the equations' symbols, for the test
    /// that weighs a flow.
    pub(crate) fn symbol_room(&self) -> (usize, usize) {
        (
            self.slots.iter().map(|slot| slot.symbol.capacity()).sum(),
            self.equations.iter().map(|e| e.symbol.capacity()).sum(),
        )
    }

    /// Clears the ring, held equations, and recovered list while preserving every buffer's
    /// capacity, used when wire framing resumes after dormancy.
    pub(crate) fn reset(&mut self) {
        self.newest = None;
        self.held = 0;
        self.recovered.clear();
        for slot in &mut self.slots {
            slot.symbol.clear();
        }
    }

    /// Takes source `seq`, which the caller hands up itself, and returns the datagrams it let the
    /// decoder recover, each with its sequence number, oldest first.
    pub fn source(&mut self, seq: u32, datagram: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
        self.recovered.clear();
        if seq <= SEQ_MASK && (1..=MAX_DATAGRAM).contains(&datagram.len()) {
            self.advance(seq);
            if self.covers(seq) && self.get(seq).is_none() {
                let held = &mut self.slots[slot(seq)];
                held.seq = seq;
                write_symbol(&mut held.symbol, datagram);
                self.substitute(slot(seq));
            }
            self.solve();
        }
        self.recovered()
    }

    /// Takes repair `index` of the encoding window of `size` sources from `first`, and returns the
    /// datagrams it let the decoder recover, each with its sequence number, oldest first.
    pub fn repair(
        &mut self,
        first: u32,
        size: u8,
        index: u8,
        symbol: &[u8],
    ) -> impl Iterator<Item = (u32, &[u8])> {
        self.repair_with(first, size, index, symbol.len(), |dst| {
            dst.copy_from_slice(symbol);
        })
    }

    /// Takes repair `index` of the encoding window of `size` sources from `first` with a symbol of
    /// `symbol_len` bytes, invoking `fill` once directly into the equation buffer only when the
    /// window is in range and has at least one missing source.
    pub(crate) fn repair_with(
        &mut self,
        first: u32,
        size: u8,
        index: u8,
        symbol_len: usize,
        fill: impl FnOnce(&mut [u8]),
    ) -> impl Iterator<Item = (u32, &[u8])> {
        self.recovered.clear();
        let size = usize::from(size);
        if first <= SEQ_MASK
            && (1..=MAX_WINDOW).contains(&size)
            && usize::from(index) < MAX_BURST
            && (3..=MAX_SYMBOL).contains(&symbol_len)
        {
            let window = || (0..size).map(|i| add(first, u32::try_from(i).expect("below 64")));
            let last = add(first, u32::try_from(size - 1).expect("below 64"));
            self.advance(last);
            if self.covers(first) && window().any(|seq| self.get(seq).is_none()) {
                self.equation(window(), key(last, index), symbol_len, fill);
            }
            self.solve();
        }
        self.recovered()
    }

    /// Adds the equation of a repair over `window` under `key`, filling its `symbol_len`-byte
    /// buffer in place and taking the known sources out, unless it reduces to nothing against the
    /// held ones.
    fn equation(
        &mut self,
        window: impl ExactSizeIterator<Item = u32>,
        key: u16,
        symbol_len: usize,
        fill: impl FnOnce(&mut [u8]),
    ) {
        let mut drawn = [0; MAX_WINDOW];
        let drawn = &mut drawn[..window.len()];
        coefficients(key, drawn);
        let e = self.held;
        let equation = &mut self.equations[e];
        equation.coefficients = [0; RING];
        equation.symbol.clear();
        equation.symbol.reserve_exact(symbol_len);
        equation.symbol.resize(symbol_len, 0);
        fill(&mut equation.symbol);
        for (seq, &c) in window.zip(drawn.iter()) {
            match get(&self.slots, seq) {
                Some(source) => equation.add_symbol(c, source),
                None => equation.coefficients[slot(seq)] = c,
            }
        }
        for held in 0..self.held {
            let factor = self.equations[e].coefficients[self.equations[held].pivot];
            if factor != 0 {
                combine(&mut self.equations, e, factor, held);
            }
        }
        if let Some(pivot) = self.equations[e].coefficients.iter().position(|&c| c != 0) {
            self.held += 1;
            self.pivot(e, pivot);
        }
    }

    /// Takes the newly known source in `slot` out of every held equation. An equation whose pivot
    /// it was takes another, or goes if it names nothing more.
    fn substitute(&mut self, slot: usize) {
        let source = &self.slots[slot].symbol;
        let mut orphan = None;
        for (e, equation) in self.equations[..self.held].iter_mut().enumerate() {
            let c = std::mem::take(&mut equation.coefficients[slot]);
            if c != 0 {
                equation.add_symbol(c, source);
                if equation.pivot == slot {
                    orphan = Some(e);
                }
            }
        }
        if let Some(e) = orphan {
            match self.equations[e].coefficients.iter().position(|&c| c != 0) {
                Some(pivot) => self.pivot(e, pivot),
                None => self.remove(e),
            }
        }
    }

    /// Lets the missing source in `slot` go from the system: the held equations keep what they say
    /// about the other sources, and the one equation that still names it goes.
    fn expire(&mut self, slot: usize) {
        if let Some(e) = (0..self.held).find(|&e| self.equations[e].coefficients[slot] != 0) {
            if self.equations[e].pivot != slot
                && self.equations[(e + 1)..self.held]
                    .iter()
                    .any(|other| other.coefficients[slot] != 0)
            {
                self.pivot(e, slot);
            }
            self.remove(e);
        }
    }

    /// Makes `pivot` the pivot of held equation `e`: scales it to a coefficient of 1 there, and
    /// takes that slot out of every other held equation.
    fn pivot(&mut self, e: usize, pivot: usize) {
        let equation = &mut self.equations[e];
        let scale = inverse(equation.coefficients[pivot]);
        if scale != 1 {
            scale_in_place(&mut equation.coefficients, scale);
            scale_in_place(&mut equation.symbol, scale);
        }
        equation.pivot = pivot;
        for other in (0..self.held).filter(|&other| other != e) {
            let factor = self.equations[other].coefficients[pivot];
            if factor != 0 {
                combine(&mut self.equations, other, factor, e);
            }
        }
    }

    /// Recovers the source of every held equation that names one slot alone, and puts what the
    /// call recovered oldest first.
    fn solve(&mut self) {
        let mut e = 0;
        while e < self.held {
            let equation = &self.equations[e];
            if !equation.solved() {
                e += 1;
                continue;
            }
            let symbol = &equation.symbol;
            let len = usize::from(u16::from_be_bytes([symbol[0], symbol[1]]));
            let padded = symbol.get(2 + len..).filter(|_| len > 0);
            if !padded.is_some_and(|padding| padding.iter().all(|&b| b == 0)) {
                self.held = 0;
                break;
            }
            let seq = self.seq_of(equation.pivot);
            let target = &mut self.slots[equation.pivot];
            target.seq = seq;
            write_symbol(&mut target.symbol, &symbol[2..2 + len]);
            self.recovered.push(seq);
            self.remove(e);
        }
        debug_assert!(self.held < RING);
        let newest = self.newest.unwrap_or_default();
        self.recovered
            .sort_unstable_by_key(|&seq| std::cmp::Reverse(distance(seq, newest)));
    }

    /// Drops held equation `e`, keeping its buffer.
    fn remove(&mut self, e: usize) {
        self.held -= 1;
        self.equations.swap(e, self.held);
    }

    /// Makes `seq` the newest if it is after the newest; the sources it passes leave the ring.
    fn advance(&mut self, seq: u32) {
        let Some(newest) = self.newest.filter(|&newest| is_after(seq, newest)) else {
            self.newest = self.newest.or(Some(seq));
            return;
        };
        let passed = usize::try_from(distance(newest, seq)).map_or(RING, |n| n.min(RING));
        if passed == RING {
            self.held = 0;
            for slot in &mut self.slots {
                slot.symbol.clear();
            }
            self.newest = Some(seq);
            return;
        }
        for n in 1..=passed {
            // The slot of `newest + n` held `newest + n - RING`, which leaves.
            let slot = slot(add(newest, u32::try_from(n).expect("at most RING")));
            self.expire(slot);
            self.slots[slot].symbol.clear();
        }
        self.newest = Some(seq);
    }

    /// Whether `seq` is at most `RING - 1` before the newest sequence number.
    fn covers(&self, seq: u32) -> bool {
        self.newest.is_some_and(|newest| {
            usize::try_from(distance(seq, newest)).is_ok_and(|behind| behind < RING)
        })
    }

    /// The symbol of source `seq`, if the ring holds it.
    fn get(&self, seq: u32) -> Option<&[u8]> {
        get(&self.slots, seq)
    }

    /// The sequence number in the ring whose slot is `slot`.
    fn seq_of(&self, slot: usize) -> u32 {
        let newest = self.newest.unwrap_or_default();
        let behind = (self::slot(newest) + RING - slot) % RING;
        sub(newest, u32::try_from(behind).expect("below RING"))
    }

    /// Asserts all structural invariants of the reduced row-echelon linear system and ring (D169).
    #[cfg(test)]
    pub(crate) fn assert_invariants(&self) {
        assert!(self.held < RING, "held equations must stay below RING");
        if self.newest.is_none() {
            assert_eq!(self.held, 0, "empty decoder holds no equations");
            return;
        }
        let mut seen_pivots = [false; RING];
        for e in 0..self.held {
            let eq = &self.equations[e];
            assert!(eq.pivot < RING, "pivot must lie in ring");
            assert!(
                !seen_pivots[eq.pivot],
                "held equations must have unique pivots"
            );
            seen_pivots[eq.pivot] = true;
            assert_eq!(
                eq.coefficients[eq.pivot], 1,
                "pivot coefficient must be normalized to 1"
            );
            assert!(
                !eq.solved(),
                "no solved equation may remain held after solve()"
            );
            for (other, other_eq) in self.equations[..self.held].iter().enumerate() {
                if other != e {
                    assert_eq!(
                        other_eq.coefficients[eq.pivot], 0,
                        "pivot column must be zero in all other held equations"
                    );
                }
            }
            for (s, &c) in eq.coefficients.iter().enumerate() {
                if c != 0 {
                    let seq = self.seq_of(s);
                    assert!(
                        self.get(seq).is_none(),
                        "held equation must not name a known source slot"
                    );
                }
            }
        }
    }

    /// Returns the number of currently held equations and whether `seq` is known, for tests.
    #[cfg(test)]
    pub(crate) fn held_count(&self) -> usize {
        self.held
    }

    /// Whether source `seq` is currently held in the ring, for tests.
    #[cfg(test)]
    pub(crate) fn has_source(&self, seq: u32) -> bool {
        self.get(seq).is_some()
    }

    /// The datagrams the last call recovered, each with its sequence number.
    fn recovered(&self) -> impl Iterator<Item = (u32, &[u8])> {
        self.recovered
            .iter()
            .filter_map(|&seq| Some((seq, self.get(seq)?.get(2..)?)))
    }
}

/// The ring size, exposed for Kani ring-bijection proofs (D169).
#[cfg(kani)]
pub(crate) const RING_LEN: usize = RING;

/// Whether `seq` is covered by a ring whose newest sequence number is `newest`, for Kani proofs.
#[cfg(kani)]
pub(crate) fn ring_covers(newest: u32, seq: u32) -> bool {
    usize::try_from(distance(seq, newest)).is_ok_and(|behind| behind < RING)
}

/// The ring slot of `seq`, for Kani proofs.
#[cfg(kani)]
pub(crate) fn ring_slot(seq: u32) -> usize {
    slot(seq)
}

/// The sequence number mapped to `slot` in a ring whose newest sequence number is `newest`, for
/// Kani proofs.
#[cfg(kani)]
pub(crate) fn ring_seq_of(newest: u32, slot: usize) -> u32 {
    let behind = (self::slot(newest) + RING - slot) % RING;
    sub(newest, u32::try_from(behind).expect("below RING"))
}

/// The slot of `seq` in the ring.
fn slot(seq: u32) -> usize {
    usize::from(seq.to_le_bytes()[0]) % RING
}

/// The symbol of source `seq` in `slots`, if they hold it.
fn get(slots: &[Slot], seq: u32) -> Option<&[u8]> {
    let slot = &slots[slot(seq)];
    (slot.seq == seq && !slot.symbol.is_empty()).then_some(slot.symbol.as_slice())
}

/// Adds `factor` times equation `from` to equation `to`, which is another.
fn combine(equations: &mut [Equation], to: usize, factor: u8, from: usize) {
    let (to, from) = if to < from {
        let (head, tail) = equations.split_at_mut(from);
        (&mut head[to], &tail[0])
    } else {
        let (head, tail) = equations.split_at_mut(to);
        (&mut tail[0], &head[from])
    };
    add_mul(&mut to.coefficients, factor, &from.coefficients);
    to.add_symbol(factor, &from.symbol);
}

#[cfg(test)]
mod tests;
