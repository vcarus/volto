//! Forward error correction for the datagrams of a protected flow: the state machines alone, with
//! no socket, timer or clock.
//!
//! The code is the sliding window random linear code of RFC 8681 over GF(2^8) ([`code`], over the
//! field in [`gf`]), whose coefficients come from TinyMT32 of RFC 8682 ([`tinymt`]). The sender
//! numbers each source datagram and groups consecutive sources into bursts of at most `MAX_BURST`.
//! When a burst closes it sends repairs, each a combination of the recent sources of the flow: the
//! burst's own, and the sources before it up to `MAX_WINDOW` and up to an age the caller gives
//! ([`encoder::Encoder`]). So a source lost in one burst can also be recovered by the repairs of a
//! later burst. A burst of k sources sends `ceil(R * k / 32)` repairs for the R the receiver asked.
//! A burst whose window holds only its own sources sends need(k, R) instead, the count a block of k
//! sources needs at the loss that R stands for ([`rule`]). After a close whose window reaches back,
//! a flow that sends nothing for the age sends up to two more repairs over that window
//! ([`encoder::Encoder::close`]). A burst sends at most R repairs in all. The receiver keeps a
//! linear system over the sources it misses and recovers each as soon as the system determines it
//! ([`Decoder`]). The receiver also records which sequence numbers arrived by themselves
//! ([`rule::Fates`]), and [`rule::repairs`] turns those fates into the repairs per full burst the
//! sender should plan.

mod code;
mod decoder;
mod encoder;
mod gf;
mod rule;
#[cfg(test)]
pub(crate) mod tests;
mod tinymt;

#[cfg(kani)]
pub(crate) use code::key as code_key;
pub use decoder::Decoder;
#[cfg(kani)]
pub(crate) use decoder::{RING_LEN, ring_covers, ring_seq_of, ring_slot};
#[cfg(any(test, kani))]
pub(crate) use encoder::QUIET;
#[cfg(kani)]
pub(crate) use encoder::close_counts;
pub(crate) use encoder::{Encoder, Window};

/// Public fuzz-target wrapper around `Encoder` for end-to-end GF(2^8) round-trip differential
/// fuzzing against [`Decoder`].
#[derive(Default)]
pub struct FecEncoder(Encoder);

impl FecEncoder {
    /// Opens a burst that plans `repairs` repairs (`1..=MAX_BURST`) when full.
    pub fn open(&mut self, repairs: u8) {
        self.0.open(repairs);
    }

    /// Whether the open burst already holds `MAX_BURST` sources.
    pub fn is_full(&self) -> bool {
        self.0.is_full()
    }

    /// Pushes source `seq` with `datagram` (`1..=MAX_DATAGRAM` bytes) at `now`.
    pub fn push(&mut self, seq: u32, datagram: &[u8], now: std::time::Instant) {
        self.0.push(seq, datagram, now);
    }

    /// Closes the open burst at `now` with window `age` and collects its repair tuples
    /// `(first, size, index, symbol)`, optionally including quiet-window repairs.
    pub fn close_and_collect(
        &mut self,
        now: std::time::Instant,
        age: std::time::Duration,
        include_quiet: bool,
    ) -> Vec<(u32, u8, u8, Vec<u8>)> {
        let (close, quiet) = self.0.close(now, age);
        let mut out: Vec<(u32, u8, u8, Vec<u8>)> = self
            .0
            .repairs(&close)
            .map(|r| (r.first, r.size, r.index, r.symbol.to_vec()))
            .collect();
        if include_quiet && let Some(quiet) = quiet {
            out.extend(
                self.0
                    .repairs(&quiet)
                    .map(|r| (r.first, r.size, r.index, r.symbol.to_vec())),
            );
        }
        out
    }
}
#[cfg(kani)]
pub(crate) use gf::{
    add_mul as gf_add_mul, inverse as gf_inverse, mul as gf_mul, mul_into as gf_mul_into,
    scale_in_place as gf_scale_in_place,
};
pub(crate) use rule::{Fates, MAX_AGE, MOST, REPAIRS_PER_RECOVERY, repairs};
#[cfg(kani)]
pub(crate) use rule::{PendingWindow, need as rule_need};
#[cfg(kani)]
pub(crate) use tinymt::TinyMt32;

/// The width of a sequence number. The wire trailer packs a type bit, an 11-bit flow number, the
/// sequence number and, for a repair, the window's size - 1 (6 bits) and the repair's index in
/// its burst (5 bits) into 48 bits.
pub(crate) const SEQ_BITS: u32 = 25;

/// The largest sequence number; sequence numbers wrap to 0 after it.
pub(crate) const SEQ_MASK: u32 = (1 << SEQ_BITS) - 1;

/// The most sources in a burst, and so the most repairs a burst sends.
pub(crate) const MAX_BURST: usize = 32;

/// The most sources in an encoding window: RFC 8681's ew_max_size (section 3.3).
pub(crate) const MAX_WINDOW: usize = 64;

/// The longest datagram, above any path MTU the flow is carried on.
pub(crate) const MAX_DATAGRAM: usize = 1500;

/// The longest symbol: the longest datagram and its length field.
const MAX_SYMBOL: usize = MAX_DATAGRAM + 2;

/// `seq` plus `n`, modulo the sequence space.
pub(crate) fn add(seq: u32, n: u32) -> u32 {
    seq.wrapping_add(n) & SEQ_MASK
}

/// `seq` minus `n`, modulo the sequence space.
pub(crate) fn sub(seq: u32, n: u32) -> u32 {
    seq.wrapping_sub(n) & SEQ_MASK
}

/// How many sequence numbers `later` is past `earlier`, modulo the sequence space.
pub(crate) fn distance(earlier: u32, later: u32) -> u32 {
    later.wrapping_sub(earlier) & SEQ_MASK
}

/// Whether `seq` is after `reference`: ahead of it by less than half the sequence space.
pub(crate) fn is_after(seq: u32, reference: u32) -> bool {
    (1..1 << (SEQ_BITS - 1)).contains(&distance(reference, seq))
}
