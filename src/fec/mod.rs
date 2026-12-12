//! Forward error correction for the datagrams of a protected flow: the state machines alone, with
//! no socket, timer or clock.
//!
//! The sender numbers each source datagram, groups consecutive sources into blocks of at most
//! `MAX_K`, and sends repairs when a block closes ([`encoder::Encoder`]). The receiver recovers
//! missing sources of a block from any k of its k + r symbols ([`Decoder`]). The receiver also
//! records which sequence numbers arrived by themselves ([`rule::Fates`]), and [`rule::repairs`]
//! turns those fates into the repairs per full block the sender should plan. The code is in
//! [`code`], over the field in [`gf`].

mod code;
mod decoder;
mod encoder;
mod gf;
mod rule;
#[cfg(test)]
mod tests;

pub use decoder::Decoder;
pub(crate) use encoder::Encoder;
pub(crate) use rule::{Fates, MOST, repairs};

/// The width of a sequence number. The wire trailer packs a type bit, a 12-bit flow number, the
/// sequence number and, for a repair, k - 1 and the repair index (5 bits each) into 48 bits.
pub(crate) const SEQ_BITS: u32 = 25;

/// The largest sequence number; sequence numbers wrap to 0 after it.
const SEQ_MASK: u32 = (1 << SEQ_BITS) - 1;

/// The most sources in a block.
pub(crate) const MAX_K: usize = 32;

/// The longest datagram, above any path MTU the flow is carried on.
pub(crate) const MAX_DATAGRAM: usize = 1500;

/// The longest symbol: the longest datagram and its length field.
const MAX_SYMBOL: usize = MAX_DATAGRAM + 2;

/// `seq` plus `n`, modulo the sequence space.
pub(crate) fn add(seq: u32, n: u32) -> u32 {
    seq.wrapping_add(n) & SEQ_MASK
}

/// How many sequence numbers `later` is past `earlier`, modulo the sequence space.
fn distance(earlier: u32, later: u32) -> u32 {
    later.wrapping_sub(earlier) & SEQ_MASK
}

/// Whether `seq` is after `reference`: ahead of it by less than half the sequence space.
fn is_after(seq: u32, reference: u32) -> bool {
    (1..1 << (SEQ_BITS - 1)).contains(&distance(reference, seq))
}
