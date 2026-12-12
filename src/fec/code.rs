//! The sliding window random linear code of RFC 8681 over GF(2^8): a datagram's symbol, a repair's
//! key, and the coefficients the key gives.
//!
//! A source enters the code as one symbol: two bytes of length, the datagram, then zeros up to the
//! length of the longest symbol it is combined with. This is the mapping of RFC 8681 section 3.2,
//! "Length (L) (16-bit field): this unsigned integer contains the length of this ADU, in network
//! byte order (i.e., big endian)", and "Then, zero padding is added to the ADU if needed", with
//! one symbol per datagram and without the Flow ID byte, since a decoder serves one flow. Zeros add
//! nothing, so a symbol is kept and combined without its padding.
//!
//! A repair is the sum, over the sources of its encoding window, of each symbol times the
//! coefficient [`coefficients`] gives it (RFC 8681 section 3.7.2).

use super::tinymt::TinyMt32;
use super::{MAX_SYMBOL, sub};

/// The key of repair `index` of the burst whose window ends with source `last`: the low 16 bits of
/// the sequence number `last - index`.
///
/// RFC 8681 carries a 16-bit Repair_Key in each repair and leaves the choice to the sender: "In
/// practice, how to manage the seed and Repair_Key values (both are equal) is left to the
/// implementer" (section 3.5). This is our own encoding of that field. It is not carried: both
/// ends compute it from the window and the index the trailer carries.
///
/// A window ends with its burst's last source. For an index below the burst's size, `last - index`
/// is a source of that burst, and bursts do not share sources, so no two such repairs within 65536
/// sources share a key. A repair with an index at or past the burst's size can share its key with a
/// repair of an earlier burst. Two repairs with one key have the same list of coefficients, each
/// list starting at its own window's first source. A burst alone in its window shares no source
/// with an earlier window, so its repair and the earlier one are equations over disjoint sources. A
/// repair sent when the flow went quiet can share its key with the repair of an earlier burst whose
/// window meets its own. When the two windows also start at the same source, the difference of the
/// two repairs is an equation over the sources past the earlier window alone.
pub(super) fn key(last: u32, index: u8) -> u16 {
    let [low, high, ..] = sub(last, u32::from(index)).to_le_bytes();
    u16::from_le_bytes([low, high])
}

/// Fills `coefficients` with those of the repair of `key`, entry i for the window's i-th source:
/// `generate_coding_coefficients` of RFC 8681 section 3.6 (Figure 3) for m = 8 and DT = 15, "when
/// DT equals 15 the function guaranties that all coefficients are nonzero (i.e., maximum
/// density)". We build no density below 15 and not the code over GF(2), so neither the other
/// branches nor `tinymt32_rand16` exist here.
pub(super) fn coefficients(key: u16, coefficients: &mut [u8]) {
    let mut generator = TinyMt32::new(u32::from(key));
    for c in coefficients {
        *c = std::iter::repeat_with(|| generator.rand256())
            .find(|&c| c != 0)
            .expect("the generator does not stop");
    }
}

/// Writes the symbol of `datagram` into `buf` without its padding: the length field, then the
/// datagram. Callers hold the datagram to `MAX_DATAGRAM`, so `buf` grows to `MAX_SYMBOL` at most.
pub(super) fn write_symbol(buf: &mut Vec<u8>, datagram: &[u8]) {
    let len = u16::try_from(datagram.len()).unwrap_or(u16::MAX);
    buf.clear();
    buf.reserve_exact(2 + datagram.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(datagram);
}

/// Pads `buf` with zeros to `len` bytes, at most `MAX_SYMBOL`, growing its capacity only to that.
pub(super) fn pad(buf: &mut Vec<u8>, len: usize) {
    debug_assert!(len <= MAX_SYMBOL);
    if buf.len() < len {
        buf.reserve_exact(len - buf.len());
        buf.resize(len, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tinymt::tests::RAND256_SEED_1;
    use super::*;

    /// Key 1 over a window of 5: the first five nonzero values of RFC 8681's Figure 9.
    #[test]
    fn the_coefficients_of_key_1_are_the_first_nonzero_draws_of_the_seed_1() {
        let mut drawn = [0; 5];
        coefficients(1, &mut drawn);
        let expected: Vec<u8> = RAND256_SEED_1
            .iter()
            .copied()
            .filter(|&c| c != 0)
            .take(5)
            .collect();
        assert_eq!(drawn.to_vec(), expected);
        assert_eq!(drawn, [37, 225, 177, 176, 21]);
    }

    /// A key whose first draws hold a zero gives its draws with every zero passed over: RFC 8681
    /// section 3.6, Figure 3, "coefficient 0 is avoided here in order to include all the source
    /// symbols". Figure 9 holds no zero, so the key is ours, found by search.
    #[test]
    fn a_zero_draw_is_passed_over() {
        const WINDOW: usize = 16;
        let draws = |key: u16| {
            let mut generator = TinyMt32::new(u32::from(key));
            (0..2 * WINDOW)
                .map(|_| generator.rand256())
                .collect::<Vec<u8>>()
        };
        let key = (0..=u16::MAX)
            .find(|&key| draws(key)[..WINDOW].contains(&0))
            .expect("a key with a zero among its first draws");
        let expected: Vec<u8> = draws(key)
            .into_iter()
            .filter(|&c| c != 0)
            .take(WINDOW)
            .collect();
        let mut drawn = [0; WINDOW];
        coefficients(key, &mut drawn);
        assert_eq!(drawn.to_vec(), expected, "key {key}");
    }

    #[test]
    fn the_key_is_the_low_16_bits_of_the_source_the_index_counts_back_to() {
        assert_eq!(key(0x1_2345, 0), 0x2345);
        assert_eq!(key(0x1_2345, 5), 0x2340);
        assert_eq!(key(3, 5), 0xfffe);
    }
}
