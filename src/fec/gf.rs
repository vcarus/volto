//! GF(2^8), the field of the code.
//!
//! RFC 5510 section 8.1 chooses its polynomial for m = 8 as `m = 8, "101110001",
//! (1+x^^2+x^^3+x^^4+x^^8)`. Read with the lowest degree first, that is 0x11D. The tables are built
//! at compile time from the powers of x, which generates the field's 255 nonzero elements under
//! this polynomial.

/// x^8 + x^4 + x^3 + x^2 + 1.
const POLYNOMIAL: u16 = 0x11D;

/// `PRODUCTS[a][b]` is a times b: 64 KiB, so a row is one coefficient's whole multiplication.
static PRODUCTS: [[u8; 256]; 256] = products();

/// `INVERSES[a]` is the inverse of a, and 0 for 0.
static INVERSES: [u8; 256] = inverses();

/// The product of `a` and `b`.
pub(super) fn mul(a: u8, b: u8) -> u8 {
    PRODUCTS[usize::from(a)][usize::from(b)]
}

/// The inverse of `a`; 0 for 0, which has none.
pub(super) fn inverse(a: u8) -> u8 {
    INVERSES[usize::from(a)]
}

/// `dst[i] ^= c * src[i]` for every i: the one operation coding spends its time in.
pub(super) fn add_mul(dst: &mut [u8], c: u8, src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    let row = &PRODUCTS[usize::from(c)];
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= row[usize::from(*s)];
    }
}

/// x^n for n in 0..255, and the n of each nonzero element (`log[0]` is unused).
#[expect(
    clippy::as_conversions,
    reason = "From is not const; x is below 256 at each cast"
)]
const fn powers() -> ([u8; 255], [usize; 256]) {
    let (mut exp, mut log) = ([0; 255], [0; 256]);
    let mut x: u16 = 1;
    let mut n = 0;
    while n < 255 {
        exp[n] = x as u8;
        log[x as usize] = n;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= POLYNOMIAL;
        }
        n += 1;
    }
    (exp, log)
}

/// The multiplication table, from logarithms.
const fn products() -> [[u8; 256]; 256] {
    let (exp, log) = powers();
    let mut table = [[0; 256]; 256];
    let mut a = 1;
    while a < 256 {
        let mut b = 1;
        while b < 256 {
            table[a][b] = exp[(log[a] + log[b]) % 255];
            b += 1;
        }
        a += 1;
    }
    table
}

/// The inverse table: x^n times x^(255 - n) is x^255, which is 1.
const fn inverses() -> [u8; 256] {
    let (exp, log) = powers();
    let mut table = [0; 256];
    let mut a = 1;
    while a < 256 {
        table[a] = exp[(255 - log[a]) % 255];
        a += 1;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shift-and-add multiplication modulo the polynomial, independent of the tables.
    fn slow_mul(mut a: u8, mut b: u8) -> u8 {
        let mut product = 0;
        while b != 0 {
            if b & 1 != 0 {
                product ^= a;
            }
            let carry = a & 0x80 != 0;
            a <<= 1;
            if carry {
                a ^= 0x1D;
            }
            b >>= 1;
        }
        product
    }

    #[test]
    fn multiplication_matches_the_reference_for_every_pair() {
        for a in 0..=255 {
            for b in 0..=255 {
                assert_eq!(mul(a, b), slow_mul(a, b), "{a} * {b}");
            }
        }
    }

    #[test]
    fn every_nonzero_element_times_its_inverse_is_one() {
        for a in 1..=255 {
            assert_eq!(mul(a, inverse(a)), 1, "{a}");
        }
    }

    #[test]
    fn add_mul_adds_the_scaled_source() {
        let src = [1, 2, 0x80, 0xff];
        let mut dst = [7, 0, 0, 3];
        add_mul(&mut dst, 0x53, &src);
        let expected: Vec<u8> = [7u8, 0, 0, 3]
            .iter()
            .zip(src)
            .map(|(d, s)| d ^ slow_mul(0x53, s))
            .collect();
        assert_eq!(dst.to_vec(), expected);
    }
}
