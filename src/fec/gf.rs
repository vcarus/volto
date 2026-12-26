//! GF(2^8), the field of the code.
//!
//! RFC 8681 section 3.7.1: "The following irreducible polynomial is used for GF(2^(8)):", then
//! `x^(8) + x^(4) + x^(3) + x^(2) + 1`, which is 0x11D. The tables are built at compile time from
//! the powers of x, which generates the field's 255 nonzero elements under this polynomial.

/// x^8 + x^4 + x^3 + x^2 + 1.
const POLYNOMIAL: u16 = 0x11D;

/// `PRODUCTS[a][b]` is a times b: 64 KiB, so a row is one coefficient's whole multiplication.
static PRODUCTS: [[u8; 256]; 256] = products();

/// `INVERSES[a]` is the inverse of a, and 0 for 0.
static INVERSES: [u8; 256] = inverses();

/// The product of `a` and `b`.
#[cfg(any(test, kani))]
pub(crate) fn mul(a: u8, b: u8) -> u8 {
    PRODUCTS[usize::from(a)][usize::from(b)]
}

/// The inverse of `a`; 0 for 0, which has none.
pub(crate) fn inverse(a: u8) -> u8 {
    INVERSES[usize::from(a)]
}

/// `dst[i] ^= c * src[i]` for every i: the one operation coding spends its time in.
pub(crate) fn add_mul(dst: &mut [u8], c: u8, src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    if c == 0 {
        return;
    }
    if c == 1 {
        for (d, s) in dst.iter_mut().zip(src) {
            *d ^= *s;
        }
        return;
    }
    let row = &PRODUCTS[usize::from(c)];
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= row[usize::from(*s)];
    }
}

/// `dst[i] = c * dst[i]` for every i.
pub(crate) fn scale_in_place(dst: &mut [u8], c: u8) {
    if c == 1 {
        return;
    }
    if c == 0 {
        dst.fill(0);
        return;
    }
    let row = &PRODUCTS[usize::from(c)];
    for d in dst {
        *d = row[usize::from(*d)];
    }
}

/// `dst[i] = c * src[i]` for every i.
pub(crate) fn mul_into(dst: &mut [u8], c: u8, src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    if c == 0 {
        dst.fill(0);
        return;
    }
    if c == 1 {
        dst.copy_from_slice(src);
        return;
    }
    let row = &PRODUCTS[usize::from(c)];
    for (d, s) in dst.iter_mut().zip(src) {
        *d = row[usize::from(*s)];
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
        for c in [0u8, 1, 0x53] {
            let mut dst = [7, 0, 0, 3];
            add_mul(&mut dst, c, &src);
            let expected: Vec<u8> = [7u8, 0, 0, 3]
                .iter()
                .zip(src)
                .map(|(d, s)| d ^ slow_mul(c, s))
                .collect();
            assert_eq!(dst.to_vec(), expected, "c = {c}");
        }
    }

    #[test]
    fn scale_in_place_and_mul_into_match_reference() {
        let src = [0, 1, 2, 0x53, 0x80, 0xff];
        for c in [0u8, 1, 0x53, 0xff] {
            let expected: Vec<u8> = src.iter().map(|&s| slow_mul(c, s)).collect();
            let mut scaled = src;
            scale_in_place(&mut scaled, c);
            assert_eq!(scaled.to_vec(), expected, "scale_in_place c = {c}");

            let mut out = [0xaa; 6];
            mul_into(&mut out, c, &src);
            assert_eq!(out.to_vec(), expected, "mul_into c = {c}");
        }
    }
}
