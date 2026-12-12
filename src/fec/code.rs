//! Systematic Reed-Solomon over GF(2^8) with a Cauchy generator.
//!
//! Repair row j and source column i meet in the coefficient 1 / (j + (32 + i)), with j and i in
//! 0..32; addition in the field is XOR. That matrix is a Cauchy matrix over two disjoint sets of
//! elements, 0..32 and 32..64. Our own rule rests on its known property: every square submatrix of
//! a Cauchy matrix is invertible. So one matrix serves every block size up to 32 and every subset
//! of repairs, and any k of a block's k + r symbols determine the rest.
//!
//! A source enters the code as a symbol: two bytes of length, the datagram, then zeros up to the
//! block's symbol length. This is the mapping of RFC 6865 section 4.3 without its flow byte: "The
//! following 2 bytes, L\[i\] (Length), contain the length of this ADU, in network byte order
//! (i.e., big endian)", and "Then zero padding is added to ADU i (if needed), in field Pad\[i\]".
//! Zeros add nothing, so a symbol is folded in without its padding.

use super::MAX_K;
use super::gf::{add_mul, inverse, mul};

/// A square matrix of at most `MAX_K` rows, used from its top-left corner.
pub(super) type Matrix = [[u8; MAX_K]; MAX_K];

/// The coefficient of source `source` in repair `repair`, both below `MAX_K`.
pub(super) fn coefficient(repair: u8, source: u8) -> u8 {
    debug_assert!(usize::from(repair.max(source)) < MAX_K);
    inverse(repair ^ (32 + source))
}

/// Adds `c` times the symbol of `datagram` into `acc`, which is exactly the symbol's length.
pub(super) fn fold(acc: &mut [u8], c: u8, datagram: &[u8]) {
    let (length, rest) = acc.split_at_mut(2);
    add_mul(length, c, &length_field(datagram.len()));
    add_mul(rest, c, datagram);
}

/// The length field of a datagram of `len` bytes; callers hold `len` to `MAX_DATAGRAM`.
pub(super) fn length_field(len: usize) -> [u8; 2] {
    u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes()
}

/// The inverse of the Cauchy matrix of the given repair rows and source columns, which have the
/// same count and are each distinct and below `MAX_K`.
///
/// Gauss-Jordan elimination without row exchange. That needs every leading principal minor to be
/// nonzero, and each is the determinant of a square submatrix of a Cauchy matrix, so each pivot is
/// nonzero.
pub(super) fn cauchy_inverse(rows: &[u8], columns: &[u8]) -> Matrix {
    let n = rows.len();
    debug_assert_eq!(n, columns.len());
    let mut a: Matrix = [[0; MAX_K]; MAX_K];
    let mut b: Matrix = [[0; MAX_K]; MAX_K];
    for (u, &row) in rows.iter().enumerate() {
        for (v, &column) in columns.iter().enumerate() {
            a[u][v] = coefficient(row, column);
        }
        b[u][u] = 1;
    }
    for p in 0..n {
        let scale = inverse(a[p][p]);
        for x in a[p][..n].iter_mut().chain(&mut b[p][..n]) {
            *x = mul(scale, *x);
        }
        let (pivot_a, pivot_b) = (a[p], b[p]);
        for r in (0..n).filter(|&r| r != p) {
            let factor = a[r][p];
            add_mul(&mut a[r][..n], factor, &pivot_a[..n]);
            add_mul(&mut b[r][..n], factor, &pivot_b[..n]);
        }
    }
    b
}
