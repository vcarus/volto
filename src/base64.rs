//! Standard base64 (RFC 4648 §4), both directions, for the whole crate.
//!
//! The decoder reads the Basic credentials of a request, the `obfuscation_key` of either
//! configuration and the client's ECHConfigList. The encoder writes the ECH key file, the
//! ECHConfigList that `volto ech-config` prints and the client's Basic token.

use zeroize::Zeroizing;

/// Decodes standard base64 (RFC 4648 §4).
///
/// Hand-rolled (D13). Deliberately strict about framing (length a multiple of four, padding only at
/// the very end), because the input is an authentication credential, and lenient only about the
/// unused low bits of a padded quantum, which some encoders leave non-zero.
///
/// The output is a user-id and a password, right or wrong, so it is cleared when dropped, on the
/// early returns as well. It is allocated once at its final size, so no reallocation leaves an
/// uncleared copy behind.
///
/// That clears this decoded copy; `config::User` also clears its configured password on drop
/// (covering both `Config` and [`crate::auth::Authenticator`]). The base64 text in the request's
/// `Fields` is not zeroized, and lives until `conn::handle_request` drops the request before
/// opening the tunnel.
pub(crate) fn decode(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }
    let quanta = input.len() / 4;
    let mut out = Zeroizing::new(vec![0u8; quanta * 3]);
    let len = decode_into(input, &mut out[..])?;
    out.truncate(len);
    Some(out)
}

/// Maximum decoded output length handled on the stack by [`decode_with`].
///
/// Covers typical HTTP Basic credentials (`user:password` up to 255 bytes) without heap
/// allocation while bounding stack frame growth.
const STACK_DECODE_CAP: usize = 256;

/// Decodes standard base64 (RFC 4648 §4) and passes the decoded slice to `f`.
///
/// Decodes into a zeroized stack buffer when the decoded ceiling fits in [`STACK_DECODE_CAP`]
/// bytes, avoiding a heap allocation on the request authentication hot path, and falls back to
/// [`decode`] for longer inputs. Stack output is zeroized on drop even on malformed-input early
/// returns.
pub(crate) fn decode_with<R>(input: &[u8], f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }
    let max_out = (input.len() / 4).checked_mul(3)?;
    if max_out <= STACK_DECODE_CAP {
        let mut stack = Zeroizing::new([0u8; STACK_DECODE_CAP]);
        let len = decode_into(input, &mut stack[..max_out])?;
        Some(f(&stack[..len]))
    } else {
        decode(input).map(|vec| f(&vec))
    }
}

/// Decodes standard base64 (RFC 4648 §4) into `out` without heap allocation, returning the number
/// of decoded bytes written. `out` must hold at least `(input.len() / 4) * 3` bytes; callers
/// decoding secrets must wrap `out` in [`Zeroizing`] before calling so early `None` returns still
/// clear partial output.
pub(crate) fn decode_into(input: &[u8], out: &mut [u8]) -> Option<usize> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }

    let quanta = input.len() / 4;
    if out.len() < quanta.checked_mul(3)? {
        return None;
    }

    let mut written = 0usize;
    // The length check above is what makes the remainder half of `as_chunks` empty, so nothing is
    // dropped by looking only at the quanta.
    for (index, quantum) in input.as_chunks::<4>().0.iter().enumerate() {
        let padding = if index + 1 == quanta {
            (usize::from(quantum[0] == b'='))
                + (usize::from(quantum[1] == b'='))
                + (usize::from(quantum[2] == b'='))
                + (usize::from(quantum[3] == b'='))
        } else {
            0
        };
        // "====" carries nothing and "=xxx" is not padding at all.
        if padding > 2 {
            return None;
        }

        let significant = 4 - padding;
        let mut bits: u32 = 0;
        let mut i = 0;
        while i < significant {
            // Catches '=' inside a quantum as well as any non-alphabet byte, whitespace and
            // newlines included.
            bits = (bits << 6) | u32::from(sextet(quantum[i])?);
            i += 1;
        }

        // Left-align the significant bits into a full 24-bit group.
        bits <<= 6 * padding;
        let group = bits.to_be_bytes();
        let take = 3 - padding;
        out[written..written + take].copy_from_slice(&group[1..1 + take]);
        written += take;
    }

    Some(written)
}

/// The 6-bit value of one base64 alphabet character.
fn sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encodes `bytes` as standard base64 with padding (RFC 4648 §4) into `out` without heap
/// allocation, returning the number of ASCII bytes written (`bytes.len().div_ceil(3) * 4`).
///
/// # Panics
///
/// Panics if `out.len() < bytes.len().div_ceil(3) * 4`.
pub(crate) fn encode_into(bytes: &[u8], out: &mut [u8]) -> usize {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let needed = bytes.len().div_ceil(3) * 4;
    assert!(out.len() >= needed, "base64 output buffer too small");
    let mut pos = 0usize;
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out[pos] = ALPHABET[usize::from(b0 >> 2)];
        out[pos + 1] = ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))];
        out[pos + 2] = if chunk.len() >= 2 {
            ALPHABET[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))]
        } else {
            b'='
        };
        out[pos + 3] = if chunk.len() == 3 {
            ALPHABET[usize::from(b2 & 0x3f)]
        } else {
            b'='
        };
        pos += 4;
    }
    pos
}

/// Standard base64 with padding (RFC 4648 §4).
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = vec![0u8; bytes.len().div_ceil(3) * 4];
    let len = encode_into(bytes, &mut out);
    debug_assert_eq!(len, out.len());
    String::from_utf8(out).expect("base64 alphabet is ASCII")
}

#[cfg(test)]
mod tests;
