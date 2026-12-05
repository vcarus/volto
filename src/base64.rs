//! Standard base64 (RFC 4648 §4), both directions, for the whole crate.
//!
//! The decoder reads the Basic credentials of a request, the
//! `obfuscation_key` of either configuration and the client's
//! ECHConfigList. The encoder writes the ECH key file, the ECHConfigList
//! that `volto ech-config` prints and the client's Basic token.

use zeroize::Zeroizing;

/// Decodes standard base64 (RFC 4648 §4).
///
/// Hand-rolled (D13). Deliberately strict about
/// framing (length a multiple of four, padding only at the very end), because
/// the input is an authentication credential, and lenient only about the unused
/// low bits of a padded quantum, which some encoders leave non-zero.
///
/// The output is a user-id and a password, right or wrong, so it is cleared
/// when dropped, on the early returns as well. It is allocated once at its
/// final size, so no reallocation leaves an uncleared copy behind.
///
/// That clears this one copy and no other. The configured password is a plain
/// `String` in `config::User`, which every `Config` holds; [`crate::auth::Authenticator`]
/// keeps a clone of it; and the base64 text this decodes stays in the
/// request's `Fields`, which `conn::handle_request` holds until the tunnel the
/// request opened has ended. None of those is cleared when dropped.
pub(crate) fn decode_base64(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }

    let quanta = input.len() / 4;
    let mut out = Zeroizing::new(Vec::with_capacity(quanta * 3));

    // The length check above is what makes the remainder half of `as_chunks`
    // empty, so nothing is dropped by looking only at the quanta.
    for (index, quantum) in input.as_chunks::<4>().0.iter().enumerate() {
        let padding = if index + 1 == quanta {
            quantum.iter().filter(|byte| **byte == b'=').count()
        } else {
            0
        };
        // "====" carries nothing and "=xxx" is not padding at all.
        if padding > 2 {
            return None;
        }

        let significant = 4 - padding;
        let mut bits: u32 = 0;
        for byte in &quantum[..significant] {
            // Catches '=' inside a quantum as well as any non-alphabet byte,
            // whitespace and newlines included.
            bits = (bits << 6) | u32::from(sextet(*byte)?);
        }

        // Left-align the significant bits into a full 24-bit group.
        bits <<= 6 * padding;
        let group = bits.to_be_bytes();
        out.extend_from_slice(&group[1..4 - padding]);
    }

    Some(out)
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

/// Standard base64 with padding (RFC 4648 §4).
pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                let index = usize::try_from((n >> (18 - 6 * i)) & 0x3f).unwrap_or(0);
                out.push(char::from(ALPHABET[index]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
