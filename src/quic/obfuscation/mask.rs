//! The mask itself: which bytes of a datagram it covers, and the keystream
//! it XORs them with.

use aws_lc_rs::cipher::EncryptionContext;

use super::Keys;
use crate::gate::{DCID_LENGTH_OFFSET, LONG_HEADER_FORM, QUIC_V1};
use crate::quicapi::ConnectionId;

/// The bytes at the end of a datagram that are the IV of its mask.
pub(super) const IV_LEN: usize = 16;

/// The bytes at the start of a datagram's body that the mask always covers,
/// and all it covers after a short header: two AES blocks.
///
/// A short header is at most 25 bytes. RFC 9000 section 17.3.1 draws it as
/// "Header Form (1) = 0" and five more bits of the first byte, then
/// "Destination Connection ID (0..160)" and "Packet Number (8..32)", in bits,
/// and says "The Packet Number field is 1 to 4 bytes long." That is one byte,
/// at most 20 and at most 4. RFC 9000 section 12.2: "A packet with a short
/// header does not include a length, so it can only be the last packet
/// included in a UDP datagram." The head also holds every byte [`header`]
/// reads and every byte of a first Initial the server judges
/// ([`Layer::admit`](super::Layer::admit)).
pub(super) const HEAD_LEN: usize = 32;

/// [`HEAD_LEN`] in AES blocks, which is how far the counter has moved when
/// the head is masked.
const HEAD_BLOCKS: u128 = 2;

/// The length of every connection ID either end's generator makes.
const CID_LEN: usize = 8;

impl Keys {
    /// Masks `datagram` in place, as its sender: the whole body after a long
    /// header, the head of the body after a short one.
    pub(super) fn mask(&self, datagram: &mut [u8]) {
        let long = is_long(datagram);
        if let Some((body, iv)) = split(datagram) {
            let end = if long {
                body.len()
            } else {
                body.len().min(HEAD_LEN)
            };
            self.xor(&mut body[..end], iv);
        }
    }

    /// Unmasks `datagram` in place, as its receiver: the head of the body,
    /// then the rest when the head shows a long header.
    pub(in crate::quic) fn unmask(&self, datagram: &mut [u8]) {
        if let Some((body, iv)) = split(datagram) {
            let (head, rest) = body.split_at_mut(body.len().min(HEAD_LEN));
            self.xor(head, iv);
            if is_long(head) {
                self.xor(rest, past_head(iv));
            }
        }
    }

    /// XORs `bytes` with the keystream of `iv` from its start.
    pub(super) fn xor(&self, bytes: &mut [u8], iv: [u8; IV_LEN]) {
        // Counter mode takes input of any length, and fails only on a
        // context of another kind, which `Iv128` is not.
        self.mask
            .less_safe_encrypt(bytes, EncryptionContext::Iv128(iv.into()))
            .expect("AES-CTR takes a 128-bit IV and any length");
    }
}

/// The bytes the mask changes and the IV they are masked under, or `None`
/// for a datagram of [`IV_LEN`] bytes or fewer.
pub(super) fn split(datagram: &mut [u8]) -> Option<(&mut [u8], [u8; IV_LEN])> {
    let body = datagram
        .len()
        .checked_sub(IV_LEN)
        .filter(|&body| body > 0)?;
    let (body, iv) = datagram.split_at_mut(body);
    Some((body, (&*iv).try_into().ok()?))
}

/// Whether `datagram` starts with a long header.
pub(super) fn is_long(datagram: &[u8]) -> bool {
    datagram
        .first()
        .is_some_and(|first| first & LONG_HEADER_FORM != 0)
}

/// The counter block at which the keystream of `iv` continues after
/// [`HEAD_LEN`] bytes.
///
/// aws-lc's `AES_ctr128_encrypt`, under aws-lc-rs's counter mode, adds one to
/// the whole 16-byte counter block per block of keystream, read as a
/// big-endian number and carried across all 16 bytes (`ctr128_inc`, and
/// `CRYPTO_ctr128_encrypt_ctr32` with `ctr96_inc` for the carry out of the
/// low 32 bits, in `crypto/fipsmodule/modes/ctr.c`). The keystream after the
/// head is therefore the keystream of the IV plus [`HEAD_BLOCKS`], modulo
/// 2^128.
pub(super) fn past_head(iv: [u8; IV_LEN]) -> [u8; IV_LEN] {
    u128::from_be_bytes(iv)
        .wrapping_add(HEAD_BLOCKS)
        .to_be_bytes()
}

/// The kind of a datagram's first packet that the layer reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Header {
    /// A long header of QUIC version 1.
    LongV1,
    /// A short header.
    Short,
}

/// The kind of `datagram`'s first packet, with its Destination Connection ID
/// when that is [`CID_LEN`] bytes long. `None` for an empty datagram and for a
/// long header of any version but 1.
///
/// A short header does not say how long its connection ID is, so the ID is
/// read as the length both ends' generators use.
pub(super) fn header(datagram: &[u8]) -> Option<(Header, Option<ConnectionId>)> {
    let first = *datagram.first()?;
    let (header, id) = if first & LONG_HEADER_FORM == 0 {
        (Header::Short, datagram.get(1..1 + CID_LEN))
    } else if datagram.get(1..DCID_LENGTH_OFFSET) == Some(&QUIC_V1.to_be_bytes()[..]) {
        let start = DCID_LENGTH_OFFSET + 1;
        let fits = datagram
            .get(DCID_LENGTH_OFFSET)
            .is_some_and(|&len| usize::from(len) == CID_LEN);
        (
            Header::LongV1,
            datagram.get(start..start + CID_LEN).filter(|_| fits),
        )
    } else {
        return None;
    };
    Some((header, id.map(ConnectionId::new)))
}
