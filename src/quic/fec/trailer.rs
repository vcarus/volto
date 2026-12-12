//! The 14 bytes at the end of every datagram of a protected flow: what they say, and how the
//! receiver tells them from the end of any other datagram.

use aws_lc_rs::cipher::{EncryptingKey, EncryptionContext};

use super::super::obfuscation::Keys;
use crate::fec::{MAX_K, SEQ_BITS};

/// The bytes a trailer adds to a datagram.
pub(crate) const TRAILER_LEN: usize = MASKED + CHECK;

/// The bytes before a trailer that are its nonce. A datagram shorter than this and a trailer has
/// none, so the sender frames only datagrams at least this long.
pub(super) const NONCE_LEN: usize = 16;

/// The bytes of a trailer that are masked: a repair's length field, then the fields.
const MASKED: usize = 8;

/// The bytes of the check, after the masked bytes.
const CHECK: usize = 6;

/// The width of a flow number.
const FLOW_BITS: u32 = 12;

/// The number of flow numbers.
pub(super) const FLOWS: u16 = 1 << FLOW_BITS;

/// The width of k - 1 and of a repair's index.
const K_BITS: u32 = 5;

/// What a trailer says about its datagram. A flow number is below [`FLOWS`], a sequence number
/// below 2^25, k is 1 to 32 and a repair's index below 32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Fields {
    pub(super) flow: u16,
    /// A source's own sequence number, or the first of a repair's block.
    pub(super) seq: u32,
    pub(super) kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Source,
    /// Repair `index` of a block of `k` sources. `length` is the first two bytes of its symbol,
    /// the code's length field; the rest of the symbol is the datagram's body.
    Repair {
        k: u8,
        index: u8,
        length: [u8; 2],
    },
}

impl Fields {
    /// The masked bytes before masking: two bytes that are zero in a source and a repair's length
    /// field, then one big-endian 48-bit number: the type bit, the flow number, the sequence
    /// number, then 10 bits that are zero in a source and k - 1 and the index in a repair.
    fn pack(self) -> [u8; MASKED] {
        let (length, kind, low) = match self.kind {
            Kind::Source => ([0; 2], 0, 0),
            Kind::Repair { k, index, length } => {
                (length, 1, u64::from(k - 1) << K_BITS | u64::from(index))
            }
        };
        let mut word = kind;
        word = word << FLOW_BITS | u64::from(self.flow);
        word = word << SEQ_BITS | u64::from(self.seq);
        word = word << (2 * K_BITS) | low;
        let [_, _, a, b, c, d, e, f] = word.to_be_bytes();
        [length[0], length[1], a, b, c, d, e, f]
    }

    /// The fields of the unmasked bytes; `None` for a source whose first two bytes or low 10 bits
    /// are not zero.
    fn unpack(bytes: [u8; MASKED]) -> Option<Self> {
        let [l0, l1, a, b, c, d, e, f] = bytes;
        let word = u64::from_be_bytes([0, 0, a, b, c, d, e, f]);
        let field = |shift: u32, bits: u32| word >> shift & ((1 << bits) - 1);
        let low = 2 * K_BITS;
        let kind = if field(low + SEQ_BITS + FLOW_BITS, 1) == 0 {
            (field(0, low) == 0 && [l0, l1] == [0; 2]).then_some(Kind::Source)?
        } else {
            let k = u8::try_from(field(K_BITS, K_BITS) + 1).expect("at most 32");
            let index = u8::try_from(field(0, K_BITS)).expect("at most 31");
            Kind::Repair {
                k,
                index,
                length: [l0, l1],
            }
        };
        Some(Self {
            flow: u16::try_from(field(low + SEQ_BITS, FLOW_BITS)).expect("12 bits"),
            seq: u32::try_from(field(low, SEQ_BITS)).expect("25 bits"),
            kind,
        })
    }
}

/// Appends to `out` the datagram of `body` under `fields`, which is at least [`NONCE_LEN`] bytes
/// long: a source's body as it is, a repair's body masked ([`mask_body`]), then the trailer sealed
/// over what was appended.
pub(super) fn frame(keys: &Keys, body: &[u8], fields: Fields, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(body);
    let framed = &mut out[start..];
    mask_body(keys, fields, framed);
    let trailer = seal(keys, framed, fields);
    out.extend_from_slice(&trailer);
}

/// XORs a repair's body with the AES-256-CTR keystream, under a key of its own, whose IV is the
/// trailer's packed bytes followed by eight zero bytes; a source's body is left as it is. The same
/// call masks and unmasks.
///
/// Unmasked, a repair's body is a fixed combination of its block's datagrams with public
/// coefficients, which an observer who has those datagrams could verify; masked, it has no
/// structure. The IV names the flow, the block's first sequence number, k, the index and the
/// length field, so under one key it repeats only when a flow's sequence numbers wrap or a later
/// flow under the same number reaches the same sequence number.
pub(super) fn mask_body(keys: &Keys, fields: Fields, body: &mut [u8]) {
    if matches!(fields.kind, Kind::Repair { .. }) {
        let mut iv = [0; NONCE_LEN];
        iv[..MASKED].copy_from_slice(&fields.pack());
        keystream(&keys.fec_body, iv, body);
    }
}

/// The trailer of `body`, which is at least [`NONCE_LEN`] bytes long and ends in its nonce.
///
/// The packed bytes are XORed with the keystream of the nonce under one key. The check is the
/// keystream, under the other key, of the nonce XORed with the packed bytes and eight zero bytes:
/// it binds them and the nonce, and the same fields under two nonces give two unrelated trailers.
fn seal(keys: &Keys, body: &[u8], fields: Fields) -> [u8; TRAILER_LEN] {
    debug_assert!(fields.flow < FLOWS);
    let nonce = nonce(body).expect("the body holds a nonce");
    let plain = fields.pack();
    let mut trailer = [0; TRAILER_LEN];
    let (masked, check) = trailer.split_at_mut(MASKED);
    masked.copy_from_slice(&plain);
    keystream(&keys.fec_fields, nonce, masked);
    check.copy_from_slice(&check_of(keys, nonce, plain));
    trailer
}

/// The fields of `datagram`'s trailer, or `None` when its check fails: the datagram has no trailer.
pub(super) fn open(keys: &Keys, datagram: &[u8]) -> Option<Fields> {
    let body = datagram.len().checked_sub(TRAILER_LEN)?;
    let (body, trailer) = datagram.split_at(body);
    let nonce = nonce(body)?;
    let (masked, check) = trailer.split_at(MASKED);
    let mut plain: [u8; MASKED] = masked.try_into().ok()?;
    keystream(&keys.fec_fields, nonce, &mut plain);
    (check_of(keys, nonce, plain) == check).then_some(())?;
    Fields::unpack(plain)
}

/// The last [`NONCE_LEN`] bytes of `body`.
fn nonce(body: &[u8]) -> Option<[u8; NONCE_LEN]> {
    let start = body.len().checked_sub(NONCE_LEN)?;
    body[start..].try_into().ok()
}

fn check_of(keys: &Keys, nonce: [u8; NONCE_LEN], plain: [u8; MASKED]) -> [u8; CHECK] {
    let mut iv = nonce;
    for (byte, field) in iv.iter_mut().zip(plain) {
        *byte ^= field;
    }
    let mut check = [0; CHECK];
    keystream(&keys.fec_check, iv, &mut check);
    check
}

/// XORs `bytes` with the AES-256-CTR keystream of `iv` under `key`.
fn keystream(key: &EncryptingKey, iv: [u8; NONCE_LEN], bytes: &mut [u8]) {
    // Counter mode takes input of any length, and fails only on a context of another kind.
    key.less_safe_encrypt(bytes, EncryptionContext::Iv128(iv.into()))
        .expect("AES-CTR takes a 128-bit IV and any length");
}

const _: () = assert!(MAX_K == 1 << K_BITS);
