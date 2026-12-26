//! The 14 bytes at the end of every datagram of a protected flow: what they say, the keys they are
//! sealed under, and how the receiver tells them from the end of any other datagram.

use aws_lc_rs::cipher::{EncryptingKey, EncryptionContext};

use super::super::obfuscation::Keys;
use crate::fec::{MAX_BURST, MAX_WINDOW, SEQ_BITS};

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
const FLOW_BITS: u32 = 11;

/// The number of flow numbers.
pub(crate) const FLOWS: u16 = 1 << FLOW_BITS;

/// The width of a repair's window size - 1.
const SIZE_BITS: u32 = 6;

/// The width of a repair's index in its burst.
const INDEX_BITS: u32 = 5;

/// The bits after the sequence number: zero in a source, the size and the index in a repair.
const LOW_BITS: u32 = SIZE_BITS + INDEX_BITS;

/// What a trailer says about its datagram. A flow number is below [`FLOWS`], a sequence number
/// below 2^25, a window's size 1 to 64 and a repair's index below 32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fields {
    pub(crate) flow: u16,
    /// A source's own sequence number, or the first of a repair's window.
    pub(crate) seq: u32,
    pub(crate) kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Source,
    /// Repair `index` of its burst, over the window of `size` sources from the sequence number.
    /// `length` is the first two bytes of its symbol, the code's length field; the rest of the
    /// symbol is the datagram's body.
    Repair {
        size: u8,
        index: u8,
        length: [u8; 2],
    },
}

impl Fields {
    /// The masked bytes before masking: two bytes that are zero in a source and a repair's length
    /// field, then one big-endian 48-bit number: the type bit, the flow number, the sequence
    /// number, then 11 bits that are zero in a source and the size - 1 and the index in a repair.
    pub(crate) fn pack(self) -> [u8; MASKED] {
        let (length, kind, low) = match self.kind {
            Kind::Source => ([0; 2], 0, 0),
            Kind::Repair {
                size,
                index,
                length,
            } => {
                // An index of 32 or more would spill into the size field and name another window.
                debug_assert!(usize::from(index) < MAX_BURST, "index {index}");
                (
                    length,
                    1,
                    u64::from(size - 1) << INDEX_BITS | u64::from(index),
                )
            }
        };
        let mut word = kind;
        word = word << FLOW_BITS | u64::from(self.flow);
        word = word << SEQ_BITS | u64::from(self.seq);
        word = word << LOW_BITS | low;
        let [_, _, a, b, c, d, e, f] = word.to_be_bytes();
        [length[0], length[1], a, b, c, d, e, f]
    }

    /// The fields of the unmasked bytes; `None` for a source whose first two bytes or low 11 bits
    /// are not zero.
    pub(crate) fn unpack(bytes: [u8; MASKED]) -> Option<Self> {
        let [l0, l1, a, b, c, d, e, f] = bytes;
        let word = u64::from_be_bytes([0, 0, a, b, c, d, e, f]);
        let field = |shift: u32, bits: u32| word >> shift & ((1 << bits) - 1);
        let kind = if field(LOW_BITS + SEQ_BITS + FLOW_BITS, 1) == 0 {
            (field(0, LOW_BITS) == 0 && [l0, l1] == [0; 2]).then_some(Kind::Source)?
        } else {
            Kind::Repair {
                size: u8::try_from(field(INDEX_BITS, SIZE_BITS) + 1).expect("at most 64"),
                index: u8::try_from(field(0, INDEX_BITS)).expect("at most 31"),
                length: [l0, l1],
            }
        };
        Some(Self {
            flow: u16::try_from(field(LOW_BITS + SEQ_BITS, FLOW_BITS)).expect("11 bits"),
            seq: u32::try_from(field(LOW_BITS, SEQ_BITS)).expect("25 bits"),
            kind,
        })
    }
}

/// The end whose datagrams a [`Direction`]'s keys seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Origin {
    Server,
    Client,
}

/// The keys of what one end sends on one flow: the check of its trailers and the mask of its
/// repairs' bodies. They are expanded from the obfuscation key with the flow's salt, which the
/// server draws for every flow it assigns, and a label per end, so no two flows and no two
/// directions share a key. Only the fields of a trailer are masked under a key every flow shares,
/// since the receiver reads the flow number before it knows the flow.
pub(super) struct Direction {
    check: EncryptingKey,
    body: EncryptingKey,
}

impl Direction {
    /// The keys of what `origin` sends on the flow of `salt`, under the obfuscation key of `keys`.
    pub(super) fn new(keys: &Keys, salt: u64, origin: Origin) -> Self {
        let (check, body): (&[u8], &[u8]) = match origin {
            Origin::Server => (
                b"volto fec check from the server",
                b"volto fec body from the server",
            ),
            Origin::Client => (
                b"volto fec check from the client",
                b"volto fec body from the client",
            ),
        };
        Self {
            check: keys.fec_flow_key(salt, check),
            body: keys.fec_flow_key(salt, body),
        }
    }
}

/// Appends to `out` the datagram of `body` under `fields`, which is at least [`NONCE_LEN`] bytes
/// long, as the end of `direction` sends it: a source's body as it is, a repair's body masked
/// ([`mask_body`]), then the trailer sealed over what was appended, its fields masked under `keys`.
pub(super) fn frame(
    keys: &Keys,
    direction: &Direction,
    body: &[u8],
    fields: Fields,
    out: &mut Vec<u8>,
) {
    let start = out.len();
    out.extend_from_slice(body);
    frame_from(keys, direction, out, start, fields);
}

/// Frames in place the body that `out` holds from `start` on, as [`frame`] frames a body it copies.
pub(super) fn frame_from(
    keys: &Keys,
    direction: &Direction,
    out: &mut Vec<u8>,
    start: usize,
    fields: Fields,
) {
    let framed = &mut out[start..];
    mask_body(direction, fields, framed);
    let trailer = seal(keys, direction, framed, fields);
    out.extend_from_slice(&trailer);
}

/// XORs a repair's body with the AES-256-CTR keystream, under the body key of its flow and
/// direction, whose IV is the trailer's packed bytes followed by eight zero bytes; a source's body
/// is left as it is. The same call masks and unmasks.
///
/// Unmasked, a repair's body is a fixed combination of its window's datagrams with public
/// coefficients, which an observer who has those datagrams could verify; masked, it has no
/// structure. The IV names the window's first sequence number and size, the index and the length
/// field. Within one pass of a flow's sequence space no two repairs share the first three: the
/// window of a close ends with the burst's last source, which no other close has, so first and
/// size together name the close, and the index names the repair within it.
///
/// What remains: under one key the IV repeats only after the 25-bit sequence space of the flow's
/// direction wraps, and only for a window with the same first source, size, index and length
/// field. That is accepted. The mask hides the code's structure and protects no secret: the
/// sources are QUIC ciphertext.
pub(super) fn mask_body(direction: &Direction, fields: Fields, body: &mut [u8]) {
    if matches!(fields.kind, Kind::Repair { .. }) {
        let mut iv = [0; NONCE_LEN];
        iv[..MASKED].copy_from_slice(&fields.pack());
        keystream(&direction.body, iv, body);
    }
}

/// The trailer of `body`, which is at least [`NONCE_LEN`] bytes long and ends in its nonce.
///
/// The packed bytes are XORed with the keystream of the nonce under the fields key. The check is
/// the keystream, under the direction's check key, of the nonce XORed with the packed bytes and
/// eight zero bytes: it binds them and the nonce, and the same fields under two nonces give two
/// unrelated trailers.
fn seal(keys: &Keys, direction: &Direction, body: &[u8], fields: Fields) -> [u8; TRAILER_LEN] {
    debug_assert!(fields.flow < FLOWS);
    let nonce = nonce(body).expect("the body holds a nonce");
    let plain = fields.pack();
    let mut trailer = [0; TRAILER_LEN];
    let (masked, check) = trailer.split_at_mut(MASKED);
    masked.copy_from_slice(&plain);
    keystream(&keys.fec_fields, nonce, masked);
    check.copy_from_slice(&check_of(direction, nonce, plain));
    trailer
}

/// The unpacked trailer of a received datagram, keeping the nonce, plain bytes, and check tag from
/// [`read_parsed`] so [`ParsedTrailer::verify`] avoids slicing the datagram or repacking [`Fields`]
/// a second time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ParsedTrailer {
    pub(super) fields: Fields,
    nonce: [u8; NONCE_LEN],
    plain: [u8; MASKED],
    check: [u8; CHECK],
}

impl ParsedTrailer {
    /// Whether this trailer's check tag matches `direction`. A random datagram passes once in 2^48.
    pub(super) fn verify(&self, direction: &Direction) -> bool {
        check_of(direction, self.nonce, self.plain) == self.check
    }
}

/// The fields `datagram`'s last [`TRAILER_LEN`] bytes give under the fields key alone, unchecked,
/// alongside the nonce, plain bytes, and check tag needed by [`ParsedTrailer::verify`]; `None` when
/// the datagram is too short or the bytes unpack to none. A datagram with no trailer gives fields
/// about half the time.
pub(super) fn read_parsed(keys: &Keys, datagram: &[u8]) -> Option<ParsedTrailer> {
    let (nonce, masked, check) = parts(datagram)?;
    let mut plain = masked;
    keystream(&keys.fec_fields, nonce, &mut plain);
    let fields = Fields::unpack(plain)?;
    Some(ParsedTrailer {
        fields,
        nonce,
        plain,
        check,
    })
}

/// The fields `datagram`'s last [`TRAILER_LEN`] bytes give under the fields key alone, unchecked;
/// `None` when they unpack to none. A datagram with no trailer gives fields about half the time.
#[cfg(test)]
pub(super) fn read(keys: &Keys, datagram: &[u8]) -> Option<Fields> {
    read_parsed(keys, datagram).map(|parsed| parsed.fields)
}

/// Whether `datagram` ends in the trailer of `fields`, which [`read`] gave, sealed under
/// `direction`. A random datagram passes once in 2^48.
#[cfg(test)]
pub(super) fn verify(direction: &Direction, datagram: &[u8], fields: Fields) -> bool {
    parts(datagram)
        .is_some_and(|(nonce, _, check)| check_of(direction, nonce, fields.pack()) == check)
}

/// The nonce, the masked bytes and the check of a datagram long enough to end in a trailer.
fn parts(datagram: &[u8]) -> Option<([u8; NONCE_LEN], [u8; MASKED], [u8; CHECK])> {
    let body = datagram.len().checked_sub(TRAILER_LEN)?;
    let (body, trailer) = datagram.split_at(body);
    let (masked, check) = trailer.split_at(MASKED);
    Some((
        nonce(body)?,
        masked.try_into().ok()?,
        check.try_into().ok()?,
    ))
}

/// The last [`NONCE_LEN`] bytes of `body`.
fn nonce(body: &[u8]) -> Option<[u8; NONCE_LEN]> {
    let start = body.len().checked_sub(NONCE_LEN)?;
    body[start..].try_into().ok()
}

fn check_of(direction: &Direction, nonce: [u8; NONCE_LEN], plain: [u8; MASKED]) -> [u8; CHECK] {
    let mut iv = nonce;
    for (byte, field) in iv.iter_mut().zip(plain) {
        *byte ^= field;
    }
    let mut check = [0; CHECK];
    keystream(&direction.check, iv, &mut check);
    check
}

/// XORs `bytes` with the AES-256-CTR keystream of `iv` under `key`.
fn keystream(key: &EncryptingKey, iv: [u8; NONCE_LEN], bytes: &mut [u8]) {
    // Counter mode takes input of any length, and fails only on a context of another kind.
    key.less_safe_encrypt(bytes, EncryptionContext::Iv128(iv.into()))
        .expect("AES-CTR takes a 128-bit IV and any length");
}

const _: () = assert!(MAX_WINDOW == 1 << SIZE_BITS && MAX_BURST == 1 << INDEX_BITS);
const _: () = assert!(1 + FLOW_BITS + SEQ_BITS + LOW_BITS == 48);
