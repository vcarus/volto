//! Reading and opening a QUIC Initial packet, for the gate.
//!
//! The long-header constants, the reader of an Initial packet's header, the removal of header and
//! packet protection under the Initial keys, and the walk of the frames that finds the CRYPTO data.
//! Every byte read here comes from a peer that has not authenticated.

use std::cell::RefCell;
use std::ops::{Deref, Range};

use super::MAX_CONNECTION_ID;
use crate::hello::MAX_INITIAL_FLIGHT;
use crate::quicapi::crypto::{HeaderKey as _, PacketKey as _};
use crate::tls::ClientInitialKeys;
use crate::varint::peek_varint;

/// The QUIC version this server speaks, as it appears in a long header.
pub(crate) const QUIC_V1: u32 = 0x0000_0001;

/// Header Form bit: set on a long header, clear on a short one (RFC 9000 §17).
pub(crate) const LONG_HEADER_FORM: u8 = 0x80;

/// Long Packet Type bits of the first byte (RFC 9000 §17.2).
pub(super) const LONG_PACKET_TYPE: u8 = 0x30;

/// The Long Packet Type of an Initial packet in QUIC v1 (RFC 9000 §17.2.2).
pub(super) const INITIAL_PACKET_TYPE: u8 = 0x00;

/// The Long Packet Type of a Retry packet in QUIC v1 (RFC 9000 §17.2.5).
const RETRY_PACKET_TYPE: u8 = 0x30;

/// The Reserved Bits of a long header's first byte, which header protection hides (RFC 9000 §17.2).
pub(super) const LONG_RESERVED_BITS: u8 = 0x0c;

/// Offset of the Destination Connection ID Length field in a long header.
///
/// One byte of flags plus four of version (RFC 9000 §17.2).
pub(crate) const DCID_LENGTH_OFFSET: usize = 5;

/// The QUIC frame types an Initial packet may carry (RFC 9000 §17.2.2).
const FRAME_PADDING: u64 = 0x00;
const FRAME_PING: u64 = 0x01;
const FRAME_ACK: u64 = 0x02;
const FRAME_ACK_ECN: u64 = 0x03;
const FRAME_CRYPTO: u64 = 0x06;
const FRAME_CONNECTION_CLOSE: u64 = 0x1c;

/// Removes header protection and packet protection from an Initial packet, returning the Initial
/// keys it opened under and its frames.
///
/// `None` is either a packet too short for the keys to be applied (one quinn could not read either)
/// or an authentication failure under the keys this packet's own Destination Connection ID derives.
/// The caller passes both through ([`classify`](super::classify) says why).
pub(super) fn decrypt(
    datagram: &[u8],
    header: &InitialHeader,
) -> Option<(ClientInitialKeys, Opened)> {
    // The header key (`tls::awslc::keys`) reads its 16-byte sample (RFC 9001 §5.2 fixes QUIC v1
    // Initial packets to AES-128-GCM) from four bytes past the start of the packet number and
    // indexes the buffer without a check, so a shorter packet would panic rather than fail. RFC
    // 9001 §5.4.2 puts the sample there. Checking `4 + 16` before `client_initial_keys` skips HKDF
    // and AES key schedules on malformed `4 <= Length < 20` Initials.
    if header
        .packet_number_offset
        .checked_add(4 + 16)
        .is_none_or(|end| end > header.packet_end)
    {
        return None;
    }

    // The keys are a function of the Destination Connection ID and the version alone, which is what
    // makes this possible at all without any connection state.
    //
    //= https://www.rfc-editor.org/rfc/rfc9001#section-5.2
    //# Initial packets apply the packet protection process, but use a secret
    //# derived from the Destination Connection ID field from the client's
    //# first Initial packet.
    // The server's own key code, the one its handshakes run (D115).
    let keys = crate::tls::client_initial_keys(&datagram[header.dcid.clone()]);
    let opened = open_with(&keys, datagram, header)?;
    Some((keys, opened))
}

/// Every Initial packet coalesced behind the first one of `datagram`, whose header is `first` and
/// which opened under `keys`, opened, or `None` when the datagram carries an Initial the hold must
/// not let through unread.
///
/// Only the hold asks for these, because only the hold reads a flight rather than a packet: a
/// client may put two Initial packets of one first flight into one datagram, and the ClientHello is
/// then not whole without the second. The walk reads what quinn-proto 0.11.19 reads behind the
/// first packet, because the bytes quinn reads are the bytes libssl parses.
/// `Connection::handle_coalesced` decodes every packet left in the datagram with
/// `PartialDecode::new` and hands each one to `handle_decode`, with no connection ID check, and it
/// opens every Initial among them under the connection's Initial keys, which RFC 9001 §5.2 derives
/// from the first packet's Destination Connection ID. So the keys the first packet opened under are
/// the ones used here, and no second derivation is needed.
///
/// Packet by packet:
///
/// * A version 1 Initial with the first packet's Destination Connection ID is opened, and its
///   frames are kept. One that does not open makes the whole datagram one to drop (`None`). quinn
///   skips a packet it cannot authenticate, but it may authenticate one this walk cannot: it opens
///   a packet behind the first under the number it expands from the largest number it has received
///   (`decrypt_packet_body`, `expand(rx_packet + 1)`), while [`open_with`] takes the truncated
///   number as the whole one. A packet sealed under such an expanded number opens for quinn and not
///   here. No client's packet is dropped by this: the packets of its flight are sealed under the
///   keys of the one connection ID and carry every bit of their numbers, so each one opens here.
/// * A version 1 Initial with another Destination Connection ID makes the whole datagram one to
///   drop (`None`). quinn would open it under the first packet's keys and read its CRYPTO frames
///   like any other, so a ClientHello in it would reach libssl, and nothing legitimate is lost,
///   because no sender may build this datagram. RFC 9000 §12.2: "Senders MUST NOT coalesce QUIC
///   packets with different connection IDs into a single UDP datagram."
/// * A version 1 Handshake or 0-RTT packet is skipped by its Length field. quinn decodes it and
///   drops it, because while a first flight is arriving it either has no keys for it or the packet
///   does not open under them: a client cannot seal a Handshake packet before it has the server's
///   key share, and this server issues no tickets, so there are no 0-RTT keys. Then quinn goes on
///   with the next packet.
///
/// The walk stops where quinn's decode stops, at:
///
/// * a short header, which `PartialDecode::new` reads as running to the end of the datagram,
///   because it has no Length field;
/// * a Retry, which has no Length field either and runs to the end in the same way;
/// * a long header of a version other than 1: `handle_coalesced` passes `PartialDecode::new` the
///   connection's version alone, so another version is a decode error, on which it stops reading
///   the datagram, and version 0, a Version Negotiation packet, has no Length field and runs to the
///   end;
/// * a header that does not parse, a Length field that runs past the end of the datagram included:
///   `PartialDecode::new` returns an error for both ("packet too short to contain payload length"
///   for the second), and `handle_coalesced` stops there without reading that packet.
///
/// RFC 9000 §12.2 on the packets that end a datagram: "Retry packets (Section 17.2.5), Version
/// Negotiation packets (Section 17.2.1), and packets with a short header (Section 17.3) do not
/// contain a Length field and so cannot be followed by other packets in the same UDP datagram."
/// Trailing zero bytes read as a short header, so they end the walk too, as they end quinn's.
///
/// A datagram with nothing behind its first packet, which is every first flight quinn and Surge
/// send, costs nothing here.
pub(super) fn coalesced_frames(
    keys: &ClientInitialKeys,
    datagram: &[u8],
    first: &InitialHeader,
) -> Option<Vec<Opened>> {
    let mut opened = Vec::new();
    let dcid = &datagram[first.dcid.clone()];
    let mut at = first.packet_end;
    while let Some(packet @ [byte, ..]) = datagram.get(at..) {
        let kind = byte & LONG_PACKET_TYPE;
        if byte & LONG_HEADER_FORM == 0
            || packet.get(1..5) != Some(&QUIC_V1.to_be_bytes()[..])
            || kind == RETRY_PACKET_TYPE
        {
            break;
        }
        let initial = kind == INITIAL_PACKET_TYPE;
        let Some(header) = InitialHeader::parse_long(packet, initial) else {
            break;
        };
        if initial {
            if packet[header.dcid.clone()] != *dcid {
                return None;
            }
            let mut follower = open_with(keys, packet, &header)?;
            follower.packet.shift(at);
            opened.push(follower);
        }
        // `packet_end` is past the header, so the walk always advances; checked addition guards
        // against overflow even under synthetic headers.
        let Some(next) = at.checked_add(header.packet_end) else {
            break;
        };
        at = next;
    }
    Some(opened)
}

/// Removes header protection and packet protection from the Initial packet at the start of
/// `datagram`, whose header is `header`, under `keys`.
///
/// `None` for a packet too short for the keys to be applied or one that does not authenticate;
/// [`decrypt`] says what each means.
fn open_with(keys: &ClientInitialKeys, datagram: &[u8], header: &InitialHeader) -> Option<Opened> {
    let number_end_limit = header.packet_number_offset.checked_add(4)?;

    // The other half, which the cipher's sample size decides.
    let sample_end = number_end_limit.checked_add(keys.header.sample_size())?;
    if sample_end > header.packet_end {
        return None;
    }

    // Only the header and the sample it is unmasked with are copied. Header protection reads up to
    // `sample_end` and writes five bytes inside it, the first byte and the packet number, so the
    // rest of the packet has no reason to be moved: the payload below is taken from the datagram
    // where it already is, and the associated data the AEAD needs is inside this copy. Most Initial
    // headers with their 16-byte sample fit in 160 bytes on the stack; longer Retry or NEW_TOKEN
    // tokens fall back to the heap.
    let mut stack = [0u8; 160];
    let mut heap = Vec::new();
    let head = if sample_end <= stack.len() {
        let slice = &mut stack[..sample_end];
        slice.copy_from_slice(&datagram[..sample_end]);
        slice
    } else {
        heap.extend_from_slice(&datagram[..sample_end]);
        &mut heap[..]
    };
    keys.header.decrypt(header.packet_number_offset, head);

    // The two bits the header protection was hiding.
    let number_length = usize::from(head[0] & 0x03) + 1;
    let number_end = header.packet_number_offset.checked_add(number_length)?;
    if number_end > header.packet_end {
        return None;
    }

    // The truncated packet number, used as the full one. A client's Initial packet numbers start at
    // zero and are still single digits by the time its first flight is complete, so the encoded
    // bits are the whole number. RFC 9000 §17.1 makes the sender include enough of them for a peer
    // that has acknowledged nothing to reconstruct it, and there is nothing to acknowledge yet.
    let mut number = 0u64;
    for byte in &head[header.packet_number_offset..number_end] {
        number = (number << 8) | u64::from(*byte);
    }

    // The AEAD tag is the tail of the payload; a "packet" too short to hold one is not one, and the
    // check is here rather than left to the cipher so that this function is total on its own terms.
    if header.packet_end - number_end < keys.packet.tag_len() {
        return None;
    }

    let ciphertext = &datagram[number_end..header.packet_end];
    // Wrap before AEAD decryption so a failed tag check still returns the buffer to `FRAME_POOL`.
    let mut frames = OpenedFrames::take(ciphertext);
    let plain_len = keys
        .packet
        .decrypt_in_place(number, &head[..number_end], &mut frames.0)
        .ok()?;
    frames.0.truncate(plain_len);
    Some(Opened {
        frames,
        packet: Packet {
            number,
            number_length,
            reserved: head[0] & LONG_RESERVED_BITS,
            scid: header.scid.clone(),
            token: header.token.clone(),
        },
    })
}

/// Default initial capacity of a pooled frame buffer: covers every standard-MTU QUIC Initial
/// payload without reallocation while staying within [`MAX_POOLED_CAP`].
const INITIAL_POOL_CAP: usize = 1500;

/// Maximum buffer capacity retained in [`FRAME_POOL`] on drop; jumbo Initial payloads above this
/// bound are freed immediately instead of pinning large buffers per worker thread.
const MAX_POOLED_CAP: usize = 2048;

/// Maximum buffers kept in [`FRAME_POOL`] per worker thread (at most 8 KiB per thread), enough to
/// cover a first Initial plus coalesced followers without steady-state allocation.
const MAX_POOLED_BUFS: usize = 4;

thread_local! {
    static FRAME_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Decrypted frames of an Initial packet backed by a bounded thread-local buffer pool.
///
/// Wrapping the buffer before AEAD decryption ensures that even failed decryptions return their
/// buffer to [`FRAME_POOL`] on drop, avoiding steady-state heap allocations under unauthenticated
/// Initial floods while keeping `Opened` and `Classified` small on the stack.
pub(super) struct OpenedFrames(Vec<u8>);

impl OpenedFrames {
    fn take(ciphertext: &[u8]) -> Self {
        let mut buf = FRAME_POOL
            .try_with(|pool| pool.try_borrow_mut().ok().and_then(|mut p| p.pop()))
            .ok()
            .flatten()
            .unwrap_or_else(|| Vec::with_capacity(ciphertext.len().max(INITIAL_POOL_CAP)));
        buf.clear();
        buf.extend_from_slice(ciphertext);
        Self(buf)
    }
}

impl Drop for OpenedFrames {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.0);
        if buf.capacity() > 0 && buf.capacity() <= MAX_POOLED_CAP {
            buf.clear();
            let _ = FRAME_POOL.try_with(|pool| {
                if let Ok(mut pool) = pool.try_borrow_mut()
                    && pool.len() < MAX_POOLED_BUFS
                {
                    pool.push(buf);
                }
            });
        }
    }
}

impl Deref for OpenedFrames {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for OpenedFrames {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
impl From<&[u8]> for OpenedFrames {
    fn from(frames: &[u8]) -> Self {
        Self::take(frames)
    }
}

/// One Initial packet the gate opened: its frames, and what the hold compares between the packets
/// of a flight.
pub(crate) struct Opened {
    pub(super) frames: OpenedFrames,
    pub(super) packet: Packet,
}

/// What quinn-proto checks of an Initial packet before it reads the packet's frames into a
/// connection, as the hold compares it between the packets of one flight (`hold::read_alike`).
#[derive(Debug)]
pub(crate) struct Packet {
    /// The Packet Number field once header protection is removed, which the gate opened the packet
    /// under as the whole number.
    pub(crate) number: u64,
    /// How many bytes the Packet Number field takes, one to four.
    pub(crate) number_length: usize,
    /// The Reserved Bits once header protection is removed.
    pub(crate) reserved: u8,
    /// The Source Connection ID, as a range into the datagram.
    pub(crate) scid: Range<usize>,
    /// The Token field, as a range into the datagram.
    pub(crate) token: Range<usize>,
}

impl Packet {
    /// Moves the ranges of a packet read from `datagram[at..]` to the same bytes counted from the
    /// start of `datagram`. They cannot overflow: both lie inside the datagram.
    fn shift(&mut self, at: usize) {
        self.scid = self.scid.start + at..self.scid.end + at;
        self.token = self.token.start + at..self.token.end + at;
    }
}

/// Where the interesting parts of a long header are.
pub(crate) struct InitialHeader {
    /// The Destination Connection ID, as a range into the datagram.
    pub(crate) dcid: Range<usize>,
    /// The Source Connection ID, as a range into the datagram.
    pub(crate) scid: Range<usize>,
    /// The Token field, as a range into the datagram: empty in a packet type without one.
    pub(crate) token: Range<usize>,
    /// Where the Packet Number field starts.
    pub(crate) packet_number_offset: usize,
    /// One past the last byte of this packet, which may be followed by more.
    pub(crate) packet_end: usize,
}

impl InitialHeader {
    /// Reads an Initial header, or `None` if it does not fit what arrived.
    ///
    /// Every field is bounds-checked against the datagram rather than trusted, because all of it is
    /// attacker-chosen and none of it is authenticated yet.
    pub(super) fn parse(datagram: &[u8]) -> Option<Self> {
        Self::parse_long(datagram, true)
    }

    /// Reads the long header at the start of `datagram`, with a Token Length and Token after the
    /// connection IDs when `token` is set, which an Initial has and a Handshake or 0-RTT packet
    /// does not (RFC 9000 §17.2).
    pub(crate) fn parse_long(datagram: &[u8], token: bool) -> Option<Self> {
        let mut at = DCID_LENGTH_OFFSET;

        let dcid_length = usize::from(*datagram.get(at)?);
        at += 1;
        if dcid_length > MAX_CONNECTION_ID {
            return None;
        }
        let dcid = at..at.checked_add(dcid_length)?;
        datagram.get(dcid.clone())?;
        at = dcid.end;

        let scid_length = usize::from(*datagram.get(at)?);
        at += 1;
        if scid_length > MAX_CONNECTION_ID {
            return None;
        }
        let scid = at..at.checked_add(scid_length)?;
        datagram.get(scid.clone())?;
        at = scid.end;

        // The Token Length and Length fields are QUIC varints (RFC 9000 §16).
        let mut token_field = at..at;
        if token {
            let (token_length, read) = peek_varint(datagram.get(at..)?)?;
            at = at.checked_add(read)?;
            token_field = at..at.checked_add(usize::try_from(token_length).ok()?)?;
            datagram.get(token_field.clone())?;
            at = token_field.end;
        }

        let (length, read) = peek_varint(datagram.get(at..)?)?;
        let packet_number_offset = at.checked_add(read)?;
        let packet_end = packet_number_offset.checked_add(usize::try_from(length).ok()?)?;
        if packet_end > datagram.len() {
            return None;
        }

        Some(Self {
            dcid,
            scid,
            token: token_field,
            packet_number_offset,
            packet_end,
        })
    }
}

/// Walks an Initial packet's frames and invokes `visit` for each CRYPTO frame's `(offset, data)`
/// in arrival order without allocating.
///
/// `None` is a frame whose fields do not fit the payload, or a frame type RFC 9000 §17.2.2 does not
/// allow in an Initial packet. Frames are walked rather than searched for, because a frame's length
/// is implied by its type and skipping one wrongly would find CRYPTO data that is not there.
pub(super) fn visit_crypto_frames<'a>(
    payload: &'a [u8],
    mut visit: impl FnMut(u64, &'a [u8]),
) -> Option<()> {
    let mut at = 0usize;

    while at < payload.len() {
        // A zero byte is a whole PADDING frame, and an Initial padded to 1200 bytes can carry a
        // thousand of them, so a run of zeros is skipped in one scan. A PADDING type written in
        // more than one byte starts with a non-zero byte and is read by the general path below.
        if payload[at] == 0 {
            at += zero_run(&payload[at..]);
            continue;
        }
        let (frame, read) = peek_varint(&payload[at..])?;
        at += read;

        match frame {
            FRAME_PADDING | FRAME_PING => {}
            FRAME_ACK | FRAME_ACK_ECN => {
                // Largest Acknowledged, ACK Delay, ACK Range Count, First ACK Range, then two
                // varints per additional range, then three more for the ECN counts (RFC 9000
                // §19.3).
                at = skip_varints(payload, at, 2)?;
                let (ranges, read) = peek_varint(payload.get(at..)?)?;
                at += read;
                at = skip_varints(payload, at, 1)?;
                let ranges = usize::try_from(ranges).ok()?.checked_mul(2)?;
                at = skip_varints(payload, at, ranges)?;
                if frame == FRAME_ACK_ECN {
                    at = skip_varints(payload, at, 3)?;
                }
            }
            FRAME_CRYPTO => {
                let (offset, read) = peek_varint(payload.get(at..)?)?;
                at += read;
                let (length, read) = peek_varint(payload.get(at..)?)?;
                at += read;
                let end = at.checked_add(usize::try_from(length).ok()?)?;
                visit(offset, payload.get(at..end)?);
                at = end;
            }
            FRAME_CONNECTION_CLOSE => {
                // Error Code, Frame Type, Reason Phrase Length, Reason Phrase.
                at = skip_varints(payload, at, 2)?;
                let (reason, read) = peek_varint(payload.get(at..)?)?;
                at += read;
                at = at.checked_add(usize::try_from(reason).ok()?)?;
                if at > payload.len() {
                    return None;
                }
            }
            // Not a frame type an Initial packet may carry. Stop reading rather than guess: what
            // follows is not frames as we understand them.
            _ => return None,
        }
    }

    Some(())
}

/// Walks an Initial packet's frames and returns its CRYPTO frames, each as its offset and data, in
/// the order they came.
#[cfg(test)]
pub(super) fn crypto_frames(payload: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let mut fragments = Vec::new();
    visit_crypto_frames(payload, |offset, bytes| fragments.push((offset, bytes)))?;
    Some(fragments)
}

/// A CRYPTO stream reassembled from offset 0, up to [`MAX_INITIAL_FLIGHT`]: the one reassembly both
/// of the gate's judgements read a ClientHello from.
///
/// The buffer grows to the highest offset seen and a bitmap records which of its bytes have
/// arrived. Inserting a fragment costs its own length, plus what the buffer grows by to reach its
/// end, plus one step for each bitmap word of 64 bytes the contiguous prefix moves into. The buffer
/// and the prefix only move forward, so over a flight's life the growth is at most
/// [`MAX_INITIAL_FLIGHT`] bytes and the prefix takes at most one step per 64 of them, and no
/// arrangement of fragments costs more: no fragment list to sort, no interval list to merge. The
/// bitmap is read and set a word at a time, and bytes that have all arrived are compared as one
/// slice.
#[derive(Default)]
pub(crate) struct Stream {
    data: Vec<u8>,
    /// One bit per byte of `data`: set once the byte has arrived.
    have: Vec<u64>,
    /// How many bytes from offset 0 have all arrived.
    prefix: usize,
}

/// A fragment that cannot join the stream.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// It reaches past [`MAX_INITIAL_FLIGHT`].
    TooLong,
    /// It disagrees with bytes already there.
    Conflict,
}

impl Stream {
    /// The bytes of room in the buffer and the bitmap, for the test that weighs the hold.
    pub(super) fn room(&self) -> usize {
        self.data.capacity() + self.have.capacity() * 8
    }

    /// What the buffer and the bitmap count: their lengths, not their capacity.
    pub(crate) fn footprint(&self) -> usize {
        self.data.len() + self.have.len() * 8
    }

    /// What [`Stream::footprint`] would be once the buffer reaches `end`.
    pub(super) fn footprint_at(&self, end: usize) -> usize {
        let end = end.max(self.data.len());
        end + end.div_ceil(64) * 8
    }

    /// Adds `bytes` at `offset`.
    ///
    /// A byte that is already there must be the same byte again. RFC 9000 §2.2: "The data at a
    /// given offset MUST NOT change if it is sent multiple times; an endpoint MAY treat receipt of
    /// different data at the same offset within a stream as a connection error of type
    /// PROTOCOL_VIOLATION." and §19.6: "CRYPTO frames are functionally identical to STREAM frames,
    /// except that they do not bear a stream identifier". Refusing the difference is what makes the
    /// ClientHello judged by the gate the one quinn hands libssl, whatever order quinn's own
    /// reassembly takes the overlapping fragments in.
    pub(crate) fn insert(&mut self, offset: u64, bytes: &[u8]) -> Result<(), Refused> {
        let Range { start, end } = fragment_range(offset, bytes.len())?;
        // An empty fragment carries nothing, and must not grow the buffer to its offset.
        if bytes.is_empty() {
            return Ok(());
        }
        // Checked whole before anything is written, so a refused fragment leaves the stream as it
        // was. Only a byte whose bit is set has arrived: the buffer holds a zero in place of one
        // that has not.
        let known = end.min(self.data.len());
        if start < known {
            for (word, range, bits) in words(start, known) {
                let arrived = self.have[word] & bits;
                if arrived == 0 {
                    continue;
                }
                let new = &bytes[range.start - start..range.end - start];
                let conflict = if arrived == bits {
                    self.data[range] != *new
                } else {
                    // Some of this word's bytes have arrived and some have not, so each one is
                    // checked against its own bit.
                    let base = word * 64;
                    range.zip(new).any(|(at, byte)| {
                        arrived & (1 << (at - base)) != 0 && self.data[at] != *byte
                    })
                };
                if conflict {
                    return Err(Refused::Conflict);
                }
            }
        }
        if end > self.data.len() {
            self.data.resize(end, 0);
            self.have.resize(end.div_ceil(64), 0);
        }
        self.data[start..end].copy_from_slice(bytes);
        for (word, _, bits) in words(start, end) {
            self.have[word] |= bits;
        }
        // The bits past the end of the buffer are never set, so the prefix stops at the buffer's
        // end at the latest.
        while self.prefix < self.data.len() {
            let bit = self.prefix % 64;
            let run = low_ones(self.have[self.prefix / 64] >> bit);
            self.prefix += run;
            if bit + run < 64 {
                break;
            }
        }
        Ok(())
    }

    /// The bytes from offset 0 that have all arrived.
    pub(crate) fn contiguous(&self) -> &[u8] {
        &self.data[..self.prefix]
    }
}

/// The bytes of a [`Stream`] that a CRYPTO fragment of `len` bytes at `offset` covers, or
/// [`Refused::TooLong`] when it reaches past [`MAX_INITIAL_FLIGHT`], an empty fragment included.
pub(crate) fn fragment_range(offset: u64, len: usize) -> Result<Range<usize>, Refused> {
    let start = usize::try_from(offset).map_err(|_| Refused::TooLong)?;
    let end = start.checked_add(len).ok_or(Refused::TooLong)?;
    if end > MAX_INITIAL_FLIGHT {
        return Err(Refused::TooLong);
    }
    Ok(start..end)
}

/// How many zero bytes `bytes` starts with, compared eight at a time.
pub(crate) fn zero_run(bytes: &[u8]) -> usize {
    let (words, _) = bytes.as_chunks::<8>();
    let whole = words.iter().take_while(|word| **word == [0; 8]).count() * 8;
    whole + bytes[whole..].iter().take_while(|byte| **byte == 0).count()
}

/// The words of a [`Stream`]'s bitmap that the bytes `start..end` fall in.
///
/// Each item is a word's index, the bytes of `start..end` inside that word, and the bits of those
/// bytes. `start` is below `end`.
pub(crate) fn words(start: usize, end: usize) -> impl Iterator<Item = (usize, Range<usize>, u64)> {
    (start / 64..end.div_ceil(64)).map(move |word| {
        let base = word * 64;
        let bytes = start.max(base)..end.min(base + 64);
        let count = bytes.end - bytes.start;
        let bits = (u64::MAX >> (64 - count)) << (bytes.start - base);
        (word, bytes, bits)
    })
}

/// How many of the low bits of `word` are set, as a count of bytes.
fn low_ones(word: u64) -> usize {
    // At most 64, which every `usize` holds, so the fallback is never taken.
    usize::try_from(word.trailing_ones()).unwrap_or(64)
}

/// Advances past `count` varints, or `None` if they do not all fit.
fn skip_varints(payload: &[u8], mut at: usize, count: usize) -> Option<usize> {
    for _ in 0..count {
        let (_, read) = peek_varint(payload.get(at..)?)?;
        at = at.checked_add(read)?;
    }
    Some(at)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod boundary_tests {
    use super::{InitialHeader, QUIC_V1, coalesced_frames};

    #[test]
    fn coalesced_frames_handles_boundary_packet_end_and_trailing_handshake() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let keys = crate::tls::client_initial_keys(&dcid);

        let mut datagram = vec![0xc0];
        datagram.extend_from_slice(&QUIC_V1.to_be_bytes());
        datagram.push(u8::try_from(dcid.len()).unwrap());
        datagram.extend_from_slice(&dcid);
        let first_max = InitialHeader {
            dcid: 6..6 + dcid.len(),
            scid: 6..6,
            token: 6..6,
            packet_number_offset: 6 + dcid.len(),
            packet_end: usize::MAX,
        };
        assert!(coalesced_frames(&keys, &datagram, &first_max).is_some_and(|v| v.is_empty()));

        // A Handshake packet packed to the exact end of the datagram advances `at` cleanly.
        let first_end = datagram.len();
        datagram.push(0xe0);
        datagram.extend_from_slice(&QUIC_V1.to_be_bytes());
        datagram.push(0);
        datagram.push(0);
        datagram.push(2);
        datagram.extend_from_slice(&[0xaa, 0xbb]);
        let first = InitialHeader {
            dcid: 6..6 + dcid.len(),
            scid: 6..6,
            token: 6..6,
            packet_number_offset: first_end,
            packet_end: first_end,
        };
        assert!(coalesced_frames(&keys, &datagram, &first).is_some_and(|v| v.is_empty()));
    }
}
