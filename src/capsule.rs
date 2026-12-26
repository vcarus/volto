//! The Capsule Protocol (RFC 9297 §3).
//!
//! When a request stream carries `Capsule-Protocol: ?1`, its body is not a representation but a
//! sequence of capsules:
//!
//! ```text
//! Capsule Type (varint) | Capsule Length (varint) | Capsule Value
//! ```
//!
//! Two properties make this awkward and are the reason this module exists:
//!
//! * **Capsules do not align with stream chunks.** A capsule may be split across any number of
//!   reads, and one read may contain many capsules. The decoder is therefore a state machine fed
//!   arbitrary chunks, and the tests below feed it a byte at a time to prove it.
//! * **Unknown capsule types must be skipped, not rejected** (RFC 9297 §3.2), which is what lets
//!   the protocol be extended. Skipping uses the declared length, so a decoder that cannot skip
//!   cannot resynchronise.
//!
//! Length is a varint and so may declare up to 2^62 bytes, so a known type's value is bounded
//! ([`MAX_DATAGRAM_CAPSULE_VALUE`]) and an unknown type's is discarded as it arrives.
//!
//! A decoder reads DATAGRAM capsules, or, built with `CapsuleDecoder::keeping`, the capsules of a
//! few private types whose values are a handful of varints, and skips every other type.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::datagram::{CONTEXT_ID_UDP_PAYLOAD, MAX_UDP_PAYLOAD};
use crate::h3api::{Code, DATA_HEADER_ROOM};
use crate::varint::{self, TypeLength};

/// DATAGRAM capsule type (RFC 9297 §3.5).
pub const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;

/// Largest DATAGRAM capsule value accepted.
///
/// A DATAGRAM capsule value (RFC 9297 §3.5) for CONNECT-UDP is a Context ID varint followed by the
/// payload (RFC 9298 §5), and beyond this the payload could not be a UDP datagram.
///
/// The refusal is this crate's own, not the RFC's. RFC 9298 §5 says: "An endpoint that receives an
/// HTTP Datagram using Context ID zero whose UDP Proxying Payload field is longer than 65527 MUST
/// abort the corresponding stream." That MUST is about Context ID zero, and the Context ID is the
/// first varint *inside* the value, so it is not known yet: this bound is read off the declared
/// capsule length, before any of the value. `CapsuleDecoder::next_udp_capsule` is where §5's own
/// rule is applied, on a payload whose Context ID has been read. Aborting here anyway is the memory
/// bound below: learning the Context ID would mean buffering the whole value first, and a non-zero
/// one names an extension this crate has not negotiated.
///
/// It is also the decoder's memory bound: a value is buffered whole, because a UDP payload cannot
/// be forwarded piecewise, until it completes or the session's idle timeout ends it (D99).
pub const MAX_DATAGRAM_CAPSULE_VALUE: u64 = 8 + varint::len_u64(MAX_UDP_PAYLOAD);

/// Why a capsule sequence could not be decoded.
///
/// Both ends of a CONNECT-UDP tunnel answer each of these by resetting the stream, and the variant
/// decides the code (`Error::code`). [`Error::MalformedDatagram`] draws `H3_MESSAGE_ERROR`: RFC
/// 9297 §3.3 says "a Capsule payload that terminates before the end of the identified fields MUST
/// be treated as it if were a malformed or incomplete message", and RFC 9114 §4.1.2 answers one
/// with that code. [`Error::DatagramTooLarge`] is this crate's own bound and draws
/// `H3_DATAGRAM_ERROR` (0x33), which RFC 9297 §5.2 registers for a "Datagram or Capsule Protocol
/// parse error". [`Error::PayloadTooLarge`] is RFC 9298 §5's rule, which
/// `CapsuleDecoder::next_udp_capsule` applies, and draws the same code. A stream that ends
/// part-way through a capsule is not one of these: the tunnel learns of it from
/// [`CapsuleDecoder::at_capsule_boundary`] and answers with `H3_MESSAGE_ERROR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A DATAGRAM capsule declared more bytes than a UDP payload can hold.
    DatagramTooLarge {
        /// The declared capsule length.
        length: u64,
    },
    /// A DATAGRAM capsule's value ended before its Context ID.
    MalformedDatagram,
    /// A DATAGRAM capsule with Context ID 0 carried a payload longer than [`MAX_UDP_PAYLOAD`].
    PayloadTooLarge {
        /// The payload's length.
        length: usize,
    },
}

impl Error {
    /// The code the stream is reset with for this error.
    pub(crate) fn code(self) -> Code {
        match self {
            Self::MalformedDatagram => Code::H3_MESSAGE_ERROR,
            Self::DatagramTooLarge { .. } | Self::PayloadTooLarge { .. } => Code::H3_DATAGRAM_ERROR,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DatagramTooLarge { length } => {
                write!(f, "DATAGRAM capsule of {length} bytes is too large")
            }
            Self::MalformedDatagram => write!(f, "DATAGRAM capsule has no context id"),
            Self::PayloadTooLarge { length } => {
                write!(f, "UDP payload of {length} bytes is too large")
            }
        }
    }
}

impl std::error::Error for Error {}

/// A decoded capsule.
///
/// Only the types this proxy acts on appear here; everything else is skipped inside the decoder and
/// never surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capsule {
    /// A DATAGRAM capsule (RFC 9297 §3.5).
    Datagram {
        /// Payload interpretation; 0 is a raw UDP payload.
        context_id: u64,
        /// Everything after the Context ID.
        payload: Bytes,
    },
}

/// A DATAGRAM capsule as the request stream of a CONNECT-UDP tunnel carries it
/// ([`CapsuleDecoder::next_udp_capsule`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpCapsule {
    /// A UDP payload: Context ID 0, and at most [`MAX_UDP_PAYLOAD`] bytes.
    Payload(Bytes),
    /// A capsule with another Context ID, which the tunnel drops. The id is for a log line.
    OtherContext(u64),
}

/// The longest value a decoder built with [`CapsuleDecoder::keeping`] takes of a type it keeps:
/// room for eight varints of the longest form. A longer one is skipped as an unknown type is.
pub(crate) const MAX_KEPT_VALUE: u64 = 64;

/// Where the decoder is in the capsule sequence.
#[derive(Debug)]
enum State {
    /// Between capsules, reading a Type and Length.
    Header,
    /// Collecting the value of a capsule we intend to act on.
    Value {
        capsule_type: u64,
        /// Total value length.
        length: usize,
    },
    /// Discarding the value of an unknown capsule type.
    Skip {
        /// Value bytes still to discard.
        remaining: u64,
    },
}

/// Operating mode of a [`CapsuleDecoder`].
#[derive(Debug, Clone, Copy)]
enum Mode {
    /// Decodes DATAGRAM capsules (RFC 9297 section 3.5) and skips all other types.
    Datagram,
    /// Decodes only the listed non-empty private capsule types, skipping DATAGRAM and all others.
    Kept(&'static [u64]),
}

/// An incremental capsule decoder.
///
/// Feed it chunks with [`CapsuleDecoder::push`], then drain with [`CapsuleDecoder::next_capsule`]
/// until it yields `None`.
///
/// A capsule that lies whole inside one chunk is cut out of that chunk, so its payload is a slice
/// of the chunk and no byte is copied. Only a capsule split across chunks is copied, into the
/// decoder's own storage: a header into a fixed array of 16 bytes, or a DATAGRAM value of at most
/// [`MAX_DATAGRAM_CAPSULE_VALUE`] bytes into a buffer that grows geometrically with the bytes
/// received and never past the declared length. When `next_capsule` returns `Ok(None)` the decoder
/// no longer refers to any chunk it was given, so what it holds between chunks is that storage
/// alone.
#[derive(Debug)]
pub struct CapsuleDecoder {
    /// The undecoded rest of the last chunk pushed.
    chunk: Bytes,
    /// The start of a header that an earlier chunk ended inside.
    header: TypeLength,
    /// The start of a DATAGRAM value that an earlier chunk ended inside.
    partial: BytesMut,
    state: State,
    /// Whether this decoder returns DATAGRAM capsules or a fixed set of private capsule types.
    mode: Mode,
}

impl Default for CapsuleDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl CapsuleDecoder {
    /// A decoder positioned at the start of a capsule sequence.
    pub fn new() -> Self {
        Self {
            chunk: Bytes::new(),
            header: TypeLength::default(),
            partial: BytesMut::new(),
            state: State::Header,
            mode: Mode::Datagram,
        }
    }

    /// A decoder that returns the capsules of `types` alone, each with a value of at most
    /// [`MAX_KEPT_VALUE`] bytes, through [`Self::next_kept`], and skips every other type, DATAGRAM
    /// among them.
    pub(crate) fn keeping(types: &'static [u64]) -> Self {
        debug_assert!(
            !types.is_empty(),
            "keeping requires at least one capsule type"
        );
        Self {
            mode: Mode::Kept(types),
            ..Self::new()
        }
    }

    /// Adds a received chunk. Any number of bytes, split anywhere.
    ///
    /// Taken by value because capsules are cut out of it. The caller drains the decoder before the
    /// next push. A push before that is still decoded correctly, but the undecoded rest of the
    /// earlier chunk is copied in front of the new one.
    pub fn push(&mut self, chunk: Bytes) {
        if self.chunk.is_empty() {
            self.chunk = chunk;
            return;
        }
        let mut joined = BytesMut::with_capacity(self.chunk.len() + chunk.len());
        joined.extend_from_slice(&self.chunk);
        joined.extend_from_slice(&chunk);
        self.chunk = joined.freeze();
    }

    /// Whether the sequence is currently between capsules.
    ///
    /// False at end of stream means the peer stopped mid-capsule, which RFC 9297 §3.3 makes a
    /// malformed message.
    pub fn at_capsule_boundary(&self) -> bool {
        // A spent `Skip` is never seen here: `next_capsule` turns it into `Header` before it
        // returns.
        matches!(self.state, State::Header)
            && self.header.held() == 0
            && self.partial.is_empty()
            && self.chunk.is_empty()
    }

    /// The number of bytes the decoder is currently holding.
    ///
    /// That is the undecoded rest of the last chunk, which is empty once
    /// [`CapsuleDecoder::next_capsule`] has returned `Ok(None)`, plus the start of a header or a
    /// DATAGRAM value that a chunk ended inside. A complete header is consumed, and the value of an
    /// unknown capsule type is discarded as it arrives, so neither is held. This is what a test
    /// needs to tell a decoder that skips an unknown capsule from one that buffers its value and
    /// returns the same `Ok(None)` either way.
    pub fn buffered_len(&self) -> usize {
        self.header.held() + self.partial.len() + self.chunk.len()
    }

    /// Snapshot of `(state_tag, header_held, partial_len, skip_remaining)` for formal BFS checks
    /// (`0 = Header`, `1 = Value`, `2 = Skip`).
    #[cfg(test)]
    pub(crate) fn state_kind_for_tests(&self) -> (u8, usize, usize, u64) {
        let (tag, remaining) = match self.state {
            State::Header => (0, 0),
            State::Value { .. } => (1, 0),
            State::Skip { remaining } => (2, remaining),
        };
        (tag, self.header.held(), self.partial.len(), remaining)
    }

    /// Decodes the next capsule of interest.
    ///
    /// `Ok(None)` means more bytes are needed, not an error. Unknown capsule types are consumed
    /// internally and never returned.
    pub fn next_capsule(&mut self) -> Result<Option<Capsule>, Error> {
        // A decoder built with `new` keeps DATAGRAM capsules and nothing else.
        let Some((_, mut value)) = self.next_value()? else {
            return Ok(None);
        };
        let context_id = varint::take_varint(&mut value).ok_or(Error::MalformedDatagram)?;
        Ok(Some(Capsule::Datagram {
            context_id,
            payload: value,
        }))
    }

    /// The type and value of the next capsule of a type the decoder keeps ([`Self::keeping`]).
    ///
    /// `None` means more bytes are needed, as for [`Self::next_capsule`]. Such a decoder skips
    /// every DATAGRAM capsule, so it meets none of the errors that type has.
    pub(crate) fn next_kept(&mut self) -> Option<(u64, Bytes)> {
        self.next_value().ok().flatten()
    }

    /// The next capsule the decoder keeps, as its type and value.
    fn next_value(&mut self) -> Result<Option<(u64, Bytes)>, Error> {
        let next = self.decode();
        // An empty slice still refers to the chunk it was cut from, and would keep that whole chunk
        // allocated.
        if self.chunk.is_empty() {
            self.chunk = Bytes::new();
        }
        next
    }

    /// Decodes the next capsule as both ends of a CONNECT-UDP tunnel read its request stream.
    ///
    /// As [`Self::next_capsule`], with RFC 9298 §5's rules for the payload:
    ///
    //= https://www.rfc-editor.org/rfc/rfc9298#section-5
    //# An endpoint that
    //# receives an HTTP Datagram using Context ID zero whose UDP Proxying
    //# Payload field is longer than 65527 MUST abort the corresponding
    //# stream.
    ///
    /// Such a payload is [`Error::PayloadTooLarge`], whose code is `H3_DATAGRAM_ERROR`. A capsule
    /// with another Context ID is [`UdpCapsule::OtherContext`], for the caller to drop: this crate
    /// registers no other Context ID, and the same section says "If an HTTP/3 Datagram that carries
    /// an unknown Context ID is received, the receiver SHALL either drop that datagram silently or
    /// buffer it temporarily (on the order of a round trip) while awaiting the registration of the
    /// corresponding Context ID."
    pub fn next_udp_capsule(&mut self) -> Result<Option<UdpCapsule>, Error> {
        match self.next_capsule()? {
            None => Ok(None),
            Some(Capsule::Datagram {
                context_id: CONTEXT_ID_UDP_PAYLOAD,
                payload,
            }) if payload.len() > MAX_UDP_PAYLOAD => Err(Error::PayloadTooLarge {
                length: payload.len(),
            }),
            Some(Capsule::Datagram {
                context_id: CONTEXT_ID_UDP_PAYLOAD,
                payload,
            }) => Ok(Some(UdpCapsule::Payload(payload))),
            Some(Capsule::Datagram { context_id, .. }) => {
                Ok(Some(UdpCapsule::OtherContext(context_id)))
            }
        }
    }

    fn decode(&mut self) -> Result<Option<(u64, Bytes)>, Error> {
        loop {
            match self.state {
                State::Skip { remaining } => {
                    if remaining == 0 {
                        self.state = State::Header;
                        continue;
                    }
                    if self.chunk.is_empty() {
                        return Ok(None);
                    }
                    // Discard as it arrives: an unknown capsule is never accumulated, however large
                    // it claims to be.
                    let (discard, left) = varint::take_from(remaining, self.chunk.len());
                    self.chunk.advance(discard);
                    self.state = State::Skip { remaining: left };
                }

                State::Header => {
                    let Some((capsule_type, length)) = self.header.take(&mut self.chunk) else {
                        return Ok(None);
                    };

                    let (keeps, bound) = match self.mode {
                        Mode::Datagram => (
                            capsule_type == CAPSULE_TYPE_DATAGRAM,
                            MAX_DATAGRAM_CAPSULE_VALUE,
                        ),
                        Mode::Kept(types) => (types.contains(&capsule_type), MAX_KEPT_VALUE),
                    };
                    let within = usize::try_from(length).ok().filter(|_| length <= bound);
                    self.state = match within {
                        _ if !keeps => State::Skip { remaining: length },
                        Some(value) => State::Value {
                            capsule_type,
                            length: value,
                        },
                        None if matches!(self.mode, Mode::Datagram) => {
                            return Err(Error::DatagramTooLarge { length });
                        }
                        None => State::Skip { remaining: length },
                    };
                }

                State::Value {
                    capsule_type,
                    length,
                } => {
                    let Some(value) = self.take_value(length) else {
                        return Ok(None);
                    };
                    self.state = State::Header;
                    return Ok(Some((capsule_type, value)));
                }
            }
        }
    }

    /// Takes a value of `length` bytes once all of it is here.
    ///
    /// A value inside the chunk is cut out of it. A value the chunk ends inside is collected in
    /// `partial`, which grows geometrically as bytes arrive up to `length` so a split capsule
    /// declaring a large length cannot pin that allocation on its first byte, and is handed over
    /// whole when its last byte arrives.
    fn take_value(&mut self, length: usize) -> Option<Bytes> {
        if self.partial.is_empty() && self.chunk.len() >= length {
            return Some(self.chunk.split_to(length));
        }
        if self.chunk.is_empty() {
            return None;
        }
        let take = (length - self.partial.len()).min(self.chunk.len());
        let needed = self.partial.len() + take;
        if needed > self.partial.capacity() {
            let grown = needed.max(self.partial.len().saturating_mul(2)).min(length);
            self.partial.reserve(grown - self.partial.len());
        }
        self.partial.extend_from_slice(&self.chunk[..take]);
        self.chunk.advance(take);
        if self.partial.len() < length {
            return None;
        }
        Some(std::mem::take(&mut self.partial).freeze())
    }
}

/// The length of the header of a DATAGRAM capsule (RFC 9297 §3.5) that carries `payload_len` bytes
/// under `context_id`: the type, the length and the Context ID, each a varint.
pub(crate) fn datagram_header_len(context_id: u64, payload_len: usize) -> usize {
    varint::varint_len(CAPSULE_TYPE_DATAGRAM)
        + varint::varint_len(datagram_value_len(context_id, payload_len))
        + varint::varint_len(context_id)
}

/// The longest header [`datagram_header_len`] gives for a UDP payload under Context ID 0: one byte
/// of type, four of length and one of Context ID. The length is four bytes because a value of up to
/// 65528 bytes is past the two-byte varint's 16383.
pub(crate) const UDP_DATAGRAM_HEADER_MAX: usize = 6;

/// Writes the header of a DATAGRAM capsule into `header`, which is exactly [`datagram_header_len`]
/// bytes long. The payload is not touched: a caller that already holds it behind room of its own
/// writes the header in front of it and copies nothing.
///
/// # Panics
///
/// If `header` is shorter than [`datagram_header_len`].
pub(crate) fn put_datagram_header(mut header: &mut [u8], context_id: u64, payload_len: usize) {
    varint::put_varint(&mut header, CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut header, datagram_value_len(context_id, payload_len));
    varint::put_varint(&mut header, context_id);
}

/// The Capsule Length of a DATAGRAM capsule: the Context ID and the payload.
fn datagram_value_len(context_id: u64, payload_len: usize) -> u64 {
    varint::len_u64(varint::varint_len(context_id) + payload_len)
}

/// `payload` as the block `Writer::send_data_in_place` takes: [`DATA_HEADER_ROOM`] bytes of room,
/// then a DATAGRAM capsule with Context ID 0 that carries a copy of `payload`.
///
/// For a payload with no room for the headers in front of it. A server session writes the headers
/// in front of its packet instead, when its block left room for them.
pub(crate) fn udp_payload_block(payload: &[u8]) -> BytesMut {
    let header = datagram_header_len(CONTEXT_ID_UDP_PAYLOAD, payload.len());
    let mut block = BytesMut::with_capacity(DATA_HEADER_ROOM + header + payload.len());
    block.resize(DATA_HEADER_ROOM + header, 0);
    put_datagram_header(
        &mut block[DATA_HEADER_ROOM..],
        CONTEXT_ID_UDP_PAYLOAD,
        payload.len(),
    );
    block.extend_from_slice(payload);
    block
}

/// Encodes a DATAGRAM capsule (RFC 9297 §3.5) into a buffer of its own.
///
/// The server does not use this: `tunnel::udp` writes the header in front of a packet it already
/// holds, with `put_datagram_header`. This form is for the tests and the fuzz targets, which build
/// the capsules a client sends.
pub fn encode_datagram(context_id: u64, payload: &[u8]) -> Bytes {
    let header = datagram_header_len(context_id, payload.len());
    let mut buf = BytesMut::zeroed(header);
    put_datagram_header(&mut buf, context_id, payload.len());
    buf.put_slice(payload);

    buf.freeze()
}

#[cfg(test)]
mod tests;
