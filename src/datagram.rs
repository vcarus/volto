//! HTTP Datagram payload coding (RFC 9297).
//!
//! An HTTP/3 datagram carried in a QUIC DATAGRAM frame is:
//!
//! ```text
//! Quarter Stream ID (varint) | Context ID (varint) | payload
//! ```
//!
//! The **Quarter Stream ID** is the request stream's id divided by four (RFC 9297 §2.1), not the
//! stream id itself. Getting this wrong makes every UDP session after the first on a connection
//! misroute. The unit tests below pin the relationship.
//!
//! For CONNECT-UDP the Context ID is 0, meaning "the payload is a raw UDP datagram" (RFC 9298 §4).
//!
//! `UdpPayloadBuf` holds a payload behind room for its prefix, so that the client encodes a
//! datagram in the buffer the payload was copied into.
//!
//! `Count` is the tally of UDP payloads in one direction that the close lines of the server's UDP
//! session and of the client's UDP association report.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::varint::{put_varint, take_varint, varint_len};

/// Context ID for an unmodified UDP payload (RFC 9298 §4).
pub const CONTEXT_ID_UDP_PAYLOAD: u64 = 0;

/// Largest UDP payload that can be represented (RFC 9298 §5).
///
/// A UDP datagram's length field covers the 8-byte header, so the payload cannot exceed
/// `65535 - 8`.
pub const MAX_UDP_PAYLOAD: usize = 65527;

/// Largest legal Quarter Stream ID (RFC 9297 §2.1).
///
/// RFC 9297 §2.1, quoted at `h3::router::route_datagram`: a varint can carry more, so the excess is
/// rejected here.
pub const MAX_QUARTER_STREAM_ID: u64 = (1 << 60) - 1;

/// Why a datagram could not be decoded.
///
/// The three cases are kept apart because RFC 9297 §2.1 treats them differently: the two that are
/// about the Quarter Stream ID field are connection errors, while a Context ID that does not parse
/// is not covered by any such rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The payload was too short to hold a Quarter Stream ID.
    MissingQuarterStreamId,
    /// The Quarter Stream ID is larger than [`MAX_QUARTER_STREAM_ID`].
    QuarterStreamIdTooLarge(u64),
    /// The Quarter Stream ID parsed, but the Context ID varint did not.
    MissingContextId,
}

impl DecodeError {
    /// Whether RFC 9297 §2.1 requires the whole connection to be closed.
    ///
    /// Two MUSTs, both about the Quarter Stream ID field: a value above 2^60-1, and a payload too
    /// short to parse it. Both are quoted where they are acted on, in `h3::router::route_datagram`
    /// (D79).
    ///
    /// A truncated Context ID is deliberately *not* one of them. Nothing in RFC 9298 §5 says what
    /// to do with it, so dropping the datagram is legitimate, and escalating a droppable condition
    /// into a connection error would hand the peer a way to kill every session at once.
    pub fn is_connection_error(self) -> bool {
        matches!(
            self,
            Self::MissingQuarterStreamId | Self::QuarterStreamIdTooLarge(_)
        )
    }
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingQuarterStreamId => {
                write!(f, "datagram ended before its quarter stream id")
            }
            Self::QuarterStreamIdTooLarge(value) => write!(
                f,
                "quarter stream id {value} exceeds the legal maximum {MAX_QUARTER_STREAM_ID}"
            ),
            Self::MissingContextId => write!(f, "datagram ended before its context id"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// A decoded HTTP/3 datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// Request stream id divided by four (RFC 9297 §2.1).
    pub quarter_stream_id: u64,
    /// Payload interpretation; 0 is a raw UDP payload.
    pub context_id: u64,
    /// Everything after the two varints.
    pub payload: Bytes,
}

/// The Quarter Stream ID identifying the session on `stream_id`.
///
/// RFC 9297 §2.1: request streams are the client-initiated bidirectional streams, whose ids are
/// multiples of four, so dividing by four loses nothing.
#[inline]
pub fn quarter_stream_id(stream_id: u64) -> u64 {
    stream_id >> 2
}

/// The length of the bytes in front of a raw UDP payload: the Quarter Stream ID and the Context ID
/// 0, each as a varint.
///
/// Constant for a session, because both values are. [`put_udp_payload_prefix`] writes exactly this
/// many bytes.
pub(crate) fn udp_payload_prefix_len(quarter_stream_id: u64) -> usize {
    varint_len(quarter_stream_id) + varint_len(CONTEXT_ID_UDP_PAYLOAD)
}

/// Writes the bytes [`encode_udp_payload`] puts in front of a raw UDP payload.
///
/// For a caller that receives the payload straight behind this prefix in a buffer of its own, so
/// the datagram is never copied. The prefix and the payload together are byte for byte what
/// [`encode_udp_payload`] returns.
///
/// # Panics
///
/// As [`put_varint`] does, if `buf` cannot hold the prefix.
pub(crate) fn put_udp_payload_prefix(buf: &mut impl BufMut, quarter_stream_id: u64) {
    put_varint(buf, quarter_stream_id);
    put_varint(buf, CONTEXT_ID_UDP_PAYLOAD);
}

/// The largest [`udp_payload_prefix_len`]: an 8-byte Quarter Stream ID varint and the 1-byte
/// Context ID 0.
pub(crate) const UDP_PAYLOAD_PREFIX_MAX: usize = 9;

/// A raw UDP payload in a buffer of its own, behind [`UDP_PAYLOAD_PREFIX_MAX`] bytes of room.
///
/// [`Self::encode`] writes the datagram prefix into the room and gives the datagram in the same
/// allocation, so the payload is copied once, into this buffer, and not again.
#[derive(Debug)]
pub(crate) struct UdpPayloadBuf(BytesMut);

impl UdpPayloadBuf {
    /// A copy of `payload` behind the room, in one allocation of exactly its size.
    pub(crate) fn copy_from(payload: &[u8]) -> Self {
        let mut buf = BytesMut::with_capacity(UDP_PAYLOAD_PREFIX_MAX + payload.len());
        buf.resize(UDP_PAYLOAD_PREFIX_MAX, 0);
        buf.extend_from_slice(payload);
        Self(buf)
    }

    /// The payload, without the room.
    pub(crate) fn payload(&self) -> &[u8] {
        &self.0[UDP_PAYLOAD_PREFIX_MAX..]
    }

    /// The datagram [`encode_udp_payload`] makes of the payload, in this buffer.
    ///
    /// The prefix is written at the end of the room, and the room in front of it is cut off. The
    /// buffer was allocated for exactly its contents, so it becomes a `Bytes` with no allocation.
    pub(crate) fn encode(mut self, quarter_stream_id: u64) -> Bytes {
        let skip = UDP_PAYLOAD_PREFIX_MAX - udp_payload_prefix_len(quarter_stream_id);
        put_udp_payload_prefix(
            &mut &mut self.0[skip..UDP_PAYLOAD_PREFIX_MAX],
            quarter_stream_id,
        );
        self.0.advance(skip);
        self.0.freeze()
    }
}

/// Encodes a datagram for `quarter_stream_id` carrying a raw UDP payload.
pub fn encode_udp_payload(quarter_stream_id: u64, payload: &[u8]) -> Bytes {
    encode(quarter_stream_id, CONTEXT_ID_UDP_PAYLOAD, payload)
}

/// Encodes an HTTP/3 datagram.
pub fn encode(quarter_stream_id: u64, context_id: u64, payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(
        varint_len(quarter_stream_id) + varint_len(context_id) + payload.len(),
    );
    put_varint(&mut buf, quarter_stream_id);
    put_varint(&mut buf, context_id);
    buf.put_slice(payload);
    buf.freeze()
}

/// The number of bytes [`encode`] will produce.
///
/// Only tests and the `datagram` fuzz target call it: they size packets against quinn's datagram
/// limit with it, or check it against what [`encode`] built. The server's send path writes the
/// prefix in place and measures the packet it built (`tunnel::udp`'s `PacketBlock`).
pub fn encoded_len(quarter_stream_id: u64, context_id: u64, payload_len: usize) -> usize {
    varint_len(quarter_stream_id) + varint_len(context_id) + payload_len
}

/// Decodes an HTTP/3 datagram, sharing the payload buffer rather than copying.
///
/// The Quarter Stream ID is validated here rather than by the caller: RFC 9297 §2.1 makes an
/// out-of-range value a connection error, which is only distinguishable from "no session owns this
/// id" if decoding says so.
pub fn decode(mut datagram: Bytes) -> Result<Datagram, DecodeError> {
    let quarter_stream_id =
        take_varint(&mut datagram).ok_or(DecodeError::MissingQuarterStreamId)?;
    if quarter_stream_id > MAX_QUARTER_STREAM_ID {
        return Err(DecodeError::QuarterStreamIdTooLarge(quarter_stream_id));
    }

    let context_id = take_varint(&mut datagram).ok_or(DecodeError::MissingContextId)?;

    Ok(Datagram {
        quarter_stream_id,
        context_id,
        payload: datagram,
    })
}

/// UDP payloads and their bytes, carried in one direction: what a close line reports for a
/// direction of the server's UDP session and of the client's UDP association.
///
/// Saturating, so a count that could ever reach the top stays there rather than wrapping to a small
/// number or panicking in a debug build.
#[derive(Debug, Default)]
pub(crate) struct Count {
    /// Payloads counted.
    pub(crate) datagrams: u64,
    /// Their bytes, without any header.
    pub(crate) bytes: u64,
}

impl Count {
    /// Counts one payload of `len` bytes.
    pub(crate) fn add(&mut self, len: usize) {
        self.datagrams = self.datagrams.saturating_add(1);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::varint::VARINT_MAX;

    /// A count adds one payload and its length per call, and stops at the top instead of wrapping.
    #[test]
    fn a_count_adds_payloads_and_saturates() {
        let mut count = Count::default();
        count.add(0);
        count.add(1200);
        assert_eq!((count.datagrams, count.bytes), (2, 1200));

        let mut full = Count {
            datagrams: u64::MAX,
            bytes: u64::MAX - 1,
        };
        full.add(5);
        assert_eq!((full.datagrams, full.bytes), (u64::MAX, u64::MAX));
    }

    #[test]
    fn quarter_stream_id_is_the_stream_id_over_four() {
        // Client-initiated bidirectional streams: 0, 4, 8, 12, ...
        assert_eq!(quarter_stream_id(0), 0);
        assert_eq!(quarter_stream_id(4), 1);
        assert_eq!(quarter_stream_id(8), 2);
        assert_eq!(quarter_stream_id(400), 100);
    }

    /// Distinct sessions must encode to distinct Quarter Stream IDs, or every session after the
    /// first misroutes.
    #[test]
    fn distinct_streams_encode_to_distinct_datagrams() {
        let mut seen = std::collections::HashSet::new();
        for stream_id in [0u64, 4, 8, 12, 400, 4000] {
            let qsid = quarter_stream_id(stream_id);
            let encoded = encode_udp_payload(qsid, b"payload");
            let decoded = decode(encoded).expect("decodes");

            assert_eq!(decoded.quarter_stream_id, qsid);
            assert_eq!(decoded.context_id, CONTEXT_ID_UDP_PAYLOAD);
            assert_eq!(&decoded.payload[..], b"payload");
            assert!(seen.insert(decoded.quarter_stream_id), "duplicate QSID");
        }
        assert_eq!(seen.len(), 6);
    }

    /// The two truncations are different conditions, and RFC 9297 §2.1 only makes the first of them
    /// a connection error.
    #[test]
    fn truncated_datagrams_are_rejected() {
        assert_eq!(
            decode(Bytes::new()),
            Err(DecodeError::MissingQuarterStreamId)
        );
        // A first byte announcing an 8-byte varint, with one byte present.
        assert_eq!(
            decode(Bytes::from_static(&[0xc0])),
            Err(DecodeError::MissingQuarterStreamId)
        );
        // A Quarter Stream ID but no Context ID.
        assert_eq!(
            decode(Bytes::from_static(&[0x04])),
            Err(DecodeError::MissingContextId)
        );
    }

    /// RFC 9297 §2.1: a Quarter Stream ID above 2^60-1 could not name a QUIC stream, and is a
    /// connection error rather than an unknown session.
    #[test]
    fn quarter_stream_ids_above_the_legal_maximum_are_rejected() {
        let legal = decode(encode(MAX_QUARTER_STREAM_ID, 0, b"fits")).expect("decodes");
        assert_eq!(legal.quarter_stream_id, MAX_QUARTER_STREAM_ID);

        for value in [MAX_QUARTER_STREAM_ID + 1, VARINT_MAX] {
            assert_eq!(
                decode(encode(value, 0, b"too big")),
                Err(DecodeError::QuarterStreamIdTooLarge(value)),
                "quarter stream id {value}"
            );
        }
    }

    /// Which failures close the connection is the whole point of splitting the error, so it gets
    /// pinned here rather than left to the router.
    #[test]
    fn only_quarter_stream_id_failures_are_connection_errors() {
        assert!(DecodeError::MissingQuarterStreamId.is_connection_error());
        assert!(DecodeError::QuarterStreamIdTooLarge(1 << 60).is_connection_error());
        assert!(
            !DecodeError::MissingContextId.is_connection_error(),
            "a droppable datagram must not take the connection down"
        );
    }

    /// The Quarter Stream ID of the highest client-initiated bidirectional stream id is exactly the
    /// limit, so nothing legitimate is refused.
    #[test]
    fn the_largest_usable_stream_id_maps_onto_the_legal_maximum() {
        assert_eq!(quarter_stream_id(VARINT_MAX), MAX_QUARTER_STREAM_ID);
    }

    #[test]
    fn an_empty_payload_is_valid() {
        // A zero-length UDP datagram is legitimate and must survive the trip.
        let decoded = decode(encode_udp_payload(7, b"")).expect("decodes");
        assert_eq!(decoded.quarter_stream_id, 7);
        assert!(decoded.payload.is_empty());
    }

    #[test]
    fn encoded_len_matches_what_encode_produces() {
        for (qsid, payload_len) in [(0u64, 0usize), (1, 5), (16_384, 1200), (VARINT_MAX, 3)] {
            let payload = vec![0u8; payload_len];
            let encoded = encode(qsid, CONTEXT_ID_UDP_PAYLOAD, &payload);
            assert_eq!(
                encoded.len(),
                encoded_len(qsid, CONTEXT_ID_UDP_PAYLOAD, payload_len)
            );
        }
    }

    /// A prefix written in place followed by the payload is the datagram [`encode_udp_payload`]
    /// builds, at Quarter Stream IDs on both sides of every varint length boundary.
    #[test]
    fn a_prefix_written_in_place_is_the_encoded_datagram() {
        let quarter_stream_ids = [
            0,
            0x3f,
            0x40,
            0x3fff,
            0x4000,
            0x3fff_ffff,
            0x4000_0000,
            MAX_QUARTER_STREAM_ID,
        ];

        for quarter_stream_id in quarter_stream_ids {
            for payload in [&b""[..], b"x", &[0xa5; 1200]] {
                let mut built = BytesMut::new();
                put_udp_payload_prefix(&mut built, quarter_stream_id);
                assert_eq!(
                    built.len(),
                    udp_payload_prefix_len(quarter_stream_id),
                    "prefix length at quarter stream id {quarter_stream_id}"
                );
                built.extend_from_slice(payload);

                assert_eq!(
                    built.freeze(),
                    encode_udp_payload(quarter_stream_id, payload),
                    "quarter stream id {quarter_stream_id}, {} payload bytes",
                    payload.len()
                );
            }
        }
    }

    /// A payload encoded in its own buffer is the datagram [`encode`] builds, at a Quarter Stream
    /// ID of each varint length and for the shortest and longest payloads.
    #[test]
    fn a_payload_encoded_in_its_buffer_is_the_encoded_datagram() {
        let largest = vec![0xa5; MAX_UDP_PAYLOAD];
        for quarter_stream_id in [0x3f, 0x3fff, 0x3fff_ffff, MAX_QUARTER_STREAM_ID] {
            for payload in [&b""[..], b"x", &largest] {
                let buf = UdpPayloadBuf::copy_from(payload);
                assert_eq!(buf.payload(), payload);
                assert_eq!(
                    buf.encode(quarter_stream_id),
                    encode(quarter_stream_id, CONTEXT_ID_UDP_PAYLOAD, payload),
                    "quarter stream id {quarter_stream_id}, {} payload bytes",
                    payload.len()
                );
            }
        }
        assert_eq!(
            udp_payload_prefix_len(MAX_QUARTER_STREAM_ID),
            UDP_PAYLOAD_PREFIX_MAX
        );
    }

    #[test]
    fn non_zero_context_ids_survive_a_round_trip() {
        // Decoding must be faithful so the caller can drop unknown contexts.
        let decoded = decode(encode(3, 9, b"opaque")).expect("decodes");
        assert_eq!(decoded.context_id, 9);
        assert_eq!(&decoded.payload[..], b"opaque");
    }
}
