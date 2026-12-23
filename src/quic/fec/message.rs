//! The control messages of forward error correction, as the capsules of the stream that `bauta`
//! opens with an extended CONNECT whose `:protocol` is [`PROTOCOL`] (D150).
//!
//! A message is one capsule, framed as RFC 9297 §3.2 frames every capsule, whose value is a run of
//! varints read in order. The rules for the value are ours: a receiver ignores whatever follows the
//! fields it knows, so a later field does not break a deployed peer, and a value too short for the
//! fields it must have is ignored whole. Neither type is of the reserved form 0x29 * N + 0x17.

use bytes::{Bytes, BytesMut};

use crate::capsule::CapsuleDecoder;
use crate::h3api::DATA_HEADER_ROOM;
use crate::varint::{len_u64, put_varint, take_varint, varint_len};

/// The `:protocol` of the request that opens the stream.
pub(crate) const PROTOCOL: &str = "volto-fec";

/// The capsule type of [`Message::Flow`].
const FLOW: u64 = 0x1c15_24d8;

/// The capsule type of [`Message::Report`].
const REPORT: u64 = 0x2add_336b;

/// The capsule types of the messages, which the stream's decoder keeps.
pub(crate) const TYPES: &[u64] = &[FLOW, REPORT];

/// One control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Message {
    /// From the server, once and first: the number of the flow it registered for the connection,
    /// and the salt its keys are expanded with.
    Flow { number: u64, salt: u64 },
    /// From either end: the repairs per full burst this end asks of the other, 0 to 32 with a
    /// larger count read as 32. A client's carries the ceiling it asks for what it receives, which
    /// a server's leaves out.
    Report {
        repairs: u8,
        ceiling: Option<Ceiling>,
    },
}

/// The ceiling a client asks for on what it receives: a burst of `depth` bytes and a rate of
/// `rate` bytes a second. A value past `u32::MAX` on the wire reads as `u32::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ceiling {
    pub(crate) depth: u32,
    pub(crate) rate: u32,
}

impl Message {
    /// The message as a capsule behind [`DATA_HEADER_ROOM`] bytes of room, as
    /// `Writer::send_data_in_place` takes it.
    pub(crate) fn encode(self) -> BytesMut {
        let mut buf = [0u64; 3];
        let (capsule_type, count) = match self {
            Self::Flow { number, salt } => {
                buf[0] = number;
                buf[1] = salt;
                (FLOW, 2)
            }
            Self::Report { repairs, ceiling } => {
                buf[0] = u64::from(repairs);
                let count = match ceiling {
                    Some(c) => {
                        buf[1] = u64::from(c.depth);
                        buf[2] = u64::from(c.rate);
                        3
                    }
                    None => 1,
                };
                (REPORT, count)
            }
        };
        let fields = &buf[..count];
        let length: usize = fields.iter().map(|&field| varint_len(field)).sum();
        let mut block = BytesMut::zeroed(DATA_HEADER_ROOM);
        put_varint(&mut block, capsule_type);
        put_varint(&mut block, len_u64(length));
        for &field in fields {
            put_varint(&mut block, field);
        }
        block
    }

    /// The message a capsule of `capsule_type` with `value` carries, or `None` for a value too
    /// short for its fields: a FLOW needs its number and its salt. A REPORT that ends after its
    /// count, or after the depth, has no ceiling.
    pub(crate) fn decode(capsule_type: u64, mut value: Bytes) -> Option<Self> {
        let first = take_varint(&mut value)?;
        match capsule_type {
            FLOW => Some(Self::Flow {
                number: first,
                salt: take_varint(&mut value)?,
            }),
            REPORT => {
                let repairs = u8::try_from(first.min(u64::from(crate::fec::MOST))).ok()?;
                let saturated = |field: u64| u32::try_from(field).unwrap_or(u32::MAX);
                let ceiling =
                    take_varint(&mut value)
                        .zip(take_varint(&mut value))
                        .map(|(depth, rate)| Ceiling {
                            depth: saturated(depth),
                            rate: saturated(rate),
                        });
                Some(Self::Report { repairs, ceiling })
            }
            _ => None,
        }
    }
}

/// The messages a stream whose bytes arrive as `chunks` carries, read as the extension's loop reads
/// them, each encoded again without its room.
///
/// For the fuzz target `capsule`, whose oracle is that the encodings read again give themselves:
/// encoding a message and reading it gives the message back. It is public and hidden, and
/// `crate::quic` re-exports it.
#[doc(hidden)]
pub fn fec_messages(chunks: impl IntoIterator<Item = Bytes>) -> Vec<Bytes> {
    let mut decoder = CapsuleDecoder::keeping(TYPES);
    let mut read = Vec::new();
    for chunk in chunks {
        decoder.push(chunk);
        read.extend(
            std::iter::from_fn(|| decoder.next_kept())
                .filter_map(|(capsule_type, value)| Message::decode(capsule_type, value))
                .map(|message| message.encode().split_off(DATA_HEADER_ROOM).freeze()),
        );
    }
    read
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a stream carrying `messages` decodes to.
    fn read(messages: &[Message]) -> Vec<Option<Message>> {
        let mut decoder = CapsuleDecoder::keeping(TYPES);
        for message in messages {
            decoder.push(message.encode().split_off(DATA_HEADER_ROOM).freeze());
        }
        std::iter::from_fn(|| decoder.next_kept())
            .map(|(capsule_type, value)| Message::decode(capsule_type, value))
            .collect()
    }

    /// A capsule of `capsule_type` whose value is `fields`.
    fn capsule(capsule_type: u64, fields: &[u64]) -> (u64, Bytes) {
        let mut value = BytesMut::new();
        for &field in fields {
            put_varint(&mut value, field);
        }
        (capsule_type, value.freeze())
    }

    #[test]
    fn each_message_round_trips() {
        let ceiling = Ceiling {
            depth: 4_000_000,
            rate: 1_000_000,
        };
        let messages = [
            Message::Flow {
                number: 4095,
                salt: (1 << 62) - 1,
            },
            Message::Report {
                repairs: 0,
                ceiling: Some(ceiling),
            },
            Message::Report {
                repairs: 32,
                ceiling: None,
            },
        ];
        assert_eq!(read(&messages), messages.map(Some));
    }

    /// Fields past the ones a receiver knows are read past, so a later version may add some.
    #[test]
    fn fields_past_the_known_ones_are_ignored() {
        let (kind, value) = capsule(FLOW, &[7, 1, 2]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Flow { number: 7, salt: 1 })
        );
        let (kind, value) = capsule(REPORT, &[8, 100, 10, 99]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Report {
                repairs: 8,
                ceiling: Some(Ceiling {
                    depth: 100,
                    rate: 10
                }),
            })
        );
    }

    /// A value too short for the fields its type must have is ignored whole, a count above 32
    /// reads as 32, and a ceiling past `u32::MAX` as `u32::MAX`.
    #[test]
    fn a_short_value_is_ignored_and_a_large_count_is_32() {
        for capsule_type in TYPES {
            assert_eq!(Message::decode(*capsule_type, Bytes::new()), None);
            // A varint whose first byte promises two.
            assert_eq!(
                Message::decode(*capsule_type, Bytes::from_static(&[0x40])),
                None
            );
        }
        let (kind, value) = capsule(FLOW, &[7]);
        assert_eq!(
            Message::decode(kind, value),
            None,
            "a FLOW without its salt"
        );
        let (kind, value) = capsule(REPORT, &[1000, 100]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Report {
                repairs: 32,
                ceiling: None,
            })
        );
        let (kind, value) = capsule(REPORT, &[1, 1 << 40, 7]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Report {
                repairs: 1,
                ceiling: Some(Ceiling {
                    depth: u32::MAX,
                    rate: 7
                }),
            })
        );
    }

    /// Neither type is of the form RFC 9297 §5.4 reserves for greasing.
    #[test]
    fn neither_type_is_reserved() {
        for capsule_type in TYPES {
            assert_ne!((capsule_type - 0x17) % 0x29, 0, "{capsule_type:#x}");
        }
    }
}
