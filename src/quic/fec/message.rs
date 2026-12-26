//! The control messages of forward error correction, as the capsules of the stream that `bauta`
//! opens with an extended CONNECT whose `:protocol` is [`PROTOCOL`] (D150).
//!
//! A message is one capsule, framed as RFC 9297 §3.2 frames every capsule, whose value is a run of
//! varints read in order. The rules for the value are ours: a receiver ignores whatever follows the
//! fields it knows, so a later field does not break a deployed peer, and a value too short for the
//! fields it must have is ignored whole. No capsule type is of the reserved form 0x29 * N + 0x17.

use bytes::{Bytes, BytesMut};

use crate::capsule::CapsuleDecoder;
use crate::h3api::DATA_HEADER_ROOM;
use crate::varint::{len_u64, peek_varint, put_varint, varint_len};

/// The `:protocol` of the request that opens the stream.
pub(crate) const PROTOCOL: &str = "volto-fec";

/// The capsule type of [`Message::Flow`].
const FLOW: u64 = 0x1c15_24d8;

/// The capsule type of [`Message::Report`].
const REPORT: u64 = 0x2add_336b;

/// The capsule type of [`Message::Framing`].
const FRAMING: u64 = 0x34e1_9a02;

/// The capsule types of the messages, which the stream's decoder keeps.
pub(crate) const TYPES: &[u64] = &[FLOW, REPORT, FRAMING];

/// Wire framing transition carried by [`Message::Framing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Framing {
    /// Sender stopped attaching 14-byte trailers (`R = 0`).
    Paused = 0,
    /// Sender detected QUIC packet loss and asks receiver to re-enable trailer stripping.
    Wake = 1,
    /// Receiver re-enabled trailer stripping and reset its sliding window; sender may frame again.
    Ready = 2,
}

/// One control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Message {
    /// From the server, once and first: the number of the flow it registered for the connection,
    /// the salt its keys are expanded with, and whether the server supports dormant unframed
    /// operation at `R = 0`.
    Flow {
        number: u64,
        salt: u64,
        dormant: bool,
    },
    /// From either end: the repairs per full burst this end asks of the other, 0 to 32 with a
    /// larger count read as 32. A client's carries the ceiling it asks for what it receives and
    /// whether it supports dormant unframed operation, both of which a server's leaves out.
    Report {
        repairs: u8,
        ceiling: Option<Ceiling>,
        dormant: bool,
    },
    /// From either end when both negotiated dormant operation: coordinates pausing and resuming
    /// the 14-byte wire trailer without corrupting in-flight datagrams.
    Framing(Framing),
}

/// The ceiling a client asks for on what it receives: a burst of `depth` bytes and a rate of
/// `rate` bytes a second. A value past `u32::MAX` on the wire reads as `u32::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ceiling {
    pub(crate) depth: u32,
    pub(crate) rate: u32,
}

/// Reads one QUIC varint from the front of `slice` without heap allocation, advancing it in place.
fn take_varint_slice(slice: &mut &[u8]) -> Option<u64> {
    let (value, length) = peek_varint(slice)?;
    *slice = &slice[length..];
    Some(value)
}

impl Message {
    /// Maximum wire length of any encoded [`Message`] capsule (4-byte type + 1-byte length + up to
    /// 17 bytes of varint fields, bounded safely at 48 bytes).
    pub(crate) const MAX_CAPSULE_LEN: usize = 48;

    /// Encodes the capsule (type, length, and varint fields) straight into `out` without heap
    /// allocation, returning the number of bytes written (D150, D169).
    ///
    /// # Panics
    ///
    /// Panics if `out` is shorter than the encoded capsule or if a `Flow` field exceeds
    /// [`crate::varint::VARINT_MAX`].
    pub(crate) fn encode_capsule_into(self, mut out: &mut [u8]) -> usize {
        let start_len = out.len();
        let mut buf = [0u64; 4];
        let (capsule_type, count) = match self {
            Self::Flow {
                number,
                salt,
                dormant,
            } => {
                buf[0] = number;
                buf[1] = salt;
                if dormant {
                    buf[2] = 1;
                    (FLOW, 3)
                } else {
                    (FLOW, 2)
                }
            }
            Self::Report {
                repairs,
                ceiling,
                dormant,
            } => {
                buf[0] = u64::from(repairs);
                let count = match ceiling {
                    Some(c) => {
                        buf[1] = u64::from(c.depth);
                        buf[2] = u64::from(c.rate);
                        if dormant {
                            buf[3] = 1;
                            4
                        } else {
                            3
                        }
                    }
                    None => 1,
                };
                (REPORT, count)
            }
            Self::Framing(framing) => {
                buf[0] = match framing {
                    Framing::Paused => 0,
                    Framing::Wake => 1,
                    Framing::Ready => 2,
                };
                (FRAMING, 1)
            }
        };
        let fields = &buf[..count];
        let mut length = 0usize;
        for &field in fields {
            length += varint_len(field);
        }
        put_varint(&mut out, capsule_type);
        put_varint(&mut out, len_u64(length));
        for &field in fields {
            put_varint(&mut out, field);
        }
        start_len - out.len()
    }

    /// The message as a capsule behind [`DATA_HEADER_ROOM`] bytes of room, as
    /// `Writer::send_data_in_place` takes it.
    pub(crate) fn encode(self) -> BytesMut {
        let mut scratch = [0u8; Self::MAX_CAPSULE_LEN];
        let written = self.encode_capsule_into(&mut scratch);
        let mut block = BytesMut::with_capacity(DATA_HEADER_ROOM + written);
        block.resize(DATA_HEADER_ROOM, 0);
        block.extend_from_slice(&scratch[..written]);
        block
    }

    /// Zero-heap slice decoder backing [`Self::decode`] (D150, D169).
    pub(crate) fn decode_slice(capsule_type: u64, mut value: &[u8]) -> Option<Self> {
        let first = take_varint_slice(&mut value)?;
        match capsule_type {
            FLOW => {
                let salt = take_varint_slice(&mut value)?;
                let dormant = take_varint_slice(&mut value).is_some_and(|flags| flags & 1 != 0);
                Some(Self::Flow {
                    number: first,
                    salt,
                    dormant,
                })
            }
            REPORT => {
                let repairs = u8::try_from(first.min(u64::from(crate::fec::MOST))).ok()?;
                let saturated = |field: u64| u32::try_from(field).unwrap_or(u32::MAX);
                let ceiling = take_varint_slice(&mut value)
                    .zip(take_varint_slice(&mut value))
                    .map(|(depth, rate)| Ceiling {
                        depth: saturated(depth),
                        rate: saturated(rate),
                    });
                let dormant = ceiling.is_some()
                    && take_varint_slice(&mut value).is_some_and(|flags| flags & 1 != 0);
                Some(Self::Report {
                    repairs,
                    ceiling,
                    dormant,
                })
            }
            FRAMING => {
                let framing = match first {
                    0 => Framing::Paused,
                    1 => Framing::Wake,
                    2 => Framing::Ready,
                    _ => return None,
                };
                Some(Self::Framing(framing))
            }
            _ => None,
        }
    }

    /// The message a capsule of `capsule_type` with `value` carries, or `None` for a value too
    /// short for its fields or carrying an unknown framing code: a FLOW needs its number and its
    /// salt, and a REPORT that ends after its count or after the depth has no ceiling.
    pub(crate) fn decode(capsule_type: u64, value: Bytes) -> Option<Self> {
        Self::decode_slice(capsule_type, &value)
    }
}

#[cfg(kani)]
impl Ceiling {
    /// Capsule type identifiers `(FLOW, REPORT, FRAMING)` for Kani proofs (D150, D169).
    pub(crate) const fn kani_capsule_types() -> (u64, u64, u64) {
        (FLOW, REPORT, FRAMING)
    }

    /// Encodes a `Message::Flow` into `out` via [`Message::encode_capsule_into`] (D150, D169).
    pub(crate) fn kani_encode_flow(number: u64, salt: u64, dormant: bool, out: &mut [u8]) -> usize {
        Message::Flow {
            number,
            salt,
            dormant,
        }
        .encode_capsule_into(out)
    }

    /// Encodes a `Message::Report` into `out` via [`Message::encode_capsule_into`] (D150, D169).
    pub(crate) fn kani_encode_report(
        repairs: u8,
        ceiling: Option<Self>,
        dormant: bool,
        out: &mut [u8],
    ) -> usize {
        Message::Report {
            repairs,
            ceiling,
            dormant,
        }
        .encode_capsule_into(out)
    }

    /// Encodes a `Message::Framing` (`0 = Paused`, `1 = Wake`, `2 = Ready`) into `out` via
    /// [`Message::encode_capsule_into`] (D150, D169).
    pub(crate) fn kani_encode_framing(code: u8, out: &mut [u8]) -> usize {
        let framing = match code {
            0 => Framing::Paused,
            1 => Framing::Wake,
            _ => Framing::Ready,
        };
        Message::Framing(framing).encode_capsule_into(out)
    }

    /// Decodes a capsule value slice via [`Message::decode_slice`] into a flat tuple
    /// `(tag, a, b, ceiling, dormant)` where `tag` is `0` (`Flow`), `1` (`Report`), or `2`
    /// (`Framing`) (D150, D169).
    pub(crate) fn kani_decode_slice(
        capsule_type: u64,
        value: &[u8],
    ) -> Option<(u8, u64, u64, Option<Self>, bool)> {
        match Message::decode_slice(capsule_type, value)? {
            Message::Flow {
                number,
                salt,
                dormant,
            } => Some((0, number, salt, None, dormant)),
            Message::Report {
                repairs,
                ceiling,
                dormant,
            } => Some((1, u64::from(repairs), 0, ceiling, dormant)),
            Message::Framing(framing) => {
                let code = match framing {
                    Framing::Paused => 0,
                    Framing::Wake => 1,
                    Framing::Ready => 2,
                };
                Some((2, code, 0, None, false))
            }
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

    /// Wire-encoded capsule of `capsule_type` whose value is `fields`.
    fn raw_capsule(capsule_type: u64, fields: &[u64]) -> Bytes {
        let (_, value) = capsule(capsule_type, fields);
        let mut wire = BytesMut::new();
        put_varint(&mut wire, capsule_type);
        put_varint(&mut wire, len_u64(value.len()));
        wire.extend_from_slice(&value);
        wire.freeze()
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
                dormant: false,
            },
            Message::Flow {
                number: 4095,
                salt: (1 << 62) - 1,
                dormant: true,
            },
            Message::Report {
                repairs: 0,
                ceiling: Some(ceiling),
                dormant: false,
            },
            Message::Report {
                repairs: 8,
                ceiling: Some(ceiling),
                dormant: true,
            },
            Message::Report {
                repairs: 32,
                ceiling: None,
                dormant: false,
            },
            Message::Framing(Framing::Paused),
            Message::Framing(Framing::Wake),
            Message::Framing(Framing::Ready),
        ];
        assert_eq!(read(&messages), messages.map(Some));
    }

    /// Legacy 2-varint `FLOW` and 3-varint `REPORT` decode with `dormant: false`, and unknown flag
    /// bits or fields past the known ones are ignored.
    #[test]
    fn fields_past_the_known_ones_are_ignored() {
        let (kind, value) = capsule(FLOW, &[7, 1]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Flow {
                number: 7,
                salt: 1,
                dormant: false,
            })
        );
        let (kind, value) = capsule(FLOW, &[7, 1, 2, 99]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Flow {
                number: 7,
                salt: 1,
                dormant: false,
            })
        );
        let (kind, value) = capsule(FLOW, &[7, 1, 3, 99]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Flow {
                number: 7,
                salt: 1,
                dormant: true,
            })
        );
        let (kind, value) = capsule(REPORT, &[8, 100, 10]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Report {
                repairs: 8,
                ceiling: Some(Ceiling {
                    depth: 100,
                    rate: 10,
                }),
                dormant: false,
            })
        );
        let (kind, value) = capsule(REPORT, &[8, 100, 10, 2, 99]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Report {
                repairs: 8,
                ceiling: Some(Ceiling {
                    depth: 100,
                    rate: 10,
                }),
                dormant: false,
            })
        );
        let (kind, value) = capsule(REPORT, &[8, 100, 10, 99, 5]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Report {
                repairs: 8,
                ceiling: Some(Ceiling {
                    depth: 100,
                    rate: 10,
                }),
                dormant: true,
            })
        );
        let (kind, value) = capsule(FRAMING, &[1, 99]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Framing(Framing::Wake))
        );
    }

    /// A value too short for the fields its type must have or an unknown framing code is ignored
    /// whole, a count above 32 reads as 32, and a ceiling past `u32::MAX` as `u32::MAX`.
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
        let (kind, value) = capsule(FRAMING, &[3]);
        assert_eq!(
            Message::decode(kind, value),
            None,
            "an unknown FRAMING code"
        );
        let (kind, value) = capsule(REPORT, &[1000, 100]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Report {
                repairs: 32,
                ceiling: None,
                dormant: false,
            })
        );
        let (kind, value) = capsule(REPORT, &[1, 1 << 40, 7]);
        assert_eq!(
            Message::decode(kind, value),
            Some(Message::Report {
                repairs: 1,
                ceiling: Some(Ceiling {
                    depth: u32::MAX,
                    rate: 7,
                }),
                dormant: false,
            })
        );
    }

    /// No capsule type is of the form RFC 9297 §5.4 reserves for greasing.
    #[test]
    fn no_type_is_reserved() {
        for capsule_type in TYPES {
            assert_ne!((capsule_type - 0x17) % 0x29, 0, "{capsule_type:#x}");
        }
    }

    /// `fec_messages` is idempotent across all variants, legacy encodings, trailing varints, and
    /// unknown framing codes, matching the oracle of `fuzz/fuzz_targets/capsule.rs`.
    #[test]
    fn fec_messages_keeps_framing_and_dormant_flags() {
        let inputs = vec![
            raw_capsule(FLOW, &[5, 6]),
            raw_capsule(FLOW, &[5, 6, 1]),
            raw_capsule(FLOW, &[5, 6, 2, 77]),
            raw_capsule(FLOW, &[5, 6, 3, 77]),
            raw_capsule(REPORT, &[0]),
            raw_capsule(REPORT, &[4, 100]),
            raw_capsule(REPORT, &[4, 100, 200]),
            raw_capsule(REPORT, &[4, 100, 200, 1]),
            raw_capsule(REPORT, &[4, 100, 200, 2, 88]),
            raw_capsule(REPORT, &[4, 100, 200, 3, 88]),
            raw_capsule(FRAMING, &[0]),
            raw_capsule(FRAMING, &[1, 55]),
            raw_capsule(FRAMING, &[2]),
            raw_capsule(FRAMING, &[3]),
        ];
        let decoded = fec_messages(inputs);
        assert_eq!(decoded.len(), 13, "unknown FRAMING code 3 is dropped");
        assert_eq!(decoded[10], raw_capsule(FRAMING, &[0]));
        assert_eq!(decoded[11], raw_capsule(FRAMING, &[1]));
        assert_eq!(decoded[12], raw_capsule(FRAMING, &[2]));
        assert_eq!(
            fec_messages(decoded.iter().cloned()),
            decoded,
            "fec_messages must be round-trip idempotent"
        );
    }

    /// `Message::encode` pre-sizes its `BytesMut` for `DATA_HEADER_ROOM` plus the full capsule
    /// wire encoding and produces exact wire parity with `raw_capsule`.
    #[test]
    fn encode_pre_sizes_capacity_with_exact_wire_parity() {
        let cases: &[(Message, Bytes)] = &[
            (
                Message::Flow {
                    number: 4095,
                    salt: (1 << 62) - 1,
                    dormant: false,
                },
                raw_capsule(FLOW, &[4095, (1 << 62) - 1]),
            ),
            (
                Message::Flow {
                    number: 7,
                    salt: 1,
                    dormant: true,
                },
                raw_capsule(FLOW, &[7, 1, 1]),
            ),
            (
                Message::Report {
                    repairs: 16,
                    ceiling: Some(Ceiling {
                        depth: u32::MAX,
                        rate: u32::MAX,
                    }),
                    dormant: true,
                },
                raw_capsule(REPORT, &[16, u64::from(u32::MAX), u64::from(u32::MAX), 1]),
            ),
            (
                Message::Report {
                    repairs: 0,
                    ceiling: None,
                    dormant: false,
                },
                raw_capsule(REPORT, &[0]),
            ),
            (Message::Framing(Framing::Ready), raw_capsule(FRAMING, &[2])),
        ];
        for (message, expected_wire) in cases {
            let encoded = message.encode();
            assert!(
                encoded.capacity() >= encoded.len(),
                "encoded capacity must cover encoded length"
            );
            assert_eq!(
                &encoded[..DATA_HEADER_ROOM],
                &[0u8; DATA_HEADER_ROOM],
                "leading DATA_HEADER_ROOM bytes must be zeroed"
            );
            assert_eq!(&encoded[DATA_HEADER_ROOM..], expected_wire.as_ref());
        }
    }
}
