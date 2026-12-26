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
