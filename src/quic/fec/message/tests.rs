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
            peer_counts: None,
        },
        Message::Report {
            repairs: 8,
            ceiling: Some(ceiling),
            dormant: true,
            peer_counts: None,
        },
        Message::Report {
            repairs: 4,
            ceiling: Some(ceiling),
            dormant: false,
            peer_counts: Some(PeerCounts {
                lost: 12,
                recovered: 11,
            }),
        },
        Message::Report {
            repairs: 16,
            ceiling: Some(ceiling),
            dormant: true,
            peer_counts: Some(PeerCounts {
                lost: VARINT_MAX,
                recovered: 99,
            }),
        },
        Message::Report {
            repairs: 32,
            ceiling: None,
            dormant: false,
            peer_counts: None,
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
            peer_counts: None,
        })
    );
    // Legacy 4-varint REPORT with dormant bit set decodes with `peer_counts: None`.
    let (kind, value) = capsule(REPORT, &[8, 100, 10, 1]);
    assert_eq!(
        Message::decode(kind, value),
        Some(Message::Report {
            repairs: 8,
            ceiling: Some(Ceiling {
                depth: 100,
                rate: 10,
            }),
            dormant: true,
            peer_counts: None,
        })
    );
    // Orphan 5th varint without its pair leaves `peer_counts: None`.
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
            peer_counts: None,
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
            peer_counts: None,
        })
    );
    // 6-varint REPORT with trailing 7th unknown varint preserves `peer_counts` and ignores 7th.
    let (kind, value) = capsule(REPORT, &[8, 100, 10, 1, 42, 39, 777]);
    assert_eq!(
        Message::decode(kind, value),
        Some(Message::Report {
            repairs: 8,
            ceiling: Some(Ceiling {
                depth: 100,
                rate: 10,
            }),
            dormant: true,
            peer_counts: Some(PeerCounts {
                lost: 42,
                recovered: 39,
            }),
        })
    );
    // Rolling-upgrade check: a 6-varint REPORT's first four varints carry the exact
    // `(repairs, depth, rate, dormant)` prefix that an older 4-varint decoder expects (D171).
    let encoded_six = Message::Report {
        repairs: 8,
        ceiling: Some(Ceiling {
            depth: 100,
            rate: 10,
        }),
        dormant: true,
        peer_counts: Some(PeerCounts {
            lost: 42,
            recovered: 39,
        }),
    }
    .encode();
    let (_, expected_six) = capsule(REPORT, &[8, 100, 10, 1, 42, 39]);
    assert_eq!(
        &encoded_six[DATA_HEADER_ROOM..],
        raw_capsule(REPORT, &[8, 100, 10, 1, 42, 39]).as_ref()
    );
    let mut prefix = expected_six.as_ref();
    assert_eq!(take_varint_slice(&mut prefix), Some(8));
    assert_eq!(take_varint_slice(&mut prefix), Some(100));
    assert_eq!(take_varint_slice(&mut prefix), Some(10));
    assert_eq!(take_varint_slice(&mut prefix), Some(1));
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
            peer_counts: None,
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
            peer_counts: None,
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
        raw_capsule(REPORT, &[4, 100, 200, 0, 12, 10]),
        raw_capsule(REPORT, &[4, 100, 200, 1, 12, 10, 999]),
        raw_capsule(FRAMING, &[0]),
        raw_capsule(FRAMING, &[1, 55]),
        raw_capsule(FRAMING, &[2]),
        raw_capsule(FRAMING, &[3]),
    ];
    let decoded = fec_messages(inputs);
    assert_eq!(decoded.len(), 15, "unknown FRAMING code 3 is dropped");
    assert_eq!(decoded[10], raw_capsule(REPORT, &[4, 100, 200, 0, 12, 10]));
    assert_eq!(decoded[11], raw_capsule(REPORT, &[4, 100, 200, 1, 12, 10]));
    assert_eq!(decoded[12], raw_capsule(FRAMING, &[0]));
    assert_eq!(decoded[13], raw_capsule(FRAMING, &[1]));
    assert_eq!(decoded[14], raw_capsule(FRAMING, &[2]));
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
                peer_counts: None,
            },
            raw_capsule(REPORT, &[16, u64::from(u32::MAX), u64::from(u32::MAX), 1]),
        ),
        (
            Message::Report {
                repairs: 16,
                ceiling: Some(Ceiling {
                    depth: u32::MAX,
                    rate: u32::MAX,
                }),
                dormant: true,
                peer_counts: Some(PeerCounts {
                    lost: VARINT_MAX,
                    recovered: VARINT_MAX,
                }),
            },
            raw_capsule(
                REPORT,
                &[
                    16,
                    u64::from(u32::MAX),
                    u64::from(u32::MAX),
                    1,
                    VARINT_MAX,
                    VARINT_MAX,
                ],
            ),
        ),
        (
            Message::Report {
                repairs: 0,
                ceiling: None,
                dormant: false,
                peer_counts: None,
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

/// Exhaustively explores [`CapsuleDecoder::keeping`] with [`TYPES`] and [`Message::decode`] over
/// a multi-capsule stream containing `Flow`, `Report`, `Framing`, skipped unknown capsules,
/// trailing extension varints, clamped repair counts, saturated ceilings, and invalid framing
/// codes across arbitrary chunk-split boundaries, verifying exact prefix parity against a
/// reference model and boundary synchronization at every reachable state (D150, D169).
#[test]
fn model_check_fec_message_capsule_stream_and_chunk_splits() {
    use std::collections::{BTreeSet, VecDeque};

    let items: &[(Bytes, Option<Message>)] = &[
        (
            raw_capsule(FLOW, &[7, 1]),
            Some(Message::Flow {
                number: 7,
                salt: 1,
                dormant: false,
            }),
        ),
        (
            raw_capsule(FLOW, &[4095, 99, 3, 77]),
            Some(Message::Flow {
                number: 4095,
                salt: 99,
                dormant: true,
            }),
        ),
        // Unknown capsule type skipped by `CapsuleDecoder::keeping(TYPES)`.
        (raw_capsule(0x5555, &[11, 22, 33]), None),
        // Over-limit repair count clamped to 32, over-u32 depth saturated to `u32::MAX`, orphan
        // 5th varint ignored.
        (
            raw_capsule(REPORT, &[100, 1 << 40, 7, 3, 55]),
            Some(Message::Report {
                repairs: 32,
                ceiling: Some(Ceiling {
                    depth: u32::MAX,
                    rate: 7,
                }),
                dormant: true,
                peer_counts: None,
            }),
        ),
        // 6-varint REPORT with `peer_counts` and a trailing 7th extension varint ignored (D171).
        (
            raw_capsule(REPORT, &[12, 4096, 512, 1, 30, 27, 999]),
            Some(Message::Report {
                repairs: 12,
                ceiling: Some(Ceiling {
                    depth: 4096,
                    rate: 512,
                }),
                dormant: true,
                peer_counts: Some(PeerCounts {
                    lost: 30,
                    recovered: 27,
                }),
            }),
        ),
        // Truncated ceiling (depth without rate) yields `ceiling: None`.
        (
            raw_capsule(REPORT, &[8, 100]),
            Some(Message::Report {
                repairs: 8,
                ceiling: None,
                dormant: false,
                peer_counts: None,
            }),
        ),
        (
            raw_capsule(FRAMING, &[0]),
            Some(Message::Framing(Framing::Paused)),
        ),
        (
            raw_capsule(FRAMING, &[1, 88]),
            Some(Message::Framing(Framing::Wake)),
        ),
        // Unknown framing code dropped cleanly without desynchronizing the stream.
        (raw_capsule(FRAMING, &[3]), None),
        (
            raw_capsule(FRAMING, &[2]),
            Some(Message::Framing(Framing::Ready)),
        ),
    ];

    let mut wire = Vec::new();
    let mut boundary_offsets: BTreeSet<usize> = BTreeSet::new();
    let mut expected_at_boundary: Vec<(usize, usize)> = Vec::new();
    let mut expected_messages: Vec<Message> = Vec::new();
    boundary_offsets.insert(0);
    for (bytes, expected) in items {
        wire.extend_from_slice(bytes);
        if let Some(msg) = *expected {
            expected_messages.push(msg);
        }
        boundary_offsets.insert(wire.len());
        expected_at_boundary.push((wire.len(), expected_messages.len()));
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct SplitKey {
        offset: usize,
        emitted: usize,
        at_boundary: bool,
    }

    const CHUNKS: [usize; 6] = [1, 2, 3, 5, 7, 13];

    let init = SplitKey {
        offset: 0,
        emitted: 0,
        at_boundary: true,
    };
    let mut visited: BTreeSet<SplitKey> = BTreeSet::new();
    let mut queue: VecDeque<(SplitKey, Vec<usize>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut saw_end = false;
    let mut transitions = 0usize;

    while let Some((state, trace)) = queue.pop_front() {
        if state.offset == wire.len() {
            assert_eq!(state.emitted, expected_messages.len());
            assert!(state.at_boundary);
            saw_end = true;
            continue;
        }

        for step in CHUNKS {
            let next_offset = (state.offset + step).min(wire.len());
            transitions += 1;

            let mut decoder = CapsuleDecoder::keeping(TYPES);
            let mut emitted = Vec::new();
            let mut pos = 0usize;
            for &chunk_end in trace.iter().chain(std::iter::once(&next_offset)) {
                decoder.push(Bytes::copy_from_slice(&wire[pos..chunk_end]));
                while let Some((capsule_type, value)) = decoder.next_kept() {
                    if let Some(msg) = Message::decode(capsule_type, value) {
                        emitted.push(msg);
                    }
                }
                pos = chunk_end;
            }

            assert!(
                emitted.len() <= expected_messages.len(),
                "decoded more messages than reference stream"
            );
            assert_eq!(
                &emitted[..],
                &expected_messages[..emitted.len()],
                "decoded message prefix diverged at offset {next_offset}"
            );
            let expected_boundary = boundary_offsets.contains(&next_offset);
            assert_eq!(
                decoder.at_capsule_boundary(),
                expected_boundary,
                "boundary mismatch at offset {next_offset}"
            );
            if let Some(&(_, expected_count)) = expected_at_boundary
                .iter()
                .find(|&&(end, _)| end == next_offset)
            {
                assert_eq!(emitted.len(), expected_count);
            }

            let next_key = SplitKey {
                offset: next_offset,
                emitted: emitted.len(),
                at_boundary: expected_boundary,
            };
            if visited.insert(next_key) {
                let mut next_trace = trace.clone();
                next_trace.push(next_offset);
                queue.push_back((next_key, next_trace));
            }
        }
    }

    assert!(saw_end, "BFS must reach end of wire stream");
    // Verify `fec_messages` round-trip idempotence over the same stream split 1 byte at a time.
    let one_byte_chunks: Vec<Bytes> = wire.chunks(1).map(Bytes::copy_from_slice).collect();
    let encoded_again = fec_messages(one_byte_chunks);
    assert_eq!(encoded_again.len(), expected_messages.len());
    assert_eq!(fec_messages(encoded_again.iter().cloned()), encoded_again);
    assert!(
        visited.len() >= 40 && transitions >= 200,
        "unexpectedly small FEC message split graph: visited={}, transitions={transitions}",
        visited.len()
    );
    println!(
        "model_check_fec_message_capsule_stream_and_chunk_splits: visited={}, transitions={transitions}",
        visited.len()
    );
}
