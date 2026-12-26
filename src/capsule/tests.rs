use super::*;

/// Drains every capsule the decoder can currently produce.
fn drain(decoder: &mut CapsuleDecoder) -> Result<Vec<Capsule>, Error> {
    let mut out = Vec::new();
    while let Some(capsule) = decoder.next_capsule()? {
        out.push(capsule);
    }
    Ok(out)
}

fn datagram_capsule(context_id: u64, payload: &[u8]) -> Capsule {
    Capsule::Datagram {
        context_id,
        payload: Bytes::copy_from_slice(payload),
    }
}

#[test]
fn decodes_a_single_datagram_capsule() {
    let mut decoder = CapsuleDecoder::new();
    decoder.push(encode_datagram(0, b"hello"));

    assert_eq!(
        drain(&mut decoder).unwrap(),
        vec![datagram_capsule(0, b"hello")]
    );
    assert!(decoder.at_capsule_boundary());
}

#[test]
fn decodes_several_capsules_from_one_chunk() {
    let mut buf = BytesMut::new();
    buf.extend_from_slice(&encode_datagram(0, b"one"));
    buf.extend_from_slice(&encode_datagram(0, b"two"));
    buf.extend_from_slice(&encode_datagram(0, b"three"));

    let mut decoder = CapsuleDecoder::new();
    decoder.push(buf.freeze());

    assert_eq!(
        drain(&mut decoder).unwrap(),
        vec![
            datagram_capsule(0, b"one"),
            datagram_capsule(0, b"two"),
            datagram_capsule(0, b"three"),
        ]
    );
}

/// The property that matters most: capsules do not align with reads.
#[test]
fn decodes_correctly_when_fed_one_byte_at_a_time() {
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&encode_datagram(0, b"first payload"));
    // An unknown type in the middle, to prove skipping resynchronises.
    wire.extend_from_slice(&encode_unknown(0x1234, &[0xff; 40]));
    wire.extend_from_slice(&encode_datagram(7, b"second"));
    let wire = wire.freeze();

    let mut decoder = CapsuleDecoder::new();
    let mut decoded = Vec::new();

    for index in 0..wire.len() {
        decoder.push(wire.slice(index..index + 1));
        decoded.extend(drain(&mut decoder).expect("decodes"));
    }

    assert_eq!(
        decoded,
        vec![
            datagram_capsule(0, b"first payload"),
            datagram_capsule(7, b"second"),
        ]
    );
    assert!(decoder.at_capsule_boundary());
}

/// Every possible split point of a two-capsule sequence must decode the same.
#[test]
fn decodes_correctly_at_every_split_point() {
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&encode_datagram(0, b"alpha"));
    wire.extend_from_slice(&encode_datagram(1, b"beta"));
    let wire = wire.freeze();

    let expected = vec![datagram_capsule(0, b"alpha"), datagram_capsule(1, b"beta")];

    for split in 0..=wire.len() {
        let mut decoder = CapsuleDecoder::new();
        decoder.push(wire.slice(..split));
        let mut decoded = drain(&mut decoder).expect("decodes");
        decoder.push(wire.slice(split..));
        decoded.extend(drain(&mut decoder).expect("decodes"));

        assert_eq!(decoded, expected, "split at {split}");
        assert!(decoder.at_capsule_boundary(), "split at {split}");
    }
}

#[test]
fn skips_unknown_capsule_types() {
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&encode_unknown(0x41, b"ignored entirely"));
    wire.extend_from_slice(&encode_datagram(0, b"kept"));

    let mut decoder = CapsuleDecoder::new();
    decoder.push(wire.freeze());

    assert_eq!(
        drain(&mut decoder).unwrap(),
        vec![datagram_capsule(0, b"kept")]
    );
}

#[test]
fn skips_an_unknown_capsule_with_an_empty_value() {
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&encode_unknown(0x41, b""));
    wire.extend_from_slice(&encode_datagram(0, b"kept"));

    let mut decoder = CapsuleDecoder::new();
    decoder.push(wire.freeze());

    assert_eq!(
        drain(&mut decoder).unwrap(),
        vec![datagram_capsule(0, b"kept")]
    );
    assert!(decoder.at_capsule_boundary());
}

/// A stream that ends on the last byte of a skipped capsule ended between capsules, not inside one.
/// `next_capsule` turns a spent `Skip` into `Header` before it returns, so no caller sees the
/// decoder in that state.
#[test]
fn a_fully_skipped_unknown_capsule_ends_at_a_boundary() {
    let mut decoder = CapsuleDecoder::new();
    decoder.push(encode_unknown(0x41, b"skipped whole"));
    assert!(drain(&mut decoder).unwrap().is_empty());
    assert!(decoder.at_capsule_boundary());

    // Not a boundary while bytes are still waiting: this one is the first of the next capsule's
    // header, which has not arrived whole.
    decoder.push(Bytes::from_static(&[0x00]));
    assert!(!decoder.at_capsule_boundary());
}

/// What [`CapsuleDecoder::buffered_len`] reports: a DATAGRAM value is held whole, while a header
/// and a skipped value are not held at all.
#[test]
fn buffered_len_reports_the_bytes_still_held() {
    let mut decoder = CapsuleDecoder::new();
    let wire = encode_datagram(0, b"held");
    decoder.push(wire.clone());
    assert_eq!(
        decoder.buffered_len(),
        wire.len(),
        "a DATAGRAM value is held"
    );

    assert_eq!(
        drain(&mut decoder).unwrap(),
        vec![datagram_capsule(0, b"held")]
    );
    assert_eq!(decoder.buffered_len(), 0, "draining releases the value");

    let mut header = BytesMut::new();
    varint::put_varint(&mut header, 0x41);
    varint::put_varint(&mut header, 1_000_000);
    decoder.push(header.clone().freeze());
    assert_eq!(decoder.buffered_len(), header.len(), "the header is held");

    assert_eq!(decoder.next_capsule().unwrap(), None);
    assert_eq!(decoder.buffered_len(), 0, "the header is consumed");

    decoder.push(Bytes::from_static(b"a prefix of the value"));
    assert_eq!(decoder.next_capsule().unwrap(), None);
    assert_eq!(
        decoder.buffered_len(),
        0,
        "a skipped value is discarded as it arrives"
    );
}

/// A capsule inside one chunk is a slice of that chunk, and a drained decoder refers to no chunk at
/// all.
///
/// The second half is the memory bound: a decoder that kept any handle on a chunk would keep the
/// whole chunk allocated, however little of it was left undecoded. Only the start of the unfinished
/// capsule at the end is kept, as a copy.
#[test]
fn a_drained_decoder_keeps_no_chunk_alive() {
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&encode_datagram(0, b"whole"));
    wire.extend_from_slice(&encode_unknown(0x41, &[0xff; 100]));
    let mut header = BytesMut::new();
    varint::put_varint(&mut header, CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut header, 1000);
    wire.extend_from_slice(&header);
    wire.extend_from_slice(&[0x00; 10]);
    let chunk = wire.freeze();

    let mut decoder = CapsuleDecoder::new();
    decoder.push(chunk.clone());
    let decoded = drain(&mut decoder).unwrap();
    let Capsule::Datagram { payload, .. } = &decoded[0];
    assert_eq!(&payload[..], b"whole");
    assert!(
        chunk.as_ptr_range().contains(&payload.as_ptr()),
        "a capsule inside the chunk is not copied"
    );
    drop(decoded);

    assert!(
        chunk.is_unique(),
        "the drained decoder still refers to the chunk"
    );
    assert_eq!(decoder.buffered_len(), 10, "the unfinished value is kept");
    assert!(!decoder.at_capsule_boundary());

    decoder.push(Bytes::from(vec![0x5a; 990]));
    let Some(Capsule::Datagram { payload, .. }) = decoder.next_capsule().unwrap() else {
        panic!("the value is complete");
    };
    assert_eq!(payload.len(), 999);
    assert!(decoder.at_capsule_boundary());
}

/// A push before the decoder is drained still decodes the same sequence.
#[test]
fn a_push_before_the_drain_joins_the_chunks() {
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&encode_datagram(0, b"one"));
    wire.extend_from_slice(&encode_datagram(0, b"two"));
    let wire = wire.freeze();
    let cut = wire.len() - 2;

    let mut decoder = CapsuleDecoder::new();
    decoder.push(wire.slice(..cut));
    assert_eq!(
        decoder.next_capsule().unwrap(),
        Some(datagram_capsule(0, b"one"))
    );
    decoder.push(wire.slice(cut..));
    assert_eq!(
        drain(&mut decoder).unwrap(),
        vec![datagram_capsule(0, b"two")]
    );
    assert!(decoder.at_capsule_boundary());
}

/// An unknown capsule's value must never be buffered, no matter how large it claims to be.
#[test]
fn an_unknown_capsule_value_is_discarded_as_it_arrives() {
    let mut header = BytesMut::new();
    varint::put_varint(&mut header, 0x41);
    varint::put_varint(&mut header, 10_000_000);

    let mut decoder = CapsuleDecoder::new();
    decoder.push(header.freeze());
    assert_eq!(decoder.next_capsule().unwrap(), None);

    for _ in 0..100 {
        decoder.push(Bytes::from_static(&[0u8; 1024]));
        assert_eq!(decoder.next_capsule().unwrap(), None);
        assert!(
            decoder.buffered_len() < 4096,
            "buffered {} bytes of a skipped capsule",
            decoder.buffered_len()
        );
    }
}

#[test]
fn truncation_is_detected_at_every_prefix() {
    let wire = encode_datagram(0, b"payload");

    // Every strict prefix leaves the decoder mid-capsule.
    for length in 0..wire.len() {
        let mut decoder = CapsuleDecoder::new();
        decoder.push(wire.slice(..length));
        drain(&mut decoder).expect("a prefix is not yet an error");

        if length == 0 {
            assert!(decoder.at_capsule_boundary(), "an empty body is complete");
        } else {
            assert!(
                !decoder.at_capsule_boundary(),
                "prefix of {length} bytes must read as incomplete"
            );
        }
    }

    // The whole thing is complete.
    let mut decoder = CapsuleDecoder::new();
    decoder.push(wire.clone());
    drain(&mut decoder).expect("decodes");
    assert!(decoder.at_capsule_boundary());
}

#[test]
fn an_oversized_datagram_capsule_is_rejected() {
    let mut header = BytesMut::new();
    varint::put_varint(&mut header, CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut header, MAX_DATAGRAM_CAPSULE_VALUE + 1);

    let mut decoder = CapsuleDecoder::new();
    decoder.push(header.freeze());

    assert_eq!(
        decoder.next_capsule(),
        Err(Error::DatagramTooLarge {
            length: MAX_DATAGRAM_CAPSULE_VALUE + 1
        })
    );
}

#[test]
fn a_datagram_capsule_without_a_context_id_is_malformed() {
    // Type 0x00, length 0: no room for the Context ID varint.
    let mut wire = BytesMut::new();
    varint::put_varint(&mut wire, CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut wire, 0);

    let mut decoder = CapsuleDecoder::new();
    decoder.push(wire.freeze());

    assert_eq!(decoder.next_capsule(), Err(Error::MalformedDatagram));
}

/// The tunnel's reader gives a payload of Context ID 0 up to 65527 bytes, the id of a capsule of
/// another Context ID, and refuses a payload of Context ID 0 one byte longer with H3_DATAGRAM_ERROR
/// (RFC 9298 §5). The longest payload of another Context ID is not held to that rule.
#[test]
fn the_udp_reader_applies_rfc_9298_section_5() {
    let mut decoder = CapsuleDecoder::new();
    decoder.push(encode_datagram(0, &[1; MAX_UDP_PAYLOAD]));
    decoder.push(encode_datagram(2, &[2; MAX_UDP_PAYLOAD + 1]));
    assert_eq!(
        decoder.next_udp_capsule(),
        Ok(Some(UdpCapsule::Payload(Bytes::from(vec![
            1;
            MAX_UDP_PAYLOAD
        ]))))
    );
    assert_eq!(
        decoder.next_udp_capsule(),
        Ok(Some(UdpCapsule::OtherContext(2)))
    );
    assert_eq!(decoder.next_udp_capsule(), Ok(None));

    decoder.push(encode_datagram(0, &[3; MAX_UDP_PAYLOAD + 1]));
    let refused = decoder.next_udp_capsule();
    assert_eq!(
        refused,
        Err(Error::PayloadTooLarge {
            length: MAX_UDP_PAYLOAD + 1
        })
    );
    assert_eq!(
        refused.unwrap_err().code(),
        crate::h3api::Code::H3_DATAGRAM_ERROR
    );
}

#[test]
fn an_empty_udp_payload_round_trips() {
    let mut decoder = CapsuleDecoder::new();
    decoder.push(encode_datagram(0, b""));

    assert_eq!(drain(&mut decoder).unwrap(), vec![datagram_capsule(0, b"")]);
}

#[test]
fn non_zero_context_ids_are_preserved_for_the_caller_to_drop() {
    let mut decoder = CapsuleDecoder::new();
    decoder.push(encode_datagram(42, b"other context"));

    assert_eq!(
        drain(&mut decoder).unwrap(),
        vec![datagram_capsule(42, b"other context")]
    );
}

#[test]
fn encoding_matches_the_wire_layout() {
    // Type 0x00, length 6 (1 byte context + 5 byte payload), context 0.
    assert_eq!(&encode_datagram(0, b"hello")[..], b"\x00\x06\x00hello");
}

/// A header written in front of a payload decodes as the capsule it stands for, at both edges of
/// each length the Capsule Length varint can take.
#[test]
fn a_header_written_in_front_of_a_payload_decodes() {
    for (payload_len, expected) in [
        (0, 3),
        (62, 3),
        (63, 4),
        (16382, 4),
        (16383, 6),
        (MAX_UDP_PAYLOAD, UDP_DATAGRAM_HEADER_MAX),
    ] {
        assert_eq!(
            datagram_header_len(0, payload_len),
            expected,
            "{payload_len}"
        );

        let payload = vec![0x5a; payload_len];
        let mut wire = BytesMut::zeroed(expected);
        put_datagram_header(&mut wire, 0, payload_len);
        wire.put_slice(&payload);

        let mut decoder = CapsuleDecoder::new();
        decoder.push(wire.freeze());
        assert_eq!(
            drain(&mut decoder).unwrap(),
            vec![datagram_capsule(0, &payload)],
            "{payload_len}"
        );
    }
}

/// A chunk that ends inside a capsule header is not kept: the bytes of the unfinished header are
/// copied out, and the decoder lets go of the chunk.
///
/// Otherwise one byte of header would keep a chunk of any size allocated until the rest of the
/// header arrived.
#[test]
fn a_chunk_that_ends_inside_a_header_is_let_go() {
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&encode_datagram(0, b"whole"));
    // The Type of the next capsule, without its Length.
    wire.put_u8(0x00);
    let chunk = wire.freeze();

    let mut decoder = CapsuleDecoder::new();
    decoder.push(chunk.clone());
    assert_eq!(
        drain(&mut decoder).unwrap(),
        vec![datagram_capsule(0, b"whole")]
    );
    assert_eq!(decoder.buffered_len(), 1, "the one header byte is held");
    assert!(
        chunk.is_unique(),
        "the decoder still refers to the chunk the header began in"
    );

    // And the header is completed from the copy.
    decoder.push(Bytes::from_static(b"\x03\x00ok"));
    assert_eq!(
        drain(&mut decoder).unwrap(),
        vec![datagram_capsule(0, b"ok")]
    );
    assert!(decoder.at_capsule_boundary());
}

/// Encodes a capsule of a type the decoder does not know.
fn encode_unknown(capsule_type: u64, value: &[u8]) -> Bytes {
    let mut buf = BytesMut::new();
    varint::put_varint(&mut buf, capsule_type);
    varint::put_varint(&mut buf, varint::len_u64(value.len()));
    buf.put_slice(value);
    buf.freeze()
}

/// A decoder that keeps two private types returns them whole, at any split, and skips DATAGRAM, a
/// type it does not keep, and a kept type whose value is past its bound.
#[test]
fn a_keeping_decoder_returns_its_types_and_skips_the_rest() {
    const KEPT: &[u64] = &[0x41, 0x4242];
    let long = vec![7; usize::try_from(MAX_KEPT_VALUE).expect("small") + 1];
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&encode_datagram(0, b"skipped"));
    wire.extend_from_slice(&encode_unknown(0x41, b"one"));
    wire.extend_from_slice(&encode_unknown(0x99, b"skipped"));
    wire.extend_from_slice(&encode_unknown(0x4242, &long));
    wire.extend_from_slice(&encode_unknown(0x4242, b""));
    let wire = wire.freeze();

    for split in 0..=wire.len() {
        let mut decoder = CapsuleDecoder::keeping(KEPT);
        let mut kept = Vec::new();
        for part in [wire.slice(..split), wire.slice(split..)] {
            decoder.push(part);
            kept.extend(std::iter::from_fn(|| decoder.next_kept()));
        }
        assert_eq!(
            kept,
            [(0x41, Bytes::from_static(b"one")), (0x4242, Bytes::new())],
            "split at {split}"
        );
        assert!(decoder.at_capsule_boundary(), "split at {split}");
    }
}

/// A split DATAGRAM capsule declaring the maximum 65,535-byte value grows `partial` geometrically
/// rather than allocating 65,535 bytes on its first payload byte, then yields the full capsule and
/// resets `partial` cleanly.
#[test]
fn split_datagram_capsule_grows_partial_buffer_geometrically() {
    let declared = usize::try_from(MAX_DATAGRAM_CAPSULE_VALUE).expect("fits in usize");
    assert_eq!(declared, 65_535);

    let mut first = BytesMut::new();
    varint::put_varint(&mut first, CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut first, MAX_DATAGRAM_CAPSULE_VALUE);
    assert_eq!(first.len(), 5, "1-byte type plus 4-byte length varint");
    first.put_u8(0x00); // Context ID 0 as the sole first payload byte.

    let mut decoder = CapsuleDecoder::new();
    decoder.push(first.freeze());
    assert_eq!(decoder.next_capsule().unwrap(), None);
    assert_eq!(decoder.partial.len(), 1);
    assert!(
        decoder.partial.capacity() < 64,
        "partial capacity {} must stay below 64 after 1 payload byte",
        decoder.partial.capacity()
    );

    let rest = vec![0xab; declared - 1];
    decoder.push(Bytes::from(rest.clone()));
    let Some(Capsule::Datagram {
        context_id,
        payload,
    }) = decoder.next_capsule().unwrap()
    else {
        panic!("expected complete DATAGRAM capsule");
    };
    assert_eq!(context_id, 0);
    assert_eq!(payload.len(), declared - 1);
    assert_eq!(&payload[..], &rest[..]);
    assert_eq!(decoder.partial.capacity(), 0);
    assert!(decoder.at_capsule_boundary());
}
