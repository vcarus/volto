use super::*;

/// A field section with the `0x00 0x00` prefix in front of `body`.
fn section(body: &[u8]) -> Vec<u8> {
    let mut block = vec![0, 0];
    block.extend_from_slice(body);
    block
}

fn decoded(block: &[u8]) -> Vec<(String, String)> {
    decode(block, super::super::MAX_FIELD_SECTION_SIZE)
        .expect("decodes")
        .into_iter()
        .map(|field| {
            (
                String::from_utf8(field.name.into_owned()).expect("utf-8 name"),
                String::from_utf8(field.value.into_owned()).expect("utf-8 value"),
            )
        })
        .collect()
}

#[test]
fn the_static_table_matches_rfc_9204_appendix_a() {
    assert_eq!(STATIC_TABLE.len(), 99);
    assert_eq!(STATIC_TABLE[0], (&b":authority"[..], &b""[..]));
    assert_eq!(STATIC_TABLE[17], (&b":method"[..], &b"GET"[..]));
    assert_eq!(STATIC_TABLE[25], (&b":status"[..], &b"200"[..]));
    assert_eq!(
        STATIC_TABLE[98],
        (&b"x-frame-options"[..], &b"sameorigin"[..])
    );
}

/// RFC 9204 Appendix B.1: a field section that uses no dynamic table at all, one literal field line
/// with the static name reference `:path`.
#[test]
fn the_rfc_9204_appendix_b1_example_decodes() {
    let block = [
        0x00, 0x00, 0x51, 0x0b, 0x2f, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x2e, 0x68, 0x74, 0x6d, 0x6c,
    ];
    assert_eq!(
        decoded(&block),
        vec![(":path".to_owned(), "/index.html".to_owned())]
    );
}

/// An indexed static field line, which is how every pseudo-header of a CONNECT request arrives.
#[test]
fn indexed_static_field_lines_decode() {
    // 0xcf = 1 (indexed) 1 (static) 001111 = index 15, `:method: CONNECT`. 0xd7 = index 23,
    // `:scheme: https`.
    assert_eq!(
        decoded(&section(&[0xcf, 0xd7])),
        vec![
            (":method".to_owned(), "CONNECT".to_owned()),
            (":scheme".to_owned(), "https".to_owned()),
        ]
    );
}

/// A literal with a static name reference, Huffman-encoded, which is what a client that compresses
/// its field values emits for `:authority` and `:path`.
#[test]
fn a_huffman_literal_with_a_name_reference_decodes() {
    // 0x50 = 0101 0000: literal, N=0, T=1 (static), name index 0 (`:authority`). Then 0x8c = H=1,
    // length 12, followed by the twelve Huffman bytes RFC 7541 Appendix C.4 gives for
    // "www.example.com".
    let mut body = vec![0x50, 0x8c];
    body.extend_from_slice(&[
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ]);
    assert_eq!(
        decoded(&section(&body)),
        vec![(":authority".to_owned(), "www.example.com".to_owned())]
    );
}

/// The whole reason the dynamic table can be left out: a reference to it is impossible after
/// advertising a zero capacity, so it is a violation rather than a gap.
#[test]
fn dynamic_table_references_are_refused() {
    for body in [
        vec![0x80],       // indexed field line, T = 0 (dynamic)
        vec![0x10],       // indexed field line with post-base index
        vec![0x40, 0x00], // literal with name reference, T = 0 (dynamic)
        vec![0x00, 0x00], // literal with post-base name reference
    ] {
        let error =
            decode(&section(&body), super::super::MAX_FIELD_SECTION_SIZE).expect_err("refused");
        assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
        assert!(error.is_connection_error(), "{error}");
    }
}

/// RFC 9204 §4.5.1.1: with a zero table capacity nothing can have been inserted, so a non-zero
/// count is one no conformant encoder could send.
#[test]
fn a_non_zero_required_insert_count_is_refused() {
    let error =
        decode(&[0x01, 0x00, 0xd7], super::super::MAX_FIELD_SECTION_SIZE).expect_err("refused");
    assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(error.is_connection_error(), "{error}");
}

/// RFC 9204 §4.5.1.2 makes a field block with a Sign bit of 1 invalid "if the value of Required
/// Insert Count is less than or equal to the value of Delta Base". This decoder's Required Insert
/// Count is always zero, so the Sign bit alone settles it.
#[test]
fn a_set_sign_bit_is_refused() {
    // 0x00 = Required Insert Count 0, 0x81 = S = 1 with Delta Base 1, then an ordinary indexed
    // static field line that would otherwise decode.
    let error =
        decode(&[0x00, 0x81, 0xd7], super::super::MAX_FIELD_SECTION_SIZE).expect_err("refused");
    assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(error.is_connection_error(), "{error}");

    // S = 0 with the same Delta Base is the ordinary case and decodes.
    assert_eq!(
        decoded(&[0x00, 0x01, 0xd7]),
        vec![(":scheme".to_owned(), "https".to_owned())]
    );
}

/// RFC 9204 §3.1 states this one as a connection error too.
#[test]
fn a_static_index_past_the_table_is_refused() {
    // 0xff 0x24 = indexed static, index 63 + 36 = 99, one past the end.
    let error = decode(
        &section(&[0xff, 0x24]),
        super::super::MAX_FIELD_SECTION_SIZE,
    )
    .expect_err("refused");
    assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(error.is_connection_error(), "{error}");
    // The last legal index still decodes.
    assert_eq!(
        decoded(&section(&[0xff, 0x23])),
        vec![("x-frame-options".to_owned(), "sameorigin".to_owned())]
    );
}

/// The RFC states no class for a truncated representation, so this server picks the narrower one:
/// the request dies, the connection does not.
#[test]
fn a_truncated_representation_is_refused() {
    for body in [
        vec![0x51],             // a name-reference literal whose value length is missing
        vec![0x51, 0x0b, b'/'], // a name-reference literal whose value is shorter than declared
        vec![0xff],             // a prefixed integer with no continuation
    ] {
        let error =
            decode(&section(&body), super::super::MAX_FIELD_SECTION_SIZE).expect_err("refused");
        assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
        assert!(!error.is_connection_error(), "{error}");
    }
}

/// RFC 9204 §7.4 makes an undecodable value a *stream* error on a request stream, which is the only
/// class the RFC states for this decoder's remaining failures.
#[test]
fn a_prefixed_integer_that_overflows_is_refused() {
    let mut body = vec![0xff];
    body.extend_from_slice(&[0xff; 12]);
    body.push(0x01);

    let error = decode(&section(&body), super::super::MAX_FIELD_SECTION_SIZE).expect_err("refused");
    assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(!error.is_connection_error(), "{error}");
}

/// A prefixed integer padded with zero continuation bytes past any encoding of a `u64` is refused
/// at the eleventh continuation byte, whose shift of 70 bits the overflow guard refuses, and not
/// read on. RFC 7541 §5.1 names the case: "It is also possible for an encoder to send a large
/// number of zero values, which can waste octets and could be used to overflow integer values." The
/// class is RFC 9204 §7.4's stream error, as for the value that overflows above.
#[test]
fn a_prefixed_integer_padded_with_zero_continuations_is_refused() {
    let mut body = vec![0xff];
    body.extend_from_slice(&[0x80; 16]);

    let mut reader = Reader::new(&body);
    let error = reader.take_int(6).expect_err("refused");
    assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(!error.is_connection_error(), "{error}");
    assert!(error.to_string().contains("overflows"), "{error}");
    assert_eq!(
        reader.buf.len(),
        16 - 11,
        "the eleventh continuation byte ends the read"
    );

    let error = decode(&section(&body), super::super::MAX_FIELD_SECTION_SIZE).expect_err("refused");
    assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(!error.is_connection_error(), "{error}");
}

/// Prefixed integers round-trip at every boundary the prefix widths this codec uses can hit (RFC
/// 7541 §5.1).
#[test]
fn prefixed_integers_round_trip() {
    for prefix_bits in [3u32, 4, 6, 7, 8] {
        let mask = u64::from((1u16 << prefix_bits) - 1);
        for value in [0, 1, mask - 1, mask, mask + 1, 1337, u64::from(u32::MAX)] {
            let mut buf = BytesMut::new();
            put_int(&mut buf, prefix_bits, 0, value);

            let (flags, decoded) = Reader::new(&buf).take_int(prefix_bits).expect("decodes");
            assert_eq!((flags, decoded), (0, value), "{prefix_bits}-bit prefix");
        }
    }
}

/// The three examples of RFC 7541 Appendix C.1, encoded and decoded. This codec uses no five-bit
/// prefix, but the algorithm is the same at every width.
#[test]
fn prefixed_integers_match_the_rfc_examples() {
    for (prefix_bits, value, wire) in [
        (5, 10, &[10][..]),
        (5, 1337, &[31, 154, 10][..]),
        (8, 42, &[42][..]),
    ] {
        let mut buf = BytesMut::new();
        put_int(&mut buf, prefix_bits, 0, value);
        assert_eq!(&buf[..], wire, "{value} in a {prefix_bits}-bit prefix");

        let decoded = Reader::new(wire).take_int(prefix_bits).expect("decodes");
        assert_eq!(decoded, (0, value), "{value} in a {prefix_bits}-bit prefix");
    }
}

/// The whole of a 200 response to a CONNECT: prefix, then one byte.
#[test]
fn a_200_response_encodes_to_a_single_indexed_field() {
    let mut buf = BytesMut::new();
    encode(&mut buf, [(&b":status"[..], &b"200"[..])]);
    assert_eq!(&buf[..], &[0x00, 0x00, 0xd9]);
}

/// A status the table does not carry keeps the `:status` name reference and spells out the value.
#[test]
fn an_unlisted_status_uses_the_static_name() {
    let mut buf = BytesMut::new();
    encode(&mut buf, [(&b":status"[..], &b"407"[..])]);
    // 0x5f 0x09 = literal with static name reference, index 15 + 9 = 24 (`:status`), then a
    // three-byte literal value.
    assert_eq!(&buf[..], &[0x00, 0x00, 0x5f, 0x09, 0x03, b'4', b'0', b'7']);
}

/// A field whose name is not in the table at all, such as the RFC 9209 `proxy-status` this server
/// answers refusals with.
#[test]
fn an_unlisted_name_encodes_as_a_literal() {
    let mut buf = BytesMut::new();
    encode(&mut buf, [(&b"proxy-status"[..], &b"volto"[..])]);

    // 0x27 = 001 (literal name) 0 (N) 0 (H) 111: a three-bit length prefix at its maximum, so the
    // remaining 5 of the 12 name bytes follow as a continuation byte. The value's length fits its
    // own seven-bit prefix.
    let mut expected = vec![0x00, 0x00, 0x27, 0x05];
    expected.extend_from_slice(b"proxy-status");
    expected.push(5);
    expected.extend_from_slice(b"volto");
    assert_eq!(&buf[..], &expected[..]);
}

/// Everything this server sends must come back out of its own decoder.
#[test]
fn encoded_sections_decode_to_what_went_in() {
    let fields: [(&[u8], &[u8]); 4] = [
        (b":status", b"200"),
        (b"capsule-protocol", b"?1"),
        (b"proxy-status", b"volto; error=connection_refused"),
        (b"proxy-authenticate", b"Basic realm=\"volto\""),
    ];

    let mut buf = BytesMut::new();
    encode(&mut buf, fields);

    let expected: Vec<(String, String)> = fields
        .iter()
        .map(|(name, value)| {
            (
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            )
        })
        .collect();
    assert_eq!(decoded(&buf), expected);
}

/// The advertised limit has to bite on the decode side too: a peer that ignores SETTINGS must not
/// be able to make this server accumulate.
#[test]
fn a_field_section_past_the_limit_is_refused() {
    let mut buf = BytesMut::new();
    encode(&mut buf, [(&b"x-big"[..], &vec![b'a'; 4096][..])]);

    assert!(decode(&buf, super::super::MAX_FIELD_SECTION_SIZE).is_ok());

    let error = decode(&buf, 256).expect_err("refused");
    assert_eq!(error.code(), Code::H3_EXCESSIVE_LOAD);
    assert!(
        !error.is_connection_error(),
        "one oversized request is a stream problem, not a connection one"
    );
}

/// Truncation still reports `QPACK_DECOMPRESSION_FAILED` even when the declared non-Huffman
/// literal length already exceeds `max_section_size`, while a complete oversized literal reports
/// `FieldSectionTooLarge`.
#[test]
fn oversized_truncated_literal_still_reports_decompression_failed() {
    // Name-reference literal (`:path`) declaring 512 plain bytes with only 4 present.
    let mut name_ref = BytesMut::new();
    encode(&mut name_ref, [(&b":path"[..], &vec![b'a'; 512][..])]);
    let complete = decode(&name_ref, 256).expect_err("complete oversized literal is 431");
    assert_eq!(complete.code(), Code::H3_EXCESSIVE_LOAD);
    assert!(complete.is_field_section_too_large());

    let truncated_ref = decode(&name_ref[..10], 256).expect_err("truncated wins over 431");
    assert_eq!(truncated_ref.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(!truncated_ref.is_connection_error());

    // Literal-name field whose 512-byte name alone exceeds `max_section_size`, with a truncated
    // value: truncation of the value must still beat `FieldSectionTooLarge`.
    let mut lit_name = BytesMut::new();
    encode(&mut lit_name, [(&vec![b'x'; 512][..], &vec![b'v'; 64][..])]);
    let complete_lit = decode(&lit_name, 256).expect_err("complete oversized literal is 431");
    assert_eq!(complete_lit.code(), Code::H3_EXCESSIVE_LOAD);
    assert!(complete_lit.is_field_section_too_large());

    let truncated_lit =
        decode(&lit_name[..lit_name.len() - 1], 256).expect_err("truncated value wins over 431");
    assert_eq!(truncated_lit.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(!truncated_lit.is_connection_error());
}

/// The size formula of RFC 9114 §4.2.2 counts 32 bytes of overhead per field, so a section of many
/// tiny fields is bounded too.
#[test]
fn the_per_field_overhead_counts_towards_the_limit() {
    let field = Field {
        name: Cow::Borrowed(b"a"),
        value: Cow::Borrowed(b"b"),
    };
    assert_eq!(field.size(), 34);
}

/// The decoder reads untrusted bytes, so no input may panic it.
#[test]
fn arbitrary_bytes_never_panic_the_decoder() {
    proptest::proptest!(|(block: Vec<u8>)| {
        let _ = decode(&block, super::super::MAX_FIELD_SECTION_SIZE);
    });
}

/// Streaming `decode_each` agrees with `decode` on valid, budget-exceeding (`H3_EXCESSIVE_LOAD`),
/// and malformed field sections, and halts immediately on an early visitor error without parsing
/// subsequent trailing bytes.
#[test]
fn decode_each_matches_decode_and_supports_early_visitor_stop() {
    let mut valid = BytesMut::new();
    encode(
        &mut valid,
        [
            (&b":method"[..], &b"CONNECT"[..]),
            (&b":authority"[..], &b"example.test:443"[..]),
            (&b"proxy-status"[..], &b"volto"[..]),
        ],
    );

    // 1. Valid field section: exact parity with `decode`.
    let expected = decode(&valid, super::super::MAX_FIELD_SECTION_SIZE).expect("valid");
    let mut streamed = Vec::new();
    decode_each(&valid, super::super::MAX_FIELD_SECTION_SIZE, |field| {
        streamed.push(field);
        Ok(())
    })
    .expect("decode_each valid");
    assert_eq!(streamed, expected);

    // 2. Budget-exceeding (`H3_EXCESSIVE_LOAD`) and malformed sections (connection + stream).
    let malformed_cases: [(&[u8], u64); 5] = [
        (&valid, 64),                      // H3_EXCESSIVE_LOAD (stream-level 431)
        (&[0x01, 0x00], 1024),             // non-zero Required Insert Count (connection error)
        (&[0x00, 0x80], 1024),             // Sign bit 1 with zero RIC (connection error)
        (&[0x00, 0x00, 0x80], 1024),       // dynamic table reference (connection error)
        (&valid[..valid.len() - 1], 1024), // truncated trailing literal (stream error)
    ];
    for (block, budget) in malformed_cases {
        let dec_err = decode(block, budget).expect_err("decode must fail");
        let stream_err = decode_each(block, budget, |_| Ok(())).expect_err("decode_each must fail");
        assert_eq!(stream_err.code(), dec_err.code());
        assert_eq!(
            stream_err.is_connection_error(),
            dec_err.is_connection_error()
        );
        assert_eq!(
            stream_err.is_field_section_too_large(),
            dec_err.is_field_section_too_large()
        );
    }

    // 3. Early visitor stop returns exact prefix and does not parse trailing malformed bytes.
    for stop_at in 0..expected.len() {
        let mut prefix = Vec::new();
        let err = decode_each(&valid, super::super::MAX_FIELD_SECTION_SIZE, |field| {
            if prefix.len() == stop_at {
                return Err(Violation::stream(Code::H3_MESSAGE_ERROR, "early stop"));
            }
            prefix.push(field);
            Ok(())
        })
        .expect_err("early stop must abort decoding");
        assert_eq!(err.code(), Code::H3_MESSAGE_ERROR);
        assert!(!err.is_connection_error());
        assert_eq!(prefix, expected[..stop_at]);
    }

    // Append a dynamic-table reference (`0x80`) after the first valid field: stopping on field 1
    // must return the visitor's `H3_MESSAGE_ERROR` before ever reading the trailing invalid byte.
    let mut with_bad_tail = BytesMut::new();
    encode(&mut with_bad_tail, [(&b":method"[..], &b"CONNECT"[..])]);
    with_bad_tail.extend_from_slice(&[0x80]);
    assert!(decode(&with_bad_tail, 1024).is_err());
    let mut seen = Vec::new();
    let err = decode_each(&with_bad_tail, 1024, |field| {
        seen.push(field);
        Err(Violation::stream(
            Code::H3_MESSAGE_ERROR,
            "stop after first",
        ))
    })
    .expect_err("visitor stop wins over trailing invalid byte");
    assert_eq!(err.code(), Code::H3_MESSAGE_ERROR);
    assert!(!err.is_connection_error());
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].name.as_ref(), b":method");
    assert_eq!(seen[0].value.as_ref(), b"CONNECT");
}
