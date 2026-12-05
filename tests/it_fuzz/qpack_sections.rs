//! QPACK field sections, `h3::qpack`.

use super::*;

// ---------------------------------------------------------------------------
// QPACK
// ---------------------------------------------------------------------------
//
// `qpack::decode` takes a whole field section as a slice, so there is no
// chunking property to state: the frame layer above it is what buffers a
// HEADERS frame, and that is where the chunk boundaries were fuzzed.

/// A field section prefix that references nothing: Required Insert Count 0,
/// Sign 0, Delta Base 0 (RFC 9204 §4.5.1).
const EMPTY_PREFIX: [u8; 2] = [0, 0];

/// Names and values aimed at the encoder's three cases and the decoder's
/// length handling: static-table hits, empty strings, high bytes, and a long
/// literal.
fn any_field_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => payload(24),
        2 => prop::collection::vec(any::<u8>(), 0..24),
        2 => prop::sample::select(vec![
            Vec::new(),
            b":method".to_vec(),
            b"CONNECT".to_vec(),
            b":authority".to_vec(),
            b"proxy-authorization".to_vec(),
            b"/".to_vec(),
            vec![0xff; 8],
            vec![0x00; 8],
        ]),
        1 => (0usize..=600, any::<u8>()).prop_map(|(length, seed)| vec![seed; length]),
        1 => (0usize..=600).prop_map(|length| vec![0xff; length]),
    ]
}

fn any_fields() -> impl Strategy<Value = Vec<(Vec<u8>, Vec<u8>)>> {
    prop::collection::vec((any_field_bytes(), any_field_bytes()), 0..8)
}

fn encode_fields(fields: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut block = BytesMut::new();
    qpack::encode(
        &mut block,
        fields
            .iter()
            .map(|(name, value)| (name.as_slice(), value.as_slice())),
    );
    block.to_vec()
}

/// The RFC 9114 §4.2.2 size of a field list, computed independently of `qpack`.
fn section_size(fields: &[(Vec<u8>, Vec<u8>)]) -> u64 {
    fields
        .iter()
        .map(|(name, value)| name.len() as u64 + value.len() as u64 + FIELD_OVERHEAD)
        .sum()
}

/// A *complete* field line representation that names the dynamic table, in each
/// of the four spellings RFC 9204 §4.5 gives one.
///
/// With `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0` the encoder may not insert, so
/// every one of these is a protocol violation rather than an unsupported
/// feature -- which is why they are generated rather than assumed absent.
///
/// "Complete" is load-bearing: an index equal to the
/// prefix mask means "a continuation byte follows" (RFC 7541 §5.1), so
/// `0b1011_1111` on its own is a *truncated* representation rather than a
/// reference to entry 63, and the decoder answers it as such. What that is and
/// why it is right is pinned by
/// [`a_truncated_dynamic_reference_is_a_stream_error_not_a_connection_one`]
/// below; here each index either stays under the mask or is given the
/// continuation byte it asked for.
fn any_dynamic_reference() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        // 4.5.2. Indexed Field Line with T = 0, index inside the 6-bit prefix.
        (0u8..=0x3e).prop_map(|index| vec![0b1000_0000 | index]),
        // The same with the prefix full, so the index runs into a continuation
        // byte: still a complete representation, still a dynamic reference.
        (0u8..=0x7f).prop_map(|extra| vec![0b1011_1111, extra]),
        // 4.5.4. Literal Field Line With Name Reference with T = 0.
        (0u8..=0x0e, any::<bool>()).prop_map(|(index, never_indexed)| {
            vec![0b0100_0000 | (u8::from(never_indexed) << 5) | index, 0x00]
        }),
        // 4.5.3. Indexed Field Line With Post-Base Index.
        (0u8..=0x0f).prop_map(|index| vec![0b0001_0000 | index]),
        // 4.5.5. Literal Field Line With Post-Base Name Reference.
        (0u8..=0x07, any::<bool>()).prop_map(|(index, never_indexed)| {
            vec![(u8::from(never_indexed) << 3) | index, 0x00]
        }),
    ]
}

/// Field sections aimed at every branch: what the encoder produces, what it
/// produces with bytes rewritten, dynamic references, and noise behind a
/// well-formed prefix.
fn section_ish_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => any_fields().prop_map(|fields| encode_fields(&fields)),
        3 => (any_fields(), prop::collection::vec((any::<u16>(), any::<u8>()), 1..6))
            .prop_map(|(fields, edits)| {
                let mut block = encode_fields(&fields);
                for (index, byte) in edits {
                    let index = usize::from(index) % block.len();
                    block[index] = byte;
                }
                block
            }),
        2 => prop::collection::vec(any::<u8>(), 0..96).prop_map(|mut body| {
            let mut block = EMPTY_PREFIX.to_vec();
            block.append(&mut body);
            block
        }),
        2 => prop::collection::vec(any::<u8>(), 0..96),
    ]
}

proptest! {
    #![proptest_config(config(512))]

    /// Whatever the encoder wrote, the decoder reads back: the same names, the
    /// same values, in the same order.
    ///
    /// Order is not incidental. RFC 9110 §5.3 lets a name repeat and makes the
    /// order of the values under one name part of what they mean, and `auth`
    /// tries the credentials in the order they arrived -- so a decoder that
    /// reordered a section would change which password was tried first.
    #[test]
    fn an_encoded_field_section_decodes_to_what_went_in(fields in any_fields()) {
        // The generator could in principle build a section past the advertised
        // limit; that is the next property's subject, not this one's.
        prop_assume!(section_size(&fields) <= MAX_FIELD_SECTION_SIZE);

        let block = encode_fields(&fields);
        let decoded = qpack::decode(&block, MAX_FIELD_SECTION_SIZE)
            .expect("what this encoder wrote must decode");
        prop_assert_eq!(decoded.len(), fields.len());
        for (field, (name, value)) in decoded.iter().zip(fields.iter()) {
            prop_assert_eq!(field.name.as_ref(), &name[..]);
            prop_assert_eq!(field.value.as_ref(), &value[..]);
        }
    }

    /// The advertised limit is exact: a section of exactly that size is
    /// accepted, and one byte more is refused.
    ///
    /// The limit is derived from the fields rather than the other way round, and
    /// with the 32-byte overhead added here rather than read out of `qpack`, so
    /// this checks the formula as well as the comparison. A limit that was
    /// off by one either way would let a peer past the bound this server told it
    /// about, or refuse a request that obeyed it.
    #[test]
    fn a_field_section_is_refused_exactly_one_byte_past_the_limit(
        fields in prop::collection::vec((payload(20), payload(40)), 1..6),
    ) {
        let block = encode_fields(&fields);
        let size = section_size(&fields);

        let accepted = qpack::decode(&block, size).expect("exactly the limit is within it");
        prop_assert_eq!(accepted.len(), fields.len());

        let error = qpack::decode(&block, size - 1).expect_err("one byte past the limit");
        prop_assert_eq!(error.code(), Code::H3_EXCESSIVE_LOAD);
        // The peer ignored a bound it was told about; the request is refused
        // with 431 and the connection -- and its tunnels -- carry on.
        prop_assert!(!error.is_connection_error(), "{}", error);
    }

    /// A reference to the dynamic table is a connection error in all four of its
    /// spellings, and never a field.
    ///
    //= https://www.rfc-editor.org/rfc/rfc9204#section-2.2.3
    //# If the decoder encounters a reference in a field line representation to
    //# a dynamic table entry that has already been evicted or that has an
    //# absolute index greater than or equal to the declared Required Insert
    //# Count (Section 4.5.1), it MUST treat this as a connection error of type
    //# QPACK_DECOMPRESSION_FAILED.
    ///
    /// With a zero table capacity every absolute index is greater than or equal
    /// to a Required Insert Count of zero, so every dynamic reference is that
    /// case. The valid fields around it are what make the property say something
    /// stronger than "this byte fails": the section decodes up to the reference
    /// and must still be refused whole.
    #[test]
    fn any_dynamic_table_reference_is_a_connection_error(
        fields in prop::collection::vec((payload(12), payload(12)), 0..4),
        reference in any_dynamic_reference(),
        trailing in payload(16),
    ) {
        let mut block = encode_fields(&fields);
        block.extend_from_slice(&reference);
        block.extend_from_slice(&trailing);

        let error = qpack::decode(&block, MAX_FIELD_SECTION_SIZE)
            .expect_err("a dynamic reference is not a field");
        prop_assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
        prop_assert!(error.is_connection_error(), "{}", error);
    }

    /// Arbitrary and near-miss bytes: no panic, and nothing that decodes may be
    /// past the limit it was decoded against.
    ///
    /// `src/h3/qpack/tests.rs`'s `arbitrary_bytes_never_panic_the_decoder` states
    /// the first half over unstructured `Vec<u8>`; what this adds is a generator
    /// that actually reaches the field-line branches -- a random byte string
    /// almost always dies on the prefix -- and the size claim about a success.
    #[test]
    fn arbitrary_field_sections_never_panic_and_never_exceed_their_limit(
        block in section_ish_bytes(),
        limit in prop_oneof![
            3 => Just(MAX_FIELD_SECTION_SIZE),
            2 => 0u64..=4096,
            1 => Just(0u64),
        ],
    ) {
        if let Ok(fields) = qpack::decode(&block, limit) {
            let size: u64 = fields
                .iter()
                .map(|field| field.name.len() as u64 + field.value.len() as u64 + FIELD_OVERHEAD)
                .sum();
            prop_assert!(size <= limit, "{} bytes of fields against a {} limit", size, limit);
        }
    }
}

/// A dynamic reference whose *index* never arrived is a stream error, not the
/// connection error RFC 9204 §2.2.3 gives a complete one.
///
/// Kept as its own case because the byte `0xBF` looks like it should be the
/// §2.2.3 case and is not:
/// `0b10_111111` is an Indexed Field Line (§4.5.2) with T = 0, and its 6-bit
/// prefix is full, which RFC 7541 §5.1 makes "a continuation byte follows"
/// rather than "index 63". `qpack::decode` reads the integer before it looks at
/// T, so with nothing following, what it has is a representation that ended
/// mid-integer -- and it says so.
///
/// Not a defect, and the narrower answer is the safer one: §2.2.3 speaks of "a
/// reference ... to a dynamic table entry", and a representation that never
/// named an entry is not one. With a zero table capacity nothing is carried
/// between field sections, so a section this decoder could not read
/// desynchronises nothing, and answering on the stream costs the one request
/// instead of every tunnel on the connection -- exactly the reasoning
/// `qpack::stream_error` gives for every other truncation. Both answers carry
/// QPACK_DECOMPRESSION_FAILED, so a peer sees the same code either way.
///
/// The complete forms either side of it are here too, so the boundary is the
/// subject rather than a single byte: one more byte and the same representation
/// *is* the connection error.
#[test]
fn a_truncated_dynamic_reference_is_a_stream_error_not_a_connection_one() {
    let truncated = [EMPTY_PREFIX.as_slice(), &[0xbf]].concat();
    let error = qpack::decode(&truncated, MAX_FIELD_SECTION_SIZE).expect_err("nothing decodes");
    assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(
        !error.is_connection_error(),
        "a representation that ended mid-integer is a stream error: {error}"
    );

    // The same byte with its continuation: now it names entry 63 of a dynamic
    // table that cannot exist, which is §2.2.3 exactly.
    let complete = [EMPTY_PREFIX.as_slice(), &[0xbf, 0x00]].concat();
    let error = qpack::decode(&complete, MAX_FIELD_SECTION_SIZE).expect_err("nothing decodes");
    assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(error.is_connection_error(), "{error}");

    // And so does the same representation with an index inside the prefix.
    let inside = [EMPTY_PREFIX.as_slice(), &[0b1000_0000]].concat();
    let error = qpack::decode(&inside, MAX_FIELD_SECTION_SIZE).expect_err("nothing decodes");
    assert!(error.is_connection_error(), "{error}");
}

/// A field section of exactly `MAX_FIELD_SECTION_SIZE`, and one byte more.
///
/// The boundary the properties reach only at small sizes, checked once at the
/// real one. 64 KiB is not something to build 20000 times.
#[test]
fn the_advertised_limit_itself_is_the_boundary() {
    // One field, sized so that name + value + 32 is exactly the limit.
    let name = b"x".to_vec();
    let value = vec![b'v'; MAX_FIELD_SECTION_SIZE as usize - name.len() - FIELD_OVERHEAD as usize];
    let fields = vec![(name.clone(), value.clone())];
    assert_eq!(section_size(&fields), MAX_FIELD_SECTION_SIZE);

    let block = encode_fields(&fields);
    let decoded = qpack::decode(&block, MAX_FIELD_SECTION_SIZE).expect("exactly the limit");
    assert_eq!(
        decoded,
        vec![Field {
            name: name.clone().into(),
            value: value.clone().into(),
        }]
    );

    let over = vec![(name, [value, vec![b'v']].concat())];
    assert_eq!(section_size(&over), MAX_FIELD_SECTION_SIZE + 1);
    let error = qpack::decode(&encode_fields(&over), MAX_FIELD_SECTION_SIZE)
        .expect_err("one byte past the limit");
    assert_eq!(error.code(), Code::H3_EXCESSIVE_LOAD);
    assert!(!error.is_connection_error(), "{error}");
}
