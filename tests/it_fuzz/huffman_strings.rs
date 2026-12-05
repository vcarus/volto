//! The HPACK Huffman code, `h3::huffman`.

use super::*;

// ---------------------------------------------------------------------------
// Huffman
// ---------------------------------------------------------------------------
//
// `it_huffman` round-trips every one of the 256 symbols through the server's
// decoder and sends real Huffman-coded requests over the wire; the two padding
// rules are pinned there by one hand-built literal each. What this adds is the
// same rules over *arbitrary* input: any byte string, coded by the independent
// encoder in `tests/common/huffman.rs`, and then the two ways RFC 7541 §5.2 says
// the padding can be wrong applied to whatever encoding that produced.

/// How many bits of padding the encoder puts after `input`.
///
/// Derived from the code lengths rather than from the encoder's output, so the
/// two disagree if either is wrong: `common::huffman::encode` pads to the next
/// octet boundary, so the padding is whatever is left of the last byte.
fn padding_bits(input: &[u8]) -> u32 {
    let bits: u32 = input
        .iter()
        .map(|symbol| u32::from(common::huffman::CODES[usize::from(*symbol)].1))
        .sum();
    (8 - bits % 8) % 8
}

proptest! {
    #![proptest_config(config(512))]

    /// The independent encoder's output decodes back to what went in, for any
    /// byte string.
    ///
    /// `it_huffman` states this one symbol at a time, which catches a mistyped
    /// table entry; this states it for sequences, which is where the bit
    /// accumulator lives -- a code is up to 30 bits wide and crosses as many as
    /// four octet boundaries, and nothing about that is exercised by a
    /// single-symbol literal.
    #[test]
    fn the_independent_encoder_round_trips_through_the_decoder(
        input in prop_oneof![
            3 => prop::collection::vec(any::<u8>(), 0..64),
            2 => payload(256),
            2 => prop::collection::vec(prop::sample::select(
                b"abcdefghijklmnopqrstuvwxyz0123456789-_.:/".to_vec()), 0..64),
            1 => (0usize..=512).prop_map(|length| vec![0xff; length]),
            1 => (0usize..=512).prop_map(|length| vec![0x00; length]),
        ],
    ) {
        let encoded = common::huffman::encode(&input);
        prop_assert_eq!(huffman::decode(&encoded).expect("what was encoded decodes"), input);
    }

    /// RFC 7541 §5.2, the first of the two padding rules.
    ///
    //= https://www.rfc-editor.org/rfc/rfc7541#section-5.2
    //# A padding not corresponding to the most significant bits of the code
    //# for the EOS symbol MUST be treated as a decoding error.
    ///
    /// Those bits are all ones, so clearing one of them breaks the rule. The
    /// *least significant* bit specifically, and that is not arbitrary: a padding
    /// bit cleared higher up can leave a prefix that is a valid code followed by
    /// a shorter all-ones padding, which is a literal a conformant encoder could
    /// have produced and which the decoder is right to accept. `1111110` is not
    /// a code of any length (the longest all-ones code in RFC 7541 Appendix B is
    /// EOS, at thirty bits), so clearing the last bit is always the error and
    /// never a different reading of the same octet.
    #[test]
    fn padding_that_is_not_all_ones_is_a_decoding_error(
        input in prop::collection::vec(any::<u8>(), 1..48).prop_map(|mut input| {
            // An input whose codes happen to fill a whole number of octets has
            // no padding to corrupt. Rejecting those would spend the rejection
            // budget on an eighth of the cases. Nudging instead keeps the case: "a" is five bits (RFC 7541 Appendix B), so appending one
            // leaves the encoding three bits short of an octet.
            if padding_bits(&input) == 0 {
                input.push(b'a');
            }
            input
        }),
    ) {
        prop_assert!(padding_bits(&input) > 0, "the nudge must have taken");

        let mut encoded = common::huffman::encode(&input);
        let last = encoded.last_mut().expect("a padded encoding has a last byte");
        *last &= 0b1111_1110;

        let error = huffman::decode(&encoded).expect_err("padding must be all ones");
        prop_assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
        prop_assert!(!error.is_connection_error(), "{}", error);
    }

    /// RFC 7541 §5.2, the second.
    ///
    //= https://www.rfc-editor.org/rfc/rfc7541#section-5.2
    //# A padding strictly longer than 7 bits MUST be treated as a decoding
    //# error.
    ///
    /// A whole octet of ones appended to a valid encoding leaves between 8 and
    /// 15 trailing ones, and no code in RFC 7541 Appendix B is all ones at any
    /// of those lengths -- EOS, the only all-ones code, is thirty bits -- so no
    /// symbol can complete and what is left is padding, of more than seven bits.
    #[test]
    fn padding_longer_than_seven_bits_is_a_decoding_error(
        input in prop::collection::vec(any::<u8>(), 0..48),
    ) {
        let mut encoded = common::huffman::encode(&input);
        encoded.push(0xff);

        let error = huffman::decode(&encoded).expect_err("padding must be under eight bits");
        prop_assert_eq!(error.code(), Code::QPACK_DECOMPRESSION_FAILED);
        prop_assert!(!error.is_connection_error(), "{}", error);
    }

    /// Arbitrary bytes never panic the decoder, and a success is always
    /// reversible.
    ///
    /// The second half is what makes this more than a crash test: a decoder that
    /// accepted a literal and produced the wrong symbols would pass "no panic"
    /// and fail here, because re-encoding what it claimed to have read gives
    /// different bytes.
    #[test]
    fn arbitrary_bytes_never_panic_the_huffman_decoder(
        encoded in prop_oneof![
            3 => prop::collection::vec(any::<u8>(), 0..64),
            2 => prop::collection::vec(
                prop_oneof![Just(0xffu8), Just(0x00), Just(0x7f), Just(0xfe), any::<u8>()],
                0..64,
            ),
            2 => prop::collection::vec(any::<u8>(), 1..24)
                .prop_map(|input| common::huffman::encode(&input)),
            1 => (prop::collection::vec(any::<u8>(), 1..24), any::<u16>(), any::<u8>())
                .prop_map(|(input, index, byte)| {
                    let mut encoded = common::huffman::encode(&input);
                    if !encoded.is_empty() {
                        let index = usize::from(index) % encoded.len();
                        encoded[index] = byte;
                    }
                    encoded
                }),
        ],
    ) {
        if let Ok(decoded) = huffman::decode(&encoded) {
            prop_assert_eq!(
                common::huffman::encode(&decoded),
                encoded,
                "a literal that decoded must re-encode to itself"
            );
        }
    }
}
