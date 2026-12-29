//! Two-mode RFC 7541 Appendix B semantic oracle over the Huffman decoder, chosen by the first
//! byte.
//!
//! Even first byte: arbitrary bytes through [`huffman_decode`], asserting that every `Ok(decoded)`
//! re-encodes under canonical RFC 7541 Appendix B with `< 8` EOS `1`-bit padding bits to the exact
//! input slice (confirming non-canonical padding rejection and canonical bijection), and every
//! rejection carries a stream-scoped [`Code::QPACK_DECOMPRESSION_FAILED`].
//!
//! Odd first byte: encode up to 256 bytes of payload with RFC 7541 Appendix B codes and valid
//! `1`-padded EOS prefix (`0..7` bits), assert exact round-trip decoding, assert 1-byte prefix
//! truncation consistency (either a strict canonical prefix of `payload` or stream-scoped
//! [`Code::QPACK_DECOMPRESSION_FAILED`]), and assert that appending `0xff` (more than 7 padding
//! bits) or clearing the lowest padding bit when `pad_bits > 0` always fails with a stream-scoped
//! [`Code::QPACK_DECOMPRESSION_FAILED`].

#![no_main]

use libfuzzer_sys::fuzz_target;
use volto::h3api::{Code, huffman_decode, huffman_encode_with_padding};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };

    if mode & 1 == 0 {
        match huffman_decode(rest) {
            Ok(decoded) => {
                let (reencoded, pad_bits) = huffman_encode_with_padding(&decoded);
                assert!(pad_bits < 8, "canonical padding must be 0..=7 bits");
                assert_eq!(
                    reencoded, rest,
                    "canonical RFC 7541 Appendix B bijection must hold on every accepted input"
                );
            }
            Err(err) => {
                assert_eq!(err.code(), Code::QPACK_DECOMPRESSION_FAILED);
                assert!(!err.is_connection_error());
            }
        }
        return;
    }

    let payload = &rest[..rest.len().min(256)];
    let (encoded, pad_bits) = huffman_encode_with_padding(payload);
    assert!(pad_bits < 8, "canonical padding must be 0..=7 bits");
    assert_eq!(
        huffman_decode(&encoded).expect("valid RFC 7541 Appendix B encoding must decode"),
        payload
    );

    if let Some((_, prefix)) = encoded.split_last() {
        match huffman_decode(prefix) {
            Ok(truncated) => {
                assert!(
                    payload.starts_with(&truncated),
                    "1-byte prefix truncation must decode to a prefix of payload"
                );
                assert!(
                    truncated.len() < payload.len(),
                    "dropping the final encoded byte must lose at least one payload byte"
                );
                let (reencoded, prefix_pad_bits) = huffman_encode_with_padding(&truncated);
                assert!(prefix_pad_bits < 8);
                assert_eq!(reencoded, prefix);
            }
            Err(err) => {
                assert_eq!(err.code(), Code::QPACK_DECOMPRESSION_FAILED);
                assert!(!err.is_connection_error());
            }
        }
    }

    let mut over_padded = encoded.clone();
    over_padded.push(0xff);
    let err = huffman_decode(&over_padded).expect_err("padding longer than 7 bits must fail");
    assert_eq!(err.code(), Code::QPACK_DECOMPRESSION_FAILED);
    assert!(!err.is_connection_error());

    if pad_bits > 0 {
        let mut bad_pad = encoded;
        let last = bad_pad.last_mut().expect("non-empty when pad_bits > 0");
        *last &= 0xfe;
        let err = huffman_decode(&bad_pad).expect_err("non-EOS padding must fail");
        assert_eq!(err.code(), Code::QPACK_DECOMPRESSION_FAILED);
        assert!(!err.is_connection_error());
    }
});
