//! Two-mode RFC 7541 Appendix B semantic oracle over the Huffman decoder, chosen by the first
//! byte.
//!
//! Even first byte: arbitrary bytes through [`huffman_decode`], asserting every rejection carries
//! [`Code::QPACK_DECOMPRESSION_FAILED`] and never closes the connection.
//!
//! Odd first byte: encode up to 256 bytes of payload with RFC 7541 Appendix B codes and valid
//! `1`-padded EOS prefix (`0..7` bits), assert exact round-trip decoding, and assert that
//! appending `0xff` (more than 7 padding bits) or clearing the lowest padding bit when
//! `pad_bits > 0` always fails with a stream-scoped [`Code::QPACK_DECOMPRESSION_FAILED`].

#![no_main]

use libfuzzer_sys::fuzz_target;
use volto::h3api::{Code, huffman_decode, huffman_encode_with_padding};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };

    if mode & 1 == 0 {
        if let Err(err) = huffman_decode(rest) {
            assert_eq!(err.code(), Code::QPACK_DECOMPRESSION_FAILED);
            assert!(!err.is_connection_error());
        }
        return;
    }

    let payload = &rest[..rest.len().min(256)];
    let (encoded, pad_bits) = huffman_encode_with_padding(payload);
    assert_eq!(
        huffman_decode(&encoded).expect("valid RFC 7541 Appendix B encoding must decode"),
        payload
    );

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
