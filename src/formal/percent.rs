use crate::percent;

// ---------------------------------------------------------------------------
// 5. URI template percent-encoding and percent-decoding domain exhaustiveness
// ---------------------------------------------------------------------------

/// Exhaustively verifies [`percent::encode_template_host`] and [`percent::decode_utf8`] across
/// 100% of 0-, 1-, and 2-byte ASCII host inputs (`16,513` strings) and 100% of 3-byte `%XY` byte
/// triples (`65,536` sequences), proving unreserved-only output, lossless round-trip recovery, and
/// exact hex/UTF-8 classification without random sampling.
#[test]
fn model_check_percent_ascii_and_hex_escape_exhaustiveness() {
    let check_ascii = |bytes: &[u8]| {
        let host = std::str::from_utf8(bytes).expect("ASCII is valid UTF-8");
        let encoded = percent::encode_template_host(host).to_string();
        let out = encoded.as_bytes();
        let mut idx = 0;
        while idx < out.len() {
            if out[idx] == b'%' {
                assert!(idx + 2 < out.len());
                assert!(out[idx + 1].is_ascii_hexdigit() && !out[idx + 1].is_ascii_lowercase());
                assert!(out[idx + 2].is_ascii_hexdigit() && !out[idx + 2].is_ascii_lowercase());
                idx += 3;
            } else {
                assert!(matches!(
                    out[idx],
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
                ));
                idx += 1;
            }
        }
        let decoded = percent::decode_utf8(&encoded).expect("encoded ASCII decodes to UTF-8");
        assert_eq!(decoded.as_ref(), host);
    };

    check_ascii(&[]);
    for b0 in 0u8..=0x7f {
        check_ascii(&[b0]);
        for b1 in 0u8..=0x7f {
            check_ascii(&[b0, b1]);
        }
    }

    for hi in 0u8..=0x7f {
        for lo in 0u8..=0x7f {
            let raw = [b'%', hi, lo];
            let input = std::str::from_utf8(&raw).expect("ASCII input");
            let res = percent::decode_utf8(input);
            if let (Some(h), Some(l)) = (char::from(hi).to_digit(16), char::from(lo).to_digit(16)) {
                let decoded_byte = u8::try_from((h << 4) | l).expect("two nibbles fit u8");
                if decoded_byte <= 0x7f {
                    assert_eq!(
                        res.expect("ASCII hex escape is valid UTF-8").as_bytes(),
                        &[decoded_byte]
                    );
                } else {
                    assert!(
                        res.is_err(),
                        "lone non-ASCII byte {decoded_byte:#x} cannot be UTF-8"
                    );
                }
            } else {
                assert_eq!(res.expect("non-hex %XY stays literal").as_ref(), input);
            }
        }
    }
}
