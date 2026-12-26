use super::*;

/// RFC 4648 §10: "BASE64("") = """, "BASE64("f") = "Zg=="" and the rest of that list.
#[test]
fn base64_matches_rfc_4648() {
    for (input, output) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(encode(input.as_bytes()), output);
    }
}

#[test]
fn base64_matches_a_known_vector() {
    // RFC 7617 §2's own example.
    assert_eq!(
        decode(b"QWxhZGRpbjpvcGVuIHNlc2FtZQ==")
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"Aladdin:open sesame"[..])
    );
}

/// The two alphabet characters the range arms cannot reach, pinned against literals rather than
/// [`encode`] so a bug shared by both sides cannot vouch for itself.
///
/// `+` and `/` are where a table lookup and a range comparison differ, and a password has every
/// right to put 62 or 63 in a sextet: `u:?a` encodes to one.
#[test]
fn base64_reads_the_last_two_alphabet_characters() {
    assert_eq!(
        decode(b"dTo/YQ==").as_deref().map(Vec::as_slice),
        Some(&b"u:?a"[..])
    );
    assert_eq!(
        decode(b"dTo+YQ==").as_deref().map(Vec::as_slice),
        Some(&b"u:>a"[..])
    );
    assert_eq!(
        decode(b"//8=").as_deref().map(Vec::as_slice),
        Some(&[0xff, 0xff][..])
    );
}

#[test]
fn base64_rejects_malformed_input() {
    for case in [
        &b""[..],
        // Not a multiple of four.
        &b"YQ"[..],
        &b"YWJjZA"[..],
        // Padding in the middle.
        &b"YQ==YQ=="[..],
        &b"Y=JD"[..],
        // Too much padding.
        &b"===="[..],
        &b"Y==="[..],
        // Outside the alphabet: whitespace, newline, url-safe variants.
        &b"YQ =="[..],
        &b"YWJj\nZA=="[..],
        &b"YQ-="[..],
        &b"YQ_="[..],
    ] {
        assert_eq!(
            decode(case),
            None,
            "{:?} must not decode",
            String::from_utf8_lossy(case)
        );
    }
}

/// The two directions read each other back, over the vectors above and the inputs of every padding
/// case: `decode(encode(x))` is `x`, and `encode(decode(s))` is `s`.
///
/// The empty input is left out: the encoder writes it as "", and the decoder refuses ""
/// (`base64_rejects_malformed_input`).
#[test]
fn the_two_directions_read_each_other_back() {
    for (plain, encoded) in [
        // One, two and zero padding characters, and every byte value range.
        (&b"a"[..], "YQ=="),
        (&b"ab"[..], "YWI="),
        (&b"abc"[..], "YWJj"),
        (&b"abcd"[..], "YWJjZA=="),
        (&b"user1:s3cret"[..], "dXNlcjE6czNjcmV0"),
        (&[0x00, 0xff, 0x80, 0x7f][..], "AP+Afw=="),
        // RFC 4648 §10.
        (&b"f"[..], "Zg=="),
        (&b"fo"[..], "Zm8="),
        (&b"foo"[..], "Zm9v"),
        (&b"foob"[..], "Zm9vYg=="),
        (&b"fooba"[..], "Zm9vYmE="),
        (&b"foobar"[..], "Zm9vYmFy"),
        // RFC 7617 §2, and the last two alphabet characters.
        (&b"Aladdin:open sesame"[..], "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
        (&b"u:?a"[..], "dTo/YQ=="),
        (&b"u:>a"[..], "dTo+YQ=="),
        (&[0xff, 0xff][..], "//8="),
    ] {
        assert_eq!(encode(plain), encoded, "{plain:?}");
        assert_eq!(
            decode(encoded.as_bytes()).as_deref().map(Vec::as_slice),
            Some(plain),
            "{encoded:?}"
        );
    }
}

#[test]
fn decode_with_handles_stack_boundary_and_heap_fallback() {
    // 255 decoded bytes fit in `STACK_DECODE_CAP` (max_out = 255); 256 and 258 decoded bytes
    // produce max_out = 258 > STACK_DECODE_CAP and exercise the heap fallback.
    for len in [1usize, 19, 64, 255, 256, 258, 300] {
        let plain: Vec<u8> = (0..len)
            .map(|i| u8::try_from(i % 251).expect("mod 251 fits in u8"))
            .collect();
        let encoded = encode(&plain);
        let decoded = decode_with(encoded.as_bytes(), |bytes| bytes.to_vec());
        assert_eq!(decoded.as_deref(), Some(plain.as_slice()), "len={len}");
    }
}

#[test]
fn decode_with_rejects_malformed_tokens() {
    let long_bad = format!("{}!", "AAAA".repeat(86));
    let long_invalid_char = format!("{}!AAA", "AAAA".repeat(86));
    for case in [
        &b""[..],
        &b"YQ"[..],
        &b"===="[..],
        &b"YQ==YQ=="[..],
        &b"YQ-="[..],
        long_bad.as_bytes(),
        long_invalid_char.as_bytes(),
    ] {
        let mut called = false;
        let result = decode_with(case, |_| {
            called = true;
        });
        assert_eq!(result, None, "{:?} must not decode", case);
        assert!(!called, "closure must not run on malformed input");
    }
}
