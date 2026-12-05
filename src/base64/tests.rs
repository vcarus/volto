use super::*;

/// RFC 4648 §10: "BASE64("") = """, "BASE64("f") = "Zg=="" and the rest
/// of that list.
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
        assert_eq!(base64(input.as_bytes()), output);
    }
}

#[test]
fn base64_matches_a_known_vector() {
    // RFC 7617 §2's own example.
    assert_eq!(
        decode_base64(b"QWxhZGRpbjpvcGVuIHNlc2FtZQ==")
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"Aladdin:open sesame"[..])
    );
}

/// The two alphabet characters the range arms cannot reach, pinned against
/// literals rather than [`encode_base64`] so a bug shared by both sides
/// cannot vouch for itself.
///
/// `+` and `/` are where a table lookup and a range comparison differ, and
/// a password has every right to put 62 or 63 in a sextet: `u:?a` encodes
/// to one.
#[test]
fn base64_reads_the_last_two_alphabet_characters() {
    assert_eq!(
        decode_base64(b"dTo/YQ==").as_deref().map(Vec::as_slice),
        Some(&b"u:?a"[..])
    );
    assert_eq!(
        decode_base64(b"dTo+YQ==").as_deref().map(Vec::as_slice),
        Some(&b"u:>a"[..])
    );
    assert_eq!(
        decode_base64(b"//8=").as_deref().map(Vec::as_slice),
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
            decode_base64(case),
            None,
            "{:?} must not decode",
            String::from_utf8_lossy(case)
        );
    }
}
