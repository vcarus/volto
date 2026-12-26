//! Percent-encoding and percent-decoding for the CONNECT-UDP URI template (RFC 9298 §2-3).
//!
//! Only the two operations this crate uses live here: UTF-8 percent-decoding of template path
//! segments on the server (`tunnel::udp::setup`), and RFC 3986 unreserved-set percent-encoding of
//! `target_host` on the client (`client::udp::flow`).

use std::borrow::Cow;
use std::fmt;
use std::str::Utf8Error;

/// Percent-decodes `input` and validates the result as UTF-8.
///
/// Returns `Cow::Borrowed(input)` without allocating when `input` contains no `'%'`. A `'%'`
/// followed by two ASCII hexadecimal digits is decoded to that byte; any other `'%'` (truncated or
/// followed by non-hex bytes) is kept literally, matching RFC 3986 / WHATWG percent-decoding.
pub(crate) fn decode_utf8(input: &str) -> Result<Cow<'_, str>, Utf8Error> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'%') {
        return Ok(Cow::Borrowed(input));
    }

    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some((hi, lo)) = bytes
                .get(i + 1)
                .and_then(|&b| hex_value(b))
                .zip(bytes.get(i + 2).and_then(|&b| hex_value(b)))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(out)
        .map(Cow::Owned)
        .map_err(|err| err.utf8_error())
}

/// Formats `input` with every byte outside RFC 3986's unreserved set percent-encoded in uppercase
/// hexadecimal.
///
/// Unreserved bytes (`ALPHA / DIGIT / "-" / "." / "_" / "~"`, RFC 3986 §2.3) are written as-is.
/// This covers RFC 9298 §3's requirement that colons in an IPv6 `target_host` be percent-encoded.
pub(crate) fn encode_template_host(input: &str) -> impl fmt::Display + '_ {
    TemplateHost(input)
}

/// Display adapter returned by [`encode_template_host`].
struct TemplateHost<'a>(&'a str);

/// Whether `byte` belongs to RFC 3986 §2.3's unreserved ASCII set (`ALPHA / DIGIT / "-" / "." /
/// "_" / "~"`).
fn is_unreserved(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
    )
}

/// Writes `input` into `out` with every byte outside RFC 3986's unreserved set percent-encoded in
/// uppercase hexadecimal.
///
/// Factored as a monomorphic `fmt::Write` helper so [`TemplateHost::fmt`] and the `#[cfg(kani)]`
/// stack-sink harness execute the exact same loop without routing symbolic execution through
/// `core::fmt::write` or `&mut dyn fmt::Write` virtual dispatch.
fn write_template_host<W: fmt::Write>(input: &str, out: &mut W) -> fmt::Result {
    const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = input.as_bytes();
    let mut run_start = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        if is_unreserved(byte) {
            continue;
        }
        if run_start < i {
            // Every byte in `run_start..i` is ASCII unreserved, so both endpoints lie on UTF-8
            // char boundaries in `input`.
            out.write_str(&input[run_start..i])?;
        }
        let escaped = [
            b'%',
            UPPER_HEX[usize::from(byte >> 4)],
            UPPER_HEX[usize::from(byte & 0x0f)],
        ];
        let text = std::str::from_utf8(&escaped).map_err(|_| fmt::Error)?;
        out.write_str(text)?;
        run_start = i + 1;
    }
    if run_start < bytes.len() {
        out.write_str(&input[run_start..])?;
    }
    Ok(())
}

impl fmt::Display for TemplateHost<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_template_host(self.0, f)
    }
}

/// Numeric value of one ASCII hexadecimal digit.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use std::fmt;

    use super::{hex_value, is_unreserved, write_template_host};

    /// Zero-heap stack `fmt::Write` sink for proving `write_template_host` without allocating.
    struct StackSink {
        buf: [u8; 12],
        len: usize,
    }

    impl fmt::Write for StackSink {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let bytes = s.as_bytes();
            if self.len + bytes.len() > self.buf.len() {
                return Err(fmt::Error);
            }
            let mut i = 0;
            while i < bytes.len() {
                self.buf[self.len + i] = bytes[i];
                i += 1;
            }
            self.len += bytes.len();
            Ok(())
        }
    }

    /// Proves with zero heap allocation over all symbolic `0..=3`-byte ASCII slices (`< 8` bytes)
    /// that `write_template_host` emits at most `3 * input.len()` bytes consisting strictly of
    /// RFC 3986 §2.3 unreserved characters and uppercase `%XX` escapes for reserved bytes, and
    /// that decoding those tokens recovers the exact original input bytes (D169).
    #[kani::proof]
    #[kani::unwind(16)]
    fn proof_percent_template_host_encoding_and_hex_roundtrip() {
        let raw: [u8; 3] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 3);
        kani::assume(raw[0] <= 0x7f && raw[1] <= 0x7f && raw[2] <= 0x7f);

        let input = std::str::from_utf8(&raw[..len]).expect("ASCII slice is valid UTF-8");
        let mut sink = StackSink {
            buf: [0u8; 12],
            len: 0,
        };
        write_template_host(input, &mut sink).expect("fits 12-byte stack sink");

        assert!(sink.len <= 3 * len);

        let mut decoded = [0u8; 4];
        let mut decoded_len = 0usize;
        let mut i = 0usize;
        while i < sink.len {
            let b = sink.buf[i];
            if b == b'%' {
                assert!(i + 2 < sink.len);
                let hi_byte = sink.buf[i + 1];
                let lo_byte = sink.buf[i + 2];
                assert!(matches!(hi_byte, b'0'..=b'9' | b'A'..=b'F'));
                assert!(matches!(lo_byte, b'0'..=b'9' | b'A'..=b'F'));
                let hi = hex_value(hi_byte).expect("valid uppercase hex");
                let lo = hex_value(lo_byte).expect("valid uppercase hex");
                let orig = (hi << 4) | lo;
                assert!(!is_unreserved(orig));
                assert!(decoded_len < decoded.len());
                decoded[decoded_len] = orig;
                decoded_len += 1;
                i += 3;
            } else {
                assert!(is_unreserved(b));
                assert!(decoded_len < decoded.len());
                decoded[decoded_len] = b;
                decoded_len += 1;
                i += 1;
            }
        }

        assert_eq!(decoded_len, len);
        let mut k = 0usize;
        while k < len {
            assert_eq!(decoded[k], raw[k]);
            k += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    #[test]
    fn decode_without_percent_borrows() {
        let decoded = decode_utf8("example.com").expect("plain ascii");
        assert!(matches!(decoded, Cow::Borrowed("example.com")));
    }

    #[test]
    fn decode_decodes_hex_escapes_case_insensitively() {
        assert_eq!(
            decode_utf8("2001%3Adb8%3a%3A1").expect("ipv6").as_ref(),
            "2001:db8::1"
        );
        assert_eq!(decode_utf8("%35%33").expect("port").as_ref(), "53");
        assert_eq!(decode_utf8("caf%C3%A9").expect("utf8").as_ref(), "café");
    }

    #[test]
    fn decode_keeps_literal_incomplete_or_non_hex_percents() {
        assert_eq!(decode_utf8("%").expect("trailing").as_ref(), "%");
        assert_eq!(decode_utf8("%2").expect("short").as_ref(), "%2");
        assert_eq!(decode_utf8("%GG").expect("non-hex").as_ref(), "%GG");
        assert_eq!(decode_utf8("a%2G%3Ab").expect("mixed").as_ref(), "a%2G:b");
    }

    #[test]
    fn decode_rejects_invalid_utf8() {
        assert!(decode_utf8("%FF").is_err());
        assert!(decode_utf8("%C3%28").is_err());
    }

    #[test]
    fn encode_keeps_unreserved_and_escapes_rest() {
        assert_eq!(
            encode_template_host("2001:db8::1").to_string(),
            "2001%3Adb8%3A%3A1"
        );
        assert_eq!(encode_template_host("AZaz09-._~").to_string(), "AZaz09-._~");
        assert_eq!(encode_template_host("a/b c%d").to_string(), "a%2Fb%20c%25d");
    }

    #[test]
    fn encode_emits_pure_unreserved_hostname_in_single_write_str() {
        struct CountingWriter {
            out: String,
            writes: usize,
        }
        impl fmt::Write for CountingWriter {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.writes += 1;
                self.out.push_str(s);
                Ok(())
            }
        }

        let mut writer = CountingWriter {
            out: String::new(),
            writes: 0,
        };
        fmt::write(
            &mut writer,
            format_args!("{}", encode_template_host("edge-01.example_~host")),
        )
        .expect("format pure unreserved hostname");
        assert_eq!(writer.out, "edge-01.example_~host");
        assert_eq!(writer.writes, 1);

        let mut empty = CountingWriter {
            out: String::new(),
            writes: 0,
        };
        fmt::write(&mut empty, format_args!("{}", encode_template_host("")))
            .expect("format empty string");
        assert_eq!(empty.out, "");
        assert_eq!(empty.writes, 0);
    }

    #[test]
    fn encode_handles_ipv6_zone_ids_adjacent_leading_trailing_and_utf8() {
        assert_eq!(
            encode_template_host("fe80::1%en0").to_string(),
            "fe80%3A%3A1%25en0"
        );
        assert_eq!(encode_template_host("::%/").to_string(), "%3A%3A%25%2F");
        assert_eq!(encode_template_host(":host:").to_string(), "%3Ahost%3A");
        assert_eq!(
            encode_template_host("café.example").to_string(),
            "caf%C3%A9.example"
        );
        assert_eq!(encode_template_host("").to_string(), "");
    }

    proptest::proptest! {
        #[test]
        fn encode_then_decode_roundtrips_without_uri_delimiters(host in "\\PC{0,128}") {
            let encoded = encode_template_host(&host).to_string();
            let bytes = encoded.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    proptest::prop_assert!(i + 2 < bytes.len());
                    proptest::prop_assert!(bytes[i + 1].is_ascii_hexdigit() && !bytes[i + 1].is_ascii_lowercase());
                    proptest::prop_assert!(bytes[i + 2].is_ascii_hexdigit() && !bytes[i + 2].is_ascii_lowercase());
                    i += 3;
                } else {
                    proptest::prop_assert!(matches!(
                        bytes[i],
                        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
                    ));
                    i += 1;
                }
            }
            let decoded = decode_utf8(&encoded).expect("encoded UTF-8 decodes back to UTF-8");
            proptest::prop_assert_eq!(decoded.as_ref(), host.as_str());
        }

        #[test]
        fn decode_never_panics_on_arbitrary_ascii(raw in "[\\x00-\\x7f]{0,128}") {
            let res = decode_utf8(&raw);
            if !raw.as_bytes().contains(&b'%') {
                proptest::prop_assert!(matches!(res, Ok(Cow::Borrowed(_))));
            }
        }
    }
}
