//! Inbound request debug logging and credential redaction.

use std::fmt::{self, Write as _};

use tracing::debug;

use crate::auth;
use crate::h3api::{FieldValue, Fields, Request};
use crate::logfmt::MAX_TOKEN;

/// Logs every inbound request at DEBUG, with credentials redacted.
///
/// The header name and the auth scheme are kept and only the secret is redacted, so a client
/// sending the wrong scheme or field is visible in the log. All formatting streams directly to
/// `tracing`'s formatter without allocating per-header strings or vectors.
pub(super) fn log_request(req: &Request, stream_id: u64) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }

    // Every value below is the peer's, chosen before it has authenticated, so each is bounded.
    // Those printed with `?` are escaped as well, as the 501 line in `route` does.
    let protocol = req.protocol.as_deref().map(BoundedStr);
    let authority = req.authority.as_deref().map(BoundedStr);
    let scheme = req.scheme.as_deref().map(BoundedStr);

    // `:method` is a token and `:path` is pchar, `/` and `?` only, so `%` cannot forge a line with
    // either.
    debug!(
        stream_id,
        method = %BoundedStr(req.method.as_str()),
        path = %BoundedStr(req.path.as_deref().unwrap_or_default()),
        authority = ?authority,
        scheme = ?scheme,
        protocol = ?protocol,
        headers = ?RedactedHeaders(&req.fields),
        "inbound request"
    );
}

/// Writes `s` with `<str as fmt::Debug>` escaping (without outer quotes).
///
/// `str::escape_debug` escapes `'` as `\'`, whereas `<str as Debug>::fmt` emits `'` verbatim, so
/// splitting on `'` matches `String`'s `Debug` output byte-for-byte without heap allocation.
fn write_escaped(f: &mut fmt::Formatter<'_>, s: &str) -> fmt::Result {
    for (index, part) in s.split('\'').enumerate() {
        if index > 0 {
            f.write_char('\'')?;
        }
        for ch in part.escape_debug() {
            f.write_char(ch)?;
        }
    }
    Ok(())
}

/// Writes `token` using `str`'s `Debug` escaping (without outer quotes), truncating at
/// [`MAX_TOKEN`] bytes on a UTF-8 character boundary to match [`crate::logfmt::bounded`].
fn write_bounded_escaped(f: &mut fmt::Formatter<'_>, token: &str) -> fmt::Result {
    if token.len() <= MAX_TOKEN {
        return write_escaped(f, token);
    }
    let end = token.floor_char_boundary(MAX_TOKEN);
    write_escaped(f, &token[..end])?;
    write!(f, "... <truncated from {} bytes>", token.len())
}

/// Zero-allocation `Display` and `Debug` wrapper matching [`crate::logfmt::bounded`].
struct BoundedStr<'a>(&'a str);

impl fmt::Display for BoundedStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.len() <= MAX_TOKEN {
            return f.write_str(self.0);
        }
        let end = self.0.floor_char_boundary(MAX_TOKEN);
        write!(
            f,
            "{}... <truncated from {} bytes>",
            &self.0[..end],
            self.0.len()
        )
    }
}

impl fmt::Debug for BoundedStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        write_bounded_escaped(f, self.0)?;
        f.write_char('"')
    }
}

/// Streaming formatter for a credential header value as its scheme plus the size of the secret.
///
/// The length is kept because it is diagnostic ("Basic <redacted 0 bytes>" is a client sending an
/// empty credential, which looks nothing like a wrong password), and because it reveals nothing a
/// network observer could not count for itself.
///
/// The scheme is echoed only when it is short and alphanumeric. It is attacker-controlled, so this
/// bounds what an unauthenticated peer can write into the log: without the check, a huge or
/// newline-laden "scheme" could bloat the log or forge log lines through it.
struct RedactedValue<'a>(&'a FieldValue);

impl fmt::Display for RedactedValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// Longest scheme name echoed into the log. "Negotiate" is 9.
        const MAX_SCHEME: usize = 16;

        let Some(text) = self.0.to_str() else {
            return write!(f, "<redacted {} bytes>", self.0.len());
        };

        match text.split_once(' ') {
            Some((scheme, secret))
                if !scheme.is_empty()
                    && scheme.len() <= MAX_SCHEME
                    && scheme.chars().all(|c| c.is_ascii_alphanumeric()) =>
            {
                // Extra spaces between scheme and token are legal, and are not secret.
                let secret = secret.trim_start_matches(' ');
                write!(f, "{scheme} <redacted {} bytes>", secret.len())
            }
            // No scheme, or one not worth trusting: redact the whole value.
            _ => write!(f, "<redacted {} bytes>", text.len()),
        }
    }
}

/// Streaming `Debug` adapter for one header entry, matching `String`'s `Debug` spelling.
struct RedactedHeader<'a>(&'a str, &'a FieldValue);

impl fmt::Debug for RedactedHeader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        write_bounded_escaped(f, self.0)?;
        f.write_str(": ")?;
        if auth::is_credential_field(self.0) {
            write!(f, "{}", RedactedValue(self.1))?;
        } else {
            match self.1.to_str() {
                Some(value) => write_bounded_escaped(f, value)?,
                None => write!(f, "<{} non-utf8 bytes>", self.1.len())?,
            }
        }
        f.write_char('"')
    }
}

/// Streaming `Debug` list adapter over request headers for [`log_request`].
struct RedactedHeaders<'a>(&'a Fields);

impl fmt::Debug for RedactedHeaders<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        for (name, value) in self.0.iter() {
            list.entry(&RedactedHeader(name, value));
        }
        list.finish()
    }
}

/// Renders a credential header value as its scheme plus the size of the secret.
#[cfg(test)]
pub(super) fn redact_credentials(value: &FieldValue) -> String {
    RedactedValue(value).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logfmt::bounded;

    #[test]
    fn streamed_headers_match_allocated_debug_format_byte_for_byte() {
        let long_name = "n".repeat(48);
        let long_val = "v".repeat(64);
        let cases: Vec<(&str, &[u8])> = vec![
            ("user-agent", b"surge/5.0 \"mac\"'s\t\\ok"),
            ("authorization", b"Basic dXNlcjE6czNjcmV0"),
            ("proxy-authorization", b"Bearer secret-token"),
            ("authorization", b"bad-scheme secret"),
            (
                "proxy-authorization",
                &[0x42, 0x61, 0x73, 0x69, 0x63, 0x20, 0xff],
            ),
            ("x-bin", &[0x61, 0xff, 0xfe]),
            (long_name.as_str(), long_val.as_bytes()),
        ];

        let mut fields = Fields::new();
        for (name, raw) in &cases {
            fields.append(*name, FieldValue::parse(raw).expect("valid field value"));
        }

        let expected: Vec<String> = fields
            .iter()
            .map(|(name, value)| {
                let name = bounded(name);
                if auth::is_credential_field(&name) {
                    return format!("{name}: {}", redact_credentials(value));
                }
                match value.to_str() {
                    Some(text) => format!("{name}: {}", bounded(text)),
                    None => format!("{name}: <{} non-utf8 bytes>", value.len()),
                }
            })
            .collect();

        assert_eq!(
            format!("{:?}", RedactedHeaders(&fields)),
            format!("{expected:?}")
        );
        assert_eq!(
            format!("{:?}", BoundedStr(&long_val)),
            format!("{:?}", bounded(&long_val))
        );
        assert_eq!(
            format!("{}", BoundedStr(&long_val)),
            format!("{}", bounded(&long_val))
        );
    }
}
