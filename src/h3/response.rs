//! Response validation for the client half: a decoded field section turned into a status and its
//! fields, or the reason it is malformed (RFC 9114 §4.1.2).
//!
//! Pure functions with no QUIC stream, called by `super::client`. The request-side twin is
//! [`super::request`].

use std::borrow::Cow;

use super::error::{Code, Violation};
use super::message::{CONNECTION_SPECIFIC_FIELDS, Fields, Status};
use super::qpack::{self, Field};
use super::request::{owned_field_name, owned_field_value};

/// Incremental response builder fed one decoded QPACK field at a time without an intermediate
/// `Vec<Field>`.
#[derive(Default)]
struct ResponseBuilder {
    status: Option<Cow<'static, [u8]>>,
    fields: Fields,
    regular_field_seen: bool,
}

impl ResponseBuilder {
    /// Validates and records one decoded field line.
    fn push(&mut self, Field { name, value }: Field) -> Result<(), Violation> {
        if !name.starts_with(b":") {
            self.regular_field_seen = true;
            return add_field(&mut self.fields, name, value);
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3
        //# Any request or response that contains a
        //# pseudo-header field that appears in a header section after a regular
        //# header field MUST be treated as malformed.
        if self.regular_field_seen {
            return Err(malformed("a pseudo-header field after a regular field"));
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3
        //# Pseudo-header fields defined for requests MUST NOT appear
        //# in responses; pseudo-header fields defined for responses MUST NOT
        //# appear in requests.  Pseudo-header fields MUST NOT appear in trailer
        //# sections.  Endpoints MUST treat a request or response that contains
        //# undefined or invalid pseudo-header fields as malformed.
        //
        // `:status` is the only pseudo-header field RFC 9114 §4.3.2 defines for a response, so
        // every other name is refused here: a request's and an undefined one alike.
        if &name[..] != b":status" {
            return Err(malformed(
                "a pseudo-header field other than :status in a response",
            ));
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3.2
        //# For responses, a single ":status" pseudo-header field is defined that
        //# carries the HTTP status code
        if self.status.replace(value).is_some() {
            return Err(malformed("a second :status"));
        }
        Ok(())
    }

    /// Finalizes the accumulated status and regular fields.
    fn finish(self) -> Result<(Status, Fields), Violation> {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3.2
        //# This pseudo-
        //# header field MUST be included in all responses; otherwise, the
        //# response is malformed (see Section 4.1.2).
        let status = self
            .status
            .ok_or_else(|| malformed("a response without :status"))?;

        // Three digits with a non-zero first one, 100 to 999, which is what `Status::parse`
        // accepts. Any other value is one of §4.1.2's "invalid values for pseudo-header fields".
        // The doc on `build_response` says why 600 to 999 pass.
        let status = Status::parse(&status).ok_or_else(|| malformed("an invalid :status"))?;

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.5
        //# HTTP/3 does not support the HTTP Upgrade mechanism (Section 7.8 of
        //# [HTTP]) or the 101 (Switching Protocols) informational status code
        //# (Section 15.2.2 of [HTTP]).
        //
        // The section names no error for a 101 that arrives anyway. Our rule is to treat it as
        // malformed: it is a status with no meaning in HTTP/3, so it is an invalid value for
        // `:status` under §4.1.2. Passing over it as an interim response would let a server that
        // meant to switch protocols carry on as if it had not.
        if status.as_str() == "101" {
            return Err(malformed("a 101, which HTTP/3 does not support"));
        }

        Ok((status, self.fields))
    }
}

/// Decodes a QPACK field block and validates it as a response in one streaming pass without
/// allocating an intermediate `Vec<Field>`.
///
/// Preserves exact RFC 9204 / RFC 9114 error precedence: even if an earlier field line triggers a
/// stream-level `H3_MESSAGE_ERROR`, QPACK decoding continues across the remaining bytes so any
/// connection-level `QPACK_DECOMPRESSION_FAILED` or `FieldSectionTooLarge` still wins.
///
/// Hidden, and public for the `request` fuzz target's streaming-versus-two-pass equivalence oracle.
#[doc(hidden)]
pub fn build_response_from_block(
    block: &[u8],
    max_section_size: u64,
) -> Result<(Status, Fields), Violation> {
    let mut builder = ResponseBuilder::default();
    let mut msg_err: Option<Violation> = None;
    qpack::decode_each(block, max_section_size, |field| {
        if msg_err.is_none()
            && let Err(err) = builder.push(field)
        {
            msg_err = Some(err);
        }
        Ok(())
    })?;
    if let Some(err) = msg_err {
        return Err(err);
    }
    builder.finish()
}

/// Turns a decoded field section into a response status and its fields, or says why it is
/// malformed.
///
/// Every refusal is a stream error of type H3_MESSAGE_ERROR:
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-4.1.2
//# Malformed requests or responses that are
//# detected MUST be treated as a stream error of type H3_MESSAGE_ERROR.
///
/// An interim response (1xx) is returned like a final one. The caller reads the status and passes
/// over the interim ones.
///
/// A status of 600 to 999 is accepted although RFC 9110 §15 calls it invalid, because the same
/// section says how a client reads it:
///
//= https://www.rfc-editor.org/rfc/rfc9110#section-15
//# Values outside the range 100..599 are invalid.  Implementations often
//# use three-digit integer values outside of that range (i.e., 600..999)
//# for internal communication of non-HTTP status (e.g., library errors).
//# A client that receives a response with an invalid status code SHOULD
//# process the response as if it had a 5xx (Server Error) status code.
///
/// The client half does that. Such a status is not 1xx, so it is a final response, and it is not
/// 2xx, so it opens no tunnel and the request ends, as it does after a 5xx.
pub fn build_response(section: Vec<Field>) -> Result<(Status, Fields), Violation> {
    let mut builder = ResponseBuilder::default();
    for field in section {
        builder.push(field)?;
    }
    builder.finish()
}

/// Adds one regular field to a response, applying RFC 9114 §4.2's rules.
fn add_field(
    fields: &mut Fields,
    name: Cow<'static, [u8]>,
    value: Cow<'static, [u8]>,
) -> Result<(), Violation> {
    //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2
    //# A request or
    //# response containing uppercase characters in field names MUST be
    //# treated as malformed.
    let name = owned_field_name(name)
        .ok_or_else(|| malformed("a field name that is uppercase or not a token"))?;

    //= https://www.rfc-editor.org/rfc/rfc9114#section-10.3
    //# Any request or response that contains a
    //# character not permitted in a field value MUST be treated as
    //# malformed.
    let value = owned_field_value(value)
        .ok_or_else(|| malformed("a field value with a forbidden character"))?;

    // Every name of [`CONNECTION_SPECIFIC_FIELDS`]. RFC 9114 §4.2 makes any of them in a message
    // malformed:
    //
    //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2
    //# An endpoint MUST NOT generate
    //# an HTTP/3 field section containing connection-specific fields; any
    //# message containing connection-specific fields MUST be treated as
    //# malformed.
    //
    // RFC 9114 §4.2 lets TE appear only in a request ("which MAY be present in an HTTP/3 request
    // header"), so in a response it is refused like the others.
    //
    // The server half refuses only `connection` at this layer and judges the rest in
    // `crate::tunnel`, where it can answer with a status. A client has no status to send back, so
    // the whole list is judged here.
    if CONNECTION_SPECIFIC_FIELDS.contains(&&*name) {
        return Err(malformed("a connection-specific field in a response"));
    }

    fields.append_name(name, value);
    Ok(())
}

/// A response this client will not accept (RFC 9114 §4.1.2).
fn malformed(detail: &'static str) -> Violation {
    Violation::stream(Code::H3_MESSAGE_ERROR, detail)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    /// A field line from two byte strings, owned as a decoded literal is.
    fn field(name: &[u8], value: &[u8]) -> Field {
        Field {
            name: Cow::Owned(name.to_vec()),
            value: Cow::Owned(value.to_vec()),
        }
    }

    /// The verdict on a section made of `lines`.
    fn judge(lines: &[(&[u8], &[u8])]) -> Result<(Status, Fields), Violation> {
        build_response(
            lines
                .iter()
                .map(|(name, value)| field(name, value))
                .collect(),
        )
    }

    /// Asserts that `lines` is refused as malformed, a stream error.
    #[track_caller]
    fn assert_malformed(lines: &[(&[u8], &[u8])], what: &str) {
        let violation = judge(lines).expect_err(what);
        assert_eq!(violation.code(), Code::H3_MESSAGE_ERROR, "{what}");
        assert!(!violation.is_connection_error(), "{what}");
    }

    #[test]
    fn a_status_and_its_fields_are_read() {
        let (status, fields) = judge(&[
            (b":status", b"407"),
            (b"proxy-authenticate", b"Basic realm=\"volto\""),
            (b"proxy-status", b"volto"),
        ])
        .expect("a well-formed response");
        assert_eq!(status, Status::PROXY_AUTHENTICATION_REQUIRED);
        assert_eq!(fields.len(), 2);
        assert_eq!(
            fields.get("proxy-status").map(|value| value.as_bytes()),
            Some(&b"volto"[..])
        );
    }

    #[test]
    fn a_response_without_a_status_is_malformed() {
        assert_malformed(&[], "an empty section");
        assert_malformed(&[(b"proxy-status", b"volto")], "fields alone");
    }

    #[test]
    fn a_second_status_is_malformed() {
        assert_malformed(&[(b":status", b"200"), (b":status", b"200")], "two :status");
    }

    #[test]
    fn a_status_that_is_not_a_status_code_is_malformed() {
        for status in [&b"20"[..], b"2000", b"abc", b"099", b""] {
            assert_malformed(&[(b":status", status)], "an invalid :status");
        }
    }

    #[test]
    fn a_request_pseudo_header_in_a_response_is_malformed() {
        for name in [
            &b":method"[..],
            b":scheme",
            b":authority",
            b":path",
            b":protocol",
        ] {
            assert_malformed(
                &[(b":status", b"200"), (name, b"x")],
                "a request pseudo-header",
            );
        }
    }

    #[test]
    fn an_undefined_pseudo_header_is_malformed() {
        assert_malformed(
            &[(b":status", b"200"), (b":reason", b"OK")],
            "an undefined pseudo-header",
        );
    }

    #[test]
    fn a_pseudo_header_after_a_regular_field_is_malformed() {
        assert_malformed(
            &[(b"proxy-status", b"volto"), (b":status", b"200")],
            "a late :status",
        );
    }

    #[test]
    fn an_uppercase_field_name_is_malformed() {
        assert_malformed(
            &[(b":status", b"200"), (b"Proxy-Status", b"volto")],
            "an uppercase name",
        );
    }

    #[test]
    fn a_field_value_with_a_forbidden_character_is_malformed() {
        assert_malformed(
            &[(b":status", b"200"), (b"proxy-status", b"a\r\nb")],
            "a CR LF in a value",
        );
    }

    #[test]
    fn a_connection_specific_field_is_malformed() {
        for name in [
            &b"connection"[..],
            b"proxy-connection",
            b"keep-alive",
            b"te",
            b"transfer-encoding",
            b"upgrade",
        ] {
            assert_malformed(
                &[(b":status", b"200"), (name, b"close")],
                "a connection-specific field",
            );
        }
    }

    /// An interim response is a response like any other here: the caller passes it over once it has
    /// been read.
    #[test]
    fn an_interim_response_is_read() {
        let (status, _) = judge(&[(b":status", b"100")]).expect("a 100");
        assert!(status.is_informational());
        let (status, _) = judge(&[(b":status", b"103")]).expect("a 103");
        assert!(status.is_informational());
    }

    #[test]
    fn a_101_is_malformed() {
        assert_malformed(&[(b":status", b"101")], "a 101");
    }
}
