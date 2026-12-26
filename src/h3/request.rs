//! Request validation: a decoded field section turned into a [`Request`], or the reason it is
//! malformed (RFC 9114 §4.1.2).
//!
//! Pure functions with no QUIC stream, called by `stream::read_request`. The stream's life is in
//! `super::stream`.

use std::borrow::Cow;

use super::error::{Code, Violation};
use super::message::{self, FieldName, FieldValue, Fields, Method, Request};
use super::qpack::{self, Field};

/// Incremental request builder fed one decoded QPACK field at a time without an intermediate
/// `Vec<Field>`.
#[derive(Default)]
struct RequestBuilder {
    method: Option<Cow<'static, [u8]>>,
    scheme: Option<Cow<'static, [u8]>>,
    authority: Option<Cow<'static, [u8]>>,
    target: Option<Cow<'static, [u8]>>,
    protocol: Option<Cow<'static, [u8]>>,
    fields: Fields,
    regular_field_seen: bool,
}

impl RequestBuilder {
    /// Validates and records one decoded field line.
    fn push(&mut self, Field { name, value }: Field) -> Result<(), Violation> {
        if !name.starts_with(b":") {
            self.regular_field_seen = true;
            return add_field(&mut self.fields, name, value);
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3
        //# All pseudo-header fields MUST appear in the header section before
        //# regular header fields.
        if self.regular_field_seen {
            return Err(malformed("a pseudo-header field after a regular field"));
        }

        let slot = match &name[..] {
            b":method" => &mut self.method,
            b":scheme" => &mut self.scheme,
            b":authority" => &mut self.authority,
            b":path" => &mut self.target,
            b":protocol" => &mut self.protocol,

            //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3
            //# Endpoints MUST NOT generate pseudo-header fields other than
            //# those defined in this document. [...] Endpoints MUST treat a
            //# request or response that contains undefined or invalid
            //# pseudo-header fields as malformed.
            _ => return Err(malformed("an undefined pseudo-header field")),
        };

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3.1
        //# All HTTP/3 requests MUST include exactly one value for the :method,
        //# :scheme, and :path pseudo-header fields, unless the request is a
        //# CONNECT request; see Section 4.4.
        if slot.replace(value).is_some() {
            return Err(malformed("a repeated pseudo-header field"));
        }
        Ok(())
    }

    /// Finalizes the accumulated pseudo-headers and regular fields into a [`Request`].
    fn finish(self) -> Result<Request, Violation> {
        let method = self
            .method
            .ok_or_else(|| malformed("a request without :method"))?;
        let method = Method::parse(&method).ok_or_else(|| malformed("an invalid :method"))?;

        // RFC 8441 §4 defines :protocol for the extended CONNECT method and for nothing else, so on
        // any other request it is a pseudo-header used outside the context it was defined in.
        //
        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3
        //# Pseudo-header fields are only valid in the context in which they are
        //# defined. [...] Endpoints MUST treat a request or response that contains
        //# undefined or invalid pseudo-header fields as malformed.
        if self.protocol.is_some() && method != Method::Connect {
            return Err(malformed(":protocol on a request that is not CONNECT"));
        }

        let (scheme, authority, path, query) =
            if method == Method::Connect && self.protocol.is_none() {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-4.4
                //# The :scheme and :path pseudo-header fields are omitted [...] The
                //# :authority pseudo-header field contains the host and port to
                //# connect to [...] A CONNECT request that does not conform to these
                //# restrictions is malformed.
                if self.scheme.is_some() || self.target.is_some() {
                    return Err(malformed("a CONNECT request carrying :scheme or :path"));
                }
                let authority = self
                    .authority
                    .ok_or_else(|| malformed("a CONNECT request without :authority"))?;
                uri_authority(&authority)?;
                let authority = owned_ascii(authority, || {
                    malformed("an :authority that is not an authority")
                })?;

                (None, Some(authority), None, None)
            } else {
                target_form(
                    self.scheme,
                    self.authority,
                    self.target,
                    self.protocol.as_deref(),
                    &self.fields,
                )?
            };

        let protocol = self
            .protocol
            .map(|protocol| {
                connect_protocol(&protocol)?;
                owned_ascii(protocol, || malformed("a :protocol that is not a token"))
            })
            .transpose()?;

        Ok(Request {
            method,
            scheme,
            authority,
            path,
            query,
            protocol,
            fields: self.fields,
        })
    }
}

/// Decodes a QPACK field block and validates it as a [`Request`] in one streaming pass without
/// allocating an intermediate `Vec<Field>`.
///
/// Preserves exact RFC 9204 / RFC 9114 error precedence: even if an earlier field line triggers a
/// stream-level `H3_MESSAGE_ERROR`, QPACK decoding continues across the remaining bytes so any
/// connection-level `QPACK_DECOMPRESSION_FAILED` or `FieldSectionTooLarge` still wins.
///
/// Hidden, and public for the `request` fuzz target's streaming-versus-two-pass equivalence oracle.
#[doc(hidden)]
pub fn build_request_from_block(block: &[u8], max_section_size: u64) -> Result<Request, Violation> {
    let mut builder = RequestBuilder::default();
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

/// Turns a decoded field section into a request, or says why it cannot.
///
/// Every rejection here is RFC 9114 §4.1.2's "malformed", and the checks are in the order the RFC
/// states them: field syntax (§4.2, §10.3), pseudo-header placement and identity (§4.3), then the
/// per-method shape (§4.3.1, §4.4, RFC 8441 §4).
///
/// Public for `tests/it_fuzz/`, `tests/it_diff_oracle.rs` and the `request` fuzz target, which
/// state properties over pseudo-header combinations without a QUIC connection.
pub fn build_request(section: Vec<Field>) -> Result<Request, Violation> {
    let mut builder = RequestBuilder::default();
    for field in section {
        builder.push(field)?;
    }
    builder.finish()
}

/// The scheme, authority, path and query of a request.
type Target = (
    Option<Box<str>>,
    Option<Box<str>>,
    Option<Box<str>>,
    Option<Box<str>>,
);

/// The target of an extended CONNECT or an ordinary request, which are built the same way; only
/// where the authority may come from differs.
///
/// One table serves both request shapes, because RFC 9114 §4.3.1's agreement rule (quoted in the
/// body) is the same rule either way: an extended CONNECT is still an HTTP/3 request. RFC 8441 §4
/// does not make :authority mandatory on a request carrying :protocol; it says what :authority
/// means when it is present: "On requests bearing the :protocol pseudo-header field, the :authority
/// pseudo-header field is interpreted according to Section 8.1.2.3 of \[RFC7540\] instead of
/// Section 8.3 of that document."
///
/// The one requirement is RFC 9298 §3.4's, and it is connect-udp's alone; it is quoted on the arm
/// that applies it.
fn target_form(
    scheme: Option<Cow<'static, [u8]>>,
    authority: Option<Cow<'static, [u8]>>,
    target: Option<Cow<'static, [u8]>>,
    protocol: Option<&[u8]>,
    fields: &Fields,
) -> Result<Target, Violation> {
    //= https://www.rfc-editor.org/rfc/rfc8441#section-4
    //# On requests that contain the :protocol pseudo-header field, the
    //# :scheme and :path pseudo-header fields of the target URI [...]
    //# MUST also be included.
    let scheme = scheme.ok_or_else(|| malformed("a request without :scheme"))?;
    let target = target.ok_or_else(|| malformed("a request without :path"))?;

    //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3.1
    //# If the :scheme pseudo-header field identifies a scheme that has a
    //# mandatory authority component [...] the request MUST contain
    //# either an :authority pseudo-header field or a Host header field.
    //# If these fields are present, they MUST NOT be empty. If both
    //# fields are present, they MUST contain the same value.
    //
    // One table for both request shapes; the doc above says why.
    let authority = match (authority, fields.get("host")) {
        (Some(authority), Some(host)) if &*authority != host.as_bytes() => {
            return Err(malformed(":authority and Host disagree"));
        }
        (Some(authority), _) => {
            uri_authority(&authority)?;
            owned_ascii(authority, || {
                malformed("an :authority that is not an authority")
            })?
        }
        //= https://www.rfc-editor.org/rfc/rfc9298#section-3.4
        //# The :authority pseudo-header field SHALL contain the authority of
        //# the UDP proxy.
        //
        // The comparison is exact, matching `tunnel::route`: a different case or spelling is an
        // unsupported protocol, not a connect-udp request, and may name the proxy through Host.
        (None, _) if protocol == Some(b"connect-udp".as_slice()) => {
            return Err(malformed("a connect-udp request without :authority"));
        }
        (None, Some(host)) => uri_authority(host.as_bytes())?.into(),
        (None, None) => return Err(malformed("a request with neither :authority nor Host")),
    };

    uri_scheme(&scheme)?;
    let scheme = owned_ascii(scheme, || malformed("a :scheme that is not a URI scheme"))?;

    let (path, query) = {
        let (path, query) = split_target(&target, protocol.is_some())?;
        if let Some(query) = query {
            (Box::from(path), Some(Box::from(query)))
        } else {
            // No `?` split: reuse an owned `:path` buffer without a second heap copy.
            let path = owned_ascii(target, || malformed("a :path that is not valid UTF-8"))?;
            (path, None)
        }
    };

    Ok((Some(scheme), Some(authority), Some(path), query))
}

/// Checks a `:protocol` value (RFC 8441 §4).
///
/// The value names a registered upgrade token, and an upgrade token is a `token`: RFC 9110 §16.7
/// says the registry "defines the namespace for protocol-name tokens", and §7.8 defines
/// `protocol-name = token`. So a value that is not a token names nothing that could be in the
/// registry, which makes it an invalid pseudo-header field and the message malformed.
///
/// `:method`, `:scheme`, `:authority` and `:path` each have a character-set check, and this is the
/// one for `:protocol`. Without it a value carrying CR or LF would be answered 501, as a protocol
/// this server has not implemented, where the RFC verdict is malformed. RFC 9114 §10.3 names
/// carriage return, line feed and the null character as octets an intermediary might translate
/// verbatim, so no field on an *accepted* request may carry unvalidated octets.
fn connect_protocol(protocol: &[u8]) -> Result<&str, Violation> {
    //= https://www.rfc-editor.org/rfc/rfc8441#section-4
    //# A new pseudo-header field :protocol MAY be included on request
    //# HEADERS indicating the desired protocol to be spoken on the tunnel
    //# created by CONNECT.  The pseudo-header field is single valued and
    //# contains a value from the "Hypertext Transfer Protocol (HTTP)
    //# Upgrade Token Registry"

    //= https://www.rfc-editor.org/rfc/rfc9114#section-4.3
    //# Endpoints MUST treat a request or response that contains
    //# undefined or invalid pseudo-header fields as malformed.
    message::token(protocol).ok_or_else(|| malformed("a :protocol that is not a token"))
}

/// Checks a `:scheme` value (RFC 3986 §3.1).
///
/// `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, which is the whole of the rule: what the scheme
/// *says* decides nothing here, and `tunnel::udp` gives the reason a CONNECT-UDP request is not
/// required to call itself `https`.
fn uri_scheme(scheme: &[u8]) -> Result<&str, Violation> {
    let invalid = || malformed("a :scheme that is not a URI scheme");

    if !scheme.first().is_some_and(u8::is_ascii_alphabetic)
        || !scheme
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return Err(invalid());
    }

    ascii(scheme, invalid)
}

/// Checks an authority (RFC 3986 §3.2).
///
/// The characters an authority is made of and no others: unreserved (§2.3), percent-encoding,
/// sub-delims (§2.2), and ":", "@", "[", "]": the union of what a userinfo, a host and a port may
/// contain, which is every `pchar` and the two brackets of an IP literal. Only the *syntax* is
/// judged here, not the shape. `tunnel::tcp` splits the host from the port and refuses a userinfo,
/// an unbracketed IPv6 literal and a port that is not a port. It answers each of them with a 400
/// rather than a stream error, which tells a client more.
pub(super) fn uri_authority(authority: &[u8]) -> Result<&str, Violation> {
    let invalid = || malformed("an :authority that is not an authority");

    // RFC 9114 §4.3.1 requires a non-empty one, and this is the only pseudo-header where emptiness
    // has to be said: an empty :scheme is not a scheme and an empty :path is not an absolute path,
    // so the syntax below refuses both on its own. Every character an authority may contain is
    // optional, so nothing here would refuse the empty string.
    if authority.is_empty() {
        return Err(malformed("an empty :authority"));
    }

    if !is_valid_uri_component(authority, URI_AUTHORITY) {
        return Err(invalid());
    }

    ascii(authority, invalid)
}

/// Splits a `:path` into its path and its query, checking both.
///
/// RFC 9114 §4.3.1 makes `:path` an absolute path optionally followed by a "?" and a query, which
/// are the productions of RFC 3986 §3.3 and §3.4: a leading "/", then `pchar` and "/", and after
/// the "?" those and "?" again. A "#" is refused along with everything else outside that set,
/// because a fragment is not part of a request target (RFC 9110 §7.1) and silently dropping one
/// would mean acting on a target the client did not send.
fn split_target(target: &[u8], extended: bool) -> Result<(&str, Option<&str>), Violation> {
    // §4.3.1's asterisk form, which belongs to OPTIONS. This server answers such a request with the
    // 501 every method it does not implement gets, and can only do so if the request is not
    // malformed first. It is not a path, so it is refused on an extended CONNECT, where RFC 8441 §4
    // asks for the :path of a target URI and the tunnel that follows has to parse one.
    if target == b"*" && !extended {
        return Ok(("*", None));
    }

    if target.first() != Some(&b'/') {
        return Err(malformed("a :path that is not an absolute path"));
    }

    let (path, query) = target
        .split_once(|&byte| byte == b'?')
        .map_or((target, None), |(path, query)| (path, Some(query)));

    if !is_valid_uri_component(path, URI_PATH) {
        return Err(malformed("a :path with a character no path may contain"));
    }
    if !query.is_none_or(|query| is_valid_uri_component(query, URI_QUERY)) {
        return Err(malformed("a :path with a character no query may contain"));
    }

    let invalid = || malformed("a :path that is not valid UTF-8");
    Ok((
        ascii(path, invalid)?,
        query.map(|query| ascii(query, invalid)).transpose()?,
    ))
}

/// The last step of each of the three target parsers above: bytes an ASCII check has already
/// accepted, as a `&str`.
///
/// None of the four conversions can fail, because every byte was matched against an ASCII set on
/// the way in. It is written fallibly rather than as an `expect` because these are a peer's bytes:
/// an `expect` here would panic if one of the checks above were widened. `invalid` is the error
/// each caller returns instead.
fn ascii(bytes: &[u8], invalid: impl Fn() -> Violation) -> Result<&str, Violation> {
    std::str::from_utf8(bytes).map_err(|_| invalid())
}

/// Converts a validated ASCII `Cow<'static, [u8]>` into a `Box<str>`, reusing an owned buffer
/// without allocating a second copy.
fn owned_ascii(
    bytes: Cow<'static, [u8]>,
    invalid: impl Fn() -> Violation,
) -> Result<Box<str>, Violation> {
    match bytes {
        Cow::Borrowed(bytes) => ascii(bytes, invalid).map(Box::from),
        Cow::Owned(bytes) => String::from_utf8(bytes)
            .map(String::into_boxed_str)
            .map_err(|_| invalid()),
    }
}

/// Bitflag for RFC 3986 §3.3 `pchar` excluding `%` (`unreserved / sub-delims / ":" / "@"`).
const URI_PCHAR: u8 = 1 << 0;
/// Bitflag for RFC 3986 §2.3 `HEXDIG` (`0-9`, `A-F`, `a-f`).
const URI_HEXDIG: u8 = 1 << 1;
/// Bitflag for IP-literal brackets (`[` and `]`), permitted in `:authority` (RFC 3986 §3.2).
const URI_BRACKET: u8 = 1 << 2;
/// Bitflag for `/`, permitted in `:path` and query (RFC 3986 §3.3, §3.4).
const URI_SLASH: u8 = 1 << 3;
/// Bitflag for `?`, permitted in query (RFC 3986 §3.4).
const URI_QUESTION: u8 = 1 << 4;

/// Allowed non-`%` byte mask for `:authority` (RFC 3986 §3.2).
const URI_AUTHORITY: u8 = URI_PCHAR | URI_BRACKET;
/// Allowed non-`%` byte mask for `:path` (RFC 3986 §3.3).
const URI_PATH: u8 = URI_PCHAR | URI_SLASH;
/// Allowed non-`%` byte mask for query (RFC 3986 §3.4).
const URI_QUERY: u8 = URI_PCHAR | URI_SLASH | URI_QUESTION;

/// Compile-time 256-byte character class table for single-pass RFC 3986 target validation.
///
/// `%` intentionally carries no flags so [`is_valid_uri_component`] always routes it to the inline
/// `pct-encoded` check (`%` HEXDIG HEXDIG).
const URI_BYTE_FLAGS: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut b = 0usize;
    let mut byte = 0u8;
    loop {
        let mut flags = 0u8;
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
            )
        {
            flags |= URI_PCHAR;
        }
        if byte.is_ascii_hexdigit() {
            flags |= URI_HEXDIG;
        }
        if matches!(byte, b'[' | b']') {
            flags |= URI_BRACKET;
        }
        if byte == b'/' {
            flags |= URI_SLASH;
        }
        if byte == b'?' {
            flags |= URI_QUESTION;
        }
        table[b] = flags;
        if byte == u8::MAX {
            break;
        }
        b += 1;
        byte += 1;
    }
    table
};

/// Validates every byte of `bytes` against `allowed` in [`URI_BYTE_FLAGS`] while checking inline
/// that every `%` introduces a complete RFC 3986 §2.1 `pct-encoded` (`%` HEXDIG HEXDIG).
fn is_valid_uri_component(bytes: &[u8], allowed: u8) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if URI_BYTE_FLAGS[usize::from(byte)] & allowed != 0 {
            i += 1;
        } else if byte == b'%' {
            if i + 2 >= bytes.len()
                || URI_BYTE_FLAGS[usize::from(bytes[i + 1])] & URI_HEXDIG == 0
                || URI_BYTE_FLAGS[usize::from(bytes[i + 2])] & URI_HEXDIG == 0
            {
                return false;
            }
            // Both `HEXDIG` bytes are ASCII alphanumerics (a subset of `URI_PCHAR`), so advancing
            // by 3 cannot skip a disallowed byte.
            i += 3;
        } else {
            return false;
        }
    }
    true
}

/// Adds one regular field, applying RFC 9114 §4.2's rules on the way.
///
/// Takes the decoded name and value by value. A literal that `qpack::decode_each` allocated becomes
/// the stored name or value without a copy when it has no spare capacity, and shrinks into a boxed
/// slice otherwise (`String::into_boxed_str` and `FieldValue::from_vec`). A static-table entry is
/// stored as a static reference with zero heap allocation.
///
/// # Field value whitespace
///
/// RFC 9110 §5.5, quoted in the body, applies when a version of HTTP allows leading or trailing
/// whitespace in a message. HTTP/3 is one of the versions that allows it: SP and HTAB are ordinary
/// field-value octets on the wire (`FieldValue::parse` accepts them). It is excluded *here* so that
/// every later reading evaluates the value the RFC says was sent. That covers the agreement between
/// `:authority` and Host, and `crate::auth`, which would otherwise see " Basic ..." as a credential
/// with no scheme and answer a well-formed request with a 407 that costs the peer an attempt.
///
/// Only SP and HTAB are stripped, and only from the ends. Trimming the wider ASCII whitespace set
/// would strip a leading CR or LF as well, and those are the octets RFC 9114 §10.3 refuses.
fn add_field(
    fields: &mut Fields,
    name: Cow<'static, [u8]>,
    value: Cow<'static, [u8]>,
) -> Result<(), Violation> {
    //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2
    //# A request or response containing uppercase characters in field names
    //# MUST be treated as malformed.
    let name = owned_field_name(name)
        .ok_or_else(|| malformed("a field name that is uppercase or not a token"))?;

    //= https://www.rfc-editor.org/rfc/rfc9110#section-5.5
    //# A field value does not include leading or trailing whitespace. When a
    //# specific version of HTTP allows such whitespace to appear in a message,
    //# a field parsing implementation MUST exclude such whitespace prior to
    //# evaluating the field value.
    //
    // Only SP and HTAB are stripped, and only from the ends, here before any later reading; "Field
    // value whitespace" above says why.
    //= https://www.rfc-editor.org/rfc/rfc9114#section-10.3
    //# Any request or response that contains a character not permitted in a
    //# field value MUST be treated as malformed.
    let value = owned_field_value(value)
        .ok_or_else(|| malformed("a field value with a forbidden character"))?;

    //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2
    //# An endpoint MUST NOT generate an HTTP/3 field section containing
    //# connection-specific fields; any message containing connection-specific
    //# fields MUST be treated as malformed.
    //
    // Only the Connection field itself is refused here, with the stream reset a malformed request
    // gets. RFC 9110 §7.6.1's wider list is judged in `crate::tunnel::connection_specific_field`,
    // which says which fields it covers and why TE is not among them; the answer there can be a 400
    // (RFC 9114 §4.1.2 allows a response before the stream is closed), which tells the client
    // rather more than a bare reset would.
    if &*name == "connection" {
        return Err(malformed(
            "the Connection field, which HTTP/3 has no use for",
        ));
    }

    //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2
    //# The only exception to this is the TE header field, which MAY be
    //# present in an HTTP/3 request header; when it is, it MUST NOT contain
    //# any value other than "trailers".
    if &*name == "te" && value.as_bytes() != b"trailers" {
        return Err(malformed("a TE field with a value other than \"trailers\""));
    }

    //= https://www.rfc-editor.org/rfc/rfc9110#section-7.2
    //# Host = uri-host [ ":" port ] ; Section 4
    //
    // One host and one optional port: the grammar leaves no room for a list, and RFC 9110 §7.2
    // states no rule for a repeated Host field. So this rule is this server's own, and it is the
    // strict reading. RFC 9114 §4.3.1 requires :authority and Host to "contain the same value", and
    // the agreement check in `build_request` reads only the first Host. A second Host that
    // disagrees would then go unchecked, which is a request-smuggling pattern.
    if &*name == "host" && fields.contains("host") {
        return Err(malformed("more than one Host field"));
    }

    fields.append_name(name, value);
    Ok(())
}

/// Drops the leading and trailing SP and HTAB RFC 9110 §5.5 excludes from a field value.
///
/// A value that is nothing but whitespace becomes the empty string, which is a field value like any
/// other.
fn trim_optional_whitespace(mut value: &[u8]) -> &[u8] {
    // Not `trim_ascii`, which would also strip CR, LF and FF (see `add_field`).
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }

    value
}

/// [`trim_optional_whitespace`] on an owned buffer, in place.
///
/// The tail is cut with `truncate`, which moves nothing. The remaining bytes are moved to the front
/// only when a leading SP or HTAB is present, so a value without padding is left exactly as it
/// arrived.
fn trim_optional_whitespace_in_place(value: &mut Vec<u8>) {
    let kept = trim_optional_whitespace(value).len();
    let leading = value
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();

    // For a value that is all whitespace, `leading` is its whole length and `kept` is 0, so the
    // truncate keeps everything and the drain empties it.
    value.truncate(leading + kept);
    if leading > 0 {
        value.drain(..leading);
    }
}

/// The name of one decoded field line, if [`message::field_name`] accepts it.
///
/// An owned name becomes [`FieldName::Owned`], shrunk to its length. A static-table name stays
/// [`FieldName::Static`] with zero heap allocation.
pub(super) fn owned_field_name(name: Cow<'static, [u8]>) -> Option<FieldName> {
    match name {
        Cow::Borrowed(name) => message::field_name(name).map(FieldName::Static),
        Cow::Owned(name) => {
            message::field_name(&name)?;
            // A token is ASCII, so this cannot fail once `field_name` has accepted the bytes. The
            // error arm is still a refusal rather than a panic.
            String::from_utf8(name)
                .ok()
                .map(String::into_boxed_str)
                .map(FieldName::Owned)
        }
    }
}

/// The value of one decoded field line with RFC 9110 §5.5's whitespace excluded, if
/// [`FieldValue::parse`] accepts what is left.
///
/// An owned value is trimmed in place and converted to a boxed slice via [`FieldValue::from_vec`].
/// A static-table value stays borrowed through [`FieldValue::parse_static`] with zero heap
/// allocation.
pub(super) fn owned_field_value(value: Cow<'static, [u8]>) -> Option<FieldValue> {
    match value {
        Cow::Borrowed(value) => FieldValue::parse_static(trim_optional_whitespace(value)),
        Cow::Owned(mut value) => {
            trim_optional_whitespace_in_place(&mut value);
            FieldValue::from_vec(value)
        }
    }
}

/// A message this server will not process (RFC 9114 §4.1.2).
fn malformed(detail: impl Into<Cow<'static, str>>) -> Violation {
    Violation::stream(Code::H3_MESSAGE_ERROR, detail)
}

#[cfg(test)]
mod tests;
