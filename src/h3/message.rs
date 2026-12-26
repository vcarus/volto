//! What a request and a response are made of: a status, a method, field lines.
//!
//! These types are used instead of the `http` crate. A proxy needs five pseudo-headers, the fields
//! that followed them, and a status line, so a field section is decoded once, validated once, and
//! carried in one type. There is no second validation and copy into `HeaderName` and `HeaderValue`,
//! and no URI for [`crate::tunnel`] to take apart again.
//!
//! # What belongs here
//!
//! Syntax: which octets a name, a value or a status may be made of. The rules about a *message*
//! belong to [`super::request`]: which pseudo-headers a CONNECT request carries and what makes one
//! malformed. That is where a decoded field section becomes a [`Request`] and where RFC 9114 §4.1.2
//! is applied.

use std::fmt;

/// A response status code (RFC 9110 §15).
///
/// Three decimal digits and nothing more: `:status` carries the code alone (RFC 9114 §4.3.2), and
/// the reason phrase that followed it in HTTP/1.1 has no HTTP/3 representation at all. The digits
/// are what is stored, because they are what goes on the wire.
///
/// Only the codes this server sends have names. A code with no constant here is one no path
/// reaches, and adding one is how a new answer gets named rather than spelled as a literal at the
/// place it is sent from.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Status([u8; 3]);

impl Status {
    /// 200 OK: the tunnel is open (RFC 9114 §4.4).
    pub const OK: Self = Self(*b"200");
    /// 400 Bad Request: the request is not one this proxy can act on.
    pub const BAD_REQUEST: Self = Self(*b"400");
    /// 403 Forbidden: refused by this proxy's own policy (decision D11).
    pub const FORBIDDEN: Self = Self(*b"403");
    /// 407 Proxy Authentication Required (RFC 9110 §15.5.8).
    pub const PROXY_AUTHENTICATION_REQUIRED: Self = Self(*b"407");
    /// 409 Conflict: a request for forward error correction on a connection that already has a
    /// flow (RFC 9110 §15.5.10).
    pub(crate) const CONFLICT: Self = Self(*b"409");
    /// 431 Request Header Fields Too Large (RFC 6585 §5, RFC 9114 §4.2.2).
    pub(crate) const REQUEST_HEADER_FIELDS_TOO_LARGE: Self = Self(*b"431");
    /// 500 Internal Server Error: a fault on this side of the tunnel.
    pub const INTERNAL_SERVER_ERROR: Self = Self(*b"500");
    /// 501 Not Implemented: a method or `:protocol` this proxy does not serve.
    pub const NOT_IMPLEMENTED: Self = Self(*b"501");
    /// 502 Bad Gateway: the target could not be looked up or refused the connection (RFC 9209
    /// §2.3.2 and §2.3.7).
    pub const BAD_GATEWAY: Self = Self(*b"502");
    /// 503 Service Unavailable: the target could not be reached at all, or this proxy is at a limit
    /// (RFC 9209 §2.3.4 and §2.3.12).
    pub const SERVICE_UNAVAILABLE: Self = Self(*b"503");
    /// 504 Gateway Timeout: the lookup or the connection to the target timed out (RFC 9209 §2.3.1
    /// and §2.3.9).
    pub const GATEWAY_TIMEOUT: Self = Self(*b"504");

    /// Reads a `:status` value.
    ///
    /// `None` for anything that is not three digits with a non-zero first one. So it takes 100
    /// to 999. RFC 9110 §15 calls a value outside 100 to 599 invalid, and this still takes 600 to
    /// 999: that section asks a client to treat such a response as a 5xx, which needs the status to
    /// be read. [`super::response::build_response`] quotes the sentence.
    ///
    /// A server reads no responses, so this exists for the client half ([`super::response`]) and
    /// the suite's client. A status is a status at both ends of the wire.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let digits: [u8; 3] = bytes.try_into().ok()?;
        if digits[0] == b'0' || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some(Self(digits))
    }

    /// Whether this is an interim response, a 1xx (RFC 9110 §15.2).
    pub(crate) fn is_informational(&self) -> bool {
        self.0[0] == b'1'
    }

    /// Whether this is a 2xx, the class that opens a CONNECT tunnel (RFC 9114 §4.4).
    pub(crate) fn is_successful(&self) -> bool {
        self.0[0] == b'2'
    }

    /// The three digits, as `:status` carries them.
    ///
    /// # Panics
    ///
    /// Never: every constant here is an ASCII literal and [`Self::parse`] accepts nothing else.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("a status is three ASCII digits")
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A request method (RFC 9110 §9).
///
/// CONNECT is the only method this proxy serves, and it is a variant of its own so that asking
/// whether a request is one is a tag comparison rather than a string compare. Every other method
/// still has to be representable: a method this server does not implement is answered with 501 (RFC
/// 9110 §15.6.2), which it cannot be if the token never survived parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
    /// CONNECT (RFC 9110 §9.3.6), which for this server means a tunnel.
    Connect,
    /// Any other method. The payload is the token as it arrived.
    Other(Box<str>),
}

impl Method {
    /// Reads a `:method` value, or `None` if it is not a token.
    ///
    /// RFC 9110 §5.6.2's `token`: one or more `tchar`. A method name is case-sensitive (RFC 9110
    /// §9.1), so nothing here folds case. `connect` is not CONNECT and is answered with a 501 like
    /// any other method this server does not implement.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(match token(bytes)? {
            "CONNECT" => Self::Connect,
            other => Self::Other(other.into()),
        })
    }

    /// The method as it appears on the wire.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Connect => "CONNECT",
            Self::Other(token) => token,
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Backing storage of a [`FieldValue`]: a static literal (zero heap allocation) or an owned buffer
/// decoded from the wire or built at runtime.
#[derive(Clone)]
enum ValueBytes {
    Static(&'static [u8]),
    Owned(Box<[u8]>),
}

/// The value of one field line.
///
/// Bytes rather than a `str`: RFC 9110 §5.5 admits `obs-text` (%x80-FF) into a field value, so one
/// is not necessarily UTF-8. The single place this server reads a value as text is credentials,
/// which uses [`Self::to_str`] and handles a value that is not UTF-8.
#[derive(Clone)]
pub struct FieldValue(ValueBytes);

impl PartialEq for FieldValue {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for FieldValue {}

impl FieldValue {
    /// Wraps a value this server authored, without allocating on the heap.
    ///
    /// # Panics
    ///
    /// On an octet no field value may carry. The `'static` bound makes that acceptable: the
    /// argument is a literal in this tree, so a panic here is a bug found at compile time (in a
    /// `const`) or by the first test that sends the field, never something a peer can provoke.
    pub const fn from_static(value: &'static str) -> Self {
        assert!(
            is_field_value(value.as_bytes()),
            "static string is not a valid HTTP field value"
        );
        Self(ValueBytes::Static(value.as_bytes()))
    }

    /// Reads a value that arrived from a peer, or one built at runtime.
    ///
    /// `None` for an octet that may not appear in a field value; RFC 9114 §10.3 makes that a
    /// malformed message, and [`super::request`] is where it becomes one.
    ///
    /// The accepted set is `VCHAR` (%x21-7E), `obs-text` (%x80-FF), SP and HTAB. CR, LF, NUL, every
    /// other control character and DEL are refused. RFC 9110 §5.5's `field-content` additionally
    /// forbids a leading or trailing SP or HTAB, and that placement rule is deliberately not
    /// enforced here. §10.3's concern is the three characters an intermediary translating the
    /// message could exploit, and all three are refused. Refusing a value with a stray leading
    /// space would turn a request that every other HTTP/3 implementation accepts into a stream
    /// error.
    pub fn parse(value: &[u8]) -> Option<Self> {
        is_field_value(value).then(|| Self(ValueBytes::Owned(Box::from(value))))
    }

    /// [`Self::parse`] for a static byte slice, without allocating on the heap.
    pub(super) fn parse_static(value: &'static [u8]) -> Option<Self> {
        is_field_value(value).then_some(Self(ValueBytes::Static(value)))
    }

    /// [`Self::parse`] for a value that is already an owned buffer.
    ///
    /// The same octets are accepted and refused. Exact-capacity buffers become `Box<[u8]>` in
    /// place; a rejected buffer is zeroized before returning `None`.
    pub(crate) fn from_vec(mut value: Vec<u8>) -> Option<Self> {
        if is_field_value(&value) {
            Some(Self(ValueBytes::Owned(value.into_boxed_slice())))
        } else {
            zeroize::Zeroize::zeroize(&mut value);
            None
        }
    }

    /// The value as it appears on the wire.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            ValueBytes::Static(bytes) => bytes,
            ValueBytes::Owned(bytes) => bytes,
        }
    }

    /// The value as text, or `None` if it is not UTF-8.
    pub fn to_str(&self) -> Option<&str> {
        std::str::from_utf8(self.as_bytes()).ok()
    }

    /// How many octets the value is.
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Whether the value is the empty string, which is a legal field value.
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

impl zeroize::Zeroize for FieldValue {
    fn zeroize(&mut self) {
        match &mut self.0 {
            ValueBytes::Static(bytes) => *bytes = b"",
            ValueBytes::Owned(bytes) => {
                bytes.zeroize();
                *bytes = Box::default();
            }
        }
    }
}

impl zeroize::ZeroizeOnDrop for FieldValue {}

impl Drop for FieldValue {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}

impl fmt::Debug for FieldValue {
    /// As text where the value is text, so a failing assertion is readable.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_str() {
            Some(text) => fmt::Debug::fmt(text, f),
            None => write!(f, "{:?}", self.as_bytes()),
        }
    }
}

/// Backing storage of a field name inside [`Fields`]: a static string from the QPACK static table
/// or constant response list (zero heap allocation), or an owned string decoded from a literal.
#[derive(Debug, Clone)]
pub(super) enum FieldName {
    Static(&'static str),
    Owned(Box<str>),
}

impl FieldName {
    /// The field name as a string slice.
    pub(super) fn as_str(&self) -> &str {
        match self {
            Self::Static(name) => name,
            Self::Owned(name) => name,
        }
    }
}

impl std::ops::Deref for FieldName {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

/// Backing storage of [`Fields`]: either a static slice of constant response fields (zero heap
/// allocation) or an owned list grown by decoding or [`Fields::append`].
#[derive(Debug, Clone)]
enum FieldsRepr {
    Static(&'static [(&'static str, FieldValue)]),
    Owned(Vec<(FieldName, FieldValue)>),
}

/// Iterator over the `(name, value)` pairs of a [`Fields`] list.
enum FieldsIter<'a> {
    Static(std::slice::Iter<'a, (&'static str, FieldValue)>),
    Owned(std::slice::Iter<'a, (FieldName, FieldValue)>),
}

impl<'a> Iterator for FieldsIter<'a> {
    type Item = (&'a str, &'a FieldValue);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Static(iter) => iter.next().map(|(name, value)| (*name, value)),
            Self::Owned(iter) => iter.next().map(|(name, value)| (name.as_str(), value)),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Static(iter) => iter.size_hint(),
            Self::Owned(iter) => iter.size_hint(),
        }
    }
}

impl ExactSizeIterator for FieldsIter<'_> {}

/// The field lines of a request or a response, in the order they arrived.
///
/// A list rather than a map, because a field section is a list: RFC 9110 §5.3 lets a name repeat,
/// and the order of the values under one name is part of what they mean. Lookups walk it, which is
/// fast for the two or three fields a CONNECT request carries.
///
/// Names are compared without regard to case. On the wire they are lowercase already, because RFC
/// 9114 §4.2 makes an uppercase one malformed and [`super::request`] enforces it. The case folding
/// keeps a lookup correct without depending on that rule being enforced elsewhere.
#[derive(Debug, Clone)]
pub struct Fields(FieldsRepr);

impl Default for Fields {
    fn default() -> Self {
        Self::new()
    }
}

impl Fields {
    /// An empty field section.
    pub const fn new() -> Self {
        Self(FieldsRepr::Static(&[]))
    }

    /// Wraps a constant field list authored by this server, without allocating on the heap.
    ///
    /// # Panics
    ///
    /// If any name is not a lowercase RFC 9110 §5.6.2 token (RFC 9114 §4.2). The `'static` bound
    /// makes a panic a compile-time or test-time bug rather than something a peer can provoke.
    pub const fn from_static(fields: &'static [(&'static str, FieldValue)]) -> Self {
        let mut i = 0;
        while i < fields.len() {
            assert!(
                is_lowercase_token(fields[i].0.as_bytes()),
                "static field name is not a lowercase HTTP token"
            );
            i += 1;
        }
        Self(FieldsRepr::Static(fields))
    }

    /// Adds a field with an already-classified [`FieldName`], keeping static names off the heap.
    pub(super) fn append_name(&mut self, name: FieldName, value: FieldValue) {
        debug_assert!(
            field_name(name.as_bytes()).is_some(),
            "{:?} is not a field name",
            name.as_str()
        );
        let owned = match &mut self.0 {
            FieldsRepr::Owned(vec) => vec,
            FieldsRepr::Static(slice) => {
                // Typical CONNECT requests carry 1-4 regular headers, so start at capacity 4 to
                // avoid 1 -> 2 -> 4 reallocations when promoting from the empty static slice.
                let mut vec = Vec::with_capacity((slice.len() + 1).max(4));
                for (static_name, static_value) in *slice {
                    vec.push((FieldName::Static(static_name), static_value.clone()));
                }
                self.0 = FieldsRepr::Owned(vec);
                match &mut self.0 {
                    FieldsRepr::Owned(vec) => vec,
                    FieldsRepr::Static(_) => unreachable!(),
                }
            }
        };
        owned.push((name, value));
    }

    /// Adds a field, keeping every value a repeated name already had.
    ///
    /// The name must be a lowercase token, since it goes on the wire as it is given and RFC 9114
    /// §4.2 makes an uppercase one malformed. Asserted in debug builds, and for the reason
    /// [`FieldValue::from_static`] gives: every name this server appends is a literal in this tree
    /// or one [`field_name`] has already accepted, so a violation is a bug rather than something a
    /// peer can provoke. A release build does not panic over it.
    pub fn append(&mut self, name: impl Into<Box<str>>, value: FieldValue) {
        self.append_name(FieldName::Owned(name.into()), value);
    }

    /// The first value of `name`, or `None` if there is none.
    pub fn get(&self, name: &str) -> Option<&FieldValue> {
        self.iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    /// Every value of `name`, in the order they arrived.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a FieldValue> {
        self.iter()
            .filter(move |(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    /// Whether any field is named `name`.
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Every field line, in the order they arrived.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &FieldValue)> {
        match &self.0 {
            FieldsRepr::Static(slice) => FieldsIter::Static(slice.iter()),
            FieldsRepr::Owned(vec) => FieldsIter::Owned(vec.iter()),
        }
    }

    /// How many field lines there are, counting a repeated name once per value.
    pub fn len(&self) -> usize {
        match &self.0 {
            FieldsRepr::Static(slice) => slice.len(),
            FieldsRepr::Owned(vec) => vec.len(),
        }
    }

    /// Whether there are no field lines at all.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<N: Into<Box<str>>> FromIterator<(N, FieldValue)> for Fields {
    fn from_iter<I: IntoIterator<Item = (N, FieldValue)>>(fields: I) -> Self {
        Self(FieldsRepr::Owned(
            fields
                .into_iter()
                .map(|(name, value)| (FieldName::Owned(name.into()), value))
                .collect(),
        ))
    }
}

/// A request: the pseudo-headers of RFC 9114 §4.3, then the fields that followed them.
///
/// [`super::request`] builds one out of a decoded field section, which is where every rule that
/// makes a request malformed is applied: by the time one of these exists, all of them have been
/// passed. The suite's client builds them too, with [`Request::new`], because the pseudo-headers a
/// client sends are the pseudo-headers a server reads.
#[derive(Debug, Clone)]
pub struct Request {
    /// The `:method` pseudo-header.
    pub method: Method,
    /// The `:scheme` pseudo-header, which a classic CONNECT omits (RFC 9114 §4.4).
    pub scheme: Option<Box<str>>,
    /// The authority this request names.
    ///
    /// Its `:authority` pseudo-header, or the Host field where RFC 9114 §4.3.1 lets that stand in
    /// for one. The two are required to agree, so which of them it came from changes nothing
    /// downstream.
    pub authority: Option<Box<str>>,
    /// The path part of `:path`: everything before the first "?".
    ///
    /// RFC 9114 §4.3.1 makes `:path` "the path and query parts of the target URI", and the two are
    /// kept apart here because the RFC 9298 template is one rule about the path and another about
    /// the query.
    pub path: Option<Box<str>>,
    /// The query part of `:path`: whatever followed the first "?".
    ///
    /// `Some("")` for a `:path` ending in "?", which is a query that is present and empty rather
    /// than one that is absent.
    pub query: Option<Box<str>>,
    /// The `:protocol` pseudo-header of an extended CONNECT (RFC 8441 §4).
    ///
    /// Kept as the token that arrived rather than mapped onto a fixed set, so a protocol this
    /// server does not implement can be answered with the 501 RFC 9220 §3 calls for instead of
    /// being rejected as malformed before anything has looked at it.
    pub protocol: Option<Box<str>>,
    /// The regular field lines, in the order they arrived.
    pub fields: Fields,
}

impl Request {
    /// A request carrying `method` and nothing else.
    ///
    /// The parser fills every field at once and has no use for this; it is here for the suite's
    /// client, which sets one pseudo-header at a time.
    pub fn new(method: Method) -> Self {
        Self {
            method,
            scheme: None,
            authority: None,
            path: None,
            query: None,
            protocol: None,
            fields: Fields::new(),
        }
    }
}

/// One RFC 9110 §5.6.2 `token`, if `bytes` are one.
///
/// One or more `tchar` and nothing else. Case is kept, since a token is case-sensitive unless the
/// rule that uses it says otherwise.
pub fn token(bytes: &[u8]) -> Option<&str> {
    if bytes.is_empty() || !bytes.iter().all(|byte| is_tchar(*byte)) {
        return None;
    }

    // `tchar` is a subset of ASCII, so this cannot fail.
    std::str::from_utf8(bytes).ok()
}

/// The name of one field line, if it is one this server will accept.
///
/// Lowercase `tchar` and at least one of them: [`token`] restricted by RFC 9114 §4.2's rule that a
/// field name arriving with an uppercase character makes the message malformed. Written as that
/// restriction rather than as its own loop, so the two cannot come to disagree about what a `tchar`
/// is. Shared with the suite's client, which holds the server to the same rule in the other
/// direction.
pub fn field_name(bytes: &[u8]) -> Option<&str> {
    token(bytes).filter(|name| !name.bytes().any(|byte| byte.is_ascii_uppercase()))
}

/// The fields RFC 9110 §7.6.1 names as connection-specific, and `connection` itself, as HTTP/3
/// spells field names.
///
/// The list after `connection` is RFC 9110 §7.6.1's: "Proxy-Connection", "Keep-Alive", "TE",
/// "Transfer-Encoding" and "Upgrade". RFC 9114 §4.2 makes a message that carries any of them
/// malformed, except TE in a request. Each user says which of them it judges: the client half all
/// six in a response ([`super::response::build_response`]), the server's request decoder
/// `connection` and the value of `te` ([`super::request`]), and `crate::tunnel` the other four in a
/// request.
pub(crate) const CONNECTION_SPECIFIC_FIELDS: [&str; 6] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "transfer-encoding",
    "upgrade",
];

/// Whether `byte` is an RFC 9110 §5.6.2 `tchar`.
///
/// Every VCHAR except the delimiters: DQUOTE and `(),/:;<=>?@[\]{}`.
const fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Whether `bytes` is a non-empty lowercase RFC 9110 §5.6.2 `token` (RFC 9114 §4.2).
const fn is_lowercase_token(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if !is_tchar(bytes[i]) || bytes[i].is_ascii_uppercase() {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether every octet of `value` may appear in a field value.
///
/// The set [`FieldValue::parse`] documents, and the one place it is decided.
const fn is_field_value(value: &[u8]) -> bool {
    let mut i = 0;
    while i < value.len() {
        if !matches!(value[i], 0x21..=0x7e | 0x80..=0xff | b' ' | b'\t') {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves with zero heap allocation and zero dynamic slice equality over arbitrary 4-byte
    /// inputs (`len <= 4`) that `Status::parse` accepts iff `len == 3` with ASCII digits in
    /// `100..=999` and round-trips through `as_str`, `field_name` matches `is_lowercase_token` and
    /// rejects empty slices, uppercase ASCII, control bytes `<= 0x20`, `0x7f`, and non-ASCII
    /// `>= 0x80`, and `is_field_value` rejects `NUL`, `CR`, `LF`, non-HTAB control bytes `< 0x20`,
    /// and `DEL` (D169).
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_h3_status_token_and_field_value_syntax() {
        let case: u8 = kani::any();
        let raw: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 4);
        let slice = &raw[..len];

        match case & 1 {
            0 => {
                let valid = len == 3
                    && (b'1'..=b'9').contains(&raw[0])
                    && raw[1].is_ascii_digit()
                    && raw[2].is_ascii_digit();
                match Status::parse(slice) {
                    Some(status) => {
                        assert!(valid);
                        let bytes = status.as_str().as_bytes();
                        assert_eq!(bytes.len(), 3);
                        assert_eq!(bytes[0], raw[0]);
                        assert_eq!(bytes[1], raw[1]);
                        assert_eq!(bytes[2], raw[2]);
                        let code = u16::from(bytes[0] - b'0') * 100
                            + u16::from(bytes[1] - b'0') * 10
                            + u16::from(bytes[2] - b'0');
                        assert!((100..=999).contains(&code));
                        assert_eq!(status.is_informational(), raw[0] == b'1');
                        assert_eq!(status.is_successful(), raw[0] == b'2');
                    }
                    None => assert!(!valid),
                }
            }
            _ => {
                let parsed = field_name(slice);
                assert_eq!(parsed.is_some(), is_lowercase_token(slice));
                let fv = is_field_value(slice);
                if len == 0 {
                    assert!(parsed.is_none());
                    assert!(fv);
                } else {
                    let idx: usize = kani::any();
                    kani::assume(idx < len);
                    let b = raw[idx];
                    if parsed.is_some() {
                        assert!(is_tchar(b));
                        assert!(!b.is_ascii_uppercase());
                        assert!(b > 0x20 && b < 0x7f);
                    }
                    if b.is_ascii_uppercase() || b <= 0x20 || b >= 0x7f {
                        assert!(parsed.is_none());
                    }
                    let bad_fv = b == 0x00
                        || b == b'\r'
                        || b == b'\n'
                        || (b < 0x20 && b != b'\t')
                        || b == 0x7f;
                    if fv {
                        assert!(!bad_fv);
                    }
                    if bad_fv {
                        assert!(!fv);
                    }
                }
            }
        }
    }
}
