//! The TLS bytes this server reads for itself: a ClientHello and the `encrypted_client_hello`
//! extension in it.
//!
//! libssl parses every ClientHello it is handed, and it is the parser that decides a handshake.
//! Three places read the same bytes first, without libssl: the socket gate ([`crate::gate`]), which
//! judges a first flight before quinn has seen it; the TLS provider (`tls::awslc`), which reads the
//! outer ClientHello for one debug line; and the tests, which find and alter extensions in
//! ClientHellos a real client wrote. They share this one module, so that a field read one way in
//! the gate cannot be read another way in the provider. The ECHConfig reader in `tls::awslc` uses
//! `Reader` from here as well.
//!
//! Every function takes a borrowed slice and answers with an `Option` or an enum, and every read is
//! bounds-checked: all of these bytes are chosen by a peer that has not authenticated. Nothing here
//! allocates, except the test helper `extensions`, which builds its list in a `Vec`.

#![forbid(unsafe_code)]

use std::ops::Range;

/// The TLS `client_hello` handshake message type (RFC 8446 §4).
pub(crate) const CLIENT_HELLO: u8 = 1;

/// The most Initial-level CRYPTO bytes libssl takes, so the longest ClientHello it reads.
///
/// libssl's own limit for that level (`SSL_quic_max_handshake_flight_len`, 16384 at
/// `ssl_encryption_initial`): `SSL_provide_quic_data` refuses a flight that would grow past it, so
/// nothing past it can be a ClientHello libssl reads. The gate's hold reassembles no more than
/// this, and the TLS provider keeps no more than this for reading the outer ClientHello.
pub(crate) const MAX_INITIAL_FLIGHT: usize = 16 * 1024;

/// The `server_name` extension type. RFC 6066 §1.1: "server_name(0)".
pub(crate) const EXT_SERVER_NAME: u16 = 0;

/// The `encrypted_client_hello` extension type. RFC 9849 §5: "encrypted_client_hello(0xfe0d),
/// (65535)".
pub(crate) const EXT_ECH: u16 = 0xfe0d;

/// The `host_name` NameType of a `server_name` entry (RFC 6066 §3).
const HOST_NAME: u8 = 0;

/// The outer variant of `ECHClientHelloType`. RFC 9849 §5: "enum { outer(0), inner(1) }
/// ECHClientHelloType;".
const ECH_OUTER: u8 = 0;

/// A cursor over bytes that never panics and never wraps.
///
/// TLS structures are length-prefixed all the way down and every one of those lengths is
/// peer-chosen, so each read is an `Option` and a `None` propagates. [`Reader::position`] says how
/// far into the original slice the cursor is, which is how `walk_extensions` reports where each
/// extension's data lies.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// A cursor at the start of `bytes`.
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// How many bytes have been read.
    pub(crate) fn position(&self) -> usize {
        self.at
    }

    /// Whether every byte has been read.
    pub(crate) fn is_empty(&self) -> bool {
        self.at >= self.bytes.len()
    }

    /// The next `count` bytes.
    pub(crate) fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let bytes = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(bytes)
    }

    /// One byte.
    pub(crate) fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    /// A big-endian 16-bit integer.
    pub(crate) fn u16(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// A big-endian 24-bit integer, the length of a handshake message.
    pub(crate) fn u24(&mut self) -> Option<usize> {
        let bytes = self.take(3)?;
        Some((usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]))
    }

    /// A vector with a one-byte length prefix.
    pub(crate) fn vec8(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(self.u8()?);
        self.take(length)
    }

    /// A vector with a two-byte length prefix.
    pub(crate) fn vec16(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(self.u16()?);
        self.take(length)
    }
}

/// How far a run of handshake bytes is from being a ClientHello.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Message<'a> {
    /// Not enough bytes yet to say, or a ClientHello whose declared length has not all arrived.
    Incomplete,
    /// The first handshake message is something other than a ClientHello.
    NotAClientHello,
    /// A whole ClientHello: its body, without the four-byte handshake header.
    ClientHello(&'a [u8]),
}

/// Reads the first handshake message out of the start of a CRYPTO stream.
///
/// Only the declared length decides whether the message is whole, so a cut anywhere before its last
/// byte is [`Message::Incomplete`], whichever field it lands in. Bytes after the message are not
/// looked at.
pub(crate) fn client_hello(handshake: &[u8]) -> Message<'_> {
    let mut reader = Reader::new(handshake);
    let Some(kind) = reader.u8() else {
        return Message::Incomplete;
    };
    if kind != CLIENT_HELLO {
        return Message::NotAClientHello;
    }
    let Some(length) = reader.u24() else {
        return Message::Incomplete;
    };
    match reader.take(length) {
        Some(body) => Message::ClientHello(body),
        None => Message::Incomplete,
    }
}

/// The ClientHello body if `handshake` starts with a whole ClientHello.
pub fn client_hello_body(handshake: &[u8]) -> Option<&[u8]> {
    match client_hello(handshake) {
        Message::ClientHello(body) => Some(body),
        Message::Incomplete | Message::NotAClientHello => None,
    }
}

/// What a first flight's CRYPTO bytes said about the name being asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum FirstFlight<'a> {
    /// The ClientHello is not all here yet.
    Truncated,
    /// The first handshake message is something other than a ClientHello.
    NotAClientHello,
    /// A whole ClientHello with no `server_name` extension.
    Anonymous,
    /// The host name it asked for, as it arrived, borrowed out of the CRYPTO bytes it was read
    /// from.
    Named(&'a [u8]),
}

/// Reads the `server_name` a first flight asks for.
///
/// The one judgement that has to be made carefully is between "no name" and "not all here": a
/// ClientHello may be spread over several Initial packets, and refusing one because its extensions
/// had not arrived would turn a large first flight into an unreachable server. So every read that
/// runs off the end of the message *length* is [`FirstFlight::Truncated`], and only a message whose
/// declared length is entirely present can be [`FirstFlight::Anonymous`]. A whole message that does
/// not parse names nobody.
pub fn first_flight(crypto: &[u8]) -> FirstFlight<'_> {
    match client_hello(crypto) {
        Message::Incomplete => FirstFlight::Truncated,
        Message::NotAClientHello => FirstFlight::NotAClientHello,
        Message::ClientHello(body) => match server_name(body) {
            Some(name) => FirstFlight::Named(name),
            None => FirstFlight::Anonymous,
        },
    }
}

/// The extension block of a ClientHello body, with the position in `body` at which it starts.
///
/// The fields ahead of it are skipped by their own length prefixes, which is the layout of RFC 8446
/// §4.1.2: `legacy_version`, `random`, `legacy_session_id`, `cipher_suites`,
/// `legacy_compression_methods`, then `extensions`. A ClientHello that ends before the block has
/// none, and is `None` here.
fn extension_block(body: &[u8]) -> Option<(usize, &[u8])> {
    let mut reader = Reader::new(body);
    reader.take(2)?; // legacy_version
    reader.take(32)?; // random
    reader.vec8()?; // legacy_session_id
    reader.vec16()?; // cipher_suites
    reader.vec8()?; // legacy_compression_methods
    let length = usize::from(reader.u16()?);
    let start = reader.position();
    Some((start, reader.take(length)?))
}

/// The data of the first extension of `kind` in a ClientHello body.
///
/// The block is walked from the front and the walk stops at the first match, so an extension is
/// found even when what follows it in the block is malformed. That is how libssl looks one up too
/// (`ssl_client_hello_get_extension`), once it has checked the whole message.
fn find_extension(body: &[u8], kind: u16) -> Option<&[u8]> {
    let (_, block) = extension_block(body)?;
    let mut reader = Reader::new(block);
    while !reader.is_empty() {
        let found = reader.u16()?;
        let data = reader.vec16()?;
        if found == kind {
            return Some(data);
        }
    }
    None
}

/// Every extension in a ClientHello body: its type and the byte range of its data within `body`,
/// under the framing rule of [`walk_extensions`]. For the tests, which find and alter extensions in
/// ClientHellos a real client wrote.
#[cfg(test)]
pub(crate) fn extensions(body: &[u8]) -> Option<Vec<(u16, Range<usize>)>> {
    let mut out = Vec::new();
    walk_extensions(body, |kind, range| out.push((kind, range)))?;
    Some(out)
}

/// Calls `visit` with the type and data range of every extension in `body`, in order. The one walk
/// [`ech`] and the tests make, so the two cannot judge the framing differently.
///
/// Stricter than the lookup [`server_name`] makes: the block has to end exactly where the body does
/// and every extension in it has to parse, which is what libssl requires of a ClientHello before it
/// reads any extension (`ssl_parse_client_hello_with_trailing_data` and the `CBS_len(&cbs) != 0`
/// test after it).
///
/// `None` is a block that is absent or whose framing does not parse. That is not the same set as
/// the ClientHellos libssl refuses, in either direction. libssl reads a ClientHello that ends after
/// `legacy_compression_methods` as one without extensions, and this returns `None` for it. libssl
/// refuses a ClientHello that repeats an extension type (`tls1_check_duplicate_extensions`), and
/// this visits both entries. Neither ClientHello can complete a QUIC handshake: the first carries
/// no `supported_versions` and no transport parameters, and libssl refuses the second.
fn walk_extensions(body: &[u8], mut visit: impl FnMut(u16, Range<usize>)) -> Option<()> {
    let (start, block) = extension_block(body)?;
    if start.checked_add(block.len())? != body.len() {
        return None;
    }
    let mut reader = Reader::new(block);
    while !reader.is_empty() {
        let kind = reader.u16()?;
        let length = usize::from(reader.u16()?);
        let at = start.checked_add(reader.position())?;
        reader.take(length)?;
        visit(kind, at..at.checked_add(length)?);
    }
    Some(())
}

/// The `host_name` of a ClientHello body's `server_name` extension, as sent.
///
/// The first `host_name` entry, since RFC 6066 §3 allows one: "The ServerNameList MUST NOT contain
/// more than one name of the same name_type." Entries of other types ahead of it are skipped by
/// their own length.
pub fn server_name(body: &[u8]) -> Option<&[u8]> {
    let extension = find_extension(body, EXT_SERVER_NAME)?;
    let mut reader = Reader::new(extension);
    let list = reader.vec16()?;

    let mut reader = Reader::new(list);
    while !reader.is_empty() {
        let kind = reader.u8()?;
        let name = reader.vec16()?;
        if kind == HOST_NAME {
            return Some(name);
        }
    }
    None
}

/// The fields of an outer `encrypted_client_hello` extension, as RFC 9849 §5 lays them out:
///
/// ```text
/// struct {
///    ECHClientHelloType type;
///    select (ECHClientHello.type) {
///        case outer:
///            HpkeSymmetricCipherSuite cipher_suite;
///            uint8 config_id;
///            opaque enc<0..2^16-1>;
///            opaque payload<1..2^16-1>;
///        case inner:
///            Empty;
///    };
/// } ECHClientHello;
/// ```
///
/// `enc` and `payload` are ranges into the ClientHello body the extension was read from, because
/// the HPKE associated data is that body with the payload zeroed in place (RFC 9849 §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchOuter {
    /// The HPKE KDF of `cipher_suite`.
    pub(crate) kdf: u16,
    /// The HPKE AEAD of `cipher_suite`.
    pub(crate) aead: u16,
    /// The config_id the client chose.
    pub(crate) config_id: u8,
    /// Where the HPKE encapsulated key lies in the body.
    pub(crate) enc: Range<usize>,
    /// Where the encrypted inner ClientHello lies in the body.
    pub payload: Range<usize>,
}

/// What a ClientHello says about ECH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ech {
    /// No `encrypted_client_hello` extension.
    Absent,
    /// An outer extension that parses.
    Outer(EchOuter),
    /// An `encrypted_client_hello` extension that is not a well-formed outer one: the inner
    /// variant, an unknown type, or fields that do not fit.
    Malformed,
}

/// What `body`'s `encrypted_client_hello` extension is, or `None` when the ClientHello's extension
/// block is absent or its framing does not parse (`walk_extensions`).
///
/// libssl ignores an extension of the inner type in a ClientHello it reads as the outer one and
/// alerts on an outer one it cannot parse (`decrypt_ech` in `handshake_server.cc`); both are
/// [`Ech::Malformed`] here, because neither is an extension a key can open.
pub fn ech(body: &[u8]) -> Option<Ech> {
    let mut first = None;
    walk_extensions(body, |kind, range| {
        if kind == EXT_ECH && first.is_none() {
            first = Some(range);
        }
    })?;
    let Some(range) = first else {
        return Some(Ech::Absent);
    };
    Some(ech_fields(body, range).map_or(Ech::Malformed, Ech::Outer))
}

/// The outer ECH extension of a ClientHello body, if it carries one that parses.
pub fn ech_outer(body: &[u8]) -> Option<EchOuter> {
    match ech(body)? {
        Ech::Outer(outer) => Some(outer),
        Ech::Absent | Ech::Malformed => None,
    }
}

/// Reads the outer variant out of the extension data at `range` of `body`.
fn ech_fields(body: &[u8], range: Range<usize>) -> Option<EchOuter> {
    let data = body.get(range.clone())?;
    let mut reader = Reader::new(data);
    if reader.u8()? != ECH_OUTER {
        return None;
    }
    let kdf = reader.u16()?;
    let aead = reader.u16()?;
    let config_id = reader.u8()?;
    let enc_length = usize::from(reader.u16()?);
    let enc_at = range.start.checked_add(reader.position())?;
    reader.take(enc_length)?;
    let payload_length = usize::from(reader.u16()?);
    let payload_at = range.start.checked_add(reader.position())?;
    reader.take(payload_length)?;
    // RFC 9849 §5 gives the payload a floor of one byte, and nothing may follow it: libssl refuses
    // the extension otherwise (`CBS_len(&body) != 0`).
    if payload_length == 0 || !reader.is_empty() {
        return None;
    }
    Some(EchOuter {
        kdf,
        aead,
        config_id,
        enc: enc_at..enc_at.checked_add(enc_length)?,
        payload: payload_at..payload_at.checked_add(payload_length)?,
    })
}

#[cfg(test)]
mod tests;
