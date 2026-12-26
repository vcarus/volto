//! The SETTINGS frame's payload (RFC 9114 §7.2.4): the identifiers this module knows, the payloads
//! the server and the client send, and the parser of the peer's.

use std::collections::HashSet;

use bytes::BytesMut;

use crate::varint::{peek_two, put_varint};

use super::MAX_FIELD_SECTION_SIZE;
use super::error::{Code, Violation};
use super::handle::Role;

/// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (RFC 9204 §5).
pub const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §7.2.4.1).
pub const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
/// `SETTINGS_QPACK_BLOCKED_STREAMS` (RFC 9204 §5).
pub const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220 §3).
pub const SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
/// `SETTINGS_H3_DATAGRAM` (RFC 9297 §2.1.1).
pub const SETTING_H3_DATAGRAM: u64 = 0x33;
/// Our own setting, registered nowhere: with the value 1 it says that this end takes forward error
/// correction between `bauta` and the server (D139, D150). The server sends it only with
/// `[server] fec = true`, and `bauta` only with `fec = true` in its file. It is not of the reserved
/// form 0x1f * N + 0x21, so a peer that greases does not send it by chance. A peer that does not
/// know it ignores it, under RFC 9114 §7.2.4's rule quoted in `parse_settings`.
pub const SETTING_VOLTO_FEC: u64 = 0x208b_74dd;
/// Our own setting, registered nowhere: with the value 1 it says that this end negotiates
/// connection-level session authentication and RFC 9114 §4.4 response order between `bauta` and the
/// server (D139). The server sends it only with `[server] session_auth = true`, and `bauta` always
/// sends it. It is not of the reserved form 0x1f * N + 0x21, so a peer that greases does not send
/// it by chance. A peer that does not know it ignores it, under RFC 9114 §7.2.4's rule quoted in
/// `parse_settings`.
pub const SETTING_VOLTO_SESSION: u64 = 0x27c4_91e3;

/// Private volto extensions offered in this endpoint's HTTP/3 SETTINGS frame (D139).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extensions {
    /// Offer forward error correction ([`SETTING_VOLTO_FEC`] `= 1`, D150).
    pub fec: bool,
    /// Offer connection-level session authentication and RFC 9114 §4.4 response order
    /// ([`SETTING_VOLTO_SESSION`] `= 1`, D139).
    pub session: bool,
}

/// Setting identifiers refused as reserved: 0x02 to 0x05, the identifiers HTTP/2 defined that have
/// no HTTP/3 counterpart, which the MUST quoted where they are refused covers.
///
/// RFC 9114 §11.2.2 also lists 0x00 as Reserved, but HTTP/2 never defined it, so that MUST does not
/// reach it. It is left to §7.2.4's rule for an identifier this endpoint does not understand, and
/// ignored.
const RESERVED_HTTP2_SETTINGS: [u64; 4] = [0x02, 0x03, 0x04, 0x05];

/// The peer's SETTINGS, reduced to what this server acts on.
///
/// Only one setting changes any behaviour here: RFC 9297 §2.1.1 forbids sending HTTP Datagrams
/// until the peer has advertised support for them, and a CONNECT-UDP session falls back to capsules
/// on the request stream until it has. Everything else is validated as the RFC requires and then
/// dropped, because keeping a value nothing reads is how a setting silently stops being honoured.
///
/// One of the dropped values carries a SHOULD this server knowingly does not honour:
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-4.2.2
//# An implementation that has received this parameter SHOULD NOT send an
//# HTTP message header that exceeds the indicated size, as the peer will
//# likely refuse to process it.
///
/// A peer's `SETTINGS_MAX_FIELD_SECTION_SIZE` is parsed, so that a malformed or duplicated one is
/// still caught, and then dropped. Every response this server sends is a status line and at most
/// two short fields, some 200 bytes by §4.2.2's own accounting. Honouring the SHOULD would mean
/// carrying the value through the connection, the request and the response writer, and it would
/// only affect a peer advertising a limit small enough to refuse a bare `407`. Such a peer cannot
/// use this proxy anyway. Trimming fields to fit would also mean dropping either a `Proxy-Status`
/// explanation or a `Proxy-Authenticate` challenge, and neither is better sent truncated than in
/// full.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Settings {
    /// `SETTINGS_H3_DATAGRAM = 1`.
    pub datagrams: bool,
    /// The value of `SETTINGS_ENABLE_CONNECT_PROTOCOL` as it arrived, or 0 when the setting was
    /// absent.
    ///
    /// Kept as the raw value because the two halves judge it differently. A server ignores it, and
    /// `parse_settings` logs it when it is neither 0 nor 1. A client refuses such a value, in the
    /// reader of the control stream (`super::control`).
    pub(crate) connect_protocol: u64,
    /// [`SETTING_VOLTO_FEC`] `= 1`. Any other value reads as absent: the setting is ours, and a
    /// value we never defined asks for nothing.
    pub(crate) fec: bool,
    /// [`SETTING_VOLTO_SESSION`] `= 1`. Any other value reads as absent: the setting is ours, and a
    /// value we never defined asks for nothing.
    pub(crate) session: bool,
}

/// Inline duplicate-identifier tracker for [`parse_settings`] that stays on the stack for ordinary
/// SETTINGS frames and promotes to a [`HashSet`] past [`SEEN_INLINE_CAP`] distinct identifiers so
/// 64 KiB frames stay O(n) worst-case.
const SEEN_INLINE_CAP: usize = 16;

/// Checks and inserts `id` into an inline `[u64; SEEN_INLINE_CAP]` buffer, returning `Some(false)`
/// on duplicate, `Some(true)` on inline insertion, and `None` when full so [`Seen`] spills to
/// `HashSet`. Kept separate from [`Seen::Overflow`] so Kani proofs over the common inline path
/// never pull `std::collections::HashSet` (`RandomState` thread-local keys) into CBMC reachability
/// (D169).
fn insert_inline(ids: &mut [u64; SEEN_INLINE_CAP], len: &mut usize, id: u64) -> Option<bool> {
    if ids[..*len].contains(&id) {
        return Some(false);
    }
    if *len < SEEN_INLINE_CAP {
        ids[*len] = id;
        *len += 1;
        return Some(true);
    }
    None
}

/// Stack-only wrapper over [`insert_inline`] exposed to Kani through `h3api` (D78, D169).
#[cfg(kani)]
pub(crate) struct InlineSeen {
    ids: [u64; SEEN_INLINE_CAP],
    len: usize,
}

#[cfg(kani)]
impl InlineSeen {
    /// Starts empty with zero identifiers recorded.
    pub(crate) const fn new() -> Self {
        Self {
            ids: [0; SEEN_INLINE_CAP],
            len: 0,
        }
    }

    /// Delegates directly to [`insert_inline`] without referencing `HashSet`.
    pub(crate) fn try_insert(&mut self, id: u64) -> Option<bool> {
        insert_inline(&mut self.ids, &mut self.len, id)
    }
}

/// Duplicate-identifier set used by [`parse_settings`].
enum Seen {
    Inline {
        ids: [u64; SEEN_INLINE_CAP],
        len: usize,
    },
    Overflow(HashSet<u64>),
}

impl Seen {
    /// Starts inline with no identifiers recorded.
    fn new() -> Self {
        Self::Inline {
            ids: [0; SEEN_INLINE_CAP],
            len: 0,
        }
    }

    /// Records `id` and returns `false` if it was already present.
    fn insert(&mut self, id: u64) -> bool {
        match self {
            Self::Inline { ids, len } => {
                if let Some(added) = insert_inline(ids, len, id) {
                    return added;
                }
                let mut set = HashSet::with_capacity(SEEN_INLINE_CAP * 2);
                set.extend(ids.iter().copied());
                set.insert(id);
                *self = Self::Overflow(set);
                true
            }
            Self::Overflow(set) => set.insert(id),
        }
    }
}

/// Parses a SETTINGS payload (RFC 9114 §7.2.4) that an endpoint of `role` received.
///
/// At a server, RFC 9220 §3 gives `SETTINGS_ENABLE_CONNECT_PROTOCOL` the semantics it has in
/// HTTP/2, where RFC 8441 §3 constrains the value ("The value of the parameter MUST be 0 or 1") but
/// says of the direction a server receives it in:
///
//= https://www.rfc-editor.org/rfc/rfc8441#section-3
//# Receipt of this parameter by a server does not have any impact.
///
/// So the setting has no meaning at a server, whatever its value. Nothing in RFC 9114 §7.2.4 makes
/// a malformed *value* of an otherwise ignored setting a connection error, and closing on one would
/// drop tunnels over a field the server does not read. It is logged and ignored.
pub(super) fn parse_settings(role: Role, mut payload: &[u8]) -> Result<Settings, Violation> {
    let mut settings = Settings::default();

    // Stack-backed up to `SEEN_INLINE_CAP` distinct identifiers so ordinary handshakes allocate
    // nothing, promoting to `HashSet` past that so a 64 KiB frame (up to ~16k distinct identifiers
    // under `MAX_BUFFERED_FRAME`) stays O(n) worst-case. A SETTINGS frame on a request stream is
    // refused in `begin` from its header and never reaches this parser.
    let mut seen = Seen::new();

    while !payload.is_empty() {
        let (identifier, value, used) = peek_two(payload).ok_or_else(truncated_settings)?;
        payload = &payload[used..];

        if RESERVED_HTTP2_SETTINGS.contains(&identifier) {
            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.1
            //# These reserved settings MUST NOT be sent, and their receipt MUST
            //# be treated as a connection error of type H3_SETTINGS_ERROR.
            return Err(settings_error(format!(
                "setting {identifier:#x} is reserved for HTTP/2"
            )));
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4
        //# The same setting identifier MUST NOT occur more than once in the
        //# SETTINGS frame.
        if !seen.insert(identifier) {
            return Err(settings_error(format!(
                "setting {identifier:#x} occurs more than once"
            )));
        }

        match identifier {
            //= https://www.rfc-editor.org/rfc/rfc9297#section-2.1.1
            //# If the SETTINGS_H3_DATAGRAM setting is received with a value
            //# that is neither 0 nor 1, the receiver MUST terminate the
            //# connection with error H3_SETTINGS_ERROR.
            SETTING_H3_DATAGRAM => settings.datagrams = boolean(identifier, value)?,

            // Recorded as it arrived, for the client half, which refuses a value other than 0 or 1
            // (`super::control`). At a server a value other than 0 or 1 is logged and ignored; the
            // doc above says why.
            SETTING_ENABLE_CONNECT_PROTOCOL => {
                if role == Role::Server && value > 1 {
                    tracing::debug!(
                        value,
                        "ignoring SETTINGS_ENABLE_CONNECT_PROTOCOL with a value other \
                         than 0 or 1, which has no meaning at a server"
                    );
                }
                settings.connect_protocol = value;
            }

            SETTING_VOLTO_FEC => settings.fec = value == 1,
            SETTING_VOLTO_SESSION => settings.session = value == 1,

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4
            //# An implementation MUST ignore any parameter with an identifier it
            //# does not understand.
            //
            // Everything else is ignored: an unknown identifier, a reserved one of the form 0x1f *
            // N + 0x21 (§7.2.4.1), and 0x00.
            _ => {}
        }
    }

    Ok(settings)
}

/// Reads a setting whose value the RFC restricts to 0 or 1.
fn boolean(identifier: u64, value: u64) -> Result<bool, Violation> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(settings_error(format!(
            "setting {identifier:#x} must be 0 or 1, not {other}"
        ))),
    }
}

/// A SETTINGS payload that ends in the middle of a pair.
///
/// H3_FRAME_ERROR rather than H3_SETTINGS_ERROR: this is a frame whose payload does not hold the
/// fields its length promised, which §7.1 answers for every frame type alike, before any of
/// §7.2.4's rules about *which* settings are allowed can apply.
fn truncated_settings() -> Violation {
    //= https://www.rfc-editor.org/rfc/rfc9114#section-7.1
    //# A frame payload that contains additional bytes after the identified
    //# fields or a frame payload that terminates before the end of the
    //# identified fields MUST be treated as a connection error of type
    //# H3_FRAME_ERROR.
    Violation::connection(Code::H3_FRAME_ERROR, "the SETTINGS payload ends mid-pair")
}

/// A SETTINGS payload whose identifiers or values break RFC 9114 §7.2.4's rules, as opposed to its
/// layout.
fn settings_error(detail: impl Into<std::borrow::Cow<'static, str>>) -> Violation {
    Violation::connection(Code::H3_SETTINGS_ERROR, detail)
}

/// The SETTINGS frame an endpoint of `role` sends, payload only.
///
/// Surge validates `SETTINGS_ENABLE_CONNECT_PROTOCOL` and `SETTINGS_H3_DATAGRAM` and disconnects
/// without them. The two QPACK settings are sent as zeroes on purpose: [`super::qpack`] says why
/// they make a static-table-only decoder correct.
///
/// # The client's settings
///
/// The client half sends the same settings less `SETTINGS_ENABLE_CONNECT_PROTOCOL`. Each of the
/// others is sent for a reason that holds at a client too:
///
/// * The two QPACK settings are zero, which is their default:
///
//= https://www.rfc-editor.org/rfc/rfc9204#section-5
//# SETTINGS_QPACK_MAX_TABLE_CAPACITY (0x01):  The default value is zero.
///
///   and the same section gives `SETTINGS_QPACK_BLOCKED_STREAMS` a default of zero as well. So
///   sending them changes nothing on the wire's meaning. They are sent so that the client's frame
///   states the zero table its decoder relies on ([`super::qpack`]), as the server's does.
/// * `SETTINGS_MAX_FIELD_SECTION_SIZE` is what the client enforces on every response field section,
///   the same [`MAX_FIELD_SECTION_SIZE`] the server enforces on requests. RFC 9114 §4.2.2 is how a
///   peer learns of it:
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-4.2.2
//# If an implementation wishes to advise its peer of this limit, it can
//# be conveyed as a number of bytes in the
//# SETTINGS_MAX_FIELD_SECTION_SIZE parameter.
///
/// * `SETTINGS_H3_DATAGRAM = 1`, because the client half routes inbound HTTP Datagrams through the
///   same router as the server, and because:
///
//= https://www.rfc-editor.org/rfc/rfc9297#section-2.1.1
//# It is RECOMMENDED that implementations that support receiving HTTP/3
//# Datagrams always send the SETTINGS_H3_DATAGRAM setting with a value
//# of 1, even if the application does not intend to use HTTP/3
//# Datagrams.
///
/// * The reserved identifier `GREASE` stays, for the reason given on it.
///
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL` is left out. RFC 9220 §3 describes it as "a new HTTP/2
/// setting sent by a server to allow the client to use Extended CONNECT", and RFC 8441 §3 says what
/// it means at the other end:
///
//= https://www.rfc-editor.org/rfc/rfc8441#section-3
//# Receipt of this parameter by a server does not have any impact.
///
/// With `extensions.fec`, [`SETTING_VOLTO_FEC`] `= 1` follows the rest; with `extensions.session`,
/// [`SETTING_VOLTO_SESSION`] `= 1` follows after that, so the payload without them is the same
/// bytes in the same order.
///
/// Not public: [`super::handle`] is the one caller.
pub(super) fn settings_payload(role: Role, extensions: Extensions) -> BytesMut {
    /// One reserved identifier of the form 0x1f * N + 0x21, which RFC 9114 §7.2.4.1 says endpoints
    /// SHOULD send so that peers keep exercising the rule that unknown identifiers are ignored.
    ///
    /// N is arbitrary.
    const GREASE: u64 = 0x1f * 8 + 0x21;

    // 16 bytes for the server's standard settings plus 5 bytes each for `SETTING_VOLTO_FEC` and
    // `SETTING_VOLTO_SESSION`, so no role or extension combination reallocates.
    let mut payload = BytesMut::with_capacity(26);
    for (identifier, value) in [
        (SETTING_QPACK_MAX_TABLE_CAPACITY, 0),
        (SETTING_QPACK_BLOCKED_STREAMS, 0),
        (SETTING_MAX_FIELD_SECTION_SIZE, MAX_FIELD_SECTION_SIZE),
        (SETTING_ENABLE_CONNECT_PROTOCOL, 1),
        (SETTING_H3_DATAGRAM, 1),
        (GREASE, 0),
    ] {
        if identifier == SETTING_ENABLE_CONNECT_PROTOCOL && role == Role::Client {
            continue;
        }
        put_varint(&mut payload, identifier);
        put_varint(&mut payload, value);
    }
    if extensions.fec {
        put_varint(&mut payload, SETTING_VOLTO_FEC);
        put_varint(&mut payload, 1);
    }
    if extensions.session {
        put_varint(&mut payload, SETTING_VOLTO_SESSION);
        put_varint(&mut payload, 1);
    }
    payload
}

#[cfg(test)]
mod tests;
