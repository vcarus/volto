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

    // A set rather than a list: the payload is bounded only by `MAX_BUFFERED_FRAME`, and 64 KiB
    // holds some sixteen thousand distinct identifiers. A quadratic scan over them is work an
    // unauthenticated peer could ask for on its control stream. A SETTINGS frame on a request
    // stream is refused in `begin` from its header and never reaches this parser.
    let mut seen = HashSet::new();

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

    let mut payload = BytesMut::new();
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
mod tests {
    use super::*;

    fn settings(pairs: &[(u64, u64)]) -> Vec<u8> {
        let mut payload = BytesMut::new();
        for (identifier, value) in pairs {
            put_varint(&mut payload, *identifier);
            put_varint(&mut payload, *value);
        }
        payload.to_vec()
    }

    #[test]
    fn the_advertised_settings_are_the_ones_surge_checks_for() {
        let payload = settings_payload(Role::Server, Extensions::default());
        let mut rest = &payload[..];
        let mut found = std::collections::HashMap::new();

        while !rest.is_empty() {
            let (identifier, value, used) = peek_two(rest).expect("a whole pair");
            rest = &rest[used..];
            assert!(found.insert(identifier, value).is_none(), "duplicate");
        }

        assert_eq!(found.get(&SETTING_ENABLE_CONNECT_PROTOCOL), Some(&1));
        assert_eq!(found.get(&SETTING_H3_DATAGRAM), Some(&1));
        assert_eq!(
            found.get(&SETTING_MAX_FIELD_SECTION_SIZE),
            Some(&MAX_FIELD_SECTION_SIZE)
        );
        assert_eq!(found.get(&SETTING_QPACK_MAX_TABLE_CAPACITY), Some(&0));
        assert_eq!(found.get(&SETTING_QPACK_BLOCKED_STREAMS), Some(&0));
    }

    /// What this server sends must survive its own parser, reserved-identifier and duplicate rules
    /// included.
    #[test]
    fn our_own_settings_parse() {
        for fec in [false, true] {
            for session in [false, true] {
                let extensions = Extensions { fec, session };
                let parsed =
                    parse_settings(Role::Server, &settings_payload(Role::Server, extensions))
                        .expect("parses");
                assert!(parsed.datagrams);
                assert_eq!(parsed.fec, fec);
                assert_eq!(parsed.session, session);
            }
        }
    }

    /// Each role's payload, byte for byte. Private settings are appended in order (`fec`, then
    /// `session`), and the bytes before them are those without either.
    #[test]
    fn each_payload_is_these_bytes() {
        const SERVER: &[u8] = &[
            0x01, 0x00, 0x07, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00, 0x08, 0x01, 0x33, 0x01, 0x41,
            0x19, 0x00,
        ];
        const CLIENT: &[u8] = &[
            0x01, 0x00, 0x07, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00, 0x33, 0x01, 0x41, 0x19, 0x00,
        ];
        const FEC: &[u8] = &[0xa0, 0x8b, 0x74, 0xdd, 0x01];
        const SESSION: &[u8] = &[0xa7, 0xc4, 0x91, 0xe3, 0x01];
        for (role, bytes) in [(Role::Server, SERVER), (Role::Client, CLIENT)] {
            assert_eq!(
                &settings_payload(role, Extensions::default())[..],
                bytes,
                "{role:?}"
            );
            assert_eq!(
                &settings_payload(
                    role,
                    Extensions {
                        fec: true,
                        session: false,
                    }
                )[..],
                [bytes, FEC].concat(),
                "{role:?}"
            );
            assert_eq!(
                &settings_payload(
                    role,
                    Extensions {
                        fec: false,
                        session: true,
                    }
                )[..],
                [bytes, SESSION].concat(),
                "{role:?}"
            );
            assert_eq!(
                &settings_payload(
                    role,
                    Extensions {
                        fec: true,
                        session: true,
                    }
                )[..],
                [bytes, FEC, SESSION].concat(),
                "{role:?}"
            );
        }
    }

    /// The private settings are read as 1 or as absent; a value other than 1 asks for nothing, and
    /// a repeat is refused as any repeated identifier is.
    #[test]
    fn the_fec_setting_is_one_or_absent() {
        for (value, fec) in [(0, false), (1, true), (2, false)] {
            for role in [Role::Server, Role::Client] {
                let parsed =
                    parse_settings(role, &settings(&[(SETTING_VOLTO_FEC, value)])).expect("parses");
                assert_eq!(parsed.fec, fec, "{role:?} {value}");
            }
        }
        assert!(!parse_settings(Role::Server, &[]).expect("parses").fec);
        let error = parse_settings(
            Role::Server,
            &settings(&[(SETTING_VOLTO_FEC, 1), (SETTING_VOLTO_FEC, 1)]),
        )
        .expect_err("refused");
        assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
    }

    /// `SETTING_VOLTO_SESSION` is read as 1 or as absent, and a repeat is refused with
    /// `H3_SETTINGS_ERROR`.
    #[test]
    fn the_session_setting_is_one_or_absent() {
        for (value, session) in [(0, false), (1, true), (2, false)] {
            for role in [Role::Server, Role::Client] {
                let parsed = parse_settings(role, &settings(&[(SETTING_VOLTO_SESSION, value)]))
                    .expect("parses");
                assert_eq!(parsed.session, session, "{role:?} {value}");
            }
        }
        assert!(!parse_settings(Role::Server, &[]).expect("parses").session);
        let error = parse_settings(
            Role::Server,
            &settings(&[(SETTING_VOLTO_SESSION, 1), (SETTING_VOLTO_SESSION, 1)]),
        )
        .expect_err("refused");
        assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
    }

    /// The private identifiers are not of the reserved form RFC 9114 §7.2.4.1 gives grease.
    #[test]
    fn the_fec_setting_is_not_grease() {
        assert_ne!((SETTING_VOLTO_FEC - 0x21) % 0x1f, 0);
        assert_ne!((SETTING_VOLTO_SESSION - 0x21) % 0x1f, 0);
    }

    #[test]
    fn a_peer_that_enables_datagrams_is_recognised() {
        assert!(
            parse_settings(Role::Server, &settings(&[(SETTING_H3_DATAGRAM, 1)]))
                .expect("parses")
                .datagrams
        );
        assert!(
            !parse_settings(Role::Server, &settings(&[(SETTING_H3_DATAGRAM, 0)]))
                .expect("parses")
                .datagrams
        );
        // Absent means absent: RFC 9297 §2.1.1 defaults it to off.
        assert!(!parse_settings(Role::Server, &[]).expect("parses").datagrams);
    }

    #[test]
    fn unknown_and_grease_settings_are_ignored() {
        let parsed = parse_settings(
            Role::Server,
            &settings(&[(0x1f * 3 + 0x21, 0), (0x4242, 99), (SETTING_H3_DATAGRAM, 1)]),
        )
        .expect("parses");
        assert!(parsed.datagrams);
    }

    /// RFC 9114 §11.2.2 lists 0x00 as Reserved, but HTTP/2 never defined it, so §7.2.4.1's MUST
    /// does not reach it and §7.2.4's MUST to ignore an identifier not understood does. The client
    /// half reads a server's SETTINGS with the same parser and ignores it too.
    #[test]
    fn setting_identifier_zero_is_ignored() {
        for role in [Role::Server, Role::Client] {
            let parsed = parse_settings(role, &settings(&[(0x00, 7), (SETTING_H3_DATAGRAM, 1)]))
                .unwrap_or_else(|error| panic!("{role:?}: {error}"));
            assert!(parsed.datagrams, "{role:?}");
        }
    }

    #[test]
    fn reserved_http2_setting_identifiers_are_refused() {
        for identifier in RESERVED_HTTP2_SETTINGS {
            let error =
                parse_settings(Role::Server, &settings(&[(identifier, 0)])).expect_err("refused");
            assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
            assert!(error.is_connection_error());
        }
    }

    #[test]
    fn a_repeated_setting_identifier_is_refused() {
        let error = parse_settings(
            Role::Server,
            &settings(&[(SETTING_H3_DATAGRAM, 1), (SETTING_H3_DATAGRAM, 1)]),
        )
        .expect_err("refused");
        assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
    }

    /// RFC 9297 §2.1.1 states the H3_DATAGRAM rule as a MUST on the receiver, so a value outside
    /// {0, 1} ends the connection.
    #[test]
    fn a_datagram_setting_with_another_value_is_refused() {
        let error = parse_settings(Role::Server, &settings(&[(SETTING_H3_DATAGRAM, 2)]))
            .expect_err("refused");
        assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
        assert!(error.is_connection_error());

        // A setting whose value this server does not constrain is untouched.
        assert!(
            parse_settings(
                Role::Server,
                &settings(&[(SETTING_MAX_FIELD_SECTION_SIZE, 1 << 40)])
            )
            .is_ok()
        );
    }

    /// RFC 8441 §3: "Receipt of this parameter by a server does not have any impact." A value it
    /// never defined is ignored with the rest of it, rather than costing the peer its tunnels.
    #[test]
    fn enable_connect_protocol_is_ignored_whatever_its_value_is() {
        for value in [0, 1, 2, crate::varint::VARINT_MAX] {
            let parsed = parse_settings(
                Role::Server,
                &settings(&[
                    (SETTING_ENABLE_CONNECT_PROTOCOL, value),
                    (SETTING_H3_DATAGRAM, 1),
                ]),
            )
            .unwrap_or_else(|error| panic!("value {value} must be ignored, got {error}"));
            assert!(parsed.datagrams, "the rest of the frame must still apply");
        }
    }

    /// A server logs a value other than 0 or 1 under this module's target as the parser reads it,
    /// so the line is written even when a later pair gets the frame refused. A client writes no
    /// such line.
    #[test]
    fn a_server_logs_an_enable_connect_protocol_outside_0_and_1_as_it_parses() {
        const LINE: &str = "ignoring SETTINGS_ENABLE_CONNECT_PROTOCOL";
        let payload = settings(&[
            (SETTING_ENABLE_CONNECT_PROTOCOL, 2),
            (SETTING_H3_DATAGRAM, 1),
            (SETTING_H3_DATAGRAM, 1),
        ]);

        let mut refused = None;
        let logged = crate::logfmt::captured("volto::h3::settings=debug", || {
            refused = Some(parse_settings(Role::Server, &payload));
        });
        assert!(refused.expect("parsed").is_err(), "the repeated pair");
        assert!(logged.contains(LINE), "{logged}");
        assert!(logged.contains("value=2"), "{logged}");

        let logged = crate::logfmt::captured("volto::h3::settings=debug", || {
            let _ = parse_settings(Role::Client, &payload);
        });
        assert!(!logged.contains(LINE), "{logged}");
    }

    /// RFC 9114 §7.1 answers a payload that ends before its fields do, whatever the frame type;
    /// §7.2.4's H3_SETTINGS_ERROR is for what the settings say, not for a frame that was cut short.
    #[test]
    fn a_settings_payload_that_ends_mid_pair_is_a_frame_error() {
        let mut payload = settings(&[(SETTING_H3_DATAGRAM, 1)]);
        payload.pop();
        let error = parse_settings(Role::Server, &payload).expect_err("refused");
        assert_eq!(error.code(), Code::H3_FRAME_ERROR);
        assert!(error.is_connection_error());

        // An identifier with no value at all is the same fault.
        let error = parse_settings(Role::Server, &[0x33]).expect_err("refused");
        assert_eq!(error.code(), Code::H3_FRAME_ERROR);
    }

    /// The parser is fed bytes from an unauthenticated peer, so it may reject anything but must
    /// never panic.
    #[test]
    fn arbitrary_bytes_never_panic_the_settings_parser() {
        proptest::proptest!(|(payload: Vec<u8>)| {
            let _ = parse_settings(Role::Server, &payload);
        });
    }
}
