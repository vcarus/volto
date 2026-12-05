//! The model of the control stream that property 1 and its fixed cases are
//! judged against: the events a script is made of, their bytes on the wire,
//! and the close code RFC 9114 gives the first offence among them.
//!
//! Nothing here touches the server, so a verdict computed here cannot agree
//! with it by asking it.

use bytes::BytesMut;

use crate::FILL;
use crate::common::rawstream::{
    FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID,
    FRAME_PUSH_PROMISE, FRAME_SETTINGS, H3_CLOSED_CRITICAL_STREAM, H3_FRAME_ERROR,
    H3_FRAME_UNEXPECTED, H3_ID_ERROR, H3_MISSING_SETTINGS, H3_SETTINGS_ERROR, RESERVED_HTTP2_TYPES,
    SETTINGS_H3_DATAGRAM, SETTINGS_MAX_FIELD_SECTION_SIZE, frame, grease_type, settings_frame,
    varint_frame,
};
use crate::props::pattern;
use volto::varint;

/// One frame to put on the control stream.
#[derive(Debug, Clone)]
pub(crate) enum ControlEvent {
    /// A well-formed SETTINGS frame: legal first, H3_FRAME_UNEXPECTED again.
    Settings,
    /// A SETTINGS frame whose one identifier is unknown: RFC 9114 §7.2.4 says
    /// an unknown identifier is ignored, so the frame is as legal as
    /// [`ControlEvent::Settings`] -- and as illegal second.
    SettingsUnknownId,
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL with a value outside 0/1, which
    /// RFC 8441 §3 makes meaningless at a server and this one ignores (the
    /// choice its `parse_settings` documents); legal in the same way.
    SettingsConnectProtocolOutOfRange,
    /// A SETTINGS payload repeating an identifier (RFC 9114 §7.2.4).
    SettingsDuplicatePair,
    /// A SETTINGS payload using an identifier HTTP/2 defined and RFC 9114
    /// §7.2.4.1 reserves, by index into [`RESERVED_HTTP2_SETTINGS`].
    SettingsReservedId(usize),
    /// A SETTINGS payload using identifier 0x00, which RFC 9114 §11.2.2 lists
    /// as Reserved but HTTP/2 never defined, so §7.2.4.1's MUST does not reach
    /// it and §7.2.4's rule for an identifier not understood ignores it; legal
    /// in the same way as [`ControlEvent::SettingsUnknownId`].
    SettingsZeroId,
    /// A well-formed SETTINGS frame whose type and length are written as
    /// eight-byte varints. RFC 9000 §16: "Values do not need to be encoded on
    /// the minimum number of bytes necessary, with the sole exception of the
    /// Frame Type field; see Section 12.4." That exception is QUIC's frame
    /// type, not an HTTP/3 one, so the frame is as legal as
    /// [`ControlEvent::Settings`].
    SettingsLongHeader,
    /// SETTINGS_H3_DATAGRAM with a value that is neither 0 nor 1
    /// (RFC 9297 §2.1.1).
    SettingsBadDatagramValue,
    /// A SETTINGS payload that ends in the middle of a pair (RFC 9114 §7.1).
    SettingsTruncatedPair,
    /// GOAWAY with this identifier (RFC 9114 §5.2: it must never grow).
    Goaway(u64),
    /// A GOAWAY whose payload is empty rather than one varint (RFC 9114 §7.1).
    GoawayMalformed,
    /// MAX_PUSH_ID with this value (RFC 9114 §7.2.7: it must never shrink).
    MaxPushId(u64),
    /// A MAX_PUSH_ID whose payload has a byte after its varint: the other half
    /// of RFC 9114 §7.1's payload-shape rule, whose ends-early half
    /// [`ControlEvent::GoawayMalformed`] carries.
    MaxPushIdTrailingBytes,
    /// CANCEL_PUSH for a push ID this server never promised (RFC 9114 §7.2.3).
    CancelPush(u64),
    /// A complete frame of a grease type, which RFC 9114 §9 says to ignore --
    /// but only §6.2.1's first-frame rule has been satisfied.
    Grease { n: u64, len: usize },
    /// A HEADERS frame, which RFC 9114 §7.2.2 forbids on the control stream.
    Headers,
    /// A DATA frame, which belongs on no control stream (RFC 9114 §7.2.1).
    Data(usize),
    /// PUSH_PROMISE, which a client may never send (RFC 9114 §7.2.5).
    PushPromise,
    /// A frame type reserved for HTTP/2 (RFC 9114 §11.2.1), by index into
    /// [`RESERVED_HTTP2_TYPES`].
    ReservedH2(usize),
}

/// Setting identifiers HTTP/2 defined that have no HTTP/3 counterpart.
///
/// RFC 9114 Appendix A.3: "Specifying a setting with the identifier 0x02
/// (corresponding to the SETTINGS_ENABLE_PUSH parameter) in the HTTP/3
/// SETTINGS frame is an error." It says the same of 0x03, 0x04 and 0x05, and
/// of no other identifier. Transcribed from the RFC rather than shared with
/// the server's own list.
pub(crate) const RESERVED_HTTP2_SETTINGS: [u64; 4] = [0x02, 0x03, 0x04, 0x05];

/// How the control-stream script ends, once its events are on the wire.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ControlEnd {
    /// Append a CANCEL_PUSH, whose verdict the model already knows: the
    /// sentinel that turns "every earlier frame was accepted" into an exact
    /// close code.
    Sentinel,
    /// Finish the stream cleanly: RFC 9114 §6.2.1 forbids closing the control
    /// stream, so this draws H3_CLOSED_CRITICAL_STREAM.
    FinishCleanly,
    /// Finish the stream in the middle of a declared frame: RFC 9114 §7.1
    /// makes a truncated final frame H3_FRAME_ERROR.
    FinishMidFrame,
}

impl ControlEvent {
    /// The event's bytes on the wire.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Settings => settings_frame(&[(SETTINGS_MAX_FIELD_SECTION_SIZE, 65536)]),
            // 0x1f * N + 0x21 is reserved for greasing settings identifiers
            // too (RFC 9114 §7.2.4.1), so this is exactly what a greasing
            // client sends.
            Self::SettingsUnknownId => settings_frame(&[(grease_type(2), 1)]),
            // SETTINGS_ENABLE_CONNECT_PROTOCOL is 0x08 (RFC 8441 §3).
            Self::SettingsConnectProtocolOutOfRange => settings_frame(&[(0x08, 5)]),
            Self::SettingsDuplicatePair => settings_frame(&[
                (SETTINGS_MAX_FIELD_SECTION_SIZE, 65536),
                (SETTINGS_MAX_FIELD_SECTION_SIZE, 65536),
            ]),
            Self::SettingsReservedId(index) => {
                settings_frame(&[(RESERVED_HTTP2_SETTINGS[*index], 0)])
            }
            Self::SettingsZeroId => settings_frame(&[(0x00, 0)]),
            Self::SettingsLongHeader => {
                let minimal = settings_frame(&[(SETTINGS_MAX_FIELD_SECTION_SIZE, 65536)]);
                // The minimal header is one byte of type and one of length.
                let payload = &minimal[2..];
                let mut wire = eight_byte_varint(FRAME_SETTINGS).to_vec();
                wire.extend_from_slice(&eight_byte_varint(
                    u64::try_from(payload.len()).expect("a short payload"),
                ));
                wire.extend_from_slice(payload);
                wire
            }
            Self::SettingsBadDatagramValue => settings_frame(&[(SETTINGS_H3_DATAGRAM, 2)]),
            Self::SettingsTruncatedPair => {
                // An identifier with no value behind it, inside a length that
                // is honest about it: the payload itself ends mid-pair.
                let mut payload = BytesMut::new();
                varint::put_varint(&mut payload, SETTINGS_MAX_FIELD_SECTION_SIZE);
                frame(FRAME_SETTINGS, &payload)
            }
            Self::Goaway(id) => varint_frame(FRAME_GOAWAY, *id),
            Self::GoawayMalformed => frame(FRAME_GOAWAY, &[]),
            Self::MaxPushId(id) => varint_frame(FRAME_MAX_PUSH_ID, *id),
            Self::MaxPushIdTrailingBytes => {
                let mut payload = BytesMut::new();
                varint::put_varint(&mut payload, 4);
                payload.extend_from_slice(b"\x00");
                frame(FRAME_MAX_PUSH_ID, &payload)
            }
            Self::CancelPush(id) => varint_frame(FRAME_CANCEL_PUSH, *id),
            Self::Grease { n, len } => frame(grease_type(*n), &pattern(*len, FILL)),
            // The payload of a HEADERS or PUSH_PROMISE frame is never parsed
            // on this stream -- the type is the offence -- so its bytes are
            // arbitrary.
            Self::Headers => frame(FRAME_HEADERS, b"never decoded"),
            Self::Data(len) => frame(FRAME_DATA, &pattern(*len, FILL)),
            Self::PushPromise => frame(FRAME_PUSH_PROMISE, b"\x00"),
            Self::ReservedH2(index) => frame(RESERVED_HTTP2_TYPES[*index], b"as HTTP/2"),
        }
    }
}

/// `value` as an eight-byte varint (RFC 9000 §16), whatever its size.
fn eight_byte_varint(value: u64) -> [u8; 8] {
    assert!(value < 1 << 62, "{value} does not fit a varint");
    (value | 0xc0_u64 << 56).to_be_bytes()
}

/// The close code the first offence in `events` draws, or `None` if every
/// event is legal.
pub(crate) fn control_verdict(events: &[ControlEvent]) -> Option<u64> {
    first_offence(events).map(|(_, code)| code)
}

/// The index of the first offence in `events` and the close code it draws, or
/// `None` if every event is legal.
///
/// Written against the RFC rather than against the server's tables. Where two
/// MUST-close rules apply to one frame, the model follows the layering the server evaluates them
/// in, because the RFC ranks neither and the code on the
/// wire is deterministic: reserved HTTP/2 types first; then §6.2.1's first-frame
/// rule, which the frame header decides at every length for every buffered type
/// but SETTINGS, so a malformed first GOAWAY or MAX_PUSH_ID is
/// H3_MISSING_SETTINGS and not its payload error; then the control-stream type
/// rules, which the frame header decides -- HEADERS and PUSH_PROMISE at any
/// length, and a second SETTINGS (RFC 9114 §7.2.4) at any length, before its
/// payload is parsed; then, for a frame the stream may carry, the §7.1
/// payload-shape and §7.2.4/§7.2.4.1 identifier errors a first SETTINGS, or a
/// GOAWAY, CANCEL_PUSH or MAX_PUSH_ID after SETTINGS, can raise; then the
/// stateful rules (§5.2, §7.2.3, §7.2.7). Each arm below says which rule it is
/// applying.
pub(crate) fn first_offence(events: &[ControlEvent]) -> Option<(usize, u64)> {
    let mut settings_seen = false;
    let mut goaway: Option<u64> = None;
    let mut max_push_id: Option<u64> = None;

    for (index, event) in events.iter().enumerate() {
        match event {
            // RFC 9114 §11.2.1 / §7.2.8: reserved HTTP/2 types are
            // H3_FRAME_UNEXPECTED wherever and *whenever* they arrive -- the
            // frame layer judges the type before the first-frame rule can ask
            // whether it was SETTINGS.
            ControlEvent::ReservedH2(_) => return Some((index, H3_FRAME_UNEXPECTED)),

            // Every SETTINGS payload is a SETTINGS frame on the wire, so once
            // one has been accepted the type alone is the offence: RFC 9114
            // §7.2.4 makes a second SETTINGS H3_FRAME_UNEXPECTED, and the
            // frame layer refuses it from its header before parsing the
            // payload. The malformed payloads below therefore draw that code
            // in second position; their own payload verdict stands only when
            // they are the first frame.
            ControlEvent::Settings
            | ControlEvent::SettingsUnknownId
            | ControlEvent::SettingsConnectProtocolOutOfRange
            | ControlEvent::SettingsDuplicatePair
            | ControlEvent::SettingsReservedId(_)
            | ControlEvent::SettingsZeroId
            | ControlEvent::SettingsLongHeader
            | ControlEvent::SettingsBadDatagramValue
            | ControlEvent::SettingsTruncatedPair
                if settings_seen =>
            {
                return Some((index, H3_FRAME_UNEXPECTED));
            }

            // A first SETTINGS is the frame the control stream is waiting for,
            // so it is buffered and parsed: RFC 9114 §7.1's shape rule and
            // §7.2.4/§7.2.4.1's identifier rules decide before it can be
            // accepted.
            ControlEvent::SettingsTruncatedPair => return Some((index, H3_FRAME_ERROR)),
            ControlEvent::SettingsDuplicatePair | ControlEvent::SettingsBadDatagramValue => {
                return Some((index, H3_SETTINGS_ERROR));
            }
            // RFC 9114 §7.2.4.1: "Setting identifiers that were defined in
            // [HTTP/2] where there is no corresponding HTTP/3 setting have also
            // been reserved (Section 11.2.2). These reserved settings MUST NOT
            // be sent, and their receipt MUST be treated as a connection error
            // of type H3_SETTINGS_ERROR."
            ControlEvent::SettingsReservedId(_) => return Some((index, H3_SETTINGS_ERROR)),

            // The three odd-but-legal payloads are SETTINGS frames like any
            // other: RFC 9114 §7.2.4 says "An implementation MUST ignore any
            // parameter with an identifier it does not understand", which
            // covers an unknown identifier and 0x00 (HTTP/2 never defined it,
            // so §7.2.4.1's MUST does not reach it), and RFC 8441 §3 gives
            // ENABLE_CONNECT_PROTOCOL no effect at a server. A frame header
            // in longer varints than it needs is the same frame (RFC 9000
            // §16). So all five patterns differ only in what a *wrong* server
            // would do.
            ControlEvent::Settings
            | ControlEvent::SettingsUnknownId
            | ControlEvent::SettingsZeroId
            | ControlEvent::SettingsLongHeader
            | ControlEvent::SettingsConnectProtocolOutOfRange => {
                settings_seen = true;
            }

            // RFC 9114 §7.1: a payload that does not hold what its type
            // promises -- ending early or carrying bytes beyond it -- is
            // H3_FRAME_ERROR, judged at the frame layer once the frame is
            // buffered. After SETTINGS that is the whole verdict; as the first
            // frame, §6.2.1 has already decided the frame from its type, and
            // the payload is never parsed.
            ControlEvent::GoawayMalformed | ControlEvent::MaxPushIdTrailingBytes => {
                return Some((
                    index,
                    if settings_seen {
                        H3_FRAME_ERROR
                    } else {
                        H3_MISSING_SETTINGS
                    },
                ));
            }

            // RFC 9114 §9 says to ignore an unknown type, but §6.2.1's rule
            // that the first frame must be SETTINGS still applies to it: a
            // greasing peer that leads with grease is answered
            // H3_MISSING_SETTINGS, and after SETTINGS the frame is ignored.
            ControlEvent::Grease { .. } => {
                if !settings_seen {
                    return Some((index, H3_MISSING_SETTINGS));
                }
            }

            // RFC 9114 §7.2.1/§7.2.2/§7.2.5: none of these belong on the
            // control stream (H3_FRAME_UNEXPECTED) -- unless it is the first
            // frame, where §6.2.1 answers H3_MISSING_SETTINGS instead.
            ControlEvent::Headers | ControlEvent::Data(_) | ControlEvent::PushPromise => {
                return Some((
                    index,
                    if settings_seen {
                        H3_FRAME_UNEXPECTED
                    } else {
                        H3_MISSING_SETTINGS
                    },
                ));
            }

            ControlEvent::Goaway(id) => {
                if !settings_seen {
                    return Some((index, H3_MISSING_SETTINGS));
                }
                // RFC 9114 §5.2: an identifier larger than one previously
                // received is H3_ID_ERROR; equal or smaller is legal.
                if goaway.is_some_and(|previous| *id > previous) {
                    return Some((index, H3_ID_ERROR));
                }
                goaway = Some(*id);
            }

            ControlEvent::MaxPushId(id) => {
                if !settings_seen {
                    return Some((index, H3_MISSING_SETTINGS));
                }
                // RFC 9114 §7.2.7: a value smaller than one previously
                // received is H3_ID_ERROR; repeating or growing is legal.
                if max_push_id.is_some_and(|previous| *id < previous) {
                    return Some((index, H3_ID_ERROR));
                }
                max_push_id = Some(*id);
            }

            // RFC 9114 §7.2.3: a CANCEL_PUSH for a push ID never mentioned by
            // a PUSH_PROMISE is H3_ID_ERROR, and this server never promises.
            ControlEvent::CancelPush(_) => {
                return Some((
                    index,
                    if settings_seen {
                        H3_ID_ERROR
                    } else {
                        H3_MISSING_SETTINGS
                    },
                ));
            }
        }
    }

    None
}

/// The verdict for a whole script: the first offence among the events, or the
/// ending's own when there is none. [`drive_control_script`] ends a script that
/// has an offence with a clean finish, whatever `end` says.
pub(crate) fn script_verdict(events: &[ControlEvent], end: ControlEnd) -> u64 {
    if let Some(code) = control_verdict(events) {
        return code;
    }
    match end {
        // The sentinel is a CANCEL_PUSH, judged by the same model *in the
        // state the events left behind*: after SETTINGS it is H3_ID_ERROR,
        // before it H3_MISSING_SETTINGS.
        ControlEnd::Sentinel => {
            let mut with_sentinel = events.to_vec();
            with_sentinel.push(ControlEvent::CancelPush(7));
            control_verdict(&with_sentinel).expect("a CANCEL_PUSH always offends")
        }
        // RFC 9114 §6.2.1: closing the control stream, however politely, is
        // H3_CLOSED_CRITICAL_STREAM.
        ControlEnd::FinishCleanly => H3_CLOSED_CRITICAL_STREAM,
        // RFC 9114 §7.1: "When a stream terminates cleanly, if the last frame
        // on the stream was truncated, this MUST be treated as a connection
        // error of type H3_FRAME_ERROR." §6.2.1 applies to the same event with
        // equal force: "If either control stream is closed at any point, this
        // MUST be treated as a connection error of type
        // H3_CLOSED_CRITICAL_STREAM." The RFC ranks neither; this pins the
        // frame layer's answer, which comes first. The truncated frame is a
        // grease frame, judged in the state the events left behind: before
        // SETTINGS its header is already H3_MISSING_SETTINGS (§6.2.1), and
        // the truncation is never reached.
        ControlEnd::FinishMidFrame => {
            let mut with_grease = events.to_vec();
            with_grease.push(ControlEvent::Grease { n: 3, len: 5 });
            control_verdict(&with_grease).unwrap_or(H3_FRAME_ERROR)
        }
    }
}
