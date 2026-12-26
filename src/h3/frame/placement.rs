//! Which frame type may appear on which stream (RFC 9114 §7.2, §4.1, §4.4, §6.2.1): the kinds of
//! stream a decoder reads and the verdict `begin` asks of [`misplaced`] from each frame header.

use super::BufferedKind;
use super::{CANCEL_PUSH, DATA, GOAWAY, HEADERS, MAX_PUSH_ID, PUSH_PROMISE, SETTINGS};
use crate::h3::error::{Code, Violation};

/// Frame types RFC 9114 §11.2.1 reserves because HTTP/2 used them.
///
/// §7.2.8 makes their receipt a connection error rather than something to skip: a peer sending one
/// has mistaken this connection for an HTTP/2 one, and nothing good follows from carrying on.
pub(super) const RESERVED_HTTP2_TYPES: [u64; 4] = [0x02, 0x06, 0x08, 0x09];

/// Why a stream carrying a tunnel is closed when a frame that is not DATA arrives on it.
///
/// Two places refuse that frame: [`misplaced`] here, which is the judgement a request stream's
/// reader acts on, and the arm in `crate::h3::stream` that repeats the verdict for a decoder
/// already in tunnel mode. Both name the same rule, so both name it with the same words.
pub(in crate::h3) const NON_DATA_FRAME_ON_A_TUNNEL: &str =
    "a frame other than DATA once the CONNECT method had completed";

/// Which stream a decoder is reading.
///
/// RFC 9114 states most of its frame rules as "on any other stream" or "once the CONNECT method has
/// completed", so the same frame type is ordinary on one stream and a connection error on the next.
/// This is what a decoder knows about which stream it is serving, and `misplaced` in this module is
/// the whole of the rule.
///
/// Public for the reason [`FrameDecoder`](super::FrameDecoder) is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// A stream on which every frame type this module parses may appear.
    ///
    /// The permissive kind, for the suite's client (`tests/common/h3client.rs`), which is built on
    /// this module. Nothing is refused by type alone here; which frames are allowed *when* is the
    /// caller's to track.
    Control,
    /// The peer's control stream as this server reads it (RFC 9114 §6.2.1).
    ///
    /// Strict where [`Self::Control`] is permissive: the rules that turn on the frame type alone
    /// are applied from the frame header, before the buffered length is looked at, so a frame the
    /// connection must close on cannot get the stream error an oversized frame gets. Which of the
    /// rules applies depends on whether the decoder has already handed out a SETTINGS frame.
    ServerControl,
    /// A request stream up to its HEADERS. Its CONNECT turns it into [`Self::Tunnel`].
    Request,
    /// A request stream whose CONNECT has completed (RFC 9114 §4.4).
    Tunnel,
    /// The server's control stream as the client half reads it (RFC 9114 §6.2.1):
    /// [`Self::ServerControl`]'s rules, plus the two frames a client refuses there.
    ClientControl,
    /// The response side of a request the client half sent, until its response is final. A 2xx
    /// turns it into [`Self::Tunnel`].
    Response,
}

/// A frame that is not allowed where it appeared (RFC 9114 §7.2).
fn unexpected(detail: &'static str) -> Violation {
    Violation::connection(Code::H3_FRAME_UNEXPECTED, detail)
}

/// Zero-allocation classification of a misplaced frame header before formatting any error detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlacementFault {
    /// First frame on a control stream was not SETTINGS (RFC 9114 §6.2.1).
    MissingSettings,
    /// Frame type is forbidden on this stream (RFC 9114 §4.1, §4.4, §7.2).
    Unexpected(&'static str),
    /// PUSH_PROMISE arrived on a client response stream where no push ID was advertised (§7.2.5).
    IdError(&'static str),
}

impl PlacementFault {
    #[cfg(kani)]
    const fn code(self) -> Code {
        match self {
            Self::MissingSettings => Code::H3_MISSING_SETTINGS,
            Self::Unexpected(_) => Code::H3_FRAME_UNEXPECTED,
            Self::IdError(_) => Code::H3_ID_ERROR,
        }
    }

    fn into_violation(self, kind: u64) -> Violation {
        match self {
            Self::MissingSettings => Violation::connection(
                Code::H3_MISSING_SETTINGS,
                format!("frame type {kind:#x} before SETTINGS on the control stream"),
            ),
            Self::Unexpected(detail) => unexpected(detail),
            Self::IdError(detail) => Violation::connection(Code::H3_ID_ERROR, detail),
        }
    }

    #[cfg(kani)]
    fn into_zero_heap_violation(self) -> Violation {
        match self {
            Self::MissingSettings => Violation::connection(
                Code::H3_MISSING_SETTINGS,
                "a frame before SETTINGS on the control stream",
            ),
            Self::Unexpected(detail) => unexpected(detail),
            Self::IdError(detail) => Violation::connection(Code::H3_ID_ERROR, detail),
        }
    }
}

/// Pure zero-heap frame-placement classifier shared by [`misplaced`] and the inline Kani proof
/// (D78, D169).
fn classify_placement(
    stream: StreamKind,
    settings_seen: bool,
    kind: u64,
) -> Option<PlacementFault> {
    match stream {
        // Nothing: the permissive kind, built for a client's response stream. The server reads its
        // peer's control stream as [`StreamKind::ServerControl`] instead.
        StreamKind::Control => None,

        StreamKind::ServerControl => {
            //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
            //# If the first frame of the control stream is any other frame
            //# type, this MUST be treated as a connection error of type
            //# H3_MISSING_SETTINGS.
            //
            // The first frame's type is in its header, so this is decided before the length cap and
            // before any payload is parsed, for every type; the doc on `misplaced` says what the
            // other order would do. The first SETTINGS is the frame this stream is waiting for, so
            // it is exempt here and its payload is parsed.
            if !settings_seen && kind != SETTINGS {
                return Some(PlacementFault::MissingSettings);
            }

            // After SETTINGS, DATA, HEADERS, PUSH_PROMISE and a second SETTINGS are refused from
            // the header at every length: the type is the offence, and the control stream has its
            // own unshared budget so rejecting them before buffering avoids reading their payload.
            match kind {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.1
                //# If a DATA frame is received on a control stream, the
                //# recipient MUST respond with a connection error of type
                //# H3_FRAME_UNEXPECTED.
                DATA => Some(PlacementFault::Unexpected(
                    "a DATA frame on the control stream",
                )),

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.2
                //# HEADERS frames can only be sent on request streams or push
                //# streams. If a HEADERS frame is received on a control stream,
                //# the recipient MUST respond with a connection error of type
                //# H3_FRAME_UNEXPECTED.
                HEADERS => Some(PlacementFault::Unexpected(
                    "a HEADERS frame on the control stream",
                )),

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.5
                //# A client MUST NOT send a PUSH_PROMISE frame. A server MUST
                //# treat the receipt of a PUSH_PROMISE frame as a connection
                //# error of type H3_FRAME_UNEXPECTED.
                PUSH_PROMISE => Some(PlacementFault::Unexpected("a PUSH_PROMISE frame")),

                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4
                //# If an endpoint receives a second SETTINGS frame on the
                //# control stream, the endpoint MUST respond with a connection
                //# error of type H3_FRAME_UNEXPECTED.
                SETTINGS if settings_seen => {
                    Some(PlacementFault::Unexpected("a second SETTINGS frame"))
                }

                // GOAWAY, CANCEL_PUSH and MAX_PUSH_ID belong on this stream once SETTINGS has
                // opened it, and the cap is their only bound. The first SETTINGS is allowed here,
                // and an unknown type is skipped under §9.
                _ => None,
            }
        }

        StreamKind::Request => match kind {
            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4
            //# SETTINGS frames MUST NOT be sent on any stream other than the
            //# control stream. If an endpoint receives a SETTINGS frame on a
            //# different stream, the endpoint MUST respond with a connection
            //# error of type H3_FRAME_UNEXPECTED.
            SETTINGS => Some(PlacementFault::Unexpected(
                "a SETTINGS frame on a request stream",
            )),

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.3
            //# A CANCEL_PUSH frame is sent on the control stream. Receiving a
            //# CANCEL_PUSH frame on a stream other than the control stream MUST
            //# be treated as a connection error of type H3_FRAME_UNEXPECTED.
            CANCEL_PUSH => Some(PlacementFault::Unexpected(
                "a CANCEL_PUSH frame on a request stream",
            )),

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.7
            //# The MAX_PUSH_ID frame is always sent on the control stream.
            //# Receipt of a MAX_PUSH_ID frame on any other stream MUST be
            //# treated as a connection error of type H3_FRAME_UNEXPECTED.
            MAX_PUSH_ID => Some(PlacementFault::Unexpected(
                "a MAX_PUSH_ID frame on a request stream",
            )),

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.5
            //# A client MUST NOT send a PUSH_PROMISE frame. A server MUST treat
            //# the receipt of a PUSH_PROMISE frame as a connection error of type
            //# H3_FRAME_UNEXPECTED.
            //
            // The one rule here that is not about the stream: a server may not receive this frame
            // anywhere, so §7.2.5's separate sentence about the control stream is addressed to a
            // client and this is the sentence that governs both places for us.
            PUSH_PROMISE => Some(PlacementFault::Unexpected(
                "a PUSH_PROMISE frame, which only a server may send",
            )),

            // GOAWAY is the one of the five whose "not on this stream" rule RFC 9114 §7.2.6 states
            // for a client only: "A client MUST treat a GOAWAY frame on a stream other than the
            // control stream as a connection error of type H3_FRAME_UNEXPECTED". This endpoint is
            // not a client. The rule that applies here is §4.1's about the sequence a request
            // stream may carry, since a GOAWAY is no part of any request message, and it names the
            // same code:
            //
            //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
            //# Receipt of an invalid sequence of frames MUST be treated as a
            //# connection error of type H3_FRAME_UNEXPECTED.
            GOAWAY => Some(PlacementFault::Unexpected(
                "a GOAWAY frame on a request stream",
            )),

            //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
            //# Receipt of an invalid sequence of frames MUST be treated as a
            //# connection error of type H3_FRAME_UNEXPECTED.  In particular, a DATA
            //# frame before any HEADERS frame, or a HEADERS or DATA frame after the
            //# trailing HEADERS frame, is considered invalid.
            //
            // A request stream is read under this kind only up to its HEADERS: the next read comes
            // after `Stream::split`, under `StreamKind::Tunnel`. So a DATA frame here comes before
            // any HEADERS.
            DATA => Some(PlacementFault::Unexpected(
                "a request stream that does not begin with HEADERS",
            )),

            // HEADERS is what a request is made of. An unknown type is skipped under §9.
            _ => None,
        },

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.4
        //# Once the CONNECT method has completed, only DATA frames are
        //# permitted to be sent on the stream. Extension frames MAY be used if
        //# specifically permitted by the definition of the extension. Receipt
        //# of any other known frame type MUST be treated as a connection error
        //# of type H3_FRAME_UNEXPECTED.
        //
        // "Any other known frame type": DATA carries the tunnel, and a type this server does not
        // know is skipped under §9 rather than judged. That covers the sentence's allowance for an
        // extension frame, since this server implements no such extension. Every other known type
        // is refused, a trailer section's HEADERS included: there is no representation on a tunnel
        // for a trailer to describe, and RFC 9220 §3 extends CONNECT to other protocols by pointing
        // at this same section.
        StreamKind::Tunnel => BufferedKind::from_type(kind)
            .map(|_| PlacementFault::Unexpected(NON_DATA_FRAME_ON_A_TUNNEL)),

        // The client half never sends MAX_PUSH_ID, so no push ID is ever allowed on its
        // connections. Several rules in the two arms below turn on that fact.
        StreamKind::ClientControl => match kind {
            // The first-frame rule comes first, as on the server's reading of a control stream, so
            // it is left to that arm.
            _ if !settings_seen => classify_placement(StreamKind::ServerControl, false, kind),

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.5
            //# If a PUSH_PROMISE frame is received on the control stream, the client
            //# MUST respond with a connection error of type H3_FRAME_UNEXPECTED.
            PUSH_PROMISE => Some(PlacementFault::Unexpected(
                "a PUSH_PROMISE frame on the control stream",
            )),

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.7
            //# A server MUST NOT send a MAX_PUSH_ID frame.  A client MUST treat the
            //# receipt of a MAX_PUSH_ID frame as a connection error of type
            //# H3_FRAME_UNEXPECTED.
            MAX_PUSH_ID => Some(PlacementFault::Unexpected(
                "a MAX_PUSH_ID frame from a server",
            )),

            // DATA, HEADERS and a second SETTINGS are refused for the same reasons, with the same
            // quotes, as on the server's reading.
            _ => classify_placement(StreamKind::ServerControl, settings_seen, kind),
        },

        StreamKind::Response => match kind {
            // §4.1's rule on the order of frames, quoted in the request arm. It applies here only
            // until the response is final: a 2xx makes the stream a tunnel, and any other final
            // status stops the reading. So a DATA frame here comes before the final response:
            // before any HEADERS, or after an interim response, which §4.1 says does "not contain
            // content".
            DATA => Some(PlacementFault::Unexpected(
                "a DATA frame before the final response",
            )),

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.5
            //# A client MUST treat
            //# receipt of a PUSH_PROMISE frame that contains a larger push ID than
            //# the client has advertised as a connection error of H3_ID_ERROR.
            //
            // This client advertises no push ID at all, so every push ID is larger than what it
            // advertised. The verdict needs no payload, and is given from the frame header.
            PUSH_PROMISE => Some(PlacementFault::IdError(
                "a PUSH_PROMISE frame on a connection where no push was allowed",
            )),

            // SETTINGS, CANCEL_PUSH, MAX_PUSH_ID and GOAWAY are refused as on a request stream,
            // with the same codes and words. For GOAWAY the rule that applies here is §7.2.6's
            // sentence for a client:
            //
            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.6
            //# A client MUST treat a GOAWAY frame on a stream other than
            //# the control stream as a connection error of type H3_FRAME_UNEXPECTED.
            //
            // HEADERS is what a response is made of, and the request arm passes it. An unknown type
            // is skipped under §9.
            _ => classify_placement(StreamKind::Request, settings_seen, kind),
        },
    }
}

/// Why frame type `kind` may not appear on `stream` at all, or `None` if it may.
///
/// Every case is a MUST in RFC 9114 that turns on *where* the frame arrived rather than on anything
/// inside it, which is what makes the verdict reachable from the frame header alone. Most are
/// H3_FRAME_UNEXPECTED, but the control stream's first-frame rule is H3_MISSING_SETTINGS, so the
/// violation is returned whole rather than as a reason phrase for the caller to wrap.
///
/// `settings_seen` is whether the decoder has already handed out a SETTINGS frame. Only the two
/// control-stream kinds read it; the comments in the [`StreamKind::ServerControl`] arm state the
/// ordering, which `it_fuzz::frameseq` models.
///
/// The control stream's first-frame rule (RFC 9114 §6.2.1) is decided before the length cap and
/// before any payload is parsed. Otherwise an oversized HEADERS or PUSH_PROMISE sent first would
/// get the cap's stream error (a 431 where the connection must close), a malformed first GOAWAY or
/// MAX_PUSH_ID would get its payload error where §6.2.1 has already decided the frame, and an
/// unknown first frame declaring 2^62-1 bytes would be skipped for as long as the peer kept
/// sending.
pub(crate) fn misplaced(stream: StreamKind, settings_seen: bool, kind: u64) -> Option<Violation> {
    classify_placement(stream, settings_seen, kind).map(|fault| fault.into_violation(kind))
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        BufferedKind, CANCEL_PUSH, Code, DATA, GOAWAY, HEADERS, MAX_PUSH_ID, PUSH_PROMISE,
        RESERVED_HTTP2_TYPES, SETTINGS, StreamKind, classify_placement,
    };

    /// Proves RFC 9114 §4.1/§4.4/§6.2.1/§7.2/§11.2.1 frame placement invariants and HTTP/2
    /// reserved-type disjointness over symbolic `kind: u64`, `settings_seen`, and all
    /// [`StreamKind`] variants without any heap allocation or `format!` reachability (D78, D169).
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_h3_frame_placement_and_http2_reserved_invariants() {
        for reserved in RESERVED_HTTP2_TYPES {
            assert_ne!(reserved, DATA);
            assert!(BufferedKind::from_type(reserved).is_none());
        }

        let kind: u64 = kani::any();
        let settings_seen: bool = kani::any();
        let stream_tag: u8 = kani::any();
        kani::assume(stream_tag < 6);
        let stream = match stream_tag {
            0 => StreamKind::Control,
            1 => StreamKind::ServerControl,
            2 => StreamKind::Request,
            3 => StreamKind::Tunnel,
            4 => StreamKind::ClientControl,
            _ => StreamKind::Response,
        };

        let verdict = classify_placement(stream, settings_seen, kind);
        if let Some(fault) = verdict {
            let violation = fault.into_zero_heap_violation();
            assert!(violation.is_connection_error());
            assert!(!violation.is_field_section_too_large());
            assert_eq!(violation.code(), fault.code());
        }

        match stream {
            StreamKind::Control => {
                assert!(verdict.is_none());
            }
            StreamKind::Tunnel => {
                assert_eq!(verdict.is_some(), BufferedKind::from_type(kind).is_some());
                if let Some(fault) = verdict {
                    assert_eq!(fault.code(), Code::H3_FRAME_UNEXPECTED);
                }
            }
            StreamKind::Request => {
                let forbidden = matches!(
                    kind,
                    DATA | SETTINGS | CANCEL_PUSH | MAX_PUSH_ID | PUSH_PROMISE | GOAWAY
                );
                assert_eq!(verdict.is_some(), forbidden);
                if let Some(fault) = verdict {
                    assert_eq!(fault.code(), Code::H3_FRAME_UNEXPECTED);
                }
            }
            StreamKind::Response => {
                if kind == PUSH_PROMISE {
                    assert_eq!(verdict.map(|f| f.code()), Some(Code::H3_ID_ERROR));
                } else {
                    let forbidden =
                        matches!(kind, DATA | SETTINGS | CANCEL_PUSH | MAX_PUSH_ID | GOAWAY);
                    assert_eq!(verdict.is_some(), forbidden);
                    if let Some(fault) = verdict {
                        assert_eq!(fault.code(), Code::H3_FRAME_UNEXPECTED);
                    }
                }
            }
            StreamKind::ServerControl => {
                if !settings_seen {
                    if kind == SETTINGS {
                        assert!(verdict.is_none());
                    } else {
                        assert_eq!(verdict.map(|f| f.code()), Some(Code::H3_MISSING_SETTINGS));
                    }
                } else {
                    let forbidden = matches!(kind, DATA | HEADERS | PUSH_PROMISE | SETTINGS);
                    assert_eq!(verdict.is_some(), forbidden);
                    if let Some(fault) = verdict {
                        assert_eq!(fault.code(), Code::H3_FRAME_UNEXPECTED);
                    }
                    if kind == MAX_PUSH_ID {
                        assert!(verdict.is_none());
                    }
                }
            }
            StreamKind::ClientControl => {
                if !settings_seen {
                    if kind == SETTINGS {
                        assert!(verdict.is_none());
                    } else {
                        assert_eq!(verdict.map(|f| f.code()), Some(Code::H3_MISSING_SETTINGS));
                    }
                } else {
                    let forbidden =
                        matches!(kind, DATA | HEADERS | PUSH_PROMISE | SETTINGS | MAX_PUSH_ID);
                    assert_eq!(verdict.is_some(), forbidden);
                    if let Some(fault) = verdict {
                        assert_eq!(fault.code(), Code::H3_FRAME_UNEXPECTED);
                    }
                    if kind == MAX_PUSH_ID {
                        assert_eq!(verdict.map(|f| f.code()), Some(Code::H3_FRAME_UNEXPECTED));
                    }
                }
            }
        }
    }
}
