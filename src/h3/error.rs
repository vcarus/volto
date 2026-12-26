//! HTTP/3 error codes and the two error types the rest of the crate sees.
//!
//! The split between them is the one RFC 9114 §8 makes: a *stream* error ends one request and
//! leaves the connection usable, while a *connection* error takes everything down. Which of the two
//! a given violation is, is a property of the rule that was broken, so it is carried by
//! [`Violation`] rather than decided at the point the error is handled.

use std::borrow::Cow;
use std::fmt;

use crate::quicapi;

/// An HTTP/3 "application error code" (RFC 9114 §8.1).
///
/// A newtype rather than an enum: the registry is open, and a peer may close a connection with a
/// code this server has never heard of, which still has to be logged rather than lost.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Code(u64);

impl Code {
    /// The code as it appears on the wire.
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Wraps a raw code, including ones outside the registry.
    pub(crate) const fn new(value: u64) -> Self {
        Self(value)
    }
}

/// Defines the registered codes and makes `Debug`/`Display` print their names.
///
/// The name is what an operator reads in a log line; `H3_CONNECT_ERROR` says what `0x10f` does not.
macro_rules! codes {
    ($( $(#[$doc:meta])* ($value:expr, $name:ident); )+) => {
        impl Code {
            $( $(#[$doc])* pub const $name: Code = Code($value); )+
        }

        impl fmt::Display for Code {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.0 {
                    $( $value => f.write_str(stringify!($name)), )+
                    other => write!(f, "{other:#x}"),
                }
            }
        }
    };
}

codes! {
    /// A datagram or capsule could not be parsed (RFC 9297 §5.2).
    ///
    /// The registry names 0x33 "Datagram or Capsule Protocol parse error", so it is more precise
    /// than H3_MESSAGE_ERROR for a fault inside the payload rather than in the HTTP message itself.
    (0x33, H3_DATAGRAM_ERROR);
    /// No error: a close with nothing to report (RFC 9114 §8.1).
    (0x100, H3_NO_ERROR);
    /// A protocol violation with no more specific code (RFC 9114 §8.1).
    (0x101, H3_GENERAL_PROTOCOL_ERROR);
    /// A fault inside this HTTP/3 layer rather than in the peer's message.
    (0x102, H3_INTERNAL_ERROR);
    /// The peer created a stream this endpoint will not accept (RFC 9114 §6.2).
    (0x103, H3_STREAM_CREATION_ERROR);
    /// A stream the connection depends on was closed or reset (RFC 9114 §6.2.1).
    (0x104, H3_CLOSED_CRITICAL_STREAM);
    /// A frame arrived where it is not allowed (RFC 9114 §7.2).
    (0x105, H3_FRAME_UNEXPECTED);
    /// A frame's layout or size is invalid (RFC 9114 §7.1).
    (0x106, H3_FRAME_ERROR);
    /// The peer is behaving in a way that might generate excessive load.
    (0x107, H3_EXCESSIVE_LOAD);
    /// A stream or push id was used incorrectly (RFC 9114 §5.2).
    (0x108, H3_ID_ERROR);
    /// A SETTINGS payload broke one of RFC 9114 §7.2.4's rules.
    (0x109, H3_SETTINGS_ERROR);
    /// The control stream did not begin with SETTINGS (RFC 9114 §6.2.1).
    (0x10a, H3_MISSING_SETTINGS);
    /// The request was rejected without being processed (RFC 9114 §4.1.1).
    (0x10b, H3_REQUEST_REJECTED);
    /// The request or its response is cancelled (RFC 9114 §8.1).
    ///
    /// Also the closest registered code for a response body this server gives up on because the
    /// peer stopped reading it: nothing was malformed and nothing failed upstream, the transfer
    /// simply cannot be completed.
    (0x10c, H3_REQUEST_CANCELLED);
    /// The request stream ended without a fully formed request (RFC 9114 §4.1).
    (0x10d, H3_REQUEST_INCOMPLETE);
    /// An HTTP message was malformed (RFC 9114 §4.1.2).
    (0x10e, H3_MESSAGE_ERROR);
    /// The connection made for a CONNECT request failed (RFC 9114 §4.4).
    (0x10f, H3_CONNECT_ERROR);
    /// The request cannot be served over HTTP/3 (RFC 9114 §8.1).
    (0x110, H3_VERSION_FALLBACK);
    /// An encoded field section could not be decoded (RFC 9204 §6).
    (0x200, QPACK_DECOMPRESSION_FAILED);
    /// An encoder-stream instruction could not be interpreted (RFC 9204 §6).
    (0x201, QPACK_ENCODER_STREAM_ERROR);
    /// A decoder-stream instruction could not be interpreted (RFC 9204 §6).
    (0x202, QPACK_DECODER_STREAM_ERROR);
}

impl fmt::Debug for Code {
    /// The same text as `Display`.
    ///
    /// Log fields recorded with tracing's `?` sigil go through `Debug`, and a code is worth just as
    /// much there as behind `%`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Something the peer did that RFC 9114 (or 9204, or 9297) forbids.
///
/// Carries both halves of the answer the RFC prescribes: the error code to send, and whether the
/// rule makes it a *connection* error rather than a stream one. The class is kept here rather than
/// at the handling site so the two cannot disagree. The same violation reported from a request
/// stream and from the control stream must end the same thing either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    code: Code,
    class: Class,
    detail: Cow<'static, str>,
}

/// What a [`Violation`] ends, and whether a 431 answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// A stream error, answered by a bare reset.
    Stream,
    /// A stream error about a field section this server would not hold, which is the one thing a
    /// 431 answers. See [`Violation::field_section_too_large`].
    FieldSectionTooLarge,
    /// A connection error.
    Connection,
}

impl Violation {
    /// A violation of a rule that only ends the stream it happened on.
    pub fn stream(code: Code, detail: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            class: Class::Stream,
            detail: detail.into(),
        }
    }

    /// A violation of a rule the RFC states as a connection error.
    pub fn connection(code: Code, detail: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            class: Class::Connection,
            detail: detail.into(),
        }
    }

    /// An H3_EXCESSIVE_LOAD stream error a 431 is the right answer to.
    ///
    /// The 431 (Request Header Fields Too Large) that [`crate::h3::stream::Resolver::resolve`]
    /// sends is a *diagnosis*, not a consequence of the code: it tells a peer which part of its
    /// request to shrink (RFC 9114 §10.5.1). It is sent only when the fault is a field section too
    /// large to hold. There are three sources: the per-frame buffering limit, the advertised
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`, and D77's connection-wide budget.
    ///
    /// It is marked here rather than inferred at the answering site because `H3_EXCESSIVE_LOAD` is
    /// a code, not a class. RFC 9114 §10.5's reserved-frame flood carries the same code with no
    /// header field sent, so a 431 there would tell the peer to fix something it never did. A new
    /// source of this code gets the bare reset unless it is marked here.
    pub(crate) fn field_section_too_large(detail: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code: Code::H3_EXCESSIVE_LOAD,
            class: Class::FieldSectionTooLarge,
            detail: detail.into(),
        }
    }

    /// The error code to answer with.
    pub fn code(&self) -> Code {
        self.code
    }

    /// Whether the whole connection has to be closed.
    pub fn is_connection_error(&self) -> bool {
        self.class == Class::Connection
    }

    /// Whether a 431 is the right thing to tell the peer about this.
    ///
    /// True only for [`Self::field_section_too_large`], which says why, and false once such a
    /// violation is escalated to a connection error.
    pub(crate) fn is_field_section_too_large(&self) -> bool {
        self.class == Class::FieldSectionTooLarge
    }

    /// The same violation, escalated to end the connection.
    ///
    /// Every stream the connection depends on takes this route: RFC 9114 §6.2.1 makes any failure
    /// of a critical stream fatal, whatever the underlying rule would have been on a request
    /// stream.
    ///
    /// A field-section violation escalated here becomes a plain connection error, so
    /// [`Self::is_field_section_too_large`] is false for the result.
    ///
    /// Not public: only the reader of a critical stream escalates, and all of those are in
    /// [`super::control`].
    pub(super) fn into_fatal(self) -> Self {
        Self {
            class: Class::Connection,
            ..self
        }
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

/// Error affecting the whole HTTP/3 connection.
///
/// The variants are the four endings that need telling apart downstream. `quic::graded` grades them
/// by variant and code, not by variant alone: an `ApplicationClose` with code 0 or `H3_NO_ERROR`,
/// the `Timeout`, a `Local` with `H3_NO_ERROR`, and a `Transport` that is the peer's close with the
/// QUIC layer's `NO_ERROR` are ordinary goodbyes, and every other case is a fault. Everything the
/// QUIC layer reports that is neither an application close nor the idle timeout stays in
/// [`ConnectionError::Transport`] with quinn's own error inside it, so nothing is flattened away
/// before an operator sees it.
#[derive(Debug, Clone)]
pub enum ConnectionError {
    /// The peer closed the connection with an HTTP/3 error code.
    ApplicationClose {
        /// The code the peer sent. `0` and `H3_NO_ERROR` both mean "goodbye".
        code: Code,
    },
    /// The peer went silent and the QUIC idle timeout expired.
    Timeout,
    /// This endpoint closed the connection: because the peer broke a rule, for a reason of this
    /// endpoint's own, or, with `H3_NO_ERROR`, quietly, because a peer that never authenticated
    /// went silent (D76).
    Local(Box<Violation>),
    /// Anything else the QUIC layer reported, including our own local close.
    Transport(Box<quicapi::ConnectionError>),
}

impl From<quicapi::ConnectionError> for ConnectionError {
    /// Gives the application close and the idle timeout a variant each, keeps everything else whole
    /// in `Transport`, and takes the peer's prose apart from its verdict on the way.
    ///
    /// `LocallyClosed` deliberately stays in `Transport`. Every close this server makes on purpose,
    /// the quiet idle close included, is reported as `Local` by the code that made it, with its own
    /// code. A `LocallyClosed` that reaches this conversion carries no such record, so it must not
    /// be filed alongside a peer's clean goodbye.
    ///
    /// # The reason phrase
    ///
    /// Both kinds of QUIC close carry a reason phrase the peer writes, and it reaches the `WARN`
    /// that [`crate::quic`] writes for a connection that ended badly; `crate::logfmt::peer_error`
    /// says what that would cost.
    ///
    /// For an application close only the code survives the conversion, because `quic::graded`
    /// grades on the code and nothing downstream reads the text. The transport case keeps quinn's
    /// error whole, because a peer's QUIC stack reports useful detail there. Its phrase is bounded
    /// and escaped here by `crate::logfmt::peer_error`, where the peer's bytes enter this type,
    /// rather than where they are logged.
    fn from(error: quicapi::ConnectionError) -> Self {
        match error {
            quicapi::ConnectionError::ApplicationClosed(close) => Self::ApplicationClose {
                code: Code::new(close.error_code.into_inner()),
            },
            quicapi::ConnectionError::TimedOut => Self::Timeout,
            other => Self::Transport(Box::new(crate::logfmt::peer_error(other))),
        }
    }
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The variant name is spelled out because it is what an operator greps a journal for:
            // "the peer closed this, and with what".
            Self::ApplicationClose { code } => write!(f, "ApplicationClose: {code}"),
            Self::Timeout => f.write_str("Timeout"),
            Self::Local(violation) => write!(f, "closed by this server: {violation}"),
            Self::Transport(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ConnectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(&**error),
            _ => None,
        }
    }
}

/// Error affecting a single request stream.
#[derive(Debug, Clone)]
pub enum StreamError {
    /// The peer reset its sending side, or stopped ours, with `code`.
    ///
    /// The two are one variant because a CONNECT tunnel treats them alike: the client has abandoned
    /// this direction and said why.
    RemoteTerminate {
        /// The code the peer sent in RESET_STREAM or STOP_SENDING.
        code: Code,
    },
    /// The connection under the stream ended.
    Connection(ConnectionError),
    /// This endpoint ended the stream, for the reason given.
    Local(Box<Violation>),
}

impl From<ConnectionError> for StreamError {
    fn from(error: ConnectionError) -> Self {
        Self::Connection(error)
    }
}

impl From<Violation> for StreamError {
    fn from(violation: Violation) -> Self {
        Self::Local(Box::new(violation))
    }
}

/// A quinn failure that is a fault in this stack rather than in the peer.
///
/// The three conversions below all end here. The variants that reach it, and why none of them is
/// caused by the peer:
///
/// * `ClosedStream`, on both `ReadError` and `WriteError`, is this endpoint having already finished
///   with the stream.
/// * `IllegalOrderedRead`, on `ReadError`, cannot occur: this stack only ever reads in order.
/// * `ZeroRttRejected`, on both, is 0-RTT, which this server never accepts: `tls::awslc` calls
///   `SSL_CTX_set_early_data_enabled` with 0, with RFC 9001 §9.2 quoted beside it, so there is no
///   rejection to report. [`super::stream::Writer::stopped`] says the same of its own arm.
fn internal(error: &impl fmt::Display) -> StreamError {
    StreamError::Local(Box::new(Violation::stream(
        Code::H3_INTERNAL_ERROR,
        error.to_string(),
    )))
}

impl From<quicapi::ReadError> for StreamError {
    fn from(error: quicapi::ReadError) -> Self {
        match error {
            quicapi::ReadError::Reset(code) => Self::RemoteTerminate {
                code: Code::new(code.into_inner()),
            },
            quicapi::ReadError::ConnectionLost(error) => Self::Connection(error.into()),
            // `ClosedStream`, `IllegalOrderedRead` and `ZeroRttRejected`, all three accounted for
            // on [`internal`].
            other => internal(&other),
        }
    }
}

impl From<quicapi::WriteError> for StreamError {
    fn from(error: quicapi::WriteError) -> Self {
        match error {
            quicapi::WriteError::Stopped(code) => Self::RemoteTerminate {
                code: Code::new(code.into_inner()),
            },
            quicapi::WriteError::ConnectionLost(error) => Self::Connection(error.into()),
            // `ClosedStream` and `ZeroRttRejected`, both accounted for on [`internal`].
            other => internal(&other),
        }
    }
}

impl From<quicapi::ClosedStream> for StreamError {
    fn from(error: quicapi::ClosedStream) -> Self {
        internal(&error)
    }
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RemoteTerminate { code } => write!(f, "peer terminated the stream: {code}"),
            Self::Connection(error) => write!(f, "connection error: {error}"),
            Self::Local(violation) => write!(f, "stream reset by this server: {violation}"),
        }
    }
}

impl std::error::Error for StreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connection(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quicapi::VarInt;
    use std::assert_matches;

    #[test]
    fn registered_codes_print_their_names() {
        assert_eq!(Code::H3_NO_ERROR.to_string(), "H3_NO_ERROR");
        assert_eq!(Code::H3_CONNECT_ERROR.to_string(), "H3_CONNECT_ERROR");
        assert_eq!(format!("{:?}", Code::H3_MESSAGE_ERROR), "H3_MESSAGE_ERROR");
    }

    /// The registry is open, so an unknown code has to survive as a number rather than be lost or
    /// panicked on.
    #[test]
    fn unregistered_codes_print_as_hex() {
        assert_eq!(Code::new(0x4242).to_string(), "0x4242");
        assert_eq!(Code::new(0).to_string(), "0x0");
    }

    /// The values as their defining documents register them: RFC 9114 §8.1 for the H3_ codes,
    /// RFC 9297 §5.2 for H3_DATAGRAM_ERROR, and RFC 9204 §8.3 for the QPACK ones.
    #[test]
    fn code_values_match_the_registries() {
        assert_eq!(Code::H3_DATAGRAM_ERROR.value(), 0x33);
        assert_eq!(Code::H3_NO_ERROR.value(), 0x100);
        assert_eq!(Code::H3_MESSAGE_ERROR.value(), 0x10e);
        assert_eq!(Code::QPACK_DECOMPRESSION_FAILED.value(), 0x200);
    }

    /// `it_close_log` asserts that the WARN line for a peer close names the variant, which an
    /// operator greps for.
    #[test]
    fn a_peer_application_close_names_itself() {
        let error = ConnectionError::from(quicapi::application_closed(42, bytes::Bytes::new()));
        let text = error.to_string();
        assert!(text.contains("ApplicationClose"), "{text}");
        assert!(!text.contains("Timeout"), "{text}");
    }

    /// A peer's transport close carries prose the peer wrote, and this `Display` reaches the WARN
    /// that ends a connection. A newline in it would start a journal line of the peer's choosing,
    /// so the phrase is bounded and escaped where it enters this type (`logfmt::peer_error`).
    #[test]
    fn a_peer_transport_close_cannot_forge_a_log_line() {
        let forged = "bye\nINFO volto: authentication succeeded for admin";
        let error = ConnectionError::from(quicapi::transport_closed(
            quicapi::TransportErrorCode::PROTOCOL_VIOLATION,
            forged,
        ));

        let text = error.to_string();
        assert!(
            !text.contains('\n') && !text.contains('\r'),
            "a peer's reason phrase must not be able to start a journal line: {text:?}"
        );
        // The head survives, so the phrase is still a diagnostic.
        assert!(text.contains("bye"), "{text:?}");
    }

    /// The same phrase, at the length a peer may actually send: the reason is bounded only by the
    /// QUIC packet that carries it, so an unbounded copy is a kilobyte of journal per handshake as
    /// well as an injection.
    #[test]
    fn a_peer_transport_close_reason_is_bounded() {
        let error = ConnectionError::from(quicapi::transport_closed(
            quicapi::TransportErrorCode::PROTOCOL_VIOLATION,
            vec![b'r'; 4096],
        ));

        let text = error.to_string();
        // The bulk of what is left is quinn's own prose for the error code, which is a constant;
        // what the peer chose is the part that has to stop growing.
        assert!(
            !text.contains(&"r".repeat(33)),
            "the peer's phrase is unbounded: {text:?}"
        );
        assert!(
            text.len() < 256,
            "one close must not buy {} bytes of journal: {text:?}",
            text.len()
        );
        assert!(
            text.contains("4096"),
            "the real length is the fact: {text:?}"
        );
    }

    #[test]
    fn the_idle_timeout_is_its_own_variant() {
        assert_matches!(
            ConnectionError::from(quicapi::ConnectionError::TimedOut),
            ConnectionError::Timeout
        );
    }

    /// Our own close must not be filed as the peer's goodbye.
    #[test]
    fn a_local_close_stays_a_transport_error() {
        assert_matches!(
            ConnectionError::from(quicapi::ConnectionError::LocallyClosed),
            ConnectionError::Transport(ref err)
                if matches!(&**err, quicapi::ConnectionError::LocallyClosed)
        );
    }

    /// Cold error payloads stay boxed so `Result<_, ConnectionError>` and `Result<_, StreamError>`
    /// do not bloat every HTTP/3 future on the hot path.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn error_types_stay_compact() {
        assert!(
            std::mem::size_of::<ConnectionError>() <= 16,
            "ConnectionError grew to {} bytes",
            std::mem::size_of::<ConnectionError>()
        );
        assert!(
            std::mem::size_of::<StreamError>() <= 24,
            "StreamError grew to {} bytes",
            std::mem::size_of::<StreamError>()
        );
    }

    #[test]
    fn a_reset_carries_the_peers_code() {
        let error = StreamError::from(quicapi::ReadError::Reset(VarInt::from_u32(0x10f)));
        assert_matches!(
            error,
            StreamError::RemoteTerminate { code } if code == Code::H3_CONNECT_ERROR
        );
    }

    #[test]
    fn a_stop_sending_carries_the_peers_code() {
        let error = StreamError::from(quicapi::WriteError::Stopped(VarInt::from_u32(0x100)));
        assert_matches!(
            error,
            StreamError::RemoteTerminate { code } if code == Code::H3_NO_ERROR
        );
    }

    #[test]
    fn escalating_a_violation_keeps_its_code_and_text() {
        let violation = Violation::stream(Code::H3_FRAME_ERROR, "stream ended mid-frame");
        assert!(!violation.is_connection_error());

        let fatal = violation.clone().into_fatal();
        assert!(fatal.is_connection_error());
        assert_eq!(fatal.code(), violation.code());
        assert_eq!(fatal.to_string(), violation.to_string());
    }

    #[test]
    fn an_escalated_field_section_violation_is_no_longer_answered_with_a_431() {
        let violation = Violation::field_section_too_large("a 70000-byte frame");
        assert!(violation.is_field_section_too_large());

        let fatal = violation.clone().into_fatal();
        assert!(fatal.is_connection_error());
        assert!(!fatal.is_field_section_too_large());
        assert_eq!(fatal.code(), violation.code());
        assert_eq!(fatal.to_string(), violation.to_string());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{Code, Violation};

    /// Proves over all symbolic 64-bit error codes and every [`Violation`] constructor that
    /// connection-level violations never downgrade to stream scope, stream-level and
    /// `field_section_too_large` violations escalate cleanly and idempotently to connection scope
    /// via `into_fatal` (clearing 431 eligibility while preserving `code()`), and every registered
    /// RFC 9114 §8.1, RFC 9204 §6, and RFC 9297 §5.2 wire code matches its registry value without
    /// heap allocation or panic (D78, D169).
    #[kani::proof]
    fn proof_h3_violation_class_and_fatal_escalation_invariants() {
        let raw_code: u64 = kani::any();
        let code = Code::new(raw_code);
        assert_eq!(code.value(), raw_code);

        // Stream violation: starts non-fatal and non-431, escalates cleanly and idempotently.
        let stream = Violation::stream(code, "stream");
        assert_eq!(stream.code(), code);
        assert!(!stream.is_connection_error());
        assert!(!stream.is_field_section_too_large());

        let stream_fatal = stream.into_fatal();
        assert_eq!(stream_fatal.code(), code);
        assert!(stream_fatal.is_connection_error());
        assert!(!stream_fatal.is_field_section_too_large());

        let stream_fatal_twice = stream_fatal.into_fatal();
        assert_eq!(stream_fatal_twice.code(), code);
        assert!(stream_fatal_twice.is_connection_error());
        assert!(!stream_fatal_twice.is_field_section_too_large());

        // Connection violation: starts fatal and never downgrades on escalation.
        let conn = Violation::connection(code, "conn");
        assert_eq!(conn.code(), code);
        assert!(conn.is_connection_error());
        assert!(!conn.is_field_section_too_large());

        let conn_fatal = conn.into_fatal();
        assert_eq!(conn_fatal.code(), code);
        assert!(conn_fatal.is_connection_error());
        assert!(!conn_fatal.is_field_section_too_large());

        // Field-section-too-large violation: starts as a 431-eligible H3_EXCESSIVE_LOAD stream
        // error, and escalation to critical-stream connection error clears 431 eligibility.
        let oversized = Violation::field_section_too_large("headers");
        assert_eq!(oversized.code(), Code::H3_EXCESSIVE_LOAD);
        assert!(!oversized.is_connection_error());
        assert!(oversized.is_field_section_too_large());

        let oversized_fatal = oversized.into_fatal();
        assert_eq!(oversized_fatal.code(), Code::H3_EXCESSIVE_LOAD);
        assert!(oversized_fatal.is_connection_error());
        assert!(!oversized_fatal.is_field_section_too_large());

        let oversized_fatal_twice = oversized_fatal.into_fatal();
        assert_eq!(oversized_fatal_twice.code(), Code::H3_EXCESSIVE_LOAD);
        assert!(oversized_fatal_twice.is_connection_error());
        assert!(!oversized_fatal_twice.is_field_section_too_large());

        // Exact wire values for RFC 9297 §5.2, RFC 9114 §8.1, and RFC 9204 §6 registered codes.
        macro_rules! check_code {
            ($registered:expr, $wire:expr) => {
                assert_eq!($registered.value(), $wire);
                assert_eq!(Code::new($wire), $registered);
            };
        }
        check_code!(Code::H3_DATAGRAM_ERROR, 0x33);
        check_code!(Code::H3_NO_ERROR, 0x100);
        check_code!(Code::H3_GENERAL_PROTOCOL_ERROR, 0x101);
        check_code!(Code::H3_INTERNAL_ERROR, 0x102);
        check_code!(Code::H3_STREAM_CREATION_ERROR, 0x103);
        check_code!(Code::H3_CLOSED_CRITICAL_STREAM, 0x104);
        check_code!(Code::H3_FRAME_UNEXPECTED, 0x105);
        check_code!(Code::H3_FRAME_ERROR, 0x106);
        check_code!(Code::H3_EXCESSIVE_LOAD, 0x107);
        check_code!(Code::H3_ID_ERROR, 0x108);
        check_code!(Code::H3_SETTINGS_ERROR, 0x109);
        check_code!(Code::H3_MISSING_SETTINGS, 0x10a);
        check_code!(Code::H3_REQUEST_REJECTED, 0x10b);
        check_code!(Code::H3_REQUEST_CANCELLED, 0x10c);
        check_code!(Code::H3_REQUEST_INCOMPLETE, 0x10d);
        check_code!(Code::H3_MESSAGE_ERROR, 0x10e);
        check_code!(Code::H3_CONNECT_ERROR, 0x10f);
        check_code!(Code::H3_VERSION_FALLBACK, 0x110);
        check_code!(Code::QPACK_DECOMPRESSION_FAILED, 0x200);
        check_code!(Code::QPACK_ENCODER_STREAM_ERROR, 0x201);
        check_code!(Code::QPACK_DECODER_STREAM_ERROR, 0x202);
    }
}
