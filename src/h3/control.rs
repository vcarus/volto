//! What the peer sends outside its request streams: its unidirectional streams (RFC 9114 §6.2) and
//! its HTTP Datagrams.
//!
//! Both halves run two tasks from here for the life of the connection. [`serve_peer`] hands each
//! unidirectional stream to [`serve_stream`], which dispatches it by its type, applies the control
//! stream's frame rules and checks the two QPACK streams (RFC 9204 §4.2). It also watches this
//! endpoint's three critical streams for a STOP_SENDING ([`stop_requested`]). [`route_datagrams`]
//! routes each datagram through `super::router`.

use std::borrow::Cow;

use tokio::task::JoinSet;
use tracing::debug;

use crate::quicapi;
use crate::varint::{VARINT_MAX_LEN, peek_varint, varint_len_of_first};

use super::error::{Code, StreamError, Violation};
use super::frame::{self, BufferBudget, Frame, FrameReader, Item};
use super::handle::{
    Handle, OnceStream, Role, STREAM_CONTROL, STREAM_PUSH, STREAM_QPACK_DECODER,
    STREAM_QPACK_ENCODER, Shared, guarded,
};
use super::router::route_datagram;
use super::varint;

/// Dispatches one unidirectional stream by its type (RFC 9114 §6.2).
///
/// # The deadline on the type
///
/// Until its type varint arrives, a stream cannot be classified as the control stream, a QPACK
/// stream, or something to abort. So reading the type is the one wait here that no protocol rule
/// ends. A peer that opens streams and writes half a varint on each would hold a task apiece for as
/// long as the connection lives.
///
/// One idle timeout bounds it, as `Handle::idle` describes. What follows is a `stop`, not a
/// connection error: nothing was violated, and the peer keeps every stream it has underway. The
/// code is our own choice. A stream that never declares its type is one this endpoint will not
/// accept, which is how RFC 9114 §8.1 defines it:
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-8.1
//# H3_STREAM_CREATION_ERROR (0x0103):  The endpoint detected that its
//# peer created a stream that it will not accept.
///
/// It is also the code §6.2 recommends for aborting an unknown stream type, three arms below.
pub(super) async fn serve_stream(handle: Handle, mut recv: quicapi::RecvStream) {
    let typed = tokio::time::timeout(handle.idle, read_stream_type(&mut recv)).await;

    let stream_type = match typed {
        Ok(Ok(Some(stream_type))) => stream_type,

        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2
        //# A receiver MUST tolerate unidirectional streams being closed or reset
        //# prior to the reception of the unidirectional stream header.
        Ok(Ok(None)) => return,
        Ok(Err(error)) => {
            debug!(%error, "a unidirectional stream failed before its type arrived");
            return;
        }
        Err(_elapsed) => {
            debug!(
                timeout_secs = handle.idle.as_secs(),
                "abandoning a unidirectional stream whose type never arrived"
            );
            let _ = recv.stop(varint(Code::H3_STREAM_CREATION_ERROR));
            return;
        }
    };

    match stream_type {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
        //# Only one control stream per peer is permitted; receipt of a second
        //# stream claiming to be a control stream MUST be treated as a
        //# connection error of type H3_STREAM_CREATION_ERROR.
        STREAM_CONTROL => {
            if handle.shared.opened_before(OnceStream::Control) {
                handle.fail(duplicate("a second control stream"));
                return;
            }
            serve_control(&handle, recv).await;
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.2
        //# Only servers can push; if a server receives a client-initiated push
        //# stream, this MUST be treated as a connection error of type
        //# H3_STREAM_CREATION_ERROR.
        STREAM_PUSH if handle.shared.role == Role::Server => {
            handle.fail(Violation::connection(
                Code::H3_STREAM_CREATION_ERROR,
                "a client opened a push stream",
            ));
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.6
        //# A client MUST treat receipt of a push stream as a connection
        //# error of type H3_ID_ERROR when no MAX_PUSH_ID frame has been sent or
        //# when the stream references a push ID that is greater than the maximum
        //# push ID.
        //
        // The client half never sends MAX_PUSH_ID, so every push stream is refused, before its push
        // ID is read.
        STREAM_PUSH => {
            handle.fail(Violation::connection(
                Code::H3_ID_ERROR,
                "a push stream on a connection where no push was allowed",
            ));
        }

        STREAM_QPACK_ENCODER => serve_qpack(&handle, recv, QpackStream::Encoder).await,
        STREAM_QPACK_DECODER => serve_qpack(&handle, recv, QpackStream::Decoder).await,

        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2
        //# Recipients of unknown stream types MUST either abort reading of the
        //# stream or discard incoming data without further processing.  If
        //# reading is aborted, the recipient SHOULD use the
        //# H3_STREAM_CREATION_ERROR error code or a reserved error code
        //# (Section 8.1).  The recipient MUST NOT consider unknown stream types
        //# to be a connection error of any kind.
        other => {
            debug!(
                stream_type = other,
                "aborting a unidirectional stream of an unknown type"
            );
            let _ = recv.stop(varint(Code::H3_STREAM_CREATION_ERROR));
        }
    }
}

/// Reads the peer's control stream until the connection ends.
async fn serve_control(handle: &Handle, recv: quicapi::RecvStream) {
    // Not the connection's budget; [`BufferBudget::unshared`] says why.
    let mut frames = match handle.shared.role {
        Role::Server => FrameReader::on_server_control(recv, BufferBudget::unshared()),
        Role::Client => FrameReader::on_client_control(recv, BufferBudget::unshared()),
    };
    let mut control = Control::default();

    // The two endings RFC 9114 §6.2.1 forbids, as a detail string for [`critical_stream_closed`].
    // Both leave the loop rather than reporting on the spot, so the exemption is checked once and
    // is the same for a clean finish and a reset:
    //
    //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
    //# The sender MUST NOT close the control stream, and the receiver
    //# MUST NOT request that the sender close the control stream.
    let ended: Cow<'static, str> = loop {
        // Read before `next`: the decoder records a SETTINGS when it returns one, and `accept`
        // needs the state from before this item.
        let settings_seen = frames.settings_seen();
        let item = match frames.next().await {
            Ok(Some(item)) => item,

            Ok(None) => break "the peer closed its control stream".into(),

            // Every framing rule is fatal here, whatever it would have been on a request stream:
            // the connection cannot go on without the stream that carries SETTINGS and GOAWAY.
            Err(frame::Error::Protocol(violation)) => {
                handle.fail(violation.into_fatal());
                return;
            }
            // The connection ending under the stream is one of these too, and
            // `critical_stream_closed` lets it pass: quinn records the connection's error before
            // any read fails with it.
            Err(frame::Error::Stream(error)) => {
                break format!("the peer reset its control stream: {error}").into();
            }
        };

        if let Err(violation) = control.accept(item, settings_seen, &handle.shared) {
            handle.fail(violation);
            return;
        }
    };

    if let Some(violation) = critical_stream_closed(ended, handle.quic.close_reason().as_ref()) {
        handle.fail(violation);
    }
}

/// What an ending of one of the peer's critical streams means, given `close_reason`.
///
/// One helper for the three streams and for both of the endings each of them has, because the two
/// RFCs state one verdict for all six: neither tells a clean finish from a reset, and neither tells
/// the control stream from a QPACK stream. `detail` says which stream ended and how, for the
/// message only.
///
/// `close_reason` is [`quinn::Connection::close_reason`]: `Some` once the connection is over,
/// whoever ended it.
///
/// The rule below always applies while the connection is live. Once it has ended, there is nothing
/// left to protect. A peer closing a connection finishes or resets its send streams and sends
/// CONNECTION_CLOSE at the same time, and the two can be read here in either order. Answering an
/// ordinary close with a protocol error would log that race as a fault.
///
/// The same verdict, and the same exemption, apply to a STOP_SENDING on one of this endpoint's
/// critical streams, which [`serve_peer`] passes here. quinn sends STOP_SENDING for a receive
/// stream that is dropped unread while the connection is open, so a peer stack that drops its
/// readers as it closes can send it in the packet that carries its CONNECTION_CLOSE.
pub(super) fn critical_stream_closed(
    detail: impl Into<Cow<'static, str>>,
    close_reason: Option<&quicapi::ConnectionError>,
) -> Option<Violation> {
    if close_reason.is_some() {
        return None;
    }

    //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
    //# If either control stream is closed at any point, this MUST be treated
    //# as a connection error of type H3_CLOSED_CRITICAL_STREAM.

    //= https://www.rfc-editor.org/rfc/rfc9204#section-4.2
    //# The sender MUST NOT close either of these streams, and the receiver
    //# MUST NOT request that the sender close either of these streams.
    //# Closure of either unidirectional stream type MUST be treated as a
    //# connection error of type H3_CLOSED_CRITICAL_STREAM.
    Some(Violation::connection(
        Code::H3_CLOSED_CRITICAL_STREAM,
        detail,
    ))
}

/// The control stream's frame rules (RFC 9114 §6.2.1).
///
/// Separated from the reading loop so the rules can be tested as a table rather than through a live
/// connection. Whether SETTINGS has been seen is not stored here: the stream's `FrameReader`
/// records it, and [`Self::accept`] takes it as an argument.
#[derive(Debug, Default)]
struct Control {
    /// The largest push ID the peer has allowed (RFC 9114 §7.2.7), if any.
    ///
    /// Kept only to enforce that it never shrinks: this server never pushes, so the value itself is
    /// never consulted.
    max_push_id: Option<u64>,
    /// Unknown frames skipped on this stream, logged on a doubling schedule. A zero-length unknown
    /// frame is two bytes and RFC 9114 §9 says to ignore it, so a line apiece would amplify a
    /// peer's bytes into the log; greasing is still visible in a debug trace.
    skipped: crate::logfmt::Sampler,
}

impl Control {
    /// Applies one item from the control stream.
    ///
    /// `seen` is whether a SETTINGS frame came before this item.
    ///
    /// Through [`serve_control`] only these reach it: the first SETTINGS, and after it a GOAWAY,
    /// CANCEL_PUSH, MAX_PUSH_ID or skipped unknown frame. `frame::misplaced` refuses every other
    /// item from its frame header, before any payload is buffered, and quotes the rules. The two
    /// last arms repeat its verdicts, because the `match` has to cover every [`Item`]. They must
    /// not become a panic, because an unauthenticated peer writes this stream.
    fn accept(&mut self, item: Item, seen: bool, shared: &Shared) -> Result<(), Violation> {
        match (item, seen) {
            (Item::Frame(Frame::Settings(settings)), false) => {
                // At a server the parser has already logged a value other than 0 or 1
                // (`super::settings::parse_settings`).
                if shared.role == Role::Client {
                    client_connect_protocol(settings.connect_protocol)?;
                }
                shared.settings_arrived(&settings);
                Ok(())
            }

            // RFC 9114 §9's rule that unknown values are ignored, quoted in full in `super`.
            (Item::Skipped { kind }, true) => {
                if let Some(skipped) = self.skipped.record() {
                    debug!(
                        frame_type = kind,
                        skipped,
                        "ignoring a frame of an unknown type on the control stream; \
                         further ones are logged as the count doubles"
                    );
                }
                Ok(())
            }

            (Item::Frame(Frame::Goaway(identifier)), true) => {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.6
                //# In the server-to-client direction, it carries a QUIC stream ID for a client-
                //# initiated bidirectional stream encoded as a variable-length integer.
                //# A client MUST treat receipt of a GOAWAY frame containing a stream ID
                //# of any other type as a connection error of type H3_ID_ERROR.
                //
                // RFC 9000 §2.1 numbers a client-initiated bidirectional stream with the two low
                // bits clear, so its ID is a multiple of four. A client's GOAWAY carries a push ID
                // instead, which has no such shape, so the server reads none.
                if shared.role == Role::Client && identifier % 4 != 0 {
                    return Err(Violation::connection(
                        Code::H3_ID_ERROR,
                        format!(
                            "a GOAWAY naming stream {identifier}, which is not a \
                             client-initiated bidirectional stream"
                        ),
                    ));
                }

                //= https://www.rfc-editor.org/rfc/rfc9114#section-5.2
                //# Receiving a GOAWAY containing a larger identifier than
                //# previously received MUST be treated as a connection error of
                //# type H3_ID_ERROR.
                if shared
                    .goaway_received()
                    .is_some_and(|previous| identifier > previous)
                {
                    return Err(Violation::connection(
                        Code::H3_ID_ERROR,
                        format!("a GOAWAY identifier that grew to {identifier}"),
                    ));
                }
                shared.goaway_arrived(identifier);
                Ok(())
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.3
            //# If a CANCEL_PUSH frame is received that
            //# references a push ID greater than currently allowed on the
            //# connection, this MUST be treated as a connection error of type
            //# H3_ID_ERROR.
            //
            // The client half never sends MAX_PUSH_ID, so no push ID is allowed and every
            // CANCEL_PUSH names one past the limit.
            (Item::Frame(Frame::CancelPush(push_id)), true) if shared.role == Role::Client => {
                Err(Violation::connection(
                    Code::H3_ID_ERROR,
                    format!(
                        "a CANCEL_PUSH for push ID {push_id} on a connection where no push \
                         was allowed"
                    ),
                ))
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.3
            //# If a server receives a CANCEL_PUSH frame for a push ID that has
            //# not yet been mentioned by a PUSH_PROMISE frame, this MUST be
            //# treated as a connection error of type H3_ID_ERROR.
            //
            // This server never sends PUSH_PROMISE, so no push ID has ever been mentioned and every
            // CANCEL_PUSH names one that has not.
            (Item::Frame(Frame::CancelPush(push_id)), true) => Err(Violation::connection(
                Code::H3_ID_ERROR,
                format!("a CANCEL_PUSH for push ID {push_id}, which was never promised"),
            )),

            // `frame::misplaced` refuses a MAX_PUSH_ID from a server at its header, with RFC 9114
            // §7.2.7's quote, so the client half never gets here. This arm repeats the verdict so
            // that the match stays total without a panic.
            (Item::Frame(Frame::MaxPushId(_)), true) if shared.role == Role::Client => {
                Err(unexpected("a MAX_PUSH_ID frame from a server"))
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.7
            //# A MAX_PUSH_ID frame cannot reduce the maximum push ID; receipt of
            //# a MAX_PUSH_ID frame that contains a smaller value than previously
            //# received MUST be treated as a connection error of type H3_ID_ERROR.
            (Item::Frame(Frame::MaxPushId(push_id)), true) => {
                if self.max_push_id.is_some_and(|previous| push_id < previous) {
                    return Err(Violation::connection(
                        Code::H3_ID_ERROR,
                        format!("a MAX_PUSH_ID that shrank to {push_id}"),
                    ));
                }
                self.max_push_id = Some(push_id);
                Ok(())
            }

            (_, false) => Err(missing_settings()),
            (_, true) => Err(unexpected("a frame the control stream does not carry")),
        }
    }
}

/// What the client half does with the value of `SETTINGS_ENABLE_CONNECT_PROTOCOL` a server sent:
/// refuses a value outside 0 and 1.
///
//= https://www.rfc-editor.org/rfc/rfc8441#section-3
//# The new parameter name is SETTINGS_ENABLE_CONNECT_PROTOCOL.  The
//# value of the parameter MUST be 0 or 1.
///
/// RFC 8441 names no error for a value outside that, and RFC 9220 §3 adds none for HTTP/3. Our rule
/// is to close the connection with H3_SETTINGS_ERROR, the code RFC 9114 §8.1 defines for "an error
/// in the payload of a SETTINGS frame". Unlike at a server, the value has a meaning here: 1 allows
/// extended CONNECT. A server that sends 2 has broken the one rule on the value, and a client
/// cannot tell what it meant.
fn client_connect_protocol(value: u64) -> Result<(), Violation> {
    if value > 1 {
        return Err(Violation::connection(
            Code::H3_SETTINGS_ERROR,
            format!("SETTINGS_ENABLE_CONNECT_PROTOCOL with the value {value}, not 0 or 1"),
        ));
    }
    Ok(())
}

/// Which of the peer's two QPACK streams (RFC 9204 §4.2) is being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QpackStream {
    /// The peer's encoder stream, carrying encoder instructions (RFC 9204 §4.3).
    Encoder,
    /// The peer's decoder stream, carrying decoder instructions (RFC 9204 §4.4).
    Decoder,
}

impl QpackStream {
    /// This stream's kind among the ones the peer may open only once.
    fn once(self) -> OnceStream {
        match self {
            Self::Encoder => OnceStream::QpackEncoder,
            Self::Decoder => OnceStream::QpackDecoder,
        }
    }

    /// The error code RFC 9204 §6 assigns to a fault on this stream.
    fn code(self) -> Code {
        match self {
            Self::Encoder => Code::QPACK_ENCODER_STREAM_ERROR,
            Self::Decoder => Code::QPACK_DECODER_STREAM_ERROR,
        }
    }

    /// What to call this stream in a message.
    fn name(self) -> &'static str {
        match self {
            Self::Encoder => "encoder",
            Self::Decoder => "decoder",
        }
    }
}

/// The most continuation bytes an instruction's prefixed integer may run to.
///
/// RFC 9204 §4.1.1 requires decoding integers "up to and including 62 bits long", which a 5- or
/// 6-bit prefix reaches in nine continuation bytes of seven bits each. A tenth is a value no
/// conformant encoder produces, and this server's own rule is to end the stream there rather than
/// read on forever.
const MAX_INTEGER_CONTINUATION: usize = 9;

/// Where the peer's QPACK stream stands between two bytes.
///
/// The whole of [`serve_qpack`]'s per-byte state. The peer chooses where its stream is cut into
/// `read_chunk` results, and the verdict may not depend on that. So the state lives across chunks,
/// and the step that advances it is a function of one byte and this state. That also lets the tests
/// drive it without a live [`quinn::RecvStream`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum QpackProgress {
    /// The next byte is the first byte of an instruction.
    #[default]
    Instruction,
    /// The next byte continues the prefixed integer that the last accepted instruction started.
    /// `continuation` is how many continuation bytes of that integer have been read so far.
    Integer { continuation: usize },
}

impl QpackProgress {
    /// Judges one byte of the peer's QPACK stream and advances the state.
    ///
    /// A byte is either a continuation of the integer the last instruction started, in which case
    /// only its top bit matters and the `continuation` count of [`Self::Integer`] counts it, or the
    /// first byte of a new instruction, which [`qpack_instruction`] judges.
    fn take(&mut self, kind: QpackStream, byte: u8) -> Result<(), Violation> {
        match *self {
            Self::Integer { continuation } => {
                let continuation = continuation + 1;
                if continuation > MAX_INTEGER_CONTINUATION {
                    return Err(Violation::connection(
                        kind.code(),
                        "an integer past 62 bits",
                    ));
                }
                *self = if byte & 0b1000_0000 != 0 {
                    Self::Integer { continuation }
                } else {
                    Self::Instruction
                };
            }
            Self::Instruction => {
                if qpack_instruction(kind, byte)? {
                    *self = Self::Integer { continuation: 0 };
                }
            }
        }
        Ok(())
    }
}

/// Reads one of the peer's QPACK streams for the life of the connection.
///
/// This decoder advertised a table capacity of zero and this encoder never touches the dynamic
/// table, so neither stream can carry an instruction that changes anything here. They still have to
/// be read: a receiver that never reads stalls the peer's stream flow control, and RFC 9204 §4.2
/// forbids the peer from closing them, so stopping them is not an option either. Reading means
/// checking: with no table, nearly every instruction is one the RFC makes a connection error, and
/// [`qpack_instruction`] says which. Only the first byte of each is needed, so the rest of an
/// accepted instruction is skipped, with [`QpackProgress`] as the state.
///
/// RFC 9204 §4.2 also makes the *peer* closing one of these streams a connection error;
/// [`critical_stream_closed`] reports it, under the same rules as for the control stream.
async fn serve_qpack(handle: &Handle, mut recv: quicapi::RecvStream, kind: QpackStream) {
    if handle.shared.opened_before(kind.once()) {
        handle.fail(duplicate("a second QPACK stream of the same kind"));
        return;
    }

    let mut progress = QpackProgress::default();

    // The two endings §4.2 forbids, as a detail string for [`critical_stream_closed`]. A read error
    // that is the connection itself ending needs no arm of its own: `close_reason` is `Some` by
    // then, which is exactly the exemption.
    let ended = loop {
        // Charged to tokio's budget for the reason `FrameReader::next` gives.
        let chunk = match tokio::task::coop::cooperative(recv.read_chunk(usize::MAX, true)).await {
            Ok(Some(chunk)) => chunk,

            Ok(None) => break format!("the peer closed its QPACK {} stream", kind.name()),
            Err(error) => {
                break format!("the peer reset its QPACK {} stream: {error}", kind.name());
            }
        };

        for &byte in &chunk.bytes {
            if let Err(violation) = progress.take(kind, byte) {
                handle.fail(violation);
                return;
            }
        }
    };

    if let Some(violation) = critical_stream_closed(ended, handle.quic.close_reason().as_ref()) {
        handle.fail(violation);
    }
}

/// Judges an instruction on one of the peer's QPACK streams by its first byte.
///
/// `Ok(true)` means the instruction is acceptable and its integer continues into the bytes that
/// follow; `Ok(false)` that it is acceptable and complete; `Err` that it is a connection error. The
/// first byte is always enough: every refused instruction is refused by its opcode alone, and for
/// the two that are allowed the prefix bits settle the only question there is.
fn qpack_instruction(kind: QpackStream, first: u8) -> Result<bool, Violation> {
    let refuse = |what: &'static str| Err(Violation::connection(kind.code(), what));

    match kind {
        QpackStream::Encoder => {
            //= https://www.rfc-editor.org/rfc/rfc9204#section-3.2.2
            //# It is an error if the encoder attempts to add an entry that is
            //# larger than the dynamic table capacity; the decoder MUST treat
            //# this as a connection error of type QPACK_ENCODER_STREAM_ERROR.
            //
            // With a capacity of zero every entry is larger than it, which covers both Insert
            // instructions (§4.3.2, §4.3.3) and Duplicate (§4.3.4), which adds an entry too.
            if first & 0b1000_0000 != 0 {
                return refuse("an Insert with Name Reference with no dynamic table");
            }
            if first & 0b0100_0000 != 0 {
                return refuse("an Insert with Literal Name with no dynamic table");
            }
            if first & 0b0010_0000 != 0 {
                //= https://www.rfc-editor.org/rfc/rfc9204#section-4.3.1
                //# The decoder MUST treat a new dynamic table capacity value that
                //# exceeds this limit as a connection error of type
                //# QPACK_ENCODER_STREAM_ERROR.
                //
                // The limit is the zero this server advertised, and a 5-bit prefix of zero is the
                // only encoding of zero (§4.1.1), so the first byte decides.
                if first & 0b0001_1111 != 0 {
                    return refuse("a dynamic table capacity above the zero this server allows");
                }
                return Ok(false);
            }
            refuse("a Duplicate with no dynamic table")
        }

        QpackStream::Decoder => {
            if first & 0b1000_0000 != 0 {
                //= https://www.rfc-editor.org/rfc/rfc9204#section-4.4.1
                //# If an encoder receives a Section Acknowledgment instruction
                //# referring to a stream on which every encoded field section
                //# with a non-zero Required Insert Count has already been
                //# acknowledged, this MUST be treated as a connection error of
                //# type QPACK_DECODER_STREAM_ERROR.
                //
                // This encoder never uses the dynamic table, so no field section it sent had a
                // non-zero Required Insert Count. On every stream, all such sections (there are
                // none) are already acknowledged.
                return refuse("a Section Acknowledgment for a field section that needed none");
            }
            if first & 0b0100_0000 != 0 {
                // Stream Cancellation (§4.4.2): nothing to undo and nothing the RFC asks to check;
                // only the stream id has to be read past.
                return Ok(first & 0b0011_1111 == 0b0011_1111);
            }
            //= https://www.rfc-editor.org/rfc/rfc9204#section-4.4.3
            //# An encoder that receives an Increment field equal to zero, or one
            //# that increases the Known Received Count beyond what the encoder
            //# has sent, MUST treat this as a connection error of type
            //# QPACK_DECODER_STREAM_ERROR.
            //
            // This encoder has sent no insertions, so any increment is beyond them, and an
            // increment of zero is an error in its own right.
            refuse("an Insert Count Increment when nothing was inserted")
        }
    }
}

/// The rules of the peer's control stream and of its two QPACK streams without a connection, for
/// the fuzz target `control`: `Control::accept` for the items a `FrameDecoder` of the control
/// stream hands out, and `QpackProgress::take` for each byte of a QPACK stream, the same calls
/// `serve_control` and `serve_qpack` make.
#[doc(hidden)]
#[derive(Default)]
pub struct Rules {
    control: Control,
    shared: Shared,
    encoder: QpackProgress,
    decoder: QpackProgress,
}

impl Rules {
    /// The rules as the client half applies them to a server's streams, or with `client` false as
    /// the server applies them to a client's.
    pub fn new(client: bool) -> Self {
        let mut rules = Self::default();
        rules.shared.role = if client { Role::Client } else { Role::Server };
        rules
    }

    /// `Control::accept` for one item of the control stream; `seen` is whether a SETTINGS frame
    /// came before it.
    pub fn control(&mut self, item: Item, seen: bool) -> Result<(), Violation> {
        self.control.accept(item, seen, &self.shared)
    }

    /// The identifier of the last GOAWAY accepted, if any.
    pub fn goaway(&self) -> Option<u64> {
        self.shared.goaway_received()
    }

    /// The largest push ID accepted, if any.
    pub fn max_push_id(&self) -> Option<u64> {
        self.control.max_push_id
    }

    /// `QpackProgress::take` for one byte of the encoder stream, or with `encoder` false of the
    /// decoder stream.
    pub fn qpack(&mut self, encoder: bool, byte: u8) -> Result<(), Violation> {
        if encoder {
            self.encoder.take(QpackStream::Encoder, byte)
        } else {
            self.decoder.take(QpackStream::Decoder, byte)
        }
    }
}

/// Reads a unidirectional stream's type, the varint it opens with.
///
/// `Ok(None)` means the stream ended before the type was complete, which RFC 9114 §6.2 requires a
/// receiver to tolerate.
async fn read_stream_type(recv: &mut quicapi::RecvStream) -> Result<Option<u64>, StreamError> {
    let mut buf = [0u8; VARINT_MAX_LEN];

    match recv.read_exact(&mut buf[..1]).await {
        Ok(()) => {}
        Err(quicapi::ReadExactError::FinishedEarly(_)) => return Ok(None),
        Err(quicapi::ReadExactError::ReadError(error)) => return Err(error.into()),
    }

    let length = varint_len_of_first(buf[0]);
    if length > 1 {
        match recv.read_exact(&mut buf[1..length]).await {
            Ok(()) => {}
            Err(quicapi::ReadExactError::FinishedEarly(_)) => return Ok(None),
            Err(quicapi::ReadExactError::ReadError(error)) => return Err(error.into()),
        }
    }

    Ok(peek_varint(&buf[..length]).map(|(value, _)| value))
}

/// A second stream of a kind the peer may only open once (RFC 9114 §6.2.1).
fn duplicate(detail: &'static str) -> Violation {
    Violation::connection(Code::H3_STREAM_CREATION_ERROR, detail)
}

/// A frame that is not allowed where it appeared (RFC 9114 §7.2).
fn unexpected(detail: &'static str) -> Violation {
    Violation::connection(Code::H3_FRAME_UNEXPECTED, detail)
}

/// The control stream did not open with SETTINGS (RFC 9114 §6.2.1).
fn missing_settings() -> Violation {
    Violation::connection(
        Code::H3_MISSING_SETTINGS,
        "the control stream did not begin with SETTINGS",
    )
}

/// Serves the peer's unidirectional streams for the life of the connection, and watches this
/// endpoint's three critical streams for a STOP_SENDING.
///
/// The peer's HTTP Datagrams are routed by [`route_datagrams`], on a task of its own beside this
/// one. Both tasks serve the connection rather than any stream, and both end when it does. They are
/// separate so that the path of a datagram polls nothing but the datagram read. In one task, every
/// wake by a datagram also polled the accept, which takes quinn's connection lock, and the three
/// futures of the stop watch, and none of them had anything.
///
/// What is guaranteed about the order of work. No datagram is read in this task, so a flood of
/// datagrams cannot hold a unidirectional stream behind it here. This task is woken only by a
/// stream, a STOP_SENDING or the end of the connection. The runtime schedules the two tasks like
/// any others, and the datagram task returns `Pending` after each cooperative budget, as
/// [`route_datagrams`] says. Handling here is short: a unidirectional stream gets a task of its
/// own. The accept is not charged to tokio's budget. The peer can have at most
/// `max_concurrent_uni_streams` unidirectional streams open, and gets more credit only when the
/// tasks this one spawned have finished with theirs.
///
/// `stopped` is [`stop_requested`] over this endpoint's three critical streams. A STOP_SENDING
/// found once the connection is already closing is not a violation, for the reason
/// `critical_stream_closed` gives.
pub(super) async fn serve_peer(handle: Handle, stopped: impl Future<Output = String>) {
    let mut streams = JoinSet::new();
    let mut stopped = std::pin::pin!(stopped);

    loop {
        // A new accept on each pass is enough. The only other branch returns, so no accept is
        // dropped while the loop goes on.
        tokio::select! {
            detail = &mut stopped => {
                let closed = critical_stream_closed(detail, handle.quic.close_reason().as_ref());
                if let Some(violation) = closed {
                    handle.fail(violation);
                }
                return;
            }

            accepted = handle.quic.accept_uni() => {
                let Ok(recv) = accepted else {
                    // The connection is gone; so is anything that could arrive on it.
                    return;
                };

                // Reap the handlers that have finished, so a peer opening streams in a loop cannot
                // make this set grow without bound.
                while streams.try_join_next().is_some() {}

                // Guarded as this task is, so that a panic on one stream ends the connection
                // rather than leave the peer's control or QPACK stream unread.
                streams.spawn(guarded(
                    handle.clone(),
                    "serve_stream",
                    serve_stream(handle.clone(), recv),
                ));
            }
        }
    }
}

/// Routes the peer's HTTP Datagrams to the sessions that claimed them, for the life of the
/// connection.
///
/// A task of its own beside [`serve_peer`], so that a datagram costs one poll of the read and
/// nothing else. Handling is short: a datagram is a map lookup and a `try_send` that never blocks
/// ([`route_datagram`]).
///
/// It ends when the read fails, which happens only once the connection has ended, however it ended:
/// closed by the peer, by the idle timeout, or by [`Handle::fail`] from any task, [`serve_peer`]
/// included. quinn hands out the datagrams it already holds before it reports the error, and those
/// are finite. It also ends on a datagram that [`route_datagram`] refuses, after it has closed the
/// connection with that violation. `Established` aborts it on drop, as it aborts [`serve_peer`].
///
/// `cooperative` charges tokio's budget for each datagram read, as a tokio socket read would be
/// charged. quinn's read is not a tokio resource and charges nothing. Without the charge, this loop
/// runs without returning `Pending` for as long as datagrams are queued. The session task that
/// `route_datagram` wakes is put in this worker's LIFO slot, and no other worker takes a task from
/// that slot, so the session would not run until this loop stopped. With the charge, one poll of
/// this task routes at most one budget of datagrams (128 in tokio 1.54): the read then returns
/// `Pending`, so this task returns `Pending` too. The worker then moves the session task this woke
/// out of its LIFO slot to its run queue, where any idle worker can take it, and the runtime polls
/// this task again later. What is not guaranteed is how fast this task gets through a flood: it is
/// rescheduled like any other task, and datagrams the transport cannot hold meanwhile are dropped
/// by quinn.
pub(super) async fn route_datagrams(handle: Handle) {
    loop {
        // `cooperative` charges tokio's budget for each datagram read; the doc above says why.
        let datagram = match tokio::task::coop::cooperative(handle.quic.read_datagram()).await {
            Ok(datagram) => datagram,
            // The connection is gone; so is every session on it.
            Err(error) => {
                datagrams_stopped(error);
                return;
            }
        };

        if let Err(violation) = route_datagram(&handle.shared.router, datagram) {
            handle.fail(violation);
            return;
        }
    }
}

/// Completes when the peer sends STOP_SENDING on one of this endpoint's three critical streams,
/// with the text of the violation.
///
/// A write would find the STOP_SENDING too ([`Handle::critical_write`]), but the control stream is
/// written once more at most, for GOAWAY, and the two QPACK streams never are. So the three are
/// watched for the life of the connection.
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
//# The sender MUST NOT close the control stream, and the receiver
//# MUST NOT request that the sender close the control stream.  If either
//# control stream is closed at any point, this MUST be treated as a
//# connection error of type H3_CLOSED_CRITICAL_STREAM.
//
//= https://www.rfc-editor.org/rfc/rfc9204#section-4.2
//# The sender MUST NOT close either of these streams, and the receiver
//# MUST NOT request that the sender close either of these streams.
//# Closure of either unidirectional stream type MUST be treated as a
//# connection error of type H3_CLOSED_CRITICAL_STREAM.
///
/// Each argument is the stream's `quinn::SendStream::stopped`. One that ends without a STOP_SENDING
/// never completes this: an error is the connection ending, and `Ok(None)` needs a finish, which
/// this endpoint never sends on these streams.
pub(super) async fn stop_requested<F>(control: F, encoder: F, decoder: F) -> String
where
    F: Future<Output = Result<Option<quicapi::VarInt>, quicapi::StoppedError>>,
{
    let watch = |name: &'static str, stopped: F| async move {
        match stopped.await {
            Ok(Some(code)) => format!("the peer stopped this endpoint's {name} stream ({code})"),
            Ok(None) | Err(_) => std::future::pending().await,
        }
    };

    tokio::select! {
        detail = watch("control", control) => detail,
        detail = watch("QPACK encoder", encoder) => detail,
        detail = watch("QPACK decoder", decoder) => detail,
    }
}

/// Logs why [`route_datagrams`] stopped reading datagrams.
///
/// The error can carry the reason phrase of the peer's CONNECTION_CLOSE, so it goes through
/// [`crate::logfmt::peer_error`] like every other connection error a peer may have written.
fn datagrams_stopped(error: quicapi::ConnectionError) {
    debug!(
        error = %crate::logfmt::peer_error(error),
        "stopped reading QUIC datagrams"
    );
}

#[cfg(test)]
mod tests;
