//! The HTTP/3 frame layer (RFC 9114 §7).
//!
//! Every HTTP/3 stream carries the same shape:
//!
//! ```text
//! Type (varint) | Length (varint) | Frame Payload (Length bytes)
//! ```
//!
//! Two properties decide the design of `FrameDecoder`, and they pull in opposite directions:
//!
//! * **DATA must not be buffered.** A CONNECT tunnel's payload arrives as DATA frames, and this
//!   proxy exists to move them: a reader that accumulated a whole frame before handing it on would
//!   add a copy and a latency step to every packet. So DATA payload is handed out in exactly the
//!   chunks quinn delivered it in, as [`Bytes`] slices of those chunks.
//! * **Everything else must be buffered**, because it cannot be acted on piecewise, and its
//!   declared length is a varint that may claim 2^62 bytes. `MAX_BUFFERED_FRAME` is what stops a
//!   peer naming a length this server would then allocate for, and [`BufferBudget`] is what stops
//!   it naming an allowed length on every stream at once (D77).
//!
//! Unknown frame types are skipped by their declared length without being buffered at all (RFC 9114
//! §9). That is what lets the protocol be extended, and it is exercised on every connection:
//! clients send reserved "grease" types precisely to catch a peer that cannot skip them.
//!
//! The decoder is pure: it holds every byte of state, and [`FrameReader`] feeds it from a QUIC
//! stream. That split makes the frame layer testable a byte at a time, and keeps every await in
//! [`FrameReader`], whose rustdoc says why it must be cancel-safe.
//!
//! # The one read-ahead
//!
//! DATA payload is never copied. Once a request stream carries a tunnel, [`FrameReader`] holds up
//! to [`READ_AHEAD_CHUNKS`] of quinn's own chunks between reads; that constant says what this holds
//! and why only a tunnel gets it.

use std::sync::Arc;

use bytes::{Buf, BufMut, Bytes};

use crate::quicapi;
use crate::varint::{TypeLength, peek_varint, put_varint, take_from};

use super::MAX_FIELD_SECTION_SIZE;
use super::error::{Code, StreamError, Violation};
use super::handle::Role;
use super::settings::{Settings, parse_settings};

mod budget;
mod placement;
mod reader;
mod recv;
mod seal;

use budget::Charge;
use placement::RESERVED_HTTP2_TYPES;
#[cfg(not(test))]
use placement::misplaced;
#[cfg(test)]
pub(crate) use placement::misplaced;

pub use budget::BufferBudget;
pub(super) use placement::NON_DATA_FRAME_ON_A_TUNNEL;
pub use placement::StreamKind;
#[cfg(test)]
pub(super) use reader::loopback;
pub use reader::{FrameReader, READ_AHEAD_CHUNKS};
pub use seal::DATA_HEADER_ROOM;
pub(in crate::h3) use seal::seal;
pub(crate) use seal::seal_data;

/// DATA (RFC 9114 §7.2.1).
pub const DATA: u64 = 0x00;
/// HEADERS (RFC 9114 §7.2.2).
pub const HEADERS: u64 = 0x01;
/// CANCEL_PUSH (RFC 9114 §7.2.3).
pub const CANCEL_PUSH: u64 = 0x03;
/// SETTINGS (RFC 9114 §7.2.4).
pub const SETTINGS: u64 = 0x04;
/// PUSH_PROMISE (RFC 9114 §7.2.5).
pub const PUSH_PROMISE: u64 = 0x05;
/// GOAWAY (RFC 9114 §7.2.6).
pub const GOAWAY: u64 = 0x07;
/// MAX_PUSH_ID (RFC 9114 §7.2.7).
pub const MAX_PUSH_ID: u64 = 0x0d;

/// The frame types this server parses, and so has to buffer whole.
///
/// The one place the three decisions that turn on it are written: what `classify_header` puts in
/// [`Start::Buffered`], which types `misplaced` refuses once a stream has become a tunnel (RFC
/// 9114 §4.4's "any other known frame type"), and what `parse` does with the payload once it is
/// whole. DATA is not here because it is never buffered, and a type this enum does not name is one
/// §9 has this server skip rather than judge.
///
/// A type rather than a list of codes, so that `parse` can be exhaustive over it. A seventh
/// buffered frame is then a compiler error at the one place that would have to parse it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BufferedKind {
    /// HEADERS (RFC 9114 §7.2.2).
    Headers,
    /// SETTINGS (RFC 9114 §7.2.4).
    Settings,
    /// GOAWAY (RFC 9114 §7.2.6).
    Goaway,
    /// CANCEL_PUSH (RFC 9114 §7.2.3).
    CancelPush,
    /// MAX_PUSH_ID (RFC 9114 §7.2.7).
    MaxPushId,
    /// PUSH_PROMISE (RFC 9114 §7.2.5).
    PushPromise,
}

impl BufferedKind {
    /// The buffered frame `kind` names, or `None` if that type is not one.
    fn from_type(kind: u64) -> Option<Self> {
        Some(match kind {
            HEADERS => Self::Headers,
            SETTINGS => Self::Settings,
            GOAWAY => Self::Goaway,
            CANCEL_PUSH => Self::CancelPush,
            MAX_PUSH_ID => Self::MaxPushId,
            PUSH_PROMISE => Self::PushPromise,
            _ => return None,
        })
    }
}

/// Largest payload this reader will buffer for one non-DATA frame.
///
/// A policy bound on *encoded* bytes, and this server's own rule rather than anything the RFC asks
/// for. It applies to every buffered frame (HEADERS, SETTINGS, GOAWAY, CANCEL_PUSH, MAX_PUSH_ID,
/// PUSH_PROMISE), because each of them declares its length as a varint that may claim 2^62 bytes.
/// The declared length is refused here before a single byte is allocated for it.
///
/// Its value is [`MAX_FIELD_SECTION_SIZE`], the same number as the advertised field-section limit
/// but not the same *rule*. RFC 9114 §4.2.2 sizes a field section by the uncompressed name and
/// value plus 32 bytes per field, while this counts the octets that arrived. So a section inside
/// the advertised limit can be refused here, but only one whose Huffman-coded literals are longer
/// than the literals themselves. No encoder sends that, because Huffman coding is optional per
/// field.
#[doc(hidden)]
pub const MAX_BUFFERED_FRAME: u64 = MAX_FIELD_SECTION_SIZE;

/// How many reserved or unknown frames one request stream may make this server skip before it is a
/// stream error of type H3_EXCESSIVE_LOAD.
///
/// RFC 9114 §9 has this server ignore a frame type it does not know, and §7.2.8 makes the reserved
/// "grease" types (0x1f * N + 0x21) padding a peer MAY send "on any stream where frames are allowed
/// to be sent". Both are legitimate: §10.5 names "padding to increase resistance to traffic
/// analysis" among the uses that are "entirely legitimate". Their payload costs nothing here,
/// because it is discarded as it arrives and never buffered. The count is not free: each skipped
/// frame is a frame header to parse and an `Item::Skipped` to hand back, so a peer that sends
/// nothing but grease keeps a request stream's reader busy without ever completing a request.
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-10.5
//# Implementations SHOULD track the use of these features and set limits
//# on their use.  An endpoint MAY treat activity that is suspicious as a
//# connection error of type H3_EXCESSIVE_LOAD, but false positives will
//# result in disrupting valid connections and requests.
///
/// This is that limit for the frame skip. The count is of *frames*, not the bytes they carry. A
/// grease frame declaring a zero-length payload is two bytes on the wire and would be charged
/// nothing by a byte-counting bound, and a flood of those is the cheapest form of this attack. It
/// is per stream and unshared, since §7.2.8 padding is legitimate on one stream and a
/// connection-wide total would let one stream's padding refuse another stream's request. The value
/// is generous on purpose: a real client greases with a handful of small frames. The refusal is a
/// *stream* error, so only the one request is lost. §10.5's "false positives" caution is why this
/// is not a connection error and why the limit is far above what a client could reach.
const MAX_SKIPPED_FRAMES: u32 = 4096;

/// Why the frame reader stopped.
#[derive(Debug, Clone)]
pub enum Error {
    /// The QUIC stream failed under the reader: a peer reset, or the connection it belongs to.
    Stream(StreamError),
    /// The peer broke one of RFC 9114 §7's rules.
    Protocol(Violation),
}

impl From<StreamError> for Error {
    fn from(error: StreamError) -> Self {
        Self::Stream(error)
    }
}

impl From<Violation> for Error {
    fn from(violation: Violation) -> Self {
        Self::Protocol(violation)
    }
}

impl From<quicapi::ReadError> for Error {
    fn from(error: quicapi::ReadError) -> Self {
        Self::Stream(error.into())
    }
}

/// What [`FrameReader::next`] produces.
#[derive(Debug)]
pub enum Item {
    /// Payload of a DATA frame, in the chunk it arrived in.
    ///
    /// One frame may produce several of these, and a chunk never spans two frames. An empty DATA
    /// frame produces exactly one, carrying no bytes: a frame that arrived has to be reported even
    /// when it says nothing, or the rules about *which frame came first* cannot be applied to it.
    Data(Bytes),
    /// A complete frame of any other type this server acts on.
    Frame(Frame),
    /// A frame of an unknown type, skipped in full (RFC 9114 §9).
    ///
    /// Reported rather than swallowed so that a reader sees it arrive: the control stream's reader
    /// logs these on a sampled schedule. Every reader otherwise ignores it, which is what §9
    /// requires.
    Skipped {
        /// The frame type that was skipped.
        kind: u64,
    },
}

/// A fully received non-DATA frame.
#[derive(Debug)]
pub enum Frame {
    /// An encoded field section (RFC 9114 §7.2.2), still QPACK-encoded.
    Headers(Bytes),
    /// The peer's settings, reduced to the one this server acts on.
    Settings(Settings),
    /// GOAWAY with the identifier the peer will not serve past.
    Goaway(u64),
    /// CANCEL_PUSH with its push ID, which a server that never pushes can only ever find unpromised
    /// (RFC 9114 §7.2.3).
    CancelPush(u64),
    /// MAX_PUSH_ID with its push ID, which may grow but never shrink (RFC 9114 §7.2.7).
    MaxPushId(u64),
    /// PUSH_PROMISE, which a server must never receive (RFC 9114 §7.2.5).
    PushPromise,
}

/// Payload state for a non-DATA frame that arrived split across QUIC chunks.
///
/// Boxed inside [`State::Buffering`] so every `FrameDecoder` does not reserve 56 bytes for a state
/// that single-chunk frames bypass and DATA tunnels never enter.
#[derive(Debug)]
struct Buffering {
    /// Which frame is being buffered.
    kind: BufferedKind,
    /// Payload bytes still to arrive.
    remaining: usize,
    /// What has arrived of the payload, in an allocation that grows with it.
    payload: Vec<u8>,
    /// The budget share for the whole announced length, held for its `Drop`.
    _charge: Charge,
}

/// Where the decoder is in the frame sequence.
#[derive(Debug)]
enum State {
    /// Between frames, assembling a type and length.
    Header,
    /// Inside a DATA frame, with `remaining` payload bytes to hand out.
    Data {
        /// Payload bytes of this frame not yet delivered.
        remaining: u64,
    },
    /// Buffering the payload of a frame that has to be seen whole.
    Buffering(Box<Buffering>),
    /// Discarding the payload of a frame type this server does not know.
    Skipping {
        /// Which frame is being skipped, kept so its end can be announced.
        kind: u64,
        /// Payload bytes still to discard.
        remaining: u64,
    },
}

/// What `classify_header` decides for a frame header before any buffering allocation.
enum Start {
    /// A DATA frame with `remaining` payload bytes.
    Data { remaining: u64 },
    /// A frame whose payload must be seen whole before parsing.
    Buffered {
        kind: BufferedKind,
        remaining: usize,
    },
    /// An unknown frame type whose payload is discarded.
    Skipping { kind: u64, remaining: u64 },
}

/// An incremental frame decoder, fed chunks as they arrive.
///
/// Written the same way as [`crate::capsule::CapsuleDecoder`], and for the same reason: frames do
/// not align with stream chunks in either direction, so the decoder has to be a state machine that
/// can be fed a byte at a time. The tests below feed it that way.
///
/// Public, though nothing outside this module constructs one at run time: [`FrameReader`] is what
/// the server uses, and `crate::h3api` deliberately re-exports neither. `tests/it_fuzz/` and the
/// fuzz target `fuzz/fuzz_targets/frame.rs` need it, to state the properties about chunk boundaries
/// and about which frame type belongs on which stream against the state machine itself: a byte at a
/// time, at chosen split points, on a [`StreamKind`] the test picks. Over a loopback QUIC
/// connection, quinn would choose the packetisation.
#[derive(Debug)]
pub struct FrameDecoder {
    /// The chunk last pushed, with the consumed prefix removed.
    chunk: Bytes,
    /// Frame header bytes carried over from earlier chunks.
    ///
    /// Allocates nothing, so constructing a decoder allocates nothing: one is built per stream, and
    /// a peer opening streams should not cost a heap allocation each time.
    header: TypeLength,
    /// The connection's buffering budget, shared with every other decoder on it (D77).
    ///
    /// Held as an `Arc` rather than a borrow because a decoder outlives no scope in particular: it
    /// belongs to a stream, and the streams of a connection end in any order. Cloning one is a
    /// refcount bump, so [`Self::new`] still allocates nothing.
    budget: Arc<BufferBudget>,
    /// Which stream's rules this decoder applies to a frame type.
    ///
    /// Not fixed for the life of the decoder: a request stream becomes a tunnel the moment its
    /// CONNECT is answered, and RFC 9114 §4.4 narrows what may follow to DATA alone.
    stream: StreamKind,
    /// Whether this decoder has handed out a SETTINGS frame that parsed.
    ///
    /// Only [`StreamKind::ServerControl`] and [`StreamKind::ClientControl`] read it. It is set when
    /// the frame is handed out, so the next frame header is judged against it. A SETTINGS whose
    /// payload was refused never sets it. A fresh decoder has not seen SETTINGS, which is the
    /// first-frame rule's starting point (RFC 9114 §6.2.1).
    settings_seen: bool,
    /// Reserved or unknown frames skipped so far while this was a request stream (RFC 9114 §10.5).
    ///
    /// Counted only in [`StreamKind::Request`] and [`StreamKind::Response`], and
    /// [`MAX_SKIPPED_FRAMES`] says why the unit is frames rather than bytes. A tunnel's skips are
    /// DATA's equals under §4.4 and have their own reader. The control stream's are deliberately
    /// not counted: greasing it is what §7.2.8 invites, and the cost there is bounded by the
    /// [`logfmt::Sampler`] in [`super::control`] on the *log line* each one produces. It only
    /// grows. A request stream that becomes a tunnel stops adding to it, and there is nothing to
    /// reset.
    ///
    /// [`logfmt::Sampler`]: crate::logfmt::Sampler
    skipped: u32,
    state: State,
}

impl FrameDecoder {
    /// A decoder positioned at the start of a `stream`'s frame sequence, drawing on `budget` for
    /// whatever it has to buffer.
    pub fn new(stream: StreamKind, budget: Arc<BufferBudget>) -> Self {
        Self {
            chunk: Bytes::new(),
            header: TypeLength::default(),
            budget,
            stream,
            settings_seen: false,
            skipped: 0,
            state: State::Header,
        }
    }

    /// Hands the decoder the next chunk of stream.
    ///
    /// Only legal once [`Self::next_item`] has asked for more, which is the only state in which the
    /// previous chunk is spent.
    pub fn push(&mut self, chunk: Bytes) {
        debug_assert!(self.chunk.is_empty(), "the previous chunk is not consumed");
        self.chunk = chunk;
    }

    /// Drops the unconsumed rest of the chunk last pushed, undecoded.
    ///
    /// Only the chunk changes. The frame state and any header bytes carried over stay as they were,
    /// so the decoder is no longer in step with the stream's bytes and is meant for a stream whose
    /// reading has stopped. The chunk is empty afterwards, which is the condition the assertion in
    /// [`Self::push`] checks, so a later push does not trip it.
    pub(super) fn discard_chunk(&mut self) {
        self.chunk = Bytes::new();
    }

    /// Narrows the frame rules to the ones RFC 9114 §4.4 gives a tunnel.
    ///
    /// Called once the 2xx answering a CONNECT has gone out, which is what "completed" means in
    /// that section. From here a HEADERS frame is a connection error like every other known type
    /// but DATA, refused from its header.
    ///
    /// On the client half it is called once a 2xx answering a CONNECT has been read, and the same
    /// rules apply to the server's side of the tunnel.
    pub fn connect_completed(&mut self) {
        self.stream = StreamKind::Tunnel;
    }

    /// Whether the stream could end here without truncating a frame.
    ///
    /// RFC 9114 §7.1: "When a stream terminates cleanly, if the last frame on the stream was
    /// truncated, this MUST be treated as a connection error of type H3_FRAME_ERROR."
    pub fn at_frame_boundary(&self) -> bool {
        matches!(self.state, State::Header) && self.header.held() == 0
    }

    /// The next item, or `None` when more bytes are needed.
    ///
    /// Releases an exhausted `self.chunk` on every exit path so a consumed receive buffer is never
    /// kept pinned between frames after `advance()`.
    pub fn next_item(&mut self) -> Result<Option<Item>, Error> {
        let out = self.decode();
        if self.chunk.is_empty() {
            self.chunk = Bytes::new();
        }
        out
    }

    /// Advances the frame state machine until an item is ready, more bytes are needed, or a
    /// protocol error is raised.
    fn decode(&mut self) -> Result<Option<Item>, Error> {
        loop {
            match self.state {
                State::Header => {
                    let Some((kind, length)) = self.header.take(&mut self.chunk) else {
                        return Ok(None);
                    };
                    match classify_header(self.stream, self.settings_seen, kind, length)? {
                        Start::Data { remaining } => self.state = State::Data { remaining },
                        Start::Skipping { kind, remaining } => {
                            self.state = State::Skipping { kind, remaining };
                        }
                        Start::Buffered { kind, remaining } => {
                            let charge = self.budget.charge(remaining)?;
                            // Fast path: when the whole payload is already in `self.chunk`, slice
                            // it zero-copy without allocating `Box<Buffering>` or a `Vec<u8>`.
                            if self.chunk.len() >= remaining {
                                let payload = self.chunk.split_to(remaining);
                                drop(charge);
                                let frame = parse(self.stream, kind, payload)?;
                                self.settings_seen |= matches!(frame, Frame::Settings(_));
                                return Ok(Some(Item::Frame(frame)));
                            }
                            self.state = State::Buffering(Box::new(Buffering {
                                kind,
                                remaining,
                                payload: Vec::new(),
                                _charge: charge,
                            }));
                        }
                    }
                }

                // A separate arm, so an empty DATA frame cannot be mistaken for "no bytes have
                // arrived yet", the same `take == 0` below. It still produces an item (`Item::Data`
                // says why).
                State::Data { remaining: 0 } => {
                    self.state = State::Header;
                    return Ok(Some(Item::Data(Bytes::new())));
                }

                State::Data { remaining } => {
                    let (take, left) = take_from(remaining, self.chunk.len());
                    if take == 0 {
                        return Ok(None);
                    }
                    // A slice of quinn's own buffer: a refcount bump, not a copy.
                    let data = self.chunk.split_to(take);
                    // Back to `Header` as soon as the frame is spent, so the end of a frame and the
                    // end of a stream agree about where a boundary is.
                    self.state = match left {
                        0 => State::Header,
                        left => State::Data { remaining: left },
                    };
                    return Ok(Some(Item::Data(data)));
                }

                State::Buffering(ref mut buf) => {
                    let kind = buf.kind;
                    let remaining = &mut buf.remaining;
                    let payload = &mut buf.payload;
                    let take = (*remaining).min(self.chunk.len());
                    // Our rule, the same on every connection: the allocation grows as the payload
                    // arrives, to twice what has arrived or to what this chunk needs, whichever is
                    // more, and never past the announced length. So it is at most twice the bytes
                    // received and at most what the budget was charged, and a frame that announces
                    // 64 KiB and sends one byte holds one byte. A payload that arrives in one chunk
                    // is one allocation of its exact size. One sent a byte at a time is copied
                    // about as many times as its length has binary digits, not once per byte.
                    let announced = payload.len() + *remaining;
                    let needed = payload.len() + take;
                    if needed > payload.capacity() {
                        let grown = needed.max(2 * payload.len()).min(announced);
                        payload.reserve_exact(grown - payload.len());
                    }
                    payload.extend_from_slice(&self.chunk[..take]);
                    self.chunk.advance(take);
                    *remaining -= take;
                    if *remaining > 0 {
                        return Ok(None);
                    }

                    // The whole allocation goes with the payload, whose capacity is now its length,
                    // and leaving the state drops the charge, before the parse, which may fail: the
                    // frame is held no longer either way, and this decoder holds nothing between
                    // frames.
                    let payload = Bytes::from(std::mem::take(payload));
                    self.state = State::Header;
                    let frame = parse(self.stream, kind, payload)?;
                    self.settings_seen |= matches!(frame, Frame::Settings(_));
                    return Ok(Some(Item::Frame(frame)));
                }

                State::Skipping { kind, remaining } => {
                    let (take, left) = take_from(remaining, self.chunk.len());
                    self.chunk.advance(take);

                    match left {
                        0 => {
                            self.state = State::Header;
                            self.count_skip()?;
                            return Ok(Some(Item::Skipped { kind }));
                        }
                        left => {
                            self.state = State::Skipping {
                                kind,
                                remaining: left,
                            };
                            return Ok(None);
                        }
                    }
                }
            }
        }
    }

    /// Counts one skipped frame against [`MAX_SKIPPED_FRAMES`], reporting a stream error once a
    /// request stream is past it (RFC 9114 §10.5).
    ///
    /// A plain stream error, so it gets a bare reset and not the 431
    /// ([`Violation::field_section_too_large`] says why).
    ///
    /// The client half counts on a response stream the same way, with its own wording, until the
    /// response is final.
    fn count_skip(&mut self) -> Result<(), Violation> {
        let before = match self.stream {
            StreamKind::Request => "a request arrived",
            StreamKind::Response => "a final response arrived",
            _ => return Ok(()),
        };
        self.skipped = self.skipped.saturating_add(1);
        if self.skipped > MAX_SKIPPED_FRAMES {
            return Err(Violation::stream(
                Code::H3_EXCESSIVE_LOAD,
                format!(
                    "more than {MAX_SKIPPED_FRAMES} reserved or unknown frames were skipped \
                     on this request stream before {before}"
                ),
            ));
        }
        Ok(())
    }
}

/// Decides what to do with a frame that has just been announced on `stream`.
///
/// The order of the verdicts below matters. A frame type that may not appear on this stream at all
/// is a connection error whatever length it declares. So the length check, which produces a
/// *stream* error answered on a request stream with a 431, must not reach it first: a 431 is a
/// wrong reply to a SETTINGS frame, and the connection would carry on after a MUST-close. The
/// control stream follows the same ordering with other codes; `misplaced` states which of its rules
/// are judged from the header.
fn classify_header(
    stream: StreamKind,
    settings_seen: bool,
    kind: u64,
    length: u64,
) -> Result<Start, Error> {
    if RESERVED_HTTP2_TYPES.contains(&kind) {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.8
        //# These frame types MUST NOT be sent, and their receipt MUST be
        //# treated as a connection error of type H3_FRAME_UNEXPECTED.
        return Err(Violation::connection(
            Code::H3_FRAME_UNEXPECTED,
            format!("frame type {kind:#x} is reserved for HTTP/2"),
        )
        .into());
    }

    if let Some(violation) = misplaced(stream, settings_seen, kind) {
        return Err(violation.into());
    }

    if kind == DATA {
        return Ok(Start::Data { remaining: length });
    }

    let Some(buffered) = BufferedKind::from_type(kind) else {
        // RFC 9114 §9's rule that unknown values are ignored, quoted in full in `super`'s module
        // comment. Ignoring is what every reader does with the `Item::Skipped` this ends up
        // producing; the payload is discarded here and never buffered.
        return Ok(Start::Skipping {
            kind,
            remaining: length,
        });
    };

    let Some(remaining) = usize::try_from(length)
        .ok()
        .filter(|_| length <= MAX_BUFFERED_FRAME)
    else {
        return Err(Violation::field_section_too_large(format!(
            "a {length}-byte frame is past what this server buffers"
        ))
        .into());
    };

    Ok(Start::Buffered {
        kind: buffered,
        remaining,
    })
}

/// Builds the next [`State`] for a frame announced on `stream`, charging `budget` for a buffered
/// frame (D77). Used directly by unit tests that inspect the transition from a header alone.
#[cfg(test)]
fn begin(
    stream: StreamKind,
    settings_seen: bool,
    kind: u64,
    length: u64,
    budget: &Arc<BufferBudget>,
) -> Result<State, Error> {
    match classify_header(stream, settings_seen, kind, length)? {
        Start::Data { remaining } => Ok(State::Data { remaining }),
        Start::Skipping { kind, remaining } => Ok(State::Skipping { kind, remaining }),
        Start::Buffered { kind, remaining } => Ok(State::Buffering(Box::new(Buffering {
            kind,
            remaining,
            payload: Vec::new(),
            _charge: budget.charge(remaining)?,
        }))),
    }
}

/// Parses a buffered frame payload read on `stream`.
///
/// Exhaustive over [`BufferedKind`] and so total: only `classify_header` classifies a frame as
/// [`Start::Buffered`], and it can only name one of these.
///
/// SETTINGS is parsed as the client half's if `stream` is [`StreamKind::ClientControl`], and as the
/// server's otherwise. `classify_header` refuses SETTINGS on every stream that is not a control
/// stream.
fn parse(stream: StreamKind, kind: BufferedKind, payload: Bytes) -> Result<Frame, Violation> {
    match kind {
        BufferedKind::Headers => Ok(Frame::Headers(payload)),
        BufferedKind::Settings => {
            // The server's rules reach `StreamKind::Control` too, the permissive kind the suite's
            // client and the fuzz target read any stream with. There they differ from the client's
            // only in the debug line `parse_settings` writes for an ENABLE_CONNECT_PROTOCOL outside
            // 0 and 1.
            let role = if stream == StreamKind::ClientControl {
                Role::Client
            } else {
                Role::Server
            };
            parse_settings(role, &payload).map(Frame::Settings)
        }
        BufferedKind::Goaway => single_varint(GOAWAY, &payload).map(Frame::Goaway),
        BufferedKind::CancelPush => single_varint(CANCEL_PUSH, &payload).map(Frame::CancelPush),
        BufferedKind::MaxPushId => single_varint(MAX_PUSH_ID, &payload).map(Frame::MaxPushId),
        BufferedKind::PushPromise => Ok(Frame::PushPromise),
    }
}

/// Reads a payload that is exactly one varint (GOAWAY, CANCEL_PUSH, MAX_PUSH_ID).
///
/// RFC 9114 §7.1: a payload with bytes left over, or one that ends early, is a connection error of
/// type H3_FRAME_ERROR.
fn single_varint(kind: u64, payload: &[u8]) -> Result<u64, Violation> {
    match peek_varint(payload) {
        Some((value, used)) if used == payload.len() => Ok(value),
        _ => Err(Violation::connection(
            Code::H3_FRAME_ERROR,
            format!("frame type {kind:#x} does not carry exactly one varint"),
        )),
    }
}

/// Writes a frame header: type and payload length.
pub fn put_header(out: &mut impl BufMut, kind: u64, length: u64) {
    put_varint(out, kind);
    put_varint(out, length);
}

#[cfg(test)]
mod tests;
