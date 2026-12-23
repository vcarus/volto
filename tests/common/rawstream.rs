//! Scaffolding for the tests that drive raw QUIC streams.
//!
//! A test lands here when its subject is something the shared HTTP/3 client cannot produce: a
//! request on a stream that client would refuse to open, a field section larger than it will build,
//! a control stream that breaks a rule it keeps. Those tests write frames by hand and read the
//! server's answer off `quinn` directly, and everything in this module is that plumbing -- opening
//! a stream and naming its type, building a frame, reading one back, waiting for the connection to
//! end.
//!
//! The assertions here are the ones every call site made the same way; none judges what the server
//! chose. See `common` for the D66 shape of the asserting helpers.

#![allow(dead_code)]
// Each integration test binary uses a subset of this.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: raw-stream
// encoding, mirroring the server's own byte-level packing.
#![allow(clippy::as_conversions)]

use std::net::SocketAddr;
use std::panic::Location;
use std::time::Duration;

use bytes::BytesMut;
use volto::quicapi;
use volto::varint;

use super::TIMEOUT;

// ---------------------------------------------------------------------------
// The wire vocabulary, spelled out rather than imported
// ---------------------------------------------------------------------------
//
// These are the bytes the server is asked to parse and the codes it is asked to answer with,
// transcribed from the RFCs rather than taken from `volto::h3`: a test that built them from the
// server's own constants would agree with it whatever it held.
//
// Shared between test binaries, which leaves that property intact -- what it asks for is that the
// wire side of a test not read the server's definition, not that every binary keep its own
// transcription. One copy is one place to check a number against its registry.
//
// The three closed registries -- frame types, unidirectional stream types, and the error codes of
// RFC 9114 §8.1 with RFC 9204 §6's beside them -- are carried whole rather than only where a test
// happens to need one, so a reader looking a number up finds either the code or the fact that the
// RFC defines none. The SETTINGS identifiers cannot be: that registry is open, and any extension
// may add to it, so only the ones these tests send or inspect are here. A binary using a subset of
// any of it does not warn -- the `allow(dead_code)` above is there for exactly that reason.

/// DATA frame type (RFC 9114 §7.2.1).
pub const FRAME_DATA: u64 = 0x00;
/// HEADERS frame type (RFC 9114 §7.2.2).
pub const FRAME_HEADERS: u64 = 0x01;
/// CANCEL_PUSH frame type (RFC 9114 §7.2.3).
pub const FRAME_CANCEL_PUSH: u64 = 0x03;
/// SETTINGS frame type (RFC 9114 §7.2.4).
pub const FRAME_SETTINGS: u64 = 0x04;
/// PUSH_PROMISE frame type (RFC 9114 §7.2.5).
pub const FRAME_PUSH_PROMISE: u64 = 0x05;
/// GOAWAY frame type (RFC 9114 §7.2.6).
pub const FRAME_GOAWAY: u64 = 0x07;
/// MAX_PUSH_ID frame type (RFC 9114 §7.2.7).
pub const FRAME_MAX_PUSH_ID: u64 = 0x0d;

/// Frame types RFC 9114 §11.2.1 reserves because HTTP/2 used them.
///
/// §7.2.8: "Frame types that were used in HTTP/2 where there is no corresponding HTTP/3 frame have
/// also been reserved (Section 11.2.1). These frame types MUST NOT be sent, and their receipt MUST
/// be treated as a connection error of type H3_FRAME_UNEXPECTED."
///
/// Transcribed from that section rather than shared with the server's own list: what a test sends
/// is what the RFC reserves, so a type the server has forgotten fails the test instead of quietly
/// agreeing with it. Same reasoning as [`super::huffman`].
pub const RESERVED_HTTP2_TYPES: [u64; 4] = [0x02, 0x06, 0x08, 0x09];

/// A reserved "grease" frame or stream type of the form `0x1f * N + 0x21`.
///
/// RFC 9114 §7.2.8: "Frame types of the format `0x1f * N + 0x21` for non-negative integer values of
/// N are reserved to exercise the requirement that unknown types be ignored (Section 9)."
///
/// `n` is the caller's, and deliberately so: the server, the shared HTTP/3 client and each
/// raw-stream test pick different ones only so that the greases can be told apart in a packet
/// capture. What is shared here is the formula, which is the part transcribed from the RFC.
pub const fn grease_type(n: u64) -> u64 {
    0x1f * n + 0x21
}

/// Control stream type (RFC 9114 §6.2.1).
pub const STREAM_CONTROL: u64 = 0x00;
/// Push stream type (RFC 9114 §6.2.2), which only a server may open.
pub const STREAM_PUSH: u64 = 0x01;
/// QPACK encoder stream type (RFC 9204 §4.2).
pub const STREAM_QPACK_ENCODER: u64 = 0x02;
/// QPACK decoder stream type (RFC 9204 §4.2).
pub const STREAM_QPACK_DECODER: u64 = 0x03;

/// SETTINGS_MAX_FIELD_SECTION_SIZE (RFC 9114 §7.2.4.1).
pub const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
/// SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220 / RFC 8441 §3).
pub const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
/// SETTINGS_H3_DATAGRAM (RFC 9297 §2.1.1), whose value must be 0 or 1.
pub const SETTINGS_H3_DATAGRAM: u64 = 0x33;

// The RFC 9114 §8.1 error codes, and the two QPACK stream ones beside them.
//
// All `u64`, which is what a code on the wire is. The few call sites that *send* one narrow it with
// `as u32` for the infallible `quinn::VarInt::from_u32`.

/// H3_NO_ERROR, RFC 9114 §8.1: "No error. This is used when the connection or stream needs to be
/// closed, but there is no error to signal."
pub const H3_NO_ERROR: u64 = 0x100;
/// H3_GENERAL_PROTOCOL_ERROR (RFC 9114 §8.1), the violation with no more specific code.
pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x101;
/// H3_INTERNAL_ERROR (RFC 9114 §8.1).
pub const H3_INTERNAL_ERROR: u64 = 0x102;
/// H3_STREAM_CREATION_ERROR (RFC 9114 §8.1).
pub const H3_STREAM_CREATION_ERROR: u64 = 0x103;
/// H3_CLOSED_CRITICAL_STREAM (RFC 9114 §8.1).
pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
/// H3_FRAME_UNEXPECTED (RFC 9114 §8.1), the answer to a frame out of place.
pub const H3_FRAME_UNEXPECTED: u64 = 0x105;
/// H3_FRAME_ERROR (RFC 9114 §8.1).
pub const H3_FRAME_ERROR: u64 = 0x106;
/// H3_EXCESSIVE_LOAD (RFC 9114 §8.1).
pub const H3_EXCESSIVE_LOAD: u64 = 0x107;
/// H3_ID_ERROR (RFC 9114 §8.1).
pub const H3_ID_ERROR: u64 = 0x108;
/// H3_SETTINGS_ERROR (RFC 9114 §8.1).
pub const H3_SETTINGS_ERROR: u64 = 0x109;
/// H3_MISSING_SETTINGS (RFC 9114 §8.1).
pub const H3_MISSING_SETTINGS: u64 = 0x10a;
/// H3_REQUEST_REJECTED, RFC 9114 §8.1: "A server rejected a request without performing any
/// application processing."
///
/// §4.1.1 is where it is asked for: "When the server cancels a request without performing any
/// application processing, the request is considered 'rejected'. The server SHOULD abort its
/// response stream with the error code H3_REQUEST_REJECTED."
pub const H3_REQUEST_REJECTED: u64 = 0x10b;
/// H3_REQUEST_CANCELLED, RFC 9114 §8.1: "The request or its response (including pushed response) is
/// cancelled."
pub const H3_REQUEST_CANCELLED: u64 = 0x10c;
/// H3_REQUEST_INCOMPLETE (RFC 9114 §8.1).
pub const H3_REQUEST_INCOMPLETE: u64 = 0x10d;
/// H3_MESSAGE_ERROR (RFC 9114 §8.1), the answer to a malformed request.
pub const H3_MESSAGE_ERROR: u64 = 0x10e;
/// H3_CONNECT_ERROR (RFC 9114 §8.1).
pub const H3_CONNECT_ERROR: u64 = 0x10f;
/// H3_VERSION_FALLBACK (RFC 9114 §8.1): "The requested operation cannot be served over HTTP/3. The
/// peer should retry over HTTP/1.1."
pub const H3_VERSION_FALLBACK: u64 = 0x110;

/// H3_DATAGRAM_ERROR, the code RFC 9297 §2.1 names for an unusable datagram.
pub const H3_DATAGRAM_ERROR: u64 = 0x33;

/// QPACK_DECOMPRESSION_FAILED (RFC 9204 §6, registered in §8.3).
pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x200;
/// QPACK_ENCODER_STREAM_ERROR (RFC 9204 §6).
pub const QPACK_ENCODER_STREAM_ERROR: u64 = 0x201;
/// QPACK_DECODER_STREAM_ERROR (RFC 9204 §6).
pub const QPACK_DECODER_STREAM_ERROR: u64 = 0x202;

/// A frame with its type, length and payload, as RFC 9114 §7.1 lays it out.
pub fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    varint::put_varint(&mut out, kind);
    varint::put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out.to_vec()
}

/// A SETTINGS frame carrying the given identifier/value pairs, in that order (RFC 9114 §7.2.4).
pub fn settings_frame(pairs: &[(u64, u64)]) -> Vec<u8> {
    let mut payload = BytesMut::new();
    for (identifier, value) in pairs {
        varint::put_varint(&mut payload, *identifier);
        varint::put_varint(&mut payload, *value);
    }
    frame(FRAME_SETTINGS, &payload)
}

/// A frame whose whole payload is one varint: GOAWAY, CANCEL_PUSH, MAX_PUSH_ID.
///
/// The three frames RFC 9114 §7.2.6, §7.2.3 and §7.2.7 define that way, so the caller names which
/// one it is sending and what identifier it carries.
pub fn varint_frame(kind: u64, value: u64) -> Vec<u8> {
    let mut payload = BytesMut::new();
    varint::put_varint(&mut payload, value);
    frame(kind, &payload)
}

/// Encodes `fields` as a QPACK field section and wraps it in a HEADERS frame.
///
/// Only the static table and literals are used -- that is all `volto::h3::qpack::encode` emits --
/// so no encoder stream is needed for the server to read one of these.
pub fn headers_frame<'a, I>(fields: I) -> Vec<u8>
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    let mut block = BytesMut::new();
    volto::h3::qpack::encode(&mut block, fields);
    frame(FRAME_HEADERS, &block)
}

/// A classic CONNECT request (RFC 9114 §4.4) as a HEADERS frame.
///
/// `:method` and `:authority`, and neither `:scheme` nor `:path`.
pub fn connect_headers_frame(authority: &str) -> Vec<u8> {
    headers_frame([
        (b":method".as_slice(), b"CONNECT".as_slice()),
        (b":authority", authority.as_bytes()),
    ])
}

/// [`connect_headers_frame`] carrying HTTP Basic credentials.
pub fn authenticated_connect_headers_frame(authority: &str, credentials: &str) -> Vec<u8> {
    headers_frame([
        (b":method".as_slice(), b"CONNECT".as_slice()),
        (b":authority", authority.as_bytes()),
        (b"proxy-authorization", credentials.as_bytes()),
    ])
}

/// A CONNECT-UDP request (RFC 9298 §3) as a HEADERS frame.
///
/// `host` is placed in the RFC 9298 §2 template as given, so a caller that wants an escaped one
/// escapes it.
pub fn connect_udp_headers_frame(authority: &str, host: &str, port: u16) -> Vec<u8> {
    let path = format!("/.well-known/masque/udp/{host}/{port}/");
    headers_frame([
        (b":method".as_slice(), b"CONNECT".as_slice()),
        (b":protocol", b"connect-udp"),
        (b":scheme", b"https"),
        (b":authority", authority.as_bytes()),
        (b":path", path.as_bytes()),
    ])
}

/// A target the default destination policy refuses before the resolver is asked.
///
/// Port 25 is on the deny list and the port rule is checked before the resolver runs, so a request
/// for it is answered without a packet leaving this host. So it is the cheapest request that draws
/// an answer.
pub const DENIED_TARGET: &str = "192.0.2.1:25";

/// Opens a request stream and asserts the server answers it.
///
/// The answer is a 403 rather than a 200 because the target is
/// [`DENIED_TARGET`]: nothing has to be listening, and the answer still proves
/// the connection is serving rather than merely unclosed -- which is the
/// difference most hostile cases turn on.
#[track_caller]
pub fn still_serving(connection: &quicapi::Connection) -> impl Future<Output = ()> + '_ {
    expect_denied(
        connection,
        None,
        "the connection must still be serving requests",
        Location::caller(),
    )
}

/// Walks a raw-stream connection through the credentials check, and no further.
///
/// A connection is accepted on a small request-stream allowance and granted the configured
/// `[limits] max_streams_bidi` only once a request on it has authenticated
/// (`quic::INITIAL_BIDI_STREAMS`), so a test that needs more streams open at once than that
/// allowance has to walk through the door before it opens them. Nothing else about it changes: the
/// allowance is the only thing this hands the connection.
///
/// The cheapest request that does it, which is why it is the same exchange [`still_serving`] makes:
/// what opens the door is the request being *accepted*, not its outcome.
///
/// `credentials` is `None` for a server with no `[auth]` users, where any completed request
/// authenticates. A server that configures them is passed them, because a 407 would leave the
/// connection exactly where it was.
#[track_caller]
pub fn authenticate<'a>(
    connection: &'a quicapi::Connection,
    credentials: Option<&'a str>,
) -> impl Future<Output = ()> + 'a {
    expect_denied(
        connection,
        credentials,
        "the request must be refused for its destination, which is the proof that \
         it got past the credentials check",
        Location::caller(),
    )
}

/// The exchange behind both, with `caller` already captured.
///
/// `what` says what the 403 proves for the caller that asked for it; the two assertions themselves
/// are the same either way.
async fn expect_denied(
    connection: &quicapi::Connection,
    credentials: Option<&str>,
    what: &'static str,
    caller: &'static Location<'static>,
) {
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .unwrap_or_else(|error| panic!("at {caller}: open a request stream: {error}"));

    let request = match credentials {
        Some(credentials) => authenticated_connect_headers_frame(DENIED_TARGET, credentials),
        None => connect_headers_frame(DENIED_TARGET),
    };
    send.write_all(&request)
        .await
        .unwrap_or_else(|error| panic!("at {caller}: send a CONNECT request: {error}"));

    let (kind, payload) = read_frame(&mut recv).await;
    assert_eq!(
        kind, FRAME_HEADERS,
        "at {caller}: the answer must be a response"
    );
    assert_eq!(status_of(&payload), "403", "at {caller}: {what}");
}

/// Opens a tunnel to `target` and uploads into it until the client's own writes stall, which is
/// when the proxy's pumps are parked. The two halves of the raw request stream come back open.
///
/// With a target that never reads and keeps writing, the client → target pump ends up inside
/// `write_all`, because every buffer between the proxy and the target is full. The other pump ends
/// up inside `send_data_in_place`, because nothing here reads the response direction and its
/// flow-control window is spent. Neither pump reads the request stream in that state. A target that
/// ended its own sending side before the upload leaves only the first pump to park. The upload is
/// the same either way: what it needs of a target is that it does not read.
#[track_caller]
pub fn park_both_pumps(
    connection: &quicapi::Connection,
    target: SocketAddr,
) -> impl Future<Output = (quicapi::SendStream, quicapi::RecvStream)> + '_ {
    let caller = Location::caller();
    let request = connect_headers_frame(&target.to_string());

    async move {
        let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");
        send.write_all(&request)
            .await
            .expect("send the CONNECT request");

        let (kind, payload) = read_frame(&mut recv).await;
        assert_eq!(
            kind, FRAME_HEADERS,
            "at {caller}: the tunnel must open with a response"
        );
        assert_eq!(
            status_of(&payload),
            "200",
            "at {caller}: the tunnel must be accepted"
        );

        // Upload until a write no longer completes. Loopback buffers on macOS are large and the
        // server's own stream window is 2 MB, so the stall is found by writing rather than by
        // predicting how much it takes.
        let chunk = vec![0xa5u8; 64 * 1024];
        let mut stalled = false;
        for _ in 0..512 {
            match tokio::time::timeout(
                Duration::from_millis(200),
                send.write_all(&frame(FRAME_DATA, &chunk)),
            )
            .await
            {
                Ok(result) => result.expect("the upload must not fail before it stalls"),
                Err(_) => {
                    stalled = true;
                    break;
                }
            }
        }
        assert!(
            stalled,
            "at {caller}: the upload never stalled, so the proxy was never parked in its write"
        );

        (send, recv)
    }
}

/// Opens a unidirectional stream, names its type, and writes `bytes` after it.
///
/// RFC 9114 §6.2: "The purpose is indicated by a stream type, which is sent as a variable-length
/// integer at the start of the stream." That varint is built here rather than taken from the
/// server's own stream-type constants, for the reason the frame types above are spelled out: these
/// are the bytes the server is asked to read.
///
/// The type and `bytes` leave in one `write_all`. A test whose subject is a type varint that
/// arrives in pieces -- or never arrives at all -- writes its own bytes instead.
///
/// The stream is handed back rather than dropped: dropping a [`quinn::SendStream`] finishes it, and
/// a peer that finishes its control stream is told H3_CLOSED_CRITICAL_STREAM (RFC 9114 §6.2.1),
/// which is a different test from the one the caller is running.
pub async fn open_uni_stream(
    connection: &quicapi::Connection,
    stream_type: u64,
    bytes: &[u8],
) -> quicapi::SendStream {
    let mut stream = connection
        .open_uni()
        .await
        .expect("open a unidirectional stream");

    let mut wire = BytesMut::new();
    varint::put_varint(&mut wire, stream_type);
    wire.extend_from_slice(bytes);
    stream.write_all(&wire).await.expect("send the stream");

    stream
}

/// Opens a request stream, announces a HEADERS frame of `volto::h3::MAX_FIELD_SECTION_SIZE` bytes
/// and sends one byte of it.
///
/// One byte rather than none so the stream is genuinely mid-frame rather than merely announced, and
/// both halves are handed back rather than dropped: dropping a [`quinn::SendStream`] finishes it,
/// which would tell the server the frame it is holding will never be completed. Callers that hold a
/// batch of these open depend on both of those, because a finished stream gives its share of the
/// buffering budget back.
///
/// The write is expected to succeed, which is what tells this apart from
/// `it_hostile::announce_frame`: that one sends a frame header alone, of any
/// type, and tolerates a write failing because the connection going away is one
/// of the answers it waits for.
pub async fn announce_full_sized_headers(
    connection: &quicapi::Connection,
) -> (quicapi::SendStream, quicapi::RecvStream) {
    let (mut send, recv) = connection.open_bi().await.expect("open a request stream");

    let mut announcement = BytesMut::new();
    varint::put_varint(&mut announcement, FRAME_HEADERS);
    varint::put_varint(&mut announcement, volto::h3::MAX_FIELD_SECTION_SIZE);
    announcement.extend_from_slice(b"\x00");
    send.write_all(&announcement)
        .await
        .expect("announce a full-sized field section");

    (send, recv)
}

/// A batch of announced streams being read at once, and the answers they draw.
///
/// What [`collect_refusals`] hands back. A struct rather than a pair, because a pair invites
/// `let (_, mut answers) = ...`, which drops every sending half on the spot and takes the first of
/// that function's two invariants with it.
pub struct Refusals {
    /// The sending halves, held for as long as this value lives.
    ///
    /// Reachable so a caller can reset one, or ask which code stopped it. A caller that only reads
    /// answers still has to keep the whole value alive.
    pub held: Vec<quicapi::SendStream>,
    /// One entry per stream whose read ended (either a complete response or a stream reset/error),
    /// with the index of the stream it came from, in arrival order.
    pub answers: tokio::sync::mpsc::Receiver<(usize, Result<Vec<u8>, quicapi::ReadToEndError>)>,
}

/// Reads every stream in `streams` to its end at once, collecting the answers.
///
/// The shape the tests of the connection-wide HEADERS budget (D77) share: a batch of announced
/// request streams read at once, since which ones the server refuses depends on the order its tasks
/// reach them. What is announced stays with the caller, as does `capacity`, which each caller sizes
/// to the batch it is judging.
///
/// # Two invariants, both of which turn a test green for the wrong reason
///
/// The sending halves must be held and not dropped. A dropped `quinn::SendStream` finishes the
/// stream, which tells the server the frame it is holding will never be completed and gives that
/// frame's share of the budget back, so a test that dropped them would be measuring a budget that
/// empties itself. They are held in [`Refusals::held`] for as long as the returned value lives,
/// which is why that value has to be bound and kept.
///
/// The collecting side sees the end of the answers only once every sender is dropped. This function
/// clones one sender per reader and drops its own before returning, so `answers.recv()` yields
/// `None` once the last reader has finished, and a caller that drains to the end terminates. A
/// sender kept alive elsewhere would hang it.
pub fn collect_refusals(
    streams: Vec<(quicapi::SendStream, quicapi::RecvStream)>,
    capacity: usize,
) -> Refusals {
    /// Enough for a response header block, and far less than any body.
    ///
    /// A refused request is answered with one HEADERS frame and its stream is finished; a request
    /// the budget holds says nothing at all and its reader parks here for the rest of the test.
    const ANSWER_LIMIT: usize = 4096;

    let (sender, answers) = tokio::sync::mpsc::channel(capacity);
    let mut held = Vec::with_capacity(streams.len());

    for (index, (send, mut recv)) in streams.into_iter().enumerate() {
        held.push(send);

        let sender = sender.clone();
        tokio::spawn(async move {
            let outcome = recv.read_to_end(ANSWER_LIMIT).await;
            let _ = sender.send((index, outcome)).await;
        });
    }
    drop(sender);

    Refusals { held, answers }
}

/// Reads one HTTP/3 frame from a raw stream: type, length, payload.
///
/// A declared length past [`READ_FRAME_LIMIT`] panics before anything is allocated, so a server bug
/// that announces an enormous frame fails the test that read it instead of aborting the whole
/// binary.
pub async fn read_frame(recv: &mut quicapi::RecvStream) -> (u64, Vec<u8>) {
    let frame_type = read_varint(recv).await;
    let length = read_varint(recv).await;
    assert!(
        length <= READ_FRAME_LIMIT,
        "a {length}-byte frame of type {frame_type:#x} is past the {READ_FRAME_LIMIT} bytes \
         read_frame will allocate"
    );

    let mut payload = vec![0u8; usize::try_from(length).expect("frame length")];
    tokio::time::timeout(TIMEOUT, recv.read_exact(&mut payload))
        .await
        .expect("frame payload arrived")
        .expect("frame payload");

    (frame_type, payload)
}

/// The longest frame [`read_frame`] will read: 1 MiB, sixteen times the 64 KiB that bounds both a
/// field section and a relayed DATA frame from the server.
pub const READ_FRAME_LIMIT: u64 = 1 << 20;

/// Reads one QUIC variable-length integer from a stream (RFC 9000 §16).
///
/// One byte at a time to start with, because a stream carries no framing that would say how many
/// are coming: the first byte's two most significant bits give the length, and the rest follow.
/// [`decode_varint`] does the decoding, so what this reads is read independently of the server's
/// own decoder.
pub async fn read_varint(recv: &mut quicapi::RecvStream) -> u64 {
    let mut buf = [0u8; 8];
    tokio::time::timeout(TIMEOUT, recv.read_exact(&mut buf[..1]))
        .await
        .expect("varint arrived")
        .expect("varint first byte");

    let length = 1usize << (buf[0] >> 6);
    if length > 1 {
        tokio::time::timeout(TIMEOUT, recv.read_exact(&mut buf[1..length]))
            .await
            .expect("varint tail arrived")
            .expect("varint tail");
    }

    decode_varint(&buf[..length]).expect("a complete varint").0
}

/// Decodes a variable-length integer from a buffer, returning its byte length.
///
/// Hand-written rather than `volto::varint::peek_varint`, which is the same algorithm: what the
/// server sends, its SETTINGS above all (`it_settings`), must be read independently of the code
/// under test, so a bug in that decoder cannot make a test agree with it. The same reasoning as
/// `basic_credentials` in `tests/common`. The `varint::put_varint` calls in the tests only *build*
/// client bytes, where a broken encoder fails loudly instead of passing quietly.
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let length = 1usize << (first >> 6);
    if buf.len() < length {
        return None;
    }

    let mut value = u64::from(first & 0x3f);
    for byte in &buf[1..length] {
        value = (value << 8) | u64::from(*byte);
    }

    Some((value, length))
}

/// The `:status` of a response field section.
///
/// Decoded against the limit the server itself advertises, which is the only section size a
/// well-behaved peer may be asked to hold.
pub fn status_of(block: &[u8]) -> String {
    let fields = volto::h3::qpack::decode(block, volto::h3::MAX_FIELD_SECTION_SIZE)
        .expect("the server's field section must decode");
    let status = fields
        .iter()
        .find(|field| field.name.as_ref() == b":status")
        .expect("a response carries :status");
    String::from_utf8(status.value.to_vec()).expect("a numeric status")
}

/// The `:status` of a response read whole off a raw request stream.
///
/// [`status_of`] for the callers that read the stream to its end rather than one frame at a time:
/// the bytes must be one HEADERS frame and nothing after it, which is asserted here rather than
/// assumed, and the field section behind that frame header is what carries the status.
#[track_caller]
pub fn status_of_response(response: &[u8]) -> String {
    let (frame_type, used) = decode_varint(response).expect("a frame type");
    assert_eq!(frame_type, FRAME_HEADERS, "a response begins with HEADERS");
    let (length, more) = decode_varint(&response[used..]).expect("a frame length");

    let payload = &response[used + more..];
    assert_eq!(
        payload.len() as u64,
        length,
        "the response is the whole of what the stream carried"
    );
    status_of(payload)
}

/// Writes until the peer stops the stream, and reports the code it used.
///
/// Retried rather than written once: STOP_SENDING travels while the response is being read here, so
/// a single write can still succeed before it lands.
pub async fn stopped_code(send: &mut quicapi::SendStream) -> u64 {
    let stopped = async {
        loop {
            match send.write_all(&[0u8; 256]).await {
                Ok(()) => continue,
                Err(quicapi::WriteError::Stopped(code)) => return code.into_inner(),
                Err(other) => panic!("expected STOP_SENDING, got {other}"),
            }
        }
    };

    tokio::time::timeout(TIMEOUT, stopped)
        .await
        .expect("the server must stop the stream it refused to read")
}

/// Waits for the peer to close `connection`, returning the code and reason of the CONNECTION_CLOSE
/// it sent.
///
/// Asserted on the wire rather than through server state: that frame is exactly what the RFC
/// requires the peer to see. A connection that ends any other way -- an idle timeout, a transport
/// error -- fails here rather than being reported as a code, since every test reaching for this is
/// about a close the server decided to send.
#[track_caller]
pub fn application_close(
    connection: &quicapi::Connection,
    within: Duration,
) -> impl Future<Output = (u64, String)> + '_ {
    closed(connection, within, Location::caller())
}

/// [`application_close`], asserting the code and handing back the reason phrase.
///
/// A caller with no use for the reason awaits this and drops it.
#[track_caller]
pub fn close_reason(
    connection: &quicapi::Connection,
    expected: u64,
    within: Duration,
) -> impl Future<Output = String> + '_ {
    closed_with(connection, expected, within, Location::caller())
}

/// The body behind [`close_reason`], with `caller` already captured.
async fn closed_with(
    connection: &quicapi::Connection,
    expected: u64,
    within: Duration,
    caller: &'static Location<'static>,
) -> String {
    let (code, reason) = closed(connection, within, caller).await;
    assert_eq!(
        code, expected,
        "at {caller}: the server closed with the wrong code; reason was {reason:?}"
    );
    reason
}

/// The wait itself, with `caller` already captured.
async fn closed(
    connection: &quicapi::Connection,
    within: Duration,
    caller: &'static Location<'static>,
) -> (u64, String) {
    let error = tokio::time::timeout(within, connection.closed())
        .await
        .unwrap_or_else(|_| panic!("the connection at {caller} was still open after {within:?}"));

    match error {
        quicapi::ConnectionError::ApplicationClosed(close) => (
            close.error_code.into_inner(),
            String::from_utf8_lossy(&close.reason).into_owned(),
        ),
        // Any other ending, an idle timeout included, means the server did not send the close this
        // test is about.
        other => panic!("at {caller}: expected the server to close, got {other}"),
    }
}

/// Asserts that `connection` is still open after `within`.
///
/// The negative half of many hostile cases: what the peer observes is that nothing happened to it.
/// `what` is the caller's claim, printed with the caller's location and the error the connection
/// ended with if it did end.
#[track_caller]
pub fn stays_open<'a>(
    connection: &'a quicapi::Connection,
    within: Duration,
    what: impl std::fmt::Display + 'a,
) -> impl Future<Output = ()> + 'a {
    stays_open_at(Location::caller(), connection, within, what)
}

/// [`stays_open`] with a caller captured by an asserting helper.
pub async fn stays_open_at(
    caller: &'static Location<'static>,
    connection: &quicapi::Connection,
    within: Duration,
    what: impl std::fmt::Display,
) {
    if let Ok(error) = tokio::time::timeout(within, connection.closed()).await {
        panic!("at {caller}: {what}: the connection was closed within {within:?}: {error}");
    }
}

/// Field sections of the largest advertised size one connection may hold half-received at once
/// (D77): what [`announce_full_sized_headers`] announces, counted against the connection's
/// buffering budget.
///
/// Written out rather than derived, so a change to the budget or to the field section limit fails
/// the build here and has to say what the number became.
pub const FULL_SIZED_FRAMES_THAT_FIT: usize = 16;

const _: () = assert!(
    volto::h3::HEADERS_BUFFER_BUDGET / volto::h3::MAX_FIELD_SECTION_SIZE as usize
        == FULL_SIZED_FRAMES_THAT_FIT,
    "the HEADERS budget is no longer sixteen full-sized field sections"
);

/// Accepts the server's control stream and reads its type, asserting that it is the control stream.
///
/// The first unidirectional stream a client accepts from this server is its control stream: quinn
/// hands out a peer's streams in stream-id order, and the server opens its control stream before
/// its two QPACK streams.
///
/// Hold what this returns: dropping a [`quinn::RecvStream`] sends STOP_SENDING, which the server
/// answers by closing the connection with H3_CLOSED_CRITICAL_STREAM.
#[track_caller]
pub fn server_control_stream(
    connection: &quicapi::Connection,
) -> impl Future<Output = quicapi::RecvStream> + '_ {
    let caller = Location::caller();
    async move {
        let mut recv = tokio::time::timeout(TIMEOUT, connection.accept_uni())
            .await
            .unwrap_or_else(|_| panic!("at {caller}: the server's control stream never arrived"))
            .unwrap_or_else(|error| {
                panic!("at {caller}: accept the server's control stream: {error}")
            });
        let kind = read_varint(&mut recv).await;
        assert_eq!(
            kind, STREAM_CONTROL,
            "at {caller}: the first stream the server opened is not its control stream"
        );
        recv
    }
}

/// Reads `recv` to its end and asserts that the peer reset it with `code`.
///
/// `what` names the stream in every failure, for a caller that judges several. A stream that ends
/// any other way, or neither ends nor is reset within [`TIMEOUT`], fails here.
#[track_caller]
pub fn expect_reset<'a>(
    recv: &'a mut quicapi::RecvStream,
    code: u64,
    what: &'a str,
) -> impl Future<Output = ()> + 'a {
    let caller = Location::caller();
    async move {
        let ended = tokio::time::timeout(TIMEOUT, recv.read_to_end(4096))
            .await
            .unwrap_or_else(|_| {
                panic!("at {caller}: {what}: the stream was neither reset nor ended in {TIMEOUT:?}")
            });
        match ended {
            Err(quicapi::ReadToEndError::Read(quicapi::ReadError::Reset(got))) => assert_eq!(
                got.into_inner(),
                code,
                "at {caller}: {what}: the stream was reset with the wrong code"
            ),
            other => panic!("at {caller}: {what}: expected a reset with {code:#x}, got {other:?}"),
        }
    }
}

/// Writes `request`, a request stream's opening bytes that the server will accept, on a connection
/// that grants no stream window, and asserts that the server resets the stream rather than wait for
/// the window, and keeps the connection.
///
/// The 200 that opens a tunnel or a session is bounded like every refusal. A session's is written
/// after the target socket exists, and so is a TCP tunnel's in RFC 9114 §4.4's order; a TCP
/// tunnel's early 200 (D135) is written before any address is dialled. Either way the task that
/// would notice the client giving up starts only after this write, so a peer that grants no
/// flow-control credit would otherwise park the request task with the socket in its hand for as
/// long as the connection lasts. RFC 9114 §8.1's H3_REQUEST_CANCELLED covers "The request or its
/// response (including pushed response) is cancelled", and a reset is the only end that reaches a
/// peer granting no window at all.
#[track_caller]
pub fn withheld_200_is_reset(
    server: &super::TestServer,
    request: Vec<u8>,
) -> impl Future<Output = ()> + '_ {
    let caller = Location::caller();
    async move {
        let (_endpoint, connection) = super::windowless_connection_at(server, caller).await;

        let (mut send, mut recv) = connection.open_bi().await.expect("open a request stream");
        send.write_all(&request)
            .await
            .unwrap_or_else(|error| panic!("at {caller}: the request was not sent: {error}"));

        // Waited for rather than slept past: `received_reset` observes the reset without granting
        // the flow-control credit an ordinary read would, which is the reason a window this small
        // is the setup.
        let reset = tokio::time::timeout(TIMEOUT, recv.received_reset())
            .await
            .unwrap_or_else(|_| {
                panic!("at {caller}: the server must not wait for a window that is not coming")
            })
            .unwrap_or_else(|error| {
                panic!("at {caller}: a 200 the peer would not take must end in a reset: {error}")
            });
        assert_eq!(
            reset.map(quicapi::VarInt::into_inner),
            Some(H3_REQUEST_CANCELLED),
            "at {caller}: an abandoned 200 is a cancelled request"
        );

        // One request that could not be answered is not a reason to drop everything else on the
        // connection. Waited for rather than read once: a close sent a moment after the reset would
        // still be in flight when the reset arrived.
        stays_open_at(
            caller,
            &connection,
            Duration::from_millis(300),
            "the connection must survive a request whose 200 could not be delivered",
        )
        .await;
    }
}
