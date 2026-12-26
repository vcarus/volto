use std::assert_matches;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;

use super::*;
use crate::h3::connection::Connection;
use crate::h3::frame::{
    CANCEL_PUSH, DATA, DATA_HEADER_ROOM, GOAWAY, HEADERS, MAX_PUSH_ID, PUSH_PROMISE, SETTINGS,
    put_header,
};
use crate::h3::message::{FieldValue, Method};
use crate::h3::settings::{SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_H3_DATAGRAM};
use crate::h3::stream::Stream;
use crate::varint::{len_u64, put_varint};

/// How long any one step may take before the test fails rather than waits.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The idle bound both halves are given. Shorter than [`TIMEOUT`], so a wait that only the bound
/// ends still ends inside a test's patience.
const IDLE: Duration = Duration::from_secs(3);

/// quinn's default send window, which is the value the server sets.
const WINDOW: u64 = 10_000_000;

/// The authority every test request names. Nothing connects to it.
const AUTHORITY: &str = "example.test:443";

/// The first reserved frame type of RFC 9114 §7.2.8.
const GREASE: u64 = 0x21;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The client half on `quic`.
async fn client_on(quic: quicapi::Connection) -> ClientConnection {
    ClientConnection::handshake(quic, IDLE, WINDOW, Arc::default(), false)
        .await
        .expect("the client handshake")
}

/// The server half on `quic`.
async fn server_on(quic: quicapi::Connection) -> Connection {
    Connection::handshake(quic, IDLE, WINDOW, Arc::default(), false)
        .await
        .expect("the server handshake")
}

/// The client half and the server half over one loopback connection.
async fn both_halves() -> (ClientConnection, Connection) {
    let (client, server) = crate::quic::tests::default_loopback_pair().await;
    tokio::join!(client_on(client), server_on(server))
}

/// One frame of `kind` carrying `payload`, as the wire carries it.
fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut wire = BytesMut::new();
    put_header(&mut wire, kind, len_u64(payload.len()));
    wire.extend_from_slice(payload);
    wire.to_vec()
}

/// One varint, as a frame payload.
fn varint_payload(value: u64) -> Vec<u8> {
    let mut payload = BytesMut::new();
    put_varint(&mut payload, value);
    payload.to_vec()
}

/// A SETTINGS frame carrying `pairs`.
fn settings(pairs: &[(u64, u64)]) -> Vec<u8> {
    let mut payload = BytesMut::new();
    for &(identifier, value) in pairs {
        put_varint(&mut payload, identifier);
        put_varint(&mut payload, value);
    }
    frame(SETTINGS, &payload)
}

/// The SETTINGS a well-behaved server sends.
fn server_settings() -> Vec<u8> {
    settings(&[
        (SETTING_ENABLE_CONNECT_PROTOCOL, 1),
        (SETTING_H3_DATAGRAM, 1),
    ])
}

/// A HEADERS frame carrying `lines` as a static-table-only encoder writes them. The encoder copies
/// any bytes, so a test can write lines no conformant server would.
fn headers(lines: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut block = BytesMut::new();
    qpack::encode(&mut block, lines.iter().copied());
    frame(HEADERS, &block)
}

/// A block for [`Writer::send_data_in_place`]: the room, then `payload`.
fn block(payload: &[u8]) -> BytesMut {
    let mut block = BytesMut::with_capacity(DATA_HEADER_ROOM + payload.len());
    block.resize(DATA_HEADER_ROOM, 0);
    block.extend_from_slice(payload);
    block
}

/// Reads `reader` until `want` bytes have arrived.
async fn read_exactly(reader: &mut Reader, want: usize) -> Vec<u8> {
    let mut got = Vec::new();
    while got.len() < want {
        let piece = tokio::time::timeout(TIMEOUT, reader.recv_data())
            .await
            .expect("the bytes must arrive")
            .expect("the stream is well formed")
            .expect("the stream does not end before the bytes");
        got.extend_from_slice(&piece);
    }
    got
}

/// The client half over a loopback connection whose server side the test writes by hand, frame by
/// frame.
struct Raw {
    client: ClientConnection,
    server: quicapi::Connection,
}

/// One CONNECT from the client, as both ends hold it.
struct Exchange {
    /// The client's sending side, held so the stream stays open.
    _writer: Writer,
    /// `None` once [`Exchange::response`] has taken it.
    pending: Option<PendingResponse>,
    /// The server's sending side of the request stream.
    send: quicapi::SendStream,
    /// The server's receiving side, held so the stream stays open.
    _recv: quicapi::RecvStream,
}

impl Raw {
    async fn start() -> Self {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        Self {
            client: client_on(client).await,
            server,
        }
    }

    /// Opens a unidirectional stream from the server and writes `bytes` on it, the stream type
    /// included.
    async fn uni(&self, bytes: &[u8]) -> quicapi::SendStream {
        let mut send = self.server.open_uni().await.expect("open a stream");
        send.write_all(bytes).await.expect("write the stream");
        send
    }

    /// Opens the server's control stream and writes `frames` behind its type.
    async fn control(&self, frames: &[u8]) -> quicapi::SendStream {
        let mut bytes = vec![0x00];
        bytes.extend_from_slice(frames);
        self.uni(&bytes).await
    }

    /// The code the client closed the connection with.
    async fn closed_with(&self) -> Code {
        let closed = tokio::time::timeout(TIMEOUT, self.server.closed())
            .await
            .expect("the client must close the connection");
        let quicapi::ConnectionError::ApplicationClosed(close) = closed else {
            panic!("expected an application close, got {closed}");
        };
        Code::new(close.error_code.into_inner())
    }

    /// Sends a CONNECT from the client and accepts it on the server.
    async fn request(&self) -> Exchange {
        let (writer, pending) = self
            .client
            .connect(AUTHORITY, &Fields::new())
            .await
            .expect("send the CONNECT");
        let (send, recv) = tokio::time::timeout(TIMEOUT, self.server.accept_bi())
            .await
            .expect("the request must arrive")
            .expect("accept the request stream");
        Exchange {
            _writer: writer,
            pending: Some(pending),
            send,
            _recv: recv,
        }
    }

    /// Answers a fresh request with `wire` and returns what the client made of it, with the
    /// exchange.
    async fn answer(&self, wire: &[u8]) -> (Result<ConnectResponse, StreamError>, Exchange) {
        let mut exchange = self.request().await;
        exchange
            .send
            .write_all(wire)
            .await
            .expect("write the answer");
        let response = exchange.response().await;
        (response, exchange)
    }

    /// Answers a fresh request with `wire` and asserts that the client, while reading it, closes
    /// the whole connection with `code`.
    async fn assert_answer_closes(&self, wire: &[u8], code: Code) {
        let (response, _exchange) = self.answer(wire).await;
        match response {
            Err(StreamError::Connection(_)) => {}
            Err(other) => panic!("expected a connection error, got {other}"),
            Ok(response) => panic!("expected a connection error, got a {}", response.status),
        }
        assert_eq!(self.closed_with().await, code);
    }

    /// Asserts that a fresh request on the connection still gets an answer, which is what "the
    /// connection lives" means here.
    async fn assert_alive(&self) {
        let (response, _exchange) = self.answer(&headers(&[(b":status", b"200")])).await;
        let response = response.expect("the connection still carries requests");
        assert_eq!(response.status, Status::OK);
    }
}

impl Exchange {
    /// Reads the response on the client, once.
    async fn response(&mut self) -> Result<ConnectResponse, StreamError> {
        let pending = self.pending.take().expect("the response is read once");
        tokio::time::timeout(TIMEOUT, pending.response())
            .await
            .expect("the client must reach a verdict")
    }
}

/// The code of the STOP_SENDING the client sent on `send`'s stream.
async fn stopped_with(send: &quicapi::SendStream) -> Code {
    let stopped = tokio::time::timeout(TIMEOUT, send.stopped())
        .await
        .expect("the client must stop the response stream");
    let code = stopped
        .expect("the connection is still up")
        .expect("a STOP_SENDING, not a finished stream");
    Code::new(code.into_inner())
}

/// Asserts that `response` is the stream error `code`.
#[track_caller]
fn assert_stream_error(response: Result<ConnectResponse, StreamError>, code: Code) {
    match response {
        Err(StreamError::Local(violation)) => {
            assert_eq!(violation.code(), code, "{violation}");
            assert!(!violation.is_connection_error(), "{violation}");
        }
        Err(other) => panic!("expected a stream error {code}, got {other}"),
        Ok(response) => panic!(
            "expected a stream error {code}, got a {} response",
            response.status
        ),
    }
}

// ---------------------------------------------------------------------------
// Against the server half
// ---------------------------------------------------------------------------

/// The tunnel's first bytes go out behind the CONNECT, before the client has read the response, and
/// reach the server in the order they were written.
#[tokio::test]
async fn early_bytes_reach_the_server_in_order_before_the_response_is_read() {
    let (client, mut server) = both_halves().await;

    let (mut writer, pending) = client
        .connect(AUTHORITY, &Fields::new())
        .await
        .expect("send the CONNECT");
    writer
        .send_data_in_place(block(b"first "))
        .await
        .expect("write the first piece");
    writer
        .send_data_in_place(block(b"second"))
        .await
        .expect("write the second piece");

    let resolver = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("the request must arrive")
        .expect("accept the request");
    let (request, mut stream) = resolver.resolve().await.expect("a well-formed request");
    assert_eq!(request.method, Method::Connect);
    assert_eq!(request.authority.as_deref(), Some(AUTHORITY));
    assert_eq!(request.scheme, None, "a classic CONNECT has no :scheme");
    assert_eq!(request.path, None, "a classic CONNECT has no :path");

    stream
        .respond_within(Status::OK, Fields::new())
        .await
        .expect("answer the CONNECT");
    let (mut server_writer, mut server_reader) = stream.split();
    assert_eq!(read_exactly(&mut server_reader, 12).await, b"first second");

    server_writer
        .send_data_in_place(block(b"reply"))
        .await
        .expect("write the reply");

    let response = tokio::time::timeout(TIMEOUT, pending.response())
        .await
        .expect("the response must arrive")
        .expect("a well-formed response");
    assert_eq!(response.status, Status::OK);
    let mut tunnel = response.tunnel.expect("a 2xx opens the tunnel");
    assert_eq!(read_exactly(&mut tunnel, 5).await, b"reply");
}

/// A refusal hands the caller the status and fields and no tunnel. The caller then resets its
/// writer, and the server's reader meets H3_REQUEST_CANCELLED after the early bytes.
#[tokio::test]
async fn a_refused_request_gets_its_status_and_no_tunnel() {
    let (client, mut server) = both_halves().await;

    let mut credentials = Fields::new();
    credentials.append(
        "proxy-authorization",
        FieldValue::from_static("Basic d3Jvbmc6d3Jvbmc="),
    );
    let (mut writer, pending) = client
        .connect(AUTHORITY, &credentials)
        .await
        .expect("send the CONNECT");
    writer
        .send_data_in_place(block(b"lost"))
        .await
        .expect("write the early bytes");

    let resolver = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("the request must arrive")
        .expect("accept the request");
    let (request, mut stream) = resolver.resolve().await.expect("a well-formed request");
    assert_eq!(
        request
            .fields
            .get("proxy-authorization")
            .map(FieldValue::as_bytes),
        Some(&b"Basic d3Jvbmc6d3Jvbmc="[..]),
        "the caller's fields go out after the pseudo-header fields"
    );

    let mut challenge = Fields::new();
    challenge.append(
        "proxy-authenticate",
        FieldValue::from_static("Basic realm=\"volto\""),
    );
    stream
        .respond_within(Status::PROXY_AUTHENTICATION_REQUIRED, challenge)
        .await
        .expect("refuse the CONNECT");
    stream.finish().expect("finish the refusal");

    let response = tokio::time::timeout(TIMEOUT, pending.response())
        .await
        .expect("the response must arrive")
        .expect("a well-formed response");
    assert_eq!(response.status, Status::PROXY_AUTHENTICATION_REQUIRED);
    assert!(response.tunnel.is_none(), "a refusal opens no tunnel");
    assert_eq!(
        response
            .fields
            .get("proxy-authenticate")
            .map(FieldValue::as_bytes),
        Some(&b"Basic realm=\"volto\""[..])
    );

    // The sending side is the caller's to end.
    writer.reset(Code::H3_REQUEST_CANCELLED);

    let (_, mut server_reader) = stream.split();
    let ended = loop {
        match tokio::time::timeout(TIMEOUT, server_reader.recv_data())
            .await
            .expect("the request stream must end")
        {
            Ok(Some(_early)) => {}
            Ok(None) => panic!("the request stream was finished, not reset"),
            Err(error) => break error,
        }
    };
    assert_matches!(
        ended,
        StreamError::RemoteTerminate { code } if code == Code::H3_REQUEST_CANCELLED,
        "got {ended}"
    );
}

/// The server's GOAWAY reaches the client's watcher with its identifier, and the client sends no
/// new request afterwards (RFC 9114 §5.2).
#[tokio::test]
async fn a_goaway_from_the_server_reaches_the_watcher() {
    let (client, mut server) = both_halves().await;
    let mut goaway = client.goaway();
    assert_eq!(*goaway.borrow(), None, "nothing yet");

    let (_writer, _pending) = client
        .connect(AUTHORITY, &Fields::new())
        .await
        .expect("send the CONNECT");
    let _accepted = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("the request must arrive")
        .expect("accept the request");

    server.shutdown().await.expect("send GOAWAY");

    let identifier = tokio::time::timeout(TIMEOUT, goaway.wait_for(Option::is_some))
        .await
        .expect("the GOAWAY must arrive")
        .expect("the connection is up")
        .expect("an identifier");
    assert_eq!(identifier, 4, "the first request the server will not serve");

    let refused = client
        .connect(AUTHORITY, &Fields::new())
        .await
        .err()
        .expect("no request may be sent after the server's GOAWAY");
    assert!(refused_after_goaway(&refused), "{refused}");
}

/// Only the refusal after GOAWAY satisfies [`refused_after_goaway`]: not a reset by the server with
/// the same code, not a local error with the same code and another text, and no other failure.
#[test]
fn only_the_refusal_after_goaway_is_taken_for_it() {
    for other in [
        StreamError::RemoteTerminate {
            code: Code::H3_REQUEST_REJECTED,
        },
        StreamError::from(Violation::stream(
            Code::H3_REQUEST_REJECTED,
            "the server has sent GOAWAY",
        )),
        StreamError::from(Violation::stream(
            Code::H3_REQUEST_CANCELLED,
            "no request stream could be opened within one idle timeout",
        )),
        StreamError::from(Violation::stream(
            Code::H3_MESSAGE_ERROR,
            "an :authority that is not an authority",
        )),
        StreamError::Connection(ConnectionError::Timeout),
    ] {
        assert!(!refused_after_goaway(&other), "{other}");
    }
}

/// A client that drops its connection closes it, and the server reads that as H3_NO_ERROR, which is
/// a goodbye and not a violation.
#[tokio::test]
async fn a_close_by_the_client_reaches_the_server_as_no_error() {
    let (client, mut server) = both_halves().await;

    drop(client);

    let ended = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("the close must arrive")
        .err()
        .expect("no request after a close");
    assert_matches!(
        ended,
        ConnectionError::ApplicationClose { code } if code == Code::H3_NO_ERROR,
        "got {ended}"
    );
}

/// A close by the server reaches the client's wait for the end, as H3_NO_ERROR.
#[tokio::test]
async fn a_close_by_the_server_reaches_the_client_as_no_error() {
    let (client, server) = both_halves().await;

    let _ = server.close_quietly("done");

    let ended = tokio::time::timeout(TIMEOUT, client.closed())
        .await
        .expect("the close must arrive");
    assert_matches!(
        ended,
        ConnectionError::ApplicationClose { code } if code == Code::H3_NO_ERROR,
        "got {ended}"
    );
}

/// The server half's SETTINGS reach the client: datagrams and extended CONNECT are both on.
#[tokio::test]
async fn the_servers_settings_reach_the_client() {
    let (client, _server) = both_halves().await;
    let settings = client.peer_settings();

    tokio::time::timeout(TIMEOUT, settings.read())
        .await
        .expect("the wait is bounded");

    assert!(settings.datagrams());
    assert!(settings.connect_protocol());
}

/// The client's SETTINGS reach the server half, which turns datagrams on.
#[tokio::test]
async fn the_clients_settings_reach_the_server() {
    let (_client, server) = both_halves().await;
    let settings = server.peer_settings();

    tokio::time::timeout(TIMEOUT, settings.read())
        .await
        .expect("the wait is bounded");

    assert!(settings.datagrams());
}

// ---------------------------------------------------------------------------
// The server's control stream
// ---------------------------------------------------------------------------

/// RFC 9114 §6.2.1: the first frame must be SETTINGS.
#[tokio::test]
async fn a_control_stream_that_does_not_begin_with_settings_is_refused() {
    let raw = Raw::start().await;
    let _control = raw.control(&frame(GOAWAY, &varint_payload(0))).await;
    assert_eq!(raw.closed_with().await, Code::H3_MISSING_SETTINGS);
}

/// RFC 9114 §7.2.4: SETTINGS is sent once.
#[tokio::test]
async fn a_second_settings_frame_is_refused() {
    let raw = Raw::start().await;
    let mut frames = server_settings();
    frames.extend(server_settings());
    let _control = raw.control(&frames).await;
    assert_eq!(raw.closed_with().await, Code::H3_FRAME_UNEXPECTED);
}

/// RFC 9114 §7.2.1 and §7.2.2: no DATA and no HEADERS on a control stream.
#[tokio::test]
async fn data_or_headers_on_the_control_stream_are_refused() {
    for kind in [DATA, HEADERS] {
        let raw = Raw::start().await;
        let mut frames = server_settings();
        frames.extend(frame(kind, b"x"));
        let _control = raw.control(&frames).await;
        assert_eq!(
            raw.closed_with().await,
            Code::H3_FRAME_UNEXPECTED,
            "frame type {kind:#x}"
        );
    }
}

/// RFC 9114 §7.2.5: a client refuses PUSH_PROMISE on the control stream.
#[tokio::test]
async fn a_push_promise_on_the_control_stream_is_refused() {
    let raw = Raw::start().await;
    let mut frames = server_settings();
    frames.extend(frame(PUSH_PROMISE, &varint_payload(0)));
    let _control = raw.control(&frames).await;
    assert_eq!(raw.closed_with().await, Code::H3_FRAME_UNEXPECTED);
}

/// RFC 9114 §7.2.7: a server never sends MAX_PUSH_ID.
#[tokio::test]
async fn a_max_push_id_from_the_server_is_refused() {
    let raw = Raw::start().await;
    let mut frames = server_settings();
    frames.extend(frame(MAX_PUSH_ID, &varint_payload(4)));
    let _control = raw.control(&frames).await;
    assert_eq!(raw.closed_with().await, Code::H3_FRAME_UNEXPECTED);
}

/// RFC 9114 §7.2.6: a server's GOAWAY names a client-initiated bidirectional stream, whose id is a
/// multiple of four.
#[tokio::test]
async fn a_goaway_naming_another_kind_of_stream_is_refused() {
    for identifier in [1, 2, 3, 6] {
        let raw = Raw::start().await;
        let mut frames = server_settings();
        frames.extend(frame(GOAWAY, &varint_payload(identifier)));
        let _control = raw.control(&frames).await;
        assert_eq!(
            raw.closed_with().await,
            Code::H3_ID_ERROR,
            "GOAWAY {identifier}"
        );
    }
}

/// RFC 9114 §5.2: a GOAWAY identifier may not grow.
#[tokio::test]
async fn a_goaway_that_grows_is_refused() {
    let raw = Raw::start().await;
    let mut goaway = raw.client.goaway();
    let mut frames = server_settings();
    frames.extend(frame(GOAWAY, &varint_payload(8)));
    frames.extend(frame(GOAWAY, &varint_payload(4)));
    frames.extend(frame(GOAWAY, &varint_payload(12)));
    let _control = raw.control(&frames).await;
    assert_eq!(raw.closed_with().await, Code::H3_ID_ERROR);
    assert_eq!(
        *goaway.borrow_and_update(),
        Some(4),
        "the watcher holds the last identifier that was allowed"
    );
}

/// RFC 9114 §7.2.3: no push ID is allowed on a connection where this client sent no MAX_PUSH_ID, so
/// every CANCEL_PUSH names one past the limit.
#[tokio::test]
async fn a_cancel_push_is_refused() {
    let raw = Raw::start().await;
    let mut frames = server_settings();
    frames.extend(frame(CANCEL_PUSH, &varint_payload(0)));
    let _control = raw.control(&frames).await;
    assert_eq!(raw.closed_with().await, Code::H3_ID_ERROR);
}

/// RFC 9114 §6.2.1: the control stream may not close.
#[tokio::test]
async fn the_control_stream_closing_is_refused() {
    let raw = Raw::start().await;
    let mut control = raw.control(&server_settings()).await;
    control.finish().expect("finish the control stream");
    assert_eq!(raw.closed_with().await, Code::H3_CLOSED_CRITICAL_STREAM);
}

/// RFC 9114 §6.2.1: one control stream per peer.
#[tokio::test]
async fn a_second_control_stream_is_refused() {
    let raw = Raw::start().await;
    let _first = raw.control(&server_settings()).await;
    let _second = raw.control(&server_settings()).await;
    assert_eq!(raw.closed_with().await, Code::H3_STREAM_CREATION_ERROR);
}

/// RFC 8441 §3: the value is 0 or 1. Our rule makes any other value from a server a settings error.
#[tokio::test]
async fn an_enable_connect_protocol_outside_0_and_1_is_refused() {
    let raw = Raw::start().await;
    let _control = raw
        .control(&settings(&[(SETTING_ENABLE_CONNECT_PROTOCOL, 2)]))
        .await;
    assert_eq!(raw.closed_with().await, Code::H3_SETTINGS_ERROR);
}

/// RFC 9114 §9: a frame of an unknown type on the control stream is passed over, and the stream
/// goes on.
#[tokio::test]
async fn an_unknown_frame_on_the_control_stream_is_passed_over() {
    let raw = Raw::start().await;
    let mut goaway = raw.client.goaway();
    let mut frames = server_settings();
    frames.extend(frame(GREASE, b"padding"));
    frames.extend(frame(GOAWAY, &varint_payload(0)));
    let _control = raw.control(&frames).await;

    let identifier = tokio::time::timeout(TIMEOUT, goaway.wait_for(Option::is_some))
        .await
        .expect("the GOAWAY behind the unknown frame must arrive")
        .expect("the connection is up")
        .expect("an identifier");
    assert_eq!(identifier, 0);
    assert!(raw.server.close_reason().is_none());
}

// ---------------------------------------------------------------------------
// Streams the server opens
// ---------------------------------------------------------------------------

/// RFC 9114 §4.6: a push stream when this client sent no MAX_PUSH_ID.
#[tokio::test]
async fn a_push_stream_is_refused() {
    let raw = Raw::start().await;
    let _push = raw.uni(&[0x01, 0x00]).await;
    assert_eq!(raw.closed_with().await, Code::H3_ID_ERROR);
}

/// RFC 9114 §6.1: a client refuses a bidirectional stream from the server.
#[tokio::test]
async fn a_bidirectional_stream_from_the_server_is_refused() {
    let raw = Raw::start().await;
    let (mut send, _recv) = raw.server.open_bi().await.expect("open a stream");
    send.write_all(b"x").await.expect("write a byte");
    assert_eq!(raw.closed_with().await, Code::H3_STREAM_CREATION_ERROR);
}

// ---------------------------------------------------------------------------
// The response stream
// ---------------------------------------------------------------------------

/// RFC 9114 §7.2.5 with §4.6: no push ID is allowed, so a PUSH_PROMISE on a response stream names
/// one past the limit.
#[tokio::test]
async fn a_push_promise_on_a_response_stream_is_refused() {
    let raw = Raw::start().await;
    raw.assert_answer_closes(&frame(PUSH_PROMISE, &varint_payload(0)), Code::H3_ID_ERROR)
        .await;
}

/// RFC 9114 §4.1: DATA before any HEADERS is an invalid sequence.
#[tokio::test]
async fn data_before_the_response_is_refused() {
    let raw = Raw::start().await;
    raw.assert_answer_closes(&frame(DATA, b"early"), Code::H3_FRAME_UNEXPECTED)
        .await;
}

/// RFC 9114 §4.1: an interim response carries no content, so DATA after one is an invalid sequence
/// too.
#[tokio::test]
async fn data_after_an_interim_response_is_refused() {
    let raw = Raw::start().await;
    let mut wire = headers(&[(b":status", b"100")]);
    wire.extend(frame(DATA, b"early"));
    raw.assert_answer_closes(&wire, Code::H3_FRAME_UNEXPECTED)
        .await;
}

/// RFC 9114 §7.2.4, §7.2.3, §7.2.7 and §7.2.6: SETTINGS, CANCEL_PUSH, MAX_PUSH_ID and GOAWAY belong
/// on the control stream only.
#[tokio::test]
async fn control_frames_on_a_response_stream_are_refused() {
    for wire in [
        server_settings(),
        frame(CANCEL_PUSH, &varint_payload(0)),
        frame(MAX_PUSH_ID, &varint_payload(0)),
        frame(GOAWAY, &varint_payload(0)),
    ] {
        let raw = Raw::start().await;
        raw.assert_answer_closes(&wire, Code::H3_FRAME_UNEXPECTED)
            .await;
    }
}

/// RFC 9114 §4.1.2: a malformed response is a stream error. The client stops the receiving side
/// with H3_MESSAGE_ERROR, and the connection carries on.
#[tokio::test]
async fn a_malformed_response_is_a_stream_error() {
    let raw = Raw::start().await;
    let _control = raw.control(&server_settings()).await;

    for (lines, what) in [
        (&[(&b"proxy-status"[..], &b"volto"[..])][..], "no :status"),
        (&[(b":status", b"200"), (b":status", b"200")], "two :status"),
        (
            &[(b":status", b"200"), (b":method", b"CONNECT")],
            "a request pseudo-header",
        ),
        (
            &[(b"proxy-status", b"volto"), (b":status", b"200")],
            "a pseudo-header after a field",
        ),
        (
            &[(b":status", b"200"), (b"Proxy-Status", b"volto")],
            "an uppercase name",
        ),
        (
            &[(b":status", b"200"), (b"connection", b"close")],
            "a connection-specific field",
        ),
        (&[(b":status", b"101")], "a 101"),
    ] {
        let (response, exchange) = raw.answer(&headers(lines)).await;
        assert_stream_error(response, Code::H3_MESSAGE_ERROR);
        assert_eq!(
            stopped_with(&exchange.send).await,
            Code::H3_MESSAGE_ERROR,
            "{what}"
        );
    }

    raw.assert_alive().await;
}

/// RFC 9110 §15.2: interim responses are read and passed over, and so are frames of unknown types,
/// before the response and on the tunnel.
#[tokio::test]
async fn interim_responses_and_unknown_frames_are_passed_over() {
    let raw = Raw::start().await;
    let mut wire = frame(GREASE, b"padding");
    wire.extend(headers(&[(b":status", b"100")]));
    wire.extend(frame(GREASE, b""));
    wire.extend(headers(&[(b":status", b"103"), (b"link", b"</>")]));
    wire.extend(headers(&[(b":status", b"200")]));
    wire.extend(frame(GREASE, b"more padding"));
    wire.extend(frame(DATA, b"tunnel"));

    let (response, _exchange) = raw.answer(&wire).await;
    let response = response.expect("a well-formed response");
    assert_eq!(response.status, Status::OK);
    let mut tunnel = response.tunnel.expect("a 2xx opens the tunnel");
    assert_eq!(read_exactly(&mut tunnel, 6).await, b"tunnel");
}

/// A server that sends interim responses for longer than the idle timeout holds the request for one
/// idle timeout and no longer: `read_response` counts none of them, and the caller's bound ends the
/// read at the idle time.
#[tokio::test(start_paused = true)]
async fn interim_responses_sent_without_end_are_cut_at_the_idle_timeout() {
    const EVERY: Duration = Duration::from_millis(250);
    let raw = Raw::start().await;
    let mut exchange = raw.request().await;
    let pending = exchange.pending.take().expect("the response is unread");
    let send = &mut exchange.send;
    let interim = headers(&[(b":status", b"100")]);
    let started = tokio::time::Instant::now();

    let ((response, ended), sent) = tokio::join!(
        async { (pending.response().await, started.elapsed()) },
        async {
            let mut sent = 0;
            while started.elapsed() < 2 * IDLE && send.write_all(&interim).await.is_ok() {
                sent += 1;
                tokio::time::sleep(EVERY).await;
            }
            sent
        },
    );

    assert!(
        sent >= IDLE.as_millis() / EVERY.as_millis(),
        "{sent} interim responses"
    );
    assert_eq!(ended, IDLE, "the read ends at the idle time");
    if let Err(StreamError::Local(violation)) = &response {
        let detail = violation.to_string();
        assert!(
            detail.contains("no final response arrived within one idle timeout"),
            "{detail}"
        );
    }
    assert_stream_error(response, Code::H3_REQUEST_CANCELLED);
}

/// RFC 9114 §4.4: once the CONNECT has completed, only DATA may follow.
#[tokio::test]
async fn a_frame_other_than_data_on_the_tunnel_is_refused() {
    let raw = Raw::start().await;
    let mut wire = headers(&[(b":status", b"200")]);
    wire.extend(frame(DATA, b"tunnel"));
    wire.extend(headers(&[(b"trailer", b"x")]));

    let (response, _exchange) = raw.answer(&wire).await;
    let mut tunnel = response
        .expect("a well-formed response")
        .tunnel
        .expect("a 2xx opens the tunnel");
    assert_eq!(read_exactly(&mut tunnel, 6).await, b"tunnel");
    let error = tokio::time::timeout(TIMEOUT, tunnel.recv_data())
        .await
        .expect("the frame must be judged")
        .expect_err("a HEADERS frame on the tunnel");
    assert_matches!(error, StreamError::Connection(_), "got {error}");
    assert_eq!(raw.closed_with().await, Code::H3_FRAME_UNEXPECTED);
}

/// A response that is not 2xx is read without its body: the response side is stopped with
/// H3_REQUEST_CANCELLED.
#[tokio::test]
async fn the_body_of_a_refusal_is_not_read() {
    let raw = Raw::start().await;
    let mut wire = headers(&[(b":status", b"403")]);
    wire.extend(frame(DATA, b"a body nobody reads"));

    let (response, exchange) = raw.answer(&wire).await;
    let response = response.expect("a well-formed response");
    assert_eq!(response.status, Status::FORBIDDEN);
    assert!(response.tunnel.is_none());
    assert_eq!(
        stopped_with(&exchange.send).await,
        Code::H3_REQUEST_CANCELLED
    );
    raw.assert_alive().await;
}

/// The field section size this client advertises is enforced on the frame that carries a response:
/// a HEADERS frame announcing more is answered on its stream with H3_EXCESSIVE_LOAD, and the
/// connection lives.
#[tokio::test]
async fn an_oversized_response_is_a_stream_error() {
    let raw = Raw::start().await;
    let mut wire = BytesMut::new();
    put_header(&mut wire, HEADERS, MAX_FIELD_SECTION_SIZE + 1);

    let (response, exchange) = raw.answer(&wire).await;
    assert_stream_error(response, Code::H3_EXCESSIVE_LOAD);
    assert_eq!(stopped_with(&exchange.send).await, Code::H3_EXCESSIVE_LOAD);
    raw.assert_alive().await;
}

/// The same bound on the decoded size: a section inside the frame cap whose fields add up past the
/// advertised size.
#[tokio::test]
async fn a_response_past_the_advertised_section_size_is_a_stream_error() {
    let raw = Raw::start().await;
    let long = vec![b'a'; 40 * 1024];
    let wire = headers(&[(b":status", b"200"), (b"x-a", &long), (b"x-b", &long)]);

    let (response, exchange) = raw.answer(&wire).await;
    assert_stream_error(response, Code::H3_EXCESSIVE_LOAD);
    assert_eq!(stopped_with(&exchange.send).await, Code::H3_EXCESSIVE_LOAD);
    raw.assert_alive().await;
}

/// The zero QPACK table: a field line that names a dynamic entry closes the connection (RFC 9204
/// §2.2.3).
#[tokio::test]
async fn a_dynamic_table_reference_in_a_response_is_refused() {
    let raw = Raw::start().await;
    // The prefix of an empty table, then an Indexed Field Line with T = 0.
    raw.assert_answer_closes(
        &frame(HEADERS, &[0x00, 0x00, 0x80]),
        Code::QPACK_DECOMPRESSION_FAILED,
    )
    .await;
}

/// A response stream that ends before its final response carries no response, which is a stream
/// error.
#[tokio::test]
async fn a_response_stream_that_ends_early_is_a_stream_error() {
    let raw = Raw::start().await;
    let mut exchange = raw.request().await;
    exchange
        .send
        .write_all(&headers(&[(b":status", b"100")]))
        .await
        .expect("write the interim response");
    exchange.send.finish().expect("finish the stream");

    let response = exchange.response().await;
    assert_stream_error(response, Code::H3_MESSAGE_ERROR);
    raw.assert_alive().await;
}

/// A reset in place of the response is reported with the server's code.
#[tokio::test]
async fn a_reset_in_place_of_the_response_is_reported() {
    let raw = Raw::start().await;
    let mut exchange = raw.request().await;
    exchange
        .send
        .reset(varint(Code::H3_CONNECT_ERROR))
        .expect("reset the stream");

    let response = exchange.response().await;
    match response {
        Err(StreamError::RemoteTerminate { code }) => assert_eq!(code, Code::H3_CONNECT_ERROR),
        Err(other) => panic!("expected the server's reset, got {other}"),
        Ok(response) => panic!(
            "expected the server's reset, got a {} response",
            response.status
        ),
    }
}

/// A pending response dropped unread stops the response side with H3_REQUEST_CANCELLED (RFC 9114
/// §4.1.1).
#[tokio::test]
async fn a_pending_response_dropped_unread_cancels_the_request() {
    let raw = Raw::start().await;
    let mut exchange = raw.request().await;

    drop(exchange.pending.take());
    assert_eq!(
        stopped_with(&exchange.send).await,
        Code::H3_REQUEST_CANCELLED
    );
}

/// A `response()` future dropped before the response arrives stops the response side with
/// H3_REQUEST_CANCELLED too.
#[tokio::test]
async fn a_response_read_abandoned_midway_cancels_the_request() {
    let raw = Raw::start().await;
    let mut exchange = raw.request().await;

    let pending = exchange.pending.take().expect("an unread response");
    // One poll enters the read of the response, which then waits for a frame.
    let abandoned = tokio::time::timeout(Duration::ZERO, pending.response()).await;
    assert!(abandoned.is_err(), "no response was sent");
    assert_eq!(
        stopped_with(&exchange.send).await,
        Code::H3_REQUEST_CANCELLED
    );
}

// ---------------------------------------------------------------------------
// The request
// ---------------------------------------------------------------------------

/// An authority that a server would find malformed is not sent at all.
#[tokio::test]
async fn an_invalid_authority_is_not_sent() {
    let raw = Raw::start().await;
    for authority in ["", "exa mple.test:443", "example.test:443\r\nx: y"] {
        let refused = raw.client.connect(authority, &Fields::new()).await;
        assert!(refused.is_err(), "{authority:?} must not be sent");
    }
    raw.assert_alive().await;
}

/// The request carries `:method` and `:authority` and then the caller's fields, and nothing else.
#[tokio::test]
async fn the_request_carries_only_method_authority_and_the_callers_fields() {
    let raw = Raw::start().await;
    let mut fields = Fields::new();
    fields.append("proxy-authorization", FieldValue::from_static("Basic eDp5"));
    let (_writer, _pending) = raw
        .client
        .connect(AUTHORITY, &fields)
        .await
        .expect("send the CONNECT");
    let (_send, recv) = raw.server.accept_bi().await.expect("accept the request");

    let mut reader = FrameReader::new(recv, Arc::default());
    let Some(Item::Frame(Frame::Headers(block))) =
        reader.next().await.expect("a well-formed frame")
    else {
        panic!("the request begins with HEADERS");
    };
    let section = qpack::decode(&block, MAX_FIELD_SECTION_SIZE).expect("a decodable section");
    let lines: Vec<(&[u8], &[u8])> = section
        .iter()
        .map(|field| (&field.name[..], &field.value[..]))
        .collect();
    assert_eq!(
        lines,
        [
            (&b":method"[..], &b"CONNECT"[..]),
            (b":authority", AUTHORITY.as_bytes()),
            (b"proxy-authorization", b"Basic eDp5"),
        ]
    );
}

// ---------------------------------------------------------------------------
// Extended CONNECT with HTTP Datagrams
// ---------------------------------------------------------------------------

/// The `:protocol` and `:path` every extended CONNECT in these tests sends, to [`AUTHORITY`]. This
/// module gives them no meaning.
const PROTOCOL: &str = "example-protocol";
const PATH: &str = "/example/path/";

/// Sends an extended CONNECT and accepts it on the server half, which has not answered it yet.
async fn extended_exchange(
    client: &ClientConnection,
    server: &mut Connection,
) -> (ExtendedConnect, Stream) {
    let request = client
        .extended_connect(PROTOCOL, AUTHORITY, PATH, &Fields::new())
        .await
        .expect("send the extended CONNECT");
    let resolver = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("the request must arrive")
        .expect("accept the request");
    let (_, stream) = resolver.resolve().await.expect("a well-formed request");
    (request, stream)
}

/// The server half reads the extended CONNECT with every pseudo-header field as sent, and the
/// caller's fields after them.
#[tokio::test]
async fn an_extended_connect_is_read_by_the_server_half() {
    let (client, mut server) = both_halves().await;
    let mut fields = Fields::new();
    fields.append("proxy-authorization", FieldValue::from_static("Basic eDp5"));

    let _request = client
        .extended_connect(PROTOCOL, AUTHORITY, PATH, &fields)
        .await
        .expect("send the extended CONNECT");
    let resolver = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("the request must arrive")
        .expect("accept the request");
    let (request, _stream) = resolver.resolve().await.expect("a well-formed request");

    assert_eq!(request.method, Method::Connect);
    assert_eq!(request.protocol.as_deref(), Some(PROTOCOL));
    assert_eq!(request.scheme.as_deref(), Some("https"));
    assert_eq!(request.authority.as_deref(), Some(AUTHORITY));
    assert_eq!(request.path.as_deref(), Some(PATH));
    assert_eq!(request.query, None);
    assert_eq!(
        request
            .fields
            .get("proxy-authorization")
            .map(FieldValue::as_bytes),
        Some(&b"Basic eDp5"[..]),
        "the caller's fields follow the request's own"
    );
}

/// The first `len` bytes of the next request stream the raw server accepts, with the stream's two
/// sides kept so it stays open.
async fn first_request_bytes(
    server: &quicapi::Connection,
    len: usize,
) -> (Vec<u8>, quicapi::SendStream, quicapi::RecvStream) {
    let (send, mut recv) = tokio::time::timeout(TIMEOUT, server.accept_bi())
        .await
        .expect("the request must arrive")
        .expect("accept the request stream");
    let mut wire = vec![0; len];
    tokio::time::timeout(TIMEOUT, recv.read_exact(&mut wire))
        .await
        .expect("the request's HEADERS must arrive")
        .expect("read the request's HEADERS");
    (wire, send, recv)
}

/// The first capacity `headers_frame` reserves for a HEADERS frame: the
/// `BytesMut::with_capacity(256)` in `src/h3/stream/writer.rs`. When that value changes, change
/// this one with it, and lengthen the credential of
/// [`a_requests_headers_frame_is_its_frame_header_and_its_qpack_block`] if its frame no longer
/// passes it.
const HEADERS_FIRST_CAPACITY: usize = 256;

/// A request's HEADERS frame on the wire is its frame header and then the QPACK block of its lines
/// in order, for a classic CONNECT and for an extended one.
///
/// The credential is long enough that the extended request's frame passes
/// [`HEADERS_FIRST_CAPACITY`] by about 80 bytes, so `qpack::encode` grows the buffer that already
/// holds the frame header's room. The buffer holds that room and the block, and the room is at
/// least as long as the header the frame carries, so a frame longer than the capacity means a
/// buffer that grew.
#[tokio::test]
async fn a_requests_headers_frame_is_its_frame_header_and_its_qpack_block() {
    const CREDENTIAL: &str = "Basic dXNlcjE6YS1wYXNzd29yZC10aGF0LWlzLWxvbmctZW5vdWdoLXRvLXBhc3MtdGhlLWZpcnN0LWNhcGFjaXR5LWEtcGFzc3dvcmQtdGhhdC1pcy1sb25nLWVub3VnaC10by1wYXNzLXRoZS1maXJzdC1jYXBhY2l0eS1hLXBhc3N3b3JkLXRoYXQtaXMtbG9uZy1lbm91Z2gtdG8tcGFzcy10aGUtZmlyc3QtY2FwYWNpdHkt";
    let raw = Raw::start().await;
    let _control = raw.control(&server_settings()).await;
    let mut fields = Fields::new();
    fields.append("proxy-authorization", FieldValue::from_static(CREDENTIAL));
    let credential = (&b"proxy-authorization"[..], CREDENTIAL.as_bytes());

    let _classic = raw
        .client
        .connect(AUTHORITY, &fields)
        .await
        .expect("send the CONNECT");
    let want = headers(&[
        (b":method", b"CONNECT"),
        (b":authority", AUTHORITY.as_bytes()),
        credential,
    ]);
    let (wire, _send, _recv) = first_request_bytes(&raw.server, want.len()).await;
    assert_eq!(wire, want, "the classic CONNECT's HEADERS frame");

    let _extended = raw
        .client
        .extended_connect(PROTOCOL, AUTHORITY, PATH, &fields)
        .await
        .expect("send the extended CONNECT");
    let want = headers(&[
        (b":method", b"CONNECT"),
        (b":protocol", PROTOCOL.as_bytes()),
        (b":scheme", b"https"),
        (b":path", PATH.as_bytes()),
        (b":authority", AUTHORITY.as_bytes()),
        credential,
    ]);
    assert!(
        want.len() > HEADERS_FIRST_CAPACITY,
        "the frame must pass the first capacity: {} bytes",
        want.len()
    );
    let (wire, _send, _recv) = first_request_bytes(&raw.server, want.len()).await;
    assert_eq!(wire, want, "the extended CONNECT's HEADERS frame");
}

/// Without both SETTINGS the request is refused here, with an error that names them, and nothing
/// reaches the server. A server that sends no SETTINGS at all is waited for within the bound, then
/// refused the same way.
#[tokio::test]
async fn an_extended_connect_is_refused_without_the_settings_that_allow_it() {
    for control in [
        Some(settings(&[(SETTING_H3_DATAGRAM, 1)])),
        Some(settings(&[(SETTING_ENABLE_CONNECT_PROTOCOL, 1)])),
        None,
    ] {
        let raw = Raw::start().await;
        let _control = match &control {
            Some(frames) => Some(raw.control(frames).await),
            None => None,
        };

        let refused = tokio::time::timeout(
            TIMEOUT,
            raw.client
                .extended_connect(PROTOCOL, AUTHORITY, PATH, &Fields::new()),
        )
        .await
        .expect("the wait for SETTINGS is bounded");
        match refused {
            Err(error @ StreamError::Local(_)) => {
                assert!(error.to_string().contains("SETTINGS"), "{error}");
                assert!(!refused_after_goaway(&error), "{error}");
            }
            Err(other) => panic!("expected a local refusal, got {other}"),
            Ok(_) => panic!("the request was sent"),
        }
        let sent = tokio::time::timeout(Duration::from_millis(200), raw.server.accept_bi()).await;
        assert!(sent.is_err(), "no request stream reaches the server");
    }
}

/// A server that completes the handshake and closes the connection before it sends SETTINGS ends
/// the wait for them. The request fails with the connection's error at once, not after the bound
/// and not as a refusal over SETTINGS.
#[tokio::test]
async fn an_extended_connect_fails_with_the_connection_when_it_ends_before_the_settings() {
    let raw = Raw::start().await;
    let fields = Fields::new();
    let request = raw
        .client
        .extended_connect(PROTOCOL, AUTHORITY, PATH, &fields);
    let close = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        raw.server.close(varint(Code::H3_NO_ERROR), b"gone");
    };

    // A third of the bound: the wait for SETTINGS would still be running.
    let (failed, ()) = tokio::time::timeout(IDLE / 3, async { tokio::join!(request, close) })
        .await
        .expect("the end of the connection must end the wait");
    match failed {
        Err(StreamError::Connection(ConnectionError::ApplicationClose { code })) => {
            assert_eq!(code, Code::H3_NO_ERROR);
        }
        Err(other) => panic!("expected the connection's error, got {other}"),
        Ok(_) => panic!("the request was sent"),
    }
}

/// A datagram sent before the response reaches the server half's stream once it claims its
/// datagrams.
#[tokio::test]
async fn a_datagram_sent_before_the_response_reaches_the_server_half() {
    let (client, mut server) = both_halves().await;
    let request = client
        .extended_connect(PROTOCOL, AUTHORITY, PATH, &Fields::new())
        .await
        .expect("send the extended CONNECT");
    assert!(
        request
            .outbound
            .send(crate::datagram::UdpPayloadBuf::copy_from(b"early"))
            .is_ok(),
        "a short payload fits"
    );

    let resolver = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("the request must arrive")
        .expect("accept the request");
    let (_, mut stream) = resolver.resolve().await.expect("a well-formed request");
    let mut inbound = stream.datagrams().expect("the first claim");
    let payload = tokio::time::timeout(TIMEOUT, inbound.recv())
        .await
        .expect("the datagram must arrive")
        .expect("the claim is held");
    assert_eq!(&payload[..], b"early");
}

/// A datagram the server sends before its response is delivered to the request, which then reads
/// its response as usual.
#[tokio::test]
async fn a_datagram_from_the_server_before_the_response_is_delivered() {
    let (client_quic, server_quic) = crate::quic::tests::default_loopback_pair().await;
    let (client, mut server) = tokio::join!(client_on(client_quic), server_on(server_quic.clone()));
    let (mut request, mut stream) = extended_exchange(&client, &mut server).await;

    server_quic
        .send_datagram(datagram::encode_udp_payload(
            datagram::quarter_stream_id(stream.id()),
            b"before",
        ))
        .expect("send the datagram");
    let payload = tokio::time::timeout(TIMEOUT, request.inbound.recv())
        .await
        .expect("the datagram must arrive")
        .expect("the claim is held");
    assert_eq!(&payload[..], b"before");

    stream
        .respond_within(Status::OK, Fields::new())
        .await
        .expect("answer the extended CONNECT");
    let response = tokio::time::timeout(TIMEOUT, request.response.response())
        .await
        .expect("the response must arrive")
        .expect("a well-formed response");
    assert!(response.tunnel.is_some(), "a 2xx opens the tunnel");
}

/// Dropping `ClientConnection::connect` mid-`write_chunk` when the peer's stream receive window is
/// smaller than the HEADERS frame must reset the stream with `H3_REQUEST_CANCELLED` rather than
/// sending a clean FIN mid-HEADERS and killing the QUIC connection with `H3_FRAME_ERROR`.
#[tokio::test]
async fn dropping_connect_mid_headers_resets_the_stream_and_keeps_connection_alive() {
    let mut transport = quicapi::TransportConfig::default();
    transport.stream_receive_window(quicapi::VarInt::from_u32(32));
    let (client_quic, server_quic) = crate::quic::tests::loopback_pair(transport).await;
    let (client, mut server) = tokio::join!(client_on(client_quic.clone()), server_on(server_quic));

    // A large header ensures the HEADERS frame exceeds the 32-byte stream receive window.
    let mut fields = Fields::new();
    fields.append("x-pad", FieldValue::parse(&vec![b'a'; 256]).expect("valid"));

    let mut connect_fut = Box::pin(client.connect(AUTHORITY, &fields));
    // Poll until the stream is opened and the first 32 bytes are written and parked.
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for _ in 0..20 {
        if connect_fut.as_mut().poll(&mut cx).is_ready() {
            panic!("connect unexpectedly finished into a 32-byte window");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(connect_fut);

    let resolver = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("accept")
        .expect("stream");
    let Err(err) = tokio::time::timeout(TIMEOUT, resolver.resolve())
        .await
        .expect("resolve")
    else {
        panic!("cancelled request must fail to resolve");
    };
    assert_matches!(
        err,
        StreamError::RemoteTerminate { code } if code == Code::H3_REQUEST_CANCELLED,
        "expected H3_REQUEST_CANCELLED reset, got {err}"
    );
    assert!(
        client_quic.close_reason().is_none(),
        "connection must stay alive after cancelled connect: {:?}",
        client_quic.close_reason()
    );
}

/// Dropping `Stream::respond_within` mid-`write_chunk` when the client's stream receive window is
/// smaller than the response HEADERS frame must reset the stream with `H3_REQUEST_CANCELLED`
/// rather than sending a clean FIN mid-HEADERS and killing the connection with `H3_FRAME_ERROR`.
#[tokio::test]
async fn dropping_respond_mid_headers_resets_the_stream_and_keeps_connection_alive() {
    let (server_config, mut client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let mut client_transport = quicapi::TransportConfig::default();
    client_transport.stream_receive_window(quicapi::VarInt::from_u32(64));
    client_config.transport_config(Arc::new(client_transport));

    let bind = "127.0.0.1:0".parse().expect("bind");
    let server_ep = quicapi::Endpoint::server(server_config, bind).expect("server endpoint");
    let addr = server_ep.local_addr().expect("addr");
    let mut client_ep = quicapi::Endpoint::client(bind).expect("client endpoint");
    client_ep.set_default_client_config(client_config);
    let (client_quic, server_quic) = tokio::join!(
        async {
            client_ep
                .connect(addr, "localhost")
                .expect("connect")
                .await
                .expect("client handshake")
        },
        async {
            server_ep
                .accept()
                .await
                .expect("incoming")
                .await
                .expect("server handshake")
        }
    );
    let (client, mut server) = tokio::join!(client_on(client_quic.clone()), server_on(server_quic));

    let (_writer, pending) = client
        .connect(AUTHORITY, &Fields::new())
        .await
        .expect("send small connect");
    let resolver = tokio::time::timeout(TIMEOUT, server.accept())
        .await
        .expect("accept")
        .expect("stream");
    let (_, mut stream) = tokio::time::timeout(TIMEOUT, resolver.resolve())
        .await
        .expect("resolve")
        .expect("resolved");

    let mut fields = Fields::new();
    fields.append(
        "x-pad",
        FieldValue::parse(&vec![b'b'; 4096]).expect("valid"),
    );

    {
        let mut respond_fut = Box::pin(stream.respond_within(Status::OK, fields));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        for _ in 0..20 {
            if respond_fut.as_mut().poll(&mut cx).is_ready() {
                panic!("respond_within unexpectedly finished into a 64-byte window");
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(respond_fut);
    }

    let Err(err) = tokio::time::timeout(TIMEOUT, pending.response())
        .await
        .expect("response settles")
    else {
        panic!("cancelled response must fail");
    };
    assert_matches!(
        err,
        StreamError::RemoteTerminate { code } if code == Code::H3_REQUEST_CANCELLED,
        "expected H3_REQUEST_CANCELLED reset, got {err}"
    );
    assert!(
        client_quic.close_reason().is_none(),
        "connection must stay alive after cancelled respond_within: {:?}",
        client_quic.close_reason()
    );
}

/// `ClientConnection::session_authenticated` becomes true after a 2xx response if and only if both
/// ends advertised `SETTING_VOLTO_SESSION = 1`. A non-2xx response (such as 407) leaves it false.
#[tokio::test]
async fn session_authenticated_requires_both_ends_and_a_2xx_response() {
    use crate::h3::settings::Extensions;

    for (client_session, server_session) in [(true, true), (true, false), (false, true)] {
        let (client_quic, server_quic) = crate::quic::tests::default_loopback_pair().await;
        let (client, server) = tokio::join!(
            ClientConnection::handshake_with(
                client_quic,
                IDLE,
                WINDOW,
                Arc::default(),
                Extensions {
                    fec: false,
                    session: client_session,
                },
            ),
            Connection::handshake_with(
                server_quic,
                IDLE,
                WINDOW,
                Arc::default(),
                Extensions {
                    fec: false,
                    session: server_session,
                },
            ),
        );
        let client = client.expect("client handshake");
        let mut server = server.expect("server handshake");
        client.peer_settings().read().await;
        assert!(
            !client.session_authenticated(),
            "false before any 2xx ({client_session}, {server_session})"
        );

        // A 407 must not flip `session_authenticated`.
        let (_w407, pending_407) = client
            .connect(AUTHORITY, &Fields::new())
            .await
            .expect("send 407 request");
        let resolver = tokio::time::timeout(TIMEOUT, server.accept())
            .await
            .expect("accept")
            .expect("stream");
        let (_, mut stream) = resolver.resolve().await.expect("resolve");
        stream
            .respond_within(Status::PROXY_AUTHENTICATION_REQUIRED, Fields::new())
            .await
            .expect("respond 407");
        stream.finish().expect("finish 407");
        let resp = pending_407.response().await.expect("read 407");
        assert_eq!(resp.status, Status::PROXY_AUTHENTICATION_REQUIRED);
        assert!(
            !client.session_authenticated(),
            "407 must not set session_authenticated"
        );

        // A 200 flips `session_authenticated` iff both ends advertised the setting.
        let (_w200, pending_200) = client
            .connect(AUTHORITY, &Fields::new())
            .await
            .expect("send 200 request");
        let resolver = tokio::time::timeout(TIMEOUT, server.accept())
            .await
            .expect("accept")
            .expect("stream");
        let (_, mut stream) = resolver.resolve().await.expect("resolve");
        stream
            .respond_within(Status::OK, Fields::new())
            .await
            .expect("respond 200");
        let resp = pending_200.response().await.expect("read 200");
        assert_eq!(resp.status, Status::OK);
        assert_eq!(
            client.session_authenticated(),
            client_session && server_session,
            "({client_session}, {server_session})"
        );
    }
}

#[tokio::test]
async fn send_keep_alive_never_blocks_and_resumes_a_one_byte_partial_frame() {
    let preface = frame(
        SETTINGS,
        &crate::h3::settings::settings_payload(Role::Client, Extensions::default()),
    );
    let preface_len = 1 + preface.len();

    let mut transport = quicapi::TransportConfig::default();
    transport.stream_receive_window(quicapi::VarInt::from_u32(
        u32::try_from(preface_len + 1).expect("small preface"),
    ));
    let (client_quic, server_quic) = crate::quic::tests::loopback_pair(transport).await;
    let client = client_on(client_quic).await;

    // Only 1 byte of control-stream credit remains after the client's SETTINGS preface: the first
    // keep-alive writes `0x21` and returns immediately without blocking on flow control, and a
    // second attempt while credit is still 0 returns `false` immediately.
    let first = client.send_keep_alive();
    assert!(
        first,
        "the 1-byte partial write queues an ack-eliciting STREAM frame"
    );
    let blocked = client.send_keep_alive();
    assert!(
        !blocked,
        "0 bytes written when control-stream credit is exhausted"
    );

    // Find the client's control stream (`0x00`) among the three unidirectional streams and drain
    // the preface plus the already-sent `0x21` byte so `MAX_STREAM_DATA` advances.
    let mut control_recv = None;
    for _ in 0..3 {
        let mut recv = tokio::time::timeout(TIMEOUT, server_quic.accept_uni())
            .await
            .expect("uni stream arrives")
            .expect("open");
        let mut kind = [0_u8; 1];
        recv.read_exact(&mut kind).await.expect("read stream type");
        if kind == [0x00] {
            control_recv = Some(recv);
            break;
        }
    }
    let mut control_recv = control_recv.expect("client opened control stream");
    let mut drained = vec![0_u8; preface.len() + 1];
    tokio::time::timeout(TIMEOUT, control_recv.read_exact(&mut drained))
        .await
        .expect("preface + 0x21 arrive")
        .expect("read preface + 0x21");
    assert_eq!(&drained[..preface.len()], &preface[..]);
    assert_eq!(drained[preface.len()], 0x21);

    // Wait for `MAX_STREAM_DATA` to reach the client, then resume the trailing `0x00` byte and
    // send one more full `[0x21, 0x00]` keep-alive frame.
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        if client.send_keep_alive() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "MAX_STREAM_DATA credit never reopened control stream"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        client.send_keep_alive(),
        "full keep-alive succeeds once credit is open"
    );

    let mut tail = [0_u8; 3];
    tokio::time::timeout(TIMEOUT, control_recv.read_exact(&mut tail))
        .await
        .expect("resumed 0x00 + next [0x21, 0x00] arrive")
        .expect("read tail");
    assert_eq!(tail, [0x00, 0x21, 0x00]);
}

/// Exhaustively BFS-verifies both (a) `DatagramSender` cached `max_datagram_size` refresh, shrink,
/// and PMTUD growth transitions against payload + prefix lengths, and (b)
/// `ClientConnection::send_keep_alive`'s non-blocking partial-write resume state machine across
/// `0..=2`-byte partial accepts, `WouldBlock`, and lock contention (RFC 9114 §7.2.8, D169).
#[test]
fn model_check_client_datagram_sender_limit_and_keep_alive_framing() {
    use std::collections::{BTreeSet, VecDeque};

    // Part A: Exhaustive BFS over `DatagramSender` cached limit vs live QUIC `max_datagram_size`.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    struct DgramState {
        prefix_len: usize,
        live_max: usize,
        cached_limit: usize,
        ever_shrunk: bool,
        ever_grew: bool,
    }

    let mut dgram_visited = BTreeSet::new();
    let mut dgram_queue = VecDeque::new();
    for prefix_len in [2usize, 3, 5] {
        for init_max in [0usize, 4, 8, 12] {
            let s = DgramState {
                prefix_len,
                live_max: init_max,
                cached_limit: init_max,
                ever_shrunk: false,
                ever_grew: false,
            };
            if dgram_visited.insert(s) {
                dgram_queue.push_back(s);
            }
        }
    }

    let mut saw_pmtu_shrink_refresh = false;
    let mut saw_pmtu_grow_admit = false;
    let mut saw_zero_disabled_refusal = false;

    while let Some(s) = dgram_queue.pop_front() {
        // Transition 1: Path PMTU shrink or growth when datagrams were negotiated (`live_max > 0`).
        if s.live_max > 0 {
            for next_max in [4usize, 8, 12] {
                if next_max == s.live_max {
                    continue;
                }
                let next = DgramState {
                    live_max: next_max,
                    ever_shrunk: s.ever_shrunk || next_max < s.live_max,
                    ever_grew: s.ever_grew || next_max > s.live_max,
                    ..s
                };
                if dgram_visited.insert(next) {
                    dgram_queue.push_back(next);
                }
            }
        }

        // Transition 2: Send payloads spanning below, equal to, and above `live_max - prefix_len`.
        for payload_len in [0usize, 2, 4, 6, 9] {
            let wire_len = s.prefix_len.saturating_add(payload_len);
            let cached = AtomicUsize::new(s.cached_limit);
            let passed_precheck = check_datagram_limit(&cached, wire_len, || s.live_max);
            let mut emitted_on_wire = false;
            if passed_precheck {
                if wire_len > s.live_max {
                    // Mirrors `SendDatagramError::TooLarge` refresh in `DatagramSender::send`.
                    cached.store(s.live_max, Ordering::Relaxed);
                    saw_pmtu_shrink_refresh = true;
                } else {
                    emitted_on_wire = true;
                }
            } else if s.live_max == 0 {
                saw_zero_disabled_refusal = true;
            }
            let next_cached = cached.load(Ordering::Relaxed);

            // Safety invariant: a payload exceeding live `max_datagram_size` is NEVER emitted on
            // the wire, and `live_max == 0` never admits any payload.
            if emitted_on_wire {
                assert!(s.live_max > 0);
                assert!(wire_len <= s.live_max);
                if wire_len > s.cached_limit {
                    saw_pmtu_grow_admit = true;
                    assert_eq!(next_cached, s.live_max);
                }
            }
            if s.live_max == 0 {
                assert!(!passed_precheck);
                assert!(!emitted_on_wire);
                assert_eq!(next_cached, 0);
            }
            if passed_precheck && wire_len > s.live_max {
                // After a `TooLarge` shrink error, the cache immediately equals `live_max`.
                assert_eq!(next_cached, s.live_max);
            }

            let next = DgramState {
                cached_limit: next_cached,
                ..s
            };
            if dgram_visited.insert(next) {
                dgram_queue.push_back(next);
            }
        }
    }

    assert!(saw_pmtu_shrink_refresh);
    assert!(saw_pmtu_grow_admit);
    assert!(saw_zero_disabled_refusal);

    // Part B: Exhaustive BFS over `ClientConnection::send_keep_alive` partial-write resume.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    struct KeepAliveState {
        pending_zero: bool,
        /// `0` = at frame boundary, `1` = `0x21` emitted and awaiting trailing `0x00`.
        wire_phase: u8,
        credit: u8,
        frames_done: u8,
    }

    const MAX_CREDIT: u8 = 4;
    const MAX_FRAMES: u8 = 3;

    let init_ka = KeepAliveState {
        pending_zero: false,
        wire_phase: 0,
        credit: 0,
        frames_done: 0,
    };
    let mut ka_visited = BTreeSet::new();
    let mut ka_queue = VecDeque::new();
    ka_visited.insert(init_ka);
    ka_queue.push_back(init_ka);

    let mut saw_partial_resume = false;
    let mut saw_split_within_one_call = false;

    while let Some(s) = ka_queue.pop_front() {
        // Core framing invariant: `pending_zero` tracks the exact wire half-frame boundary.
        assert_eq!(s.pending_zero, s.wire_phase == 1);

        // Transition 1: Control-stream flow-control credit refills (`MAX_STREAM_DATA`).
        for add in [1u8, 2] {
            let next_credit = s.credit.saturating_add(add).min(MAX_CREDIT);
            if next_credit != s.credit {
                let next = KeepAliveState {
                    credit: next_credit,
                    ..s
                };
                if ka_visited.insert(next) {
                    ka_queue.push_back(next);
                }
            }
        }

        // Transition 2: `send_keep_alive` tick under `try_lock` contention (no-op).
        // State is unchanged; invariant holds trivially.

        // Transition 3: `send_keep_alive` tick with `try_lock` acquired and per-poll accept cap
        // `step_cap in 0..=2` (`0` = WouldBlock, `1` = 1-byte partial write, `2` = full write),
        // plus optional second-poll WouldBlock after a 1-byte first poll.
        if s.frames_done < MAX_FRAMES {
            for (first_cap, second_cap) in [(0u8, 0u8), (1, 0), (1, 1), (2, 0)] {
                let flag = AtomicBool::new(s.pending_zero);
                let mut rem_credit = s.credit;
                let mut poll_idx = 0u8;
                let mut emitted = [0u8; 2];
                let mut emitted_len = 0usize;

                let wrote = write_keep_alive_step(&flag, |pending| {
                    let cap = if poll_idx == 0 { first_cap } else { second_cap };
                    poll_idx = poll_idx.saturating_add(1);
                    let take = usize::from(cap.min(rem_credit)).min(pending.len());
                    if take > 0 {
                        emitted[emitted_len..emitted_len + take].copy_from_slice(&pending[..take]);
                        emitted_len += take;
                        rem_credit -= u8::try_from(take).expect("<= 2");
                    }
                    take
                });

                assert_eq!(wrote, emitted_len > 0);
                if poll_idx >= 2 && emitted_len == 2 {
                    saw_split_within_one_call = true;
                }

                // Verify every emitted byte against RFC 9114 §7.2.8 `[0x21, 0x00]` framing.
                let mut phase = s.wire_phase;
                let mut frames = s.frames_done;
                for &byte in &emitted[..emitted_len] {
                    if phase == 0 {
                        assert_eq!(byte, 0x21, "frame boundary must start with 0x21");
                        phase = 1;
                    } else {
                        assert_eq!(byte, 0x00, "second byte of keep-alive frame must be 0x00");
                        phase = 0;
                        frames += 1;
                        if s.pending_zero {
                            saw_partial_resume = true;
                        }
                    }
                }
                if emitted_len == 2 && s.wire_phase == 0 {
                    assert_eq!(crate::varint::peek_two(&emitted), Some((GREASE, 0, 2)));
                }

                let next = KeepAliveState {
                    pending_zero: flag.load(Ordering::Relaxed),
                    wire_phase: phase,
                    credit: rem_credit,
                    frames_done: frames,
                };
                assert_eq!(next.pending_zero, next.wire_phase == 1);
                if ka_visited.insert(next) {
                    ka_queue.push_back(next);
                }
            }
        }
    }

    assert!(dgram_visited.len() > 20);
    assert!(ka_visited.len() > 20);
    assert!(saw_partial_resume);
    assert!(saw_split_within_one_call);
}
