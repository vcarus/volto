//! The client half of the in-tree HTTP/3 layer, against the real server.
//!
//! Each test opens a QUIC connection with the suite's endpoint, runs
//! `ClientConnection::handshake` on it, and sends classic CONNECT requests
//! through `volto::h3api` alone. The server is the same one production runs,
//! so these tests check that the two halves agree on the wire. They do not
//! check the client against an independent server.

mod common;

use std::sync::Arc;

use bytes::BytesMut;
use common::{
    ALLOW_PRIVATE, RFC_ORDER, TIMEOUT, TestServer, auth_section, basic_credentials, closed_address,
    connect_quic, field_value, spawn_echo_target,
};
use volto::h3api::{
    ClientConnection, Code, ConnectResponse, DATA_HEADER_ROOM, Fields, PendingResponse, Reader,
    Status, StreamError, Writer, refused_after_goaway,
};
use volto::quicapi;

/// The send window the client half is told the connection has. The client
/// writes no answers, so the value only has to be a plausible window.
const SEND_WINDOW: u64 = 10_000_000;

/// The client half on a fresh QUIC connection to `server`, with the endpoint
/// it needs to stay alive.
async fn client_for(server: &TestServer) -> (quicapi::Endpoint, ClientConnection) {
    let (endpoint, quic) = connect_quic(server).await;
    let client = ClientConnection::handshake(quic, TIMEOUT, SEND_WINDOW, Arc::default())
        .await
        .expect("the client handshake");
    (endpoint, client)
}

/// A block for [`Writer::send_data_in_place`]: the frame header's room, then
/// `payload`.
fn block(payload: &[u8]) -> BytesMut {
    let mut block = BytesMut::with_capacity(DATA_HEADER_ROOM + payload.len());
    block.resize(DATA_HEADER_ROOM, 0);
    block.extend_from_slice(payload);
    block
}

/// The fields of a request that carries HTTP Basic credentials.
fn credentials(username: &str, password: &str) -> Fields {
    let mut fields = Fields::new();
    fields.append(
        "proxy-authorization",
        field_value(&basic_credentials(username, password)),
    );
    fields
}

/// Sends a CONNECT to `target` and writes `early` on it before the response
/// is read.
async fn connect_with_early_bytes(
    client: &ClientConnection,
    target: &str,
    fields: &Fields,
    early: &[u8],
) -> (Writer, PendingResponse) {
    let (mut writer, pending) = client
        .connect(target, fields)
        .await
        .expect("send the CONNECT");
    writer
        .send_data_in_place(block(early))
        .await
        .expect("write the early bytes");
    (writer, pending)
}

/// Reads the response, bounded by [`TIMEOUT`].
async fn response(pending: PendingResponse) -> Result<ConnectResponse, StreamError> {
    tokio::time::timeout(TIMEOUT, pending.response())
        .await
        .expect("the response must arrive")
}

/// Reads `reader` until `want` bytes have arrived.
async fn read_exactly(reader: &mut Reader, want: usize) -> Vec<u8> {
    let mut got = Vec::new();
    while got.len() < want {
        let piece = tokio::time::timeout(TIMEOUT, reader.recv_data())
            .await
            .expect("the bytes must arrive")
            .expect("the tunnel is well formed")
            .expect("the tunnel does not end before the bytes");
        got.extend_from_slice(&piece);
    }
    got
}

/// A tunnel to an echo target carries the bytes written before the response
/// first, then the bytes written after it, and ends when the client finishes.
#[tokio::test]
async fn a_tunnel_carries_early_bytes_to_an_echo_target() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let (_endpoint, client) = client_for(&server).await;

    let (mut writer, pending) =
        connect_with_early_bytes(&client, &target.to_string(), &Fields::new(), b"early ").await;

    let response = response(pending).await.expect("a well-formed response");
    assert_eq!(response.status, Status::OK);
    let mut tunnel = response.tunnel.expect("a 2xx opens the tunnel");

    writer
        .send_data_in_place(block(b"late"))
        .await
        .expect("write after the response");
    assert_eq!(read_exactly(&mut tunnel, 10).await, b"early late");

    writer.finish().expect("finish the tunnel");
    let end = tokio::time::timeout(TIMEOUT, tunnel.recv_data())
        .await
        .expect("the tunnel must end")
        .expect("a clean end");
    assert_eq!(
        end, None,
        "the echo target closes once the client has finished"
    );
}

/// A wrong password is answered 407 with no tunnel, the bytes written before
/// it are lost, and the same connection carries the next request.
#[tokio::test]
async fn a_wrong_password_is_answered_407_and_the_connection_lives() {
    let server = TestServer::start_with(&format!(
        "{ALLOW_PRIVATE}{}",
        auth_section(&[("user1", "s3cret")])
    ))
    .await;
    let target = spawn_echo_target().await.to_string();
    let (_endpoint, client) = client_for(&server).await;

    let (mut writer, pending) =
        connect_with_early_bytes(&client, &target, &credentials("user1", "wrong"), b"lost").await;
    let refused = response(pending).await.expect("a well-formed response");
    assert_eq!(refused.status, Status::PROXY_AUTHENTICATION_REQUIRED);
    assert!(refused.tunnel.is_none(), "a 407 opens no tunnel");
    assert!(
        refused.fields.get("proxy-authenticate").is_some(),
        "a 407 carries its challenge"
    );

    // The sending side is the caller's to end.
    writer.reset(Code::H3_REQUEST_CANCELLED);

    let (_writer, pending) =
        connect_with_early_bytes(&client, &target, &credentials("user1", "s3cret"), b"kept").await;
    let accepted = response(pending).await.expect("a well-formed response");
    assert_eq!(accepted.status, Status::OK);
    let mut tunnel = accepted.tunnel.expect("a 2xx opens the tunnel");
    assert_eq!(
        read_exactly(&mut tunnel, 4).await,
        b"kept",
        "only the second request's bytes reach the target"
    );
}

/// In RFC 9114 §4.4's order, a target that refuses the connection is answered
/// 502 with a `Proxy-Status` that names the refusal, and no tunnel.
#[tokio::test]
async fn a_target_that_refuses_is_answered_502() {
    let server = TestServer::start_with(&format!("[limits]\n{RFC_ORDER}{ALLOW_PRIVATE}")).await;
    let target = closed_address().await;
    let (_endpoint, client) = client_for(&server).await;

    let (_writer, pending) =
        connect_with_early_bytes(&client, &target.to_string(), &Fields::new(), b"lost").await;
    let response = response(pending).await.expect("a well-formed response");
    assert_eq!(response.status, Status::BAD_GATEWAY);
    assert!(response.tunnel.is_none(), "a 502 opens no tunnel");
    let proxy_status = response
        .fields
        .get("proxy-status")
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .expect("a 502 for a refused connect carries Proxy-Status");
    assert!(
        proxy_status.contains("error=connection_refused"),
        "got {proxy_status}"
    );
}

/// With the server's default order the 200 goes out before the target is
/// dialled, so a refusal arrives as a reset with H3_CONNECT_ERROR: in place
/// of the response, or on the tunnel after the 200.
#[tokio::test]
async fn a_target_that_refuses_after_the_200_resets_the_tunnel() {
    let server = TestServer::start().await;
    let target = closed_address().await;
    let (_endpoint, client) = client_for(&server).await;

    let (_writer, pending) =
        connect_with_early_bytes(&client, &target.to_string(), &Fields::new(), b"lost").await;
    let ended = match response(pending).await {
        Ok(response) => {
            assert_eq!(response.status, Status::OK, "only a 200 may come first");
            let mut tunnel = response.tunnel.expect("a 2xx opens the tunnel");
            tokio::time::timeout(TIMEOUT, tunnel.recv_data())
                .await
                .expect("the tunnel must end")
                .expect_err("the tunnel is reset, not finished")
        }
        Err(error) => error,
    };
    assert!(
        matches!(ended, StreamError::RemoteTerminate { code } if code == Code::H3_CONNECT_ERROR),
        "got {ended}"
    );
}

/// The server's graceful shutdown reaches the client's watcher as a GOAWAY.
/// The client sends no new request after it, and the tunnel already open
/// keeps carrying bytes while the server drains.
///
/// The tunnel is opened first for a reason on the server's side. A connection
/// with no tunnel is closed as soon as its GOAWAY is written, and that close
/// can arrive before the GOAWAY does. An open tunnel makes the server drain
/// the connection instead.
#[tokio::test]
async fn the_servers_shutdown_reaches_the_client_as_goaway() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let (_endpoint, client) = client_for(&server).await;
    let mut goaway = client.goaway();
    assert_eq!(*goaway.borrow(), None, "no GOAWAY before the shutdown");

    let (mut writer, pending) =
        connect_with_early_bytes(&client, &target.to_string(), &Fields::new(), b"before").await;
    let response = response(pending).await.expect("a well-formed response");
    let mut tunnel = response.tunnel.expect("a 2xx opens the tunnel");
    assert_eq!(read_exactly(&mut tunnel, 6).await, b"before");

    server.shutdown();

    let identifier = tokio::time::timeout(TIMEOUT, goaway.wait_for(Option::is_some))
        .await
        .expect("the GOAWAY must arrive")
        .expect("the connection is up when it arrives")
        .expect("an identifier");
    assert_eq!(
        identifier, 4,
        "the first request the server will not serve, after the tunnel on stream 0"
    );

    let refused = client
        .connect(&target.to_string(), &Fields::new())
        .await
        .err()
        .expect("no request may be sent after the server's GOAWAY");
    assert!(refused_after_goaway(&refused), "{refused}");

    writer
        .send_data_in_place(block(b"after"))
        .await
        .expect("the open tunnel still takes bytes");
    assert_eq!(read_exactly(&mut tunnel, 5).await, b"after");
}
