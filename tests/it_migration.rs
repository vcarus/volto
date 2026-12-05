//! Client address migration (RFC 9000 §9): the server must carry a connection
//! and its tunnels across a mid-life change of the peer's address — what a
//! phone produces when it hops from cellular onto Wi-Fi. This test fails if
//! the server config disables migration.

mod common;

use common::{
    H3Client, TestServer, echoes, open_tcp_tunnel, open_udp_session, spawn_echo_target,
    spawn_udp_echo_target, udp_round_trip,
};

/// A tunnel open before the move keeps carrying bytes after it, and a new
/// tunnel opens on the moved connection.
#[tokio::test]
async fn a_tcp_tunnel_survives_the_client_changing_address() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    echoes(&mut stream, b"before the move").await;

    client.rebind();

    // The same stream keeps carrying bytes across the address change; a server
    // that resets or drops the connection on migration fails here.
    echoes(&mut stream, b"after the move").await;

    let mut fresh = open_tcp_tunnel(&mut client, &target.to_string()).await;
    echoes(&mut fresh, b"fresh tunnel").await;
}

/// A CONNECT-UDP session open before the move keeps carrying datagrams after
/// it, and a new session opens on the moved connection.
///
/// A session's payloads travel in QUIC datagrams, which are never resent, so a
/// reply the server sent to the old address would be lost rather than
/// delivered late, as a stream's bytes would be. Both ends are quinn, and no
/// interop client exercises migration.
#[tokio::test]
async fn a_udp_session_survives_the_client_changing_address() {
    let server = TestServer::start().await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    let before = udp_round_trip(&client, qsid, b"before the move").await;
    assert_eq!(&before[..], b"before the move");

    client.rebind();

    // The same session keeps carrying datagrams across the address change; a
    // server that ends the session or the connection on migration fails here.
    let after = udp_round_trip(&client, qsid, b"after the move").await;
    assert_eq!(&after[..], b"after the move");

    let (fresh, _fresh_stream) = open_udp_session(&mut client, &server, target).await;
    let echoed = udp_round_trip(&client, fresh, b"fresh session").await;
    assert_eq!(&echoed[..], b"fresh session");
}
