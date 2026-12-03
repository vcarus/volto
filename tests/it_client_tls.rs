//! The client side of the TLS provider against the real server (D139).
//!
//! A client endpoint runs on `tls::client_config`, pinned to the test
//! server's certificate, and the existing test client runs HTTP/3 over it. So
//! the handshake runs through the server's whole path, the socket gate
//! included, with this crate's TLS on both ends.

mod common;

use common::{H3Client, TestServer, echoes, open_tcp_tunnel, spawn_echo_target};
use volto::quicapi;
use volto::tls::{ClientSettings, client_config};

/// One TCP CONNECT tunnel through a client on the new provider moves bytes
/// both ways.
#[tokio::test]
async fn a_client_on_the_provider_runs_a_tcp_tunnel() {
    let server = TestServer::start().await;
    let target = spawn_echo_target().await;

    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, server.ca.as_ref());
    let fingerprint = digest.as_ref().try_into().expect("a SHA-256 is 32 bytes");
    let mut endpoint =
        quicapi::Endpoint::client("127.0.0.1:0".parse().expect("an address")).expect("an endpoint");
    endpoint.set_default_client_config(
        client_config(ClientSettings::new(fingerprint)).expect("a client configuration"),
    );

    let mut client = H3Client::connect_on(endpoint, &server).await;
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    echoes(&mut stream, b"through the provider's own client").await;
}
