//! The client side of the TLS provider against the real server (D139).
//!
//! A client endpoint runs on `tls::client_config`, pinned to the test server's certificate, and the
//! existing test client runs HTTP/3 over it. So the handshake runs through the server's whole path,
//! the socket gate included, with this crate's TLS on both ends.

mod common;

use common::{H3Client, TestServer, echoes, open_tcp_tunnel, spawn_echo_target};
use volto::quicapi;
use volto::tls::{ClientSettings, client_config};

/// One TCP CONNECT tunnel through a client on the new provider moves bytes both ways.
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

/// Whether every QUIC packet in `datagram` is an Initial packet, read from the long headers alone:
/// the type bits of the first byte, which header protection leaves in clear (RFC 9001 §5.4.1), and
/// the Length field, which is how a sender coalesces packets (RFC 9000 §12.2). `false` for a
/// datagram that holds a Handshake or 1-RTT packet, or that does not parse.
fn only_initial_packets(datagram: &[u8]) -> bool {
    let mut at = 0;
    while at < datagram.len() {
        match initial_packet_end(datagram, at) {
            Some(end) if end <= datagram.len() => at = end,
            _ => return false,
        }
    }
    true
}

/// Where the packet that starts at `at` in `datagram` ends, if it is an Initial packet.
fn initial_packet_end(datagram: &[u8], mut at: usize) -> Option<usize> {
    fn varint(bytes: &[u8], at: &mut usize) -> Option<usize> {
        let first = *bytes.get(*at)?;
        let len = 1usize << (first >> 6);
        let mut value = u64::from(first & 0x3f);
        for byte in bytes.get(*at + 1..*at + len)? {
            value = (value << 8) | u64::from(*byte);
        }
        *at += len;
        usize::try_from(value).ok()
    }
    let first = *datagram.get(at)?;
    // A short header, or a long header of a type other than Initial.
    if first & 0x80 == 0 || first & 0x30 != 0 {
        return None;
    }
    // The first byte and the version, then the two connection IDs, each after its length byte.
    at += 5;
    for _ in 0..2 {
        at += 1 + usize::from(*datagram.get(at)?);
    }
    let token = varint(datagram, &mut at)?;
    at += token;
    let length = varint(datagram, &mut at)?;
    Some(at + length)
}

/// A client that pins an ML-DSA certificate sends a first flight large enough that the server may
/// send its whole first flight before it has validated the client's address, for a self-signed leaf
/// of each ML-DSA level.
///
/// A relay drops every datagram from the client that carries anything but Initial packets, so the
/// server never receives a Handshake packet. The client's endpoint is new and holds no token, and
/// the server sends no Retry, so nothing else validates the address, and the server's budget stays
/// three times the bytes of the client's Initial datagrams (RFC 9000 §8.1). Once the client has
/// sent a Handshake packet it sends no more Initial packets, so the budget cannot grow later. The
/// client completes its handshake when it holds the server's whole flight and not before, so a
/// completed handshake shows that the flight fit. Without the padding the client sends two
/// datagrams, the server stops at 7200 bytes, and the handshake does not complete.
#[tokio::test]
async fn an_ml_dsa_client_gets_the_whole_server_flight_before_the_server_validates_it() {
    use common::{Leg, Relayed, TempDir, udp_relay};
    use std::sync::{Arc, Mutex};

    for (name, algorithm) in [
        ("ML-DSA-87", &rcgen::PKCS_ML_DSA_87),
        ("ML-DSA-65", &rcgen::PKCS_ML_DSA_65),
        ("ML-DSA-44", &rcgen::PKCS_ML_DSA_44),
    ] {
        let dir = TempDir::new("ml-dsa-flight");
        let key = rcgen::KeyPair::generate_for(algorithm).expect("an ML-DSA key");
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("certificate parameters")
            .self_signed(&key)
            .expect("an ML-DSA certificate");
        let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        std::fs::write(&cert_path, cert.pem()).expect("write the certificate");
        std::fs::write(&key_path, key.serialize_pem()).expect("write the key");
        let server = TestServer::start_with(&format!(
            "ml_dsa_cert = \"{}\"\nml_dsa_key = \"{}\"\n",
            cert_path.display(),
            key_path.display()
        ))
        .await;

        // (client datagrams carried, server bytes carried)
        let counts = Arc::new(Mutex::new((0usize, 0usize)));
        let relay = udp_relay(server.addr, {
            let counts = counts.clone();
            move |leg, datagram| {
                let mut counts = counts.lock().expect("the counts");
                match leg {
                    Leg::FromClient if !only_initial_packets(datagram) => return Relayed::Drop,
                    Leg::FromClient => counts.0 += 1,
                    Leg::FromServer => counts.1 += datagram.len(),
                }
                Relayed::Forward
            }
        })
        .await;

        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.der());
        let fingerprint = digest.as_ref().try_into().expect("a SHA-256 is 32 bytes");
        let endpoint = quicapi::Endpoint::client("127.0.0.1:0".parse().expect("an address"))
            .expect("an endpoint");
        let connecting = endpoint
            .connect_with(
                client_config(ClientSettings::ml_dsa(fingerprint)).expect("a client configuration"),
                relay.addr,
                "localhost",
            )
            .expect("start connecting");
        let connection = tokio::time::timeout(common::TIMEOUT, connecting).await;
        let (client_datagrams, server_bytes) = *counts.lock().expect("the counts");
        assert!(
            matches!(connection, Ok(Ok(_))),
            "{name}: the client did not complete with {client_datagrams} Initial datagrams \
             and {server_bytes} bytes from the server: {connection:?}"
        );
        relay.task.abort();
    }
}
