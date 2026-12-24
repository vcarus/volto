//! The client side of the TLS provider against the real server (D139).
//!
//! A client endpoint runs on `tls::client_config`, pinned to the test server's certificate, and the
//! existing test client runs HTTP/3 over it. So the handshake runs through the server's whole path,
//! the socket gate included, with this crate's TLS on both ends.

mod common;

use common::{H3Client, TestServer, echoes, open_tcp_tunnel, spawn_echo_target};
use volto::quicapi;
use volto::tls::{ClientSettings, MlDsaAlgorithm, MlDsaIdentity, client_config};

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
        let (value, len) = volto::varint::peek_varint(bytes.get(*at..)?)?;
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

/// A client pinned to `MlDsaAlgorithm::MlDsa44` sends exactly three Initial datagrams (down from
/// four) and still completes the handshake before address validation against a server holding an
/// ML-DSA-44 leaf with a 64-character DNS name, while refusing a server holding an ML-DSA-87 leaf.
#[tokio::test]
async fn an_ml_dsa_44_client_sends_three_initial_datagrams_and_refuses_ml_dsa_87() {
    use common::{Leg, Relayed, TempDir, udp_relay};
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    use std::sync::{Arc, Mutex};

    let long_name = format!("{}.example", "a".repeat(56));
    assert_eq!(long_name.len(), 64);

    let dir44 = TempDir::new("ml-dsa-44-flight");
    let id44 = MlDsaIdentity::generate_with(MlDsaAlgorithm::MlDsa44, &long_name, 30)
        .expect("an ML-DSA-44 identity");
    let (cert44, key44) = (dir44.path().join("cert.pem"), dir44.path().join("key.pem"));
    volto::tls::write_new_ml_dsa_files(&cert44, &key44, &id44).expect("write pair");
    let der44 = CertificateDer::from_pem_file(&cert44).expect("parse cert");
    let fp44: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der44)
        .as_ref()
        .try_into()
        .expect("32 bytes");

    let server44 = TestServer::start_with(&format!(
        "ml_dsa_cert = \"{}\"\nml_dsa_key = \"{}\"\n",
        cert44.display(),
        key44.display()
    ))
    .await;

    let counts = Arc::new(Mutex::new((0usize, 0usize)));
    let relay = udp_relay(server44.addr, {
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

    let endpoint =
        quicapi::Endpoint::client("127.0.0.1:0".parse().expect("an address")).expect("an endpoint");
    let connecting = endpoint
        .connect_with(
            client_config(ClientSettings::ml_dsa_with(MlDsaAlgorithm::MlDsa44, fp44))
                .expect("a client configuration"),
            relay.addr,
            &long_name,
        )
        .expect("start connecting");
    let connection = tokio::time::timeout(common::TIMEOUT, connecting).await;
    let (client_datagrams, server_bytes) = *counts.lock().expect("the counts");
    assert!(
        matches!(connection, Ok(Ok(_))),
        "ML-DSA-44 with 64-char name did not complete with {client_datagrams} Initial datagrams \
         and {server_bytes} bytes from the server: {connection:?}"
    );
    assert_eq!(
        client_datagrams, 3,
        "ML-DSA-44 must pad to exactly 3 Initial datagrams (server sent {server_bytes} bytes)"
    );
    relay.task.abort();

    // Against an ML-DSA-87 server, an ML-DSA-44 pinned client refuses the handshake in negotiation.
    let dir87 = TempDir::new("ml-dsa-87-mismatch");
    let id87 = MlDsaIdentity::generate_with(MlDsaAlgorithm::MlDsa87, &long_name, 30)
        .expect("an ML-DSA-87 identity");
    let (cert87, key87) = (dir87.path().join("cert.pem"), dir87.path().join("key.pem"));
    volto::tls::write_new_ml_dsa_files(&cert87, &key87, &id87).expect("write pair");
    let der87 = CertificateDer::from_pem_file(&cert87).expect("parse cert");
    let fp87: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der87)
        .as_ref()
        .try_into()
        .expect("32 bytes");

    let server87 = TestServer::start_with(&format!(
        "ml_dsa_cert = \"{}\"\nml_dsa_key = \"{}\"\n",
        cert87.display(),
        key87.display()
    ))
    .await;

    let endpoint =
        quicapi::Endpoint::client("127.0.0.1:0".parse().expect("an address")).expect("an endpoint");
    let connecting = endpoint
        .connect_with(
            client_config(ClientSettings::ml_dsa_with(MlDsaAlgorithm::MlDsa44, fp87))
                .expect("a client configuration"),
            server87.addr,
            &long_name,
        )
        .expect("start connecting");
    let result = tokio::time::timeout(common::TIMEOUT, connecting)
        .await
        .expect("handshake ended in time");
    let err = result
        .expect_err("ML-DSA-44 client must refuse an ML-DSA-87 server")
        .to_string();
    assert!(
        err.contains("NO_COMMON_SIGNATURE_ALGORITHMS") || err.contains("error 40"),
        "expected handshake_failure / NO_COMMON_SIGNATURE_ALGORITHMS, got: {err}"
    );
}
