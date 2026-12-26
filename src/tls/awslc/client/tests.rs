//! The client side on real loopback connections, and in memory for the ClientHello and tickets.
//!
//! Most servers here run quinn's rustls provider, so the two ends of a handshake run different TLS
//! code (D139). The ECH rows run this crate's own server, because rustls has no server-side ECH.
//! So do the ticket rows, which need a server made to issue tickets.

use std::cell::RefCell;
use std::ffi::c_int;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_sys as sys;
use rustls::crypto::aws_lc_rs::{self as provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

use super::super::server::{Builder, Chain};
use super::super::tests::{
    EXT_EARLY_DATA, EXT_PRE_SHARED_KEY, Issued, NEW_SESSION_TICKET, hex, holding, issued,
};
use super::super::{
    EchKey, EchKeySet, HandshakeData, MlDsaAlgorithm, MlDsaIdentity, OP_NO_TICKET, ProbeSession,
    ServerConfig, Version, probe_server_config,
};
use super::{ALPN, ClientConfig, ClientSettings, Origin, Session, Shared, client_config, start};
use crate::quicapi;
use crate::quicapi::crypto::Session as _;
use crate::tls::Pair;

/// The ceiling on any one exchange in these tests. Loopback handshakes take milliseconds; this only
/// fails a test that hangs.
const TIMEOUT: Duration = Duration::from_secs(10);

/// A certificate for `localhost` and its key, as DER.
struct Identity {
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn identity() -> Identity {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate a certificate");
    Identity {
        cert: issued.cert.der().to_vec(),
        key: issued.signing_key.serialize_der(),
    }
}

/// The SHA-256 of `der`, as the client is configured with it.
fn fingerprint(der: &[u8]) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    digest.as_ref().try_into().expect("32 bytes")
}

/// A quinn server on rustls for `id`, offering ALPN `h3` and the key exchange groups `groups`.
fn rustls_server(
    id: &Identity,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> quicapi::ServerConfig {
    let provider = Arc::new(CryptoProvider {
        kx_groups: groups,
        ..provider::default_provider()
    });
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(id.key.clone().into());
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert.clone().into()], key)
        .expect("certificate and key");
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    quicapi::ServerConfig::with_crypto(Arc::new(
        quicapi::crypto::QuicServerConfig::try_from(crypto).expect("quic tls"),
    ))
}

/// The default rustls server, which lists X25519MLKEM768 among its groups.
fn default_rustls_server(id: &Identity) -> quicapi::ServerConfig {
    rustls_server(id, provider::default_provider().kx_groups)
}

/// This crate's server for `id`, with the ECH keys `ech` and the second ECH line on or off.
fn our_server(
    id: &Identity,
    ech: Option<&Arc<EchKey>>,
    refuse_unaccepted_ech: bool,
) -> quicapi::ServerConfig {
    let ech = ech.map(|key| Arc::new(EchKeySet::new(key.clone())));
    let config: ServerConfig = Builder {
        refuse_unaccepted_ech,
        ..Builder::new(
            vec![Chain::from_der(Pair::Classical, &[&id.cert], &id.key)],
            ech,
        )
    }
    .build()
    .expect("build the server");
    quicapi::ServerConfig::with_crypto(Arc::new(config))
}

fn ech_key(config_id: u8) -> Arc<EchKey> {
    Arc::new(EchKey::generate("public.example", config_id, 32).expect("an ECH key"))
}

/// A client configuration pinned to `id`'s certificate, with `ech` as its ECHConfigList.
fn client(id: &Identity, ech: Option<Vec<u8>>) -> quicapi::ClientConfig {
    client_config(ClientSettings {
        ech_config_list: ech,
        ..ClientSettings::new(fingerprint(&id.cert))
    })
    .expect("a client configuration")
}

/// What one handshake gave each end.
struct Ends {
    client: Result<quicapi::Connection, quicapi::ConnectionError>,
    server: Option<quicapi::Connection>,
    /// The server's error, when its handshake failed.
    server_error: Option<quicapi::ConnectionError>,
    /// Kept so the connections stay open while a test uses them.
    _endpoints: (quicapi::Endpoint, quicapi::Endpoint),
}

/// Runs one handshake from `client` to a fresh endpoint on `server`. With `retry`, the server
/// answers a first Initial whose address it has not validated with a Retry.
async fn handshake(
    server: quicapi::ServerConfig,
    client: quicapi::ClientConfig,
    retry: bool,
) -> Ends {
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("bind address");
    let server = quicapi::Endpoint::server(server, bind).expect("server endpoint");
    let addr = server.local_addr().expect("server address");
    let accepting = {
        let server = server.clone();
        tokio::spawn(async move {
            loop {
                let incoming = server.accept().await?;
                if retry && !incoming.remote_address_validated() {
                    incoming.retry().expect("a first Initial may be retried");
                    continue;
                }
                return Some(incoming.await);
            }
        })
    };
    let endpoint = quicapi::Endpoint::client(bind).expect("client endpoint");
    let client = tokio::time::timeout(
        TIMEOUT,
        endpoint
            .connect_with(client, addr, "localhost")
            .expect("start connecting"),
    )
    .await
    .expect("the client's handshake ended in time");
    // A server whose handshake failed has nothing more to accept, so the accept loop is not awaited
    // past the ceiling.
    let server_side = tokio::time::timeout(Duration::from_secs(2), accepting)
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    let (server_side, server_error) = match server_side {
        Some(Ok(connection)) => (Some(connection), None),
        Some(Err(error)) => (None, Some(error)),
        None => (None, None),
    };
    Ends {
        client,
        server: server_side,
        server_error,
        _endpoints: (server, endpoint),
    }
}

/// What a connection's handshake data says.
fn data_of(connection: &quicapi::Connection) -> HandshakeData {
    *connection
        .handshake_data()
        .expect("handshake data")
        .downcast::<HandshakeData>()
        .expect("the provider's type")
}

/// The client error's text, which is what a user of the client reads.
fn refusal(ends: &Ends) -> String {
    match &ends.client {
        Ok(_) => panic!("the handshake completed"),
        Err(error) => error.to_string(),
    }
}

/// Opens a stream from the client and sends `ask`; the server reads it and answers `answer`. Each
/// end checks what it got.
async fn round_trip(
    client: &quicapi::Connection,
    server: &quicapi::Connection,
    ask: &[u8],
    answer: &[u8],
) {
    let (mut send, mut recv) = client.open_bi().await.expect("open a stream");
    send.write_all(ask).await.expect("the client writes");
    send.finish().expect("the client finishes");
    let (mut server_send, mut server_recv) = tokio::time::timeout(TIMEOUT, server.accept_bi())
        .await
        .expect("the server accepted in time")
        .expect("the server accepts the stream");
    let got = server_recv
        .read_to_end(1024)
        .await
        .expect("the server reads");
    assert_eq!(got, ask);
    server_send
        .write_all(answer)
        .await
        .expect("the server writes");
    server_send.finish().expect("the server finishes");
    let got = tokio::time::timeout(TIMEOUT, recv.read_to_end(1024))
        .await
        .expect("the answer arrived in time")
        .expect("the client reads");
    assert_eq!(got, answer);
}

/// The client completes against a rustls server: `h3` is negotiated, the handshake data says so,
/// and a stream carries bytes both ways.
#[tokio::test]
async fn the_client_completes_a_handshake_with_a_rustls_server() {
    let id = identity();
    let ends = handshake(default_rustls_server(&id), client(&id, None), false).await;
    let connection = ends.client.as_ref().expect("the client completes");
    let server = ends.server.as_ref().expect("the server completes");
    let data = data_of(connection);
    assert_eq!(data.protocol.as_deref(), Some(&b"h3"[..]));
    assert_eq!(data.server_name.as_deref(), Some("localhost"));
    assert!(!data.ech_accepted);
    // The client offers post-quantum groups only, and rustls takes the first.
    assert_eq!(data.group, Some("X25519MLKEM768"));
    round_trip(connection, server, b"ping", b"pong").await;
}

/// A certificate whose fingerprint is not the pinned one fails the handshake with
/// `bad_certificate(42)`, and the failure says it was not the pinned one.
#[tokio::test]
async fn a_certificate_that_is_not_the_pinned_one_is_refused() {
    let id = identity();
    let other = identity();
    let ends = handshake(default_rustls_server(&id), client(&other, None), false).await;
    let text = refusal(&ends);
    assert!(text.contains("not the pinned one"), "{text}");
    assert!(text.contains("error 42"), "bad_certificate: {text}");
    assert!(ends.server.is_none());
}

/// With an ECHConfigList of this crate's server, ECH is accepted on both ends.
#[tokio::test]
async fn ech_is_accepted_on_both_ends_against_our_server() {
    let id = identity();
    let key = ech_key(1);
    let ends = handshake(
        our_server(&id, Some(&key), true),
        client(&id, Some(key.config_list())),
        false,
    )
    .await;
    let connection = ends.client.as_ref().expect("the client completes");
    let server = ends.server.as_ref().expect("the server completes");
    assert!(data_of(connection).ech_accepted, "the client's view");
    let seen = data_of(server);
    assert!(seen.ech_accepted, "the server's view");
    assert_eq!(
        seen.server_name.as_deref(),
        Some("localhost"),
        "the inner name"
    );
    round_trip(connection, server, b"inner", b"accepted").await;
}

/// With the list of another key, the handshake fails. Our server with its second ECH line on
/// refuses before it answers; with the line off it answers on the outer ClientHello with retry
/// configurations, and the client fails and says they were offered.
#[tokio::test]
async fn ech_under_another_key_fails() {
    let id = identity();
    let key = ech_key(1);
    let other = ech_key(2);

    let ends = handshake(
        our_server(&id, Some(&key), true),
        client(&id, Some(other.config_list())),
        false,
    )
    .await;
    let text = refusal(&ends);
    assert!(ends.server.is_none(), "{text}");

    let ends = handshake(
        our_server(&id, Some(&key), false),
        client(&id, Some(other.config_list())),
        false,
    )
    .await;
    let text = refusal(&ends);
    assert!(text.contains("did not accept ECH"), "{text}");
    assert!(text.contains("offered retry configurations"), "{text}");
    assert!(text.contains("error 121"), "ech_required: {text}");
}

/// rustls has no server-side ECH, so it ignores the extension. The client fails rather than going
/// on without ECH, and says no retry configurations were offered.
#[tokio::test]
async fn a_client_with_ech_fails_against_a_server_without_ech() {
    let id = identity();
    let key = ech_key(1);
    let ends = handshake(
        default_rustls_server(&id),
        client(&id, Some(key.config_list())),
        false,
    )
    .await;
    let text = refusal(&ends);
    assert!(text.contains("did not accept ECH"), "{text}");
    assert!(text.contains("no retry configurations"), "{text}");
}

/// This crate's server with a P-384 chain and an ML-DSA-87 chain, each with its own CA, and the two
/// chains.
fn both_chains() -> (quicapi::ServerConfig, Issued, Issued) {
    let classical = issued(&rcgen::PKCS_ECDSA_P384_SHA384);
    let ml_dsa = issued(&rcgen::PKCS_ML_DSA_87);
    let server = holding(&classical, Some(&ml_dsa));
    (
        quicapi::ServerConfig::with_crypto(server),
        classical,
        ml_dsa,
    )
}

/// A client that pins the ML-DSA certificate whose DER is `leaf` and asks for it.
fn ml_dsa_client(leaf: &[u8]) -> quicapi::ClientConfig {
    client_config(ClientSettings::ml_dsa(fingerprint(leaf))).expect("a client configuration")
}

/// Against a server with both chains, an ML-DSA client gets the ML-DSA leaf it pinned, signed with
/// ML-DSA-87, and a classical client gets the P-384 leaf, signed with ECDSA (D146).
#[tokio::test]
async fn an_ml_dsa_client_gets_the_ml_dsa_chain_and_a_classical_one_does_not() {
    let (server, classical, ml_dsa) = both_chains();
    let ends = handshake(server.clone(), ml_dsa_client(&ml_dsa.0[0]), false).await;
    let connection = ends.client.as_ref().expect("the ML-DSA client completes");
    assert_eq!(data_of(connection).signature, Some("mldsa87"));
    let server_side = ends.server.as_ref().expect("the server completes");
    round_trip(connection, server_side, b"ml", b"dsa").await;

    let pinned = client_config(ClientSettings::new(fingerprint(&classical.0[0])));
    let ends = handshake(server, pinned.expect("a client configuration"), false).await;
    let connection = ends
        .client
        .as_ref()
        .expect("the classical client completes");
    assert_eq!(
        data_of(connection).signature,
        Some("ecdsa_secp384r1_sha384")
    );
}

/// A server with no ML-DSA chain cannot complete with an ML-DSA client, which does not fall back,
/// and each end names the cause: the server has no signature algorithm in common with the client.
#[tokio::test]
async fn an_ml_dsa_client_and_a_server_without_ml_dsa_both_fail() {
    let classical = issued(&rcgen::PKCS_ECDSA_P384_SHA384);
    let server = quicapi::ServerConfig::with_crypto(holding(&classical, None));
    let ends = handshake(server, ml_dsa_client(&classical.0[0]), false).await;
    let text = refusal(&ends);
    assert!(text.contains("error 40"), "handshake_failure: {text}");
    let server_text = ends
        .server_error
        .as_ref()
        .map(ToString::to_string)
        .expect("the server's handshake fails");
    for text in [&text, &server_text] {
        assert!(text.contains("NO_COMMON_SIGNATURE_ALGORITHMS"), "{text}");
    }
}

/// The pair `volto ml-dsa-keygen` writes is one the server loads from its files and serves to an
/// ML-DSA client pinned to the fingerprint the command prints.
#[tokio::test]
async fn the_written_ml_dsa_pair_serves_a_client_pinned_to_the_printed_fingerprint() {
    let identity = MlDsaIdentity::generate("volto.internal", 30).expect("a certificate");
    let dir = crate::tls::tests::scratch();
    let (cert, key) = (dir.join("ml-dsa-cert.pem"), dir.join("ml-dsa-key.pem"));
    crate::tls::write_new_ml_dsa_files(&cert, &key, &identity).expect("both files written");
    let certs = crate::tls::load_certs(Pair::MlDsa, &cert).expect("the certificate file");
    let ml_dsa = (
        certs.iter().map(|cert| cert.to_vec()).collect(),
        crate::tls::load_key(Pair::MlDsa, &key)
            .expect("the key file")
            .to_vec(),
    );
    std::fs::remove_dir_all(&dir).expect("clean up");

    let classical = issued(&rcgen::PKCS_ECDSA_P384_SHA384);
    let server = quicapi::ServerConfig::with_crypto(holding(&classical, Some(&ml_dsa)));
    let pin = hex(&identity.fingerprint().replace(':', ""));
    let client = client_config(ClientSettings::ml_dsa(pin.try_into().expect("32 bytes")));
    let ends = handshake(server, client.expect("a client configuration"), false).await;
    let connection = ends.client.as_ref().expect("the ML-DSA client completes");
    assert_eq!(data_of(connection).signature, Some("mldsa87"));
}

/// An ML-DSA client pinned to another ML-DSA certificate refuses the server's, as a classical
/// client does.
#[tokio::test]
async fn an_ml_dsa_certificate_that_is_not_the_pinned_one_is_refused() {
    let (server, _, _) = both_chains();
    let (other, _) = issued(&rcgen::PKCS_ML_DSA_87);
    let ends = handshake(server, ml_dsa_client(&other[0]), false).await;
    let text = refusal(&ends);
    assert!(text.contains("not the pinned one"), "{text}");
    assert!(text.contains("error 42"), "bad_certificate: {text}");
    assert!(ends.server.is_none());
}

/// A server that answers the first Initial with a Retry: the client checks the Retry's tag and
/// completes.
#[tokio::test]
async fn the_client_completes_after_a_retry() {
    let id = identity();
    let ends = handshake(default_rustls_server(&id), client(&id, None), true).await;
    let connection = ends.client.as_ref().expect("the client completes");
    let server = ends.server.as_ref().expect("the server completes");
    round_trip(connection, server, b"after", b"retry").await;
}

/// RFC 9001 Appendix A.4, the Retry packet, whose last 16 bytes are the tag, sent in answer to an
/// Initial to `8394c8f03e515708`. It is accepted as it is and refused with any one of its bits
/// changed.
#[test]
fn is_valid_retry_accepts_appendix_a4_and_refuses_any_bit_changed() {
    let id = identity();
    let config = ClientConfig::new(ClientSettings::new(fingerprint(&id.cert))).expect("a config");
    let session = super::Session::client(config, Version::V1, None, &super::CHECK_PARAMS)
        .expect("a client session");
    let odcid = quicapi::ConnectionId::new(&hex("8394c8f03e515708"));
    let retry = hex("ff000000010008f067a5502a4262b574 6f6b656e04a265ba2eff4d829058fb3f 0f2496ba");
    // The header up to the Source Connection ID: first byte, version, the two connection IDs with
    // their lengths. The token and the tag follow it.
    let header_len = 1 + 4 + 1 + 1 + 8;
    let (header, payload) = retry.split_at(header_len);
    assert!(session.is_valid_retry(&odcid, header, payload));

    for bit in 0..retry.len() * 8 {
        let mut changed = retry.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        let (header, payload) = changed.split_at(header_len);
        assert!(
            !session.is_valid_retry(&odcid, header, payload),
            "bit {bit} changed and the tag still matches"
        );
    }
    // A payload too short to hold a tag is refused, not read past.
    assert!(!session.is_valid_retry(&odcid, header, &payload[..15]));
}

/// A server that offers only X25519, a classical group, cannot complete with this client, which
/// offers post-quantum groups only.
#[tokio::test]
async fn a_server_with_only_a_classical_group_cannot_complete() {
    let id = identity();
    let ends = handshake(
        rustls_server(&id, vec![kx_group::X25519]),
        client(&id, None),
        false,
    )
    .await;
    let text = refusal(&ends);
    assert!(ends.server.is_none(), "{text}");
}

/// A key update after the handshake: both ends move to the next 1-RTT keys and a stream still
/// carries bytes both ways, three generations in a row, started by the client and then by the
/// server.
#[tokio::test]
async fn a_key_update_carries_data_both_ways() {
    let id = identity();
    let ends = handshake(default_rustls_server(&id), client(&id, None), false).await;
    let connection = ends.client.as_ref().expect("the client completes");
    let server = ends.server.as_ref().expect("the server completes");
    round_trip(connection, server, b"before", b"update").await;
    for generation in 0..3u8 {
        connection.force_key_update();
        round_trip(connection, server, &[b'c', generation], &[b's', generation]).await;
        server.force_key_update();
        round_trip(connection, server, &[b'C', generation], &[b'S', generation]).await;
    }
    assert!(
        connection.close_reason().is_none(),
        "{:?}",
        connection.close_reason()
    );
}

/// A configuration that cannot work is refused when it is built: an ECHConfigList libssl cannot
/// read, and one with no ECHConfig this client can use.
#[test]
fn a_configuration_that_cannot_work_is_refused_when_built() {
    let pin = [0u8; 32];
    let refused = |settings: ClientSettings| match client_config(settings) {
        Ok(_) => panic!("built"),
        Err(error) => format!("{error:#}"),
    };
    let text = refused(ClientSettings {
        ech_config_list: Some(vec![0x00, 0x03, 0xfe, 0x0d, 0x00]),
        ..ClientSettings::new(pin)
    });
    assert!(text.contains("SSL_set1_ech_config_list"), "{text}");

    // One ECHConfig of a version this client does not speak: libssl reads the list and skips the
    // config, so it would send no ECH.
    let mut list = ech_key(1).config_list();
    // The version follows the list's two length bytes.
    list[2..4].copy_from_slice(&0xfe0cu16.to_be_bytes());
    let text = refused(ClientSettings {
        ech_config_list: Some(list),
        ..ClientSettings::new(pin)
    });
    assert!(text.contains("would not offer ECH"), "{text}");
}

/// An IP address is not sent as SNI; a name that is not a DNS name is refused before any packet is
/// sent.
#[test]
fn the_server_name_becomes_sni_only_when_it_is_a_dns_name() {
    assert_eq!(super::sni("127.0.0.1").ok(), Some(None));
    assert_eq!(super::sni("::1").ok(), Some(None));
    assert_eq!(
        super::sni("localhost").ok().flatten().as_deref(),
        Some(c"localhost")
    );
    assert!(matches!(
        super::sni("bad name"),
        Err(quicapi::ConnectError::InvalidServerName(_))
    ));
}

/// Transport parameters quinn-proto reads: max_idle_timeout 0, initial_max_data 100 and
/// active_connection_id_limit 2.
const PARAMS: [u8; 10] = [0x01, 0x01, 0x00, 0x04, 0x02, 0x40, 0x64, 0x0e, 0x01, 0x02];

/// The `quic_transport_parameters` extension type (RFC 9001 §8.2).
const EXT_TRANSPORT_PARAMETERS: u16 = 0x39;

/// The ClientHello a client on `settings` writes for `server_name` with [`PARAMS`], and the data of
/// its transport parameters extension.
fn first_hello(settings: ClientSettings, server_name: &str) -> (Vec<u8>, Vec<u8>) {
    let mut client = ProbeSession::client(settings, server_name, &PARAMS).expect("a session");
    let mut out = client.write();
    assert_eq!(out.len(), 1, "one ClientHello at the Initial level");
    let (level, hello) = out.remove(0);
    assert_eq!(level, 0);
    let body = crate::hello::client_hello_body(&hello).expect("a whole ClientHello");
    let parameters = crate::hello::extensions(body)
        .expect("an extension block")
        .into_iter()
        .find(|(kind, _)| *kind == EXT_TRANSPORT_PARAMETERS)
        .map(|(_, range)| body[range].to_vec())
        .expect("transport parameters");
    (hello, parameters)
}

/// A client with the classical pin sends the transport parameters quinn wrote, byte for byte, with
/// ECH and without.
#[test]
fn a_classical_client_sends_the_transport_parameters_as_written() {
    for ech in [None, Some(ech_key(4).config_list())] {
        let settings = ClientSettings {
            ech_config_list: ech,
            ..ClientSettings::new([7; 32])
        };
        let (_, parameters) = first_hello(settings, "localhost");
        assert_eq!(parameters, PARAMS);
    }
}

/// A client with an ML-DSA pin restricted to one algorithm completes against a server holding that
/// level and fails negotiation against a server holding another ML-DSA level.
#[tokio::test]
async fn an_ml_dsa_client_pinned_to_one_algorithm_matches_only_that_level() {
    let classical = issued(&rcgen::PKCS_ECDSA_P384_SHA384);
    for (alg, rcgen_alg, expected_sig) in [
        (MlDsaAlgorithm::MlDsa44, &rcgen::PKCS_ML_DSA_44, "mldsa44"),
        (MlDsaAlgorithm::MlDsa65, &rcgen::PKCS_ML_DSA_65, "mldsa65"),
    ] {
        let ml_dsa = issued(rcgen_alg);
        let server = quicapi::ServerConfig::with_crypto(holding(&classical, Some(&ml_dsa)));
        let cfg = client_config(ClientSettings::ml_dsa_with(alg, fingerprint(&ml_dsa.0[0])))
            .expect("a client configuration");
        let ends = handshake(server, cfg, false).await;
        let connection = ends.client.as_ref().expect("matching level completes");
        assert_eq!(data_of(connection).signature, Some(expected_sig));
    }

    let ml_dsa_87 = issued(&rcgen::PKCS_ML_DSA_87);
    let server = quicapi::ServerConfig::with_crypto(holding(&classical, Some(&ml_dsa_87)));
    let mismatch = client_config(ClientSettings::ml_dsa_with(
        MlDsaAlgorithm::MlDsa44,
        fingerprint(&ml_dsa_87.0[0]),
    ))
    .expect("a client configuration");
    let ends = handshake(server, mismatch, false).await;
    let text = refusal(&ends);
    assert!(text.contains("error 40"), "handshake_failure: {text}");
    assert!(text.contains("NO_COMMON_SIGNATURE_ALGORITHMS"), "{text}");
}

/// A client with the ML-DSA pin sends quinn's transport parameters followed by the reserved padding
/// parameter, so that its ClientHello is at least `ml_dsa_hello_len(algorithm)` bytes, and longer
/// than that by no more than the server name's extension. quinn-proto reads the parameters as a
/// server does and ignores the padding. This holds with ECH and without, for each algorithm option,
/// and for no name, a short name and a long one.
#[test]
fn an_ml_dsa_client_pads_its_hello_with_a_reserved_transport_parameter() {
    let long = format!("{}.{}.example", "a".repeat(60), "b".repeat(60));
    for algorithm in [
        None,
        Some(MlDsaAlgorithm::MlDsa44),
        Some(MlDsaAlgorithm::MlDsa65),
        Some(MlDsaAlgorithm::MlDsa87),
    ] {
        let min_len = super::ml_dsa_hello_len(algorithm);
        for ech in [None, Some(ech_key(4).config_list())] {
            for name in ["127.0.0.1", "localhost", long.as_str()] {
                let base = match algorithm {
                    Some(alg) => ClientSettings::ml_dsa_with(alg, [7; 32]),
                    None => ClientSettings::ml_dsa([7; 32]),
                };
                let settings = ClientSettings {
                    ech_config_list: ech.clone(),
                    ..base
                };
                let (hello, parameters) = first_hello(settings, name);
                let sni = if name.parse::<std::net::IpAddr>().is_ok() {
                    0
                } else {
                    9 + name.len()
                };
                assert!(
                    (min_len..=min_len + sni).contains(&hello.len()),
                    "alg {algorithm:?}, ech {}, {name}: {} bytes (min {min_len})",
                    ech.is_some(),
                    hello.len()
                );
                let (quinn, padding) = parameters.split_at(PARAMS.len());
                assert_eq!(quinn, PARAMS);
                let (id, rest) = padding.split_at(2);
                assert_eq!(id, super::PADDING_PARAMETER);
                let length = usize::from(u16::from_be_bytes([rest[0], rest[1]]) & 0x3fff);
                assert_eq!(length, rest.len() - 2);
                let read = quicapi::crypto::TransportParameters::read(
                    quicapi::crypto::Side::Server,
                    &mut std::io::Cursor::new(&parameters),
                );
                assert!(read.is_ok(), "{read:?}");
            }
        }
    }
}

thread_local! {
    /// The sessions [`keep_session`] was handed on this thread.
    static KEPT: RefCell<Vec<*mut sys::SSL_SESSION>> = const { RefCell::new(Vec::new()) };
}

/// A new-session callback, which this client never installs. It takes every session libssl offers
/// it.
extern "C" fn keep_session(_: *mut sys::SSL, session: *mut sys::SSL_SESSION) -> c_int {
    KEPT.with_borrow_mut(|kept| kept.push(session));
    1
}

/// A client configuration pinned to `id`'s certificate, with [`keep_session`] on its context.
fn keeping_client(id: &Identity) -> Arc<ClientConfig> {
    let config = ClientConfig::new(ClientSettings::new(fingerprint(&id.cert)))
        .expect("a client configuration");
    // SAFETY: the context is valid, and this thread alone holds the configuration. The callback is
    // an `extern "C"` function that lives for the whole program.
    unsafe { sys::SSL_CTX_sess_set_new_cb(config.ctx.as_ptr(), Some(keep_session)) };
    config
}

/// A session of this crate's server for `id`, made to send a ticket that allows early data, which
/// it never does on its own.
fn ticketing_server(id: &Identity) -> ProbeSession {
    let config = probe_server_config(&id.cert, &id.key, None, None).expect("a server");
    // SAFETY: no SSL has been made from the context and no other thread holds it; these calls undo
    // the server's ticket and early-data settings.
    unsafe {
        sys::SSL_CTX_clear_options(config.ctx.as_ptr(), OP_NO_TICKET);
        sys::SSL_CTX_set_num_tickets(config.ctx.as_ptr(), 1);
        sys::SSL_CTX_set_early_data_enabled(config.ctx.as_ptr(), 1);
    }
    let server = ProbeSession::new(config, &PARAMS).expect("a server session");
    // A QUIC server writes early data into a ticket only with an early-data context
    // (`tls13_server.cc`).
    // SAFETY: the SSL is valid and has read nothing; AWS-LC copies the context.
    let set =
        unsafe { sys::SSL_set_quic_early_data_context(server.0.ssl.as_ptr(), [1].as_ptr(), 1) };
    assert_eq!(set, 1, "the early-data context is set");
    server
}

/// Carries the handshake bytes of `client` and `server` to each other in memory until the client
/// has nothing more to send, reading and then writing as quinn does. Returns what the server wrote
/// at the 1-RTT level.
fn converse(client: &mut ProbeSession, server: &mut ProbeSession) -> Vec<u8> {
    let mut to_server = client.write();
    let mut after = Vec::new();
    while !to_server.is_empty() {
        let mut to_client = Vec::new();
        for (_, bytes) in to_server.drain(..) {
            assert!(server.read(&bytes), "the server reads the client's bytes");
            to_client.extend(server.write());
        }
        for (level, bytes) in to_client {
            if level == 3 {
                after.extend_from_slice(&bytes);
            }
            assert!(client.read(&bytes), "the client reads the server's bytes");
            to_server.extend(client.write());
        }
    }
    after
}

/// A handshake of a client on `config` with [`ticketing_server`], which sends it a ticket.
fn handshake_with_a_ticket(id: &Identity, config: &Arc<ClientConfig>) {
    let session = Session::client(config.clone(), Version::V1, Some(c"localhost"), &PARAMS)
        .expect("a client session");
    let after = converse(&mut ProbeSession(session), &mut ticketing_server(id));
    assert_eq!(
        after.first(),
        Some(&NEW_SESSION_TICKET),
        "the server sent a ticket"
    );
}

/// The client keeps no ticket: with a new-session callback on its context, a ticket the server
/// sends reaches no callback, because the session cache is off. No test holds `SSL_OP_NO_TICKET`
/// on the client: AWS-LC reads it on a client only for the TLS 1.2 ticket extension, which a
/// client of TLS 1.3 alone never sends.
#[test]
fn the_client_keeps_no_ticket() {
    let id = identity();
    handshake_with_a_ticket(&id, &keeping_client(&id));
    assert!(KEPT.with_borrow(Vec::is_empty), "the client kept a ticket");
}

/// With the session cache forced on, which this client never does, the client keeps a ticket that
/// allows early data, and a session resumed from it still offers none: the early-data switch is
/// off on its own and not only because there is no ticket to resume with.
#[test]
fn a_ticket_the_client_kept_would_not_offer_early_data_either() {
    let id = identity();
    let config = keeping_client(&id);
    // SAFETY: the context is valid, and this thread alone holds the configuration.
    unsafe { sys::SSL_CTX_set_session_cache_mode(config.ctx.as_ptr(), sys::SSL_SESS_CACHE_CLIENT) };
    handshake_with_a_ticket(&id, &config);
    let kept = KEPT.with_borrow_mut(std::mem::take);
    assert_eq!(kept.len(), 1, "the client kept the ticket");
    // SAFETY: the callback took ownership of a valid session, which the getter only reads.
    let capable = unsafe { sys::SSL_SESSION_early_data_capable(kept[0]) };
    assert_eq!(capable, 1, "the ticket allows early data");

    // `Session::client` writes its ClientHello before it returns, so the resumed session is set up
    // here: its ticket, and the ALPN list the ticket's early data is bound to.
    let shared = Shared {
        pinned: Some(fingerprint(&id.cert)),
        ..Shared::default()
    };
    let mut resumed =
        start(Origin::Client(config), shared, Version::V1, &PARAMS).expect("a client session");
    // SAFETY: the SSL is valid and has written nothing. `SSL_set_session` takes its own reference,
    // so the kept one is freed here; AWS-LC copies the ALPN list.
    unsafe {
        let ssl = resumed.ssl.as_ptr();
        assert_eq!(sys::SSL_set_session(ssl, kept[0]), 1, "the ticket is set");
        sys::SSL_SESSION_free(kept[0]);
        assert_eq!(sys::SSL_set_alpn_protos(ssl, ALPN.as_ptr(), ALPN.len()), 0);
    }
    assert!(
        resumed.do_handshake().is_some(),
        "the ClientHello is written"
    );
    let mut out = ProbeSession(resumed).write();
    let (_, hello) = out.remove(0);
    let body = crate::hello::client_hello_body(&hello).expect("a whole ClientHello");
    let offered: Vec<u16> = crate::hello::extensions(body)
        .expect("an extension block")
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert!(
        offered.contains(&EXT_PRE_SHARED_KEY),
        "the ticket was used: {offered:?}"
    );
    assert!(
        !offered.contains(&EXT_EARLY_DATA),
        "early data was offered: {offered:?}"
    );
}

/// With `with_randomized_hello_padding`, masked classical and ML-DSA ClientHellos append
/// [`PADDING_PARAMETER`] with varying lengths inside their expected bounds, and quinn-proto
/// parses the resulting transport parameters cleanly.
#[test]
fn randomized_hello_padding_varies_classical_and_ml_dsa_hellos() {
    use std::collections::HashSet;

    let mut classical_lens = HashSet::new();
    for _ in 0..32 {
        let settings = ClientSettings::new([7; 32]).with_randomized_hello_padding();
        let (hello, parameters) = first_hello(settings, "localhost");
        let (quinn, padding) = parameters.split_at(PARAMS.len());
        assert_eq!(quinn, PARAMS);
        let (id, rest) = padding.split_at(2);
        assert_eq!(id, super::PADDING_PARAMETER);
        let value_len = usize::from(u16::from_be_bytes([rest[0], rest[1]]) & 0x3fff);
        assert_eq!(value_len, rest.len() - 2);
        assert!(value_len <= super::CLASSICAL_RANDOM_PADDING_MAX);
        assert!(
            quicapi::crypto::TransportParameters::read(
                quicapi::crypto::Side::Server,
                &mut std::io::Cursor::new(&parameters),
            )
            .is_ok()
        );
        classical_lens.insert(hello.len());
    }
    assert!(
        classical_lens.len() > 1,
        "classical randomized ClientHello length should vary"
    );

    let sni = 9 + "localhost".len();
    for algorithm in [None, Some(MlDsaAlgorithm::MlDsa44)] {
        let min_len = super::randomized_ml_dsa_hello_len(algorithm);
        let max_len = min_len + super::ML_DSA_RANDOM_PADDING_MAX + sni;
        let mut lens = HashSet::new();
        for _ in 0..32 {
            let base = match algorithm {
                Some(alg) => ClientSettings::ml_dsa_with(alg, [7; 32]),
                None => ClientSettings::ml_dsa([7; 32]),
            };
            let (hello, parameters) =
                first_hello(base.with_randomized_hello_padding(), "localhost");
            assert!(
                (min_len..=max_len).contains(&hello.len()),
                "alg {algorithm:?}: {} outside {min_len}..={max_len}",
                hello.len()
            );
            assert!(
                quicapi::crypto::TransportParameters::read(
                    quicapi::crypto::Side::Server,
                    &mut std::io::Cursor::new(&parameters),
                )
                .is_ok()
            );
            lens.insert(hello.len());
        }
        assert!(
            lens.len() > 1,
            "ML-DSA ({algorithm:?}) randomized ClientHello length should vary"
        );
    }
}

#[test]
fn padding_value_len_clamps_to_two_byte_varint_and_preserves_prefix() {
    assert_eq!(super::padding_value_len(100, 1000, 1100), None);
    assert_eq!(super::padding_value_len(100, 1000, 1102), Some(0));
    assert_eq!(super::padding_value_len(100, 1000, 1110), Some(6));
    assert_eq!(
        super::padding_value_len(0, 0, usize::MAX),
        Some(super::MAX_TWO_BYTE_VARINT)
    );

    let padded = super::append_padding(&PARAMS, super::MAX_TWO_BYTE_VARINT + 500);
    let (_, extra) = padded.split_at(PARAMS.len());
    assert_eq!(&extra[..2], &super::PADDING_PARAMETER);
    // Two-byte QUIC varint prefix bits (`0b01`) stay intact at `0x7f, 0xff` (= 16383).
    assert_eq!(&extra[2..4], &[0x7f, 0xff]);
    assert_eq!(
        extra.len(),
        super::PADDING_HEADER_LEN + super::MAX_TWO_BYTE_VARINT
    );
    assert!(
        quicapi::crypto::TransportParameters::read(
            quicapi::crypto::Side::Server,
            &mut std::io::Cursor::new(&padded),
        )
        .is_ok()
    );
}

#[test]
fn params_buf_stays_inline_up_to_stack_cap_and_spills_seamlessly() {
    use bytes::BufMut as _;

    // Empty and <= 256 B stay on the stack without allocating.
    let mut inline = super::ParamsBuf::new();
    assert!(inline.as_slice().is_empty());
    assert!(inline.heap.is_none());
    let first_chunk: Vec<u8> = (0..100_u8).collect();
    let second_chunk: Vec<u8> = (100..=255_u8).collect();
    inline.put_slice(&first_chunk);
    inline.put_slice(&second_chunk);
    assert!(inline.heap.is_none());
    assert_eq!(inline.as_slice().len(), super::STACK_PARAMS_CAP);
    assert_eq!(&inline.as_slice()[..100], first_chunk.as_slice());
    assert_eq!(&inline.as_slice()[100..], second_chunk.as_slice());

    // Writing across the 256-byte boundary via both `put_slice` and multi-byte integers spills
    // transparently to `Vec<u8>` with identical contents.
    let mut spilled = super::ParamsBuf::new();
    let prefix = vec![0xab_u8; super::STACK_PARAMS_CAP - 2];
    spilled.put_slice(&prefix);
    assert!(spilled.heap.is_none());
    spilled.put_u32(0x1122_3344);
    assert!(spilled.heap.is_some());
    let tail = vec![0xcd_u8; 300];
    spilled.put_slice(&tail);
    let mut expected = prefix;
    expected.extend_from_slice(&0x1122_3344_u32.to_be_bytes());
    expected.extend_from_slice(&tail);
    assert_eq!(spilled.as_slice(), expected.as_slice());

    // Real quinn-proto client transport parameters stay inline on the stack.
    let parsed = quicapi::crypto::TransportParameters::read(
        quicapi::crypto::Side::Server,
        &mut std::io::Cursor::new(&PARAMS),
    )
    .expect("valid transport parameters");
    let mut encoded = super::ParamsBuf::new();
    parsed.write(&mut encoded);
    assert!(encoded.heap.is_none());
    assert!(
        quicapi::crypto::TransportParameters::read(
            quicapi::crypto::Side::Server,
            &mut std::io::Cursor::new(encoded.as_slice()),
        )
        .is_ok()
    );
}

#[test]
fn pad_parameters_returns_none_when_no_padding_needed() {
    assert!(super::pad_parameters(&PARAMS, 1000, 1000 + PARAMS.len()).is_none());
    let padded = super::pad_parameters(&PARAMS, 1000, 1000 + PARAMS.len() + 1)
        .expect("shortfall by 1 byte adds the padding parameter header");
    assert_eq!(&padded[..PARAMS.len()], &PARAMS);
    assert_eq!(
        &padded[PARAMS.len()..PARAMS.len() + 2],
        &super::PADDING_PARAMETER
    );
}
