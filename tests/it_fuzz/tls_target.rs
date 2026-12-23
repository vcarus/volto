//! The premise of the `tls` fuzz target's ECH modes.

use super::*;

// ---------------------------------------------------------------------------
// The fuzz target `tls`
// ---------------------------------------------------------------------------
//
// Modes 3 and 7 of `fuzz/fuzz_targets/tls.rs` flip bytes in an ECH ClientHello a rustls client
// wrote for the server's own key, so that the mutations reach libssl's ECH decryption. Their
// premise is that the unchanged ClientHello's ECH is accepted: if it were not, the modes would fuzz
// the outer ClientHello alone and no oracle there would notice. The tests below drive
// `ProbeSession` as the target does, on a server with a fresh ECH key as the target's, and hold
// that premise. The server here has one chain where the target's has two (D146), which ECH does
// not read.

use common::Offer;
use volto::tls::{
    ClientSettings, EchKey, EchKeySet, ProbeSession, ServerConfig, probe_client_config,
    probe_server_config, probe_server_config_gated,
};

/// The transport parameters the target gives both ends: `max_idle_timeout` of 0, a valid list.
const TLS_PARAMS: [u8; 3] = [0x01, 0x01, 0x00];

/// A server configuration with a fresh ECH key, as the target's, and that key's ECHConfigList.
fn ech_probe_server() -> (Arc<ServerConfig>, Vec<u8>) {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("a self-signed certificate");
    let key = Arc::new(EchKey::generate("public.example", 1, 0).expect("an ECH key"));
    let config = probe_server_config(
        issued.cert.der(),
        &issued.signing_key.serialize_der(),
        None,
        Some(&key),
    )
    .expect("a server configuration");
    (config, key.config_list())
}

/// A rustls QUIC client offering `offer` with the key exchange `groups`, or the provider's own list
/// with `None`.
fn tls_client(
    offer: &Offer,
    groups: Option<&[&'static dyn rustls::crypto::SupportedKxGroup]>,
) -> rustls::quic::ClientConnection {
    let config = common::rustls_client(offer, groups, rustls::RootCertStore::empty(), &["h3"]);
    rustls::quic::ClientConnection::new(
        Arc::new(config),
        rustls::quic::Version::V1,
        rustls::pki_types::ServerName::try_from("localhost").expect("a name"),
        TLS_PARAMS.to_vec(),
    )
    .expect("a rustls client")
}

/// The handshake bytes `client` has to send now.
fn client_flight(client: &mut rustls::quic::ClientConnection) -> Vec<u8> {
    let mut bytes = Vec::new();
    client.write_hs(&mut bytes);
    bytes
}

/// Mode 3's premise: an ECH ClientHello for the server's key moves a session to Handshake with ECH
/// accepted. A ClientHello without ECH, on the same server, moves it there with ECH not accepted,
/// which says the accessor reads the session.
#[test]
fn the_tls_target_s_ech_client_hello_is_accepted() {
    let (config, list) = ech_probe_server();
    for (offer, accepted) in [(Offer::Ech(list), true), (Offer::Plain, false)] {
        let hello = client_flight(&mut tls_client(&offer, None));
        let mut session = ProbeSession::new(config.clone(), &TLS_PARAMS).expect("a session");
        assert!(session.read(&hello), "{offer:?}: the server reads it");
        assert!(!session.write().is_empty(), "{offer:?}: the server answers");
        assert_eq!(session.level(), 2, "{offer:?}: the session is at Handshake");
        assert_eq!(session.ech_accepted(), accepted, "{offer:?}");
    }
}

/// Mode 7's premise: a first ECH ClientHello that draws a HelloRetryRequest, X25519 alone with its
/// share, then X25519MLKEM768, and the client's second ClientHello after it, move the session to
/// Handshake with ECH accepted.
#[test]
fn the_tls_target_s_ech_client_hello_after_a_retry_is_accepted() {
    let (config, list) = ech_probe_server();
    let groups = [
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    ];
    let mut client = tls_client(&Offer::Ech(list), Some(&groups));
    let mut session = ProbeSession::new(config, &TLS_PARAMS).expect("a session");

    assert!(session.read(&client_flight(&mut client)));
    for (level, bytes) in session.write() {
        assert_eq!(level, 0, "a HelloRetryRequest is at the Initial level");
        client
            .read_hs_in_space(&bytes, rustls::quic::Space::Initial)
            .expect("the client reads the HelloRetryRequest");
    }
    assert_eq!(session.level(), 0, "a HelloRetryRequest keeps the level");

    let second = client_flight(&mut client);
    assert!(!second.is_empty(), "the client sent a second ClientHello");
    assert!(session.read(&second), "the server reads it");
    assert!(!session.panicked(), "no callback panicked");
    assert!(!session.write().is_empty(), "the server answers");
    assert_eq!(session.level(), 2, "the session is at Handshake");
    assert!(session.ech_accepted(), "ECH accepted after the retry");
}

/// Mode 9's premise: `probe_server_config_gated` enforces `expected_sni`, `require_ech`, and
/// two-key `EchKeySet` rotation, exposes peer `transport_parameters()`, and keeps `panicked()`
/// false across both accepted and refused handshakes.
#[test]
fn gated_probe_server_enforces_sni_require_ech_and_two_key_rotation() {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("a self-signed certificate");
    let current = Arc::new(EchKey::generate("public.example", 1, 0).expect("current ECH key"));
    let previous = Arc::new(EchKey::generate("public.example", 2, 0).expect("previous ECH key"));
    let key_set = Arc::new(
        EchKeySet::new(current.clone())
            .with_previous(previous.clone())
            .expect("distinct config_ids"),
    );
    let config = probe_server_config_gated(
        issued.cert.der(),
        &issued.signing_key.serialize_der(),
        None,
        &["localhost".to_owned()],
        Some(&key_set),
        true,
    )
    .expect("gated server config");

    // A plain ClientHello is refused when `require_ech = true`, without a callback panic.
    let plain_hello = client_flight(&mut tls_client(&Offer::Plain, None));
    let mut session = ProbeSession::new(config.clone(), &TLS_PARAMS).expect("a session");
    assert!(!session.read(&plain_hello), "plain ClientHello is refused");
    assert!(
        !session.panicked(),
        "normal refusal is not a callback panic"
    );

    // An ECH ClientHello under the previous key naming the allowed SNI is accepted and yields
    // peer transport parameters.
    let prev_hello = client_flight(&mut tls_client(&Offer::Ech(previous.config_list()), None));
    let mut session = ProbeSession::new(config.clone(), &TLS_PARAMS).expect("a session");
    assert!(session.read(&prev_hello), "previous ECH key is accepted");
    assert!(!session.panicked(), "no callback panicked");
    assert!(!session.write().is_empty(), "the server answers");
    assert_eq!(session.level(), 2, "the session is at Handshake");
    assert!(session.ech_accepted(), "ECH accepted under previous key");
    assert!(
        session.transport_parameters().is_some(),
        "peer transport parameters are available after ClientHello"
    );

    // An ECH ClientHello naming an unlisted SNI is refused by `judge_client_hello`.
    let other_config = common::rustls_client(
        &Offer::Ech(current.config_list()),
        None,
        rustls::RootCertStore::empty(),
        &["h3"],
    );
    let mut other_client = rustls::quic::ClientConnection::new(
        Arc::new(other_config),
        rustls::quic::Version::V1,
        rustls::pki_types::ServerName::try_from("other.example").expect("a name"),
        TLS_PARAMS.to_vec(),
    )
    .expect("a rustls client");
    let other_hello = client_flight(&mut other_client);
    let mut session = ProbeSession::new(config, &TLS_PARAMS).expect("a session");
    assert!(!session.read(&other_hello), "unlisted SNI is refused");
    assert!(!session.panicked(), "SNI refusal is not a callback panic");
}

/// `probe_client_config` + `ProbeSession::client_with_config` completes a handshake, exposes peer
/// transport parameters, and reads post-handshake 1-RTT bytes without panicking.
#[test]
fn cached_probe_client_config_completes_handshake_and_reads_one_rtt() {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("a self-signed certificate");
    let cert = issued.cert.der();
    let server_config = probe_server_config(cert, &issued.signing_key.serialize_der(), None, None)
        .expect("server config");

    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("a TLS 1.3 suite");
    let pin: [u8; 32] = suite
        .common
        .hash_provider
        .hash(cert)
        .as_ref()
        .try_into()
        .expect("32 bytes");
    let client_config = probe_client_config(ClientSettings::new(pin)).expect("client config");

    let mut client =
        ProbeSession::client_with_config(client_config, "localhost", &TLS_PARAMS).expect("client");
    let Ok([(0, hello)]) = <[_; 1]>::try_from(client.write()) else {
        panic!("expected one Initial ClientHello");
    };
    let mut server = ProbeSession::new(server_config, &TLS_PARAMS).expect("server");
    assert!(server.read(&hello) && !server.panicked());
    let Ok([(0, server_hello), (2, server_hs)]) = <[_; 2]>::try_from(server.write()) else {
        panic!("expected Initial and Handshake flights");
    };

    assert!(client.read(&server_hello) && !client.panicked());
    let _ = client.write();
    assert_eq!(client.level(), 2);
    assert!(client.read(&server_hs) && !client.panicked());
    let _ = client.write();
    assert!(!client.is_handshaking());
    assert_eq!(client.level(), 3);
    assert!(client.transport_parameters().is_some());

    // Malformed post-handshake bytes at 1-RTT are rejected cleanly without setting `panicked()`.
    assert!(!client.read(&[0xff, 0x00, 0x00, 0x01, 0x00]));
    assert!(
        !client.panicked(),
        "1-RTT rejection is not a callback panic"
    );
}
