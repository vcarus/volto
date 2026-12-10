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
use volto::tls::{EchKey, ProbeSession, ServerConfig, probe_server_config};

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
    assert!(!session.write().is_empty(), "the server answers");
    assert_eq!(session.level(), 2, "the session is at Handshake");
    assert!(session.ech_accepted(), "ECH accepted after the retry");
}
