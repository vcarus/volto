//! The server's TLS (`tls::awslc`, D115): CRYPTO bytes a peer chose, at each encryption level, into
//! a server session on AWS-LC's libssl.
//!
//! The provider runs on every unauthenticated Initial, so the bytes here are what a stranger can
//! send. The first input byte picks a mode:
//!
//! * 0 and 1: arbitrary bytes at the Initial level, cut into fuzzer-chosen chunks, against a server
//!   without and with an ECH key.
//! * 2 and 3: a real ClientHello from a rustls client (plain, and ECH for the server's own key)
//!   with fuzzer-chosen bytes flipped, so the mutations land deep in a ClientHello and in the ECH
//!   decryption rather than at its first length field.
//! * 4: a real ClientHello, then arbitrary bytes at the Handshake level, where the client's
//!   Finished belongs.
//! * 5: a whole handshake with a rustls client, then arbitrary bytes at the 1-RTT level, where
//!   post-handshake messages belong.
//! * 6 and 7: a real ClientHello that draws a HelloRetryRequest, then the client's real second
//!   ClientHello with fuzzer-chosen bytes flipped (plain, and ECH for the server's own key), so the
//!   mutations reach libssl's reader of a second ClientHello and, with ECH, its second decryption.
//! * 8: a real ClientHello from a rustls client that offers ML-DSA alone, with fuzzer-chosen bytes
//!   flipped, so the mutations reach the path on which libssl picks the ML-DSA chain and signs
//!   with its key.
//! * 9: a gated server with `expected_sni = ["localhost"]`, `require_ech = true`, and a two-key
//!   `EchKeySet`, exercising SNI refusal, `require_ech` refusal, and previous-key ECH rotation.
//! * 10: static X.509 and private-key DER inspection (`fuzz_inspect_leaf_and_key`) on arbitrary
//!   bytes and mutated classical/ML-DSA leaf certificates and keys, asserting output invariants
//!   and an empty AWS-LC error queue after every call.
//! * 11: RFC 9849 `ECHConfigList` wire parsing (`fuzz_parse_ech_config_list`) on arbitrary bytes
//!   and mutated real `ECHConfigList` encodings, asserting agreement between `single_config` /
//!   `ConfigFields::parse` and `summarize_ech_config_list`.
//!
//! Every server holds two chains, a classical one and an ML-DSA one (D146), and libssl picks one
//! from the client's `signature_algorithms`. First bytes `0..=11` select their mode directly;
//! larger bytes select `byte % 12`.
//!
//! The oracles besides "no panic and no abort": after every read the provider holds at most
//! `PROBE_HELD_LIMIT` bytes of its own, and a session never moves back a level.

#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{EchConfig, EchMode};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::{CertificateDer, EchConfigListBytes, ServerName, UnixTime};
use rustls::quic::{ClientConnection, Version};
use rustls::{DigitallySignedStruct, SignatureScheme};
use volto::tls::{
    EchKey, EchKeySet, ProbeSession, ServerConfig, fuzz_inspect_leaf_and_key,
    fuzz_parse_ech_config_list, probe_server_config_gated,
};

#[path = "tls/common.rs"]
mod common;

use common::{
    CERT, Checked, KEY, ML_DSA_CERT, ML_DSA_KEY, PARAMS, Servers, chunked, der, mutated, pkcs8_der,
    split,
};

struct Fixture {
    plain: Arc<ServerConfig>,
    ech: Arc<ServerConfig>,
    gated: Arc<ServerConfig>,
    plain_client: Arc<rustls::ClientConfig>,
    plain_hello: Vec<u8>,
    ech_hello: Vec<u8>,
    gated_prev_hello: Vec<u8>,
    gated_other_sni_hello: Vec<u8>,
    ml_dsa_hello: Vec<u8>,
    /// A first ClientHello that draws a HelloRetryRequest, and the second ClientHello the same
    /// client sent after it.
    plain_retry: (Vec<u8>, Vec<u8>),
    ech_retry: (Vec<u8>, Vec<u8>),
    ech_list: Vec<u8>,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    ml_dsa_cert_der: Vec<u8>,
    ml_dsa_key_der: Vec<u8>,
}

/// Accepts any certificate: the fuzz target is about the server's parsing. The client offers the
/// signature schemes held here.
#[derive(Debug)]
struct AnyCertificate(Vec<SignatureScheme>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

/// Groups that draw a HelloRetryRequest from the server: X25519, which it does not accept alone,
/// with the only key share, then X25519MLKEM768.
fn retry_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![kx_group::X25519, kx_group::X25519MLKEM768]
}

/// Sends a key share for the first group alone. rustls sends both a post-quantum and a classical
/// share by default, so selecting only the first group (which the server rejects alone) forces a
/// HelloRetryRequest.
#[derive(Debug)]
struct FirstGroupOnly;

impl rustls::client::KeyShareSelector for FirstGroupOnly {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        rustls::client::KeyShareSelection::new().with(0)
    }
}

fn client_config(
    ech: Option<&[u8]>,
    groups: Option<Vec<&'static dyn SupportedKxGroup>>,
) -> Arc<rustls::ClientConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let named = groups.is_some();
    if let Some(groups) = groups {
        provider.kx_groups = groups;
    }
    let provider = Arc::new(provider);
    let builder = rustls::ClientConfig::builder_with_provider(provider);
    let builder = match ech {
        Some(list) => builder
            .with_ech(EchMode::from(
                EchConfig::new(
                    EchConfigListBytes::from(list.to_vec()),
                    rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
                )
                .expect("rustls reads the list"),
            ))
            .expect("ECH"),
        None => builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3"),
    };
    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes(),
        )))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    if named {
        config.kx_selector = &FirstGroupOnly;
    }
    Arc::new(config)
}

/// A plain client whose `signature_algorithms` holds ML-DSA and nothing else, as `bauta` with an
/// ML-DSA pin sends it, so the server serves it the ML-DSA chain.
fn ml_dsa_client() -> Arc<rustls::ClientConfig> {
    let mut config = Arc::unwrap_or_clone(client_config(None, None));
    let schemes = vec![
        SignatureScheme::ML_DSA_87,
        SignatureScheme::ML_DSA_65,
        SignatureScheme::ML_DSA_44,
    ];
    config
        .dangerous()
        .set_certificate_verifier(Arc::new(AnyCertificate(schemes)));
    Arc::new(config)
}

fn client_for(config: &Arc<rustls::ClientConfig>, name: &'static str) -> ClientConnection {
    ClientConnection::new(
        config.clone(),
        Version::V1,
        ServerName::try_from(name).expect("a name"),
        PARAMS.to_vec(),
    )
    .expect("a client")
}

fn client(config: &Arc<rustls::ClientConfig>) -> ClientConnection {
    client_for(config, "localhost")
}

/// The client's first flight, its ClientHello.
fn first_flight(config: &Arc<rustls::ClientConfig>) -> Vec<u8> {
    first_flight_for(config, "localhost")
}

/// The client's first flight naming `name` as SNI.
fn first_flight_for(config: &Arc<rustls::ClientConfig>, name: &'static str) -> Vec<u8> {
    let mut buf = Vec::new();
    client_for(config, name).write_hs(&mut buf);
    buf
}

/// A first ClientHello that `server` answers with a HelloRetryRequest, and the client's second
/// ClientHello after reading it.
fn retry_pair(
    server: &Arc<ServerConfig>,
    config: &Arc<rustls::ClientConfig>,
) -> (Vec<u8>, Vec<u8>) {
    let mut client = client(config);
    let mut first = Vec::new();
    client.write_hs(&mut first);
    let mut session = ProbeSession::new(server.clone(), &PARAMS).expect("a session");
    assert!(
        session.read(&first),
        "the server reads the first ClientHello"
    );
    assert!(!session.panicked(), "a TLS callback panicked");
    for (level, bytes) in session.write() {
        assert_eq!(level, 0, "a HelloRetryRequest is at the Initial level");
        client
            .read_hs_in_space(&bytes, rustls::quic::Space::Initial)
            .expect("the client reads the HelloRetryRequest");
    }
    let mut second = Vec::new();
    client.write_hs(&mut second);
    assert!(!second.is_empty(), "the client sent a second ClientHello");
    (first, second)
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let Servers {
            plain,
            ech,
            ech_list,
        } = Servers::new();
        let (cert, key, ml_dsa_cert, ml_dsa_key) = (
            der(CERT),
            pkcs8_der(KEY),
            der(ML_DSA_CERT),
            pkcs8_der(ML_DSA_KEY),
        );
        let ml_dsa = Some((ml_dsa_cert.as_slice(), ml_dsa_key.as_slice()));
        let current_key = Arc::new(EchKey::generate("public.example", 1, 0).expect("an ECH key"));
        let prev_key = Arc::new(EchKey::generate("public.example", 2, 0).expect("a previous key"));
        let ech_set = Arc::new(
            EchKeySet::new(current_key.clone())
                .with_previous(prev_key.clone())
                .expect("distinct config_ids"),
        );
        let gated = probe_server_config_gated(
            &cert,
            &key,
            ml_dsa,
            &["localhost".to_owned()],
            Some(&ech_set),
            true,
        )
        .expect("a gated server");
        let plain_client = client_config(None, None);
        let ech_client = client_config(Some(&ech_list), None);
        let gated_current_client = client_config(Some(&current_key.config_list()), None);
        let gated_prev_client = client_config(Some(&prev_key.config_list()), None);
        let ml_dsa_client = ml_dsa_client();
        assert!(
            complete(&plain, &ml_dsa_client).1,
            "a client that offers ML-DSA alone completes a handshake with the server"
        );
        let plain_hello = first_flight(&plain_client);
        let gated_prev_hello = first_flight(&gated_prev_client);
        let gated_other_sni_hello = first_flight_for(&gated_current_client, "other.example");
        let mut prev_check = Checked::server(&gated);
        assert!(
            prev_check.step(&gated_prev_hello).0 && prev_check.session.ech_accepted(),
            "gated server accepts ECH under its previous key"
        );
        assert!(
            !Checked::server(&gated).step(&plain_hello).0,
            "gated server refuses a plain ClientHello when require_ech is set"
        );
        assert!(
            !Checked::server(&gated).step(&gated_other_sni_hello).0,
            "gated server refuses an unlisted SNI"
        );
        Fixture {
            plain_hello,
            ech_hello: first_flight(&ech_client),
            gated_prev_hello,
            gated_other_sni_hello,
            ml_dsa_hello: first_flight(&ml_dsa_client),
            plain_retry: retry_pair(&plain, &client_config(None, Some(retry_groups()))),
            ech_retry: retry_pair(&ech, &client_config(Some(&ech_list), Some(retry_groups()))),
            ech_list,
            plain,
            ech,
            gated,
            plain_client,
            cert_der: cert,
            key_der: key,
            ml_dsa_cert_der: ml_dsa_cert,
            ml_dsa_key_der: ml_dsa_key,
        }
    })
}

/// Runs a client on `client` and a session on `server` against each other until both stop, and
/// returns the session and whether the handshake completed.
fn complete(server: &Arc<ServerConfig>, client: &Arc<rustls::ClientConfig>) -> (Checked, bool) {
    let mut session = Checked::server(server);
    let mut client = self::client(client);
    let mut to_server = Vec::new();
    client.write_hs(&mut to_server);
    for _ in 0..8 {
        if to_server.is_empty() {
            break;
        }
        let (ok, out) = session.step(&to_server);
        if !ok {
            return (session, false);
        }
        to_server.clear();
        for (level, bytes) in out {
            let space = match level {
                0 => rustls::quic::Space::Initial,
                2 => rustls::quic::Space::Handshake,
                _ => rustls::quic::Space::ApplicationData,
            };
            if client.read_hs_in_space(&bytes, space).is_err() {
                return (session, false);
            }
            loop {
                let mut buf = Vec::new();
                let change = client.write_hs(&mut buf);
                let empty = buf.is_empty();
                to_server.extend_from_slice(&buf);
                if change.is_none() && empty {
                    break;
                }
            }
        }
    }
    let done = !session.session.is_handshaking();
    (session, done)
}

/// Feeds the real first ClientHello of `pair`, which draws a HelloRetryRequest, and then its second
/// ClientHello with the flips in `rest`. An unchanged second ClientHello moves the session to
/// Handshake, which shows that the mode reaches the reader it is for.
fn after_retry(config: &Arc<ServerConfig>, pair: &(Vec<u8>, Vec<u8>), rest: &[u8]) {
    let mut session = Checked::server(config);
    let (ok, out) = session.step(&pair.0);
    assert!(
        ok && !out.is_empty(),
        "a real ClientHello draws a HelloRetryRequest"
    );
    assert_eq!(
        session.session.level(),
        0,
        "a HelloRetryRequest keeps the Initial level"
    );
    let second = mutated(&pair.1, rest);
    let (ok, _) = session.step(&second);
    if second == pair.1 {
        assert!(
            ok && session.session.level() == 2,
            "the real second ClientHello moves to Handshake"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let f = fixture();
    let mode = if mode <= 11 { mode } else { mode % 12 };
    match mode {
        0 | 1 => {
            let config = if mode == 0 { &f.plain } else { &f.ech };
            let (sizes, payload) = split(rest);
            chunked(&mut Checked::server(config), sizes, payload);
        }
        2 => {
            Checked::server(&f.plain).step(&mutated(&f.plain_hello, rest));
        }
        3 => {
            Checked::server(&f.ech).step(&mutated(&f.ech_hello, rest));
        }
        4 => {
            let mut session = Checked::server(&f.plain);
            if session.step(&f.plain_hello).0 {
                assert_eq!(
                    session.session.level(),
                    2,
                    "a real ClientHello moves to Handshake"
                );
                let (sizes, payload) = split(rest);
                chunked(&mut session, sizes, payload);
            }
        }
        6 => after_retry(&f.plain, &f.plain_retry, rest),
        7 => after_retry(&f.ech, &f.ech_retry, rest),
        8 => {
            Checked::server(&f.plain).step(&mutated(&f.ml_dsa_hello, rest));
        }
        9 => {
            let Some((&sub, rest)) = rest.split_first() else {
                return;
            };
            match sub & 3 {
                0 => {
                    let (sizes, payload) = split(rest);
                    chunked(&mut Checked::server(&f.gated), sizes, payload);
                }
                1 => {
                    Checked::server(&f.gated).step(&mutated(&f.plain_hello, rest));
                }
                2 => {
                    Checked::server(&f.gated).step(&mutated(&f.gated_prev_hello, rest));
                }
                _ => {
                    Checked::server(&f.gated).step(&mutated(&f.gated_other_sni_hello, rest));
                }
            }
        }
        10 => {
            let Some((&sub, rest)) = rest.split_first() else {
                fuzz_inspect_leaf_and_key(&[], None);
                return;
            };
            match sub & 3 {
                0 => fuzz_inspect_leaf_and_key(rest, None),
                1 => {
                    let Some((&cut, tail)) = rest.split_first() else {
                        fuzz_inspect_leaf_and_key(rest, Some(&[]));
                        return;
                    };
                    let at = usize::from(cut).min(tail.len());
                    let (leaf, key) = tail.split_at(at);
                    fuzz_inspect_leaf_and_key(leaf, Some(key));
                }
                2 => {
                    let (leaf_flips, key_flips) = rest.split_at(rest.len() / 2);
                    let leaf = mutated(&f.cert_der, leaf_flips);
                    let key = mutated(&f.key_der, key_flips);
                    fuzz_inspect_leaf_and_key(&leaf, Some(&key));
                }
                _ => {
                    let (leaf_flips, key_flips) = rest.split_at(rest.len() / 2);
                    let leaf = mutated(&f.ml_dsa_cert_der, leaf_flips);
                    let key = mutated(&f.ml_dsa_key_der, key_flips);
                    fuzz_inspect_leaf_and_key(&leaf, Some(&key));
                }
            }
        }
        11 => {
            let Some((&sub, rest)) = rest.split_first() else {
                fuzz_parse_ech_config_list(&[]);
                return;
            };
            if sub & 1 == 0 {
                fuzz_parse_ech_config_list(rest);
            } else {
                let mutated_list = mutated(&f.ech_list, rest);
                fuzz_parse_ech_config_list(&mutated_list);
            }
        }
        // 5.
        _ => {
            let (mut session, done) = complete(&f.plain, &f.plain_client);
            assert!(
                done,
                "a rustls client completes a handshake with the server"
            );
            assert_eq!(session.session.level(), 3);
            let (sizes, payload) = split(rest);
            chunked(&mut session, sizes, payload);
        }
    }
});
