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
//!
//! Every server holds two chains, a classical one and an ML-DSA one (D146), and libssl picks one
//! from the client's `signature_algorithms`. A first byte from 0 to 8 is the mode. Any other byte
//! picks its value modulo 8, as every byte did before mode 8 was added, so the byte 8 is the only
//! one whose mode changed.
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
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, EchConfigListBytes, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use rustls::quic::{ClientConnection, Version};
use rustls::{DigitallySignedStruct, SignatureScheme};
use volto::tls::{EchKey, PROBE_HELD_LIMIT, ProbeSession, ServerConfig, probe_server_config};

/// A self-signed ECDSA P-256 certificate for `localhost` and its key, made with openssl for this
/// target alone. The key protects nothing: it exists so the server has something to sign with, and
/// the client here accepts any certificate. Fixed rather than generated, so the fuzz workspace
/// needs no certificate generator of its own.
const CERT: &str = "\
-----BEGIN CERTIFICATE-----
MIIBljCCATugAwIBAgIUaVW8ZEODp7XiqsYkchOYekhFE6gwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTEyMDA0NTMwNloYDzIxMjYxMDI3
MDQ1MzA2WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAQZWobKJJ+7wmF/xnK5TekKAyaO+Zsv++aSLDV+4a7Kvn87UUp3754g
la/GNj32bLujPy9KpAlqI/h0wFxBSKkvo2kwZzAdBgNVHQ4EFgQU0Wdz9FQntxRb
IKdHIhnUKSdnCx0wHwYDVR0jBBgwFoAU0Wdz9FQntxRbIKdHIhnUKSdnCx0wDwYD
VR0TAQH/BAUwAwEB/zAUBgNVHREEDTALgglsb2NhbGhvc3QwCgYIKoZIzj0EAwID
SQAwRgIhALkceqECOk0ueKq0+QJLWmpCKSnqfPqvhhZBDT7/ZNpwAiEAiB/OnCU8
1NqMA5oVzNnIS3TDyhKn4p7KLCLGs0E0e1I=
-----END CERTIFICATE-----
";
const KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZNWZ2RuhbP989oBy
rDM3szM8Woz1meTw3/d4huYERaahRANCAAQZWobKJJ+7wmF/xnK5TekKAyaO+Zsv
++aSLDV+4a7Kvn87UUp3754gla/GNj32bLujPy9KpAlqI/h0wFxBSKkv
-----END PRIVATE KEY-----
";

/// A self-signed ML-DSA-44 certificate for `localhost` and its key, made with openssl 3.6.5 for
/// this target alone, so the server holds an ML-DSA chain beside the classical one (D146). The key
/// protects nothing, as above. ML-DSA-44 is the smallest parameter set, and the key is in the
/// seed-only form (`-provparam ml-dsa.output_formats=seed-only`), which AWS-LC reads.
const ML_DSA_CERT: &str = "\
-----BEGIN CERTIFICATE-----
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
9fwAAAAAAAAAAAAAAAAAAAAQITBB
-----END CERTIFICATE-----
";
const ML_DSA_KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMRBCKAIKabvDY7b+hevsCKToOFEBBvprAlQDjejj4R
1Lo65xIE
-----END PRIVATE KEY-----
";

/// max_idle_timeout = 0, a valid transport parameter list.
const PARAMS: [u8; 3] = [0x01, 0x01, 0x00];

struct Fixture {
    plain: Arc<ServerConfig>,
    ech: Arc<ServerConfig>,
    plain_client: Arc<rustls::ClientConfig>,
    plain_hello: Vec<u8>,
    ech_hello: Vec<u8>,
    ml_dsa_hello: Vec<u8>,
    /// A first ClientHello that draws a HelloRetryRequest, and the second ClientHello the same
    /// client sent after it.
    plain_retry: (Vec<u8>, Vec<u8>),
    ech_retry: (Vec<u8>, Vec<u8>),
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

fn client_config(
    ech: Option<&[u8]>,
    groups: Option<Vec<&'static dyn SupportedKxGroup>>,
) -> Arc<rustls::ClientConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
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

fn client(config: &Arc<rustls::ClientConfig>) -> ClientConnection {
    ClientConnection::new(
        config.clone(),
        Version::V1,
        ServerName::try_from("localhost").expect("a name"),
        PARAMS.to_vec(),
    )
    .expect("a client")
}

/// The client's first flight, its ClientHello.
fn first_flight(config: &Arc<rustls::ClientConfig>) -> Vec<u8> {
    let mut buf = Vec::new();
    client(config).write_hs(&mut buf);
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
        let der = |cert: &str, key: &str| {
            let cert = CertificateDer::from_pem_slice(cert.as_bytes()).expect("a certificate");
            let key = PrivatePkcs8KeyDer::from_pem_slice(key.as_bytes()).expect("a key");
            (cert.to_vec(), key.secret_pkcs8_der().to_vec())
        };
        let (cert, key) = der(CERT, KEY);
        let (ml_dsa_cert, ml_dsa_key) = der(ML_DSA_CERT, ML_DSA_KEY);
        let ml_dsa = Some((ml_dsa_cert.as_slice(), ml_dsa_key.as_slice()));
        let ech_key = Arc::new(EchKey::generate("public.example", 1, 0).expect("an ECH key"));
        let plain = probe_server_config(&cert, &key, ml_dsa, None).expect("a server");
        let ech = probe_server_config(&cert, &key, ml_dsa, Some(&ech_key)).expect("an ECH server");
        let plain_client = client_config(None, None);
        let ech_list = ech_key.config_list();
        let ech_client = client_config(Some(&ech_list), None);
        let ml_dsa_client = ml_dsa_client();
        assert!(
            complete(&plain, &ml_dsa_client).1,
            "a client that offers ML-DSA alone completes a handshake with the server"
        );
        Fixture {
            plain_hello: first_flight(&plain_client),
            ech_hello: first_flight(&ech_client),
            ml_dsa_hello: first_flight(&ml_dsa_client),
            plain_retry: retry_pair(&plain, &client_config(None, Some(retry_groups()))),
            ech_retry: retry_pair(&ech, &client_config(Some(&ech_list), Some(retry_groups()))),
            plain,
            ech,
            plain_client,
        }
    })
}

/// A session that checks the two oracles after every step.
struct Checked {
    session: ProbeSession,
    level: u8,
}

impl Checked {
    fn new(config: &Arc<ServerConfig>) -> Self {
        Self {
            session: ProbeSession::new(config.clone(), &PARAMS).expect("a session"),
            level: 0,
        }
    }

    /// Reads, writes, checks. `false` once the session refused the bytes.
    ///
    /// What the session holds is checked between the read and the write, while the handshake bytes
    /// libssl queued are still in the session, and again after the write, which leaves only the
    /// outer ClientHello copy.
    fn step(&mut self, bytes: &[u8]) -> (bool, Vec<(u8, Vec<u8>)>) {
        let ok = self.session.read(bytes);
        self.check_held();
        let out = if ok { self.session.write() } else { Vec::new() };
        self.check_held();
        let level = self.session.level();
        assert!(
            level >= self.level,
            "the level moved back from {} to {level}",
            self.level
        );
        self.level = level;
        (ok, out)
    }

    fn check_held(&self) {
        let held = self.session.held_bytes();
        assert!(held <= PROBE_HELD_LIMIT, "the provider holds {held} bytes");
    }
}

/// Feeds `data` in chunks whose sizes come from `sizes`, until a refusal.
fn chunked(session: &mut Checked, sizes: &[u8], mut data: &[u8]) {
    let mut sizes = sizes.iter().cycle();
    while !data.is_empty() {
        let size = usize::from(*sizes.next().unwrap_or(&255))
            .max(1)
            .min(data.len());
        let (head, tail) = data.split_at(size);
        if !session.step(head).0 {
            return;
        }
        data = tail;
    }
}

/// Splits `rest` into a chunk-size prefix and the payload.
fn split(rest: &[u8]) -> (&[u8], &[u8]) {
    let n = usize::from(rest.first().copied().unwrap_or(0) % 8);
    let rest = rest.get(1..).unwrap_or_default();
    rest.split_at(n.min(rest.len()))
}

/// A real ClientHello with bytes flipped: `rest` is (offset hi, offset lo, xor) triples.
fn mutated(hello: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut hello = hello.to_vec();
    for flip in rest.as_chunks::<3>().0.iter().take(16) {
        if hello.is_empty() {
            break;
        }
        let at = usize::from(u16::from_be_bytes([flip[0], flip[1]])) % hello.len();
        hello[at] ^= flip[2];
    }
    hello
}

/// Runs a client on `client` and a session on `server` against each other until both stop, and
/// returns the session and whether the handshake completed.
fn complete(server: &Arc<ServerConfig>, client: &Arc<rustls::ClientConfig>) -> (Checked, bool) {
    let mut session = Checked::new(server);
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
    let mut session = Checked::new(config);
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
    let mode = if mode <= 8 { mode } else { mode % 8 };
    match mode {
        0 | 1 => {
            let config = if mode == 0 { &f.plain } else { &f.ech };
            let (sizes, payload) = split(rest);
            chunked(&mut Checked::new(config), sizes, payload);
        }
        2 => {
            Checked::new(&f.plain).step(&mutated(&f.plain_hello, rest));
        }
        3 => {
            Checked::new(&f.ech).step(&mutated(&f.ech_hello, rest));
        }
        4 => {
            let mut session = Checked::new(&f.plain);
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
            Checked::new(&f.plain).step(&mutated(&f.ml_dsa_hello, rest));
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
