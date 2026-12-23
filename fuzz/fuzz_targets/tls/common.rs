//! What the `tls` and `tls_client` targets share: the server's two certificate chains and the
//! configurations built on them, a session that checks the provider's oracles after every step, and
//! the readers of the input.

use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use volto::tls::{EchKey, PROBE_HELD_LIMIT, ProbeSession, ServerConfig, probe_server_config};

/// A self-signed ECDSA P-256 certificate for `localhost` and its key, made with openssl for these
/// targets alone. The key protects nothing: it exists so the server has something to sign with.
/// Fixed rather than generated, so the fuzz workspace needs no certificate generator of its own.
pub const CERT: &str = "\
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
pub const KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZNWZ2RuhbP989oBy
rDM3szM8Woz1meTw3/d4huYERaahRANCAAQZWobKJJ+7wmF/xnK5TekKAyaO+Zsv
++aSLDV+4a7Kvn87UUp3754gla/GNj32bLujPy9KpAlqI/h0wFxBSKkv
-----END PRIVATE KEY-----
";

/// A self-signed ML-DSA-44 certificate for `localhost` and its key, made with openssl 3.6.5 for
/// these targets alone, so the server holds an ML-DSA chain beside the classical one (D146). The
/// key protects nothing, as above. ML-DSA-44 is the smallest parameter set, and the key is in the
/// seed-only form (`-provparam ml-dsa.output_formats=seed-only`), which AWS-LC reads.
pub const ML_DSA_CERT: &str = "\
-----BEGIN CERTIFICATE-----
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
9fwAAAAAAAAAAAAAAAAAAAAQITBB
-----END CERTIFICATE-----
";
pub const ML_DSA_KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMRBCKAIKabvDY7b+hevsCKToOFEBBvprAlQDjejj4R
1Lo65xIE
-----END PRIVATE KEY-----
";

/// max_idle_timeout = 0, a valid transport parameter list.
pub const PARAMS: [u8; 3] = [0x01, 0x01, 0x00];

/// The DER of a PEM certificate.
pub fn der(cert: &str) -> Vec<u8> {
    CertificateDer::from_pem_slice(cert.as_bytes())
        .expect("a certificate")
        .to_vec()
}

/// The DER of a PEM private key.
pub fn pkcs8_der(key: &str) -> Vec<u8> {
    PrivatePkcs8KeyDer::from_pem_slice(key.as_bytes())
        .expect("a key")
        .secret_pkcs8_der()
        .to_vec()
}

/// The two server configurations the targets drive. Each holds both chains, so libssl picks one
/// from the client's `signature_algorithms` (D146).
pub struct Servers {
    /// Without an ECH key.
    pub plain: Arc<ServerConfig>,
    /// With a fresh ECH key as the only key of its set.
    pub ech: Arc<ServerConfig>,
    /// The ECHConfigList of that key.
    pub ech_list: Vec<u8>,
}

impl Servers {
    pub fn new() -> Self {
        let (cert, key, ml_dsa_cert, ml_dsa_key) = (
            der(CERT),
            pkcs8_der(KEY),
            der(ML_DSA_CERT),
            pkcs8_der(ML_DSA_KEY),
        );
        let ml_dsa = Some((ml_dsa_cert.as_slice(), ml_dsa_key.as_slice()));
        let ech_key = Arc::new(EchKey::generate("public.example", 1, 0).expect("an ECH key"));
        Self {
            plain: probe_server_config(&cert, &key, ml_dsa, None).expect("a server"),
            ech: probe_server_config(&cert, &key, ml_dsa, Some(&ech_key)).expect("an ECH server"),
            ech_list: ech_key.config_list(),
        }
    }
}

/// A session that checks the two oracles after every step.
pub struct Checked {
    pub session: ProbeSession,
    level: u8,
}

impl Checked {
    pub fn new(session: ProbeSession) -> Self {
        Self { session, level: 0 }
    }

    /// A fresh server session on `config`.
    pub fn server(config: &Arc<ServerConfig>) -> Self {
        Self::new(ProbeSession::new(config.clone(), &PARAMS).expect("a session"))
    }

    /// Reads, writes, checks. `false` once the session refused the bytes.
    ///
    /// What the session holds is checked between the read and the write, while the handshake bytes
    /// libssl queued are still in the session, and again after the write, which leaves only a
    /// server's outer ClientHello copy.
    pub fn step(&mut self, bytes: &[u8]) -> (bool, Vec<(u8, Vec<u8>)>) {
        let ok = self.session.read(bytes);
        assert!(!self.session.panicked(), "a TLS callback panicked");
        self.check_held();
        let out = if ok { self.session.write() } else { Vec::new() };
        assert!(!self.session.panicked(), "a TLS callback panicked");
        self.check_held();
        let _ = self.session.transport_parameters();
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
pub fn chunked(session: &mut Checked, sizes: &[u8], mut data: &[u8]) {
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
pub fn split(rest: &[u8]) -> (&[u8], &[u8]) {
    let n = usize::from(rest.first().copied().unwrap_or(0) % 8);
    let rest = rest.get(1..).unwrap_or_default();
    rest.split_at(n.min(rest.len()))
}

/// Real handshake bytes with bytes flipped: `rest` is (offset hi, offset lo, xor) triples.
pub fn mutated(bytes: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    for flip in rest.as_chunks::<3>().0.iter().take(16) {
        if bytes.is_empty() {
            break;
        }
        let at = usize::from(u16::from_be_bytes([flip[0], flip[1]])) % bytes.len();
        bytes[at] ^= flip[2];
    }
    bytes
}
