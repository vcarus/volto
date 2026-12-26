//! The server's ECH keys: each is one X25519 HPKE key and the one ECHConfig made from it, kept
//! together in one file, and [`EchKeySet`] is the current key with the previous one a rotation
//! still accepts.
//!
//! A client holds the ECHConfigList as something an operator typed in (Surge's `ech-config`), so
//! the list has to be the same on every start and after every reload. The file therefore stores the
//! ECHConfig itself, not only the private key: the config_id, the public name, the HPKE suites and
//! the maximum name length are fixed when the key is generated, and printing the list again from
//! the file gives the same bytes. Nothing in the server's configuration file can change them.
//!
//! The format is two PEM blocks, a `PRIVATE KEY` holding the X25519 key as PKCS#8 and an
//! `ECHCONFIG` holding the ECHConfigList with its one ECHConfig. That is the layout
//! rustls-pki-types reads as an "ECHConfig file" (`EchConfigListBytes::config_and_key_from_iter`),
//! which is where the `ECHCONFIG` label comes from. The [`file`](mod@file) module reads the blocks
//! itself so that a second key or a second list is refused rather than ignored.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use aws_lc_sys as sys;
use zeroize::Zeroizing;

use super::ffi::{self, EchKeys, HpkeCtx, HpkeKey, OpensslBytes};
use crate::hello::EchOuter;

/// The ECHConfig version this server writes and reads. RFC 9849 §4: "case 0xfe0d: ECHConfigContents
/// contents;".
const ECH_VERSION: u16 = 0xfe0d;

/// DHKEM(X25519, HKDF-SHA256), the only KEM AWS-LC's ECH server takes (`ECHServerConfig::Init`
/// refuses any other).
const KEM_X25519_HKDF_SHA256: u16 = 0x0020;

/// The PKCS#8 encoding of an X25519 private key, up to the 32 key bytes.
///
/// RFC 8410 §7: "To encode an EdDSA, X25519, or X448 private key, the "privateKey" field will hold
/// the encoded private key. The "privateKeyAlgorithm" field uses the AlgorithmIdentifier
/// structure." The algorithm is RFC 8410 §3's "id-X25519    OBJECT IDENTIFIER ::= { 1 3 101 110 }",
/// with no parameters, and the private key is a CurvePrivateKey (an OCTET STRING) inside the
/// privateKey OCTET STRING. As DER: SEQUENCE (46 bytes) of INTEGER 0, SEQUENCE (5 bytes) of the
/// OID 2b 65 6e, and OCTET STRING (34 bytes) of OCTET STRING (32 bytes). This is the form OpenSSL
/// writes for an X25519 key. Reading goes through AWS-LC's PKCS#8 parser, which also takes the
/// form with the optional public key.
const X25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];

/// An X25519 private key is 32 bytes.
const X25519_KEY_LEN: usize = 32;

/// The label the HPKE `info` starts with, including the zero byte after it.
///
//= https://www.rfc-editor.org/rfc/rfc9849#section-7.1
//# The info parameter to SetupBaseR is the concatenation
//# "tls ech", a zero byte, and the serialized ECHConfig.
const INFO_LABEL: &[u8; 8] = b"tls ech\0";

/// The ECH key and its ECHConfig, read from a key file or freshly generated.
pub struct EchKey {
    hpke: HpkeKey,
    /// The raw private key, kept only to write the file again.
    private: Zeroizing<[u8; X25519_KEY_LEN]>,
    /// The HPKE `info` of RFC 9849 §7.1: [`INFO_LABEL`] and then the one serialized ECHConfig
    /// (version, length, contents), which [`EchKey::config`] returns. Kept whole, so `opens` builds
    /// nothing.
    info: Vec<u8>,
    config_id: u8,
    public_name: String,
    max_name_length: u8,
    /// The ECHConfig's HPKE suites, as (KDF, AEAD) pairs.
    suites: Vec<(u16, u16)>,
}

impl std::fmt::Debug for EchKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The private key is left out on purpose.
        f.debug_struct("EchKey")
            .field("config_id", &self.config_id)
            .field("public_name", &self.public_name)
            .finish_non_exhaustive()
    }
}

impl EchKey {
    /// A new key with a new ECHConfig.
    ///
    /// `max_name_length` is the ECHConfig's `maximum_name_length`, which only steers how much a
    /// client pads its inner ClientHello. RFC 9849 §4: "If not known, this value can be set to
    /// zero."
    pub fn generate(public_name: &str, config_id: u8, max_name_length: u8) -> Result<Self> {
        // Any 32 bytes are an X25519 private key, because AWS-LC clamps the scalar where it is used
        // (`x25519_public_from_private_nohw` and the s2n-bignum path alike): it clears the three
        // low bits of byte 0 and the top bit of byte 31, and sets bit 6 of byte 31.
        let mut private = Zeroizing::new([0u8; X25519_KEY_LEN]);
        crate::tls::random_bytes(&mut private[..])?;
        Self::from_private_bytes(&private, public_name, config_id, max_name_length)
    }

    /// The key whose X25519 private key is `private`, with a new ECHConfig for it.
    ///
    /// The ECHConfig is a function of the key, the config_id, the public name and the maximum name
    /// length, so the same four give the same ECHConfigList every time. [`EchKey::generate`] calls
    /// this with a key it drew; the fuzz target `hold` and the test that writes its seeds call it
    /// with fixed bytes, so that a seed's ECH opens under the target's key.
    pub(crate) fn from_private_bytes(
        private: &[u8; X25519_KEY_LEN],
        public_name: &str,
        config_id: u8,
        max_name_length: u8,
    ) -> Result<Self> {
        ffi::clear_errors();
        check_public_name(public_name)?;
        let hpke = hpke_key(private)?;
        let config = marshal_config(&hpke, config_id, public_name, max_name_length)?;
        let fields = ConfigFields::parse(&config)?;
        Self::assemble(hpke, Zeroizing::new(*private), &config, fields)
    }

    /// The ECHConfigList a client is given: a two-byte length and the one ECHConfig. RFC 9849 §4
    /// defines the ECHConfig; the list is the `ECHConfig ECHConfigList<4..2^16-1>` its DNS and TLS
    /// uses carry.
    pub fn config_list(&self) -> Vec<u8> {
        let config = self.config();
        let len = u16::try_from(config.len())
            .expect("SSL_marshal_ech_config wrote an ECHConfig under 64 KiB");
        let mut list = Vec::with_capacity(2 + config.len());
        list.extend_from_slice(&len.to_be_bytes());
        list.extend_from_slice(config);
        list
    }

    /// [`Self::config_list`] in standard base64 with padding (RFC 4648 §4), the form Surge's
    /// `ech-config` takes.
    pub fn config_list_base64(&self) -> String {
        crate::base64::encode(&self.config_list())
    }

    /// The one serialized ECHConfig.
    fn config(&self) -> &[u8] {
        &self.info[INFO_LABEL.len()..]
    }

    /// The ECHConfig's config_id.
    pub fn config_id(&self) -> u8 {
        self.config_id
    }

    /// The ECHConfig's public name.
    pub fn public_name(&self) -> &str {
        &self.public_name
    }

    /// The ECHConfig's `maximum_name_length`.
    pub fn max_name_length(&self) -> u8 {
        self.max_name_length
    }

    /// Whether the outer ECH extension `ech` of the ClientHello body `body` opens under this key.
    ///
    /// This is the decryption libssl runs on the same bytes, done for the socket gate before libssl
    /// sees them. The checks that cost nothing come first: the config_id has to be this
    /// ECHConfig's, and the (KDF, AEAD) pair has to be one the ECHConfig lists, which RFC 9849 §7.1
    /// puts ahead of the decryption: "The server verifies that the ECHConfig supports the cipher
    /// suite indicated by the ECHClientHello.cipher_suite and that the version of ECH indicated by
    /// the client matches the ECHConfig.version. If not, the server continues to the next candidate
    /// ECHConfig." The extension names no KEM; the KEM is the ECHConfig's, and the key file is
    /// refused at load unless it is DHKEM(X25519, HKDF-SHA256). Only then does HPKE run, as
    /// RFC 9849 §7.1 gives it:
    ///
    /// ```text
    /// context = SetupBaseR(ECHClientHello.enc, skR,
    ///                      "tls ech" || 0x00 || ECHConfig)
    /// EncodedClientHelloInner = context.Open(ClientHelloOuterAAD,
    ///                                        ECHClientHello.payload)
    /// ```
    ///
    /// where the associated data is the body with the payload zeroed, RFC 9849 §5.2: "The
    /// ClientHelloOuterAAD is a serialized ClientHello structure, defined in Section 4.1.2 of
    /// \[RFC8446\] for TLS and Section 5.3 of \[RFC9147\] for DTLS, which matches the
    /// ClientHelloOuter except that the payload field of the "encrypted_client_hello" is replaced
    /// with a byte string of the same length but whose contents are zeros. This value does not
    /// include the Handshake structure's four-byte header in TLS nor the twelve-byte header in
    /// DTLS." These are the bytes libssl uses (`ECHServerConfig::SetupContext`,
    /// `ssl_client_hello_decrypt`); `ech_opens_exactly_when_libssl_accepts_it` pins the agreement.
    ///
    /// The inner ClientHello is decrypted into a buffer that is cleared on drop and is not
    /// returned: what the gate needs is whether the client holds this key. libssl decrypts it again
    /// when the handshake runs.
    pub fn opens(&self, body: &[u8], ech: &EchOuter) -> bool {
        if ech.config_id != self.config_id || !self.suites.contains(&(ech.kdf, ech.aead)) {
            return false;
        }
        let (Some(kdf), Some(aead)) = (hpke_kdf(ech.kdf), hpke_aead(ech.aead)) else {
            return false;
        };
        let (Some(enc), Some(payload)) = (body.get(ech.enc.clone()), body.get(ech.payload.clone()))
        else {
            return false;
        };

        // Typical outer ClientHellos fit within 4 KiB and encrypted inner ClientHello payloads fit
        // within 1 KiB; keep both on the stack so pre-QUIC ECH verification under quinn's
        // EndpointDriver lock allocates nothing on the common path.
        const AAD_STACK: usize = 4096;
        const INNER_STACK: usize = 1024;

        let mut aad_stack = [0u8; AAD_STACK];
        let mut aad_heap = Vec::new();
        let aad: &mut [u8] = if body.len() <= AAD_STACK {
            let slice = &mut aad_stack[..body.len()];
            slice.copy_from_slice(body);
            slice
        } else {
            aad_heap.extend_from_slice(body);
            &mut aad_heap[..]
        };
        aad[ech.payload.clone()].fill(0);

        // SAFETY: EVP_HPKE_CTX_new takes no arguments and returns a new owned context or null,
        // which `from_ptr` turns into an error.
        let Ok(ctx) = (unsafe { HpkeCtx::from_ptr(sys::EVP_HPKE_CTX_new(), "EVP_HPKE_CTX_new") })
        else {
            return false;
        };
        let mut inner_stack = Zeroizing::new([0u8; INNER_STACK]);
        let mut inner_heap = Zeroizing::new(Vec::new());
        let inner: &mut [u8] = if payload.len() <= INNER_STACK {
            &mut inner_stack[..payload.len()]
        } else {
            inner_heap.resize(payload.len(), 0);
            &mut inner_heap[..]
        };
        let mut written = 0usize;
        // SAFETY: `ctx` is a fresh context owned here; `self.hpke` is an initialised key that
        // AWS-LC only reads; `kdf` and `aead` are static tables; `enc`, `self.info`, `payload` and
        // `aad` are readable for the lengths passed beside them, and `inner` is writable for its
        // length, which is the `max_out_len` passed. `written` receives the length AWS-LC wrote.
        // The context is freed on drop on every path.
        let opened = unsafe {
            sys::EVP_HPKE_CTX_setup_recipient(
                ctx.as_ptr(),
                self.hpke.as_ptr(),
                kdf,
                aead,
                enc.as_ptr(),
                enc.len(),
                self.info.as_ptr(),
                self.info.len(),
            ) == 1
                && sys::EVP_HPKE_CTX_open(
                    ctx.as_ptr(),
                    inner.as_mut_ptr(),
                    &mut written,
                    inner.len(),
                    payload.as_ptr(),
                    payload.len(),
                    aad.as_ptr(),
                    aad.len(),
                ) == 1
        };
        // A failure leaves its reason on this thread's error queue, which a later failure on the
        // same thread would otherwise report as its own.
        ffi::clear_errors();
        opened
    }

    /// A keys object holding this one ECHConfig as a retry config, which is AWS-LC's check of the
    /// key: the version, the KEM, every HPKE suite, every extension, and that the ECHConfig's
    /// public key is the public half of the private key (`ECHServerConfig::Init`).
    /// [`EchKeySet::ssl_keys`] builds the object the server's `SSL_CTX` takes.
    fn keys(&self) -> Result<EchKeys> {
        let keys = new_keys()?;
        self.add_to(&keys, true)?;
        Ok(keys)
    }

    /// Appends this ECHConfig and its key to `keys`, as a retry config when `retry` is set.
    ///
    /// `ssl.h`, `SSL_ECH_KEYS_add`: "If |is_retry_config| is non-zero, this config will be returned
    /// to the client on configuration mismatch."
    fn add_to(&self, keys: &EchKeys, retry: bool) -> Result<()> {
        // SAFETY: `keys` is a set no `SSL_CTX` holds yet, which is the state `SSL_ECH_KEYS_add`
        // requires ("This configuration must be completed before setting |keys| on an |SSL_CTX|");
        // the config buffer and the HPKE key are valid for the call. AWS-LC parses and copies the
        // config and takes its own copy of the key.
        let rc = unsafe {
            sys::SSL_ECH_KEYS_add(
                keys.as_ptr(),
                std::ffi::c_int::from(retry),
                self.config().as_ptr(),
                self.config().len(),
                self.hpke.as_ptr(),
            )
        };
        ffi::check(rc, "SSL_ECH_KEYS_add")
    }
}

/// A new, empty keys object.
fn new_keys() -> Result<EchKeys> {
    // SAFETY: SSL_ECH_KEYS_new takes no arguments and returns a new owned set or null, which
    // `from_ptr` turns into an error.
    unsafe { EchKeys::from_ptr(sys::SSL_ECH_KEYS_new(), "SSL_ECH_KEYS_new") }
}

/// The ECH keys the server accepts: the current key, whose ECHConfigList the clients are given, and
/// during a rotation the previous one, which is still accepted and is no longer handed out.
///
/// The two keys have different config_ids, which [`EchKeySet::with_previous`] checks. So the
/// config_id a ClientHello names picks at most one key, the socket gate opens an ECH extension with
/// that key alone, and a first flight costs at most one HPKE open with one key or with two (D115).
/// RFC 9849 §4.1 recommends the same for the same reason: "the client-facing server SHOULD allocate
/// distinct config_id values for each ECHConfig in its known set." Refusing a shared config_id,
/// where the RFC would try both keys, is our own rule.
#[derive(Debug)]
pub struct EchKeySet {
    current: Arc<EchKey>,
    previous: Option<Arc<EchKey>>,
}

impl EchKeySet {
    /// The set of `current` alone.
    pub fn new(current: Arc<EchKey>) -> Self {
        Self {
            current,
            previous: None,
        }
    }

    /// This set with `previous` accepted beside its current key.
    ///
    /// Refused when the two keys share a config_id, because the config_id is what picks the key.
    pub fn with_previous(self, previous: Arc<EchKey>) -> Result<Self> {
        let id = self.current.config_id;
        // A refusal of what the two files hold (`config::refused`).
        if previous.config_id == id {
            return Err(crate::config::refused(anyhow::anyhow!(
                "server.ech_key and server.ech_previous_key both have config_id {id}, and the \
                 server picks the key by its config_id: generate the new key with another \
                 config_id (volto ech-keygen --replaces)"
            )));
        }
        Ok(Self {
            previous: Some(previous),
            ..self
        })
    }

    /// Reads the key file `current` and, when given, the key file `previous`, and checks that they
    /// form a set.
    ///
    /// Errors name the file by the configuration key that names it: `server.ech_key` or
    /// `server.ech_previous_key`.
    pub(crate) fn load(current: &Path, previous: Option<&Path>) -> Result<Self> {
        let set = Self::new(Arc::new(EchKey::load(current)?));
        match previous {
            Some(path) => {
                set.with_previous(Arc::new(EchKey::load_as("server.ech_previous_key", path)?))
            }
            None => Ok(set),
        }
    }

    /// The key whose ECHConfigList the clients are given.
    pub(crate) fn current(&self) -> &Arc<EchKey> {
        &self.current
    }

    /// The key still accepted during a rotation, if there is one.
    pub(crate) fn previous(&self) -> Option<&Arc<EchKey>> {
        self.previous.as_ref()
    }

    /// Every key of the set, the current one first.
    fn all(&self) -> impl Iterator<Item = &EchKey> {
        std::iter::once(&*self.current).chain(self.previous.as_deref())
    }

    /// The key whose ECHConfig has `config_id`, if the set holds one.
    pub(crate) fn by_config_id(&self, config_id: u8) -> Option<&EchKey> {
        self.all().find(|key| key.config_id == config_id)
    }

    /// The keys object an `SSL_CTX` takes: the current key as a retry config, and the previous key,
    /// when there is one, as a key libssl decrypts with and never sends.
    ///
    /// The current key is added first. `ssl.h`, `SSL_ECH_KEYS_add`: "This function should be called
    /// successively to register each ECHConfig in decreasing order of preference." The previous key
    /// is added with `is_retry_config = 0`: the list a client is to move to is the current one.
    /// `SSL_CTX_set1_ech_keys` refuses a set without a retry config: "If |keys| does not contain
    /// any retry configs, this function will fail." The current key is always one, and RFC 9849
    /// §7.1 requires it: "If the server is configured with any ECHConfigs, it MUST include the
    /// "encrypted_client_hello" extension in its EncryptedExtensions with the "retry_configs" field
    /// set to one or more ECHConfig structures with up-to-date keys." So libssl on its own would
    /// send the current ECHConfigList to a ClientHello whose ECH extension neither key opens; the
    /// socket gate and `judge_client_hello` keep that from happening.
    pub(super) fn ssl_keys(&self) -> Result<EchKeys> {
        let keys = new_keys()?;
        self.current.add_to(&keys, true)?;
        if let Some(previous) = &self.previous {
            previous.add_to(&keys, false)?;
        }
        Ok(keys)
    }
}

/// AWS-LC's KDF table for an HPKE KDF id, if it is the one ECH uses.
///
/// HKDF-SHA256 alone, as in `ECHServerConfig::Init`, which refuses an ECHConfig naming any other
/// KDF. The id is compared with AWS-LC's own rather than with a number written here.
fn hpke_kdf(id: u16) -> Option<*const sys::EVP_HPKE_KDF> {
    // SAFETY: both functions return or read a static KDF table.
    let kdf = unsafe { sys::EVP_hpke_hkdf_sha256() };
    // SAFETY: as above.
    (unsafe { sys::EVP_HPKE_KDF_id(kdf) } == id).then_some(kdf)
}

/// AWS-LC's AEAD table for an HPKE AEAD id: the three `get_ech_aead` in
/// `ssl/encrypted_client_hello.cc` accepts.
fn hpke_aead(id: u16) -> Option<*const sys::EVP_HPKE_AEAD> {
    // SAFETY: each function returns a pointer to a static AEAD table, and `EVP_HPKE_AEAD_id` only
    // reads one.
    unsafe {
        [
            sys::EVP_hpke_aes_128_gcm(),
            sys::EVP_hpke_aes_256_gcm(),
            sys::EVP_hpke_chacha20_poly1305(),
        ]
        .into_iter()
        .find(|aead| sys::EVP_HPKE_AEAD_id(*aead) == id)
    }
}

/// One serialized ECHConfig for `hpke`, from AWS-LC's `SSL_marshal_ech_config`, which also applies
/// the public name rules of [`check_public_name`].
fn marshal_config(
    hpke: &HpkeKey,
    config_id: u8,
    public_name: &str,
    max_name_length: u8,
) -> Result<Vec<u8>> {
    let name = std::ffi::CString::new(public_name).context("the public name contains a NUL")?;
    let mut out = std::ptr::null_mut();
    let mut out_len = 0usize;
    // SAFETY: `hpke` is an initialised HPKE key, `name` a NUL-terminated string that outlives the
    // call, and both out-pointers are valid for writes. On success AWS-LC allocates the buffer that
    // `OpensslBytes` then owns and frees.
    let rc = unsafe {
        sys::SSL_marshal_ech_config(
            &mut out,
            &mut out_len,
            config_id,
            hpke.as_ptr(),
            name.as_ptr(),
            usize::from(max_name_length),
        )
    };
    ffi::check(rc, "SSL_marshal_ech_config")?;
    // SAFETY: SSL_marshal_ech_config succeeded and transferred ownership of the `out_len`-byte
    // OPENSSL_malloc buffer at `out` to us.
    let config = unsafe { OpensslBytes::from_raw(out, out_len, "SSL_marshal_ech_config") }?;
    Ok(config.as_slice().to_vec())
}

/// The DHKEM(X25519, HKDF-SHA256) HPKE key whose private key is `private`.
fn hpke_key(private: &[u8; X25519_KEY_LEN]) -> Result<HpkeKey> {
    // SAFETY: EVP_HPKE_KEY_new takes no arguments and returns a new owned key or null, which
    // `from_ptr` turns into an error.
    let hpke = unsafe { HpkeKey::from_ptr(sys::EVP_HPKE_KEY_new(), "EVP_HPKE_KEY_new") }?;
    // SAFETY: `hpke` is a fresh key owned here, the KEM table is static, and `private` holds the 32
    // bytes whose length is passed. AWS-LC copies them. A failed init cleans the key up and leaves
    // it zeroed (`hpke_key_init`), so dropping `hpke` then frees only the struct.
    let rc = unsafe {
        sys::EVP_HPKE_KEY_init(
            hpke.as_ptr(),
            sys::EVP_hpke_x25519_hkdf_sha256(),
            private.as_ptr(),
            private.len(),
        )
    };
    ffi::check(rc, "EVP_HPKE_KEY_init")?;
    Ok(hpke)
}

mod file;

use file::{ConfigFields, check_public_name};
pub use file::{EchConfigEntry, fuzz_parse_ech_config_list, summarize_ech_config_list};
pub(super) use file::{pem_block, pem_block_len};

#[cfg(test)]
mod tests;
