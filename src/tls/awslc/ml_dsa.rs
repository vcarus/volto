//! A new self-signed ML-DSA certificate and its private key, the pair `server.ml_dsa_cert` and
//! `server.ml_dsa_key` name, made with AWS-LC so that a host whose OpenSSL is older than 3.5 can
//! make it.

use std::ffi::{CStr, CString, c_int};
use std::fmt;
use std::ptr;
use std::str::FromStr;

use anyhow::{Result, bail, ensure};
use aws_lc_rs::digest;
use aws_lc_sys as sys;
use zeroize::Zeroizing;

use super::ech::{pem_block, pem_block_len};
use super::ffi::{self, Extension, KeyCtx, OpensslBytes, PrivateKey, X509};

/// One of the three FIPS 204 ML-DSA parameter sets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MlDsaAlgorithm {
    /// ML-DSA-44 (FIPS 204 category 2).
    #[serde(rename = "ml-dsa-44")]
    MlDsa44,
    /// ML-DSA-65 (FIPS 204 category 3).
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    /// ML-DSA-87 (FIPS 204 category 5), the default of `volto ml-dsa-keygen`.
    #[default]
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
}

const _: () = assert!(sys::SSL_SIGN_MLDSA44 == 0x0904);
const _: () = assert!(sys::SSL_SIGN_MLDSA65 == 0x0905);
const _: () = assert!(sys::SSL_SIGN_MLDSA87 == 0x0906);

impl MlDsaAlgorithm {
    /// The AWS-LC NID for this parameter set, passed to `EVP_PKEY_CTX_pqdsa_set_params`.
    pub(super) const fn nid(self) -> c_int {
        match self {
            Self::MlDsa44 => sys::NID_MLDSA44,
            Self::MlDsa65 => sys::NID_MLDSA65,
            Self::MlDsa87 => sys::NID_MLDSA87,
        }
    }

    /// The TLS 1.3 signature scheme code point (`SSL_SIGN_MLDSA*`) for this parameter set.
    pub(super) const fn ssl_sign_id(self) -> u16 {
        match self {
            Self::MlDsa44 => 0x0904,
            Self::MlDsa65 => 0x0905,
            Self::MlDsa87 => 0x0906,
        }
    }
}

impl fmt::Display for MlDsaAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MlDsa44 => f.write_str("ML-DSA-44"),
            Self::MlDsa65 => f.write_str("ML-DSA-65"),
            Self::MlDsa87 => f.write_str("ML-DSA-87"),
        }
    }
}

impl FromStr for MlDsaAlgorithm {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        if s.eq_ignore_ascii_case("ml-dsa-44") {
            Ok(Self::MlDsa44)
        } else if s.eq_ignore_ascii_case("ml-dsa-65") {
            Ok(Self::MlDsa65)
        } else if s.eq_ignore_ascii_case("ml-dsa-87") {
            Ok(Self::MlDsa87)
        } else {
            bail!("unknown ML-DSA algorithm {s:?}: expected ml-dsa-44, ml-dsa-65 or ml-dsa-87")
        }
    }
}

/// The length of the serial number in octets, the most RFC 5280 §4.1.2.2 allows.
const SERIAL_LEN: usize = 20;

/// The longest common name an X.509 name holds (`ub-common-name` in RFC 5280 Appendix A.1).
const MAX_COMMON_NAME: usize = 64;

/// The extensions every certificate gets, in the syntax `X509V3_EXT_nconf_nid` reads, beside the
/// subjectAltName. The profile is that of the `openssl req` command `docs/deployment.md` gives for
/// a self-signed classical certificate.
const EXTENSIONS: [(c_int, &CStr); 3] = [
    (sys::NID_basic_constraints, c"critical,CA:FALSE"),
    (sys::NID_key_usage, c"critical,digitalSignature"),
    (sys::NID_ext_key_usage, c"serverAuth"),
];

/// A self-signed ML-DSA certificate for one DNS name and its private key.
pub struct MlDsaIdentity {
    /// The ML-DSA parameter set of the key and signature.
    algorithm: MlDsaAlgorithm,
    /// The certificate, as DER.
    cert: Vec<u8>,
    /// The private key as PKCS#8 DER, which `EVP_marshal_private_key` writes in the seed form.
    /// `OPENSSL_free` clears the buffer before it frees it (`crypto/mem.c`).
    key: OpensslBytes,
    /// The certificate's notAfter, as RFC 3339 writes a UTC time.
    not_after: String,
}

impl MlDsaIdentity {
    /// Makes a new ML-DSA-87 key and a certificate for `name`, valid from now for `days` days.
    ///
    /// The certificate is X.509 v3 with a random positive serial number, `CN=<name>` as subject
    /// and issuer, `name` as its one DNS subjectAltName, and the extensions in `EXTENSIONS`.
    pub fn generate(name: &str, days: u16) -> Result<Self> {
        Self::generate_with(MlDsaAlgorithm::MlDsa87, name, days)
    }

    /// Makes a new key of `algorithm` and a certificate for `name`, valid from now for `days`
    /// days.
    ///
    /// The certificate is X.509 v3 with a random positive serial number, `CN=<name>` as subject
    /// and issuer, `name` as its one DNS subjectAltName, and the extensions in `EXTENSIONS`.
    pub fn generate_with(algorithm: MlDsaAlgorithm, name: &str, days: u16) -> Result<Self> {
        // The name goes into a string `X509V3_EXT_nconf_nid` parses, where a comma or a colon
        // would change what it means. Reject trailing root dots and underscores too, because
        // `webpki` refuses both in an RFC 5280 SAN `dNSName` (`names_not_covered`).
        ensure!(
            !name.ends_with('.') && !name.contains('_') && crate::names::host_name(name).is_some(),
            "{name:?} is not a DNS name"
        );
        ensure!(
            name.len() <= MAX_COMMON_NAME,
            "{name:?} is longer than the {MAX_COMMON_NAME} characters a common name holds"
        );
        ffi::clear_errors();
        let key = ml_dsa_key(algorithm)?;
        let cert = self_signed(name, days, &key)?;
        Ok(Self {
            algorithm,
            cert: to_der(&cert)?,
            key: private_key_der(&key)?,
            not_after: not_after(&cert)?,
        })
    }

    /// The ML-DSA parameter set of the key and certificate.
    pub fn algorithm(&self) -> MlDsaAlgorithm {
        self.algorithm
    }

    /// The certificate as one PEM `CERTIFICATE` block.
    pub fn certificate_pem(&self) -> String {
        let mut out = String::with_capacity(pem_block_len("CERTIFICATE", self.cert.len()));
        pem_block(&mut out, "CERTIFICATE", &self.cert);
        out
    }

    /// The private key as one PEM `PRIVATE KEY` block, PKCS#8.
    pub fn key_pem(&self) -> Zeroizing<String> {
        let der = self.key.as_slice();
        // Sized before the first byte is written, so that no reallocation leaves a copy of the
        // key's base64 behind in freed memory.
        let mut out = Zeroizing::new(String::with_capacity(pem_block_len(
            "PRIVATE KEY",
            der.len(),
        )));
        pem_block(&mut out, "PRIVATE KEY", der);
        out
    }

    /// The SHA-256 fingerprint of the certificate, in the form `openssl x509 -fingerprint -sha256`
    /// prints: upper-case hexadecimal pairs separated by colons.
    pub fn fingerprint(&self) -> String {
        digest::digest(&digest::SHA256, &self.cert)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// When the certificate expires, as RFC 3339 writes a UTC time (`2036-12-08T10:00:00Z`).
    pub fn not_after(&self) -> &str {
        &self.not_after
    }
}

/// A new ML-DSA key of `algorithm`.
fn ml_dsa_key(algorithm: MlDsaAlgorithm) -> Result<PrivateKey> {
    // SAFETY: EVP_PKEY_CTX_new_id takes a key type and no engine, and returns a new owned context
    // or null.
    let ctx = unsafe {
        KeyCtx::from_ptr(
            sys::EVP_PKEY_CTX_new_id(sys::EVP_PKEY_PQDSA, ptr::null_mut()),
            "EVP_PKEY_CTX_new_id",
        )
    }?;
    // SAFETY: `ctx` is a live context owned here.
    let rc = unsafe { sys::EVP_PKEY_keygen_init(ctx.as_ptr()) };
    ffi::check(rc, "EVP_PKEY_keygen_init")?;
    // SAFETY: `ctx` was set up for key generation just above, which is what this call configures.
    let rc = unsafe { sys::EVP_PKEY_CTX_pqdsa_set_params(ctx.as_ptr(), algorithm.nid()) };
    ffi::check(rc, "EVP_PKEY_CTX_pqdsa_set_params")?;
    let mut key = ptr::null_mut();
    // SAFETY: `ctx` is set up for `algorithm`. With `key` null, EVP_PKEY_keygen stores a new owned
    // key in it, which `PrivateKey::from_ptr` then owns.
    let rc = unsafe { sys::EVP_PKEY_keygen(ctx.as_ptr(), &mut key) };
    ffi::check(rc, "EVP_PKEY_keygen")?;
    // SAFETY: EVP_PKEY_keygen succeeded and transferred ownership of `key` to us.
    unsafe { PrivateKey::from_ptr(key, "EVP_PKEY_keygen") }
}

/// The certificate for `name` on `key`, signed by `key`.
fn self_signed(name: &str, days: u16, key: &PrivateKey) -> Result<X509> {
    // SAFETY: X509_new takes nothing and returns a new, empty owned certificate or null.
    let cert = unsafe { X509::from_ptr(sys::X509_new(), "X509_new") }?;
    let x = cert.as_ptr();
    // SAFETY: `x` is the certificate owned by `cert`, which outlives every call below.
    let rc = unsafe { sys::X509_set_version(x, sys::X509_VERSION_3.into()) };
    ffi::check(rc, "X509_set_version")?;

    let mut serial = [0u8; SERIAL_LEN];
    crate::tls::random_bytes(&mut serial)?;
    // The top bit clear keeps the INTEGER positive. The next bit set keeps the first octet
    // nonzero, so the bytes are the INTEGER's minimal encoding as they stand.
    serial[0] = (serial[0] & 0x7f) | 0x40;
    // SAFETY: X509_get_serialNumber returns the certificate's own INTEGER, which ASN1_STRING_set
    // copies `serial.len()` readable bytes into.
    let rc = unsafe {
        sys::ASN1_STRING_set(
            sys::X509_get_serialNumber(x),
            serial.as_ptr().cast(),
            sys::ossl_ssize_t::try_from(serial.len())?,
        )
    };
    ffi::check(rc, "ASN1_STRING_set")?;

    // SAFETY: X509_get_subject_name returns the certificate's own name. X509_NAME_add_entry_by_NID
    // copies `name.len()` readable bytes from `name` into a new entry at the end (`loc` -1).
    // X509_set_issuer_name copies the subject into the issuer.
    unsafe {
        let subject = sys::X509_get_subject_name(x);
        let rc = sys::X509_NAME_add_entry_by_NID(
            subject,
            sys::NID_commonName,
            sys::MBSTRING_UTF8,
            name.as_ptr(),
            sys::ossl_ssize_t::try_from(name.len())?,
            -1,
            0,
        );
        ffi::check(rc, "X509_NAME_add_entry_by_NID")?;
        ffi::check(
            sys::X509_set_issuer_name(x, subject),
            "X509_set_issuer_name",
        )?;
    }

    // AWS-LC stamps notBefore with its own reading of the clock, and notAfter is counted from the
    // value it wrote. So the validity is `days` days to the second, and this crate reads no wall
    // clock (`tests/it_clock.rs`).
    let mut start = 0i64;
    // SAFETY: X509_getm_notBefore returns the certificate's own time. X509_gmtime_adj sets it to
    // the current time and returns it, or null on failure, and ASN1_TIME_to_posix writes its value
    // to `start`.
    let stamped = unsafe {
        let before = sys::X509_gmtime_adj(sys::X509_getm_notBefore(x), 0);
        !before.is_null() && sys::ASN1_TIME_to_posix(before, &mut start) == 1
    };
    ensure!(stamped, "X509_gmtime_adj failed: {}", ffi::error_stack());
    let start = sys::time_t::try_from(start)?;
    // SAFETY: X509_getm_notAfter returns the certificate's own time, which X509_time_adj_ex sets
    // to `start` plus `days` days and returns, or returns null on failure.
    let after =
        unsafe { sys::X509_time_adj_ex(sys::X509_getm_notAfter(x), days.into(), 0, &start) };
    ensure!(
        !after.is_null(),
        "X509_time_adj_ex failed: {}",
        ffi::error_stack()
    );

    let san = CString::new(format!("DNS:{name}"))?;
    for (nid, value) in EXTENSIONS
        .into_iter()
        .chain([(sys::NID_subject_alt_name, san.as_c_str())])
    {
        // SAFETY: `x509.h` allows a null configuration database and a null context, which only
        // formats this code does not use read. `value` is NUL-terminated. The result is a new
        // owned extension or null.
        let extension = unsafe {
            Extension::from_ptr(
                sys::X509V3_EXT_nconf_nid(ptr::null(), ptr::null(), nid, value.as_ptr()),
                "X509V3_EXT_nconf_nid",
            )
        }?;
        // SAFETY: X509_add_ext appends a copy of the extension (`loc` -1), so `extension` still
        // owns the original.
        let rc = unsafe { sys::X509_add_ext(x, extension.as_ptr(), -1) };
        ffi::check(rc, "X509_add_ext")?;
    }

    // SAFETY: `key` is a live ML-DSA key owned by the caller, and X509_set_pubkey takes a reference
    // of its own. ML-DSA signs the message itself, so X509_sign is given no digest, and writes the
    // ML-DSA OID with no parameters (`x509_digest_sign_algorithm`). It returns the signature's
    // length, or 0 on failure.
    let signed = unsafe {
        ffi::check(sys::X509_set_pubkey(x, key.as_ptr()), "X509_set_pubkey")?;
        sys::X509_sign(x, key.as_ptr(), ptr::null())
    };
    ensure!(signed > 0, "X509_sign failed: {}", ffi::error_stack());
    Ok(cert)
}

/// The DER of `cert`.
fn to_der(cert: &X509) -> Result<Vec<u8>> {
    // SAFETY: with a null output i2d_X509 only measures, and returns a negative length on failure.
    let len = unsafe { sys::i2d_X509(cert.as_ptr(), ptr::null_mut()) };
    let len = usize::try_from(len)
        .map_err(|_| anyhow::anyhow!("i2d_X509 failed: {}", ffi::error_stack()))?;
    let mut der = vec![0u8; len];
    let mut out = der.as_mut_ptr();
    // SAFETY: `der` is writable for the `len` bytes the first call measured, and i2d_X509 writes
    // that many at `out`.
    let written = unsafe { sys::i2d_X509(cert.as_ptr(), &mut out) };
    ensure!(
        usize::try_from(written) == Ok(len),
        "i2d_X509 wrote {written} bytes, not the {len} it measured"
    );
    Ok(der)
}

/// The PKCS#8 DER of `key`.
fn private_key_der(key: &PrivateKey) -> Result<OpensslBytes> {
    let mut cbb = std::mem::MaybeUninit::<sys::CBB>::uninit();
    let (mut out, mut len) = (ptr::null_mut(), 0);
    // SAFETY: CBB_zero sets the uninitialised `cbb` to the state CBB_cleanup accepts, and CBB_init
    // gives it a growing buffer. CBB_finish hands that buffer to `out` and cleans `cbb` up itself,
    // so CBB_cleanup runs only when a step before it failed.
    let ok = unsafe {
        let cbb = cbb.as_mut_ptr();
        sys::CBB_zero(cbb);
        let ok = sys::CBB_init(cbb, 0) == 1
            && sys::EVP_marshal_private_key(cbb, key.as_ptr()) == 1
            && sys::CBB_finish(cbb, &mut out, &mut len) == 1;
        if !ok {
            sys::CBB_cleanup(cbb);
        }
        ok
    };
    ensure!(ok, "EVP_marshal_private_key failed: {}", ffi::error_stack());
    // SAFETY: CBB_finish succeeded and transferred ownership of the `len`-byte OPENSSL_malloc
    // buffer at `out` to us.
    unsafe { OpensslBytes::from_raw(out, len, "CBB_finish") }
}

/// The notAfter of `cert`, as RFC 3339 writes a UTC time.
fn not_after(cert: &X509) -> Result<String> {
    // SAFETY: `sys::tm` is a C struct of integers and a raw pointer (`tm_zone`), for which all
    // zeros is a valid value.
    let mut tm: sys::tm = unsafe { std::mem::zeroed() };
    // SAFETY: X509_get0_notAfter returns the certificate's own time, and ASN1_TIME_to_tm writes
    // the calendar fields of `tm`.
    let rc = unsafe { sys::ASN1_TIME_to_tm(sys::X509_get0_notAfter(cert.as_ptr()), &mut tm) };
    ffi::check(rc, "ASN1_TIME_to_tm")?;
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    ))
}

#[cfg(test)]
mod tests;
