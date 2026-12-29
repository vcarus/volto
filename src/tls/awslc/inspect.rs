//! Static X.509 and private-key preflight inspection on AWS-LC.
//!
//! Every function here is a pure function of the certificate and key bytes on disk and never reads
//! the wall clock (`tests/it_clock.rs`).

use std::fmt::Write as _;
use std::ptr;

use anyhow::{Result, ensure};
use aws_lc_rs::digest;
use aws_lc_sys as sys;

use super::ffi::{self, X509};

/// ML-DSA raw public-key byte lengths defined by FIPS 204 Table 2, used to identify the parameter
/// set of an `EVP_PKEY_PQDSA` subject public key without consulting the issuer signature OID.
const ML_DSA_44_PUBKEY_LEN: usize = 1312;
const ML_DSA_65_PUBKEY_LEN: usize = 1952;
const ML_DSA_87_PUBKEY_LEN: usize = 2592;

/// Outcome of checking whether a private key file pairs with a leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyMatch {
    /// The private key parsed and matches the leaf certificate's public key.
    Matched,
    /// The private key parsed, or AWS-LC rejected the pairing against the leaf certificate.
    Mismatched(String),
    /// The private key file could not be read or parsed as PEM/DER.
    Unreadable(String),
}

/// Static metadata extracted from a leaf certificate without consulting the wall clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeafMetadata {
    /// Upper-case colon-separated SHA-256 fingerprint of the leaf DER.
    pub(crate) sha256: String,
    /// Human-readable public-key algorithm of the leaf certificate.
    pub(crate) algorithm: String,
    /// Leaf `notBefore` formatted as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
    pub(crate) not_before: String,
    /// Leaf `notAfter` formatted as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
    pub(crate) not_after: String,
    /// Whether `not_before < not_after` according to `ASN1_TIME_to_posix`.
    pub(crate) window_ordered: bool,
}

/// Upper-case colon-separated SHA-256 fingerprint of `der`, matching `openssl x509 -fingerprint
/// -sha256` and `MlDsaIdentity::fingerprint`.
pub(super) fn sha256_fingerprint(der: &[u8]) -> String {
    let digest = digest::digest(&digest::SHA256, der);
    let bytes = digest.as_ref();
    let mut out = String::with_capacity(bytes.len().saturating_mul(3).saturating_sub(1));
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// Formats an AWS-LC `ASN1_TIME` as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// # Safety
///
/// `time` must be null or point to a valid `ASN1_TIME` for the duration of this call.
pub(super) unsafe fn asn1_time_rfc3339(time: *const sys::ASN1_TIME) -> Result<String> {
    ensure!(!time.is_null(), "certificate is missing an ASN1_TIME field");
    // SAFETY: `sys::tm` is a C struct of integers and a raw pointer (`tm_zone`), for which all
    // zeros is a valid initial value.
    let mut tm: sys::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `time` is non-null and valid per the caller's contract, and `ASN1_TIME_to_tm` writes
    // the broken-down UTC calendar fields into `tm`.
    let rc = unsafe { sys::ASN1_TIME_to_tm(time, &mut tm) };
    ffi::check(rc, "ASN1_TIME_to_tm")?;
    // Widen calendar fields to `i64` before adding offsets so synthetic or fuzzed extreme
    // `tm_year` values cannot overflow `i32` under `overflow-checks = true`.
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        i64::from(tm.tm_year) + 1900,
        i64::from(tm.tm_mon) + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    ))
}

/// Extracts static metadata from a DER-encoded leaf certificate.
pub(crate) fn inspect_leaf_der(der: &[u8]) -> Result<LeafMetadata> {
    ffi::clear_errors();
    let cert = ffi::x509_from_der(der)?;
    let metadata = inspect_x509(&cert)?;
    ffi::clear_errors();
    Ok(LeafMetadata {
        sha256: sha256_fingerprint(der),
        ..metadata
    })
}

/// Extracts static metadata from a DER-encoded leaf certificate and checks whether `key_der`
/// matches its public key.
///
/// `key_der` is passed as `Result<&[u8], String>` so key-file read errors are reported as
/// [`KeyMatch::Unreadable`] alongside the parsed leaf metadata. No private key bytes are ever
/// included in returned strings.
pub(crate) fn inspect_leaf_and_key(
    leaf_der: &[u8],
    key_der: std::result::Result<&[u8], String>,
) -> Result<(LeafMetadata, KeyMatch)> {
    ffi::clear_errors();
    let cert = ffi::x509_from_der(leaf_der)?;
    let metadata = inspect_x509(&cert)?;
    let key_match = match key_der {
        Err(reason) => KeyMatch::Unreadable(reason),
        Ok(der) => check_key_pair(&cert, der),
    };
    ffi::clear_errors();
    Ok((
        LeafMetadata {
            sha256: sha256_fingerprint(leaf_der),
            ..metadata
        },
        key_match,
    ))
}

/// Reads algorithm and validity window fields from a parsed `X509`.
fn inspect_x509(cert: &X509) -> Result<LeafMetadata> {
    // SAFETY: `cert` owns a parsed `X509`; `X509_get0_notBefore` and `X509_get0_notAfter` return
    // borrowed pointers into `cert` valid while `cert` is alive.
    let (not_before_ptr, not_after_ptr) = unsafe {
        (
            sys::X509_get0_notBefore(cert.as_ptr()),
            sys::X509_get0_notAfter(cert.as_ptr()),
        )
    };
    // SAFETY: both pointers came from `cert` above and outlive these calls.
    let not_before = unsafe { asn1_time_rfc3339(not_before_ptr) }?;
    // SAFETY: both pointers came from `cert` above and outlive these calls.
    let not_after = unsafe { asn1_time_rfc3339(not_after_ptr) }?;
    // Convert both explicit `ASN1_TIME` fields to POSIX seconds with `ASN1_TIME_to_posix` so
    // inverted or zero-length intervals are detected statically without touching the wall clock.
    let mut before_posix = 0i64;
    let mut after_posix = 0i64;
    // SAFETY: both pointers are non-null (verified by `asn1_time_rfc3339` above) and valid.
    let window_ordered = unsafe {
        sys::ASN1_TIME_to_posix(not_before_ptr, &mut before_posix) == 1
            && sys::ASN1_TIME_to_posix(not_after_ptr, &mut after_posix) == 1
            && before_posix < after_posix
    };
    let algorithm = leaf_algorithm(cert);
    Ok(LeafMetadata {
        sha256: String::new(),
        algorithm,
        not_before,
        not_after,
        window_ordered,
    })
}

/// Human-readable public-key algorithm of `cert`.
fn leaf_algorithm(cert: &X509) -> String {
    // SAFETY: `cert` owns a parsed `X509`; `X509_get0_pubkey` returns a borrowed pointer or null.
    let pubkey = unsafe { sys::X509_get0_pubkey(cert.as_ptr()) };
    if pubkey.is_null() {
        ffi::clear_errors();
        return "other (missing public key)".to_owned();
    }
    // SAFETY: `pubkey` is non-null and owned by `cert`, which stays alive for this function.
    let key_id = unsafe { sys::EVP_PKEY_id(pubkey) };
    match key_id {
        sys::EVP_PKEY_EC => {
            // SAFETY: `pubkey` is an EC key borrowed from `cert`; the EC_KEY and EC_GROUP pointers
            // are borrowed from `pubkey` and only read.
            let curve = unsafe {
                let ec = sys::EVP_PKEY_get0_EC_KEY(pubkey);
                (!ec.is_null())
                    .then(|| sys::EC_KEY_get0_group(ec))
                    .filter(|group| !group.is_null())
                    .map(|group| sys::EC_GROUP_get_curve_name(group))
            };
            match curve {
                Some(sys::NID_secp384r1) => "ECDSA P-384".to_owned(),
                Some(sys::NID_X9_62_prime256v1) => "ECDSA P-256".to_owned(),
                Some(sys::NID_secp521r1) => "ECDSA P-521".to_owned(),
                Some(nid) => format!("ECDSA (NID {nid})"),
                None => "ECDSA".to_owned(),
            }
        }
        sys::EVP_PKEY_ED25519 => "Ed25519".to_owned(),
        sys::EVP_PKEY_RSA => {
            // SAFETY: `pubkey` is a valid borrowed `EVP_PKEY`.
            let bits = unsafe { sys::EVP_PKEY_bits(pubkey) };
            format!("RSA ({bits}-bit)")
        }
        sys::EVP_PKEY_PQDSA => {
            // SAFETY: `pubkey` is a valid borrowed `EVP_PKEY` owned by `cert`.
            unsafe { pqdsa_algorithm(pubkey) }
        }
        other => format!("other (EVP_PKEY id {other})"),
    }
}

/// Identifies the FIPS 204 ML-DSA parameter set from an `EVP_PKEY_PQDSA` public key's raw length.
///
/// # Safety
///
/// `pubkey` must be a non-null, valid `EVP_PKEY` pointer readable for the duration of this call.
unsafe fn pqdsa_algorithm(pubkey: *const sys::EVP_PKEY) -> String {
    let mut len = 0usize;
    // SAFETY: `pubkey` is valid by the caller's contract; passing a null output buffer queries the
    // raw public-key byte length without copying bytes.
    let rc = unsafe { sys::EVP_PKEY_get_raw_public_key(pubkey, ptr::null_mut(), &mut len) };
    if rc == 1 {
        match len {
            ML_DSA_44_PUBKEY_LEN => return "ML-DSA-44".to_owned(),
            ML_DSA_65_PUBKEY_LEN => return "ML-DSA-65".to_owned(),
            ML_DSA_87_PUBKEY_LEN => return "ML-DSA-87".to_owned(),
            _ => {}
        }
    }
    ffi::clear_errors();
    format!("other (EVP_PKEY id {})", sys::EVP_PKEY_PQDSA)
}

/// Parses `key_der` and verifies that it matches `cert`'s public key.
fn check_key_pair(cert: &X509, key_der: &[u8]) -> KeyMatch {
    ffi::clear_errors();
    let key = match ffi::private_key_from_der(key_der) {
        Ok(key) => key,
        Err(error) => {
            ffi::clear_errors();
            return KeyMatch::Unreadable(format!("{error:#}"));
        }
    };
    ffi::clear_errors();
    // SAFETY: `cert` and `key` own valid parsed AWS-LC objects for the duration of this call.
    let rc = unsafe { sys::X509_check_private_key(cert.as_ptr(), key.as_ptr()) };
    if rc == 1 {
        KeyMatch::Matched
    } else {
        let reason = ffi::error_stack();
        ffi::clear_errors();
        KeyMatch::Mismatched(reason)
    }
}

/// Fuzz entry point for static X.509 and private-key DER inspection, asserting output format
/// invariants and an empty AWS-LC error queue after every call.
#[doc(hidden)]
pub fn fuzz_inspect_leaf_and_key(leaf_der: &[u8], key_der: Option<&[u8]>) {
    if let Ok(meta) = inspect_leaf_der(leaf_der) {
        assert_eq!(meta.sha256.len(), 95);
        assert!(meta.not_before.ends_with('Z'));
        assert!(meta.not_after.ends_with('Z'));
    }
    // SAFETY: `ERR_peek_error` takes no arguments and inspects the calling thread's error queue.
    assert_eq!(unsafe { sys::ERR_peek_error() }, 0);

    let key_arg = key_der.ok_or_else(|| "missing".to_owned());
    if let Ok((meta, _)) = inspect_leaf_and_key(leaf_der, key_arg) {
        assert_eq!(meta.sha256.len(), 95);
        assert!(meta.not_before.ends_with('Z'));
        assert!(meta.not_after.ends_with('Z'));
    }
    // SAFETY: `ERR_peek_error` takes no arguments and inspects the calling thread's error queue.
    assert_eq!(unsafe { sys::ERR_peek_error() }, 0);
}

#[cfg(test)]
mod tests;
