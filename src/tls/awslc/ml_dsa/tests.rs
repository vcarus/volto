//! The certificate and key [`MlDsaIdentity::generate`] makes, read back from DER and PEM.

use aws_lc_rs::digest;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use super::*;
use crate::tls::{Pair, check_leaf, names_not_covered};

const NAME: &str = "volto.internal";

/// A copy of the bytes of `string`.
///
/// # Safety
///
/// `string` points at a live ASN1_STRING.
unsafe fn bytes(string: *const sys::ASN1_STRING) -> Vec<u8> {
    // SAFETY: `string` is live, as the caller promises; the two getters only read it, and its data
    // is `length` bytes long.
    unsafe {
        let len = usize::try_from(sys::ASN1_STRING_length(string)).expect("a length");
        std::slice::from_raw_parts(sys::ASN1_STRING_get0_data(string), len).to_vec()
    }
}

/// A copy of the DER of `name`.
///
/// # Safety
///
/// `name` points at a live X509_NAME.
unsafe fn name_der(name: *mut sys::X509_NAME) -> Vec<u8> {
    let (mut der, mut len) = (ptr::null(), 0);
    // SAFETY: `name` is live, as the caller promises. X509_NAME_get0_der points `der` at `len`
    // bytes the name owns, which are copied before the name can change.
    unsafe {
        ffi::check(
            sys::X509_NAME_get0_der(name, &mut der, &mut len),
            "X509_NAME_get0_der",
        )
        .expect("the name's DER");
        std::slice::from_raw_parts(der, len).to_vec()
    }
}

/// `time` in seconds since the epoch.
///
/// # Safety
///
/// `time` points at a live ASN1_TIME.
unsafe fn posix(time: *const sys::ASN1_TIME) -> i64 {
    let mut out = 0;
    // SAFETY: `time` is live, as the caller promises, and the call only reads it and writes `out`.
    let rc = unsafe { sys::ASN1_TIME_to_posix(time, &mut out) };
    ffi::check(rc, "ASN1_TIME_to_posix").expect("a time");
    out
}

/// The certificate parsed from its DER is v3 with a positive 20-octet serial, `CN=volto.internal`
/// as subject and issuer, `days` days of validity from now, the four extensions of the profile with
/// their criticality, an ML-DSA key of the requested parameter set and a self-signature that
/// verifies. The private key is that certificate's, and the fingerprint is the certificate's
/// SHA-256.
#[test]
fn the_certificate_has_the_profile_and_the_key_is_its_own() {
    let days = 397;
    let default = MlDsaIdentity::generate(NAME, days).expect("default certificate");
    assert_eq!(default.algorithm(), MlDsaAlgorithm::MlDsa87);

    for (algorithm, expected_nid) in [
        (MlDsaAlgorithm::MlDsa44, sys::NID_MLDSA44),
        (MlDsaAlgorithm::MlDsa65, sys::NID_MLDSA65),
        (MlDsaAlgorithm::MlDsa87, sys::NID_MLDSA87),
    ] {
        let identity = MlDsaIdentity::generate_with(algorithm, NAME, days).expect("a certificate");
        assert_eq!(identity.algorithm(), algorithm);
        let der = CertificateDer::from_pem_slice(identity.certificate_pem().as_bytes())
            .expect("one PEM certificate");
        let cert = ffi::x509_from_der(&der).expect("AWS-LC parses the certificate");
        let x = cert.as_ptr();

        // SAFETY: every getter reads the certificate `cert` owns, and what they return lives as
        // long as `cert`.
        let (version, serial, serial_type, subject, issuer) = unsafe {
            let serial = sys::X509_get0_serialNumber(x);
            (
                sys::X509_get_version(x),
                bytes(serial),
                sys::ASN1_STRING_type(serial),
                name_der(sys::X509_get_subject_name(x)),
                name_der(sys::X509_get_issuer_name(x)),
            )
        };
        assert_eq!(version, sys::X509_VERSION_3.into(), "v3");
        assert_eq!(serial_type, sys::V_ASN1_INTEGER, "a positive INTEGER");
        assert_eq!(serial.len(), SERIAL_LEN);
        assert!(
            serial[0] != 0 && serial[0] < 0x80,
            "minimal and positive: {serial:02x?}"
        );
        // Name ::= SEQUENCE OF SET OF { OID 2.5.4.3, UTF8String }.
        let cn = [
            &[
                0x30, 0x19, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0e,
            ],
            NAME.as_bytes(),
        ]
        .concat();
        assert_eq!(subject, cn);
        assert_eq!(issuer, cn, "self-signed");

        // SAFETY: as above.
        let (not_before, not_after) = unsafe {
            (
                posix(sys::X509_get0_notBefore(x)),
                posix(sys::X509_get0_notAfter(x)),
            )
        };
        assert_eq!(not_after - not_before, i64::from(days) * 86_400);
        // AWS-LC's clock again, the one that stamped the certificate: this crate reads no wall
        // clock.
        // SAFETY: with a null time X509_gmtime_adj returns a new one set to now, freed below.
        let now = unsafe {
            let time = sys::X509_gmtime_adj(std::ptr::null_mut(), 0);
            let now = posix(time);
            sys::ASN1_TIME_free(time);
            now
        };
        assert!((0..=60).contains(&(now - not_before)), "valid from now");
        assert!(identity.not_after().ends_with('Z') && identity.not_after().len() == 20);

        let san = [&[0x30, 0x10, 0x82, 0x0e], NAME.as_bytes()].concat();
        let expected: [(c_int, bool, &[u8]); 4] = [
            (sys::NID_basic_constraints, true, &[0x30, 0x00]),
            (sys::NID_key_usage, true, &[0x03, 0x02, 0x07, 0x80]),
            (
                sys::NID_ext_key_usage,
                false,
                &[
                    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
                ],
            ),
            (sys::NID_subject_alt_name, false, &san),
        ];
        // SAFETY: as above; X509_get_ext returns an extension the certificate owns.
        unsafe {
            assert_eq!(sys::X509_get_ext_count(x), 4, "no other extension");
            for (nid, critical, value) in expected {
                let at = sys::X509_get_ext_by_NID(x, nid, -1);
                assert!(at >= 0, "extension {nid}");
                let extension = sys::X509_get_ext(x, at);
                assert_eq!(
                    sys::X509_EXTENSION_get_critical(extension) == 1,
                    critical,
                    "{nid}"
                );
                assert_eq!(
                    bytes(sys::X509_EXTENSION_get_data(extension)),
                    value,
                    "{nid}"
                );
            }
        }

        let key =
            PrivateKeyDer::from_pem_slice(identity.key_pem().as_bytes()).expect("one PEM key");
        assert!(matches!(key, PrivateKeyDer::Pkcs8(_)), "PKCS#8");
        let key = ffi::private_key_from_der(key.secret_der()).expect("AWS-LC parses the key");
        // SAFETY: `cert` and `key` are owned here; X509_get0_pubkey returns the certificate's own
        // key, and the other calls only read what they are given.
        unsafe {
            let public = sys::X509_get0_pubkey(x);
            assert_eq!(sys::EVP_PKEY_id(public), sys::EVP_PKEY_PQDSA);
            assert_eq!(
                sys::EVP_PKEY_pqdsa_get_type(public),
                expected_nid,
                "{algorithm}"
            );
            assert_eq!(
                sys::X509_verify(x, public),
                1,
                "the self-signature verifies"
            );
            assert_eq!(
                sys::X509_check_private_key(x, key.as_ptr()),
                1,
                "the key is the certificate's"
            );
        }

        let sha256 = digest::digest(&digest::SHA256, &der);
        let printed: Vec<u8> = identity
            .fingerprint()
            .split(':')
            .map(|pair| {
                assert!(
                    !pair.bytes().any(|b| b.is_ascii_lowercase()),
                    "upper case: {pair}"
                );
                u8::from_str_radix(pair, 16).expect("a hexadecimal pair")
            })
            .collect();
        assert_eq!(printed, sha256.as_ref());

        check_leaf(Pair::MlDsa, &der).expect("the leaf check startup runs passes");
        assert!(
            names_not_covered(&der, &[NAME.to_owned()]).is_empty(),
            "webpki takes the name"
        );
    }
}

/// `MlDsaAlgorithm` formats in upper case, parses case-insensitively and defaults to ML-DSA-87.
#[test]
fn algorithm_display_from_str_and_default() {
    assert_eq!(MlDsaAlgorithm::default(), MlDsaAlgorithm::MlDsa87);
    for (alg, display, lower) in [
        (MlDsaAlgorithm::MlDsa44, "ML-DSA-44", "ml-dsa-44"),
        (MlDsaAlgorithm::MlDsa65, "ML-DSA-65", "ml-dsa-65"),
        (MlDsaAlgorithm::MlDsa87, "ML-DSA-87", "ml-dsa-87"),
    ] {
        assert_eq!(alg.to_string(), display);
        assert_eq!(lower.parse::<MlDsaAlgorithm>().expect("lower"), alg);
        assert_eq!(display.parse::<MlDsaAlgorithm>().expect("upper"), alg);
    }
    assert!("ml-dsa-99".parse::<MlDsaAlgorithm>().is_err());
    assert!("".parse::<MlDsaAlgorithm>().is_err());
}

/// A name that is not a DNS name, or that a common name cannot hold, is refused before any key is
/// made.
#[test]
fn a_name_that_is_not_a_dns_name_is_refused() {
    for name in [
        "",
        "192.0.2.1",
        "a,DNS:b.example",
        "a:b.example",
        "volto internal",
        "volto.internal.",
        "_a.volto.internal",
    ] {
        let error = MlDsaIdentity::generate(name, 1).err().expect(name);
        assert!(
            error.to_string().contains("is not a DNS name"),
            "{name}: {error:#}"
        );
    }
    let long = format!("{}.example", "a".repeat(60));
    let error = MlDsaIdentity::generate(&long, 1).err().expect("too long");
    assert!(error.to_string().contains("64 characters"), "{error:#}");
}
