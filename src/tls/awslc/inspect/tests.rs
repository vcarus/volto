use proptest::prelude::*;

use super::*;

fn error_queue_empty() -> bool {
    // SAFETY: `ERR_peek_error` takes no arguments and only reads the calling thread's error queue.
    unsafe { sys::ERR_peek_error() == 0 }
}

fn cert_and_key_with_window(
    alg: &'static rcgen::SignatureAlgorithm,
    not_before: (i32, u8, u8),
    not_after: (i32, u8, u8),
) -> (Vec<u8>, Vec<u8>) {
    let mut params =
        rcgen::CertificateParams::new(vec!["proxy.example".to_owned()]).expect("params");
    params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
    params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
    let key = rcgen::KeyPair::generate_for(alg).expect("key");
    let cert = params.self_signed(&key).expect("cert");
    (cert.der().to_vec(), key.serialize_der())
}

fn cert_and_key(alg: &'static rcgen::SignatureAlgorithm) -> (Vec<u8>, Vec<u8>) {
    cert_and_key_with_window(alg, (2025, 1, 1), (2030, 1, 1))
}

fn assert_valid_metadata_shape(meta: &LeafMetadata) {
    assert_eq!(meta.sha256.len(), 95, "unexpected sha256: {}", meta.sha256);
    assert!(
        meta.not_before.ends_with('Z') && meta.not_before.contains('T'),
        "unexpected not_before: {}",
        meta.not_before
    );
    assert!(
        meta.not_after.ends_with('Z') && meta.not_after.contains('T'),
        "unexpected not_after: {}",
        meta.not_after
    );
}

#[test]
fn inspects_algorithms_validity_and_key_pairing() {
    for (alg, expected) in [
        (&rcgen::PKCS_ECDSA_P256_SHA256, "ECDSA P-256"),
        (&rcgen::PKCS_ECDSA_P384_SHA384, "ECDSA P-384"),
        (&rcgen::PKCS_ECDSA_P521_SHA512, "ECDSA P-521"),
        (&rcgen::PKCS_ED25519, "Ed25519"),
        (&rcgen::PKCS_ML_DSA_44, "ML-DSA-44"),
        (&rcgen::PKCS_ML_DSA_65, "ML-DSA-65"),
        (&rcgen::PKCS_ML_DSA_87, "ML-DSA-87"),
    ] {
        let (cert_der, key_der) = cert_and_key(alg);
        let (meta, key_match) = inspect_leaf_and_key(&cert_der, Ok(&key_der)).expect("inspect");
        assert!(error_queue_empty());
        assert_eq!(meta.algorithm, expected);
        assert_eq!(meta.not_before, "2025-01-01T00:00:00Z");
        assert_eq!(meta.not_after, "2030-01-01T00:00:00Z");
        assert!(meta.window_ordered);
        assert_eq!(meta.sha256.len(), 32 * 3 - 1);
        assert_eq!(key_match, KeyMatch::Matched);
    }

    let rsa_key =
        rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
            .expect("rsa");
    let rsa_cert = rcgen::CertificateParams::new(vec!["proxy.example".to_owned()])
        .expect("params")
        .self_signed(&rsa_key)
        .expect("cert");
    let (meta, key_match) =
        inspect_leaf_and_key(rsa_cert.der().as_ref(), Ok(&rsa_key.serialize_der()))
            .expect("inspect rsa");
    assert!(error_queue_empty());
    assert_eq!(meta.algorithm, "RSA (2048-bit)");
    assert_eq!(key_match, KeyMatch::Matched);

    let (cert_der, _) = cert_and_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let (_, other_key) = cert_and_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let (_, mismatch) = inspect_leaf_and_key(&cert_der, Ok(&other_key)).expect("mismatch");
    assert!(error_queue_empty());
    assert!(matches!(mismatch, KeyMatch::Mismatched(_)), "{mismatch:?}");

    let (_, unreadable) =
        inspect_leaf_and_key(&cert_der, Err("permission denied".to_owned())).expect("err");
    assert!(error_queue_empty());
    assert_eq!(
        unreadable,
        KeyMatch::Unreadable("permission denied".to_owned())
    );
}

/// Inverted (`not_before > not_after`) and zero-length (`not_before == not_after`) validity
/// windows report `window_ordered == false`, exact RFC 3339 strings, and leave the error queue
/// empty.
#[test]
fn inverted_and_equal_validity_windows_report_unordered() {
    let (inverted_cert, inverted_key) =
        cert_and_key_with_window(&rcgen::PKCS_ECDSA_P256_SHA256, (2030, 1, 1), (2025, 1, 1));
    let meta = inspect_leaf_der(&inverted_cert).expect("inspect inverted");
    assert!(error_queue_empty());
    assert!(!meta.window_ordered);
    assert_eq!(meta.not_before, "2030-01-01T00:00:00Z");
    assert_eq!(meta.not_after, "2025-01-01T00:00:00Z");

    let (meta, key_match) =
        inspect_leaf_and_key(&inverted_cert, Ok(&inverted_key)).expect("inspect inverted pair");
    assert!(error_queue_empty());
    assert!(!meta.window_ordered);
    assert_eq!(key_match, KeyMatch::Matched);

    let (equal_cert, equal_key) =
        cert_and_key_with_window(&rcgen::PKCS_ECDSA_P256_SHA256, (2025, 1, 1), (2025, 1, 1));
    let (meta, key_match) =
        inspect_leaf_and_key(&equal_cert, Ok(&equal_key)).expect("inspect equal pair");
    assert!(error_queue_empty());
    assert!(!meta.window_ordered);
    assert_eq!(meta.not_before, "2025-01-01T00:00:00Z");
    assert_eq!(meta.not_after, "2025-01-01T00:00:00Z");
    assert_eq!(key_match, KeyMatch::Matched);
}

/// Empty, truncated, and corrupted leaf certificate DER slices return `Err` and leave the AWS-LC
/// error queue empty.
#[test]
fn malformed_leaf_der_fails_with_clean_error_queue() {
    let (cert_der, key_der) = cert_and_key(&rcgen::PKCS_ECDSA_P256_SHA256);

    let mut bad_tag = cert_der.clone();
    bad_tag[0] ^= 0xff;
    let mut bad_len = cert_der.clone();
    bad_len[1] = 0xff;
    let mut bad_mid = cert_der.clone();
    bad_mid[cert_der.len() / 2] ^= 0xff;

    let cases: [&[u8]; 7] = [
        &[],
        &cert_der[..1],
        &cert_der[..cert_der.len() / 2],
        &cert_der[..cert_der.len() - 1],
        &bad_tag,
        &bad_len,
        &[0xff; 64],
    ];

    for bad in cases {
        assert!(inspect_leaf_der(bad).is_err(), "len {}", bad.len());
        assert!(error_queue_empty());
        assert!(
            inspect_leaf_and_key(bad, Ok(&key_der)).is_err(),
            "len {}",
            bad.len()
        );
        assert!(error_queue_empty());
    }

    // Flipping a mid-body byte may corrupt either ASN.1 structure or signature bits; either way
    // the call must not panic and must drain the error queue.
    let _ = inspect_leaf_der(&bad_mid);
    assert!(error_queue_empty());
}

/// Empty, truncated, and corrupted PKCS#8 private-key DER slices return `KeyMatch::Unreadable`
/// with a drained error queue and never echo private-key bytes in returned strings.
#[test]
fn malformed_private_key_der_reports_unreadable_without_leaking_key_bytes() {
    let (cert_der, key_der) = cert_and_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    const MARKER: &[u8] = b"PRIVATE_KEY_SECRET_SENTINEL";

    let mut bad_tag = key_der.clone();
    bad_tag[0] ^= 0xff;
    bad_tag.extend_from_slice(MARKER);

    let mut garbage = vec![0x30, 0x82, 0xff, 0xff];
    garbage.extend_from_slice(MARKER);

    let key_hex_snippet: String = key_der
        .iter()
        .skip(key_der.len() / 2)
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let key_hex_upper = key_hex_snippet.to_ascii_uppercase();

    let cases: [&[u8]; 6] = [
        &[],
        &key_der[..1],
        &key_der[..key_der.len() / 2],
        &key_der[..key_der.len() - 1],
        &bad_tag,
        &garbage,
    ];

    for bad_key in cases {
        let (meta, key_match) =
            inspect_leaf_and_key(&cert_der, Ok(bad_key)).expect("valid leaf with bad key");
        assert!(error_queue_empty());
        assert_valid_metadata_shape(&meta);
        let KeyMatch::Unreadable(reason) = key_match else {
            panic!(
                "expected Unreadable for key len {}, got {key_match:?}",
                bad_key.len()
            );
        };
        assert!(
            !reason.contains("PRIVATE_KEY_SECRET_SENTINEL"),
            "marker leaked: {reason}"
        );
        assert!(
            !reason.contains(&key_hex_snippet) && !reason.contains(&key_hex_upper),
            "key bytes leaked: {reason}"
        );
    }
}

/// Pairing a certificate with a valid private key of a different algorithm family returns
/// `KeyMatch::Mismatched` with a drained error queue in both directions.
#[test]
fn cross_algorithm_key_mismatch_reports_mismatched_with_clean_error_queue() {
    let (ecdsa_cert, ecdsa_key) = cert_and_key(&rcgen::PKCS_ECDSA_P384_SHA384);
    let (mldsa_cert, mldsa_key) = cert_and_key(&rcgen::PKCS_ML_DSA_44);

    let (meta, key_match) =
        inspect_leaf_and_key(&ecdsa_cert, Ok(&mldsa_key)).expect("ecdsa cert + mldsa key");
    assert!(error_queue_empty());
    assert_eq!(meta.algorithm, "ECDSA P-384");
    assert!(
        matches!(key_match, KeyMatch::Mismatched(_)),
        "expected Mismatched, got {key_match:?}"
    );

    let (meta, key_match) =
        inspect_leaf_and_key(&mldsa_cert, Ok(&ecdsa_key)).expect("mldsa cert + ecdsa key");
    assert!(error_queue_empty());
    assert_eq!(meta.algorithm, "ML-DSA-44");
    assert!(
        matches!(key_match, KeyMatch::Mismatched(_)),
        "expected Mismatched, got {key_match:?}"
    );
}

/// Arbitrary byte slices passed as certificate or private-key DER never panic and always leave
/// AWS-LC's thread-local error queue empty.
#[test]
fn arbitrary_der_never_panics_and_drains_error_queue() {
    proptest!(|(
        cert_der in proptest::collection::vec(any::<u8>(), 0..512),
        key_der in proptest::collection::vec(any::<u8>(), 0..512),
    )| {
        let result = inspect_leaf_der(&cert_der);
        prop_assert!(error_queue_empty());
        if let Ok(meta) = result {
            assert_valid_metadata_shape(&meta);
        }

        let pair_result = inspect_leaf_and_key(&cert_der, Ok(&key_der));
        prop_assert!(error_queue_empty());
        if let Ok((meta, _)) = pair_result {
            assert_valid_metadata_shape(&meta);
        }
    });
}

/// Single-byte flips and slice truncations of a valid certificate and private key never panic,
/// always drain AWS-LC's error queue, and preserve metadata invariants on every `Ok` result.
#[test]
fn mutated_valid_cert_and_key_never_panic_and_preserve_invariants() {
    let (valid_cert, valid_key) = cert_and_key(&rcgen::PKCS_ECDSA_P256_SHA256);

    proptest!(|(
        cert_pos: usize,
        cert_xor in 1u8..=u8::MAX,
        cert_trunc: usize,
        mutate_cert: bool,
        truncate_cert: bool,
        key_pos: usize,
        key_xor in 1u8..=u8::MAX,
        key_trunc: usize,
        mutate_key: bool,
        truncate_key: bool,
    )| {
        let mut cert = valid_cert.clone();
        if mutate_cert {
            let idx = cert_pos % cert.len();
            cert[idx] ^= cert_xor;
        }
        if truncate_cert {
            cert.truncate(cert_trunc % (cert.len() + 1));
        }

        let mut key = valid_key.clone();
        if mutate_key {
            let idx = key_pos % key.len();
            key[idx] ^= key_xor;
        }
        if truncate_key {
            key.truncate(key_trunc % (key.len() + 1));
        }

        let leaf_result = inspect_leaf_der(&cert);
        prop_assert!(error_queue_empty());
        if let Ok(meta) = leaf_result {
            assert_valid_metadata_shape(&meta);
        }

        let pair_result = inspect_leaf_and_key(&cert, Ok(&key));
        prop_assert!(error_queue_empty());
        if let Ok((meta, _)) = pair_result {
            assert_valid_metadata_shape(&meta);
        }
    });
}

/// `sha256_fingerprint` formats the exact SHA-256 digest and `asn1_time_rfc3339` handles extreme
/// GeneralizedTime year boundaries (`0000` and `9999`) without calendar arithmetic overflow.
#[test]
fn sha256_fingerprint_and_extreme_asn1_time_years_format_cleanly() {
    assert_eq!(
        sha256_fingerprint(b""),
        "E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24:\
         27:AE:41:E4:64:9B:93:4C:A4:95:99:1B:78:52:B8:55"
    );
    assert_eq!(sha256_fingerprint(b"").len(), 95);

    for (raw, expected) in [
        (c"00000101000000Z", "0000-01-01T00:00:00Z"),
        (c"99991231235959Z", "9999-12-31T23:59:59Z"),
    ] {
        // SAFETY: `ASN1_TIME_new` allocates an owned `ASN1_TIME` freed unconditionally below, and
        // `raw` is a NUL-terminated C string literal valid for the duration of the call.
        let time = unsafe { sys::ASN1_TIME_new() };
        assert!(!time.is_null());
        // SAFETY: `time` is a valid owned `ASN1_TIME` and `raw` is a valid C string.
        let set_rc = unsafe { sys::ASN1_TIME_set_string(time, raw.as_ptr()) };
        assert_eq!(set_rc, 1, "ASN1_TIME_set_string failed for {expected}");
        // SAFETY: `time` is a valid initialized `ASN1_TIME`.
        let formatted = unsafe { asn1_time_rfc3339(time) }.expect("format ASN1_TIME");
        // SAFETY: `time` was allocated by `ASN1_TIME_new` above and is not used again.
        unsafe { sys::ASN1_TIME_free(time) };
        assert_eq!(formatted, expected);
        assert!(error_queue_empty());
    }
}
