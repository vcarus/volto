use super::file::{single_config, x25519_from_pkcs8};
use super::*;

/// The key file's text is written into a string sized for it before the first byte, so it is never
/// moved to a larger buffer and no copy of the private key's base64 is left in a freed one.
#[test]
fn the_key_file_text_is_written_into_a_buffer_of_its_own_size() {
    for public_name in ["public.example", "a.much.longer.public.name.example"] {
        let key = EchKey::generate(public_name, 7, 0).expect("a key");
        let pem = key.to_pem();
        assert_eq!(pem.capacity(), pem.len(), "{public_name}");
    }
}

/// A generated key written out and read back is the same key: the same ECHConfigList, config_id and
/// public name, and the same file text.
#[test]
fn a_key_file_reads_back_as_the_key_that_wrote_it() {
    let key = EchKey::generate("public.example", 7, 32).expect("generate");
    let pem = key.to_pem();
    let back = EchKey::from_pem(pem.as_bytes()).expect("read back");
    assert_eq!(back.config_list(), key.config_list());
    assert_eq!(back.config_id(), 7);
    assert_eq!(back.public_name(), "public.example");
    assert_eq!(*back.to_pem(), *pem);
    assert!(
        pem.starts_with("-----BEGIN PRIVATE KEY-----\n"),
        "{}",
        &*pem
    );
    assert!(pem.contains("-----BEGIN ECHCONFIG-----\n"), "{}", &*pem);

    // Two keys differ, so the file is what pins the list.
    let other = EchKey::generate("public.example", 7, 32).expect("generate");
    assert_ne!(other.config_list(), key.config_list());
}

/// The same private bytes give the same ECHConfigList, which is what lets the fuzz target and its
/// seeds agree on a key; other bytes do not.
#[test]
fn the_same_private_bytes_give_the_same_list() {
    let key =
        |byte: u8| EchKey::from_private_bytes(&[byte; 32], "public.example", 7, 0).expect("a key");
    assert_eq!(key(0x42).config_list(), key(0x42).config_list());
    assert_ne!(key(0x42).config_list(), key(0x43).config_list());
    let pem = key(0x42).to_pem();
    let back = EchKey::from_pem(pem.as_bytes()).expect("read back");
    assert_eq!(back.config_list(), key(0x42).config_list());
}

/// The list carries what the file fixes: version 0xfe0d, the config_id, the X25519 KEM, the two
/// suites `SSL_marshal_ech_config` writes, the maximum name length and the public name.
#[test]
fn the_list_carries_the_fields_the_key_was_generated_with() {
    let key = EchKey::generate("public.example", 9, 40).expect("generate");
    let list = key.config_list();
    let config = single_config(&list).expect("one config");
    assert_eq!(config[..2], [0xfe, 0x0d]);
    assert_eq!(config[4], 9);
    assert_eq!(config[5..7], [0x00, 0x20]);
    // public_key<1..2^16-1>: 32 bytes of X25519.
    assert_eq!(config[7..9], [0x00, 0x20]);
    let rest = &config[41..];
    // (HKDF-SHA256, AES-128-GCM) and (HKDF-SHA256, ChaCha20-Poly1305).
    assert_eq!(
        rest[..10],
        [0x00, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x03]
    );
    assert_eq!(rest[10], 40);
    assert_eq!(usize::from(rest[11]), "public.example".len());
    assert_eq!(&rest[12..12 + 14], b"public.example");
    assert_eq!(rest[26..], [0x00, 0x00]);
}

/// The PKCS#8 form written for the private key is one AWS-LC's parser reads back as the same X25519
/// key.
#[test]
fn the_private_key_is_written_as_pkcs8_x25519() {
    let key = EchKey::generate("public.example", 1, 0).expect("generate");
    let mut der = X25519_PKCS8_PREFIX.to_vec();
    der.extend_from_slice(&key.private[..]);
    assert_eq!(der.len(), 48);
    assert_eq!(*x25519_from_pkcs8(&der).expect("parses"), *key.private);
}

fn file_with(key: &EchKey, list: &[u8]) -> String {
    let mut der = X25519_PKCS8_PREFIX.to_vec();
    der.extend_from_slice(&key.private[..]);
    let mut out = String::new();
    pem_block(&mut out, "PRIVATE KEY", &der);
    pem_block(&mut out, "ECHCONFIG", list);
    out
}

#[track_caller]
fn refused(text: &str, says: &str) {
    let error = EchKey::from_pem(text.as_bytes()).expect_err("must be refused");
    let message = format!("{error:#}");
    assert!(message.contains(says), "expected {says:?} in: {message}");
}

/// Every way a key file can be wrong is refused, with a reason.
#[test]
fn a_bad_key_file_is_refused_with_its_reason() {
    let key = EchKey::generate("public.example", 1, 0).expect("generate");
    let other = EchKey::generate("public.example", 1, 0).expect("generate");
    let good = key.to_pem();

    refused("", "no PRIVATE KEY block");
    refused("not pem at all\n", "no PRIVATE KEY block");

    let only_key: String = good
        .split("-----BEGIN ECHCONFIG")
        .next()
        .unwrap_or_default()
        .to_owned();
    refused(&only_key, "no ECHCONFIG block");

    let mut key_only_list = String::new();
    pem_block(&mut key_only_list, "ECHCONFIG", &key.config_list());
    refused(&key_only_list, "no PRIVATE KEY block");

    // Two of a block.
    refused(
        &format!("{}{}", *good, key_only_list),
        "more than one ECHCONFIG",
    );
    refused(
        &format!("{}{}", only_key, *good),
        "more than one PRIVATE KEY",
    );

    // A block of another kind.
    let mut cert = String::new();
    pem_block(&mut cert, "CERTIFICATE", b"anything");
    refused(&format!("{}{cert}", *good), "Certificate");

    // The key of one ECHConfig with the ECHConfig of another.
    refused(
        &file_with(&key, &other.config_list()),
        "do not form a usable ECH key",
    );

    // A list whose length field lies, and a list with two configs.
    let mut list = key.config_list();
    list[1] ^= 1;
    refused(&file_with(&key, &list), "length field does not match");
    let mut two = key.config().to_vec();
    two.extend_from_slice(key.config());
    let mut list = u16::try_from(two.len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    list.extend_from_slice(&two);
    refused(&file_with(&key, &list), "more than one ECHConfig");

    // A version this server does not read.
    let mut config = key.config().to_vec();
    config[1] = 0x0c;
    let mut list = u16::try_from(config.len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    list.extend_from_slice(&config);
    refused(&file_with(&key, &list), "version 0xfe0c");

    // A private key that is not X25519.
    let ecdsa = rcgen::KeyPair::generate().expect("an ECDSA key");
    let mut text = String::new();
    pem_block(&mut text, "PRIVATE KEY", &ecdsa.serialize_der());
    pem_block(&mut text, "ECHCONFIG", &key.config_list());
    refused(&text, "not an X25519 key");
}

/// A refused key file reports only its own AWS-LC errors. An error an earlier call left on the
/// thread's queue is not reported as its cause: here the one aws-lc-rs leaves when a packet does
/// not open.
#[test]
fn a_refused_key_file_reports_no_stale_error() {
    use crate::quicapi::crypto::PacketKey as _;

    let key = EchKey::generate("public.example", 1, 0).expect("generate");
    let other = EchKey::generate("public.example", 1, 0).expect("generate");
    let keys = crate::tls::client_initial_keys(&[0u8; 8]);
    let mut payload = bytes::BytesMut::from(&[0u8; 32][..]);
    assert!(keys.packet.decrypt(0, &[0xc0], &mut payload).is_err());

    let error = EchKey::from_pem(file_with(&key, &other.config_list()).as_bytes())
        .expect_err("the key of one ECHConfig with the ECHConfig of another");
    let message = format!("{error:#}");
    assert!(message.contains("SSL_ECH_KEYS_add failed"), "{message}");
    assert!(!message.contains("BAD_DECRYPT"), "{message}");
}

/// A set picks its key by config_id and refuses a previous key that shares the current key's.
#[test]
fn a_key_set_picks_by_config_id_and_refuses_one_config_id_twice() {
    let current = Arc::new(EchKey::generate("public.example", 2, 0).expect("a key"));
    let previous = Arc::new(EchKey::generate("public.example", 1, 0).expect("a key"));
    let alone = EchKeySet::new(current.clone());
    let both = EchKeySet::new(current.clone())
        .with_previous(previous.clone())
        .expect("two config_ids");
    assert!(alone.by_config_id(1).is_none());
    assert!(
        both.by_config_id(1)
            .is_some_and(|key| key.config_list() == previous.config_list())
    );
    assert!(
        both.by_config_id(2)
            .is_some_and(|key| key.config_list() == current.config_list())
    );
    assert!(both.by_config_id(3).is_none());

    let twin = Arc::new(EchKey::generate("public.example", 2, 0).expect("a key"));
    let error = EchKeySet::new(current.clone())
        .with_previous(twin.clone())
        .expect_err("one config_id twice");
    let message = format!("{error:#}");
    assert!(
        message.contains("config_id 2") && message.contains("another config_id"),
        "{message}"
    );
}

/// A previous key file that does not load is reported under its own configuration key.
#[test]
fn a_bad_previous_key_file_is_named_by_its_own_key() {
    let dir = crate::tls::tests::scratch();
    let current = dir.join("ech.pem");
    let previous = dir.join("ech-old.pem");
    std::fs::write(
        &current,
        EchKey::generate("public.example", 2, 0)
            .expect("a key")
            .to_pem()
            .as_bytes(),
    )
    .expect("write the current key");
    std::fs::write(&previous, "not a key file\n").expect("write the previous key");
    let error = EchKeySet::load(&current, Some(&previous)).expect_err("a bad previous key");
    let message = format!("{error:#}");
    assert!(
        message.starts_with(&format!("server.ech_previous_key = {}", previous.display())),
        "{message}"
    );
    assert!(EchKeySet::load(&current, None).is_ok());
    std::fs::remove_dir_all(&dir).expect("clean up");
}

/// The public name rules of RFC 9849 §6.1.7, each one red on its own row.
#[test]
fn public_names_a_client_would_ignore_are_refused() {
    for good in [
        "public.example",
        "a",
        "a-b.example",
        "xn--bcher-kva.example",
        "host1.example",
        "example.0a",
        "0x1g",
    ] {
        check_public_name(good).unwrap_or_else(|e| panic!("{good:?} refused: {e:#}"));
        EchKey::generate(good, 1, 0).unwrap_or_else(|e| panic!("{good:?}: {e:#}"));
    }
    let hpke = EchKey::generate("public.example", 1, 0)
        .expect("generate")
        .hpke;
    let long_label = "a".repeat(64);
    let long_name = format!("{}.example", vec!["a".repeat(63); 4].join("."));
    for (bad, says) in [
        ("", "empty"),
        (".example", "begins or ends with a dot"),
        ("example.", "begins or ends with a dot"),
        ("a..example", "empty label"),
        (long_label.as_str(), "longer than 63"),
        (long_name.as_str(), "at most 255"),
        ("under_score.example", "outside ASCII"),
        ("caf\u{e9}.example", "outside ASCII"),
        ("-a.example", "begins or ends with '-'"),
        ("a-.example", "begins or ends with '-'"),
        ("192.0.2.1", "numeric label"),
        ("host.123", "numeric label"),
        ("host.0x1f", "numeric label"),
        ("host.0X", "numeric label"),
    ] {
        let error = check_public_name(bad).expect_err(bad);
        assert!(format!("{error}").contains(says), "{bad:?}: {error}");
        // AWS-LC refuses the same names, so the check is no stricter than what
        // `SSL_marshal_ech_config` does on its own.
        assert!(EchKey::generate(bad, 1, 0).is_err(), "{bad:?}");
        assert!(
            marshal_config(&hpke, 1, bad, 0).is_err(),
            "AWS-LC took {bad:?}"
        );
    }
}

/// Seals a synthetic outer ClientHello body of `body_len` bytes carrying an ECH payload of
/// `payload_len` bytes (plaintext plus 16-byte AES-128-GCM tag) under `key`, exercising both the
/// stack fast path and the heap fallback of [`EchKey::opens`].
fn seal_synthetic_ech(key: &EchKey, body_len: usize, payload_len: usize) -> (Vec<u8>, EchOuter) {
    const TAG_LEN: usize = 16;
    assert!(payload_len >= TAG_LEN);
    assert!(body_len >= 32 + payload_len);
    let peer_pub = &key.config()[9..41];
    let mut enc = [0u8; 32];
    let mut enc_len = 0usize;
    let plaintext = vec![0x5au8; payload_len - TAG_LEN];
    let mut body = vec![0xa5u8; body_len];
    let enc_range = 0..32;
    let payload_range = (body_len - payload_len)..body_len;

    // SAFETY: `ctx` is a fresh owned HPKE context; the KEM/KDF/AEAD pointers are static AWS-LC
    // tables; `peer_pub` (32 bytes), `key.info`, `plaintext`, and `aad` are valid readable slices,
    // and `enc` and `ciphertext` are valid writable buffers of the lengths passed beside them.
    let sealed = unsafe {
        let ctx = HpkeCtx::from_ptr(sys::EVP_HPKE_CTX_new(), "EVP_HPKE_CTX_new").expect("ctx");
        assert_eq!(
            sys::EVP_HPKE_CTX_setup_sender(
                ctx.as_ptr(),
                enc.as_mut_ptr(),
                &mut enc_len,
                enc.len(),
                sys::EVP_hpke_x25519_hkdf_sha256(),
                sys::EVP_hpke_hkdf_sha256(),
                sys::EVP_hpke_aes_128_gcm(),
                peer_pub.as_ptr(),
                peer_pub.len(),
                key.info.as_ptr(),
                key.info.len(),
            ),
            1
        );
        assert_eq!(enc_len, 32);
        body[enc_range.clone()].copy_from_slice(&enc);
        body[payload_range.clone()].fill(0);
        let mut ciphertext = vec![0u8; payload_len];
        let mut out_len = 0usize;
        assert_eq!(
            sys::EVP_HPKE_CTX_seal(
                ctx.as_ptr(),
                ciphertext.as_mut_ptr(),
                &mut out_len,
                ciphertext.len(),
                plaintext.as_ptr(),
                plaintext.len(),
                body.as_ptr(),
                body.len(),
            ),
            1
        );
        assert_eq!(out_len, payload_len);
        ciphertext
    };
    body[payload_range.clone()].copy_from_slice(&sealed);
    let ech = EchOuter {
        kdf: 0x0001,
        aead: 0x0001,
        config_id: key.config_id(),
        enc: enc_range,
        payload: payload_range,
    };
    (body, ech)
}

/// [`EchKey::opens`] succeeds and detects tampering identically across the stack fast path
/// (`body.len() <= 4096`, `payload.len() <= 1024`), exact stack boundaries, and heap fallbacks.
#[test]
fn ech_opens_matches_across_stack_fast_path_and_heap_fallbacks() {
    let key = EchKey::generate("public.example", 7, 0).expect("generate");
    for (body_len, payload_len) in [
        (256, 64),
        (4096, 1024),
        (4097, 64),
        (2048, 1025),
        (5000, 1500),
    ] {
        let (mut body, ech) = seal_synthetic_ech(&key, body_len, payload_len);
        assert!(
            key.opens(&body, &ech),
            "authentic ECH must open for body={body_len}, payload={payload_len}"
        );
        body[32] ^= 0x01;
        assert!(
            !key.opens(&body, &ech),
            "tampered AAD must fail for body={body_len}, payload={payload_len}"
        );
        body[32] ^= 0x01;
        let last = body.len() - 1;
        body[last] ^= 0x01;
        assert!(
            !key.opens(&body, &ech),
            "tampered payload must fail for body={body_len}, payload={payload_len}"
        );
    }
}
