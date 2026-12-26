//! Values from RFC 9001 Appendix A, copied from `dev_docs/rfc/rfc9001.txt`.

use super::super::tests::hex;
use super::*;

const CID: &str = "8394c8f03e515708";

/// A.1: client_initial_secret and server_initial_secret, and the key, iv and hp of each.
#[test]
fn initial_secrets_and_keys_match_appendix_a1() {
    let (client, server) = initial_secrets(Version::V1, &hex(CID));
    assert_eq!(
        client.as_bytes(),
        hex("c00cf151ca5be075ed0ebfb5c80323c4 2d6b7db67881289af4008f1f6c357aea")
    );
    assert_eq!(
        server.as_bytes(),
        hex("3c199828fd139efd216c155ad844cc81 fb82fa8d7446fa7d78be803acdda951b")
    );

    let expand = |secret: &Secret, label: &[u8], len: usize| {
        let mut out = vec![0u8; len];
        expand_label(secret.suite.hkdf(), secret.as_bytes(), label, &mut out);
        out
    };
    assert_eq!(
        expand(&client, b"quic key", 16),
        hex("1f369613dd76d5467730efcbe3b1a22d")
    );
    assert_eq!(
        expand(&client, b"quic iv", 12),
        hex("fa044b2f42a3fd3b46fb255c")
    );
    assert_eq!(
        expand(&client, b"quic hp", 16),
        hex("9f50449e04a0e810283a1e9933adedd2")
    );
    assert_eq!(
        expand(&server, b"quic key", 16),
        hex("cf3a5331653c364c88f0f379b6067e37")
    );
    assert_eq!(
        expand(&server, b"quic iv", 12),
        hex("0ac1493ca1905853b0bba03e")
    );
    assert_eq!(
        expand(&server, b"quic hp", 16),
        hex("c206b8d9b9f0f37644430b490eeaa314")
    );
}

/// A.2, header protection: "sample = d1b1c98dd7689fb8ec11d242b123dc9b", "mask = AES-ECB(hp,
/// sample)[0..4] = 437b9aec36".
#[test]
fn client_initial_header_protection_matches_appendix_a2() {
    let (client, _) = initial_secrets(Version::V1, &hex(CID));
    let header = hex("c300000001088394c8f03e5157080000449e00000002");
    let sample = hex("d1b1c98dd7689fb8ec11d242b123dc9b");
    let mut packet = header.clone();
    packet.extend_from_slice(&sample);
    // The packet number starts after the 18 header bytes before it.
    client.header_key().encrypt(18, &mut packet);
    assert_eq!(
        packet[..header.len()],
        hex("c000000001088394c8f03e5157080000449e7b9aec34")[..]
    );
    client.header_key().decrypt(18, &mut packet);
    assert_eq!(packet[..header.len()], header[..]);
}

/// A.2: the whole client Initial, sealed with the client's Initial keys, which is how
/// `gate::sealed_initial` seals a client's packet, and opened again with the same keys, which is
/// how the socket gate opens one (`tls::client_initial_keys` is this call).
#[test]
fn client_initial_packet_matches_appendix_a2() {
    let keys = client_initial_keys(Version::V1, &hex(CID));
    let header = hex("c300000001088394c8f03e5157080000449e00000002");
    let mut payload = hex(
        "060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
         04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
         616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
         04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
         baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
         0d0010000e0403050306030203080408 050806002d00020101001c0002400100
         3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
         75300901100f088394c8f03e51570806 048000ffff",
    );
    // "plus enough PADDING frames to make a 1162-byte payload"
    payload.resize(1162, 0);
    let mut packet = header.clone();
    packet.extend_from_slice(&payload);
    packet.extend_from_slice(&[0u8; 16]);
    keys.packet.encrypt(2, &mut packet, header.len());
    // The packet number is the last four header bytes.
    keys.header.encrypt(header.len() - 4, &mut packet);
    assert_eq!(
        packet,
        hex(
            "c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
             d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
             1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
             8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
             30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
             457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
             4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
             4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
             485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
             059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
             7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
             9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
             be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
             68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
             c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
             f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
             291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
             25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
             14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
             ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
             e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
             c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
             203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
             cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
             fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
             a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
             90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
             162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
             40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
             6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
             8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
             be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
             54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
             760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
             f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
             056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
             7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
             e221af44860018ab0856972e194cd934"
        )
    );

    keys.header.decrypt(header.len() - 4, &mut packet);
    assert_eq!(packet[..header.len()], header[..]);
    let mut body = BytesMut::from(&packet[header.len()..]);
    keys.packet
        .decrypt(2, &header, &mut body)
        .expect("the RFC's packet opens");
    assert_eq!(&body[..], &payload[..]);

    // `decrypt_in_place` opens the same ciphertext without `BytesMut` and rejects a tampered tag.
    let mut slice_body = packet[header.len()..].to_vec();
    let plain_len = keys
        .packet
        .decrypt_in_place(2, &header, &mut slice_body)
        .expect("in-place decrypt opens the RFC's packet");
    assert_eq!(&slice_body[..plain_len], &payload[..]);

    let mut tampered = packet[header.len()..].to_vec();
    *tampered.last_mut().expect("non-empty") ^= 0x80;
    assert!(
        keys.packet
            .decrypt_in_place(2, &header, &mut tampered)
            .is_err()
    );
}

/// A.3: the whole server Initial, sealed with the server Initial keys through the trait objects
/// quinn calls.
#[test]
fn server_initial_packet_matches_appendix_a3() {
    let keys = initial_keys(Version::V1, &hex(CID), Side::Server);
    let header = hex("c1000000010008f067a5502a4262b50040750001");
    let payload = hex(
        "02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
         88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
         0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
         020304",
    );
    let mut packet = header.clone();
    packet.extend_from_slice(&payload);
    packet.extend_from_slice(&[0u8; 16]);
    keys.packet.local.encrypt(1, &mut packet, header.len());
    // The packet number is the last two header bytes.
    keys.header.local.encrypt(header.len() - 2, &mut packet);
    assert_eq!(
        packet,
        hex(
            "cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
             5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
             dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
             022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
             2158407dd074ee"
        )
    );

    // And back, through the client's keys.
    let client = {
        let (client, server) = initial_secrets(Version::V1, &hex(CID));
        super::keys(&client, &server)
    };
    client.header.remote.decrypt(header.len() - 2, &mut packet);
    assert_eq!(packet[..header.len()], header[..]);
    let mut body = BytesMut::from(&packet[header.len()..]);
    client
        .packet
        .remote
        .decrypt(1, &header, &mut body)
        .expect("the RFC's packet opens");
    assert_eq!(&body[..], &payload[..]);
}

/// A.4: "ff000000010008f067a5502a4262b574 6f6b656e04a265ba2eff4d829058fb3f 0f2496ba", whose last 16
/// bytes are the tag over the rest.
#[test]
fn retry_tag_matches_appendix_a4() {
    let retry = hex("ff000000010008f067a5502a4262b574 6f6b656e04a265ba2eff4d829058fb3f 0f2496ba");
    let (body, tag) = retry.split_at(retry.len() - 16);
    assert_eq!(retry_tag(Version::V1, &hex(CID), &[body])[..], tag[..]);
    // Exercises both the stack buffer (<= RETRY_STACK_BUF) and heap fallback (> RETRY_STACK_BUF)
    // paths for V1 and Draft against direct AES-128-GCM sealing.
    let cid = hex(CID);
    for version in [Version::V1, Version::Draft] {
        for len in [RETRY_STACK_BUF - cid.len() - 1, RETRY_STACK_BUF + 32] {
            let body = vec![0x5a; len];
            let got = retry_tag(version, &cid, &[&body[..16], &body[16..]]);
            let (key_bytes, nonce) = version.retry_key_and_nonce();
            let mut aad = Vec::with_capacity(1 + cid.len() + len);
            aad.push(u8::try_from(cid.len()).expect("cid len"));
            aad.extend_from_slice(&cid);
            aad.extend_from_slice(&body);
            let key = LessSafeKey::new(
                UnboundKey::new(&aead::AES_128_GCM, key_bytes).expect("16-byte key"),
            );
            let want = key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(*nonce),
                    Aad::from(&aad[..]),
                    &mut [],
                )
                .expect("seal");
            assert_eq!(got.as_slice(), want.as_ref(), "{version:?} len={len}");
        }
    }
}

/// A.5: the ChaCha20-Poly1305 short header packet, and the "quic ku" secret, which is the key
/// update this provider performs.
#[test]
fn chacha20_short_header_and_key_update_match_appendix_a5() {
    let secret = Secret::new(
        Suite::Chacha20Poly1305Sha256,
        &hex("9ac312a7f877468ebe69422748ad00a1 5443f18203a07d6060f688f30f21632b"),
    )
    .expect("32-byte secret fits");
    assert_eq!(
        secret.updated().as_bytes(),
        hex("1223504755036d556342ee9361d25342 1a826c9ecdf3c7148684b36b714881f9")
    );

    let header = hex("4200bff4");
    let mut packet = header.clone();
    packet.push(0x01);
    packet.extend_from_slice(&[0u8; 16]);
    secret
        .packet_key()
        .encrypt(654_360_564, &mut packet, header.len());
    assert_eq!(
        packet[header.len()..],
        hex("655e5cd55c41f69080575d7999c25a5bfb")[..]
    );
    // "pn_offset" is 1: an empty Destination Connection ID.
    secret.header_key().encrypt(1, &mut packet);
    assert_eq!(packet, hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));
}
