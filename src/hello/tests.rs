use super::*;

/// A ClientHello message with the given extensions block appended.
fn client_hello_message(extensions: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x00; 32]); // random
    body.push(0); // legacy_session_id
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods
    body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(extensions);

    let mut message = vec![CLIENT_HELLO];
    let length = body.len();
    message.extend_from_slice(&[
        u8::try_from(length >> 16).unwrap(),
        u8::try_from((length >> 8) & 0xff).unwrap(),
        u8::try_from(length & 0xff).unwrap(),
    ]);
    message.extend_from_slice(&body);
    message
}

/// One extension of `kind` carrying `data`.
fn extension(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = kind.to_be_bytes().to_vec();
    out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// A `server_name` extension naming `host`.
fn sni_extension(host: &str) -> Vec<u8> {
    let host = host.as_bytes();
    let mut entry = vec![HOST_NAME];
    entry.extend_from_slice(&u16::try_from(host.len()).unwrap().to_be_bytes());
    entry.extend_from_slice(host);

    let mut list = u16::try_from(entry.len()).unwrap().to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    extension(EXT_SERVER_NAME, &list)
}

/// An outer ECH extension with the given fields.
fn ech_extension(config_id: u8, enc: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut data = vec![ECH_OUTER, 0x00, 0x01, 0x00, 0x01, config_id];
    data.extend_from_slice(&u16::try_from(enc.len()).unwrap().to_be_bytes());
    data.extend_from_slice(enc);
    data.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    data.extend_from_slice(payload);
    extension(EXT_ECH, &data)
}

#[test]
fn a_client_hello_naming_a_host_is_read_back() {
    let hello = client_hello_message(&sni_extension("proxy.example"));
    assert_eq!(first_flight(&hello), FirstFlight::Named(b"proxy.example"));
}

/// The extension is found even when it is not the first one.
#[test]
fn extensions_are_walked_rather_than_assumed_to_be_in_any_order() {
    let mut extensions = vec![0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]; // supported_versions
    extensions.extend_from_slice(&sni_extension("proxy.example"));
    let hello = client_hello_message(&extensions);

    assert_eq!(first_flight(&hello), FirstFlight::Named(b"proxy.example"));
}

#[test]
fn a_complete_client_hello_without_the_extension_names_nobody() {
    let hello = client_hello_message(&[]);
    assert_eq!(first_flight(&hello), FirstFlight::Anonymous);
}

/// The fail-open branch: a first flight larger than one Initial packet.
///
/// Every prefix that stops before the message is complete has to read as truncated, whichever
/// field the cut lands in. That is what stops a large ClientHello from being refused for a name it
/// had not got to yet.
#[test]
fn a_client_hello_cut_short_is_truncated_not_anonymous() {
    let hello = client_hello_message(&sni_extension("proxy.example"));

    for cut in 0..hello.len() {
        assert_eq!(
            first_flight(&hello[..cut]),
            FirstFlight::Truncated,
            "a ClientHello cut at {cut} of {} bytes must fail open",
            hello.len()
        );
        assert_eq!(client_hello(&hello[..cut]), Message::Incomplete);
    }

    assert_eq!(first_flight(&hello), FirstFlight::Named(b"proxy.example"));
}

/// A cut inside the *extensions* is the case the design argument is about, and it is only
/// truncated because the message length said so.
#[test]
fn extensions_cut_before_the_server_name_fail_open() {
    let mut extensions = vec![0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
    extensions.extend_from_slice(&sni_extension("proxy.example"));
    let hello = client_hello_message(&extensions);

    // Anywhere inside the extensions block, which is the tail of the message.
    let inside = hello.len() - 4;
    assert_eq!(first_flight(&hello[..inside]), FirstFlight::Truncated);
}

#[test]
fn a_first_message_that_is_not_a_client_hello_is_refused() {
    // A ServerHello (2) is not something a client's first flight opens with.
    assert_eq!(first_flight(&[0x02, 0, 0, 0]), FirstFlight::NotAClientHello);
    assert_eq!(client_hello(&[0x02]), Message::NotAClientHello);
}

/// A `server_name` list whose declared lengths do not fit its own extension is malformed rather
/// than truncated: the message length already said the whole ClientHello was here.
#[test]
fn a_malformed_server_name_extension_names_nobody() {
    let mut extension = EXT_SERVER_NAME.to_be_bytes().to_vec();
    extension.extend_from_slice(&[0x00, 0x04]); // extension length
    extension.extend_from_slice(&[0xff, 0xff, 0x00, 0x00]); // list length lies
    let hello = client_hello_message(&extension);

    assert_eq!(first_flight(&hello), FirstFlight::Anonymous);
}

/// The ClientHello inside the CRYPTO frame of RFC 9001 Appendix A.2, which asks for `example.com`.
#[test]
fn reads_the_server_name_of_the_rfc_9001_client_hello() {
    // The frame as the RFC prints it: type 0x06, offset 0, length 0x40f1.
    let frame = "060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
                 04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
                 616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
                 04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
                 baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
                 0d0010000e0403050306030203080408 050806002d00020101001c0002400100
                 3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
                 75300901100f088394c8f03e51570806 048000ffff";
    let frame: String = frame.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes: Vec<u8> = (8..frame.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&frame[i..i + 2], 16).expect("hex"))
        .collect();
    let body = client_hello_body(&bytes).expect("a whole ClientHello");
    assert_eq!(server_name(body), Some(&b"example.com"[..]));
    assert_eq!(ech(body), Some(Ech::Absent));
    assert!(extensions(body).is_some());
    assert!(client_hello_body(&bytes[..bytes.len() - 1]).is_none());
}

/// The ranges `extensions` reports are where each extension's data is.
#[test]
fn every_extension_is_reported_where_its_data_lies() {
    let mut block = extension(0x002b, &[0x02, 0x03, 0x04]);
    block.extend_from_slice(&sni_extension("a.example"));
    let hello = client_hello_message(&block);
    let body = client_hello_body(&hello).expect("whole");

    let all = extensions(body).expect("parses");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].0, 0x002b);
    assert_eq!(&body[all[0].1.clone()], &[0x02, 0x03, 0x04]);
    assert_eq!(all[1].0, EXT_SERVER_NAME);
    assert!(body[all[1].1.clone()].ends_with(b"a.example"));
}

/// A block that does not end where the body does, or an extension that runs past the block, is a
/// ClientHello libssl refuses, and so is one that `extensions` refuses; the lenient lookup the
/// gate's name reading uses still finds what comes first.
#[test]
fn trailing_bytes_or_a_cut_extension_make_the_whole_list_unreadable() {
    let mut hello = client_hello_message(&sni_extension("a.example"));
    hello.push(0x00);
    // The message length now covers the trailing byte too.
    let length = u16::try_from(hello.len() - 4).unwrap().to_be_bytes();
    hello[1..4].copy_from_slice(&[0, length[0], length[1]]);
    let body = client_hello_body(&hello).expect("whole");
    assert_eq!(extensions(body), None);
    assert_eq!(ech(body), None);
    assert_eq!(server_name(body), Some(&b"a.example"[..]));
}

/// The outer ECH extension is read field by field, with the two ranges pointing at the bytes they
/// name.
#[test]
fn an_outer_ech_extension_is_read_with_its_enc_and_payload() {
    let mut block = sni_extension("public.example");
    block.extend_from_slice(&ech_extension(7, &[0xe1; 32], &[0xa5; 40]));
    let hello = client_hello_message(&block);
    let body = client_hello_body(&hello).expect("whole");

    let Some(Ech::Outer(outer)) = ech(body) else {
        panic!("an outer ECH extension")
    };
    assert_eq!((outer.kdf, outer.aead, outer.config_id), (1, 1, 7));
    assert_eq!(&body[outer.enc.clone()], &[0xe1; 32]);
    assert_eq!(&body[outer.payload.clone()], &[0xa5; 40]);
    assert_eq!(outer.payload.end, body.len());
    assert_eq!(ech_outer(body), Some(outer));
}

/// Each way an ECH extension can fail to be an outer one is `Malformed`, not `Absent`: the
/// extension is there, and a gate must not mistake it for a ClientHello without one.
#[test]
fn an_ech_extension_that_is_not_a_whole_outer_one_is_malformed() {
    let inner = extension(EXT_ECH, &[0x01]);
    let empty_payload = ech_extension(1, &[0xe1; 32], &[]);
    let mut trailing = ech_extension(1, &[0xe1; 32], &[0xa5; 8]);
    trailing[3] += 1; // the extension length covers one more byte
    trailing.push(0x00);
    let mut cut = ech_extension(1, &[0xe1; 32], &[0xa5; 8]);
    cut.truncate(cut.len() - 1);
    cut[3] -= 1;
    for (what, ext) in [
        ("the inner variant", inner),
        ("an empty payload", empty_payload),
        ("a byte after the payload", trailing),
        ("a payload cut short", cut),
        ("an empty extension", extension(EXT_ECH, &[])),
    ] {
        let hello = client_hello_message(&ext);
        let body = client_hello_body(&hello).expect("whole");
        assert_eq!(ech(body), Some(Ech::Malformed), "{what}");
        assert_eq!(ech_outer(body), None, "{what}");
    }
}

/// The reader is total over arbitrary bytes, and so is everything built on it.
#[test]
fn every_reader_is_total_over_arbitrary_bytes() {
    for seed in 0u16..=255 {
        let bytes: Vec<u8> = (0..96u16)
            .map(|i| u8::try_from((i.wrapping_mul(37).wrapping_add(seed)) & 0xff).unwrap())
            .collect();
        for cut in [0, 1, 4, 40, 96] {
            let slice = &bytes[..cut];
            let _ = first_flight(slice);
            let _ = extensions(slice);
            let _ = ech(slice);
            let _ = server_name(slice);
        }
    }
}
