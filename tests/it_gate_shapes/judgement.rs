//! First flights judged by `judgement`, the seam the socket path calls: hand
//! spelled ones, section (a), and ones from a real stack, section (b).

use super::*;

// ---------------------------------------------------------------------------
// (a) Hand-spelled first flights, judged through the seam the socket uses
// ---------------------------------------------------------------------------

/// The control: a first packet, keyed by its own Destination Connection ID, is
/// opened and judged by the name it carries.
#[test]
fn a_first_initial_is_opened_under_its_own_keys() {
    let crypto = nameless_crypto();
    let names = Names::new(&["localhost".to_owned()]);

    let stranger = initial(
        &*crypto,
        &CLIENT_CID,
        &crypto_frame_at(0, &named_hello("other.example")),
    );
    assert_eq!(
        judgement(&stranger, &names),
        Verdict::Refuse(Refusal::OtherName(b"other.example".to_vec()))
    );

    let ours = initial(
        &*crypto,
        &CLIENT_CID,
        &crypto_frame_at(0, &named_hello("localhost")),
    );
    assert_eq!(judgement(&ours, &names), Verdict::Pass);
}

/// A packet [`sealed_initial`] builds opens under rustls's Initial keys.
///
/// `sealed_initial` seals with the server's own key code, the code the gate
/// opens with, so the `hold` fuzz target and its seeds would pass whatever
/// that code derived. Here rustls's code, through [`nameless_crypto`], removes
/// the header protection and opens the payload, which judges the seal with a
/// second implementation.
#[test]
fn a_sealed_initial_opens_under_rustls_initial_keys() {
    let frames = crypto_frame_at(0, &named_hello("localhost"));
    let number = 3;
    let mut packet = sealed_initial(&CLIENT_CID, number, &frames);
    assert_eq!(packet.len(), MIN_INITIAL_DATAGRAM);

    let keys = nameless_crypto()
        .initial_keys(QUIC_V1, &ConnectionId::new(&CLIENT_CID))
        .expect("Initial keys for QUIC v1");
    // The first byte, the version, the connection ID with its length, the
    // empty Source Connection ID and token, and the two-byte Length field.
    let number_offset = 1 + 4 + 1 + CLIENT_CID.len() + 1 + 1 + 2;
    keys.header.remote.decrypt(number_offset, &mut packet);
    assert_eq!(
        packet[0], 0xc0,
        "a long-header Initial with a one-byte packet number"
    );
    assert_eq!(packet[number_offset], number);

    let header = packet[..=number_offset].to_vec();
    let mut payload = BytesMut::from(&packet[number_offset + 1..]);
    keys.packet
        .remote
        .decrypt(u64::from(number), &header, &mut payload)
        .expect("rustls's keys open the packet");
    assert_eq!(&payload[..frames.len()], &frames[..]);
    assert!(
        payload[frames.len()..].iter().all(|&byte| byte == 0),
        "PADDING after the frames"
    );
}

/// A later Initial of an admitted handshake cannot be opened here, and must
/// not be refused for it: the Handshake packet carrying the client's Finished
/// rides in the same datagram, and blinding it costs the handshake a probe
/// timeout.
#[test]
fn a_later_initial_keyed_by_the_first_packet_is_not_a_stranger() {
    let crypto = nameless_crypto();
    let names = Names::new(&["localhost".to_owned()]);
    let later = Shape {
        dcid: SERVER_CID.to_vec(),
        keyed_by: Some(CLIENT_CID.to_vec()),
        ..Shape::default()
    };

    // An acknowledgement of the server's Initial: ACK frame for packet 0.
    let ack = [0x02, 0x00, 0x00, 0x00, 0x00];
    assert_eq!(
        judgement(&shaped_initial(&*crypto, &later, &ack), &names),
        Verdict::Pass
    );

    // Even one that looks like a stranger's ClientHello once opened under the
    // wrong keys cannot be told from an acknowledgement without the
    // connection's state; quinn, which has it, is the one to judge.
    let hello = crypto_frame_at(0, &named_hello("other.example"));
    assert_eq!(
        judgement(&shaped_initial(&*crypto, &later, &hello), &names),
        Verdict::Pass
    );
}

/// A first Initial whose Destination Connection ID is under eight bytes.
///
/// That it opens at all is what makes it a first Initial rather than a later
/// packet of a flight already admitted, and a first Initial has a floor of
/// eight bytes (RFC 9000 §7.2). quinn answers this one with
/// CONNECTION_CLOSE(PROTOCOL_VIOLATION) before it reads a frame, which is one
/// of the three replies the gate exists to take away — so the header is judged
/// ahead of anything the packet carries, and the two witnesses here carry
/// nothing and carry a name on the list.
#[test]
fn a_first_initial_with_a_short_connection_id_is_refused() {
    let crypto = nameless_crypto();
    let names = Names::new(&["localhost".to_owned()]);

    let short = [0x11; 4];
    let padding_only = initial(&*crypto, &short, &[]);
    assert_eq!(padding_only.len(), MIN_INITIAL_DATAGRAM);
    assert_eq!(
        judgement(&padding_only, &names),
        Verdict::Refuse(Refusal::ShortConnectionId(short.len())),
        "a PADDING-only Initial behind a four-byte connection ID"
    );

    let named = initial(
        &*crypto,
        &short,
        &crypto_frame_at(0, &named_hello("localhost")),
    );
    assert_eq!(
        judgement(&named, &names),
        Verdict::Refuse(Refusal::ShortConnectionId(short.len())),
        "a name on the list does not buy a connection ID no client may choose"
    );
}

/// The same packet behind a connection ID a client may actually choose.
///
/// The sibling of the test above and the half that says the rule is about the
/// length rather than about the shape: eight bytes is the floor, and a datagram
/// carrying nothing to judge is passed through as it always was.
#[test]
fn a_first_initial_with_a_full_connection_id_is_not_refused_for_its_length() {
    let crypto = nameless_crypto();
    let names = Names::new(&["localhost".to_owned()]);

    assert_eq!(CLIENT_CID.len(), MIN_CLIENT_CONNECTION_ID);
    assert_eq!(
        judgement(&initial(&*crypto, &CLIENT_CID, &[]), &names),
        Verdict::Pass,
        "an eight-byte connection ID is the shortest one a client may choose"
    );
}

/// A short connection ID is refused whether or not the packet authenticates.
///
/// The length is read off the header, ahead of the decryption, because quinn
/// reads it ahead of its own decryption: `early_validate_first_packet` runs
/// before `first_decode.finish` and answers a Destination Connection ID under
/// eight bytes with CONNECTION_CLOSE(PROTOCOL_VIOLATION) without opening the
/// packet. So an Initial nobody sealed, which costs its sender no cryptography
/// at all, would draw that reply if the length were read after the
/// decryption. The two other witnesses for this rule both seal their payloads,
/// which is why this one is built by hand.
#[test]
fn an_unsealed_initial_with_a_short_connection_id_is_refused() {
    let names = Names::new(&["localhost".to_owned()]);

    let short = [0x11; 4];
    let refused = unsealed_initial(&short);
    assert_eq!(refused.len(), MIN_INITIAL_DATAGRAM);
    assert_eq!(
        judgement(&refused, &names),
        Verdict::Refuse(Refusal::ShortConnectionId(short.len())),
        "an Initial nobody sealed, behind a four-byte connection ID"
    );

    // The same shape behind a connection ID a client may choose is passed
    // through, which is what says this payload authenticates under no key: an
    // Initial the gate cannot open is one it passes.
    assert_eq!(
        judgement(&unsealed_initial(&CLIENT_CID), &names),
        Verdict::Pass,
        "an unsealed payload opens under no key, so the length is all there is"
    );
}

/// A refused name is carried as the bytes the extension spelled, so a build
/// that is not logging at DEBUG formats nothing for a flood of refused
/// handshakes. `a_refused_name_is_logged_escaped_by_both_gates` reads the line
/// that escapes it.
#[test]
fn a_refused_name_is_carried_as_the_bytes_the_peer_sent() {
    let crypto = nameless_crypto();
    let names = Names::new(&[LISTED.to_owned()]);
    let datagram = initial(
        &*crypto,
        &CLIENT_CID,
        &crypto_frame_at(0, &named_hello(HOSTILE)),
    );

    assert_eq!(
        judgement(&datagram, &names),
        Verdict::Refuse(Refusal::OtherName(HOSTILE.as_bytes().to_vec())),
        "the refusal must carry the bytes the peer sent, unrendered"
    );
}

/// A name with the characters log escaping exists for: a quote, a newline, a
/// carriage return and an escape byte. Any of them raw in a log line would let
/// an unauthenticated peer forge a journal entry or a terminal sequence.
const HOSTILE: &str = "a\"b\nc\r\u{1b}.example";

/// The field the gate's log lines carry for [`HOSTILE`], written out here
/// rather than computed with `logfmt::escaped_bytes`, so that the lines are
/// judged against a second spelling.
const HOSTILE_LOGGED: &str = r#"server_name="a\"b\nc\r\u{1b}.example""#;

/// Both gates log a refused name escaped: the stateless gate's refusal
/// (`log_refusal`) and the hold's drop (`log_drop`). Each line is found by
/// the probe's own address and must carry the escaped name whole, which a raw
/// newline would cut in two, and the log must hold no raw carriage return or
/// escape byte.
#[tokio::test]
async fn a_refused_name_is_logged_escaped_by_both_gates() {
    let log = SharedBuffer::shared(LOG_FILTER);
    let crypto = nameless_crypto();
    let datagram = initial(
        &*crypto,
        &CLIENT_CID,
        &crypto_frame_at(0, &named_hello(HOSTILE)),
    );
    let stateless = TestServer::start_with(GATE_LOCALHOST).await;
    let (holding, _keys) = ech_server(&ech_key(45), false, &["localhost"]).await;

    for (server, text) in [
        (
            &stateless,
            "dropping a handshake: its server_name is not one this server answers to",
        ),
        (
            &holding,
            "dropping a first flight: its server_name is not one this server answers to",
        ),
    ] {
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind a probe");
        let remote = format!(
            "remote={}",
            probe.local_addr().expect("the probe's address")
        );
        let mark = log.mark();
        probe
            .send_to(&datagram, server.addr)
            .await
            .expect("send the probe");
        let line = log.wait_for_line(mark, &[text, &remote]).await;
        assert!(line.contains(HOSTILE_LOGGED), "{text}: {line}");
        assert!(
            !log.since(mark).contains(['\r', '\u{1b}']),
            "{text}: a raw control byte reached the log"
        );
    }
}

/// An Initial whose Length field leaves no room for a packet number is passed
/// through.
///
/// RFC 9001 §5.4.2 samples header protection from four bytes past the packet
/// number offset, so a packet declaring fewer bytes than that after the offset
/// cannot be opened under any cipher. `gate::initial::decrypt` makes this
/// check before it derives keys. A packet that does not open is one quinn
/// tells apart with state this gate does not have, so it reaches quinn.
#[test]
fn an_initial_too_short_for_a_packet_number_is_passed_through() {
    let crypto = nameless_crypto();
    let names = Names::new(&[LISTED.to_owned()]);

    let mut datagram = initial(
        &*crypto,
        &CLIENT_CID,
        &crypto_frame_at(0, &named_hello(UNLISTED)),
    );
    assert_eq!(
        judgement(&datagram, &names),
        Verdict::Refuse(Refusal::OtherName(UNLISTED.as_bytes().to_vec())),
        "the packet must be refused for its name before it is shortened"
    );

    // Where `shaped_initial` writes the Length: the first byte, the version,
    // each connection ID behind its own length byte, then a one-byte token
    // length of zero. The packet number follows the two bytes of it.
    let shape = Shape::default();
    assert!(shape.token.is_empty(), "the default shape carries no token");
    let length_offset = 1 + 4 + 1 + shape.dcid.len() + 1 + shape.scid.len() + 1;
    let declared = u16::from_be_bytes([datagram[length_offset], datagram[length_offset + 1]]);
    assert_eq!(
        declared & 0xc000,
        0x4000,
        "the Length field is a two-byte varint at {length_offset}"
    );

    // Three bytes of packet, where the sample alone needs four past the offset.
    datagram[length_offset..length_offset + 2].copy_from_slice(&(0x4000u16 | 3).to_be_bytes());
    assert_eq!(
        judgement(&datagram, &names),
        Verdict::Pass,
        "a packet that cannot be opened is quinn's to tell apart"
    );
}

// Shape metamorphism: an unusual but legal first flight is judged by its name
// and by nothing else.
//
// Everything below is one property with many witnesses. A first flight has a
// great deal of freedom in how it is laid out -- how many CRYPTO frames carry
// it and in what order, what else rides in front of them, how long the
// connection IDs and the packet number are, whether a token is there, whether
// a second packet is coalesced behind it, and how the ClientHello itself is
// spelled -- and none of that freedom may move the verdict. So each shape is
// built twice, once naming a host on the list and once naming a host that is
// not, and both halves are asserted: a shape that turns a listed name into a
// refusal is a client this server has become unreachable to, and a shape that
// turns an unlisted name into a pass is the gate gone blind. A parser that
// gives up reads as the second.

/// How a first flight's bytes are spread over the frames of one payload.
type Layout = fn(&[u8]) -> Vec<u8>;

/// How a ClientHello naming a host is written out.
type Spelling = fn(&str) -> Vec<u8>;

/// Asserts that a datagram laid out by `build` is judged by its name alone.
///
/// Written as a plain function taking a builder rather than two datagrams so
/// that the listed and the unlisted half can never drift apart: they are the
/// same shape twice.
#[track_caller]
fn judged_by_its_name_alone(shape: &str, build: impl Fn(&str) -> Vec<u8>) {
    let names = Names::new(&[LISTED.to_owned()]);

    assert_eq!(
        judgement(&build(LISTED), &names),
        Verdict::Pass,
        "{shape}: a first flight naming {LISTED} must reach quinn"
    );
    let refusal = judgement(&build(UNLISTED), &names);
    assert_matches!(
        refusal,
        Verdict::Refuse(Refusal::OtherName(_)),
        "{shape}: a first flight naming {UNLISTED} must be refused for its name, not {refusal:?}"
    );
}

/// How a first flight's bytes are distributed over the frames of one packet.
///
/// Every one of these is a legal Initial payload that a client is free to
/// send, and RFC 9000 §19.6 puts no order on CRYPTO frames within a packet.
#[test]
fn the_frames_a_first_flight_is_laid_out_in_do_not_change_the_verdict() {
    let crypto = nameless_crypto();

    let layouts: [(&str, Layout); 10] = [
        ("one CRYPTO frame", |hello| crypto_frame_at(0, hello)),
        ("two CRYPTO frames in order", |hello| {
            let (head, tail) = hello.split_at(hello.len() / 2);
            let mut frames = crypto_frame_at(0, head);
            frames.extend_from_slice(&crypto_frame_at(head.len(), tail));
            frames
        }),
        ("two CRYPTO frames in reverse order", |hello| {
            let (head, tail) = hello.split_at(hello.len() / 2);
            let mut frames = crypto_frame_at(head.len(), tail);
            frames.extend_from_slice(&crypto_frame_at(0, head));
            frames
        }),
        ("three CRYPTO frames, middle one first", |hello| {
            let third = hello.len() / 3;
            let mut frames = crypto_frame_at(third, &hello[third..third * 2]);
            frames.extend_from_slice(&crypto_frame_at(third * 2, &hello[third * 2..]));
            frames.extend_from_slice(&crypto_frame_at(0, &hello[..third]));
            frames
        }),
        ("PADDING before the CRYPTO frame", |hello| {
            let mut frames = vec![0x00; 32];
            frames.extend_from_slice(&crypto_frame_at(0, hello));
            frames
        }),
        ("PING before the CRYPTO frame", |hello| {
            let mut frames = vec![0x01];
            frames.extend_from_slice(&crypto_frame_at(0, hello));
            frames
        }),
        ("an ACK frame before the CRYPTO frame", |hello| {
            // Largest Acknowledged 10, delay 27, no further ranges, first
            // range 3. Every field is distinct and non-zero on purpose: an ACK
            // of zeroes is indistinguishable from PADDING, so a walk that
            // lands one varint out still finds the CRYPTO frame and the shape
            // proves nothing.
            let mut frames = vec![0x02, 0x0a, 0x1b, 0x00, 0x03];
            frames.extend_from_slice(&crypto_frame_at(0, hello));
            frames
        }),
        ("a two-range ACK frame before the CRYPTO frame", |hello| {
            // Largest 10, delay 27, two further ranges, first range 1, then
            // the gap and length of each of them.
            let mut frames = vec![0x02, 0x0a, 0x1b, 0x02, 0x01, 0x02, 0x03, 0x04, 0x05];
            frames.extend_from_slice(&crypto_frame_at(0, hello));
            frames
        }),
        ("an ACK_ECN frame before the CRYPTO frame", |hello| {
            // The same, with the three ECN counts an ACK_ECN carries.
            let mut frames = vec![0x03, 0x0a, 0x1b, 0x00, 0x03, 0x11, 0x12, 0x13];
            frames.extend_from_slice(&crypto_frame_at(0, hello));
            frames
        }),
        ("PADDING, PING and ACK around two CRYPTO frames", |hello| {
            let (head, tail) = hello.split_at(hello.len() / 2);
            let mut frames = vec![0x00; 8];
            frames.push(0x01);
            frames.extend_from_slice(&[0x02, 0x0a, 0x1b, 0x00, 0x03]);
            frames.extend_from_slice(&crypto_frame_at(head.len(), tail));
            frames.push(0x01);
            frames.extend_from_slice(&crypto_frame_at(0, head));
            frames.extend_from_slice(&[0x00; 8]);
            frames
        }),
    ];

    for (shape, lay_out) in layouts {
        judged_by_its_name_alone(shape, |name| {
            shaped_initial(&*crypto, &Shape::default(), &lay_out(&named_hello(name)))
        });
    }
}

/// The header fields a client picks, none of which the name depends on.
#[test]
fn the_header_a_first_flight_wears_does_not_change_the_verdict() {
    let crypto = nameless_crypto();

    let mut shapes = vec![
        ("the baseline header".to_owned(), Shape::default()),
        (
            "a 20-byte Destination Connection ID".to_owned(),
            Shape {
                dcid: vec![0xa1; MAX_CONNECTION_ID],
                ..Shape::default()
            },
        ),
        (
            "an empty Source Connection ID".to_owned(),
            Shape {
                scid: Vec::new(),
                ..Shape::default()
            },
        ),
        (
            "a 20-byte Source Connection ID".to_owned(),
            Shape {
                scid: vec![0xc5; MAX_CONNECTION_ID],
                ..Shape::default()
            },
        ),
        (
            "a token, as a client returning a NEW_TOKEN sends".to_owned(),
            Shape {
                token: vec![0x7e; 64],
                ..Shape::default()
            },
        ),
        (
            "a token, the longest connection IDs and a four-byte number".to_owned(),
            Shape {
                dcid: vec![0xa1; MAX_CONNECTION_ID],
                scid: vec![0xc5; MAX_CONNECTION_ID],
                token: vec![0x7e; 200],
                number_length: 4,
                ..Shape::default()
            },
        ),
        (
            "a datagram larger than the minimum".to_owned(),
            Shape {
                packet_length: 1500,
                ..Shape::default()
            },
        ),
    ];
    shapes.extend((1..=4).map(|number_length| {
        (
            format!("a {number_length}-byte packet number"),
            Shape {
                number_length,
                ..Shape::default()
            },
        )
    }));

    for (shape, header) in shapes {
        judged_by_its_name_alone(&shape, |name| {
            shaped_initial(&*crypto, &header, &crypto_frame_at(0, &named_hello(name)))
        });
    }
}

/// A packet coalesced behind the Initial is not what the gate judges.
///
/// RFC 9000 §12.2 lets a receiver route on the first packet of a datagram
/// alone, and this gate does. The witness is a second packet that names the
/// *other* host: if any of it were read, both halves of the property would
/// come out inverted rather than merely wrong.
#[test]
fn a_packet_coalesced_behind_the_initial_is_not_what_is_judged() {
    let crypto = nameless_crypto();
    let head = Shape {
        packet_length: 700,
        ..Shape::default()
    };

    // A long header of each type a client may coalesce behind an Initial, and
    // a short header, which RFC 9000 §12.2 allows only last.
    let followers: [(&str, u8); 3] = [
        ("a 0-RTT packet", 0xd0),
        ("a Handshake packet", 0xe0),
        ("a short-header packet", 0x40),
    ];

    for (shape, first_byte) in followers {
        judged_by_its_name_alone(shape, |name| {
            let mut datagram =
                shaped_initial(&*crypto, &head, &crypto_frame_at(0, &named_hello(name)));

            // The bait: everything the judge would find if it read on.
            let theirs = named_hello(if name == LISTED { UNLISTED } else { LISTED });
            let mut follower = vec![first_byte];
            if first_byte & LONG_HEADER_FORM != 0 {
                follower.extend_from_slice(&QUIC_V1.to_be_bytes());
                follower.push(u8::try_from(head.dcid.len()).expect("a legal length"));
                follower.extend_from_slice(&head.dcid);
                follower.push(0); // Source Connection ID
                follower.extend_from_slice(&varint(400)); // Length
                follower.push(0); // packet number
            }
            follower.extend_from_slice(&crypto_frame_at(0, &theirs));
            follower.resize(500, 0);
            datagram.extend_from_slice(&follower);
            datagram
        });
    }
}

/// A first flight that needs two Initial packets is passed whatever it names.
///
/// This is the shape every handshake of a Surge beta has had since it offered
/// an ML-KEM key share: a ClientHello of 1468 bytes in two Initial packets of
/// 1350, the CRYPTO stream cut into about thirty pieces and sent out of order
/// with PING and PADDING between them. The gate keeps no state between
/// datagrams, so it never holds the whole message, and a message that is not
/// whole is not judged. The name starts in the first packet in every case below
/// and is still not judged. The TLS layer refuses the unlisted name
/// (`it_sni_gate`).
#[test]
fn a_first_flight_over_two_packets_is_passed_whatever_it_names() {
    let crypto = nameless_crypto();
    let names = Names::new(&[LISTED.to_owned()]);

    for host in [LISTED, UNLISTED] {
        // Both packets in one datagram: only the first is read.
        let (first, second) = large_first_flight(&*crypto, host, 0..0);
        let mut coalesced = first.clone();
        coalesced.extend_from_slice(&second);
        assert_eq!(coalesced.len(), 2 * LARGE_FLIGHT_PACKET);

        // The stretch at offsets 64 to 85 sent in the second packet, so the
        // first has a hole in its stream.
        let (holed, filling) = large_first_flight(&*crypto, host, 64..86);

        for (shape, datagram) in [
            ("two packets in one datagram", &coalesced),
            ("the first packet by itself", &first),
            ("the second packet by itself", &second),
            ("a first packet with a hole in its stream", &holed),
            ("the packet that fills the hole", &filling),
        ] {
            assert_eq!(
                judgement(datagram, &names),
                Verdict::Pass,
                "{shape}, naming {host}"
            );
        }
    }
}

/// The same cuts and the same order on a ClientHello that fits one packet.
///
/// The control for the test above: with the whole message in the packet, about
/// twenty out-of-order pieces are joined and the name decides. So the passes
/// above come from the message being unfinished and not from a frame walk that
/// gave up.
#[test]
fn a_whole_client_hello_in_many_shuffled_pieces_is_judged_by_its_name() {
    let crypto = nameless_crypto();
    let shape = Shape {
        packet_length: LARGE_FLIGHT_PACKET,
        ..Shape::default()
    };

    judged_by_its_name_alone("one packet, many shuffled CRYPTO frames", |name| {
        let hello = hello_of_length(name, 1200);
        let pieces = fragments(&hello, &LARGE_FLIGHT_CUTS);
        assert!(pieces.len() >= 20, "enough pieces to be the shape");
        shaped_initial(&*crypto, &shape, &shuffled_frames(&pieces))
    });
}

/// How the ClientHello itself is spelled, which is where a real stack's
/// idiosyncrasies live: Chrome's 32-byte session id, the GREASE values RFC
/// 8701 has clients scatter through it, and where in the extension list
/// `server_name` happens to fall.
#[test]
fn the_way_a_client_hello_is_spelled_does_not_change_the_verdict() {
    let crypto = nameless_crypto();

    /// A GREASE extension, which carries nothing and means nothing.
    fn grease(kind: u16) -> Vec<u8> {
        extension(kind, &[])
    }

    /// `supported_versions`, offering TLS 1.3.
    fn supported_versions() -> Vec<u8> {
        extension(0x002b, &[0x02, 0x03, 0x04])
    }

    let spellings: [(&str, Spelling); 10] = [
        ("server_name as the only extension", named_hello),
        ("server_name first of three", |name| {
            let mut extensions = sni_extension(name);
            extensions.extend_from_slice(&supported_versions());
            extensions.extend_from_slice(&grease(0x1a1a));
            client_hello(&extensions)
        }),
        ("server_name last of three", |name| {
            let mut extensions = grease(0x0a0a);
            extensions.extend_from_slice(&supported_versions());
            extensions.extend_from_slice(&sni_extension(name));
            client_hello(&extensions)
        }),
        ("a 32-byte legacy_session_id", |name| {
            client_hello_with(32, &[0x1301], &sni_extension(name))
        }),
        ("GREASE cipher suites around the real one", |name| {
            client_hello_with(32, &[0x0a0a, 0x1301, 0x1302, 0x5a5a], &sni_extension(name))
        }),
        ("GREASE extensions on both sides of server_name", |name| {
            let mut extensions = grease(0x0a0a);
            extensions.extend_from_slice(&sni_extension(name));
            extensions.extend_from_slice(&grease(0x3a3a));
            client_hello_with(32, &[0x0a0a, 0x1301], &extensions)
        }),
        ("an unknown name_type ahead of the host_name", |name| {
            let host = name.as_bytes();
            // An entry of some other NameType, then the host_name.
            let mut list = vec![0x42, 0x00, 0x03, b'x', b'y', b'z'];
            list.push(HOST_NAME);
            list.extend_from_slice(
                &u16::try_from(host.len())
                    .expect("a short name")
                    .to_be_bytes(),
            );
            list.extend_from_slice(host);
            let mut body = u16::try_from(list.len())
                .expect("a short list")
                .to_be_bytes()
                .to_vec();
            body.extend_from_slice(&list);
            client_hello(&extension(SERVER_NAME_EXTENSION, &body))
        }),
        ("the name in upper case", |name| {
            named_hello(&name.to_ascii_uppercase())
        }),
        ("the name with its root dot", |name| {
            named_hello(&format!("{name}."))
        }),
        ("everything a Chrome-shaped hello does at once", |name| {
            let mut extensions = grease(0x0a0a);
            extensions.extend_from_slice(&supported_versions());
            extensions.extend_from_slice(&sni_extension(&name.to_ascii_uppercase()));
            extensions.extend_from_slice(&extension(0x0010, &[0x00, 0x03, 0x02, b'h', b'3']));
            extensions.extend_from_slice(&grease(0x5a5a));
            client_hello_with(32, &[0x0a0a, 0x1301, 0x1302, 0x1303], &extensions)
        }),
    ];

    for (shape, spell) in spellings {
        judged_by_its_name_alone(shape, |name| {
            shaped_initial(
                &*crypto,
                &Shape::default(),
                &crypto_frame_at(0, &spell(name)),
            )
        });
    }
}

// ---------------------------------------------------------------------------
// (b) A first flight from a real stack, judged by the seam the socket uses
// ---------------------------------------------------------------------------

/// The name every real first flight here asks for.
const REAL_NAME: &str = "localhost";

/// A real quinn client's first datagram reads as the name it asked for.
///
/// Captured off a UDP socket that never answers, so what is judged is exactly
/// the bytes quinn put on the wire and nothing the harness shaped. Both halves
/// are asserted: the name on the list passes, and the same datagram judged
/// against a list that does not hold it is refused *for its name*, which is what
/// says the ClientHello was read rather than given up on.
#[tokio::test]
async fn a_real_quinn_first_flight_is_judged_by_the_name_it_carries() {
    let datagram = quinn_first_flight(REAL_NAME, &["h3"]).await;

    assert_eq!(
        judgement(&datagram, &Names::new(&[REAL_NAME.to_owned()])),
        Verdict::Pass,
        "a real quinn first flight naming {REAL_NAME} must reach quinn"
    );
    let refusal = judgement(&datagram, &Names::new(&["other.example".to_owned()]));
    assert_eq!(
        refusal,
        Verdict::Refuse(Refusal::OtherName(REAL_NAME.as_bytes().to_vec())),
        "the same datagram must be refused for the name it carries"
    );
}

/// A real quinn first flight too large for one packet is passed through.
///
/// The documented hole, seen on the wire rather than argued: the padded ALPN
/// list of `it_sni_gate`'s large-ClientHello tests pushes the extensions past
/// the end of the first Initial, and the gate's answer to a first packet it
/// cannot finish reading is to let it by whatever the list says.
#[tokio::test]
async fn a_real_first_flight_larger_than_one_packet_is_passed_by_both_lists() {
    let alpn = bulk_alpn();
    let alpn: Vec<&str> = alpn.iter().map(String::as_str).collect();
    let datagram = quinn_first_flight(REAL_NAME, &alpn).await;

    for list in [REAL_NAME, "other.example"] {
        assert_eq!(
            judgement(&datagram, &Names::new(&[list.to_owned()])),
            Verdict::Pass,
            "a first flight the gate cannot finish reading must pass whatever {list} says"
        );
    }
}

/// A real quinn client asked for an IP literal sends no `server_name`, and the
/// gate refuses its first flight as anonymous.
///
/// This is the premise of `it_sni_gate`'s test of a handshake carrying no
/// server name. That test sees only silence, which a name off the list draws
/// too, so the ClientHello is read here.
#[tokio::test]
async fn a_real_quinn_first_flight_to_an_ip_literal_carries_no_name() {
    let datagram = quinn_first_flight("127.0.0.1", &["h3"]).await;
    assert_eq!(
        judgement(&datagram, &Names::new(&[REAL_NAME.to_owned()])),
        Verdict::Refuse(Refusal::Anonymous)
    );
}

/// The first datagram a quinn client sends when asking for `name`, under a
/// certificate for [`REAL_NAME`].
///
/// The client offers [`small_groups`], so that its ClientHello fits one
/// Initial packet unless `alpn` makes it larger. The socket never answers, so
/// it does not matter that no server here would accept that group.
async fn quinn_first_flight(name: &str, alpn: &[&str]) -> Vec<u8> {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind a socket that never answers");
    let addr = sink.local_addr().expect("the sink's address");

    let issued = rcgen::generate_simple_self_signed(vec![REAL_NAME.to_owned()])
        .expect("a self-signed certificate");
    let endpoint = endpoint_from(
        rustls_client(
            &Offer::Plain,
            Some(&small_groups()),
            roots_of(&issued.cert.der().clone()),
            alpn,
        ),
        None,
    );
    let handshake = tokio::spawn(endpoint.connect(addr, name).expect("start connecting"));

    let mut buffer = vec![0u8; 2048];
    let read = tokio::time::timeout(PATIENCE, sink.recv(&mut buffer))
        .await
        .expect("a quinn client sends its first flight at once")
        .expect("receive the first flight");
    handshake.abort();
    buffer.truncate(read);
    buffer
}

/// A first flight from aioquic, pinned as the bytes it put on the wire.
///
/// A second stack, which coalesces packets where quinn does not. Captured with
/// aioquic 1.3.0 asking for `localhost`, and kept as bytes because generating it
/// needs a Python interpreter the `cargo test` jobs do not have.
///
/// Two things about it are worth reading off the hex before the assertions: the
/// Initial packet is 518 bytes and the remaining 682 of the datagram are zero
/// bytes *after* the packet rather than PADDING frames inside it, and the whole
/// first flight still fits one packet.
const AIOQUIC_FIRST_FLIGHT: &str = concat!(
    "ce00000001085f1c8df9350ecb1a0872ce3016cd1496a70041ec72a9f6efbd599129dea2038047cf2dc2a7623c060992",
    "86315b062a38b6ce90758e495a37fd1567f23f79b4d9ceaaaecb037de0b5f00fbcdec75e2a34c6b85a36ffa5a2fdb97a",
    "dd217ac7c866f3b21a7522d9c7101615149484e832bb73a448c40c58be49171ca81a9f7ded432ff40dbd4a5e1fad4521",
    "8d3d51a130cdd66eb5d0a5ccbef70b11ba894d90049ee8189c55044daab7bdd3422ff88b32f87ebc61c0d099c0edd9d2",
    "f44b1dea9481e15191bf2185e9af617c1099db8fc2111c2b28ac8148d695e79b0610457eec1c4af647bb939855f0901f",
    "02f6b3ab2affd0bd0705ff5c5074cf69a33d5a0311897ddc36d3a25906dbf957b0cb324f48c101824542c0eb4d7ddf54",
    "2033c2734e627f6d16bc7279465fe3f74196c5186313ef0703b3cefb063b57607f4283d9471f3c1c0184a926498f1ace",
    "6707d08fff793c675084024148203ba4c956dbd9c838b9d85345c3f5f850446e4d5b830c3c5edbaa559736d30a00af31",
    "6d0add59ab8dc73fd892badb844d1d305023fd2c588dcbfa03a91df50591cbb20c5941a2afbe1a2ee0df2a072892e297",
    "db01675f74c34d8dd50b6e47263059b53a7e89fb8041ed80e6cbe632d7b59f19a599270a4d603dbffeefe87b7dac1daa",
    "662d1dcb5c76759ec1f5b152333507ff119e51b74f8c512fd25e376ec26bf47c17c387f4a951",
);

#[test]
fn a_real_aioquic_first_flight_is_judged_by_the_name_it_carries() {
    let mut datagram: Vec<u8> = (0..AIOQUIC_FIRST_FLIGHT.len() / 2)
        .map(|i| {
            u8::from_str_radix(&AIOQUIC_FIRST_FLIGHT[i * 2..i * 2 + 2], 16).expect("a hex byte")
        })
        .collect();
    assert_eq!(datagram.len(), 518, "the Initial packet aioquic sent");
    datagram.resize(MIN_INITIAL_DATAGRAM, 0); // the zero bytes it padded with

    assert_eq!(
        judgement(&datagram, &Names::new(&[REAL_NAME.to_owned()])),
        Verdict::Pass,
        "an aioquic first flight naming {REAL_NAME} must reach quinn"
    );
    assert_eq!(
        judgement(&datagram, &Names::new(&["other.example".to_owned()])),
        Verdict::Refuse(Refusal::OtherName(REAL_NAME.as_bytes().to_vec())),
        "the same datagram must be refused for the name it carries"
    );
}
