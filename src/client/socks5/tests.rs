use super::*;

/// A `CONNECT` request for `address` of `address_type`, port 443.
fn connect(address_type: u8, address: &[u8]) -> Vec<u8> {
    let mut request = vec![VERSION, CONNECT, 0, address_type];
    request.extend_from_slice(address);
    request.extend_from_slice(&443u16.to_be_bytes());
    request
}

/// The authority a `CONNECT` request names, with the request's length.
fn authority(bytes: &[u8]) -> Result<Option<(String, usize)>, u8> {
    request(bytes).map(|parsed| {
        parsed.map(|(command, length)| match command {
            Command::Connect(address) => (address.to_string(), length),
            Command::UdpAssociate => panic!("a CONNECT request"),
        })
    })
}

/// A domain address: the length byte, then the name.
fn domain_address(name: &[u8]) -> Vec<u8> {
    let mut address = vec![u8::try_from(name.len()).expect("a short name")];
    address.extend_from_slice(name);
    address
}

#[test]
fn a_greeting_offering_no_authentication_is_accepted() {
    assert_eq!(greeting(&[5, 1, 0]), Ok(Some(3)));
    assert_eq!(greeting(&[5, 3, 2, 1, 0, 0xaa]), Ok(Some(5)));
}

#[test]
fn a_greeting_without_no_authentication_is_refused() {
    assert_eq!(
        greeting(&[5, 1, 2]),
        Err(GreetingRefusal::NoAcceptableMethod)
    );
    assert_eq!(greeting(&[5, 0]), Err(GreetingRefusal::NoAcceptableMethod));
}

#[test]
fn a_greeting_of_another_version_is_refused() {
    assert_eq!(greeting(&[4, 1, 0]), Err(GreetingRefusal::Version));
    assert_eq!(greeting(&[4]), Err(GreetingRefusal::Version));
}

#[test]
fn a_truncated_greeting_needs_more_bytes() {
    let whole = [5, 2, 1, 0];
    for end in 0..whole.len() {
        assert_eq!(greeting(&whole[..end]), Ok(None), "{end} bytes");
    }
}

#[test]
fn every_address_type_gives_its_authority() {
    let cases = [
        (connect(IPV4, &[192, 0, 2, 1]), "192.0.2.1:443"),
        (
            connect(
                IPV6,
                &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets(),
            ),
            "[2001:db8::1]:443",
        ),
        (
            connect(DOMAIN, &domain_address(b"example.com")),
            "example.com:443",
        ),
        (
            connect(DOMAIN, &domain_address(b"192.0.2.1")),
            "192.0.2.1:443",
        ),
    ];
    for (bytes, authority) in cases {
        assert_eq!(
            self::authority(&bytes),
            Ok(Some((authority.to_owned(), bytes.len()))),
            "{authority}"
        );
    }
}

#[test]
fn bytes_after_a_request_are_not_part_of_it() {
    let mut bytes = connect(IPV4, &[192, 0, 2, 1]);
    let length = bytes.len();
    bytes.extend_from_slice(b"GET / HTTP/1.1");
    assert_eq!(
        authority(&bytes),
        Ok(Some(("192.0.2.1:443".to_owned(), length)))
    );
}

#[test]
fn a_truncated_request_needs_more_bytes() {
    for whole in [
        connect(IPV4, &[192, 0, 2, 1]),
        connect(IPV6, &[0; 16]),
        connect(DOMAIN, &domain_address(b"example.com")),
    ] {
        for end in 0..whole.len() {
            assert_eq!(request(&whole[..end]), Ok(None), "{end} of {whole:?}");
        }
    }
}

#[test]
fn a_domain_past_253_bytes_is_refused() {
    let longest = vec![b'a'; MAX_DOMAIN];
    assert!(matches!(
        request(&connect(DOMAIN, &domain_address(&longest))),
        Ok(Some(_))
    ));
    let oversized = vec![b'a'; MAX_DOMAIN + 1];
    assert_eq!(
        request(&connect(DOMAIN, &domain_address(&oversized))),
        Err(GENERAL_FAILURE)
    );
}

#[test]
fn a_domain_that_is_empty_or_holds_other_bytes_is_refused() {
    for name in [
        &b""[..],
        b"example.com/x",
        b"user@example.com",
        b"a b",
        b"\xc3\xa9",
    ] {
        assert_eq!(
            request(&connect(DOMAIN, &domain_address(name))),
            Err(GENERAL_FAILURE),
            "{name:?}"
        );
    }
}

#[test]
fn a_command_other_than_connect_or_udp_associate_is_not_supported() {
    for command in [2, 9] {
        let mut bytes = connect(IPV4, &[192, 0, 2, 1]);
        bytes[1] = command;
        assert_eq!(request(&bytes), Err(COMMAND_NOT_SUPPORTED), "{command}");
    }
}

#[test]
fn an_unknown_address_type_is_not_supported() {
    assert_eq!(
        request(&[VERSION, CONNECT, 0, 2]),
        Err(ADDRESS_TYPE_NOT_SUPPORTED)
    );
}

#[test]
fn a_request_of_another_version_is_refused() {
    let mut bytes = connect(IPV4, &[192, 0, 2, 1]);
    bytes[0] = 4;
    assert_eq!(request(&bytes), Err(GENERAL_FAILURE));
}

/// A UDP ASSOCIATE request is read whole, and its address is not kept.
#[test]
fn a_udp_associate_request_is_read() {
    let mut bytes = connect(IPV4, &[0, 0, 0, 0]);
    bytes[1] = UDP_ASSOCIATE;
    assert_eq!(
        request(&bytes),
        Ok(Some((Command::UdpAssociate, bytes.len())))
    );
}

#[test]
fn a_reply_names_its_bound_address() {
    assert_eq!(reply(SUCCEEDED, NO_ADDRESS), [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(reply(COMMAND_NOT_SUPPORTED, NO_ADDRESS)[1], 7);
    assert_eq!(
        reply(SUCCEEDED, "[::1]:4660".parse().expect("an address")),
        [
            [5, 0, 0, 4].as_slice(),
            &Ipv6Addr::LOCALHOST.octets(),
            &[0x12, 0x34]
        ]
        .concat()
    );
}

/// One address of each type, the port 443.
fn every_address() -> [Address; 3] {
    [
        Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
        Host::Ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()),
        Host::Name("example.com".into()),
    ]
    .map(|host| Address { host, port: 443 })
}

/// A datagram to `address` carrying `payload`, as a SOCKS5 client sends it.
fn datagram(address: &Address, payload: &[u8]) -> Vec<u8> {
    let mut datagram = Vec::new();
    put_udp_header(&mut datagram, address);
    datagram.extend_from_slice(payload);
    datagram
}

#[test]
fn a_udp_header_of_every_address_type_is_read_as_written() {
    for address in every_address() {
        assert_eq!(
            udp_header(&datagram(&address, b"payload")),
            Ok((address.clone(), &b"payload"[..])),
            "{address}"
        );
        assert_eq!(
            udp_header(&datagram(&address, b"")),
            Ok((address.clone(), &b""[..])),
            "{address} with an empty payload"
        );
    }
}

#[test]
fn a_udp_header_names_a_name_as_a_name() {
    let mut header = Vec::new();
    put_udp_header(
        &mut header,
        &Address {
            host: Host::Name("example.com".into()),
            port: 53,
        },
    );
    assert_eq!(header, b"\0\0\0\x03\x0bexample.com\0\x35");
}

#[test]
fn a_truncated_udp_header_is_malformed() {
    for address in every_address() {
        let whole = datagram(&address, b"");
        for end in 0..whole.len() {
            assert_eq!(
                udp_header(&whole[..end]),
                Err(Unusable::Malformed),
                "{end} bytes of {address}"
            );
        }
    }
}

#[test]
fn a_fragment_is_not_taken() {
    let mut fragment = datagram(&every_address()[0], b"payload");
    for number in [1, 0x7f, 0x80, 0xff] {
        fragment[2] = number;
        assert_eq!(udp_header(&fragment), Err(Unusable::Fragment), "{number}");
    }
}

#[test]
fn a_udp_header_with_an_oversized_domain_or_an_unknown_type_is_malformed() {
    let mut oversized = vec![0, 0, 0, DOMAIN];
    oversized.extend(domain_address(&[b'a'; MAX_DOMAIN + 1]));
    oversized.extend_from_slice(&53u16.to_be_bytes());
    assert_eq!(udp_header(&oversized), Err(Unusable::Malformed));
    assert_eq!(
        udp_header(&[0, 0, 0, 2, 0, 0]),
        Err(Unusable::Malformed),
        "an unknown address type"
    );
}

#[test]
fn the_handshake_bound_holds_the_largest_greeting_and_request() {
    let mut largest = vec![VERSION, 255];
    largest.extend(0..=254);
    assert_eq!(greeting(&largest), Ok(Some(257)));
    let request = connect(DOMAIN, &domain_address(&[b'a'; 255]));
    assert_eq!(largest.len() + request.len(), MAX_HANDSHAKE);
}

#[test]
fn client_method_and_associate_replies_are_read_and_refused_at_their_edges() {
    assert_eq!(method_reply(&[]), Ok(None));
    assert_eq!(method_reply(&[5]), Ok(None));
    assert_eq!(method_reply(&[5, 0, 99]), Ok(Some(2)));
    assert_eq!(method_reply(&[4, 0]), Err(MethodRefusal::Version(4)));
    assert_eq!(method_reply(&[5, 0xff]), Err(MethodRefusal::Rejected(0xff)));

    let v4_req = udp_associate_request(false);
    assert_eq!(request(&v4_req), Ok(Some((Command::UdpAssociate, 10))));
    let v6_req = udp_associate_request(true);
    assert_eq!(request(&v6_req), Ok(Some((Command::UdpAssociate, 22))));

    for bound in [
        "127.0.0.1:56115".parse::<SocketAddr>().expect("v4"),
        "[::1]:56115".parse::<SocketAddr>().expect("v6"),
    ] {
        let wire = reply(SUCCEEDED, bound);
        for cut in 0..wire.len() {
            assert_eq!(parse_reply(&wire[..cut]), Ok(None), "{cut} of {bound}");
        }
        let mut with_tail = wire.clone();
        with_tail.extend_from_slice(b"extra");
        assert_eq!(
            parse_reply(&with_tail),
            Ok(Some((
                Address {
                    host: Host::Ip(bound.ip()),
                    port: bound.port(),
                },
                wire.len()
            )))
        );
    }

    assert_eq!(parse_reply(&[4]), Err(ReplyRefusal::Version(4)));
    assert_eq!(
        parse_reply(&reply(COMMAND_NOT_SUPPORTED, NO_ADDRESS)),
        Err(ReplyRefusal::Failed(COMMAND_NOT_SUPPORTED))
    );
    assert_eq!(
        parse_reply(&[VERSION, SUCCEEDED, 0, 2]),
        Err(ReplyRefusal::MalformedAddress)
    );
}

#[test]
fn stack_reply_and_udp_associate_buffers_match_vec_encoding() {
    let v4: SocketAddr = "127.0.0.1:4660".parse().expect("v4");
    let v6: SocketAddr = "[2001:db8::1]:4660".parse().expect("v6");

    let v4_reply = reply_buf(SUCCEEDED, v4);
    assert_eq!(v4_reply.len(), 10);
    assert_eq!(v4_reply.as_slice(), reply(SUCCEEDED, v4).as_slice());
    assert_eq!(v4_reply.as_slice(), &[5, 0, 0, 1, 127, 0, 0, 1, 0x12, 0x34]);

    let fail_reply = reply_buf(GENERAL_FAILURE, NO_ADDRESS);
    assert_eq!(fail_reply.len(), 10);
    assert_eq!(
        fail_reply.as_slice(),
        reply(GENERAL_FAILURE, NO_ADDRESS).as_slice()
    );

    let v6_reply = reply_buf(SUCCEEDED, v6);
    assert_eq!(v6_reply.len(), 22);
    assert_eq!(v6_reply.as_slice(), reply(SUCCEEDED, v6).as_slice());

    let v4_req = udp_associate_request_buf(false);
    assert_eq!(v4_req.len(), 10);
    assert_eq!(v4_req.as_slice(), udp_associate_request(false).as_slice());

    let v6_req = udp_associate_request_buf(true);
    assert_eq!(v6_req.len(), 22);
    assert_eq!(v6_req.as_slice(), udp_associate_request(true).as_slice());
}
