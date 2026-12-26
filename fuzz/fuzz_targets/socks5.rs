//! The SOCKS5 wire format `bauta` speaks on loopback: a client connection's greeting and request,
//! an upstream SOCKS5 proxy's 2-byte method choice and reply, and the header of each datagram of a
//! UDP association.
//!
//! The input is read three ways. As an incoming connection, it is a greeting and then a request on
//! the bytes after the greeting, as `client::handshake` reads them. As an upstream proxy's
//! answer, it is a 2-byte method selection and then a reply, as `client::proxy` reads them. All
//! streaming parsers start again from the first byte on every call, so each is given every prefix
//! of its bytes, which is every way the reads can fall. As a datagram, it is a header and a
//! payload.
//!
//! The oracles beyond "no panic":
//!
//! * "Need more" is answered only while the greeting and the request together are under
//!   `MAX_HANDSHAKE` bytes, and while a proxy reply is under `MAX_REPLY` bytes, so each reader's
//!   fixed buffer always has room for the next read.
//! * The first other answer comes at the byte that completes the message, so a length is never more
//!   than the bytes given. Bytes after that never change the answer, whether it accepts or refuses.
//! * An address is written as it was read, from the address type to the port, and a header written
//!   for it reads back as the same address and payload. Only the two reserved bytes of a datagram
//!   can differ, because the parser does not read them and the writer sets them to 0.
//! * A reply that names an IP address carries it as a header does.
//! * A name is 1 to `MAX_DOMAIN` letters, digits, `-`, `.` and `_`.
//!
//! The writers are handed what the parsers give: `client::udp` writes the header of a datagram to
//! the client for the target a datagram from it named, and a reply names an IP address, which a
//! header names too. So writing back what was read covers every address the writers are handed.

#![no_main]

use std::fmt::Debug;
use std::net::SocketAddr;

use libfuzzer_sys::fuzz_target;
use volto::client::socks5::{
    Address, AddressRef, Command, CommandRef, Host, HostRef, MAX_DOMAIN, MAX_HANDSHAKE, MAX_REPLY,
    greeting, method_reply, parse_reply, put_udp_header, reply, reply_buf, request, request_ref,
    udp_associate_request, udp_associate_request_buf, udp_header, udp_header_ref,
};

fuzz_target!(|data: &[u8]| {
    handshake(data);
    proxy_response(data);
    datagram(data);
    udp_associate_roundtrip(data);
});

/// Asserts that `addr_ref` names the exact same host and port as `addr`.
fn assert_address_parity(addr_ref: AddressRef<'_>, addr: &Address) {
    assert_eq!(addr_ref.port, addr.port);
    match (addr_ref.host, &addr.host) {
        (HostRef::Ip(a), Host::Ip(b)) => assert_eq!(a, *b),
        (HostRef::Name(a), Host::Name(b)) => assert_eq!(a, &**b),
        _ => panic!("borrowed and owned SOCKS5 addresses disagreed on host variant"),
    }
}

/// Parses a SOCKS5 request with both `request_ref` and `request`, asserting exact differential
/// equivalence across `Ok(None)`, `Ok(Some(_))`, and `Err(code)`.
fn request_checked(bytes: &[u8]) -> Result<Option<(Command, usize)>, u8> {
    let borrowed = request_ref(bytes);
    let owned = request(bytes);
    match (&borrowed, &owned) {
        (Ok(None), Ok(None)) => {}
        (
            Ok(Some((CommandRef::Connect(addr_ref), len_ref))),
            Ok(Some((Command::Connect(addr), len))),
        ) => {
            assert_eq!(len_ref, len);
            assert_address_parity(*addr_ref, addr);
        }
        (Ok(Some((CommandRef::UdpAssociate, len_ref))), Ok(Some((Command::UdpAssociate, len)))) => {
            assert_eq!(len_ref, len);
        }
        (Err(code_ref), Err(code)) => assert_eq!(code_ref, code),
        _ => panic!("request_ref and request disagreed: {borrowed:?} vs {owned:?}"),
    }
    owned
}

/// Reads `data` as a connection: a greeting, then a request on what follows.
fn handshake(data: &[u8]) {
    let Some(Ok(read)) = first_answer(data, 0, greeting, |&length| length) else {
        return;
    };
    let rest = &data[read..];
    match first_answer(rest, read, request_checked, |&(_, length)| length) {
        Some(Ok((Command::Connect(address), length))) => {
            // After the version, the command and the reserved byte.
            check(&address, &rest[3..length]);
        }
        Some(Ok((Command::UdpAssociate, length))) => {
            assert_eq!(rest[0], 5);
            assert_eq!(rest[1], 3);
            match rest[3] {
                1 => assert_eq!(length, 10, "IPv4 UDP ASSOCIATE must be 10 bytes"),
                4 => assert_eq!(length, 22, "IPv6 UDP ASSOCIATE must be 22 bytes"),
                3 => {
                    let name_len = usize::from(rest[4]);
                    assert!(
                        (1..=MAX_DOMAIN).contains(&name_len),
                        "domain length out of bounds: {name_len}"
                    );
                    assert_eq!(length, 7 + name_len);
                }
                atyp => unreachable!("request() accepted unsupported ATYP {atyp}"),
            }
        }
        _ => {}
    }
}

/// Verifies `udp_associate_request_buf` stack/heap parity and exact round-trip through
/// `socks5::request`, including with arbitrary trailing bytes appended.
fn udp_associate_roundtrip(trailing: &[u8]) {
    for ipv6 in [false, true] {
        let expected_len = if ipv6 { 22 } else { 10 };
        let stack = udp_associate_request_buf(ipv6);
        let heap = udp_associate_request(ipv6);
        assert_eq!(stack.as_slice().len(), expected_len);
        assert_eq!(stack.as_slice(), heap.as_slice());
        assert_eq!(
            request_checked(stack.as_slice()),
            Ok(Some((Command::UdpAssociate, expected_len)))
        );

        let mut with_trailing = Vec::with_capacity(expected_len + trailing.len());
        with_trailing.extend_from_slice(stack.as_slice());
        with_trailing.extend_from_slice(trailing);
        assert_eq!(
            request_checked(&with_trailing),
            Ok(Some((Command::UdpAssociate, expected_len)))
        );
    }
}

/// Reads `data` as an upstream SOCKS5 proxy's 2-byte method choice followed by its reply.
fn proxy_response(data: &[u8]) {
    let Some(Ok(read)) = first_answer(data, 0, method_reply, |&length| length) else {
        return;
    };
    assert_eq!(read, 2);
    let rest = &data[read..];
    for end in 0..=rest.len() {
        let answer = parse_reply(&rest[..end]);
        match &answer {
            Ok(None) => {
                assert!(end < MAX_REPLY, "{end} reply bytes still need more");
                continue;
            }
            Ok(Some((bound, length))) => {
                assert_eq!(*length, end, "a reply is complete at its last byte");
                check(bound, &rest[3..*length]);
                if let Host::Ip(ip) = &bound.host {
                    let addr = SocketAddr::new(*ip, bound.port);
                    let expected_len = match addr {
                        SocketAddr::V4(_) => 10,
                        SocketAddr::V6(_) => 22,
                    };
                    let stack = reply_buf(0, addr);
                    assert_eq!(stack.as_slice().len(), expected_len);
                    assert_eq!(stack.as_slice(), reply(0, addr).as_slice());
                    assert_eq!(
                        parse_reply(stack.as_slice()),
                        Ok(Some((bound.clone(), expected_len)))
                    );
                }
            }
            Err(_) => {}
        }
        assert_eq!(parse_reply(rest), answer, "more bytes changed the reply");
        break;
    }
}

/// Gives `parse` every prefix of `bytes` and returns its first answer that is not "need more", or
/// `None` when every prefix needs more.
///
/// `before` is the count of handshake bytes already taken by earlier messages, and `length` is the
/// length a complete message reports.
fn first_answer<T: Debug + PartialEq, E: Debug + PartialEq>(
    bytes: &[u8],
    before: usize,
    parse: impl Fn(&[u8]) -> Result<Option<T>, E>,
    length: impl Fn(&T) -> usize,
) -> Option<Result<T, E>> {
    for end in 0..=bytes.len() {
        let answer = parse(&bytes[..end]);
        match &answer {
            Ok(None) => {
                assert!(
                    before + end < MAX_HANDSHAKE,
                    "{end} bytes after {before} still need more"
                );
                continue;
            }
            Ok(Some(message)) => assert_eq!(
                length(message),
                end,
                "a message is complete at its last byte"
            ),
            Err(_) => {}
        }
        assert_eq!(parse(bytes), answer, "more bytes changed the answer");
        return answer.transpose();
    }
    None
}

/// Reads `data` as a datagram from the SOCKS5 client.
fn datagram(data: &[u8]) {
    let borrowed = udp_header_ref(data);
    let owned = udp_header(data);
    match (&borrowed, &owned) {
        (Ok((addr_ref, payload_ref)), Ok((addr, payload))) => {
            assert_address_parity(*addr_ref, addr);
            assert_eq!(payload_ref.as_ptr(), payload.as_ptr());
            assert_eq!(payload_ref.len(), payload.len());
        }
        (Err(e1), Err(e2)) => assert_eq!(e1, e2),
        _ => panic!("udp_header_ref and udp_header disagreed on Ok/Err"),
    }
    let Ok((address, payload)) = owned else {
        return;
    };
    let header = data
        .strip_suffix(payload)
        .expect("the payload ends the datagram");
    // After the two reserved bytes and the fragment number.
    let mut written = check(&address, &header[3..]);

    if let Host::Ip(ip) = &address.host {
        // The first reserved byte, which the parser does not read, is the code.
        let code = data[0];
        let addr = SocketAddr::new(*ip, address.port);
        let expected_len = match addr {
            SocketAddr::V4(_) => 10,
            SocketAddr::V6(_) => 22,
        };
        let sent = reply(code, addr);
        let stack = reply_buf(code, addr);
        assert_eq!(stack.as_slice().len(), expected_len);
        assert_eq!(stack.as_slice(), sent.as_slice());
        assert_eq!(sent[0], 5);
        assert_eq!(sent[1..], [&[code, 0][..], &header[3..]].concat());
        if code == 0 {
            assert_eq!(
                parse_reply(stack.as_slice()),
                Ok(Some((address.clone(), expected_len)))
            );
        }
    }

    written.extend_from_slice(payload);
    assert_eq!(
        udp_header(&written),
        Ok((address.clone(), payload)),
        "a header written for {address} reads back"
    );
}

/// Holds what an address promises, given `read`, the bytes it was read from, and returns the
/// datagram header written for it.
fn check(address: &Address, read: &[u8]) -> Vec<u8> {
    if let Host::Name(name) = &address.host {
        assert!(
            (1..=MAX_DOMAIN).contains(&name.len())
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte)),
            "the name {name:?} breaks the module's rule"
        );
    }
    let mut written = Vec::new();
    put_udp_header(&mut written, address);
    assert_eq!(
        written[3..],
        *read,
        "{address} is not written as it was read"
    );
    written
}
