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
    Address, Command, Host, HostRef, MAX_DOMAIN, MAX_HANDSHAKE, MAX_REPLY, greeting, method_reply,
    parse_reply, put_udp_header, reply, request, udp_header, udp_header_ref,
};

fuzz_target!(|data: &[u8]| {
    handshake(data);
    proxy_response(data);
    datagram(data);
});

/// Reads `data` as a connection: a greeting, then a request on what follows.
fn handshake(data: &[u8]) {
    let Some(Ok(read)) = first_answer(data, 0, greeting, |&length| length) else {
        return;
    };
    let rest = &data[read..];
    if let Some(Ok((Command::Connect(address), length))) =
        first_answer(rest, read, request, |&(_, length)| length)
    {
        // After the version, the command and the reserved byte.
        check(&address, &rest[3..length]);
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
            assert_eq!(addr_ref.port, addr.port);
            match (addr_ref.host, &addr.host) {
                (HostRef::Ip(a), Host::Ip(b)) => assert_eq!(a, *b),
                (HostRef::Name(a), Host::Name(b)) => assert_eq!(a, &**b),
                _ => panic!("udp_header_ref and udp_header disagreed on host variant"),
            }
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
        let sent = reply(code, SocketAddr::new(*ip, address.port));
        assert_eq!(sent[1..], [&[code, 0][..], &header[3..]].concat());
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
