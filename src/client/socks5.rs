//! The SOCKS5 wire format, as far as `bauta` speaks it.
//!
//! These are parsers and encoders only; reading and writing the socket is
//! `tcp`'s job. RFC 1928 defines the protocol. Its text is not in the
//! project's RFC collection, so every rule below is stated as ours.
//!
//! The client opens with a greeting: the version 5, a count, and that many
//! method bytes. `bauta` accepts the method "no authentication" (0) and no
//! other, because the listener is on loopback only. Then the client sends one
//! request: the version, a command, a reserved byte, an address type, the
//! address and a port in network byte order. `bauta` carries `CONNECT` (1)
//! and answers every other command "command not supported". The address is
//! passed to the server as received, a name as a name, so the server resolves
//! it and `bauta` never does.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

/// The protocol version, the first byte of every message.
const VERSION: u8 = 5;

/// The method that needs no authentication.
const NO_AUTHENTICATION: u8 = 0x00;

/// The method byte that says no offered method is acceptable.
const NO_ACCEPTABLE_METHOD: u8 = 0xff;

/// The one command `bauta` carries.
const CONNECT: u8 = 1;

/// The address types: an IPv4 address, a domain name, an IPv6 address.
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;

/// The longest domain name accepted, in bytes.
///
/// The length byte allows 255. A DNS name in text form is at most 253
/// characters, so a longer one names no host.
const MAX_DOMAIN: usize = 253;

/// The most bytes a greeting and a request take together: a greeting with
/// 255 methods, and a request with a 255-byte domain name.
pub(crate) const MAX_HANDSHAKE: usize = (2 + 255) + (4 + 1 + 255 + 2);

/// The answer to a greeting that offers "no authentication".
pub(crate) const METHOD_ACCEPTED: [u8; 2] = [VERSION, NO_AUTHENTICATION];

/// The answer to a greeting that does not.
pub(crate) const METHOD_REFUSED: [u8; 2] = [VERSION, NO_ACCEPTABLE_METHOD];

/// Reply codes.
pub(crate) const SUCCEEDED: u8 = 0x00;
pub(crate) const GENERAL_FAILURE: u8 = 0x01;
pub(crate) const COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub(crate) const ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// Why a greeting is refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GreetingRefusal {
    /// The version is not 5. A client that speaks another version cannot read
    /// an answer, so none is sent.
    Version,
    /// "No authentication" is not among the methods offered. The answer is
    /// [`METHOD_REFUSED`].
    NoAcceptableMethod,
}

/// Reads a greeting from the start of `bytes`.
///
/// `Ok(None)` when more bytes are needed, and `Ok(Some(length))` with the
/// greeting's length when it is complete and offers "no authentication".
pub(crate) fn greeting(bytes: &[u8]) -> Result<Option<usize>, GreetingRefusal> {
    let Some((&version, rest)) = bytes.split_first() else {
        return Ok(None);
    };
    if version != VERSION {
        return Err(GreetingRefusal::Version);
    }
    let Some((&count, rest)) = rest.split_first() else {
        return Ok(None);
    };
    let Some(methods) = rest.get(..usize::from(count)) else {
        return Ok(None);
    };
    if !methods.contains(&NO_AUTHENTICATION) {
        return Err(GreetingRefusal::NoAcceptableMethod);
    }
    Ok(Some(2 + methods.len()))
}

/// Reads a request from the start of `bytes`.
///
/// `Ok(None)` when more bytes are needed, and `Ok(Some((authority, length)))`
/// for a complete `CONNECT`, with the authority to send to the server and the
/// request's length. `Err` carries the reply code to refuse the request with.
pub(crate) fn request(bytes: &[u8]) -> Result<Option<(String, usize)>, u8> {
    let Some(&[version, command, _reserved, address_type]) = bytes.first_chunk::<4>() else {
        return Ok(None);
    };
    if version != VERSION {
        return Err(GENERAL_FAILURE);
    }
    if command != CONNECT {
        return Err(COMMAND_NOT_SUPPORTED);
    }
    let rest = &bytes[4..];
    let (host, rest) = match address_type {
        IPV4 => match rest.split_first_chunk::<4>() {
            Some((octets, rest)) => (Host::Ip(Ipv4Addr::from(*octets).into()), rest),
            None => return Ok(None),
        },
        IPV6 => match rest.split_first_chunk::<16>() {
            Some((octets, rest)) => (Host::Ip(Ipv6Addr::from(*octets).into()), rest),
            None => return Ok(None),
        },
        DOMAIN => {
            let Some((&length, rest)) = rest.split_first() else {
                return Ok(None);
            };
            let Some(name) = rest.get(..usize::from(length)) else {
                return Ok(None);
            };
            (Host::Name(domain(name)?), &rest[name.len()..])
        }
        _ => return Err(ADDRESS_TYPE_NOT_SUPPORTED),
    };
    let Some((port, _)) = rest.split_first_chunk::<2>() else {
        return Ok(None);
    };
    let port = u16::from_be_bytes(*port);
    let authority = match host {
        Host::Ip(ip) => SocketAddr::new(ip, port).to_string(),
        Host::Name(name) => format!("{name}:{port}"),
    };
    let length = bytes.len() - rest.len() + 2;
    Ok(Some((authority, length)))
}

/// The host a request names.
enum Host<'a> {
    Ip(std::net::IpAddr),
    Name(&'a str),
}

/// A domain name from a request, or the reply code that refuses it.
///
/// Our rule: 1 to [`MAX_DOMAIN`] bytes of letters, digits, `-`, `.` and `_`.
/// That covers every host name, and leaves out every byte that would change
/// the meaning of the authority the name is put into.
fn domain(name: &[u8]) -> Result<&str, u8> {
    let allowed = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_');
    if name.is_empty() || name.len() > MAX_DOMAIN || !name.iter().all(allowed) {
        return Err(GENERAL_FAILURE);
    }
    std::str::from_utf8(name).map_err(|_| GENERAL_FAILURE)
}

/// The reply with `code`, naming the IPv4 address 0.0.0.0 and port 0 as the
/// bound address.
///
/// The bound address would be the server's side of the target connection,
/// which `bauta` does not know; a SOCKS5 client does not need it to use the
/// tunnel.
pub(crate) fn reply(code: u8) -> [u8; 10] {
    [VERSION, code, 0, IPV4, 0, 0, 0, 0, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `CONNECT` request for `address` of `address_type`, port 443.
    fn connect(address_type: u8, address: &[u8]) -> Vec<u8> {
        let mut request = vec![VERSION, CONNECT, 0, address_type];
        request.extend_from_slice(address);
        request.extend_from_slice(&443u16.to_be_bytes());
        request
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
                request(&bytes),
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
            request(&bytes),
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
    fn a_command_other_than_connect_is_not_supported() {
        for command in [2, 3, 9] {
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

    #[test]
    fn a_reply_names_no_bound_address() {
        assert_eq!(reply(SUCCEEDED), [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(reply(COMMAND_NOT_SUPPORTED)[1], 7);
    }

    #[test]
    fn the_handshake_bound_holds_the_largest_greeting_and_request() {
        let mut largest = vec![VERSION, 255];
        largest.extend(0..=254);
        assert_eq!(greeting(&largest), Ok(Some(257)));
        let request = connect(DOMAIN, &domain_address(&[b'a'; 255]));
        assert_eq!(largest.len() + request.len(), MAX_HANDSHAKE);
    }
}
