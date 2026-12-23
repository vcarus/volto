//! The SOCKS5 wire format, as far as `bauta` speaks it.
//!
//! These are parsers and encoders only; reading and writing the sockets is the job of `handshake`,
//! `tcp` and `udp`. RFC 1928 defines the protocol. Every rule below is stated as ours.
//!
//! The client opens with a greeting: the version 5, a count, and that many method bytes. `bauta`
//! accepts the method "no authentication" (0) and no other, because the listener is on loopback
//! only. Then the client sends one request: the version, a command, a reserved byte, an address
//! type, the address and a port in network byte order. `bauta` carries `CONNECT` (1) and
//! `UDP ASSOCIATE` (3), and answers every other command "command not supported". An address is
//! passed to the server as received, a name as a name, so the server resolves it and `bauta` never
//! does.
//!
//! Each datagram of a UDP association starts with a header: two reserved bytes, a fragment number,
//! and an address in the request's form. `bauta` takes only whole datagrams, whose fragment number
//! is 0.
//!
//! The module is public, and hidden, for the `socks5` fuzz target and the properties in
//! `tests/it_props.rs`, which call the parsers and encoders directly (D83). The items they name are
//! `pub`. The rest stay inside the crate.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The protocol version, the first byte of every message.
const VERSION: u8 = 5;

/// The method that needs no authentication.
const NO_AUTHENTICATION: u8 = 0x00;

/// The method byte that says no offered method is acceptable.
const NO_ACCEPTABLE_METHOD: u8 = 0xff;

/// The two commands `bauta` carries.
const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;

/// The address types: an IPv4 address, a domain name, an IPv6 address.
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;

/// The longest domain name accepted, in bytes.
///
/// The length byte allows 255. A DNS name in text form is at most 253 characters, so a longer one
/// names no host.
pub const MAX_DOMAIN: usize = 253;

/// The most bytes a greeting and a request take together: a greeting with 255 methods, and a
/// request with a 255-byte domain name.
pub const MAX_HANDSHAKE: usize = (2 + 255) + (4 + 1 + 255 + 2);

/// The answer to a greeting that offers "no authentication".
pub(super) const METHOD_ACCEPTED: [u8; 2] = [VERSION, NO_AUTHENTICATION];

/// The answer to a greeting that does not.
pub(super) const METHOD_REFUSED: [u8; 2] = [VERSION, NO_ACCEPTABLE_METHOD];

/// Reply codes.
pub(super) const SUCCEEDED: u8 = 0x00;
pub(super) const GENERAL_FAILURE: u8 = 0x01;
pub(super) const COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub(super) const ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// The bound address of a reply that has none to name: 0.0.0.0, port 0.
///
/// A `CONNECT` reply would name the server's side of the target connection, which `bauta` does not
/// know. A SOCKS5 client does not need it to use the tunnel.
pub(super) const NO_ADDRESS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// Why a greeting is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum GreetingRefusal {
    /// The version is not 5. A client that speaks another version cannot read an answer, so none is
    /// sent.
    Version,
    /// "No authentication" is not among the methods offered. The answer is `METHOD_REFUSED`.
    NoAcceptableMethod,
}

/// A host and a port, as a SOCKS5 message names them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Address {
    pub host: Host,
    pub port: u16,
}

/// The host of an [`Address`]: an IP address, or a name that stays a name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Ip(IpAddr),
    Name(Box<str>),
}

/// Borrowed form of [`Address`] for zero-allocation UDP table lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct AddressRef<'a> {
    pub(super) host: HostRef<'a>,
    pub(super) port: u16,
}

/// Borrowed form of [`Host`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum HostRef<'a> {
    Ip(IpAddr),
    Name(&'a str),
}

impl AddressRef<'_> {
    pub(super) fn to_owned(self) -> Address {
        Address {
            host: match self.host {
                HostRef::Ip(ip) => Host::Ip(ip),
                HostRef::Name(name) => Host::Name(name.into()),
            },
            port: self.port,
        }
    }
}

/// The host as text: an IPv6 address without brackets.
impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Name(name) => f.write_str(name),
        }
    }
}

/// The authority form: `host:port`, with an IPv6 address in brackets.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(ip) => SocketAddr::new(*ip, self.port).fmt(f),
            Host::Name(name) => write!(f, "{name}:{}", self.port),
        }
    }
}

/// What a request asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// A TCP tunnel to the address.
    Connect(Address),
    /// A UDP association. The request's address is where the client expects to send from, and
    /// `bauta` does not use it: `udp` takes the first loopback address that sends.
    UdpAssociate,
}

/// Why a datagram from the SOCKS5 client is dropped.
#[derive(Debug, PartialEq, Eq)]
pub enum Unusable {
    /// Its fragment number is not 0.
    Fragment,
    /// Its header is cut short, or names no address `bauta` takes.
    Malformed,
}

/// Reads a greeting from the start of `bytes`.
///
/// `Ok(None)` when more bytes are needed, and `Ok(Some(length))` with the greeting's length when it
/// is complete and offers "no authentication".
pub fn greeting(bytes: &[u8]) -> Result<Option<usize>, GreetingRefusal> {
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
/// `Ok(None)` when more bytes are needed, and `Ok(Some((command, length)))` for a complete request,
/// with its length. `Err` carries the reply code to refuse the request with.
pub fn request(bytes: &[u8]) -> Result<Option<(Command, usize)>, u8> {
    let Some(&[version, command, _reserved]) = bytes.first_chunk::<3>() else {
        return Ok(None);
    };
    if version != VERSION {
        return Err(GENERAL_FAILURE);
    }
    if !matches!(command, CONNECT | UDP_ASSOCIATE) {
        return Err(COMMAND_NOT_SUPPORTED);
    }
    let Some((address, length)) = address(&bytes[3..])? else {
        return Ok(None);
    };
    let command = match command {
        CONNECT => Command::Connect(address),
        _ => Command::UdpAssociate,
    };
    Ok(Some((command, 3 + length)))
}

/// Reads the header of a datagram from the SOCKS5 client, returning a borrowed target and the
/// payload behind it without allocating.
pub(super) fn udp_header_ref(datagram: &[u8]) -> Result<(AddressRef<'_>, &[u8]), Unusable> {
    let Some(&[_, _, fragment]) = datagram.first_chunk::<3>() else {
        return Err(Unusable::Malformed);
    };
    if fragment != 0 {
        return Err(Unusable::Fragment);
    }
    match address_ref(&datagram[3..]) {
        Ok(Some((address, length))) => Ok((address, &datagram[3 + length..])),
        Ok(None) | Err(_) => Err(Unusable::Malformed),
    }
}

/// Reads the header of a datagram from the SOCKS5 client, and returns the target it names and the
/// payload behind it.
pub fn udp_header(datagram: &[u8]) -> Result<(Address, &[u8]), Unusable> {
    udp_header_ref(datagram).map(|(address, payload)| (address.to_owned(), payload))
}

/// Writes the header of a datagram to the SOCKS5 client that names `address`.
pub fn put_udp_header(out: &mut Vec<u8>, address: &Address) {
    out.extend_from_slice(&[0, 0, 0]);
    put_address(out, address);
}

/// The reply with `code`, naming `bound` as the bound address.
pub fn reply(code: u8, bound: SocketAddr) -> Vec<u8> {
    let mut reply = vec![VERSION, code, 0];
    put_address(
        &mut reply,
        &Address {
            host: Host::Ip(bound.ip()),
            port: bound.port(),
        },
    );
    reply
}

/// Reads an address type, an address and a port from the start of `bytes`.
///
/// `Ok(None)` when more bytes are needed, and `Ok(Some((address, length)))` when they are all here.
/// `Err` carries the reply code that refuses them.
fn address(bytes: &[u8]) -> Result<Option<(Address, usize)>, u8> {
    Ok(address_ref(bytes)?.map(|(address, length)| (address.to_owned(), length)))
}

/// Borrowed variant of [`address`] that avoids allocating domain names.
fn address_ref(bytes: &[u8]) -> Result<Option<(AddressRef<'_>, usize)>, u8> {
    let Some((&address_type, rest)) = bytes.split_first() else {
        return Ok(None);
    };
    let (host, rest) = match address_type {
        IPV4 => match rest.split_first_chunk::<4>() {
            Some((octets, rest)) => (HostRef::Ip(Ipv4Addr::from(*octets).into()), rest),
            None => return Ok(None),
        },
        IPV6 => match rest.split_first_chunk::<16>() {
            Some((octets, rest)) => (HostRef::Ip(Ipv6Addr::from(*octets).into()), rest),
            None => return Ok(None),
        },
        DOMAIN => {
            let Some((&length, rest)) = rest.split_first() else {
                return Ok(None);
            };
            let Some(name) = rest.get(..usize::from(length)) else {
                return Ok(None);
            };
            (HostRef::Name(domain(name)?), &rest[name.len()..])
        }
        _ => return Err(ADDRESS_TYPE_NOT_SUPPORTED),
    };
    let Some((port, rest)) = rest.split_first_chunk::<2>() else {
        return Ok(None);
    };
    let address = AddressRef {
        host,
        port: u16::from_be_bytes(*port),
    };
    Ok(Some((address, bytes.len() - rest.len())))
}

/// Writes `address` as [`address`] reads it.
fn put_address(out: &mut Vec<u8>, address: &Address) {
    match &address.host {
        Host::Ip(IpAddr::V4(ip)) => {
            out.push(IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.push(IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Host::Name(name) => {
            out.push(DOMAIN);
            out.push(u8::try_from(name.len()).expect("a name is at most 253 bytes"));
            out.extend_from_slice(name.as_bytes());
        }
    }
    out.extend_from_slice(&address.port.to_be_bytes());
}

/// A domain name from a request, or the reply code that refuses it.
///
/// Our rule: 1 to [`MAX_DOMAIN`] bytes of letters, digits, `-`, `.` and `_`. That covers every host
/// name, and leaves out every byte that would change the meaning of the authority or the path the
/// name is put into.
fn domain(name: &[u8]) -> Result<&str, u8> {
    let allowed = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_');
    if name.is_empty() || name.len() > MAX_DOMAIN || !name.iter().all(allowed) {
        return Err(GENERAL_FAILURE);
    }
    std::str::from_utf8(name).map_err(|_| GENERAL_FAILURE)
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
}
