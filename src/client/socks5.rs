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

#[cfg(test)]
mod tests;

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

/// The most bytes a SOCKS5 reply takes: 4 header bytes, a 1-byte length, a 255-byte domain name,
/// and a 2-byte port.
pub const MAX_REPLY: usize = 4 + 1 + 255 + 2;

/// The longest SOCKS5 UDP datagram header accepted or written: 3 header bytes, an address type, a
/// 1-byte length, [`MAX_DOMAIN`] bytes of domain name, and a 2-byte port.
pub const MAX_UDP_HEADER: usize = 3 + 1 + 1 + MAX_DOMAIN + 2;

/// The greeting `bauta` sends to an upstream SOCKS5 proxy: version 5, offering "no authentication"
/// alone.
pub const CLIENT_GREETING: [u8; 3] = [VERSION, 1, NO_AUTHENTICATION];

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
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressRef<'a> {
    pub host: HostRef<'a>,
    pub port: u16,
}

/// Borrowed form of [`Host`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostRef<'a> {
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

/// The authority form: `host:port`, with an IPv6 address in brackets.
impl fmt::Display for AddressRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.host {
            HostRef::Ip(ip) => SocketAddr::new(ip, self.port).fmt(f),
            HostRef::Name(name) => write!(f, "{name}:{}", self.port),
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

/// Borrowed form of [`Command`] for zero-allocation SOCKS5 request parsing.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandRef<'a> {
    /// A TCP tunnel to the borrowed address.
    Connect(AddressRef<'a>),
    /// A UDP association.
    UdpAssociate,
}

impl CommandRef<'_> {
    fn to_owned(self) -> Command {
        match self {
            Self::Connect(address) => Command::Connect(address.to_owned()),
            Self::UdpAssociate => Command::UdpAssociate,
        }
    }
}

/// Why a datagram from the SOCKS5 client is dropped.
#[derive(Debug, PartialEq, Eq)]
pub enum Unusable {
    /// Its fragment number is not 0.
    Fragment,
    /// Its header is cut short, or names no address `bauta` takes.
    Malformed,
}

/// Why an upstream SOCKS5 proxy's 2-byte method choice is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum MethodRefusal {
    /// The version byte is not 5.
    Version(u8),
    /// The proxy did not pick "no authentication" (0).
    Rejected(u8),
}

/// Why an upstream SOCKS5 proxy's reply to a request is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum ReplyRefusal {
    /// The version byte is not 5.
    Version(u8),
    /// The reply code is not `SUCCEEDED` (0).
    Failed(u8),
    /// The bound address field is malformed or uses an unsupported address type.
    MalformedAddress,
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

/// Reads a request from the start of `bytes`, borrowing any domain name without allocating.
///
/// `Ok(None)` when more bytes are needed, and `Ok(Some((command, length)))` for a complete request,
/// with its length. `Err` carries the reply code to refuse the request with.
#[doc(hidden)]
pub fn request_ref(bytes: &[u8]) -> Result<Option<(CommandRef<'_>, usize)>, u8> {
    let Some(&[version, command, _reserved]) = bytes.first_chunk::<3>() else {
        return Ok(None);
    };
    if version != VERSION {
        return Err(GENERAL_FAILURE);
    }
    if !matches!(command, CONNECT | UDP_ASSOCIATE) {
        return Err(COMMAND_NOT_SUPPORTED);
    }
    let Some((address, length)) = address_ref(&bytes[3..])? else {
        return Ok(None);
    };
    let command = match command {
        CONNECT => CommandRef::Connect(address),
        _ => CommandRef::UdpAssociate,
    };
    Ok(Some((command, 3 + length)))
}

/// Reads a request from the start of `bytes`.
///
/// `Ok(None)` when more bytes are needed, and `Ok(Some((command, length)))` for a complete request,
/// with its length. `Err` carries the reply code to refuse the request with.
pub fn request(bytes: &[u8]) -> Result<Option<(Command, usize)>, u8> {
    Ok(request_ref(bytes)?.map(|(command, length)| (command.to_owned(), length)))
}

/// Reads the header of a datagram from the SOCKS5 client, returning a borrowed target and the
/// payload behind it without allocating.
#[doc(hidden)]
pub fn udp_header_ref(datagram: &[u8]) -> Result<(AddressRef<'_>, &[u8]), Unusable> {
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

impl Address {
    /// Exact byte length that [`put_udp_header`] writes for `self`, without allocating.
    pub(crate) fn udp_header_len(&self) -> usize {
        let addr_len = match &self.host {
            Host::Ip(IpAddr::V4(_)) => 1 + 4,
            Host::Ip(IpAddr::V6(_)) => 1 + 16,
            Host::Name(name) => 1 + 1 + name.len(),
        };
        3 + addr_len + 2
    }
}

/// Writes the header of a datagram to the SOCKS5 client that names `address`.
pub fn put_udp_header(out: &mut Vec<u8>, address: &Address) {
    out.extend_from_slice(&[0, 0, 0]);
    put_address(out, address);
}

/// Fixed-capacity stack buffer for a SOCKS5 reply or IP-addressed `UDP ASSOCIATE` request: 10
/// bytes for IPv4 (`VER, REP/CMD, RSV, ATYP, ADDR[4], PORT[2]`) or 22 bytes for IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyBuf {
    bytes: [u8; 22],
    len: u8,
}

impl ReplyBuf {
    /// Encoded wire bytes of the reply or request.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl AsRef<[u8]> for ReplyBuf {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::ops::Deref for ReplyBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

/// Encodes a 10-byte IPv4 or 22-byte IPv6 SOCKS5 reply or request into a stack buffer.
fn encode_ip_frame(second: u8, bound: SocketAddr) -> ReplyBuf {
    let mut bytes = [0u8; 22];
    bytes[0] = VERSION;
    bytes[1] = second;
    bytes[2] = 0;
    let port_offset = match bound.ip() {
        IpAddr::V4(ip) => {
            bytes[3] = IPV4;
            bytes[4..8].copy_from_slice(&ip.octets());
            8
        }
        IpAddr::V6(ip) => {
            bytes[3] = IPV6;
            bytes[4..20].copy_from_slice(&ip.octets());
            20
        }
    };
    bytes[port_offset..port_offset + 2].copy_from_slice(&bound.port().to_be_bytes());
    ReplyBuf {
        bytes,
        len: u8::try_from(port_offset + 2).expect("IPv4 is 10 bytes and IPv6 is 22 bytes"),
    }
}

/// Stack-encoded reply with `code`, naming `bound` as the bound address without allocating.
pub fn reply_buf(code: u8, bound: SocketAddr) -> ReplyBuf {
    encode_ip_frame(code, bound)
}

/// The reply with `code`, naming `bound` as the bound address.
pub fn reply(code: u8, bound: SocketAddr) -> Vec<u8> {
    reply_buf(code, bound).as_slice().to_vec()
}

/// Reads an upstream SOCKS5 proxy's 2-byte method selection from the start of `bytes`.
///
/// `Ok(None)` when fewer than 2 bytes are present, and `Ok(Some(2))` when the proxy accepted "no
/// authentication".
pub fn method_reply(bytes: &[u8]) -> Result<Option<usize>, MethodRefusal> {
    let Some(&version) = bytes.first() else {
        return Ok(None);
    };
    if version != VERSION {
        return Err(MethodRefusal::Version(version));
    }
    let Some(&method) = bytes.get(1) else {
        return Ok(None);
    };
    if method != NO_AUTHENTICATION {
        return Err(MethodRefusal::Rejected(method));
    }
    Ok(Some(2))
}

/// Stack-encoded `UDP ASSOCIATE` request `bauta` sends to an upstream SOCKS5 proxy, naming an
/// unspecified client address of the proxy's address family (RFC 1928 section 6).
pub fn udp_associate_request_buf(ipv6: bool) -> ReplyBuf {
    let unspecified = if ipv6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    encode_ip_frame(UDP_ASSOCIATE, SocketAddr::new(unspecified, 0))
}

/// The `UDP ASSOCIATE` request `bauta` sends to an upstream SOCKS5 proxy, naming an unspecified
/// client address of the proxy's address family (RFC 1928 section 6).
pub fn udp_associate_request(ipv6: bool) -> Vec<u8> {
    udp_associate_request_buf(ipv6).as_slice().to_vec()
}

/// Reads an upstream SOCKS5 proxy's IP-addressed reply (`ATYP` `0x01` or `0x04`) from `bytes`
/// without domain parsing or heap allocation.
#[cfg(kani)]
pub(crate) fn parse_ip_reply(bytes: &[u8]) -> Result<Option<(SocketAddr, usize)>, ReplyRefusal> {
    let Some(&version) = bytes.first() else {
        return Ok(None);
    };
    if version != VERSION {
        return Err(ReplyRefusal::Version(version));
    }
    let Some(&code) = bytes.get(1) else {
        return Ok(None);
    };
    if code != SUCCEEDED {
        return Err(ReplyRefusal::Failed(code));
    }
    if bytes.len() < 3 {
        return Ok(None);
    }
    let Some((bound, length)) =
        address_ip(&bytes[3..]).map_err(|_| ReplyRefusal::MalformedAddress)?
    else {
        return Ok(None);
    };
    Ok(Some((bound, 3 + length)))
}

/// Reads an IP-addressed `UDP ASSOCIATE` request (`ATYP` `0x01` or `0x04`) from `bytes` without
/// domain parsing or heap allocation.
#[cfg(kani)]
pub(crate) fn parse_udp_associate_request_ip(
    bytes: &[u8],
) -> Result<Option<(SocketAddr, usize)>, u8> {
    let Some(&[version, command, _reserved]) = bytes.first_chunk::<3>() else {
        return Ok(None);
    };
    if version != VERSION {
        return Err(GENERAL_FAILURE);
    }
    if command != UDP_ASSOCIATE {
        return Err(COMMAND_NOT_SUPPORTED);
    }
    let Some((bound, length)) = address_ip(&bytes[3..])? else {
        return Ok(None);
    };
    Ok(Some((bound, 3 + length)))
}

/// Reads an upstream SOCKS5 proxy's reply from the start of `bytes`.
///
/// `Ok(None)` when more bytes are needed, and `Ok(Some((bound, length)))` when the reply is
/// complete and succeeded.
pub fn parse_reply(bytes: &[u8]) -> Result<Option<(Address, usize)>, ReplyRefusal> {
    let Some(&version) = bytes.first() else {
        return Ok(None);
    };
    if version != VERSION {
        return Err(ReplyRefusal::Version(version));
    }
    let Some(&code) = bytes.get(1) else {
        return Ok(None);
    };
    if code != SUCCEEDED {
        return Err(ReplyRefusal::Failed(code));
    }
    if bytes.len() < 3 {
        return Ok(None);
    }
    let Some((bound, length)) = address(&bytes[3..]).map_err(|_| ReplyRefusal::MalformedAddress)?
    else {
        return Ok(None);
    };
    Ok(Some((bound, 3 + length)))
}

/// Reads an address type, an address and a port from the start of `bytes`.
///
/// `Ok(None)` when more bytes are needed, and `Ok(Some((address, length)))` when they are all here.
/// `Err` carries the reply code that refuses them.
fn address(bytes: &[u8]) -> Result<Option<(Address, usize)>, u8> {
    Ok(address_ref(bytes)?.map(|(address, length)| (address.to_owned(), length)))
}

/// Reads an IPv4 or IPv6 address and port (`ATYP` `0x01` or `0x04`) from `bytes` without domain
/// parsing or heap allocation.
fn address_ip(bytes: &[u8]) -> Result<Option<(SocketAddr, usize)>, u8> {
    let Some((&address_type, rest)) = bytes.split_first() else {
        return Ok(None);
    };
    let (ip, rest) = match address_type {
        IPV4 => match rest.split_first_chunk::<4>() {
            Some((octets, rest)) => (IpAddr::V4(Ipv4Addr::from(*octets)), rest),
            None => return Ok(None),
        },
        IPV6 => match rest.split_first_chunk::<16>() {
            Some((octets, rest)) => (IpAddr::V6(Ipv6Addr::from(*octets)), rest),
            None => return Ok(None),
        },
        _ => return Err(ADDRESS_TYPE_NOT_SUPPORTED),
    };
    let Some((port, rest)) = rest.split_first_chunk::<2>() else {
        return Ok(None);
    };
    Ok(Some((
        SocketAddr::new(ip, u16::from_be_bytes(*port)),
        bytes.len() - rest.len(),
    )))
}

/// Borrowed variant of [`address`] that avoids allocating domain names.
fn address_ref(bytes: &[u8]) -> Result<Option<(AddressRef<'_>, usize)>, u8> {
    let Some((&address_type, rest)) = bytes.split_first() else {
        return Ok(None);
    };
    if address_type == DOMAIN {
        let Some((&length, rest)) = rest.split_first() else {
            return Ok(None);
        };
        let Some(name) = rest.get(..usize::from(length)) else {
            return Ok(None);
        };
        let host = HostRef::Name(domain(name)?);
        let rest = &rest[name.len()..];
        let Some((port, rest)) = rest.split_first_chunk::<2>() else {
            return Ok(None);
        };
        return Ok(Some((
            AddressRef {
                host,
                port: u16::from_be_bytes(*port),
            },
            bytes.len() - rest.len(),
        )));
    }
    Ok(address_ip(bytes)?.map(|(sock, len)| {
        (
            AddressRef {
                host: HostRef::Ip(sock.ip()),
                port: sock.port(),
            },
            len,
        )
    }))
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
