//! One SOCKS5 connection: the greeting and the request, then the command the request asks for.

use std::fmt::{self, Write as _};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tracing::debug;

use super::link::Link;
use super::quiet::Activity;
use super::socks5::{self, AddressRef, CommandRef, GreetingRefusal};
use super::{tcp, udp};

/// How long a SOCKS5 client has to send its greeting and its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Stack buffer sized for any valid SOCKS5 authority (`255`-byte domain + `:` + `65535` = 261
/// bytes, rounded up to 264), avoiding a heap allocation on every SOCKS5 `CONNECT`.
const STACK_AUTHORITY_CAP: usize = 264;

/// Formatted authority string held on the stack for all valid SOCKS5 addresses, falling back to a
/// heap `String` only if a synthetic address exceeds [`STACK_AUTHORITY_CAP`].
struct StackAuthority {
    buf: [u8; STACK_AUTHORITY_CAP],
    len: usize,
    overflow: Option<String>,
}

/// Fixed-capacity `fmt::Write` sink backed by a stack byte slice.
struct StackWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl fmt::Write for StackWriter<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let bytes = text.as_bytes();
        let end = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

impl StackAuthority {
    /// Formats `address` into the stack buffer, falling back to `to_string()` on overflow.
    fn from_address_ref(address: AddressRef<'_>) -> Self {
        let mut buf = [0u8; STACK_AUTHORITY_CAP];
        let mut writer = StackWriter {
            buf: &mut buf,
            len: 0,
        };
        if write!(&mut writer, "{address}").is_ok() {
            let len = writer.len;
            Self {
                buf,
                len,
                overflow: None,
            }
        } else {
            Self {
                buf,
                len: 0,
                overflow: Some(address.to_string()),
            }
        }
    }

    /// Returns the formatted authority slice.
    fn as_str(&self) -> &str {
        if let Some(overflow) = &self.overflow {
            overflow.as_str()
        } else {
            std::str::from_utf8(&self.buf[..self.len]).expect("Address Display writes ASCII/UTF-8")
        }
    }
}

/// Parsed SOCKS5 command with `CONNECT` targets already formatted onto the stack so no domain
/// `Box<str>` is allocated while reading the handshake.
///
/// Boxing `StackAuthority` would defeat its purpose; `Connect` is the common path and this enum is
/// dropped before `udp::run` starts.
#[allow(clippy::large_enum_variant)]
enum ParsedCommand {
    Connect(StackAuthority),
    UdpAssociate,
}

/// Serves one SOCKS5 connection, start to end, and records each relay in `activity`.
pub(super) async fn serve(mut local: TcpStream, link: Arc<Link>, activity: Arc<Activity>) {
    let (command, early) =
        match tokio::time::timeout(REQUEST_TIMEOUT, read_request(&mut local)).await {
            Ok(Ok(Some(request))) => request,
            // Refused, and answered.
            Ok(Ok(None)) => return,
            Ok(Err(error)) => {
                debug!(%error, "the SOCKS5 request could not be read");
                return;
            }
            Err(_elapsed) => {
                debug!("no complete SOCKS5 request arrived in time");
                return;
            }
        };
    match command {
        ParsedCommand::Connect(authority) => {
            tcp::run(local, authority.as_str(), early, &link, &activity).await;
        }
        // Bytes after the request mean nothing to an association.
        ParsedCommand::UdpAssociate => {
            drop(early);
            udp::run(local, link, activity).await;
        }
    }
}

/// Reads the greeting and the request, and answers the greeting.
///
/// Returns the command and any bytes that came after a `CONNECT` request (allocating nothing on
/// the heap when no trailing bytes coalesced), or `None` for a client that was refused and
/// answered. At most [`socks5::MAX_HANDSHAKE`] bytes are held at once on this future's stack,
/// which is dropped before the long-lived relay begins.
async fn read_request(local: &mut TcpStream) -> io::Result<Option<(ParsedCommand, Box<[u8]>)>> {
    let mut buf = [0u8; socks5::MAX_HANDSHAKE];
    let mut filled = 0;
    let greeting = loop {
        match socks5::greeting(&buf[..filled]) {
            Ok(Some(length)) => break length,
            Ok(None) => read_more(local, &mut buf, &mut filled).await?,
            Err(GreetingRefusal::Version) => return Ok(None),
            Err(GreetingRefusal::NoAcceptableMethod) => {
                local.write_all(&socks5::METHOD_REFUSED).await?;
                return Ok(None);
            }
        }
    };
    local.write_all(&socks5::METHOD_ACCEPTED).await?;
    buf.copy_within(greeting..filled, 0);
    filled = filled.saturating_sub(greeting);

    loop {
        match socks5::request_ref(&buf[..filled]) {
            Ok(Some((command, length))) => {
                return Ok(Some(match command {
                    CommandRef::Connect(address) => (
                        ParsedCommand::Connect(StackAuthority::from_address_ref(address)),
                        Box::from(&buf[length..filled]),
                    ),
                    CommandRef::UdpAssociate => (ParsedCommand::UdpAssociate, Box::new([])),
                }));
            }
            Ok(None) => read_more(local, &mut buf, &mut filled).await?,
            Err(code) => {
                let reply = socks5::reply_buf(code, socks5::NO_ADDRESS);
                local.write_all(reply.as_slice()).await?;
                return Ok(None);
            }
        }
    }
}

/// Appends what one read gives to `buf`, keeping it within [`socks5::MAX_HANDSHAKE`].
///
/// A message that is incomplete is shorter than its largest form, so the room left is never zero
/// when this is called. An EOF is an error: the client left before its request was complete.
async fn read_more(
    local: &mut TcpStream,
    buf: &mut [u8; socks5::MAX_HANDSHAKE],
    filled: &mut usize,
) -> io::Result<()> {
    match local.read(&mut buf[*filled..]).await? {
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        read => {
            *filled = filled.saturating_add(read);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::client::socks5::{Command, HostRef};

    #[test]
    fn stack_authority_matches_display_for_ipv4_ipv6_and_max_domain() {
        let max_name = "a".repeat(255);
        let ipv4 = AddressRef {
            host: HostRef::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            port: 443,
        };
        let ipv6 = AddressRef {
            host: HostRef::Ip(IpAddr::V6(Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ))),
            port: u16::MAX,
        };
        let ipv6_mapped_max = AddressRef {
            host: HostRef::Ip(IpAddr::V6(
                "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"
                    .parse()
                    .expect("valid IPv6 literal"),
            )),
            port: u16::MAX,
        };
        let max_domain = AddressRef {
            host: HostRef::Name(max_name.as_str()),
            port: u16::MAX,
        };

        for address in [ipv4, ipv6, ipv6_mapped_max, max_domain] {
            let formatted = StackAuthority::from_address_ref(address);
            assert!(formatted.overflow.is_none(), "expected stack storage");
            assert_eq!(formatted.as_str(), address.to_string());
        }
    }

    #[test]
    fn stack_authority_falls_back_to_heap_above_capacity() {
        let oversized_name = "a".repeat(260);
        let oversized = AddressRef {
            host: HostRef::Name(oversized_name.as_str()),
            port: u16::MAX,
        };
        let formatted = StackAuthority::from_address_ref(oversized);
        assert!(formatted.overflow.is_some(), "expected heap fallback");
        assert_eq!(formatted.as_str(), oversized.to_string());
    }

    #[test]
    fn request_ref_into_stack_authority_matches_owned_request_for_all_address_types() {
        let mut ipv4 = vec![5, 1, 0, 1, 192, 0, 2, 42];
        ipv4.extend_from_slice(&443u16.to_be_bytes());

        let mut ipv6 = vec![5, 1, 0, 4];
        ipv6.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7).octets());
        ipv6.extend_from_slice(&8443u16.to_be_bytes());

        let mut domain = vec![5, 1, 0, 3, 11];
        domain.extend_from_slice(b"example.com");
        domain.extend_from_slice(&443u16.to_be_bytes());

        let max_label = vec![b'a'; socks5::MAX_DOMAIN];
        let mut max_domain = vec![5, 1, 0, 3, u8::try_from(max_label.len()).expect("<= 253")];
        max_domain.extend_from_slice(&max_label);
        max_domain.extend_from_slice(&u16::MAX.to_be_bytes());

        for wire in [ipv4, ipv6, domain, max_domain] {
            let (CommandRef::Connect(addr_ref), ref_len) = socks5::request_ref(&wire)
                .expect("valid request_ref")
                .expect("complete request_ref")
            else {
                panic!("expected CommandRef::Connect");
            };
            let (Command::Connect(addr_owned), owned_len) = socks5::request(&wire)
                .expect("valid request")
                .expect("complete request")
            else {
                panic!("expected Command::Connect");
            };
            assert_eq!(ref_len, owned_len);
            let stack = StackAuthority::from_address_ref(addr_ref);
            assert!(stack.overflow.is_none(), "expected stack storage");
            assert_eq!(stack.as_str(), addr_owned.to_string());
        }
    }

    #[tokio::test]
    async fn read_request_advances_buffer_past_greeting_and_preserves_early_bytes() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");

        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            // Send the greeting plus the first two bytes of the CONNECT request together so
            // `read_request` advances past the greeting with buffered remainder, then reads the
            // remaining request bytes and early tunnel payload in a second `read_more`.
            stream
                .write_all(&[5, 1, 0, 5, 1])
                .await
                .expect("write greeting and partial request");
            let mut method_reply = [0u8; 2];
            stream
                .read_exact(&mut method_reply)
                .await
                .expect("read method reply");
            assert_eq!(method_reply, socks5::METHOD_ACCEPTED);

            let mut tail = vec![0, 1, 192, 0, 2, 10];
            tail.extend_from_slice(&443u16.to_be_bytes());
            tail.extend_from_slice(b"early-payload");
            stream
                .write_all(&tail)
                .await
                .expect("write remaining request and early bytes");
        });

        let (mut server, _) = listener.accept().await.expect("accept");
        let (command, early) = read_request(&mut server)
            .await
            .expect("read_request ok")
            .expect("handshake accepted");
        client.await.expect("client task ok");

        let ParsedCommand::Connect(authority) = command else {
            panic!("expected ParsedCommand::Connect");
        };
        assert_eq!(authority.as_str(), "192.0.2.10:443");
        assert_eq!(early.as_ref(), b"early-payload");
    }
}
