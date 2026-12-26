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
use super::socks5::{self, Address, Command, GreetingRefusal};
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
    fn from_address(address: &Address) -> Self {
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
        Command::Connect(target) => {
            let authority = StackAuthority::from_address(&target);
            tcp::run(local, authority.as_str(), early, &link, &activity).await;
        }
        // Bytes after the request mean nothing to an association.
        Command::UdpAssociate => {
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
async fn read_request(local: &mut TcpStream) -> io::Result<Option<(Command, Box<[u8]>)>> {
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
    filled -= greeting;

    loop {
        match socks5::request(&buf[..filled]) {
            Ok(Some((command, length))) => {
                let early: Box<[u8]> = match command {
                    Command::Connect(_) => Box::from(&buf[length..filled]),
                    Command::UdpAssociate => Box::new([]),
                };
                return Ok(Some((command, early)));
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
            *filled += read;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::client::socks5::Host;

    #[test]
    fn stack_authority_matches_display_for_ipv4_ipv6_and_max_domain() {
        let ipv4 = Address {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            port: 443,
        };
        let ipv6 = Address {
            host: Host::Ip(IpAddr::V6(Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ))),
            port: u16::MAX,
        };
        let ipv6_mapped_max = Address {
            host: Host::Ip(IpAddr::V6(
                "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"
                    .parse()
                    .expect("valid IPv6 literal"),
            )),
            port: u16::MAX,
        };
        let max_domain = Address {
            host: Host::Name("a".repeat(255).into_boxed_str()),
            port: u16::MAX,
        };

        for address in [ipv4, ipv6, ipv6_mapped_max, max_domain] {
            let formatted = StackAuthority::from_address(&address);
            assert!(formatted.overflow.is_none(), "expected stack storage");
            assert_eq!(formatted.as_str(), address.to_string());
        }
    }

    #[test]
    fn stack_authority_falls_back_to_heap_above_capacity() {
        let oversized = Address {
            host: Host::Name("a".repeat(260).into_boxed_str()),
            port: u16::MAX,
        };
        let formatted = StackAuthority::from_address(&oversized);
        assert!(formatted.overflow.is_some(), "expected heap fallback");
        assert_eq!(formatted.as_str(), oversized.to_string());
    }
}
