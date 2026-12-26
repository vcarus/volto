//! One SOCKS5 connection: the greeting and the request, then the command the request asks for.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tracing::debug;

use super::link::Link;
use super::quiet::Activity;
use super::socks5::{self, Command, GreetingRefusal};
use super::{tcp, udp};

/// How long a SOCKS5 client has to send its greeting and its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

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
            let authority = target.to_string();
            tcp::run(local, &authority, early, &link, &activity).await;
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
                local
                    .write_all(&socks5::reply(code, socks5::NO_ADDRESS))
                    .await?;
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
