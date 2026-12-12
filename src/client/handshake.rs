//! One SOCKS5 connection: the greeting and the request, then the command the request asks for.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, BufMut as _, BytesMut};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tracing::debug;

use super::link::Link;
use super::quiet::Activity;
use super::socks5::{self, Command, GreetingRefusal};
use super::{tcp, udp};
use crate::h3api::Fields;

/// How long a SOCKS5 client has to send its greeting and its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves one SOCKS5 connection, start to end, and records each relay in `activity`.
pub(super) async fn serve(
    mut local: TcpStream,
    link: Arc<Link>,
    credentials: Arc<Fields>,
    activity: Arc<Activity>,
) {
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
            tcp::run(
                local,
                &target.to_string(),
                &early,
                &link,
                &credentials,
                &activity,
            )
            .await;
        }
        // Bytes after the request mean nothing to an association.
        Command::UdpAssociate => udp::run(local, link, activity).await,
    }
}

/// Reads the greeting and the request, and answers the greeting.
///
/// Returns the command and the bytes that came after the request, or `None` for a client that was
/// refused and answered. At most [`socks5::MAX_HANDSHAKE`] bytes are held at once. The greeting's
/// bytes are let go once it is answered, so the greeting and the request together may take more.
async fn read_request(local: &mut TcpStream) -> io::Result<Option<(Command, BytesMut)>> {
    let mut bytes = BytesMut::with_capacity(socks5::MAX_HANDSHAKE);
    let greeting = loop {
        match socks5::greeting(&bytes) {
            Ok(Some(length)) => break length,
            Ok(None) => read_more(local, &mut bytes).await?,
            Err(GreetingRefusal::Version) => return Ok(None),
            Err(GreetingRefusal::NoAcceptableMethod) => {
                local.write_all(&socks5::METHOD_REFUSED).await?;
                return Ok(None);
            }
        }
    };
    local.write_all(&socks5::METHOD_ACCEPTED).await?;
    bytes.advance(greeting);

    loop {
        match socks5::request(&bytes) {
            Ok(Some((command, length))) => {
                bytes.advance(length);
                return Ok(Some((command, bytes)));
            }
            Ok(None) => read_more(local, &mut bytes).await?,
            Err(code) => {
                local
                    .write_all(&socks5::reply(code, socks5::NO_ADDRESS))
                    .await?;
                return Ok(None);
            }
        }
    }
}

/// Appends what one read gives to `bytes`, keeping it within [`socks5::MAX_HANDSHAKE`].
///
/// A message that is incomplete is shorter than its largest form, so the room left is never zero
/// when this is called. An EOF is an error: the client left before its request was complete.
async fn read_more(local: &mut TcpStream, bytes: &mut BytesMut) -> io::Result<()> {
    let room = socks5::MAX_HANDSHAKE.saturating_sub(bytes.len());
    match local.read_buf(&mut (&mut *bytes).limit(room)).await? {
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        _ => Ok(()),
    }
}
