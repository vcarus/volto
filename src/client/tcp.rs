//! One tunnel: a SOCKS5 connection carried as a CONNECT request.
//!
//! The SOCKS5 client is answered before the server answers the CONNECT, so
//! the client's first bytes travel right behind the request (D139). With a
//! connection ready the answer goes out at once. Without one it goes out once
//! a connection is open, so that a server that cannot be reached is a SOCKS5
//! failure and not a silent close.
//!
//! After the answer, every way the tunnel can fail closes the local socket
//! with a reset: a refused CONNECT, a reset stream, a lost connection and a
//! local socket that failed. A clean end in one direction is passed on as a
//! clean end: the local EOF finishes the stream, and the stream's end shuts
//! down the local write side.

use std::fmt;
use std::io;
use std::time::Duration;

use bytes::{Buf as _, BufMut as _, BytesMut};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::net::tcp::{ReadHalf, WriteHalf};
use tokio::time::Instant;
use tracing::debug;

use super::link::Link;
use super::socks5::{self, GreetingRefusal};
use crate::h3api::{
    ClientConnection, Code, DATA_HEADER_ROOM, Fields, PendingResponse, Status, StreamError, Writer,
};
use crate::tunnel::tcp::ensure_window;

/// How long a SOCKS5 client has to send its greeting and its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves one SOCKS5 connection, start to end.
pub(super) async fn run(mut local: TcpStream, link: &Link, credentials: &Fields) {
    let (authority, early) =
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

    let Some(connection) = link.connection().await else {
        let _ = local
            .write_all(&socks5::reply(socks5::GENERAL_FAILURE))
            .await;
        return;
    };
    if let Err(error) = local.write_all(&socks5::reply(socks5::SUCCEEDED)).await {
        debug!(%error, "the SOCKS5 answer could not be written");
        return;
    }

    let mut tunnel = Tunnel::default();
    let ended = tunnel
        .carry(&connection, &authority, credentials, &mut local, &early)
        .await;
    if ended.is_err() {
        let _ = local.set_zero_linger();
    }
    debug!(
        authority,
        response_ms = %crate::logfmt::or_dash(tunnel.answered.map(|time| time.as_millis())),
        sent = tunnel.sent,
        received = tunnel.received,
        ended = %Outcome(&ended),
        "tunnel ended"
    );
}

/// Reads the greeting and the request, and answers the greeting.
///
/// Returns the authority the request names and the bytes that came after it,
/// or `None` for a client that was refused and answered. At most
/// [`socks5::MAX_HANDSHAKE`] bytes are read.
async fn read_request(local: &mut TcpStream) -> io::Result<Option<(String, BytesMut)>> {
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
            Ok(Some((authority, length))) => {
                bytes.advance(length);
                return Ok(Some((authority, bytes)));
            }
            Ok(None) => read_more(local, &mut bytes).await?,
            Err(code) => {
                local.write_all(&socks5::reply(code)).await?;
                return Ok(None);
            }
        }
    }
}

/// Appends what one read gives to `bytes`, keeping it within
/// [`socks5::MAX_HANDSHAKE`].
///
/// A message that is incomplete is shorter than its largest form, so the room
/// left is never zero when this is called. An EOF is an error: the client left
/// before its request was complete.
async fn read_more(local: &mut TcpStream, bytes: &mut BytesMut) -> io::Result<()> {
    let room = socks5::MAX_HANDSHAKE.saturating_sub(bytes.len());
    match local.read_buf(&mut (&mut *bytes).limit(room)).await? {
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        _ => Ok(()),
    }
}

/// What one tunnel carried, for its log line.
#[derive(Default)]
struct Tunnel {
    /// The time from the request to its response.
    answered: Option<Duration>,
    /// Bytes from the local client to the server.
    sent: usize,
    /// Bytes from the server to the local client.
    received: usize,
}

/// Why a tunnel ended early.
enum Failure {
    /// The server answered the CONNECT with a status that opens no tunnel.
    Refused(Status),
    /// The request stream failed: a reset by the server, or the connection's
    /// end.
    Stream(StreamError),
    /// The local socket failed.
    Local(io::Error),
}

impl Tunnel {
    /// Sends the CONNECT for `authority` and relays both directions until
    /// both have ended.
    ///
    /// On a failure the stream is reset here, and the caller resets the local
    /// socket.
    async fn carry(
        &mut self,
        connection: &ClientConnection,
        authority: &str,
        credentials: &Fields,
        local: &mut TcpStream,
        early: &[u8],
    ) -> Result<(), Failure> {
        let started = Instant::now();
        let (mut writer, pending) = connection
            .connect(authority, credentials)
            .await
            .map_err(Failure::Stream)?;
        let (mut read, mut write) = local.split();
        let carried = tokio::try_join!(
            upload(&mut read, &mut writer, early, &mut self.sent),
            download(
                pending,
                &mut write,
                started,
                &mut self.answered,
                &mut self.received
            ),
        );
        if carried.is_err() {
            writer.reset(Code::H3_REQUEST_CANCELLED);
        }
        carried.map(drop)
    }
}

/// Relays the local client's bytes to the server, `early` first, and finishes
/// the stream at the client's EOF.
///
/// Each read lands behind [`DATA_HEADER_ROOM`] bytes of room, so the block is
/// sent as one DATA frame without a copy, as the server's relay does.
async fn upload(
    local: &mut ReadHalf<'_>,
    writer: &mut Writer,
    early: &[u8],
    sent: &mut usize,
) -> Result<(), Failure> {
    let mut block = BytesMut::new();
    if !early.is_empty() {
        block.resize(DATA_HEADER_ROOM, 0);
        block.extend_from_slice(early);
        writer
            .send_data_in_place(block.split())
            .await
            .map_err(Failure::Stream)?;
        *sent += early.len();
    }
    loop {
        ensure_window(&mut block);
        block.resize(DATA_HEADER_ROOM, 0);
        let read = local.read_buf(&mut block).await.map_err(Failure::Local)?;
        if read == 0 {
            return writer.finish().map_err(Failure::Stream);
        }
        writer
            .send_data_in_place(block.split())
            .await
            .map_err(Failure::Stream)?;
        *sent += read;
    }
}

/// Waits for the response, then relays the server's bytes to the local
/// client, and shuts down the local write side at the stream's end.
async fn download(
    pending: PendingResponse,
    local: &mut WriteHalf<'_>,
    started: Instant,
    answered: &mut Option<Duration>,
    received: &mut usize,
) -> Result<(), Failure> {
    let response = pending.response().await.map_err(Failure::Stream)?;
    *answered = Some(started.elapsed());
    let Some(mut tunnel) = response.tunnel else {
        return Err(Failure::Refused(response.status));
    };
    while let Some(data) = tunnel.recv_data().await.map_err(Failure::Stream)? {
        local.write_all(&data).await.map_err(Failure::Local)?;
        *received += data.len();
    }
    local.shutdown().await.map_err(Failure::Local)
}

/// How a tunnel ended, as its log line spells it.
struct Outcome<'a>(&'a Result<(), Failure>);

impl fmt::Display for Outcome<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Ok(()) => f.write_str("closed"),
            Err(Failure::Refused(status)) => write!(f, "refused with {status}"),
            Err(Failure::Stream(error)) => write!(f, "stream failed: {error}"),
            Err(Failure::Local(error)) => write!(f, "local socket failed: {error}"),
        }
    }
}
