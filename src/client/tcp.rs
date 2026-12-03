//! One tunnel: a SOCKS5 connection carried as a CONNECT request.
//!
//! The SOCKS5 client is answered before the server answers the CONNECT, so
//! the client's first bytes travel right behind the request (D139). With a
//! connection ready the answer goes out at once. Without one it goes out once
//! a connection is open, so that a server that cannot be reached is a SOCKS5
//! failure and not a silent close.
//!
//! After the answer, every way the tunnel can end other than a clean end
//! closes the local socket with a reset: a refused CONNECT, a reset stream, a
//! lost connection, a local socket that failed, and the task's abort when the
//! client stops. A clean end in one direction is passed on as a clean end:
//! the local EOF finishes the stream, and the stream's end shuts down the
//! local write side.

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::net::tcp::{ReadHalf, WriteHalf};
use tokio::time::Instant;
use tracing::debug;

use super::link::Link;
use super::socks5;
use crate::h3api::{
    ClientConnection, Code, DATA_HEADER_ROOM, Fields, PendingResponse, Status, StreamError, Writer,
};
use crate::tunnel::tcp::ensure_window;

/// Carries one SOCKS5 `CONNECT` to `authority`, whose request has been read,
/// with `early`, the bytes that came after the request.
pub(super) async fn run(
    mut local: TcpStream,
    authority: &str,
    early: &[u8],
    link: &Link,
    credentials: &Fields,
) {
    let Some(mut connection) = link.connection().await else {
        let _ = local
            .write_all(&socks5::reply(socks5::GENERAL_FAILURE, socks5::NO_ADDRESS))
            .await;
        return;
    };
    if let Err(error) = local
        .write_all(&socks5::reply(socks5::SUCCEEDED, socks5::NO_ADDRESS))
        .await
    {
        debug!(%error, "the SOCKS5 answer could not be written");
        return;
    }

    let mut local = Local {
        socket: local,
        clean: false,
    };
    let mut tunnel = Tunnel::default();
    let ended = tunnel
        .carry(
            &mut connection,
            link,
            authority,
            credentials,
            &mut local.socket,
            early,
        )
        .await;
    local.clean = ended.is_ok();
    debug!(
        authority,
        response_ms = %crate::logfmt::or_dash(tunnel.answered.map(|time| time.as_millis())),
        sent = tunnel.sent,
        received = tunnel.received,
        ended = %Outcome(&ended),
        "tunnel ended"
    );
}

/// The local socket of a tunnel whose SOCKS5 answer has gone out.
///
/// The drop resets the socket unless `clean` is set, so that a task aborted
/// in the middle of a transfer resets it too. A plain drop would send a FIN,
/// and the local client would read a clean end of a cut-off transfer.
struct Local {
    socket: TcpStream,
    /// Whether both directions of the tunnel ended cleanly.
    clean: bool,
}

impl Drop for Local {
    fn drop(&mut self) {
        if !self.clean {
            let _ = self.socket.set_zero_linger();
        }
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
    /// On a failure the stream is reset here. The local socket is reset by
    /// the drop of the caller's [`Local`].
    ///
    /// `connection` may be replaced by another from `link`, as
    /// [`send_connect`] describes. The caller holds it until the tunnel ends.
    async fn carry(
        &mut self,
        connection: &mut Arc<ClientConnection>,
        link: &Link,
        authority: &str,
        credentials: &Fields,
        local: &mut TcpStream,
        early: &[u8],
    ) -> Result<(), Failure> {
        let started = Instant::now();
        let (mut writer, pending) = send_connect(connection, link, authority, credentials)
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

/// Sends the CONNECT for `authority` on `connection`.
///
/// The link hands out a connection only while it takes requests, but a
/// GOAWAY may arrive before the request is opened. The request is then
/// refused here with nothing sent, and the SOCKS5 client has already been
/// told it succeeded. So the link is asked once more, and `connection`
/// becomes the one it gives. That happens once, not in a loop. A request the
/// server itself refused or reset is not sent again.
async fn send_connect(
    connection: &mut Arc<ClientConnection>,
    link: &Link,
    authority: &str,
    credentials: &Fields,
) -> Result<(Writer, PendingResponse), StreamError> {
    match connection.connect(authority, credentials).await {
        Err(error) if refused_by_goaway(&error) => {
            let Some(next) = link.connection().await else {
                return Err(error);
            };
            *connection = next;
            connection.connect(authority, credentials).await
        }
        sent => sent,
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

/// Whether `error` is the refusal [`ClientConnection::connect`] gives, with
/// nothing sent, on a connection that has received GOAWAY.
///
/// `connect` reports that refusal as a local error with H3_REQUEST_REJECTED,
/// and no other local error of `connect` has that code. A reset by the server
/// is a `RemoteTerminate`, whatever its code, so it is never taken for this.
fn refused_by_goaway(error: &StreamError) -> bool {
    matches!(error, StreamError::Local(violation) if violation.code() == Code::H3_REQUEST_REJECTED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h3api::{ConnectionError, Violation};

    /// Only the local refusal after GOAWAY is retried. A reset by the server
    /// is not, whatever its code, and nor is any other failure.
    #[test]
    fn only_the_local_refusal_after_goaway_is_retried() {
        let goaway = StreamError::Local(Violation::stream(
            Code::H3_REQUEST_REJECTED,
            "the server has sent GOAWAY",
        ));
        assert!(refused_by_goaway(&goaway));

        for other in [
            StreamError::RemoteTerminate {
                code: Code::H3_REQUEST_REJECTED,
            },
            StreamError::Local(Violation::stream(
                Code::H3_REQUEST_CANCELLED,
                "no request stream could be opened within one idle timeout",
            )),
            StreamError::Local(Violation::stream(
                Code::H3_MESSAGE_ERROR,
                "an :authority that is not an authority",
            )),
            StreamError::Connection(ConnectionError::Timeout),
        ] {
            assert!(!refused_by_goaway(&other), "{other}");
        }
    }
}
