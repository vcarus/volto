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

use super::as_client::AsClient;
use super::link::Link;
use super::socks5;
use crate::h3api::{
    ClientConnection, Code, DATA_HEADER_ROOM, Fields, PendingResponse, Status, StreamError, Writer,
    refused_after_goaway,
};
use crate::tunnel::tcp::ready_for_read;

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
        Err(error) if refused_after_goaway(&error) => {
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
        ready_for_read(&mut block);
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
            Err(Failure::Stream(error)) => write!(f, "stream failed: {}", AsClient(error)),
            Err(Failure::Local(error)) => write!(f, "local socket failed: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::config::Address;
    use super::*;
    use crate::h3api::{Connection, ConnectionError, Violation};
    use crate::quic::{Datapath, SEND_WINDOW};
    use crate::quicapi;

    /// How long any one step may take before the test fails rather than
    /// waits.
    const TIMEOUT: Duration = Duration::from_secs(10);

    /// A request whose connection received GOAWAY after the link handed it
    /// out goes to a second connection, once, and does not fail a tunnel
    /// whose SOCKS5 client has already been told it succeeded.
    ///
    /// The window `send_connect` exists for lies between `Link::connection`
    /// and the request. The test puts the GOAWAY there: it takes the first
    /// connection from the link, has the server half send GOAWAY, and waits
    /// until the connection holds the identifier before the request is sent.
    #[tokio::test]
    async fn a_request_refused_after_goaway_goes_to_a_new_connection() {
        let (server_config, client_config) =
            crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
            .expect("the server's endpoint");
        let address = server.local_addr().expect("the server's address");
        let (halves, mut accepted) = tokio::sync::mpsc::unbounded_channel();
        let serving = tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                let quic = incoming.await.expect("the server side of the handshake");
                let half = Connection::handshake(quic, TIMEOUT, SEND_WINDOW, Arc::default())
                    .await
                    .expect("the server half's handshake");
                if halves.send(half).is_err() {
                    return;
                }
            }
        });
        let endpoint =
            crate::quic::client_endpoint(Some(address), client_config, Datapath::Socket, None)
                .expect("the client's endpoint");
        let credentials = Fields::new();
        let link = Link::new(
            endpoint,
            Address::Ip(address),
            "localhost".to_owned(),
            &credentials,
        );
        let mut next_half = async || {
            tokio::time::timeout(TIMEOUT, accepted.recv())
                .await
                .expect("the server accepts a connection")
                .expect("the server's accept loop runs")
        };

        let first = link.connection().await.expect("a first connection");
        let mut first_half = next_half().await;
        first_half.shutdown().await.expect("send GOAWAY");
        let identifier = tokio::time::timeout(TIMEOUT, first.goaway().wait_for(Option::is_some))
            .await
            .expect("the GOAWAY arrives")
            .map(|seen| *seen);
        assert_eq!(identifier.ok(), Some(Some(0)), "no request was accepted");

        let mut connection = first.clone();
        // Held until the end, so that no drop resets the request before the
        // server half reads it.
        let _request =
            match send_connect(&mut connection, &link, "example.test:443", &credentials).await {
                Ok(request) => request,
                Err(error) => panic!("the request must go to a second connection: {error}"),
            };
        assert!(
            !Arc::ptr_eq(&connection, &first),
            "the tunnel holds the second connection"
        );
        let mut second_half = next_half().await;
        tokio::time::timeout(TIMEOUT, second_half.accept())
            .await
            .expect("the request reaches the second connection")
            .expect("the second connection accepts it");

        link.close();
        serving.abort();
    }

    /// The `ended` field of a `tunnel ended` line names the client, not a
    /// server, as the side that reset the stream or closed the connection.
    #[test]
    fn a_local_ending_is_told_as_this_clients() {
        let reset = Err(Failure::Stream(StreamError::Local(Violation::stream(
            Code::H3_FRAME_UNEXPECTED,
            "a frame out of place",
        ))));
        assert_eq!(
            Outcome(&reset).to_string(),
            "stream failed: stream reset by this client: H3_FRAME_UNEXPECTED: a frame out of place"
        );

        let closed = Err(Failure::Stream(StreamError::Connection(
            ConnectionError::Local(Violation::connection(
                Code::H3_SETTINGS_ERROR,
                "a setting sent twice",
            )),
        )));
        assert_eq!(
            Outcome(&closed).to_string(),
            "stream failed: connection error: closed by this client: H3_SETTINGS_ERROR: a setting sent twice"
        );
    }
}
