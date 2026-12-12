//! One tunnel: a SOCKS5 connection carried as a CONNECT request.
//!
//! The SOCKS5 client is answered before the server answers the CONNECT, so the client's first bytes
//! travel right behind the request (D139). With a connection ready the answer goes out at once.
//! Without one it goes out once a connection is open, so that a server that cannot be reached is a
//! SOCKS5 failure and not a silent close.
//!
//! After the answer, every way the tunnel can end other than a clean end closes the local socket
//! with a reset: a refused CONNECT, a reset stream, a lost connection, a local socket that failed,
//! and the task's abort when the client stops. A clean end in one direction is passed on as a clean
//! end: the local EOF finishes the stream, and the stream's end shuts down the local write side.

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
use super::quiet::Activity;
use super::socks5;
use crate::h3api::{
    ClientConnection, Code, DATA_HEADER_ROOM, Fields, PendingResponse, Status, StreamError, Writer,
    refused_after_goaway,
};
use crate::logfmt::or_dash;
use crate::tunnel::tcp::ready_for_read;

/// Carries one SOCKS5 `CONNECT` to `authority`, whose request has been read, with `early`, the
/// bytes that came after the request, and records each chunk relayed in `activity`.
pub(super) async fn run(
    mut local: TcpStream,
    authority: &str,
    early: &[u8],
    link: &Link,
    credentials: &Fields,
    activity: &Activity,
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
    let mut tunnel = Tunnel::new(activity);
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
        response_ms = %or_dash(tunnel.answered.map(|time| time.as_millis())),
        first_byte_ms = %or_dash(tunnel.first_byte.map(|time| time.as_millis())),
        sent = tunnel.sent,
        received = tunnel.received,
        life_ms = tunnel.started.elapsed().as_millis(),
        ended = %Outcome(&ended),
        "tunnel ended"
    );
}

/// The local socket of a tunnel whose SOCKS5 answer has gone out.
///
/// The drop resets the socket unless `clean` is set, so that a task aborted in the middle of a
/// transfer resets it too. A plain drop would send a FIN, and the local client would read a clean
/// end of a cut-off transfer.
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

/// What one tunnel carried, for its log line, and where it records each relay.
struct Tunnel<'a> {
    /// When the tunnel began, after the SOCKS5 answer went out and before the request is sent: the
    /// start of every time on the log line. A request refused after a GOAWAY asks the link for a
    /// connection again before it is sent (`send_connect`), so the times then include that second
    /// `Link::connection`, an attempt to connect included.
    started: Instant,
    /// The time from `started` to the response.
    answered: Option<Duration>,
    /// The time from `started` to the first byte from the server written to the local client.
    first_byte: Option<Duration>,
    /// Bytes from the local client to the server.
    sent: usize,
    /// Bytes from the server to the local client.
    received: usize,
    /// Where each chunk relayed in either direction is recorded.
    activity: &'a Activity,
}

/// Why a tunnel ended early.
enum Failure {
    /// The server answered the CONNECT with a status that opens no tunnel.
    Refused(Status),
    /// The request stream failed: a reset by the server, or the connection's end.
    Stream(StreamError),
    /// The local socket failed.
    Local(io::Error),
}

impl<'a> Tunnel<'a> {
    /// A tunnel that begins now, before its request is sent, and records each relay in `activity`.
    fn new(activity: &'a Activity) -> Self {
        Self {
            started: Instant::now(),
            answered: None,
            first_byte: None,
            sent: 0,
            received: 0,
            activity,
        }
    }

    /// Sends the CONNECT for `authority` and relays both directions until both have ended.
    ///
    /// On a failure the stream is reset here. The local socket is reset by the drop of the caller's
    /// [`Local`].
    ///
    /// `connection` may be replaced by another from `link`, as [`send_connect`] describes. The
    /// caller holds it until the tunnel ends.
    async fn carry(
        &mut self,
        connection: &mut Arc<ClientConnection>,
        link: &Link,
        authority: &str,
        credentials: &Fields,
        local: &mut TcpStream,
        early: &[u8],
    ) -> Result<(), Failure> {
        let (mut writer, pending) = send_connect(connection, link, authority, credentials)
            .await
            .map_err(Failure::Stream)?;
        let (mut read, mut write) = local.split();
        let carried = tokio::try_join!(
            upload(&mut read, &mut writer, early, &mut self.sent, self.activity),
            download(
                pending,
                &mut write,
                self.started,
                &mut self.answered,
                &mut self.first_byte,
                &mut self.received,
                self.activity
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
/// The link hands out a connection only while it takes requests, but a GOAWAY may arrive before the
/// request is opened. The request is then refused here with nothing sent, and the SOCKS5 client has
/// already been told it succeeded. So the link is asked once more, and `connection` becomes the one
/// it gives. That happens once, not in a loop. A request the server itself refused or reset is not
/// sent again.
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

/// Relays the local client's bytes to the server, `early` first, and finishes the stream at the
/// client's EOF. Each chunk is counted in `sent` and recorded in `activity`.
///
/// Each read lands behind [`DATA_HEADER_ROOM`] bytes of room, so the block is sent as one DATA
/// frame without a copy, as the server's relay does.
async fn upload(
    local: &mut ReadHalf<'_>,
    writer: &mut Writer,
    early: &[u8],
    sent: &mut usize,
    activity: &Activity,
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
        activity.touch();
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
        activity.touch();
    }
}

/// Waits for the response, then relays the server's bytes to the local client, and shuts down the
/// local write side at the stream's end. `answered` and `first_byte` are times since `started`.
/// Each chunk is counted in `received` and recorded in `activity`.
async fn download(
    pending: PendingResponse,
    local: &mut WriteHalf<'_>,
    started: Instant,
    answered: &mut Option<Duration>,
    first_byte: &mut Option<Duration>,
    received: &mut usize,
    activity: &Activity,
) -> Result<(), Failure> {
    let response = pending.response().await.map_err(Failure::Stream)?;
    *answered = Some(started.elapsed());
    let Some(mut tunnel) = response.tunnel else {
        return Err(Failure::Refused(response.status));
    };
    while let Some(data) = tunnel.recv_data().await.map_err(Failure::Stream)? {
        local.write_all(&data).await.map_err(Failure::Local)?;
        *received += data.len();
        activity.touch();
        if *received > 0 {
            first_byte.get_or_insert_with(|| started.elapsed());
        }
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
    use tokio::net::TcpListener;
    use tokio::sync::mpsc::UnboundedReceiver;
    use tokio::task::JoinHandle;

    use super::super::config::Address;
    use super::*;
    use crate::h3api::{Connection, ConnectionError, Violation};
    use crate::quic::{Datapath, SEND_WINDOW};
    use crate::quicapi;

    /// How long any one step may take before the test fails rather than waits.
    const TIMEOUT: Duration = Duration::from_secs(10);

    /// A link to a server on loopback, the server half of each connection the server accepts, in
    /// order, and the server's task.
    fn served_link() -> (Link, UnboundedReceiver<Connection>, JoinHandle<()>) {
        let (server_config, client_config) =
            crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
            .expect("the server's endpoint");
        let address = server.local_addr().expect("the server's address");
        let (halves, accepted) = tokio::sync::mpsc::unbounded_channel();
        let serving = tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                let quic = incoming.await.expect("the server side of the handshake");
                let half = Connection::handshake(quic, TIMEOUT, SEND_WINDOW, Arc::default(), false)
                    .await
                    .expect("the server half's handshake");
                if halves.send(half).is_err() {
                    return;
                }
            }
        });
        let endpoint = crate::quic::client_endpoint(
            Some(address),
            client_config,
            Datapath::Socket,
            None,
            false,
            crate::config::Limits::default().initial_rtt(),
        )
        .expect("the client's endpoint");
        let link = Link::new(
            endpoint,
            Address::Ip(address),
            "localhost".to_owned(),
            &Fields::new(),
            None,
        );
        (link, accepted, serving)
    }

    /// The next server half from `accepted`.
    async fn next_half(accepted: &mut UnboundedReceiver<Connection>) -> Connection {
        tokio::time::timeout(TIMEOUT, accepted.recv())
            .await
            .expect("the server accepts a connection")
            .expect("the server's accept loop runs")
    }

    /// A request whose connection received GOAWAY after the link handed it out goes to a second
    /// connection, once, and does not fail a tunnel whose SOCKS5 client has already been told it
    /// succeeded.
    ///
    /// The window `send_connect` exists for lies between `Link::connection` and the request. The
    /// test puts the GOAWAY there: it takes the first connection from the link, has the server half
    /// send GOAWAY, and waits until the connection holds the identifier before the request is sent.
    #[tokio::test]
    async fn a_request_refused_after_goaway_goes_to_a_new_connection() {
        let (link, mut accepted, serving) = served_link();
        let credentials = Fields::new();

        let first = link.connection().await.expect("a first connection");
        let mut first_half = next_half(&mut accepted).await;
        first_half.shutdown().await.expect("send GOAWAY");
        let identifier = tokio::time::timeout(TIMEOUT, first.goaway().wait_for(Option::is_some))
            .await
            .expect("the GOAWAY arrives")
            .map(|seen| *seen);
        assert_eq!(identifier.ok(), Some(Some(0)), "no request was accepted");

        let mut connection = first.clone();
        // Held until the end, so that no drop resets the request before the server half reads it.
        let _request =
            match send_connect(&mut connection, &link, "example.test:443", &credentials).await {
                Ok(request) => request,
                Err(error) => panic!("the request must go to a second connection: {error}"),
            };
        assert!(
            !Arc::ptr_eq(&connection, &first),
            "the tunnel holds the second connection"
        );
        let mut second_half = next_half(&mut accepted).await;
        tokio::time::timeout(TIMEOUT, second_half.accept())
            .await
            .expect("the request reaches the second connection")
            .expect("the second connection accepts it");

        link.close();
        serving.abort();
    }

    /// The `first_byte_ms` field of a `tunnel ended` line, the time to the first byte from the
    /// server, is no smaller than `response_ms` when the server sent bytes, and absent when it sent
    /// none.
    #[tokio::test]
    async fn the_first_byte_comes_no_sooner_than_the_response() {
        let (link, mut accepted, serving) = served_link();
        let connection = link.connection().await.expect("a connection");
        let mut half = next_half(&mut accepted).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a listener");
        let credentials = Fields::new();
        let activity = Activity::new();

        for payload in [&b"a response body"[..], b""] {
            let mut app = TcpStream::connect(listener.local_addr().expect("its address"))
                .await
                .expect("the local client's socket");
            let (mut local, _) = listener.accept().await.expect("the local socket");
            app.shutdown().await.expect("the local client's EOF");
            let mut tunnel = Tunnel::new(&activity);
            let mut connection = connection.clone();
            let carry = tunnel.carry(
                &mut connection,
                &link,
                "example.com:443",
                &credentials,
                &mut local,
                &[],
            );
            let answer = async {
                let request = half.accept().await.expect("a request");
                let (_, mut stream) = request.resolve().await.expect("a CONNECT");
                stream
                    .respond_within(Status::OK, Fields::new())
                    .await
                    .expect("the response");
                let (mut writer, reader) = stream.split();
                if !payload.is_empty() {
                    let mut block = BytesMut::zeroed(DATA_HEADER_ROOM);
                    block.extend_from_slice(payload);
                    writer.send_data_in_place(block).await.expect("the body");
                }
                writer.finish().expect("the end of the body");
                reader
            };
            let (carried, _reader) =
                tokio::time::timeout(TIMEOUT, async { tokio::join!(carry, answer) })
                    .await
                    .expect("the tunnel ends");
            assert!(carried.is_ok(), "{}", Outcome(&carried));
            assert_eq!(tunnel.received, payload.len());
            let answered = tunnel.answered.expect("the response's time");
            if payload.is_empty() {
                assert_eq!(tunnel.first_byte, None, "no byte arrived");
            } else {
                let first_byte = tunnel.first_byte.expect("the first byte's time");
                assert!(first_byte >= answered, "{first_byte:?} before {answered:?}");
            }
        }

        link.close();
        serving.abort();
    }

    /// The `ended` field of a `tunnel ended` line names the client, not a server, as the side that
    /// reset the stream or closed the connection.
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
