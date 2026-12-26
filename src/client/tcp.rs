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
//!
//! One reset is not an end: a request the server rejected with H3_REQUEST_REJECTED before it
//! answered, after its GOAWAY, is sent once more on a new connection, with every byte the client
//! sent on the tunnel so far ([`Tunnel::carry`]).

use std::fmt;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use bytes::{Buf as _, Bytes, BytesMut};
use tokio::io::{AsyncReadExt as _, AsyncWrite as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::net::tcp::{ReadHalf, WriteHalf};
use tokio::time::Instant;
use tracing::debug;

use super::as_client::AsClient;
use super::link::{Link, rejected};
use super::quiet::Activity;
use super::socks5;
use crate::h3api::{
    ClientConnection, Code, DATA_HEADER_ROOM, PendingResponse, Status, StreamError, Writer,
    refused_after_goaway,
};
use crate::logfmt::or_dash;
use crate::tunnel::tcp::ready_for_read;

/// The most bytes from the local client a tunnel keeps a copy of while the server has not answered
/// its request, so that a request the server rejects can be sent again with them.
///
/// Our choice. What a program sends before it hears from the far end is its first flight: a TLS
/// ClientHello, about 2 KB with a post-quantum key share and ECH, or an HTTP/1.1 request with its
/// headers. 16 KiB holds that several times over. A tunnel that has sent more before the answer is
/// not sent again. The copy is let go at the tunnel's first read from the client after the answer,
/// so it is held for about one round trip to the server, or for the tunnel's life when the client
/// sends nothing after its first flight. With the server's default of 256 tunnels on a connection,
/// the copies come to 4 MiB at most.
const MAX_UNANSWERED: usize = 16 * 1024;

/// The most buffered HTTP/3 body chunks gathered into one vectored write on the local socket.
const WRITE_BATCH_PIECES: usize = 64;

/// Maximum total bytes gathered into one vectored write on the local socket.
const WRITE_BATCH_BYTES: usize = 256 * 1024;

/// Carries one SOCKS5 `CONNECT` to `authority`, whose request has been read, with `early`, the
/// bytes that came after the request, and records each chunk relayed in `activity`.
pub(super) async fn run(
    mut local: TcpStream,
    authority: &str,
    early: Box<[u8]>,
    link: &Link,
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
        .carry(&mut connection, link, authority, &mut local.socket, early)
        .await;
    local.clean = ended.is_ok();
    debug!(
        authority,
        response_ms = %or_dash(tunnel.down.answered.map(|time| time.as_millis())),
        first_byte_ms = %or_dash(tunnel.down.first_byte.map(|time| time.as_millis())),
        sent = tunnel.sent.bytes,
        received = tunnel.down.received.bytes,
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
    /// start of every time on the log line. A request refused after a GOAWAY, here before it is
    /// sent (`send_connect`) or by the server after ([`Tunnel::carry`]), asks the link for a
    /// connection again, so the times then include that second `Link::connection`, an attempt to
    /// connect included.
    started: Instant,
    /// Bytes from the local client to the server.
    sent: Relayed<'a>,
    /// The response and the bytes from the server to the local client.
    down: Download<'a>,
}

/// Bytes relayed in one direction, and where each chunk is recorded for the quiet stop.
struct Relayed<'a> {
    bytes: usize,
    activity: &'a Activity,
}

impl Relayed<'_> {
    /// Counts a chunk of `bytes` and records its relay.
    fn add(&mut self, bytes: usize) {
        self.bytes += bytes;
        self.activity.touch();
    }
}

/// The server's direction of a tunnel. Its times count from [`Tunnel::started`].
struct Download<'a> {
    /// The time to the response.
    answered: Option<Duration>,
    /// The time to the first byte from the server written to the local client.
    first_byte: Option<Duration>,
    /// Bytes from the server to the local client.
    received: Relayed<'a>,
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
            sent: Relayed { bytes: 0, activity },
            down: Download {
                answered: None,
                first_byte: None,
                received: Relayed { bytes: 0, activity },
            },
        }
    }

    /// Sends the CONNECT for `authority` and relays both directions until both have ended.
    ///
    /// On a failure the stream is reset here. The local socket is reset by the drop of the caller's
    /// [`Local`].
    ///
    /// `connection` may be replaced by another from `link`, as [`send_connect`] describes, and as
    /// below. The caller holds it until the tunnel ends.
    ///
    /// A request the server resets with H3_REQUEST_REJECTED before its response ([`rejected`]) is
    /// sent once more, on the connection [`Link::after_rejection`] gives. Its first bytes then are
    /// a copy of every byte the client sent on the tunnel until then, in order: the upload copies
    /// each block before it sends it ([`Replay`]), so a block whose send the rejection cut short is
    /// in the copy too. Without a copy, because the client sent more than [`MAX_UNANSWERED`] before
    /// the rejection, and on a second rejection, the tunnel fails as on any reset.
    async fn carry(
        &mut self,
        connection: &mut Arc<ClientConnection>,
        link: &Link,
        authority: &str,
        local: &mut TcpStream,
        early: Box<[u8]>,
    ) -> Result<(), Failure> {
        let (mut read, mut write) = local.split();
        let mut replay = Replay::new(&early);
        let mut first_early = Some(early);
        loop {
            let (mut writer, pending) = send_connect(connection, link, authority)
                .await
                .map_err(Failure::Stream)?;
            let answered = AtomicBool::new(false);
            let carried = tokio::try_join!(
                upload(
                    &mut read,
                    &mut writer,
                    first_early.take(),
                    &mut replay,
                    &answered,
                    &mut self.sent
                ),
                download(pending, &mut write, self.started, &mut self.down, &answered),
            )
            .map(drop);
            let Err(failure) = carried else {
                return Ok(());
            };
            writer.reset(Code::H3_REQUEST_CANCELLED);
            if let Failure::Stream(error) = &failure
                && rejected(error)
                && self.down.answered.is_none()
                && replay.retry()
                && let Some(next) = link.after_rejection(connection).await
            {
                *connection = next;
                self.sent.bytes = 0;
                continue;
            }
            return Err(failure);
        }
    }
}

/// Storage backing [`Replay`]: `Vec<u8>` in production, or `FixedReplayBuf` on the stack under
/// Kani so bounded model checking avoids heap reallocation and `BytesMut` pointer-tagging.
pub(crate) trait ReplayStorage {
    fn new_empty() -> Self;
    fn as_slice(&self) -> &[u8];
    fn push_slice(&mut self, bytes: &[u8]);
}

impl ReplayStorage for Vec<u8> {
    fn new_empty() -> Self {
        Self::new()
    }

    fn as_slice(&self) -> &[u8] {
        self.as_slice()
    }

    fn push_slice(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// Fixed-capacity stack buffer implementing [`ReplayStorage`] for zero-heap Kani verification.
#[cfg(any(test, kani))]
pub(crate) struct FixedReplayBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

#[cfg(any(test, kani))]
impl<const N: usize> std::ops::Deref for FixedReplayBuf<N> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[cfg(any(test, kani))]
impl<const N: usize> ReplayStorage for FixedReplayBuf<N> {
    fn new_empty() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn push_slice(&mut self, bytes: &[u8]) {
        let next = self.len + bytes.len();
        self.buf[self.len..next].copy_from_slice(bytes);
        self.len = next;
    }
}

/// Recording and single-retry state for bytes sent before the server answers a CONNECT request.
pub(crate) struct Replay<B = Vec<u8>> {
    cap: usize,
    state: ReplayState<B>,
}

enum ReplayState<B> {
    /// First attempt: holds `early` plus each block read before the server answers, up to `cap`.
    Recording(B),
    /// Recording ended (server answered or passed `cap`); no retry is possible.
    Stopped,
    /// Single retry after H3_REQUEST_REJECTED, carrying every byte recorded on the first attempt.
    Retrying(B),
}

impl Replay<Vec<u8>> {
    /// Starts recording with `early` up to [`MAX_UNANSWERED`].
    fn new(early: &[u8]) -> Self {
        Self::with_cap(early, MAX_UNANSWERED)
    }

    /// Starts recording with `early` up to `cap` in a `Vec<u8>`, transitioning directly to
    /// `Stopped` if `early` already exceeds `cap`.
    pub(crate) fn with_cap(early: &[u8], cap: usize) -> Self {
        Self::with_storage_cap(early, cap)
    }
}

impl<B: ReplayStorage> Replay<B> {
    /// Starts recording with `early` up to `cap` in storage `B`, transitioning directly to
    /// `Stopped` if `early` already exceeds `cap`.
    pub(crate) fn with_storage_cap(early: &[u8], cap: usize) -> Self {
        let state = if early.len() > cap {
            ReplayState::Stopped
        } else {
            let mut copy = B::new_empty();
            copy.push_slice(early);
            ReplayState::Recording(copy)
        };
        Self { cap, state }
    }

    /// Initial bytes to send at the start of `upload`: `early` on attempt 1, or the recorded copy
    /// on attempt 2.
    fn initial(&self) -> &[u8] {
        match &self.state {
            ReplayState::Recording(bytes) | ReplayState::Retrying(bytes) => bytes.as_slice(),
            ReplayState::Stopped => &[],
        }
    }

    /// Adds `bytes`, which are about to be sent, to the copy while recording, unless the server has
    /// `answered` or the copy would pass `cap`.
    fn keep(&mut self, bytes: &[u8], answered: &AtomicBool) {
        if answered.load(Relaxed) {
            self.mark_answered();
            return;
        }
        self.keep_unanswered(bytes);
    }

    /// Records `bytes` while still unanswered, transitioning to `Stopped` and freeing held bytes
    /// if the total would exceed `cap`.
    pub(crate) fn keep_unanswered(&mut self, bytes: &[u8]) {
        let ReplayState::Recording(copy) = &mut self.state else {
            return;
        };
        if copy.as_slice().len().saturating_add(bytes.len()) > self.cap {
            self.state = ReplayState::Stopped;
        } else {
            copy.push_slice(bytes);
        }
    }

    /// Stops recording and drops any held bytes once the server has answered.
    pub(crate) fn mark_answered(&mut self) {
        if matches!(self.state, ReplayState::Recording(_)) {
            self.state = ReplayState::Stopped;
        }
    }

    /// Transitions from recording to a single retry, returning whether a retry is allowed.
    fn retry(&mut self) -> bool {
        match std::mem::replace(&mut self.state, ReplayState::Stopped) {
            ReplayState::Recording(copy) => {
                self.state = ReplayState::Retrying(copy);
                true
            }
            ReplayState::Stopped | ReplayState::Retrying(_) => false,
        }
    }

    /// Drops the retry buffer once its initial bytes have been handed to the retry upload.
    fn finish_retry(&mut self) {
        if matches!(self.state, ReplayState::Retrying(_)) {
            self.state = ReplayState::Stopped;
        }
    }

    /// Number of bytes currently held in the recording or retry buffer.
    #[cfg(any(test, kani))]
    pub(crate) fn held_len(&self) -> usize {
        self.initial().len()
    }

    /// Consumes the recorded bytes for a single retry, returning `None` once already retried,
    /// answered, or capped out.
    #[cfg(any(test, kani))]
    pub(crate) fn take_for_retry(&mut self) -> Option<B> {
        if !self.retry() {
            return None;
        }
        match std::mem::replace(&mut self.state, ReplayState::Stopped) {
            ReplayState::Retrying(copy) => Some(copy),
            ReplayState::Recording(_) | ReplayState::Stopped => {
                unreachable!("retry() just entered Retrying")
            }
        }
    }
}

/// Sends `bytes`, if there are any, as one DATA frame.
async fn send(writer: &mut Writer, bytes: &[u8]) -> Result<(), Failure> {
    if bytes.is_empty() {
        return Ok(());
    }
    let mut block = BytesMut::with_capacity(DATA_HEADER_ROOM + bytes.len());
    block.resize(DATA_HEADER_ROOM, 0);
    block.extend_from_slice(bytes);
    writer
        .send_data_in_place(block)
        .await
        .map_err(Failure::Stream)
}

/// Sends the CONNECT for `authority` on `connection`.
///
/// The link hands out a connection only while it takes requests, but a GOAWAY may arrive before the
/// request is opened. The request is then refused here with nothing sent, and the SOCKS5 client has
/// already been told it succeeded. So the link is asked once more, and `connection` becomes the one
/// it gives. That happens once, not in a loop. A request the server itself rejected is sent again
/// by [`Tunnel::carry`], and one it refused or reset in any other way is not sent again.
async fn send_connect(
    connection: &mut Arc<ClientConnection>,
    link: &Link,
    authority: &str,
) -> Result<(Writer, PendingResponse), StreamError> {
    match connection
        .connect(authority, link.connect_fields(connection))
        .await
    {
        Err(error) if refused_after_goaway(&error) => {
            let Some(next) = link.connection().await else {
                return Err(error);
            };
            *connection = next;
            connection
                .connect(authority, link.connect_fields(connection))
                .await
        }
        sent => sent,
    }
}

/// Relays the local client's bytes to the server, and finishes the stream at the client's EOF.
/// Sends any initial bytes from `replay` first, counts each chunk in `sent`, and keeps blocks in
/// `replay` until the server has `answered`.
///
/// Each read lands behind [`DATA_HEADER_ROOM`] bytes of room, so the block is sent as one DATA
/// frame without a copy, as the server's relay does. Before the answer, the copy for `replay` is
/// made as well.
///
/// The read is cancel safe, so the end of a request the server rejected loses no byte of the
/// client's: what was read is in the copy, and what was not is still in the socket.
async fn upload(
    local: &mut ReadHalf<'_>,
    writer: &mut Writer,
    first_early: Option<Box<[u8]>>,
    replay: &mut Replay,
    answered: &AtomicBool,
    sent: &mut Relayed<'_>,
) -> Result<(), Failure> {
    {
        let initial = first_early.as_deref().unwrap_or_else(|| replay.initial());
        if !initial.is_empty() {
            send(writer, initial).await?;
            sent.add(initial.len());
        }
    }
    drop(first_early);
    replay.finish_retry();
    let mut block = BytesMut::new();
    loop {
        ready_for_read(&mut block);
        let read = local.read_buf(&mut block).await.map_err(Failure::Local)?;
        // A client that has sent its EOF reads it again, so a request sent once more after the EOF
        // is finished here too.
        if read == 0 {
            return writer.finish().map_err(Failure::Stream);
        }
        replay.keep(&block[DATA_HEADER_ROOM..], answered);
        writer
            .send_data_in_place(block.split())
            .await
            .map_err(Failure::Stream)?;
        sent.add(read);
    }
}

/// Waits for the response, sets `answered`, then relays the server's bytes to the local client,
/// gathering read-ahead chunks into vectored writes, and shuts down the local write side at the
/// stream's end. The times in `down` count from `started`.
async fn download(
    pending: PendingResponse,
    local: &mut WriteHalf<'_>,
    started: Instant,
    down: &mut Download<'_>,
    answered: &AtomicBool,
) -> Result<(), Failure> {
    let response = pending.response().await.map_err(Failure::Stream)?;
    answered.store(true, Relaxed);
    down.answered = Some(started.elapsed());
    let Some(mut tunnel) = response.tunnel else {
        return Err(Failure::Refused(response.status));
    };
    let mut batch = Vec::new();
    while let Some(first) = tunnel.recv_data().await.map_err(Failure::Stream)? {
        let mut bytes = first.len();
        batch.push(first);
        while batch.len() < WRITE_BATCH_PIECES && bytes < WRITE_BATCH_BYTES {
            let Some(piece) = tunnel.try_recv_data() else {
                break;
            };
            bytes += piece.len();
            batch.push(piece);
        }
        write_batch(local, &mut batch, &mut down.received)
            .await
            .map_err(Failure::Local)?;
        down.first_byte.get_or_insert_with(|| started.elapsed());
    }
    local.shutdown().await.map_err(Failure::Local)
}

/// Writes every piece in `batch` to `local` in order, using `poll_write` for a single piece and
/// stack-allocated `poll_write_vectored` for multiple pieces, counting each accepted syscall write
/// immediately in `received`, and leaving `batch` empty.
async fn write_batch(
    local: &mut WriteHalf<'_>,
    batch: &mut Vec<Bytes>,
    received: &mut Relayed<'_>,
) -> io::Result<()> {
    let mut index = 0;
    while index < batch.len() {
        let written = std::future::poll_fn(|cx| {
            let remaining = &batch[index..];
            if remaining.len() == 1 {
                Pin::new(&mut *local).poll_write(cx, &remaining[0])
            } else {
                let mut slices = [IoSlice::new(&[]); WRITE_BATCH_PIECES];
                let count = remaining.len().min(WRITE_BATCH_PIECES);
                for (slot, piece) in slices.iter_mut().zip(&remaining[..count]) {
                    *slot = IoSlice::new(piece);
                }
                Pin::new(&mut *local).poll_write_vectored(cx, &slices[..count])
            }
        })
        .await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        received.add(written);
        let mut left = written;
        while left > 0 {
            let piece = &mut batch[index];
            if left >= piece.len() {
                left -= piece.len();
                index += 1;
            } else {
                piece.advance(left);
                left = 0;
            }
        }
    }
    batch.clear();
    Ok(())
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

    use super::super::link::tests::loopback_link;
    use super::*;
    use crate::h3api::{Connection, Fields, Violation};
    use crate::quic::SEND_WINDOW;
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
        (loopback_link(address, client_config), accepted, serving)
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
        let _request = match send_connect(&mut connection, &link, "example.test:443").await {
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
                &mut local,
                Box::new([]),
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
            assert_eq!(tunnel.down.received.bytes, payload.len());
            let answered = tunnel.down.answered.expect("the response's time");
            if payload.is_empty() {
                assert_eq!(tunnel.down.first_byte, None, "no byte arrived");
            } else {
                let first_byte = tunnel.down.first_byte.expect("the first byte's time");
                assert!(first_byte >= answered, "{first_byte:?} before {answered:?}");
            }
        }

        link.close();
        serving.abort();
    }

    /// A retry after `H3_REQUEST_REJECTED` counts all delivered bytes in `tunnel.sent.bytes`, even
    /// when the initial send on the first connection failed before `sent.add`.
    #[tokio::test]
    async fn retry_after_rejection_counts_delivered_early_bytes() {
        let (link, mut accepted, serving) = served_link();
        let mut connection = link.connection().await.expect("a first connection");
        let mut first_half = next_half(&mut accepted).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a listener");
        let activity = Activity::new();

        let mut app = TcpStream::connect(listener.local_addr().expect("its address"))
            .await
            .expect("the local client's socket");
        let (mut local, _) = listener.accept().await.expect("the local socket");
        app.shutdown().await.expect("the local client's EOF");

        let mut tunnel = Tunnel::new(&activity);
        let carry = tunnel.carry(
            &mut connection,
            &link,
            "example.com:443",
            &mut local,
            Box::from(&b"hello"[..]),
        );
        let serve = async {
            let rejected_req = first_half.accept().await.expect("first request");
            let (_, stream) = rejected_req.resolve().await.expect("first CONNECT");
            let (mut w, mut r) = stream.split();
            w.reset(Code::H3_REQUEST_REJECTED);
            r.stop_receiving(Code::H3_REQUEST_REJECTED);
            first_half.shutdown().await.expect("send GOAWAY");

            let mut second_half = next_half(&mut accepted).await;
            let req = second_half.accept().await.expect("retried request");
            let (_, mut stream) = req.resolve().await.expect("retried CONNECT");
            stream
                .respond_within(Status::OK, Fields::new())
                .await
                .expect("200 OK");
            let (mut writer, mut reader) = stream.split();
            let mut got = Vec::new();
            while let Some(chunk) = reader.recv_data().await.expect("read body") {
                got.extend_from_slice(&chunk);
            }
            assert_eq!(got, b"hello");
            writer.finish().expect("finish response");
            (second_half, reader)
        };
        let (carried, (_second_half, _reader)) =
            tokio::time::timeout(TIMEOUT, async { tokio::join!(carry, serve) })
                .await
                .expect("retry completes");
        assert!(carried.is_ok(), "{}", Outcome(&carried));
        assert_eq!(tunnel.sent.bytes, 5);

        link.close();
        serving.abort();
    }

    /// The `ended` field of a `tunnel ended` line tells a stream failure as `as_client` does, so it
    /// names the client, not a server, as the side that reset the stream or closed the connection.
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
    }

    /// `Replay` respects its cap, frees held bytes on overshoot or `mark_answered`, and yields
    /// bytes for at most one retry.
    #[test]
    fn replay_enforces_cap_answer_drop_and_single_retry() {
        let mut r = Replay::with_cap(b"abc", 8);
        assert_eq!(r.held_len(), 3);
        r.keep_unanswered(b"defgh");
        assert_eq!(r.held_len(), 8);
        let taken = r.take_for_retry().expect("first retry succeeds");
        assert_eq!(&taken[..], b"abcdefgh");
        assert_eq!(r.held_len(), 0);
        assert!(r.take_for_retry().is_none(), "second retry is refused");

        let mut capped = Replay::with_cap(b"1234", 8);
        capped.keep_unanswered(b"56789");
        assert_eq!(capped.held_len(), 0);
        assert!(capped.take_for_retry().is_none());

        let mut answered = Replay::with_cap(b"1234", 8);
        answered.mark_answered();
        assert_eq!(answered.held_len(), 0);
        answered.keep_unanswered(b"56");
        assert_eq!(answered.held_len(), 0);
        assert!(answered.take_for_retry().is_none());

        let mut fixed: Replay<FixedReplayBuf<8>> = Replay::with_storage_cap(b"xy", 8);
        fixed.keep_unanswered(b"zw");
        assert_eq!(&fixed.take_for_retry().expect("fixed retry")[..], b"xyzw");
    }
}
