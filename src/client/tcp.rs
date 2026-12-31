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
    ClientConnection, Code, DATA_HEADER_ROOM, PendingResponse, Reader, Status, StreamError, Writer,
    refused_after_goaway,
};
use crate::logfmt::or_dash;
use crate::tunnel::tcp::{RELAY_BUF_SIZE, ready_for_read};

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
pub(super) const MAX_UNANSWERED: usize = 16 * 1024;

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
        let reply = socks5::reply_buf(socks5::GENERAL_FAILURE, socks5::NO_ADDRESS);
        let _ = local.write_all(reply.as_slice()).await;
        return;
    };
    let reply = socks5::reply_buf(socks5::SUCCEEDED, socks5::NO_ADDRESS);
    if let Err(error) = local.write_all(reply.as_slice()).await {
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
        self.bytes = self.bytes.saturating_add(bytes);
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

    /// Bytes currently staged for the initial upload of attempt 1 or retry attempt 2.
    #[cfg(test)]
    pub(crate) fn initial_bytes(&self) -> &[u8] {
        self.initial()
    }

    /// Attempts the single `H3_REQUEST_REJECTED` transition from recording to retrying.
    #[cfg(test)]
    pub(crate) fn try_retry(&mut self) -> bool {
        self.retry()
    }

    /// Releases the retry buffer once its bytes have been handed to the retry upload.
    #[cfg(test)]
    pub(crate) fn finish_retry_for_test(&mut self) {
        self.finish_retry();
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

/// Builds one `DATA` frame buffer for `bytes` with [`DATA_HEADER_ROOM`] leading zero bytes so
/// `writer.send_data_in_place` can seal the frame header in place.
pub(super) fn frame_data_block(bytes: &[u8]) -> BytesMut {
    let mut block = BytesMut::with_capacity(bytes.len().saturating_add(DATA_HEADER_ROOM));
    block.resize(DATA_HEADER_ROOM, 0);
    block.extend_from_slice(bytes);
    block
}

/// Frames any initial upload bytes from `first_early` (attempt 1) or `replay` (attempt 2) into a
/// `DATA` frame buffer, then drops `first_early` and any `Retrying` buffer immediately so
/// duplicate buffers are not held across a flow-control-blocked network await.
fn prepare_initial_upload(
    first_early: Option<Box<[u8]>>,
    replay: &mut Replay,
) -> Option<(BytesMut, usize)> {
    let framed = {
        let initial = first_early.as_deref().unwrap_or_else(|| replay.initial());
        (!initial.is_empty()).then(|| (frame_data_block(initial), initial.len()))
    };
    drop(first_early);
    replay.finish_retry();
    framed
}

/// Sends the CONNECT for `authority` on `connection`.
///
/// The link hands out a connection only while it takes requests, but a GOAWAY may arrive before the
/// request is opened. The request is then refused here with nothing sent, and the SOCKS5 client has
/// already been told it succeeded. So the link is asked once more, and `connection` becomes the one
/// it gives. That happens once, not in a loop. A request the server itself rejected is sent again
/// by [`Tunnel::carry`], and one it refused or reset in any other way is not sent again.
pub(super) async fn send_connect(
    connection: &mut Arc<ClientConnection>,
    link: &Link,
    authority: &str,
) -> Result<(Writer, PendingResponse), StreamError> {
    let cfg = (!connection.session_authenticated()).then(|| link.config());
    let fields = cfg
        .as_deref()
        .map_or_else(|| link.empty_fields(), |cfg| &cfg.credentials);
    match connection.connect(authority, fields).await {
        Err(error) if refused_after_goaway(&error) => {
            let Some(next) = link.connection().await else {
                return Err(error);
            };
            *connection = next;
            let cfg = (!connection.session_authenticated()).then(|| link.config());
            let fields = cfg
                .as_deref()
                .map_or_else(|| link.empty_fields(), |cfg| &cfg.credentials);
            connection.connect(authority, fields).await
        }
        sent => sent,
    }
}

/// Prepares `block` and reads the next chunk from `local`.
///
/// On the first call (`!*allocated`), peeks one byte before allocating so tunnels that send only
/// `early` bytes plus EOF (or stay download-only) keep zero upload buffer. Once bytes arrive, the
/// first allocation reserves [`RELAY_BUF_SIZE`] (16 KiB, matching the server relay's initial
/// buffer); subsequent refills delegate to [`ready_for_read`] (64 KiB) for bulk upload throughput.
async fn read_local_block(
    local: &mut ReadHalf<'_>,
    block: &mut BytesMut,
    allocated: &mut bool,
) -> io::Result<usize> {
    if !*allocated {
        let mut probe = [0u8; 1];
        if local.peek(&mut probe).await? == 0 {
            return Ok(0);
        }
        block.reserve(RELAY_BUF_SIZE);
        *allocated = true;
    }
    ready_for_read(block);
    local.read_buf(block).await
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
    if let Some((block, len)) = prepare_initial_upload(first_early, replay) {
        writer
            .send_data_in_place(block)
            .await
            .map_err(Failure::Stream)?;
        sent.add(len);
    }
    let mut block = BytesMut::new();
    let mut allocated = false;
    loop {
        let read = read_local_block(local, &mut block, &mut allocated)
            .await
            .map_err(Failure::Local)?;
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
/// writing single chunks directly and gathering read-ahead chunks into vectored writes, and shuts
/// down the local write side at the stream's end. The times in `down` count from `started`.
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
    drain_tunnel(&mut tunnel, local, started, down, &mut batch).await?;
    local.shutdown().await.map_err(Failure::Local)
}

/// Returns the next non-empty read-ahead chunk already queued on `tunnel` without blocking.
fn next_non_empty(tunnel: &mut Reader) -> Option<Bytes> {
    while let Some(piece) = tunnel.try_recv_data() {
        if !piece.is_empty() {
            return Some(piece);
        }
    }
    None
}

/// Relays body chunks from `tunnel` to `local`, writing single chunks directly without allocating
/// `batch` and gathering two or more queued chunks into vectored writes.
async fn drain_tunnel(
    tunnel: &mut Reader,
    local: &mut WriteHalf<'_>,
    started: Instant,
    down: &mut Download<'_>,
    batch: &mut Vec<Bytes>,
) -> Result<(), Failure> {
    while let Some(first) = tunnel.recv_data().await.map_err(Failure::Stream)? {
        if first.is_empty() {
            continue;
        }
        let mut bytes = first.len();
        let second = if bytes < WRITE_BATCH_BYTES {
            next_non_empty(tunnel)
        } else {
            None
        };
        if let Some(second) = second {
            bytes = bytes.saturating_add(second.len());
            batch.push(first);
            batch.push(second);
            while batch.len() < WRITE_BATCH_PIECES && bytes < WRITE_BATCH_BYTES {
                let Some(piece) = next_non_empty(tunnel) else {
                    break;
                };
                bytes = bytes.saturating_add(piece.len());
                batch.push(piece);
            }
            write_batch(local, batch, &mut down.received)
                .await
                .map_err(Failure::Local)?;
        } else {
            // Single-chunk fast path: write directly without allocating `batch` on short or
            // interactive tunnels where read-ahead has no second chunk queued.
            write_single(local, &first, &mut down.received)
                .await
                .map_err(Failure::Local)?;
        }
        down.first_byte.get_or_insert_with(|| started.elapsed());
    }
    Ok(())
}

/// Writes all of `chunk` to `local` using `poll_write`, counting each accepted syscall write
/// immediately in `received` without allocating a `Vec<Bytes>` batch.
async fn write_single(
    local: &mut WriteHalf<'_>,
    mut chunk: &[u8],
    received: &mut Relayed<'_>,
) -> io::Result<()> {
    while !chunk.is_empty() {
        let written =
            std::future::poll_fn(|cx| Pin::new(&mut *local).poll_write(cx, chunk)).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        received.add(written);
        chunk = &chunk[written..];
    }
    Ok(())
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
mod tests;
