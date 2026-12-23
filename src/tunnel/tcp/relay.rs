//! The relay of a TCP tunnel: the two pumps that carry its bytes once `tcp::establish` has
//! connected the target and the 200 is out.
//!
//! # Close semantics
//!
//! A CONNECT tunnel is two independent byte streams, and getting their termination right is what
//! makes protocols that half-close (notably older HTTP and some database clients) work through the
//! proxy:
//!
//! | event | reaction |
//! |---|---|
//! | client finishes its sending side (FIN) | shut down **only** the write side of the TCP socket, keep reading from the target |
//! | target reaches EOF | finish our sending side and wait for the client to acknowledge it, keep reading from the client |
//! | target resets or errors | reset the request stream with `H3_CONNECT_ERROR`, whichever direction noticed, but deliver a response the target had already ended cleanly |
//! | client resets the request stream, or stops reading it | close the TCP connection with a reset, and cancel the direction the client left alone with `H3_REQUEST_CANCELLED` |
//!
//! The two directions therefore run as independent pumps that are joined, and share one sticky
//! `watch` channel that carries the tunnel's `State`: running, one direction ended cleanly, or torn
//! down. The teardown is for the abnormal cases where one direction failing must stop the other. It
//! carries *why* the tunnel is being torn down (see `Teardown` below), because the pump that did
//! not see the failure chooses the code for its own half from the reason: `H3_CONNECT_ERROR` when
//! the target failed, `H3_REQUEST_CANCELLED` when the client cancelled.
//!
//! The first two rows keep their FIN semantics. The last row closes the TCP connection with a
//! reset, and so does the third while the client's upload is still open; `abort_target` lists
//! where.
//!
//! # What bounds the waits
//!
//! While both directions are live nothing here is on a timer, and nothing needs to be: each pump is
//! the other's watchdog. A client that abandons the request stream is met by the read pump, or by
//! the `Reader::reset_by_peer` arm beside it when that pump is parked in a write. A target that
//! fails is met by whichever pump touches the socket next. Every one of those raises a teardown,
//! and a teardown is what ends the other pump's wait.
//!
//! Those two arms cover a client that **resets** its request stream. A client that only **stops
//! reading** the response sends `STOP_SENDING`, which is half of what dropping a request stream
//! sends. That is a signal on the other half of the stream, and `Writer::stopped` in
//! `target_to_client` watches for it. It has to be watched rather than met by a write, because the
//! two things that would otherwise notice can both be absent at once: the client's own FIN ends the
//! opposite pump without raising a teardown, and a target that has yet to say anything leaves this
//! pump nothing to write (D87).
//!
//! The first two rows of the table above take that watchdog away, because they are the two endings
//! that end a direction *without* a teardown: the upload pump returns at the client's FIN, the
//! response pump returns once the client has acknowledged the end of the response
//! (`progress::until_delivered`), and nothing watches the surviving direction. A client that
//! finishes its sending side and then stops granting flow-control credit, or a target that reaches
//! EOF and then stops reading, would hold the target socket, its file descriptor and the tunnel
//! slot for as long as the QUIC connection lasts, which keep-alives can make indefinite.
//!
//! So from the moment one direction has ended cleanly, each write in the surviving direction is
//! bounded by `[limits] udp_session_timeout`, the same knob a CONNECT-UDP session's idle bound
//! comes from. Each write gets its own budget, so a client that keeps reading may take hours to
//! drain a download after its FIN. The budget bounds the *completion* of one write, not progress on
//! it: a peer that takes a few bytes now and then, and never enough to finish the write, is cut
//! once that write has been outstanding for a whole budget. That sets a floor on how slowly a
//! half-closed tunnel may be drained. On the target -> client side it is one relay chunk, up to
//! `RELAY_BLOCK_SIZE`, per budget. On the other side it is one gathered write, up to
//! `WRITE_BATCH_BYTES` (the same 64 KiB) plus at most one piece, per budget. At the default 180 s
//! that is orders of magnitude under any real client. A tunnel whose two directions are both still
//! open is not bounded however long a write parks, because there the other pump is still the
//! watchdog.
//!
//! The wait for the client to acknowledge the end of the response is bounded by the same knob in
//! another way. Once the upload pump has returned, at the client's FIN or at a failure of the
//! target, the wait ends when one whole budget has passed in which no acknowledgement arrived from
//! the client (`tunnel::progress`), not when the wait itself is one budget long: what the stream
//! holds at the `finish` can be a whole send window, and a slow path may take many budgets to
//! deliver it. Before that the wait has no bound of its own, while the upload pump is still the
//! watchdog and still holds the tunnel open anyway.
//!
//! Nothing bounds *by time* the surviving direction parked in a read. A target that has taken the
//! client's FIN may legitimately take minutes to answer, and a bound there would cut the
//! half-closes this proxy exists to carry, so a half-closed tunnel with no traffic at all on it is
//! deliberately left to run. What limits that is capacity rather than time: `max_connections` x
//! `max_targets_per_conn` sockets, the product the fd budget is sized from. The product holds
//! because a tunnel cannot outlive its connection: the connection's task owns every request task
//! and aborts what is left when it returns (`conn::handle`), which drops the target socket.
//!
//! Such a tunnel is still watched (D87): it ends the moment the client says it wants no more of it,
//! however quiet the target stays. Only a client that is still waiting for an answer keeps one
//! alive.
//!
//! # One write per read
//!
//! The client -> target pump writes with `writev`. A tunnel's reader takes up to
//! `h3api::READ_AHEAD_CHUNKS` chunks from quinn per read, and the pump gathers the awaited piece
//! and every piece already decodable from that read into one vectored write (`gather`,
//! `write_batch`). The order of bytes, and of the client's FIN, a reset or a protocol violation
//! relative to them, is kept: anything that ends the direction is reported by the next
//! `Reader::recv_data`, which runs only after the gathered write has completed.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::watch;
use tracing::debug;

use crate::h3api::{self, Stream};
use crate::tunnel::{Context, ended};

mod pumps;
pub(crate) use self::pumps::ready_for_read;
#[cfg(test)]
use self::pumps::{WRITE_BATCH_PIECES, write_batch};
use self::pumps::{client_to_target, target_to_client};

/// Smallest window a read is ever offered on the target → client relay, counting the frame header
/// room in front of it.
///
/// The threshold half of the pair below: a block is kept in use until fewer than this many bytes
/// are left in it, so every read starts with at least 16 KiB of block. The first
/// [`h3api::DATA_HEADER_ROOM`] bytes of that are left for [`h3api::Writer::send_data_in_place`] to write
/// the DATA frame header into, so `read_buf` itself is offered at least 16379 bytes. It is also the
/// size of the *first* allocation a tunnel makes, so a tunnel that never carries a byte costs 16
/// KiB rather than a whole block.
///
/// The room is counted inside the window rather than added to it so that both allocation sizes stay
/// exact powers of two. A first allocation of 16 KiB plus 5 bytes would fall into the next size
/// class of an allocator such as mimalloc, which is 20 KiB, for every tunnel.
pub const RELAY_BUF_SIZE: usize = 16 * 1024;

/// The block reads are cut from once the initial 16 KiB is used up.
///
/// # Why a block rather than a buffer
///
/// `BytesMut::split` hands the filled bytes on without copying them, which keeps the relay
/// allocation-light. But the piece handed on and the piece kept share one heap block, and quinn
/// holds its piece until the segment carrying it has been acknowledged. So the memory a tunnel
/// occupies is *blocks* × block size, while the only thing bounding it, quinn's `send_window` of 10
/// MB per connection, counts bytes. A fresh [`RELAY_BUF_SIZE`] block per read would make every
/// read, however small, pin 16 KiB: 16384 bytes pinned per read of n bytes, 11.7x for a 1400-byte
/// read.
///
/// # The arithmetic
///
/// A block is abandoned only once its remaining capacity falls below [`RELAY_BUF_SIZE`], so at
/// least `RELAY_BLOCK_SIZE - RELAY_BUF_SIZE` = 48 KiB of it has been used by then. Each read uses
/// [`h3api::DATA_HEADER_ROOM`] bytes of room plus its payload, and what is handed to quinn is one
/// DATA frame cut from those bytes. The h3 layer writes the header at the end of the room in its
/// minimal length encoding, so a payload too small to need the longest header leaves up to 3 bytes
/// of the room unused in the block (`h3::frame::seal_data`). quinn's window counts the frames, so
/// the worst-case amplification of block bytes over counted bytes depends on the payload of each
/// read:
///
/// | payload per read | room left unused | worst case |
/// |---|---|---|
/// | 16384 bytes or more | 0 | 64 / 48 = 1.33x |
/// | 64 to 16383 bytes | 2 | 1.37x, from 67 counted per 69 used at 64 bytes |
/// | 1 to 63 bytes | 3 | 2.67x, from 3 counted per 6 used at 1 byte |
///
/// A frame header in a `Bytes` of its own, cut from a separate scratch block, would cost more per
/// small frame than the unused room does.
///
/// # What quinn keeps per frame
///
/// The table counts blocks only. quinn-proto 0.11.19 (`send_buffer.rs`) keeps each frame it is
/// handed as one `Bytes` handle in the stream's queue of unacknowledged segments, 32 bytes on a
/// 64-bit target, until the frame and everything before it on the stream is acknowledged. The queue
/// grows by doubling and shrinks only when an acknowledgement leaves it under a quarter full, so
/// its capacity is at most twice the most handles it has held: 32 to 64 bytes per frame. At 1 byte
/// per read a frame is 3 counted bytes beside 8 bytes of block, so the whole is 13x to 24x what the
/// window counts. A target that sends one byte at a time, to a client that grants credit and
/// acknowledges nothing, fills the 10 MB window with 3.3 million frames: 133 to 240 MB per
/// connection, and 32 to 57 GiB at the default `max_connections` of 256. At 64 bytes per read it
/// is 1.85x to 2.3x. These figures are computed from that source, not measured. They need an
/// authenticated client and a target that cooperates with it.
///
/// # What it costs at rest
///
/// The trade is paid in resting size: a tunnel that has relayed a single byte holds one whole block
/// across every wait from then on, so an idle tunnel costs 64 KiB rather than the 16 KiB it started
/// with. Saturated at the default limits (`max_connections` x `max_targets_per_conn`) that is 4
/// GiB. The amplification is what produces the memory peaks worth avoiding, and 1.33x beats 2x
/// there; `docs/configuration.md` says the same to operators.
pub const RELAY_BLOCK_SIZE: usize = 64 * 1024;

/// Why the tunnel is being torn down, carried as [`State::TornDown`].
///
/// A bare "stop now" flag is not enough, because neither pump can tell from a flag alone how to
/// close its own half, and simply returning gets it wrong in one direction each time.
/// `quinn::SendStream::drop` finishes the stream, so a writer dropped on a target error puts a
/// clean FIN on the wire and a truncated response reads to the client as a complete one;
/// `quinn::RecvStream::drop` stops the peer with code 0, so a reader dropped on the same target
/// error contradicts the `H3_CONNECT_ERROR` the other half just sent.
///
/// With the reason attached, a target error reaches the client as `H3_CONNECT_ERROR` whichever pump
/// noticed it (RFC 9114 §4.4), and a client abort cancels the direction the client left alone. §4.4
/// asks for that second one explicitly: "If the stream is reset or reading is aborted by the
/// client, a proxy SHOULD perform the same operation on the other direction in order to ensure that
/// both directions of the stream are cancelled." Leaving that direction alone would let a client
/// that reset only its sending side read a truncated response as a complete one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Teardown {
    /// The client reset the request stream or stopped reading it.
    ClientAbort,
    /// The connection to the target failed, in either direction.
    TargetError,
}

impl Teardown {
    /// The HTTP/3 error code this ending puts on the direction that did not see it (RFC 9114 §4.4).
    ///
    /// One table rather than one per pump: §4.4 gives both directions the same answer, so the two
    /// pumps differing about it could only ever be a defect. [`super::end_after_the_200`] reads it
    /// too, for a connect to the target that fails after an early 200.
    pub(super) fn code(self) -> h3api::Code {
        match self {
            // A target error is what the pump that saw it already put on the response direction.
            Self::TargetError => h3api::Code::H3_CONNECT_ERROR,
            // The other direction of a client abort is cancelled, as §4.4 asks (quoted on
            // `Teardown`), and §8.1 gives this code for "the request or its response (including
            // pushed response) is cancelled".
            Self::ClientAbort => h3api::Code::H3_REQUEST_CANCELLED,
        }
    }
}

/// Where a TCP tunnel stands, on the one `watch` channel both pumps share.
///
/// The sender lives in [`relay`] and outlives both pumps, so a value stays readable after the pump
/// that wrote it has returned: the client pump returns right after its FIN, and the other pump's
/// bound still has to see it.
///
/// | from | to | written by |
/// |---|---|---|
/// | `Running` | `ClientFinished` | the client → target pump, on the client's FIN |
/// | `Running` | `TargetEof` | the target → client pump, on the target's EOF |
/// | `Running` | `TornDown(reason)` | either pump, on an abnormal ending |
/// | `TargetEof` | `ClientFinished` | the client → target pump, on the client's FIN while the other pump waits for the end of the response to be acknowledged |
/// | `ClientFinished`, `TargetEof` or `TornDown(TargetError)` | `TornDown(ClientAbort)` | the target → client pump, as it leaves a wait for that acknowledgement that the client stopped or let lapse, or that the connection ended under |
/// | `ClientFinished` or `TargetEof` | `TornDown(reason)` | the surviving pump, as it returns |
///
/// The client → target pump writes at most once, and returns right after it writes without reading
/// the channel again. The target → client pump writes `TargetEof` only over `Running`, then waits
/// for the end of the response to be acknowledged (`progress::until_delivered`), and writes a
/// teardown only as it leaves that wait. So a `ClientFinished` that the response pump's bound has
/// to see is never replaced by `TargetEof`, and any other second write comes from a pump as it
/// leaves, when nobody reads the value it replaces. That is also why the other writes are plain
/// overwrites: a teardown is never replaced while a pump can still read it, so it is sticky for
/// every reader there is.
///
/// The clean endings are deliberately *not* [`Teardown`] variants. A clean FIN is not an abnormal
/// end and must not reach the other pump as one: a teardown says which party failed, and a "the
/// client finished" among the teardowns would have every exit arm asking whether this teardown is
/// really a teardown. [`torn_down`] resolves only on `TornDown`, and only the [`stalled`] arms and
/// the bound on the wait for the end of the response look at a clean ending.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Both directions are relaying.
    Running,
    /// The client finished its sending side (FIN): the ending of the client → target direction that
    /// raises no teardown.
    ClientFinished,
    /// The target reached EOF: the ending of the target → client direction that raises no teardown.
    TargetEof,
    /// The tunnel is being torn down, for this reason.
    TornDown(Teardown),
}

/// Resolves once the `other` clean ending is on the channel and a whole `budget` has then passed
/// without this direction's write completing.
///
/// A write that is progressing but not finishing is cut like any other: the budget is per write and
/// starts when the write does, so what it measures is how long that one write has been outstanding,
/// not how long the peer has been silent.
///
/// Cancel-safe because the caller builds a fresh one of these per write, so the sleep it ends with
/// is the budget for *that* write. Awaiting the state before the sleep also catches a FIN that
/// lands while a write is already parked: the arm is set up at the write's first poll, whether or
/// not the other direction has ended by then.
///
/// If the other pump ended some other way, or ends some other way after its clean ending, the state
/// is `TornDown`, and this stays pending for good: no pump writes after a teardown while this pump
/// is still running (see [`State`]). The teardown arm beside this one acts on that state.
async fn stalled(rx: &mut watch::Receiver<State>, other: State, budget: Duration) {
    until(rx, |now| (now == other).then_some(())).await;
    tokio::time::sleep(budget).await;
}

/// Resolves with what `pick` makes of the first state on the channel it accepts, and stays pending
/// for good if it accepts none.
///
/// A loop that checks the value before it awaits `changed`, rather than `Receiver::wait_for`: tokio
/// counts `wait_for` against the task's cooperative budget from its first check, so with the budget
/// spent a fresh arm would miss a state that is already set, and a later arm of the `biased` select
/// would win in its place. `borrow_and_update` is not counted.
async fn until<T>(rx: &mut watch::Receiver<State>, pick: impl Fn(State) -> Option<T>) -> T {
    loop {
        if let Some(picked) = pick(*rx.borrow_and_update()) {
            return picked;
        }
        rx.changed()
            .await
            .expect("the sender lives in `relay` and outlives both pumps");
    }
}

/// Relays between the request stream and `tcp` until both directions end.
pub(super) async fn relay(authority: &str, stream: Stream, tcp: TcpStream, ctx: &Context) {
    let stream_id = stream.id();
    let (writer, reader) = stream.split();
    let (tcp_read, tcp_write) = tcp.into_split();

    // Sticky so a teardown or a clean ending cannot be missed by a pump that is not yet waiting.
    // The sender lives here, outliving both pumps.
    let state = watch::Sender::new(State::Running);

    // Declared after the channel, so it is dropped before it and can still read the channel's last
    // value.
    let mut record = Record {
        remote: ctx.remote,
        stream_id,
        authority,
        started: tokio::time::Instant::now(),
        state: &state,
        to_target: AtomicU64::new(0),
        to_client: AtomicU64::new(0),
        joined: false,
    };

    tokio::join!(
        client_to_target(
            reader,
            tcp_write,
            &state,
            ctx.stall_budget,
            &record.to_target
        ),
        target_to_client(
            writer,
            tcp_read,
            &state,
            ctx.stall_budget,
            &ctx.quic,
            &record.to_client
        ),
    );

    // The drop of `record` writes the close line.
    record.joined = true;
}

/// What one TCP tunnel carried, and the `tcp tunnel closed` line that reports it (D127).
///
/// The line is written when this is dropped, not after the two pumps return. `crate::conn` aborts a
/// connection's request tasks when the connection ends, and the end of the shutdown grace drops
/// them. A tunnel that is still open then never reaches the statement after `tokio::join!` in
/// [`relay`]. Those are the long tunnels, which the record is mainly for. A drop runs on both
/// endings, as it does for `UploadHalf`.
///
/// The two counters are atomics because each pump holds a shared reference to its own counter while
/// this value also holds both, and a `Cell` would make the task `!Send`. Each counter has one
/// writer, and nothing reads it until the drop, so `Relaxed` is enough.
struct Record<'a> {
    /// The connection's peer address, as `connection established` prints it.
    remote: std::net::SocketAddr,
    stream_id: u64,
    authority: &'a str,
    /// When the relay started, after the 200.
    started: tokio::time::Instant,
    /// The tunnel's channel, whose last value says how the tunnel ended.
    state: &'a watch::Sender<State>,
    /// Payload bytes of the writes to the target that completed.
    to_target: AtomicU64,
    /// Payload bytes of target data the request stream accepted, without the DATA frame headers.
    to_client: AtomicU64,
    /// Whether both pumps returned. `false` at the drop means the task was ended from outside.
    joined: bool,
}

impl Record<'_> {
    /// The `ended` token of the close line.
    ///
    /// A task ended from outside is `cut`, whatever the channel holds. Once both pumps have
    /// returned, the channel holds a teardown or a clean ending: each pump writes it as it returns
    /// (see [`State`]), so `Running` is not seen there. It would be reported as `cut`, the token
    /// that says nothing about either peer.
    fn ended(&self) -> &'static str {
        if !self.joined {
            return ended::CUT;
        }
        match *self.state.borrow() {
            State::ClientFinished | State::TargetEof => ended::FINISHED,
            State::TornDown(Teardown::TargetError) => ended::TARGET_ERROR,
            State::TornDown(Teardown::ClientAbort) => ended::CLIENT_ABORT,
            State::Running => ended::CUT,
        }
    }
}

impl Drop for Record<'_> {
    fn drop(&mut self) {
        debug!(
            remote = %self.remote,
            stream_id = self.stream_id,
            authority = self.authority,
            to_target_bytes = self.to_target.load(Ordering::Relaxed),
            to_client_bytes = self.to_client.load(Ordering::Relaxed),
            life_ms = self.started.elapsed().as_millis(),
            ended = %self.ended(),
            "tcp tunnel closed"
        );
    }
}

/// Arms an abortive close on the target connection (RFC 9114 §4.4).
///
/// The one copy of §4.4's rule in this file: "Correspondingly, if a proxy detects an error with the
/// stream or the QUIC connection, it MUST close the TCP connection. If the proxy detects that the
/// client has reset the stream or aborted reading from the stream, it MUST close the TCP
/// connection. [...] In all these cases, if the underlying TCP implementation permits it, the proxy
/// SHOULD send a TCP segment with the RST bit set." `SO_LINGER` at zero is how the reset is asked
/// for: the next close of the socket aborts instead of draining, so the target learns the tunnel
/// was cut rather than politely finished, and stops holding a half-open connection until its own
/// timeout.
///
/// Setting the option has no effect until the socket is closed, so arming it on the way out cannot
/// disturb anything still in flight.
///
/// Armed by `UploadHalf`'s drop for every ending of the upload pump but the client's FIN (D45), by
/// `client_left` and the half-close bound of `target_to_client`, and by `Reached`'s drop for a
/// 200 that did not land after the target connected, a task ended during that write included,
/// which happens only with `[limits] answer_before_connect` off. With it on, a 200 that does not
/// land starts no connect at all. The two clean endings never arm it.
///
/// On the FIN-then-stalled-client path the kernel decides whether the reset is sent. The clean FIN
/// went to the target when the client half-closed, so the socket is in FIN_WAIT_2 when the tunnel
/// is cut, and the armed reset can only follow a FIN the target already has. macOS sends that
/// trailing RST. Linux's `tcp_need_reset()` does not include FIN_WAIT_2, so the close there is
/// silent and the target learns nothing beyond the FIN: a SHOULD unmet, as below. The mirror path
/// never sent a FIN, sits in ESTABLISHED or CLOSE_WAIT, and resets on every stack.
///
/// `set_zero_linger` is `SO_LINGER` with a zero timeout. A close under it never waits for the send
/// buffer to drain, so it cannot block the thread.
pub(super) fn abort_target(tcp: &TcpStream) {
    if let Err(error) = tcp.set_zero_linger() {
        // The connection still closes, just with a FIN: a SHOULD unmet, not a tunnel broken.
        debug!(%error, "failed to arm a TCP reset on the target socket");
    }
}

/// Puts the teardown `reason` on the channel for the other pump, and returns it for the pump that
/// raised it to close its own half with.
fn raise(state: &watch::Sender<State>, reason: Teardown) -> Teardown {
    state.send_replace(State::TornDown(reason));
    reason
}

/// Resolves once either direction has asked for the tunnel to be torn down, with the reason it
/// gave. A clean ending on the channel does not resolve it.
async fn torn_down(teardown_rx: &mut watch::Receiver<State>) -> Teardown {
    until(teardown_rx, |now| match now {
        State::TornDown(reason) => Some(reason),
        _ => None,
    })
    .await
}

#[cfg(test)]
mod tests;
