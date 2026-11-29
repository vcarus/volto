//! TCP CONNECT tunnels (RFC 9114 §4.4).
//!
//! # Close semantics
//!
//! A CONNECT tunnel is two independent byte streams, and getting their
//! termination right is what makes protocols that half-close (notably older
//! HTTP and some database clients) work through the proxy:
//!
//! | event | reaction |
//! |---|---|
//! | client finishes its sending side (FIN) | shut down **only** the write side of the TCP socket, keep reading from the target |
//! | target reaches EOF | finish our sending side, keep reading from the client |
//! | target resets or errors | reset the request stream with `H3_CONNECT_ERROR`, whichever direction noticed |
//! | client resets the request stream, or stops reading it | close the TCP connection with a reset, and cancel the direction the client left alone with `H3_REQUEST_CANCELLED` |
//!
//! The two directions therefore run as independent pumps that are joined, and
//! share one sticky `watch` channel that carries the tunnel's `State`: running,
//! one direction ended cleanly, or torn down. The teardown is for the abnormal
//! cases where one direction failing must stop the other. It carries *why* the
//! tunnel is being torn down (see `Teardown` below), because the pump that did
//! not see the failure chooses the code for its own half from the reason:
//! `H3_CONNECT_ERROR` when the target failed, `H3_REQUEST_CANCELLED` when the
//! client cancelled.
//!
//! The first two rows keep their FIN semantics. The last row closes the TCP
//! connection with a reset, and so does the third while the client's upload is
//! still open; `abort_target` lists where.
//!
//! # What bounds the waits
//!
//! While both directions are live nothing here is on a timer, and nothing needs
//! to be: each pump is the other's watchdog. A client that abandons the request
//! stream is met by the read pump, or by the `Reader::reset_by_peer` arm beside
//! it when that pump is parked in a write. A target that fails is met by
//! whichever pump touches the socket next. Every one of those raises a teardown,
//! and a teardown is what ends the other pump's wait.
//!
//! Those two arms cover a client that **resets** its request stream. A client
//! that only **stops reading** the response sends `STOP_SENDING`, which is half
//! of what dropping a request stream sends. That is a signal on the other half
//! of the stream, and `Writer::stopped` in `target_to_client` watches for it. It
//! has to be watched rather than met by a write, because the two things that
//! would otherwise notice can both be absent at once: the client's own FIN ends
//! the opposite pump without raising a teardown, and a target that has yet to
//! say anything leaves this pump nothing to write (D87).
//!
//! The first two rows of the table above take that watchdog away, because they
//! are the two endings that end a direction *without* a teardown: the pump
//! returns, and nothing watches the surviving direction. A client that finishes
//! its sending side and then stops granting flow-control credit, or a target
//! that reaches EOF and then stops reading, would hold the target socket, its
//! file descriptor and the tunnel slot for as long as the QUIC connection lasts,
//! which keep-alives can make indefinite.
//!
//! So from the moment one direction has ended cleanly, each write in the
//! surviving direction is bounded by `[limits] udp_session_timeout`, the same
//! knob a CONNECT-UDP session's idle bound comes from. Each write gets its own
//! budget, so a client that keeps reading may take hours to drain a download
//! after its FIN. The budget bounds the *completion* of one write, not progress
//! on it: a peer that takes a few bytes now and then, and never enough to finish
//! the write, is cut once that write has been outstanding for a whole budget.
//! That sets a floor on how slowly a half-closed tunnel may be drained. On the
//! target -> client side it is one relay chunk, up to `RELAY_BLOCK_SIZE`, per
//! budget. On the other side it is one gathered write, up to `WRITE_BATCH_BYTES`
//! (the same 64 KiB) plus at most one piece, per budget. At the default 180 s
//! that is orders of magnitude under any real client. A tunnel whose two
//! directions are both still open is not bounded however long a write parks,
//! because there the other pump is still the watchdog.
//!
//! Nothing bounds *by time* the surviving direction parked in a read. A target
//! that has taken the client's FIN may legitimately take minutes to answer, and
//! a bound there would cut the half-closes this proxy exists to carry, so a
//! half-closed tunnel with no traffic at all on it is deliberately left to run.
//! What limits that is capacity rather than time: `max_connections` x
//! `max_targets_per_conn` sockets, the product the fd budget is sized from.
//! The product holds because a tunnel cannot outlive its connection: the
//! connection's task owns every request task and aborts what is left when it
//! returns (`conn::handle`), which drops the target socket.
//!
//! Such a tunnel is still watched (D87): it ends the moment the client says it
//! wants no more of it, however quiet the target stays. Only a client that is
//! still waiting for an answer keeps one alive.
//!
//! # One write per read
//!
//! The client -> target pump writes with `writev`. A tunnel's reader takes up to
//! `h3api::READ_AHEAD_CHUNKS` chunks from quinn per read, and the pump gathers
//! the awaited piece and every piece already decodable from that read into one
//! vectored write (`gather`, `write_batch`). The order of bytes, and of the
//! client's FIN, a reset or a protocol violation relative to them, is kept:
//! anything that ends the direction is reported by the next `Reader::recv_data`,
//! which runs only after the gathered write has completed.

use std::io::{self, IoSlice};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::watch;
use tracing::{debug, info};

use crate::h3api::{self, Fields, Reader, Status, Stream, StreamError, Writer};
use crate::tunnel;
use crate::tunnel::Context;

/// Smallest window a read is ever offered on the target → client relay,
/// counting the frame header room in front of it.
///
/// The threshold half of the pair below: a block is kept in use until fewer
/// than this many bytes are left in it, so every read starts with at least
/// 16 KiB of block. The first [`h3api::DATA_HEADER_ROOM`] bytes of that are
/// left for [`Writer::send_data_in_place`] to write the DATA frame header into,
/// so `read_buf` itself is offered at least 16379 bytes. It is also the size of
/// the *first* allocation a tunnel makes, so a tunnel that never carries a byte
/// costs 16 KiB rather than a whole block.
///
/// The room is counted inside the window rather than added to it so that both
/// allocation sizes stay exact powers of two. A first allocation of 16 KiB plus
/// 5 bytes would fall into the next size class of an allocator such as
/// mimalloc, which is 20 KiB, for every tunnel.
pub const RELAY_BUF_SIZE: usize = 16 * 1024;

/// The block reads are cut from once the initial 16 KiB is used up.
///
/// # Why a block rather than a buffer
///
/// `BytesMut::split` hands the filled bytes on without copying them, which
/// keeps the relay allocation-light. But the piece handed on and the piece kept
/// share one heap block, and quinn holds its piece until the segment carrying it
/// has been acknowledged. So the memory a tunnel occupies is *blocks* × block
/// size, while the only thing bounding it, quinn's `send_window` of 10 MB per
/// connection, counts bytes. A fresh [`RELAY_BUF_SIZE`] block per read would
/// make every read, however small, pin 16 KiB: 16384 bytes pinned per read of
/// n bytes, 11.7x for a 1400-byte read.
///
/// # The arithmetic
///
/// A block is abandoned only once its remaining capacity falls below
/// [`RELAY_BUF_SIZE`], so at least `RELAY_BLOCK_SIZE - RELAY_BUF_SIZE` = 48 KiB
/// of it has been used by then. Each read uses [`h3api::DATA_HEADER_ROOM`]
/// bytes of room plus its payload, and what is handed to quinn is one DATA
/// frame cut from those bytes. The h3 layer writes the header at the end of
/// the room in its minimal length encoding, so a payload too small to need the
/// longest header leaves up to 3 bytes of the room unused in the block
/// (`h3::frame::seal_data`). quinn's window counts the frames, so the
/// worst-case amplification of block bytes over counted bytes depends on the
/// payload of each read:
///
/// | payload per read | room left unused | worst case |
/// |---|---|---|
/// | 16384 bytes or more | 0 | 64 / 48 = 1.33x |
/// | 64 to 16383 bytes | 2 | 1.37x, from 67 counted per 69 used at 64 bytes |
/// | 1 to 63 bytes | 3 | 2.67x, from 3 counted per 6 used at 1 byte |
///
/// All three are bounded. A frame header in a `Bytes` of its own, cut from a
/// separate scratch block, would cost more per small frame than the unused room
/// does.
///
/// # What it costs at rest
///
/// The trade is paid in resting size: a tunnel that has relayed a single byte
/// holds one whole block across every wait from then on, so an idle tunnel
/// costs 64 KiB rather than the 16 KiB it started with. Saturated at the
/// default limits (`max_connections` x `max_targets_per_conn`) that is 4 GiB.
/// The amplification is what produces the memory peaks worth
/// avoiding, and 1.33x beats 2x there; `docs/configuration.md` says the same to
/// operators.
pub const RELAY_BLOCK_SIZE: usize = 64 * 1024;

/// Why the tunnel is being torn down, carried as [`State::TornDown`].
///
/// A bare "stop now" flag is not enough, because neither pump can tell from a
/// flag alone how to close its own half, and simply returning gets it wrong in
/// one direction each time. `quinn::SendStream::drop` finishes the stream, so a
/// writer dropped on a target error puts a clean FIN on the wire and a truncated
/// response reads to the client as a complete one; `quinn::RecvStream::drop`
/// stops the peer with code 0, so a reader dropped on the same target error
/// contradicts the `H3_CONNECT_ERROR` the other half just sent.
///
/// With the reason attached, a target error reaches the client as
/// `H3_CONNECT_ERROR` whichever pump noticed it (RFC 9114 §4.4), and a client
/// abort cancels the direction the client left alone. §4.4 asks for that
/// second one explicitly: "If the stream is reset or reading is aborted
/// by the client, a proxy SHOULD perform the same operation on the other
/// direction in order to ensure that both directions of the stream are
/// cancelled." Leaving that direction alone would let a client that reset only
/// its sending side read a truncated response as a complete one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Teardown {
    /// The client reset the request stream or stopped reading it.
    ClientAbort,
    /// The connection to the target failed, in either direction.
    TargetError,
}

impl Teardown {
    /// The HTTP/3 error code this ending puts on the direction that did not see
    /// it (RFC 9114 §4.4).
    ///
    /// One table rather than one per pump: §4.4 gives both directions the same
    /// answer, so the two pumps differing about it could only ever be a defect.
    fn code(self) -> h3api::Code {
        match self {
            // A target error is what the pump that saw it already put on the
            // response direction.
            Self::TargetError => h3api::Code::H3_CONNECT_ERROR,
            // The other direction of a client abort is cancelled, as §4.4 asks
            // (quoted on `Teardown`), and §8.1 gives this code for "the request
            // or its response (including pushed response) is cancelled".
            Self::ClientAbort => h3api::Code::H3_REQUEST_CANCELLED,
        }
    }
}

/// Where a TCP tunnel stands, on the one `watch` channel both pumps share.
///
/// The sender lives in [`relay`] and outlives both pumps, so a value stays
/// readable after the pump that wrote it has returned: the client pump returns
/// right after its FIN, and the other pump's bound still has to see it.
///
/// | from | to | written by |
/// |---|---|---|
/// | `Running` | `ClientFinished` | the client → target pump, on the client's FIN |
/// | `Running` | `TargetEof` | the target → client pump, on the target's EOF |
/// | `Running` | `TornDown(reason)` | either pump, on an abnormal ending |
/// | `ClientFinished` or `TargetEof` | the other clean ending, or `TornDown(reason)` | the surviving pump, as it returns |
///
/// Each pump writes at most once, and returns right after it writes without
/// reading the channel again. So the second write, if there is one, comes from
/// the surviving pump as it leaves, and nobody reads the value it replaces or
/// the value it writes. That is also why a plain overwrite is enough and no
/// write checks what it replaces: a teardown is never replaced while a pump
/// can still read it, so it is sticky for every reader there is. For the same
/// reason the two clean endings never have to be held at once.
///
/// The clean endings are deliberately *not* [`Teardown`] variants. A clean FIN
/// is not an abnormal end and must not reach the other pump as one: a teardown
/// says which party failed, and a "the client finished" among the teardowns
/// would have every exit arm asking whether this teardown is really a
/// teardown. [`torn_down`] resolves only on `TornDown`, and only the two
/// [`stalled`] arms look at a clean ending.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Both directions are relaying.
    Running,
    /// The client finished its sending side (FIN): the ending of the client →
    /// target direction that raises no teardown.
    ClientFinished,
    /// The target reached EOF: the ending of the target → client direction
    /// that raises no teardown.
    TargetEof,
    /// The tunnel is being torn down, for this reason.
    TornDown(Teardown),
}

/// Resolves once the `other` clean ending is on the channel and a whole
/// `budget` has then passed without this direction's write completing.
///
/// A write that is progressing but not finishing is cut like any other: the
/// budget is per write and starts when the write does, so what it measures is
/// how long that one write has been outstanding, not how long the peer has been
/// silent.
///
/// Cancel-safe because the caller builds a fresh one of these per write, so the
/// sleep it ends with is the budget for *that* write. Awaiting the state before
/// the sleep also catches a FIN that lands while a write is already parked: the
/// arm is set up at the write's first poll, whether or not the other direction
/// has ended by then.
///
/// If the other pump ended some other way, the state is `TornDown`, and this
/// stays pending for good: the other pump wrote its one value and returned, and
/// this pump is still running, so nothing writes again while this waits. The
/// teardown arm acts on that state, not this one.
///
/// Written as the same check-then-`changed` loop as [`torn_down`], for the
/// reason given there.
async fn stalled(rx: &mut watch::Receiver<State>, other: State, budget: Duration) {
    while *rx.borrow_and_update() != other {
        if rx.changed().await.is_err() {
            // The sender outlives both pumps, so this cannot actually fail.
            // A closed channel is no clean ending, so arm nothing.
            return std::future::pending().await;
        }
    }

    tokio::time::sleep(budget).await;
}

/// Establishes a TCP tunnel to `authority` and relays until both directions end.
pub(crate) async fn run(authority: &str, mut stream: Stream, ctx: &Context) {
    let Some(tcp) = establish(authority, &mut stream, ctx).await else {
        return;
    };
    relay(authority, stream, tcp, ctx).await;
}

/// Parses and admits the target, connects to it and answers the 200, or
/// answers the refusal and returns `None`.
///
/// A step of its own so that what the setup holds (the host, the address
/// lists, the other family's lookup) is dropped before the relay starts.
async fn establish(authority: &str, stream: &mut Stream, ctx: &Context) -> Option<TcpStream> {
    let stream_id = stream.id();
    // The start of what the established line reports as `setup_ms`.
    let started = tokio::time::Instant::now();

    let (host, port) = match split_authority(authority) {
        Ok(target) => target,
        Err(reason) => {
            debug!(stream_id, authority, reason, "malformed CONNECT authority");
            tunnel::refuse(stream, Status::BAD_REQUEST).await;
            return None;
        }
    };

    // Port policy, resolution and destination policy, in that order and with
    // every refusal already answered by the time this returns; see
    // [`tunnel::admit_target`]. An accepted TCP tunnel carries no response
    // fields of its own, so the 200-then-close path is handed an empty list.
    let admitted = tunnel::admit_target(&host, port, ctx, stream, Fields::new).await?;
    let tunnel::Admitted {
        addresses: first,
        mut later,
        resolve,
        ..
    } = admitted;
    let later = later.as_mut().map(|other| {
        tunnel::later_addresses(other, &ctx.resolver, |addresses| {
            tunnel::usable_addresses(ctx, stream_id, &host, port, addresses)
        })
    });

    // Bounded because the slot and the descriptor are held for the walk, and
    // a target that drops SYNs would hold them for the kernel's two minutes of
    // retries. A client reset mid-connect is not noticed; the bound makes that
    // acceptable. An attempt started beside another holds a slot of this
    // connection's quota for its descriptor, and gives it back when it is no
    // longer in flight (D128).
    let (walk, walked) = tunnel::timed(tunnel::first_reachable_then(
        first,
        later,
        ctx.connect_timeout,
        TcpStream::connect,
        || ctx.quota.acquire(),
        CONNECT_FAILED,
    ))
    .await;
    // A wait for the other family's lookup with no attempt in flight is lookup
    // time, so it moves from `connect_ms` to `resolve_ms`.
    let resolve = resolve + walk.waited;
    let connect = walked.saturating_sub(walk.waited);
    let allowed = walk.addresses;
    let attempts = walk.attempts;
    let tcp = match walk.result {
        Ok(tcp) => tcp,
        Err(failure) => {
            // RFC 9114 §4.4: a proxy that cannot establish the connection
            // answers with a non-2xx status rather than resetting the stream.
            // Which non-2xx follows from the RFC 9209 type, so a timeout is a
            // 504 and an unreachable target a 503 rather than all of them 502,
            // and the answer names the address that failed.
            ctx.failed_setups.connect(resolve + connect);
            debug!(
                remote = %ctx.remote,
                stream_id,
                authority,
                allowed = %crate::logfmt::addresses(&allowed),
                error = %failure.error,
                "failed to connect to target"
            );
            tunnel::refuse_unreachable(stream, &failure).await;
            return None;
        }
    };

    // A proxy should not add Nagle delay on top of whatever the endpoints do.
    if let Err(error) = tcp.set_nodelay(true) {
        debug!(stream_id, %error, "failed to set TCP_NODELAY on the target socket");
    }

    let target = tcp.peer_addr().ok();

    // Bounded as every refusal is, for the reason [`tunnel::respond`] gives:
    // the pumps do not exist until this write returns.
    let sent = tunnel::respond(
        stream,
        Status::OK,
        Fields::new(),
        "failed to send 200 for CONNECT",
        "gave up on a 200 for CONNECT the peer would not take",
    )
    .await;

    // A 200 that did not land, by failure or by lapse, leaves a target
    // connection that will carry nothing: reset it (RFC 9114 §4.4, quoted at
    // [`abort_target`]).
    if !sent {
        abort_target(&tcp);
        return None;
    }

    // The three times are what the client waited for on this side, beyond its
    // own round trip. `resolve_ms` is the wait for a lookup slot plus the
    // lookup, zero for an IP literal, and any later wait for the other
    // family's lookup. `connect_ms` is the walk over the target's addresses
    // up to the one that accepted, failed attempts included, less that later
    // wait. `attempts` is how many of the target's addresses the walk started,
    // the one that accepted included. A value above one says that an earlier
    // address failed, or had not answered within
    // `tunnel::CONNECT_ATTEMPT_DELAY` of its start (D128). `setup_ms` runs from
    // the start of this function to the 200 having been written, so it holds
    // both times; the rest is the write of the 200.
    info!(
        log_id = "rr3u3t70",
        remote = %ctx.remote,
        stream_id,
        authority,
        target = %crate::logfmt::or_dash(target),
        resolve_ms = resolve.as_millis(),
        connect_ms = connect.as_millis(),
        attempts,
        setup_ms = started.elapsed().as_millis(),
        "tcp tunnel established"
    );
    Some(tcp)
}

/// Relays between the request stream and `tcp` until both directions end.
async fn relay(authority: &str, stream: Stream, tcp: TcpStream, ctx: &Context) {
    let stream_id = stream.id();
    let (writer, reader) = stream.split();
    let (tcp_read, tcp_write) = tcp.into_split();

    // Sticky so a teardown or a clean ending cannot be missed by a pump that is
    // not yet waiting. The sender lives here, outliving both pumps.
    let state = watch::Sender::new(State::Running);

    // Declared after the channel, so it is dropped before it and can still
    // read the channel's last value.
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
            &record.to_client
        ),
    );

    // The drop of `record` writes the close line.
    record.joined = true;
}

/// What one TCP tunnel carried, and the `tcp tunnel closed` line that reports
/// it (D127).
///
/// The line is written when this is dropped, not after the two pumps return.
/// `crate::conn` aborts a connection's request tasks when the connection ends,
/// and the end of the shutdown grace drops them. A tunnel that is still open
/// then never reaches the statement after `tokio::join!` in [`relay`]. Those
/// are the long tunnels, which the record is mainly for. A drop runs on both
/// endings, as it does for [`UploadHalf`].
///
/// The two counters are atomics because each pump holds a shared reference to
/// its own counter while this value also holds both, and a `Cell` would make
/// the task `!Send`. Each counter has one writer, and nothing reads it until
/// the drop, so `Relaxed` is enough.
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
    /// Payload bytes of target data the request stream accepted, without the
    /// DATA frame headers.
    to_client: AtomicU64,
    /// Whether both pumps returned. `false` at the drop means the task was
    /// ended from outside.
    joined: bool,
}

impl Record<'_> {
    /// The `ended` token of the close line.
    ///
    /// A task ended from outside is `cut`, whatever the channel holds. Once
    /// both pumps have returned, the channel holds a teardown or a clean
    /// ending: each pump writes it as it returns (see [`State`]), so `Running`
    /// is not seen there. It would be reported as `cut`, the token that says
    /// nothing about either peer.
    fn ended(&self) -> &'static str {
        if !self.joined {
            return "cut";
        }
        match *self.state.borrow() {
            State::ClientFinished | State::TargetEof => "finished",
            State::TornDown(Teardown::TargetError) => "target_error",
            State::TornDown(Teardown::ClientAbort) => "client_abort",
            State::Running => "cut",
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

/// The debug line for one address that failed to accept, or that was still in
/// flight when the connect budget ended. Other addresses may be in flight
/// beside it, or start after it (D128).
const CONNECT_FAILED: &str = "target address unreachable";

/// Pumps client → target, adding to `carried` what each completed write took.
async fn client_to_target(
    mut reader: Reader,
    tcp_write: OwnedWriteHalf,
    state: &watch::Sender<State>,
    budget: Duration,
    carried: &AtomicU64,
) {
    // Every ending below but the client's FIN resets the target, through this
    // wrapper's drop (see [`UploadHalf`]).
    let mut tcp_write = UploadHalf(Some(tcp_write));

    // Two receivers of the one channel, because the teardown arm and the
    // half-close arm of one `select!` each need their own to wait on.
    let mut teardown_rx = state.subscribe();
    let mut half_close_rx = state.subscribe();

    // The pieces of one write, kept across iterations so its allocation is
    // made once per tunnel: at most `WRITE_BATCH_PIECES` handles.
    let mut batch: Vec<Bytes> = Vec::new();

    // Two places can notice a teardown: the wait for the client's next chunk
    // and the write of the ones already in hand. Both end this direction
    // identically, so the reason is carried out of the loop and acted on once
    // below.
    let reason = loop {
        let chunk = tokio::select! {
            biased;
            reason = torn_down(&mut teardown_rx) => break reason,
            chunk = reader.recv_data() => chunk,
        };

        match chunk {
            Ok(Some(data)) => {
                // The awaited piece, then whatever the same read from quinn
                // already took and the decoder can hand out without waiting
                // (`Reader::try_recv_data`), so that one `writev` carries what
                // one read took. Nothing here waits or reports an ending: the
                // client's FIN, a reset and a protocol violation found while
                // gathering all come from the next `recv_data` above, after
                // this write has finished.
                gather(data, &mut reader, &mut batch);

                // The write is under the same signal as the read, because it is
                // the half that can park indefinitely. A target that has
                // stopped reading fills every buffer between here and it, and a
                // teardown raised by the other pump would otherwise wait for
                // that write to finish before the socket could be closed, which
                // RFC 9114 §4.4 requires ([`abort_target`]) for as long as a
                // target chooses to stall. `target_to_client` points here for
                // this argument.
                //
                // Abandoning `write_batch` part-way is acceptable here and only
                // here. Every path that raises a teardown ends with the target
                // socket reset, so the target never sees a truncated batch
                // followed by more of the tunnel: it sees the end of the
                // connection. Every path out of this arm but a completed write
                // returns, and drops `batch`.
                //
                // The client's own RESET_STREAM is the third thing that can
                // end the wait, and it needs a branch of its own: the read
                // that would have met it as an error is not running while this
                // write is, and a target that has stopped reading never ends
                // the write. Without it the close §4.4 requires for a client
                // reset would wait for the life of the QUIC connection, holding
                // what the module doc's "What bounds the waits" lists.
                //
                // That branch goes *last*. `biased` polls in order and stops at
                // the first arm that is ready, so a write that completes on its
                // first poll (the ordinary case, a target keeping up) never
                // polls the watcher at all. It then never arms the timer
                // `Reader::reset_by_peer` falls back on while the client's next
                // chunks are already buffered in quinn. The watcher costs
                // something only once the write is parked, which is the only
                // state it is there for. Every watcher arm in both pumps goes
                // last for this reason.
                let written = tokio::select! {
                    biased;
                    reason = torn_down(&mut teardown_rx) => break reason,
                    written = write_batch(tcp_write.half(), &mut batch, carried) => written,
                    error = reader.reset_by_peer() => {
                        client_aborted(&error, state);
                        return;
                    }
                    // The half-close bound of the module doc, for a target that
                    // stops reading after its own EOF. Last for the reason
                    // above.
                    () = stalled(&mut half_close_rx, State::TargetEof, budget) => {
                        debug!(
                            timeout_secs = budget.as_secs(),
                            "target stopped reading after its own EOF, cutting the tunnel"
                        );
                        // The target is the party at fault, which is what the
                        // write-error arm below reports too.
                        reader.stop_receiving(h3api::Code::H3_CONNECT_ERROR);
                        state.send_replace(State::TornDown(Teardown::TargetError));
                        return;
                    }
                };

                if let Err(error) = written {
                    // The target is gone (RST, EPIPE): the tunnel is broken.
                    debug!(%error, "write to target failed");
                    reader.stop_receiving(h3api::Code::H3_CONNECT_ERROR);
                    state.send_replace(State::TornDown(Teardown::TargetError));
                    return;
                }
            }
            // The client finished its sending side. Propagate it as a TCP FIN
            // and leave the other direction running, so anything the target
            // still has to say reaches the client.
            Ok(None) => {
                // Recorded before the shutdown, because from this moment the
                // other direction's own bound is the only thing left to notice
                // a client that stops reading what it asked for.
                state.send_replace(State::ClientFinished);
                tcp_write.finish().await;
                return;
            }
            Err(error) => {
                client_aborted(&error, state);
                return;
            }
        }
    };

    // The other direction ended the tunnel abnormally. The reason is put on
    // this half too. Leaving it to the `Reader` drop would stop the client with
    // code 0, and the two halves would carry different verdicts on one event.
    // On a half the client has already closed this is a no-op.
    reader.stop_receiving(reason.code());
}

/// The target's write half for as long as the upload pump runs.
///
/// Dropping it resets the target, and [`Self::finish`], the client's FIN, is
/// the one way to let it go without a reset. So every other ending of the pump
/// closes the target abortively, as RFC 9114 §4.4 asks (quoted at
/// [`abort_target`]): a client abort, a failed write to the target, a teardown
/// raised by the other pump, the half-close bound, and a task ended from
/// outside.
///
/// The last of those is why the reset is in a drop rather than at each ending.
/// `crate::conn` aborts a connection's request tasks when the connection ends,
/// and the end of the shutdown grace drops them. Either can land while the
/// client's upload is in progress. A plain drop of the half would shut the
/// write side down, which puts a FIN on the wire, and the target would read a
/// cut-off upload as a complete one.
///
/// The drop arms the reset and forgets the half, so that no FIN goes out ahead
/// of it, and the socket closes abortively when the read half goes with the
/// same task.
struct UploadHalf(Option<OwnedWriteHalf>);

impl UploadHalf {
    /// The half, to write through.
    fn half(&mut self) -> &mut OwnedWriteHalf {
        self.0
            .as_mut()
            .expect("the half is taken out only by `finish`, which consumes the wrapper")
    }

    /// The one clean ending: the client's FIN becomes the target's.
    ///
    /// The half is taken out before the shutdown, because the upload is complete
    /// from here: a tunnel ended during or after the shutdown has cut nothing
    /// short.
    async fn finish(mut self) {
        let mut half = self
            .0
            .take()
            .expect("the half is taken out only here, and this consumes the wrapper");
        if let Err(error) = half.shutdown().await {
            debug!(%error, "failed to shut down the target write side");
        }
    }
}

impl Drop for UploadHalf {
    fn drop(&mut self) {
        if let Some(half) = self.0.take() {
            abort_target(half.as_ref());
            half.forget();
        }
    }
}

/// Most pieces of the client's body one write to the target carries.
///
/// Twice [`h3api::READ_AHEAD_CHUNKS`], because one chunk from quinn can hold
/// the end of one DATA frame and the start of the next, and the decoder hands
/// those out as two pieces. Far under `IOV_MAX` (1024 on Linux and macOS), so
/// one call is one `writev`. The handles cost 32 bytes each, 2 KiB per tunnel
/// once it has carried an upload.
const WRITE_BATCH_PIECES: usize = 2 * h3api::READ_AHEAD_CHUNKS;

/// Bytes past which [`gather`] adds no further piece to a write.
///
/// The pieces are in memory already, in the read-ahead, so this is not a memory
/// bound. It bounds one write instead, and with it the half-close bound's
/// floor: once the target has sent its EOF, a write that does not complete
/// within one `stall_budget` cuts the tunnel, so the most one write may carry
/// is the least a target must take per budget. This is the size of the largest
/// read the opposite direction makes, which keeps that floor the same in both
/// directions. One piece can still exceed it on its own; a write always carries
/// at least the piece it was started for.
const WRITE_BATCH_BYTES: usize = RELAY_BLOCK_SIZE;

/// Fills `batch` with `first` and whatever more of the client's body `reader`
/// can hand out without waiting, up to [`WRITE_BATCH_PIECES`] and
/// [`WRITE_BATCH_BYTES`].
///
/// What is not taken stays in the reader, in order, for the next
/// `Reader::recv_data`.
fn gather(first: Bytes, reader: &mut Reader, batch: &mut Vec<Bytes>) {
    debug_assert!(batch.is_empty(), "the previous write left pieces behind");
    let mut bytes = first.len();
    batch.push(first);

    while batch.len() < WRITE_BATCH_PIECES && bytes < WRITE_BATCH_BYTES {
        let Some(piece) = reader.try_recv_data() else {
            break;
        };
        bytes += piece.len();
        batch.push(piece);
    }
}

/// Writes every byte of `batch` to the target, in order, and leaves it empty.
///
/// `write_vectored` may take any prefix of what it is offered, and
/// `IoSlice::advance_slices` drops what it took before the rest is offered
/// again. A TCP write half reports `is_write_vectored`, so each call is one
/// `writev`. On a writer that did not, tokio would write the first piece per
/// call, and the loop would still write every byte in order, one `write` per
/// piece. [`gather`] never makes a batch of more than [`WRITE_BATCH_PIECES`]
/// pieces.
///
/// Each call that completes adds what it took to `sent`, so a write abandoned
/// part-way has counted the bytes the kernel accepted and no others.
///
/// Not cancel-safe: abandoned part-way, some of `batch` has been written and
/// all of it is still there. `client_to_target` says why the places that
/// abandon it may, and each of them drops `batch`.
async fn write_batch(
    tcp: &mut OwnedWriteHalf,
    batch: &mut Vec<Bytes>,
    sent: &AtomicU64,
) -> io::Result<()> {
    #[cfg(test)]
    tests::faults::write()?;
    debug_assert!(
        batch.len() <= WRITE_BATCH_PIECES,
        "gather made a longer batch"
    );
    let mut storage = [IoSlice::new(&[]); WRITE_BATCH_PIECES];
    for (slice, piece) in storage.iter_mut().zip(batch.iter()) {
        *slice = IoSlice::new(piece);
    }
    let mut slices = &mut storage[..batch.len()];

    while !slices.is_empty() {
        let written = tcp.write_vectored(slices).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        sent.fetch_add(
            u64::try_from(written).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        IoSlice::advance_slices(&mut slices, written);
    }
    batch.clear();
    Ok(())
}

/// Ends the client → target direction after the client abandoned the stream.
///
/// Shared by the two places that can notice it, because RFC 9114 §4.4 gives
/// both the same answer: the read that fails with a reset, and the write that
/// was parked when the RESET_STREAM landed. The two differ only in where the
/// news came from.
fn client_aborted(error: &StreamError, state: &watch::Sender<State>) {
    match h3api::peer_reset_code(error) {
        Some(code) => debug!(code, "client reset the tunnel"),
        None => debug!(%error, "reading from the client failed"),
    }
    // The request stream is unusable: close the TCP connection by stopping the
    // other pump, which drops the read half. The pump's return drops the
    // [`UploadHalf`], so that close is a reset (RFC 9114 §4.4).
    state.send_replace(State::TornDown(Teardown::ClientAbort));
}

/// Pumps target → client, adding to `carried` the payload of each frame the
/// request stream accepted.
async fn target_to_client(
    mut writer: Writer,
    mut tcp_read: OwnedReadHalf,
    state: &watch::Sender<State>,
    budget: Duration,
    carried: &AtomicU64,
) {
    // Two receivers, for the reason `client_to_target` gives.
    let mut teardown_rx = state.subscribe();
    let mut half_close_rx = state.subscribe();
    let mut buf = BytesMut::with_capacity(RELAY_BUF_SIZE);

    // Built once and kept: [`Writer::stopped`] says why that is sound, and
    // what quinn keeps per stream for it until the connection closes.
    let stopped = writer.stopped();
    tokio::pin!(stopped);

    // The wait for the target's next read and the write of the bytes already
    // in hand end this direction identically on a teardown, so the reason is
    // carried out of the loop and acted on once below, as in
    // `client_to_target`.
    let reason = loop {
        ensure_window(&mut buf);
        // Room for the DATA frame header, so that the read lands behind it and
        // the frame can be sent as one piece of this block.
        buf.resize(h3api::DATA_HEADER_ROOM, 0);

        let read = tokio::select! {
            biased;
            reason = torn_down(&mut teardown_rx) => break reason,
            read = tcp_read.read_buf(&mut buf) => read,
            // The third place a client abort can arrive, and the one the write
            // arm below cannot cover: this read, once the client's own FIN has
            // ended the other pump and the target has said nothing yet. The
            // module doc's "What bounds the waits" gives the case (D87).
            //
            // Last in the order for the reason given in `client_to_target`: a
            // read that is ready on its first poll never reaches this arm.
            error = &mut stopped => {
                match h3api::peer_reset_code(&error) {
                    Some(code) => debug!(code, "client stopped reading the tunnel"),
                    None => debug!(%error, "the response direction ended under the tunnel"),
                }
                // The same close the other client-abort paths arm.
                // `abort_target` records what the two stacks make of it on a
                // socket already in FIN_WAIT_2.
                abort_target(tcp_read.as_ref());
                state.send_replace(State::TornDown(Teardown::ClientAbort));
                return;
            }
        };

        #[cfg(test)]
        let read = tests::faults::read(read);

        match read {
            // Target EOF: finish our sending side only. The client may still
            // have data for the target. The header room is dropped with the
            // buffer: a read of nothing never becomes a frame, and an empty
            // DATA frame is never sent.
            Ok(0) => {
                // As in the opposite pump: recorded first, because this is the
                // moment the client -> target direction is left with no
                // watchdog but its own bound.
                state.send_replace(State::TargetEof);
                if let Err(error) = writer.finish() {
                    debug!(%error, "failed to finish the response stream");
                }
                return;
            }
            Ok(_) => {
                // `split` hands the room and the filled bytes over without
                // copying them, and the writer turns them into one frame.
                let block = buf.split();
                // The payload, which is what `carried` counts: the block less
                // the room the frame header goes into.
                let payload = block.len() - h3api::DATA_HEADER_ROOM;

                // The write is under the same signal as the read, for the
                // reason given in `client_to_target`. Here it is a client that
                // has stopped reading: it grants no more flow-control credit,
                // so this write parks until the connection ends, and a teardown
                // raised by the other pump would wait behind it.
                //
                // `send_data_in_place` is not cancel-safe: an abandoned write
                // can leave a truncated DATA frame, so every arm that abandons
                // it resets the writer before anything else is written.
                let sent = tokio::select! {
                    biased;
                    reason = torn_down(&mut teardown_rx) => break reason,
                    sent = writer.send_data_in_place(block) => sent,
                    // The half-close bound of the module doc, for a client that
                    // stops reading after its own FIN. Last in the order for
                    // the reason given in `client_to_target`.
                    () = stalled(&mut half_close_rx, State::ClientFinished, budget) => {
                        debug!(
                            timeout_secs = budget.as_secs(),
                            "client stopped reading after its own FIN, cutting the tunnel"
                        );
                        // Reset, because the abandoned write may have left a
                        // truncated DATA frame.
                        writer.reset(h3api::Code::H3_REQUEST_CANCELLED);
                        abort_target(tcp_read.as_ref());
                        // Nobody reads this: the other pump returned when the
                        // client finished. It is written so that every exit
                        // from this loop records why it left.
                        state.send_replace(State::TornDown(Teardown::ClientAbort));
                        return;
                    }
                };

                if let Err(error) = sent {
                    match h3api::peer_reset_code(&error) {
                        Some(code) => debug!(code, "client reset the tunnel"),
                        None => debug!(%error, "sending to the client failed"),
                    }
                    // A client abort: the target connection is closed with a
                    // reset. The other pump does the dropping; this only
                    // decides how the socket closes.
                    abort_target(tcp_read.as_ref());
                    state.send_replace(State::TornDown(Teardown::ClientAbort));
                    return;
                }
                carried.fetch_add(
                    u64::try_from(payload).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );
            }
            Err(error) => {
                // The target reset the connection. RFC 9114 §4.4 maps this onto
                // a stream reset with H3_CONNECT_ERROR.
                debug!(%error, "read from target failed");
                writer.reset(h3api::Code::H3_CONNECT_ERROR);
                state.send_replace(State::TornDown(Teardown::TargetError));
                return;
            }
        }
    };

    // Returning without a reset would drop the `Writer`, and a dropped
    // `quinn::SendStream` finishes rather than resets.
    writer.reset(reason.code());
}

/// Offers `buf` a full-sized window to read into, allocating a block at a time.
///
/// Without this, `read_buf` reserves only 64 bytes at a time once the initial
/// capacity is used up.
///
/// Reserved a block at a time rather than a window at a time: after the `split`
/// that hands filled bytes on, what is left of the block is shared with the
/// `Bytes` quinn is holding, so a `reserve` that cannot be satisfied from it
/// allocates a whole new one. Asking only when fewer than a window remains
/// lets consecutive reads come out of the same block. See [`RELAY_BLOCK_SIZE`]
/// for the arithmetic, and the tests below for the two halves of it that are
/// pinned: every read, with its header room, is offered
/// [`RELAY_BUF_SIZE`], and a block carries at least
/// `RELAY_BLOCK_SIZE - RELAY_BUF_SIZE` before it is replaced.
///
/// Called while `buf` is empty, before the header room is written into it. A
/// `reserve` made with bytes already in `buf` asks for more than one block:
/// a block quinn has released would then be doubled rather than reused, and a
/// fresh one would be allocated a few bytes over 64 KiB.
fn ensure_window(buf: &mut BytesMut) {
    debug_assert!(buf.is_empty(), "the window is reserved before the room");
    if buf.capacity() < RELAY_BUF_SIZE {
        buf.reserve(RELAY_BLOCK_SIZE);
    }
}

/// Arms an abortive close on the target connection (RFC 9114 §4.4).
///
/// The one copy of §4.4's rule in this file: "Correspondingly, if a proxy
/// detects an error with the stream or the QUIC connection, it MUST close the
/// TCP connection. If the proxy detects that the client has reset the stream
/// or aborted reading from the stream, it MUST close the TCP connection.
/// [...] In all these cases, if the underlying TCP implementation permits it,
/// the proxy SHOULD send a TCP segment with the RST bit set." `SO_LINGER` at
/// zero is how the reset is asked for: the next close of the socket aborts instead of
/// draining, so the target learns the tunnel was cut rather than politely
/// finished, and stops holding a half-open connection until its own timeout.
///
/// Setting the option has no effect until the socket is closed, so arming it on
/// the way out cannot disturb anything still in flight.
///
/// Armed by `UploadHalf`'s drop for every ending of the upload pump but the
/// client's FIN (D45), by the three client-abort arms of `target_to_client`,
/// and by `establish` for a 200 that did not land. The two clean endings never
/// arm it.
///
/// On the FIN-then-stalled-client path the kernel decides whether the reset is
/// sent. The clean FIN went to the target when the client half-closed, so the
/// socket is in FIN_WAIT_2 when the tunnel is cut, and the armed reset can only
/// follow a FIN the target already has. macOS sends that trailing RST. Linux's
/// `tcp_need_reset()` does not include FIN_WAIT_2, so the close there is silent
/// and the target learns nothing beyond the FIN: a SHOULD unmet, as below. The
/// mirror path never sent a FIN, sits in ESTABLISHED or CLOSE_WAIT, and resets
/// on every stack.
///
/// `set_zero_linger` is `SO_LINGER` with a zero timeout. A close under it never
/// waits for the send buffer to drain, so it cannot block the thread.
fn abort_target(tcp: &TcpStream) {
    if let Err(error) = tcp.set_zero_linger() {
        // The connection still closes, just with a FIN: a SHOULD unmet, not a
        // tunnel broken.
        debug!(%error, "failed to arm a TCP reset on the target socket");
    }
}

/// Resolves once either direction has asked for the tunnel to be torn down,
/// with the reason it gave. A clean ending on the channel does not resolve it.
///
/// A loop that checks the value before it awaits `changed`, rather than
/// `Receiver::wait_for`: tokio counts `wait_for` against the task's
/// cooperative budget from its first check, so with the budget spent a fresh
/// arm would miss a teardown that is already set, and a later arm of the
/// `biased` select would win in its place. `borrow_and_update` is not counted.
async fn torn_down(teardown_rx: &mut watch::Receiver<State>) -> Teardown {
    loop {
        if let State::TornDown(reason) = *teardown_rx.borrow_and_update() {
            return reason;
        }
        // The sender outlives both pumps, so this cannot actually fail; treat a
        // closed channel as a teardown anyway. Reported as a client abort,
        // which is the reason that blames nothing: no pump saw the target fail,
        // so the waking half is cancelled rather than told there was an error
        // upstream.
        if teardown_rx.changed().await.is_err() {
            return Teardown::ClientAbort;
        }
    }
}

/// Splits a CONNECT `:authority` into host and port.
///
/// RFC 9114 §4.4 requires authority-form (`host:port`), with IPv6 literals in
/// brackets as per RFC 3986.
///
/// Public for the reason [`super::udp::parse_target`] is: the two are the same
/// decision reached along the two routes a client can name a target by, what
/// comes out of either is what gets dialled, and reaching one through a live
/// tunnel costs a QUIC connection per input. `fuzz/fuzz_targets/authority.rs`
/// holds both to the same invariants.
///
/// The host is judged by `tunnel::parse_host`, which the template route
/// calls too, so the two give one host one answer. What is left here is the
/// authority's own syntax: no userinfo, and a port after the last colon unless
/// the host is an IP literal, whose brackets keep its colons apart from the
/// port's.
pub fn split_authority(authority: &str) -> Result<(String, u16), &'static str> {
    if authority.contains('@') {
        return Err("userinfo is not allowed in a CONNECT authority");
    }

    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']').ok_or("unterminated IPv6 literal")?;
        let port = authority[end + 1..]
            .strip_prefix(':')
            .ok_or("missing port after IPv6 literal")?;
        (&authority[..=end], port)
    } else {
        let (host, port) = authority.rsplit_once(':').ok_or("missing port")?;
        if host.contains(':') {
            // Ambiguous with host:port; brackets are mandatory.
            return Err("unbracketed IPv6 literal");
        }
        (host, port)
    };

    let host = tunnel::parse_host(host)?;
    // RFC 3986 §3.2.3's `port = *DIGIT`: see [`tunnel::parse_port`].
    let port = tunnel::parse_port(port)?;

    Ok((host.to_owned(), port))
}

#[cfg(test)]
mod tests {
    use super::{
        CONNECT_FAILED, RELAY_BLOCK_SIZE, RELAY_BUF_SIZE, State, Teardown, WRITE_BATCH_PIECES,
        ensure_window, split_authority, stalled, write_batch,
    };
    use crate::h3api::DATA_HEADER_ROOM;
    use crate::quicapi;
    use crate::tunnel::tests::poll_once;
    use bytes::{Bytes, BytesMut};
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio::sync::watch;

    fn address(literal: &str) -> SocketAddr {
        literal.parse().expect("socket address")
    }

    /// The walk [`super::establish`] makes, with the connect step supplied
    /// by the test so the budget can be held against one that never completes.
    async fn connect_any_with<C, F>(
        addresses: &[SocketAddr],
        budget: Option<Duration>,
        connect: C,
    ) -> Result<TcpStream, crate::tunnel::Unreachable>
    where
        C: Fn(SocketAddr) -> F,
        F: std::future::Future<Output = io::Result<TcpStream>>,
    {
        crate::tunnel::first_reachable(addresses, budget, connect, CONNECT_FAILED).await
    }

    /// A target that black-holes SYNs is the case the budget exists for: the
    /// operating system would keep retrying for around two minutes, and the
    /// tunnel slot and file descriptor are held for all of it.
    ///
    /// On a paused clock, so the deadline is asserted rather than approximated:
    /// the budget is the shipped default, the whole of it is spent without a
    /// real second passing, and both sides of it are pinned: nothing one
    /// millisecond short, the timeout on the millisecond itself.
    #[tokio::test(start_paused = true)]
    async fn the_connect_budget_bounds_a_target_that_never_answers() {
        let addresses = [address("192.0.2.1:443")];
        let budget = Duration::from_secs(10);

        let mut attempt = Box::pin(connect_any_with(&addresses, Some(budget), |_| {
            std::future::pending::<io::Result<TcpStream>>()
        }));
        // The deadline is taken at the first poll.
        assert!(poll_once(attempt.as_mut()).is_none());

        // A millisecond short of the budget the target is still being waited for.
        tokio::time::advance(budget - Duration::from_millis(1)).await;
        assert!(
            poll_once(attempt.as_mut()).is_none(),
            "the budget expired early"
        );

        tokio::time::advance(Duration::from_millis(1)).await;
        let failure = attempt
            .await
            .expect_err("a connect that never answers must not succeed");

        assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
        // The hop named is the one still in flight, which is the one the client
        // is waiting on.
        assert_eq!(failure.next_hop, Some(addresses[0]));
    }

    /// A first address that never answers is joined by the next one after
    /// [`crate::tunnel::CONNECT_ATTEMPT_DELAY`], not after a share of the
    /// budget.
    ///
    /// The dual-stack case the walk tries every address for: a name whose
    /// first address drops SYNs and whose second works. The second is started
    /// beside the first when the delay has passed, and connects at once, one
    /// millisecond after the walk was still waiting.
    #[tokio::test(start_paused = true)]
    async fn a_silent_first_address_is_joined_by_the_next_after_the_delay() {
        let addresses = [address("192.0.2.1:443"), address("192.0.2.2:443")];
        let budget = Duration::from_secs(10);

        // A connected loopback stream stands in for the second address
        // answering, so the clock stays the only thing that moves.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let client =
            std::net::TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        client.set_nonblocking(true).expect("non-blocking");
        let working =
            std::cell::RefCell::new(Some(TcpStream::from_std(client).expect("a tokio stream")));

        let mut attempt = Box::pin(connect_any_with(&addresses, Some(budget), |address| {
            let answer = if address == addresses[1] {
                working.borrow_mut().take()
            } else {
                None
            };
            async move {
                match answer {
                    Some(tcp) => Ok(tcp),
                    None => std::future::pending().await,
                }
            }
        }));
        // The deadline is taken at the first poll.
        assert!(poll_once(attempt.as_mut()).is_none());

        tokio::time::advance(crate::tunnel::CONNECT_ATTEMPT_DELAY - Duration::from_millis(1)).await;
        assert!(
            poll_once(attempt.as_mut()).is_none(),
            "the second address was started before the delay had passed"
        );

        tokio::time::advance(Duration::from_millis(1)).await;
        let connected = poll_once(attempt.as_mut())
            .expect("the second address must be dialled once the delay has passed");
        assert!(connected.is_ok(), "the second address answers");
    }

    /// One budget for the whole list, not one per address: several unreachable
    /// addresses must not multiply the wait by their number.
    ///
    /// The first address fails after a quarter of the budget, and the second,
    /// started beside it after the delay, never answers. The walk ends at the
    /// budget; one budget each would end at 1.25 times it. On a paused clock
    /// that is not a margin to leave room for but an exact edge: nothing at one
    /// millisecond short, the answer already there at the budget.
    #[tokio::test(start_paused = true)]
    async fn every_address_draws_on_the_same_budget() {
        let addresses = [address("192.0.2.1:443"), address("192.0.2.2:443")];
        let budget = Duration::from_secs(400);

        let mut attempt = Box::pin(connect_any_with(
            &addresses,
            Some(budget),
            |address| async move {
                if address == addresses[0] {
                    tokio::time::sleep(Duration::from_secs(100)).await;
                    return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
                }
                std::future::pending().await
            },
        ));
        // The deadline is taken at the first poll.
        assert!(poll_once(attempt.as_mut()).is_none());

        tokio::time::advance(budget - Duration::from_millis(1)).await;
        assert!(
            poll_once(attempt.as_mut()).is_none(),
            "the shared budget expired early"
        );

        tokio::time::advance(Duration::from_millis(1)).await;
        let failure = attempt.await.expect_err("the budget must expire");

        assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            failure.next_hop,
            Some(addresses[1]),
            "the second address got a budget of its own"
        );
    }

    /// A handshake slower than the delay is not cut short by the attempt
    /// started beside it.
    ///
    /// Eight addresses, a two-second budget and a path whose handshake takes
    /// 300 ms. The second address is started at 250 ms beside the first, and
    /// the first still answers at 300 ms and is the one the walk returns: an
    /// attempt runs until it answers, fails or the budget ends, whatever
    /// starts beside it.
    #[tokio::test(start_paused = true)]
    async fn a_slow_handshake_is_not_cut_short_by_the_next_attempt() {
        let addresses: Vec<SocketAddr> = (1..=8)
            .map(|host| address(&format!("192.0.2.{host}:443")))
            .collect();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let local = listener.local_addr().expect("address");
        let attempted = std::cell::RefCell::new(Vec::new());

        let connected = connect_any_with(&addresses, Some(Duration::from_secs(2)), |address| {
            attempted.borrow_mut().push(address);
            async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let client = std::net::TcpStream::connect(local)?;
                client.set_nonblocking(true)?;
                TcpStream::from_std(client)
            }
        })
        .await;

        let Ok(tcp) = connected else {
            panic!("the first address answers in 300 ms");
        };
        assert_eq!(tcp.peer_addr().ok(), Some(local));
        assert_eq!(attempted.into_inner(), vec![addresses[0], addresses[1]]);
    }

    /// Attempts in flight beside each other never stretch the walk past the
    /// budget: a budget shorter than the stagger means fewer addresses are
    /// started, and the walk still ends on the budget.
    ///
    /// Eight addresses that never answer. At 500 ms the deadline comes at the
    /// moment the third would start, and the deadline is checked first, so two
    /// are started. At two and at the default ten seconds four are started, at
    /// 0, 250, 500 and 750 ms, and no more, because
    /// [`crate::tunnel::MAX_ATTEMPTS_IN_FLIGHT`] are then in flight. The paused
    /// clock moves only to the next timer, so the time the walk took is
    /// exact: the budget, to the nanosecond.
    #[tokio::test(start_paused = true)]
    async fn attempts_in_flight_together_never_extend_the_budget() {
        let addresses: Vec<SocketAddr> = (1..=8)
            .map(|host| address(&format!("192.0.2.{host}:443")))
            .collect();

        for (millis, tried) in [(500, 2), (2_000, 4), (10_000, 4)] {
            let budget = Duration::from_millis(millis);
            let seconds = budget.as_secs_f64();
            let attempted = std::cell::RefCell::new(Vec::new());
            let start = tokio::time::Instant::now();

            let failure = connect_any_with(&addresses, Some(budget), |address| {
                attempted.borrow_mut().push(address);
                std::future::pending::<io::Result<TcpStream>>()
            })
            .await
            .expect_err("no address answers");

            assert_eq!(start.elapsed(), budget, "a {seconds} s walk overran");
            assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(failure.next_hop, Some(addresses[tried - 1]));
            assert_eq!(
                attempted.into_inner(),
                addresses[..tried],
                "a {seconds} s budget tried the wrong number of addresses"
            );
        }
    }

    /// The budget is a deadline, so a clock that jumps clean past it lands on
    /// the same answer as a clock that walked there.
    ///
    /// This is the shape a paused VM resumes in, and it is the shape production
    /// meets on a live migration: `Instant::now()` is hours ahead of where the
    /// deadline was armed, and every timer in the process fires in the same
    /// instant. What the connect loop must not do is read one jump as several
    /// expiries, one per address left in the list, and either name a hop that
    /// was never dialled or walk the rest of the list on a budget long gone.
    #[tokio::test(start_paused = true)]
    async fn a_clock_that_jumps_hours_expires_the_budget_exactly_once() {
        let addresses = [
            address("192.0.2.1:443"),
            address("192.0.2.2:443"),
            address("192.0.2.3:443"),
        ];
        let attempted = std::cell::RefCell::new(Vec::new());

        let mut attempt = Box::pin(connect_any_with(
            &addresses,
            Some(Duration::from_secs(10)),
            |address| {
                attempted.borrow_mut().push(address);
                std::future::pending::<io::Result<TcpStream>>()
            },
        ));
        assert!(
            poll_once(attempt.as_mut()).is_none(),
            "the first address must be in flight before the clock moves"
        );

        // Three hours in one step, the way a resumed VM sees it.
        tokio::time::advance(Duration::from_secs(3 * 60 * 60)).await;
        let failure = attempt.await.expect_err("the budget is long gone");

        assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            failure.next_hop,
            Some(addresses[0]),
            "the hop named must be the one that was in flight, not one never dialled"
        );
        assert_eq!(
            attempted.into_inner(),
            vec![addresses[0]],
            "an expired budget must not dial the rest of the list"
        );
    }

    /// With the budget disabled every address is tried, and the last failure is
    /// what travels out.
    #[tokio::test]
    async fn a_disabled_budget_tries_every_address() {
        let addresses = [address("192.0.2.1:443"), address("192.0.2.2:443")];
        let attempted = std::cell::RefCell::new(Vec::new());

        let failure = connect_any_with(&addresses, None, |address| {
            attempted.borrow_mut().push(address);
            async move { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) }
        })
        .await
        .expect_err("every address refuses");

        assert_eq!(attempted.into_inner(), addresses);
        assert_eq!(failure.error.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(failure.next_hop, Some(addresses[1]));
    }

    /// An empty list has no hop to name, and must not be reported as a timeout.
    #[tokio::test]
    async fn an_empty_address_list_names_no_hop() {
        let failure = tokio::time::timeout(
            Duration::from_secs(5),
            connect_any_with(&[], Some(Duration::from_secs(10)), |_| {
                std::future::pending::<io::Result<TcpStream>>()
            }),
        )
        .await
        .expect("an empty list needs no waiting at all")
        .expect_err("there is nothing to connect to");

        assert_eq!(failure.error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(failure.next_hop, None);
    }

    /// The attempt that did not win is dropped, and dropping it closes its
    /// socket, with nothing written on it.
    ///
    /// Two real loopback listeners on the real clock. A wrapper around
    /// `TcpStream::connect` holds the dial to the first: its handshake is done
    /// in the kernel, and the walk is not told, so to the walk it is an
    /// attempt that has not answered. The walk starts the second address after
    /// the delay and connects to it. The first listener then accepts the
    /// connection the kernel completed and reads end of stream from it.
    #[tokio::test]
    async fn the_attempt_that_did_not_win_is_closed() {
        use tokio::io::AsyncReadExt;

        let wait = Duration::from_secs(5);
        let first = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let second = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addresses = [
            first.local_addr().expect("address"),
            second.local_addr().expect("address"),
        ];
        let held = addresses[0];

        let walk = tokio::time::timeout(
            wait,
            connect_any_with(
                &addresses,
                Some(Duration::from_secs(10)),
                |address| async move {
                    let tcp = TcpStream::connect(address).await;
                    if address == held {
                        std::future::pending::<()>().await;
                    }
                    tcp
                },
            ),
        )
        .await
        .expect("the second address is started after the delay");
        let Ok(tcp) = walk else {
            panic!("the second address answers");
        };
        assert_eq!(tcp.peer_addr().ok(), Some(addresses[1]));

        let (mut dropped, _) = tokio::time::timeout(wait, first.accept())
            .await
            .expect("the first handshake was completed by the kernel")
            .expect("accept");
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(wait, dropped.read(&mut byte))
            .await
            .expect("the dropped attempt's socket is still open")
            .expect("a closed socket reads as end of stream");
        assert_eq!(read, 0, "something was written on the attempt that lost");
    }

    // -----------------------------------------------------------------------
    // The half-close bound
    // -----------------------------------------------------------------------
    //
    // `stalled` is the only timer in this file the pumps arm themselves, and it
    // is armed on the path where one direction has already ended cleanly and
    // the other's write is parked, so the pump that would have noticed is
    // gone and this is all that is left. Its two claims are that it never
    // fires while both directions are running, and that it fires a whole
    // budget after the *later* of the other direction ending and this write
    // starting. On a paused clock both are exact.

    /// The channel as [`relay`] creates it, and a receiver of it for the bound
    /// under test.
    ///
    /// Every test here holds the client → target pump's bound, which waits for
    /// the target's EOF.
    fn channel() -> (watch::Sender<State>, watch::Receiver<State>) {
        let state = watch::Sender::new(State::Running);
        let rx = state.subscribe();
        (state, rx)
    }

    /// A running tunnel has no bound: the other pump is the watchdog, and the
    /// budget is only what replaces it once that pump is gone.
    ///
    /// Three hours of clock, which is more than the shipped budget by two
    /// orders of magnitude, and nothing fires. A bound that armed itself before
    /// the other direction ended would cut a live tunnel that was merely slow.
    #[tokio::test(start_paused = true)]
    async fn a_write_is_not_bounded_while_both_directions_run() {
        let budget = Duration::from_secs(180);
        let (_state, mut rx) = channel();

        let mut bound = Box::pin(stalled(&mut rx, State::TargetEof, budget));
        assert!(poll_once(bound.as_mut()).is_none());

        tokio::time::advance(Duration::from_secs(3 * 60 * 60)).await;
        assert!(
            poll_once(bound.as_mut()).is_none(),
            "a running tunnel was cut by a bound that is only for a half-closed one"
        );
    }

    /// Once the other direction has ended, the budget starts and is exact.
    ///
    /// The FIN lands while this write is already parked, which is the case the
    /// `changed()` wait exists for: the arm was armed at the write's first
    /// poll, before there was anything to wait for.
    #[tokio::test(start_paused = true)]
    async fn the_budget_starts_when_the_other_direction_ends() {
        let budget = Duration::from_secs(180);
        let (state, mut rx) = channel();

        let mut bound = Box::pin(stalled(&mut rx, State::TargetEof, budget));
        assert!(poll_once(bound.as_mut()).is_none());

        // An hour of a healthy tunnel, then the target's EOF.
        tokio::time::advance(Duration::from_secs(60 * 60)).await;
        assert!(poll_once(bound.as_mut()).is_none());
        state.send_replace(State::TargetEof);

        // The clean ending alone cuts nothing: this poll is the wake the
        // `watch` delivers to the `select!` in production, and all it does is
        // start the budget.
        assert!(
            poll_once(bound.as_mut()).is_none(),
            "the other direction ending cut the write on the spot"
        );

        // The budget runs from the EOF, not from the write's first poll: an
        // hour has already passed and the whole budget is still owed.
        tokio::time::advance(budget - Duration::from_millis(1)).await;
        assert!(
            poll_once(bound.as_mut()).is_none(),
            "the budget was counted from before the other direction ended"
        );

        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(
            poll_once(bound.as_mut()).is_some(),
            "the budget did not expire at the budget"
        );
    }

    /// Every write gets its own budget, because every write builds its own
    /// `stalled()`.
    ///
    /// The future is rebuilt inside
    /// the `select!` for each write, so a write that completes resets the bound
    /// for the next one. Two writes of nine tenths of a budget apiece must cut
    /// nothing, where a bound shared across writes would cut on the second.
    #[tokio::test(start_paused = true)]
    async fn each_write_gets_the_whole_budget() {
        let budget = Duration::from_secs(180);
        let (state, mut rx) = channel();
        state.send_replace(State::TargetEof);

        for write in 0..2 {
            let mut bound = Box::pin(stalled(&mut rx, State::TargetEof, budget));
            assert!(poll_once(bound.as_mut()).is_none());
            tokio::time::advance(budget * 9 / 10).await;
            assert!(
                poll_once(bound.as_mut()).is_none(),
                "write {write} was cut inside its own budget"
            );
            // The write completed: the `select!` drops this arm and the next
            // iteration builds a fresh one.
        }

        let mut bound = Box::pin(stalled(&mut rx, State::TargetEof, budget));
        assert!(poll_once(bound.as_mut()).is_none());
        tokio::time::advance(budget).await;
        assert!(
            poll_once(bound.as_mut()).is_some(),
            "a write that really did stall a whole budget was not cut"
        );
    }

    /// A clock that jumps past the budget cuts the write once, and says so once.
    ///
    /// The resumed-VM shape again: on a live migration every armed timer in the
    /// process fires in the same instant, and this one has to resolve rather
    /// than wrap, panic, or sit on a deadline the clock has already passed.
    #[tokio::test(start_paused = true)]
    async fn a_clock_that_jumps_hours_cuts_a_stalled_write() {
        let budget = Duration::from_secs(180);
        let (state, mut rx) = channel();
        state.send_replace(State::TargetEof);

        let mut bound = Box::pin(stalled(&mut rx, State::TargetEof, budget));
        assert!(poll_once(bound.as_mut()).is_none());

        tokio::time::advance(Duration::from_secs(3 * 60 * 60)).await;
        assert!(
            poll_once(bound.as_mut()).is_some(),
            "a jump past the budget left the write parked"
        );
    }

    /// The other pump ending *abnormally* arms nothing, however far the clock
    /// moves.
    ///
    /// The channel then holds a teardown and never the clean ending, which is
    /// what every abnormal ending leaves, and the teardown is the arm that acts
    /// on it. This one must stay out of the way, or a tunnel would be cut twice
    /// with two different verdicts on the same event. Waiting for the clean
    /// ending and nothing else is the whole of that promise, and a mass timer
    /// firing is exactly when it would be tested.
    #[tokio::test(start_paused = true)]
    async fn an_abnormally_ended_pump_arms_no_bound() {
        let budget = Duration::from_secs(180);

        // The shape of a target error and of a client abort: a teardown, and
        // no clean ending.
        for reason in [Teardown::TargetError, Teardown::ClientAbort] {
            let (state, mut rx) = channel();
            state.send_replace(State::TornDown(reason));

            let mut bound = Box::pin(stalled(&mut rx, State::TargetEof, budget));
            assert!(poll_once(bound.as_mut()).is_none());

            tokio::time::advance(Duration::from_secs(3 * 60 * 60)).await;
            assert!(
                poll_once(bound.as_mut()).is_none(),
                "an abnormal ending armed the half-close bound as well as a teardown"
            );
        }
    }

    // -----------------------------------------------------------------------
    // The gathered write
    // -----------------------------------------------------------------------

    /// A connected loopback pair: this side's write half, and the other end.
    ///
    /// Both socket buffers are set small, which also turns off the kernel's
    /// autotuning, so a batch of a few hundred kilobytes cannot fit in them
    /// and a `writev` has to take part of it.
    async fn tcp_pair() -> (tokio::net::tcp::OwnedWriteHalf, TcpStream) {
        const BUFFER: u32 = 8 * 1024;

        let listening = tokio::net::TcpSocket::new_v4().expect("socket");
        listening
            .set_recv_buffer_size(BUFFER)
            .expect("receive buffer");
        listening
            .bind("127.0.0.1:0".parse().expect("address"))
            .expect("bind");
        let listener = listening.listen(1).expect("listen");
        let address = listener.local_addr().expect("address");

        let connecting = tokio::net::TcpSocket::new_v4().expect("socket");
        connecting
            .set_send_buffer_size(BUFFER)
            .expect("send buffer");
        let (ours, theirs) = tokio::join!(connecting.connect(address), listener.accept());
        let (_, write) = ours.expect("connect").into_split();
        (write, theirs.expect("accept").0)
    }

    /// The write half the pump holds turns a write of many pieces into one
    /// `writev`.
    ///
    /// `write_batch` is correct without it, but it would make one `write` per
    /// piece, which is what it exists to stop.
    #[tokio::test]
    async fn a_tcp_write_half_writes_vectored() {
        use tokio::io::AsyncWrite;

        let (write, _peer) = tcp_pair().await;
        assert!(write.is_write_vectored());
    }

    /// Every byte of every batch reaches the target, in order, however the
    /// kernel splits the writes.
    ///
    /// Each batch is several times what the socket buffers hold, and the
    /// target does not read until a batch is parked, so `writev` takes a
    /// prefix that ends part-way through a piece over and over. The pieces
    /// vary in size, and each byte is numbered, so a piece dropped, repeated or
    /// reordered by the trimming changes what the target reads.
    #[tokio::test]
    async fn a_batch_reaches_the_target_whole_and_in_order_through_partial_writes() {
        const BATCHES: usize = 6;

        let (mut write, mut peer) = tcp_pair().await;

        let mut sent = Vec::new();
        let mut batches = Vec::new();
        let mut counter = 0u32;
        for _ in 0..BATCHES {
            let mut batch = Vec::new();
            for index in 0..WRITE_BATCH_PIECES {
                let size = 1 + (index * 997) % 9000;
                let piece: Vec<u8> = (0..size)
                    .map(|_| {
                        counter = counter.wrapping_add(1);
                        counter.to_le_bytes()[0] ^ counter.to_le_bytes()[1]
                    })
                    .collect();
                sent.extend_from_slice(&piece);
                batch.push(Bytes::from(piece));
            }
            batches.push(batch);
        }

        let total = sent.len();
        let reader = tokio::spawn(async move {
            // Late, so the first batch fills the buffers and parks.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut received = Vec::with_capacity(total);
            let mut buf = vec![0u8; 3000];
            while received.len() < total {
                let n = tokio::io::AsyncReadExt::read(&mut peer, &mut buf)
                    .await
                    .expect("read");
                assert!(n > 0, "the writer closed early");
                received.extend_from_slice(&buf[..n]);
            }
            received
        });

        let counted = AtomicU64::new(0);
        for mut batch in batches {
            tokio::time::timeout(
                Duration::from_secs(10),
                write_batch(&mut write, &mut batch, &counted),
            )
            .await
            .expect("the target keeps reading")
            .expect("the write succeeds");
            assert!(batch.is_empty(), "a completed write leaves nothing behind");
        }
        // The close line's `to_target_bytes` is this sum (D127): every byte
        // once, however many calls took them.
        assert_eq!(
            counted.load(Ordering::Relaxed),
            u64::try_from(total).expect("fits")
        );

        // Bounded, so a write that lost bytes fails here rather than hangs.
        let received = tokio::time::timeout(Duration::from_secs(10), reader)
            .await
            .expect("the target reads everything")
            .expect("the reader");
        assert!(
            received == sent,
            "the target read something other than what was sent"
        );
    }

    // -----------------------------------------------------------------------
    // Faults in the target's I/O while its socket is still open
    // -----------------------------------------------------------------------

    /// A failure the pumps' target I/O meets once, on this thread, when a
    /// test asks for it.
    ///
    /// On loopback a write to the target or a read from it fails only after
    /// the target's socket has failed, so the target cannot then tell a reset
    /// from a plain close. These let a test fail one of them while the target
    /// still listens. They exist only in the unit test build, and the pumps
    /// call them only there.
    pub(super) mod faults {
        use std::cell::Cell;
        use std::io;

        thread_local! {
            static WRITE: Cell<bool> = const { Cell::new(false) };
            static READ: Cell<bool> = const { Cell::new(false) };
        }

        /// The next write to the target on this thread fails.
        pub(in crate::tunnel::tcp) fn fail_the_next_write() {
            WRITE.set(true);
        }

        /// The next read from the target on this thread fails once it has
        /// completed.
        pub(in crate::tunnel::tcp) fn fail_the_next_read() {
            READ.set(true);
        }

        /// Called by `write_batch` before it writes.
        pub(in crate::tunnel::tcp) fn write() -> io::Result<()> {
            if WRITE.take() {
                return Err(io::Error::other("an injected write fault"));
            }
            Ok(())
        }

        /// Called by `target_to_client` with what its read returned.
        pub(in crate::tunnel::tcp) fn read(read: io::Result<usize>) -> io::Result<usize> {
            if READ.take() {
                return Err(io::Error::other("an injected read fault"));
            }
            read
        }
    }

    /// The server's halves of a request stream whose client has sent `wire`
    /// and not finished, the proxy's end of a loopback TCP connection, and the
    /// target's end. The client's connection and stream are returned so that
    /// they stay open.
    async fn tunnel_and_target(
        wire: &[u8],
    ) -> (
        (crate::h3api::Writer, crate::h3api::Reader),
        TcpStream,
        TcpStream,
        (
            quicapi::Connection,
            quicapi::SendStream,
            quicapi::RecvStream,
        ),
    ) {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        let (mut send, recv) = client.open_bi().await.expect("open a request stream");
        send.write_all(wire)
            .await
            .expect("write the client's bytes");
        let (server_send, server_recv) = server.accept_bi().await.expect("accept the stream");
        let halves = crate::h3api::tunnel_halves(server, server_send, server_recv);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let (proxied, target) = tokio::join!(TcpStream::connect(address), listener.accept());
        (
            halves,
            proxied.expect("connect"),
            target.expect("accept").0,
            (client, send, recv),
        )
    }

    /// Runs the two pumps as `relay` does, to their end, and returns the state
    /// they left.
    async fn pump(
        (writer, reader): (crate::h3api::Writer, crate::h3api::Reader),
        proxied: TcpStream,
    ) -> State {
        let (tcp_read, tcp_write) = proxied.into_split();
        let state = watch::Sender::new(State::Running);
        let budget = Duration::from_secs(60);
        let (to_target, to_client) = (AtomicU64::new(0), AtomicU64::new(0));
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                super::client_to_target(reader, tcp_write, &state, budget, &to_target),
                super::target_to_client(writer, tcp_read, &state, budget, &to_client),
            )
        })
        .await
        .expect("both pumps end");
        *state.borrow()
    }

    /// Asserts that the next read on the target's end meets a TCP reset.
    async fn the_target_reads_a_reset(target: &mut TcpStream) {
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::AsyncReadExt::read(target, &mut buf),
        )
        .await
        .expect("the close reaches the target");
        assert!(
            matches!(&read, Err(error) if error.kind() == io::ErrorKind::ConnectionReset),
            "the target must meet a reset, not {read:?}"
        );
    }

    /// A write to the target that fails while the client still uploads ends
    /// the tunnel with a reset of the target, not a FIN after a cut upload.
    ///
    /// The target's socket is open and has sent nothing, and no FIN has gone
    /// to it, so the proxy's socket is in ESTABLISHED when it closes, and an
    /// armed reset is sent on Linux and macOS alike.
    #[tokio::test]
    async fn a_failed_write_to_the_target_resets_it() {
        // One DATA frame of five bytes, and no FIN.
        let (halves, proxied, mut target, _client) =
            tunnel_and_target(&[0x00, 0x05, b'h', b'e', b'l', b'l', b'o']).await;

        faults::fail_the_next_write();
        let state = pump(halves, proxied).await;

        assert_eq!(state, State::TornDown(Teardown::TargetError));
        the_target_reads_a_reset(&mut target).await;
    }

    /// A read from the target that fails while the client still uploads ends
    /// the tunnel with a reset of the target.
    ///
    /// The upload pump is parked on the client's next chunk when the other
    /// pump raises the teardown, and its return is what closes the target's
    /// socket. The proxy has read the one byte the target sent and sent no
    /// FIN, so the reset is the armed one, on Linux and macOS alike.
    #[tokio::test]
    async fn a_failed_read_from_the_target_while_the_client_uploads_resets_it() {
        // An empty DATA frame, which opens the stream and carries nothing.
        let (halves, proxied, mut target, _client) = tunnel_and_target(&[0x00, 0x00]).await;

        faults::fail_the_next_read();
        tokio::io::AsyncWriteExt::write_all(&mut target, b"x")
            .await
            .expect("the target writes");
        let state = pump(halves, proxied).await;

        assert_eq!(state, State::TornDown(Teardown::TargetError));
        the_target_reads_a_reset(&mut target).await;
    }

    #[test]
    fn accepts_host_and_port() {
        assert_eq!(
            split_authority("example.com:443"),
            Ok(("example.com".to_owned(), 443))
        );
        assert_eq!(
            split_authority("192.0.2.1:8080"),
            Ok(("192.0.2.1".to_owned(), 8080))
        );
    }

    #[test]
    fn accepts_bracketed_ipv6() {
        assert_eq!(
            split_authority("[2001:db8::1]:443"),
            Ok(("2001:db8::1".to_owned(), 443))
        );
        assert_eq!(split_authority("[::1]:53"), Ok(("::1".to_owned(), 53)));
    }

    #[test]
    fn rejects_missing_or_bad_port() {
        assert!(split_authority("example.com").is_err());
        assert!(split_authority("example.com:").is_err());
        assert!(split_authority("example.com:0").is_err());
        assert!(split_authority("example.com:99999").is_err());
        assert!(split_authority("example.com:http").is_err());
        assert!(split_authority("[2001:db8::1]").is_err());
        assert!(split_authority("[2001:db8::1]443").is_err());
    }

    /// RFC 3986 §3.2.3 spells a port `*DIGIT`, and `u16::from_str` also takes a
    /// sign; see `tunnel::parse_port`.
    #[test]
    fn rejects_a_port_that_is_not_digits() {
        for authority in [
            "example.com:+443",
            "example.com:-443",
            "example.com: 443",
            "example.com:443 ",
            "[2001:db8::1]:+443",
        ] {
            assert!(
                split_authority(authority).is_err(),
                "{authority} must not be dialled"
            );
        }
    }

    /// A port has one spelling (see `tunnel::parse_port`): a leading zero is
    /// refused as a sign is, and zero alone keeps its own refusal.
    #[test]
    fn rejects_a_port_with_a_leading_zero() {
        for authority in [
            "example.com:0443",
            "example.com:00443",
            "example.com:080",
            "example.com:00",
            "[2001:db8::1]:0443",
        ] {
            assert_eq!(
                split_authority(authority),
                Err("port has a leading zero"),
                "{authority} must not be dialled"
            );
        }
        assert_eq!(
            split_authority("example.com:0"),
            Err("port must not be zero")
        );
        assert_eq!(
            split_authority("example.com:80"),
            Ok(("example.com".to_owned(), 80))
        );
    }

    #[test]
    fn rejects_ambiguous_and_malformed_hosts() {
        assert!(split_authority(":443").is_err());
        assert!(split_authority("2001:db8::1:443").is_err());
        assert!(split_authority("[2001:db8::1:443").is_err());
        assert!(split_authority("user:pass@example.com:443").is_err());
    }

    /// A bracket anywhere but around the whole host is not part of a host.
    ///
    /// `uri_authority` passes them through wherever RFC 3986 allows the
    /// character, so this is where the shape is judged, and `example.com]`
    /// must not become `example.com` on the way to the resolver.
    #[test]
    fn rejects_a_stray_bracket_in_a_host() {
        assert!(split_authority("example.com]:443").is_err());
        assert!(split_authority("example.com[:443").is_err());
        assert!(split_authority("[example.com:443").is_err());
        assert!(split_authority("exa]mple.com:443").is_err());
    }

    /// The bracketed arm judges the same shape: `[a[b]:443` gets the 400 the
    /// unbracketed arm gives, rather than reaching the resolver as `a[b`.
    #[test]
    fn rejects_a_stray_bracket_inside_an_ip_literal() {
        assert!(split_authority("[a[b]:443").is_err());
        assert!(split_authority("[2001:db8[::1]:443").is_err());
        assert!(split_authority("[[2001:db8::1]:443").is_err());
    }

    /// Every read is offered a full-sized window, whatever the reads before it
    /// took out of the block.
    ///
    /// The steps are the relay's own: the window is reserved, the header room is
    /// written, and the read lands behind it. The sizes are the ones a relay
    /// meets: a one-byte push, a small record, an MTU-sized segment, and a read
    /// that fills the window exactly. The frozen pieces are held for the whole
    /// run because that is what a tunnel does (quinn keeps each until the
    /// segment carrying it is acknowledged), and holding them is what stops
    /// `reserve` from quietly reusing the block they came out of.
    #[test]
    fn every_read_is_offered_a_full_window() {
        let mut buf = BytesMut::with_capacity(RELAY_BUF_SIZE);
        let mut held = Vec::new();

        for size in [1usize, 64, 100, 1460, RELAY_BUF_SIZE - DATA_HEADER_ROOM]
            .into_iter()
            .cycle()
            .take(100)
        {
            ensure_window(&mut buf);
            buf.resize(DATA_HEADER_ROOM, 0);
            let offered = buf.capacity() - buf.len();
            assert!(
                offered >= RELAY_BUF_SIZE - DATA_HEADER_ROOM,
                "a read was offered {offered} bytes behind its {DATA_HEADER_ROOM}-byte room, \
                 under the {RELAY_BUF_SIZE}-byte window"
            );

            // Stands in for a read that filled `size` bytes of that window.
            buf.resize(DATA_HEADER_ROOM + size, 0);
            held.push(buf.split().freeze());
        }
    }

    /// Consecutive reads come out of one block, so what a tunnel pins is bounded
    /// by the bytes in flight rather than by how small its reads are.
    ///
    /// A hundred bytes a read is a shape a fresh block per read would amplify
    /// most ([`RELAY_BLOCK_SIZE`]). Counting blocks by the pointer `reserve`
    /// hands back is what catches a block replaced early, whichever of the two
    /// constants moved to cause it.
    #[test]
    fn consecutive_reads_come_out_of_one_block() {
        const READ: usize = 100;
        const RELAYED: usize = 1024 * 1024;
        /// What a block must carry before it may be replaced.
        ///
        /// Spelled out rather than taken from the constants on purpose: a bound
        /// derived from `RELAY_BLOCK_SIZE` holds whatever that constant is set
        /// to, and the size is half of what is being pinned here.
        /// `it_relay_memory` counts allocations end to end and is content with a
        /// 20 KiB block, which is the hole this closes.
        const CARRIED: usize = 48 * 1024;

        let mut buf = BytesMut::with_capacity(RELAY_BUF_SIZE);
        let mut held = Vec::new();
        let mut base = buf.as_ptr();
        let mut blocks = 1usize;
        let mut relayed = 0usize;

        while relayed < RELAYED {
            ensure_window(&mut buf);
            if !std::ptr::eq(buf.as_ptr(), base) {
                blocks += 1;
            }

            buf.resize(DATA_HEADER_ROOM + READ, 0);
            held.push(buf.split().freeze());
            // Where the next read will land: still inside this block until
            // `ensure_window` has to go and find another one.
            base = buf.as_ptr();
            relayed += READ;
        }

        assert_eq!(
            RELAY_BLOCK_SIZE - RELAY_BUF_SIZE,
            CARRIED,
            "a block no longer carries what the count below is measured against"
        );

        // What a block carries is counted in bytes used, and each read uses its
        // header room as well as its payload.
        let used = RELAYED / READ * (DATA_HEADER_ROOM + READ);
        // Two blocks over the arithmetic: the 16 KiB one a tunnel starts with,
        // and however far into the last one the run happened to stop.
        let ceiling = used / CARRIED + 2;
        assert!(
            blocks <= ceiling,
            "{RELAYED} bytes of {READ}-byte reads used {used} bytes of block and pinned \
             {blocks} blocks, over the {ceiling} that carrying {CARRIED} bytes of each allows"
        );
    }
}
