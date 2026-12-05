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
    /// [`end_for_target_error`] reads it too, for a connect that fails after
    /// an early 200.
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
    let Some(tcp) = establish(authority, &mut stream, ctx, TcpStream::connect).await else {
        return;
    };
    relay(authority, stream, tcp, ctx).await;
}

/// Parses and admits the target, answers the 200 and connects to it, or
/// answers the refusal and returns `None`.
///
/// A step of its own so that what the setup holds (the host, the address
/// lists, the other family's lookup) is dropped before the relay starts.
/// `dial` opens one connection to one address: `TcpStream::connect`, or a
/// test's stand-in that decides when the target answers.
///
/// # When the 200 goes out
///
/// With `[limits] answer_before_connect` on, the default, the 200 is sent as
/// soon as the target is admitted, and the walk over its addresses runs after
/// it (D135). A client that sends its first bytes only after the 200 then
/// sends them while the target connects, which saves each new tunnel the
/// shorter of the connect and the client's round trip. That order is ours.
/// RFC 9114 §4.4 puts the answer after the connect: "Once this connection is
/// successfully established, the proxy sends a HEADERS frame containing a 2xx
/// series status code to the client". With the key off this function keeps
/// that order.
///
/// Every refusal [`tunnel::admit_target`] makes comes before the 200 in both
/// orders, so a denied port, a prohibited address and a name that does not
/// resolve are answered with their status and `Proxy-Status` either way. What
/// changes is the answer to a connect that fails. Once a 200 has gone out no
/// other status can follow it, so the stream is ended the way the relay ends
/// it for a target that fails, which is §4.4's own signal for an error on the
/// TCP connection: "A TCP connection error is signaled by abruptly terminating
/// the stream. A proxy treats any error in the TCP connection, which includes
/// receiving a TCP segment with the RST bit set, as a stream error of type
/// H3_CONNECT_ERROR." See [`end_for_target_error`].
async fn establish<D, F>(
    authority: &str,
    stream: &mut Stream,
    ctx: &Context,
    dial: D,
) -> Option<TcpStream>
where
    D: Fn(std::net::SocketAddr) -> F,
    F: Future<Output = io::Result<TcpStream>>,
{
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
    let tunnel::Admitted {
        addresses: first,
        mut later,
        resolve,
        ..
    } = tunnel::admit_target(&host, port, ctx, stream, Fields::new).await?;
    let later = later.as_mut().map(|other| {
        tunnel::later_addresses(other, &ctx.resolver, |addresses| {
            tunnel::usable_addresses(ctx, stream_id, &host, port, addresses)
        })
    });

    // D135: the 200 before the connect. Nothing reads the request stream
    // from here until `relay` splits it, so bytes the client sends behind the
    // 200 while the target connects stay in the QUIC stream's receive window,
    // under its flow control, where bytes sent behind the request HEADERS can
    // already wait. Nothing is buffered here for them.
    let early = ctx.answer_before_connect;
    if early && !answer_ok(stream).await {
        // No address has been dialled, so the fields are the ones that exist
        // here. `setup_ms` ends when the write of the 200 failed or was given
        // up.
        debug!(
            remote = %ctx.remote,
            stream_id,
            authority,
            resolve_ms = resolve.as_millis(),
            setup_ms = started.elapsed().as_millis(),
            "tcp tunnel not established: the 200 was not sent"
        );
        return None;
    }

    // Bounded because the slot and the descriptor are held for the walk, and
    // a target that drops SYNs would hold them for the kernel's two minutes of
    // retries. A client reset mid-connect is not noticed; the bound makes that
    // acceptable. An attempt started beside another holds a slot of this
    // connection's quota for its descriptor, and gives it back when it is no
    // longer in flight (D128). An address that recently did not answer is
    // tried after the target's others, and what this walk learns about its
    // addresses goes back into the server's table (D134).
    let (walk, walked) = tunnel::timed(ctx.slow_addresses.walk(
        first,
        later,
        ctx.connect_timeout,
        dial,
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
        Ok(tcp) => Reached(Some(tcp)),
        Err(failure) => {
            // Counted and logged the same in both orders: the failed setup
            // and the time the client waited for its answer.
            ctx.failed_setups.connect(resolve + connect);
            debug!(
                remote = %ctx.remote,
                stream_id,
                authority,
                allowed = %crate::logfmt::addresses(&allowed),
                error = %failure.error,
                // The times of the established line, for a setup that ended
                // here: what the client waited before its refusal, or before
                // its stream was reset after an early 200.
                resolve_ms = resolve.as_millis(),
                connect_ms = connect.as_millis(),
                attempts,
                "failed to connect to target"
            );
            if early {
                // The 200 is out, so no status can follow it.
                end_for_target_error(stream);
            } else {
                // RFC 9114 §4.4's order: the connection was not established,
                // so no 2xx was sent, and the answer is a non-2xx status.
                // Which non-2xx follows from the RFC 9209 type, so a timeout
                // is a 504 and an unreachable target a 503 rather than all of
                // them 502, and the answer names the address that failed.
                tunnel::refuse_unreachable(stream, &failure).await;
            }
            return None;
        }
    };

    // A proxy should not add Nagle delay on top of whatever the endpoints do.
    if let Err(error) = tcp.stream().set_nodelay(true) {
        debug!(stream_id, %error, "failed to set TCP_NODELAY on the target socket");
    }

    let target = tcp.stream().peer_addr().ok();

    // In RFC 9114 §4.4's order, a 200 that did not land, by failure, by lapse
    // or by the task being ended during the write, leaves a target connection
    // that will carry nothing. Every one of those returns or is dropped here
    // without `established`, so [`Reached`]'s drop resets the target.
    if !early && !answer_ok(stream).await {
        // The established line's fields at debug, for a target that was
        // reached for a client that did not take the answer. `setup_ms` ends
        // when the write of the 200 failed or was given up, so a client that
        // had stopped waiting shows here with the time it had waited.
        debug!(
            remote = %ctx.remote,
            stream_id,
            authority,
            target = %crate::logfmt::or_dash(target),
            resolve_ms = resolve.as_millis(),
            connect_ms = connect.as_millis(),
            attempts,
            setup_ms = started.elapsed().as_millis(),
            "tcp tunnel not established: the 200 was not sent"
        );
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
    // `tunnel::CONNECT_ATTEMPT_DELAY` of its start (D128), or within
    // `tunnel::REMEMBERED_ATTEMPT_DELAY` for an address that recently did not
    // answer (D134). `setup_ms` runs from
    // the start of this function to the later of two moments, the 200 having
    // been written and the target having answered, so it holds both times. In
    // RFC 9114 §4.4's order the later is the 200, and the rest is its write.
    // With the 200 sent early (D135) the later is the target's answer, and the
    // rest is the early write of the 200. Either way the line is written once
    // the target has answered. With the 200 sent early, the client's first
    // bytes travel during the connect, so only the part of `connect_ms` longer
    // than the client's round trip delays them.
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
    Some(tcp.established())
}

/// The target the walk reached, for as long as [`establish`] holds it.
///
/// Dropping it resets the target, and [`Self::established`] is the one way to
/// let it go without a reset. In RFC 9114 §4.4's order the 200 is written
/// while this is held, and a 200 that does not land leaves a connection that
/// will carry nothing: §4.4 asks for it to be closed with a reset (quoted at
/// [`abort_target`]). That covers the write that fails, the write that lapses,
/// and the task ended from outside during the write, which is the reason the
/// reset is in a drop, as it is for [`UploadHalf`]. With the 200 sent before
/// the connect (D135), nothing awaits while this is held.
struct Reached(Option<TcpStream>);

impl Reached {
    /// The target connection.
    fn stream(&self) -> &TcpStream {
        self.0
            .as_ref()
            .expect("the stream is taken out only by `established`, which consumes the wrapper")
    }

    /// The tunnel is established: the target goes to the relay.
    fn established(mut self) -> TcpStream {
        self.0
            .take()
            .expect("the stream is taken out only here, and this consumes the wrapper")
    }
}

impl Drop for Reached {
    fn drop(&mut self) {
        if let Some(tcp) = self.0.take() {
            abort_target(&tcp);
        }
    }
}

/// Writes a CONNECT's 200 and answers whether it reached the stream.
///
/// Bounded as every refusal is, for the reason [`tunnel::respond`] gives: the
/// pumps do not exist until this write returns. One call site for each order
/// in [`establish`], with the same two debug lines.
async fn answer_ok(stream: &mut Stream) -> bool {
    tunnel::respond(
        stream,
        Status::OK,
        Fields::new(),
        "failed to send 200 for CONNECT",
        "gave up on a 200 for CONNECT the peer would not take",
    )
    .await
}

/// Ends a request stream whose 200 has gone out and whose target could not be
/// reached: the sending side is reset and the receiving side stopped, both
/// with `H3_CONNECT_ERROR` (D135).
///
/// The code is [`Teardown::code`]'s for a target error, the one the relay puts
/// on both halves when a target fails after the tunnel has started, so a
/// connect that fails after an early 200 reaches the client as a target that
/// failed. The stream is whole here rather than split, so its two ends are
/// closed through [`Stream::reset`] and [`Stream::stop_receiving`]. No second
/// HEADERS frame and no DATA are sent. The reset leaves at once whatever
/// flow-control credit the client grants, and a 200 still in quinn's send
/// buffer at that moment is discarded with the rest of the stream's data.
fn end_for_target_error(stream: &mut Stream) {
    let code = Teardown::TargetError.code();
    stream.reset(code);
    stream.stop_receiving(code);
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

    // Every teardown leaves the loop with its reason: one the other pump
    // raised, noticed in the wait for the client's next chunk or in the write
    // of the ones already in hand, and one this pump raises itself. All of them
    // end this direction identically, so the reason is acted on once below.
    // The exception is a client abort, which returns through `client_aborted`
    // without closing this direction, because the client has ended it.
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
                // ends the pump, which drops `batch`.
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
                        break raise(state, Teardown::TargetError);
                    }
                };

                if let Err(error) = written {
                    // The target is gone (RST, EPIPE): the tunnel is broken.
                    debug!(%error, "write to target failed");
                    break raise(state, Teardown::TargetError);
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

    // The tunnel ended abnormally, by either pump's account, and the reason is
    // put on this half. Leaving it to the `Reader` drop would stop the client
    // with code 0, and the two halves would carry different verdicts on one
    // event. On a half the client has already closed this is a no-op.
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

    // Every teardown leaves the loop with its reason, as in
    // `client_to_target`: one the other pump raised, noticed in the wait for
    // the target's next read or in the write of the bytes already in hand, and
    // one this pump raises itself. The two exceptions are the client aborts
    // that arrive on the response direction (`stopped` and a failed send),
    // which return without closing it, because the client has ended it.
    let reason = loop {
        ready_for_read(&mut buf);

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
                        abort_target(tcp_read.as_ref());
                        // Nobody reads the state: the other pump returned when
                        // the client finished. It is written so that every exit
                        // from this loop records why it left.
                        break raise(state, Teardown::ClientAbort);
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
                break raise(state, Teardown::TargetError);
            }
        }
    };

    // The reason is put on this half as a reset. Returning without one would
    // drop the `Writer`, and a dropped `quinn::SendStream` finishes rather than
    // resets. A reset also discards a DATA frame that an abandoned write may
    // have left truncated.
    writer.reset(reason.code());
}

/// Readies the empty `buf` for one read: offers it a full-sized window,
/// allocating a block at a time, and writes the DATA frame header room at its
/// start, so that the read lands behind the room and the frame can be sent as
/// one piece of the block.
///
/// Without the window, `read_buf` reserves only 64 bytes at a time once the
/// initial capacity is used up.
///
/// Reserved a block at a time rather than a window at a time: after the `split`
/// that hands filled bytes on, what is left of the block is shared with the
/// `Bytes` quinn is holding, so a `reserve` that cannot be satisfied from it
/// allocates a whole new one. Asking only when fewer than a window remains
/// lets consecutive reads come out of the same block. See [`RELAY_BLOCK_SIZE`]
/// for the arithmetic. `every_read_is_offered_a_full_window` and
/// `consecutive_reads_come_out_of_one_block` in `tcp/tests.rs` pin its two
/// halves: every read, with its header room, is offered [`RELAY_BUF_SIZE`],
/// and a block carries at least `RELAY_BLOCK_SIZE - RELAY_BUF_SIZE` before it
/// is replaced.
///
/// The window is reserved before the room is written, because a `reserve` made
/// with bytes already in `buf` would double a block quinn has released rather
/// than reuse it.
pub(crate) fn ready_for_read(buf: &mut BytesMut) {
    debug_assert!(buf.is_empty(), "the window is reserved before the room");
    if buf.capacity() < RELAY_BUF_SIZE {
        buf.reserve(RELAY_BLOCK_SIZE);
    }
    buf.resize(h3api::DATA_HEADER_ROOM, 0);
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
/// and by `Reached`'s drop for a 200 that did not land after the target
/// connected, a task ended during that write included, which happens only
/// with `[limits] answer_before_connect` off. With it on, a
/// 200 that does not land starts no connect at all. The two clean endings
/// never arm it.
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

/// Puts the teardown `reason` on the channel for the other pump, and returns
/// it for the pump that raised it to close its own half with.
fn raise(state: &watch::Sender<State>, reason: Teardown) -> Teardown {
    state.send_replace(State::TornDown(reason));
    reason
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
mod tests;
