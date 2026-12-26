//! Directional TCP relay pumps and read/write batching helpers.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::watch;
use tracing::debug;

use crate::h3api::{self, Reader, StreamError, Writer};
use crate::quicapi;
use crate::tunnel::progress::{self, Delivery};

#[cfg(test)]
use super::tests;
use super::{
    RELAY_BLOCK_SIZE, RELAY_BUF_SIZE, State, Teardown, abort_target, raise, stalled, torn_down,
    until,
};

/// Pumps client → target, adding to `carried` what each completed write took.
///
/// # The write's `select!`
///
/// The write is under the same signal as the read, because it is the half that can park
/// indefinitely. A target that has stopped reading fills every buffer between here and it, and a
/// teardown raised by the other pump would otherwise wait for that write to finish before the
/// socket could be closed, which RFC 9114 §4.4 requires ([`abort_target`]) for as long as a target
/// chooses to stall. `target_to_client` points here for this argument.
///
/// Abandoning `write_batch` part-way is acceptable here and only here. Every path that raises a
/// teardown ends with the target socket reset, so the target never sees a truncated batch followed
/// by more of the tunnel: it sees the end of the connection. Every path out of this arm but a
/// completed write ends the pump, which drops `batch`.
///
/// The client's own RESET_STREAM is the third thing that can end the wait, and it needs a branch of
/// its own: the read that would have met it as an error is not running while this write is, and a
/// target that has stopped reading never ends the write. Without it the close §4.4 requires for a
/// client reset would wait for the life of the QUIC connection, holding what the module doc's "What
/// bounds the waits" lists.
///
/// That branch goes *last*. `biased` polls in order and stops at the first arm that is ready, so a
/// write that completes on its first poll (the ordinary case, a target keeping up) never polls the
/// watcher at all. It then never arms the timer `Reader::reset_by_peer` falls back on while the
/// client's next chunks are already buffered in quinn. The watcher costs something only once the
/// write is parked, which is the only state it is there for. Every watcher arm in both pumps goes
/// last for this reason.
pub(super) async fn client_to_target(
    mut reader: Reader,
    tcp_write: OwnedWriteHalf,
    state: &watch::Sender<State>,
    budget: Duration,
    carried: &AtomicU64,
) {
    // Every ending below but the client's FIN resets the target, through this wrapper's drop (see
    // [`UploadHalf`]).
    let mut tcp_write = UploadHalf(Some(tcp_write));

    // Two receivers of the one channel, because the teardown arm and the half-close arm of one
    // `select!` each need their own to wait on.
    let mut teardown_rx = state.subscribe();
    let mut half_close_rx = state.subscribe();

    // The pieces of one write, kept across iterations so its allocation is made once per tunnel: at
    // most `WRITE_BATCH_PIECES` handles.
    let mut batch: Vec<Bytes> = Vec::new();

    // Every teardown leaves the loop with its reason: one the other pump raised, noticed in the
    // wait for the client's next chunk or in the write of the ones already in hand, and one this
    // pump raises itself. All of them end this direction identically, so the reason is acted on
    // once below. The exception is a client abort, which returns through `client_aborted` without
    // closing this direction, because the client has ended it.
    let reason = loop {
        let chunk = tokio::select! {
            biased;
            reason = torn_down(&mut teardown_rx) => break reason,
            chunk = reader.recv_data() => chunk,
        };

        match chunk {
            Ok(Some(data)) => {
                // The awaited piece, then whatever the same read from quinn already took and the
                // decoder can hand out without waiting (`Reader::try_recv_data`), so that one
                // `writev` carries what one read took while a lone piece skips `batch` allocation.
                // Nothing here waits or reports an ending: the client's FIN, a reset and a
                // protocol violation found while gathering all come from the next `recv_data`
                // above, after this write has finished.
                let single = gather(data, &mut reader, &mut batch);

                // "The write's `select!`" above says why each arm is here and why the watcher arms
                // go last. The write is under the same signal as the read, because it is the half
                // that can park indefinitely. Abandoning the write part-way is acceptable here and
                // only here. The client's own RESET_STREAM needs a branch of its own.
                let written = tokio::select! {
                    biased;
                    reason = torn_down(&mut teardown_rx) => break reason,
                    written = write_upload(tcp_write.half(), single, &mut batch, carried) => written,
                    error = reader.reset_by_peer() => {
                        client_aborted(&error, state);
                        return;
                    }
                    // The half-close bound of the module doc, for a target that stops reading after
                    // its own EOF. Last for the reason above.
                    () = stalled(&mut half_close_rx, State::TargetEof, budget) => {
                        debug!(
                            timeout_secs = budget.as_secs(),
                            "target stopped reading after its own EOF, cutting the tunnel"
                        );
                        // The target is the party at fault, which is what the write-error arm below
                        // reports too.
                        break raise(state, Teardown::TargetError);
                    }
                };

                if let Err(error) = written {
                    // The target is gone (RST, EPIPE): the tunnel is broken.
                    debug!(%error, "write to target failed");
                    break raise(state, Teardown::TargetError);
                }
            }
            // The client finished its sending side. Propagate it as a TCP FIN and leave the other
            // direction running, so anything the target still has to say reaches the client.
            Ok(None) => {
                // Recorded before the shutdown, because from this moment the other direction's own
                // bound is the only thing left to notice a client that stops reading what it asked
                // for.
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

    // The tunnel ended abnormally, by either pump's account, and the reason is put on this half.
    // Leaving it to the `Reader` drop would stop the client with code 0, and the two halves would
    // carry different verdicts on one event. On a half the client has already closed this is a
    // no-op.
    reader.stop_receiving(reason.code());
}

/// The target's write half for as long as the upload pump runs.
///
/// Dropping it resets the target, and [`Self::finish`], the client's FIN, is the one way to let it
/// go without a reset. So every other ending of the pump closes the target abortively, as RFC 9114
/// §4.4 asks (quoted at [`abort_target`]): a client abort, a failed write to the target, a teardown
/// raised by the other pump, the half-close bound, and a task ended from outside.
///
/// The last of those is why the reset is in a drop rather than at each ending. `crate::conn` aborts
/// a connection's request tasks when the connection ends, and the end of the shutdown grace drops
/// them. Either can land while the client's upload is in progress. A plain drop of the half would
/// shut the write side down, which puts a FIN on the wire, and the target would read a cut-off
/// upload as a complete one.
///
/// The drop arms the reset and forgets the half, so that no FIN goes out ahead of it, and the
/// socket closes abortively when the read half goes with the same task.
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
    /// The half is taken out before the shutdown, because the upload is complete from here: a
    /// tunnel ended during or after the shutdown has cut nothing short.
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
/// Twice [`h3api::READ_AHEAD_CHUNKS`], because one chunk from quinn can hold the end of one DATA
/// frame and the start of the next, and the decoder hands those out as two pieces. Far under
/// `IOV_MAX` (1024 on Linux and macOS), so one call is one `writev`. The handles cost 32 bytes
/// each, 2 KiB per tunnel once it has carried an upload.
pub(super) const WRITE_BATCH_PIECES: usize = 2 * h3api::READ_AHEAD_CHUNKS;

/// Bytes past which [`gather`] adds no further piece to a write.
///
/// The pieces are in memory already, in the read-ahead, so this is not a memory bound. It bounds
/// one write instead, and with it the half-close bound's floor: once the target has sent its EOF, a
/// write that does not complete within one `stall_budget` cuts the tunnel, so the most one write
/// may carry is the least a target must take per budget. This is the size of the largest read the
/// opposite direction makes, which keeps that floor the same in both directions. One piece can
/// still exceed it on its own; a write always carries at least the piece it was started for.
const WRITE_BATCH_BYTES: usize = RELAY_BLOCK_SIZE;

/// Gathers `first` and whatever more of the client's body `try_next` can hand out without waiting,
/// up to [`WRITE_BATCH_PIECES`] and [`WRITE_BATCH_BYTES`].
///
/// Returns `Some(first)` without touching `batch` when `first` already meets [`WRITE_BATCH_BYTES`]
/// or no second non-empty piece is immediately queued, so single-chunk and interactive TCP uploads
/// never allocate `batch`'s heap storage. Otherwise populates `batch` with `first` followed by the
/// queued pieces using `saturating_add` and returns `None`.
fn gather_from(
    first: Bytes,
    mut try_next: impl FnMut() -> Option<Bytes>,
    batch: &mut Vec<Bytes>,
) -> Option<Bytes> {
    debug_assert!(batch.is_empty(), "the previous write left pieces behind");
    let mut bytes = first.len();
    if bytes >= WRITE_BATCH_BYTES {
        return Some(first);
    }
    let second = loop {
        let Some(piece) = try_next() else {
            return Some(first);
        };
        if !piece.is_empty() {
            break piece;
        }
    };
    bytes = bytes.saturating_add(second.len());
    batch.push(first);
    batch.push(second);

    while batch.len() < WRITE_BATCH_PIECES && bytes < WRITE_BATCH_BYTES {
        let Some(piece) = try_next() else {
            break;
        };
        if piece.is_empty() {
            continue;
        }
        bytes = bytes.saturating_add(piece.len());
        batch.push(piece);
    }
    None
}

/// Fills `batch` with `first` and whatever more of the client's body `reader` can hand out without
/// waiting, or returns `Some(first)` without allocating `batch` on the single-chunk fast path.
///
/// What is not taken stays in the reader, in order, for the next `Reader::recv_data`.
fn gather(first: Bytes, reader: &mut Reader, batch: &mut Vec<Bytes>) -> Option<Bytes> {
    gather_from(first, || reader.try_recv_data(), batch)
}

/// Adds `bytes` to a relay byte counter, saturating at `u64::MAX` and skipping CAS once saturated.
fn add_carried(counter: &AtomicU64, bytes: usize) {
    let delta = u64::try_from(bytes).unwrap_or(u64::MAX);
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        let next = n.saturating_add(delta);
        (next != n).then_some(next)
    });
}

/// Writes either a single unbatched piece or a multi-piece `batch` to the target, adding every
/// accepted byte to `sent` immediately.
async fn write_upload(
    tcp: &mut OwnedWriteHalf,
    single: Option<Bytes>,
    batch: &mut Vec<Bytes>,
    sent: &AtomicU64,
) -> io::Result<()> {
    match single {
        Some(piece) => write_single(tcp, piece, sent).await,
        None => write_batch(tcp, batch, sent).await,
    }
}

/// Writes every byte of a single `piece` to the target without touching a batch vector, adding
/// each non-zero syscall write to `sent` immediately so an abandoned write counts only accepted
/// bytes.
async fn write_single(
    tcp: &mut OwnedWriteHalf,
    mut piece: Bytes,
    sent: &AtomicU64,
) -> io::Result<()> {
    #[cfg(test)]
    tests::faults::write()?;
    std::future::poll_fn(|cx| {
        while !piece.is_empty() {
            let written = match Pin::new(&mut *tcp).poll_write(cx, &piece) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            add_carried(sent, written);
            piece.advance(written);
        }
        Poll::Ready(Ok(()))
    })
    .await
}

/// Writes every byte of `batch` to the target, in order, and leaves it empty.
///
/// Uses `poll_write` directly when one piece remains and a stack-local `IoSlice` array with
/// `poll_write_vectored` when more than one piece remains, keeping the 1 KiB `[IoSlice; 64]` array
/// off the async future state. Each non-zero syscall write adds what it took to `sent` immediately,
/// so a write abandoned part-way has counted the bytes the kernel accepted and no others.
///
/// Not cancel-safe: abandoned part-way, some of `batch` has been written and the rest stays in
/// `batch`. `client_to_target` says why the places that abandon it may, and each of them drops
/// `batch`.
pub(super) async fn write_batch(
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
    let mut index = 0;
    std::future::poll_fn(|cx| {
        while index < batch.len() {
            if batch[index].is_empty() {
                index += 1;
                continue;
            }
            let remaining = &batch[index..];
            let written = if remaining.len() == 1 {
                match Pin::new(&mut *tcp).poll_write(cx, &remaining[0]) {
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            } else {
                let mut storage = [IoSlice::new(&[]); WRITE_BATCH_PIECES];
                for (slice, piece) in storage.iter_mut().zip(remaining.iter()) {
                    *slice = IoSlice::new(piece);
                }
                match Pin::new(&mut *tcp).poll_write_vectored(cx, &storage[..remaining.len()]) {
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            };
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            add_carried(sent, written);
            let mut left = written;
            while left > 0 && index < batch.len() {
                let take = left.min(batch[index].len());
                batch[index].advance(take);
                left -= take;
                if batch[index].is_empty() {
                    index += 1;
                }
            }
        }
        Poll::Ready(Ok(()))
    })
    .await?;
    batch.clear();
    Ok(())
}

/// Ends the client → target direction after the client abandoned the stream.
///
/// Shared by the two places that can notice it, because RFC 9114 §4.4 gives both the same answer:
/// the read that fails with a reset, and the write that was parked when the RESET_STREAM landed.
/// The two differ only in where the news came from.
fn client_aborted(error: &StreamError, state: &watch::Sender<State>) {
    match h3api::peer_reset_code(error) {
        Some(code) => debug!(code, "client reset the tunnel"),
        None => debug!(%error, "reading from the client failed"),
    }
    // The request stream is unusable: close the TCP connection by stopping the other pump, which
    // drops the read half. The pump's return drops the [`UploadHalf`], so that close is a reset
    // (RFC 9114 §4.4).
    state.send_replace(State::TornDown(Teardown::ClientAbort));
}

/// Pumps target → client, adding to `carried` the payload of each frame the request stream
/// accepted.
///
/// `quic` is the connection the request stream is on, whose count of acknowledgements bounds the
/// wait at the end (`progress::until_delivered`).
pub(super) async fn target_to_client(
    mut writer: Writer,
    mut tcp_read: OwnedReadHalf,
    state: &watch::Sender<State>,
    budget: Duration,
    quic: &quicapi::Connection,
    carried: &AtomicU64,
) {
    // Two receivers, for the reason `client_to_target` gives.
    let mut teardown_rx = state.subscribe();
    let mut half_close_rx = state.subscribe();
    let mut buf = BytesMut::new();
    let mut allocated = false;

    // Built once and kept: [`Writer::stopped`] says why that is sound, and what quinn keeps per
    // stream for it until the connection closes.
    let stopped = writer.stopped();
    tokio::pin!(stopped);

    // Every teardown leaves the loop with its reason, as in `client_to_target`: one the other pump
    // raised, noticed in the wait for the target's next read or in the write of the bytes already
    // in hand, and one this pump raises itself. The two exceptions are the client aborts that
    // arrive on the response direction (`stopped` and a failed send), which return without closing
    // it, because the client has ended it.
    let reason = loop {
        // Defer the initial 16 KiB buffer allocation until the target is readable so idle or
        // aborted tunnels never allocate it. Tracked by `allocated` rather than `buf.capacity() ==
        // 0`, because a full 16 KiB read followed by `split()` also leaves capacity 0 and must
        // escalate through `ready_for_read` to `RELAY_BLOCK_SIZE` (64 KiB).
        if !allocated {
            tokio::select! {
                biased;
                reason = torn_down(&mut teardown_rx) => break reason,
                _ = tcp_read.readable() => {
                    buf = BytesMut::with_capacity(RELAY_BUF_SIZE);
                    allocated = true;
                }
                error = &mut stopped => {
                    match h3api::peer_reset_code(&error) {
                        Some(code) => debug!(code, "client stopped reading the tunnel"),
                        None => debug!(%error, "the response direction ended under the tunnel"),
                    }
                    client_left(tcp_read.as_ref(), state);
                    return;
                }
            }
        }

        ready_for_read(&mut buf);

        let read = tokio::select! {
            biased;
            reason = torn_down(&mut teardown_rx) => break reason,
            read = tcp_read.read_buf(&mut buf) => read,
            // The third place a client abort can arrive, and the one the write arm below cannot
            // cover: this read, once the client's own FIN has ended the other pump and the target
            // has said nothing yet. The module doc's "What bounds the waits" gives the case (D87).
            //
            // Last in the order for the reason given in `client_to_target`: a read that is ready on
            // its first poll never reaches this arm.
            error = &mut stopped => {
                match h3api::peer_reset_code(&error) {
                    Some(code) => debug!(code, "client stopped reading the tunnel"),
                    None => debug!(%error, "the response direction ended under the tunnel"),
                }
                // `abort_target` records what the two stacks make of the close on a socket already
                // in FIN_WAIT_2.
                client_left(tcp_read.as_ref(), state);
                return;
            }
        };

        #[cfg(test)]
        let read = tests::faults::read(read);

        match read {
            // Target EOF: finish our sending side only. The client may still have data for the
            // target. The header room is dropped with the buffer: a read of nothing never becomes a
            // frame, and an empty DATA frame is never sent.
            Ok(0) => {
                // As in the opposite pump: recorded first, because this is the moment the client ->
                // target direction is left with no watchdog but its own bound. Only over `Running`:
                // a `ClientFinished` already there is what bounds the wait below.
                state.send_if_modified(|now| {
                    let running = *now == State::Running;
                    if running {
                        *now = State::TargetEof;
                    }
                    running
                });
                if let Err(error) = writer.finish() {
                    debug!(%error, "failed to finish the response stream");
                    client_left(tcp_read.as_ref(), state);
                    return;
                }
                // The tunnel is not over until the client has the end of the answer; see
                // `progress::until_delivered`. Until the upload pump returns, it holds the tunnel
                // open anyway, so the silence bound waits for the client's FIN or a target error.
                // A target error does not end the wait: the answer is whole, and the drain would
                // otherwise close the connection under its tail.
                let upload_over = |now| {
                    matches!(
                        now,
                        State::ClientFinished | State::TornDown(Teardown::TargetError)
                    )
                    .then_some(())
                };
                let delivered = tokio::select! {
                    biased;
                    // A client abort ends the wait, and the upload pump has put it on its own half
                    // while leaving the already-finished response tail intact unless the client
                    // also sent STOP_SENDING. A target error does not match, and disables the arm:
                    // the upload pump writes once, so no client abort can follow it.
                    Teardown::ClientAbort = torn_down(&mut teardown_rx) => return,
                    delivered = progress::until_delivered(
                        stopped.as_mut(),
                        until(&mut half_close_rx, upload_over),
                        quic,
                        budget,
                    ) => delivered,
                };
                match delivered {
                    Delivery::Acknowledged => return,
                    Delivery::Stopped(error) => {
                        match h3api::peer_reset_code(&error) {
                            Some(code) => debug!(
                                code,
                                "client stopped reading the tunnel before its end arrived"
                            ),
                            None => debug!(
                                %error,
                                "the connection ended before the end of the tunnel arrived"
                            ),
                        }
                        client_left(tcp_read.as_ref(), state);
                        return;
                    }
                    // Not `client_left`, so that nobody merges the two. This exit alone resets the
                    // stream itself, with H3_REQUEST_CANCELLED: at the others the client stopped
                    // the stream, which quinn answers with a reset under the client's code, or the
                    // connection is gone. And it alone leaves the target unarmed, which costs
                    // nothing: after the client's FIN both FINs crossed at least a budget ago, and
                    // after a target error the drop of `UploadHalf` armed the reset already.
                    Delivery::Silent => {
                        debug!(
                            timeout_secs = budget.as_secs(),
                            "nothing reached the client of the end of the tunnel, cutting it"
                        );
                        break raise(state, Teardown::ClientAbort);
                    }
                }
            }
            Ok(_) => {
                // `split` hands the room and the filled bytes over without copying them, and the
                // writer turns them into one frame.
                let block = buf.split();
                // The payload, which is what `carried` counts: the block less the room the frame
                // header goes into.
                let payload = block.len() - h3api::DATA_HEADER_ROOM;

                // The write is under the same signal as the read, for the reason given in
                // `client_to_target`. Here it is a client that has stopped reading: it grants no
                // more flow-control credit, so this write parks until the connection ends, and a
                // teardown raised by the other pump would wait behind it.
                //
                // `send_data_in_place` is not cancel-safe: an abandoned write can leave a truncated
                // DATA frame, so every arm that abandons it resets the writer before anything else
                // is written.
                let sent = tokio::select! {
                    biased;
                    reason = torn_down(&mut teardown_rx) => break reason,
                    sent = writer.send_data_in_place(block) => sent,
                    // The half-close bound of the module doc, for a client that stops reading after
                    // its own FIN. Last in the order for the reason given in `client_to_target`.
                    () = stalled(&mut half_close_rx, State::ClientFinished, budget) => {
                        debug!(
                            timeout_secs = budget.as_secs(),
                            "client stopped reading after its own FIN, cutting the tunnel"
                        );
                        abort_target(tcp_read.as_ref());
                        // Nobody reads the state: the other pump returned when the client finished.
                        // It is written so that every exit from this loop records why it left.
                        break raise(state, Teardown::ClientAbort);
                    }
                };

                if let Err(error) = sent {
                    // A send fails with the client's code on its STOP_SENDING.
                    match h3api::peer_reset_code(&error) {
                        Some(code) => debug!(code, "client stopped reading the tunnel"),
                        None => debug!(%error, "sending to the client failed"),
                    }
                    client_left(tcp_read.as_ref(), state);
                    return;
                }
                add_carried(carried, payload);
            }
            Err(error) => {
                // The target reset the connection. RFC 9114 §4.4 maps this onto a stream reset with
                // H3_CONNECT_ERROR.
                debug!(%error, "read from target failed");
                break raise(state, Teardown::TargetError);
            }
        }
    };

    // The reason is put on this half as a reset. Returning without one would drop the `Writer`, and
    // a dropped `quinn::SendStream` finishes rather than resets. A reset also discards a DATA frame
    // that an abandoned write may have left truncated.
    writer.reset(reason.code());
}

/// Ends the response direction after the client left it: the client stopped reading, or the
/// connection under the stream ended.
///
/// The two halves of RFC 9114 §4.4's answer, kept together (quoted at [`abort_target`]): the
/// target connection is closed with a reset, and the other pump is torn down as a client abort.
/// The other pump does the dropping; this only decides how the socket closes.
fn client_left(tcp: &TcpStream, state: &watch::Sender<State>) {
    abort_target(tcp);
    state.send_replace(State::TornDown(Teardown::ClientAbort));
}

/// Readies the empty `buf` for one read: offers it a full-sized window, allocating a block at a
/// time, and writes the DATA frame header room at its start, so that the read lands behind the room
/// and the frame can be sent as one piece of the block.
///
/// Without the window, `read_buf` reserves only 64 bytes at a time once the initial capacity is
/// used up.
///
/// Reserved a block at a time rather than a window at a time: after the `split` that hands filled
/// bytes on, what is left of the block is shared with the `Bytes` quinn is holding, so a `reserve`
/// that cannot be satisfied from it allocates a whole new one. Asking only when fewer than a window
/// remains lets consecutive reads come out of the same block. See [`RELAY_BLOCK_SIZE`] for the
/// arithmetic. `every_read_is_offered_a_full_window` and `consecutive_reads_come_out_of_one_block`
/// in `relay/tests.rs` pin its two halves: every read, with its header room, is offered
/// [`RELAY_BUF_SIZE`], and a block carries at least `RELAY_BLOCK_SIZE - RELAY_BUF_SIZE` before it
/// is replaced.
///
/// The window is reserved before the room is written, because a `reserve` made with bytes already
/// in `buf` would double a block quinn has released rather than reuse it.
pub(crate) fn ready_for_read(buf: &mut BytesMut) {
    debug_assert!(buf.is_empty(), "the window is reserved before the room");
    if buf.capacity() < RELAY_BUF_SIZE {
        buf.reserve(RELAY_BLOCK_SIZE);
    }
    buf.resize(h3api::DATA_HEADER_ROOM, 0);
}

#[cfg(test)]
mod upload_tests {
    use std::collections::VecDeque;

    use tokio::net::TcpListener;

    use super::*;

    async fn tcp_pair() -> (OwnedWriteHalf, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (_, write) = client.expect("connect").into_split();
        let (peer, _) = server.expect("accept");
        (write, peer)
    }

    /// A lone upload chunk or one already at `WRITE_BATCH_BYTES` bypasses `Vec<Bytes>` allocation
    /// completely and writes directly through `write_upload`.
    #[tokio::test]
    async fn single_chunk_upload_bypasses_batch_allocation() {
        let mut batch = Vec::new();
        let single = gather_from(Bytes::from_static(b"hello"), || None, &mut batch);
        assert_eq!(single, Some(Bytes::from_static(b"hello")));
        assert!(batch.is_empty());
        assert_eq!(batch.capacity(), 0);

        // A chunk already at or above `WRITE_BATCH_BYTES` does not even poll `try_next`.
        let large = Bytes::from(vec![0x5a; WRITE_BATCH_BYTES]);
        let single_large = gather_from(
            large.clone(),
            || panic!("try_next must not be called once WRITE_BATCH_BYTES is met"),
            &mut batch,
        );
        assert_eq!(single_large, Some(large.clone()));
        assert_eq!(batch.capacity(), 0);

        let (mut write, mut peer) = tcp_pair().await;
        let carried = AtomicU64::new(0);
        let reader = tokio::spawn(async move {
            let mut got = vec![0u8; WRITE_BATCH_BYTES];
            peer.read_exact(&mut got).await.expect("read_exact");
            got
        });
        write_upload(&mut write, single_large, &mut batch, &carried)
            .await
            .expect("write_upload");
        assert_eq!(
            carried.load(Ordering::Relaxed),
            u64::try_from(WRITE_BATCH_BYTES).expect("fits")
        );
        assert_eq!(batch.capacity(), 0);
        assert_eq!(reader.await.expect("join"), large);
    }

    /// When a second non-empty piece is queued, `gather_from` coalesces pieces up to
    /// `WRITE_BATCH_BYTES` / `WRITE_BATCH_PIECES` and `write_upload` delivers them in order.
    #[tokio::test]
    async fn multi_chunk_upload_coalesces_into_batch_and_writes_in_order() {
        let mut queue = VecDeque::from([
            Bytes::from_static(b"two-"),
            Bytes::from_static(b"three-"),
            Bytes::from(vec![b'x'; WRITE_BATCH_BYTES]),
            Bytes::from_static(b"left-for-next"),
        ]);
        let mut batch = Vec::new();
        let single = gather_from(
            Bytes::from_static(b"one-"),
            || queue.pop_front(),
            &mut batch,
        );
        assert!(single.is_none());
        assert_eq!(batch.len(), 4);
        assert_eq!(queue.len(), 1, "pieces past WRITE_BATCH_BYTES stay queued");

        let mut expected = Vec::new();
        for piece in &batch {
            expected.extend_from_slice(piece);
        }
        let expected_len = expected.len();

        let (mut write, mut peer) = tcp_pair().await;
        let carried = AtomicU64::new(0);
        let reader = tokio::spawn(async move {
            let mut got = vec![0u8; expected_len];
            peer.read_exact(&mut got).await.expect("read_exact");
            got
        });
        write_upload(&mut write, single, &mut batch, &carried)
            .await
            .expect("write_upload");
        assert!(batch.is_empty());
        assert_eq!(
            carried.load(Ordering::Relaxed),
            u64::try_from(expected_len).expect("fits")
        );
        assert_eq!(reader.await.expect("join"), expected);
    }

    /// `gather_from` stops polling immediately on `None`, preserving any deferred `Reader` error
    /// or EOF for the next `recv_data()` call on both the single-chunk and batched paths.
    #[test]
    fn try_recv_data_none_preserves_deferred_error_and_eof() {
        let mut polls = 0usize;
        let mut batch = Vec::new();
        let single = gather_from(
            Bytes::from_static(b"first"),
            || {
                polls += 1;
                None
            },
            &mut batch,
        );
        assert_eq!(single, Some(Bytes::from_static(b"first")));
        assert_eq!(polls, 1);
        assert_eq!(batch.capacity(), 0);

        let mut queue = VecDeque::from([Some(Bytes::from_static(b"second")), None]);
        let mut polls_after_none = 0usize;
        let mut saw_none = false;
        let single = gather_from(
            Bytes::from_static(b"first-"),
            || {
                if saw_none {
                    polls_after_none += 1;
                }
                let next = queue.pop_front().flatten();
                if next.is_none() {
                    saw_none = true;
                }
                next
            },
            &mut batch,
        );
        assert!(single.is_none());
        assert_eq!(
            batch,
            vec![Bytes::from_static(b"first-"), Bytes::from_static(b"second")]
        );
        assert_eq!(polls_after_none, 0);
    }

    #[test]
    fn add_carried_handles_zero_increments_and_u64_max_saturation() {
        let counter = AtomicU64::new(0);
        add_carried(&counter, 0);
        assert_eq!(counter.load(Ordering::Relaxed), 0);

        add_carried(&counter, 512);
        add_carried(&counter, 1024);
        assert_eq!(counter.load(Ordering::Relaxed), 1536);

        counter.store(u64::MAX - 5, Ordering::Relaxed);
        add_carried(&counter, 10);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);

        add_carried(&counter, 1);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }
}
