use super::{
    RELAY_BLOCK_SIZE, RELAY_BUF_SIZE, State, Teardown, WRITE_BATCH_PIECES, ready_for_read, stalled,
    write_batch,
};
use crate::h3api::DATA_HEADER_ROOM;
use crate::quicapi;
use crate::tunnel::poll_once;
use crate::tunnel::tcp::tests::the_target_reads_a_reset;
use bytes::{Bytes, BytesMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::watch;

// -----------------------------------------------------------------------
// The half-close bound
// -----------------------------------------------------------------------
//
// `stalled` is the only timer in this file the pumps arm themselves, and it is armed on the path
// where one direction has already ended cleanly and the other's write is parked, so the pump that
// would have noticed is gone and this is all that is left. Its two claims are that it never fires
// while both directions are running, and that it fires a whole budget after the *later* of the
// other direction ending and this write starting. On a paused clock both are exact.

/// The channel as [`relay`] creates it, and a receiver of it for the bound under test.
///
/// Every test here holds the client → target pump's bound, which waits for the target's EOF.
fn channel() -> (watch::Sender<State>, watch::Receiver<State>) {
    let state = watch::Sender::new(State::Running);
    let rx = state.subscribe();
    (state, rx)
}

/// A running tunnel has no bound: the other pump is the watchdog, and the budget is only what
/// replaces it once that pump is gone.
///
/// Three hours of clock, which is more than the shipped budget by two orders of magnitude, and
/// nothing fires. A bound that armed itself before the other direction ended would cut a live
/// tunnel that was merely slow.
#[tokio::test(start_paused = true)]
async fn a_write_is_not_bounded_while_both_directions_run() {
    let budget = Duration::from_secs(180);
    let (_state, mut rx) = channel();

    let mut bound = std::pin::pin!(stalled(&mut rx, State::TargetEof, budget));
    assert!(poll_once(bound.as_mut()).is_none());

    tokio::time::advance(Duration::from_secs(3 * 60 * 60)).await;
    assert!(
        poll_once(bound.as_mut()).is_none(),
        "a running tunnel was cut by a bound that is only for a half-closed one"
    );
}

/// Once the other direction has ended, the budget starts and is exact.
///
/// The FIN lands while this write is already parked, which is the case the `changed()` wait exists
/// for: the arm was armed at the write's first poll, before there was anything to wait for.
#[tokio::test(start_paused = true)]
async fn the_budget_starts_when_the_other_direction_ends() {
    let budget = Duration::from_secs(180);
    let (state, mut rx) = channel();

    let mut bound = std::pin::pin!(stalled(&mut rx, State::TargetEof, budget));
    assert!(poll_once(bound.as_mut()).is_none());

    // An hour of a healthy tunnel, then the target's EOF.
    tokio::time::advance(Duration::from_secs(60 * 60)).await;
    assert!(poll_once(bound.as_mut()).is_none());
    state.send_replace(State::TargetEof);

    // The clean ending alone cuts nothing: this poll is the wake the `watch` delivers to the
    // `select!` in production, and all it does is start the budget.
    assert!(
        poll_once(bound.as_mut()).is_none(),
        "the other direction ending cut the write on the spot"
    );

    // The budget runs from the EOF, not from the write's first poll: an hour has already passed and
    // the whole budget is still owed.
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

/// Every write gets its own budget, because every write builds its own `stalled()`.
///
/// The future is rebuilt inside the `select!` for each write, so a write that completes resets the
/// bound for the next one. Two writes of nine tenths of a budget apiece must cut nothing, where a
/// bound shared across writes would cut on the second.
#[tokio::test(start_paused = true)]
async fn each_write_gets_the_whole_budget() {
    let budget = Duration::from_secs(180);
    let (state, mut rx) = channel();
    state.send_replace(State::TargetEof);

    for write in 0..2 {
        let mut bound = std::pin::pin!(stalled(&mut rx, State::TargetEof, budget));
        assert!(poll_once(bound.as_mut()).is_none());
        tokio::time::advance(budget * 9 / 10).await;
        assert!(
            poll_once(bound.as_mut()).is_none(),
            "write {write} was cut inside its own budget"
        );
        // The write completed: the `select!` drops this arm and the next iteration builds a fresh
        // one.
    }

    let mut bound = std::pin::pin!(stalled(&mut rx, State::TargetEof, budget));
    assert!(poll_once(bound.as_mut()).is_none());
    tokio::time::advance(budget).await;
    assert!(
        poll_once(bound.as_mut()).is_some(),
        "a write that really did stall a whole budget was not cut"
    );
}

/// A clock that jumps past the budget cuts the write once, and says so once.
///
/// The resumed-VM shape again: on a live migration every armed timer in the process fires in the
/// same instant, and this one has to resolve rather than wrap, panic, or sit on a deadline the
/// clock has already passed.
#[tokio::test(start_paused = true)]
async fn a_clock_that_jumps_hours_cuts_a_stalled_write() {
    let budget = Duration::from_secs(180);
    let (state, mut rx) = channel();
    state.send_replace(State::TargetEof);

    let mut bound = std::pin::pin!(stalled(&mut rx, State::TargetEof, budget));
    assert!(poll_once(bound.as_mut()).is_none());

    tokio::time::advance(Duration::from_secs(3 * 60 * 60)).await;
    assert!(
        poll_once(bound.as_mut()).is_some(),
        "a jump past the budget left the write parked"
    );
}

/// The other pump ending *abnormally* arms nothing, however far the clock moves.
///
/// The channel then holds a teardown and never the clean ending, which is what every abnormal
/// ending leaves, and the teardown is the arm that acts on it. This one must stay out of the way,
/// or a tunnel would be cut twice with two different verdicts on the same event. Waiting for the
/// clean ending and nothing else is the whole of that promise, and a mass timer firing is exactly
/// when it would be tested.
#[tokio::test(start_paused = true)]
async fn an_abnormally_ended_pump_arms_no_bound() {
    let budget = Duration::from_secs(180);

    // The shape of a target error and of a client abort: a teardown, and no clean ending.
    for reason in [Teardown::TargetError, Teardown::ClientAbort] {
        let (state, mut rx) = channel();
        state.send_replace(State::TornDown(reason));

        let mut bound = std::pin::pin!(stalled(&mut rx, State::TargetEof, budget));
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
/// Both socket buffers are set small, which also turns off the kernel's autotuning, so a batch of a
/// few hundred kilobytes cannot fit in them and a `writev` has to take part of it.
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

/// The write half the pump holds turns a write of many pieces into one `writev`.
///
/// `write_batch` is correct without it, but it would make one `write` per piece, which is what it
/// exists to stop.
#[tokio::test]
async fn a_tcp_write_half_writes_vectored() {
    use tokio::io::AsyncWrite;

    let (write, _peer) = tcp_pair().await;
    assert!(write.is_write_vectored());
}

/// Every byte of every batch reaches the target, in order, however the kernel splits the writes.
///
/// Each batch is several times what the socket buffers hold, and the target does not read until a
/// batch is parked, so `writev` takes a prefix that ends part-way through a piece over and over.
/// The pieces vary in size, and each byte is numbered, so a piece dropped, repeated or reordered by
/// the trimming changes what the target reads.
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
    // The close line's `to_target_bytes` is this sum (D127): every byte once, however many calls
    // took them.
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

/// A failure the pumps' target I/O meets once, on this thread, when a test asks for it.
///
/// On loopback a write to the target or a read from it fails only after the target's socket has
/// failed, so the target cannot then tell a reset from a plain close. These let a test fail one of
/// them while the target still listens. They exist only in the unit test build, and the pumps call
/// them only there.
pub(super) mod faults {
    use std::cell::Cell;
    use std::io;

    thread_local! {
        static WRITE: Cell<bool> = const { Cell::new(false) };
        static READ: Cell<bool> = const { Cell::new(false) };
    }

    /// The next write to the target on this thread fails.
    pub(in crate::tunnel::tcp::relay) fn fail_the_next_write() {
        WRITE.set(true);
    }

    /// The next read from the target on this thread fails once it has completed.
    pub(in crate::tunnel::tcp::relay) fn fail_the_next_read() {
        READ.set(true);
    }

    /// Called by `write_batch` before it writes.
    pub(in crate::tunnel::tcp::relay) fn write() -> io::Result<()> {
        if WRITE.take() {
            return Err(io::Error::other("an injected write fault"));
        }
        Ok(())
    }

    /// Called by `target_to_client` with what its read returned.
    pub(in crate::tunnel::tcp::relay) fn read(read: io::Result<usize>) -> io::Result<usize> {
        if READ.take() {
            return Err(io::Error::other("an injected read fault"));
        }
        read
    }
}

/// The server's halves of a request stream whose client has sent `wire` and not finished, with the
/// server's connection they are on, the proxy's end of a loopback TCP connection, and the target's
/// end. The client's connection and stream are returned so that they stay open.
async fn tunnel_and_target(
    wire: &[u8],
) -> (
    (
        crate::h3api::Writer,
        crate::h3api::Reader,
        quicapi::Connection,
    ),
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
    let (writer, reader) = crate::h3api::tunnel_halves(server.clone(), server_send, server_recv);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let (proxied, target) = tokio::join!(TcpStream::connect(address), listener.accept());
    (
        (writer, reader, server),
        proxied.expect("connect"),
        target.expect("accept").0,
        (client, send, recv),
    )
}

/// Runs the two pumps as `relay` does, to their end, and returns the state they left.
async fn pump(
    (writer, reader, quic): (
        crate::h3api::Writer,
        crate::h3api::Reader,
        quicapi::Connection,
    ),
    proxied: TcpStream,
) -> State {
    let (tcp_read, tcp_write) = proxied.into_split();
    let state = watch::Sender::new(State::Running);
    let budget = Duration::from_secs(60);
    let (to_target, to_client) = (AtomicU64::new(0), AtomicU64::new(0));
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            super::client_to_target(reader, tcp_write, &state, budget, &to_target),
            super::target_to_client(writer, tcp_read, &state, budget, &quic, &to_client),
        )
    })
    .await
    .expect("both pumps end");
    *state.borrow()
}

/// A write to the target that fails while the client still uploads ends the tunnel with a reset of
/// the target, not a FIN after a cut upload.
///
/// The target's socket is open and has sent nothing, and no FIN has gone to it, so the proxy's
/// socket is in ESTABLISHED when it closes, and an armed reset is sent on Linux and macOS alike.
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

/// A read from the target that fails while the client still uploads ends the tunnel with a reset of
/// the target.
///
/// The upload pump is parked on the client's next chunk when the other pump raises the teardown,
/// and its return is what closes the target's socket. The proxy has read the one byte the target
/// sent and sent no FIN, so the reset is the armed one, on Linux and macOS alike.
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

/// Every read is offered a full-sized window, whatever the reads before it took out of the block.
///
/// The steps are the relay's own: the window is reserved, the header room is written, and the read
/// lands behind it. The sizes are the ones a relay meets: a one-byte push, a small record, an
/// MTU-sized segment, and a read that fills the window exactly. The frozen pieces are held for the
/// whole run because that is what a tunnel does (quinn keeps each until the segment carrying it is
/// acknowledged), and holding them is what stops `reserve` from quietly reusing the block they came
/// out of.
#[test]
fn every_read_is_offered_a_full_window() {
    let mut buf = BytesMut::with_capacity(RELAY_BUF_SIZE);
    let mut held = Vec::new();

    for size in [1usize, 64, 100, 1460, RELAY_BUF_SIZE - DATA_HEADER_ROOM]
        .into_iter()
        .cycle()
        .take(100)
    {
        ready_for_read(&mut buf);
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

/// Consecutive reads come out of one block, so what a tunnel pins is bounded by the bytes in flight
/// rather than by how small its reads are.
///
/// A hundred bytes a read is a shape a fresh block per read would amplify most
/// ([`RELAY_BLOCK_SIZE`]). Counting blocks by the pointer `reserve` hands back is what catches a
/// block replaced early, whichever of the two constants moved to cause it.
#[test]
fn consecutive_reads_come_out_of_one_block() {
    const READ: usize = 100;
    const RELAYED: usize = 1024 * 1024;
    /// What a block must carry before it may be replaced.
    ///
    /// Spelled out rather than taken from the constants on purpose: a bound derived from
    /// `RELAY_BLOCK_SIZE` holds whatever that constant is set to, and the size is half of what is
    /// being pinned here. `it_relay_memory` counts allocations end to end and is content with a 20
    /// KiB block, which is the hole this closes.
    const CARRIED: usize = 48 * 1024;

    let mut buf = BytesMut::with_capacity(RELAY_BUF_SIZE);
    let mut held = Vec::new();
    let mut base = buf.as_ptr();
    let mut blocks = 1usize;
    let mut relayed = 0usize;

    while relayed < RELAYED {
        ready_for_read(&mut buf);
        if !std::ptr::eq(buf.as_ptr(), base) {
            blocks += 1;
        }

        buf.resize(DATA_HEADER_ROOM + READ, 0);
        held.push(buf.split().freeze());
        // Where the next read will land: still inside this block until `ready_for_read` has to go
        // and find another one.
        base = buf.as_ptr();
        relayed += READ;
    }

    assert_eq!(
        RELAY_BLOCK_SIZE - RELAY_BUF_SIZE,
        CARRIED,
        "a block no longer carries what the count below is measured against"
    );

    // What a block carries is counted in bytes used, and each read uses its header room as well as
    // its payload.
    let used = RELAYED / READ * (DATA_HEADER_ROOM + READ);
    // Two blocks over the arithmetic: the 16 KiB one a tunnel starts with, and however far into the
    // last one the run happened to stop.
    let ceiling = used / CARRIED + 2;
    assert!(
        blocks <= ceiling,
        "{RELAYED} bytes of {READ}-byte reads used {used} bytes of block and pinned \
             {blocks} blocks, over the {ceiling} that carrying {CARRIED} bytes of each allows"
    );
}

/// An idle `target_to_client` pump whose target never sends bytes completes cleanly on both client
/// STOP_SENDING and an external teardown without stalling.
#[tokio::test]
async fn an_idle_target_to_client_pump_ends_cleanly_without_target_bytes() {
    // Client stops reading before the target ever becomes readable.
    let ((writer, _reader, quic), proxied, mut target, (_client, _send, mut recv)) =
        tunnel_and_target(&[0x00, 0x00]).await;
    let (tcp_read, tcp_write) = proxied.into_split();
    let state = watch::Sender::new(State::Running);
    let carried = AtomicU64::new(0);
    recv.stop(0u32.into()).expect("stop reading");

    tokio::time::timeout(
        Duration::from_secs(5),
        super::target_to_client(
            writer,
            tcp_read,
            &state,
            Duration::from_secs(60),
            &quic,
            &carried,
        ),
    )
    .await
    .expect("target_to_client exits on client stop");
    assert_eq!(*state.borrow(), State::TornDown(Teardown::ClientAbort));
    assert_eq!(carried.load(Ordering::Relaxed), 0);
    // Match `UploadHalf::drop`: forget the write half so Tokio does not call `shutdown(SHUT_WR)`
    // and send a FIN ahead of the `SO_LINGER=0` close (`tcp_need_reset()` excludes `FIN_WAIT_2` on
    // Linux).
    tcp_write.forget();
    the_target_reads_a_reset(&mut target).await;

    // External teardown raised before the target ever becomes readable.
    let ((writer, _reader, quic), proxied, _target, _client) =
        tunnel_and_target(&[0x00, 0x00]).await;
    let (tcp_read, _tcp_write) = proxied.into_split();
    let state = watch::Sender::new(State::Running);
    let carried = AtomicU64::new(0);
    state.send_replace(State::TornDown(Teardown::TargetError));

    tokio::time::timeout(
        Duration::from_secs(5),
        super::target_to_client(
            writer,
            tcp_read,
            &state,
            Duration::from_secs(60),
            &quic,
            &carried,
        ),
    )
    .await
    .expect("target_to_client exits on teardown");
    assert_eq!(carried.load(Ordering::Relaxed), 0);
}

// -----------------------------------------------------------------------
// Exhaustive BFS model check of TCP relay close semantics (D49, D87, D147, D169)
// -----------------------------------------------------------------------

/// Exhaustively explores the two-pump TCP relay close state machine across RFC 9114 §4.4
/// half-close, target I/O error, client reset / `STOP_SENDING`, half-close write-stall timeout,
/// and post-EOF QUIC ACK delivery vs silence-timeout interleavings.
#[test]
fn model_check_tcp_relay_close_state_machine() {
    use std::collections::{BTreeSet, VecDeque};

    use crate::h3api::Code;

    /// Ordered mirror of `super::State` for `BTreeSet` state deduplication.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum SharedState {
        Running,
        ClientFinished,
        TargetEof,
        TornDownClientAbort,
        TornDownTargetError,
    }

    impl SharedState {
        fn into_relay(self) -> State {
            match self {
                Self::Running => State::Running,
                Self::ClientFinished => State::ClientFinished,
                Self::TargetEof => State::TargetEof,
                Self::TornDownClientAbort => State::TornDown(Teardown::ClientAbort),
                Self::TornDownTargetError => State::TornDown(Teardown::TargetError),
            }
        }

        fn teardown(self) -> Option<Teardown> {
            match self {
                Self::TornDownClientAbort => Some(Teardown::ClientAbort),
                Self::TornDownTargetError => Some(Teardown::TargetError),
                _ => None,
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum UploadPhase {
        Reading,
        Writing,
        ExitedCleanFin,
        ExitedClientAborted,
        ExitedStoppedClientAbort,
        ExitedStoppedTargetError,
    }

    impl UploadPhase {
        fn is_active(self) -> bool {
            matches!(self, Self::Reading | Self::Writing)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum ResponsePhase {
        Reading,
        Writing,
        WaitingAck,
        ExitedCleanAck,
        ExitedFinishedThenClientAbort,
        ExitedClientLeft,
        ExitedResetClientAbort,
        ExitedResetTargetError,
    }

    impl ResponsePhase {
        fn is_active(self) -> bool {
            matches!(self, Self::Reading | Self::Writing | Self::WaitingAck)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum WireCode {
        None,
        ConnectError,
        RequestCancelled,
    }

    impl WireCode {
        fn from_teardown(reason: Teardown) -> Self {
            match reason.code() {
                c if c == Code::H3_CONNECT_ERROR => Self::ConnectError,
                c if c == Code::H3_REQUEST_CANCELLED => Self::RequestCancelled,
                other => panic!("unexpected teardown code {other:?}"),
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    struct RelayModel {
        shared: SharedState,
        upload: UploadPhase,
        response: ResponsePhase,
        target_fin_sent: bool,
        target_reset_armed: bool,
        h3_resp_finished: bool,
        h3_resp_reset: WireCode,
        h3_req_stop_code: WireCode,
    }

    let initial = RelayModel {
        shared: SharedState::Running,
        upload: UploadPhase::Reading,
        response: ResponsePhase::Reading,
        target_fin_sent: false,
        target_reset_armed: false,
        h3_resp_finished: false,
        h3_resp_reset: WireCode::None,
        h3_req_stop_code: WireCode::None,
    };

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(initial);
    queue.push_back(initial);

    let mut terminal_count = 0usize;
    let mut saw_clean_both_fin = false;
    let mut saw_half_close_parked_read = false;
    let mut saw_target_error_after_resp_finish = false;

    while let Some(s) = queue.pop_front() {
        // Invariant 1: Clean client FIN shuts down target write without aborting target read.
        assert_eq!(s.target_fin_sent, s.upload == UploadPhase::ExitedCleanFin);
        if s.upload == UploadPhase::ExitedCleanFin && s.response == ResponsePhase::Reading {
            saw_half_close_parked_read = true;
            assert!(
                !s.target_reset_armed,
                "clean client FIN must not arm target reset while target read is parked: {s:?}"
            );
        }

        // Invariant 2: Once the HTTP/3 response stream has cleanly finished (target EOF), a target
        // error on the upload side never resets the response stream with H3_CONNECT_ERROR.
        if s.h3_resp_finished {
            assert_ne!(
                s.h3_resp_reset,
                WireCode::ConnectError,
                "already-finished response must never be reset with H3_CONNECT_ERROR: {s:?}"
            );
        }
        if s.h3_resp_finished && s.shared == SharedState::TornDownTargetError {
            saw_target_error_after_resp_finish = true;
        }

        // Invariant 3: Client abort or target error wire codes match `Teardown::code` (RFC 9114
        // §4.4, D49).
        if s.upload == UploadPhase::ExitedStoppedClientAbort {
            assert_eq!(s.h3_req_stop_code, WireCode::RequestCancelled);
            assert!(s.target_reset_armed);
        }
        if s.upload == UploadPhase::ExitedStoppedTargetError {
            assert_eq!(s.h3_req_stop_code, WireCode::ConnectError);
            assert!(s.target_reset_armed);
        }
        if s.response == ResponsePhase::ExitedResetClientAbort {
            assert_eq!(s.h3_resp_reset, WireCode::RequestCancelled);
        }
        if s.response == ResponsePhase::ExitedResetTargetError {
            assert_eq!(s.h3_resp_reset, WireCode::ConnectError);
        }

        let mut next_states = Vec::new();

        // --- Upload pump (`client_to_target`) transitions ---
        match s.upload {
            UploadPhase::Reading => {
                if let Some(reason) = s.shared.teardown() {
                    // Biased `torn_down` arm wins whenever a teardown is already on the channel.
                    let mut n = s;
                    n.upload = match reason {
                        Teardown::ClientAbort => UploadPhase::ExitedStoppedClientAbort,
                        Teardown::TargetError => UploadPhase::ExitedStoppedTargetError,
                    };
                    n.target_reset_armed = true;
                    n.h3_req_stop_code = WireCode::from_teardown(reason);
                    next_states.push(n);
                } else {
                    // Client sends DATA -> enters Writing.
                    let mut n_data = s;
                    n_data.upload = UploadPhase::Writing;
                    next_states.push(n_data);

                    // Client sends clean FIN (`Ok(None)`) -> sets ClientFinished + shutdown(Write).
                    let mut n_fin = s;
                    n_fin.shared = SharedState::ClientFinished;
                    n_fin.upload = UploadPhase::ExitedCleanFin;
                    n_fin.target_fin_sent = true;
                    next_states.push(n_fin);

                    // Client resets request stream (`Err`) -> ClientAbort + UploadHalf drop RST.
                    let mut n_rst = s;
                    n_rst.shared = SharedState::TornDownClientAbort;
                    n_rst.upload = UploadPhase::ExitedClientAborted;
                    n_rst.target_reset_armed = true;
                    next_states.push(n_rst);
                }
            }
            UploadPhase::Writing => {
                if let Some(reason) = s.shared.teardown() {
                    let mut n = s;
                    n.upload = match reason {
                        Teardown::ClientAbort => UploadPhase::ExitedStoppedClientAbort,
                        Teardown::TargetError => UploadPhase::ExitedStoppedTargetError,
                    };
                    n.target_reset_armed = true;
                    n.h3_req_stop_code = WireCode::from_teardown(reason);
                    next_states.push(n);
                } else {
                    // Target accepts write -> back to Reading.
                    let mut n_ok = s;
                    n_ok.upload = UploadPhase::Reading;
                    next_states.push(n_ok);

                    // Target write I/O error -> raise TargetError + UploadHalf drop RST + stop.
                    let mut n_err = s;
                    n_err.shared = SharedState::TornDownTargetError;
                    n_err.upload = UploadPhase::ExitedStoppedTargetError;
                    n_err.target_reset_armed = true;
                    n_err.h3_req_stop_code = WireCode::ConnectError;
                    next_states.push(n_err);

                    // Client RESET_STREAM while write is parked (`reader.reset_by_peer`).
                    let mut n_rst = s;
                    n_rst.shared = SharedState::TornDownClientAbort;
                    n_rst.upload = UploadPhase::ExitedClientAborted;
                    n_rst.target_reset_armed = true;
                    next_states.push(n_rst);

                    // Half-close write-progress timer fires ONLY when `shared == TargetEof`.
                    if s.shared == SharedState::TargetEof {
                        let mut n_stall = s;
                        n_stall.shared = SharedState::TornDownTargetError;
                        n_stall.upload = UploadPhase::ExitedStoppedTargetError;
                        n_stall.target_reset_armed = true;
                        n_stall.h3_req_stop_code = WireCode::ConnectError;
                        next_states.push(n_stall);
                    }
                }
            }
            _ => {}
        }

        // --- Response pump (`target_to_client`) transitions ---
        match s.response {
            ResponsePhase::Reading => {
                if let Some(reason) = s.shared.teardown() {
                    let mut n = s;
                    n.response = match reason {
                        Teardown::ClientAbort => ResponsePhase::ExitedResetClientAbort,
                        Teardown::TargetError => ResponsePhase::ExitedResetTargetError,
                    };
                    n.h3_resp_reset = WireCode::from_teardown(reason);
                    next_states.push(n);
                } else {
                    // Target sends DATA -> enters Writing.
                    let mut n_data = s;
                    n_data.response = ResponsePhase::Writing;
                    next_states.push(n_data);

                    // Target sends EOF (`Ok(0)`) -> `send_if_modified(Running -> TargetEof)`,
                    // `writer.finish()`, enters WaitingAck.
                    let mut n_eof = s;
                    if n_eof.shared == SharedState::Running {
                        n_eof.shared = SharedState::TargetEof;
                    }
                    n_eof.response = ResponsePhase::WaitingAck;
                    n_eof.h3_resp_finished = true;
                    next_states.push(n_eof);

                    // Target read I/O error -> raise TargetError + writer.reset(H3_CONNECT_ERROR).
                    let mut n_err = s;
                    n_err.shared = SharedState::TornDownTargetError;
                    n_err.response = ResponsePhase::ExitedResetTargetError;
                    n_err.h3_resp_reset = WireCode::ConnectError;
                    next_states.push(n_err);

                    // Client sends STOP_SENDING while read is parked (including half-close
                    // parked-read, D87) -> `client_left` arms RST + raises ClientAbort.
                    let mut n_stop = s;
                    n_stop.shared = SharedState::TornDownClientAbort;
                    n_stop.response = ResponsePhase::ExitedClientLeft;
                    n_stop.target_reset_armed = true;
                    next_states.push(n_stop);
                    // Deliberately NO timer expiry while parked in Reading (half-close persistence).
                }
            }
            ResponsePhase::Writing => {
                if let Some(reason) = s.shared.teardown() {
                    let mut n = s;
                    n.response = match reason {
                        Teardown::ClientAbort => ResponsePhase::ExitedResetClientAbort,
                        Teardown::TargetError => ResponsePhase::ExitedResetTargetError,
                    };
                    n.h3_resp_reset = WireCode::from_teardown(reason);
                    next_states.push(n);
                } else {
                    // Client accepts DATA -> back to Reading.
                    let mut n_ok = s;
                    n_ok.response = ResponsePhase::Reading;
                    next_states.push(n_ok);

                    // Client sends STOP_SENDING / send fails -> `client_left`.
                    let mut n_stop = s;
                    n_stop.shared = SharedState::TornDownClientAbort;
                    n_stop.response = ResponsePhase::ExitedClientLeft;
                    n_stop.target_reset_armed = true;
                    next_states.push(n_stop);

                    // Half-close write-progress timer fires ONLY when `shared == ClientFinished`.
                    if s.shared == SharedState::ClientFinished {
                        let mut n_stall = s;
                        n_stall.shared = SharedState::TornDownClientAbort;
                        n_stall.response = ResponsePhase::ExitedResetClientAbort;
                        n_stall.target_reset_armed = true;
                        n_stall.h3_resp_reset = WireCode::RequestCancelled;
                        next_states.push(n_stall);
                    }
                }
            }
            ResponsePhase::WaitingAck => {
                if s.shared == SharedState::TornDownClientAbort {
                    // `Teardown::ClientAbort = torn_down(...) => return` (does not reset finished
                    // response stream).
                    let mut n = s;
                    n.response = ResponsePhase::ExitedFinishedThenClientAbort;
                    next_states.push(n);
                } else {
                    // QUIC ACK delivery completes -> clean return.
                    let mut n_ack = s;
                    n_ack.response = ResponsePhase::ExitedCleanAck;
                    next_states.push(n_ack);

                    // Client sends STOP_SENDING before FIN ACK -> `client_left`.
                    let mut n_stop = s;
                    n_stop.shared = SharedState::TornDownClientAbort;
                    n_stop.response = ResponsePhase::ExitedClientLeft;
                    n_stop.target_reset_armed = true;
                    next_states.push(n_stop);

                    // Silence timeout fires ONLY once upload has ended (`ClientFinished` or
                    // `TornDown(TargetError)`), raising `ClientAbort` and resetting writer with
                    // `H3_REQUEST_CANCELLED`.
                    if matches!(
                        s.shared,
                        SharedState::ClientFinished | SharedState::TornDownTargetError
                    ) {
                        let mut n_silent = s;
                        n_silent.shared = SharedState::TornDownClientAbort;
                        n_silent.response = ResponsePhase::ExitedResetClientAbort;
                        n_silent.h3_resp_reset = WireCode::RequestCancelled;
                        next_states.push(n_silent);
                    }
                }
            }
            _ => {}
        }

        if next_states.is_empty() {
            // Terminal state: neither pump may remain active!
            assert!(
                !s.upload.is_active() && !s.response.is_active(),
                "deadlocked or leaked active pump in terminal state: {s:?}"
            );
            assert_ne!(
                s.shared.into_relay(),
                State::Running,
                "terminal state cannot leave shared channel in Running: {s:?}"
            );
            if s.upload == UploadPhase::ExitedCleanFin
                && s.response == ResponsePhase::ExitedCleanAck
            {
                saw_clean_both_fin = true;
                assert!(matches!(
                    s.shared,
                    SharedState::ClientFinished | SharedState::TargetEof
                ));
                assert!(!s.target_reset_armed);
                assert_eq!(s.h3_resp_reset, WireCode::None);
                assert_eq!(s.h3_req_stop_code, WireCode::None);
            }
            // Any terminal state with ClientAbort must have armed target reset unless both FINs
            // already crossed and delivery went silent after clean upload FIN.
            if s.shared == SharedState::TornDownClientAbort
                && !(s.upload == UploadPhase::ExitedCleanFin
                    && s.response == ResponsePhase::ExitedResetClientAbort
                    && s.h3_resp_finished)
            {
                assert!(
                    s.target_reset_armed,
                    "client abort must arm target socket reset: {s:?}"
                );
            }
            terminal_count += 1;
        } else {
            // Whenever a teardown is on the channel and a pump is still active, at least one
            // transition must strictly drain an active pump (no teardown leak).
            if s.shared.teardown().is_some() && (s.upload.is_active() || s.response.is_active()) {
                assert!(
                    next_states.iter().any(|n| {
                        (s.upload.is_active() && !n.upload.is_active())
                            || (s.response.is_active() && !n.response.is_active())
                    }),
                    "active pump failed to drain under teardown: {s:?}"
                );
            }
            for next in next_states {
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }

    assert!(visited.len() > 20, "expected rich reachable state graph");
    assert!(terminal_count > 5, "expected multiple terminal close paths");
    assert!(saw_clean_both_fin, "clean bidirectional FIN path reached");
    assert!(
        saw_half_close_parked_read,
        "half-close parked-read state reached"
    );
    assert!(
        saw_target_error_after_resp_finish,
        "target error after clean response EOF reached"
    );
}
