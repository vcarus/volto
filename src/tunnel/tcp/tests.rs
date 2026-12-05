use super::{
    CONNECT_FAILED, RELAY_BLOCK_SIZE, RELAY_BUF_SIZE, State, Teardown, WRITE_BATCH_PIECES,
    ready_for_read, split_authority, stalled, write_batch,
};
use crate::h3api::DATA_HEADER_ROOM;
use crate::quicapi;
use crate::tunnel::poll_once;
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
        ready_for_read(&mut buf);
        if !std::ptr::eq(buf.as_ptr(), base) {
            blocks += 1;
        }

        buf.resize(DATA_HEADER_ROOM + READ, 0);
        held.push(buf.split().freeze());
        // Where the next read will land: still inside this block until
        // `ready_for_read` has to go and find another one.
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

// -----------------------------------------------------------------------
// The 200 before the connect (D135)
// -----------------------------------------------------------------------
//
// `establish` on a live loopback request stream, with a dial step the test
// holds shut until it opens a gate. The gate, not a timer, decides when the
// target answers, so "the 200 is out before the target has answered" is an
// order the test fixes rather than a race it hopes to win.

/// The 200 as this server writes it: a HEADERS frame (type 0x01) of three
/// bytes, the two-byte QPACK prefix of an empty dynamic table, then the static
/// table's `:status 200` (index 25, RFC 9204 Appendix A) as an indexed field
/// line, 0xc0 | 25.
const ANSWERED_200: [u8; 5] = [0x01, 0x03, 0x00, 0x00, 0xd9];

/// The wait for anything that should happen promptly on loopback.
const PROMPTLY: Duration = Duration::from_secs(10);

/// What a setup test works on: the connection's context, the request stream
/// as `establish` receives it, and the client's end of that stream, whose
/// connection is kept so that it stays open.
struct Setup {
    ctx: crate::tunnel::Context,
    stream: crate::h3api::Stream,
    send: quicapi::SendStream,
    recv: quicapi::RecvStream,
    _client: quicapi::Connection,
}

/// A request stream on a live loopback connection, and the context of that
/// connection under `limits`, the keys of a `[limits]` table. Loopback targets
/// are allowed, as `tests/common`'s `ALLOW_PRIVATE` allows them.
///
/// The client opens the stream with an empty DATA frame, which carries
/// nothing to the target and makes the stream exist for the server. With
/// `stop_first`, the client also stops reading the response before the
/// stream is handed over, and the server has received that STOP_SENDING by
/// then, so the write of any answer fails.
async fn setup(limits: &str, stop_first: bool) -> Setup {
    setup_on(
        crate::quic::tests::default_loopback_pair().await,
        limits,
        stop_first,
    )
    .await
}

/// [`setup`] on the connection `(client, server)`.
async fn setup_on(
    (client, server): (quicapi::Connection, quicapi::Connection),
    limits: &str,
    stop_first: bool,
) -> Setup {
    let config: crate::config::Config = toml::from_str(&format!(
        "[server]\nlisten = \"127.0.0.1:0\"\ncert = \"unused.pem\"\nkey = \"unused.pem\"\n\
         [security]\nallow_private_networks = true\n[limits]\n{limits}"
    ))
    .expect("the test configuration must parse");
    let (mut send, mut recv) = client.open_bi().await.expect("open a request stream");
    send.write_all(&[0x00, 0x00])
        .await
        .expect("write an empty DATA frame");
    if stop_first {
        recv.stop(quicapi::VarInt::from_u32(0))
            .expect("stop the response direction");
    }
    let (server_send, server_recv) = server.accept_bi().await.expect("accept the stream");
    if stop_first {
        let stopped = tokio::time::timeout(PROMPTLY, server_send.stopped())
            .await
            .expect("the STOP_SENDING reaches the server");
        assert!(
            stopped.is_ok(),
            "the client stopped the stream: {stopped:?}"
        );
    }
    let stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);

    let ctx = crate::tunnel::Context::new(
        std::sync::Arc::new(crate::tunnel::Generation::new(std::sync::Arc::new(config))),
        server,
        crate::h3api::PeerSettings::for_tests(true),
        crate::net::ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS).per_connection(),
        std::sync::Arc::default(),
        std::sync::Arc::new(AtomicU64::new(0)),
        std::sync::Arc::new(crate::tunnel::FailedSetups::default()),
        crate::quic::AuthGate::closed(),
    );
    Setup {
        ctx,
        stream,
        send,
        recv,
        _client: client,
    }
}

/// What the gated dial does once its gate opens.
#[derive(Clone, Copy)]
enum Then {
    /// Connects to the address it was given.
    Connects,
    /// Fails as a port nobody listens on fails.
    Refuses,
}

/// A dial step that counts its calls, waits for a permit of `gate`, and then
/// does what `then` says.
fn gated_dial<'a>(
    gate: &'a std::sync::Arc<tokio::sync::Semaphore>,
    calls: &'a std::cell::Cell<usize>,
    then: Then,
) -> impl Fn(SocketAddr) -> std::pin::Pin<Box<dyn Future<Output = io::Result<TcpStream>>>> + 'a {
    move |address| {
        calls.set(calls.get() + 1);
        let gate = gate.clone();
        Box::pin(async move {
            let _permit = gate.acquire().await.expect("the gate stays open");
            match then {
                Then::Connects => TcpStream::connect(address).await,
                Then::Refuses => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
            }
        })
    }
}

/// Reads the client's next bytes, which must be the 200 and nothing else.
async fn reads_the_200(recv: &mut quicapi::RecvStream, what: &str) {
    let mut answer = [0u8; ANSWERED_200.len()];
    tokio::time::timeout(Duration::from_secs(3), recv.read_exact(&mut answer))
        .await
        .unwrap_or_else(|_| panic!("{what}: no 200 reached the client"))
        .expect("read the 200");
    assert_eq!(answer, ANSWERED_200, "{what}: the response is the 200");
}

/// Asserts that both halves of the client's request stream were ended with
/// H3_CONNECT_ERROR: the response direction reset, the upload stopped.
async fn ends_with_connect_error(send: &quicapi::SendStream, recv: &mut quicapi::RecvStream) {
    let connect_error = crate::h3api::Code::H3_CONNECT_ERROR.value();
    let next = tokio::time::timeout(PROMPTLY, recv.read_chunk(usize::MAX, true))
        .await
        .expect("the response direction ends");
    match next {
        Err(quicapi::ReadError::Reset(code)) => assert_eq!(code.into_inner(), connect_error),
        other => panic!("after the 200 the response must be reset, not {other:?}"),
    }
    let stopped = tokio::time::timeout(PROMPTLY, send.stopped())
        .await
        .expect("the upload is stopped");
    assert_eq!(
        stopped.ok().flatten().map(quicapi::VarInt::into_inner),
        Some(connect_error),
        "the upload must be stopped with the code the response was reset with"
    );
}

/// With the key on, the default, the 200 reaches the client while the dial
/// is still held, and the tunnel is established once the target answers.
#[tokio::test]
async fn the_200_goes_out_before_the_target_answers() {
    let Setup {
        ctx,
        mut stream,
        mut recv,
        ..
    } = setup("", false).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let authority = listener.local_addr().expect("address").to_string();
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let calls = std::cell::Cell::new(0);

    let (tcp, ()) = tokio::join!(
        super::establish(
            &authority,
            &mut stream,
            &ctx,
            gated_dial(&gate, &calls, Then::Connects)
        ),
        async {
            reads_the_200(&mut recv, "with the dial held").await;
            gate.add_permits(1);
        },
    );

    let tcp = tcp.expect("the target answered once the gate opened");
    assert_eq!(tcp.peer_addr().ok(), listener.local_addr().ok());
    assert_eq!(calls.get(), 1, "one address, one dial");
}

/// Bytes the client sends after the 200 and before the target answers reach
/// the target, in order, once it does.
///
/// They wait in the QUIC stream's receive window: nothing reads the request
/// stream until the relay splits it.
#[tokio::test]
async fn bytes_sent_behind_the_200_reach_the_target_in_order() {
    let Setup {
        ctx,
        mut stream,
        mut send,
        mut recv,
        ..
    } = setup("", false).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let authority = listener.local_addr().expect("address").to_string();
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let calls = std::cell::Cell::new(0);

    let (tcp, ()) = tokio::join!(
        super::establish(
            &authority,
            &mut stream,
            &ctx,
            gated_dial(&gate, &calls, Then::Connects)
        ),
        async {
            reads_the_200(&mut recv, "with the dial held").await;
            // Two DATA frames, the first bytes a client sends once it has
            // its 200, while the target has not answered yet.
            send.write_all(&[0x00, 0x06, b'f', b'i', b'r', b's', b't', b' '])
                .await
                .expect("send the first frame");
            send.write_all(&[0x00, 0x06, b's', b'e', b'c', b'o', b'n', b'd'])
                .await
                .expect("send the second frame");
            gate.add_permits(1);
        },
    );
    let tcp = tcp.expect("the target answered once the gate opened");

    let relayed = tokio::time::timeout(PROMPTLY, async {
        tokio::join!(super::relay(&authority, stream, tcp, &ctx), async {
            let (mut target, _) = listener.accept().await.expect("accept");
            let mut received = [0u8; 12];
            tokio::io::AsyncReadExt::read_exact(&mut target, &mut received)
                .await
                .expect("the target reads the client's bytes");
            assert_eq!(&received, b"first second");
            // The target hangs up and the client finishes: both
            // directions end and the relay returns.
            drop(target);
            send.finish().expect("finish the upload");
        })
    })
    .await;
    assert!(relayed.is_ok(), "the relay ended");
}

/// A dial that fails after the 200 ends the stream with H3_CONNECT_ERROR on
/// both halves, sends no other status, and is counted as a failed connect.
#[tokio::test]
async fn a_connect_that_fails_after_the_200_ends_both_halves_with_connect_error() {
    let Setup {
        ctx,
        mut stream,
        send,
        mut recv,
        ..
    } = setup("", false).await;
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let calls = std::cell::Cell::new(0);

    let (tcp, ()) = tokio::join!(
        super::establish(
            "127.0.0.1:9",
            &mut stream,
            &ctx,
            gated_dial(&gate, &calls, Then::Refuses)
        ),
        async {
            reads_the_200(&mut recv, "with the dial held").await;
            gate.add_permits(1);
        },
    );

    assert!(tcp.is_none(), "a refused dial establishes nothing");
    ends_with_connect_error(&send, &mut recv).await;
    let (resolves, connects, _) = ctx.failed_setups.read();
    assert_eq!(
        (resolves, connects),
        (0, 1),
        "one failed connect is counted"
    );
}

/// The budget ending after the 200 ends the stream the same way.
///
/// One second of `connect_timeout` and a dial that never completes, on the
/// real clock: the QUIC connection under the stream runs timers of its own.
#[tokio::test]
async fn the_budget_ending_after_the_200_ends_both_halves_with_connect_error() {
    let Setup {
        ctx,
        mut stream,
        send,
        mut recv,
        ..
    } = setup("connect_timeout = 1", false).await;
    let started = tokio::time::Instant::now();

    let (tcp, ()) = tokio::join!(
        super::establish("127.0.0.1:9", &mut stream, &ctx, |_| {
            std::future::pending::<io::Result<TcpStream>>()
        }),
        reads_the_200(&mut recv, "with the dial in flight"),
    );

    assert!(
        tcp.is_none(),
        "a dial that never answers establishes nothing"
    );
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "the budget, not something sooner, ended the setup"
    );
    ends_with_connect_error(&send, &mut recv).await;
    assert_eq!(ctx.failed_setups.read().1, 1);
}

/// A 200 that cannot be written starts no dial.
#[tokio::test]
async fn a_200_that_is_not_sent_dials_nothing() {
    let Setup {
        ctx, mut stream, ..
    } = setup("", true).await;
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let calls = std::cell::Cell::new(0);

    let tcp = tokio::time::timeout(
        PROMPTLY,
        super::establish(
            "127.0.0.1:9",
            &mut stream,
            &ctx,
            gated_dial(&gate, &calls, Then::Refuses),
        ),
    )
    .await
    .expect("the setup ends");

    assert!(tcp.is_none());
    assert_eq!(calls.get(), 0, "a 200 that did not land must dial nothing");
    assert_eq!(
        ctx.failed_setups.read().1,
        0,
        "no connect was tried, so none failed"
    );
}

/// With the key off, RFC 9114 §4.4's order: nothing is on the stream while
/// the dial is held, and a dial that fails is answered with a status, which
/// is a HEADERS frame and not a reset.
#[tokio::test]
async fn with_the_key_off_the_status_follows_the_connect() {
    let Setup {
        ctx,
        mut stream,
        mut recv,
        ..
    } = setup("answer_before_connect = false", false).await;
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let calls = std::cell::Cell::new(0);

    let (tcp, ()) = tokio::join!(
        super::establish(
            "127.0.0.1:9",
            &mut stream,
            &ctx,
            gated_dial(&gate, &calls, Then::Refuses)
        ),
        async {
            let mut byte = [0u8; 1];
            let early =
                tokio::time::timeout(Duration::from_millis(300), recv.read_exact(&mut byte)).await;
            assert!(early.is_err(), "nothing may be sent before the connect");
            gate.add_permits(1);
        },
    );

    assert!(tcp.is_none());
    let mut kind = [0u8; 1];
    tokio::time::timeout(PROMPTLY, recv.read_exact(&mut kind))
        .await
        .expect("the refusal arrives")
        .expect("the refusal is a frame, not a reset");
    assert_eq!(kind, [0x01], "the refusal is a HEADERS frame");
    assert_eq!(ctx.failed_setups.read().1, 1);
}

/// A loopback connection whose client grants four bytes of window per stream
/// and reads nothing, as `tests/it_setup_under_load.rs` builds one. A 200 is a
/// HEADERS frame of five bytes ([`ANSWERED_200`]), so its write stays one byte
/// short and parks.
async fn narrow_loopback_pair() -> (quicapi::Connection, quicapi::Connection) {
    let (server_config, mut client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let mut transport = quicapi::TransportConfig::default();
    transport.stream_receive_window(4u32.into());
    client_config.transport_config(std::sync::Arc::new(transport));

    let bind = "127.0.0.1:0".parse().expect("bind address");
    let server = quicapi::Endpoint::server(server_config, bind).expect("server endpoint");
    let address = server.local_addr().expect("local address");
    let mut client = quicapi::Endpoint::client(bind).expect("client endpoint");
    client.set_default_client_config(client_config);
    let (connection, accepted) = tokio::join!(
        client
            .connect(address, "localhost")
            .expect("start connecting"),
        async {
            server
                .accept()
                .await
                .expect("an incoming connection")
                .await
                .expect("the server side of the handshake")
        }
    );
    (
        connection.expect("the client side of the handshake"),
        accepted,
    )
}

/// With the key off, a setup cut while its 200 is being written closes the
/// target it reached with a reset, as RFC 9114 §4.4 asks for a stream that
/// ends under a tunnel, and not with a FIN.
///
/// The client's window holds the 200 one byte short, so the write parks after
/// the target has accepted. Dropping the setup there is what `conn::handle`
/// does to its request tasks when the connection ends.
#[tokio::test]
async fn a_setup_cut_while_its_200_is_written_resets_the_target() {
    let Setup {
        ctx,
        mut stream,
        send: _send,
        recv: _recv,
        _client,
    } = setup_on(
        narrow_loopback_pair().await,
        "answer_before_connect = false",
        false,
    )
    .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let authority = listener.local_addr().expect("address").to_string();

    let mut setup = Box::pin(super::establish(
        &authority,
        &mut stream,
        &ctx,
        TcpStream::connect,
    ));
    let mut target = tokio::select! {
        tcp = &mut setup => panic!("the setup ended before the target accepted: {tcp:?}"),
        accepted = tokio::time::timeout(PROMPTLY, listener.accept()) => {
            accepted.expect("the target is dialled").expect("accept").0
        }
    };
    let parked = tokio::time::timeout(Duration::from_millis(300), &mut setup).await;
    assert!(
        parked.is_err(),
        "the 200 fitted the client's window, so nothing was cut while it was written: {parked:?}"
    );
    drop(setup);

    the_target_reads_a_reset(&mut target).await;
}
