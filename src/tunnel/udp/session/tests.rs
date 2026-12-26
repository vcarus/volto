use std::time::Duration;

use super::*;
use crate::tunnel::udp::block;

// -----------------------------------------------------------------------
// The idle deadline
// -----------------------------------------------------------------------

/// A timer set for `deadline`, as a session's is when it starts.
fn timer_at(deadline: tokio::time::Instant) -> Pin<Box<tokio::time::Sleep>> {
    Box::pin(tokio::time::sleep_until(deadline))
}

/// A source the peer keeps ready must not carry a session past its deadline.
///
/// The regression this exists for: `timeout_at` polls the future it wraps first and returns its
/// value without consulting the clock, so a peer that always had another payload queued was never
/// measured against the deadline at all. A thousand ready polls is a flood in miniature, and not
/// one of them may buy the session a step. A clock that then jumps hours past the deadline, as a
/// resumed VM's does, lands on the same answer.
#[tokio::test(start_paused = true)]
async fn a_source_that_is_always_ready_does_not_step_over_the_deadline() {
    let budget = Duration::from_secs(180);
    let deadline = tokio::time::Instant::now() + budget;

    // The deadline itself is already late enough: the comparison is `>=`, so a session does not get
    // one more pass for landing exactly on it.
    tokio::time::advance(budget).await;

    for step in 0..1000 {
        assert_eq!(
            before_deadline(
                tokio::time::Instant::now(),
                deadline,
                timer_at(deadline).as_mut(),
                std::future::ready(())
            )
            .await,
            None,
            "a peer with another packet always ready stepped over the deadline at {step}"
        );
    }

    tokio::time::advance(Duration::from_secs(3 * 60 * 60)).await;
    assert_eq!(
        before_deadline(
            tokio::time::Instant::now(),
            deadline,
            timer_at(deadline).as_mut(),
            std::future::ready(())
        )
        .await,
        None
    );
}

/// Work that arrives before the deadline is still served.
///
/// The other half of the clock read, and the one that would turn a bound into a bug: a session with
/// a millisecond left is a working session, and the packet in its queue belongs to the target, not
/// to the floor.
#[tokio::test(start_paused = true)]
async fn work_that_beats_the_deadline_is_served() {
    let budget = Duration::from_secs(180);
    let deadline = tokio::time::Instant::now() + budget;

    tokio::time::advance(budget - Duration::from_millis(1)).await;

    assert_eq!(
        before_deadline(
            tokio::time::Instant::now(),
            deadline,
            timer_at(deadline).as_mut(),
            std::future::ready(7)
        )
        .await,
        Some(7),
        "a session was cut a millisecond early"
    );
}

/// A silent session ends at its deadline, and not a millisecond before.
///
/// Nothing is ready here, which is the ordinary case the timer serves: the wait is still unresolved
/// a millisecond short of the budget, and over at the budget. Auto-advance carries the paused clock
/// through both without a real millisecond passing.
#[tokio::test(start_paused = true)]
async fn a_silent_session_ends_at_its_deadline_and_not_before() {
    let budget = Duration::from_secs(180);
    let deadline = tokio::time::Instant::now() + budget;

    assert!(
        tokio::time::timeout(
            budget - Duration::from_millis(1),
            before_deadline(
                tokio::time::Instant::now(),
                deadline,
                timer_at(deadline).as_mut(),
                std::future::pending::<()>()
            ),
        )
        .await
        .is_err(),
        "the idle bound expired early"
    );

    assert_eq!(
        before_deadline(
            tokio::time::Instant::now(),
            deadline,
            timer_at(deadline).as_mut(),
            std::future::pending::<()>()
        )
        .await,
        None,
        "the idle bound did not expire at the deadline"
    );
}

/// A session's timer is kept across waits and is not moved when the deadline moves, so it fires at
/// a deadline the session has since left behind. That must not end the wait: the wait is unresolved
/// a millisecond short of the real deadline and over at it, with the one timer serving both waits.
#[tokio::test(start_paused = true)]
async fn a_timer_set_for_an_earlier_deadline_does_not_end_the_wait_early() {
    let budget = Duration::from_secs(180);
    let now = tokio::time::Instant::now();
    let mut timer = timer_at(now + Duration::from_secs(60));
    let deadline = now + budget;

    assert!(
        tokio::time::timeout(
            budget - Duration::from_millis(1),
            before_deadline(
                tokio::time::Instant::now(),
                deadline,
                timer.as_mut(),
                std::future::pending::<()>()
            ),
        )
        .await
        .is_err(),
        "a timer set for an earlier deadline ended the wait early"
    );

    assert_eq!(
        before_deadline(
            tokio::time::Instant::now(),
            deadline,
            timer.as_mut(),
            std::future::pending::<()>()
        )
        .await,
        None,
        "the idle bound did not expire at the deadline"
    );
    assert_eq!(tokio::time::Instant::now(), deadline);
}

/// Work that arrives after the kept timer fired, and before the deadline, is served.
#[tokio::test(start_paused = true)]
async fn work_that_arrives_after_an_early_timer_is_served() {
    let now = tokio::time::Instant::now();
    let mut timer = timer_at(now + Duration::from_secs(60));
    let deadline = now + Duration::from_secs(180);

    let work = async {
        tokio::time::sleep(Duration::from_secs(120)).await;
        7
    };
    assert_eq!(
        before_deadline(now, deadline, timer.as_mut(), work).await,
        Some(7)
    );
}

/// The bound does not rest on the timer being set at or before the deadline: a timer found set
/// later is set back, and the wait ends at the deadline.
#[tokio::test(start_paused = true)]
async fn a_timer_set_later_than_the_deadline_is_set_back() {
    let budget = Duration::from_secs(180);
    let now = tokio::time::Instant::now();
    let mut timer = timer_at(now + Duration::from_secs(60 * 60));
    let deadline = now + budget;

    assert_eq!(
        before_deadline(now, deadline, timer.as_mut(), std::future::pending::<()>()).await,
        None
    );
    assert_eq!(
        tokio::time::Instant::now(),
        deadline,
        "the wait ended at the timer's time and not at the deadline"
    );
}

/// `before_deadline` uses the caller-supplied `now` at entry so `Session::run` can reuse the
/// timestamp sampled by `Session::touch` without a second clock read.
#[tokio::test(start_paused = true)]
async fn before_deadline_honors_caller_sampled_now() {
    let start = tokio::time::Instant::now();
    let deadline = start + Duration::from_secs(10);
    let mut timer = timer_at(deadline);

    // Caller passes a timestamp already at the deadline even though the paused clock is earlier.
    assert_eq!(
        before_deadline(deadline, deadline, timer.as_mut(), std::future::ready(1)).await,
        None
    );
    // Caller passes a timestamp before the deadline, so ready work is served.
    assert_eq!(
        before_deadline(start, deadline, timer.as_mut(), std::future::ready(2)).await,
        Some(2)
    );
}

/// A loopback connection whose client side gives each stream a receive window of `window` bytes,
/// returned as the client's side and the server's.
async fn loopback_pair_with_client_window(
    window: u32,
) -> (crate::quicapi::Connection, crate::quicapi::Connection) {
    crate::tunnel::lab::loopback_pair_with_client_window(window).await
}

/// The context of a session on `server` whose peer sent no SETTINGS_H3_DATAGRAM, so every packet
/// goes out as a capsule.
fn capsule_context(server: crate::quicapi::Connection) -> Context {
    context(server, false)
}

/// The context of a session on `server`, whose peer sent SETTINGS_H3_DATAGRAM or did not.
fn context(server: crate::quicapi::Connection, h3_datagram: bool) -> Context {
    crate::tunnel::lab::test_context(server, h3_datagram, "")
}

/// A DATAGRAM capsule with Context ID 0 and a payload one byte longer than a UDP datagram can carry
/// ends the session as malformed, and resets the request stream with H3_DATAGRAM_ERROR in both
/// directions (RFC 9298 §5).
#[tokio::test]
async fn an_oversized_capsule_payload_aborts_the_session() {
    let (client, server) = loopback_pair_with_client_window(1 << 20).await;
    let (mut send, mut recv) = client.open_bi().await.expect("open a request stream");
    let capsule = crate::capsule::encode_datagram(
        datagram::CONTEXT_ID_UDP_PAYLOAD,
        &[0; MAX_UDP_PAYLOAD + 1],
    );
    let mut frame = Vec::new();
    crate::varint::put_varint(&mut frame, 0);
    crate::varint::put_varint(&mut frame, crate::varint::len_u64(capsule.len()));
    frame.extend_from_slice(&capsule);
    send.write_all(&frame)
        .await
        .expect("write the client's capsule");
    let (server_send, server_recv) = server.accept_bi().await.expect("accept the stream");
    let mut stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);
    let inbound = stream.datagrams().expect("the stream's datagrams");
    let ctx = capsule_context(server);
    let (socket, _target) = block::socket_pair().await;
    let mut session = Session::new(stream, socket, inbound, &ctx);

    tokio::time::timeout(Duration::from_secs(10), session.run())
        .await
        .expect("the session ends at once");

    assert_eq!(session.record.ended, Some(Ended::Malformed));
    let code = crate::h3api::varint(h3api::Code::H3_DATAGRAM_ERROR);
    let read = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(1 << 20))
        .await
        .expect("the reset arrives");
    assert!(
        matches!(read, Err(crate::quicapi::ReadToEndError::Read(crate::quicapi::ReadError::Reset(reset))) if reset == code),
        "{read:?}"
    );
    let stopped = tokio::time::timeout(Duration::from_secs(10), send.stopped())
        .await
        .expect("the STOP_SENDING arrives");
    assert!(
        matches!(stopped, Ok(Some(stop)) if stop == code),
        "{stopped:?}"
    );
}

/// A client that stops reading the request stream ends the session, on the datagram path too and
/// while the target keeps sending (D87).
///
/// There the server writes nothing on the request stream, so no write meets the STOP_SENDING, and
/// every packet from the target pushes the idle deadline out. The client neither resets nor
/// finishes its own half. The session must end as a client abort well before `BUDGET` could, and
/// stop the client's half with the client's own code.
#[tokio::test]
async fn a_stop_sending_ends_a_session_whose_target_keeps_sending() {
    const BUDGET: Duration = Duration::from_secs(2);
    let code = crate::h3api::varint(h3api::Code::H3_REQUEST_CANCELLED);

    let (client, server) = loopback_pair_with_client_window(1 << 20).await;
    let (mut send, mut recv) = client.open_bi().await.expect("open a request stream");
    // An empty DATA frame, which makes the stream known to the server and which a tunnel's reader
    // skips.
    send.write_all(&[0, 0])
        .await
        .expect("write the client's bytes");
    let (server_send, server_recv) = server.accept_bi().await.expect("accept the stream");
    let mut stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);
    let inbound = stream.datagrams().expect("the stream's datagrams");

    let mut ctx = context(server, true);
    ctx.stall_budget = BUDGET;

    let (socket, target) = block::socket_pair().await;
    let mut session = Session::new(stream, socket, inbound, &ctx);
    assert!(session.datagrams.is_some(), "the session is on datagrams");

    // A packet every 50 ms, so the session is never idle for `BUDGET`.
    let sender = tokio::spawn(async move {
        loop {
            if target.send(&[7; 100]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    // The client stops reading once a packet of the target has reached it as a datagram, so the
    // stop finds a session that is carrying.
    let datagrams = client.clone();
    let stopper = tokio::spawn(async move {
        datagrams
            .read_datagram()
            .await
            .expect("a datagram reaches the client");
        recv.stop(code).expect("stop reading the response");
        recv
    });
    tokio::time::timeout(2 * BUDGET, session.run())
        .await
        .expect("the session ends on the STOP_SENDING while the target keeps sending");
    sender.abort();
    let _recv = stopper.await.expect("the client's task");

    assert_eq!(session.record.ended, Some(Ended::ClientAbort));
    assert!(
        session.record.to_client.datagrams > 0,
        "the target's packets went out as datagrams"
    );
    let stopped = tokio::time::timeout(Duration::from_secs(10), send.stopped())
        .await
        .expect("the server stops the client's half");
    assert!(
        matches!(stopped, Ok(Some(stop)) if stop == code),
        "{stopped:?}"
    );
    drop(client);
}

/// On the capsule path the idle timeout counts from the end of the write that carried the last
/// packet to the client, not from the packet's arrival: the timeout covers the wait for work and
/// not the work.
///
/// The client's stream window is smaller than the one capsule, so the write lasts until the client
/// reads, `WRITE` after the packet arrived. The session must then live one whole `BUDGET` past the
/// write. Counted from the arrival, it ends `BUDGET` after the packet, which is before the check
/// below. Real time, because the write waits on the loopback.
#[tokio::test]
async fn the_idle_timeout_counts_from_the_end_of_a_capsule_write() {
    const BUDGET: Duration = Duration::from_secs(1);
    const WRITE: Duration = Duration::from_millis(600);
    let packet = [7; 1200];

    let (client, server) = loopback_pair_with_client_window(1000).await;
    let (mut send, mut recv) = client.open_bi().await.expect("open a request stream");
    // An empty DATA frame, which makes the stream known to the server and which a tunnel's reader
    // skips.
    send.write_all(&[0, 0])
        .await
        .expect("write the client's bytes");
    let (server_send, server_recv) = server.accept_bi().await.expect("accept the stream");
    let mut stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);
    let inbound = stream.datagrams().expect("the stream's datagrams");

    let mut ctx = capsule_context(server);
    ctx.stall_budget = BUDGET;

    let (socket, target) = block::socket_pair().await;
    let mut session = Session::new(stream, socket, inbound, &ctx);

    // A DATA frame header of three bytes, type 0 and a two-byte length, in front of the capsule.
    let frame_len =
        3 + crate::capsule::encode_datagram(datagram::CONTEXT_ID_UDP_PAYLOAD, &packet).len();
    target.send(&packet).await.expect("the target sends");
    let arrived = tokio::time::Instant::now();
    let reader = tokio::spawn(async move {
        tokio::time::sleep(WRITE).await;
        let mut frame = vec![0; frame_len];
        recv.read_exact(&mut frame)
            .await
            .expect("the client reads the capsule");
        recv
    });

    {
        let mut run = std::pin::pin!(session.run());
        let early = tokio::time::timeout_at(arrived + BUDGET + WRITE / 2, &mut run).await;
        assert!(
            early.is_err(),
            "the session ended {:?} after the packet arrived, within one idle timeout of the \
             end of the capsule write",
            arrived.elapsed()
        );
        tokio::time::timeout(Duration::from_secs(10), &mut run)
            .await
            .expect("the session ends at its idle timeout");
    }
    assert_eq!(session.record.ended, Some(Ended::IdleTimeout));
    assert_eq!(session.record.to_client.datagrams, 1);
    let _recv = reader.await.expect("the client's reader");
    drop((send, client));
}

/// A burst takes at most `BURST` events, and ends at the first step that ends the session.
///
/// The bound is what lets the other two sources and the idle deadline be read between bursts; the
/// early end is what keeps a closed or aborted session from handling another packet.
#[test]
fn a_burst_is_bounded_and_ends_with_the_session() {
    // Counted over a range past the bound, so a burst with no bound fails here rather than running
    // for ever.
    let taken = (1..=4 * BURST)
        .take_while(|&handled| burst_continues(handled, Step::Continue))
        .count();
    assert_eq!(taken + 1, BURST, "a burst handles {BURST} events in all");
    assert!(!burst_continues(BURST, Step::Continue));

    for over in [
        Step::Stop(Ended::Finished),
        Step::Aborted(Ended::ClientAbort, h3api::Code::H3_REQUEST_CANCELLED),
    ] {
        assert!(
            !burst_continues(1, over),
            "{over:?} must end the burst after the event that produced it"
        );
    }
}

/// One rule for both directions: an error about one packet costs that packet, and an error about
/// the socket ends the session.
///
/// RFC 9298 §5: a payload the link cannot carry is discarded, not a reason to end the session. RFC
/// 9298 §3.1 requires the request stream to be closed when the socket itself is reported unusable,
/// which is what `ECONNREFUSED` from an ICMP port-unreachable means. Both the send side and the
/// read side ask [`is_per_packet_error`], so the verdicts below hold both.
///
/// Tested as a pure function because the condition cannot be produced on loopback: `EMSGSIZE` needs
/// the DF bit, which is a no-op on macOS, and a Linux loopback MTU is far larger than anything a
/// test would send. The codes below are POSIX and defined on both hosts.
#[test]
fn a_per_packet_error_on_the_read_side_does_not_end_the_session() {
    for code in [Errno::MSGSIZE, Errno::PERM, Errno::ACCESS, Errno::NOBUFS] {
        let error = std::io::Error::from(code);
        assert!(
            is_per_packet_error(&error),
            "errno {code} ({error}) must only cost one packet"
        );
    }

    for code in [Errno::CONNREFUSED, Errno::NETUNREACH, Errno::HOSTUNREACH] {
        let error = std::io::Error::from(code);
        assert!(
            !is_per_packet_error(&error),
            "errno {code} ({error}) is a verdict on the socket (RFC 9298 §3.1)"
        );
    }

    assert!(
        !is_per_packet_error(&std::io::Error::other("synthetic")),
        "an error with no OS number is not a per-packet verdict"
    );
}

/// On the capsule fallback path, a client `STOP_SENDING` caught while `send_data_in_place` is
/// parked must propagate the client's error code onto the upload half rather than `H3_NO_ERROR`.
#[tokio::test]
async fn capsule_write_stop_sending_propagates_client_code_to_upload_half() {
    let code = crate::h3api::varint(crate::h3api::Code::H3_REQUEST_CANCELLED);
    let (client, server) = loopback_pair_with_client_window(1000).await;
    let (mut send, mut recv) = client.open_bi().await.expect("open request stream");
    send.write_all(&[0x00, 0x00])
        .await
        .expect("open stream on server");
    let (server_send, server_recv) = server.accept_bi().await.expect("accept stream");
    let mut stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);
    let inbound = stream.datagrams().expect("claim datagrams");
    let mut ctx = capsule_context(server);
    ctx.stall_budget = Duration::from_secs(5);

    let (socket, target) = block::socket_pair().await;
    let mut session = Session::new(stream, socket, inbound, &ctx);

    // Send a 1200-byte UDP packet, larger than the 1000-byte client stream window, so the capsule
    // write parks inside `send_data_in_place`.
    target
        .send(&[0x5a; 1200])
        .await
        .expect("send target packet");

    let client_for_wait = client.clone();
    let stopper = tokio::spawn(async move {
        crate::tunnel::lab::wait_for_stream_data_blocked(&client_for_wait).await;
        recv.stop(code).expect("stop reading capsules");
        recv
    });
    tokio::time::timeout(Duration::from_secs(5), session.run())
        .await
        .expect("session ends on STOP_SENDING during capsule write");
    let _recv = stopper.await.expect("stopper");

    assert_eq!(session.record.ended, Some(Ended::ClientAbort));
    let stopped = tokio::time::timeout(Duration::from_secs(5), send.stopped())
        .await
        .expect("server stops upload half");
    assert!(
        matches!(stopped, Ok(Some(stop)) if stop == code),
        "expected H3_REQUEST_CANCELLED on upload half, got {stopped:?}"
    );
    drop(client);
}

/// Exhaustive BFS model check of two concurrent CONNECT-UDP sessions sharing one `Unanswered`
/// connection budget (`per_session = 2`, `per_connection = 3`), verifying amplification accounting,
/// exact target-reply refund freeing shared credit for the sibling session, oversized abort,
/// drop without refund, and `burst_continues` termination against `BURST` (RFC 9298 §7, D84,
/// D169).
#[test]
fn model_check_udp_session_amplification_and_burst_invariants() {
    use std::collections::{BTreeSet, VecDeque};

    use crate::tunnel::udp::budget::Unanswered;

    const PER_SESSION: u32 = 2;
    const PER_CONNECTION: u32 = 3;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum SessionSlot {
        Unanswered(u8),
        Uncounted,
        ClosedBudget,
        ClosedMalformed,
        ClosedDropped,
    }

    impl SessionSlot {
        fn to_amp(self) -> Option<Amplification> {
            match self {
                Self::Unanswered(c) => Some(Amplification::Unanswered {
                    charged: u32::from(c),
                }),
                Self::Uncounted => Some(Amplification::Uncounted),
                Self::ClosedBudget | Self::ClosedMalformed | Self::ClosedDropped => None,
            }
        }

        fn active_charged(self) -> u32 {
            match self {
                Self::Unanswered(c) => u32::from(c),
                _ => 0,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct State {
        sessions: [SessionSlot; 2],
        remaining: u8,
        permanently_spent: u8,
    }

    let build_budget = |remaining: u8| {
        let budget = Unanswered::new(PER_SESSION);
        let drain = budget.total() - u32::from(remaining);
        for _ in 0..drain {
            assert!(budget.charge());
        }
        assert_eq!(budget.remaining(), u32::from(remaining));
        budget
    };

    let check_burst = |step: Step| {
        assert_eq!(burst_continues(1, step), step == Step::Continue);
        assert_eq!(burst_continues(BURST - 1, step), step == Step::Continue);
        assert!(!burst_continues(BURST, step));
    };

    let init = State {
        sessions: [SessionSlot::Unanswered(0), SessionSlot::Unanswered(0)],
        remaining: u8::try_from(PER_CONNECTION).unwrap(),
        permanently_spent: 0,
    };

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    let mut saw_sibling_credit_freed = false;
    let mut saw_budget_abort = false;
    let mut saw_per_session_mute = false;
    let mut saw_oversized_abort = false;

    while let Some(cur) = queue.pop_front() {
        let active_charged = cur.sessions[0].active_charged() + cur.sessions[1].active_charged();
        assert_eq!(
            u32::from(cur.remaining) + u32::from(cur.permanently_spent) + active_charged,
            PER_CONNECTION,
            "connection unanswered budget must be conserved: {cur:?}"
        );
        assert!(u32::from(cur.remaining) <= PER_CONNECTION);

        let mut push = |next: State| {
            let next_active = next.sessions[0].active_charged() + next.sessions[1].active_charged();
            assert_eq!(
                u32::from(next.remaining) + u32::from(next.permanently_spent) + next_active,
                PER_CONNECTION
            );
            if visited.insert(next) {
                queue.push_back(next);
            }
        };

        for idx in 0..2 {
            let Some(amp) = cur.sessions[idx].to_amp() else {
                continue;
            };

            // 1. ClientPacket: mirrors `Session::forward_to_target`.
            {
                let budget = build_budget(cur.remaining);
                let mut next = cur;
                let step = match amp {
                    Amplification::Uncounted => Step::Continue,
                    Amplification::Unanswered { charged } if charged == budget.per_session() => {
                        saw_per_session_mute = true;
                        Step::Continue
                    }
                    Amplification::Unanswered { charged } => {
                        if budget.charge() {
                            next.sessions[idx] =
                                SessionSlot::Unanswered(u8::try_from(charged + 1).unwrap());
                            next.remaining = u8::try_from(budget.remaining()).unwrap();
                            Step::Continue
                        } else {
                            assert_eq!(cur.remaining, 0);
                            saw_budget_abort = true;
                            next.sessions[idx] = SessionSlot::ClosedBudget;
                            next.permanently_spent += u8::try_from(charged).unwrap();
                            Step::Aborted(
                                Ended::UnansweredBudget,
                                h3api::Code::H3_REQUEST_CANCELLED,
                            )
                        }
                    }
                };
                check_burst(step);
                assert_eq!(u32::from(next.remaining), budget.remaining());
                push(next);
            }

            // 2. TargetReply: exact refund and permanent `Uncounted` transition.
            {
                let budget = build_budget(cur.remaining);
                let mut next = cur;
                let mut slot_amp = amp;
                if let Amplification::Unanswered { charged } =
                    std::mem::replace(&mut slot_amp, Amplification::Uncounted)
                {
                    budget.refund(charged);
                    if cur.remaining == 0
                        && charged > 0
                        && matches!(cur.sessions[1 - idx], SessionSlot::Unanswered(c) if u32::from(c) < PER_SESSION)
                    {
                        saw_sibling_credit_freed = true;
                    }
                }
                assert_eq!(slot_amp, Amplification::Uncounted);
                next.sessions[idx] = SessionSlot::Uncounted;
                next.remaining = u8::try_from(budget.remaining()).unwrap();
                check_burst(Step::Continue);
                push(next);
            }

            // 3. OversizedAbort: mirrors `Session::oversized` (no refund of prior charges).
            {
                let mut next = cur;
                let lost = cur.sessions[idx].active_charged();
                next.sessions[idx] = SessionSlot::ClosedMalformed;
                next.permanently_spent += u8::try_from(lost).unwrap();
                let step = Step::Aborted(Ended::Malformed, h3api::Code::H3_DATAGRAM_ERROR);
                check_burst(step);
                saw_oversized_abort = true;
                push(next);
            }

            // 4. SessionDrop: closes without a target reply (no refund of prior charges).
            {
                let mut next = cur;
                let lost = cur.sessions[idx].active_charged();
                next.sessions[idx] = SessionSlot::ClosedDropped;
                next.permanently_spent += u8::try_from(lost).unwrap();
                check_burst(Step::Stop(Ended::Finished));
                push(next);
            }
        }
    }

    assert!(visited.len() > 50, "explored {} states", visited.len());
    assert!(saw_sibling_credit_freed);
    assert!(saw_budget_abort);
    assert!(saw_per_session_mute);
    assert!(saw_oversized_abort);

    // Uncapped (`per_session == 0`) sessions start `Uncounted` and never spend or abort.
    let uncapped = Unanswered::new(0);
    assert_eq!(uncapped.per_session(), 0);
    assert!(uncapped.charge());
    uncapped.refund(5);
    assert!(uncapped.charge());
}
