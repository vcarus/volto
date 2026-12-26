use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use bytes::{BufMut, BytesMut};

use super::routes::Hold;
use super::window::{CLAIMED_WINDOW, ClaimedWindow};
use super::*;

impl Routes {
    /// Held datagrams when open, or an empty slice-like view via `VecDeque` when inspecting open
    /// state in tests.
    fn early_len(&self) -> usize {
        match &self.hold {
            Hold::Open { early, .. } => early.len(),
            Hold::Closed => 0,
        }
    }

    fn early_is_empty(&self) -> bool {
        self.early_len() == 0
    }
}

/// [`DatagramReceiver::recv`] with a deadline, so a router that stops delivering is a named failure
/// rather than a hung test binary.
#[track_caller]
fn recv_within(
    inbound: &mut DatagramReceiver,
) -> impl std::future::Future<Output = Option<Bytes>> + '_ {
    let caller = std::panic::Location::caller();
    async move {
        tokio::time::timeout(Duration::from_secs(5), inbound.recv())
            .await
            .unwrap_or_else(|_| panic!("no datagram was delivered within 5s (from {caller})"))
    }
}

/// A datagram as it arrives on the wire: two varints and a payload.
fn datagram(quarter_stream_id: u64, context_id: u64, payload: &[u8]) -> datagram::Datagram {
    datagram::decode(datagram::encode(quarter_stream_id, context_id, payload))
        .expect("a well-formed datagram")
}

/// The routing rule itself: a datagram reaches the session that claimed its Quarter Stream ID and
/// no other.
///
/// The bug class this guards against is silent: a session receiving another's traffic looks exactly
/// like a session that works. So both halves are asserted: what each receiver got, and that neither
/// got the other's.
#[tokio::test]
async fn a_datagram_reaches_the_session_that_claimed_its_quarter_stream_id() {
    let router = Arc::new(Router::default());
    let mut first = router.register_datagrams(1).expect("a free id");
    let mut second = router.register_datagrams(2).expect("a free id");

    router.deliver(datagram(1, datagram::CONTEXT_ID_UDP_PAYLOAD, b"for one"));
    router.deliver(datagram(2, datagram::CONTEXT_ID_UDP_PAYLOAD, b"for two"));

    assert_eq!(
        recv_within(&mut first).await.as_deref(),
        Some(b"for one".as_slice())
    );
    assert_eq!(
        recv_within(&mut second).await.as_deref(),
        Some(b"for two".as_slice())
    );
    assert!(first.inbound.try_recv().is_err(), "one payload each");
    assert!(second.inbound.try_recv().is_err(), "one payload each");
}

/// `try_recv` hands out what is already queued, in order, and nothing more, without waiting.
#[tokio::test]
async fn try_recv_takes_what_is_queued_in_order() {
    let router = Arc::new(Router::default());
    let mut inbound = router.register_datagrams(1).expect("a free id");

    assert_eq!(inbound.try_recv(), None, "nothing is queued yet");

    for payload in [&b"first"[..], b"second", b"third"] {
        router.deliver(datagram(1, datagram::CONTEXT_ID_UDP_PAYLOAD, payload));
    }

    assert_eq!(inbound.try_recv().as_deref(), Some(b"first".as_slice()));
    assert_eq!(inbound.try_recv().as_deref(), Some(b"second".as_slice()));
    assert_eq!(inbound.try_recv().as_deref(), Some(b"third".as_slice()));
    assert_eq!(inbound.try_recv(), None, "three were queued");
}

/// The claim lasts exactly as long as the receiver: this is what keeps the table from leaking an
/// entry per session, and what makes a datagram for a session that has ended a drop rather than a
/// delivery to a queue nobody reads.
#[tokio::test]
async fn dropping_the_receiver_gives_up_the_quarter_stream_id() {
    let router = Arc::new(Router::default());

    let inbound = router.register_datagrams(1).expect("a free id");
    assert!(
        router.register_datagrams(1).is_none(),
        "a claimed id must not be handed out twice"
    );
    drop(inbound);

    assert!(router.lock().sessions.is_empty(), "the entry must be gone");

    // Which is observable from the outside: the id is free again, and a datagram that arrives in
    // between is dropped instead of piling up in the queue the finished session left behind.
    router.deliver(datagram(1, datagram::CONTEXT_ID_UDP_PAYLOAD, b"too late"));
    let mut reopened = router.register_datagrams(1).expect("free again");
    assert!(
        reopened.inbound.try_recv().is_err(),
        "a new session must not inherit a finished one's datagrams"
    );
}

/// A datagram that waits behind others in a session's queue is a copy, and one that goes into an
/// empty queue is passed on as it is.
///
/// A datagram's payload is a slice of the buffer quinn received it in, and a slice keeps that
/// buffer allocated, so a queue of slices would hold buffers rather than payloads. The copy is what
/// keeps the queue at `INBOUND_QUEUE_DEPTH` payloads, and passing the first one uncopied is what
/// keeps the copy off the path where the session keeps up.
#[tokio::test]
async fn a_datagram_that_waits_is_copied_out_of_its_batch() {
    /// A receive batch whose first packet is a datagram for session 1, and that datagram decoded as
    /// a slice of it.
    fn batch(payload: &[u8]) -> (Bytes, datagram::Datagram) {
        let packet = datagram::encode(1, datagram::CONTEXT_ID_UDP_PAYLOAD, payload);
        let mut batch = BytesMut::from(&packet[..]);
        batch.put_bytes(0, 16 * 1024);
        let batch = batch.freeze();
        let decoded = datagram::decode(batch.slice(..packet.len())).expect("well formed");
        (batch, decoded)
    }

    let router = Arc::new(Router::default());
    let mut inbound = router.register_datagrams(1).expect("a free id");

    let (first_batch, first) = batch(b"first");
    let (second_batch, second) = batch(b"second");
    router.deliver(first);
    router.deliver(second);

    assert!(
        !first_batch.is_unique(),
        "a datagram delivered to an empty queue must not be copied"
    );
    assert!(
        second_batch.is_unique(),
        "a datagram queued behind another keeps its whole receive batch alive"
    );
    assert_eq!(inbound.try_recv().as_deref(), Some(b"first".as_slice()));
    assert_eq!(inbound.try_recv().as_deref(), Some(b"second".as_slice()));
}

/// The same claim over a churn of sessions: the table returns to its baseline every time, rather
/// than to its baseline plus one.
///
/// A live session is held throughout, so a table that grew by one entry per session would show it.
#[tokio::test]
async fn the_routing_table_is_flat_across_a_churn_of_sessions() {
    const CHURN: u64 = 512;

    let router = Arc::new(Router::default());
    let held = router.register_datagrams(0).expect("a free id");

    for id in 1..=CHURN {
        let inbound = router.register_datagrams(id).expect("a free id");
        assert_eq!(
            router.lock().sessions.len(),
            2,
            "one held session and one live one, whatever id {id} we are on"
        );
        drop(inbound);
        assert_eq!(
            router.lock().sessions.len(),
            1,
            "session {id} took its entry with it"
        );
    }

    drop(held);
    assert!(
        router.lock().sessions.is_empty(),
        "nothing is left once the last session has gone"
    );
}

/// The same table with the router and the sessions running at once.
///
/// Every test above drives it one step at a time, which is the one ordering the server never
/// produces: `route_datagrams` routes datagrams on a task of its own while the sessions on the
/// connection claim and give up their Quarter Stream IDs on theirs, so a delivery and a claim
/// ending race by construction. Three failures could hide in that race and all three are silent: a
/// payload handed to the session next door, an entry left behind by a receiver that was being
/// delivered to as it dropped, and an id a session cannot re-claim because its own entry outlived
/// it. So all three are asserted rather than inferred from the table being the right size.
///
/// Bounded on both sides: the sessions do a fixed number of rounds, and the router stops on their
/// last one or on its own deadline, whichever comes first, so nothing here can spin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_racing_registration_neither_misroutes_nor_leaks() {
    const SESSIONS: u64 = 24;
    const ROUNDS: usize = 128;
    /// How long a session waits once for its first delivery, so a session cannot finish its rounds
    /// before the router has run; inside the router's 30 s deadline.
    const FIRST_DELIVERY: Duration = Duration::from_secs(10);

    let router = Arc::new(Router::default());
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));

    // The router: every id, over and over, whether or not anyone is there.
    let router_task = tokio::spawn({
        let router = router.clone();
        let stop = stop.clone();
        let sent = sent.clone();
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            while !stop.load(Ordering::Relaxed) && tokio::time::Instant::now() < deadline {
                for id in 0..SESSIONS {
                    // The payload names the session it is for, which is how a misroute is told from
                    // an ordinary drop.
                    router.deliver(datagram(
                        id,
                        datagram::CONTEXT_ID_UDP_PAYLOAD,
                        &id.to_be_bytes(),
                    ));
                    sent.fetch_add(1, Ordering::Relaxed);
                }
                tokio::task::yield_now().await;
            }
        }
    });

    // The sessions: each one opens, drains what it was given, and closes.
    let sessions: Vec<_> = (0..SESSIONS)
        .map(|id| {
            let router = router.clone();
            tokio::spawn(async move {
                let mut received = 0u64;
                for round in 0..ROUNDS {
                    let mut inbound = router.register_datagrams(id).unwrap_or_else(|| {
                        panic!("session {id} could not re-claim its own id on round {round}")
                    });

                    // The one blocking wait, and only on the round that has no predecessor to have
                    // left anything in the queue. What arrives here is a delivery like any other,
                    // so it is held to the same misroute assertion and counted the same way.
                    if round == 0 {
                        let first = tokio::time::timeout(FIRST_DELIVERY, inbound.inbound.recv())
                            .await
                            .unwrap_or_else(|_| {
                                panic!(
                                    "session {id} was not delivered to within {FIRST_DELIVERY:?}"
                                )
                            })
                            .unwrap_or_else(|| {
                                panic!("session {id}'s queue closed while it held the receiver")
                            });
                        assert_eq!(
                            first.as_ref(),
                            id.to_be_bytes().as_slice(),
                            "session {id} was handed another session's payload"
                        );
                        received += 1;
                    }

                    while let Ok(payload) = inbound.inbound.try_recv() {
                        assert_eq!(
                            payload.as_ref(),
                            id.to_be_bytes().as_slice(),
                            "session {id} was handed another session's payload"
                        );
                        received += 1;
                    }
                    drop(inbound);
                    tokio::task::yield_now().await;
                }
                received
            })
        })
        .collect();

    let mut received = 0u64;
    for session in sessions {
        received += session.await.expect("session task");
    }
    stop.store(true, Ordering::Relaxed);
    router_task.await.expect("router task");

    assert!(
        router.lock().sessions.is_empty(),
        "an entry outlived the receiver that owned it"
    );
    assert!(
        received > 0,
        "nothing was ever routed, so the race was never run"
    );
    assert!(
        received <= sent.load(Ordering::Relaxed),
        "more payloads arrived than were ever sent"
    );
}

/// Both of the drops RFC 9297 §2.1 and RFC 9298 §5 call for, and the session surviving each of
/// them.
#[tokio::test]
async fn unknown_ids_are_dropped_and_the_session_survives() {
    let router = Arc::new(Router::default());
    drop(router.register_datagrams(0).expect("a free id"));
    let mut inbound = router.register_datagrams(1).expect("a free id");

    // A Quarter Stream ID no session owns: legitimate whenever a session closes with packets still
    // in flight. Session 0 has closed, so its id is below the highest claimed one and is not held
    // (D114).
    router.deliver(datagram(0, datagram::CONTEXT_ID_UDP_PAYLOAD, b"nowhere"));
    // A context this server never registered (RFC 9298 §5).
    router.deliver(datagram(1, 9, b"unknown context"));

    assert!(
        inbound.inbound.try_recv().is_err(),
        "neither may reach a session"
    );
    assert_eq!(
        router.drops.read().total(),
        2,
        "both drops are counted for the closing line"
    );

    router.deliver(datagram(1, datagram::CONTEXT_ID_UDP_PAYLOAD, b"still here"));
    assert_eq!(
        recv_within(&mut inbound).await.as_deref(),
        Some(b"still here".as_slice())
    );
    assert_eq!(router.drops.read().total(), 2, "a delivery is not a drop");
}

/// RFC 9298 §5 lets a client send UDP payloads before the response arrives, and lets the proxy
/// buffer them. Claiming the Quarter Stream ID before the target socket exists is what turns that
/// permission into behaviour: a datagram the router delivers while the session loop has not started
/// yet must still be there when it does: once, in order, and without a consumer running.
///
/// Deterministic on purpose: forcing that ordering through a live server would mean racing the
/// resolver, so the guarantee is asserted where it actually lives, on the routing table and its
/// queue.
#[tokio::test]
async fn datagrams_delivered_before_the_session_starts_are_kept() {
    let router = Arc::new(Router::default());
    let mut inbound = router.register_datagrams(9).expect("a free id");

    for payload in [b"first".as_slice(), b"second".as_slice()] {
        router.deliver(datagram(9, datagram::CONTEXT_ID_UDP_PAYLOAD, payload));
    }

    // The session loop starts only now.
    assert_eq!(
        recv_within(&mut inbound).await.as_deref(),
        Some(b"first".as_slice())
    );
    assert_eq!(
        recv_within(&mut inbound).await.as_deref(),
        Some(b"second".as_slice())
    );
    assert!(
        inbound.inbound.try_recv().is_err(),
        "a buffered datagram must be delivered once, not replayed"
    );
}

/// The other half of the same design: the buffer is bounded by [`INBOUND_QUEUE_DEPTH`], and the
/// router drops rather than blocks or grows when a session is not draining it.
#[tokio::test]
async fn the_early_buffer_is_bounded_and_the_overflow_is_dropped() {
    let router = Arc::new(Router::default());
    let mut inbound = router.register_datagrams(9).expect("a free id");

    let depth = u8::try_from(INBOUND_QUEUE_DEPTH).expect("the depth fits a byte");
    for index in 0..depth {
        router.deliver(datagram(9, datagram::CONTEXT_ID_UDP_PAYLOAD, &[index]));
    }
    router.deliver(datagram(
        9,
        datagram::CONTEXT_ID_UDP_PAYLOAD,
        b"past the depth",
    ));

    for index in 0..depth {
        assert_eq!(
            recv_within(&mut inbound).await.as_deref(),
            Some([index].as_slice()),
            "everything within the depth is kept, in order"
        );
    }
    assert!(
        inbound.inbound.try_recv().is_err(),
        "the queue must stop accepting at its depth rather than grow"
    );
    assert_eq!(
        router.drops.read().total(),
        1,
        "the overflow is the one drop this connection saw, and it is counted"
    );
}

/// A datagram that arrives before its session claims its Quarter Stream ID is held and handed to
/// the session when it does, ahead of anything that arrives after the claim (D114).
#[tokio::test]
async fn a_datagram_that_arrives_before_its_session_is_delivered_in_order() {
    let router = Arc::new(Router::default());

    router.deliver(datagram(3, datagram::CONTEXT_ID_UDP_PAYLOAD, b"early"));
    router.deliver(datagram(3, datagram::CONTEXT_ID_UDP_PAYLOAD, b"second"));
    let mut inbound = router.register_datagrams(3).expect("a free id");
    router.deliver(datagram(3, datagram::CONTEXT_ID_UDP_PAYLOAD, b"later"));

    assert_eq!(
        inbound.try_recv().as_deref(),
        Some(b"early".as_slice()),
        "a datagram held before the claim must be delivered by it"
    );
    assert_eq!(inbound.try_recv().as_deref(), Some(b"second".as_slice()));
    assert_eq!(inbound.try_recv().as_deref(), Some(b"later".as_slice()));
    assert_eq!(inbound.try_recv(), None, "each one once");
    assert_eq!(
        router.drops.read().total(),
        0,
        "a delivered datagram is not a drop"
    );
    assert!(
        router.lock().early_is_empty(),
        "the claim takes what was held for it"
    );
}

/// The hold keeps [`EARLY_DATAGRAMS`] and drops the newcomer past that, counted as early, rather
/// than evicting one it already has.
#[test]
fn the_hold_is_bounded_in_count_and_drops_the_newcomer() {
    let router = Arc::new(Router::default());
    let count = u8::try_from(EARLY_DATAGRAMS).expect("the count fits a byte");

    for index in 0..count {
        router.deliver(datagram(5, datagram::CONTEXT_ID_UDP_PAYLOAD, &[index]));
    }
    router.deliver(datagram(
        5,
        datagram::CONTEXT_ID_UDP_PAYLOAD,
        b"one too many",
    ));

    assert_eq!(router.lock().early_len(), EARLY_DATAGRAMS);
    assert_eq!(
        router.drops.read().total(),
        1,
        "the newcomer is dropped and counted"
    );

    let mut inbound = router.register_datagrams(5).expect("a free id");
    for index in 0..count {
        assert_eq!(
            inbound.try_recv().as_deref(),
            Some([index].as_slice()),
            "the first ones are kept, in order"
        );
    }
    assert_eq!(inbound.try_recv(), None, "the newcomer was not kept");
}

/// A claim takes the datagrams held for its own Quarter Stream ID, in order, leaves the others
/// held, and reports the number it moved.
#[test]
fn a_release_moves_only_its_own_session_and_says_how_many() {
    let router = Arc::new(Router::default());
    let start = Instant::now();
    router.deliver_at(datagram(5, 0, b"one"), || start);
    router.deliver_at(datagram(6, 0, b"other"), || start);
    router.deliver_at(datagram(5, 0, b"two"), || start);

    let (sink, mut inbound) = mpsc::channel(INBOUND_QUEUE_DEPTH);
    let mut routes = router.lock();
    routes.sessions.insert(5, sink);
    assert_eq!(routes.release(5), 2, "both datagrams held for session 5");
    assert_eq!(routes.early_len(), 1, "the one for session 6 stays held");
    assert_eq!(routes.release(5), 0, "nothing is left to release");
    drop(routes);

    assert_eq!(inbound.try_recv().ok().as_deref(), Some(b"one".as_slice()));
    assert_eq!(inbound.try_recv().ok().as_deref(), Some(b"two".as_slice()));
}

/// An unclaimed datagram is let go once it has been held for [`EARLY_DATAGRAM_HOLD`], when the hold
/// is next touched, and counted.
#[test]
fn the_hold_is_bounded_in_time() {
    let router = Arc::new(Router::default());
    let start = Instant::now();
    let just_inside = EARLY_DATAGRAM_HOLD - Duration::from_millis(1);

    router.deliver_at(datagram(5, 0, b"stale"), || start);
    router.deliver_at(datagram(5, 0, b"fresh"), || start + just_inside);
    assert_eq!(
        router.drops.read().total(),
        0,
        "neither has been held for the whole hold time yet"
    );

    let (mut inbound, _) = router
        .claim(5, || start + EARLY_DATAGRAM_HOLD)
        .expect("a free id");
    assert_eq!(
        inbound.try_recv().as_deref(),
        Some(b"fresh".as_slice()),
        "only the datagram still inside its hold time is delivered"
    );
    assert_eq!(inbound.try_recv(), None);
    assert_eq!(
        router.drops.read().total(),
        1,
        "the expired one is counted as a drop"
    );
    assert!(router.lock().early_is_empty(), "nothing is left behind");
}

/// A full hold first lets go of what has expired, so expired entries never cost a current datagram
/// its place.
#[test]
fn a_full_hold_makes_room_only_by_expiry() {
    let router = Arc::new(Router::default());
    let start = Instant::now();

    for _ in 0..EARLY_DATAGRAMS {
        router.deliver_at(datagram(5, 0, b"old"), || start);
    }
    router.deliver_at(datagram(6, 0, b"new"), || start + EARLY_DATAGRAM_HOLD);

    let routes = router.lock();
    let Hold::Open { early, .. } = &routes.hold else {
        panic!("routes must stay open");
    };
    assert_eq!(
        early.len(),
        1,
        "the expired ones went and the newcomer stayed"
    );
    assert_eq!(early[0].quarter_stream_id, 6);
    assert_eq!(
        router.drops.read().total(),
        u64::try_from(EARLY_DATAGRAMS).expect("small"),
        "each expired datagram is counted"
    );
}

/// Only a datagram whose stream may still claim it is held. A stream at or below the highest
/// claimed id has been accepted already: it is a closed session, or a stream that never claimed (a
/// TCP tunnel, a refused request), and its datagrams are dropped at once.
#[test]
fn a_datagram_for_a_stream_already_past_its_claim_is_not_held() {
    let router = Arc::new(Router::default());
    drop(router.register_datagrams(4).expect("a free id"));

    // The session that claimed 4 has closed.
    router.deliver(datagram(4, 0, b"after the close"));
    // 2 was accepted before 4 and never claimed.
    router.deliver(datagram(2, 0, b"never claimed"));

    assert!(router.lock().early_is_empty(), "neither may be held");
    assert_eq!(router.drops.read().total(), 2);

    // Above the mark, the hold applies again.
    router.deliver(datagram(5, 0, b"next request"));
    assert_eq!(router.lock().early_len(), 1);
}

/// Only Context ID 0 is held. A datagram under any other Context ID is dropped at once even for a
/// stream that may still claim its id, because no extension that could register that Context ID
/// exists here (RFC 9298 §5, the comment in [`Router::deliver_at`]).
#[test]
fn an_unknown_context_id_is_never_held() {
    let router = Arc::new(Router::default());
    router.deliver(datagram(5, 9, b"unknown context"));

    assert!(router.lock().early_is_empty());
    assert_eq!(router.drops.read().total(), 1);

    let mut inbound = router.register_datagrams(5).expect("a free id");
    assert_eq!(inbound.try_recv(), None, "nothing was held for the claim");
}

/// What is held for one session is handed to that session and no other.
#[test]
fn a_held_datagram_reaches_only_its_own_session() {
    let router = Arc::new(Router::default());
    router.deliver(datagram(6, 0, b"for six"));
    router.deliver(datagram(7, 0, b"for seven"));
    router.deliver(datagram(6, 0, b"for six again"));

    let mut seven = router.register_datagrams(7).expect("a free id");
    assert_eq!(seven.try_recv().as_deref(), Some(b"for seven".as_slice()));
    assert_eq!(seven.try_recv(), None, "six's datagrams stay held");
    assert_eq!(router.lock().early_len(), 2);

    // 6 is below the mark now, but what was held for it before 7 claimed is still its own.
    let mut six = router.register_datagrams(6).expect("a free id");
    assert_eq!(six.try_recv().as_deref(), Some(b"for six".as_slice()));
    assert_eq!(six.try_recv().as_deref(), Some(b"for six again".as_slice()));
    assert_eq!(six.try_recv(), None);
    assert_eq!(seven.try_recv(), None);
    assert!(router.lock().early_is_empty());
    assert_eq!(router.drops.read().total(), 0);
}

/// A held datagram is a copy, so the hold never keeps quinn's receive batch alive for the hold
/// time.
#[test]
fn a_held_datagram_is_copied_out_of_its_batch() {
    let packet = datagram::encode(5, datagram::CONTEXT_ID_UDP_PAYLOAD, b"held");
    let mut batch = BytesMut::from(&packet[..]);
    batch.put_bytes(0, 16 * 1024);
    let batch = batch.freeze();
    let decoded = datagram::decode(batch.slice(..packet.len())).expect("well formed");

    let router = Arc::new(Router::default());
    router.deliver(decoded);

    assert_eq!(router.lock().early_len(), 1);
    assert!(
        batch.is_unique(),
        "a held datagram must not keep its receive batch alive"
    );
}

/// The hold does not outlive the connection: closing it lets go of and counts what was held, and
/// nothing is held after.
#[test]
fn closing_the_connection_empties_the_hold() {
    let router = Arc::new(Router::default());
    router.deliver(datagram(5, 0, b"one"));
    router.deliver(datagram(6, 0, b"two"));

    router.close_routes();
    assert!(matches!(router.lock().hold, Hold::Closed));
    assert_eq!(
        router.drops.read().total(),
        2,
        "what was held is counted before the closing line reads the count"
    );

    router.deliver(datagram(7, 0, b"after the close"));
    assert!(
        matches!(router.lock().hold, Hold::Closed),
        "nothing is held after"
    );
    assert_eq!(router.drops.read().total(), 3);
}

/// Arbitrary interleavings of datagrams, claims, releases and clock steps, against the three bounds
/// and the routing rule (D114).
///
/// The standing check for code that runs before authentication. A cargo-fuzz target cannot reach
/// [`Router`], which is private to the crate, so the interleavings are generated here instead.
///
/// Every payload names its Quarter Stream ID and its place in the sequence sent, so a datagram
/// delivered to the wrong session, or out of order, is seen. At the end every datagram sent has
/// been received or counted as a drop, exactly once.
#[test]
fn any_interleaving_keeps_the_hold_bounded_and_routes_nothing_astray() {
    use proptest::prelude::*;

    /// quinn's default `max_udp_payload_size`, which no datagram payload exceeds, so the byte bound
    /// is checked at its edge.
    const MAX_PAYLOAD: usize = 1472;

    #[derive(Debug, Clone)]
    enum Step {
        Datagram { id: u64, len: usize },
        Claim { id: u64 },
        Release { id: u64 },
        Wait { millis: u64 },
    }

    let step = prop_oneof![
        4 => (0u64..8, 9usize..=MAX_PAYLOAD).prop_map(|(id, len)| Step::Datagram { id, len }),
        2 => (0u64..8).prop_map(|id| Step::Claim { id }),
        1 => (0u64..8).prop_map(|id| Step::Release { id }),
        1 => (0u64..400).prop_map(|millis| Step::Wait { millis }),
    ];

    proptest!(|(steps in proptest::collection::vec(step, 0..120))| {
        let router = Arc::new(Router::default());
        let start = Instant::now();
        let mut now = start;
        let mut receivers: HashMap<u64, DatagramReceiver> = HashMap::new();
        let mut sent = 0u64;
        let mut received = 0u64;
        let mut last_seen: HashMap<u64, u64> = HashMap::new();

        for step in steps {
            let mut touched = false;
            match step {
                Step::Datagram { id, len } => {
                    let mut payload = vec![0u8; len];
                    payload[..8].copy_from_slice(&sent.to_be_bytes());
                    payload[8] = u8::try_from(id).expect("small");
                    touched = {
                        let routes = router.lock();
                        !routes.sessions.contains_key(&id) && routes.may_hold(id)
                    };
                    router.deliver_at(datagram(id, 0, &payload), || now);
                    sent += 1;
                }
                Step::Claim { id } => {
                    if let Some((inbound, _)) = router.claim(id, || now) {
                        receivers.insert(id, inbound);
                        touched = true;
                    }
                }
                Step::Release { id } => {
                    receivers.remove(&id);
                }
                Step::Wait { millis } => now += Duration::from_millis(millis),
            }

            // Drain every live session, checking where each payload went.
            for (id, inbound) in &mut receivers {
                while let Some(payload) = inbound.try_recv() {
                    prop_assert_eq!(u64::from(payload[8]), *id, "a payload reached another session");
                    let sequence = u64::from_be_bytes(payload[..8].try_into().expect("eight bytes"));
                    if let Some(previous) = last_seen.insert(*id, sequence) {
                        prop_assert!(previous < sequence, "session {} got its datagrams out of order", id);
                    }
                    received += 1;
                }
            }

            let routes = router.lock();
            if let Hold::Open { early, .. } = &routes.hold {
                prop_assert!(early.len() <= EARLY_DATAGRAMS, "count bound");
                let bytes: usize = early.iter().map(|item| item.payload.len()).sum();
                prop_assert!(bytes <= EARLY_DATAGRAMS * MAX_PAYLOAD, "byte bound");
                for item in early {
                    prop_assert!(
                        !routes.sessions.contains_key(&item.quarter_stream_id),
                        "a datagram is held for a session that has claimed it"
                    );
                }
                // Expiry is lazy, so an entry may stay past its hold time until the hold is next
                // touched, and no further. Every touch that added or handed out an entry was at
                // `now`.
                if touched {
                    for item in early {
                        prop_assert!(
                            now.saturating_duration_since(item.arrived) < EARLY_DATAGRAM_HOLD,
                            "an entry past its hold time survived a touch"
                        );
                    }
                }
            }
        }

        drop(receivers);
        router.close_routes();
        prop_assert!(matches!(router.lock().hold, Hold::Closed));
        prop_assert_eq!(
            received + router.drops.read().total(),
            sent,
            "every datagram is delivered or counted, once"
        );
    });
}

/// A drop shape speaks on the doubling schedule; every drop counts.
///
/// Eight drops, because the schedule itself is the assertion: a report has to land on the 1st, 2nd,
/// 4th and 8th drop and on none of the others, and each has to carry the running total.
#[test]
fn a_drop_shape_is_reported_on_a_doubling_schedule_and_counted_every_time() {
    let router = Router::default();
    let mut reports: Vec<u64> = Vec::new();
    for _ in 0..8 {
        router.count_drop(DropKind::Ended, |drops| reports.push(drops));
    }
    assert_eq!(
        reports,
        vec![1, 2, 4, 8],
        "the first drop is as loud as it ever was, and the reports that follow \
             say how far the count has got"
    );
    assert_eq!(
        router.drops.read().total(),
        8,
        "every drop is counted, reported or not"
    );
    // A different shape keeps its own schedule, from its own first drop.
    router.count_drop(DropKind::QueueFull, |drops| reports.push(drops));
    assert_eq!(reports, vec![1, 2, 4, 8, 1], "each shape speaks for itself");
}

/// Each way of dropping adds to its own count, and the five counts sum to the total the closing
/// line carries as `dropped_datagrams`.
#[tokio::test]
async fn each_drop_is_counted_under_its_kind_and_the_kinds_sum_to_the_total() {
    let router = Arc::new(Router::default());
    let start = Instant::now();

    // Unclaimed: request 2 claims before request 1, whose datagram then falls below the mark.
    let _two = router.register_datagrams(2).expect("a free id");
    router.deliver(datagram(1, 0, b"overtaken"));
    let mut one = router.register_datagrams(1).expect("a free id");
    assert_eq!(one.try_recv(), None, "the overtaken datagram is gone");

    // Ended: request 1's session has ended.
    drop(one);
    router.deliver(datagram(1, 0, b"late"));

    // Queue full: one more than the queue holds.
    let _three = router.register_datagrams(3).expect("a free id");
    for _ in 0..=INBOUND_QUEUE_DEPTH {
        router.deliver(datagram(3, 0, b"burst"));
    }

    // Early: the hold refuses one past its size, lets the rest go when their time is up, and the
    // newcomer that expired them goes with the connection.
    let held = u64::try_from(EARLY_DATAGRAMS).expect("small");
    for id in 4..4 + held + 1 {
        router.deliver_at(datagram(id, 0, b"early"), || start);
    }
    router.deliver_at(datagram(100, 0, b"later"), || start + EARLY_DATAGRAM_HOLD);
    router.close_routes();

    // Other: an unknown Context ID, and a datagram cut short of its Context ID.
    router.deliver(datagram(3, 9, b"unknown context"));
    route_datagram(&router, Bytes::from_static(&[0x03, 0x40])).expect("a stream-level drop");

    let counts = router.drops.read();
    assert_eq!(
        counts,
        DropCounts {
            early: held + 2,
            unclaimed: 1,
            ended: 1,
            queue_full: 1,
            other: 2,
        }
    );
    assert_eq!(
        counts.total(),
        counts.early + counts.unclaimed + counts.ended + counts.queue_full + counts.other
    );
    assert_eq!(counts.total(), 15);
}

/// After the connection is dropped, a datagram with no session is counted as ended, whatever its
/// id: the request it names can no longer claim.
#[tokio::test]
async fn a_datagram_after_the_close_is_counted_as_ended() {
    let router = Arc::new(Router::default());
    let _two = router.register_datagrams(2).expect("a free id");
    router.close_routes();
    router.deliver(datagram(1, 0, b"below"));
    router.deliver(datagram(7, 0, b"above"));
    assert_eq!(
        router.drops.read(),
        DropCounts {
            ended: 2,
            ..DropCounts::default()
        }
    );
}

/// The window of claimed ids follows the mark: an id the mark passed long ago is counted as ended,
/// an id within the window that never claimed as unclaimed, and a slot reused by a later id does
/// not carry the claim of the id it held before.
#[tokio::test]
async fn the_claimed_window_follows_the_mark() {
    let router = Arc::new(Router::default());
    drop(router.register_datagrams(1).expect("a free id"));
    // The mark moves past 1 + CLAIMED_WINDOW, onto the slot id 1 used.
    let _far = router
        .register_datagrams(1 + 2 * CLAIMED_WINDOW)
        .expect("a free id");

    // Id 1 is below the window: counted as ended, as a session that ended long ago.
    router.deliver(datagram(1, 0, b"old"));
    // Id 1 + CLAIMED_WINDOW + 1 is inside the window and never claimed. Its slot is the one id 2
    // would use, and nothing claimed there.
    router.deliver(datagram(2 + CLAIMED_WINDOW, 0, b"never claimed"));
    // Another id inside the window that never claimed.
    router.deliver(datagram(
        1 + CLAIMED_WINDOW + CLAIMED_WINDOW / 2,
        0,
        b"mid window",
    ));
    assert_eq!(
        router.drops.read(),
        DropCounts {
            unclaimed: 2,
            ended: 1,
            ..DropCounts::default()
        }
    );

    // A claim below the mark is remembered, and its session's end makes its datagrams ended.
    let below = 2 * CLAIMED_WINDOW - 2;
    drop(router.register_datagrams(below).expect("a free id"));
    router.deliver(datagram(below, 0, b"after its end"));
    assert_eq!(router.drops.read().ended, 2);

    // The mark moves by less than the window, past `below + CLAIMED_WINDOW`, which shares the slot
    // of `below`. That id never claimed, so it must not read as claimed.
    let _next = router
        .register_datagrams(3 * CLAIMED_WINDOW - 1)
        .expect("a free id");
    router.deliver(datagram(
        below + CLAIMED_WINDOW,
        0,
        b"same slot, never claimed",
    ));
    assert_eq!(router.drops.read().unclaimed, 3);
}

/// Exhaustively model-checks [`ClaimedWindow`] across multi-word 64-bit boundaries, out-of-order
/// claims, and window-wide jumps (`>= 4096`) against an exact `BTreeSet<u64>` reference oracle
/// (D169).
#[test]
fn model_check_claimed_window_against_btreeset_oracle() {
    use std::collections::BTreeSet;

    const IDS: [u64; 10] = [0, 1, 63, 64, 65, 127, 128, 4095, 4096, 4097];
    const MAX_DEPTH: usize = 3;

    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct Key {
        highest: u64,
        in_window: Vec<u64>,
    }

    let mut visited: BTreeSet<Key> = BTreeSet::new();
    let mut queue: VecDeque<Vec<u64>> = VecDeque::new();
    for &first in &IDS {
        queue.push_back(vec![first]);
    }

    let mut traces_checked = 0usize;
    while let Some(trace) = queue.pop_front() {
        let mut window = ClaimedWindow::first(trace[0]);
        let mut oracle: BTreeSet<u64> = BTreeSet::from([trace[0]]);
        let mut highest = trace[0];

        for &id in &trace[1..] {
            window.record(id);
            oracle.insert(id);
            highest = highest.max(id);
        }
        assert_eq!(window.highest, highest);

        // Probe every boundary id <= highest plus exact window-edge offsets.
        let mut probes = Vec::from(IDS);
        probes.push(highest.saturating_sub(CLAIMED_WINDOW));
        probes.push(highest.saturating_sub(CLAIMED_WINDOW - 1));
        probes.push(highest.saturating_sub(1));
        probes.push(highest);
        for probe in probes {
            if probe <= highest {
                let expected = (highest - probe >= CLAIMED_WINDOW) || oracle.contains(&probe);
                assert_eq!(
                    window.was_claimed(probe),
                    expected,
                    "oracle mismatch for trace={trace:?}, probe={probe}"
                );
            }
        }
        traces_checked += 1;

        let in_window: Vec<u64> = oracle
            .iter()
            .copied()
            .filter(|&id| highest - id < CLAIMED_WINDOW)
            .collect();
        let key = Key { highest, in_window };
        if visited.insert(key) && trace.len() < MAX_DEPTH {
            for &next_id in &IDS {
                let mut next = trace.clone();
                next.push(next_id);
                queue.push_back(next);
            }
        }
    }

    assert!(
        visited.len() >= 150 && traces_checked >= 500,
        "unexpectedly small ClaimedWindow state graph: visited={}, checked={traces_checked}",
        visited.len()
    );
}

/// Exhaustively model-checks [`Router`] datagram conservation across `claim`, `deliver_at` (with
/// valid and unknown context IDs), `try_recv`, receiver `Drop`, `close_routes`, and clock advances
/// across `EARLY_DATAGRAM_HOLD` (D169).
#[test]
fn model_check_router_datagram_conservation() {
    use std::collections::BTreeSet;

    const MAX_DELIVERIES: u64 = 2;

    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct State {
        /// Bitmask of currently live claimed QSIDs in `0..3`.
        live_mask: u8,
        /// Highest claimed QSID so far (`None` before first claim).
        highest_claimed: Option<u64>,
        /// Held `(qsid, arrived_step)` entries in FIFO order.
        early: Vec<(u64, u8)>,
        /// Queued counts per live QSID in `0..3`.
        queued: [u8; 3],
        /// Closed flag.
        closed: bool,
        /// Current discrete time step (`0..=2`, each step = `EARLY_DATAGRAM_HOLD / 2`).
        step: u8,
        /// Total delivered so far (bounds search depth).
        delivered: u64,
    }

    #[derive(Clone, Copy, Debug)]
    enum Op {
        Deliver { qsid: u64, unknown_ctx: bool },
        Claim(u64),
        Recv(u64),
        Drop(u64),
        AdvanceHalfHold,
        Close,
    }

    let start = Instant::now();
    let half = EARLY_DATAGRAM_HOLD / 2 + Duration::from_millis(1);

    let replay = |trace: &[Op]| -> State {
        let router = Arc::new(Router::default());
        let mut receivers: [Option<DatagramReceiver>; 3] = [None, None, None];
        let mut queued = [0u8; 3];
        let mut received = 0u64;
        let mut delivered = 0u64;
        let mut step = 0u8;

        for &op in trace {
            let now = start + half * u32::from(step);
            match op {
                Op::Deliver { qsid, unknown_ctx } => {
                    let ctx = if unknown_ctx {
                        9
                    } else {
                        datagram::CONTEXT_ID_UDP_PAYLOAD
                    };
                    let was_live = receivers[usize::try_from(qsid).unwrap()].is_some();
                    router.deliver_at(datagram(qsid, ctx, b"p"), || now);
                    delivered += 1;
                    if !unknown_ctx && was_live {
                        queued[usize::try_from(qsid).unwrap()] += 1;
                    }
                }
                Op::Claim(qsid) => {
                    if let Some((rx, released)) = router.claim(qsid, || now) {
                        let idx = usize::try_from(qsid).unwrap();
                        receivers[idx] = Some(rx);
                        queued[idx] += u8::try_from(released).unwrap();
                    }
                }
                Op::Recv(qsid) => {
                    let idx = usize::try_from(qsid).unwrap();
                    if let Some(rx) = &mut receivers[idx]
                        && rx.try_recv().is_some()
                    {
                        queued[idx] -= 1;
                        received += 1;
                    }
                }
                Op::Drop(qsid) => {
                    let idx = usize::try_from(qsid).unwrap();
                    if let Some(mut rx) = receivers[idx].take() {
                        // Drain queued payloads into `received` count? No: unreceived queued
                        // payloads are dropped with the receiver, so account for them explicitly.
                        let mut abandoned = 0u64;
                        while rx.try_recv().is_some() {
                            abandoned += 1;
                        }
                        assert_eq!(abandoned, u64::from(queued[idx]));
                        received += abandoned;
                        queued[idx] = 0;
                    }
                }
                Op::AdvanceHalfHold => {
                    step += 1;
                }
                Op::Close => {
                    router.close_routes();
                }
            }

            let routes = router.lock();
            if let Hold::Open { early, .. } = &routes.hold {
                assert!(early.len() <= EARLY_DATAGRAMS);
                for e in early {
                    assert!(
                        !routes.sessions.contains_key(&e.quarter_stream_id),
                        "held datagram for live session {}",
                        e.quarter_stream_id
                    );
                }
            }
            let queued_total: u64 = queued.iter().map(|&q| u64::from(q)).sum();
            let held_total = u64::try_from(routes.early_len()).unwrap();
            let dropped_total = router.drops.read().total();
            assert_eq!(
                received + queued_total + held_total + dropped_total,
                delivered,
                "datagram conservation mismatch after trace {trace:?}"
            );
        }

        let routes = router.lock();
        let mut live_mask = 0u8;
        for (i, rx) in receivers.iter().enumerate() {
            if rx.is_some() {
                live_mask |= 1 << i;
            }
        }
        let (early, highest_claimed, closed) = match &routes.hold {
            Hold::Open { early, claimed } => (
                early
                    .iter()
                    .map(|e| {
                        let s = if e.arrived == start {
                            0
                        } else if e.arrived == start + half {
                            1
                        } else {
                            2
                        };
                        (e.quarter_stream_id, s)
                    })
                    .collect(),
                claimed.as_deref().map(|w| w.highest),
                false,
            ),
            Hold::Closed => (Vec::new(), None, true),
        };
        State {
            live_mask,
            highest_claimed,
            early,
            queued,
            closed,
            step,
            delivered,
        }
    };

    let init = replay(&[]);
    let mut visited: BTreeSet<State> = BTreeSet::new();
    let mut queue: VecDeque<(State, Vec<Op>)> = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        let mut ops = Vec::new();
        if state.delivered < MAX_DELIVERIES {
            for qsid in 0u64..3 {
                ops.push(Op::Deliver {
                    qsid,
                    unknown_ctx: false,
                });
            }
            ops.push(Op::Deliver {
                qsid: 1,
                unknown_ctx: true,
            });
        }
        for qsid in 0u64..3 {
            let idx = usize::try_from(qsid).unwrap();
            if (state.live_mask & (1 << idx)) == 0 {
                ops.push(Op::Claim(qsid));
            } else {
                if state.queued[idx] > 0 {
                    ops.push(Op::Recv(qsid));
                }
                ops.push(Op::Drop(qsid));
            }
        }
        if state.step < 2 && !state.early.is_empty() {
            ops.push(Op::AdvanceHalfHold);
        }
        if !state.closed {
            ops.push(Op::Close);
        }

        for op in ops {
            let mut next_trace = trace.clone();
            next_trace.push(op);
            let next_state = replay(&next_trace);
            transitions += 1;
            if visited.insert(next_state.clone()) {
                queue.push_back((next_state, next_trace));
            }
        }
    }

    assert!(
        visited.len() >= 200 && transitions >= 1000,
        "unexpectedly small Router state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

/// Exhaustively model-checks [`Routes`] early-hold capacity, non-eviction of unexpired entries
/// (D114), FIFO release on `claim`, `Done` transition on session release (`ClaimedWindow`), and
/// clean drain on `close` over 2 Quarter Stream IDs, hold capacity 2, and discrete ticks `0..=2`
/// (D169).
#[test]
fn model_check_router_early_hold_bounds_and_fifo_release() {
    use std::collections::BTreeSet;

    const HOLD_CAP: usize = 2;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum SessionState {
        Unclaimed,
        Claimed,
        Done,
    }

    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct State {
        sessions: [SessionState; 2],
        highest_claimed: Option<u64>,
        /// Canonical held `(qsid, arrived_tick)` entries in FIFO order.
        hold: Vec<(u64, u8)>,
        closed: bool,
        tick: u8,
    }

    #[derive(Clone, Copy, Debug)]
    enum Op {
        Deliver(u64),
        Expire,
        Claim(u64),
        Release(u64),
        Tick,
        Close,
    }

    let start = Instant::now();
    // Two ticks cross `EARLY_DATAGRAM_HOLD`, so tick 0 entries expire at tick 2 while tick 1
    // entries remain fresh, exercising mixed stale + fresh queues in a single hold.
    let step = EARLY_DATAGRAM_HOLD / 2 + Duration::from_millis(1);

    let replay = |trace: &[Op]| -> State {
        let mut routes = Routes::with_hold_cap(HOLD_CAP);
        let mut receivers: [Option<mpsc::Receiver<Bytes>>; 2] = [None, None];
        let mut sessions = [SessionState::Unclaimed; 2];
        let mut highest_claimed: Option<u64> = None;
        let mut oracle_hold: VecDeque<(u64, u8, u8)> = VecDeque::new();
        let mut closed = false;
        let mut tick = 0u8;
        let mut next_seq = 0u8;

        for &op in trace {
            let now = start + step * u32::from(tick);
            match op {
                Op::Deliver(qsid) => {
                    let seq = next_seq;
                    next_seq = next_seq.wrapping_add(1);
                    let payload = Bytes::copy_from_slice(&[seq]);
                    let idx = usize::try_from(qsid).unwrap();

                    match routes.sessions.get(&qsid) {
                        Some(tx) => {
                            assert_eq!(sessions[idx], SessionState::Claimed);
                            assert!(enqueue(tx, payload));
                            let got = receivers[idx]
                                .as_mut()
                                .expect("claimed receiver")
                                .try_recv()
                                .expect("queued payload");
                            assert_eq!(got.as_ref(), &[seq]);
                        }
                        None if routes.may_hold(qsid) => {
                            assert!(!closed);
                            assert_eq!(sessions[idx], SessionState::Unclaimed);
                            assert!(highest_claimed.is_none_or(|h| qsid > h));

                            // Expire stale front entries first, matching oracle exactly.
                            let expired: Vec<(u64, u8)> = routes
                                .expire(now)
                                .map(|e| (e.quarter_stream_id, e.payload[0]))
                                .collect();
                            let mut expected_expired = Vec::new();
                            while oracle_hold
                                .front()
                                .is_some_and(|&(_, arrived, _)| tick.saturating_sub(arrived) >= 2)
                            {
                                let (eq, _, eseq) = oracle_hold.pop_front().unwrap();
                                expected_expired.push((eq, eseq));
                            }
                            assert_eq!(expired, expected_expired);

                            let routed = routes.hold(qsid, &payload, now);
                            if oracle_hold.len() >= HOLD_CAP {
                                // Property (b): unexpired entries are never evicted when full.
                                assert_eq!(routed, Routed::HoldFull);
                            } else {
                                assert_eq!(routed, Routed::Held);
                                oracle_hold.push_back((qsid, tick, seq));
                            }
                        }
                        None => {
                            // Property (d): closed, Done, or overtaken Unclaimed never re-enter
                            // hold.
                            let routed = routes.unroutable(qsid);
                            if closed || sessions[idx] == SessionState::Done {
                                assert_eq!(routed, Routed::Ended);
                            } else {
                                assert_eq!(sessions[idx], SessionState::Unclaimed);
                                assert!(highest_claimed.is_some_and(|h| qsid <= h));
                                assert_eq!(routed, Routed::Unclaimed);
                            }
                        }
                    }
                }
                Op::Expire => {
                    let expired: Vec<(u64, u8)> = routes
                        .expire(now)
                        .map(|e| (e.quarter_stream_id, e.payload[0]))
                        .collect();
                    let mut expected_expired = Vec::new();
                    if !closed {
                        while oracle_hold
                            .front()
                            .is_some_and(|&(_, arrived, _)| tick.saturating_sub(arrived) >= 2)
                        {
                            let (eq, _, eseq) = oracle_hold.pop_front().unwrap();
                            expected_expired.push((eq, eseq));
                        }
                    }
                    assert_eq!(expired, expected_expired);
                }
                Op::Claim(qsid) => {
                    let idx = usize::try_from(qsid).unwrap();
                    assert_eq!(sessions[idx], SessionState::Unclaimed);

                    let (tx, mut rx) = mpsc::channel(INBOUND_QUEUE_DEPTH);
                    assert!(routes.sessions.insert(qsid, tx).is_none());
                    routes.claimed(qsid);
                    if !closed {
                        highest_claimed = Some(highest_claimed.map_or(qsid, |h| h.max(qsid)));
                    }

                    // Property (c): expire stale entries first, then drain matching unexpired
                    // entries in exact FIFO arrival order.
                    let expired: Vec<(u64, u8)> = routes
                        .expire(now)
                        .map(|e| (e.quarter_stream_id, e.payload[0]))
                        .collect();
                    let mut expected_expired = Vec::new();
                    if !closed {
                        while oracle_hold
                            .front()
                            .is_some_and(|&(_, arrived, _)| tick.saturating_sub(arrived) >= 2)
                        {
                            let (eq, _, eseq) = oracle_hold.pop_front().unwrap();
                            expected_expired.push((eq, eseq));
                        }
                    }
                    assert_eq!(expired, expected_expired);

                    let released = routes.release(qsid);
                    let mut expected_released = Vec::new();
                    oracle_hold.retain(|&(hq, _, hseq)| {
                        if hq == qsid {
                            expected_released.push(hseq);
                            false
                        } else {
                            true
                        }
                    });
                    assert_eq!(released, expected_released.len());

                    let mut actual_released = Vec::new();
                    while let Ok(payload) = rx.try_recv() {
                        actual_released.push(payload[0]);
                    }
                    assert_eq!(actual_released, expected_released);

                    receivers[idx] = Some(rx);
                    sessions[idx] = SessionState::Claimed;
                }
                Op::Release(qsid) => {
                    let idx = usize::try_from(qsid).unwrap();
                    assert_eq!(sessions[idx], SessionState::Claimed);
                    assert!(routes.sessions.remove(&qsid).is_some());
                    receivers[idx] = None;
                    sessions[idx] = SessionState::Done;
                }
                Op::Tick => {
                    assert!(tick < 2);
                    tick += 1;
                }
                Op::Close => {
                    // Property (e): close drains all remaining held entries cleanly in FIFO order.
                    let drained: Vec<(u64, u8)> = routes
                        .close()
                        .into_iter()
                        .map(|e| (e.quarter_stream_id, e.payload[0]))
                        .collect();
                    let expected: Vec<(u64, u8)> =
                        oracle_hold.drain(..).map(|(q, _, seq)| (q, seq)).collect();
                    assert_eq!(drained, expected);
                    assert!(matches!(routes.hold, Hold::Closed));
                    closed = true;
                    highest_claimed = None;
                }
            }

            // Property (a): total held entries never exceed HOLD_CAP and match oracle order and
            // payloads exactly.
            assert!(routes.early_len() <= HOLD_CAP);
            match &routes.hold {
                Hold::Open { early, .. } => {
                    assert!(!closed);
                    let actual: Vec<(u64, u8)> = early
                        .iter()
                        .map(|e| (e.quarter_stream_id, e.payload[0]))
                        .collect();
                    let expected: Vec<(u64, u8)> =
                        oracle_hold.iter().map(|&(q, _, seq)| (q, seq)).collect();
                    assert_eq!(actual, expected);
                }
                Hold::Closed => {
                    assert!(closed);
                    assert!(oracle_hold.is_empty());
                }
            }
        }

        State {
            sessions,
            highest_claimed,
            hold: oracle_hold.iter().map(|&(q, t, _)| (q, t)).collect(),
            closed,
            tick,
        }
    };

    let init = replay(&[]);
    let mut visited: BTreeSet<State> = BTreeSet::new();
    let mut queue: VecDeque<(State, Vec<Op>)> = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        let mut ops = Vec::with_capacity(8);
        for qsid in 0u64..2 {
            ops.push(Op::Deliver(qsid));
            let idx = usize::try_from(qsid).unwrap();
            match state.sessions[idx] {
                SessionState::Unclaimed => ops.push(Op::Claim(qsid)),
                SessionState::Claimed => ops.push(Op::Release(qsid)),
                SessionState::Done => {}
            }
        }
        if !state.hold.is_empty() {
            ops.push(Op::Expire);
        }
        if state.tick < 2 {
            ops.push(Op::Tick);
        }
        if !state.closed {
            ops.push(Op::Close);
        }

        for op in ops {
            let mut next_trace = trace.clone();
            next_trace.push(op);
            let next_state = replay(&next_trace);
            transitions += 1;
            if visited.insert(next_state.clone()) {
                queue.push_back((next_state, next_trace));
            }
        }
    }

    assert!(
        visited.len() >= 150 && transitions >= 800,
        "unexpectedly small Routes early-hold state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

#[test]
fn drop_counts_total_saturates_at_u64_max() {
    let counts = DropCounts {
        early: u64::MAX,
        unclaimed: 1,
        ended: 2,
        queue_full: 3,
        other: 4,
    };
    assert_eq!(counts.total(), u64::MAX);
}

#[test]
fn count_drop_saturates_each_kind_at_u64_max() {
    let router = Router::default();
    for kind in [
        DropKind::Early,
        DropKind::Unclaimed,
        DropKind::Ended,
        DropKind::QueueFull,
        DropKind::UnknownContext,
        DropKind::Malformed,
    ] {
        router.drops.of(kind).store(u64::MAX - 1, Ordering::Relaxed);
        router.count_drop(kind, |_| {});
        assert_eq!(router.drops.of(kind).load(Ordering::Relaxed), u64::MAX);
        router.count_drop(kind, |_| {});
        assert_eq!(
            router.drops.of(kind).load(Ordering::Relaxed),
            u64::MAX,
            "{kind:?} must saturate at u64::MAX without wrapping"
        );
    }
}
