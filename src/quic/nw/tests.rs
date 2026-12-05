use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;
use std::time::Duration;

use volto_nwflow::Path;

use super::decide::{FAILED_FLOWS, RETRY_FIRST, RETRY_MAX, SILENT};
use super::*;

const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4443);

fn transmit(contents: &[u8]) -> Transmit<'_> {
    Transmit {
        destination: SERVER,
        ecn: None,
        contents,
        segment_size: None,
        src_ip: None,
    }
}

fn path(interface: &str, local: &str) -> Path {
    Path {
        interface: interface.into(),
        local: Some(local.parse().expect("an address")),
        max_datagram: 1472,
    }
}

fn ready_on(interface: &str, local: &str) -> Report {
    Report::Event(Event::Ready(path(interface, local)))
}

/// Counts its wakes.
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn counter() -> (Arc<Counter>, Waker) {
    let counter = Arc::new(Counter(AtomicUsize::new(0)));
    let waker = Waker::from(counter.clone());
    (counter, waker)
}

// ---------------------------------------------------------------------------
// The socket's state
// ---------------------------------------------------------------------------

/// A socket state whose flow is ready.
fn ready() -> State {
    let mut state = State::new();
    state.event(Event::Ready(path("lo0", "127.0.0.1:5000")));
    state
}

#[test]
fn only_the_first_datagram_before_a_drain_asks_for_one() {
    let mut state = ready();
    assert!(state.queue(SERVER, &transmit(b"a")).unwrap());
    assert!(!state.queue(SERVER, &transmit(b"b")).unwrap());
    assert_eq!(state.take().0, [b"a".to_vec(), b"b".to_vec()]);
    assert!(state.queue(SERVER, &transmit(b"c")).unwrap());
}

#[test]
fn a_full_queue_blocks_and_a_drain_wakes_the_writer() {
    let mut state = ready();
    for _ in 0..SEND_QUEUE {
        state.queue(SERVER, &transmit(b"x")).unwrap();
    }
    let error = state.queue(SERVER, &transmit(b"x")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    let (counter, waker) = counter();
    assert!(!state.writable(&waker));
    assert!(!state.writable(&waker), "registered once");
    let (batch, writers) = state.take();
    assert_eq!(batch.len(), SEND_QUEUE);
    writers.into_iter().for_each(Waker::wake);
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert!(state.writable(&waker));
}

/// Ruling 6 of stage 1b.
#[test]
fn no_drain_is_asked_for_while_the_in_flight_bound_holds() {
    let mut state = ready();
    state.in_flight = IN_FLIGHT;
    assert!(!state.queue(SERVER, &transmit(b"a")).unwrap());
    assert!(!state.queue(SERVER, &transmit(b"b")).unwrap());
    assert!(state.take().0.is_empty());
    state.sent(1, None);
    assert!(state.settle().0, "a completion makes room");
    assert_eq!(state.take().0, [b"a".to_vec()]);
}

#[test]
fn datagrams_before_the_first_ready_are_held_and_then_drained() {
    let mut state = State::new();
    assert!(!state.queue(SERVER, &transmit(b"initial")).unwrap());
    assert!(state.take().0.is_empty());
    state.event(Event::Ready(path("en0", "192.0.2.1:5000")));
    assert!(state.settle().0);
    assert_eq!(state.take().0, [b"initial".to_vec()]);
    assert_eq!(state.counts.no_path, 0);
}

/// Ruling 5: a held queue cannot block for longer than the flow stays silent.
#[test]
fn a_waiting_or_failed_flow_drops_its_held_queue_and_wakes_the_writer() {
    fn waiting(state: &mut State) -> Vec<Waker> {
        state.event(Event::Waiting(None));
        state.settle().1
    }
    let stops: [fn(&mut State) -> Vec<Waker>; 2] = [waiting, State::fail];
    for stop in stops {
        let mut state = State::new();
        for _ in 0..SEND_QUEUE {
            state.queue(SERVER, &transmit(b"x")).unwrap();
        }
        let (counter, waker) = counter();
        assert!(!state.writable(&waker));
        stop(&mut state).into_iter().for_each(Waker::wake);
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        assert!(state.writable(&waker));
        assert!(!state.queue(SERVER, &transmit(b"x")).unwrap());
        assert_eq!(state.counts.no_path, u64::try_from(SEND_QUEUE).unwrap() + 1);
    }
}

#[test]
fn a_flow_that_is_not_viable_drops_and_counts() {
    let mut state = ready();
    state.event(Event::Viable(false));
    assert!(!state.queue(SERVER, &transmit(b"a")).unwrap());
    state.event(Event::Viable(true));
    assert!(state.queue(SERVER, &transmit(b"b")).unwrap());
    assert_eq!(state.take().0, [b"b".to_vec()]);
    assert_eq!(state.counts.no_path, 1);
}

#[test]
fn a_transmit_to_another_address_is_dropped() {
    let mut state = ready();
    let mut other = transmit(b"a");
    other.destination = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 4444);
    assert!(!state.queue(SERVER, &other).unwrap());
    assert!(state.take().0.is_empty());
    assert_eq!(state.counts.other_address, 1);
}

#[test]
fn a_full_ring_drops_the_new_datagram_and_reads_keep_order() {
    let mut state = State::new();
    for index in 0..=RECV_RING {
        state.received(&index.to_be_bytes());
    }
    assert_eq!(state.counts.ring_full, 1);

    let mut store = [[0; 16]; 2];
    let [first, second] = &mut store;
    let mut bufs = [IoSliceMut::new(first), IoSliceMut::new(second)];
    let mut metas = [RecvMeta::default(); 2];
    assert_eq!(state.read(SERVER, &mut bufs, &mut metas), 2);
    assert_eq!(metas[1].addr, SERVER);
    assert_eq!(metas[1].len, 8);
    assert_eq!(bufs[1][..8], 1usize.to_be_bytes());
}

/// Ruling 7, the socket's half: a flow reports its first datagram, and its next
/// after a watch.
#[test]
fn a_flow_reports_its_first_datagram_and_the_next_after_a_watch() {
    let mut state = ready();
    assert!(matches!(state.received(b"a"), Some(Report::Carried)));
    assert!(state.received(b"b").is_none());
    state.carried = false;
    assert!(
        matches!(state.received(b"c"), Some(Report::Carried)),
        "after a watch"
    );
}

/// Ruling 8.
#[test]
fn eight_failed_drains_fail_the_flow_and_a_datagram_too_big_is_counted_apart() {
    let mut state = ready();
    let error = Some(Error {
        domain: 1,
        code: 65,
    });
    let too_big = Some(Error {
        domain: 1,
        code: rustix::io::Errno::MSGSIZE.raw_os_error(),
    });
    for _ in 1..FAILED_DRAINS {
        assert!(state.sent(1, error).is_none());
    }
    assert!(state.sent(1, too_big).is_none(), "not in the run");
    state.sent(1, None);
    for _ in 1..FAILED_DRAINS {
        assert!(state.sent(1, error).is_none());
    }
    assert!(matches!(state.sent(1, error), Some(Report::Broken(_))));
    assert!(state.sent(1, error).is_none(), "reported once");
    assert_eq!(state.mode(), Mode::Drop);
    assert_eq!(state.counts.too_big, 1);
    assert_eq!(state.counts.send_errors, u64::from(2 * FAILED_DRAINS));
}

/// Ruling 9.
#[test]
fn a_run_of_failed_receives_fails_the_flow_and_a_datagram_ends_the_run() {
    let mut state = ready();
    for _ in 1..FAILED_RECEIVES {
        assert!(state.event(Event::ReceiveError(None)).is_none());
    }
    state.received(b"a");
    for _ in 1..FAILED_RECEIVES {
        assert!(state.event(Event::ReceiveError(None)).is_none());
    }
    assert!(matches!(
        state.event(Event::ReceiveError(None)),
        Some(Report::Broken(_))
    ));
    assert_eq!(state.mode(), Mode::Drop);
}

/// A flow that fails reports it once, and then nothing: no event, no receive
/// error and no first datagram reaches the supervisor, however many the
/// framework delivers. Both ways to fail, the framework's failed state and a
/// run of failed receives, go through the handler's entry points.
#[test]
fn a_failed_flow_reports_its_failure_once_and_then_nothing() {
    let (reports, mut inbox) = mpsc::unbounded_channel();
    let shared = Shared {
        id: FIRST_FLOW,
        target: Target {
            remote: SERVER,
            interface: None,
        },
        state: Mutex::new(State::new()),
        reports,
    };
    let posix_57 = Some(Error {
        domain: 1,
        code: 57,
    });
    let later = || {
        for _ in 0..1000 {
            shared.event(Event::ReceiveError(posix_57));
        }
        shared.event(Event::Viable(false));
        shared.event(Event::BetterPath(true));
        shared.event(Event::Failed(posix_57));
        shared.received(b"late");
    };

    shared.event(Event::Ready(path("en0", "192.0.2.1:5000")));
    shared.event(Event::Failed(posix_57));
    later();
    let mut got = Vec::new();
    while let Ok((_, report)) = inbox.try_recv() {
        got.push(report);
    }
    assert!(
        matches!(
            got.as_slice(),
            [
                Report::Event(Event::Ready(_)),
                Report::Event(Event::Failed(_))
            ]
        ),
        "{got:?}"
    );

    *shared.lock() = State::new();
    shared.event(Event::Ready(path("en0", "192.0.2.1:5000")));
    for _ in 0..FAILED_RECEIVES {
        shared.event(Event::ReceiveError(posix_57));
    }
    later();
    got.clear();
    while let Ok((_, report)) = inbox.try_recv() {
        got.push(report);
    }
    assert!(
        matches!(
            got.as_slice(),
            [Report::Event(Event::Ready(_)), Report::Broken(_)]
        ),
        "{got:?}"
    );
}

// ---------------------------------------------------------------------------
// The supervisor's decisions
// ---------------------------------------------------------------------------

/// A decision state whose first flow is ready on `en0`, and the clock.
fn working() -> (Decide, Instant) {
    let now = Instant::now();
    let mut decide = Decide::new(now);
    assert!(
        decide
            .report(FIRST_FLOW, ready_on("en0", "192.0.2.1:5000"), now)
            .is_empty()
    );
    (decide, now)
}

fn opened(actions: &[Action]) -> Option<FlowId> {
    actions.iter().find_map(|action| match action {
        Action::Open { id, .. } => Some(*id),
        _ => None,
    })
}

fn dropped(actions: &[Action]) -> Option<FlowId> {
    actions.iter().find_map(|action| match action {
        Action::Drop { id, .. } => Some(*id),
        _ => None,
    })
}

fn rebound(actions: &[Action]) -> Option<FlowId> {
    actions.iter().find_map(|action| match action {
        Action::Rebind { id, .. } => Some(*id),
        _ => None,
    })
}

fn fell_back(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|action| matches!(action, Action::FallBack { .. }))
}

/// Ruling 3, for a current flow that has received a datagram (stage 3b).
#[test]
fn a_failed_waiting_or_unviable_flow_gets_one_candidate_at_once() {
    for trouble in [
        Report::Event(Event::Failed(None)),
        Report::Broken("8 drains in a row failed"),
        Report::Event(Event::Waiting(None)),
        Report::Event(Event::Viable(false)),
    ] {
        let (mut decide, now) = working();
        decide.report(FIRST_FLOW, Report::Carried, now);
        let actions = decide.report(FIRST_FLOW, trouble, now);
        assert!(opened(&actions).is_some(), "{actions:?}");
        let again = decide.report(FIRST_FLOW, Report::Event(Event::Waiting(None)), now);
        assert_eq!(opened(&again), None, "one at a time");
    }
}

/// Ruling 3: the change of the better-path flag, not its level.
#[test]
fn a_better_path_opens_a_candidate_on_the_change_to_true() {
    let (mut decide, now) = working();
    let better = || Report::Event(Event::BetterPath(true));
    let id = opened(&decide.report(FIRST_FLOW, better(), now)).expect("a candidate");
    let actions = decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
    assert_eq!(dropped(&actions), Some(id), "same interface and address");
    assert!(
        decide.report(FIRST_FLOW, better(), now).is_empty(),
        "the level again"
    );
    decide.report(FIRST_FLOW, Report::Event(Event::BetterPath(false)), now);
    assert!(opened(&decide.report(FIRST_FLOW, better(), now)).is_some());
}

/// Ruling 4.
#[test]
fn a_ready_candidate_takes_over_when_the_current_flow_is_not_usable() {
    let (mut decide, now) = working();
    let id = opened(&decide.report(FIRST_FLOW, Report::Event(Event::Waiting(None)), now)).unwrap();
    let actions = decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
    assert_eq!(
        actions,
        [Action::Rebind {
            id,
            old: Some(path("en0", "192.0.2.1:5000")),
            new: Some(path("en0", "192.0.2.1:6000")),
        }]
    );
    assert!(
        decide
            .report(FIRST_FLOW, Report::Event(Event::Failed(None)), now)
            .is_empty()
    );
    assert!(opened(&decide.report(id, Report::Event(Event::Waiting(None)), now)).is_some());
}

/// Ruling 4.
#[test]
fn a_ready_candidate_on_another_path_takes_over_a_working_flow() {
    for other in [("en1", "192.0.2.1:6000"), ("en0", "192.0.2.2:6000")] {
        let (mut decide, now) = working();
        let better = Report::Event(Event::BetterPath(true));
        let id = opened(&decide.report(FIRST_FLOW, better, now)).unwrap();
        let actions = decide.report(id, ready_on(other.0, other.1), now);
        assert_eq!(rebound(&actions), Some(id), "{other:?}");
    }
}

/// Stage 3, ruling 2: a candidate opened because the current flow was not
/// usable takes over when it is ready, in whichever order the candidate's
/// ready state and the current flow's recovery come. The rebind is what makes
/// quinn send at once after an outage.
#[test]
fn a_candidate_for_trouble_takes_over_whether_or_not_the_current_flow_recovered() {
    let troubles: [(Event, fn() -> Report); 2] = [
        (Event::Waiting(None), || ready_on("en0", "192.0.2.1:5000")),
        (Event::Viable(false), || Report::Event(Event::Viable(true))),
    ];
    for (trouble, recovery) in troubles {
        for recovered_first in [true, false] {
            let (mut decide, now) = working();
            let id = opened(&decide.report(FIRST_FLOW, Report::Event(trouble.clone()), now))
                .expect("a candidate");
            let recover = |decide: &mut Decide| {
                let recovered = decide.report(FIRST_FLOW, recovery(), now);
                assert_eq!(dropped(&recovered), None, "{trouble:?}");
                recovered
            };
            let mut actions = Vec::new();
            if recovered_first {
                actions.extend(recover(&mut decide));
            }
            actions.extend(decide.report(id, ready_on("en0", "192.0.2.1:6000"), now));
            if !recovered_first {
                actions.extend(recover(&mut decide));
            }
            assert_eq!(rebound(&actions), Some(id), "{trouble:?} {recovered_first}");
        }
    }
}

/// Stage 3, ruling 2: when both reasons applied while a candidate was open,
/// the trouble decides, even on the current flow's interface and address.
#[test]
fn a_better_path_candidate_that_saw_trouble_takes_over() {
    let (mut decide, now) = working();
    let id = opened(&decide.report(FIRST_FLOW, Report::Event(Event::BetterPath(true)), now))
        .expect("a candidate");
    decide.report(FIRST_FLOW, Report::Event(Event::Viable(false)), now);
    decide.report(FIRST_FLOW, Report::Event(Event::Viable(true)), now);
    let actions = decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
    assert_eq!(rebound(&actions), Some(id));
}

/// Ruling 5.
#[test]
fn a_flow_with_no_state_for_3_s_counts_as_failed() {
    let now = Instant::now();
    let mut decide = Decide::new(now);
    assert_eq!(decide.next_tick(), Some(now + SILENT));
    assert!(
        decide
            .tick(now + SILENT - Duration::from_millis(1))
            .is_empty()
    );
    let actions = decide.tick(now + SILENT);
    assert!(
        matches!(actions[0], Action::Fail { id: FIRST_FLOW, .. }),
        "{actions:?}"
    );
    assert_eq!(opened(&actions), None, "it received no datagram");
    let later = now + SILENT + RETRY_FIRST;
    let id = opened(&decide.tick(later)).expect("a candidate after the wait");

    decide.report(id, Report::Event(Event::Waiting(None)), later);
    assert!(
        decide.tick(later + SILENT).is_empty(),
        "a waiting flow is not silent"
    );
}

/// Ruling 6.
#[test]
fn after_a_candidate_fails_the_next_waits_one_to_eight_seconds() {
    let (mut decide, mut now) = working();
    let actions = decide.report(FIRST_FLOW, Report::Event(Event::Waiting(None)), now);
    let mut id = opened(&actions).unwrap();
    for wait in [1, 2, 4, 8, 8] {
        decide.report(FIRST_FLOW, Report::Carried, now);
        let actions = decide.report(id, Report::Event(Event::Failed(None)), now);
        assert_eq!(dropped(&actions), Some(id));
        assert_eq!(opened(&actions), None);
        let wait = Duration::from_secs(wait);
        assert_eq!(decide.next_tick(), Some(now + wait));
        assert!(
            decide
                .tick(now + wait - Duration::from_millis(1))
                .is_empty()
        );
        now += wait;
        id = opened(&decide.tick(now)).expect("a candidate after the wait");
    }
}

/// Ruling 6: the doubled wait belongs to one episode. Once nothing wants a
/// candidate, the next failure waits 1 s again.
#[test]
fn the_retry_wait_starts_again_at_one_second_after_an_episode_ends() {
    let (mut decide, mut now) = working();
    let mut id = opened(&decide.report(FIRST_FLOW, Report::Event(Event::Waiting(None)), now))
        .expect("a candidate");
    for wait in [1, 2, 4] {
        decide.report(id, Report::Event(Event::Failed(None)), now);
        now += Duration::from_secs(wait);
        id = opened(&decide.tick(now)).expect("a candidate after the wait");
    }
    decide.report(FIRST_FLOW, Report::Carried, now);
    let recovered = decide.report(FIRST_FLOW, ready_on("en0", "192.0.2.1:5000"), now);
    assert_eq!(
        dropped(&recovered),
        None,
        "the episode ends; the candidate stays"
    );
    let took = decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
    assert_eq!(rebound(&took), Some(id));

    let id = opened(&decide.report(id, Report::Event(Event::Waiting(None)), now))
        .expect("a candidate at once");
    decide.report(id, Report::Event(Event::Failed(None)), now);
    assert_eq!(decide.next_tick(), Some(now + RETRY_FIRST));
}

/// Stage 3b: after a flow fails that has received no datagram, the next flow
/// opens only after the retry wait, whether the failed flow was the current
/// one or a candidate. After one that has received a datagram, at once.
#[test]
fn the_next_flow_waits_after_a_failure_with_no_datagram_and_not_after_one() {
    let (mut decide, now) = working();
    let actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    assert_eq!(opened(&actions), None, "{actions:?}");
    assert_eq!(decide.next_tick(), Some(now + RETRY_FIRST));
    assert!(
        decide
            .tick(now + RETRY_FIRST - Duration::from_millis(1))
            .is_empty()
    );
    assert!(opened(&decide.tick(now + RETRY_FIRST)).is_some());

    let (mut decide, now) = working();
    decide.report(FIRST_FLOW, Report::Carried, now);
    let actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    assert!(opened(&actions).is_some(), "{actions:?}");
}

/// Stage 3b: flows that are ready and fail at once, as on an address that is
/// going away, reach the fallback no sooner than 15 s after the first failure.
#[test]
fn five_failed_flows_in_a_row_take_at_least_15_s() {
    let (mut decide, start) = working();
    let mut now = start;
    let mut actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    while !fell_back(&actions) {
        if let Some(id) = opened(&actions) {
            decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
            actions = decide.report(id, Report::Event(Event::Failed(None)), now);
        } else {
            now = decide.next_tick().expect("a wait");
            actions = decide.tick(now);
        }
    }
    assert!(now - start >= Duration::from_secs(15), "{:?}", now - start);
}

/// Ruling 7.
#[test]
fn five_failed_flows_fall_back_and_only_a_datagram_resets_the_count() {
    let (mut decide, mut now) = working();
    let mut actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    for failed in 2..=FAILED_FLOWS {
        assert!(!fell_back(&actions), "after {}", failed - 1);
        now = decide.next_tick().expect("the wait");
        let id = opened(&decide.tick(now)).expect("a candidate");
        assert_eq!(
            rebound(&decide.report(id, ready_on("en0", "192.0.2.1:6000"), now)),
            Some(id)
        );
        actions = decide.report(id, Report::Broken("8 drains in a row failed"), now);
    }
    assert!(fell_back(&actions), "{actions:?}");
    assert!(decide.report(FIRST_FLOW, Report::Carried, now).is_empty());

    let (mut decide, mut now) = working();
    let better = Report::Event(Event::BetterPath(true));
    let mut id = opened(&decide.report(FIRST_FLOW, better, now)).unwrap();
    for _ in 0..FAILED_FLOWS {
        let actions = decide.report(id, Report::Event(Event::Failed(None)), now);
        assert!(
            actions.contains(&Action::Watch { id: FIRST_FLOW }),
            "{actions:?}"
        );
        decide.report(FIRST_FLOW, Report::Carried, now);
        now += RETRY_MAX;
        id = opened(&decide.tick(now)).expect("the better path is tried again");
    }

    let (mut decide, now) = working();
    decide.report(FIRST_FLOW, Report::Carried, now);
    let mut actions = decide.report(FIRST_FLOW, Report::Event(Event::Failed(None)), now);
    for _ in 2..FAILED_FLOWS {
        let id = opened(&actions).unwrap();
        decide.report(id, ready_on("en0", "192.0.2.1:6000"), now);
        decide.report(id, Report::Carried, now);
        actions = decide.report(id, Report::Event(Event::Failed(None)), now);
    }
    assert!(!fell_back(&actions), "each flow carried a datagram");
}

// ---------------------------------------------------------------------------
// The rebind, for real
// ---------------------------------------------------------------------------

/// A stream open on the first flow carries bytes both ways after the
/// supervisor moves the endpoint to a second flow, on the same connection,
/// and the server sees the client's new port.
///
/// The move is started by telling the supervisor that the first flow waits,
/// which it does not: on loopback no path change can be made. Everything after
/// that report is the real path: a candidate flow, its ready state, the
/// decision, and `rebind_abstract`. Without the rebind the endpoint keeps its
/// first socket and the test fails at the change of port.
#[tokio::test]
async fn a_rebind_moves_an_open_stream_to_a_second_flow() {
    let (server_config, client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = server.local_addr().unwrap();
    let mut client = quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_config);
    let (reports, inbox) = mpsc::unbounded_channel();
    let target = Target {
        remote: address,
        interface: None,
    };
    let sockets = ClientSockets::new(None).unwrap();
    let supervisor = Supervisor::new(&client, &sockets, target, reports.clone()).unwrap();
    let (_targets, retargets) = mpsc::unbounded_channel();
    let supervisor = tokio::spawn(supervisor.run(inbox, retargets));

    let (connection, accepted) = tokio::join!(
        async { client.connect(address, "localhost").unwrap().await.unwrap() },
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let echo = tokio::spawn(async move {
        let (mut send, mut recv) = accepted.accept_bi().await.unwrap();
        let mut buf = vec![0; 4096];
        while let Some(read) = recv.read(&mut buf).await.unwrap() {
            send.write_all(&buf[..read]).await.unwrap();
        }
        accepted
    });
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let mut round = async |payload: &[u8]| {
        send.write_all(payload).await.unwrap();
        let mut back = vec![0; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut back))
            .await
            .expect("the echo arrives")
            .unwrap();
        assert_eq!(back, payload);
    };
    round(&[1; 50_000]).await;
    let before = client.local_addr().unwrap();

    reports
        .send((FIRST_FLOW, Report::Event(Event::Waiting(None))))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while client.local_addr().unwrap() == before {
        assert!(Instant::now() < deadline, "the endpoint never moved");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let after = client.local_addr().unwrap();
    assert_ne!(after.port(), before.port());

    round(&[2; 50_000]).await;
    round(&[3; 50_000]).await;
    send.finish().unwrap();
    let accepted = echo.await.unwrap();
    assert_eq!(
        accepted.remote_address().port(),
        after.port(),
        "the server saw the move"
    );
    assert!(connection.close_reason().is_none(), "the same connection");
    supervisor.abort();
}

// ---------------------------------------------------------------------------
// The retarget
// ---------------------------------------------------------------------------

/// Has `supervisor` act on what flow `id` reports.
fn tell(supervisor: &mut Supervisor, id: FlowId, report: Report) {
    for action in supervisor.decide.report(id, report, Instant::now()) {
        supervisor.act(action);
    }
}

/// A target its flow goes to already replaces nothing. Another address, or
/// another interface, replaces the current flow once and drops the candidate
/// to the old target, and every later candidate goes to the new target.
#[tokio::test]
async fn a_retarget_replaces_the_flow_once_and_later_candidates_follow_it() {
    let client = quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let (reports, _inbox) = mpsc::unbounded_channel();
    let at = |port, interface| Target {
        remote: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
        interface,
    };
    let current = |supervisor: &Supervisor| {
        (
            supervisor.current.shared.id,
            supervisor.current.shared.target,
        )
    };
    let first = at(4443, None);
    let sockets = ClientSockets::new(None).unwrap();
    let mut supervisor = Supervisor::new(&client, &sockets, first, reports).unwrap();

    supervisor.retarget(first).unwrap();
    assert_eq!(current(&supervisor), (FIRST_FLOW, first));
    tell(
        &mut supervisor,
        FIRST_FLOW,
        Report::Event(Event::Waiting(None)),
    );
    assert!(
        supervisor.candidate.is_some(),
        "a candidate to the first target"
    );

    let moved = at(4444, None);
    supervisor.retarget(moved).unwrap();
    let (id, target) = current(&supervisor);
    assert_eq!(target, moved);
    assert!(supervisor.candidate.is_none(), "the old target's candidate");
    supervisor.retarget(moved).unwrap();
    assert_eq!(current(&supervisor), (id, moved));

    let lo0 = crate::quic::interface_index("lo0").expect("lo0");
    let held = at(4444, Some(lo0));
    supervisor.retarget(held).unwrap();
    let (next, target) = current(&supervisor);
    assert_eq!((next, target), (id + 1, held), "one new flow");

    tell(&mut supervisor, next, Report::Event(Event::Waiting(None)));
    let candidate = supervisor.candidate.as_ref().expect("a candidate");
    assert_eq!(candidate.shared.target, held);
}

/// A fallback whose plain socket cannot be opened leaves the endpoint marked
/// as on Network.framework, and the next target opens the socket again, even
/// the same one: for a server given as an address, the next connection
/// attempt names that same target. Once a socket is open, a target it serves
/// already replaces nothing.
///
/// The fallback is made to fail by a target held to an interface that does
/// not exist. A flow cannot be opened to that target, so the supervisor
/// starts on loopback and the target is changed under it.
#[tokio::test]
async fn a_failed_fallback_opens_the_socket_at_the_next_target() {
    let client = quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let (reports, _inbox) = mpsc::unbounded_channel();
    let sockets = ClientSockets::new(None).unwrap();
    let on_loopback = Target {
        remote: SERVER,
        interface: None,
    };
    let mut supervisor = Supervisor::new(&client, &sockets, on_loopback, reports).unwrap();
    let nowhere = Target {
        interface: NonZeroU32::new(u32::MAX),
        ..on_loopback
    };
    supervisor.target = nowhere;

    let mut fallen = supervisor
        .act(Action::FallBack {
            failed: FAILED_FLOWS,
        })
        .expect("the fallback ends the flows");
    assert!(
        !supervisor.fallen_back.load(Ordering::Relaxed),
        "no plain socket is under the endpoint"
    );
    assert!(
        fallen.retarget(nowhere).is_err(),
        "the same target tries the socket again"
    );
    assert!(!supervisor.fallen_back.load(Ordering::Relaxed));

    fallen.retarget(on_loopback).expect("a socket on loopback");
    assert!(supervisor.fallen_back.load(Ordering::Relaxed));
    let on_socket = client.local_addr().unwrap();
    assert!(
        on_socket.ip().is_unspecified() && on_socket.port() != 0,
        "a plain socket on the wildcard address: {on_socket}"
    );
    fallen.retarget(on_loopback).expect("the socket serves it");
    assert_eq!(client.local_addr().unwrap(), on_socket);
}
