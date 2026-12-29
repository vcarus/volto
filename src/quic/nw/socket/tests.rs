use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;
use std::time::Duration;

use nix::net::if_::InterfaceFlags;
use tokio::sync::mpsc;
use volto_nwflow::Path;

use super::*;
use crate::quic::nw::decide::FIRST_FLOW;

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

fn opening_with_inbox() -> (Arc<Shared>, mpsc::UnboundedReceiver<(FlowId, Report)>) {
    let (reports, inbox) = mpsc::unbounded_channel();
    let shared = Arc::new(Shared::new(
        FIRST_FLOW,
        Target {
            remote: SERVER,
            interface: None,
        },
        reports,
    ));
    (shared, inbox)
}

/// A shared socket state whose flow is opening.
fn opening() -> Arc<Shared> {
    opening_with_inbox().0
}

/// A shared socket state whose flow is ready.
fn ready_with_inbox() -> (Arc<Shared>, mpsc::UnboundedReceiver<(FlowId, Report)>) {
    let (shared, mut inbox) = opening_with_inbox();
    shared.event(Event::Ready(path("lo0", "127.0.0.1:5000")));
    let _ = inbox.try_recv();
    (shared, inbox)
}

fn ready() -> Arc<Shared> {
    ready_with_inbox().0
}

fn drain_batch(shared: &Shared) -> (Vec<Vec<u8>>, Vec<Waker>) {
    let mut batch = Vec::new();
    let writers = shared.with_send(|send| send.take_into(&mut batch));
    (batch, writers)
}

#[test]
fn only_the_first_datagram_before_a_drain_asks_for_one() {
    let shared = ready();
    assert!(shared.queue(&transmit(b"a")).unwrap());
    assert!(!shared.queue(&transmit(b"b")).unwrap());
    assert_eq!(drain_batch(&shared).0, [b"a".to_vec(), b"b".to_vec()]);
    assert!(shared.queue(&transmit(b"c")).unwrap());
}

#[test]
fn a_full_queue_blocks_and_a_drain_wakes_the_writer() {
    let shared = ready();
    for _ in 0..SEND_QUEUE {
        shared.queue(&transmit(b"x")).unwrap();
    }
    let error = shared.queue(&transmit(b"x")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    let (counter, waker) = counter();
    assert!(!shared.writable(&waker));
    assert!(!shared.writable(&waker), "registered once");
    let (batch, writers) = drain_batch(&shared);
    assert_eq!(batch.len(), SEND_QUEUE);
    writers.into_iter().for_each(Waker::wake);
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert!(shared.writable(&waker));
}

/// The framework queues sends without a bound, so no drain is asked for while [`IN_FLIGHT`]
/// datagrams are in it, and a completion makes room.
#[test]
fn no_drain_is_asked_for_while_the_in_flight_bound_holds() {
    let shared = ready();
    shared.with_send(|send| send.in_flight = IN_FLIGHT);
    assert!(!shared.queue(&transmit(b"a")).unwrap());
    assert!(!shared.queue(&transmit(b"b")).unwrap());
    assert!(drain_batch(&shared).0.is_empty());
    assert!(shared.sent(1, None), "a completion makes room");
    assert_eq!(drain_batch(&shared).0, [b"a".to_vec()]);
}

#[test]
fn datagrams_before_the_first_ready_are_held_and_then_drained() {
    let shared = opening();
    assert!(!shared.queue(&transmit(b"initial")).unwrap());
    assert!(drain_batch(&shared).0.is_empty());
    assert!(shared.event(Event::Ready(path("en0", "192.0.2.1:5000"))));
    assert_eq!(drain_batch(&shared).0, [b"initial".to_vec()]);
    assert_eq!(shared.with_send(|send| send.counts.no_path), 0);
}

/// A held queue cannot block for longer than the flow stays silent (D141 rule 3).
#[test]
fn a_waiting_or_failed_flow_drops_its_held_queue_and_wakes_the_writer() {
    fn waiting(shared: &Shared) {
        shared.event(Event::Waiting(None));
    }
    fn failing(shared: &Shared) {
        let writers = shared.with_send(SendState::fail);
        writers.into_iter().for_each(Waker::wake);
    }
    let stops: [fn(&Shared); 2] = [waiting, failing];
    for stop in stops {
        let shared = opening();
        for _ in 0..SEND_QUEUE {
            shared.queue(&transmit(b"x")).unwrap();
        }
        let (counter, waker) = counter();
        assert!(!shared.writable(&waker));
        stop(&shared);
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        assert!(shared.writable(&waker));
        assert!(!shared.queue(&transmit(b"x")).unwrap());
        assert_eq!(
            shared.with_send(|send| send.counts.no_path),
            u64::try_from(SEND_QUEUE).unwrap() + 1
        );
    }
}

#[test]
fn a_flow_that_is_not_viable_drops_and_counts() {
    let shared = ready();
    shared.event(Event::Viable(false));
    assert!(!shared.queue(&transmit(b"a")).unwrap());
    shared.event(Event::Viable(true));
    assert!(shared.queue(&transmit(b"b")).unwrap());
    assert_eq!(drain_batch(&shared).0, [b"b".to_vec()]);
    assert_eq!(shared.with_send(|send| send.counts.no_path), 1);
}

#[test]
fn a_transmit_to_another_address_is_dropped() {
    let shared = ready();
    let mut other = transmit(b"a");
    other.destination = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 4444);
    assert!(!shared.queue(&other).unwrap());
    assert!(drain_batch(&shared).0.is_empty());
    assert_eq!(shared.with_send(|send| send.counts.other_address), 1);
}

#[test]
fn a_full_ring_drops_the_new_datagram_and_reads_keep_order() {
    let shared = opening();
    for index in 0..=RECV_RING {
        shared.received(&index.to_be_bytes());
    }
    assert_eq!(shared.with_recv(|recv| recv.ring_full), 1);

    let mut store = [[0; 16]; 2];
    let [first, second] = &mut store;
    let mut bufs = [IoSliceMut::new(first), IoSliceMut::new(second)];
    let mut metas = [RecvMeta::default(); 2];
    assert_eq!(shared.read(&mut bufs, &mut metas, None), 2);
    assert_eq!(metas[1].addr, SERVER);
    assert_eq!(metas[1].len, 8);
    assert_eq!(bufs[1][..8], 1usize.to_be_bytes());
}

/// The socket's half of D141 rule 5: a flow reports its first datagram, and its next after a watch.
#[test]
fn a_flow_reports_its_first_datagram_and_the_next_after_a_watch() {
    let (shared, mut inbox) = ready_with_inbox();
    shared.received(b"a");
    assert!(matches!(inbox.try_recv(), Ok((_, Report::Carried))));
    shared.received(b"b");
    assert!(inbox.try_recv().is_err());
    shared.watch();
    shared.received(b"c");
    assert!(
        matches!(inbox.try_recv(), Ok((_, Report::Carried))),
        "after a watch"
    );
}

/// Eight drains in a row that fail count as the flow failing, reported once. A datagram too big for
/// the path fails alone, and is counted apart.
#[test]
fn eight_failed_drains_fail_the_flow_and_a_datagram_too_big_is_counted_apart() {
    let (shared, mut inbox) = ready_with_inbox();
    let error = Some(Error {
        domain: 1,
        code: 65,
    });
    let too_big = Some(Error {
        domain: 1,
        code: rustix::io::Errno::MSGSIZE.raw_os_error(),
    });
    for _ in 1..FAILED_DRAINS {
        shared.sent(1, error);
        assert!(inbox.try_recv().is_err());
    }
    shared.sent(1, too_big);
    assert!(inbox.try_recv().is_err(), "not in the run");
    shared.sent(1, None);
    for _ in 1..FAILED_DRAINS {
        shared.sent(1, error);
        assert!(inbox.try_recv().is_err());
    }
    shared.sent(1, error);
    assert!(matches!(inbox.try_recv(), Ok((_, Report::Broken(_)))));
    shared.sent(1, error);
    assert!(inbox.try_recv().is_err(), "reported once");
    assert_eq!(shared.with_send(|send| send.mode()), Mode::Drop);
    assert_eq!(shared.with_send(|send| send.counts.too_big), 1);
    assert_eq!(
        shared.with_send(|send| send.counts.send_errors),
        u64::from(2 * FAILED_DRAINS)
    );
}

/// A run of 32 failed receives counts as the flow failing, and a datagram ends the run.
#[test]
fn a_run_of_failed_receives_fails_the_flow_and_a_datagram_ends_the_run() {
    let (shared, mut inbox) = ready_with_inbox();
    for _ in 1..FAILED_RECEIVES {
        shared.event(Event::ReceiveError(None));
        assert!(inbox.try_recv().is_err());
    }
    shared.received(b"a");
    assert!(matches!(inbox.try_recv(), Ok((_, Report::Carried))));
    for _ in 1..FAILED_RECEIVES {
        shared.event(Event::ReceiveError(None));
        assert!(inbox.try_recv().is_err());
    }
    shared.event(Event::ReceiveError(None));
    assert!(matches!(inbox.try_recv(), Ok((_, Report::Broken(_)))));
    assert_eq!(shared.with_send(|send| send.mode()), Mode::Drop);
}

/// A flow that fails reports it once, and then nothing: no event, no receive error and no first
/// datagram reaches the supervisor, however many the framework delivers. Both ways to fail, the
/// framework's failed state and a run of failed receives, go through the handler's entry points.
#[test]
fn a_failed_flow_reports_its_failure_once_and_then_nothing() {
    let posix_57 = Some(Error {
        domain: 1,
        code: 57,
    });
    let later = |shared: &Shared| {
        for _ in 0..1000 {
            shared.event(Event::ReceiveError(posix_57));
        }
        shared.event(Event::Viable(false));
        shared.event(Event::BetterPath(true));
        shared.event(Event::Failed(posix_57));
        shared.received(b"late");
    };

    let (shared, mut inbox) = opening_with_inbox();
    shared.event(Event::Ready(path("en0", "192.0.2.1:5000")));
    shared.event(Event::Failed(posix_57));
    later(&shared);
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

    let (shared, mut inbox) = opening_with_inbox();
    shared.event(Event::Ready(path("en0", "192.0.2.1:5000")));
    for _ in 0..FAILED_RECEIVES {
        shared.event(Event::ReceiveError(posix_57));
    }
    later(&shared);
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

/// The first ready or waiting state of a flow to `target`.
async fn first_state(target: Target) -> Event {
    let (reports, mut inbox) = mpsc::unbounded_channel();
    let _socket = NwSocket::open(target, FIRST_FLOW, reports).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (_, report) = inbox.recv().await.expect("the socket is open");
            if let Report::Event(event @ (Event::Ready(_) | Event::Waiting(_))) = report {
                break event;
            }
        }
    })
    .await
    .expect("a ready or waiting state within 5 s")
}

/// A flow that names no interface, to this machine's own address on an interface that is not
/// loopback, never becomes ready on a loopback interface: a flow to an address that is not loopback
/// must not run over one. Before the shim prohibited the loopback type, the flow was ready on
/// `lo0`.
///
/// The system usually routes an own address over `lo0` alone, so the flow waits. That is the
/// system's choice and not the rule: the same flow has also been seen ready on `en0`, twice in more
/// than a thousand runs on the development Mac, with no cause found. Either outcome keeps the rule,
/// so the test takes both. The interface is not point-to-point, because the framework sends to the
/// own address of a tunnel interface over that tunnel.
#[tokio::test]
async fn a_flow_with_no_interface_to_an_own_address_stays_off_loopback() {
    let interfaces: Vec<_> = nix::ifaddrs::getifaddrs().unwrap().collect();
    let own = interfaces.iter().find_map(|found| {
        let skip = InterfaceFlags::IFF_LOOPBACK | InterfaceFlags::IFF_POINTOPOINT;
        if !found.flags.contains(InterfaceFlags::IFF_UP) || found.flags.intersects(skip) {
            return None;
        }
        Some(found.address?.as_sockaddr_in()?.ip())
    });
    let Some(own) = own else {
        eprintln!(
            "skipped: no IPv4 address on an interface that is up, not loopback and not point-to-point"
        );
        return;
    };
    let first = first_state(Target {
        remote: SocketAddr::new(own.into(), 9),
        interface: None,
    })
    .await;
    let on_loopback = |path: &Path| {
        interfaces.iter().any(|found| {
            found.interface_name == path.interface
                && found.flags.contains(InterfaceFlags::IFF_LOOPBACK)
        })
    };
    assert!(
        !matches!(&first, Event::Ready(path) if on_loopback(path)),
        "{first:?}"
    );
}

/// A flow that names no interface, to an IPv4-mapped loopback address, becomes ready. The address
/// reaches 127.0.0.1, which only the loopback interface carries, so a flow kept off that interface
/// would wait for ever.
#[tokio::test]
async fn a_flow_with_no_interface_to_a_mapped_loopback_address_becomes_ready() {
    let first = first_state(Target {
        remote: "[::ffff:127.0.0.1]:9".parse().unwrap(),
        interface: None,
    })
    .await;
    assert!(matches!(first, Event::Ready(_)), "{first:?}");
}

#[test]
fn receive_progresses_while_send_lock_is_held() {
    let shared = ready();
    let locked = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));
    let writer_shared = shared.clone();
    let writer_locked = locked.clone();
    let writer_release = release.clone();
    let writer = std::thread::spawn(move || {
        writer_shared.with_send(|_| {
            writer_locked.wait();
            writer_release.wait();
        });
    });
    locked.wait();

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let reader_shared = shared.clone();
    let reader = std::thread::spawn(move || {
        reader_shared.received(b"inbound-while-sending");
        reader_shared.received_all();
        let mut raw = [0_u8; 32];
        let mut bufs = [IoSliceMut::new(&mut raw)];
        let mut metas = [RecvMeta::default(); 1];
        let count = reader_shared.read(&mut bufs, &mut metas, None);
        let _ = done_tx.send((count, metas[0].len));
    });
    let outcome = done_rx.recv_timeout(Duration::from_millis(250));
    release.wait();
    writer.join().unwrap();
    reader.join().unwrap();
    assert_eq!(
        outcome.expect("inbound receive callback blocked behind held send lock"),
        (1, b"inbound-while-sending".len())
    );
}

#[test]
fn send_progresses_while_recv_lock_is_held() {
    let shared = ready();
    let locked = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));
    let reader_shared = shared.clone();
    let reader_locked = locked.clone();
    let reader_release = release.clone();
    let reader = std::thread::spawn(move || {
        reader_shared.with_recv(|_| {
            reader_locked.wait();
            reader_release.wait();
        });
    });
    locked.wait();

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let writer_shared = shared.clone();
    let writer = std::thread::spawn(move || {
        let ask_drain = writer_shared
            .queue(&transmit(b"outbound-while-receiving"))
            .unwrap();
        let (_, waker) = counter();
        let room = writer_shared.writable(&waker);
        let (batch, _) = drain_batch(&writer_shared);
        let _ = done_tx.send((ask_drain, room, batch));
    });
    let outcome = done_rx.recv_timeout(Duration::from_millis(250));
    release.wait();
    reader.join().unwrap();
    writer.join().unwrap();
    assert_eq!(
        outcome.expect("outbound send path blocked behind held receive lock"),
        (true, true, vec![b"outbound-while-receiving".to_vec()])
    );
}

#[test]
fn callback_panic_recovers_poisoned_locks_wakes_waiters_and_reports_broken_flow() {
    let target = Target {
        remote: SERVER,
        interface: None,
    };
    let (reports, mut inbox) = tokio::sync::mpsc::unbounded_channel();
    let shared = Arc::new(Shared::new(7, target, reports));
    let _ = shared.event(Event::Ready(Path {
        interface: "lo0".into(),
        local: Some("127.0.0.1:50000".parse().unwrap()),
        max_datagram: 1472,
    }));

    for _ in 0..SEND_QUEUE {
        let _ = shared.queue(&transmit(b"queued")).unwrap();
    }
    let (writer_wakes, writer_waker) = counter();
    assert!(!shared.writable(&writer_waker));

    let (reader_wakes, reader_waker) = counter();
    let mut raw = [0_u8; 16];
    let mut bufs = [IoSliceMut::new(&mut raw)];
    let mut metas = [RecvMeta::default(); 1];
    assert_eq!(shared.read(&mut bufs, &mut metas, Some(&reader_waker)), 0);

    // Poison both locks as a panic inside a callback holding either lock would.
    let s1 = shared.clone();
    let _ = std::thread::spawn(move || {
        let _guard = s1.send.0.state.lock().unwrap();
        panic!("poison send lock");
    })
    .join();
    let s2 = shared.clone();
    let _ = std::thread::spawn(move || {
        let _guard = s2.recv.0.state.lock().unwrap();
        panic!("poison recv lock");
    })
    .join();

    let _ = inbox.try_recv(); // drain initial Ready report
    let sampler = crate::logfmt::Sampler::new();
    let logs = crate::logfmt::captured("error", || {
        shared.panicked_with(&sampler);
        shared.panicked_with(&sampler);
        shared.panicked_with(&sampler);
    });

    assert_eq!(sampler.seen(), 3);
    assert_eq!(
        logs.matches("log_id=\"k8n3w5p2\"").count(),
        2,
        "1st and 2nd panics log on doubling schedule, 3rd is suppressed:\n{logs}"
    );
    assert_eq!(writer_wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(reader_wakes.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        inbox.try_recv(),
        Ok((7, Report::Broken("a flow callback panicked")))
    ));
    assert!(
        inbox.try_recv().is_err(),
        "give_up reports Broken at most once"
    );
}

#[test]
fn drain_reuses_outer_batch_capacity_and_clears_inner_datagrams() {
    let shared = ready();
    for i in 0..40_u8 {
        shared.queue(&transmit(&[i; 16])).unwrap();
    }
    let mut first = Vec::new();
    shared.drain_with(|datagram| first.push(datagram.to_vec()));
    assert_eq!(first.len(), 40);
    assert_eq!(first[0], vec![0_u8; 16]);
    assert_eq!(first[39], vec![39_u8; 16]);

    let cap = {
        let batch = shared.drain_batch.lock().unwrap();
        assert!(batch.is_empty(), "drain must drop every inner datagram");
        assert!(batch.capacity() >= 40);
        batch.capacity()
    };

    for i in 0..5_u8 {
        shared.queue(&transmit(&[i + 100; 8])).unwrap();
    }
    let mut second = Vec::new();
    shared.drain_with(|datagram| second.push(datagram.to_vec()));
    assert_eq!(second.len(), 5);
    assert_eq!(second[4], vec![104_u8; 8]);

    let batch = shared.drain_batch.lock().unwrap();
    assert!(batch.is_empty());
    assert_eq!(batch.capacity(), cap, "outer batch capacity is reused");
}

#[test]
fn counters_saturate_at_max_instead_of_wrapping() {
    let shared = ready();
    shared.with_send(|send| {
        send.counts = SendCounts {
            no_path: u64::MAX,
            other_address: u64::MAX,
            send_errors: u64::MAX,
            too_big: u64::MAX,
        };
        send.drain_failures = u32::MAX;
    });
    shared.with_recv(|recv| {
        recv.ring_full = u64::MAX;
    });

    let mut other = transmit(b"x");
    other.destination = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 4444);
    assert!(!shared.queue(&other).unwrap());

    let too_big = Some(Error {
        domain: 1,
        code: rustix::io::Errno::MSGSIZE.raw_os_error(),
    });
    let error = Some(Error {
        domain: 1,
        code: 65,
    });
    shared.sent(1, too_big);
    shared.sent(1, error);

    // Queue in Drop mode (flow failed after send error) and saturate `no_path`.
    assert!(!shared.queue(&transmit(b"dropped")).unwrap());
    // Also exercise `settle` dropping a non-empty outbound queue when `no_path == u64::MAX`.
    let opening_shared = opening();
    opening_shared.with_send(|send| send.counts.no_path = u64::MAX);
    opening_shared.queue(&transmit(b"held")).unwrap();
    opening_shared.event(Event::Waiting(None));

    // Saturate `RecvState::ring_full`.
    for _ in 0..=RECV_RING {
        shared.received(b"in");
    }

    shared.with_send(|send| {
        assert_eq!(send.counts.no_path, u64::MAX);
        assert_eq!(send.counts.other_address, u64::MAX);
        assert_eq!(send.counts.send_errors, u64::MAX);
        assert_eq!(send.counts.too_big, u64::MAX);
        assert_eq!(send.drain_failures, u32::MAX);
    });
    assert_eq!(
        opening_shared.with_send(|send| send.counts.no_path),
        u64::MAX
    );
    assert_eq!(shared.with_recv(|recv| recv.ring_full), u64::MAX);
}

#[test]
fn receive_error_and_failure_atomics_saturate_at_max() {
    let (shared, mut inbox) = ready_with_inbox();
    shared.receive_errors.store(u64::MAX - 1, Ordering::Relaxed);
    shared
        .receive_failures
        .store(u32::MAX - 1, Ordering::Relaxed);

    shared.event(Event::ReceiveError(None));
    assert_eq!(shared.receive_errors.load(Ordering::Relaxed), u64::MAX);
    assert_eq!(shared.receive_failures.load(Ordering::Relaxed), u32::MAX);
    assert!(matches!(inbox.try_recv(), Ok((_, Report::Broken(_)))));

    shared.event(Event::ReceiveError(None));
    assert_eq!(shared.receive_errors.load(Ordering::Relaxed), u64::MAX);
    assert_eq!(shared.receive_failures.load(Ordering::Relaxed), u32::MAX);
    assert!(
        inbox.try_recv().is_err(),
        "saturated receive failures must not re-report Broken"
    );
}

/// Exhaustive BFS model check of `SendState` across bounded low-queue/in-flight-headroom and
/// full-queue/writer-wakeup state spaces (D141, D169).
#[test]
fn model_check_nw_socket_send_state_lifecycle_and_drain_conservation() {
    use std::collections::{BTreeSet, VecDeque};

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum PhaseKey {
        Opening,
        Ready,
        Waiting,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum LinkKey {
        Active { phase: PhaseKey, viable: bool },
        Failed,
    }

    impl LinkKey {
        fn to_link(self) -> Link {
            match self {
                Self::Active { phase, viable } => Link::Active {
                    phase: match phase {
                        PhaseKey::Opening => Phase::Opening,
                        PhaseKey::Ready => Phase::Ready,
                        PhaseKey::Waiting => Phase::Waiting,
                    },
                    viable,
                },
                Self::Failed => Link::Failed,
            }
        }

        fn from_link(link: &Link) -> Self {
            match *link {
                Link::Active { phase, viable } => Self::Active {
                    phase: match phase {
                        Phase::Opening => PhaseKey::Opening,
                        Phase::Ready => PhaseKey::Ready,
                        Phase::Waiting => PhaseKey::Waiting,
                    },
                    viable,
                },
                Link::Failed => Self::Failed,
            }
        }

        fn expected_mode(self) -> Mode {
            match self {
                Self::Active {
                    phase: PhaseKey::Ready,
                    viable: true,
                } => Mode::Send,
                Self::Active {
                    phase: PhaseKey::Opening,
                    viable: true,
                } => Mode::Hold,
                Self::Active { .. } | Self::Failed => Mode::Drop,
            }
        }
    }

    let send_err = Some(Error {
        domain: 1,
        code: 65,
    });
    let msgsize_err = Some(Error {
        domain: 1,
        code: rustix::io::Errno::MSGSIZE.raw_os_error(),
    });
    let ready_path = || path("en0", "192.0.2.1:5000");

    // Pass 1: low-queue (`0..=2`), in-flight headroom near `IN_FLIGHT`
    // (`IN_FLIGHT - 2..=IN_FLIGHT`), and full `0..=FAILED_DRAINS` failure streak accounting.
    const BASE_IN_FLIGHT: usize = IN_FLIGHT - 2;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct LowState {
        link: LinkKey,
        queued: u8,
        in_flight_delta: u8,
        drain_scheduled: bool,
        drain_failures: u8,
    }

    let build_low = |s: LowState| {
        let mut state = SendState::new();
        state.link = s.link.to_link();
        for _ in 0..s.queued {
            state.outbound.push_back(Vec::new());
        }
        state.in_flight = BASE_IN_FLIGHT + usize::from(s.in_flight_delta);
        state.drain_scheduled = s.drain_scheduled;
        state.drain_failures = u32::from(s.drain_failures);
        state
    };

    let init_low = LowState {
        link: LinkKey::Active {
            phase: PhaseKey::Opening,
            viable: true,
        },
        queued: 0,
        in_flight_delta: 0,
        drain_scheduled: false,
        drain_failures: 0,
    };
    let mut visited_low = BTreeSet::new();
    let mut queue_low = VecDeque::new();
    visited_low.insert(init_low);
    queue_low.push_back(init_low);

    let mut saw_failed_drains_break = false;
    let mut saw_msgsize_excluded = false;
    let mut saw_sent_ok_reset = false;
    let mut saw_failed_absorption = false;

    while let Some(cur) = queue_low.pop_front() {
        let probe = build_low(cur);
        assert_eq!(probe.mode(), cur.link.expected_mode());
        assert!(probe.in_flight <= IN_FLIGHT);

        let mut push_low = |next: &SendState| {
            assert_eq!(next.mode(), LinkKey::from_link(&next.link).expected_mode());
            assert!(next.in_flight <= IN_FLIGHT);
            let encoded = LowState {
                link: LinkKey::from_link(&next.link),
                queued: u8::try_from(next.outbound.len()).unwrap(),
                in_flight_delta: u8::try_from(next.in_flight - BASE_IN_FLIGHT).unwrap(),
                drain_scheduled: next.drain_scheduled,
                drain_failures: u8::try_from(next.drain_failures.min(FAILED_DRAINS)).unwrap(),
            };
            if visited_low.insert(encoded) {
                queue_low.push_back(encoded);
            }
        };

        // 1. Queue (bounded at 2 in Send/Hold; always exercised in Drop to check `no_path`).
        if cur.queued < 2 || cur.link.expected_mode() == Mode::Drop {
            let mut st = build_low(cur);
            let ask = st.queue(b"p", &mut None).unwrap();
            if cur.link.expected_mode() == Mode::Drop {
                assert!(!ask);
                assert_eq!(st.outbound.len(), usize::from(cur.queued));
                assert_eq!(st.counts.no_path, 1);
                assert_eq!(st.drain_scheduled, cur.drain_scheduled);
            } else {
                assert_eq!(st.outbound.len(), usize::from(cur.queued) + 1);
                assert_eq!(st.counts.no_path, 0);
                let expect_ask = cur.link.expected_mode() == Mode::Send
                    && !cur.drain_scheduled
                    && usize::from(cur.in_flight_delta) < 2;
                assert_eq!(ask, expect_ask);
                assert_eq!(st.drain_scheduled, cur.drain_scheduled || expect_ask);
            }
            push_low(&st);
        }

        // 2. TakeInto: always clears `drain_scheduled` and respects `IN_FLIGHT`.
        {
            let mut st = build_low(cur);
            let mut batch = Vec::new();
            let writers = st.take_into(&mut batch);
            assert!(writers.is_empty());
            assert!(!st.drain_scheduled);
            assert_eq!(st.counts.no_path, 0);
            let headroom = 2 - usize::from(cur.in_flight_delta);
            let expect_taken = if cur.link.expected_mode() == Mode::Send {
                usize::from(cur.queued).min(headroom)
            } else {
                0
            };
            assert_eq!(batch.len(), expect_taken);
            assert_eq!(st.outbound.len(), usize::from(cur.queued) - expect_taken);
            assert_eq!(
                st.in_flight,
                BASE_IN_FLIGHT + usize::from(cur.in_flight_delta) + expect_taken
            );
            push_low(&st);
        }

        // 3. SentOk / SentMsgSize / SentErr when at least one bounded in-flight slot is occupied.
        if cur.in_flight_delta > 0 {
            let mut ok = build_low(cur);
            let report = ok.sent(1, None);
            assert!(report.is_none());
            assert_eq!(
                ok.in_flight,
                BASE_IN_FLIGHT + usize::from(cur.in_flight_delta) - 1
            );
            assert_eq!(ok.drain_failures, 0);
            assert_eq!(ok.counts.send_errors, 0);
            assert_eq!(ok.counts.too_big, 0);
            if cur.drain_failures > 0 {
                saw_sent_ok_reset = true;
            }
            push_low(&ok);

            let mut big = build_low(cur);
            let report = big.sent(1, msgsize_err);
            assert!(report.is_none());
            assert_eq!(
                big.in_flight,
                BASE_IN_FLIGHT + usize::from(cur.in_flight_delta) - 1
            );
            assert_eq!(big.drain_failures, u32::from(cur.drain_failures));
            assert_eq!(big.counts.too_big, 1);
            assert_eq!(big.counts.send_errors, 0);
            assert_eq!(LinkKey::from_link(&big.link), cur.link);
            if u32::from(cur.drain_failures) == FAILED_DRAINS - 1 {
                saw_msgsize_excluded = true;
            }
            push_low(&big);

            let mut err = build_low(cur);
            let report = err.sent(1, send_err);
            assert_eq!(
                err.in_flight,
                BASE_IN_FLIGHT + usize::from(cur.in_flight_delta) - 1
            );
            assert_eq!(err.counts.send_errors, 1);
            assert_eq!(err.counts.too_big, 0);
            let next_failures = u32::from(cur.drain_failures) + 1;
            assert_eq!(err.drain_failures, next_failures);
            if next_failures >= FAILED_DRAINS {
                assert_eq!(LinkKey::from_link(&err.link), LinkKey::Failed);
                if cur.link != LinkKey::Failed {
                    assert!(matches!(report, Some(Report::Broken(_))));
                    saw_failed_drains_break = true;
                } else {
                    assert!(report.is_none());
                }
            } else {
                assert!(report.is_none());
                assert_eq!(LinkKey::from_link(&err.link), cur.link);
            }
            push_low(&err);
        }

        // 4. Flow events: Ready, Waiting, Viable(false), Viable(true), Failed.
        for ev in [
            Event::Ready(ready_path()),
            Event::Waiting(None),
            Event::Viable(false),
            Event::Viable(true),
            Event::Failed(send_err),
        ] {
            let mut st = build_low(cur);
            let report = st.event(ev);
            if cur.link == LinkKey::Failed {
                assert!(report.is_none());
                assert_eq!(LinkKey::from_link(&st.link), LinkKey::Failed);
                saw_failed_absorption = true;
            } else {
                assert!(matches!(report, Some(Report::Event(_))));
            }
            assert_eq!(st.counts.no_path, 0);
            push_low(&st);
        }

        // 5. Fail: forces `Link::Failed`, drops queued datagrams into `no_path`.
        {
            let mut st = build_low(cur);
            let writers = st.fail();
            assert!(writers.is_empty());
            assert_eq!(LinkKey::from_link(&st.link), LinkKey::Failed);
            assert_eq!(st.mode(), Mode::Drop);
            assert!(st.outbound.is_empty());
            assert_eq!(st.counts.no_path, u64::from(cur.queued));
            push_low(&st);
        }

        // 6. Settle: drops queue in Drop mode, ensures drain liveness in Send mode.
        {
            let mut st = build_low(cur);
            let (ask, writers) = st.settle();
            assert!(writers.is_empty());
            match cur.link.expected_mode() {
                Mode::Drop => {
                    assert!(!ask);
                    assert!(st.outbound.is_empty());
                    assert_eq!(st.counts.no_path, u64::from(cur.queued));
                }
                Mode::Send => {
                    assert_eq!(st.counts.no_path, 0);
                    let need_drain = cur.queued > 0 && usize::from(cur.in_flight_delta) < 2;
                    assert_eq!(ask, need_drain && !cur.drain_scheduled);
                    if need_drain {
                        assert!(st.drain_scheduled, "Send settle must ensure drain liveness");
                    }
                }
                Mode::Hold => {
                    assert!(!ask);
                    assert_eq!(st.counts.no_path, 0);
                    assert_eq!(st.outbound.len(), usize::from(cur.queued));
                }
            }
            push_low(&st);
        }
    }

    assert!(visited_low.len() > 200, "explored {}", visited_low.len());
    assert!(saw_failed_drains_break);
    assert!(saw_msgsize_excluded);
    assert!(saw_sent_ok_reset);
    assert!(saw_failed_absorption);

    // Pass 2: full-queue boundary (`0`, `SEND_QUEUE - 1`, `SEND_QUEUE`) and writer wakeup
    // conservation with `in_flight` in `{IN_FLIGHT - 1, IN_FLIGHT}`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum FullQueue {
        Empty,
        NearlyFull,
        Full,
    }

    impl FullQueue {
        fn len(self) -> usize {
            match self {
                Self::Empty => 0,
                Self::NearlyFull => SEND_QUEUE - 1,
                Self::Full => SEND_QUEUE,
            }
        }

        fn from_len(len: usize) -> Self {
            if len == 0 {
                Self::Empty
            } else if len == SEND_QUEUE - 1 {
                Self::NearlyFull
            } else if len == SEND_QUEUE {
                Self::Full
            } else {
                panic!("unexpected full-queue model length {len}");
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct FullState {
        link: LinkKey,
        queue: FullQueue,
        in_flight_full: bool,
        writer_parked: bool,
        drain_scheduled: bool,
    }

    let build_full = |s: FullState| {
        let mut state = SendState::new();
        state.link = s.link.to_link();
        for _ in 0..s.queue.len() {
            state.outbound.push_back(Vec::new());
        }
        state.in_flight = if s.in_flight_full {
            IN_FLIGHT
        } else {
            IN_FLIGHT - 1
        };
        state.drain_scheduled = s.drain_scheduled;
        let (ctr, waker) = counter();
        if s.writer_parked {
            assert!(!state.writable(&waker));
            assert!(!state.writable(&waker), "duplicate waker must deduplicate");
            assert_eq!(state.writers.len(), 1);
        }
        (state, ctr, waker)
    };

    let init_full = FullState {
        link: LinkKey::Active {
            phase: PhaseKey::Opening,
            viable: true,
        },
        queue: FullQueue::NearlyFull,
        in_flight_full: false,
        writer_parked: false,
        drain_scheduled: false,
    };
    let mut visited_full = BTreeSet::new();
    let mut queue_full = VecDeque::new();
    visited_full.insert(init_full);
    queue_full.push_back(init_full);

    let mut saw_would_block = false;
    let mut saw_drain_wakeup = false;
    let mut saw_drop_wakeup = false;

    while let Some(cur) = queue_full.pop_front() {
        // Conservation: a writer is never parked while the queue has room.
        assert!(!cur.writer_parked || cur.queue == FullQueue::Full);

        let mut push_full = |next: &SendState| {
            let next_q = FullQueue::from_len(next.outbound.len());
            assert!(
                next.writers.is_empty() || next_q == FullQueue::Full,
                "writers must not remain parked once queue has room"
            );
            let encoded = FullState {
                link: LinkKey::from_link(&next.link),
                queue: next_q,
                in_flight_full: next.in_flight == IN_FLIGHT,
                writer_parked: !next.writers.is_empty(),
                drain_scheduled: next.drain_scheduled,
            };
            if visited_full.insert(encoded) {
                queue_full.push_back(encoded);
            }
        };

        // 1. Queue at NearlyFull / Full (skip Empty so we stay at the full-queue boundary).
        if cur.queue != FullQueue::Empty {
            let (mut st, _, _) = build_full(cur);
            let res = st.queue(b"p", &mut None);
            if cur.link.expected_mode() == Mode::Drop {
                assert!(!res.unwrap());
                assert_eq!(st.counts.no_path, 1);
                assert_eq!(st.outbound.len(), cur.queue.len());
            } else if cur.queue == FullQueue::Full {
                assert_eq!(res.unwrap_err().kind(), io::ErrorKind::WouldBlock);
                assert_eq!(st.counts.no_path, 0);
                saw_would_block = true;
            } else {
                let _ = res.unwrap();
                assert_eq!(st.outbound.len(), SEND_QUEUE);
            }
            push_full(&st);
        }

        // 2. Writable registration / deduplication.
        {
            let (mut st, _, waker) = build_full(cur);
            let room = st.writable(&waker);
            assert_eq!(room, cur.queue != FullQueue::Full);
            if !room {
                assert_eq!(st.writers.len(), 1);
            }
            push_full(&st);
        }

        // 3. TakeInto from Full or Empty (drains at most 1 because `in_flight >= IN_FLIGHT - 1`).
        if cur.queue != FullQueue::NearlyFull {
            let (mut st, ctr, _) = build_full(cur);
            let mut batch = Vec::new();
            let woken = st.take_into(&mut batch);
            assert!(!st.drain_scheduled);
            let drained = cur.link.expected_mode() == Mode::Send
                && cur.queue == FullQueue::Full
                && !cur.in_flight_full;
            assert_eq!(batch.len(), usize::from(drained));
            woken.into_iter().for_each(Waker::wake);
            let expect_wake = usize::from(drained && cur.writer_parked);
            assert_eq!(ctr.0.load(Ordering::Relaxed), expect_wake);
            if expect_wake == 1 {
                saw_drain_wakeup = true;
            }
            push_full(&st);
        }

        // 4. SentOk frees the single bounded headroom slot.
        if cur.in_flight_full {
            let (mut st, _, _) = build_full(cur);
            assert!(st.sent(1, None).is_none());
            assert_eq!(st.in_flight, IN_FLIGHT - 1);
            push_full(&st);
        }

        // 5. Events, Fail, and Settle.
        for ev in [
            Event::Ready(ready_path()),
            Event::Waiting(None),
            Event::Viable(false),
            Event::Viable(true),
            Event::Failed(send_err),
        ] {
            let (mut st, _, _) = build_full(cur);
            let _ = st.event(ev);
            push_full(&st);
        }
        {
            let (mut st, ctr, _) = build_full(cur);
            let woken = st.fail();
            woken.into_iter().for_each(Waker::wake);
            let expect_wake = usize::from(cur.writer_parked && cur.queue != FullQueue::Empty);
            assert_eq!(ctr.0.load(Ordering::Relaxed), expect_wake);
            assert_eq!(st.counts.no_path, u64::try_from(cur.queue.len()).unwrap());
            assert!(st.outbound.is_empty());
            if expect_wake == 1 {
                saw_drop_wakeup = true;
            }
            push_full(&st);
        }
        {
            let (mut st, ctr, _) = build_full(cur);
            let (_, woken) = st.settle();
            woken.into_iter().for_each(Waker::wake);
            let dropped = cur.link.expected_mode() == Mode::Drop && cur.queue != FullQueue::Empty;
            let expect_wake = usize::from(dropped && cur.writer_parked);
            assert_eq!(ctr.0.load(Ordering::Relaxed), expect_wake);
            if dropped {
                assert_eq!(st.counts.no_path, u64::try_from(cur.queue.len()).unwrap());
                assert!(st.outbound.is_empty());
            } else {
                assert_eq!(st.counts.no_path, 0);
            }
            push_full(&st);
        }
    }

    assert!(visited_full.len() > 50, "explored {}", visited_full.len());
    assert!(saw_would_block);
    assert!(saw_drain_wakeup);
    assert!(saw_drop_wakeup);
}

/// `Shared::drain_with` wakes parked writers after releasing the `send` lock and before invoking
/// `emit`, allowing a producer to refill `outbound` concurrently while serial `emit` runs, and
/// `Shared::read` fast-returns `0` when `limit == 0` without parking or locking `recv`.
#[test]
fn drain_with_wakes_writers_before_emit_and_zero_limit_read_fast_returns() {
    let shared = ready();
    for _ in 0..SEND_QUEUE {
        let _ = shared.queue(&transmit(b"fill")).expect("queue room");
    }
    let (writer_wakes, writer_waker) = counter();
    assert!(!shared.writable(&writer_waker));
    assert_eq!(writer_wakes.0.load(Ordering::Relaxed), 0);

    let mut emitted = 0usize;
    let mut refilled_during_emit = false;
    shared.drain_with(|_| {
        assert_eq!(
            writer_wakes.0.load(Ordering::Relaxed),
            1,
            "parked writer must be woken before serial emit runs"
        );
        if !refilled_during_emit {
            // `send` lock is already released during `emit`, so queuing a follow-up datagram must
            // succeed immediately and request the next drain.
            assert!(
                shared
                    .queue(&transmit(b"next"))
                    .expect("refill during emit")
            );
            refilled_during_emit = true;
        }
        emitted += 1;
    });
    assert_eq!(emitted, SEND_QUEUE);
    assert!(refilled_during_emit);

    let (next_batch, _) = drain_batch(&shared);
    assert_eq!(next_batch, vec![b"next".to_vec()]);

    // Zero-slot read returns 0 immediately without locking `recv` or parking a waker.
    let (reader_wakes, reader_waker) = counter();
    let _recv_held = shared.recv.0.state.lock().expect("recv mutex uncontested");
    let mut empty_bufs: [IoSliceMut<'_>; 0] = [];
    let mut metas = [RecvMeta::default()];
    assert_eq!(
        shared.read(&mut empty_bufs, &mut metas, Some(&reader_waker)),
        0
    );
    drop(_recv_held);
    assert_eq!(reader_wakes.0.load(Ordering::Relaxed), 0);
    assert!(shared.with_recv(|recv| recv.reader.is_none()));
}
