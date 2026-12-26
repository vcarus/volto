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
