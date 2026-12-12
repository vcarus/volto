use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;
use std::time::Duration;

use nix::net::if_::InterfaceFlags;
use volto_nwflow::Path;

use super::*;
use crate::quic::nw::decide::FIRST_FLOW;
use tokio::sync::mpsc;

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

/// Ruling 7, the socket's half: a flow reports its first datagram, and its next after a watch.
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

/// A flow that fails reports it once, and then nothing: no event, no receive error and no first
/// datagram reaches the supervisor, however many the framework delivers. Both ways to fail, the
/// framework's failed state and a run of failed receives, go through the handler's entry points.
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

/// A flow that names no interface, to this machine's own address on an interface that is not
/// loopback, never becomes ready on a loopback interface: a flow to an address that is not loopback
/// must not run over one. Before the shim prohibited the loopback type, the flow was ready on `lo0`.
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
    let (reports, mut inbox) = mpsc::unbounded_channel();
    let target = Target {
        remote: SocketAddr::new(own.into(), 9),
        interface: None,
    };
    let _socket = NwSocket::open(target, FIRST_FLOW, reports).unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (_, report) = inbox.recv().await.expect("the socket is open");
            if let Report::Event(event @ (Event::Ready(_) | Event::Waiting(_))) = report {
                break event;
            }
        }
    })
    .await
    .expect("a ready or waiting state within 5 s");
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
    let (reports, mut inbox) = mpsc::unbounded_channel();
    let target = Target {
        remote: "[::ffff:127.0.0.1]:9".parse().unwrap(),
        interface: None,
    };
    let _socket = NwSocket::open(target, FIRST_FLOW, reports).unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (_, report) = inbox.recv().await.expect("the socket is open");
            if let Report::Event(event @ (Event::Ready(_) | Event::Waiting(_))) = report {
                break event;
            }
        }
    })
    .await
    .expect("a ready or waiting state within 5 s");
    assert!(matches!(first, Event::Ready(_)), "{first:?}");
}
