use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use super::*;
use crate::quic::clocks::SystemClocks;
use crate::quicapi;

fn meta(len: usize, stride: usize) -> RecvMeta {
    RecvMeta {
        len,
        stride,
        ..RecvMeta::default()
    }
}

/// A datagram is in the long header form when its first bit is set and in the short header form
/// otherwise, and each datagram of a joined entry counts on its own.
#[test]
fn each_datagram_counts_by_its_form() {
    assert_eq!(forms(&[0xc0, 1, 2], &meta(3, 3)), (1, 0));
    assert_eq!(forms(&[0x40, 1, 2], &meta(3, 3)), (0, 1));
    assert_eq!(forms(&[0xc0, 1, 0x40, 1, 0xe0], &meta(5, 2)), (2, 1));
    assert_eq!(forms(&[0xc0, 1, 2, 3], &meta(0, 0)), (0, 0));
}

/// A silence of the idle timeout or more with 10 s of sleep or more in it is recorded as a gap,
/// and kept until a later one; a long awake silence, a short silence with a sleep, and a long
/// silence with less sleep are not.
#[test]
fn a_silence_with_a_sleep_in_it_is_recorded() {
    use crate::quic::clocks::tests::at;
    let origin = tokio::time::Instant::now();
    let mut stamps = Stamps::default();
    stamps.stamp(at(origin, 0, 0));
    // 35 s awake.
    stamps.stamp(at(origin, 35, 0));
    // 20 s, of which 15 s slept.
    stamps.stamp(at(origin, 40, 15));
    assert!(stamps.gap.is_none());
    // 30 s, of which 25 s slept.
    stamps.stamp(at(origin, 45, 40));
    let gap = stamps.gap.expect("a gap");
    assert_eq!(gap.began.awake(), origin + Duration::from_secs(40));
    assert_eq!(gap.ended.awake(), origin + Duration::from_secs(45));
    // Received at once after the wake, as datagrams held through the sleep are: the gap stays.
    stamps.stamp(at(origin, 45, 40));
    assert_eq!(
        stamps.gap.expect("the gap").began.awake(),
        gap.began.awake()
    );
    // An hour slept replaces it.
    stamps.stamp(at(origin, 46, 3640));
    assert_eq!(
        stamps.gap.expect("a later gap").began.awake(),
        origin + Duration::from_secs(45)
    );
    // 40 s with half a second slept.
    let mut stamps = Stamps::default();
    stamps.stamp(at(origin, 0, 0));
    let half = Reading::new(
        origin + Duration::from_millis(39_500),
        Some(Duration::from_secs(40)),
    );
    stamps.stamp(half);
    assert!(stamps.gap.is_none());
}

/// The least sleep in a recorded gap is the keep-alive interval: a silence of 35 s with 9 s slept
/// is not recorded, and one with 10 s slept is.
#[test]
fn a_gap_needs_ten_seconds_of_sleep() {
    use crate::quic::clocks::tests::at;
    let origin = tokio::time::Instant::now();
    let mut stamps = Stamps::default();
    stamps.stamp(at(origin, 0, 0));
    stamps.stamp(at(origin, 26, 9));
    assert!(stamps.gap.is_none(), "9 s slept");
    stamps.stamp(at(origin, 51, 19));
    let gap = stamps.gap.expect("10 s slept");
    assert_eq!(gap.began.slept_until(gap.ended).as_secs(), 10);
}

#[derive(Debug)]
struct ReadyPoller;

impl UdpPoller for ReadyPoller {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A socket whose send and receive panic when `panics` is set, or return `recv_error` when set.
#[derive(Debug, Default)]
struct FaultySocket {
    panics: AtomicBool,
    sends: AtomicUsize,
    receives: AtomicUsize,
    recv_error: Mutex<Option<io::ErrorKind>>,
}

impl AsyncUdpSocket for FaultySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReadyPoller)
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
        self.sends.fetch_add(1, Ordering::Relaxed);
        assert!(
            !self.panics.load(Ordering::Relaxed),
            "the test's client send panic"
        );
        Ok(())
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        _: &mut [IoSliceMut<'_>],
        _: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.receives.fetch_add(1, Ordering::Relaxed);
        assert!(
            !self.panics.load(Ordering::Relaxed),
            "the test's client receive panic"
        );
        if let Some(kind) = *self
            .recv_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return Poll::Ready(Err(io::Error::new(kind, "injected receive error")));
        }
        Poll::Ready(Ok(0))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 4433)))
    }
}

fn transmit(contents: &[u8]) -> Transmit<'_> {
    Transmit {
        destination: SocketAddr::from(([127, 0, 0, 1], 4433)),
        ecn: None,
        contents,
        segment_size: None,
        src_ip: None,
    }
}

fn poll_once(socket: &Recorded) -> Poll<io::Result<usize>> {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut metas = [RecvMeta::default()];
    let mut buf = [0u8; 64];
    let mut bufs = [IoSliceMut::new(&mut buf)];
    socket.poll_recv(&mut cx, &mut bufs, &mut metas)
}

/// Send panics 1..=16 drop the datagram, sample `v8k3n6p2` on powers of two, and leave the
/// endpoint receiving; the 17th logs `t4r9w2m7` (`side="send"`), wakes `Received::stopped()`, and
/// fails receives across every `Recorded` wrapper sharing that `Received`.
#[test]
fn send_panics_sample_and_fail_endpoint_on_seventeenth_across_rebinds() {
    let received = Received::new(SystemClocks::shared());
    let first_inner = Arc::new(FaultySocket::default());
    let second_inner = Arc::new(FaultySocket::default());
    let first = Recorded {
        inner: first_inner.clone(),
        received: received.clone(),
    };
    let second = Recorded {
        inner: second_inner.clone(),
        received: received.clone(),
    };
    let sampler = Sampler::new();

    first_inner.panics.store(true, Ordering::Relaxed);
    let logged = crate::logfmt::captured("volto=error", || {
        for _ in 0..SEND_PANIC_LIMIT {
            assert!(
                first
                    .try_send_with(&transmit(&[0x40; 40]), &sampler)
                    .is_ok()
            );
        }
    });
    // Powers of two in 1..=16 are 1, 2, 4, 8, 16 (5 lines).
    assert_eq!(logged.matches("v8k3n6p2").count(), 5, "{logged}");
    assert!(logged.contains("panics=1\n"), "{logged}");
    assert!(logged.contains("panics=16\n"), "{logged}");
    assert!(!logged.contains("t4r9w2m7"), "{logged}");
    assert!(!*received.0.stopped.borrow());

    first_inner.panics.store(false, Ordering::Relaxed);
    assert!(matches!(poll_once(&first), Poll::Ready(Ok(0))));
    assert!(matches!(poll_once(&second), Poll::Ready(Ok(0))));

    // 17th send panic on `first` fails both `first` and `second` (rebound socket).
    first_inner.panics.store(true, Ordering::Relaxed);
    let logged = crate::logfmt::captured("volto=error", || {
        assert!(
            first
                .try_send_with(&transmit(&[0x40; 40]), &sampler)
                .is_ok()
        );
        assert!(
            first
                .try_send_with(&transmit(&[0x40; 40]), &sampler)
                .is_ok()
        );
    });
    assert_eq!(logged.matches("t4r9w2m7").count(), 1, "{logged}");
    assert!(logged.contains("side=\"send\""), "{logged}");
    assert!(*received.0.stopped.borrow());

    first_inner.panics.store(false, Ordering::Relaxed);
    assert!(matches!(poll_once(&first), Poll::Ready(Err(_))));
    assert!(matches!(poll_once(&second), Poll::Ready(Err(_))));
    assert_eq!(first_inner.receives.load(Ordering::Relaxed), 1);
    assert_eq!(second_inner.receives.load(Ordering::Relaxed), 1);
}

/// A receive panic logs `t4r9w2m7` (`side="receive"`), marks `Received::stopped()`, and fails
/// every subsequent receive without polling `inner` again.
#[test]
fn a_receive_panic_stops_the_endpoint_and_skips_inner_afterward() {
    let received = Received::new(SystemClocks::shared());
    let inner = Arc::new(FaultySocket::default());
    let socket = Recorded {
        inner: inner.clone(),
        received: received.clone(),
    };
    assert!(matches!(poll_once(&socket), Poll::Ready(Ok(0))));
    assert!(!*received.0.stopped.borrow());

    inner.panics.store(true, Ordering::Relaxed);
    let logged = crate::logfmt::captured("volto=error", || {
        assert!(matches!(poll_once(&socket), Poll::Ready(Err(_))));
    });
    assert_eq!(logged.matches("t4r9w2m7").count(), 1, "{logged}");
    assert!(logged.contains("side=\"receive\""), "{logged}");
    assert!(*received.0.stopped.borrow());

    inner.panics.store(false, Ordering::Relaxed);
    assert!(matches!(poll_once(&socket), Poll::Ready(Err(_))));
    assert_eq!(inner.receives.load(Ordering::Relaxed), 2);
}

/// A non-`ConnectionReset` OS receive error signals `Received::stopped()` without logging a panic,
/// whereas `ConnectionReset` leaves the endpoint running.
#[test]
fn fatal_receive_error_signals_stopped_but_connection_reset_does_not() {
    let received = Received::new(SystemClocks::shared());
    let inner = Arc::new(FaultySocket::default());
    let socket = Recorded {
        inner: inner.clone(),
        received: received.clone(),
    };

    *inner
        .recv_error
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(io::ErrorKind::ConnectionReset);
    assert!(matches!(poll_once(&socket), Poll::Ready(Err(_))));
    assert!(!*received.0.stopped.borrow());

    *inner
        .recv_error
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(io::ErrorKind::Other);
    let logged = crate::logfmt::captured("volto=error", || {
        assert!(matches!(poll_once(&socket), Poll::Ready(Err(_))));
    });
    assert!(logged.is_empty(), "{logged}");
    assert!(*received.0.stopped.borrow());
}

/// Driving a real client `Endpoint` over a panicking socket under `Recorded` notifies `stopped()`,
/// lets the endpoint driver exit cleanly, and drops the endpoint without mutex-poison `SIGABRT`.
#[tokio::test]
async fn real_endpoint_over_panicking_recorded_socket_exits_and_drops_cleanly() {
    let received = Received::new(SystemClocks::shared());
    let inner = Arc::new(FaultySocket::default());
    inner.panics.store(true, Ordering::Relaxed);
    let socket = recorded(inner, received.clone());
    let runtime = quicapi::default_runtime().expect("a tokio runtime");
    let endpoint = quicapi::Endpoint::new_with_abstract_socket(
        quicapi::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .expect("build client endpoint");

    tokio::time::timeout(Duration::from_secs(5), received.stopped())
        .await
        .expect("received.stopped() resolves promptly after receive panic");
    tokio::time::timeout(Duration::from_secs(5), endpoint.wait_idle())
        .await
        .expect("endpoint drains without hanging");
    drop(endpoint);
}

/// Batch `(long, short)` folds and `Recorded`'s `long` and `send_panics` atomics preserve exact
/// counts below `u64::MAX` and saturate at `u64::MAX` without panicking or wrapping to zero.
#[test]
fn batch_folds_and_atomic_counters_saturate_at_u64_max() {
    assert_eq!(fold_forms((2, 3), (4, 5)), (6, 8));
    assert_eq!(
        fold_forms((u64::MAX - 1, u64::MAX - 2), (5, 5)),
        (u64::MAX, u64::MAX)
    );

    let counter = AtomicU64::new(0);
    assert_eq!(saturating_add_atomic(&counter, 3), 3);
    assert_eq!(saturating_add_atomic(&counter, 0), 3);
    counter.store(u64::MAX - 1, Ordering::Relaxed);
    assert_eq!(saturating_add_atomic(&counter, 5), u64::MAX);
    assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    assert_eq!(saturating_add_atomic(&counter, 1), u64::MAX);
    assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);

    #[derive(Debug)]
    struct LongHeaderSocket;

    impl AsyncUdpSocket for LongHeaderSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(ReadyPoller)
        }

        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            panic!("send panic at u64::MAX");
        }

        fn poll_recv(
            &self,
            _: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            metas: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            bufs[0][..6].copy_from_slice(&[0xc0, 1, 0xc0, 2, 0xc0, 3]);
            metas[0] = meta(6, 2);
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 4433)))
        }
    }

    let received = Received::new(SystemClocks::shared());
    let socket = Recorded {
        inner: Arc::new(LongHeaderSocket),
        received: received.clone(),
    };

    received.0.long.store(u64::MAX - 1, Ordering::Relaxed);
    assert!(matches!(poll_once(&socket), Poll::Ready(Ok(1))));
    assert_eq!(received.long_headers(), u64::MAX);
    assert!(matches!(poll_once(&socket), Poll::Ready(Ok(1))));
    assert_eq!(received.long_headers(), u64::MAX);

    received.0.send_panics.store(u64::MAX, Ordering::Relaxed);
    let sampler = Sampler::new();
    let _ = crate::logfmt::captured("volto=error", || {
        assert!(
            socket
                .try_send_with(&transmit(&[0x40; 40]), &sampler)
                .is_ok()
        );
    });
    assert_eq!(received.0.send_panics.load(Ordering::Relaxed), u64::MAX);
    assert!(*received.0.stopped.borrow());
}
