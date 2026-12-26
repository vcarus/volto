use super::*;
use crate::quicapi;
use crate::tls::{EchKey, EchKeySet};
use std::time::Duration;

/// A policy with the one ECH key `key` and no names.
fn keyed(key: Arc<EchKey>) -> Policy {
    Policy::new(Names::new(&[]), Some(Arc::new(EchKeySet::new(key))), false)
}

#[test]
fn a_replaced_list_is_what_the_next_datagram_is_judged_against() {
    let expected = Expected::new(Names::new(&["old.example".to_owned()]));
    assert!(expected.current().names().accepts("old.example"));

    expected.set(Names::new(&["new.example".to_owned()]));
    assert!(!expected.current().names().accepts("old.example"));
    assert!(expected.current().names().accepts("new.example"));
}

/// The flag is what `poll_recv` reads before it takes the lock, so it has to follow `set` in
/// both directions or a reload would either be ignored or turn the gate off.
#[test]
fn the_flag_beside_the_list_follows_every_replacement() {
    let expected = Expected::new(Names::new(&[]));
    assert!(!expected.any(), "an empty list is the gate being off");

    expected.set(Names::new(&["proxy.example".to_owned()]));
    assert!(expected.any(), "a name was added, so the gate is on");

    expected.set(Names::new(&[]));
    assert!(!expected.any(), "the list was emptied, so the gate is off");

    assert!(
        Expected::new(Names::new(&["proxy.example".to_owned()])).any(),
        "a handle built on a non-empty list starts open"
    );
}

/// Under an ECH key the header rules still refuse a datagram before the hold sees it, as they
/// do without one.
#[test]
fn the_header_rules_refuse_under_a_key_too() {
    let key = Arc::new(EchKey::generate("public.example", 7, 0).expect("a key"));
    let mut screening = Screening::new(keyed(key));
    let mut datagram = sealed_initial(&[0x51; 8], 0, &[0x01]);
    datagram[1..5].copy_from_slice(&2u32.to_be_bytes());
    let from = SocketAddr::from(([127, 0, 0, 1], 4433));
    let (screened, drops) = screening.receive(Duration::ZERO, from, &datagram);
    assert_eq!(screened, Screened::Refused(Refusal::Version(2)));
    assert!(drops.is_empty() && screening.flights() == 0);
}

/// A reload that removes the key leaves no flight held, on the socket path: a flight the
/// receive path put in the hold under the key is gone once [`Expected::set`] installs a policy
/// without one, and the next datagram is judged under the new policy, which with no names
/// either is the gate switched off, so quinn gets it untouched.
///
/// The receive path reads the policy only under the lock `set` swaps it under, so no receive
/// call can screen under a key the reload has already removed. What can strand a flight is a
/// `set` that swaps the policy and leaves the hold as it was, which this drives.
#[tokio::test]
async fn a_reload_that_removes_the_key_leaves_no_flight_held() {
    let key = Arc::new(EchKey::generate("public.example", 7, 0).expect("a key"));
    let expected = Expected::new(keyed(key));
    let runtime = quicapi::default_runtime().expect("a tokio runtime");
    let socket = runtime
        .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").expect("bind"))
        .expect("wrap");
    let gate = Gate::new(socket, expected.clone());
    let meta = |datagram: &[u8]| RecvMeta {
        addr: SocketAddr::from(([127, 0, 0, 1], 4433)),
        len: datagram.len(),
        stride: datagram.len(),
        ..RecvMeta::default()
    };

    // The first four bytes of a ClientHello that declares 256: a flight the hold keeps until
    // the rest arrives.
    let first = sealed_initial(&[0x51; 8], 0, &[0x06, 0x00, 0x04, 0x01, 0x00, 0x01, 0x00]);
    let mut datagram = first.clone();
    gate.screen_holding(
        &meta(&first),
        &mut datagram,
        &mut expected.memory(),
        &mut None,
    );
    assert_eq!(expected.memory().hold.flights(), 1, "the flight is held");
    assert_ne!(datagram, first, "a held datagram is blinded in the batch");

    expected.set(Names::new(&[]));
    assert_eq!(expected.memory().hold.flights(), 0, "a flight was stranded");

    let next = sealed_initial(&[0x52; 8], 0, &[0x06, 0x00, 0x04, 0x01, 0x00, 0x01, 0x00]);
    let mut datagram = next.clone();
    gate.screen_holding(
        &meta(&next),
        &mut datagram,
        &mut expected.memory(),
        &mut None,
    );
    assert_eq!(datagram, next, "the gate is off, so quinn gets it as sent");
    assert_eq!(expected.memory().hold.flights(), 0);
}

/// A socket under the gate whose send and receive panic while `panics` is set, and count how
/// often they ran.
#[derive(Debug, Default)]
struct Panicking {
    panics: AtomicBool,
    sends: std::sync::atomic::AtomicUsize,
    receives: std::sync::atomic::AtomicUsize,
}

impl AsyncUdpSocket for Panicking {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unreachable!("the tests call the socket directly")
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
        self.sends.fetch_add(1, Ordering::Relaxed);
        assert!(
            !self.panics.load(Ordering::Relaxed),
            "the test's send panic"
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
            "the test's receive panic"
        );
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

/// A panic in a send under the gate drops that datagram and nothing else: the call reports it
/// sent, so quinn's driver goes on, and the next send runs the layers again.
#[test]
fn a_panic_while_sending_drops_the_datagram_and_the_endpoint_goes_on() {
    let inner = Arc::new(Panicking::default());
    let gate = Gate::new(inner.clone(), Expected::new(Names::new(&[])));
    inner.panics.store(true, Ordering::Relaxed);
    assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
    inner.panics.store(false, Ordering::Relaxed);
    assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
    assert_eq!(inner.sends.load(Ordering::Relaxed), 2);
}

/// Sixteen caught send panics leave the endpoint receiving; the seventeenth fails it, so the
/// next receive returns an error without running the layers under the gate, and the endpoint's
/// one line names the send side.
#[test]
fn the_seventeenth_send_panic_fails_the_endpoint() {
    let inner = Arc::new(Panicking::default());
    let gate = Gate::new(inner.clone(), Expected::new(Names::new(&[])));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut metas = [RecvMeta::default()];
    let mut buf = [0u8; 64];
    let mut receive = |gate: &Gate| {
        let mut bufs = [IoSliceMut::new(&mut buf)];
        gate.poll_recv(&mut cx, &mut bufs, &mut metas)
    };
    inner.panics.store(true, Ordering::Relaxed);
    let logged = crate::logfmt::captured("volto=error", || {
        for _ in 0..SEND_PANIC_LIMIT {
            assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
        }
    });
    assert!(!logged.contains("5oyrlnag"), "{logged}");
    inner.panics.store(false, Ordering::Relaxed);
    assert!(matches!(receive(&gate), Poll::Ready(Ok(0))));

    inner.panics.store(true, Ordering::Relaxed);
    let logged = crate::logfmt::captured("volto=error", || {
        assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
        assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
    });
    assert_eq!(logged.matches("5oyrlnag").count(), 1, "{logged}");
    assert!(logged.contains("side=\"send\""), "{logged}");
    inner.panics.store(false, Ordering::Relaxed);
    assert!(matches!(receive(&gate), Poll::Ready(Err(_))));
    assert_eq!(inner.receives.load(Ordering::Relaxed), 1);
}

/// A panic in a receive under the gate fails the endpoint: that call and every later one
/// return an error, and the layers under the gate do not run again.
#[test]
fn a_panic_while_receiving_fails_every_receive_after_it() {
    let inner = Arc::new(Panicking::default());
    let gate = Gate::new(inner.clone(), Expected::new(Names::new(&[])));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut metas = [RecvMeta::default()];
    let mut buf = [0u8; 64];
    let mut receive = |gate: &Gate| {
        let mut bufs = [IoSliceMut::new(&mut buf)];
        gate.poll_recv(&mut cx, &mut bufs, &mut metas)
    };
    assert!(matches!(receive(&gate), Poll::Ready(Ok(0))));
    inner.panics.store(true, Ordering::Relaxed);
    assert!(matches!(receive(&gate), Poll::Ready(Err(_))));
    inner.panics.store(false, Ordering::Relaxed);
    assert!(matches!(receive(&gate), Poll::Ready(Err(_))));
    assert_eq!(inner.receives.load(Ordering::Relaxed), 2);
}

/// The closed gate's rule reads the header form and the packet type and nothing else: an
/// Initial with or without the fixed bit, and not a 0-RTT, Handshake, Retry or short-header
/// packet, nor an empty datagram.
#[test]
fn only_a_long_header_of_type_zero_starts_with_an_initial() {
    for first in [0xc0u8, 0x80, 0xcf, 0x8f] {
        assert!(starts_with_an_initial(&[first, 0, 0, 0, 1]), "{first:#x}");
    }
    for first in [0xd0u8, 0xe0, 0xf0, 0x40, 0x00, 0x7f] {
        assert!(!starts_with_an_initial(&[first, 0, 0, 0, 1]), "{first:#x}");
    }
    assert!(!starts_with_an_initial(&[]));
}

#[test]
fn blinding_writes_a_connection_id_length_no_version_allows() {
    let mut datagram = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 0x08];
    blind(&mut datagram);

    assert_eq!(datagram[DCID_LENGTH_OFFSET], IMPOSSIBLE_CID_LENGTH);
    assert!(usize::from(datagram[DCID_LENGTH_OFFSET]) > MAX_CONNECTION_ID);
    // Nothing else moved: the datagram keeps its length and its first bytes.
    assert_eq!(
        &datagram[..DCID_LENGTH_OFFSET],
        &[0xc0, 0x00, 0x00, 0x00, 0x01]
    );
}

/// A flight dropped as `Unmatched` is reported at DEBUG with the reason an operator reads, the
/// peer's address beside it.
#[test]
fn an_unmatched_flight_is_logged_with_its_reason() {
    let remote = SocketAddr::from(([127, 0, 0, 1], 4433));
    let logged = crate::logfmt::captured("volto=debug", || {
        log_drop(remote, Dropped::Unmatched);
    });
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(lines.len(), 1, "{logged}");
    assert!(
        lines[0].contains(
            " DEBUG volto::gate: dropping a first flight: one of its packets is one \
             quinn would not read as the gate reads it remote=127.0.0.1:4433"
        ),
        "{logged}"
    );
}

/// Total on any input, including one with no room for the byte it writes.
#[test]
fn blinding_a_datagram_too_short_to_carry_a_header_changes_nothing() {
    for length in 0..DCID_LENGTH_OFFSET {
        let mut datagram = vec![0xc0; length];
        blind(&mut datagram);
        assert_eq!(datagram, vec![0xc0; length]);
    }
}

/// A fake [`ServerSocket`] returning one preloaded batch and an explicit `admitted` bitmask.
#[derive(Debug)]
struct ScriptedSocket {
    batch: Vec<Vec<u8>>,
    admitted: u64,
}

impl AsyncUdpSocket for ScriptedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unreachable!("the tests poll the gate directly")
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
        Ok(())
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = self.batch.len().min(bufs.len()).min(metas.len());
        for i in 0..count {
            let bytes = &self.batch[i];
            bufs[i][..bytes.len()].copy_from_slice(bytes);
            metas[i] = RecvMeta {
                addr: SocketAddr::from(([127, 0, 0, 1], 4433)),
                len: bytes.len(),
                stride: bytes.len(),
                ..RecvMeta::default()
            };
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 4433)))
    }
}

impl ServerSocket for ScriptedSocket {
    fn poll_recv_admitted(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
        admitted: &mut u64,
    ) -> Poll<io::Result<usize>> {
        *admitted = self.admitted;
        self.poll_recv(cx, bufs, metas)
    }
}

/// A buffer marked admitted by `ServerSocket::poll_recv_admitted` passes `Gate::poll_recv`
/// untouched without entering `Gate::hold`, while an unmarked buffer in the same batch is still
/// held and blinded.
#[test]
fn admitted_buffers_bypass_gate_hold_while_unmarked_buffers_are_held() {
    let key = Arc::new(EchKey::generate("public.example", 7, 0).expect("a key"));
    let expected = Expected::new(keyed(key));
    let admitted_initial =
        sealed_initial(&[0x51; 8], 0, &[0x06, 0x00, 0x04, 0x01, 0x00, 0x01, 0x00]);
    let plain_initial = sealed_initial(&[0x52; 8], 0, &[0x06, 0x00, 0x04, 0x01, 0x00, 0x01, 0x00]);
    let inner = Arc::new(ScriptedSocket {
        batch: vec![admitted_initial.clone(), plain_initial.clone()],
        admitted: 0b01,
    });
    let gate = Gate::with_server_socket(inner, expected.clone());

    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut b0 = vec![0u8; 2048];
    let mut b1 = vec![0u8; 2048];
    let mut metas = [RecvMeta::default(); 2];
    let count = {
        let mut bufs = [IoSliceMut::new(&mut b0), IoSliceMut::new(&mut b1)];
        match gate.poll_recv(&mut cx, &mut bufs, &mut metas) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready(Ok(2)), got {other:?}"),
        }
    };
    assert_eq!(count, 2);
    assert_eq!(
        &b0[..metas[0].len],
        admitted_initial.as_slice(),
        "admitted buffer must pass untouched"
    );
    assert_eq!(
        b1[DCID_LENGTH_OFFSET], IMPOSSIBLE_CID_LENGTH,
        "unmarked buffer must be blinded in place"
    );
    assert_eq!(
        expected.memory().hold.flights(),
        1,
        "only the unmarked flight enters Gate::hold"
    );
}

/// During shutdown grace (`Expected::close()`), `Gate::poll_recv` still blinds every Initial
/// packet even when the underlying `ServerSocket` would mark the buffer admitted.
#[test]
fn closed_gate_still_blinds_admitted_initial_buffers() {
    let key = Arc::new(EchKey::generate("public.example", 7, 0).expect("a key"));
    let expected = Expected::new(keyed(key));
    expected.close();
    let admitted_initial =
        sealed_initial(&[0x51; 8], 0, &[0x06, 0x00, 0x04, 0x01, 0x00, 0x01, 0x00]);
    let inner = Arc::new(ScriptedSocket {
        batch: vec![admitted_initial],
        admitted: 0b01,
    });
    let gate = Gate::with_server_socket(inner, expected);

    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut b0 = vec![0u8; 2048];
    let mut metas = [RecvMeta::default(); 1];
    let count = {
        let mut bufs = [IoSliceMut::new(&mut b0)];
        match gate.poll_recv(&mut cx, &mut bufs, &mut metas) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready(Ok(1)), got {other:?}"),
        }
    };
    assert_eq!(count, 1);
    assert_eq!(
        b0[DCID_LENGTH_OFFSET], IMPOSSIBLE_CID_LENGTH,
        "a closed gate must blind every Initial regardless of admission"
    );
}

/// Saturating addition on `Gate::send_panics` prevents overflow panics inside the `catch_unwind`
/// recovery branch when the counter is already at `u64::MAX`, and still fails the endpoint.
#[test]
fn send_panics_counter_saturates_at_u64_max_without_overflow() {
    let inner = Arc::new(Panicking::default());
    let gate = Gate::new(inner.clone(), Expected::new(Names::new(&[])));
    gate.send_panics.store(u64::MAX, Ordering::Relaxed);
    inner.panics.store(true, Ordering::Relaxed);

    assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
    assert!(
        gate.failed.load(Ordering::Relaxed),
        "saturated send_panics above SEND_PANIC_LIMIT must fail the endpoint"
    );
}
