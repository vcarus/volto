use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Waker;

use super::*;
use crate::quicapi::udp::EcnCodepoint;

/// How many datagrams the [`Joining`] socket says it joins in one buffer.
const SEGMENTS: usize = 8;

/// The length of each of the buffers a test hands the layer, as quinn's are.
const SLOT: usize = 100;

/// A socket that receives the buffers a test queues, one per entry, and counts its polls.
#[derive(Debug, Default)]
struct Joining {
    incoming: Mutex<VecDeque<(RecvMeta, Vec<u8>)>>,
    polls: AtomicUsize,
}

impl Joining {
    /// Queues one received buffer of `datagrams` from `from`, `stride` bytes apart.
    fn arrive(&self, from: SocketAddr, datagrams: &[Vec<u8>]) {
        let stride = datagrams.first().map_or(0, Vec::len);
        let bytes = datagrams.concat();
        let meta = RecvMeta {
            addr: from,
            len: bytes.len(),
            stride,
            ecn: Some(EcnCodepoint::Ect0),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
        };
        self.incoming
            .lock()
            .expect("queue")
            .push_back((meta, bytes));
    }

    fn polls(&self) -> usize {
        self.polls.load(Ordering::Relaxed)
    }
}

impl AsyncUdpSocket for Joining {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unimplemented!("the tests poll by hand")
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
        unimplemented!("the tests only receive")
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        let mut incoming = self.incoming.lock().expect("queue");
        let mut count = 0;
        for (buf, meta) in bufs.iter_mut().zip(metas.iter_mut()) {
            let Some((next, bytes)) = incoming.pop_front() else {
                break;
            };
            buf[..bytes.len()].copy_from_slice(&bytes);
            *meta = next;
            count += 1;
        }
        if count == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 2], 443)))
    }

    fn max_receive_segments(&self) -> usize {
        SEGMENTS
    }
}

/// The layer over a fresh [`Joining`], and the socket.
fn layer() -> (Arc<dyn AsyncUdpSocket>, Arc<Joining>) {
    let joining = Arc::new(Joining::default());
    (unbatched(joining.clone()), joining)
}

/// One receive call with `slots` buffers of [`SLOT`] bytes, as quinn makes it: what came up,
/// each datagram with its metadata, or `None` for `Pending`.
fn receive(layer: &dyn AsyncUdpSocket, slots: usize) -> Option<Vec<(RecvMeta, Vec<u8>)>> {
    let mut storage = vec![[0u8; SLOT]; slots];
    let mut bufs: Vec<IoSliceMut<'_>> = storage
        .iter_mut()
        .map(|b| IoSliceMut::new(&mut b[..]))
        .collect();
    let mut metas = vec![RecvMeta::default(); slots];
    let mut cx = Context::from_waker(Waker::noop());
    match layer.poll_recv(&mut cx, &mut bufs, &mut metas) {
        Poll::Pending => None,
        Poll::Ready(count) => {
            let count = count.expect("the fake never fails");
            Some(
                metas
                    .iter()
                    .zip(bufs.iter())
                    .take(count)
                    .map(|(meta, buf)| (*meta, buf[..meta.len].to_vec()))
                    .collect(),
            )
        }
    }
}

/// Every datagram the layer hands up before it is `Pending`, `slots` at a time.
fn drain(layer: &dyn AsyncUdpSocket, slots: usize) -> Vec<(RecvMeta, Vec<u8>)> {
    std::iter::from_fn(|| receive(layer, slots))
        .flatten()
        .collect()
}

/// `n` datagrams of `len` bytes, each filled with its own index from `first`.
fn datagrams(first: u8, n: u8, len: usize) -> Vec<Vec<u8>> {
    (first..first + n).map(|byte| vec![byte; len]).collect()
}

fn from(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], port))
}

#[test]
fn a_joined_buffer_comes_up_one_datagram_per_buffer() {
    let (layer, joining) = layer();
    let mut sent = datagrams(1, 3, SLOT);
    sent.push(vec![4; 40]);
    joining.arrive(from(1), &sent);

    let up = receive(&*layer, 8).expect("ready");
    assert_eq!(up.len(), 4);
    for ((meta, bytes), sent) in up.iter().zip(&sent) {
        assert_eq!(bytes, sent);
        assert_eq!((meta.len, meta.stride), (sent.len(), sent.len()));
        assert_eq!(meta.addr, from(1));
        assert_eq!(meta.ecn, Some(EcnCodepoint::Ect0));
        assert_eq!(meta.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))));
    }
    assert_eq!(
        layer.max_receive_segments(),
        1,
        "quinn's buffers hold one datagram"
    );
}

/// What does not fit in one call waits in the layer and goes up first on the next, and the
/// socket is not polled again until it has.
#[test]
fn a_buffer_larger_than_the_slots_is_carried_over_in_order() {
    let (layer, joining) = layer();
    let sent = datagrams(1, 5, SLOT);
    joining.arrive(from(1), &sent);

    let mut up = Vec::new();
    for expected in [2, 2, 1] {
        let call = receive(&*layer, 2).expect("ready while datagrams are held");
        assert_eq!(call.len(), expected);
        up.extend(call.into_iter().map(|(_, bytes)| bytes));
        assert_eq!(
            joining.polls(),
            1,
            "the socket is polled only once the layer is empty"
        );
    }
    assert_eq!(up, sent, "each once, in order");
}

#[test]
fn two_buffers_from_two_sources_keep_their_sources() {
    let (layer, joining) = layer();
    joining.arrive(from(1), &datagrams(1, 3, SLOT));
    joining.arrive(from(2), &datagrams(4, 2, 60));

    let up = drain(&*layer, 2);
    let sources: Vec<(u8, u16)> = up.iter().map(|(m, b)| (b[0], m.addr.port())).collect();
    assert_eq!(sources, [(1, 1), (2, 1), (3, 1), (4, 2), (5, 2)]);
}

/// `Pending` comes from the socket alone, when the layer holds nothing.
#[test]
fn the_layer_is_pending_only_when_it_holds_nothing() {
    let (layer, joining) = layer();
    assert!(
        receive(&*layer, 1).is_none(),
        "nothing held, nothing received"
    );
    assert_eq!(joining.polls(), 1);

    joining.arrive(from(1), &datagrams(1, 3, SLOT));
    assert_eq!(receive(&*layer, 1).map(|up| up.len()), Some(1));
    // The socket has nothing more, and the layer still holds two.
    assert_eq!(receive(&*layer, 1).map(|up| up.len()), Some(1));
    assert_eq!(receive(&*layer, 1).map(|up| up.len()), Some(1));
    assert_eq!(joining.polls(), 2);
    assert!(receive(&*layer, 1).is_none());
    assert_eq!(joining.polls(), 3);
}

/// Datagrams longer than quinn's buffer go up cut to it, one entry each, from one receive.
#[test]
fn datagrams_longer_than_the_slot_go_up_cut_to_it() {
    let (layer, joining) = layer();
    joining.arrive(from(1), &datagrams(1, 3, SLOT + 50));

    let up = receive(&*layer, 4).expect("ready");
    let cut: Vec<Vec<u8>> = up.into_iter().map(|(_, bytes)| bytes).collect();
    assert_eq!(cut, datagrams(1, 3, SLOT));
    assert_eq!(joining.polls(), 1);
}

/// A datagram of no bytes goes up as an entry of no bytes.
#[test]
fn empty_datagrams_go_up_as_entries_of_no_bytes() {
    let (layer, joining) = layer();
    for _ in 0..3 {
        joining.arrive(from(1), &[Vec::new()]);
    }

    let up = drain(&*layer, 4);
    assert_eq!(up.len(), 3);
    assert!(
        up.iter()
            .all(|(meta, bytes)| meta.len == 0 && bytes.is_empty())
    );
}

/// quinn counts what each call returns against its work limit, so a call receives at most
/// once, whatever the buffers it received hold.
#[test]
fn the_socket_is_polled_at_most_once_per_call() {
    let (layer, joining) = layer();
    joining.arrive(from(1), &datagrams(1, 2, SLOT + 1));
    joining.arrive(from(1), &[Vec::new()]);
    joining.arrive(from(1), &datagrams(3, 2, SLOT));

    let mut calls = 0;
    loop {
        calls += 1;
        let up = receive(&*layer, 1);
        assert!(
            joining.polls() <= calls,
            "call {calls} polled the socket twice"
        );
        if up.is_none() {
            break;
        }
    }
}

/// A socket that answers more datagrams than the buffers it was given is held to those buffers,
/// and the next call receives again.
#[test]
fn a_count_past_the_buffers_passed_down_is_clamped_to_them() {
    let layer = unbatched(Arc::new(Overcounting));
    for _ in 0..2 {
        let up = receive(&*layer, BATCH_SIZE).expect("ready");
        assert_eq!(up.len(), BATCH_SIZE);
    }
}

/// A socket that answers one more datagram than the buffers it is given, and fills none.
#[derive(Debug)]
struct Overcounting;

impl AsyncUdpSocket for Overcounting {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unimplemented!()
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
        unimplemented!()
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        _: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bufs.len() + 1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        unimplemented!()
    }

    fn max_receive_segments(&self) -> usize {
        SEGMENTS
    }
}

/// A socket that joins nothing is handed back as it is.
#[test]
fn a_socket_that_joins_nothing_gets_no_layer() {
    let single: Arc<dyn AsyncUdpSocket> = Arc::new(Single);
    assert!(Arc::ptr_eq(&unbatched(single.clone()), &single));
}

#[derive(Debug)]
struct Single;

impl AsyncUdpSocket for Single {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unimplemented!()
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
        unimplemented!()
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        _: &mut [IoSliceMut<'_>],
        _: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        unimplemented!()
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        unimplemented!()
    }
}

/// A fake inner socket that returns a 4-entry batch in a single `poll_recv` call and forwards a
/// configurable `may_fragment` flag.
#[derive(Debug)]
struct BatchFour {
    payloads: Vec<Vec<u8>>,
    served: std::sync::atomic::AtomicBool,
    fragment: bool,
}

impl AsyncUdpSocket for BatchFour {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unimplemented!()
    }

    fn try_send(&self, _: &Transmit) -> io::Result<()> {
        unimplemented!()
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.served.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return Poll::Pending;
        }
        let count = self.payloads.len().min(bufs.len()).min(metas.len());
        for i in 0..count {
            let payload = &self.payloads[i];
            bufs[i][..payload.len()].copy_from_slice(payload);
            metas[i] = RecvMeta {
                addr: SocketAddr::from(([127, 0, 0, 1], 4000 + u16::try_from(i).unwrap())),
                len: payload.len(),
                stride: payload.len(),
                ecn: None,
                dst_ip: None,
            };
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
    }

    fn max_receive_segments(&self) -> usize {
        SEGMENTS
    }

    fn may_fragment(&self) -> bool {
        self.fragment
    }
}

/// A 4-entry batch returned by a single inner `poll_recv` delivers all 4 distinct payloads intact
/// and in order, `Debug` names `Unbatched`, `may_fragment` forwards both booleans, and an empty
/// caller slice returns `Ok(0)` safely.
#[test]
fn multi_entry_batch_delivers_all_four_in_order_and_forwards_metadata() {
    let expected: Vec<Vec<u8>> = vec![
        b"first-datagram".to_vec(),
        b"second-datagram-longer".to_vec(),
        b"third".to_vec(),
        b"fourth-entry-payload".to_vec(),
    ];
    let wrapped = unbatched(Arc::new(BatchFour {
        payloads: expected.clone(),
        served: std::sync::atomic::AtomicBool::new(false),
        fragment: true,
    }));
    assert!(
        format!("{wrapped:?}").contains("Unbatched"),
        "Debug must name Unbatched"
    );
    assert!(wrapped.may_fragment());

    let no_frag = unbatched(Arc::new(BatchFour {
        payloads: Vec::new(),
        served: std::sync::atomic::AtomicBool::new(true),
        fragment: false,
    }));
    assert!(!no_frag.may_fragment());

    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);

    // Empty caller slice returns Ready(Ok(0)) without touching inner.
    let mut empty_bufs: [IoSliceMut<'_>; 0] = [];
    let mut empty_metas: [RecvMeta; 0] = [];
    assert!(matches!(
        wrapped.poll_recv(&mut cx, &mut empty_bufs, &mut empty_metas),
        Poll::Ready(Ok(0))
    ));

    // Exercise 4-slot `Held::<4>` directly so `self.entry * SLOTS` and `self.next * self.entry`
    // run with `SLOTS = 4` and `next` in `0..4` even on macOS where `quinn_udp::BATCH_SIZE == 1`.
    let inner = BatchFour {
        payloads: expected.clone(),
        served: std::sync::atomic::AtomicBool::new(false),
        fragment: true,
    };
    let mut held = Held::<4>::default();
    assert!(matches!(
        held.receive(&mut cx, &inner, 64),
        Poll::Ready(Ok(()))
    ));
    let mut got = Vec::new();
    for _ in 0..expected.len() {
        let mut storage = [0u8; 64];
        let mut bufs = [IoSliceMut::new(&mut storage)];
        let mut metas = [RecvMeta::default()];
        assert_eq!(held.hand_up(&mut bufs, &mut metas), 1);
        got.push(storage[..metas[0].len].to_vec());
    }
    assert_eq!(got, expected);
    assert!(!held.holds());
}

/// A smaller caller `slot` after a larger one keeps the backing buffer length and capacity
/// monotonically grown while handing up the exact bytes of the smaller receive.
#[test]
fn held_receive_grows_monotonically_across_smaller_slots() {
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);

    let first = BatchFour {
        payloads: vec![b"first-large-slot-payload".to_vec()],
        served: std::sync::atomic::AtomicBool::new(false),
        fragment: false,
    };
    let mut held = Held::<4>::default();
    assert!(matches!(
        held.receive(&mut cx, &first, 128),
        Poll::Ready(Ok(()))
    ));
    let peak_len = held.buffers.len();
    let peak_cap = held.buffers.capacity();
    let mut storage = [0u8; 128];
    let mut bufs = [IoSliceMut::new(&mut storage)];
    let mut metas = [RecvMeta::default()];
    assert_eq!(held.hand_up(&mut bufs, &mut metas), 1);
    assert_eq!(&storage[..metas[0].len], b"first-large-slot-payload");

    let second = BatchFour {
        payloads: vec![b"short-one".to_vec(), b"second-short".to_vec()],
        served: std::sync::atomic::AtomicBool::new(false),
        fragment: false,
    };
    assert!(matches!(
        held.receive(&mut cx, &second, 32),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(
        held.buffers.len(),
        peak_len,
        "smaller slot must not shrink buffer length"
    );
    assert_eq!(
        held.buffers.capacity(),
        peak_cap,
        "smaller slot must not reallocate or shrink buffer capacity"
    );
    let mut got = Vec::new();
    while held.holds() {
        let mut small = [0u8; 32];
        let mut bufs = [IoSliceMut::new(&mut small)];
        let mut metas = [RecvMeta::default()];
        assert_eq!(held.hand_up(&mut bufs, &mut metas), 1);
        got.push(small[..metas[0].len].to_vec());
    }
    assert_eq!(got, vec![b"short-one".to_vec(), b"second-short".to_vec()]);
}
