use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Waker;
use std::time::Duration;

use super::flows::Flow;
use super::trailer::{Direction, Fields, Origin, frame};
use super::*;
use crate::config::OBFUSCATION_KEY_LEN;
use crate::fec::SEQ_BITS;
use crate::fec::tests::{Rng, fixture};
use crate::quic::obfuscation::Keys;
use crate::quic::unbatch::unbatched;
use crate::quicapi::UdpPoller;

const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000);
const OTHER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50001);

fn keys() -> Arc<Keys> {
    let bytes: [u8; OBFUSCATION_KEY_LEN] = std::array::from_fn(|i| u8::try_from(i).expect("< 32"));
    Arc::new(Keys::derive(&bytes))
}

/// The largest datagram the tests' ends put on the wire: every length the code takes, framed.
const LARGEST: usize = MAX_DATAGRAM + TRAILER_LEN;

/// An empty table under [`keys`] that frames every length the code takes.
fn flows() -> Flows {
    Flows::new(keys(), LARGEST)
}

/// The salt of the flow the trailer tests frame for.
const SALT: u64 = 0x5a17_0000_0001;

/// The keys of what the server sends on the flow of [`SALT`].
fn from_server() -> Direction {
    Direction::new(&keys(), SALT, Origin::Server)
}

/// The fields of `datagram`'s trailer when its check passes under `direction`, as the receive path
/// opens it.
fn open(keys: &Keys, direction: &Direction, datagram: &[u8]) -> Option<Fields> {
    read(keys, datagram).filter(|&fields| verify(direction, datagram, fields))
}

/// `len` bytes that start with `id`, so that every datagram a test sends is distinct.
fn datagram(rng: &mut Rng, id: usize, len: usize) -> Vec<u8> {
    let mut bytes = rng.bytes(len);
    bytes[..4].copy_from_slice(&u32::try_from(id).expect("fits").to_be_bytes());
    bytes
}

// ---------------------------------------------------------------------------
// The trailer
// ---------------------------------------------------------------------------

fn framed(keys: &Keys, direction: &Direction, body: &[u8], fields: Fields) -> Vec<u8> {
    let mut framed = Vec::new();
    frame(keys, direction, body, fields, &mut framed);
    framed
}

#[test]
fn every_field_round_trips_at_its_bounds() {
    let (keys, direction) = (keys(), from_server());
    let body = Rng::new(1).bytes(40);
    let last_seq = (1 << SEQ_BITS) - 1;
    for flow in [0, trailer::FLOWS - 1] {
        for seq in [0, 1, last_seq] {
            for kind in [
                Kind::Source,
                Kind::Repair {
                    size: 1,
                    index: 0,
                    length: [0; 2],
                },
                Kind::Repair {
                    size: 64,
                    index: 31,
                    length: [0xff; 2],
                },
                Kind::Repair {
                    size: 17,
                    index: 5,
                    length: [0x05, 0xdc],
                },
            ] {
                let fields = Fields { flow, seq, kind };
                let datagram = framed(&keys, &direction, &body, fields);
                assert_eq!(open(&keys, &direction, &datagram), Some(fields));
            }
        }
    }
}

/// The plain bytes of a trailer of type `kind` with `low` in its low 11 bits.
fn plain(kind: u64, flow: u16, seq: u32, low: u64, length: [u8; 2]) -> [u8; 8] {
    let word = kind << 47 | u64::from(flow) << 36 | u64::from(seq) << 11 | low;
    let [_, _, a, b, c, d, e, f] = word.to_be_bytes();
    [length[0], length[1], a, b, c, d, e, f]
}

#[test]
fn a_source_is_read_only_with_zero_low_bits_and_length() {
    let source = Fields {
        flow: 2047,
        seq: 9,
        kind: Kind::Source,
    };
    assert_eq!(
        trailer::Fields::unpack(plain(0, 2047, 9, 0, [0; 2])),
        Some(source)
    );
    for low in [1, 1 << 5, (1 << 11) - 1] {
        assert_eq!(
            trailer::Fields::unpack(plain(0, 2047, 9, low, [0; 2])),
            None
        );
    }
    assert_eq!(trailer::Fields::unpack(plain(0, 2047, 9, 0, [0, 1])), None);
    let repair = trailer::Fields::unpack(plain(1, 2047, 9, 63 << 5 | 31, [0, 1]));
    let kind = Kind::Repair {
        size: 64,
        index: 31,
        length: [0, 1],
    };
    assert_eq!(repair.map(|fields| fields.kind), Some(kind));
}

#[test]
fn one_flipped_bit_in_the_nonce_or_the_trailer_fails_the_check() {
    let (keys, direction) = (keys(), from_server());
    let body = Rng::new(2).bytes(100);
    let fields = Fields {
        flow: 9,
        seq: 1234,
        kind: Kind::Repair {
            size: 3,
            index: 2,
            length: [1, 2],
        },
    };
    let datagram = framed(&keys, &direction, &body, fields);
    let checked = datagram.len() - NONCE_LEN - TRAILER_LEN;
    for byte in checked..datagram.len() {
        for bit in 0..8 {
            let mut flipped = datagram.clone();
            flipped[byte] ^= 1 << bit;
            assert_eq!(
                open(&keys, &direction, &flipped),
                None,
                "byte {byte} bit {bit}"
            );
        }
    }
}

#[test]
fn random_datagrams_do_not_pass_the_check() {
    let (keys, direction) = (keys(), from_server());
    let mut rng = Rng::new(3);
    for _ in 0..100_000 {
        let len = rng.within(0..=1500);
        assert_eq!(open(&keys, &direction, &rng.bytes(len)), None);
    }
}

#[test]
fn equal_fields_under_two_nonces_give_two_trailers() {
    let (keys, direction) = (keys(), from_server());
    let fields = Fields {
        flow: 1,
        seq: 2,
        kind: Kind::Source,
    };
    let mut rng = Rng::new(4);
    let (a, b) = (rng.bytes(16), rng.bytes(16));
    let (a, b) = (
        framed(&keys, &direction, &a, fields),
        framed(&keys, &direction, &b, fields),
    );
    let (a, b) = (&a[NONCE_LEN..], &b[NONCE_LEN..]);
    assert_ne!(a[..8], b[..8], "the masked bytes");
    assert_ne!(a[8..], b[8..], "the check");
}

#[test]
fn shorter_than_a_nonce_and_a_trailer_is_not_framed() {
    let (keys, direction) = (keys(), from_server());
    let fields = Fields {
        flow: 0,
        seq: 0,
        kind: Kind::Source,
    };
    let datagram = framed(&keys, &direction, &[7; NONCE_LEN], fields);
    assert_eq!(open(&keys, &direction, &datagram), Some(fields));
    assert_eq!(open(&keys, &direction, &datagram[1..]), None);
}

/// The same fields and nonce under the keys of another salt or of the other end give another
/// check, and the fields themselves are read alike under every flow's keys.
#[test]
fn the_check_is_the_flows_and_the_ends_own() {
    let keys = keys();
    let fields = Fields {
        flow: 3,
        seq: 77,
        kind: Kind::Source,
    };
    let datagram = framed(&keys, &from_server(), &Rng::new(27).bytes(200), fields);
    assert_eq!(read(&keys, &datagram), Some(fields));
    assert!(verify(&from_server(), &datagram, fields));
    for other in [
        Direction::new(&keys, SALT + 1, Origin::Server),
        Direction::new(&keys, SALT, Origin::Client),
    ] {
        assert!(!verify(&other, &datagram, fields));
    }
}

// ---------------------------------------------------------------------------
// The sockets
// ---------------------------------------------------------------------------

/// What a [`Wire`] was asked to send.
struct Sent {
    contents: Vec<u8>,
    segment_size: Option<usize>,
    destination: SocketAddr,
}

impl Sent {
    fn datagrams(&self) -> impl Iterator<Item = &[u8]> {
        let size = self.segment_size.unwrap_or(self.contents.len()).max(1);
        self.contents.chunks(size)
    }
}

/// The most datagrams a [`Link`] joins into one received buffer, and what a [`Wire`] says it
/// delivers in one unless a test sets fewer before an end is built over it.
const GRO_SEGMENTS: usize = 8;

/// A socket that records what it sends, receives what a test queues for it, and refuses to send
/// while `refuse` is set. It cuts a received buffer to the caller's buffer, as a socket does.
///
/// It joins datagrams as GRO does, so an end's layer sits over the layer of `unbatch` over it, as
/// `Server::bind` and `ClientSockets` build it, and `polls` counts the receive calls of the
/// kernel.
struct Wire {
    local: SocketAddr,
    segments: usize,
    refuse: AtomicBool,
    sent: Mutex<Vec<Sent>>,
    /// Buffers for the next receive calls, one per slot.
    incoming: Mutex<VecDeque<(RecvMeta, Vec<u8>)>>,
    polls: AtomicUsize,
    /// What the socket answers for `max_receive_segments`.
    receive_segments: AtomicUsize,
    gate: Mutex<Option<Gate>>,
}

/// Holds one send of a [`Wire`]: the send after `pass` more says so on `entered`, then waits until
/// `release` is told or dropped.
struct Gate {
    pass: usize,
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

impl Wire {
    fn new(local: SocketAddr, segments: usize) -> Arc<Self> {
        Arc::new(Self {
            local,
            segments,
            refuse: AtomicBool::new(false),
            sent: Mutex::default(),
            incoming: Mutex::default(),
            polls: AtomicUsize::new(0),
            receive_segments: AtomicUsize::new(GRO_SEGMENTS),
            gate: Mutex::default(),
        })
    }

    fn take(&self) -> Vec<Sent> {
        std::mem::take(&mut *self.sent.lock().expect("the record"))
    }

    /// Queues `bytes` as one received buffer of datagrams `stride` bytes apart from `from`.
    fn arrive(&self, from: SocketAddr, bytes: Vec<u8>, stride: usize) {
        let meta = RecvMeta {
            addr: from,
            len: bytes.len(),
            stride,
            ..RecvMeta::default()
        };
        self.incoming
            .lock()
            .expect("the queue")
            .push_back((meta, bytes));
    }
}

impl fmt::Debug for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Wire")
    }
}

impl AsyncUdpSocket for Wire {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unimplemented!("the tests poll by hand")
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let held = {
            let mut gate = self.gate.lock().expect("the gate");
            match gate.as_mut() {
                Some(Gate { pass: 0, .. }) => gate.take(),
                Some(Gate { pass, .. }) => {
                    *pass -= 1;
                    None
                }
                None => None,
            }
        };
        if let Some(gate) = held {
            gate.entered.send(()).expect("the test waits");
            let _ = gate.release.recv();
        }
        if self.refuse.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.sent.lock().expect("the record").push(Sent {
            contents: transmit.contents.to_vec(),
            segment_size: transmit.segment_size,
            destination: transmit.destination,
        });
        Ok(())
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        let mut incoming = self.incoming.lock().expect("the queue");
        let mut count = 0;
        for (buf, meta) in bufs.iter_mut().zip(metas.iter_mut()) {
            let Some((next, bytes)) = incoming.pop_front() else {
                break;
            };
            let len = bytes.len().min(buf.len());
            buf[..len].copy_from_slice(&bytes[..len]);
            *meta = RecvMeta { len, ..next };
            count += 1;
        }
        if count == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_transmit_segments(&self) -> usize {
        self.segments
    }

    fn max_receive_segments(&self) -> usize {
        self.receive_segments.load(Ordering::Relaxed)
    }
}

/// One end: its wire, its layer over the layer of `unbatch` over the wire, and its table.
struct End {
    wire: Arc<Wire>,
    layer: Protected,
    flows: Flows,
}

impl End {
    fn new(local: SocketAddr, segments: usize) -> Self {
        Self::with(local, segments, flows())
    }

    /// An end whose layer protects the flows of `flows`.
    fn with(local: SocketAddr, segments: usize, flows: Flows) -> Self {
        Self::over(Wire::new(local, segments), flows)
    }

    /// An end over `wire`, whose layer protects the flows of `flows`.
    fn over(wire: Arc<Wire>, flows: Flows) -> Self {
        let layer = Protected::new(unbatched(wire.clone()), flows.clone());
        Self { wire, layer, flows }
    }

    /// Sends `datagrams` to `to` as one transmit, in segments of the first one's length, as the
    /// mask sends it with a mask that changes nothing: framed by the layer, or else as it is.
    fn send(&self, to: SocketAddr, datagrams: &[Vec<u8>]) -> io::Result<()> {
        let contents = datagrams.concat();
        let transmit = Transmit {
            destination: to,
            ecn: None,
            contents: &contents,
            segment_size: (datagrams.len() > 1).then(|| datagrams[0].len()),
            src_ip: None,
        };
        self.frame(&transmit)
            .unwrap_or_else(|| self.wire.try_send(&transmit))
    }

    /// Sends [`datagram`] `id` of `len` bytes alone to [`CLIENT`].
    fn source(&self, rng: &mut Rng, id: usize, len: usize) {
        self.one(CLIENT, &datagram(rng, id, len));
    }

    /// Sends `datagram` alone to `to`.
    fn one(&self, to: SocketAddr, datagram: &[u8]) {
        self.send(to, &[datagram.to_vec()]).expect("the send");
    }

    /// What the layer does with `transmit`, under a mask that changes nothing.
    fn frame(&self, transmit: &Transmit) -> Option<io::Result<()>> {
        self.layer.try_send(transmit, |_| {}, &mut Vec::new())
    }

    /// Every datagram the layer hands up, through `slots` slots per call, until it is pending; each
    /// with the address it came from.
    fn receive(&self, slots: usize) -> Vec<(SocketAddr, Vec<u8>)> {
        self.receive_into(slots, 1 << 16)
    }

    /// [`Self::receive`], through slots of `size` bytes.
    fn receive_into(&self, slots: usize, size: usize) -> Vec<(SocketAddr, Vec<u8>)> {
        drain(slots, size, |cx, bufs, metas| {
            self.layer.poll_recv(cx, bufs, metas)
        })
    }
}

/// Every datagram `poll_recv` hands up, through `slots` slots of `size` bytes per call, until it is
/// pending; each with the address it came from.
fn drain<P>(slots: usize, size: usize, poll_recv: P) -> Vec<(SocketAddr, Vec<u8>)>
where
    P: Fn(&mut Context, &mut [IoSliceMut<'_>], &mut [RecvMeta]) -> Poll<io::Result<usize>>,
{
    let mut storage = vec![vec![0; size]; slots];
    let mut received = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        let mut bufs: Vec<IoSliceMut<'_>> =
            storage.iter_mut().map(|b| IoSliceMut::new(b)).collect();
        let mut metas = vec![RecvMeta::default(); slots];
        let count = match poll_recv(&mut cx, &mut bufs, &mut metas) {
            Poll::Pending => return received,
            Poll::Ready(count) => count.expect("the receive"),
        };
        for (meta, buf) in metas.iter().zip(&bufs).take(count) {
            for datagram in buf[..meta.len].chunks(meta.stride.max(1)) {
                received.push((meta.addr, datagram.to_vec()));
            }
        }
    }
}

/// A server and a client end with one flow between them, which the server protects with
/// `repairs`.
fn pair(segments: usize, repairs: u8) -> (End, End, Flow, Flow) {
    pair_over(
        End::new(SERVER, segments),
        End::new(CLIENT, segments),
        repairs,
    )
}

/// [`pair`] between `server` and `client`.
fn pair_over(server: End, client: End, repairs: u8) -> (End, End, Flow, Flow) {
    let on_server = server.flows.assign().expect("a free number");
    let on_client = client
        .flows
        .join(on_server.number(), on_server.salt())
        .expect("the number");
    on_server.set_peer(CLIENT);
    on_client.set_peer(SERVER);
    on_server.set_repairs(repairs);
    on_client.set_repairs(repairs);
    (server, client, on_server, on_client)
}

/// Lets the flows' timers run.
async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

/// Advances the paused clock by `time` and lets the timers it woke run.
async fn pass(time: Duration) {
    tokio::time::advance(time).await;
    settle().await;
}

/// The path between two ends: the n-th datagram on it meets the n-th fate, cycling.
struct Link {
    fates: Vec<bool>,
    n: usize,
    rng: Rng,
    reorder: bool,
    gro: bool,
}

impl Link {
    /// Moves what `from` sent to `to`'s receive queue.
    fn carry(&mut self, from: &End, to: &End) {
        let mut arrived: Vec<Vec<u8>> = Vec::new();
        for sent in from.wire.take() {
            assert_eq!(sent.destination, to.wire.local);
            for datagram in sent.datagrams() {
                if self.fates[self.n % self.fates.len()] {
                    arrived.push(datagram.to_vec());
                }
                self.n += 1;
            }
        }
        if self.reorder {
            for i in 1..arrived.len() {
                if self.rng.next().is_multiple_of(4) {
                    arrived.swap(i - 1, i);
                }
            }
        }
        // As GRO joins them: datagrams of one length, up to 8, and a shorter one last.
        let mut buffers: Vec<(usize, Vec<u8>)> = Vec::new();
        for datagram in arrived {
            match buffers.last_mut() {
                Some((stride, buf))
                    if self.gro
                        && buf.len().is_multiple_of(*stride)
                        && buf.len() / *stride < GRO_SEGMENTS
                        && datagram.len() <= *stride =>
                {
                    buf.extend_from_slice(&datagram);
                }
                _ => buffers.push((datagram.len(), datagram)),
            }
        }
        for (stride, buf) in buffers {
            to.wire.arrive(from.wire.local, buf, stride);
        }
    }
}

/// How the test sends: datagrams per transmit, and their lengths.
#[derive(Clone, Copy)]
struct Shape {
    segments: usize,
    mixed: bool,
    reorder: bool,
    gro: bool,
    slots: usize,
}

const PLAIN: Shape = Shape {
    segments: 1,
    mixed: false,
    reorder: false,
    gro: false,
    slots: 4,
};

/// Both ends send `bursts` bursts of 32 datagrams to each other, 50 ms apart, which is under the
/// ceiling, through a link with the fates of `file`. Asserts that each end receives only what the
/// other sent, byte for byte and once, from the other's address, and returns the share of the
/// datagrams missing at the end, in percent.
async fn back_to_back(file: &str, bursts: usize, shape: Shape) -> f64 {
    let (server, client, on_server, on_client) = pair(shape.segments, 32);
    let mut link = Link {
        fates: fixture(file),
        n: 0,
        rng: Rng::new(5),
        reorder: shape.reorder,
        gro: shape.gro,
    };
    let (mut rng, mut id) = (Rng::new(6), 0);
    let (mut sent, mut received) = ([HashSet::new(), HashSet::new()], [0, 0]);
    let ends = [(&server, &client, CLIENT), (&client, &server, SERVER)];
    for _ in 0..bursts {
        for (side, (from, _, to)) in ends.iter().enumerate() {
            let mut left = 32;
            while left > 0 {
                let count = shape.segments.min(left);
                let len = if shape.mixed {
                    rng.within(NONCE_LEN..=1400)
                } else {
                    1200
                };
                let mut datagrams: Vec<Vec<u8>> = (0..count)
                    .map(|_| {
                        id += 1;
                        datagram(&mut rng, id, len)
                    })
                    .collect();
                if shape.mixed && count > 1 {
                    let last = rng.within(NONCE_LEN..=len);
                    datagrams[count - 1].truncate(last);
                }
                from.send(*to, &datagrams).expect("the send");
                sent[side].extend(datagrams);
                left -= count;
            }
        }
        for (side, (from, into, _)) in ends.iter().enumerate() {
            link.carry(from, into);
            let mut seen = HashSet::new();
            for (addr, datagram) in into.receive(shape.slots) {
                assert_eq!(addr, from.wire.local);
                assert!(sent[side].contains(&datagram), "never sent");
                assert!(seen.insert(datagram), "received twice");
            }
            received[side] += seen.len();
        }
        pass(Duration::from_millis(50)).await;
    }
    // Every source but the last few is settled, as arrived or as lost: the fates leave open the 64
    // up to the highest that arrived and any lost after it. A recovered source is among the lost or
    // not settled yet, unless reordering brought it after its recovery.
    for (from, to) in [(&on_server, &on_client), (&on_client, &on_server)] {
        let (sent, got) = (from.tally().counts(), to.tally().counts());
        let settled = got.sources_arrived + got.sources_lost;
        assert!((sent.sources_sent - 128..=sent.sources_sent).contains(&settled));
        let open = sent.sources_sent - settled;
        assert!(shape.reorder || got.recovered <= got.sources_lost + open);
    }
    let total: usize = sent.iter().map(HashSet::len).sum();
    let missing = total - received.iter().sum::<usize>();
    100.0 * f64::from(u32::try_from(missing).expect("fits"))
        / f64::from(u32::try_from(total).expect("fits"))
}

#[tokio::test(start_paused = true)]
async fn the_independent_line_leaves_under_one_percent_missing() {
    let missing = back_to_back("independent-27-percent.txt", 220, PLAIN).await;
    assert!(missing < 1.0, "{missing:.2} percent missing");
}

#[tokio::test(start_paused = true)]
async fn the_line_with_runs_delivers_only_what_was_sent() {
    back_to_back("runs-33-percent.txt", 100, PLAIN).await;
}

/// With transmits of several segments, buffers the socket joined, mixed lengths and reordering,
/// each end receives only what the other sent, once: the joined buffers reach the layer one
/// datagram per buffer through `unbatch`, in as few slots per call as one.
#[tokio::test(start_paused = true)]
async fn segments_gro_mixed_sizes_and_reordering_deliver_only_what_was_sent() {
    for file in ["independent-27-percent.txt", "runs-33-percent.txt"] {
        for shape in [
            Shape {
                segments: 4,
                ..PLAIN
            },
            Shape {
                gro: true,
                slots: 2,
                ..PLAIN
            },
            Shape {
                segments: 5,
                mixed: true,
                gro: true,
                ..PLAIN
            },
            Shape {
                segments: 3,
                mixed: true,
                reorder: true,
                gro: true,
                slots: 1,
            },
        ] {
            back_to_back(file, 30, shape).await;
        }
    }
}

// ---------------------------------------------------------------------------
// What the layer leaves alone
// ---------------------------------------------------------------------------

/// The layer frames no datagram for an address with no flow, and sends nothing for it, so the mask
/// sends it unframed; a datagram with no trailer comes up unchanged as an entry of its own, alone
/// or joined with others by the socket.
#[tokio::test]
async fn a_client_without_a_flow_passes_both_paths_unchanged() {
    let (server, _client, _on_server, _on_client) = pair(1, 32);
    let mut rng = Rng::new(7);
    let mut inputs: Vec<Vec<u8>> = (0..=64).map(|len| rng.bytes(len)).collect();
    inputs.extend((0..50).map(|_| {
        let len = rng.within(1..=1500);
        rng.bytes(len)
    }));
    for input in inputs.iter().filter(|input| !input.is_empty()) {
        let transmit = Transmit {
            destination: OTHER,
            ecn: None,
            contents: input,
            segment_size: None,
            src_ip: None,
        };
        assert!(server.frame(&transmit).is_none());
        assert!(server.wire.take().is_empty());
    }
    for input in &inputs {
        // A stride longer than the datagram, as a buffer of one may say.
        server.wire.arrive(OTHER, input.clone(), 1500);
        assert_unchanged(&server, input, 1);
    }
    let joined: Vec<Vec<u8>> = (0..GRO_SEGMENTS)
        .map(|n| rng.bytes(if n + 1 == GRO_SEGMENTS { 300 } else { 700 }))
        .collect();
    server.wire.arrive(OTHER, joined.concat(), 700);
    for (n, input) in joined.iter().enumerate() {
        assert_unchanged(&server, input, usize::from(n == 0));
    }
}

/// Receives one entry through `end`'s layer, through one slot, and asserts that it comes up as it
/// arrived, a datagram alone, after `polled` receive calls of the socket.
fn assert_unchanged(end: &End, input: &[u8], polled: usize) {
    let mut storage = vec![0; 1 << 16];
    let mut bufs = [IoSliceMut::new(&mut storage)];
    let mut metas = [RecvMeta::default()];
    let polls = end.wire.polls.load(Ordering::Relaxed);
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok(1)) = end.layer.poll_recv(&mut cx, &mut bufs, &mut metas) else {
        panic!("one entry");
    };
    assert_eq!(end.wire.polls.load(Ordering::Relaxed), polls + polled);
    assert_eq!((metas[0].len, metas[0].stride), (input.len(), input.len()));
    assert_eq!(metas[0].addr, OTHER);
    assert_eq!(&bufs[0][..input.len()], input);
}

#[test]
fn with_no_flow_the_layer_does_nothing() {
    let end = End::new(SERVER, 1);
    let keys = keys();
    let body = Rng::new(8).bytes(100);
    let framed = framed(
        &keys,
        &from_server(),
        &body,
        Fields {
            flow: 0,
            seq: 0,
            kind: Kind::Source,
        },
    );
    end.wire.arrive(OTHER, framed.clone(), framed.len());
    assert_unchanged(&end, &framed, 1);
    let transmit = Transmit {
        destination: OTHER,
        ecn: None,
        contents: &body,
        segment_size: None,
        src_ip: None,
    };
    assert!(end.frame(&transmit).is_none());
    assert!(end.wire.take().is_empty());
}

// ---------------------------------------------------------------------------
// The sender
// ---------------------------------------------------------------------------

/// The sequence numbers of the sources of `flow` that `sent` carries, and the repairs as (first,
/// size, index).
fn opened(flow: &Flow, sent: &[Sent]) -> (Vec<u32>, Vec<(u32, u8, u8)>) {
    let keys = keys();
    let (mut sources, mut repairs) = (Vec::new(), Vec::new());
    for datagram in sent.iter().flat_map(Sent::datagrams) {
        let fields = open(&keys, flow.shared().sender().sending(), datagram).expect("framed");
        match fields.kind {
            Kind::Source => sources.push(fields.seq),
            Kind::Repair { size, index, .. } => repairs.push((fields.seq, size, index)),
        }
    }
    (sources, repairs)
}

/// Bursts of every size from sources of mixed lengths, whose windows reach back over the bursts
/// before: each repair on the wire is exactly as long as the longest framed source of its window,
/// the size the path was validated for.
#[tokio::test(start_paused = true)]
async fn a_repair_is_as_long_on_the_wire_as_the_longest_source_of_its_window() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    let mut rng = Rng::new(22);
    let mut id = 0;
    for k in 1..=32 {
        for _ in 0..k {
            id += 1;
            let len = rng.within(NONCE_LEN..=1500);
            server.source(&mut rng, id, len);
        }
        pass(flows::BURST_TIME).await;
    }
    let keys = keys();
    let mut sources = std::collections::HashMap::new();
    let mut repairs = 0;
    for sent in server.wire.take() {
        let fields =
            open(&keys, on_server.shared().sender().sending(), &sent.contents).expect("framed");
        match fields.kind {
            Kind::Source => {
                sources.insert(fields.seq, sent.contents.len());
            }
            Kind::Repair { size, .. } => {
                let longest = (0..u32::from(size))
                    .map(|i| sources[&(fields.seq + i)])
                    .max();
                assert_eq!(Some(sent.contents.len()), longest);
                repairs += 1;
            }
        }
    }
    // The first burst, of one source, is alone in its window and sends need(1, 32) = 4.
    assert_eq!(repairs, (1..=32).sum::<usize>() + 3);
}

/// A repair's body on the wire is masked: for a burst of one source and a full burst it equals no
/// symbol body the code gives for the burst, and the receiver still recovers every source from the
/// repairs alone.
#[tokio::test(start_paused = true)]
async fn a_repair_body_on_the_wire_is_not_the_codes_symbol() {
    let keys = keys();
    for k in [1, 32] {
        let (server, client, on_server, _on_client) = pair(1, 32);
        let mut rng = Rng::new(23);
        let sent: Vec<Vec<u8>> = (0..k).map(|id| datagram(&mut rng, id, 400)).collect();
        for datagram in &sent {
            server.one(CLIENT, datagram);
        }
        pass(flows::BURST_TIME).await;
        let mut encoder = crate::fec::Encoder::default();
        encoder.open(32);
        let now = Instant::now();
        for (seq, datagram) in (0..).zip(&sent) {
            encoder.push(seq, datagram, now);
        }
        let (window, _) = encoder.close(now, Duration::ZERO);
        let symbols: Vec<Vec<u8>> = encoder
            .repairs(&window)
            .map(|r| r.symbol[2..].to_vec())
            .collect();
        let repairs: Vec<Vec<u8>> = server
            .wire
            .take()
            .into_iter()
            .map(|sent| sent.contents)
            .filter(|datagram| {
                matches!(
                    open(&keys, on_server.shared().sender().sending(), datagram).map(|f| f.kind),
                    Some(Kind::Repair { .. })
                )
            })
            .collect();
        assert_eq!(repairs.len(), symbols.len());
        for repair in &repairs {
            let body = &repair[..repair.len() - TRAILER_LEN];
            assert!(symbols.iter().all(|symbol| symbol != body), "k = {k}");
            client.wire.arrive(SERVER, repair.clone(), repair.len());
        }
        let received: Vec<Vec<u8>> = client.receive(4).into_iter().map(|(_, d)| d).collect();
        assert_eq!(received, sent, "k = {k}");
    }
}

#[tokio::test]
async fn a_refused_send_changes_nothing() {
    let (server, client, on_server, _on_client) = pair(1, 32);
    let mut rng = Rng::new(9);
    let first: Vec<Vec<u8>> = (0..4).map(|id| datagram(&mut rng, id, 1000)).collect();
    server.wire.refuse.store(true, Ordering::Relaxed);
    server.send(CLIENT, &first).expect_err("refused");
    assert_eq!(on_server.tally().counts(), Counts::default());
    server.wire.refuse.store(false, Ordering::Relaxed);
    server.send(CLIENT, &first).expect("the retry");
    let rest: Vec<Vec<u8>> = (4..32).map(|id| datagram(&mut rng, id, 1000)).collect();
    for datagram in &rest {
        server.one(CLIENT, datagram);
    }
    let sent = server.wire.take();
    let (sources, repairs) = opened(&on_server, &sent);
    assert_eq!(sources, (0..32).collect::<Vec<_>>());
    assert_eq!(repairs.len(), 32);
    assert!(
        repairs
            .iter()
            .all(|&(first, size, _)| (first, size) == (0, 32))
    );
    assert_eq!(on_server.tally().counts().sources_sent, 32);

    // Each source went into the code once: the client recovers the first four from the repairs.
    for (n, sent) in sent.iter().enumerate() {
        if n != 0 {
            client
                .wire
                .arrive(SERVER, sent.contents.clone(), sent.contents.len());
        }
    }
    let received: HashSet<Vec<u8>> = client
        .receive(4)
        .into_iter()
        .map(|(_, datagram)| datagram)
        .collect();
    assert_eq!(received.len(), 32);
    assert!(
        first
            .iter()
            .chain(&rest)
            .all(|datagram| received.contains(datagram))
    );
}

/// A burst opened through one socket of the endpoint and filled through another, as after a
/// rebind, sends its repairs through the second: the socket of its last source.
#[tokio::test]
async fn a_burst_filled_through_a_new_socket_sends_its_repairs_through_it() {
    let (old, _client, on_server, _on_client) = pair(1, 32);
    let new = End::with(SERVER, 1, old.flows.clone());
    let mut rng = Rng::new(50);
    for id in 0..31 {
        old.source(&mut rng, id, 500);
    }
    new.source(&mut rng, 31, 500);
    let (sources, repairs) = opened(&on_server, &old.wire.take());
    assert_eq!((sources.len(), repairs.len()), (31, 0), "the old socket");
    let (sources, repairs) = opened(&on_server, &new.wire.take());
    assert_eq!((sources, repairs.len()), (vec![31], 32), "the new socket");
}

/// A burst opened through one socket and continued through another without filling, as after a
/// rebind, closes on time and sends its repairs through the second: the socket of its last source.
/// Its four sources are alone in their window and get need(4, 32) = 8 repairs.
#[tokio::test(start_paused = true)]
async fn a_burst_continued_through_a_new_socket_and_closed_on_time_sends_its_repairs_through_it() {
    let (old, _client, on_server, _on_client) = pair(1, 32);
    let new = End::with(SERVER, 1, old.flows.clone());
    let mut rng = Rng::new(51);
    for id in 0..3 {
        old.source(&mut rng, id, 500);
    }
    new.source(&mut rng, 3, 500);
    pass(flows::BURST_TIME).await;
    let (sources, repairs) = opened(&on_server, &old.wire.take());
    assert_eq!((sources.len(), repairs.len()), (3, 0), "the old socket");
    let (sources, repairs) = opened(&on_server, &new.wire.take());
    assert_eq!((sources, repairs.len()), (vec![3], 8), "the new socket");
}

/// The flow's first burst is alone in its window, so its three sources get need(3, 32) = 6 repairs.
#[tokio::test(start_paused = true)]
async fn a_burst_of_three_gets_its_repairs_five_ms_after_its_first_source() {
    let (server, _client, on_server, _on_client) = pair(32, 32);
    let mut rng = Rng::new(10);
    for id in 0..3 {
        server.source(&mut rng, id, 500);
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    settle().await;
    pass(Duration::from_millis(1)).await;
    assert_eq!(
        opened(&on_server, &server.wire.take()).1.len(),
        0,
        "not at 4 ms"
    );
    pass(Duration::from_millis(1)).await;
    let sent = server.wire.take();
    assert_eq!(sent.len(), 1, "one transmit of six segments");
    let expected: Vec<(u32, u8, u8)> = (0..6).map(|index| (0, 3, index)).collect();
    assert_eq!(opened(&on_server, &sent).1, expected);
    assert_eq!(on_server.tally().counts().repairs_sent, 6);
}

#[tokio::test(start_paused = true)]
async fn a_burst_that_fills_first_is_closed_once() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    let mut rng = Rng::new(11);
    for id in 0..32 {
        server.source(&mut rng, id, 500);
        // The timer now waits for the deadline of the burst that is about to fill.
        settle().await;
    }
    assert_eq!(
        opened(&on_server, &server.wire.take()).1.len(),
        32,
        "at once"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    server.source(&mut rng, 32, 500);
    pass(Duration::from_millis(4)).await;
    assert_eq!(
        opened(&on_server, &server.wire.take()).1,
        [],
        "the full burst's deadline closes nothing"
    );
    pass(Duration::from_millis(1)).await;
    // The second burst's window reaches back over the first, sent 6 ms before its close.
    assert_eq!(opened(&on_server, &server.wire.take()).1, [(0, 33, 0)]);
    assert_eq!(on_server.tally().counts().repairs_sent, 33);
}

#[tokio::test]
async fn the_age_is_three_quarters_of_the_round_trip_time_within_its_bounds() {
    let (_server, _client, on_server, _on_client) = pair(1, 32);
    let age = || on_server.shared().sender().age;
    assert_eq!(age(), Duration::from_millis(25), "before the first reading");
    for (rtt, expected) in [(100, 75), (40, 30), (8, 10), (400, 300), (1000, 300)] {
        on_server.set_age(Duration::from_millis(rtt));
        assert_eq!(age(), Duration::from_millis(expected), "{rtt} ms");
    }
}

/// With an age of 15 ms, a burst closed 16 ms after the source before it covers itself alone, and
/// one closed 11 ms after reaches back over that source. A burst alone in its window, the first
/// too, sends need(1, 32) = 4 repairs; the one that reaches back sends `ceil(32 * 1 / 32)`.
#[tokio::test(start_paused = true)]
async fn the_window_reaches_back_only_as_far_as_the_age() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    on_server.set_age(Duration::from_millis(20));
    let mut rng = Rng::new(24);
    for (id, wait) in [(0, 11), (1, 1)] {
        server.source(&mut rng, id, 500);
        pass(Duration::from_millis(wait)).await;
    }
    pass(Duration::from_millis(4)).await;
    let repairs = opened(&on_server, &server.wire.take()).1;
    let alone = |seq| (0..4).map(move |index| (seq, 1, index));
    assert_eq!(repairs, alone(0).chain(alone(1)).collect::<Vec<_>>());
    tokio::time::advance(Duration::from_millis(1)).await;
    server.source(&mut rng, 2, 500);
    pass(flows::BURST_TIME).await;
    assert_eq!(opened(&on_server, &server.wire.take()).1, [(1, 2, 0)]);
}

/// Sends `count` datagrams of `len` bytes `every` apart, and returns the bytes sent, counted from
/// the first of them, at each source after which the repairs sent grew.
async fn steady(
    server: &End,
    flow: &Flow,
    count: usize,
    len: usize,
    every: Duration,
) -> Vec<usize> {
    let mut rng = Rng::new(12);
    let mut protected = Vec::new();
    for id in 0..count {
        let repairs = flow.tally().counts().repairs_sent;
        server.source(&mut rng, id, len);
        pass(every).await;
        server.wire.take();
        if flow.tally().counts().repairs_sent > repairs {
            protected.push(id * len);
        }
    }
    protected
}

/// Where a flow over the default ceiling is protected again.
const RESUME: u32 = ceiling::DEPTH / 2;

/// How long the bucket takes to gain `bytes`.
fn filling(bytes: u32) -> Duration {
    Duration::from_secs_f64(f64::from(bytes) / f64::from(ceiling::RATE))
}

/// The time between datagrams of `len` bytes of a flow at `share` times the ceiling's rate.
fn spacing(len: u32, share: f64) -> Duration {
    Duration::from_secs_f64(f64::from(len) / (share * f64::from(ceiling::RATE)))
}

/// `bytes` of the ceiling's constants, scaled by `percent`.
fn percent(bytes: u32, percent: u64) -> usize {
    usize::try_from(u64::from(bytes) * percent / 100).expect("fits")
}

#[tokio::test(start_paused = true)]
async fn under_the_ceiling_every_burst_is_protected() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    steady(&server, &on_server, 1500, 1000, spacing(1000, 0.5)).await;
    pass(Duration::from_millis(10)).await;
    // Only the first burst, of three sources, is alone in its window: need(3, 32) = 6.
    let counts = on_server.tally().counts();
    assert_eq!(counts.repairs_extra, 3);
    assert_eq!(
        counts.repairs_sent - counts.repairs_extra,
        counts.sources_sent
    );
}

/// At 2.5 times the rate the bucket loses 1.5 times the rate, so it empties after 5/3 of `DEPTH`
/// sent, and no burst is protected after that. At half the rate it gains as much as the flow
/// sends, so protection returns after about `RESUME` sent.
#[tokio::test(start_paused = true)]
async fn over_the_ceiling_only_the_first_burst_is_protected() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    let count = percent(ceiling::DEPTH, 1000) / 3 / 1250;
    let fast = steady(&server, &on_server, count, 1250, spacing(1250, 2.5)).await;
    let last = *fast.last().expect("protected at first");
    let expected = percent(ceiling::DEPTH, 160)..percent(ceiling::DEPTH, 175);
    assert!(expected.contains(&last), "protected up to {last} bytes");
    let count = percent(RESUME, 150) / 1000;
    let slow = steady(&server, &on_server, count, 1000, spacing(1000, 0.5)).await;
    let first = *slow.first().expect("protection returns");
    let expected = percent(RESUME, 96)..percent(RESUME, 104);
    assert!(
        expected.contains(&first),
        "protected again from {first} bytes"
    );
    assert!(slow.len() > 150, "and stays: {} bursts", slow.len());
}

/// Ten datagrams of 1500 bytes at a time, 2.5 times the rate in batches: once the bucket first
/// empties no burst is protected for 5 seconds, though each pause refills more than a datagram.
/// After the batches stop, protection returns when the bucket holds `RESUME` again, not before.
#[tokio::test(start_paused = true)]
async fn a_flow_over_the_ceiling_in_batches_stays_unprotected_until_the_bucket_refills() {
    let (server, _client, on_server, _on_client) = pair(10, 32);
    let mut rng = Rng::new(17);
    let mut id = 0;
    let mut send = |server: &End, count: usize| {
        let datagrams: Vec<Vec<u8>> = (0..count)
            .map(|_| {
                id += 1;
                datagram(&mut rng, id, 1500)
            })
            .collect();
        server.send(CLIENT, &datagrams).expect("the send");
    };
    let empty = filling(ceiling::DEPTH).div_f64(1.5);
    let (every, mut elapsed, mut after_empty) = (spacing(15_000, 2.5), Duration::ZERO, None);
    while elapsed < empty + Duration::from_secs(5) {
        send(&server, 10);
        pass(every).await;
        server.wire.take();
        elapsed += every;
        if after_empty.is_none() && elapsed >= empty + Duration::from_millis(200) {
            after_empty = Some(on_server.tally().counts().repairs_sent);
        }
    }
    let repairs = on_server.tally().counts().repairs_sent;
    assert!(repairs > 0, "the first burst is protected");
    assert_eq!(Some(repairs), after_empty, "no repair for 5 seconds");

    // The bucket now holds what one pause refilled.
    tokio::time::advance(filling(RESUME - 50_000)).await;
    send(&server, 1);
    pass(Duration::from_millis(10)).await;
    let not_yet = on_server.tally().counts().repairs_sent;
    assert_eq!(not_yet, repairs, "not before RESUME");
    tokio::time::advance(filling(100_000)).await;
    send(&server, 1);
    pass(Duration::from_millis(10)).await;
    assert_eq!(
        on_server.tally().counts().repairs_sent,
        repairs + 4,
        "at RESUME, a source alone in its window: need(1, 32)"
    );
}

#[test]
fn a_smaller_depth_cuts_the_level() {
    let start = Instant::now();
    let mut bucket = ceiling::Bucket::new();
    bucket.set(1000, ceiling::RATE, start);
    assert!(bucket.drain(1001, start));
}

#[test]
fn the_bucket_is_over_from_a_short_source_until_it_holds_resume() {
    let start = Instant::now();
    let mut bucket = ceiling::Bucket::new();
    let (depth, resume) = (percent(ceiling::DEPTH, 100), percent(RESUME, 100));
    assert!(
        !bucket.drain(depth, start),
        "a full bucket covers its depth"
    );
    assert!(bucket.drain(1, start), "and is then short");
    let short = start + filling(RESUME - 1000);
    assert!(bucket.drain(1000, short), "short of RESUME");
    let enough = short + filling(3000);
    assert!(!bucket.drain(1000, enough), "RESUME and more");
    assert!(
        !bucket.drain(resume - 1000, enough),
        "covered until short again"
    );
    assert!(bucket.drain(2000, enough));
    let later = enough + filling(ceiling::DEPTH);
    assert!(!bucket.drain(depth, later), "full again");
}

/// A ceiling of 100 KB filled at 50 KB a second, under a flow of 100 KB a second: the bucket
/// empties after about 200 KB sent, where the default ceiling never would, and protection returns
/// one second after the flow stops, when the bucket holds half its depth.
#[tokio::test(start_paused = true)]
async fn set_ceiling_moves_when_a_flow_goes_over_and_comes_back() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    on_server.set_ceiling(100_000, 50_000);
    let protected = steady(&server, &on_server, 400, 1000, Duration::from_millis(10)).await;
    let last = *protected.last().expect("protected at first");
    assert!(
        (180_000..230_000).contains(&last),
        "protected up to {last} bytes"
    );
    let mut rng = Rng::new(19);
    let repairs = on_server.tally().counts().repairs_sent;
    // A source alone in its window gets need(1, 32) = 4 repairs.
    for (wait, more) in [(900_usize, 0), (200, 4)] {
        tokio::time::advance(Duration::from_millis(u64::try_from(wait).expect("fits"))).await;
        server.source(&mut rng, wait, 1000);
        pass(Duration::from_millis(10)).await;
        assert_eq!(
            on_server.tally().counts().repairs_sent,
            repairs + more,
            "after {wait} ms more"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_ceiling_of_no_depth_protects_no_burst() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    on_server.set_ceiling(0, ceiling::RATE);
    steady(&server, &on_server, 100, 1000, Duration::from_millis(100)).await;
    let counts = on_server.tally().counts();
    assert_eq!(
        (
            counts.sources_sent,
            counts.sources_protected,
            counts.sources_over
        ),
        (100, 0, 100)
    );
    assert_eq!((counts.bursts_closed, counts.repairs_sent), (0, 0));
}

/// Raising the ceiling above the default depth on a fresh flow starts the bucket full at the
/// configured depth; a later `set_ceiling` after draining does not refill it.
#[tokio::test(start_paused = true)]
async fn set_ceiling_above_default_starts_full_and_later_set_does_not_refill() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    on_server.set_ceiling(16_000_000, 1_000_000);
    let mut rng = Rng::new(20);
    for id in 0..6000 {
        server.source(&mut rng, id, 1400);
    }
    let counts = on_server.tally().counts();
    assert_eq!(counts.sources_over, 0, "8.4 MB must fit in 16 MB burst");

    // Draining past the remaining ~7.6 MB puts the flow over the ceiling; calling set_ceiling
    // again while active must not refill the bucket.
    for id in 6000..12_000 {
        server.source(&mut rng, id, 1400);
    }
    let over_before = on_server.tally().counts().sources_over;
    assert!(over_before > 0);
    on_server.set_ceiling(16_000_000, 1_000_000);
    server.source(&mut rng, 12_000, 1400);
    assert_eq!(on_server.tally().counts().sources_over, over_before + 1);
}

/// Sends a burst of sources of `lens` bytes every `every` for 3 seconds at R = 32, under a ceiling
/// of 100 KB filled at 200 KB a second, with an age of 10 ms that leaves each burst alone in its
/// window. The socket refuses the repairs when `refuse` is set. Returns when the first source went
/// over the ceiling, if one did.
async fn first_over(lens: &[usize], every: Duration, refuse: bool) -> Option<Duration> {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    on_server.set_ceiling(100_000, 200_000);
    on_server.set_age(Duration::ZERO);
    let mut rng = Rng::new(49);
    let mut id = 0;
    let mut elapsed = Duration::ZERO;
    while elapsed < Duration::from_secs(3) {
        server.wire.refuse.store(false, Ordering::Relaxed);
        for &len in lens {
            id += 1;
            server.source(&mut rng, id, len);
        }
        if on_server.tally().counts().sources_over > 0 {
            return Some(elapsed);
        }
        server.wire.refuse.store(refuse, Ordering::Relaxed);
        pass(every).await;
        server.wire.take();
        elapsed += every;
    }
    None
}

/// The repairs of a burst drain the ceiling by the bytes they take beyond its sources, which take
/// 150 KB a second in each case here, under a rate of 200 KB. Bursts of three sources of 1000 bytes
/// every 20 ms get need(3, 32) = 6 repairs, 3 past their sources, so the bucket loses 100 KB a
/// second and the flow goes over after about one. Refused, those repairs drain nothing. Full bursts
/// of 1000 bytes get 32 repairs as long as their sources and drain nothing either. Full bursts of
/// 31 sources of 100 bytes and one of 1400 get 32 repairs of 1400 bytes, which take 40 KB beyond
/// their sources, and go over at once.
#[tokio::test(start_paused = true)]
async fn repairs_beyond_their_bursts_sources_drain_the_ceiling() {
    let millis = Duration::from_millis;
    let over = first_over(&[1000; 3], millis(20), false).await;
    assert!(
        over.is_some_and(|over| (millis(900)..=millis(1100)).contains(&over)),
        "{over:?}"
    );
    assert_eq!(first_over(&[1000; 3], millis(20), true).await, None);
    assert_eq!(first_over(&[1000; 32], millis(200), false).await, None);
    let mut mixed = [100; 32];
    mixed[7] = 1400;
    let over = first_over(&mixed, millis(30), false).await;
    assert!(over.is_some_and(|over| over <= millis(200)), "{over:?}");
}

/// A ceiling of 3000 bytes filled at 1000 a second. A lone source of 1000 bytes leaves 2000 in the
/// bucket, and its need(1, 32) = 4 repairs of 1000 bytes take 3000 beyond it: the fourth finds the
/// bucket short and puts the flow over. From then on no source opens a burst until the bucket holds
/// half its depth, 1500 bytes, and the first source after that opens one.
#[tokio::test(start_paused = true)]
async fn after_a_repair_puts_the_flow_over_no_burst_opens_until_the_bucket_holds_half() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    on_server.set_ceiling(3000, 1000);
    let mut rng = Rng::new(52);
    server.source(&mut rng, 0, 1000);
    pass(flows::BURST_TIME).await;
    assert_eq!(on_server.tally().counts().repairs_sent, 4);
    let counted = || {
        let counts = on_server.tally().counts();
        (counts.sources_protected, counts.sources_over)
    };
    // Empty after the fourth repair; without the repairs it would hold 2005 bytes.
    server.source(&mut rng, 1, 100);
    assert_eq!(counted(), (1, 1), "over at once");
    // 1490 bytes, and 1390 after the source.
    tokio::time::advance(Duration::from_millis(1490)).await;
    server.source(&mut rng, 2, 100);
    assert_eq!(counted(), (1, 2), "over short of half");
    // 1510 bytes.
    tokio::time::advance(Duration::from_millis(120)).await;
    server.source(&mut rng, 3, 100);
    assert_eq!(counted(), (2, 2), "a burst opens at half");
    pass(flows::BURST_TIME).await;
    assert_eq!(on_server.tally().counts().repairs_sent, 8);
}

/// A full burst, a burst of three whose repairs the socket refuses, five sources with R = 0 and
/// four over a ceiling of no depth. The full burst's 32 repairs each cover its 32 sources.
#[tokio::test(start_paused = true)]
async fn the_senders_counts_say_what_the_ceiling_and_the_timer_did() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    let mut rng = Rng::new(20);
    let mut id = 0;
    let mut send = |count: usize| {
        for _ in 0..count {
            id += 1;
            server.source(&mut rng, id, 500);
        }
    };
    send(32);
    send(3);
    server.wire.refuse.store(true, Ordering::Relaxed);
    pass(flows::BURST_TIME).await;
    server.wire.refuse.store(false, Ordering::Relaxed);
    on_server.set_repairs(0);
    send(5);
    on_server.set_repairs(32);
    on_server.set_ceiling(0, ceiling::RATE);
    send(4);
    let counts = on_server.tally().counts();
    let sender = (
        counts.sources_sent,
        counts.sources_protected,
        counts.sources_over,
        counts.bursts_closed,
        counts.repairs_sent,
        counts.repairs_refused,
        counts.covered,
    );
    assert_eq!(sender, (44, 35, 4, 2, 32, 3, 1024));
}

/// The client receives 700 sources but every tenth from the fifth: the fates settle all but the
/// last 64, of which 64 were lost.
#[tokio::test]
async fn the_receivers_counts_say_what_the_line_did() {
    let (server, client, _on_server, on_client) = pair(1, 0);
    let mut rng = Rng::new(21);
    for id in 0..700 {
        server.source(&mut rng, id, 100);
        for transmit in server.wire.take() {
            if id % 10 != 5 {
                client.wire.arrive(SERVER, transmit.contents, 1500);
            }
        }
        client.receive(4);
    }
    let counts = on_client.tally().counts();
    let receiver = (
        counts.sources_arrived,
        counts.sources_lost,
        counts.recovered,
        counts.repairs_received,
    );
    assert_eq!(receiver, (572, 64, 0, 0));
}

/// With R = 0 no burst opens and the timer is never woken: a flow on a clean line costs a trailer
/// and nothing else.
#[tokio::test(start_paused = true)]
async fn with_no_repair_asked_no_burst_opens() {
    let (server, _client, on_server, _on_client) = pair(1, 0);
    let mut rng = Rng::new(18);
    for id in 0..1000 {
        server.source(&mut rng, id, 1000);
        assert!(!on_server.shared().sender().has_pending());
        pass(Duration::from_millis(1)).await;
    }
    assert_eq!(on_server.shared().wakes.load(Ordering::Relaxed), 0);
    assert_eq!(opened(&on_server, &server.wire.take()).0.len(), 1000);
    let counts = on_server.tally().counts();
    assert_eq!((counts.sources_sent, counts.repairs_sent), (1000, 0));
}

// ---------------------------------------------------------------------------
// The flow going quiet
// ---------------------------------------------------------------------------

/// Sends a full burst of 32 from sequence number 0 at R = 32, which closes as it fills, then 1 ms
/// later a burst of three, which closes `BURST_TIME` after its first source with a window that
/// reaches back over the full one. Returns all `server` sent, oldest first, and the repairs of
/// the close of three, as (first, size, index).
async fn short_burst_after_a_full_one(
    server: &End,
    flow: &Flow,
    rng: &mut Rng,
) -> (Vec<Sent>, Vec<(u32, u8, u8)>) {
    for id in 0..32 {
        server.source(rng, id, 500);
    }
    settle().await;
    tokio::time::advance(Duration::from_millis(1)).await;
    for id in 32..35 {
        server.source(rng, id, 500);
    }
    pass(flows::BURST_TIME).await;
    let sent = server.wire.take();
    let repairs = opened(flow, &sent).1.split_off(32);
    (sent, repairs)
}

/// The wakes of `flow`'s timer so far.
fn wakes(flow: &Flow) -> usize {
    flow.shared().wakes.load(Ordering::Relaxed)
}

/// A burst of three whose window reaches back sends `ceil(32 * 3 / 32)` = 3 repairs at its close.
/// With nothing sent for the age, 25 ms, the flow sends two more over the same window with the next
/// indexes, counted as extra, and from one of them the client recovers the burst's last source when
/// it lost that source and the close's repairs. The timer wakes once for them, and not after that.
#[tokio::test(start_paused = true)]
async fn a_flow_that_goes_quiet_after_a_short_burst_sends_two_more_repairs() {
    let (server, client, on_server, on_client) = pair(32, 32);
    let mut rng = Rng::new(42);
    let (mut sent, repairs) = short_burst_after_a_full_one(&server, &on_server, &mut rng).await;
    assert_eq!(repairs, [(0, 35, 0), (0, 35, 1), (0, 35, 2)]);
    let before = wakes(&on_server);
    pass(Duration::from_millis(24)).await;
    assert!(server.wire.take().is_empty(), "not before the age");
    pass(Duration::from_millis(1)).await;
    let quiet = server.wire.take();
    assert_eq!(opened(&on_server, &quiet).1, [(0, 35, 3), (0, 35, 4)]);
    assert_eq!(wakes(&on_server), before + 1);
    let counts = on_server.tally().counts();
    let sender = (counts.repairs_sent, counts.repairs_extra, counts.covered);
    assert_eq!(sender, (32 + 3 + 2, 2, 32 * 32 + 5 * 35));
    pass(Duration::from_secs(1)).await;
    assert!(server.wire.take().is_empty(), "once");
    assert_eq!(wakes(&on_server), before + 1, "no wake after them");

    sent.extend(quiet);
    let keys = keys();
    for datagram in sent.iter().flat_map(Sent::datagrams) {
        let fields = open(&keys, on_server.shared().sender().sending(), datagram).expect("framed");
        let lost = match fields.kind {
            Kind::Source => fields.seq == 34,
            Kind::Repair { size, index, .. } => size == 35 && index < 3,
        };
        if !lost {
            client
                .wire
                .arrive(SERVER, datagram.to_vec(), datagram.len());
        }
    }
    assert_eq!(client.receive(4).len(), 35, "the lost source recovered");
    assert_eq!(on_client.tally().counts().recovered, 1);
}

/// A source sent before the age is up cancels the quiet repairs: one that opens a burst, which is
/// then alone in its window and sends need(1, 32) = 4 of its own, and one sent with R = 0.
#[tokio::test(start_paused = true)]
async fn a_source_before_the_age_cancels_the_quiet_repairs() {
    for repairs in [32, 0] {
        let (server, _client, on_server, _on_client) = pair(32, 32);
        let mut rng = Rng::new(43);
        short_burst_after_a_full_one(&server, &on_server, &mut rng).await;
        pass(Duration::from_millis(24)).await;
        on_server.set_repairs(repairs);
        server.source(&mut rng, 35, 500);
        pass(Duration::from_secs(1)).await;
        let expected: Vec<(u32, u8, u8)> = if repairs == 0 {
            Vec::new()
        } else {
            (0..4).map(|index| (35, 1, index)).collect()
        };
        assert_eq!(
            opened(&on_server, &server.wire.take()).1,
            expected,
            "R = {repairs}"
        );
        assert_eq!(
            on_server.tally().counts().repairs_extra,
            if repairs == 0 { 0 } else { 3 }
        );
    }
}

/// A burst alone in its window sent need(k, R) at its close, and a full burst whose window reaches
/// back sent R: neither leaves quiet repairs, and the timer does not wake for them.
#[tokio::test(start_paused = true)]
async fn a_burst_alone_and_a_full_burst_leave_no_quiet_repairs() {
    let (server, _client, on_server, _on_client) = pair(32, 32);
    let mut rng = Rng::new(44);
    server.source(&mut rng, 0, 500);
    pass(flows::BURST_TIME).await;
    let alone: Vec<(u32, u8, u8)> = (0..4).map(|index| (0, 1, index)).collect();
    assert_eq!(opened(&on_server, &server.wire.take()).1, alone);
    let before = wakes(&on_server);
    pass(Duration::from_secs(1)).await;
    assert!(server.wire.take().is_empty());
    assert_eq!(wakes(&on_server), before, "alone");

    for id in 1..65 {
        server.source(&mut rng, id, 500);
    }
    let repairs = opened(&on_server, &server.wire.take()).1;
    assert_eq!(
        repairs.iter().filter(|&&(_, size, _)| size == 64).count(),
        32
    );
    pass(flows::BURST_TIME).await;
    let before = wakes(&on_server);
    pass(Duration::from_secs(1)).await;
    assert!(server.wire.take().is_empty());
    assert_eq!(wakes(&on_server), before, "full");
    assert_eq!(on_server.tally().counts().repairs_extra, 3);
}

/// A burst that opens while the timer waits for the quiet repairs, 10 ms after the close of three,
/// still closes `BURST_TIME` after its first source and not at the quiet deadline 15 ms later.
#[tokio::test(start_paused = true)]
async fn a_burst_that_opens_during_the_quiet_wait_closes_on_time() {
    let (server, _client, on_server, _on_client) = pair(32, 32);
    let mut rng = Rng::new(45);
    short_burst_after_a_full_one(&server, &on_server, &mut rng).await;
    pass(Duration::from_millis(10)).await;
    server.source(&mut rng, 35, 500);
    settle().await;
    pass(Duration::from_millis(4)).await;
    assert!(
        opened(&on_server, &server.wire.take()).1.is_empty(),
        "not at 4 ms"
    );
    pass(Duration::from_millis(1)).await;
    assert_eq!(opened(&on_server, &server.wire.take()).1, [(0, 36, 0)]);
}

/// A flow dropped while its quiet repairs are pending sends nothing more: its timer ends with it.
#[tokio::test(start_paused = true)]
async fn a_flow_dropped_with_quiet_repairs_pending_sends_nothing_more() {
    let (server, _client, on_server, _on_client) = pair(32, 32);
    let mut rng = Rng::new(46);
    short_burst_after_a_full_one(&server, &on_server, &mut rng).await;
    drop(on_server);
    pass(Duration::from_secs(1)).await;
    assert!(server.wire.take().is_empty());
}

/// The close fixes how many quiet repairs follow it: with R set to 0 or to 8 before they are due,
/// the two it left still go.
#[tokio::test(start_paused = true)]
async fn the_quiet_repairs_keep_the_count_their_close_left() {
    for repairs in [0, 8] {
        let (server, _client, on_server, _on_client) = pair(32, 32);
        let mut rng = Rng::new(47);
        short_burst_after_a_full_one(&server, &on_server, &mut rng).await;
        on_server.set_repairs(repairs);
        pass(Duration::from_millis(25)).await;
        assert_eq!(
            opened(&on_server, &server.wire.take()).1,
            [(0, 35, 3), (0, 35, 4)],
            "R = {repairs}"
        );
    }
}

/// Quiet repairs the socket refuses are counted as refused, and neither as sent nor as extra.
#[tokio::test(start_paused = true)]
async fn refused_quiet_repairs_are_counted_as_refused_alone() {
    let (server, _client, on_server, _on_client) = pair(32, 32);
    let mut rng = Rng::new(48);
    short_burst_after_a_full_one(&server, &on_server, &mut rng).await;
    server.wire.refuse.store(true, Ordering::Relaxed);
    pass(Duration::from_millis(25)).await;
    let counts = on_server.tally().counts();
    let repairs = (
        counts.repairs_sent,
        counts.repairs_extra,
        counts.repairs_refused,
    );
    assert_eq!(repairs, (35, 0, 2));
}

/// On an end that puts no datagram longer than 1400 bytes on the wire, a source of 1386 bytes is
/// framed to exactly 1400. One of 1387, alone or as a segment of a transmit, goes out as it came
/// and takes no sequence number.
#[tokio::test]
async fn a_datagram_the_trailer_would_bring_over_the_largest_goes_out_unframed() {
    let server = End::with(SERVER, 4, Flows::new(keys(), 1400));
    let flow = server.flows.assign().expect("a free number");
    flow.set_peer(CLIENT);
    let mut rng = Rng::new(35);
    server.source(&mut rng, 0, 1386);
    let sent = server.wire.take();
    assert_eq!(sent[0].contents.len(), 1400);
    assert_eq!(opened(&flow, &sent).0, [0]);
    for count in [1, 2] {
        let over: Vec<Vec<u8>> = (0..count)
            .map(|id| datagram(&mut rng, id + 1, 1387))
            .collect();
        server.send(CLIENT, &over).expect("the send");
        assert_eq!(server.wire.take()[0].contents, over.concat(), "{count}");
    }
    assert_eq!(flow.tally().counts().sources_sent, 1);
    server.source(&mut rng, 9, 1386);
    assert_eq!(opened(&flow, &server.wire.take()).0, [1]);
}

// ---------------------------------------------------------------------------
// The receiver
// ---------------------------------------------------------------------------

/// The server's sources and repairs of a flow, each as it went on the wire, for 32 datagrams of 300
/// bytes from `seed` sent one at a time with R = 32: what was sent, then the wire.
fn one_burst(server: &End, seed: u64) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut rng = Rng::new(seed);
    let sent: Vec<Vec<u8>> = (0..32).map(|id| datagram(&mut rng, id, 300)).collect();
    for datagram in &sent {
        server.one(CLIENT, datagram);
    }
    let wire = server.wire.take().into_iter().map(|t| t.contents).collect();
    (sent, wire)
}

/// A framed datagram whose flow number the receiving end does not hold is not framed for it: it
/// goes up with its trailer, a repair as well.
#[tokio::test]
async fn a_datagram_of_a_flow_this_end_does_not_hold_goes_up_unchanged() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    let other = End::new(CLIENT, 1);
    let _flow = other
        .flows
        .join(on_server.number() + 1, on_server.salt())
        .expect("a number");
    let (_, wire) = one_burst(&server, 13);
    assert_eq!(wire.len(), 64);
    for datagram in &wire {
        other.wire.arrive(SERVER, datagram.clone(), 1500);
    }
    let received: Vec<Vec<u8>> = other.receive(4).into_iter().map(|(_, d)| d).collect();
    assert_eq!(received, wire);
}

/// Flow 0 of two tables under one key, as after a restart of the server, and both directions of
/// one flow: equal repairs never have equal bodies on the wire, since each flow and direction masks
/// under a key of its own. Under one key their IVs would be equal, and so would the bodies.
#[tokio::test]
async fn no_two_flows_or_directions_share_a_body_keystream() {
    let (server, client, on_server, on_client) = pair(1, 32);
    let (restarted, _, on_restarted, _) = pair(1, 32);
    assert_eq!(on_server.number(), on_restarted.number(), "one number");
    let bodies = |end: &End, to: SocketAddr, flow: &Flow| -> Vec<Vec<u8>> {
        let mut rng = Rng::new(28);
        for id in 0..32 {
            end.one(to, &datagram(&mut rng, id, 300));
        }
        let keys = keys();
        end.wire
            .take()
            .into_iter()
            .filter_map(|sent| {
                let datagram = sent.contents;
                let fields = open(&keys, flow.shared().sender().sending(), &datagram)?;
                let body = &datagram[..datagram.len() - TRAILER_LEN];
                matches!(fields.kind, Kind::Repair { .. }).then(|| body.to_vec())
            })
            .collect()
    };
    let first = bodies(&server, CLIENT, &on_server);
    let again = bodies(&restarted, CLIENT, &on_restarted);
    let back = bodies(&client, SERVER, &on_client);
    assert_eq!((first.len(), again.len(), back.len()), (32, 32, 32));
    for (index, body) in first.iter().enumerate() {
        assert_ne!(*body, again[index], "repair {index} of two flows");
        assert_ne!(*body, back[index], "repair {index} of two directions");
    }
}

/// A source framed for the flow's number under another salt, as an earlier flow under the number
/// or a holder of the obfuscation key alone would frame it, goes up unchanged and reaches neither
/// the decoder nor the fates: it is far ahead, and the burst it precedes is still recovered whole,
/// with nothing settled lost.
#[tokio::test]
async fn a_source_under_another_salt_touches_neither_decoder_nor_fates() {
    let (server, client, on_server, on_client) = pair(1, 32);
    let forged = framed(
        &keys(),
        &Direction::new(&keys(), on_server.salt() ^ 1, Origin::Server),
        &Rng::new(29).bytes(300),
        Fields {
            flow: on_server.number(),
            seq: (1 << 24) - 1,
            kind: Kind::Source,
        },
    );
    let (sent, wire) = one_burst(&server, 30);
    client.wire.arrive(SERVER, forged.clone(), 1500);
    for (n, datagram) in wire.into_iter().enumerate() {
        if n != 5 {
            client.wire.arrive(SERVER, datagram, 1500);
        }
    }
    let mut received: Vec<Vec<u8>> = client.receive(4).into_iter().map(|(_, d)| d).collect();
    assert_eq!(received.remove(0), forged, "up unchanged");
    received.sort();
    let mut expected = sent;
    expected.sort();
    assert_eq!(received, expected, "the lost source recovered");
    let counts = on_client.tally().counts();
    assert_eq!((counts.recovered, counts.sources_lost), (1, 0));
}

/// A datagram the server sent, which arrives back at the server, goes up unchanged: its check is
/// under the keys of what the server sends, and the server verifies under the client's.
#[tokio::test]
async fn a_datagram_of_this_ends_own_direction_goes_up_unchanged() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    let (_, wire) = one_burst(&server, 31);
    for datagram in &wire {
        server.wire.arrive(CLIENT, datagram.clone(), 1500);
    }
    let received: Vec<Vec<u8>> = server.receive(4).into_iter().map(|(_, d)| d).collect();
    assert_eq!(received, wire);
    let counts = on_server.tally().counts();
    assert_eq!((counts.repairs_received, counts.recovered), (0, 0));
}

/// A source 2^24 - 1 past the last, the farthest the fates read as ahead, under the flow's own
/// keys: only the flow's own peer can send it, and the receiver does what its code says. The source
/// goes up, every sequence number it passes but the last 64 is settled as lost, and the rule, which
/// then reads 2048 losses that no repair recovered, answers 0.
#[tokio::test]
async fn a_source_far_ahead_from_the_flows_own_peer_settles_what_it_passes_as_lost() {
    let (server, client, on_server, on_client) = pair(1, 0);
    let mut rng = Rng::new(32);
    let (near, far) = (datagram(&mut rng, 0, 100), datagram(&mut rng, 1, 100));
    server.one(CLIENT, &near);
    on_server.shared().sender().set_next((1 << 24) - 1);
    server.one(CLIENT, &far);
    for transmit in server.wire.take() {
        client.wire.arrive(SERVER, transmit.contents, 1500);
    }
    let received: Vec<Vec<u8>> = client.receive(4).into_iter().map(|(_, d)| d).collect();
    assert_eq!(received, [near, far]);
    let counts = on_client.tally().counts();
    assert_eq!(
        (counts.sources_arrived, counts.sources_lost),
        (1, (1 << 24) - 1 - 64)
    );
    assert_eq!(on_client.reading().repairs, Some(0));
}

/// A recovered datagram goes up from the address and to the local address of the datagram whose
/// arrival recovered it, not from the address the flow was given: after a migration the repairs
/// arrive from the new address first.
#[tokio::test]
async fn a_recovered_datagram_goes_up_from_the_address_that_completed_it() {
    let (server, client, _on_server, on_client) = pair(1, 32);
    let (sent, wire) = one_burst(&server, 33);
    let (sources, repairs) = wire.split_at(32);
    for (n, datagram) in sources.iter().enumerate() {
        if n != 5 {
            client.wire.arrive(SERVER, datagram.clone(), 1500);
        }
    }
    let local = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let meta = RecvMeta {
        addr: OTHER,
        len: repairs[0].len(),
        stride: repairs[0].len(),
        dst_ip: Some(local),
        ..RecvMeta::default()
    };
    client
        .wire
        .incoming
        .lock()
        .expect("the queue")
        .push_back((meta, repairs[0].clone()));
    let mut recovered = Vec::new();
    let mut storage = vec![0; 1 << 16];
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        let mut bufs = [IoSliceMut::new(&mut storage)];
        let mut metas = [RecvMeta::default()];
        let Poll::Ready(count) = client.layer.poll_recv(&mut cx, &mut bufs, &mut metas) else {
            break;
        };
        if count.expect("the receive") == 1 && bufs[0][..metas[0].len] == sent[5] {
            recovered.push(metas[0]);
        }
    }
    assert_eq!(recovered.len(), 1, "the lost source, once");
    let meta = recovered[0];
    assert_eq!((meta.addr, meta.dst_ip), (OTHER, Some(local)));
    assert_eq!(on_client.tally().counts().recovered, 1);
}

/// The 32 repairs that recover a burst whose sources were all lost arrive joined in one buffer.
/// Through one slot per call, each repair is an entry of no bytes until the last, whose slot takes
/// the first recovered datagram; the other 31 wait in the queue and go up one per call before the
/// socket is polled again, so the kernel is asked once.
#[tokio::test]
async fn recovered_datagrams_wait_for_free_slots() {
    let (server, client, on_server, on_client) = pair(32, 32);
    let mut rng = Rng::new(14);
    let sent: Vec<Vec<u8>> = (0..32).map(|id| datagram(&mut rng, id, 300)).collect();
    server.send(CLIENT, &sent).expect("the send");
    // Source transmit comes first; repair transmits follow, capped at 8 GSO segments each.
    let mut wire = server.wire.take();
    let repair_transmits = wire.split_off(1);
    assert_eq!(repair_transmits.len(), 4);
    assert_eq!(opened(&on_server, &repair_transmits).1.len(), 32);
    let mut joined = Vec::new();
    for batch in repair_transmits {
        joined.extend_from_slice(&batch.contents);
    }
    client.wire.arrive(SERVER, joined, 300 + TRAILER_LEN);

    let mut storage = vec![0; 1 << 16];
    let mut cx = Context::from_waker(Waker::noop());
    let mut received = Vec::new();
    for call in 0..63 {
        let mut bufs = [IoSliceMut::new(&mut storage)];
        let mut metas = [RecvMeta::default()];
        let Poll::Ready(Ok(1)) = client.layer.poll_recv(&mut cx, &mut bufs, &mut metas) else {
            panic!("call {call} gives one entry");
        };
        let len = if call < 31 { 0 } else { 300 };
        assert_eq!(
            (metas[0].addr, metas[0].len, metas[0].stride),
            (SERVER, len, len),
            "call {call}"
        );
        if len > 0 {
            received.push(bufs[0][..300].to_vec());
        }
    }
    assert_eq!(received, sent);
    assert_eq!(
        client.wire.polls.load(Ordering::Relaxed),
        1,
        "the queue went first"
    );
    assert_eq!(on_client.tally().counts().recovered, 32);
    assert_eq!(on_client.tally().counts().repairs_received, 32);
    assert!(client.receive(1).is_empty());
}

/// A client's endpoint takes datagrams no longer than the size it advertises, and its buffers hold
/// that size, since the layers under it hand up one datagram per buffer. The server's datagrams of
/// that size arrive longer by the trailer, alone or as many as the socket joins, and each comes up
/// whole, the one the path lost too.
#[tokio::test]
async fn full_size_datagrams_come_up_whole_in_buffers_of_the_advertised_size() {
    const ADVERTISED: usize = 1422;
    for joined in [1, GRO_SEGMENTS] {
        let wire = Wire::new(CLIENT, 32);
        wire.receive_segments.store(joined, Ordering::Relaxed);
        let (server, client, _on_server, on_client) =
            pair_over(End::new(SERVER, 32), End::over(wire, flows()), 32);
        let mut rng = Rng::new(16);
        let sent: Vec<Vec<u8>> = (0..32)
            .map(|id| datagram(&mut rng, id, ADVERTISED))
            .collect();
        server.send(CLIENT, &sent).expect("the send");
        let mut wire: Vec<Vec<u8>> = Vec::new();
        for transmit in server.wire.take() {
            wire.extend(transmit.datagrams().map(<[u8]>::to_vec));
        }
        assert_eq!(wire.len(), 64, "32 sources and 32 repairs");
        assert!(
            wire.iter()
                .all(|datagram| datagram.len() == ADVERTISED + TRAILER_LEN)
        );
        wire.remove(5);
        for batch in wire.chunks(joined) {
            client
                .wire
                .arrive(SERVER, batch.concat(), ADVERTISED + TRAILER_LEN);
        }
        let mut received: Vec<Vec<u8>> = client
            .receive_into(2, ADVERTISED)
            .into_iter()
            .map(|(addr, datagram)| {
                assert_eq!(addr, SERVER);
                datagram
            })
            .collect();
        received.sort();
        let mut expected = sent.clone();
        expected.sort();
        let whole = received
            .iter()
            .filter(|datagram| sent.contains(datagram))
            .count();
        assert!(
            received == expected,
            "{joined} joined: {} came up, {whole} of them as sent, of {} sent",
            received.len(),
            sent.len()
        );
        assert_eq!(on_client.tally().counts().recovered, 1);
    }
}

/// A datagram that is not a framed source of a registered flow and is longer than the caller's
/// buffer goes up cut to it, with a flow registered as with none, whether `unbatch` cut it first to
/// the layer's buffer or not: what a peer that asked for no extension meets does not depend on
/// another peer's flow. Only a framed source whose body does not fit is an entry of no bytes, and a
/// datagram that fits after them still comes up whole.
#[tokio::test]
async fn an_unframed_datagram_longer_than_the_buffer_is_cut_and_a_framed_source_dropped() {
    const QUINN: usize = 1472;
    let (server, client, _on_server, _on_client) = pair(1, 32);
    let mut rng = Rng::new(44);
    server.one(CLIENT, &datagram(&mut rng, 0, QUINN + 8));
    let framed = server.wire.take().remove(0).contents;
    assert_eq!(framed.len(), QUINN + 8 + TRAILER_LEN);
    let arriving = [
        (OTHER, rng.bytes(SLOT + 100)),
        (OTHER, rng.bytes(QUINN + 20)),
        (SERVER, framed),
        (OTHER, rng.bytes(QUINN)),
    ];
    let entries = |end: &End| {
        for (from, datagram) in &arriving {
            end.wire.arrive(*from, datagram.clone(), datagram.len());
        }
        let mut storage = vec![0; QUINN];
        let mut cx = Context::from_waker(Waker::noop());
        let mut entries = Vec::new();
        loop {
            let mut bufs = [IoSliceMut::new(&mut storage)];
            let mut metas = [RecvMeta::default()];
            match end.layer.poll_recv(&mut cx, &mut bufs, &mut metas) {
                Poll::Pending => return entries,
                Poll::Ready(count) => assert_eq!(count.expect("the receive"), 1),
            }
            let meta = metas[0];
            assert_eq!(meta.stride, meta.len, "one datagram");
            entries.push((meta.addr, bufs[0][..meta.len].to_vec()));
        }
    };
    // Where each came from and its length first, so that a failure names the entry.
    let shape = |entries: &[(SocketAddr, Vec<u8>)]| -> Vec<(SocketAddr, usize)> {
        entries
            .iter()
            .map(|(addr, bytes)| (*addr, bytes.len()))
            .collect()
    };
    let cut = |n: usize| (arriving[n].0, arriving[n].1[..QUINN].to_vec());
    let with_a_flow = [cut(0), cut(1), (SERVER, Vec::new()), arriving[3].clone()];
    let up = entries(&client);
    assert_eq!(shape(&up), shape(&with_a_flow), "with a flow");
    assert!(up == with_a_flow, "with a flow, the bytes");
    let with_no_flow = [cut(0), cut(1), cut(2), arriving[3].clone()];
    let up = entries(&End::new(CLIENT, 1));
    assert_eq!(shape(&up), shape(&with_no_flow), "with no flow");
    assert!(up == with_no_flow, "with no flow, the bytes");
}

/// `receive` judges the bytes `meta` names and no more: a length past the end of the buffer is
/// clamped to it, a datagram judged within that is framed or not by its own last bytes, and a
/// framed source in a buffer longer than it is read from its own trailer, not from the buffer's
/// end.
#[tokio::test]
async fn receive_judges_only_the_bytes_its_meta_names() {
    let (server, client, _on_server, _on_client) = pair(1, 32);
    let mut rng = Rng::new(45);
    let body = datagram(&mut rng, 0, 300);
    server.one(CLIENT, &body);
    let framed = server.wire.take().remove(0).contents;
    let judge = |buf: &[u8], len: usize| {
        let mut meta = RecvMeta {
            addr: SERVER,
            len,
            stride: len,
            ..RecvMeta::default()
        };
        let mut queue = Queue::default();
        let framed = receive(&client.flows, &mut queue, &mut meta, buf, &mut None);
        assert!(!framed || meta.stride == meta.len);
        (framed, meta.len)
    };
    let plain = rng.bytes(200);
    assert_eq!(judge(&plain, 250), (false, 200), "clamped, not framed");
    assert_eq!(
        judge(&framed, framed.len() + 50),
        (true, 300),
        "clamped, then framed"
    );
    let mut longer = framed.clone();
    longer.extend(rng.bytes(SLOT - framed.len()));
    assert_eq!(
        judge(&longer, framed.len()),
        (true, 300),
        "the trailer at the end of what the meta names"
    );
}

/// When every caller buffer fits the end's largest wire datagram (`largest <= 1472` with quinn's
/// 1472-byte server buffers), `Protected::poll_recv` reads straight into the caller's buffers
/// without allocating `Receiving.buffers`, decodes framed sources, repairs and queued recoveries
/// in place, and hands an unframed oversized datagram up truncated to the caller's buffer.
#[tokio::test]
async fn in_place_receive_allocates_no_scratch_buffers_when_caller_buffers_fit() {
    const CALLER: usize = 1472;
    for largest in [1436, 1472] {
        for joined in [1, GRO_SEGMENTS] {
            let server_wire = Wire::new(SERVER, 32);
            server_wire
                .receive_segments
                .store(joined, Ordering::Relaxed);
            let server_flows = Flows::new(keys(), largest);
            let client_flows = Flows::new(keys(), largest);
            let (server, client, _on_server, on_client) = pair_over(
                End::over(server_wire, server_flows),
                End::with(CLIENT, 32, client_flows),
                32,
            );
            on_client.set_ceiling(1 << 24, 1 << 24);
            let mut rng = Rng::new(71);
            let body_len = largest - TRAILER_LEN;
            let sent: Vec<Vec<u8>> = (0..32).map(|id| datagram(&mut rng, id, body_len)).collect();
            client.send(SERVER, &sent).expect("the send");
            let mut wire: Vec<Vec<u8>> = Vec::new();
            for transmit in client.wire.take() {
                wire.extend(transmit.datagrams().map(<[u8]>::to_vec));
            }
            assert_eq!(wire.len(), 64, "32 sources and 32 repairs");
            // Drop two sources so repairs recover them and queue recoveries past the batch.
            wire.remove(10);
            wire.remove(3);
            for batch in wire.chunks(joined) {
                server.wire.arrive(CLIENT, batch.concat(), largest);
            }
            let oversized = rng.bytes(1600);
            server
                .wire
                .arrive(OTHER, oversized.clone(), oversized.len());

            let received = server.receive_into(4, CALLER);
            assert_eq!(
                server.layer.receive_buffer_capacity(),
                0,
                "largest={largest} joined={joined}: in-place path must not allocate scratch buffers"
            );

            let (mut from_client, mut from_other) = (Vec::new(), Vec::new());
            for (addr, datagram) in received {
                if addr == CLIENT {
                    from_client.push(datagram);
                } else {
                    assert_eq!(addr, OTHER);
                    from_other.push(datagram);
                }
            }
            from_client.sort();
            let mut expected = sent.clone();
            expected.sort();
            assert_eq!(
                from_client, expected,
                "largest={largest} joined={joined}: every source arrives or is recovered"
            );
            assert_eq!(from_other, vec![oversized[..CALLER].to_vec()]);

            // Match the no-flow socket behavior on the same oversized datagram.
            let plain_wire = Wire::new(SERVER, 1);
            plain_wire.receive_segments.store(joined, Ordering::Relaxed);
            let plain = End::over(plain_wire, Flows::new(keys(), largest));
            plain.wire.arrive(OTHER, oversized.clone(), oversized.len());
            assert_eq!(
                plain.receive_into(4, CALLER),
                vec![(OTHER, oversized[..CALLER].to_vec())]
            );
        }
    }
}

/// On `bauta`'s shape (`largest = 1436` and 1422-byte caller buffers sized without the trailer), a
/// 1436-byte framed source (1422-byte body plus 14-byte trailer) still arrives whole as 1422 bytes
/// through `Receiving.buffers`.
#[tokio::test]
async fn scratch_receive_delivers_full_framed_source_when_caller_buffers_exclude_trailer() {
    const CALLER: usize = 1422;
    const WIRE_MAX: usize = CALLER + TRAILER_LEN;
    let server_flows = Flows::new(keys(), WIRE_MAX);
    let client_flows = Flows::new(keys(), WIRE_MAX);
    let (server, client, _on_server, _on_client) = pair_over(
        End::with(SERVER, 1, server_flows),
        End::with(CLIENT, 1, client_flows),
        0,
    );
    let mut rng = Rng::new(72);
    let body = datagram(&mut rng, 1, CALLER);
    server.one(CLIENT, &body);
    let framed = server.wire.take().remove(0).contents;
    assert_eq!(framed.len(), WIRE_MAX);
    client.wire.arrive(SERVER, framed, WIRE_MAX);

    let received = client.receive_into(2, CALLER);
    assert_eq!(received, vec![(SERVER, body)]);
    assert!(
        client.layer.receive_buffer_capacity() >= SLOT * BATCH_SIZE,
        "smaller caller buffers must use the scratch receive buffers"
    );
}

#[test]
fn the_queue_drops_the_oldest_recovered_datagram_at_its_bound() {
    let mut queue = Queue::default();
    let meta = RecvMeta::default();
    for n in 0..queue::RECOVERED + 10 {
        queue.recovered(meta, &u32::try_from(n).expect("fits").to_be_bytes());
    }
    assert_eq!(queue.recovered_len(), queue::RECOVERED);
    let mut storage = [[0; 8]; 2];
    let [a, b] = &mut storage;
    let mut bufs = [IoSliceMut::new(a), IoSliceMut::new(b)];
    let mut metas = [RecvMeta::default(); 2];
    assert_eq!(queue.deliver(&mut bufs, &mut metas, 0), 2);
    assert_eq!(
        &bufs[0][..metas[0].len],
        10u32.to_be_bytes(),
        "the oldest ten are gone"
    );
    assert_eq!(&bufs[1][..metas[1].len], 11u32.to_be_bytes());
}

/// The rule answers once the client has seen 512 fates of the server's sources, and a line that
/// loses nothing asks for no repair.
#[tokio::test]
async fn the_rule_answers_from_the_fates_of_the_peers_sources() {
    let (server, client, _on_server, on_client) = pair(1, 0);
    let mut rng = Rng::new(16);
    for id in 0..700 {
        server.source(&mut rng, id, 100);
        for transmit in server.wire.take() {
            client.wire.arrive(SERVER, transmit.contents, 1500);
        }
        client.receive(4);
        if id == 500 {
            assert_eq!(on_client.reading().repairs, None, "too few fates");
        }
    }
    assert_eq!(on_client.reading().repairs, Some(0));
    let counts = on_client.tally().counts();
    assert_eq!(counts.repairs_received, 0);
    assert_eq!(counts.sources_lost, 0);
    assert_eq!(
        counts.sources_arrived,
        700 - 64,
        "the last 64 are unsettled"
    );
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dropping_the_handle_ends_the_timer_and_frees_the_number() {
    let flows = flows();
    let flow = flows.assign().expect("a number");
    let number = flow.number();
    assert!(flows.join(number, 0).is_none(), "taken");
    flow.set_peer(CLIENT);
    let shared: Weak<flows::Shared> = Arc::downgrade(flow.shared());
    drop(flow);
    settle().await;
    assert!(shared.upgrade().is_none(), "the timer let go of the flow");
    assert!(!flows.any());
    assert!(flows.by_peer(CLIENT).is_none());
    assert!(flows.join(number, 0).is_some());
}

#[tokio::test]
async fn the_address_belongs_to_the_flow_that_set_it_last() {
    let flows = flows();
    let (old, new) = (flows.assign().expect("one"), flows.assign().expect("two"));
    assert_ne!(old.number(), new.number());
    old.set_peer(CLIENT);
    new.set_peer(CLIENT);
    let owner = flows.by_peer(CLIENT).expect("an owner");
    assert_eq!(owner.number(), new.number());
    drop(old);
    assert_eq!(flows.by_peer(CLIENT).expect("kept").number(), new.number());
    drop(owner);
    drop(new);
    assert!(flows.by_peer(CLIENT).is_none());
}

// ---------------------------------------------------------------------------
// An address between two connections
// ---------------------------------------------------------------------------

/// A version 1 Initial of 1200 bytes addressed to a first connection ID of [`keys`] made now, as
/// `bauta`'s first flight starts, ending in `last` so that two of them differ in their tails.
fn first_initial(last: u8) -> Vec<u8> {
    let id = keys().first_ids()();
    let len = u8::try_from(id.len()).expect("a short ID");
    let mut bytes = vec![0xc0, 0, 0, 0, 1, len];
    bytes.extend_from_slice(&id);
    bytes.resize(1200, 0x5a);
    bytes[1199] = last;
    bytes
}

/// What a server's stack over `server` (the mask with the layer, as `Server::bind` assembles it)
/// hands quinn for `datagram` sent to it through a client's stack over `client`.
fn across(client: &Flows, server: &Flows, datagram: &[u8]) -> Vec<u8> {
    use crate::quic::obfuscation::Obfuscated;
    let (to, from) = (Wire::new(CLIENT, 1), Wire::new(SERVER, 1));
    let sender = Obfuscated::client(unbatched(to.clone()), keys(), Some(client.clone()));
    let (receiver, _) = Obfuscated::server(unbatched(from.clone()), keys(), Some(server.clone()))
        .expect("the server's mask");
    sender
        .try_send(&Transmit {
            destination: SERVER,
            ecn: None,
            contents: datagram,
            segment_size: None,
            src_ip: None,
        })
        .expect("the send");
    for sent in to.take() {
        from.arrive(CLIENT, sent.contents, 1500);
    }
    let mut received = drain(1, 1500, |cx, bufs, metas| {
        receiver.poll_recv(cx, bufs, metas)
    });
    assert_eq!(received.len(), 1);
    received.remove(0).1
}

/// A datagram the client frames under a flow the server's table does not hold reaches the server's
/// QUIC as noise 14 bytes longer than it was sent: the server started since and holds no flow, or
/// gave the number to another flow under another salt. The mask then reads trailer bytes as its
/// tail. A server that holds the flow reads it, and every server reads it unframed.
#[tokio::test]
async fn a_datagram_framed_under_a_flow_the_server_does_not_hold_is_not_read() {
    let (client, held) = (flows(), flows());
    let on_server = held.assign().expect("a free number");
    let on_client = client
        .join(on_server.number(), on_server.salt())
        .expect("the number");
    on_client.set_peer(SERVER);
    let restarted = flows();
    let other = restarted.assign().expect("a free number");
    assert_eq!(other.number(), on_client.number(), "one salt apart");

    let initial = first_initial(1);
    assert_eq!(across(&client, &held, &initial), initial, "the flow held");
    for (server, last) in [(flows(), 2), (restarted, 3)] {
        let initial = first_initial(last);
        let up = across(&client, &server, &initial);
        assert_eq!(up.len(), initial.len() + TRAILER_LEN);
        assert_ne!(up[..initial.len()], initial[..]);
    }
    let unframed = flows();
    for (server, last) in [(flows(), 4), (held, 5)] {
        let initial = first_initial(last);
        assert_eq!(across(&unframed, &server, &initial), initial, "unframed");
    }
}

/// A forgotten address is sent to unframed, while its flow stays registered and still receives. The
/// forgotten flow's drop leaves the entry a later flow set.
#[tokio::test]
async fn a_forgotten_address_is_sent_to_unframed_and_its_flow_still_receives() {
    let (server, client, _on_server, on_client) = pair(1, 0);
    client.flows.forget_peer(SERVER);
    assert!(client.flows.by_peer(SERVER).is_none());
    assert!(client.flows.by_number(on_client.number()).is_some());
    let mut rng = Rng::new(42);
    let (up, down) = (datagram(&mut rng, 0, 300), datagram(&mut rng, 1, 300));
    client.one(SERVER, &up);
    let sent: Vec<Vec<u8>> = client.wire.take().into_iter().map(|t| t.contents).collect();
    assert_eq!(sent, [up], "unframed");

    server.one(CLIENT, &down);
    for sent in server.wire.take() {
        client.wire.arrive(SERVER, sent.contents, 1500);
    }
    assert_eq!(client.receive(1), [(SERVER, down)], "the trailer taken off");

    let later = client
        .flows
        .join(on_client.number() + 1, SALT)
        .expect("a free number");
    later.set_peer(SERVER);
    drop(on_client);
    let owner = client.flows.by_peer(SERVER).expect("kept");
    assert_eq!(owner.number(), later.number());
}

/// What `flow` starts with when `end` sends to `to`: the count it asks for first, and the repairs
/// its second full burst brings. That burst's window reaches back over the first, so it brings R
/// itself, where the first, alone in its window, brings need(32, R).
fn start(end: &End, flow: &Flow, to: SocketAddr, rng: &mut Rng) -> (u8, usize) {
    flow.set_peer(to);
    for id in 0..64 {
        end.one(to, &datagram(rng, id, 500));
    }
    let repairs = opened(flow, &end.wire.take()).1;
    let second = repairs.iter().filter(|&&(_, size, _)| size == 64).count();
    (flow.first_ask(), second)
}

/// A flow the client joins starts with what the table's last flow asked of the server and was
/// asked by it: the first count it asks for, and the repairs its first burst brings. The table's
/// first flow starts at 0 and 0.
#[tokio::test]
async fn a_joined_flow_starts_with_the_counts_of_the_tables_last_flow() {
    let client = End::new(CLIENT, 1);
    let mut rng = Rng::new(40);
    let first = client.flows.join(1, SALT).expect("a free number");
    assert_eq!(start(&client, &first, SERVER, &mut rng), (0, 0));
    first.asked(5, true);
    first.set_repairs(7);
    drop(first);
    let second = client.flows.join(2, SALT).expect("a free number");
    assert_eq!(start(&client, &second, SERVER, &mut rng), (5, 7));
}

/// The server's table remembers nothing: a flow it assigns after one that asked for repairs and was
/// asked for them starts at 0 and 0.
#[tokio::test]
async fn an_assigned_flow_starts_at_zero_whatever_the_last_one_did() {
    let server = End::new(SERVER, 1);
    let mut rng = Rng::new(41);
    let first = server.flows.assign().expect("a free number");
    first.asked(5, true);
    first.set_repairs(7);
    assert_eq!(start(&server, &first, CLIENT, &mut rng), (0, 7));
    drop(first);
    let second = server.flows.assign().expect("a free number");
    assert_eq!(start(&server, &second, CLIENT, &mut rng), (0, 0));
}

#[tokio::test]
async fn the_server_gives_every_number_before_it_reuses_one() {
    let flows = flows();
    let all: Vec<Flow> = (0..trailer::FLOWS)
        .map(|_| flows.assign().expect("a number"))
        .collect();
    assert_eq!(trailer::FLOWS, 2048);
    assert!(flows.assign().is_none(), "2048 at most");
    let numbers: HashSet<u16> = all.iter().map(Flow::number).collect();
    assert_eq!(numbers.len(), usize::from(trailer::FLOWS));
    assert!(flows.join(trailer::FLOWS, 0).is_none());
}

/// What judging a datagram that is not framed costs while one flow is registered: the fields read
/// under one AES block, and for the half of random datagrams whose fields unpack, the table's
/// lookup, then a second block only for the one in 2048 that names the registered flow; next to a
/// datagram whose fields name the registered flow, which always takes the second block. Release
/// mode: `cargo test --release --lib quic::fec::tests::receive_check_cost -- --ignored
/// --nocapture`.
#[tokio::test]
#[ignore = "a measurement, not a check"]
async fn receive_check_cost() {
    let flows = flows();
    let flow = flows.assign().expect("a free number");
    let judge = |datagram: &[u8]| {
        read(flows.keys(), datagram).and_then(|fields| {
            let flow = flows.by_number(fields.flow)?;
            verify(flow.receiving(), datagram, fields).then_some(fields)
        })
    };
    let random: Vec<Vec<u8>> = {
        let mut rng = Rng::new(15);
        (0..1024).map(|_| rng.bytes(1200)).collect()
    };
    // Framed for the flow under the server's own keys, which the server verifies under the
    // client's, so every check is computed and fails.
    let named: Vec<Vec<u8>> = {
        let mut rng = Rng::new(34);
        (0..1024)
            .map(|seq| {
                let fields = Fields {
                    flow: flow.number(),
                    seq,
                    kind: Kind::Source,
                };
                framed(
                    flows.keys(),
                    flow.shared().sender().sending(),
                    &rng.bytes(1186),
                    fields,
                )
            })
            .collect()
    };
    let per_datagram = |datagrams: &[Vec<u8>]| {
        let rounds = 2000;
        let begin = std::time::Instant::now();
        for _ in 0..rounds {
            for datagram in datagrams {
                assert!(judge(std::hint::black_box(datagram)).is_none());
            }
        }
        begin.elapsed().as_secs_f64() * 1e9 / f64::from(rounds * 1024)
    };
    let (random, named) = (per_datagram(&random), per_datagram(&named));
    println!(
        "{random:.0} ns per random datagram that is not framed, {named:.0} ns per one whose \
         fields name the flow"
    );
}

/// While a close of the server's flow is inside the socket's send of its first repair, a source
/// of the same flow from the client goes through the server's receive path and is handed up, and
/// a second flow of the server sends: neither takes a lock the close holds.
#[tokio::test]
async fn neither_the_receive_path_nor_another_flow_waits_for_a_close() {
    let (server, client, _on_server, _on_client) = pair(1, 32);
    let other = server.flows.assign().expect("a second number");
    other.set_peer(OTHER);
    let mut rng = Rng::new(26);
    let from_client = datagram(&mut rng, 100, 300);
    client.one(SERVER, &from_client);
    let framed = client.wire.take().remove(0).contents;
    server.wire.arrive(CLIENT, framed.clone(), framed.len());
    let burst: Vec<Vec<u8>> = (0..32).map(|id| datagram(&mut rng, id, 500)).collect();
    for datagram in &burst[..31] {
        server.one(CLIENT, datagram);
    }
    let (entered, in_close) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    *server.wire.gate.lock().expect("the gate") = Some(Gate {
        pass: 1,
        entered,
        release: released,
    });
    let (handed, up) = std::sync::mpsc::channel();
    let (sent, out) = std::sync::mpsc::channel();
    let wait = Duration::from_secs(2);
    let received = std::thread::scope(|scope| {
        scope.spawn(|| server.send(CLIENT, &burst[31..]).expect("the send"));
        in_close
            .recv_timeout(wait)
            .expect("the close reaches its send");
        scope.spawn(|| {
            let _ = handed.send(server.receive(1));
        });
        let received = up.recv_timeout(wait);
        scope.spawn(|| {
            let _ = sent.send(server.send(OTHER, &burst[..1]).is_ok());
        });
        let other_sent = out.recv_timeout(wait);
        release.send(()).expect("the close waits");
        (received, other_sent)
    });
    let (received, other_sent) = received;
    let received = received.expect("handed up while the close sends");
    assert_eq!(received, [(CLIENT, from_client)]);
    assert_eq!(
        other_sent,
        Ok(true),
        "the other flow sent while the close sends"
    );
    let sent = server.wire.take();
    assert_eq!(
        sent.len(),
        32 + 1 + 32,
        "the burst, the other flow's source, the repairs"
    );
}

/// The same on the real stack: two flows whose sends go through one mask with the layer, as on
/// `bauta`. While the close of the first flow's burst is inside the socket's send of its first
/// repair, a masked send of the second flow completes, and so does a masked send to an address
/// with no flow: the close holds only its own flow's sender lock, and nothing of the mask's.
#[tokio::test]
async fn a_close_holds_up_no_other_send_through_the_mask() {
    const ELSEWHERE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 7)), 9);
    let wire = Wire::new(CLIENT, 1);
    let flows = flows();
    let socket = crate::quic::obfuscation::Obfuscated::client(
        unbatched(wire.clone()),
        keys(),
        Some(flows.clone()),
    );
    let closing = flows.join(1, SALT).expect("a free number");
    closing.set_peer(SERVER);
    closing.set_repairs(32);
    let other = flows.join(2, SALT + 1).expect("a free number");
    other.set_peer(OTHER);
    other.set_repairs(32);
    let send = |to: SocketAddr, datagram: &[u8]| {
        socket.try_send(&Transmit {
            destination: to,
            ecn: None,
            contents: datagram,
            segment_size: None,
            src_ip: None,
        })
    };
    let mut rng = Rng::new(36);
    let burst: Vec<Vec<u8>> = (0..32).map(|id| datagram(&mut rng, id, 500)).collect();
    for datagram in &burst[..31] {
        send(SERVER, datagram).expect("the send");
    }
    let (entered, in_close) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    *wire.gate.lock().expect("the gate") = Some(Gate {
        pass: 1,
        entered,
        release: released,
    });
    let wait = Duration::from_secs(2);
    let (send, burst) = (&send, &burst);
    let (to_the_other_flow, to_no_flow) = std::thread::scope(|scope| {
        scope.spawn(|| send(SERVER, &burst[31]).expect("the send"));
        in_close
            .recv_timeout(wait)
            .expect("the close reaches its send");
        let (done, sent) = std::sync::mpsc::channel();
        for to in [OTHER, ELSEWHERE] {
            let done = done.clone();
            scope.spawn(move || {
                let _ = done.send((to, send(to, &burst[0]).is_ok()));
            });
        }
        let mut finished = [sent.recv_timeout(wait), sent.recv_timeout(wait)];
        release.send(()).expect("the close waits");
        finished.sort_by_key(|done| done.as_ref().map(|(to, _)| *to == ELSEWHERE).ok());
        let [first, second] = finished;
        (first, second)
    });
    assert_eq!(
        to_the_other_flow,
        Ok((OTHER, true)),
        "the other flow's send"
    );
    assert_eq!(to_no_flow, Ok((ELSEWHERE, true)), "the send to no flow");
    assert_eq!(
        other.tally().counts().sources_sent,
        1,
        "framed for its flow"
    );
    assert_eq!(
        wire.take().len(),
        32 + 2 + 32,
        "the burst, the two sends, the repairs"
    );
}

/// How long the send that fills a burst takes, which closes it: R = 32 over a full window of
/// sources of 1400 bytes, each sent alone, under a ceiling no burst reaches. The repairs go to a
/// socket double that copies them. Release mode: `cargo test --release --lib
/// quic::fec::tests::close_cost -- --ignored --nocapture`.
#[tokio::test(start_paused = true)]
#[ignore = "a measurement, not a check"]
async fn close_cost() {
    let (server, _client, on_server, _on_client) = pair(1, 32);
    on_server.set_ceiling(1 << 31, 1 << 31);
    on_server.set_age(Duration::from_secs(1));
    let datagrams: Vec<Vec<u8>> = {
        let mut rng = Rng::new(25);
        (0..64).map(|id| datagram(&mut rng, id, 1400)).collect()
    };
    let mut times = Vec::new();
    for burst in 0..302 {
        for datagram in &datagrams[..31] {
            server.one(CLIENT, datagram);
        }
        let begin = std::time::Instant::now();
        server.send(CLIENT, &datagrams[31..32]).expect("the send");
        let took = begin.elapsed();
        let repairs = server.wire.take().len() - 32;
        assert_eq!(repairs, 32, "one transmit per repair");
        if burst >= 2 {
            times.push(took);
        }
        // The bucket refills, and the burst stays within the age of the next.
        tokio::time::advance(Duration::from_millis(10)).await;
    }
    times.sort_unstable();
    let micros = |d: Duration| d.as_secs_f64() * 1e6;
    println!(
        "close of a full burst: median {:.0} us, largest {:.0} us, of {}",
        micros(times[times.len() / 2]),
        micros(times[times.len() - 1]),
        times.len()
    );
}

/// A socket that receives one of `datagrams` from [`OTHER`] in every buffer of every call, each in
/// turn, for the cost of the receive path.
#[derive(Debug)]
struct Repeating {
    datagrams: Vec<Vec<u8>>,
    next: AtomicUsize,
}

impl AsyncUdpSocket for Repeating {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unimplemented!("the test polls by hand")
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
        for (buf, meta) in bufs.iter_mut().zip(metas.iter_mut()) {
            let next = self.next.fetch_add(1, Ordering::Relaxed);
            let datagram = &self.datagrams[next % self.datagrams.len()];
            let len = datagram.len();
            buf[..len].copy_from_slice(datagram);
            *meta = RecvMeta {
                addr: OTHER,
                len,
                stride: len,
                ..RecvMeta::default()
            };
        }
        Poll::Ready(Ok(bufs.len()))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SERVER)
    }
}

/// What a random datagram that is not framed costs a server with one flow, which reads it into its
/// own buffer, judges it and copies it up, next to one with no flow, which passes it up as it is;
/// and of that, the copy up and the clock read alone. Release mode: `cargo test --release --lib
/// quic::fec::tests::receive_copy_cost -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "a measurement, not a check"]
async fn receive_copy_cost() {
    let flows = flows();
    let mut rng = Rng::new(17);
    let layer = Protected::new(
        Arc::new(Repeating {
            datagrams: (0..1024).map(|_| rng.bytes(1200)).collect(),
            next: AtomicUsize::new(0),
        }),
        flows.clone(),
    );
    let mut storage = vec![0; 1472 * BATCH_SIZE];
    let mut cx = Context::from_waker(Waker::noop());
    let mut per_datagram = || {
        let rounds = 2_000_000 / BATCH_SIZE;
        let begin = std::time::Instant::now();
        for _ in 0..rounds {
            let mut chunks = storage.chunks_mut(1472);
            let mut bufs: [IoSliceMut<'_>; BATCH_SIZE] =
                std::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap_or_default()));
            let mut metas = [RecvMeta::default(); BATCH_SIZE];
            let Poll::Ready(Ok(_)) = layer.poll_recv(&mut cx, &mut bufs, &mut metas) else {
                panic!("a datagram in every call");
            };
            std::hint::black_box(&metas);
        }
        begin.elapsed().as_secs_f64() * 1e9
            / f64::from(u32::try_from(rounds * BATCH_SIZE).expect("fits"))
    };
    let alone = per_datagram();
    let _flow = flows.assign().expect("a free number");
    let with_a_flow = per_datagram();
    let rounds = 2_000_000;
    let each = |begin: std::time::Instant| begin.elapsed().as_secs_f64() * 1e9 / f64::from(rounds);
    let (own, mut buf) = (Rng::new(18).bytes(1200), vec![0; 1472]);
    let begin = std::time::Instant::now();
    for _ in 0..rounds {
        let mut meta = RecvMeta {
            len: 1200,
            stride: 1200,
            ..RecvMeta::default()
        };
        hand_up(&mut meta, std::hint::black_box(&own), &mut buf, false);
        std::hint::black_box((&meta, &buf));
    }
    let copy = each(begin);
    let begin = std::time::Instant::now();
    for _ in 0..rounds {
        std::hint::black_box(now());
    }
    let clock = each(begin);
    println!(
        "{alone:.0} ns per datagram with no flow, {with_a_flow:.0} ns with one, {:.0} ns more; \
         the copy up {copy:.0} ns, the clock {clock:.0} ns",
        with_a_flow - alone
    );
}

/// Pausing outgoing and incoming framing updates `Flows::any_sending` and `Flows::any_receiving`,
/// clears open bursts and quiet repairs without panicking on resume, prevents post-wakeup windows
/// from reaching back across dormancy, bypasses trailer inspection and scratch allocation on
/// receive, and drops dormant flows cleanly without underflowing active counters.
#[tokio::test(start_paused = true)]
async fn dormant_framing_bypasses_send_and_receive_paths_and_resumes_cleanly() {
    const CALLER: usize = 1422;
    let server_flows = Flows::new(keys(), CALLER + TRAILER_LEN);
    let client_flows = Flows::new(keys(), CALLER + TRAILER_LEN);
    assert!(!server_flows.any_sending() && !server_flows.any_receiving());

    let (server, client, on_server, on_client) = pair_over(
        End::with(SERVER, 32, server_flows.clone()),
        End::with(CLIENT, 32, client_flows.clone()),
        32,
    );
    assert!(server_flows.any_sending() && server_flows.any_receiving());
    assert!(client_flows.any_sending() && client_flows.any_receiving());

    // Open a burst of 3 sources on the server, then pause before it closes: no repairs fire on
    // BURST_TIME and outgoing datagrams go out unframed.
    let mut rng = Rng::new(77);
    for id in 0..3 {
        server.source(&mut rng, id, 400);
    }
    assert!(on_server.shared().sender().has_pending());
    let _ = server.wire.take();
    on_server.set_sending_framed(false);
    assert!(!server_flows.any_sending());
    assert!(!on_server.shared().sender().has_pending());
    pass(flows::BURST_TIME * 2).await;
    assert!(server.wire.take().is_empty(), "open burst was cleared");

    let unframed = datagram(&mut rng, 10, 400);
    server.one(CLIENT, &unframed);
    let sent = server.wire.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].contents, unframed, "sent without 14-byte trailer");

    // Disable incoming framing on the client: poll_recv skips trailer inspection and does not
    // allocate scratch buffers even though CALLER < receive_slot.
    on_client.set_receiving_framed(false);
    assert!(!client_flows.any_receiving());
    client.wire.arrive(SERVER, unframed.clone(), unframed.len());
    assert_eq!(
        client.receive_into(2, CALLER),
        vec![(SERVER, unframed.clone())]
    );
    assert_eq!(
        client.layer.receive_buffer_capacity(),
        0,
        "dormant receiver must bypass scratch buffer allocation"
    );

    // Resume receiving on client and sending on server: the first post-wakeup burst opens without
    // panicking and covers only its own sources (never reaching back over pre-dormancy sources).
    on_client.resume_receiving();
    assert!(client_flows.any_receiving());
    on_server.set_sending_framed(true);
    assert!(server_flows.any_sending());

    let post_a = datagram(&mut rng, 20, 400);
    let post_b = datagram(&mut rng, 21, 400);
    server.one(CLIENT, &post_a);
    server.one(CLIENT, &post_b);
    pass(flows::BURST_TIME).await;
    let post_wire = server.wire.take();
    let (seqs, repairs) = opened(&on_server, &post_wire);
    assert_eq!(seqs.len(), 2);
    assert_eq!(
        seqs[0], 4,
        "resuming skips one sequence number to break encoder run"
    );
    assert!(!repairs.is_empty());
    assert!(
        repairs
            .iter()
            .all(|&(first, size, _)| first == seqs[0] && size == 2),
        "post-wakeup repairs must not reach back into pre-dormancy sources: {repairs:?}"
    );

    // Drop `post_a` and verify the client recovers it from the post-wakeup repairs alone.
    for datagram in post_wire.iter().flat_map(Sent::datagrams).skip(1) {
        client
            .wire
            .arrive(SERVER, datagram.to_vec(), datagram.len());
    }
    let mut received: Vec<Vec<u8>> = client
        .receive_into(4, CALLER)
        .into_iter()
        .map(|(_, d)| d)
        .collect();
    received.sort();
    let mut expected = vec![post_a, post_b];
    expected.sort();
    assert_eq!(received, expected);

    // Dropping a flow that is dormant in both directions leaves active counters at zero without
    // underflow.
    on_server.set_sending_framed(false);
    on_server.set_receiving_framed(false);
    drop(on_server);
    drop(on_client);
    assert!(!server_flows.any());
    assert!(!server_flows.any_sending());
    assert!(!server_flows.any_receiving());
    assert!(!client_flows.any());
    assert!(!client_flows.any_sending());
    assert!(!client_flows.any_receiving());
}

fn test_watch() -> Arc<crate::congestion::Watch> {
    use crate::quicapi::congestion::ControllerFactory;
    let controller = Arc::new(crate::congestion::BbrConfig)
        .build(std::time::Instant::now(), 1200)
        .into_any()
        .downcast::<crate::congestion::Guarded>()
        .expect("BbrConfig builds Guarded");
    controller.watch()
}

/// Ceiling cutoffs notify `Watch::unprotected_epoch` once per protected-to-unprotected transition
/// (whether crossed by source bytes in `Sender::sent` or by extra repair bytes in
/// `Sender::transmit`), stay silent when `repairs == 0` or `depth == 0`, and fire again only after
/// the bucket refills above `depth / 2` and protects a new burst.
#[tokio::test(start_paused = true)]
async fn ceiling_cutoff_notifies_watch_only_after_real_protection() {
    // 1. Source bytes crossing the ceiling fire once, and re-arm after refilling past depth / 2.
    let (server, _client, on_server, _on_client) = pair(1, 32);
    let watch = test_watch();
    on_server.set_watch(Some(watch.clone()));
    on_server.set_ceiling(2500, 1000);
    let mut rng = Rng::new(81);
    server.source(&mut rng, 0, 1000);
    server.source(&mut rng, 1, 1000);
    assert_eq!(watch.unprotected_epoch(), 0, "still under ceiling");
    // Third 1000-byte source drains past 2500 bytes and puts the flow over.
    server.source(&mut rng, 2, 1000);
    assert_eq!(watch.unprotected_epoch(), 1, "notified once on cutoff");
    // Further sources while already over must not advance the epoch again.
    server.source(&mut rng, 3, 1000);
    server.source(&mut rng, 4, 1000);
    assert_eq!(watch.unprotected_epoch(), 1);
    // Let the open burst and its quiet repairs finish, then refill past depth / 2 (1250 bytes),
    // open a new protected burst, and cross the ceiling again.
    pass(flows::BURST_TIME).await;
    pass(flows::FIRST_AGE).await;
    pass(Duration::from_millis(1400)).await;
    server.source(&mut rng, 5, 1000);
    assert_eq!(watch.unprotected_epoch(), 1, "new protected burst opened");
    server.source(&mut rng, 6, 1000);
    assert_eq!(
        watch.unprotected_epoch(),
        2,
        "fires again after refilling and protecting a new burst"
    );

    // 2. Extra repair bytes in Sender::transmit crossing the ceiling also fire once.
    let (server, _client, on_server, _on_client) = pair(1, 32);
    let watch = test_watch();
    on_server.set_watch(Some(watch.clone()));
    on_server.set_ceiling(3000, 1000);
    server.source(&mut rng, 10, 1000);
    assert_eq!(watch.unprotected_epoch(), 0);
    pass(flows::BURST_TIME).await;
    assert_eq!(
        watch.unprotected_epoch(),
        1,
        "extra repair bytes crossing ceiling notify watch"
    );
    server.source(&mut rng, 11, 1000);
    assert_eq!(
        watch.unprotected_epoch(),
        1,
        "subsequent over-ceiling source does not double-notify"
    );

    // 3. repairs == 0 never fires even when crossing the ceiling.
    let (server, _client, on_server, _on_client) = pair(1, 0);
    let watch = test_watch();
    on_server.set_watch(Some(watch.clone()));
    on_server.set_ceiling(1500, 1000);
    for id in 20..25 {
        server.source(&mut rng, id, 1000);
    }
    assert_eq!(watch.unprotected_epoch(), 0);

    // 4. depth == 0 never fires even when repairs > 0.
    let (server, _client, on_server, _on_client) = pair(1, 32);
    let watch = test_watch();
    on_server.set_watch(Some(watch.clone()));
    on_server.set_ceiling(0, 1000);
    for id in 30..35 {
        server.source(&mut rng, id, 1000);
    }
    assert_eq!(watch.unprotected_epoch(), 0);
}

/// Holding a [`Tally`] after its [`Flow`] drops must not pin `Shared` (and its ~800 KiB sender and
/// receiver buffers), while still returning the exact final counts captured at drop (D150, D166).
#[tokio::test(start_paused = true)]
async fn tally_releases_shared_buffers_on_flow_drop_while_preserving_counts() {
    let (server, client, on_server, _on_client) = pair(1, 32);
    let shared: Weak<flows::Shared> = Arc::downgrade(on_server.shared());
    let tally = on_server.tally();

    let mut rng = Rng::new(71);
    // Drive a full burst of 32 sources from server so both sources_sent and repairs_sent are > 0.
    for id in 0..32 {
        server.source(&mut rng, id, 200);
    }
    // Drive a framed burst from client to server so receiver counts move too.
    for id in 100..132 {
        client.one(SERVER, &datagram(&mut rng, id, 200));
    }
    let mut link = Link {
        fates: vec![true],
        n: 0,
        rng: Rng::new(72),
        reorder: false,
        gro: false,
    };
    link.carry(&client, &server);
    let _ = server.receive(16);
    on_server.asked(8, true);

    let before = tally.counts();
    assert_eq!(before.sources_sent, 32);
    assert!(before.repairs_sent > 0);
    assert!(before.repairs_received > 0);
    assert_eq!(before.asked, 8);

    drop(on_server);
    settle().await;
    assert!(
        shared.upgrade().is_none(),
        "Tally must not keep Arc<Shared> alive after Flow drops"
    );
    assert_eq!(
        tally.counts(),
        before,
        "Tally::counts must return the exact pre-drop snapshot after Flow drops"
    );
}

/// A single `poll_recv` batch containing contiguous datagrams of one flow, an unframed datagram,
/// and contiguous datagrams of a second flow must strip trailers and deliver every datagram intact
/// on both the in-place and scratch-buffer paths.
#[tokio::test]
async fn receive_batch_handles_interleaved_flows_and_unframed_datagrams() {
    for buf_size in [1 << 16, 1000] {
        let server = End::new(SERVER, 1);
        let flow_a = server.flows.assign().expect("flow a");
        let flow_b = server.flows.assign().expect("flow b");
        let client_a = Direction::new(server.flows.keys(), flow_a.salt(), Origin::Client);
        let client_b = Direction::new(server.flows.keys(), flow_b.salt(), Origin::Client);

        let mut rng = Rng::new(83);
        let body_a0 = datagram(&mut rng, 1, 200);
        let body_a1 = datagram(&mut rng, 2, 200);
        let unframed = datagram(&mut rng, 3, 120);
        let body_b0 = datagram(&mut rng, 4, 210);
        let body_b1 = datagram(&mut rng, 5, 210);
        let body_a2 = datagram(&mut rng, 6, 200);

        let wire_items = [
            (
                CLIENT,
                framed(
                    server.flows.keys(),
                    &client_a,
                    &body_a0,
                    Fields {
                        flow: flow_a.number(),
                        seq: 0,
                        kind: Kind::Source,
                    },
                ),
            ),
            (
                CLIENT,
                framed(
                    server.flows.keys(),
                    &client_a,
                    &body_a1,
                    Fields {
                        flow: flow_a.number(),
                        seq: 1,
                        kind: Kind::Source,
                    },
                ),
            ),
            (OTHER, unframed.clone()),
            (
                OTHER,
                framed(
                    server.flows.keys(),
                    &client_b,
                    &body_b0,
                    Fields {
                        flow: flow_b.number(),
                        seq: 0,
                        kind: Kind::Source,
                    },
                ),
            ),
            (
                OTHER,
                framed(
                    server.flows.keys(),
                    &client_b,
                    &body_b1,
                    Fields {
                        flow: flow_b.number(),
                        seq: 1,
                        kind: Kind::Source,
                    },
                ),
            ),
            (
                CLIENT,
                framed(
                    server.flows.keys(),
                    &client_a,
                    &body_a2,
                    Fields {
                        flow: flow_a.number(),
                        seq: 2,
                        kind: Kind::Source,
                    },
                ),
            ),
        ];
        for (addr, bytes) in &wire_items {
            server.wire.arrive(*addr, bytes.clone(), bytes.len());
        }

        let got = server.receive_into(16, buf_size);
        assert_eq!(
            got,
            vec![
                (CLIENT, body_a0),
                (CLIENT, body_a1),
                (OTHER, unframed),
                (OTHER, body_b0),
                (OTHER, body_b1),
                (CLIENT, body_a2),
            ],
            "buf_size={buf_size}"
        );
    }
}

#[test]
fn segments_fit_matches_chunk_scan_and_mtu_boundaries() {
    let buf = [0u8; 200];
    for len in 0..=200 {
        let contents = &buf[..len];
        for largest in 0..=64 {
            assert!(!segments_fit(len, 0, largest));
            for segment in 1..=64 {
                let expected = !contents.is_empty()
                    && contents
                        .chunks(segment)
                        .all(|datagram| (NONCE_LEN..=largest).contains(&datagram.len()));
                assert_eq!(
                    segments_fit(len, segment, largest),
                    expected,
                    "len={len} segment={segment} largest={largest}"
                );
            }
        }
    }

    // Real MTU and DPLPMTUD probe boundaries: single datagrams and GSO batches.
    for largest in [1200, 1422, 1436, 1472, MAX_DATAGRAM] {
        assert!(!segments_fit(0, largest, largest));
        assert!(!segments_fit(NONCE_LEN - 1, largest, largest));
        assert!(segments_fit(NONCE_LEN, largest, largest));
        assert!(segments_fit(largest, largest, largest));
        assert!(!segments_fit(largest + 1, largest + 1, largest));
        assert!(segments_fit(largest * 3, largest, largest));
        assert!(segments_fit(largest * 2 + NONCE_LEN, largest, largest));
        assert!(!segments_fit(largest * 2 + NONCE_LEN - 1, largest, largest));
        assert!(!segments_fit(largest * 2, largest + 1, largest));
    }
}

#[test]
fn bounded_age_clamps_and_never_overflows_duration_max() {
    assert_eq!(bounded_age(Duration::ZERO), *AGES.start());
    assert_eq!(bounded_age(Duration::from_millis(13)), *AGES.start());
    assert_eq!(
        bounded_age(Duration::from_millis(100)),
        Duration::from_millis(75)
    );
    assert_eq!(bounded_age(Duration::from_millis(400)), *AGES.end());
    assert_eq!(bounded_age(Duration::MAX / 3), *AGES.end());
    assert_eq!(bounded_age(Duration::MAX / 2), *AGES.end());
    assert_eq!(bounded_age(Duration::MAX), *AGES.end());
}

/// `poll_recv` bypasses the `receiving` mutex when no flow is receiving and `queue` is empty,
/// while still draining recovered datagrams queued before the last receiving flow unregistered
/// (`has_queued`: `false -> true -> false`).
#[tokio::test(start_paused = true)]
async fn poll_recv_bypasses_receiving_mutex_when_idle_and_drains_queued_after_unregister() {
    let server = End::new(SERVER, 1);
    let client = End::new(CLIENT, 1);
    let mut rng = Rng::new(91);

    // Idle path: holding `receiving` on the current thread proves `poll_recv` does not lock it.
    assert!(!server.flows.any_receiving());
    assert!(!server.layer.has_queued.load(Ordering::Acquire));
    let plain_before = datagram(&mut rng, 1, 120);
    server
        .wire
        .arrive(OTHER, plain_before.clone(), plain_before.len());
    {
        let _held = server
            .layer
            .receiving
            .lock()
            .expect("receiving mutex uncontested");
        assert_unchanged(&server, &plain_before, 1);
    }

    // Active flow: lose two sources, deliver two repairs so one 1-slot `poll_recv` recovers both
    // sources, delivers the first, and leaves the second in `queue` (`has_queued == true`).
    let on_server = server.flows.assign().expect("server flow");
    let on_client = client
        .flows
        .join(on_server.number(), on_server.salt())
        .expect("client flow");
    on_server.set_peer(CLIENT);
    on_client.set_peer(SERVER);
    on_client.set_repairs(32);

    let first = datagram(&mut rng, 2, 180);
    let second = datagram(&mut rng, 3, 180);
    client.one(SERVER, &first);
    client.one(SERVER, &second);
    // Close the 2-source burst by advancing past `BURST_TIME`, producing repairs on `client.wire`.
    pass(Duration::from_millis(20)).await;

    let mut sent_datagrams: Vec<Vec<u8>> = client
        .wire
        .take()
        .into_iter()
        .flat_map(|s| s.datagrams().map(ToOwned::to_owned).collect::<Vec<_>>())
        .collect();
    // Drop the two sources and deliver the repairs one by one.
    assert!(sent_datagrams.len() >= 4, "2 sources + at least 2 repairs");
    let repairs = sent_datagrams.split_off(2);
    for repair in &repairs[..2] {
        server.wire.arrive(CLIENT, repair.clone(), repair.len());
    }

    let mut storage = vec![0u8; 1 << 16];
    let mut cx = Context::from_waker(Waker::noop());
    let mut recovered = Vec::new();
    // Poll 1: first repair alone recovers nothing (len 0 entry).
    // Poll 2: second repair recovers both sources; slot 0 takes the first, queue holds the second.
    for _ in 0..2 {
        let mut bufs = [IoSliceMut::new(&mut storage)];
        let mut metas = [RecvMeta::default()];
        let Poll::Ready(Ok(1)) = server.layer.poll_recv(&mut cx, &mut bufs, &mut metas) else {
            panic!("expected one entry from repair poll");
        };
        if metas[0].len > 0 {
            recovered.push(bufs[0][..metas[0].len].to_vec());
        }
    }
    assert_eq!(recovered.len(), 1);
    assert!(
        server.layer.has_queued.load(Ordering::Acquire),
        "second recovered datagram must keep has_queued true"
    );

    // Unregister the last receiving flow while one recovered datagram is still queued.
    drop(on_server);
    settle().await;
    assert!(!server.flows.any_receiving());
    assert!(server.layer.has_queued.load(Ordering::Acquire));

    // Next `poll_recv` must still enter `receiving`, drain the queued datagram, and clear the flag.
    let mut bufs = [IoSliceMut::new(&mut storage)];
    let mut metas = [RecvMeta::default()];
    let Poll::Ready(Ok(1)) = server.layer.poll_recv(&mut cx, &mut bufs, &mut metas) else {
        panic!("expected queued recovered datagram");
    };
    recovered.push(bufs[0][..metas[0].len].to_vec());
    assert!(!server.layer.has_queued.load(Ordering::Acquire));
    assert!(recovered.contains(&first) && recovered.contains(&second));

    // Once drained, `poll_recv` bypasses `receiving` again.
    let plain_after = datagram(&mut rng, 4, 140);
    server
        .wire
        .arrive(OTHER, plain_after.clone(), plain_after.len());
    let _held = server
        .layer
        .receiving
        .lock()
        .expect("receiving mutex uncontested");
    assert_unchanged(&server, &plain_after, 1);
}

/// Multi-segment GSO `try_send` pre-reserves exact framed capacity so all segments are framed in
/// one allocation without reallocation inside the flow sender lock.
#[tokio::test]
async fn multi_segment_gso_try_send_frames_all_segments_in_single_reservation() {
    let (server, _client, on_server, _on_client) = pair(4, 0);
    let mut rng = Rng::new(92);
    let segment = 200;
    let segments = 4;
    let datagrams: Vec<Vec<u8>> = (0..segments)
        .map(|i| datagram(&mut rng, i + 1, segment))
        .collect();
    let contents = datagrams.concat();
    let transmit = Transmit {
        destination: CLIENT,
        ecn: None,
        contents: &contents,
        segment_size: Some(segment),
        src_ip: None,
    };

    let mut buf = Vec::new();
    let result = server.layer.try_send(&transmit, |_| {}, &mut buf);
    assert!(matches!(result, Some(Ok(()))));

    let expected_len = contents.len() + segments * TRAILER_LEN;
    assert_eq!(buf.len(), expected_len);
    assert_eq!(
        buf.capacity(),
        expected_len,
        "fresh scratch buffer must allocate exact framed GSO capacity in one reservation"
    );

    let sent = server.wire.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].segment_size, Some(segment + TRAILER_LEN));
    let (seqs, repairs) = opened(&on_server, &sent);
    assert_eq!(seqs, vec![0, 1, 2, 3]);
    assert!(repairs.is_empty());
}

/// A dormant flow bypasses its sender mutex in `Protected::try_send` even while a sibling flow on
/// the same endpoint keeps `any_sending()` true, leaving the dormant flow unframed and its
/// sequence numbers untouched.
#[tokio::test]
async fn dormant_flow_try_send_bypasses_sender_lock_while_sibling_sends() {
    let (server, _client, active_flow, _on_client) = pair(0, 0);
    let dormant_flow = server.flows.assign().expect("assign dormant flow");
    dormant_flow.set_peer(OTHER);
    dormant_flow.set_sending_framed(false);

    assert!(active_flow.is_sending_framed());
    assert!(!dormant_flow.is_sending_framed());
    assert!(server.flows.any_sending());

    let mut rng = Rng::new(93);
    let payload = datagram(&mut rng, 1, 160);
    let transmit = Transmit {
        destination: OTHER,
        ecn: None,
        contents: &payload,
        segment_size: None,
        src_ip: None,
    };

    // Hold the dormant flow's sender mutex across `try_send`; any attempt to lock it would
    // deadlock on this thread, proving the lock-free bypass via `Shared::is_sending_framed`.
    let _held = dormant_flow.shared().sender();
    let mut buf = Vec::new();
    let result = server.layer.try_send(&transmit, |_| {}, &mut buf);
    drop(_held);

    assert!(result.is_none());
    assert!(buf.is_empty());
    assert!(server.wire.take().is_empty());
    assert_eq!(dormant_flow.tally().counts().sources_sent, 0);
}
