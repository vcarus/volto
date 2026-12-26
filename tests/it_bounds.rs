//! What one peer can make this process *hold*, weighed rather than reasoned about.
//!
//! Every other bound in this suite is asserted on the wire: a refusal arrives, a stream is reset, a
//! packet is dropped. The bounds here leave no such trace. They are bytes on the heap, and the only
//! way to state one is to weigh it, so this binary carries a `#[global_allocator]` that tallies
//! live bytes -- every allocation minus every free -- while a measurement is armed, in the same
//! spirit as `it_relay_memory`, which counts blocks rather than bytes.
//!
//! What the tally counts is *requested* bytes, not resident ones: a one-byte `Box<str>` is counted
//! as one byte where the system allocator really hands out a bucket several times that. Every
//! figure below is therefore a lower bound on what the host actually pays, which is the safe
//! direction for a ceiling to be wrong in.
//!
//! Each input here is one a *conformant* peer may send, so none of them can be answered by refusing
//! it: what bounds them is arithmetic, and this is where that arithmetic is pinned.
//! `docs/configuration.md` quotes figures from these measurements for an operator sizing a host. No
//! test compares those figures with this file, so a change to a measurement or a ceiling here has
//! to be carried to that page by hand.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: the budget
// arithmetic is over the constants this file asserts about.
#![allow(clippy::as_conversions)]

mod common;

#[path = "common/alloc.rs"]
mod alloc;

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use common::rawstream::{
    FRAME_HEADERS, H3_NO_ERROR, connect_headers_frame, grease_type, headers_frame, read_frame,
    status_of,
};
use common::{
    ALLOW_PRIVATE, ClientStream, H3Client, RFC_ORDER, TIMEOUT, TestServer, auth_section,
    basic_credentials, client_endpoint_with_transport, close_and_drain, connect_quic,
    connect_request, finish_connect, open_tcp_tunnel, open_udp_session, send_and_respond,
    spawn_echo_target, spawn_udp_echo_target, udp_round_trip,
};
use volto::h3api::{FieldValue, Request, Status};
use volto::quicapi;
use volto::varint::put_varint;

// ---------------------------------------------------------------------------
// The scales
// ---------------------------------------------------------------------------

/// A pass-through allocator that tallies live bytes while armed.
///
/// Armed rather than always counting, because the process this runs in starts a QUIC server, QUIC
/// clients and targets, and none of that setup is what a measurement is about. A free of memory
/// allocated *before* the arming makes the tally negative, which is why it is signed: every figure
/// below is a difference across an armed window, and an unmatched free only ever understates the
/// growth being measured.
struct Tallying;

static ARMED: AtomicBool = AtomicBool::new(false);
static LIVE: AtomicI64 = AtomicI64::new(0);

thread_local! {
    /// Whether this thread's own allocations go to [`HERE_LIVE`].
    ///
    /// A constant initialiser and no destructor, so reading it from inside the allocator allocates
    /// nothing and never fails.
    static HERE_ARMED: Cell<bool> = const { Cell::new(false) };
}

/// Live bytes of the one thread [`while_holding_here`] arms.
static HERE_LIVE: AtomicI64 = AtomicI64::new(0);

/// Records a change in live bytes, if counting is on.
fn record(delta: i64) {
    if ARMED.load(Ordering::Relaxed) {
        LIVE.fetch_add(delta, Ordering::Relaxed);
    }
    if HERE_ARMED.try_with(Cell::get).unwrap_or(false) {
        HERE_LIVE.fetch_add(delta, Ordering::Relaxed);
    }
}

impl alloc::Record for Tallying {
    fn allocated(size: usize) {
        record(size as i64);
    }

    fn reallocated(old: usize, new: usize) {
        record(new as i64 - old as i64);
    }

    fn freed(size: usize) {
        record(-(size as i64));
    }
}

#[global_allocator]
static GLOBAL: alloc::PassThrough<Tallying> = alloc::PassThrough::new();

/// Serialises the tests of this binary.
///
/// The tally is one counter for the whole process, so two measurements running at once would weigh
/// each other. `cargo test` runs the tests of a binary concurrently, so this is the only thing
/// keeping them apart. Every test in this file takes it, through [`on_the_scales`] or
/// [`take_the_scales`].
///
/// A test holds it from before its runtime is built until after that runtime has been dropped.
/// Dropping the runtime first matters: otherwise the previous test's server tasks are still freeing
/// memory inside the next test's window.
///
/// The standard library's mutex rather than `tokio`'s, because it is held outside any runtime.
static SCALES: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Takes [`SCALES`], waiting for the test that holds them.
///
/// A test that panicked while holding them poisons the mutex. Its runtime was still dropped before
/// the guard, during the unwind, so the scales are as quiet as after a test that passed, and the
/// poison is ignored.
fn take_the_scales() -> std::sync::MutexGuard<'static, ()> {
    SCALES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runs `test` on a multi-thread runtime of its own while holding [`SCALES`].
///
/// The scales are given up only after the runtime has been dropped. Dropping a `tokio` runtime
/// drops every task still spawned on it, which includes the server's endpoint, connections and
/// tunnels, and then joins its worker and blocking threads. So nothing this test started is still
/// allocating or freeing when the next test's window opens. The guard is declared first, so a panic
/// in `test` drops the runtime before the guard as well.
fn on_the_scales(test: impl Future<Output = ()>) {
    let _scales = take_the_scales();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build the test's runtime");
    runtime.block_on(test);
    drop(runtime);
}

/// Disarms the global allocation tally on drop so a panic inside `while_holding` does not leave
/// `ARMED` set across unwind.
struct GlobalArmGuard;

impl Drop for GlobalArmGuard {
    fn drop(&mut self) {
        ARMED.store(false, Ordering::Relaxed);
    }
}

/// Disarms the thread-local allocation tally on drop.
struct LocalArmGuard;

impl Drop for LocalArmGuard {
    fn drop(&mut self) {
        HERE_ARMED.set(false);
    }
}

/// Runs `body` with the tally armed and reports what was still live at its end.
///
/// The value `body` produces is read *after* the reading is taken, which is the whole arrangement:
/// whatever must still be alive to be weighed -- open tunnels, live sessions -- is returned from
/// the body and so is not dropped before the counter is read.
async fn while_holding<F: Future>(body: F) -> (F::Output, i64) {
    LIVE.store(0, Ordering::Relaxed);
    ARMED.store(true, Ordering::Relaxed);
    let _guard = GlobalArmGuard;
    let out = body.await;
    let held = LIVE.load(Ordering::Relaxed);
    (out, held)
}

/// Runs `body` on this thread with this thread's tally armed, and reports what it left live.
///
/// For a measurement with no runtime under it: allocations and frees on other threads, such as the
/// test harness's own, are not counted. The caller still holds [`SCALES`], because the process-wide
/// tally of [`while_holding`] would count this thread too.
fn while_holding_here<T>(body: impl FnOnce() -> T) -> (T, i64) {
    HERE_LIVE.store(0, Ordering::Relaxed);
    HERE_ARMED.set(true);
    let _guard = LocalArmGuard;
    let out = body();
    let held = HERE_LIVE.load(Ordering::Relaxed);
    (out, held)
}

/// Waits until the tally satisfies `settled`, or [`TIMEOUT`] passes.
///
/// The server side of every measurement here finishes without saying so on the wire -- an
/// unfinished capsule draws no answer, and a session that has closed drops its buffers a few
/// instructions after the FIN the client sees. So the tally is its own signal, and each caller
/// states what it is waiting for and asserts the outcome itself. Bounded and self-terminating
/// either way.
async fn settle(settled: impl Fn(i64) -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !settled(LIVE.load(Ordering::Relaxed)) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// A request's field section, dropped before its tunnel runs
// ---------------------------------------------------------------------------

/// Octets in the one padded field value of the widest request.
///
/// The width that matters here is the *wire*, not only the RFC 9114 §4.2.2 size: the client of
/// [`H3Client::connect`] sends no Huffman-coded literal, so a value this long is a literal of the
/// same length on the wire and the encoded HEADERS frame lands just under `MAX_BUFFERED_FRAME`,
/// which is the most the frame decoder will buffer for one frame. That is what makes the decoder's
/// own payload buffer visible to the scales.
///
/// The §4.2.2 size stays inside the advertised limit at the same time, which is what makes the
/// request one the server is obliged to accept: (32+7+7) for `:method: CONNECT`, (32+10+15) for a
/// loopback `:authority` and (32+1+65000) for this field is 65136, some 400 bytes clear of the
/// 65536 the server advertises and the suite's client enforces.
const PADDING_VALUE: usize = 65000;

/// Tunnels opened per phase: enough that the per-tunnel figure is not noise, few enough that the
/// phase is quick.
const TUNNELS: usize = 64;

/// Live bytes a tunnel opened by the widest request may hold beyond one opened by a bare CONNECT.
///
/// The decoded field section is about 65 KiB at the widest request, and that is what this ceiling
/// keeps out: `conn::handle_request` drops the request before the 200 is written and keeps only its
/// `:authority`, which is the same in both phases. The ceiling also fails a frame decoder that kept
/// its payload buffer, which is about 65 KB more per tunnel at [`PADDING_VALUE`].
const HELD_PER_TUNNEL_CEILING: i64 = 16 * 1024;

/// A CONNECT request as wide as the advertised field-section limit allows.
fn padded_connect_request(authority: &str) -> Request {
    let mut request = connect_request(authority);
    let padding = FieldValue::parse(&vec![b'a'; PADDING_VALUE]).expect("a valid field value");
    request.fields.append("a", padding);
    request
}

/// A tunnel holds none of its request's decoded field section.
///
/// The ledger entry this pins, and the reason it is worth pinning: a request kept for the whole
/// life of the tunnel it opened multiplies what a field section costs not by how many requests are
/// being *parsed*, which is what the D77 buffering budget bounds at 1 MiB of *encoded* bytes per
/// connection, but by `max_targets_per_conn` tunnels times `max_connections` connections, for as
/// long as those tunnels carry traffic. `conn::handle_request` keeps only the `:authority`.
///
/// Two phases against one server, so everything but the field section cancels: the same number of
/// tunnels to the same target over an equivalent connection, once with a bare CONNECT and once with
/// the widest one the advertised limit allows. The first phase's tunnels stay open across the
/// second, so nothing they allocated is freed inside the second's window.
///
/// # Measured
///
/// On the dev host (macOS, debug build), 64 tunnels per phase:
///
/// | phase | live bytes with the tunnels open, request kept | request dropped |
/// |---|---|---|
/// | bare CONNECT | 2.09 MiB | 2.06 MiB |
/// | one 65000-octet field value | 6.17 MiB | 2.17 MiB |
///
/// With the request kept, that was 66,960 bytes per tunnel for the field section alone, from a
/// request of about 65 KB on the wire; with it dropped, 1,887. The wire size is the second thing
/// this weighs: see [`PADDING_VALUE`].
#[test]
fn a_tunnel_holds_none_of_its_requests_field_section() {
    on_the_scales(async {
        let server = TestServer::start().await;
        let target = spawn_echo_target().await.to_string();

        let mut plain_client = H3Client::connect(&server).await;
        let plain_sent_before = plain_client.quic.stats().udp_tx.bytes;
        let (_plain_tunnels, plain_held) = while_holding(async {
            let mut tunnels = Vec::with_capacity(TUNNELS);
            for _ in 0..TUNNELS {
                tunnels.push(open_tcp_tunnel(&mut plain_client, &target).await);
            }
            tunnels
        })
        .await;
        let plain_sent = plain_client.quic.stats().udp_tx.bytes - plain_sent_before;

        let mut padded_client = H3Client::connect(&server).await;
        let padded_sent_before = padded_client.quic.stats().udp_tx.bytes;
        let (_padded_tunnels, padded_held) = while_holding(async {
            let mut tunnels = Vec::with_capacity(TUNNELS);
            for index in 0..TUNNELS {
                let (response, stream) =
                    send_and_respond(&mut padded_client, padded_connect_request(&target)).await;
                assert_eq!(
                    response.status,
                    Status::OK,
                    "tunnel {index} of the padded phase was refused"
                );
                tunnels.push(stream);
            }
            tunnels
        })
        .await;

        let padded_sent = padded_client.quic.stats().udp_tx.bytes - padded_sent_before;

        let per_tunnel = (padded_held - plain_held) / TUNNELS as i64;
        eprintln!(
            "live with the tunnels open: bare {plain_held} bytes, padded {padded_held} bytes, \
             {per_tunnel} more per padded tunnel; sent: bare {plain_sent} bytes, padded \
             {padded_sent} bytes"
        );

        // The padding went out: the padded phase sent at least the padding of every request more
        // than the bare one. Each request is one HEADERS frame whose length counts the padding, and
        // the server answers only once it has read the whole frame, so every 200 of that phase
        // came after the server had read its padding. A ceiling met here is not met by a request
        // that lost its padding on the way.
        assert!(
            padded_sent >= plain_sent + (TUNNELS * PADDING_VALUE) as u64,
            "the padded phase sent {padded_sent} bytes against {plain_sent} for the bare one, \
             less than the {TUNNELS} x {PADDING_VALUE} bytes of padding more: the padding did not \
             go out"
        );
        assert!(
            per_tunnel < HELD_PER_TUNNEL_CEILING,
            "each tunnel opened by the widest request holds {per_tunnel} bytes more than one \
             opened by a bare CONNECT, past the {HELD_PER_TUNNEL_CEILING} of a tunnel that has \
             dropped its request ({padded_held} against {plain_held} for {TUNNELS} tunnels)"
        );
    });
}

// ---------------------------------------------------------------------------
// A refused request, while its answer waits
// ---------------------------------------------------------------------------

/// `age: 0` fields in each refused request: with their RFC 9114 §4.2.2 size of 36 bytes each, the
/// request stays some 1.2 KB under the 64 KiB the server advertises, credentials included.
const AGE_FIELDS: usize = 1780;

/// Live bytes one refused request may leave on the scales while the peer will not take its answer.
///
/// The decoded request is some 70 KB of requested bytes at [`AGE_FIELDS`], and that is what this
/// ceiling keeps out: the order in `conn::handle_request` reaches the verdict, drops the request
/// and only then writes the answer. What a refusal still holds is its stream and the answer it is
/// writing. Measured on the dev host (macOS, debug build): 4,500 to 5,000 bytes for a 400, a 407,
/// a 501 and a 503. The ceiling is 12 KiB: about 2.5 times that, so a different allocator or a
/// slightly larger stream does not make it flap, and a sixth of the request held fails it.
const HELD_PER_REFUSAL_CEILING: i64 = 12 * 1024;

/// Live bytes one request whose 200 waits may leave on the scales.
///
/// More than a refusal holds, because its tunnel has connected: the target socket and the tunnel's
/// task are on the scales too. Measured on the dev host (macOS, debug build): about 9,800 bytes.
/// The ceiling is 16 KiB, about 1.7 times that, which a quarter of the request held fails.
const HELD_PER_PARKED_200_CEILING: i64 = 16 * 1024;

/// The connection receive window of a peer that takes no answer: the 21 bytes the server's three
/// unidirectional streams open with (the 19-byte SETTINGS preface and the two QPACK stream types).
/// The peer never reads them, so no credit comes back, and a refusal's write waits one idle
/// timeout. A window per stream cannot do this, because the 5-byte 400 is smaller than the SETTINGS
/// preface the same window has to admit.
const DEAF_CONNECTION_WINDOW: u32 = 21;

/// The pseudo-header fields of a classic CONNECT to `authority`.
fn connect_head(authority: &str) -> Vec<(&[u8], &[u8])> {
    vec![
        (b":method", b"CONNECT"),
        (b":authority", authority.as_bytes()),
    ]
}

/// A HEADERS frame of `head`, then `extra`, then [`AGE_FIELDS`] `age: 0` fields.
fn many_fielded_request(head: &[(&[u8], &[u8])], extra: &[(&[u8], &[u8])]) -> Vec<u8> {
    let ages = std::iter::repeat_n((b"age".as_slice(), b"0".as_slice()), AGE_FIELDS);
    headers_frame(
        head.iter()
            .copied()
            .chain(extra.iter().copied())
            .chain(ages),
    )
}

/// A connection of a peer that takes no answer: it grants [`DEAF_CONNECTION_WINDOW`].
async fn deaf_peer(server: &TestServer) -> (quicapi::Endpoint, quicapi::Connection) {
    let mut transport = quicapi::TransportConfig::default();
    transport.receive_window(DEAF_CONNECTION_WINDOW.into());
    let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], transport);
    let connection = finish_connect(&endpoint, server.addr)
        .await
        .expect("the handshake");
    (endpoint, connection)
}

/// Opens `count` request streams on `connection` and sends each a [`many_fielded_request`].
async fn send_many_fielded(
    connection: &quicapi::Connection,
    count: usize,
    head: &[(&[u8], &[u8])],
    extra: &[(&[u8], &[u8])],
) -> Vec<(quicapi::SendStream, quicapi::RecvStream)> {
    let mut streams = Vec::with_capacity(count);
    for _ in 0..count {
        let (mut send, recv) = connection.open_bi().await.expect("open a request stream");
        send.write_all(&many_fielded_request(head, extra))
            .await
            .expect("send a request");
        streams.push((send, recv));
    }
    streams
}

/// Waits until the server has stopped each of `streams` with H3_NO_ERROR, which it does just before
/// it writes a refusal.
async fn wait_for_refusals(streams: &[(quicapi::SendStream, quicapi::RecvStream)]) {
    for (index, (send, _)) in streams.iter().enumerate() {
        let stopped = tokio::time::timeout(TIMEOUT, send.stopped())
            .await
            .unwrap_or_else(|_| panic!("request {index} was never refused"));
        // The stop a refusal sends before its answer. A request the server refused before it was
        // decoded, which holds nothing, is stopped with another code or reset.
        assert_eq!(
            stopped.ok().flatten().map(|code| code.into_inner()),
            Some(H3_NO_ERROR),
            "request {index} was not stopped the way a refusal stops it"
        );
    }
}

/// A peer that takes no answer, the request streams it opened, and what was left live per request
/// while the server's answers waited.
struct Refused {
    _endpoint: quicapi::Endpoint,
    connection: quicapi::Connection,
    streams: Vec<(quicapi::SendStream, quicapi::RecvStream)>,
    per_request: i64,
}

/// The pseudo-header fields of an extended CONNECT whose `:protocol` this server does not
/// implement, which is refused with 501 after the credentials check and before any tunnel slot.
const UNKNOWN_PROTOCOL: [(&[u8], &[u8]); 5] = [
    (b":method", b"CONNECT"),
    (b":protocol", b"x-unknown"),
    (b":scheme", b"https"),
    (b":authority", b"localhost:443"),
    (b":path", b"/"),
];

/// Sends one request refused with 501 on `connection` and waits for its refusal, outside any
/// window.
///
/// On a server with no users the first request to pass the credentials check raises the
/// connection's request-stream allowance to the configured one, and quinn reserves a slot for each
/// stream of it at that moment. That is the connection's cost, paid once, and a window that
/// weighs the requests after it must not count it.
async fn first_request_passed(
    connection: &quicapi::Connection,
) -> Vec<(quicapi::SendStream, quicapi::RecvStream)> {
    let primer = send_many_fielded(connection, 1, &UNKNOWN_PROTOCOL, &[]).await;
    wait_for_refusals(&primer).await;
    primer
}

/// Sends `count` requests that `extra` completes on a connection of a peer that takes no answer,
/// waits until the server has stopped each stream with H3_NO_ERROR, which it does just before it
/// writes a refusal, and returns what was left live per request. Each request is encoded inside the
/// window, so the client's copies cancel out. With `primed`, [`first_request_passed`] runs first.
async fn refused_and_waiting(
    server: &TestServer,
    primed: bool,
    count: usize,
    head: &[(&[u8], &[u8])],
    extra: &[(&[u8], &[u8])],
) -> Refused {
    let (endpoint, connection) = deaf_peer(server).await;
    let primer = if primed {
        first_request_passed(&connection).await
    } else {
        Vec::new()
    };

    let (mut streams, held) = while_holding(async {
        let streams = send_many_fielded(&connection, count, head, extra).await;
        wait_for_refusals(&streams).await;
        // The client's copies of what it sent are freed once they are acknowledged.
        settle(|live| live < count as i64 * HELD_PER_REFUSAL_CEILING).await;
        streams
    })
    .await;
    streams.extend(primer);
    Refused {
        _endpoint: endpoint,
        connection,
        streams,
        per_request: held / count as i64,
    }
}

impl Refused {
    /// Asserts that every answer was still waiting when the tally was read: nothing has arrived on
    /// a request stream and none was reset, because the connection's window is spent on the
    /// server's stream prefaces. Then it reads those prefaces, which returns credit, and asserts
    /// that they are [`DEAF_CONNECTION_WINDOW`] bytes, so that a change of their length fails here
    /// rather than letting the answers leave and the test pass with the request held.
    async fn assert_the_answers_waited(&mut self, path: &str) {
        // Wait once for the shared 200 ms silence window, then poll every stream without further
        // delay so N streams do not add N * 200 ms of serial wall-clock sleep.
        tokio::time::sleep(Duration::from_millis(200)).await;
        for (index, (_, recv)) in self.streams.iter_mut().enumerate() {
            let read =
                tokio::time::timeout(Duration::from_millis(1), recv.read_chunk(usize::MAX, true))
                    .await;
            assert!(
                read.is_err(),
                "the {path} answer on request {index} did not wait: {read:?}"
            );
        }
        let mut unis = Vec::with_capacity(3);
        for _ in 0..3 {
            unis.push(
                tokio::time::timeout(TIMEOUT, self.connection.accept_uni())
                    .await
                    .expect("the server's unidirectional streams")
                    .expect("a unidirectional stream"),
            );
        }
        let drain_uni = |mut uni: quicapi::RecvStream| async move {
            let mut total = 0;
            while let Ok(Ok(Some(chunk))) =
                tokio::time::timeout(Duration::from_millis(200), uni.read_chunk(usize::MAX, true))
                    .await
            {
                total += chunk.bytes.len();
            }
            total
        };
        let [u0, u1, u2]: [quicapi::RecvStream; 3] = unis.try_into().expect("three uni streams");
        let (a, b, c) = tokio::join!(drain_uni(u0), drain_uni(u1), drain_uni(u2));
        let preface = a + b + c;
        assert_eq!(
            preface, DEAF_CONNECTION_WINDOW as usize,
            "the server's unidirectional streams open with {preface} bytes, not the window this \
             test grants: set the window to the new length"
        );
    }
}

/// A request refused with 400 or 407 is dropped before its answer is written, so a peer that
/// grants no window to take the answer holds no decoded request on the server for the idle timeout
/// that write may wait.
///
/// Each path has a server of its own, and the first path's server and connection live until both
/// readings are taken, so nothing the first path frees can fall inside the second window. Each
/// reading asserts that the requests were stopped the way a refusal stops them and that every
/// answer was still waiting.
///
/// Measured on the dev host (macOS, debug build): with the request held across the write, about
/// 81,600 bytes were left live for each request refused with 400 and 52,900 for each refused with
/// 407; with this order, about 9,000 for either.
#[test]
fn a_refused_request_is_dropped_before_its_answer_waits() {
    on_the_scales(async {
        let auth = auth_section(&[("user", "s3cret")]);

        // A connection-specific field: 400 before any credential is read, on every request stream
        // the handshake allows.
        let server_400 = TestServer::start_with(&auth).await;
        let mut refused_400 = refused_and_waiting(
            &server_400,
            false,
            16,
            &connect_head("localhost:443"),
            &[(b"keep-alive", b"x")],
        )
        .await;
        let per_400 = refused_400.per_request;

        // Wrong credentials: 407, four times, which the default `max_auth_failures` of 5 allows
        // before the connection is closed.
        let server_407 = TestServer::start_with(&auth).await;
        let credentials = basic_credentials("user", "wrong");
        let mut refused_407 = refused_and_waiting(
            &server_407,
            false,
            4,
            &connect_head("localhost:443"),
            &[(b"proxy-authorization", credentials.as_bytes())],
        )
        .await;
        let per_407 = refused_407.per_request;
        eprintln!("left live per refused request: 400 {per_400} bytes, 407 {per_407} bytes");

        refused_400.assert_the_answers_waited("400").await;
        refused_407.assert_the_answers_waited("407").await;
        assert!(
            per_400 < HELD_PER_REFUSAL_CEILING,
            "each request refused with 400 left {per_400} bytes live while its answer waited, \
             past the {HELD_PER_REFUSAL_CEILING} of a refusal that has dropped its request"
        );
        assert!(
            per_407 < HELD_PER_REFUSAL_CEILING,
            "each request refused with 407 left {per_407} bytes live while its answer waited, \
             past the {HELD_PER_REFUSAL_CEILING} of a refusal that has dropped its request"
        );
    });
}

/// The tunnel slots of the server in [`a_request_is_dropped_before_its_200_or_503_waits`], and the
/// requests each of its two phases sends.
const PARKED: usize = 16;

/// A TCP target that accepts every connection and holds it, and the count of what it accepted.
async fn counting_target() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the target");
    let addr = listener.local_addr().expect("the target's address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepted);
    tokio::spawn(async move {
        let mut held = Vec::with_capacity(PARKED);
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
            counted.fetch_add(1, Ordering::Relaxed);
        }
    });
    (addr, accepted)
}

/// A request that has passed the credentials check is dropped before its 200 is written, and one
/// refused at the tunnel limit before its 503 is written. A peer that grants no window to take
/// either answer holds no decoded request on the server for the idle timeout the write may wait.
///
/// One server with [`PARKED`] tunnel slots and the 200 after the connect (`answer_before_connect =
/// false`), and one connection of a peer that takes no answer. The first phase sends [`PARKED`]
/// requests to a target that accepts them: each takes a slot, its target accepts, and its 200
/// waits. The count of accepts is the sign that every request has reached its 200. The second
/// phase sends [`PARKED`] more, and each is refused at the tunnel limit while the first phase's
/// tunnels hold every slot. The first phase's tunnels stay open across the second reading, so
/// nothing they hold or free falls inside the second window. The connection's first request passes
/// before either window ([`first_request_passed`]).
///
/// Measured on the dev host (macOS, debug build): with the request held across the write, about
/// 82,800 bytes were left live for each parked 200 and 82,100 for each parked 503; with the request
/// dropped first, about 9,800 and 4,600. A parked 200 holds more than a 503 because its tunnel has
/// connected: the target socket and the tunnel's task are on the scales too.
#[test]
fn a_request_is_dropped_before_its_200_or_503_waits() {
    on_the_scales(async {
        let server = TestServer::start_with(&format!(
            "[limits]\nmax_targets_per_conn = {PARKED}\n{RFC_ORDER}{ALLOW_PRIVATE}"
        ))
        .await;
        let (target, accepted) = counting_target().await;
        let authority = target.to_string();
        let head = connect_head(&authority);
        let (endpoint, connection) = deaf_peer(&server).await;
        let primer = first_request_passed(&connection).await;

        let (mut streams, held_200) = while_holding(async {
            let streams = send_many_fielded(&connection, PARKED, &head, &[]).await;
            common::until("every parked 200 reached its target", || {
                accepted.load(Ordering::Relaxed) >= PARKED
            })
            .await;
            assert_eq!(
                accepted.load(Ordering::Relaxed),
                PARKED,
                "the target did not accept every tunnel"
            );
            // The client's copies of what it sent are freed once they are acknowledged.
            settle(|live| live < PARKED as i64 * HELD_PER_PARKED_200_CEILING).await;
            streams
        })
        .await;

        let (refused, held_503) = while_holding(async {
            let streams = send_many_fielded(&connection, PARKED, &head, &[]).await;
            wait_for_refusals(&streams).await;
            settle(|live| live < PARKED as i64 * HELD_PER_REFUSAL_CEILING).await;
            streams
        })
        .await;
        streams.extend(refused);
        streams.extend(primer);

        let per_200 = held_200 / PARKED as i64;
        let per_503 = held_503 / PARKED as i64;
        eprintln!("left live per parked answer: 200 {per_200} bytes, 503 {per_503} bytes");

        Refused {
            _endpoint: endpoint,
            connection,
            streams,
            per_request: 0,
        }
        .assert_the_answers_waited("200 or 503")
        .await;
        assert_eq!(
            accepted.load(Ordering::Relaxed),
            PARKED,
            "a request past the tunnel limit reached the target"
        );
        assert!(
            per_200 < HELD_PER_PARKED_200_CEILING,
            "each request whose 200 waited left {per_200} bytes live, past the \
             {HELD_PER_PARKED_200_CEILING} of an answer that has dropped its request"
        );
        assert!(
            per_503 < HELD_PER_REFUSAL_CEILING,
            "each request refused at the tunnel limit left {per_503} bytes live while its 503 \
             waited, past the {HELD_PER_REFUSAL_CEILING} of an answer that has dropped its request"
        );
    });
}

/// A request refused with 501 for a `:protocol` this server does not implement, and a CONNECT-UDP
/// request refused with 400 for a `:path` that is not the template, are dropped before their
/// answers are written.
///
/// The 501 comes before the request takes a tunnel slot. The 400 comes after, and its write holds
/// the slot. Each path has a server of its own, as in
/// [`a_refused_request_is_dropped_before_its_answer_waits`].
///
/// The connection's first request passes outside the window ([`first_request_passed`]).
///
/// Measured on the dev host (macOS, debug build): with the request held across the write, about
/// 82,100 bytes were left live for each 501 and 82,000 for each 400; with this order, about 4,600
/// and 4,500.
#[test]
fn a_request_refused_by_its_route_or_its_template_is_dropped_before_its_answer_waits() {
    on_the_scales(async {
        let server_501 = TestServer::start().await;
        let mut refused_501 =
            refused_and_waiting(&server_501, true, 16, &UNKNOWN_PROTOCOL, &[]).await;
        let per_501 = refused_501.per_request;

        let server_400 = TestServer::start().await;
        let not_the_template: [(&[u8], &[u8]); 5] = [
            (b":method", b"CONNECT"),
            (b":protocol", b"connect-udp"),
            (b":scheme", b"https"),
            (b":authority", b"localhost:443"),
            (b":path", b"/not-the-template/"),
        ];
        let mut refused_400 =
            refused_and_waiting(&server_400, true, 16, &not_the_template, &[]).await;
        let per_400 = refused_400.per_request;
        eprintln!("left live per refused request: 501 {per_501} bytes, 400 {per_400} bytes");

        refused_501.assert_the_answers_waited("501").await;
        refused_400.assert_the_answers_waited("400").await;
        assert!(
            per_501 < HELD_PER_REFUSAL_CEILING,
            "each request refused with 501 left {per_501} bytes live while its answer waited, \
             past the {HELD_PER_REFUSAL_CEILING} of a refusal that has dropped its request"
        );
        assert!(
            per_400 < HELD_PER_REFUSAL_CEILING,
            "each malformed CONNECT-UDP request left {per_400} bytes live while its 400 waited, \
             past the {HELD_PER_REFUSAL_CEILING} of a refusal that has dropped its request"
        );
    });
}

// ---------------------------------------------------------------------------
// A CONNECT-UDP session's third buffer
// ---------------------------------------------------------------------------

/// Sessions opened for the capsule measurement.
const SESSIONS: usize = 16;

/// The largest DATAGRAM capsule value `capsule::MAX_DATAGRAM_CAPSULE_VALUE` admits: a Context ID
/// varint of up to 8 bytes, plus a whole UDP payload.
const MAX_CAPSULE_VALUE: u64 = 8 + 65527;

/// Live bytes one session's capsule decoder may hold.
///
/// The decoder buffers a DATAGRAM capsule's value until all of it has arrived, because a UDP
/// payload cannot be forwarded piecewise. A peer that declares the largest value the decoder admits
/// and then stops one byte short leaves that much buffered until the session's idle timeout --
/// which is a *third* per-session buffer, beside the 16 KiB block target packets are received into
/// and the ~92 KiB inbound datagram queue.
///
/// The ceiling is four times the value itself: room for the reads that carried it and for quinn's
/// bookkeeping of the stream. Each session is sent one complete capsule before the window and one
/// unfinished capsule in it, so the ceiling bounds what one unfinished capsule costs. It does not
/// test a decoder that accumulated across complete capsules, since none arrives inside the window.
const HELD_PER_SESSION_CEILING: i64 = 4 * (MAX_CAPSULE_VALUE as i64);

/// A DATAGRAM capsule header (RFC 9297 §3.5) declaring `length` bytes of value.
fn datagram_capsule_header(length: u64) -> Bytes {
    let mut out = BytesMut::new();
    put_varint(&mut out, 0x00);
    put_varint(&mut out, length);
    out.freeze()
}

/// A session holds one unfinished capsule, and no more than one.
///
/// The input is conformant: RFC 9297 §3.2 lets a capsule be as long as its length says and arrive
/// across as many stream reads as the sender likes, so a peer that sends a maximal DATAGRAM capsule
/// and withholds its last byte is doing nothing this server may refuse. What that costs is what
/// this weighs, and the ceiling is the claim that it is one capsule's worth rather than however
/// much the peer chooses to send.
///
/// The window is armed only for the *stall*: the sessions are open and their two documented buffers
/// already allocated before it opens, so what grows inside it is the capsule decoder, and quinn's
/// buffer for stream bytes received and not yet read, which this process counts too. That second
/// one is why each session first echoes a complete capsule: a session whose stream is not being
/// read would fill quinn's buffer instead of the decoder's and still meet the floor below, but it
/// cannot answer that capsule.
///
/// # Measured
///
/// On the dev host (macOS, debug build), 16 sessions: 1.02 MiB of growth, about 65 KiB apiece,
/// which is the value buffer allocated once at the declared length.
#[test]
fn a_session_holds_one_unfinished_capsule_and_no_more() {
    on_the_scales(async {
        let server = TestServer::start().await;
        let echo = spawn_udp_echo_target().await;
        let mut client = H3Client::connect(&server).await;

        let mut sessions = Vec::with_capacity(SESSIONS);
        for index in 0..SESSIONS {
            let (quarter, mut stream) = open_udp_session(&mut client, &server, echo).await;

            // Proof that this session reads its capsule stream: a complete capsule is forwarded,
            // and its echo comes back as a datagram.
            let payload = format!("capsule {index}");
            stream
                .send_data(volto::capsule::encode_datagram(0, payload.as_bytes()))
                .await
                .unwrap_or_else(|error| {
                    panic!("session {index} would not take a capsule: {error}")
                });
            let echoed = common::recv_datagram(&client.quic).await;
            assert_eq!(
                (echoed.quarter_stream_id, &echoed.payload[..]),
                (quarter, payload.as_bytes()),
                "session {index} must forward a complete capsule and carry its echo back"
            );

            sessions.push(stream);
        }

        // One byte short of the whole value, on every session.
        let stall: Bytes = {
            let mut out = BytesMut::new();
            out.put_slice(&datagram_capsule_header(MAX_CAPSULE_VALUE));
            out.put_bytes(0x5a, MAX_CAPSULE_VALUE as usize - 1);
            out.freeze()
        };
        let sent = SESSIONS as i64 * (MAX_CAPSULE_VALUE as i64 - 1);

        let tx_before = client.quic.stats().udp_tx.bytes;
        let expected_tx = (SESSIONS * stall.len()) as u64;
        let (sessions, held) = while_holding(async {
            for (index, session) in sessions.iter_mut().enumerate() {
                session
                    .send_data(stall.clone())
                    .await
                    .unwrap_or_else(|error| {
                        panic!("session {index} would not take the stall: {error}")
                    });
            }

            // Wait until all 16 stalls have been transmitted on the wire, then wait for `LIVE` to
            // cross `sent` and stabilize across two consecutive readings so an early subset of
            // sessions cannot satisfy `live >= sent` while others are still decoding.
            common::until("all 16 stalls transmitted", || {
                client.quic.stats().udp_tx.bytes.saturating_sub(tx_before) >= expected_tx
            })
            .await;
            settle(|live| live >= sent).await;
            let mut prev = LIVE.load(Ordering::Relaxed);
            let stabilize_deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < stabilize_deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let now = LIVE.load(Ordering::Relaxed);
                if now == prev {
                    break;
                }
                prev = now;
            }
            sessions
        })
        .await;

        let per_session = held / SESSIONS as i64;

        assert!(
            held >= sent,
            "the sessions took only {held} bytes of the {sent} they were sent: the \
         capsule stream is not being read, so this measures nothing"
        );

        assert!(
            per_session < HELD_PER_SESSION_CEILING,
            "each session holds {per_session} bytes of unfinished capsule, past the \
         {HELD_PER_SESSION_CEILING} that one maximal capsule can account for"
        );

        // Held to here, so the reading above was taken with every session alive.
        drop(sessions);
    });
}

/// Live bytes a capsule decoder alone may hold after a chunk that ends 1,000 bytes into a maximal
/// DATAGRAM capsule: geometric partial-buffer growth holds at most twice the arrived tail bytes
/// (capped at [`MAX_CAPSULE_VALUE`]) while releasing the 2 MiB parent chunk.
const HELD_BY_DECODER_CEILING: i64 = 2048;

/// Bytes in the one stream chunk the next test feeds the decoder: about the 2 MiB stream receive
/// window, which is as large as one chunk from quinn can be once it has merged a run of small
/// stream frames into one buffer.
const LARGE_CHUNK: usize = 2 * 1024 * 1024;

/// The decoder holds only the arrived tail of one unfinished capsule however large the chunk that
/// carried it was.
///
/// The session test above sends packet-sized chunks, which is what an ordinary client produces. A
/// peer that orders its own stream frames can instead make quinn hand the server one chunk as large
/// as the stream window. This drives the decoder with such a chunk directly: complete capsules up
/// to about 2 MiB, then a maximal DATAGRAM capsule with only part of its value. The chunk is built
/// inside the window and handed to the decoder, so what is left at its end is what the decoder
/// kept. A decoder that copied the chunk into its own buffer kept that whole buffer alive behind
/// the unfinished tail, about 2 MiB, for the life of the session.
///
/// This test has no runtime and runs on one thread, so it weighs only that thread: see
/// [`while_holding_here`]. It still takes [`SCALES`], because the process-wide tally of another
/// test would count this thread too.
///
/// # Measured
///
/// On the dev host (macOS, debug build): 1000 bytes, the geometrically grown partial buffer for the
/// 1000 arrived bytes of the unfinished capsule. The decoder that pre-allocated the declared length
/// upfront held 65535 bytes here; one that copied every chunk held about 2 MiB.
#[test]
fn a_decoder_keeps_one_unfinished_capsule_of_a_large_chunk() {
    let _scales = take_the_scales();

    let (mut decoder, held) = while_holding_here(|| {
        let complete = volto::capsule::encode_datagram(0, &[0x5a; 1000]);
        let mut chunk = BytesMut::with_capacity(LARGE_CHUNK);
        while chunk.len() + complete.len() < LARGE_CHUNK - 2048 {
            chunk.put_slice(&complete);
        }
        chunk.put_slice(&datagram_capsule_header(MAX_CAPSULE_VALUE));
        chunk.put_bytes(0x5a, 1000);
        let chunk = chunk.freeze();

        let mut decoder = volto::capsule::CapsuleDecoder::new();
        decoder.push(chunk);
        let mut decoded = 0;
        while let Some(capsule) = decoder.next_capsule().expect("well-formed capsules") {
            drop(capsule);
            decoded += 1;
        }
        assert!(decoded > 2000, "only {decoded} capsules decoded");
        decoder
    });

    assert!(
        held >= 1000,
        "the decoder holds only {held} bytes: the unfinished value is not being \
         collected, so this measures nothing"
    );
    assert!(
        held <= HELD_BY_DECODER_CEILING,
        "the decoder holds {held} bytes after a {LARGE_CHUNK}-byte chunk, past the \
         {HELD_BY_DECODER_CEILING} ceiling for 1000 arrived partial bytes"
    );

    let remaining = usize::try_from(MAX_CAPSULE_VALUE - 1000).expect("fits in usize");
    decoder.push(bytes::Bytes::from(vec![0x5a; remaining]));
    match decoder.next_capsule().expect("complete tail") {
        Some(volto::capsule::Capsule::Datagram {
            context_id,
            payload,
        }) => {
            // Leading `0x5a 0x5a` (`0b01...`) decodes as a 2-byte varint `context_id`.
            assert_eq!(context_id, 0x1a5a);
            assert_eq!(payload.len(), remaining + 1000 - 2);
        }
        other => panic!("expected finished maximal datagram capsule, got {other:?}"),
    }
    drop(decoder);
}

// ---------------------------------------------------------------------------
// A large frame of an unknown type, skipped
// ---------------------------------------------------------------------------

/// The payload of the grease frame the next test sends: past `MAX_BUFFERED_FRAME`, the 64 KiB the
/// frame decoder will buffer for one frame, sixteen times over.
const LARGE_GREASE: usize = 1024 * 1024;

/// Live bytes a request stream may cost while it skips [`LARGE_GREASE`] bytes of a frame it does
/// not know: a quarter of the payload.
///
/// What stays live is the stream's state on both ends and what the two QUIC connections keep of
/// their buffers after a megabyte has passed through them. That differs by platform and from run to
/// run (the readings are on the test), so the ceiling is set against the payload and not against
/// one host's reading. It tells a payload that is kept from one that is skipped. It does not tell a
/// decoder that holds a bounded part of the payload under the ceiling from one that holds nothing.
const HELD_WHILE_SKIPPING_CEILING: i64 = LARGE_GREASE as i64 / 4;

/// A grease frame larger than any frame the server buffers is skipped as it arrives, not collected,
/// and the request behind it is served.
///
/// RFC 9114 §9 has an unknown frame type ignored, and the frame decoder skips its payload by its
/// declared length without allocating for it. The client declares 1 MiB of grease on a request
/// stream and sends all of it but the last byte, so the frame is unfinished. Whatever the server
/// had read of it and kept would still be live; whatever it had not read would be in quinn's
/// receive buffer, which this process counts too. So the tally is waited on to fall under the
/// ceiling, which happens only once the server has read most of the payload and kept no more than
/// the ceiling allows. The ceiling is a quarter of the payload, 256 KiB, and the readings below are
/// 30 to 89 KiB, so about 170 to 230 KiB of the payload may still be unread or kept when the tally
/// passes. A decoder that keeps every skipped chunk never gets under it. The last byte and a
/// CONNECT then follow, and the 200 proves the frame was skipped to its end and no further.
///
/// Before authentication on purpose: that is where the per-frame cap and the D77 budget matter, and
/// the grease is past both.
///
/// # Measured
///
/// Debug builds, once the tally stops falling: 30 to 38 KiB on the dev host (macOS) in five runs;
/// 54150 to 89184 bytes in six runs in a Linux container on the same machine, and 66653 bytes in
/// one CI run. A decoder that kept each skipped chunk alive held 1134486 bytes and the tally never
/// settled.
#[test]
fn a_large_unknown_frame_is_skipped_without_being_held() {
    on_the_scales(async {
        let server = TestServer::start().await;
        let echo = spawn_echo_target().await.to_string();
        let (_endpoint, connection) = connect_quic(&server).await;
        let payload = vec![0x5a; LARGE_GREASE];

        let ((mut send, mut recv), held) = while_holding(async {
            let (mut send, recv) = connection.open_bi().await.expect("open a request stream");
            let mut header = BytesMut::new();
            put_varint(&mut header, grease_type(5));
            put_varint(&mut header, LARGE_GREASE as u64);
            send.write_all(&header)
                .await
                .expect("send the grease header");
            send.write_all(&payload[..LARGE_GREASE - 1])
                .await
                .expect("send all but the last byte of the grease");

            // The client's own copy of what it sent is freed once it is acknowledged, and quinn's
            // receive buffer once the server has read it: the tally falls when both have happened.
            settle(|live| live < HELD_WHILE_SKIPPING_CEILING).await;
            (send, recv)
        })
        .await;

        assert!(
            held < HELD_WHILE_SKIPPING_CEILING,
            "a request stream holds {held} bytes with {} bytes of an unknown frame sent, past \
             the {HELD_WHILE_SKIPPING_CEILING} it may cost: the payload is being kept, or was \
             never read",
            LARGE_GREASE - 1
        );

        let mut rest = payload[LARGE_GREASE - 1..].to_vec();
        rest.extend_from_slice(&connect_headers_frame(&echo));
        send.write_all(&rest)
            .await
            .expect("send the last byte of the grease and a CONNECT");
        let (frame_type, response) = read_frame(&mut recv).await;
        assert_eq!(frame_type, FRAME_HEADERS, "a response begins with HEADERS");
        assert_eq!(
            status_of(&response),
            "200",
            "the CONNECT behind the skipped frame must be served"
        );
    });
}

// ---------------------------------------------------------------------------
// What a closed session gives back
// ---------------------------------------------------------------------------

/// Sessions opened and closed one after another.
///
/// Four times `INBOUND_QUEUE_DEPTH` and a quarter of the default `max_targets_per_conn`, so a
/// session's worth of anything left behind is several megabytes by the end and impossible to
/// mistake for noise.
const CHURNED_SESSIONS: usize = 64;

/// Live bytes one connection may keep per session it has already closed.
///
/// Nothing keeps a *session's* memory: the tunnel slot, the Quarter Stream ID registration, the
/// inbound queue, the target socket, the 16 KiB packet block, the capsule decoder and the decoded
/// request are all owned by things that end with it. What a connection does keep is quinn's own
/// per-stream bookkeeping, which is why this is not zero.
///
/// 8 KiB apiece is an order of magnitude under the ~108 KiB a live session costs, so a release path
/// that leaves a buffer of the order of the 16 KiB packet block behind cannot pass this. A smaller
/// leak can. A Quarter Stream ID registration left in the routing table keeps a map entry and the
/// empty inbound channel it sends to, about 2 KiB a session on the dev host, and passes; the unit
/// test `dropping_the_receiver_gives_up_the_quarter_stream_id` in `src/h3/router/tests.rs` is what
/// catches that one.
const KEPT_PER_CLOSED_SESSION: i64 = 8 * 1024;

/// Closes a CONNECT-UDP session and waits for the server to close its half.
///
/// RFC 9298 §3.1 pairs the two ends: the client finishing its side ends the session, and the
/// session ending finishes the server's. So the FIN that comes back is the signal that the session
/// loop has returned -- which is where everything it held goes.
async fn close_session(session: &mut ClientStream) {
    tokio::time::timeout(TIMEOUT, close_and_drain(session))
        .await
        .expect("the server must close its half of a session the client ended");
}

/// A connection that has opened and closed sessions holds nothing for them.
///
/// The composition question behind half the release paths in this server: a session's memory is
/// held by no counter and freed by no explicit call -- the tunnel slot, the Quarter Stream ID
/// claim, the inbound queue, the target socket and the decoded request are all released by
/// *dropping* the things that own them, on whichever of the half-dozen paths a session ends by.
/// Each of those drops is unit-tested where it lives; that they all actually run when a real
/// session closes is only visible from here.
///
/// Every session is genuinely live before it is closed -- a datagram goes to the target and its
/// answer comes back -- so a run that closed nothing because it opened nothing cannot pass.
///
/// # Measured
///
/// On the dev host (macOS, debug build), 64 sessions opened, exercised and closed one after another
/// leave 220 to 290 KiB behind in total when the tally is first read under the allowance: 3.5 to
/// 4.6 KiB a session, against the ~108 KiB each of them held while it was live. Left open instead
/// of closed, the same run leaves 1.9 MiB behind, so the allowance below is about twice the
/// measurement and a quarter of a leak.
#[test]
fn a_connection_keeps_nothing_for_the_sessions_it_has_closed() {
    on_the_scales(async {
        let server = TestServer::start().await;
        let echo = spawn_udp_echo_target().await;
        let mut client = H3Client::connect(&server).await;

        // One session before the window, so what the window weighs is the churn rather than
        // whatever a connection allocates for its first session.
        let (quarter, mut first) = open_udp_session(&mut client, &server, echo).await;
        udp_round_trip(&client, quarter, b"warm-up").await;
        close_session(&mut first).await;
        drop(first);

        let allowed = CHURNED_SESSIONS as i64 * KEPT_PER_CLOSED_SESSION;

        let ((), kept) = while_holding(async {
            for index in 0..CHURNED_SESSIONS {
                let (quarter, mut session) = open_udp_session(&mut client, &server, echo).await;
                let answer = udp_round_trip(&client, quarter, b"round trip").await;
                assert_eq!(
                    &answer[..],
                    b"round trip",
                    "session {index} did not reach its target"
                );
                close_session(&mut session).await;
            }

            // The last session's FIN reaches the client a few instructions before the drops that
            // follow it, so the tally is given a moment to catch up rather than being read on the
            // heels of the loop.
            settle(|live| live < allowed).await;
        })
        .await;

        assert!(
            kept < allowed,
            "{CHURNED_SESSIONS} sessions opened and closed left {kept} bytes behind, \
         past the {allowed} a connection is allowed to keep for them: something \
         a session held is outliving it"
        );
    });
}
