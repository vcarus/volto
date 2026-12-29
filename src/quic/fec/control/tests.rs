use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use super::state::{PEER_COUNTS_FLUSH_TICKS, settling};
use super::*;
use crate::h3api::{Connection, Status};
use crate::quic::SEND_WINDOW;
use crate::quic::fec::flows::FIRST_AGE;
use crate::quic::fec::trailer::{Direction, Origin, read, verify};
use crate::quic::obfuscation::{Keys, Obfuscated};
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

/// How long any one step may take before the test fails rather than waits.
const TIMEOUT: Duration = Duration::from_secs(10);

const CEILING: Ceiling = Ceiling {
    depth: 2_000_000,
    rate: 500_000,
};

/// A connection on loopback whose client half offers the extension and whose server half offers it
/// when `fec` is set: the client's half, its QUIC connection, and the server's half.
async fn pair(fec: bool) -> (Arc<ClientConnection>, quicapi::Connection, Connection) {
    let (client, server) = crate::quic::tests::default_loopback_pair().await;
    halves(client, server, fec).await
}

/// The HTTP/3 halves of `client` and `server`, as [`pair`] returns them.
async fn halves(
    client: quicapi::Connection,
    server: quicapi::Connection,
    fec: bool,
) -> (Arc<ClientConnection>, quicapi::Connection, Connection) {
    let (client_half, server_half) = tokio::join!(
        ClientConnection::handshake(client.clone(), TIMEOUT, SEND_WINDOW, Arc::default(), true),
        Connection::handshake(server, TIMEOUT, SEND_WINDOW, Arc::default(), fec),
    );
    let client_half = client_half.expect("the client half");
    (
        Arc::new(client_half),
        client,
        server_half.expect("the server half"),
    )
}

/// The client's task on `connection`, asking for [`CEILING`] with no credentials. The caller holds
/// the connection, as the link does: the task holds it only to send a request, and the last
/// holder's drop closes it.
fn protecting(connection: &Arc<ClientConnection>, flows: &Flows) -> tokio::task::JoinHandle<()> {
    tokio::spawn(protect(
        connection.clone(),
        flows.clone(),
        CEILING,
        "localhost".to_owned(),
        Fields::new(),
    ))
}

/// Accepts the client's request on `server` and answers it 200: the stream's two halves.
async fn answered(server: &mut Connection) -> (Writer, Reader) {
    let resolver = server.accept().await.expect("a request");
    let (request, mut stream) = resolver.resolve().await.expect("an extended CONNECT");
    assert_eq!(request.protocol.as_deref(), Some(PROTOCOL));
    stream
        .respond_within(Status::OK, Fields::new())
        .await
        .expect("the response");
    stream.split()
}

/// The next message on `reader`.
async fn next(reader: &mut Reader, decoder: &mut CapsuleDecoder) -> Message {
    loop {
        if let Some((capsule_type, value)) = decoder.next_kept() {
            return Message::decode(capsule_type, value).expect("a message");
        }
        let chunk = reader
            .recv_data()
            .await
            .expect("a chunk")
            .expect("not the end");
        decoder.push(chunk);
    }
}

/// Runs the client's task with `flows` on [`pair`]'s three, which the caller holds, names flow 5
/// to it from `server`, and reads the client's first message: that message, the server's halves of
/// the stream and the task.
async fn first_report(
    connection: &Arc<ClientConnection>,
    server: &mut Connection,
    flows: &Flows,
) -> (Message, Writer, Reader, tokio::task::JoinHandle<()>) {
    let task = protecting(connection, flows);
    let (mut writer, mut reader) = tokio::time::timeout(TIMEOUT, answered(server))
        .await
        .expect("the request in time");
    writer
        .send_data_in_place(
            Message::Flow {
                number: 5,
                salt: 6,
                dormant: true,
            }
            .encode(),
        )
        .await
        .expect("the FLOW");
    let mut decoder = CapsuleDecoder::keeping(TYPES);
    let first = tokio::time::timeout(TIMEOUT, next(&mut reader, &mut decoder))
        .await
        .expect("the first REPORT in time");
    (first, writer, reader, task)
}

/// The client joins the flow the server names, reports a count of 0 with its ceiling at once, gives
/// the flow the round trip time, and drops the flow when the server ends the stream. The
/// connection goes on.
#[tokio::test]
async fn the_client_joins_the_named_flow_reports_and_lets_go_at_the_end() {
    let flows = Flows::for_tests();
    let (connection, quic, mut server) = pair(true).await;
    let (first, mut writer, mut reader, task) =
        first_report(&connection, &mut server, &flows).await;
    assert_eq!(
        first,
        Message::Report {
            repairs: 0,
            ceiling: Some(CEILING),
            dormant: true,
            peer_counts: Some(PeerCounts {
                lost: 0,
                recovered: 0,
            }),
        }
    );
    assert!(flows.join(5, 0).is_none(), "the client holds flow 5");
    // The loop's first tick gives the flow the round trip time, a fraction of a millisecond here,
    // so the age leaves its first value.
    let age = || flows.by_number(5).expect("flow 5").sender().age;
    tokio::time::timeout(TIMEOUT, async {
        while age() == FIRST_AGE {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the age from the round trip time");

    writer.reset(Code::H3_REQUEST_CANCELLED);
    reader.stop_receiving(Code::H3_REQUEST_CANCELLED);
    tokio::time::timeout(TIMEOUT, task)
        .await
        .expect("the task ends with the stream")
        .expect("the task");
    assert!(flows.join(5, 0).is_some(), "the flow was dropped");
    assert!(quic.close_reason().is_none(), "the connection goes on");
}

/// A client whose table's last flow asked the server for 7 repairs asks for 7 in the first REPORT
/// of its next flow.
#[tokio::test]
async fn the_first_report_asks_for_what_the_tables_last_flow_asked() {
    let flows = Flows::for_tests();
    flows.join(1, 0).expect("a free number").asked(7, true);
    let (connection, _, mut server) = pair(true).await;
    let (first, ..) = first_report(&connection, &mut server, &flows).await;
    assert_eq!(
        first,
        Message::Report {
            repairs: 7,
            ceiling: Some(CEILING),
            dormant: true,
            peer_counts: Some(PeerCounts {
                lost: 0,
                recovered: 0,
            }),
        }
    );
}

/// Gives `flow` the fates of the peer's sources `seqs`, of which each `lose_one_in`-th is lost.
fn arrive(flow: &Flow, seqs: std::ops::Range<u32>, lose_one_in: u32) {
    let mut receiver = flow.shared().receiver();
    for seq in seqs.filter(|seq| seq % lose_one_in != 0) {
        receiver.source(seq, &[0; 100], crate::quic::fec::now(), |_| {});
    }
}

/// How far [`asked_at`] steps the paused clock at a time.
const STEP: Duration = Duration::from_millis(1);

/// Steps the paused clock until `flow` has asked for `repairs`: when, at most [`STEP`] late.
async fn asked_at(flow: &Flow, repairs: u8) -> Instant {
    tokio::time::timeout(TIMEOUT, async {
        while flow.tally().counts().asked != repairs {
            tokio::time::sleep(STEP).await;
        }
    })
    .await
    .expect("the count asked for in time");
    Instant::now()
}

/// A client's loop on a loopback request stream, on tokio's clock paused from its start: its flow,
/// and the task, which holds the connection and both halves of the stream and returns why the loop
/// ended.
async fn paused_client_loop() -> (Arc<Flow>, tokio::task::JoinHandle<&'static str>) {
    let (flow, task, _) = paused_client_loop_in(&Flows::for_tests()).await;
    (flow, task)
}

/// [`paused_client_loop`] with its flow in `flows`, and the server's address.
async fn paused_client_loop_in(
    flows: &Flows,
) -> (Arc<Flow>, tokio::task::JoinHandle<&'static str>, SocketAddr) {
    let (connection, quic, mut server) = pair(true).await;
    let ((mut writer, mut reader), server_halves) = tokio::time::timeout(TIMEOUT, async {
        tokio::join!(requested(&connection), answered(&mut server))
    })
    .await
    .expect("the request in time");
    let flow = Arc::new(flows.join(5, 6).expect("a free number"));
    let remote = quic.remote_address();
    // The paused clock can jump ahead while a loopback packet is still in flight, so quinn's
    // timers can fire early. Only its idle timeout can end the connection, and at 30 s, with no
    // keep-alive, it lies past the virtual time of every test here. An early probe timeout only
    // sends a packet again.
    tokio::time::pause();
    let task = tokio::spawn({
        let flow = flow.clone();
        async move {
            let _held = (connection, server, server_halves);
            let mut stream = Control::new(&mut writer, &mut reader, &quic);
            stream.run(End::Client(CEILING), &flow, true).await
        }
    });
    (flow, task, remote)
}

/// Gives `flow` ten more of the peer's sources from `next` on after each half [`SETTLING_PERIOD`],
/// `times` times: the sequence number after the last.
async fn trickle(flow: &Flow, mut next: u32, times: usize) -> u32 {
    for _ in 0..times {
        tokio::time::sleep(SETTLING_PERIOD / 2).await;
        arrive(flow, next..next + 10, 10);
        next += 10;
    }
    next
}

/// How often the loop of `flow` read its rule.
fn readings(flow: &Flow) -> usize {
    flow.shared().readings.load(Ordering::Relaxed)
}

/// A joined flow takes the server's address at its loop's first tick. Once the table forgot it,
/// a later tick does not take it back.
#[tokio::test]
async fn a_forgotten_address_is_not_taken_back_at_a_later_tick() {
    let flows = Flows::for_tests();
    let (_flow, task, remote) = paused_client_loop_in(&flows).await;
    tokio::time::timeout(TIMEOUT, async {
        while flows.by_peer(remote).is_none() {
            tokio::time::sleep(STEP).await;
        }
    })
    .await
    .expect("the address at the first tick");
    flows.forget_peer(remote);
    tokio::time::sleep(PERIOD * 3).await;
    assert!(flows.by_peer(remote).is_none());
    // A loop that had ended would hold the assertion above with no later tick run. The reason it
    // gives says why it ended.
    if task.is_finished() {
        let ended = task.await.expect("the loop's task");
        panic!("the loop ended before its later ticks: {ended}");
    }
    task.abort();
}

/// A flow that receives nothing is read once a [`PERIOD`], as an idle connection was before the
/// faster tick existed.
#[tokio::test]
async fn a_flow_that_receives_nothing_is_read_once_a_period() {
    let (flow, task) = paused_client_loop().await;
    tokio::time::sleep(PERIOD * 10).await;
    let read = readings(&flow);
    assert!((10..=11).contains(&read), "{read}");
    task.abort();
}

/// A flow that starts receiving after a silence is read every [`SETTLING_PERIOD`] from the first
/// [`PERIOD`] tick that saw a new source, while new ones go on arriving.
#[tokio::test]
async fn a_flow_that_starts_receiving_is_read_every_settling_period() {
    let (flow, task) = paused_client_loop().await;
    tokio::time::sleep(PERIOD * 5 / 2).await;
    assert_eq!(readings(&flow), 4, "two at the start, one a period after");
    // Few enough that the rule does not answer: about 300 settle.
    arrive(&flow, 0..70, 10);
    let next = trickle(&flow, 70, 11).await;
    let from = readings(&flow);
    trickle(&flow, next, 20).await;
    assert_eq!(readings(&flow) - from, 10, "ten in the second after");
    task.abort();
}

/// The rule's answer now, without counting as one of the loop's readings.
fn peek(flow: &Flow) -> Option<u8> {
    let answer = flow.reading().repairs;
    flow.shared().readings.fetch_sub(1, Ordering::Relaxed);
    answer
}

/// A flow that receives 10 sources a [`SETTLING_PERIOD`] from its start, just above
/// [`SETTLING_SOURCES`] and too few for any to settle within one tick, is read every
/// [`SETTLING_PERIOD`] until its rule answers, and the first answer is asked for within a
/// [`SETTLING_PERIOD`] of the fates that made it.
///
/// Each batch arrives half a period after a tick, at a fixed instant: a sleep rounds up to the
/// timer's millisecond, and sleeps of their own would drift onto a tick before the rule answers.
#[tokio::test]
async fn a_flow_receiving_slowly_from_its_start_is_read_every_settling_period() {
    let (flow, task) = paused_client_loop().await;
    let start = Instant::now();
    let mut next = 0;
    let answer = loop {
        let halves = 2 * next / 10 + 1;
        tokio::time::sleep_until(start + SETTLING_PERIOD * halves / 2).await;
        arrive(&flow, next..next + 10, 10);
        next += 10;
        if let Some(answer) = peek(&flow) {
            break answer;
        }
    };
    assert_ne!(answer, 0);
    let fed = Instant::now();
    let ticks = (fed - start).as_millis() / SETTLING_PERIOD.as_millis() + 1;
    assert_eq!(readings(&flow), usize::try_from(ticks).expect("fits"));
    let answered = asked_at(&flow, answer).await;
    assert!(answered - fed <= SETTLING_PERIOD, "{:?}", answered - fed);
    task.abort();
}

/// On a flow that is receiving, the rule's first answer is asked for within a
/// [`SETTLING_PERIOD`]; from then on the rule is read once a [`PERIOD`].
#[tokio::test]
async fn the_first_answer_is_asked_for_within_a_settling_period_then_once_a_period() {
    let (flow, task) = paused_client_loop().await;
    arrive(&flow, 0..70, 10);
    let next = trickle(&flow, 70, 4).await;
    arrive(&flow, next..700, 10);
    let first = flow.reading().repairs.expect("enough fates to answer");
    assert_ne!(first, 0);
    let fed = Instant::now();
    let answered = asked_at(&flow, first).await;
    assert!(answered - fed <= SETTLING_PERIOD, "{:?}", answered - fed);

    arrive(&flow, 700..3000, 3);
    let second = flow.reading().repairs.expect("an answer");
    assert_ne!(second, first);
    let after = asked_at(&flow, second).await - answered;
    assert!(after.abs_diff(PERIOD) <= STEP, "{after:?}");
    task.abort();
}

/// A flow whose peer sends 8 datagrams a second, too few for its rule to answer within a minute,
/// is read once a [`PERIOD`], though a newer source arrived before each tick.
#[tokio::test]
async fn a_flow_receiving_8_datagrams_a_second_is_read_once_a_period() {
    let (flow, task) = paused_client_loop().await;
    for seq in 1..=80 {
        tokio::time::sleep(PERIOD / 8).await;
        arrive(&flow, seq..seq + 1, 10);
    }
    let read = readings(&flow);
    assert!((10..=12).contains(&read), "{read}");
    task.abort();
}

/// The advance of the newest source is counted modulo the sequence space, and from the flow's
/// first source, 0, when none arrived before.
#[test]
fn the_settling_rate_is_read_across_the_wrap() {
    let last = (1 << crate::fec::SEQ_BITS) - 1;
    assert!(settling(Some(last - 3), Some(4), SETTLING_PERIOD));
    assert!(!settling(Some(last - 3), Some(3), SETTLING_PERIOD));
    assert!(settling(None, Some(79), PERIOD));
    assert!(!settling(None, Some(78), PERIOD));
    assert!(!settling(None, None, SETTLING_PERIOD));
}

/// A client whose table holds flow 0 for a connection to an earlier server process, against a
/// server process that numbers from 0 and, as the server does, refuses a request with 409 while
/// the connection's one flow is open: the client ends the request on which the server named 0 in
/// order, asks again on the same connection, and joins the number the server names next.
///
/// The server takes up the next request before it lets the first `serve` see the end of its
/// stream, an order the real server can take too: its request tasks run on several threads, and a
/// lost packet can hold the end back. Only an end in order, which waits for the server's own end,
/// keeps the next request from meeting the first flow still open.
#[tokio::test]
async fn a_client_that_holds_the_named_number_asks_again_and_joins_the_next() {
    let flows = Flows::for_tests();
    let _earlier = flows.join(0, 0).expect("a free number");
    let (client, server_quic) = crate::quic::tests::default_loopback_pair().await;
    let (connection, _, mut server) = halves(client, server_quic.clone(), true).await;
    let task = protecting(&connection, &flows);
    let server_flows = Flows::for_tests();
    let (writer, reader) = tokio::time::timeout(TIMEOUT, answered(&mut server))
        .await
        .expect("a request in time");
    let flow = server_flows.assign().expect("a free number");
    assert_eq!(flow.number(), 0);
    let open = AtomicBool::new(true);
    let first = async {
        serve(flow, writer, reader, &server_quic).await;
        open.store(false, Ordering::Release);
    };
    tokio::pin!(first);
    let next = server.accept();
    tokio::pin!(next);
    let mut served = false;
    let next = tokio::time::timeout(TIMEOUT, async {
        loop {
            tokio::select! {
                biased;
                next = &mut next => break next,
                () = &mut first, if !served => served = true,
            }
        }
    })
    .await
    .expect("a request in time")
    .expect("a request");
    let (request, mut stream) = next.resolve().await.expect("an extended CONNECT");
    assert_eq!(request.protocol.as_deref(), Some(PROTOCOL));
    if open.load(Ordering::Acquire) {
        let _ = stream.respond_within(Status::CONFLICT, Fields::new()).await;
    } else {
        stream
            .respond_within(Status::OK, Fields::new())
            .await
            .expect("the response");
        let (writer, reader) = stream.split();
        let flow = server_flows.assign().expect("a free number");
        assert_eq!(flow.number(), 1);
        let server_quic = server_quic.clone();
        tokio::spawn(async move { serve(flow, writer, reader, &server_quic).await });
    }
    tokio::time::timeout(TIMEOUT, async {
        while flows.by_number(1).is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the client joins flow 1");
    assert!(!task.is_finished(), "the client's loop runs");
}

/// Answers the next request on `server` with `messages`, then reads until the client ends its half
/// and ends the server's, as `serve` does.
async fn name(server: &mut Connection, messages: &[Message]) {
    let (mut writer, mut reader) = answered(server).await;
    for &message in messages {
        let _ = writer.send_data_in_place(message.encode()).await;
    }
    while let Ok(Some(_)) = reader.recv_data().await {}
    let _ = writer.finish();
}

/// Whether a request arrives on `server` within 300 ms.
async fn asked_again(server: &mut Connection) -> bool {
    tokio::time::timeout(Duration::from_millis(300), server.accept())
        .await
        .is_ok()
}

/// A number the client cannot join ends the extension, not the connection. A server that names a
/// number the client holds on every request is asked [`TRIES`] times and no more.
#[tokio::test]
async fn a_number_that_cannot_be_joined_ends_only_the_extension() {
    let (connection, quic, mut server) = pair(true).await;
    let flows = Flows::for_tests();
    let _taken = flows.join(9, 0).expect("a free number");
    let task = protecting(&connection, &flows);
    for _ in 0..TRIES {
        let held = Message::Flow {
            number: 9,
            salt: 0,
            dormant: true,
        };
        tokio::time::timeout(TIMEOUT, name(&mut server, &[held]))
            .await
            .expect("each request in time");
    }
    tokio::time::timeout(TIMEOUT, task)
        .await
        .expect("the task ends")
        .expect("the task");
    assert!(!asked_again(&mut server).await, "no request after the last");
    assert!(quic.close_reason().is_none(), "the connection goes on");
}

/// A server that sends a REPORT first, names a number of 2048 or more, or names no flow within
/// [`PATIENCE`] is asked once: the client ends the extension and sends no other request.
#[tokio::test]
async fn only_a_held_number_is_asked_for_again() {
    let report = Message::Report {
        repairs: 0,
        ceiling: None,
        dormant: false,
        peer_counts: None,
    };
    let beyond = |number| Message::Flow {
        number,
        salt: 0,
        dormant: true,
    };
    let firsts = [
        Some(report),
        Some(beyond(u64::from(FLOWS))),
        Some(beyond(1 << 20)),
        // Waits out `PATIENCE` on tokio's clock, paused from then on.
        None,
    ];
    for first in firsts {
        let (connection, _, mut server) = pair(true).await;
        let task = protecting(&connection, &Flows::for_tests());
        let (mut writer, _reader) = tokio::time::timeout(TIMEOUT, answered(&mut server))
            .await
            .expect("the request in time");
        match first {
            Some(message) => writer
                .send_data_in_place(message.encode())
                .await
                .expect("the message"),
            None => tokio::time::pause(),
        }
        tokio::time::timeout(PATIENCE + TIMEOUT, task)
            .await
            .expect("the task ends")
            .expect("the task");
        assert!(!asked_again(&mut server).await, "{first:?}");
    }
}

/// Against a server whose SETTINGS do not offer the extension the client sends no request.
#[tokio::test]
async fn a_client_asks_nothing_of_a_server_that_does_not_offer() {
    let (connection, _, mut server) = pair(false).await;
    let task = protecting(&connection, &Flows::for_tests());
    tokio::time::timeout(TIMEOUT, task)
        .await
        .expect("the task ends")
        .expect("the task");
    let request = tokio::time::timeout(Duration::from_millis(300), server.accept()).await;
    assert!(request.is_err(), "no request arrived");
}

/// A client's socket, under its mask, that counts the datagrams that arrive with a trailer under
/// `keys` and the keys of what the server sends on one flow, and passes everything on.
struct Counting {
    inner: Arc<dyn AsyncUdpSocket>,
    keys: Arc<Keys>,
    from_server: Direction,
    framed: AtomicUsize,
}

impl fmt::Debug for Counting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Counting")
    }
}

impl AsyncUdpSocket for Counting {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = std::task::ready!(self.inner.poll_recv(cx, bufs, metas))?;
        for (meta, buf) in metas.iter().zip(bufs.iter()).take(count) {
            let framed = buf[..meta.len]
                .chunks(meta.stride.max(1))
                .filter(|datagram| {
                    read(&self.keys, datagram)
                        .is_some_and(|fields| verify(&self.from_server, datagram, fields))
                })
                .count();
            self.framed.fetch_add(framed, Ordering::Relaxed);
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// A loopback connection whose server's socket is masked under `keys` and protects `flows`, as
/// `Server::bind` builds it, and whose client is masked with no layer of its own and counts what
/// arrives framed by the server for the flow of `salt`: [`pair`]'s three, the server's QUIC
/// connection and the client's socket.
async fn protected_pair(
    keys: &Arc<Keys>,
    flows: &Flows,
    salt: u64,
) -> (
    Arc<ClientConnection>,
    quicapi::Connection,
    Connection,
    quicapi::Connection,
    Arc<Counting>,
) {
    let (server_config, mut client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    client_config.initial_dst_cid_provider(keys.first_ids());
    let runtime = quicapi::default_runtime().expect("a runtime");
    let socket = || {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
        runtime
            .wrap_udp_socket(socket)
            .expect("the runtime's socket")
    };
    let (masked, own) = Obfuscated::server(
        crate::quic::unbatch::unbatched(socket()),
        keys.clone(),
        Some(flows.clone()),
    )
    .expect("the layer");
    let server = quicapi::Endpoint::new_with_abstract_socket(
        crate::quic::cid::endpoint_config(Some(own)),
        Some(server_config),
        Arc::new(masked),
        runtime.clone(),
    )
    .expect("the server's endpoint");
    let counting = Arc::new(Counting {
        inner: socket(),
        keys: keys.clone(),
        from_server: Direction::new(keys, salt, Origin::Server),
        framed: AtomicUsize::new(0),
    });
    let mut client = quicapi::Endpoint::new_with_abstract_socket(
        keys.client_endpoint_config(),
        None,
        Arc::new(Obfuscated::client(counting.clone(), keys.clone(), None)),
        runtime.clone(),
    )
    .expect("the client's endpoint");
    client.set_default_client_config(client_config);
    let addr = server.local_addr().expect("the server's address");
    let (connection, accepted) = tokio::join!(
        client.connect(addr, "localhost").expect("start connecting"),
        async {
            server
                .accept()
                .await
                .expect("an incoming connection")
                .await
                .expect("the server side of the handshake")
        }
    );
    let quic = connection.expect("the client side of the handshake");
    let (connection, quic, server_half) = halves(quic, accepted.clone(), true).await;
    (connection, quic, server_half, accepted, counting)
}

/// The client's side of an answered request on `connection`: the writer and the reader.
async fn requested(connection: &ClientConnection) -> (Writer, Reader) {
    let request = connection
        .extended_connect(PROTOCOL, "localhost", PATH, &Fields::new())
        .await
        .expect("the request");
    let answered = request.response.response().await.expect("the response");
    (request.writer, answered.tunnel.expect("a 200"))
}

/// The server sends nothing framed before the client's first REPORT, which the client sends once it
/// holds the flow: a client without the flow would hand a framed datagram up with its trailer, and
/// its QUIC would discard it. The client here never joins. It writes on the stream, so the server
/// acknowledges, and only its REPORT turns the trailer on.
#[tokio::test]
async fn the_server_frames_nothing_before_the_clients_first_report() {
    let keys = Arc::new(Keys::derive(&[7; crate::config::OBFUSCATION_KEY_LEN]));
    let flows = Flows::new(
        keys.clone(),
        crate::fec::MAX_DATAGRAM + super::super::TRAILER_LEN,
    );
    // Registered first, as the server registers before its 200.
    let flow = flows.assign().expect("a free number");
    let (number, salt) = (u64::from(flow.number()), flow.salt());
    let (connection, _quic, mut server, server_quic, counting) =
        protected_pair(&keys, &flows, salt).await;
    let ((mut writer, mut reader), (server_writer, server_reader)) =
        tokio::time::timeout(TIMEOUT, async {
            tokio::join!(requested(&connection), answered(&mut server))
        })
        .await
        .expect("the request in time");
    tokio::spawn(async move { serve(flow, server_writer, server_reader, &server_quic).await });
    let mut decoder = CapsuleDecoder::keeping(TYPES);
    let first = tokio::time::timeout(TIMEOUT, next(&mut reader, &mut decoder))
        .await
        .expect("the FLOW in time");
    assert_eq!(
        first,
        Message::Flow {
            number,
            salt,
            dormant: true,
        }
    );

    // A FLOW from the client is passed over, and its packets are acknowledged.
    let flow_again = Message::Flow {
        number: 0,
        salt: 0,
        dormant: false,
    };
    for _ in 0..60 {
        writer
            .send_data_in_place(flow_again.encode())
            .await
            .expect("a write");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(counting.framed.load(Ordering::Relaxed), 0);

    writer
        .send_data_in_place(
            Message::Report {
                repairs: 0,
                ceiling: None,
                dormant: false,
                peer_counts: None,
            }
            .encode(),
        )
        .await
        .expect("the REPORT");
    tokio::time::timeout(TIMEOUT, async {
        while counting.framed.load(Ordering::Relaxed) == 0 {
            let _ = writer.send_data_in_place(flow_again.encode()).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a framed datagram after the REPORT");
}

/// A REPORT coalesced behind FLOW in the same DATA chunk is applied immediately when `Control::run`
/// starts, without waiting for another read on the stream.
#[tokio::test]
async fn report_coalesced_behind_flow_is_applied_immediately() {
    let (connection, _quic, mut server) = pair(true).await;
    let flows = Flows::for_tests();
    let task = protecting(&connection, &flows);
    let (mut writer, _reader) = tokio::time::timeout(TIMEOUT, answered(&mut server))
        .await
        .expect("the request in time");

    let mut both = Message::Flow {
        number: 5,
        salt: 6,
        dormant: true,
    }
    .encode();
    let report = Message::Report {
        repairs: 16,
        ceiling: None,
        dormant: false,
        peer_counts: None,
    }
    .encode();
    both.extend_from_slice(&report[crate::h3api::DATA_HEADER_ROOM..]);
    writer
        .send_data_in_place(both)
        .await
        .expect("coalesced FLOW and REPORT");

    tokio::time::timeout(TIMEOUT, async {
        loop {
            if flows
                .by_number(5)
                .is_some_and(|shared| shared.sender().repairs == 16)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("coalesced REPORT applied without a second chunk");

    drop(writer);
    drop(connection);
    let _ = task.await;
}

/// A legacy peer that omits the dormant flag (2-varint `FLOW` from an older server, or 3-varint
/// `REPORT` from an older client) keeps both `sending_framed` and `receiving_framed` true even
/// after settled `Report { repairs: 0 }`, and never emits a `FRAMING` capsule.
#[tokio::test]
async fn legacy_peer_without_dormant_flag_stays_framed_at_zero_repairs() {
    // Legacy server (2-varint FLOW, dormant = false) against new client.
    let client_flows = Flows::for_tests();
    let (connection, _quic, mut server) = pair(true).await;
    let task = protecting(&connection, &client_flows);
    let (mut writer, mut reader) = tokio::time::timeout(TIMEOUT, answered(&mut server))
        .await
        .expect("request in time");
    writer
        .send_data_in_place(
            Message::Flow {
                number: 5,
                salt: 6,
                dormant: false,
            }
            .encode(),
        )
        .await
        .expect("legacy FLOW");
    let mut decoder = CapsuleDecoder::keeping(TYPES);
    let first = tokio::time::timeout(TIMEOUT, next(&mut reader, &mut decoder))
        .await
        .expect("first REPORT");
    assert_eq!(
        first,
        Message::Report {
            repairs: 0,
            ceiling: Some(CEILING),
            dormant: true,
            peer_counts: Some(PeerCounts {
                lost: 0,
                recovered: 0,
            }),
        }
    );
    writer
        .send_data_in_place(
            Message::Report {
                repairs: 0,
                ceiling: None,
                dormant: false,
                peer_counts: None,
            }
            .encode(),
        )
        .await
        .expect("server REPORT 0");
    let no_framing =
        tokio::time::timeout(Duration::from_millis(300), next(&mut reader, &mut decoder)).await;
    assert!(
        no_framing.is_err(),
        "client must not send FRAMING to legacy server"
    );
    let shared = client_flows.by_number(5).expect("flow 5");
    assert!(shared.is_sending_framed());
    assert!(shared.is_receiving_framed());
    drop(writer);
    drop(connection);
    let _ = task.await;

    // Legacy client (3-varint REPORT, dormant = false) against new server.
    let server_flows = Flows::for_tests();
    let (client, server_quic) = crate::quic::tests::default_loopback_pair().await;
    let (connection, _quic, mut server) = halves(client, server_quic.clone(), true).await;
    let ((mut writer, mut reader), (server_writer, server_reader)) =
        tokio::time::timeout(TIMEOUT, async {
            tokio::join!(requested(&connection), answered(&mut server))
        })
        .await
        .expect("request in time");
    let flow = server_flows.assign().expect("free number");
    let number = flow.number();
    let server_task = tokio::spawn(async move {
        serve(flow, server_writer, server_reader, &server_quic).await;
    });
    let mut decoder = CapsuleDecoder::keeping(TYPES);
    let announced = tokio::time::timeout(TIMEOUT, next(&mut reader, &mut decoder))
        .await
        .expect("FLOW");
    assert!(matches!(announced, Message::Flow { dormant: true, .. }));
    let legacy_report = Message::Report {
        repairs: 0,
        ceiling: Some(CEILING),
        dormant: false,
        peer_counts: None,
    };
    // Initial setup REPORT plus a second settled REPORT(0), both without the dormant bit.
    for _ in 0..2 {
        writer
            .send_data_in_place(legacy_report.encode())
            .await
            .expect("legacy REPORT");
    }
    let no_framing =
        tokio::time::timeout(Duration::from_millis(300), next(&mut reader, &mut decoder)).await;
    assert!(
        no_framing.is_err(),
        "server must not send FRAMING to legacy client"
    );
    let shared = server_flows.by_number(number).expect("server flow");
    assert!(shared.is_sending_framed());
    assert!(shared.is_receiving_framed());
    drop(writer);
    drop(connection);
    let _ = server_task.await;
}

/// Symmetric dormant control handshake: `Report(0)` pauses outgoing framing and sends `Paused`;
/// incoming `Paused` waits two `PERIOD` ticks before disabling `receiving_framed`; `Wake` cancels
/// drain, re-enables receiving, resets the sliding fate window while preserving settled counts,
/// and replies with `Ready` alone, leaving the count and the table's memory at the rule's last
/// answer; a non-zero `Report` while dormant sends `Wake` and waits for `Ready` before re-enabling
/// outgoing framing.
#[tokio::test]
async fn dormant_pause_drain_and_wake_ready_handshake() {
    let flows = Flows::for_tests();
    let (connection, quic, mut server) = pair(true).await;
    let ((mut client_writer, mut client_reader), (mut server_writer, mut server_reader)) =
        tokio::time::timeout(TIMEOUT, async {
            tokio::join!(requested(&connection), answered(&mut server))
        })
        .await
        .expect("request in time");
    let flow = Arc::new(flows.join(5, 6).expect("free number"));
    // Seed clean settled fates so the rule answers Some(0) and we verify both settled_zero_reported
    // and Wake preserving cumulative settled counts while resetting the sliding window.
    arrive(&flow, 0..700, 10_000);
    let settled_before = flow.tally().counts().sources_arrived;
    assert!(settled_before > 500);

    tokio::time::pause();
    let task = tokio::spawn({
        let flow = flow.clone();
        async move {
            let mut stream = Control::new(&mut client_writer, &mut client_reader, &quic);
            stream.run(End::Client(CEILING), &flow, true).await
        }
    });
    let mut decoder = CapsuleDecoder::keeping(TYPES);
    let first = tokio::time::timeout(TIMEOUT, next(&mut server_reader, &mut decoder))
        .await
        .expect("initial REPORT");
    assert_eq!(
        first,
        Message::Report {
            repairs: 0,
            ceiling: Some(CEILING),
            dormant: true,
            peer_counts: Some(PeerCounts {
                lost: 0,
                recovered: 0,
            }),
        }
    );

    // First tick settles at R = 0 and sends a second REPORT(0) even though first_ask() was 0.
    let settled_zero = tokio::time::timeout(TIMEOUT, next(&mut server_reader, &mut decoder))
        .await
        .expect("settled zero REPORT");
    assert_eq!(
        settled_zero,
        Message::Report {
            repairs: 0,
            ceiling: Some(CEILING),
            dormant: true,
            peer_counts: Some(PeerCounts {
                lost: 0,
                recovered: 0,
            }),
        }
    );

    // Server reports R = 0 -> client pauses outgoing framing and sends Paused.
    server_writer
        .send_data_in_place(
            Message::Report {
                repairs: 0,
                ceiling: None,
                dormant: false,
                peer_counts: None,
            }
            .encode(),
        )
        .await
        .expect("REPORT 0");
    let paused = tokio::time::timeout(TIMEOUT, next(&mut server_reader, &mut decoder))
        .await
        .expect("Paused");
    assert_eq!(paused, Message::Framing(Framing::Paused));
    assert!(!flow.shared().is_sending_framed());
    assert!(!flows.any_sending());

    // Tick is already at PERIOD (1 s) because the rule answered Some(0). Send Paused from server.
    server_writer
        .send_data_in_place(Message::Framing(Framing::Paused).encode())
        .await
        .expect("server Paused");
    // Wait past one PERIOD tick: still draining.
    tokio::time::sleep(PERIOD + Duration::from_millis(100)).await;
    assert!(
        flow.shared().is_receiving_framed(),
        "still draining after 1 tick"
    );
    // Wait past the second PERIOD tick: drain completes and receiving turns off.
    tokio::time::sleep(PERIOD).await;
    assert!(!flow.shared().is_receiving_framed());
    assert!(!flows.any_receiving());

    // Server sends Wake -> client re-enables receiving, resets window, preserves cumulative
    // settled counts, and replies with Ready. It asks for no count of its own: the rule's last
    // answer stays in force and in the table until the reset window answers again.
    server_writer
        .send_data_in_place(Message::Framing(Framing::Wake).encode())
        .await
        .expect("server Wake");
    let ready = tokio::time::timeout(TIMEOUT, next(&mut server_reader, &mut decoder))
        .await
        .expect("client Ready");
    assert_eq!(ready, Message::Framing(Framing::Ready));
    let no_report = tokio::time::timeout(
        Duration::from_millis(300),
        next(&mut server_reader, &mut decoder),
    )
    .await;
    assert!(no_report.is_err(), "no REPORT after Ready: {no_report:?}");
    assert_eq!(flow.first_ask(), 0, "the table remembers the rule's answer");
    assert!(flow.shared().is_receiving_framed());
    assert!(flows.any_receiving());
    assert_eq!(flow.reading().repairs, None, "sliding fate window reset");
    assert_eq!(
        flow.tally().counts().sources_arrived,
        settled_before,
        "cumulative settled count preserved"
    );

    // Server sends non-zero REPORT while client is Dormant -> client sends Wake and stays
    // unframed until Ready arrives.
    server_writer
        .send_data_in_place(
            Message::Report {
                repairs: 8,
                ceiling: None,
                dormant: false,
                peer_counts: None,
            }
            .encode(),
        )
        .await
        .expect("server REPORT 8");
    let wake = tokio::time::timeout(TIMEOUT, next(&mut server_reader, &mut decoder))
        .await
        .expect("client Wake");
    assert_eq!(wake, Message::Framing(Framing::Wake));
    assert!(
        !flow.shared().is_sending_framed(),
        "must not frame before Ready arrives"
    );

    server_writer
        .send_data_in_place(Message::Framing(Framing::Ready).encode())
        .await
        .expect("server Ready");
    tokio::time::timeout(TIMEOUT, async {
        while !flow.shared().is_sending_framed() {
            tokio::time::sleep(STEP).await;
        }
    })
    .await
    .expect("client resumes framing after Ready");
    assert!(flows.any_sending());

    task.abort();
    drop(connection);
    drop(server);
}

/// The server's receiving end after a client's `Wake`: it replies with `Ready` alone, and once the
/// reset window settles at zero again it sends that zero again even though its last ask was
/// already zero, so the client's sender pauses a second time (D166 addendum 2026-12-24).
#[tokio::test]
async fn the_server_reports_a_settled_zero_again_after_a_wake() {
    let server_flows = Flows::for_tests();
    let (client, server_quic) = crate::quic::tests::default_loopback_pair().await;
    let (connection, _quic, mut server) = halves(client, server_quic.clone(), true).await;
    let ((mut writer, mut reader), (mut server_writer, mut server_reader)) =
        tokio::time::timeout(TIMEOUT, async {
            tokio::join!(requested(&connection), answered(&mut server))
        })
        .await
        .expect("request in time");
    let flow = Arc::new(server_flows.assign().expect("free number"));
    arrive(&flow, 0..700, 10_000);

    tokio::time::pause();
    let task = tokio::spawn({
        let flow = flow.clone();
        async move {
            let mut stream = Control::new(&mut server_writer, &mut server_reader, &server_quic);
            stream.run(End::Server, &flow, false).await
        }
    });
    writer
        .send_data_in_place(
            Message::Report {
                repairs: 0,
                ceiling: Some(CEILING),
                dormant: true,
                peer_counts: None,
            }
            .encode(),
        )
        .await
        .expect("client setup REPORT");
    let zero = Message::Report {
        repairs: 0,
        ceiling: None,
        dormant: false,
        peer_counts: None,
    };
    let mut decoder = CapsuleDecoder::keeping(TYPES);
    let first = tokio::time::timeout(TIMEOUT, next(&mut reader, &mut decoder))
        .await
        .expect("server settled REPORT");
    assert_eq!(first, zero);

    writer
        .send_data_in_place(Message::Framing(Framing::Wake).encode())
        .await
        .expect("client Wake");
    let ready = tokio::time::timeout(TIMEOUT, next(&mut reader, &mut decoder))
        .await
        .expect("server Ready");
    assert_eq!(ready, Message::Framing(Framing::Ready));
    let no_report =
        tokio::time::timeout(Duration::from_millis(300), next(&mut reader, &mut decoder)).await;
    assert!(no_report.is_err(), "no REPORT after Ready: {no_report:?}");

    arrive(&flow, 700..1400, 10_000);
    let again = tokio::time::timeout(TIMEOUT, next(&mut reader, &mut decoder))
        .await
        .expect("server settled REPORT after the wake");
    assert_eq!(again, zero);

    task.abort();
    drop(connection);
    drop(server);
}

/// While a flow is in `SendMode::Dormant`, its 1 s `PERIOD` tick must not call `quic.stats()` when
/// a D158 silence ticket is open, because `stats()` invokes `Controller::window()` and steals the
/// ticket from quinn's transmit driver (FM-B1).
#[tokio::test]
async fn dormant_tick_does_not_consume_open_silence_ticket() {
    let mut client_transport = quicapi::TransportConfig::default();
    client_transport.congestion_controller_factory(Arc::new(crate::congestion::BbrConfig));
    let (server_config, mut client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    client_config.transport_config(Arc::new(client_transport));
    let server_ep = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
        .expect("bind server");
    let addr = server_ep.local_addr().expect("server addr");
    let accept = tokio::spawn(async move {
        server_ep
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake")
    });
    let mut client_ep =
        quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("bind client");
    client_ep.set_default_client_config(client_config);
    let client_quic = client_ep
        .connect(addr, "localhost")
        .expect("connect")
        .await
        .expect("client handshake");
    let server_quic = accept.await.expect("accept task");

    let watch = crate::congestion::watch_of(&client_quic).expect("bbr watch");
    let (connection, quic, mut server) = halves(client_quic, server_quic, true).await;
    let ((mut client_writer, mut client_reader), (mut server_writer, mut server_reader)) =
        tokio::time::timeout(TIMEOUT, async {
            tokio::join!(requested(&connection), answered(&mut server))
        })
        .await
        .expect("request in time");
    let flows = Flows::for_tests();
    let flow = Arc::new(flows.join(5, 6).expect("free number"));
    arrive(&flow, 0..700, 10_000);

    tokio::time::pause();
    let task = tokio::spawn({
        let flow = flow.clone();
        async move {
            let mut stream = Control::new(&mut client_writer, &mut client_reader, &quic);
            stream.run(End::Client(CEILING), &flow, true).await
        }
    });
    let mut decoder = CapsuleDecoder::keeping(TYPES);
    let _ = tokio::time::timeout(TIMEOUT, next(&mut server_reader, &mut decoder))
        .await
        .expect("initial REPORT");
    let _ = tokio::time::timeout(TIMEOUT, next(&mut server_reader, &mut decoder))
        .await
        .expect("settled zero REPORT");

    // Server reports R = 0 so the client enters SendMode::Dormant.
    server_writer
        .send_data_in_place(
            Message::Report {
                repairs: 0,
                ceiling: None,
                dormant: false,
                peer_counts: None,
            }
            .encode(),
        )
        .await
        .expect("REPORT 0");
    let paused = tokio::time::timeout(TIMEOUT, next(&mut server_reader, &mut decoder))
        .await
        .expect("Paused");
    assert_eq!(paused, Message::Framing(Framing::Paused));
    assert!(!flow.shared().is_sending_framed());

    // Let the QUIC ACK for `Paused` settle before opening the test silence ticket so quinn's own
    // transmit driver is idle when the dormant 1 s PERIOD tick fires.
    tokio::time::sleep(Duration::from_millis(100)).await;
    watch.open_ticket_for_test();
    assert!(watch.has_open_ticket());
    tokio::time::sleep(PERIOD).await;
    assert!(
        watch.has_open_ticket(),
        "dormant PERIOD tick must not consume an open D158 silence ticket via quic.stats()"
    );

    task.abort();
    drop(connection);
    drop(server);
}

/// Once incoming framing is disabled (`RecvMode::Unframed`), `Control::run` must not keep calling
/// `flow.reading()`. Otherwise pre-dormancy clean fates age out after 60 s `MAX_AGE`, leaving a
/// stale lossy tail that emits a spurious non-zero `Report` and wakes the dormant peer (Q2-B1).
#[tokio::test]
async fn unframed_dormant_receiver_does_not_poll_stale_fates() {
    let flows = Flows::for_tests();
    let mut server_transport = quicapi::TransportConfig::default();
    server_transport.max_idle_timeout(Some(Duration::from_secs(120).try_into().expect("timeout")));
    let mut client_transport = quicapi::TransportConfig::default();
    client_transport.max_idle_timeout(Some(Duration::from_secs(120).try_into().expect("timeout")));
    let (server_config, mut client_config) = crate::quic::tests::loopback_configs(server_transport);
    client_config.transport_config(Arc::new(client_transport));
    let server_ep = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
        .expect("bind server");
    let addr = server_ep.local_addr().expect("server addr");
    let accept = tokio::spawn(async move {
        server_ep
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake")
    });
    let mut client_ep =
        quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("bind client");
    client_ep.set_default_client_config(client_config);
    let client = client_ep
        .connect(addr, "localhost")
        .expect("connect")
        .await
        .expect("client handshake");
    let server_quic = accept.await.expect("accept task");
    let (connection, quic, mut server) = halves(client, server_quic, true).await;
    let ((mut client_writer, mut client_reader), (mut server_writer, mut server_reader)) =
        tokio::time::timeout(TIMEOUT, async {
            tokio::join!(requested(&connection), answered(&mut server))
        })
        .await
        .expect("request in time");
    let flow = Arc::new(flows.join(5, 6).expect("free number"));

    tokio::time::pause();
    // Seed 1400 clean fates at t = 0, then 648 fates with ~3% loss at t = 40 s. Combined loss over
    // the 2048-fate window is ~0.9%, so the rule answers Some(0), while the 648-fate tail alone
    // answers Some(4) once the t = 0 fates expire after 60 s MAX_AGE.
    arrive(&flow, 1..1401, 10_000);
    tokio::time::sleep(Duration::from_secs(40)).await;
    arrive(&flow, 1401..2049, 32);
    assert_eq!(flow.reading().repairs, Some(0));

    let task = tokio::spawn({
        let flow = flow.clone();
        async move {
            let mut stream = Control::new(&mut client_writer, &mut client_reader, &quic);
            stream.run(End::Client(CEILING), &flow, true).await
        }
    });
    let mut decoder = CapsuleDecoder::keeping(TYPES);
    let _ = tokio::time::timeout(TIMEOUT, next(&mut server_reader, &mut decoder))
        .await
        .expect("initial REPORT");
    let settled = tokio::time::timeout(TIMEOUT, next(&mut server_reader, &mut decoder))
        .await
        .expect("settled zero REPORT");
    let expected_lost = flow.recv_counters().1;
    assert_eq!(
        settled,
        Message::Report {
            repairs: 0,
            ceiling: Some(CEILING),
            dormant: true,
            peer_counts: Some(PeerCounts {
                lost: expected_lost,
                recovered: 0,
            }),
        }
    );

    // Server sends Paused; after 2 PERIOD ticks the client disables incoming framing.
    server_writer
        .send_data_in_place(Message::Framing(Framing::Paused).encode())
        .await
        .expect("server Paused");
    tokio::time::sleep(PERIOD * 2 + Duration::from_millis(100)).await;
    assert!(
        !flow.shared().is_receiving_framed(),
        "receiver should be unframed after 2 drain ticks"
    );
    let readings_at_unframed = readings(&flow);

    // Advance 25 s past the 60 s MAX_AGE of the t = 0 clean fates. Only the 648 lossy fates from
    // t = 40 s remain in `Fates`, which would return Some(4) if polled.
    let spurious = tokio::time::timeout(
        Duration::from_secs(25),
        next(&mut server_reader, &mut decoder),
    )
    .await;
    assert!(
        spurious.is_err(),
        "unframed dormant receiver must not emit a spurious REPORT: {spurious:?}"
    );
    assert_eq!(
        readings(&flow),
        readings_at_unframed,
        "flow.reading() must not be polled while RecvMode::Unframed"
    );

    task.abort();
    drop(connection);
    drop(server);
}

/// Counter-only peer-count refreshes send zero extra reports on lossless or unchanged ticks,
/// flush on the first `PERIOD` tick once `lost` or `recovered` becomes non-zero, enforce a strict
/// [`PEER_COUNTS_FLUSH_TICKS`] cooldown under steady `R`, reset that cooldown when an `R`-change
/// report carries fresh counts, and never emit a premature `Report(0)` while settling (D171).
#[test]
fn peer_counts_flush_is_silent_on_lossless_and_throttled_under_steady_r() {
    // 1. Lossless / unchanged across 100 PERIOD ticks sends zero extra reports.
    let mut state = LoopState::client(true);
    state.asked = Some(4);
    for _ in 0..100 {
        assert_eq!(state.poll_peer_counts_flush(0, 0), None);
    }

    // 2. First non-zero `(lost, recovered)` transition from `(0, 0)` flushes on the 1st tick,
    // followed by a strict 30-tick cooldown before any second counter-only flush under steady R.
    let mut state = LoopState::client(true);
    state.asked = Some(8);
    assert_eq!(state.poll_peer_counts_flush(5, 4), Some(8));
    state.note_peer_counts_reported(5, 4);
    for tick in 1..PEER_COUNTS_FLUSH_TICKS {
        assert_eq!(
            state.poll_peer_counts_flush(5 + u64::from(tick), 4 + u64::from(tick)),
            None,
            "must not flush before cooldown elapses (tick {tick})"
        );
    }
    assert_eq!(state.poll_peer_counts_flush(40, 39), Some(8));
    state.note_peer_counts_reported(40, 39);
    // Unchanged counters stay silent even past cooldown.
    for _ in 0..100 {
        assert_eq!(state.poll_peer_counts_flush(40, 39), None);
    }

    // 3. First non-zero `recovered` after `(lost, 0)` was already reported flushes once on the
    // 1st PERIOD tick so short lossy bursts still report recovery before closing.
    let mut state = LoopState::client(true);
    state.asked = Some(8);
    state.note_peer_counts_reported(10, 0);
    assert_eq!(state.poll_peer_counts_flush(12, 2), Some(8));
    state.note_peer_counts_reported(12, 2);
    assert_eq!(state.poll_peer_counts_flush(13, 3), None);

    // 4. An R-change report calling `note_peer_counts_reported` resets the 30-tick cooldown.
    let mut state = LoopState::client(true);
    state.asked = Some(8);
    state.note_peer_counts_reported(10, 8);
    for tick in 1u8..15 {
        assert_eq!(
            state.poll_peer_counts_flush(10 + u64::from(tick), 8 + u64::from(tick)),
            None
        );
    }
    state.asked = Some(12);
    state.note_peer_counts_reported(25, 22);
    for tick in 1..PEER_COUNTS_FLUSH_TICKS {
        assert_eq!(
            state.poll_peer_counts_flush(25 + u64::from(tick), 22 + u64::from(tick)),
            None,
            "R-change report must reset the 30-tick cooldown (tick {tick})"
        );
    }
    assert_eq!(state.poll_peer_counts_flush(60, 55), Some(12));

    // 5. Under `Dormancy::Enabled`, counter-only refreshes never emit `Report(0)` even after
    // `zero_reported == true` (so a late drain-tick delta cannot race an in-flight `Framing::Wake`
    // and abort a server `SendMode::Waking` transition); under `Dormancy::Disabled`, echoing `0`
    // remains allowed because neither end pauses framing.
    let mut settling_zero = LoopState::client(true);
    settling_zero.asked = Some(0);
    assert_eq!(settling_zero.poll_peer_counts_flush(3, 0), None);

    let mut settled_zero = LoopState::from_parts(
        Dormancy::Enabled {
            send: SendMode::Active,
            recv: RecvMode::Draining(1),
        },
        Epoch::Settled {
            zero_reported: true,
        },
        Some(0),
    );
    assert_eq!(settled_zero.poll_peer_counts_flush(3, 0), None);

    let mut legacy_zero = LoopState::client(false);
    legacy_zero.asked = Some(0);
    assert_eq!(legacy_zero.poll_peer_counts_flush(3, 0), Some(0));
}

/// Server `on_report` is idempotent when receiving a counter-only refresh `Message::Report` with
/// unchanged `repairs` in both active (`repairs > 0`) and dormant (`repairs == 0`) states, and
/// `Flow::record_peer_counts` keeps monotonic maxima (D171).
#[tokio::test]
async fn server_on_report_is_idempotent_on_counter_only_refresh() {
    let mut server = LoopState::server();
    assert_eq!(server.on_report(4, true, || (0, 0)), ReportAction::None);
    assert_eq!(
        server.dormancy(),
        Dormancy::Enabled {
            send: SendMode::Active,
            recv: RecvMode::Framed,
        }
    );
    // Duplicate active `Report(4)` returns `None` and stays `SendMode::Active`.
    assert_eq!(server.on_report(4, true, || (10, 0)), ReportAction::None);
    assert_eq!(
        server.dormancy(),
        Dormancy::Enabled {
            send: SendMode::Active,
            recv: RecvMode::Framed,
        }
    );
    // Settled `Report(0)` pauses once and records path stats baseline `(100, 0)`.
    assert_eq!(
        server.on_report(0, true, || (100, 0)),
        ReportAction::PauseSending
    );
    assert_eq!(
        server.dormancy(),
        Dormancy::Enabled {
            send: SendMode::Dormant {
                base_sent: 100,
                base_lost: 0,
            },
            recv: RecvMode::Framed,
        }
    );
    // Duplicate dormant `Report(0)` returns `None` and preserves the original baseline without
    // re-emitting `Framing::Paused`.
    assert_eq!(server.on_report(0, true, || (999, 99)), ReportAction::None);
    assert_eq!(
        server.dormancy(),
        Dormancy::Enabled {
            send: SendMode::Dormant {
                base_sent: 100,
                base_lost: 0,
            },
            recv: RecvMode::Framed,
        }
    );

    // Monotonic maxima on `Flow::record_peer_counts`.
    let flows = Flows::for_tests();
    let flow = flows.assign().expect("free flow");
    flow.record_peer_counts(12, 10);
    flow.record_peer_counts(8, 15);
    let counts = flow.tally().counts();
    assert_eq!((counts.peer_lost, counts.peer_recovered), (12, 15));
}

mod formal_tests {
    use std::collections::{BTreeSet, VecDeque};

    use super::super::Framing;
    use super::super::state::{
        Dormancy, Epoch, FramingAction, LoopState, RecvMode, ReportAction, SendMode,
        dormant_path_stats_step,
    };

    const MAX_CHAN: usize = 3;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum S2R {
        Paused,
        Wake,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum R2S {
        Report(u8),
        Ready,
    }

    /// Canonical snapshot of one coupled sender/receiver pair driven by the real [`LoopState`]
    /// transition helpers (D166, D169).
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct PairState {
        send_mode: SendMode,
        sending_framed: bool,
        recv_mode: RecvMode,
        receiving_framed: bool,
        asked: Option<u8>,
        settled_zero_reported: bool,
        /// In-flight FIFO capsules from sender to receiver.
        s_to_r: Vec<S2R>,
        /// In-flight FIFO capsules from receiver to sender.
        r_to_s: Vec<R2S>,
    }

    impl PairState {
        fn to_loops(&self) -> (LoopState, LoopState) {
            let sender = LoopState::from_parts(
                Dormancy::Enabled {
                    send: self.send_mode,
                    recv: RecvMode::Framed,
                },
                Epoch::Settled {
                    zero_reported: false,
                },
                None,
            );
            let receiver = LoopState::from_parts(
                Dormancy::Enabled {
                    send: SendMode::Active,
                    recv: self.recv_mode,
                },
                Epoch::Settled {
                    zero_reported: self.settled_zero_reported,
                },
                self.asked,
            );
            (sender, receiver)
        }

        fn from_loops(
            sender: &LoopState,
            receiver: &LoopState,
            sending_framed: bool,
            receiving_framed: bool,
            s_to_r: Vec<S2R>,
            r_to_s: Vec<R2S>,
        ) -> Self {
            let Dormancy::Enabled {
                send: send_mode, ..
            } = sender.dormancy()
            else {
                panic!("sender dormancy disabled");
            };
            let Dormancy::Enabled {
                recv: recv_mode, ..
            } = receiver.dormancy()
            else {
                panic!("receiver dormancy disabled");
            };
            let settled_zero_reported = matches!(
                receiver.epoch(),
                Epoch::Settled {
                    zero_reported: true
                }
            );
            Self {
                send_mode,
                sending_framed,
                recv_mode,
                receiving_framed,
                asked: receiver.asked,
                settled_zero_reported,
                s_to_r,
                r_to_s,
            }
        }

        fn assert_invariants(&self) {
            assert_eq!(self.sending_framed, self.send_mode == SendMode::Active);
            assert_eq!(self.receiving_framed, self.recv_mode != RecvMode::Unframed);
            // A Paused capsule at the head of `s_to_r` (not preceded by a Wake from a Waking ->
            // Dormant abort) means the sender may have just left Active; together with Active and
            // an active 2-tick pause drain, the receiver must still be inspecting trailers.
            let active_paused_in_flight = matches!(self.s_to_r.first(), Some(S2R::Paused));
            if self.send_mode == SendMode::Active
                || active_paused_in_flight
                || matches!(self.recv_mode, RecvMode::Draining(_))
            {
                assert!(
                    self.receiving_framed,
                    "framing safety violation: receiver disabled trailers while sender is active, \
                     Paused is in flight, or drain ticks remain: {self:?}"
                );
            }
        }
    }

    fn bfs_direction(sender_is_server: bool) -> (usize, usize) {
        let init = PairState {
            send_mode: SendMode::Active,
            sending_framed: true,
            recv_mode: RecvMode::Framed,
            receiving_framed: true,
            asked: Some(0),
            settled_zero_reported: false,
            s_to_r: Vec::new(),
            r_to_s: Vec::new(),
        };

        let mut visited: BTreeSet<PairState> = BTreeSet::new();
        let mut queue: VecDeque<PairState> = VecDeque::new();
        visited.insert(init.clone());
        queue.push_back(init);

        let mut transitions = 0usize;

        while let Some(state) = queue.pop_front() {
            state.assert_invariants();

            let mut push_next = |next: PairState| {
                next.assert_invariants();
                transitions += 1;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            };

            // 1. Deliver front sender -> receiver framing capsule.
            if !state.s_to_r.is_empty() {
                let (sender, mut receiver) = state.to_loops();
                let mut s_to_r = state.s_to_r.clone();
                let mut r_to_s = state.r_to_s.clone();
                let mut receiving_framed = state.receiving_framed;
                match s_to_r.remove(0) {
                    S2R::Paused => {
                        assert_eq!(receiver.on_framing(Framing::Paused), FramingAction::None);
                    }
                    S2R::Wake => {
                        let action = receiver.on_framing(Framing::Wake);
                        assert_eq!(action, FramingAction::ResumeAndReady);
                        receiving_framed = true;
                        assert!(receiver.is_receiving_framed());
                        // D166 post-wake re-pause invariant: Wake resets Epoch::Settling so a
                        // settled R = 0 reading always emits Report(0) even when asked == Some(0).
                        assert!(matches!(receiver.epoch(), Epoch::Settling { last: None }));
                        assert_eq!(receiver.report_to_send(Some(0)), Some(0));
                        r_to_s.push(R2S::Ready);
                    }
                }
                push_next(PairState::from_loops(
                    &sender,
                    &receiver,
                    state.sending_framed,
                    receiving_framed,
                    s_to_r,
                    r_to_s,
                ));
            }

            // 2. Deliver front receiver -> sender message.
            if !state.r_to_s.is_empty() {
                let (mut sender, receiver) = state.to_loops();
                let mut s_to_r = state.s_to_r.clone();
                let mut r_to_s = state.r_to_s.clone();
                let mut sending_framed = state.sending_framed;
                match r_to_s.remove(0) {
                    R2S::Report(repairs) => {
                        let was_waking = sender.dormancy()
                            == Dormancy::Enabled {
                                send: SendMode::Waking,
                                recv: RecvMode::Framed,
                            };
                        let action = sender.on_report(repairs, !sender_is_server, || (0, 0));
                        if was_waking {
                            assert_ne!(
                                sender.dormancy(),
                                Dormancy::Enabled {
                                    send: SendMode::Active,
                                    recv: RecvMode::Framed,
                                },
                                "Waking may never transition to Active on a Report"
                            );
                        }
                        match action {
                            ReportAction::PauseSending => {
                                sending_framed = false;
                                s_to_r.push(S2R::Paused);
                            }
                            ReportAction::SendWake => {
                                s_to_r.push(S2R::Wake);
                            }
                            ReportAction::None => {}
                        }
                    }
                    R2S::Ready => {
                        let action = sender.on_framing(Framing::Ready);
                        if action == FramingAction::EnableSending {
                            assert!(
                                state.receiving_framed,
                                "sender became Active on Ready while receiver was not framed"
                            );
                            sending_framed = true;
                        }
                    }
                }
                push_next(PairState::from_loops(
                    &sender,
                    &receiver,
                    sending_framed,
                    state.receiving_framed,
                    s_to_r,
                    r_to_s,
                ));
            }

            // 3. Receiver rule tick producing a settled Report(0) or Report(4). Bounding total
            // in-flight capsules across both directions to `MAX_CHAN` keeps the state graph finite
            // because delivery steps pop one capsule and push at most one in response.
            if state.receiving_framed && state.s_to_r.len() + state.r_to_s.len() < MAX_CHAN {
                for reading in [0u8, 4u8] {
                    let (sender, mut receiver) = state.to_loops();
                    if let Some(repairs) = receiver.report_to_send(Some(reading)) {
                        receiver.asked = Some(repairs);
                        receiver.note_settled_report(repairs);
                        let mut r_to_s = state.r_to_s.clone();
                        r_to_s.push(R2S::Report(repairs));
                        push_next(PairState::from_loops(
                            &sender,
                            &receiver,
                            state.sending_framed,
                            state.receiving_framed,
                            state.s_to_r.clone(),
                            r_to_s,
                        ));
                    }
                }
            }

            // 4. Sender dormant QUIC path-loss wake event (runs on a 1 s PERIOD tick, once prior
            // control capsules have settled within 1 RTT < PERIOD).
            if matches!(state.send_mode, SendMode::Dormant { .. })
                && state.s_to_r.is_empty()
                && state.r_to_s.is_empty()
            {
                let (mut sender, receiver) = state.to_loops();
                assert!(sender.on_dormant_path_stats(100, 2));
                assert_eq!(
                    sender.dormancy(),
                    Dormancy::Enabled {
                        send: SendMode::Waking,
                        recv: RecvMode::Framed,
                    }
                );
                push_next(PairState::from_loops(
                    &sender,
                    &receiver,
                    state.sending_framed,
                    state.receiving_framed,
                    vec![S2R::Wake],
                    Vec::new(),
                ));
            }

            // 5. Receiver 1 s PERIOD tick (control-stream delivery latency < PERIOD = 1 s is the
            // timing assumption under which D166's 2-tick pause drain operates; in-flight `Report`
            // capsules in `r_to_s` are still allowed to interleave with pause-drain ticks).
            if state.s_to_r.is_empty() && !state.r_to_s.contains(&R2S::Ready) {
                let (sender, mut receiver) = state.to_loops();
                let mut receiving_framed = state.receiving_framed;
                if receiver.on_period_pause_drain() {
                    receiving_framed = false;
                }
                push_next(PairState::from_loops(
                    &sender,
                    &receiver,
                    state.sending_framed,
                    receiving_framed,
                    Vec::new(),
                    state.r_to_s.clone(),
                ));
            }

            // 6. Client counter-only `poll_peer_counts_flush` on a 1 s PERIOD tick while still
            // receiving framed datagrams (D171). Verifies no duplicate `Report(0)` is ever
            // emitted under `Dormancy::Enabled` (including while `S2R::Wake` is in flight from
            // `SendMode::Waking`).
            if state.receiving_framed && state.s_to_r.len() + state.r_to_s.len() < MAX_CHAN {
                let (sender, mut receiver) = state.to_loops();
                if let Some(repairs) = receiver.poll_peer_counts_flush(10, 8) {
                    assert_ne!(
                        repairs, 0,
                        "counter-only flush must never emit Report(0) under Dormancy::Enabled"
                    );
                    receiver.asked = Some(repairs);
                    receiver.note_peer_counts_reported(10, 8);
                    let mut r_to_s = state.r_to_s.clone();
                    r_to_s.push(R2S::Report(repairs));
                    push_next(PairState::from_loops(
                        &sender,
                        &receiver,
                        state.sending_framed,
                        state.receiving_framed,
                        state.s_to_r.clone(),
                        r_to_s,
                    ));
                }
            }
        }

        (visited.len(), transitions)
    }

    /// Exhaustively model-checks the coupled Client/Server `LoopState` dormant framing protocol
    /// across both directions (`Client -> Server` and `Server -> Client`), verifying framing
    /// safety, `Waking -> Active` ordering, initial server setup non-pausing, and the `D166`
    /// post-wake re-pause invariant (D166, D169).
    #[test]
    fn model_check_dormant_framing_protocol() {
        // Initial server setup REPORT must negotiate dormant mode without pausing on R = 0.
        for initial_repairs in [0u8, 4u8] {
            let mut server = LoopState::server();
            assert_eq!(
                server.on_report(initial_repairs, true, || (0, 0)),
                ReportAction::None
            );
            assert_eq!(
                server.dormancy(),
                Dormancy::Enabled {
                    send: SendMode::Active,
                    recv: RecvMode::Framed,
                }
            );
        }

        // Direct unit check on the pure Kani-exposed dormant threshold step.
        let (mut base_sent, mut base_lost) = (100, 1);
        assert!(!dormant_path_stats_step(
            &mut base_sent,
            &mut base_lost,
            150,
            2
        ));
        assert!(dormant_path_stats_step(
            &mut base_sent,
            &mut base_lost,
            300,
            3
        ));

        let (c2s_states, c2s_edges) = bfs_direction(false);
        let (s2c_states, s2c_edges) = bfs_direction(true);
        assert!(
            c2s_states >= 90 && c2s_edges >= 180 && s2c_states >= 90 && s2c_edges >= 180,
            "unexpectedly small dormant protocol graph: c2s=({c2s_states},{c2s_edges}) \
             s2c=({s2c_states},{s2c_edges})"
        );
    }
}
