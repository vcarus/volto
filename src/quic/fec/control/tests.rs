use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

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
    flows.join(1, 0).expect("a free number").asked(7);
    let (connection, _, mut server) = pair(true).await;
    let (first, ..) = first_report(&connection, &mut server, &flows).await;
    assert_eq!(
        first,
        Message::Report {
            repairs: 7,
            ceiling: Some(CEILING),
            dormant: true,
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
        }
    );
    writer
        .send_data_in_place(
            Message::Report {
                repairs: 0,
                ceiling: None,
                dormant: false,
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
        }
    );

    // Server reports R = 0 -> client pauses outgoing framing and sends Paused.
    server_writer
        .send_data_in_place(
            Message::Report {
                repairs: 0,
                ceiling: None,
                dormant: false,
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
            }
            .encode(),
        )
        .await
        .expect("client setup REPORT");
    let zero = Message::Report {
        repairs: 0,
        ceiling: None,
        dormant: false,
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
