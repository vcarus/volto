//! How long a new tunnel's 200 takes to be written while bulk downloads fill the same connection
//! (D136).
//!
//! Every stream write on a QUIC connection draws on one budget: quinn admits a write only while the
//! bytes the connection holds unacknowledged are below its send window. Bulk downloads keep that
//! budget at zero. Without room kept for answers, a 200 of about ten bytes waits behind them until
//! acknowledgements free enough of it. The server writes its answers into room above the send
//! window, and relays hold their next write while an answer is being written.
//!
//! The test client reaches the server through a UDP shaper on loopback: per direction a rate limit,
//! a one-way delay, a tail-drop queue and random loss. Bulk tunnels download from a local source
//! that never ends. Probe tunnels then connect to a local echo target. The measure is the server's
//! own: the `tcp tunnel established` line of each probe, `setup_ms` less `resolve_ms` and
//! `connect_ms`, which is the time the 200 took to be written.
//!
//! [`a_200_is_written_at_once_beside_bulk_downloads`] runs in the default suite.
//! [`time_to_the_200_beside_bulk_downloads`] is a matrix of paths, client windows and bulk counts,
//! ignored by default because it takes minutes. Run it with
//! `cargo test --test it_setup_under_load -- --ignored --nocapture --test-threads 1`. `VOLTO_CELLS`
//! picks cells by a comma-separated list of substrings of their names, `VOLTO_BULK` sets the bulk
//! counts as a comma-separated list, and `VOLTO_BURST` sets how many probes are sent before any
//! answer is read.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{
    ALLOW_PRIVATE, H3Client, IMPATIENT, SharedBuffer, TestServer, connect_request, echoes,
    numeric_field, open_tcp_tunnel, spawn_echo_target, until,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use volto::quicapi;

const MIB: u32 = 1024 * 1024;

/// One direction of the shaped path.
#[derive(Clone, Copy)]
struct Path {
    /// Bytes per second the leg carries.
    rate: f64,
    /// One-way delay behind the rate limit.
    delay: Duration,
    /// Bytes the leg queues in front of the rate limit before it drops.
    queue: usize,
    /// Random loss in packets per million, applied before the queue.
    loss_ppm: u32,
}

/// Atomic counters for one leg: bytes offered to the tail-drop queue and bytes refused by it.
#[derive(Clone, Default)]
struct Record {
    offered: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
}

/// Snapshot of a [`Record`] taken at the start of the probe window.
#[derive(Clone, Copy)]
struct RecordSnapshot {
    offered: usize,
    dropped: usize,
}

impl Record {
    fn snapshot(&self) -> RecordSnapshot {
        RecordSnapshot {
            offered: self.offered.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }

    /// The share of the bytes offered since `since` that the tail drop refused.
    fn dropped_share_since(&self, since: RecordSnapshot) -> f64 {
        let offered = self
            .offered
            .load(Ordering::Relaxed)
            .saturating_sub(since.offered);
        let dropped = self
            .dropped
            .load(Ordering::Relaxed)
            .saturating_sub(since.dropped);
        // Byte counts of a test run, far inside an `f64`'s exact range.
        #[allow(clippy::as_conversions)]
        let share = dropped as f64 / offered.max(1) as f64;
        share
    }

    fn note(&self, length: usize, admitted: bool) {
        self.offered.fetch_add(length, Ordering::Relaxed);
        if !admitted {
            self.dropped.fetch_add(length, Ordering::Relaxed);
        }
    }
}

/// One leg: loss, a tail-drop queue, a pacer at `path.rate`, then a delay line. `carried` counts
/// the bytes that leave the delay line.
fn leg(
    path: Path,
    mut seed: u64,
    out: Arc<UdpSocket>,
    to: impl Fn() -> Option<SocketAddr> + Send + 'static,
    carried: Arc<AtomicUsize>,
    record: Record,
    tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) -> mpsc::UnboundedSender<Vec<u8>> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (paced_tx, mut paced_rx) = mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    let queued = Arc::new(AtomicUsize::new(0));
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    // Admission: loss, then the tail drop.
    tasks.push(tokio::spawn({
        let queued = queued.clone();
        async move {
            while let Some(packet) = rx.recv().await {
                // xorshift64, so a run's losses repeat from its seed.
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                if (seed % 1_000_000) < u64::from(path.loss_ppm) {
                    continue;
                }
                if queued.load(Ordering::Relaxed) + packet.len() > path.queue {
                    record.note(packet.len(), false);
                    continue;
                }
                record.note(packet.len(), true);
                queued.fetch_add(packet.len(), Ordering::Relaxed);
                if in_tx.send(packet).is_err() {
                    return;
                }
            }
        }
    }));
    // The pacer.
    tasks.push(tokio::spawn(async move {
        let mut next = tokio::time::Instant::now();
        while let Some(packet) = in_rx.recv().await {
            // A bucket of 5 ms: the timer's grain is 1 ms, so a pacer that slept before every
            // packet would carry 1000 packets a second.
            let now = tokio::time::Instant::now();
            let floor = now - Duration::from_millis(5);
            if next < floor {
                next = floor;
            }
            if next > now {
                tokio::time::sleep_until(next).await;
            }
            // A packet length, far inside an `f64`'s exact range.
            #[allow(clippy::as_conversions)]
            let length = packet.len() as f64;
            next += Duration::from_secs_f64(length / path.rate);
            queued.fetch_sub(packet.len(), Ordering::Relaxed);
            let due = tokio::time::Instant::now() + path.delay;
            if paced_tx.send((due, packet)).is_err() {
                return;
            }
        }
    }));
    // The delay line.
    tasks.push(tokio::spawn(async move {
        while let Some((due, packet)) = paced_rx.recv().await {
            tokio::time::sleep_until(due).await;
            if let Some(to) = to() {
                let _ = out.send_to(&packet, to).await;
                carried.fetch_add(packet.len(), Ordering::Relaxed);
            }
        }
    }));
    tx
}

/// A shaped path in front of `server`. Aborts all shaper tasks on drop so cells leak no sockets.
struct Shaped {
    /// The address the client uses.
    addr: SocketAddr,
    /// Bytes the path has handed to the client.
    delivered: Arc<AtomicUsize>,
    /// What the leg towards the server did with each packet.
    up: Record,
    /// What the leg towards the client did with each packet.
    down: Record,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Shaped {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn shaper(server: SocketAddr, path: Path) -> Shaped {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind front"));
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind back"));
    let addr = front.local_addr().expect("front address");
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    let delivered = Arc::new(AtomicUsize::new(0));
    let up_record = Record::default();
    let down_record = Record::default();
    let mut tasks = Vec::new();
    let up = leg(
        path,
        0x9e37_79b9_7f4a_7c15,
        back.clone(),
        move || Some(server),
        Arc::default(),
        up_record.clone(),
        &mut tasks,
    );
    let down = leg(
        path,
        0xc2b2_ae3d_27d4_eb4f,
        front.clone(),
        {
            let client = client.clone();
            move || *client.lock().expect("client lock")
        },
        delivered.clone(),
        down_record.clone(),
        &mut tasks,
    );

    tasks.push(tokio::spawn(async move {
        let mut buffer = vec![0u8; 65536];
        while let Ok((read, from)) = front.recv_from(&mut buffer).await {
            *client.lock().expect("client lock") = Some(from);
            if up.send(buffer[..read].to_vec()).is_err() {
                return;
            }
        }
    }));
    tasks.push(tokio::spawn(async move {
        let mut buffer = vec![0u8; 65536];
        while let Ok((read, _)) = back.recv_from(&mut buffer).await {
            if down.send(buffer[..read].to_vec()).is_err() {
                return;
            }
        }
    }));
    Shaped {
        addr,
        delivered,
        up: up_record,
        down: down_record,
        tasks,
    }
}

/// A TCP listener target whose accept loop is aborted on drop.
struct OwnedTarget {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for OwnedTarget {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A TCP target that writes without end, as fast as the socket takes it.
async fn spawn_endless_source() -> OwnedTarget {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind source");
    let addr = listener.local_addr().expect("source address");
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let chunk = vec![0x5au8; 64 * 1024];
                while socket.write_all(&chunk).await.is_ok() {}
            });
        }
    });
    OwnedTarget { addr, task }
}

/// A TCP target that reads `request_len` bytes (e.g. a TLS ClientHello) and immediately writes
/// `response_len` bytes (e.g. a TLS ServerHello) back.
async fn spawn_greeting_target(request_len: usize, response_len: usize) -> OwnedTarget {
    use tokio::io::AsyncReadExt as _;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind greeting target");
    let addr = listener.local_addr().expect("greeting address");
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = vec![0u8; request_len];
                if socket.read_exact(&mut req).await.is_ok() {
                    let resp = vec![0x42u8; response_len];
                    let _ = socket.write_all(&resp).await;
                }
            });
        }
    });
    OwnedTarget { addr, task }
}

/// What one cell sets up.
#[derive(Clone, Copy)]
struct Setup {
    path: Path,
    /// The client's connection receive window, in bytes.
    client_window: u32,
    /// The client's stream receive window, in bytes.
    stream_window: u32,
    /// How many bulk tunnels download for the whole cell.
    bulk: usize,
    /// How long the bulk tunnels run before the first probe.
    warm_up: Duration,
    /// How many probe tunnels are opened in all.
    probes: usize,
    /// How many probes are sent before any of their answers is read.
    burst: usize,
}

/// What one cell measured.
struct Cell {
    /// Per probe, on the server: `setup_ms - resolve_ms - connect_ms` of its established line,
    /// which is the write of the 200, in milliseconds.
    writes: Vec<u128>,
    /// Per probe, on the client: milliseconds from sending CONNECT to reading the 200.
    waits: Vec<u128>,
    /// Probes whose 200 the client did not read within 15 s.
    timeouts: usize,
    /// Bytes the bulk tunnels received while the probes ran.
    bulk_bytes: usize,
    /// Bytes the path handed to the client while the probes ran.
    path_bytes: usize,
    /// The share of the bytes the server sent while the probes ran that the path dropped.
    ///
    /// The client's wait follows this share and not the server's write. A 200 in a dropped packet
    /// is sent again only when quinn declares that packet lost, 1.25 round trips after it left,
    /// which is about 225 ms on the regression path. On that path the controller holds its window
    /// at the 240 kB floor, above the 90 kB of delay and queue the path holds, so about half of
    /// what the server sends is dropped. The share is printed so a slow client wait can be read
    /// against it.
    dropped: f64,
    /// The same share on the leg towards the server, which carries the requests.
    dropped_up: f64,
    /// How long the probes ran.
    seconds: f64,
}

/// The element at `share` of the way through `sorted`, or 0 if it is empty.
fn at(sorted: &[u128], share: f64) -> u128 {
    // A count of probes, far inside an `f64`'s exact range.
    #[allow(clippy::as_conversions)]
    let index = (sorted.len() as f64 * share) as usize;
    sorted
        .get(index.min(sorted.len().saturating_sub(1)))
        .copied()
        .unwrap_or(0)
}

async fn cell(setup: Setup) -> Cell {
    let log = SharedBuffer::shared("volto=info");
    let mut server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = 512\n{ALLOW_PRIVATE}"
    ))
    .await;
    let shaped = shaper(server.addr, setup.path).await;
    server.addr = shaped.addr;
    let delivered = shaped.delivered.clone();
    let source = spawn_endless_source().await;
    let echo = spawn_echo_target().await;

    let mut transport = quicapi::TransportConfig::default();
    transport.receive_window(setup.client_window.into());
    transport.stream_receive_window(setup.stream_window.into());
    let mut client = H3Client::connect_with_transport(&server, transport).await;

    let received = Arc::new(AtomicUsize::new(0));
    let mut readers = Vec::new();
    for _ in 0..setup.bulk {
        let mut stream = client
            .send
            .send_request(connect_request(&source.addr.to_string()))
            .await
            .expect("send the bulk CONNECT");
        stream.recv_response().await.expect("the bulk 200");
        let received = received.clone();
        readers.push(tokio::spawn(async move {
            while let Ok(Some(data)) = stream.recv_data().await {
                received.fetch_add(data.len(), Ordering::Relaxed);
            }
        }));
    }

    // Let the bulk tunnels fill whatever bounds them.
    tokio::time::sleep(setup.warm_up).await;
    let before = received.load(Ordering::Relaxed);
    let delivered_before = delivered.load(Ordering::Relaxed);
    let down_before = shaped.down.snapshot();
    let up_before = shaped.up.snapshot();
    let mark = log.mark();
    let started = Instant::now();

    assert!(setup.burst >= 1, "burst must be >= 1");
    let mut waits = Vec::new();
    let mut timeouts = 0;
    let mut remaining = setup.probes;
    while remaining > 0 {
        let batch = remaining.min(setup.burst);
        remaining -= batch;
        let sent = Instant::now();
        let mut streams = Vec::with_capacity(batch);
        for _ in 0..batch {
            streams.push(
                client
                    .send
                    .send_request(connect_request(&echo.to_string()))
                    .await
                    .expect("send the probe CONNECT"),
            );
        }
        for mut stream in streams {
            let outcome =
                tokio::time::timeout(Duration::from_secs(15), stream.recv_response()).await;
            match outcome {
                Ok(response) => {
                    response.expect("the probe 200");
                    waits.push(sent.elapsed().as_millis());
                }
                Err(_) => timeouts += 1,
            }
        }
        let target_tag = format!("target={echo}");
        let expected = waits.len();
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while log
                .lines_since(mark, &["tcp tunnel established", &target_tag])
                .len()
                < expected
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    let seconds = started.elapsed().as_secs_f64();
    let bulk_bytes = received.load(Ordering::Relaxed) - before;
    let path_bytes = delivered.load(Ordering::Relaxed) - delivered_before;
    let dropped = shaped.down.dropped_share_since(down_before);
    let dropped_up = shaped.up.dropped_share_since(up_before);
    for reader in readers {
        reader.abort();
    }
    let mut writes: Vec<u128> = log
        .lines_since(mark, &["tcp tunnel established", &format!("target={echo}")])
        .iter()
        .map(|line| {
            u128::from(
                numeric_field(line, "setup_ms")
                    .saturating_sub(numeric_field(line, "resolve_ms"))
                    .saturating_sub(numeric_field(line, "connect_ms")),
            )
        })
        .collect();
    writes.sort_unstable();
    waits.sort_unstable();
    Cell {
        writes,
        waits,
        timeouts,
        bulk_bytes,
        path_bytes,
        dropped,
        dropped_up,
        seconds,
    }
}

fn report(name: &str, cell: &Cell) {
    // A byte count, far inside an `f64`'s exact range.
    #[allow(clippy::as_conversions)]
    let goodput = cell.bulk_bytes as f64 / cell.seconds / 1e6;
    #[allow(clippy::as_conversions)]
    let carried = cell.path_bytes as f64 / cell.seconds / 1e6;
    println!(
        "{name:<36} server 200 write: n={:<3} median {:>4} p90 {:>4} max {:>5} ms, >=5ms {:>2} | client CONNECT to 200: median {:>4} p90 {:>4} max {:>5} | timeouts {} | bulk {goodput:.2} MB/s | path {carried:.2} MB/s | dropped to client {:.0} %, to server {:.0} %",
        cell.writes.len(),
        at(&cell.writes, 0.5),
        at(&cell.writes, 0.9),
        cell.writes.last().copied().unwrap_or(0),
        cell.writes.iter().filter(|wait| **wait >= 5).count(),
        at(&cell.waits, 0.5),
        at(&cell.waits, 0.9),
        cell.waits.last().copied().unwrap_or(0),
        cell.timeouts,
        cell.dropped * 100.0,
        cell.dropped_up * 100.0,
    );
}

/// Ten answers written at once, beside eight bulk downloads that keep the connection's send window
/// full, are each written within milliseconds.
///
/// The path is slow, 0.5 MB/s with 30 ms each way and no loss, so the send window frees slowly.
/// Eight relays each wait with a 16 KiB block, which is 128 KiB of budget that the path takes about
/// a quarter of a second to free. Without room for answers the median write of the 200 measured
/// 404 to 422 ms (D136). With it the 200 is written at once, in 0 to 1 ms. The bound of 100 ms sits
/// four times below the first and leaves a loaded two-core machine its margin over the second.
///
/// A warm-up of half a second is enough: the source fills the 10 MB send window within that time
/// over loopback.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_200_is_written_at_once_beside_bulk_downloads() {
    const BOUND_MS: u128 = 100;
    let measured = cell(Setup {
        path: Path {
            rate: 0.5e6,
            delay: Duration::from_millis(30),
            queue: 60_000,
            loss_ppm: 0,
        },
        client_window: 16 * MIB,
        stream_window: 12 * MIB,
        bulk: 8,
        warm_up: Duration::from_millis(500),
        probes: 10,
        burst: 10,
    })
    .await;
    report("regression", &measured);

    assert_eq!(measured.timeouts, 0, "every probe must be answered");
    assert_eq!(
        measured.writes.len(),
        10,
        "every probe must log its established line"
    );
    let median = at(&measured.writes, 0.5);
    assert!(
        median <= BOUND_MS,
        "the median write of the 200 was {median} ms, above {BOUND_MS} ms: {:?}",
        measured.writes
    );
    // The probes were measured beside downloads only if the path was full of them. The bytes the
    // bulk tunnels hand to the client's readers do not show that: the path drops packets while the
    // send window fills, a stream delivers nothing behind a gap, and in about one run in fifteen
    // every bulk stream waited for a retransmission for the whole time the probes ran, with the
    // path at its full rate. So the bound is on what the path itself carried, which was 0.49 to
    // 0.51 MB/s in 30 runs. A byte count, far inside an `f64`'s exact range.
    #[allow(clippy::as_conversions)]
    let rate = measured.path_bytes as f64 / measured.seconds;
    assert!(
        rate >= PATH_FLOOR,
        "the path carried {rate:.0} bytes a second while the probes ran, below {PATH_FLOOR}"
    );
}

/// The lowest rate, in bytes a second, at which the path of
/// [`a_200_is_written_at_once_beside_bulk_downloads`] must carry data to the client while its
/// probes run: half the rate of the path. With no bulk tunnels the path carried 2,100 to 2,600 bytes
/// a second in three runs.
const PATH_FLOOR: f64 = 250_000.0;

/// A new tunnel's first small response DATA frame (4 KiB, standing in for a TLS ServerHello) is
/// admitted into `ANSWER_ROOM` beside eight bulk downloads that fill the server's 10 MB
/// `send_window`, completing its round trip without waiting behind queued bulk chunks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnels_first_small_data_is_admitted_beside_bulk_downloads() {
    const PROBES: usize = 8;
    const REQ_LEN: usize = 2 * 1024;
    const RESP_LEN: usize = 4 * 1024;
    // Queue (1 MB) exceeds Bbr's Startup peak above the 240 kB `INITIAL_WINDOW` floor so zero
    // tail-drop PTO spikes occur under parallel CI load; lossless physical round trip at 0.5 MB/s
    // is ~500 ms with `ANSWER_ROOM` admission versus >2,000 ms without it.
    const BOUND_MS: u128 = 1_000;

    let mut server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = 512\n{ALLOW_PRIVATE}"
    ))
    .await;
    let shaped = shaper(
        server.addr,
        Path {
            rate: 0.5e6,
            delay: Duration::from_millis(10),
            queue: 1_000_000,
            loss_ppm: 0,
        },
    )
    .await;
    server.addr = shaped.addr;
    let delivered = shaped.delivered.clone();
    let source = spawn_endless_source().await;
    let greeting = spawn_greeting_target(REQ_LEN, RESP_LEN).await;

    let mut transport = quicapi::TransportConfig::default();
    transport.receive_window((16 * MIB).into());
    transport.stream_receive_window((12 * MIB).into());
    let mut client = H3Client::connect_with_transport(&server, transport).await;

    let mut readers = Vec::new();
    for _ in 0..8 {
        let mut stream = client
            .send
            .send_request(connect_request(&source.addr.to_string()))
            .await
            .expect("send bulk CONNECT");
        stream.recv_response().await.expect("bulk 200");
        readers.push(tokio::spawn(async move {
            while stream.recv_data().await.is_ok_and(|d| d.is_some()) {}
        }));
    }

    tokio::time::sleep(Duration::from_millis(500)).await;
    let delivered_before = delivered.load(Ordering::Relaxed);
    let started = Instant::now();

    let mut streams = Vec::with_capacity(PROBES);
    for _ in 0..PROBES {
        let mut stream = client
            .send
            .send_request(connect_request(&greeting.addr.to_string()))
            .await
            .expect("send probe CONNECT");
        stream.recv_response().await.expect("probe 200");
        streams.push(stream);
    }

    let req = bytes::Bytes::from(vec![0x16u8; REQ_LEN]);
    let mut tasks = Vec::with_capacity(PROBES);
    for mut stream in streams {
        let req = req.clone();
        tasks.push(tokio::spawn(async move {
            let sent = Instant::now();
            stream.send_data(req).await.expect("send ClientHello");
            let mut got = 0usize;
            while got < RESP_LEN {
                let chunk = tokio::time::timeout(Duration::from_secs(15), stream.recv_data())
                    .await
                    .expect("ServerHello must arrive")
                    .expect("recv_data")
                    .expect("stream must not end before ServerHello");
                got += chunk.len();
            }
            sent.elapsed().as_millis()
        }));
    }

    let mut rtts = Vec::with_capacity(PROBES);
    for task in tasks {
        rtts.push(task.await.expect("probe task"));
    }
    rtts.sort_unstable();
    let seconds = started.elapsed().as_secs_f64();
    let path_bytes = delivered.load(Ordering::Relaxed) - delivered_before;
    for reader in readers {
        reader.abort();
    }

    #[allow(clippy::as_conversions)]
    let rate = path_bytes as f64 / seconds;
    println!(
        "first_data_downlink: n={} median {} p90 {} max {} ms | path {:.2} MB/s",
        rtts.len(),
        at(&rtts, 0.5),
        at(&rtts, 0.9),
        rtts.last().copied().unwrap_or(0),
        rate / 1e6,
    );

    assert!(
        rate >= PATH_FLOOR,
        "path carried {rate:.0} B/s during probes, below {PATH_FLOOR}"
    );
    let median = at(&rtts, 0.5);
    assert!(
        median <= BOUND_MS,
        "median first-DATA round trip was {median} ms, above {BOUND_MS} ms: {rtts:?}"
    );
}

/// An answer the client does not take holds the relays of its own connection until it lapses, and
/// no longer.
///
/// Relays give way to an answer for as long as it is being written. The write is bounded by one
/// idle timeout (`Stream::respond_within`), 1 s here, so that is also the longest a relay is held.
/// The client grants four bytes per stream. A 200 is a HEADERS frame of five bytes, so on a stream
/// the client never reads the answer stays one byte short, and the server sends STREAM_DATA_BLOCKED
/// for it. The tunnel opened before it must carry data again once that answer has lapsed, about 1 s
/// after the request was sent. The lower bound shows the answer was stuck: without it the test
/// would pass on a 200 that fitted the window. The upper bound shows the relay was held for one
/// idle timeout and not longer.
#[tokio::test]
async fn relays_resume_when_an_answer_nobody_takes_lapses() {
    let server = TestServer::start_with(&format!("{IMPATIENT}{ALLOW_PRIVATE}")).await;
    let echo = spawn_echo_target().await;

    let mut transport = quicapi::TransportConfig::default();
    transport.stream_receive_window(4u32.into());
    // The server's idle timeout must not be what ends anything here.
    transport.keep_alive_interval(Some(Duration::from_millis(200)));
    let mut client = H3Client::connect_with_transport(&server, transport).await;

    let mut tunnel = open_tcp_tunnel(&mut client, &echo.to_string()).await;
    echoes(&mut tunnel, b"before").await;
    let blocked = client.quic.stats().frame_rx.stream_data_blocked;

    // Held and never read, so its 200 cannot be written in full.
    let sent = Instant::now();
    let _unread = client
        .send
        .send_request(connect_request(&echo.to_string()))
        .await
        .expect("send the CONNECT whose answer is not read");
    until("the server's 200 is held by the stream window", || {
        client.quic.stats().frame_rx.stream_data_blocked > blocked
    })
    .await;

    echoes(&mut tunnel, b"after").await;
    let waited = sent.elapsed();
    assert!(
        waited >= Duration::from_millis(800),
        "the relay was not held behind the answer: the echo came {waited:?} after the request"
    );
    assert!(
        waited < Duration::from_secs(2),
        "the relay was held past one idle timeout: the echo came {waited:?} after the request"
    );
}

/// The matrix: loss 0 and 2 %, two pairs of client windows, and a list of bulk counts, on a 4 MB/s
/// path with 60 ms each way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a matrix that takes minutes"]
async fn time_to_the_200_beside_bulk_downloads() {
    let only = std::env::var("VOLTO_CELLS").unwrap_or_default();
    let burst: usize = match std::env::var("VOLTO_BURST") {
        Ok(value) => {
            let n: usize = value
                .parse()
                .expect("VOLTO_BURST must be a positive integer");
            assert!(n >= 1, "VOLTO_BURST must be >= 1");
            n
        }
        Err(_) => 1,
    };
    let bulks: Vec<usize> = std::env::var("VOLTO_BULK").map_or_else(
        |_| vec![0, 1, 6],
        |list| {
            list.split(',')
                .map(|n| n.parse().expect("a count"))
                .collect()
        },
    );
    for (loss_name, loss_ppm) in [("loss0", 0), ("loss2", 20_000)] {
        let path = Path {
            rate: 4e6,
            delay: Duration::from_millis(60),
            queue: 240_000,
            loss_ppm,
        };
        for (window_name, client_window, stream_window) in [
            ("surge16/12", 16 * MIB, 12 * MIB),
            ("wide256", 256 * MIB, 256 * MIB),
        ] {
            for &bulk in &bulks {
                let name = format!("{loss_name} client={window_name} bulk={bulk}");
                if !only.is_empty() && !only.split(',').any(|part| name.contains(part)) {
                    continue;
                }
                let measured = cell(Setup {
                    path,
                    client_window,
                    stream_window,
                    bulk,
                    warm_up: Duration::from_secs(5),
                    probes: 50,
                    burst,
                })
                .await;
                report(&name, &measured);
            }
        }
    }
}
