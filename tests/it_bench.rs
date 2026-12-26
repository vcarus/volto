//! Loopback performance baseline: throughput, packet rates and churn.
//!
//! Every test here is `#[ignore]`d, and the binary itself is behind the `operator-runs` feature, so
//! `cargo test` neither builds, runs nor is slowed by them. Naming the target without the feature
//! is an error rather than an empty pass -- see the feature's comment in `Cargo.toml`. Run the set
//! with
//!
//! ```sh
//! cargo test --release --features operator-runs --test it_bench -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Set `TOKIO_WORKER_THREADS` to half the CPU count for a run whose figures are to be compared. The
//! proxy runtime and the test runtime each start that many workers, so the default starts two
//! workers per CPU, which inflates the per-unit CPU. The `bauta` scenarios start a third runtime of
//! that many.
//!
//! # What the numbers mean, and what they do not
//!
//! The test harness runs the client, the proxy and the target **in one process**, which is what
//! makes these benchmarks dependency-free and hermetic. Two CPU figures come out of each measured
//! window:
//!
//! * `cpu`, `cpu-s/GB`, `cpu-us/pkt` and `cpu-us/cycle` are the whole process: user plus system
//!   time from `getrusage(RUSAGE_SELF)`, so the client, the proxy and the targets added together.
//!   They count the same thing as the fields of the same names in logs without the proxy-only
//!   fields, but running the proxy on a runtime of its own costs the process more CPU for the same
//!   transfer than running all three on one runtime. Compare their values only with logs that carry
//!   the proxy-only fields.
//! * `proxy cpu`, `proxy-cpu-s/GB`, `proxy-cpu-us/pkt` and `proxy-cpu-us/cycle` are the proxy
//!   alone. Every benchmark here starts the proxy with [`common::TestServer::start_on`] on a
//!   runtime of its own, whose threads are named [`PROXY_THREAD`]; the test's runtime keeps the
//!   client and the targets. The figure is the on-CPU time of those threads, user plus system, at
//!   the two ends of the window. On Linux it is read from `/proc/self/task/<tid>/schedstat`, and a
//!   thread running at that moment can be short by up to one scheduler tick. On macOS it is
//!   `pth_user_time` plus `pth_system_time` from `thread_info(THREAD_EXTENDED_INFO)` on each
//!   thread's Mach port, in nanoseconds, and a thread running at that moment can be short by the
//!   time since the kernel last brought its counters up to date. `proxy N% of cpu` is the figure
//!   over the whole-process one.
//! * `bauta cpu`, `bauta-cpu-s/GB`, `bauta-cpu-us/pkt`, `bauta-cpu-us/cycle` and `bauta N% of cpu`
//!   are the client `bauta` alone, after the proxy-only fields, and only on the lines of the
//!   scenarios in `bench/bauta.rs`, which put a SOCKS5 client and a `bauta` in front of the proxy.
//!   `bauta` runs on a runtime of its own whose threads are named [`measure::BAUTA_THREAD`], and
//!   its figures are read as the proxy's are.
//!
//! The proxy threads are the proxy runtime's workers and its blocking pool. The workers poll the
//! quinn endpoint driver, every quinn connection driver, the accept loop and every tunnel and
//! session task, and they also service the proxy runtime's I/O and timer drivers, so the proxy's
//! sockets are read and written on them. The blocking pool would run name resolution, but every
//! target here is an IP literal, which resolves without it. Not counted as the proxy: the test
//! runtime's workers (the client's quinn endpoint and connection, the targets) and the test's own
//! thread. Kernel work is charged to whichever thread is running when it happens, and on loopback
//! the receive path of a packet usually runs in the sending thread's system call, so part of what
//! the proxy's receive costs is charged to the client or the target, and part of what their receive
//! costs is charged to the proxy.
//!
//! Two more caveats worth carrying into any conclusion:
//!
//! * On macOS `quinn-udp` runs with a batch size of one and no GSO/GRO, while the Linux deployment
//!   has both. Absolute UDP packet rates measured here are therefore a floor, not a prediction;
//!   what does carry over is the *relative* cost of the work inside this crate -- encode, route,
//!   channel, allocate -- against the syscall and crypto around it.
//! * Loopback has no loss, no reordering and a sub-millisecond RTT, so the congestion controller
//!   and the loss recovery timers barely participate.
//!
//! # Telling a disturbed run
//!
//! The benchmarks run one at a time whatever `--test-threads` says: each holds [`SERIAL`] for its
//! whole length, because the allocation counters, the process CPU and the proxy runtime are shared
//! by the whole process. Other work on the host is not excluded, so every run prints what shows it:
//!
//! * `invol` on each repetition's line: the involuntary context switches in the window, `ru_nivcsw`
//!   from the same `getrusage` call as the CPU time. It rises when other work takes the CPU from
//!   this process.
//! * `% of wall` on each repetition's line: CPU over wall time. A loopback run is CPU-bound, so a
//!   share that drops between runs was waiting for a CPU.
//! * `load average` at the start and the end of each benchmark, from `getloadavg`.
//! * `spread` on the median line: (maximum - minimum) / median of the rate across the repetitions,
//!   with a warning line above [`SPREAD_WARNING`].
//!
//! # Knobs
//!
//! All optional, all read from the environment:
//!
//! | variable | default | meaning |
//! |---|---|---|
//! | `VOLTO_BENCH_MB` | 128 | payload per TCP throughput repetition, MiB |
//! | `VOLTO_BENCH_PACKETS` | 100000 | datagrams per UDP repetition, per direction |
//! | `VOLTO_BENCH_CYCLES` | 2000 | open/close cycles per churn repetition |
//! | `VOLTO_BENCH_CONCURRENT` | 500 | tunnels opened at once |
//! | `VOLTO_BENCH_SESSIONS` | 64 | UDP sessions in the echo benchmark, one datagram in flight each |
//! | `VOLTO_BENCH_CONNECTIONS` | 64 | client connections in the two benchmarks that open many |
//! | `VOLTO_BENCH_REPS` | 3 | measured repetitions after the warm-up |
//! | `VOLTO_BENCH_SECONDS` | 0 | if set, UDP repetitions run for this long instead of a packet count (for profiling); an uplink repetition still ends at `VOLTO_BENCH_PACKETS` |
//! | `VOLTO_BENCH_FLIGHTS` | 20000 | first flights per gate-cost measurement |
//! | `VOLTO_BENCH_HANDSHAKES` | 2000 | TLS handshakes per gate-cost comparison |
//! | `VOLTO_BENCH_MASK` | 1 | 0 runs the `bauta` scenarios without `obfuscation_key`, so the mask's cost is the difference |
//! | `VOLTO_BENCH_PROXY_WORKERS` | unset (`TOKIO_WORKER_THREADS`) | explicit Tokio worker count for `volto-proxy` alone |
//! | `VOLTO_BENCH_BAUTA_WORKERS` | unset (`TOKIO_WORKER_THREADS`) | explicit Tokio worker count for `volto-bauta` alone |

// An argued exception to the package's `unsafe_code = "deny"`: `getrusage`, `getloadavg`, and on
// macOS `pthread_mach_thread_np` and `thread_info`, called in `bench/measure.rs`, are raw libc FFI
// because rustix wraps no equivalent, and each only returns a value or fills memory its one call
// site reads once.
#![allow(unsafe_code)]
// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: every `as f64`
// here renders a number this file counted itself.
#![allow(clippy::as_conversions)]

mod common;

#[path = "common/alloc.rs"]
mod alloc;

#[path = "bench/measure.rs"]
mod measure;

#[path = "bench/gate.rs"]
mod gate;

#[path = "bench/bauta.rs"]
mod bauta;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once, PoisonError};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use common::{
    ALLOW_PRIVATE, H3Client, close_and_drain, open_tcp_tunnel, open_udp_session, read_at_least,
    read_to_end,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use volto::datagram;

use measure::{
    Kind, PROXY_THREAD, Rep, Window, load_average, max_rss_bytes, proxy_runtime, report,
    start_proxy,
};

// ---------------------------------------------------------------------------
// Counting allocator
// ---------------------------------------------------------------------------

/// A pass-through allocator that counts what goes through it.
///
/// A global counter bounds the allocations per packet of the whole pipeline from above, wherever
/// they come from.
///
/// Reallocation counts as one allocation of the growth, which is what makes a `Vec` that doubles
/// look like the several allocations it really is.
struct Counting;

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

impl alloc::Record for Counting {
    fn allocated(size: usize) {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(size as u64, Ordering::Relaxed);
    }

    fn reallocated(old: usize, new: usize) {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new.saturating_sub(old) as u64, Ordering::Relaxed);
    }
}

// Forwards to `volto::alloc::Global` rather than `System`: on musl that is mimalloc, the allocator
// the release binary installs, and the CPU numbers this file prints should come from it.
#[global_allocator]
static GLOBAL: alloc::PassThrough<Counting, volto::alloc::Global> =
    alloc::PassThrough::over(volto::alloc::GLOBAL);

// ---------------------------------------------------------------------------
// Knobs
// ---------------------------------------------------------------------------

/// The variable `name` as a number, or `default` when it is unset.
///
/// A value that is set and does not parse stops the run with the variable's name, rather than
/// measuring the default under a heading that says otherwise.
fn env_u64(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .unwrap_or_else(|_| panic!("{name}={value:?} is not a whole number")),
        Err(std::env::VarError::NotPresent) => default,
        Err(std::env::VarError::NotUnicode(value)) => {
            panic!("{name}={value:?} is not UTF-8")
        }
    }
}

fn megabytes() -> usize {
    env_u64("VOLTO_BENCH_MB", 128).max(1) as usize * 1024 * 1024
}

fn packets() -> u64 {
    env_u64("VOLTO_BENCH_PACKETS", 100_000).max(1)
}

fn cycles() -> u64 {
    env_u64("VOLTO_BENCH_CYCLES", 2_000).max(1)
}

fn concurrent() -> usize {
    env_u64("VOLTO_BENCH_CONCURRENT", 500).max(1) as usize
}

fn sessions() -> usize {
    env_u64("VOLTO_BENCH_SESSIONS", 64).max(1) as usize
}

fn connections() -> usize {
    env_u64("VOLTO_BENCH_CONNECTIONS", 64).max(1) as usize
}

fn reps() -> usize {
    env_u64("VOLTO_BENCH_REPS", 3).max(1) as usize
}

/// A wall-clock budget per repetition, replacing the packet count when set.
///
/// The profiling mode: `/usr/bin/sample` needs a steady state to sample, which a repetition that
/// finishes in two seconds does not provide.
fn seconds() -> Option<Duration> {
    match env_u64("VOLTO_BENCH_SECONDS", 0) {
        0 => None,
        secs => Some(Duration::from_secs(secs)),
    }
}

/// Held by each benchmark for its whole length, so two never run at once.
///
/// The allocation counters, the process CPU and the proxy runtime belong to the whole process, and
/// [`Window::open`] zeroes the counters, so a second benchmark running beside the first would reset
/// its counts and add its own CPU to them. libtest runs tests on parallel threads unless told
/// `--test-threads=1`.
static SERIAL: Mutex<()> = Mutex::new(());

/// One benchmark under way: holds [`SERIAL`], and prints the load average at its start and at its
/// end when it is dropped.
///
/// The guard is held across `.await`s. `#[tokio::test]` blocks the test's own thread on the body,
/// so the guard stays on the thread that took it, and each benchmark takes it once. A benchmark
/// that panicked leaves the mutex poisoned, and the next one takes it anyway: the panic is reported
/// on its own, and the data the mutex guards is `()`.
struct Bench {
    name: &'static str,
    load: [f64; 3],
    _serial: MutexGuard<'static, ()>,
}

/// Starts the benchmark `name`: waits for any other to finish, prints the header once per process,
/// and reads the load average.
fn begin(name: &'static str) -> Bench {
    let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    header();
    Bench {
        name,
        load: load_average(),
        _serial: serial,
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let [a, b, c] = self.load;
        let [x, y, z] = load_average();
        println!(
            "bench header {}: load average (1, 5, 15 min) {a:.2} {b:.2} {c:.2} at the start, \
             {x:.2} {y:.2} {z:.2} at the end",
            self.name
        );
    }
}

/// Prints the caveats once per process, so a captured log explains itself.
fn header() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        println!(
            "bench header: client, proxy and target share this process; cpu, cpu-s/GB, \
             cpu-us/pkt and cpu-us/cycle are the sum of all three."
        );
        let source = if cfg!(target_os = "linux") {
            "from /proc/self/task/<tid>/schedstat, short by up to one scheduler tick for a thread \
             running at a window's end"
        } else {
            "from thread_info(THREAD_EXTENDED_INFO) on each thread's Mach port, short by the time \
             since the kernel last updated the counters of a thread running at a window's end"
        };
        println!(
            "bench header: the proxy runs on its own runtime, threads named {PROXY_THREAD}; proxy \
             cpu and the proxy-cpu figures are those threads' user plus system time {source}, \
             client and target excluded."
        );
        // The platform caveat is the one line a captured log is read against later, so it must
        // describe the host it ran on rather than the host it was written on.
        match std::env::consts::OS {
            "linux" => println!(
                "bench header: loopback on linux, where quinn-udp batches with GSO/GRO as the \
                 deployment does; absolute udp rates are still loopback rates, not a path's."
            ),
            os => println!(
                "bench header: loopback on {os}, where quinn-udp has no GSO/GRO and a batch size \
                 of one; absolute udp rates do not carry to linux, the cost breakdown does."
            ),
        }
        println!(
            "bench header: threads={}, proxy_workers={}, mb={}, packets={}, cycles={}, \
             concurrent={}, sessions={}, connections={}, reps={}, seconds={:?}",
            std::thread::available_parallelism().map_or(0, |n| n.get()),
            proxy_runtime().metrics().num_workers(),
            megabytes() / (1024 * 1024),
            packets(),
            cycles(),
            concurrent(),
            sessions(),
            connections(),
            reps(),
            seconds(),
        );
    });
}

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

/// The byte a [`spawn_tcp_source`] writes when a client is connected, and the byte the client
/// writes back to start the transfer.
const SOURCE_SIGNAL: [u8; 1] = [0x5a];

/// A TCP target that writes [`SOURCE_SIGNAL`], waits for the client's, and then writes `total`
/// bytes as fast as the socket takes them.
///
/// A client that has read the first signal has a tunnel that carries data to it. It opens its
/// window and then writes its own signal, so no byte of `total` moves outside the window and the
/// tunnel's setup stays out of it. The window holds the signal's one-way trip to the target. A
/// target that wrote from the moment it was connected would race the window: the proxy connects
/// before it answers the CONNECT, and `bauta` answers SOCKS5 before it sends the CONNECT.
async fn spawn_tcp_source(total: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind source");
    let addr = listener.local_addr().expect("source address");

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut signal = [0u8; 1];
                if socket.write_all(&SOURCE_SIGNAL).await.is_err()
                    || socket.read_exact(&mut signal).await.is_err()
                {
                    return;
                }
                let chunk = vec![0x5au8; 64 * 1024];
                let mut left = total;
                while left > 0 {
                    let take = left.min(chunk.len());
                    if socket.write_all(&chunk[..take]).await.is_err() {
                        return;
                    }
                    left -= take;
                }
                // Dropping the socket is the EOF the proxy turns into a stream FIN, which is what
                // ends the client's read loop.
            });
        }
    });

    addr
}

/// A TCP target that reads to EOF and reports how many bytes it swallowed.
async fn spawn_tcp_sink() -> (SocketAddr, mpsc::Receiver<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind sink");
    let addr = listener.local_addr().expect("sink address");
    let (tx, rx) = mpsc::channel(4);

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 256 * 1024];
                let mut total = 0usize;
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => total += n,
                    }
                }
                let _ = tx.send(total).await;
            });
        }
    });

    (addr, rx)
}

/// A UDP target that counts what arrives and answers nothing.
///
/// Each packet returns a permit to `window`, which is what keeps the client from outrunning the
/// pipeline: the two together bound the packets in flight without needing a reply path that would
/// make the measurement bidirectional.
async fn spawn_udp_sink(window: Arc<Semaphore>) -> (SocketAddr, Arc<AtomicU64>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp sink");
    let addr = socket.local_addr().expect("udp sink address");
    let received = Arc::new(AtomicU64::new(0));

    let counter = received.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok(_) => {
                    counter.fetch_add(1, Ordering::Relaxed);
                    window.add_permits(1);
                }
                Err(_) => return,
            }
        }
    });

    (addr, received)
}

/// A UDP target that answers each packet with a burst of `burst` replies.
///
/// The client meters the bursts, so the packets in flight towards it stay bounded while the target
/// still gets to send back to back -- which is the shape of the download direction the proxy
/// actually has to survive.
async fn spawn_udp_burst_target(size: usize, burst: usize) -> (SocketAddr, Arc<AtomicU64>) {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp burst");
    let addr = socket.local_addr().expect("udp burst address");
    let sent = Arc::new(AtomicU64::new(0));

    let counter = sent.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let reply = vec![0x5au8; size];
        loop {
            let from = match socket.recv_from(&mut buf).await {
                Ok((_, from)) => from,
                Err(_) => return,
            };
            for i in 0..burst {
                // A loopback socket can refuse a packet under pressure; that is a drop before the
                // proxy ever sees it, so it must not be counted as one the proxy lost.
                if socket.send_to(&reply, from).await.is_ok() {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                if i % 32 == 31 {
                    tokio::task::yield_now().await;
                }
            }
        }
    });

    (addr, sent)
}

/// Allows loopback targets and turns the RFC 9298 §7 amplification cap off.
///
/// The cap exists to stop a session whose target never answers; the uplink benchmark is exactly
/// such a session by construction, so leaving the cap on would measure the cap rather than the
/// path.
const UNMETERED: &str = "[security]\nallow_private_networks = true\nunanswered_packet_budget = 0\n";

// ---------------------------------------------------------------------------
// Scenario 1: TCP throughput
// ---------------------------------------------------------------------------

async fn tcp_download(total: usize) -> Rep {
    let server = start_proxy(ALLOW_PRIVATE);
    let target = spawn_tcp_source(total).await;
    let mut client = H3Client::connect(&server).await;
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    let signal = read_at_least(&mut stream, SOURCE_SIGNAL.len()).await;
    assert_eq!(signal[..], SOURCE_SIGNAL, "the target is connected");

    // The clock starts once the tunnel carries data: setting a tunnel up is scenario 4's subject,
    // not this one's.
    let window = Window::open();
    stream
        .send_data(Bytes::from_static(&SOURCE_SIGNAL))
        .await
        .expect("start the download");
    let received = tokio::time::timeout(Duration::from_secs(300), async {
        let mut received = 0usize;
        while let Some(chunk) = stream.recv_data().await.expect("read the tunnel") {
            received += chunk.remaining();
        }
        received
    })
    .await
    .expect("the download finished inside the budget");
    let totals = window.close();

    assert_eq!(received, total, "the download was truncated");
    Rep::new(totals, total as f64, total as f64, 0.0, 0.0)
}

async fn tcp_upload(total: usize) -> Rep {
    let server = start_proxy(ALLOW_PRIVATE);
    let (target, mut done) = spawn_tcp_sink().await;
    let mut client = H3Client::connect(&server).await;
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // One buffer, sliced per write: `Bytes::slice` shares it, so the send loop itself allocates
    // nothing and the allocations counted are the pipeline's.
    let source = Bytes::from(vec![0x5au8; 64 * 1024]);

    let window = Window::open();
    let mut left = total;
    while left > 0 {
        let take = left.min(source.len());
        stream
            .send_data(source.slice(..take))
            .await
            .expect("write into the tunnel");
        left -= take;
    }
    stream.finish().expect("finish the request stream");

    // The transfer is over when the *target* has it, not when the client handed it to quinn:
    // everything still in flight is work this process has not done.
    let sunk = tokio::time::timeout(Duration::from_secs(300), done.recv())
        .await
        .expect("the upload finished inside the budget")
        .expect("the sink reported");
    let totals = window.close();

    assert_eq!(sunk, total, "the upload was truncated");
    Rep::new(totals, total as f64, total as f64, 0.0, 0.0)
}

// ---------------------------------------------------------------------------
// Scenarios 2 and 3: UDP, client to target
// ---------------------------------------------------------------------------

/// Datagrams in flight from the target towards the client.
///
/// Loopback's RTT is tens of microseconds, so a few hundred packets is already far more than the
/// pipeline needs to stay busy; the window is here to stop the queues from being the experiment.
const IN_FLIGHT: usize = 256;

/// Datagrams in flight from the client towards the target.
///
/// Deliberately below `h3::connection::INBOUND_QUEUE_DEPTH` (64), the per-session channel the
/// connection's datagram router `try_send`s into. That queue is the real bound on this direction:
/// the router drops rather than blocks, by design, so letting more than 64 packets pile up in front
/// of one session measures the drop policy instead of the forwarding cost.
const UPLINK_IN_FLIGHT: usize = 48;

async fn udp_uplink(size: usize, count: u64, budget: Option<Duration>) -> Rep {
    let server = start_proxy(UNMETERED);
    let permits = Arc::new(Semaphore::new(UPLINK_IN_FLIGHT));
    let (target, delivered) = spawn_udp_sink(permits.clone()).await;
    let mut client = H3Client::connect(&server).await;
    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    // Encoded once and cloned per send: cloning `Bytes` is a refcount bump, so the client
    // contributes no per-packet allocation and what the counter sees is the proxy's own.
    let payload = vec![0x5au8; size];
    let encoded = datagram::encode_udp_payload(qsid, &payload);
    assert!(
        encoded.len() <= client.quic.max_datagram_size().unwrap_or(0),
        "a {size}-byte payload does not fit this connection's datagrams"
    );

    let window = Window::open();
    paced_uplink(window, size, count, budget, &permits, &delivered, || {
        std::future::ready(client.quic.send_datagram(encoded.clone()).is_ok())
    })
    .await
}

/// Sends a datagram of `size` bytes with `send` until `count` were sent or `budget` has passed, at
/// most [`UPLINK_IN_FLIGHT`] of them not yet seen by the target, and closes `window` when the
/// target has seen the last one or has stopped seeing more.
///
/// `permits` and `delivered` are those of the target, a [`spawn_udp_sink`]. Datagrams the target
/// saw before the call are not counted. `send` says whether the datagram went out.
async fn paced_uplink<F, Fut>(
    window: Window,
    size: usize,
    count: u64,
    budget: Option<Duration>,
    permits: &Semaphore,
    delivered: &AtomicU64,
    mut send: F,
) -> Rep
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let before = delivered.load(Ordering::Relaxed);
    let sent = Arc::new(AtomicU64::new(0));
    let counted = sent.clone();
    let started = window.wall;

    // Each datagram takes a permit that only its arrival at the target gives back, so every
    // datagram lost on the way keeps one. Once all of them are kept the loop waits on the semaphore
    // until this timeout, and a window that includes that wait is not a measurement.
    let send_budget = budget.unwrap_or(Duration::from_secs(120)) + Duration::from_secs(30);
    let finished = tokio::time::timeout(send_budget, async {
        let mut n = 0u64;
        while n < count {
            let permit = permits.acquire().await.expect("the window stays open");
            // The target hands permits back explicitly, one per packet it sees.
            permit.forget();

            if !send().await {
                break;
            }
            n += 1;
            counted.store(n, Ordering::Relaxed);

            if n.is_multiple_of(64)
                && let Some(budget) = budget
                && started.elapsed() >= budget
            {
                break;
            }
        }
    })
    .await;

    let sent = sent.load(Ordering::Relaxed);
    if finished.is_err() {
        let kept = UPLINK_IN_FLIGHT.saturating_sub(permits.available_permits());
        panic!(
            "the uplink send loop stalled: {sent} of {count} datagrams were sent in \
             {send_budget:?}, and {kept} of the {UPLINK_IN_FLIGHT} permits had not come \
             back, one per datagram the target has not seen"
        );
    }

    // Drain: the last `UPLINK_IN_FLIGHT` packets are still in the pipeline. The end instant is when
    // the target stopped making progress, so a lossy run is not charged for the time it spent
    // waiting for packets that will never arrive.
    let mut seen = delivered.load(Ordering::Relaxed) - before;
    let mut progressed = Instant::now();
    let end = loop {
        let now = delivered.load(Ordering::Relaxed) - before;
        if now >= sent {
            break Instant::now();
        }
        if now != seen {
            seen = now;
            progressed = Instant::now();
        } else if progressed.elapsed() > Duration::from_millis(300) {
            break progressed;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    };
    let totals = window.close_at(end);
    let arrived = (delivered.load(Ordering::Relaxed) - before).min(sent);

    Rep::new(
        totals,
        arrived as f64,
        (arrived as usize * size) as f64,
        sent as f64,
        arrived as f64,
    )
}

// ---------------------------------------------------------------------------
// Scenarios 2 and 3: UDP, target to client
// ---------------------------------------------------------------------------

/// Replies a single request draws from the burst target in the two bulk scenarios: the client's
/// direction carries one packet in 64, so the session seldom has anything to send to the target.
const BURST: usize = 64;

/// Replies a single request draws in the flow scenario, and the request's size.
///
/// RFC 9000 §13.2.2: "A receiver SHOULD send an ACK frame after receiving at least two
/// ack-eliciting packets." A short-header packet that carries one ACK frame is about 40 bytes. So a
/// download over QUIC inside a UDP session is one small datagram towards the target for every two
/// large ones towards the client, and the session serves both directions all the time.
const FLOW_BURST: usize = 2;
const FLOW_ACK: [u8; 40] = [0x5a; 40];

/// `count` datagrams of `size` bytes from the target to the client, `burst` of them for each
/// `request` the client sends.
async fn udp_downlink(
    size: usize,
    count: u64,
    budget: Option<Duration>,
    burst: usize,
    request: &[u8],
) -> Rep {
    let server = start_proxy(ALLOW_PRIVATE);
    let (target, target_sent) = spawn_udp_burst_target(size, burst).await;
    let mut client = H3Client::connect(&server).await;
    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    let request = datagram::encode_udp_payload(qsid, request);
    let limit = client.quic.max_datagram_size().unwrap_or(0);
    assert!(
        datagram::encoded_len(qsid, datagram::CONTEXT_ID_UDP_PAYLOAD, size) <= limit,
        "a {size}-byte reply does not fit this connection's datagrams"
    );

    let burst = burst as u64;
    let requests = count.div_ceil(burst);
    let mut requested = 0u64;
    let mut received = 0u64;
    let mut payload_bytes = 0u64;

    // A single timer for the whole loop, reset in batches: a per-packet timeout would allocate once
    // per packet and land in the number this whole harness exists to measure.
    let idle = tokio::time::sleep(Duration::from_millis(400));
    tokio::pin!(idle);

    let window = Window::open();
    let started = window.wall;
    let mut last_seen = started;

    // Prime the pipe.
    while requested < requests && requested * burst <= received + IN_FLIGHT as u64 {
        client
            .quic
            .send_datagram(request.clone())
            .expect("send a request");
        requested += 1;
    }

    let end = loop {
        tokio::select! {
            biased;
            raw = client.quic.read_datagram() => {
                let Ok(raw) = raw else { break last_seen };
                let decoded = datagram::decode(raw).expect("the proxy encodes valid datagrams");
                if received == 0 {
                    assert_eq!(decoded.quarter_stream_id, qsid, "datagram misrouted");
                }
                received += 1;
                payload_bytes += decoded.payload.len() as u64;
                last_seen = Instant::now();

                while requested < requests
                    && requested * burst <= received + IN_FLIGHT as u64
                {
                    if client.quic.send_datagram(request.clone()).is_err() {
                        break;
                    }
                    requested += 1;
                }

                if received.is_multiple_of(64) {
                    idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(400));
                    if let Some(budget) = budget
                        && started.elapsed() >= budget
                    {
                        break last_seen;
                    }
                }
                if requested == requests && received >= requests * burst {
                    break Instant::now();
                }
            }
            _ = &mut idle => break last_seen,
        }
    };
    let totals = window.close_at(end);

    // What the target managed to put on the wire is the honest denominator: a packet loopback
    // refused at the target was never the proxy's to lose.
    let offered = target_sent.load(Ordering::Relaxed).max(received);

    Rep::new(
        totals,
        received as f64,
        payload_bytes as f64,
        offered as f64,
        received as f64,
    )
}

// ---------------------------------------------------------------------------
// Scenario 3b: UDP, many sessions with one datagram in flight each
// ---------------------------------------------------------------------------

/// `sessions` sessions on one connection to one echo target, each with one datagram in flight: the
/// client sends a session's next datagram when the echo of its last one arrives.
///
/// The two scenarios above keep a single session supplied, so its loop takes packets in bursts and
/// seldom waits. Here every packet finds its session waiting, in both directions. That is the shape
/// of request and response traffic, and the one in which the cost of a session's wait shows. A unit
/// is one round trip, so two packets through the proxy.
async fn udp_echo(sessions: usize, size: usize, count: u64, budget: Option<Duration>) -> Rep {
    udp_echo_over(1, sessions, size, count, budget).await
}

/// One client connection of the echo scenarios, with its sessions open.
struct EchoConnection {
    client: H3Client,
    /// Each session's datagram, encoded once and cloned per send, as in the uplink scenario.
    requests: HashMap<u64, Bytes>,
    /// Kept for the run: dropping a request stream would end its session.
    _streams: Vec<common::ClientStream>,
}

/// What one connection's run carried, and when its last datagram arrived.
struct EchoRun {
    sent: u64,
    received: u64,
    payload_bytes: u64,
    end: Instant,
}

impl EchoConnection {
    async fn open(
        server: &common::TestServer,
        target: SocketAddr,
        sessions: usize,
        size: usize,
    ) -> Self {
        let mut client = H3Client::connect(server).await;
        let limit = client.quic.max_datagram_size().unwrap_or(0);

        let payload = vec![0x5au8; size];
        let mut requests = HashMap::with_capacity(sessions);
        let mut streams = Vec::with_capacity(sessions);
        for _ in 0..sessions {
            let (qsid, stream) = open_udp_session(&mut client, server, target).await;
            let encoded = datagram::encode_udp_payload(qsid, &payload);
            assert!(
                encoded.len() <= limit,
                "a {size}-byte payload does not fit this connection's datagrams"
            );
            requests.insert(qsid, encoded);
            streams.push(stream);
        }

        Self {
            client,
            requests,
            _streams: streams,
        }
    }

    /// Keeps one datagram in flight on each session until `count` were sent or `budget` has passed,
    /// and returns once every echo has arrived.
    async fn run(self, count: u64, budget: Option<Duration>) -> EchoRun {
        let mut sent = 0u64;
        let mut received = 0u64;
        let mut payload_bytes = 0u64;
        let mut stopping = false;

        // A single timer for the whole loop, reset in batches, as in the downlink scenario. It ends
        // a repetition in which every session has lost its datagram, which nothing else would
        // notice.
        let idle = tokio::time::sleep(Duration::from_millis(400));
        tokio::pin!(idle);

        let started = Instant::now();
        let mut last_seen = started;
        let mut last_reset = started;

        for request in self.requests.values() {
            self.client
                .quic
                .send_datagram(request.clone())
                .expect("send a session's first datagram");
            sent += 1;
        }

        let end = loop {
            tokio::select! {
                biased;
                raw = self.client.quic.read_datagram() => {
                    let Ok(raw) = raw else { break last_seen };
                    let decoded = datagram::decode(raw).expect("the proxy encodes valid datagrams");
                    let request = self
                        .requests
                        .get(&decoded.quarter_stream_id)
                        .expect("an echo belongs to a session this client opened");
                    received += 1;
                    payload_bytes += decoded.payload.len() as u64;
                    last_seen = Instant::now();

                    let reset_due =
                        last_seen.saturating_duration_since(last_reset) >= Duration::from_millis(100);
                    if reset_due {
                        idle.as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_millis(400));
                        last_reset = last_seen;
                    }
                    if (reset_due || received.is_multiple_of(64))
                        && let Some(budget) = budget
                        && started.elapsed() >= budget
                    {
                        stopping = true;
                    }
                    stopping = stopping || sent >= count;

                    if !stopping && self.client.quic.send_datagram(request.clone()).is_ok() {
                        sent += 1;
                    } else if received >= sent {
                        break Instant::now();
                    }
                }
                _ = &mut idle => break last_seen,
            }
        };

        EchoRun {
            sent,
            received,
            payload_bytes,
            end,
        }
    }
}

/// [`udp_echo`] over `connections` client connections, each with `sessions` sessions, to one echo
/// target. `count` is the whole run's, shared evenly.
///
/// With one connection every session's datagram goes through that connection's driver and its one
/// lock. With many, the proxy's endpoint sorts each packet to its connection and each connection
/// has its own driver, its own tasks and its own lock, which is what several clients are.
async fn udp_echo_over(
    connections: usize,
    sessions: usize,
    size: usize,
    count: u64,
    budget: Option<Duration>,
) -> Rep {
    let server = start_proxy(&format!(
        "[limits]\nmax_targets_per_conn = {}\nmax_connections = {}\n{ALLOW_PRIVATE}",
        sessions + 8,
        connections + 8
    ));
    let target = common::spawn_udp_echo_target().await;

    let mut open = Vec::with_capacity(connections);
    for _ in 0..connections {
        open.push(EchoConnection::open(&server, target, sessions, size).await);
    }

    let window = Window::open();
    let each = count.div_ceil(connections as u64);
    let runs = open
        .into_iter()
        .map(|connection| tokio::spawn(connection.run(each, budget)))
        .collect();
    echo_rep(window, runs).await
}

/// The repetition the echo `runs` add up to, with `window` closed when the last datagram of any of
/// them arrived.
async fn echo_rep(window: Window, runs: Vec<tokio::task::JoinHandle<EchoRun>>) -> Rep {
    let mut sent = 0u64;
    let mut received = 0u64;
    let mut payload_bytes = 0u64;
    let mut end = window.wall;
    for run in runs {
        let run = run.await.expect("an echo loop ran to its end");
        sent += run.sent;
        received += run.received;
        payload_bytes += run.payload_bytes;
        end = end.max(run.end);
    }
    let totals = window.close_at(end);

    Rep::new(
        totals,
        received as f64,
        payload_bytes as f64,
        sent as f64,
        received as f64,
    )
}

// ---------------------------------------------------------------------------
// Scenario 3e: connections that carry nothing
// ---------------------------------------------------------------------------

/// `connections` client connections that stay open and carry nothing for `length`, while the proxy
/// keeps each alive once a second.
///
/// A client that is not being used holds its connection open, and the proxy's keep-alive is then
/// the only traffic on it. The proxy's default interval is 20 seconds. One second here makes a
/// short run hold enough of them to measure. A unit is one connection for one second, so one
/// keep-alive and its acknowledgement.
async fn idle_connections(connections: usize, length: Duration) -> Rep {
    let server = start_proxy(&format!(
        "[limits]\nmax_connections = {}\nkeep_alive_interval = 1\n{ALLOW_PRIVATE}",
        connections + 8
    ));
    let mut open = Vec::with_capacity(connections);
    for _ in 0..connections {
        open.push(H3Client::connect(&server).await);
    }

    let window = Window::open();
    tokio::time::sleep(length).await;
    let totals = window.close();

    for client in &open {
        assert!(
            client.quic.close_reason().is_none(),
            "an idle connection did not last the run"
        );
    }

    let units = connections as f64 * length.as_secs_f64();
    Rep::new(totals, units, 0.0, 0.0, 0.0)
}

/// `connections` authenticated client connections (each having completed and closed one authorized
/// TCP `CONNECT` before the measured window) that stay open and carry nothing for `length` while
/// the proxy keeps each alive once a second.
async fn idle_connections_authenticated(connections: usize, length: Duration) -> Rep {
    let server = start_proxy(&format!(
        "[auth]\nusers = [{{ username = \"bench\", password = \"secret\" }}]\n\
         [limits]\nmax_connections = {}\nkeep_alive_interval = 1\n{ALLOW_PRIVATE}",
        connections + 8
    ));
    let target = common::spawn_echo_target().await;
    let authority = target.to_string();
    let credentials = common::basic_credentials("bench", "secret");
    let mut open = Vec::with_capacity(connections);
    for _ in 0..connections {
        let mut client = H3Client::connect(&server).await;
        let mut req = common::connect_request(&authority);
        common::authorize(&mut req, &credentials);
        let mut stream = client
            .send
            .send_request(req)
            .await
            .expect("send authenticating request");
        let resp = stream
            .recv_response()
            .await
            .expect("receive authenticating 200");
        assert_eq!(resp.status, volto::h3api::Status::OK);
        close_and_drain(&mut stream).await;
        open.push(client);
    }

    let window = Window::open();
    tokio::time::sleep(length).await;
    let totals = window.close();

    for client in &open {
        assert!(
            client.quic.close_reason().is_none(),
            "an authenticated idle connection did not last the run"
        );
    }

    let units = connections as f64 * length.as_secs_f64();
    Rep::new(totals, units, 0.0, 0.0, 0.0)
}

// ---------------------------------------------------------------------------
// Scenario 3c: UDP, a session that lives for one exchange
// ---------------------------------------------------------------------------

/// Sessions open at once in the one-shot scenario: a client resolving the names of one page asks
/// for a handful together.
const ONE_SHOT_AT_ONCE: usize = 16;

/// The size of a query and of its answer in the one-shot scenario.
const ONE_SHOT_PAYLOAD: usize = 48;

/// `count` sessions that each carry one datagram to the target and one back, then close,
/// [`ONE_SHOT_AT_ONCE`] of them open together.
///
/// This is a DNS query or a time request through the tunnel: the session's whole life is its setup,
/// two packets and its end. The churn scenario opens and closes sessions that carry nothing, and
/// the echo scenario keeps its sessions for the whole run, so neither pays for a first packet and a
/// last one on every session. A unit is one session.
async fn udp_one_shot(count: u64) -> Rep {
    let server = start_proxy(&format!(
        "[limits]\nmax_targets_per_conn = 64\n{ALLOW_PRIVATE}"
    ));
    let target = common::spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let query = [0x5au8; ONE_SHOT_PAYLOAD];

    let mut answered = 0u64;
    let mut payload_bytes = 0u64;

    let idle = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(idle);

    let window = Window::open();
    let mut last_seen = window.wall;
    let mut opened = 0u64;
    while opened < count {
        let at_once = (count - opened).min(ONE_SHOT_AT_ONCE as u64) as usize;
        let mut streams = Vec::with_capacity(at_once);
        for _ in 0..at_once {
            let (qsid, stream) = open_udp_session(&mut client, &server, target).await;
            client
                .quic
                .send_datagram(datagram::encode_udp_payload(qsid, &query))
                .expect("send a session's one datagram");
            streams.push(stream);
        }
        opened += at_once as u64;

        // A datagram loopback dropped has no retransmission, so the wait for a batch's answers is
        // bounded by one reused timer and what did not arrive is reported as loss rather than
        // charging the timeout wait to `wall_s`.
        idle.as_mut()
            .reset(tokio::time::Instant::now() + Duration::from_secs(2));
        let mut batch_answered = 0usize;
        for _ in 0..at_once {
            let raw = tokio::select! {
                biased;
                res = client.quic.read_datagram() => match res {
                    Ok(raw) => raw,
                    Err(_) => break,
                },
                _ = &mut idle => break,
            };
            let decoded = datagram::decode(raw).expect("the proxy encodes valid datagrams");
            answered += 1;
            batch_answered += 1;
            payload_bytes += decoded.payload.len() as u64;
            last_seen = Instant::now();
        }

        for stream in &mut streams {
            close_and_drain(stream).await;
        }
        if batch_answered == at_once {
            last_seen = Instant::now();
        }
    }
    let totals = window.close_at(last_seen);

    Rep::new(
        totals,
        count as f64,
        payload_bytes as f64,
        count as f64,
        answered as f64,
    )
}

// ---------------------------------------------------------------------------
// Scenario 3d: TCP, a tunnel that lives for one request and one response
// ---------------------------------------------------------------------------

/// The request and the response of the exchange scenario: a small request for a small page.
const EXCHANGE_REQUEST: usize = 512;
const EXCHANGE_RESPONSE: usize = 16 * 1024;

/// A TCP target that reads a request of `request` bytes, answers with `response` bytes and then
/// waits for the client to close.
async fn spawn_tcp_responder(request: usize, response: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind responder");
    let addr = listener.local_addr().expect("responder address");

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut asked = vec![0u8; request];
                if socket.read_exact(&mut asked).await.is_err() {
                    return;
                }
                if socket.write_all(&vec![0x5au8; response]).await.is_err() {
                    return;
                }
                // The client's FIN arrives as a read of nothing. Dropping the socket then is the
                // EOF the proxy turns into a stream FIN.
                while matches!(socket.read(&mut asked).await, Ok(n) if n > 0) {}
            });
        }
    });

    addr
}

/// `count` tunnels, one after the other, that each carry one request to the target and one response
/// back, then close.
///
/// This is most of what a browsing client does. The churn scenario's tunnels carry nothing and the
/// throughput scenarios' tunnel carries a gigabyte, so neither shows what a tunnel costs when its
/// setup, its first bytes in each direction and its end are its whole life. A unit is one tunnel.
async fn tcp_exchange(count: u64) -> Rep {
    let server = start_proxy(&format!(
        "[limits]\nmax_targets_per_conn = 64\n{ALLOW_PRIVATE}"
    ));
    let target = spawn_tcp_responder(EXCHANGE_REQUEST, EXCHANGE_RESPONSE).await;
    let mut client = H3Client::connect(&server).await;
    let authority = target.to_string();
    let request = Bytes::from(vec![0x5au8; EXCHANGE_REQUEST]);

    let window = Window::open();
    for _ in 0..count {
        let mut stream = open_tcp_tunnel(&mut client, &authority).await;
        stream
            .send_data(request.clone())
            .await
            .expect("write the request into the tunnel");
        let response = read_at_least(&mut stream, EXCHANGE_RESPONSE).await;
        assert_eq!(
            response.len(),
            EXCHANGE_RESPONSE,
            "the response was not the one asked for"
        );
        close_and_drain(&mut stream).await;
    }
    let totals = window.close();

    let carried = count as usize * (EXCHANGE_REQUEST + EXCHANGE_RESPONSE);
    Rep::new(totals, count as f64, carried as f64, 0.0, 0.0)
}

// ---------------------------------------------------------------------------
// Scenario 4: churn
// ---------------------------------------------------------------------------

async fn tcp_churn(count: u64) -> Rep {
    let server = start_proxy(&format!(
        "[limits]\nmax_targets_per_conn = 64\n{ALLOW_PRIVATE}"
    ));
    let target = common::spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let authority = target.to_string();

    let window = Window::open();
    for _ in 0..count {
        let mut stream = open_tcp_tunnel(&mut client, &authority).await;
        // Closing without a round trip would measure a tunnel that may never have reached its
        // target; a FIN answered by the target's EOF proves the whole path was built and torn down.
        close_and_drain(&mut stream).await;
    }
    let totals = window.close();

    Rep::new(totals, count as f64, 0.0, 0.0, 0.0)
}

async fn udp_churn(count: u64) -> Rep {
    let server = start_proxy(&format!(
        "[limits]\nmax_targets_per_conn = 64\n{ALLOW_PRIVATE}"
    ));
    let target = common::spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let window = Window::open();
    for _ in 0..count {
        let (_qsid, mut stream) = open_udp_session(&mut client, &server, target).await;
        close_and_drain(&mut stream).await;
    }
    let totals = window.close();

    Rep::new(totals, count as f64, 0.0, 0.0, 0.0)
}

/// Opens `count` tunnels on one connection, then closes them all.
async fn concurrent_tunnels(count: usize) -> (Rep, Rep) {
    let server = start_proxy(&format!(
        "[limits]\nmax_targets_per_conn = {}\n{ALLOW_PRIVATE}",
        count + 8
    ));
    let target = common::spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let authority = target.to_string();

    let opening = Window::open();
    let mut streams = Vec::with_capacity(count);
    for _ in 0..count {
        streams.push(open_tcp_tunnel(&mut client, &authority).await);
    }
    let open_totals = opening.close();

    let closing = Window::open();
    for stream in &mut streams {
        stream.finish().expect("finish the request stream");
    }
    for stream in &mut streams {
        read_to_end(stream).await;
    }
    let close_totals = closing.close();

    (
        Rep::new(open_totals, count as f64, 0.0, 0.0, 0.0),
        Rep::new(close_totals, count as f64, 0.0, 0.0, 0.0),
    )
}

// ---------------------------------------------------------------------------
// The benchmarks
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_tcp_download() {
    let _bench = begin("tcp_download");
    let total = megabytes();
    // Warm-up: the first run pays for lazily initialised crypto, thread spawns and a cold
    // allocator, none of which the steady state pays again.
    tcp_download(total / 8).await;

    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(tcp_download(total).await);
    }
    report("tcp_download", Kind::Bytes, &results);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_tcp_upload() {
    let _bench = begin("tcp_upload");
    let total = megabytes();
    tcp_upload(total / 8).await;

    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(tcp_upload(total).await);
    }
    report("tcp_upload", Kind::Bytes, &results);
}

/// Warms one UDP direction up, then measures it.
///
/// The phase marker is for the profiler rather than the reader: sampling has to be aimed at a
/// steady state, and a line appearing on stdout is something a script outside the process can wait
/// for. It is printed only in the timed mode, which is the only mode long enough to sample.
async fn udp_direction<F, Fut>(
    name: &str,
    size: usize,
    count: u64,
    budget: Option<Duration>,
    direction: F,
) where
    F: Fn(usize, u64, Option<Duration>) -> Fut,
    Fut: std::future::Future<Output = Rep>,
{
    // The warm-up pays for lazily initialised crypto, thread spawns and a cold allocator; a
    // fraction of the budget is enough for that.
    direction(size, count / 8, budget.map(|budget| budget / 8)).await;

    if budget.is_some() {
        println!("bench phase: {name} measuring");
    }

    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(direction(size, count, budget).await);
    }
    report(name, Kind::Packets, &results);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_udp_large_datagrams() {
    let _bench = begin("udp_large_datagrams");
    let count = packets();
    let budget = seconds();

    udp_direction("udp_1200_client_to_target", 1200, count, budget, udp_uplink).await;
    udp_direction(
        "udp_1200_target_to_client",
        1200,
        count,
        budget,
        |size, count, budget| udp_downlink(size, count, budget, BURST, b"go"),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_udp_small_datagrams() {
    let _bench = begin("udp_small_datagrams");
    let count = packets();
    let budget = seconds();

    udp_direction("udp_64_client_to_target", 64, count, budget, udp_uplink).await;
    udp_direction(
        "udp_64_target_to_client",
        64,
        count,
        budget,
        |size, count, budget| udp_downlink(size, count, budget, BURST, b"go"),
    )
    .await;
}

/// The echo scenario's sessions spread over as many connections: one session on each,
/// [`connections`] of them.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_udp_echo_connections() {
    let _bench = begin("udp_echo_connections");
    let connections = connections();

    udp_direction(
        "udp_100_echo_connections",
        100,
        packets(),
        seconds(),
        |size, count, budget| udp_echo_over(connections, 1, size, count, budget),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_idle_connections() {
    let _bench = begin("idle_connections");
    let connections = connections();
    let length = seconds().unwrap_or(Duration::from_secs(10));

    idle_connections(connections, length / 8).await;
    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(idle_connections(connections, length).await);
    }
    report("idle_connections", Kind::Cycles, &results);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_idle_connections_authenticated() {
    let _bench = begin("idle_connections_authenticated");
    let connections = connections();
    let length = seconds().unwrap_or(Duration::from_secs(10));

    idle_connections_authenticated(connections, length / 8).await;
    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(idle_connections_authenticated(connections, length).await);
    }
    report("idle_connections_authenticated", Kind::Cycles, &results);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_udp_flow() {
    let _bench = begin("udp_flow");

    udp_direction(
        "udp_1200_down_40_up",
        1200,
        packets(),
        seconds(),
        |size, count, budget| udp_downlink(size, count, budget, FLOW_BURST, &FLOW_ACK),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_udp_echo_sessions() {
    let _bench = begin("udp_echo_sessions");
    let sessions = sessions();

    udp_direction(
        "udp_100_echo",
        100,
        packets(),
        seconds(),
        |size, count, budget| udp_echo(sessions, size, count, budget),
    )
    .await;
}

// The two scenarios whose unit lives for one exchange are tests of their own, so that a profile of
// one holds nothing of the other.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_tcp_exchange() {
    let _bench = begin("tcp_exchange");
    let count = cycles();

    tcp_exchange(count / 8).await;
    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(tcp_exchange(count).await);
    }
    report("tcp_exchange", Kind::Cycles, &results);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_udp_one_shot() {
    let _bench = begin("udp_one_shot");
    let count = cycles();

    udp_one_shot(count / 8).await;
    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(udp_one_shot(count).await);
    }
    report("udp_one_shot", Kind::Cycles, &results);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_tunnel_churn() {
    let _bench = begin("tunnel_churn");
    let count = cycles();

    tcp_churn(count / 8).await;
    let mut tcp = Vec::new();
    for _ in 0..reps() {
        tcp.push(tcp_churn(count).await);
    }
    report("tcp_churn", Kind::Cycles, &tcp);

    udp_churn(count / 8).await;
    let mut udp = Vec::new();
    for _ in 0..reps() {
        udp.push(udp_churn(count).await);
    }
    report("udp_churn", Kind::Cycles, &udp);
}

/// Separate from the churn benchmark so the resident-set figures mean something.
///
/// `ru_maxrss` is a high-water mark: once another benchmark in the same process has pushed the peak
/// up, a later delta reads as zero however much memory the tunnels really take. Run this one on its
/// own -- `--features operator-runs --test it_bench -- --ignored bench_concurrent_tunnels` -- and
/// the peak it reports is its own.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_concurrent_tunnels() {
    let _bench = begin("concurrent_tunnels");
    let at_once = concurrent();
    // Before the warm-up, so the peak below counts everything this benchmark added.
    let baseline = max_rss_bytes();
    // Warm-up, as the other benchmarks have: the first repetition would otherwise pay the cold
    // costs.
    concurrent_tunnels((at_once / 8).max(1)).await;

    let mut opens = Vec::new();
    let mut closes = Vec::new();
    for _ in 0..reps() {
        let (open, close) = concurrent_tunnels(at_once).await;
        opens.push(open);
        closes.push(close);
    }
    report("tcp_concurrent_open", Kind::Cycles, &opens);
    report("tcp_concurrent_close", Kind::Cycles, &closes);
    println!(
        "bench tcp_concurrent rss: peak {:.1} MiB after {at_once} tunnels, {:.1} MiB above the \
         pre-benchmark peak ({:.1} KiB per tunnel, client and proxy together)",
        max_rss_bytes() as f64 / (1024.0 * 1024.0),
        max_rss_bytes().saturating_sub(baseline) as f64 / (1024.0 * 1024.0),
        max_rss_bytes().saturating_sub(baseline) as f64 / 1024.0 / at_once as f64,
    );
}

// ---------------------------------------------------------------------------
// Scenario: mixed TCP bulk + UDP flow + paced short TCP CONNECT probes (D136)
// ---------------------------------------------------------------------------

/// A continuous TCP source that streams 64 KiB chunks until the client closes the tunnel.
async fn spawn_tcp_continuous_source() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind continuous tcp source");
    let addr = listener.local_addr().expect("continuous tcp source addr");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let chunk = vec![0x5au8; 64 * 1024];
                while socket.write_all(&chunk).await.is_ok() {}
            });
        }
    });
    addr
}

/// A short-exchange TCP target: reads `req_len` bytes, writes `resp_len` bytes, and closes cleanly.
async fn spawn_tcp_probe_target(req_len: usize, resp_len: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind probe target");
    let addr = listener.local_addr().expect("probe target addr");
    let resp = Arc::new(vec![0xa5u8; resp_len]);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let resp = resp.clone();
            tokio::spawn(async move {
                let mut req = vec![0u8; req_len];
                if socket.read_exact(&mut req).await.is_err() {
                    return;
                }
                let _ = socket.write_all(&resp).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    addr
}

/// A bidirectional UDP target answering each incoming datagram with one `reply_len`-byte datagram.
async fn spawn_udp_reply_target(reply_len: usize) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp reply target");
    let addr = socket.local_addr().expect("udp reply target addr");
    let reply = vec![0x3cu8; reply_len];
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((_, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&reply, from).await;
        }
    });
    addr
}

struct MixedRep {
    wall_s: f64,
    proxy_cpu_s: Option<f64>,
    allocs: u64,
    bulk_bytes: u64,
    udp_packets: u64,
    ttfb_us: Vec<u64>,
    rtt_us: Vec<u64>,
}

fn percentile_ms(samples: &[u64], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)] as f64 / 1000.0
}

fn median_f64(mut values: Vec<f64>) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    let mid = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[mid - 1] + values[mid]) / 2.0
    } else {
        values[mid]
    }
}

async fn run_mixed_tcp_udp(duration: Duration) -> MixedRep {
    const UDP_IN_FLIGHT: usize = 64;
    const UDP_DOWN_BYTES: usize = 1200;
    const UDP_UP_BYTES: usize = 40;
    const PROBE_REQ_BYTES: usize = 512;
    const PROBE_RESP_BYTES: usize = 16 * 1024;
    const PROBE_INTERVAL: Duration = Duration::from_millis(10);

    let server = start_proxy(ALLOW_PRIVATE);
    let bulk_target = spawn_tcp_continuous_source().await;
    let udp_target = spawn_udp_reply_target(UDP_DOWN_BYTES).await;
    let probe_target = spawn_tcp_probe_target(PROBE_REQ_BYTES, PROBE_RESP_BYTES).await;
    let probe_authority = probe_target.to_string();

    let mut client = H3Client::connect(&server).await;
    let mut bulk_stream = open_tcp_tunnel(&mut client, &bulk_target.to_string()).await;
    let (qsid, _udp_stream) = open_udp_session(&mut client, &server, udp_target).await;
    let udp_quic = client.quic.clone();
    let udp_req = datagram::encode_udp_payload(qsid, &[0x11u8; UDP_UP_BYTES]);

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let bulk_bytes = Arc::new(AtomicU64::new(0));
    let udp_packets = Arc::new(AtomicU64::new(0));

    let window = Window::open();

    // (a) Bulk TCP download saturating SEND_WINDOW.
    let bulk_counter = bulk_bytes.clone();
    let mut bulk_stop = stop_rx.clone();
    let bulk_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = bulk_stop.changed() => break,
                chunk = bulk_stream.recv_data() => {
                    match chunk {
                        Ok(Some(buf)) => {
                            bulk_counter.fetch_add(buf.remaining() as u64, Ordering::Relaxed);
                        }
                        _ => break,
                    }
                }
            }
        }
    });

    // (b) Bidirectional UDP flow (`1200 B` down / `40 B` up, `IN_FLIGHT = 64`).
    let udp_counter = udp_packets.clone();
    let mut udp_stop = stop_rx.clone();
    let udp_task = tokio::spawn(async move {
        for _ in 0..UDP_IN_FLIGHT {
            if udp_quic.send_datagram(udp_req.clone()).is_err() {
                break;
            }
        }
        loop {
            tokio::select! {
                biased;
                _ = udp_stop.changed() => break,
                raw = udp_quic.read_datagram() => {
                    let Ok(raw) = raw else { break };
                    if let Ok(decoded) = datagram::decode(raw)
                        && decoded.quarter_stream_id == qsid
                    {
                        udp_counter.fetch_add(1, Ordering::Relaxed);
                        let _ = udp_quic.send_datagram(udp_req.clone());
                    }
                }
            }
        }
    });

    // (c) Paced (`10 ms`) short TCP CONNECT exchange probes (`512 B` req / `16 KiB` resp).
    let probe_req = Bytes::from(vec![0x42u8; PROBE_REQ_BYTES]);
    let mut ttfb_us = Vec::new();
    let mut rtt_us = Vec::new();
    let deadline = Instant::now() + duration;
    let mut next_tick = tokio::time::Instant::now();
    while Instant::now() < deadline {
        tokio::time::sleep_until(next_tick).await;
        next_tick += PROBE_INTERVAL;
        if Instant::now() >= deadline {
            break;
        }
        let t0 = Instant::now();
        let mut stream = open_tcp_tunnel(&mut client, &probe_authority).await;
        let ttfb = t0.elapsed().as_micros() as u64;
        stream
            .send_data(probe_req.clone())
            .await
            .expect("send probe request");
        stream.finish().expect("finish probe request");
        let body = read_to_end(&mut stream).await;
        assert_eq!(body.len(), PROBE_RESP_BYTES, "probe response truncated");
        let rtt = t0.elapsed().as_micros() as u64;
        ttfb_us.push(ttfb);
        rtt_us.push(rtt);
    }

    let _ = stop_tx.send(true);
    let _ = bulk_task.await;
    let _ = udp_task.await;
    let totals = window.close();

    drop(_udp_stream);
    drop(client);
    drop(server);

    MixedRep {
        wall_s: totals.wall.as_secs_f64(),
        proxy_cpu_s: totals.proxy_cpu.map(|cpu| cpu.as_secs_f64()),
        allocs: totals.allocs,
        bulk_bytes: bulk_bytes.load(Ordering::Relaxed),
        udp_packets: udp_packets.load(Ordering::Relaxed),
        ttfb_us,
        rtt_us,
    }
}

/// Mixed-workload head-of-line benchmark on a single HTTP/3 connection: 1 bulk TCP download
/// saturating `SEND_WINDOW`, 1 bidirectional UDP flow (`1200 B` down / `40 B` up, `IN_FLIGHT =
/// 64`), and paced (`10 ms`) short TCP `CONNECT` probes (`512 B` req / `16 KiB` resp) measuring
/// response TTFB (`ANSWER_ROOM`, D136) and full RTT.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_mixed_tcp_udp() {
    let _bench = begin("mixed_tcp_udp");
    let window_dur = seconds().unwrap_or(Duration::from_secs(5));

    // 1 s warm-up.
    let _ = run_mixed_tcp_udp(Duration::from_secs(1)).await;

    let mut results = Vec::new();
    for i in 0..reps() {
        let rep = run_mixed_tcp_udp(window_dur).await;
        let bulk_mbs = rep.bulk_bytes as f64 / 1e6 / rep.wall_s.max(1e-9);
        let udp_pps = rep.udp_packets as f64 / rep.wall_s.max(1e-9);
        let proxy_cpu = rep
            .proxy_cpu_s
            .map_or_else(|| "n/a".to_owned(), |s| format!("{s:.3} s"));
        println!(
            "bench mixed_tcp_udp rep{}: bulk {:.1} MB/s, udp {:.0} pkt/s, probes {}, \
             ttfb p50/p95/p99 {:.2}/{:.2}/{:.2} ms, rtt p50/p99 {:.2}/{:.2} ms, \
             proxy-cpu {proxy_cpu}, allocs {}",
            i + 1,
            bulk_mbs,
            udp_pps,
            rep.ttfb_us.len(),
            percentile_ms(&rep.ttfb_us, 0.50),
            percentile_ms(&rep.ttfb_us, 0.95),
            percentile_ms(&rep.ttfb_us, 0.99),
            percentile_ms(&rep.rtt_us, 0.50),
            percentile_ms(&rep.rtt_us, 0.99),
            rep.allocs,
        );
        results.push(rep);
    }

    if results.len() > 1 {
        let bulk_mbs = median_f64(
            results
                .iter()
                .map(|r| r.bulk_bytes as f64 / 1e6 / r.wall_s.max(1e-9))
                .collect(),
        );
        let udp_pps = median_f64(
            results
                .iter()
                .map(|r| r.udp_packets as f64 / r.wall_s.max(1e-9))
                .collect(),
        );
        let probes = median_f64(results.iter().map(|r| r.ttfb_us.len() as f64).collect());
        let ttfb_p50 = median_f64(
            results
                .iter()
                .map(|r| percentile_ms(&r.ttfb_us, 0.50))
                .collect(),
        );
        let ttfb_p95 = median_f64(
            results
                .iter()
                .map(|r| percentile_ms(&r.ttfb_us, 0.95))
                .collect(),
        );
        let ttfb_p99 = median_f64(
            results
                .iter()
                .map(|r| percentile_ms(&r.ttfb_us, 0.99))
                .collect(),
        );
        let rtt_p50 = median_f64(
            results
                .iter()
                .map(|r| percentile_ms(&r.rtt_us, 0.50))
                .collect(),
        );
        let rtt_p99 = median_f64(
            results
                .iter()
                .map(|r| percentile_ms(&r.rtt_us, 0.99))
                .collect(),
        );
        let proxy_cpu = if results.iter().all(|r| r.proxy_cpu_s.is_some()) {
            format!(
                "{:.3} s",
                median_f64(
                    results
                        .iter()
                        .map(|r| r.proxy_cpu_s.expect("checked"))
                        .collect()
                )
            )
        } else {
            "n/a".to_owned()
        };
        let allocs = median_f64(results.iter().map(|r| r.allocs as f64).collect());
        println!(
            "bench mixed_tcp_udp median: bulk {bulk_mbs:.1} MB/s, udp {udp_pps:.0} pkt/s, \
             probes {probes:.0}, ttfb p50/p95/p99 {ttfb_p50:.2}/{ttfb_p95:.2}/{ttfb_p99:.2} ms, \
             rtt p50/p99 {rtt_p50:.2}/{rtt_p99:.2} ms, proxy-cpu {proxy_cpu}, allocs {allocs:.0}"
        );
    }
}
