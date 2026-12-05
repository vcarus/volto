//! Loopback performance baseline: throughput, packet rates and churn.
//!
//! Every test here is `#[ignore]`d, and the binary itself is behind the
//! `operator-runs` feature, so `cargo test` neither builds, runs nor is slowed
//! by them. Naming the target without the feature is an error rather than an
//! empty pass — see the feature's comment in `Cargo.toml`. Run the set with
//!
//! ```sh
//! cargo test --release --features operator-runs --test it_bench -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Set `TOKIO_WORKER_THREADS` to half the CPU count for a run whose figures
//! are to be compared. The proxy runtime and the test runtime each start that
//! many workers, so the default starts two workers per CPU, which inflates the
//! per-unit CPU.
//!
//! # What the numbers mean, and what they do not
//!
//! The test harness runs the client, the proxy and the target **in one
//! process**, which is what makes these benchmarks dependency-free and hermetic.
//! Two CPU figures come out of each measured window:
//!
//! * `cpu`, `cpu-s/GB`, `cpu-us/pkt` and `cpu-us/cycle` are the whole process:
//!   user plus system time from `getrusage(RUSAGE_SELF)`, so the client, the
//!   proxy and the targets added together. They count the same thing as the
//!   fields of the same names in logs without the proxy-only fields, but
//!   running the proxy on a runtime of its own costs the process more CPU for
//!   the same transfer than running all three on one runtime. Compare their
//!   values only with logs that carry the proxy-only fields.
//! * `proxy cpu`, `proxy-cpu-s/GB`, `proxy-cpu-us/pkt` and `proxy-cpu-us/cycle`
//!   are the proxy alone. Every benchmark here starts the proxy with
//!   [`common::TestServer::start_on`] on a runtime of its own, whose threads
//!   are named [`PROXY_THREAD`]; the test's runtime keeps the client and the
//!   targets. On Linux the figure is the on-CPU time of those threads, user plus
//!   system, read from `/proc/self/task/<tid>/schedstat` at the two ends of the
//!   window. `proxy N% of cpu` is that figure over the whole-process one. On any
//!   other system the proxy-only fields print `n/a`.
//!
//! The proxy threads are the proxy runtime's workers and its blocking pool. The
//! workers poll the quinn endpoint driver, every quinn connection driver, the
//! accept loop and every tunnel and session task, and they also service the
//! proxy runtime's I/O and timer drivers, so the proxy's sockets are read and
//! written on them. The blocking pool would run name resolution, but every
//! target here is an IP literal, which resolves without it. Not counted as the
//! proxy: the test runtime's workers (the client's quinn endpoint and
//! connection, the targets) and the test's own thread. Kernel work is charged to
//! whichever thread is running when it happens, and on loopback the receive
//! path of a packet usually runs in the sending thread's system call, so part
//! of what the proxy's receive costs is charged to the client or the target,
//! and part of what their receive costs is charged to the proxy.
//!
//! Two more caveats worth carrying into any conclusion:
//!
//! * On macOS `quinn-udp` runs with a batch size of one and no GSO/GRO, while
//!   the Linux deployment has both. Absolute UDP packet rates measured here are
//!   therefore a floor, not a prediction; what does carry over is the *relative*
//!   cost of the work inside this crate — encode, route, channel, allocate —
//!   against the syscall and crypto around it.
//! * Loopback has no loss, no reordering and a sub-millisecond RTT, so the
//!   congestion controller and the loss recovery timers barely participate.
//!
//! # Telling a disturbed run
//!
//! The benchmarks run one at a time whatever `--test-threads` says: each holds
//! [`SERIAL`] for its whole length, because the allocation counters, the
//! process CPU and the proxy runtime are shared by the whole process. Other
//! work on the host is not excluded, so every run prints what shows it:
//!
//! * `invol` on each repetition's line: the involuntary context switches in the
//!   window, `ru_nivcsw` from the same `getrusage` call as the CPU time. It
//!   rises when other work takes the CPU from this process.
//! * `% of wall` on each repetition's line: CPU over wall time. A loopback run
//!   is CPU-bound, so a share that drops between runs was waiting for a CPU.
//! * `load average` at the start and the end of each benchmark, from
//!   `getloadavg`.
//! * `spread` on the median line: (maximum - minimum) / median of the rate
//!   across the repetitions, with a warning line above [`SPREAD_WARNING`].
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
//! | `VOLTO_BENCH_REPS` | 3 | measured repetitions after the warm-up |
//! | `VOLTO_BENCH_SECONDS` | 0 | if set, UDP repetitions run for this long instead of a packet count (for profiling) |
//! | `VOLTO_BENCH_FLIGHTS` | 20000 | first flights per gate-cost measurement |
//! | `VOLTO_BENCH_HANDSHAKES` | 2000 | TLS handshakes per gate-cost comparison |

// An argued exception to the package's `unsafe_code = "deny"`: `getrusage` and
// `getloadavg` are raw libc FFI because rustix wraps no equivalent, and each
// only fills memory its one call site reads once.
#![allow(unsafe_code)]
// The package-wide default is `deny` (`Cargo.toml`); this file argues for its
// allow: every `as f64` here renders a number this file counted itself.
#![allow(clippy::as_conversions)]

mod common;

#[path = "common/alloc.rs"]
mod alloc;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use common::{
    ALLOW_PRIVATE, H3Client, TestServer, close_and_drain, open_tcp_tunnel, open_udp_session,
    read_to_end,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use volto::datagram;
use volto::quicapi;
use volto::varint;

// ---------------------------------------------------------------------------
// Counting allocator
// ---------------------------------------------------------------------------

/// A pass-through allocator that counts what goes through it.
///
/// A global counter bounds the allocations per packet of the whole pipeline
/// from above, wherever they come from.
///
/// Reallocation counts as one allocation of the growth, which is what makes a
/// `Vec` that doubles look like the several allocations it really is.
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

// Forwards to `volto::alloc::Global` rather than `System`: on musl that is
// mimalloc, the allocator the release binary installs, and the CPU numbers this
// file prints should come from it.
#[global_allocator]
static GLOBAL: alloc::PassThrough<Counting, volto::alloc::Global> =
    alloc::PassThrough::over(volto::alloc::GLOBAL);

// ---------------------------------------------------------------------------
// Measurement
// ---------------------------------------------------------------------------

/// `getrusage(RUSAGE_SELF)`: the whole process, every thread.
fn rusage() -> libc::rusage {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: `getrusage` fills the `rusage` it is handed; the pointer is valid
    // and correctly aligned, and the value is only read after a success return.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    assert_eq!(rc, 0, "getrusage failed");
    // SAFETY: `getrusage` returned 0, so the struct is initialised.
    unsafe { usage.assume_init() }
}

/// Process CPU time, user + system, from `usage`.
///
/// The whole process: the client, the proxy and the targets together. The
/// proxy's own share comes from [`proxy_threads`].
fn cpu_time(usage: &libc::rusage) -> Duration {
    fn to_duration(tv: libc::timeval) -> Duration {
        Duration::new(tv.tv_sec as u64, (tv.tv_usec as u32).saturating_mul(1_000))
    }

    to_duration(usage.ru_utime) + to_duration(usage.ru_stime)
}

/// The process's involuntary context switches so far, from `usage`.
fn involuntary_switches(usage: &libc::rusage) -> u64 {
    usage.ru_nivcsw.max(0) as u64
}

/// The 1, 5 and 15 minute load averages, from `getloadavg`.
fn load_average() -> [f64; 3] {
    let mut load = [0.0f64; 3];
    // SAFETY: `getloadavg` writes at most the number of samples it is asked
    // for into the buffer it is handed, here all three of a three-element array.
    let filled = unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    assert_eq!(filled, 3, "getloadavg failed");
    load
}

/// Peak resident set size in bytes.
///
/// `ru_maxrss` is bytes on macOS and kibibytes on Linux, and it is a high-water
/// mark rather than a current reading — a difference between two samples is
/// "how much further the peak moved", never a decrease.
fn max_rss_bytes() -> u64 {
    let raw = rusage().ru_maxrss.max(0) as u64;
    if cfg!(target_os = "macos") {
        raw
    } else {
        raw * 1024
    }
}

/// The name of every thread of [`proxy_runtime`], workers and blocking pool.
///
/// Linux keeps the first 15 bytes of a thread name, and this fits in them.
const PROXY_THREAD: &str = "volto-proxy";

/// The runtime every benchmark's proxy runs on, built once per process.
///
/// Built as `volto::shutdown::runtime` builds the release binary's runtime,
/// which `src/bin/volto/main.rs` calls (multi-thread, every driver enabled,
/// one worker per CPU), with two additions: the thread name, and an hour of
/// keep-alive for idle blocking threads. It lives in a static and is never shut down, so its workers exist
/// before the first window opens and none of its threads exits inside a window.
/// [`proxy_cpu_since`] relies on both. The release binary's
/// `max_blocking_threads` is not copied: no benchmark target needs name
/// resolution, so the blocking pool stays idle.
fn proxy_runtime() -> &'static tokio::runtime::Handle {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name(PROXY_THREAD)
                .thread_keep_alive(Duration::from_secs(3600))
                .build()
                .expect("build the proxy runtime")
        })
        .handle()
}

/// Starts the proxy for one repetition on [`proxy_runtime`].
fn start_proxy(extra: &str) -> TestServer {
    TestServer::start_on(proxy_runtime(), extra)
}

/// On-CPU time in nanoseconds of each live [`PROXY_THREAD`] thread, by thread id.
///
/// A thread is selected by its name in `/proc/self/task/<tid>/comm`. Its time
/// is the first field of `/proc/self/task/<tid>/schedstat`, the scheduler's
/// `sum_exec_runtime`: user plus system time in nanoseconds, the quantity
/// `getrusage` splits into `ru_utime` and `ru_stime`. The `utime` and `stime`
/// fields of `/proc/self/task/<tid>/stat` count clock ticks of 10 ms, which
/// is too coarse for a window of under a second summed over a dozen threads.
/// The kernel brings `sum_exec_runtime` up to date at a scheduler tick or a
/// context switch, so a proxy thread that is running at the moment of a read
/// can be short by up to one tick. At both ends of a window the proxy is
/// normally idle.
///
/// `None` if a file cannot be read, which includes a kernel built without
/// `CONFIG_SCHED_INFO`.
#[cfg(target_os = "linux")]
fn proxy_threads() -> Option<HashMap<u32, u64>> {
    let mut threads = HashMap::new();
    for entry in std::fs::read_dir("/proc/self/task").ok()? {
        let entry = entry.ok()?;
        let Some(tid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        // A thread that exited since the listing has no files left; it cannot
        // be a proxy thread, because those do not exit.
        let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        if comm.trim_end() != PROXY_THREAD {
            continue;
        }
        let schedstat = std::fs::read_to_string(entry.path().join("schedstat")).ok()?;
        let nanos = schedstat.split_whitespace().next()?.parse().ok()?;
        threads.insert(tid, nanos);
    }
    Some(threads)
}

/// No per-thread reading outside Linux, so the proxy-only fields print `n/a`.
///
/// macOS has one: `proc_pidinfo` with `PROC_PIDLISTTHREADS` lists the thread
/// handles, and with `PROC_PIDTHREADINFO` gives each thread's
/// `pth_user_time`, `pth_system_time` and `pth_name`. The `libc` crate in the
/// lock file (0.2.191) declares `proc_pidinfo`, `PROC_PIDTHREADINFO` and
/// `proc_threadinfo`, but not `PROC_PIDLISTTHREADS`.
#[cfg(not(target_os = "linux"))]
fn proxy_threads() -> Option<HashMap<u32, u64>> {
    None
}

/// The proxy threads' CPU time since `open` was read.
///
/// A thread that is new since `open` counts in full, because all of its time
/// falls in the window. `None` when there was no reading, when no proxy thread
/// existed at `open` (no proxy runtime in this process), or when a thread seen
/// at `open` is gone, because its time inside the window is then unknown.
fn proxy_cpu_since(open: Option<&HashMap<u32, u64>>) -> Option<Duration> {
    let open = open.filter(|open| !open.is_empty())?;
    let close = proxy_threads()?;
    let mut nanos = 0u64;
    for (tid, before) in open {
        nanos += close.get(tid)?.saturating_sub(*before);
    }
    for (tid, after) in &close {
        if !open.contains_key(tid) {
            nanos += after;
        }
    }
    Some(Duration::from_nanos(nanos))
}

/// An open measurement window: wall clock, CPU time, involuntary context
/// switches and allocations.
struct Window {
    wall: Instant,
    cpu: Duration,
    involuntary: u64,
    rss: u64,
    proxy: Option<HashMap<u32, u64>>,
}

impl Window {
    /// Opens the window.
    ///
    /// The proxy threads are read first and, in [`Self::close_at`], last, so
    /// the `/proc` reads and their allocations fall outside the whole-process
    /// CPU and the allocation counts.
    fn open() -> Self {
        let proxy = proxy_threads();
        ALLOC_COUNT.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        let wall = Instant::now();
        let usage = rusage();
        Self {
            wall,
            cpu: cpu_time(&usage),
            involuntary: involuntary_switches(&usage),
            rss: max_rss_bytes(),
            proxy,
        }
    }

    fn close(self) -> Totals {
        self.close_at(Instant::now())
    }

    /// Closes the window with an explicit end instant.
    ///
    /// Used where the last useful event and the moment the test notices it are
    /// not the same thing — a drain loop polling for the final packets, say.
    fn close_at(self, end: Instant) -> Totals {
        let usage = rusage();
        // Field initialisers run in the order written, so the proxy threads
        // are read after everything else.
        Totals {
            wall: end.saturating_duration_since(self.wall),
            cpu: cpu_time(&usage).saturating_sub(self.cpu),
            involuntary: involuntary_switches(&usage).saturating_sub(self.involuntary),
            allocs: ALLOC_COUNT.load(Ordering::Relaxed),
            alloc_bytes: ALLOC_BYTES.load(Ordering::Relaxed),
            rss_delta: max_rss_bytes().saturating_sub(self.rss),
            proxy_cpu: proxy_cpu_since(self.proxy.as_ref()),
        }
    }
}

/// What one repetition cost.
struct Totals {
    wall: Duration,
    cpu: Duration,
    /// Involuntary context switches of the whole process in the window.
    involuntary: u64,
    allocs: u64,
    alloc_bytes: u64,
    rss_delta: u64,
    /// The proxy threads' share of `cpu`, where it could be read.
    proxy_cpu: Option<Duration>,
}

/// One repetition's raw counts, from which every reported metric is derived.
#[derive(Clone, Copy)]
struct Rep {
    wall_s: f64,
    cpu_s: f64,
    proxy_cpu_s: Option<f64>,
    involuntary: f64,
    allocs: f64,
    alloc_bytes: f64,
    rss_delta: f64,
    /// Whatever the scenario counts: bytes, packets or cycles.
    units: f64,
    /// Payload bytes moved, for the scenarios where that is not `units`.
    payload_bytes: f64,
    /// Units offered and units that arrived, for loss.
    sent: f64,
    delivered: f64,
}

impl Rep {
    fn new(totals: Totals, units: f64, payload_bytes: f64, sent: f64, delivered: f64) -> Self {
        Self {
            wall_s: totals.wall.as_secs_f64(),
            cpu_s: totals.cpu.as_secs_f64(),
            proxy_cpu_s: totals.proxy_cpu.map(|cpu| cpu.as_secs_f64()),
            involuntary: totals.involuntary as f64,
            allocs: totals.allocs as f64,
            alloc_bytes: totals.alloc_bytes as f64,
            rss_delta: totals.rss_delta as f64,
            units,
            payload_bytes,
            sent,
            delivered,
        }
    }
}

/// How a scenario's counts should be phrased.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `units` are bytes: report MB/s, CPU-seconds per GB, allocations per MiB.
    Bytes,
    /// `units` are datagrams: report packets/s, CPU µs per packet, allocations
    /// per packet, and loss.
    Packets,
    /// `units` are open/close cycles: report cycles/s and allocations per cycle.
    Cycles,
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).expect("no NaN in a measurement"));
    let mid = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[mid - 1] + values[mid]) / 2.0
    } else {
        values[mid]
    }
}

/// The spread of the rate across the repetitions above which a run is
/// reported as disturbed: 10%.
///
/// Allocation counts per unit move by a few percent between undisturbed runs,
/// with batching, and a rate on an idle host by less than this. A host busy
/// with other work moves the rate by 20 to 35 percent.
const SPREAD_WARNING: f64 = 0.10;

/// Prints one line per repetition, one for the median of each metric, and a
/// warning when the rate's spread across the repetitions is above
/// [`SPREAD_WARNING`].
fn report(name: &str, kind: Kind, reps: &[Rep]) {
    for (i, rep) in reps.iter().enumerate() {
        println!("bench {name} rep{}: {}", i + 1, line(kind, rep));
    }
    if reps.len() > 1 {
        let (min, max, spread) = rate_spread(kind, reps);
        println!(
            "bench {name} median: {}, rate min {}, max {}, spread {:.1}%",
            medians(kind, reps),
            rate_text(kind, min),
            rate_text(kind, max),
            100.0 * spread,
        );
        if spread > SPREAD_WARNING {
            println!(
                "bench {name} warning: the rate's spread across the repetitions is {:.1}%, \
                 above {:.0}%: the run was disturbed, so its rates and CPU figures do not \
                 compare with another run's",
                100.0 * spread,
                100.0 * SPREAD_WARNING,
            );
        }
    }
}

/// One repetition's rate in the unit `kind` reports: MB/s, pkt/s or cycles/s.
fn rate(kind: Kind, rep: &Rep) -> f64 {
    match kind {
        Kind::Bytes => rep.units / 1e6 / rep.wall_s,
        Kind::Packets | Kind::Cycles => rep.units / rep.wall_s,
    }
}

/// A rate rendered with its unit.
fn rate_text(kind: Kind, rate: f64) -> String {
    match kind {
        Kind::Bytes => format!("{rate:.1} MB/s"),
        Kind::Packets => format!("{rate:.0} pkt/s"),
        Kind::Cycles => format!("{rate:.0} cycles/s"),
    }
}

/// The minimum and maximum rate across `reps`, and (maximum - minimum) over
/// the median.
fn rate_spread(kind: Kind, reps: &[Rep]) -> (f64, f64, f64) {
    let rates: Vec<f64> = reps.iter().map(|rep| rate(kind, rep)).collect();
    let min = rates.iter().copied().fold(f64::INFINITY, f64::min);
    let max = rates.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    (min, max, (max - min) / median(rates))
}

/// A CPU time in seconds as the per-unit figure `kind` reports: seconds per GB,
/// microseconds per packet or microseconds per cycle.
fn per_unit(kind: Kind, cpu_s: f64, units: f64) -> f64 {
    match kind {
        Kind::Bytes => cpu_s / (units / 1e9),
        Kind::Packets | Kind::Cycles => cpu_s * 1e6 / units,
    }
}

/// The proxy-only per-unit figure, given its value: rendered with the same
/// precision as the whole-process figure next to it, and with a unit that no
/// pattern for the whole-process unit matches.
fn proxy_per_unit(kind: Kind, value: f64) -> String {
    match kind {
        Kind::Bytes => format!("{value:.2} proxy-cpu-s/GB"),
        Kind::Packets => format!("{value:.2} proxy-cpu-us/pkt"),
        Kind::Cycles => format!("{value:.0} proxy-cpu-us/cycle"),
    }
}

/// The proxy-only fields at the end of one repetition's line.
fn proxy_fields(kind: Kind, rep: &Rep) -> String {
    match rep.proxy_cpu_s {
        Some(proxy) => format!(
            ", proxy cpu {proxy:.3} s, {}, proxy {:.1}% of cpu",
            proxy_per_unit(kind, per_unit(kind, proxy, rep.units)),
            100.0 * proxy / rep.cpu_s,
        ),
        None => ", proxy cpu n/a".to_owned(),
    }
}

/// The proxy-only fields at the end of a median line, or `n/a` unless every
/// repetition has them.
fn proxy_medians(kind: Kind, reps: &[Rep]) -> String {
    let Some(proxy) = reps
        .iter()
        .map(|r| r.proxy_cpu_s.map(|proxy| (r, proxy)))
        .collect::<Option<Vec<_>>>()
    else {
        return ", proxy cpu n/a".to_owned();
    };
    format!(
        ", {}, proxy {:.1}% of cpu",
        proxy_per_unit(
            kind,
            median(
                proxy
                    .iter()
                    .map(|(r, p)| per_unit(kind, *p, r.units))
                    .collect()
            ),
        ),
        median(proxy.iter().map(|(r, p)| 100.0 * p / r.cpu_s).collect()),
    )
}

fn line(kind: Kind, rep: &Rep) -> String {
    let whole = match kind {
        Kind::Bytes => format!(
            "{:.1} MiB in {:.3} s -> {:.1} MB/s, cpu {:.3} s ({:.1}% of wall), {:.2} cpu-s/GB, \
             {:.0} allocs/MiB, {:.2} alloc-KiB/MiB",
            rep.units / (1024.0 * 1024.0),
            rep.wall_s,
            rep.units / 1e6 / rep.wall_s,
            rep.cpu_s,
            100.0 * rep.cpu_s / rep.wall_s,
            rep.cpu_s / (rep.units / 1e9),
            rep.allocs / (rep.units / (1024.0 * 1024.0)),
            rep.alloc_bytes / 1024.0 / (rep.units / (1024.0 * 1024.0)),
        ),
        Kind::Packets => format!(
            "{:.0} pkt in {:.3} s -> {:.0} pkt/s, {:.1} MB/s payload, cpu {:.3} s \
             ({:.1}% of wall), {:.2} cpu-us/pkt, {:.2} allocs/pkt, {:.0} alloc-B/pkt, \
             loss {:.2}%",
            rep.units,
            rep.wall_s,
            rep.units / rep.wall_s,
            rep.payload_bytes / 1e6 / rep.wall_s,
            rep.cpu_s,
            100.0 * rep.cpu_s / rep.wall_s,
            rep.cpu_s * 1e6 / rep.units,
            rep.allocs / rep.units,
            rep.alloc_bytes / rep.units,
            100.0 * (rep.sent - rep.delivered) / rep.sent.max(1.0),
        ),
        Kind::Cycles => format!(
            "{:.0} cycles in {:.3} s -> {:.0} cycles/s, cpu {:.3} s ({:.1}% of wall), \
             {:.0} cpu-us/cycle, {:.0} allocs/cycle, {:.1} alloc-KiB/cycle, \
             peak rss +{:.1} MiB",
            rep.units,
            rep.wall_s,
            rep.units / rep.wall_s,
            rep.cpu_s,
            100.0 * rep.cpu_s / rep.wall_s,
            rep.cpu_s * 1e6 / rep.units,
            rep.allocs / rep.units,
            rep.alloc_bytes / 1024.0 / rep.units,
            rep.rss_delta / (1024.0 * 1024.0),
        ),
    };
    format!(
        "{whole}, invol {:.0}{}",
        rep.involuntary,
        proxy_fields(kind, rep)
    )
}

/// The median of each metric taken independently.
///
/// Independently rather than "the median repetition": with three repetitions of
/// a loopback benchmark the interesting failure is one metric drifting, and a
/// per-metric median makes that visible instead of hiding it behind whichever
/// repetition won on throughput.
fn medians(kind: Kind, reps: &[Rep]) -> String {
    let pick = |f: fn(&Rep) -> f64| median(reps.iter().map(f).collect());

    let whole = match kind {
        Kind::Bytes => format!(
            "{:.1} MB/s, {:.2} cpu-s/GB, {:.0} allocs/MiB",
            pick(|r| r.units / 1e6 / r.wall_s),
            pick(|r| r.cpu_s / (r.units / 1e9)),
            pick(|r| r.allocs / (r.units / (1024.0 * 1024.0))),
        ),
        Kind::Packets => format!(
            "{:.0} pkt/s, {:.1} MB/s payload, {:.2} cpu-us/pkt, {:.2} allocs/pkt, loss {:.2}%",
            pick(|r| r.units / r.wall_s),
            pick(|r| r.payload_bytes / 1e6 / r.wall_s),
            pick(|r| r.cpu_s * 1e6 / r.units),
            pick(|r| r.allocs / r.units),
            pick(|r| 100.0 * (r.sent - r.delivered) / r.sent.max(1.0)),
        ),
        Kind::Cycles => format!(
            "{:.0} cycles/s, {:.0} cpu-us/cycle, {:.0} allocs/cycle",
            pick(|r| r.units / r.wall_s),
            pick(|r| r.cpu_s * 1e6 / r.units),
            pick(|r| r.allocs / r.units),
        ),
    };
    format!(
        "{whole}, {:.1}% of wall, invol {:.0}{}",
        pick(|r| 100.0 * r.cpu_s / r.wall_s),
        pick(|r| r.involuntary),
        proxy_medians(kind, reps)
    )
}

// ---------------------------------------------------------------------------
// Knobs
// ---------------------------------------------------------------------------

/// The variable `name` as a number, or `default` when it is unset.
///
/// A value that is set and does not parse stops the run with the variable's
/// name, rather than measuring the default under a heading that says
/// otherwise.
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
    env_u64("VOLTO_BENCH_MB", 128) as usize * 1024 * 1024
}

fn packets() -> u64 {
    env_u64("VOLTO_BENCH_PACKETS", 100_000)
}

fn cycles() -> u64 {
    env_u64("VOLTO_BENCH_CYCLES", 2_000)
}

fn concurrent() -> usize {
    env_u64("VOLTO_BENCH_CONCURRENT", 500) as usize
}

fn reps() -> usize {
    env_u64("VOLTO_BENCH_REPS", 3).max(1) as usize
}

/// A wall-clock budget per repetition, replacing the packet count when set.
///
/// The profiling mode: `/usr/bin/sample` needs a steady state to sample, which a
/// repetition that finishes in two seconds does not provide.
fn seconds() -> Option<Duration> {
    match env_u64("VOLTO_BENCH_SECONDS", 0) {
        0 => None,
        secs => Some(Duration::from_secs(secs)),
    }
}

/// Held by each benchmark for its whole length, so two never run at once.
///
/// The allocation counters, the process CPU and the proxy runtime belong to
/// the whole process, and [`Window::open`] zeroes the counters, so a second
/// benchmark running beside the first would reset its counts and add its own
/// CPU to them. libtest runs tests on parallel threads unless told
/// `--test-threads=1`.
static SERIAL: Mutex<()> = Mutex::new(());

/// One benchmark under way: holds [`SERIAL`], and prints the load average at
/// its start and at its end when it is dropped.
///
/// The guard is held across `.await`s. `#[tokio::test]` blocks the test's own
/// thread on the body, so the guard stays on the thread that took it, and each
/// benchmark takes it once. A benchmark that panicked leaves the mutex
/// poisoned, and the next one takes it anyway: the panic is reported on its
/// own, and the data the mutex guards is `()`.
struct Bench {
    name: &'static str,
    load: [f64; 3],
    _serial: MutexGuard<'static, ()>,
}

/// Starts the benchmark `name`: waits for any other to finish, prints the
/// header once per process, and reads the load average.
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
        if cfg!(target_os = "linux") {
            println!(
                "bench header: the proxy runs on its own runtime, threads named {PROXY_THREAD}; \
                 proxy cpu and the proxy-cpu figures are those threads' user plus system time \
                 from /proc/self/task/<tid>/schedstat, client and target excluded."
            );
        } else {
            println!(
                "bench header: the proxy runs on its own runtime, threads named {PROXY_THREAD}; \
                 proxy cpu is n/a on {}, which has no per-thread reading here.",
                std::env::consts::OS
            );
        }
        // The platform caveat is the one line a captured log is read against
        // later, so it must describe the host it ran on rather than the host
        // it was written on.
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
            "bench header: threads={}, mb={}, packets={}, cycles={}, concurrent={}, reps={}, \
             seconds={:?}",
            std::thread::available_parallelism().map_or(0, |n| n.get()),
            megabytes() / (1024 * 1024),
            packets(),
            cycles(),
            concurrent(),
            reps(),
            seconds(),
        );
    });
}

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

/// A TCP target that writes `total` bytes as fast as the socket takes them.
async fn spawn_tcp_source(total: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind source");
    let addr = listener.local_addr().expect("source address");

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let chunk = vec![0x5au8; 64 * 1024];
                let mut left = total;
                while left > 0 {
                    let take = left.min(chunk.len());
                    if socket.write_all(&chunk[..take]).await.is_err() {
                        return;
                    }
                    left -= take;
                }
                // Dropping the socket is the EOF the proxy turns into a stream
                // FIN, which is what ends the client's read loop.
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
/// Each packet returns a permit to `window`, which is what keeps the client from
/// outrunning the pipeline: the two together bound the packets in flight without
/// needing a reply path that would make the measurement bidirectional.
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
/// The client meters the bursts, so the packets in flight towards it stay
/// bounded while the target still gets to send back to back — which is the shape
/// of the download direction the proxy actually has to survive.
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
                // A loopback socket can refuse a packet under pressure; that is a
                // drop before the proxy ever sees it, so it must not be counted
                // as one the proxy lost.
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
/// The cap exists to stop a session whose target never answers; the uplink
/// benchmark is exactly such a session by construction, so leaving the cap on
/// would measure the cap rather than the path.
const UNMETERED: &str = "[security]\nallow_private_networks = true\nunanswered_packet_budget = 0\n";

// ---------------------------------------------------------------------------
// Scenario 1: TCP throughput
// ---------------------------------------------------------------------------

async fn tcp_download(total: usize) -> Rep {
    let server = start_proxy(ALLOW_PRIVATE);
    let target = spawn_tcp_source(total).await;
    let mut client = H3Client::connect(&server).await;
    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

    // The clock starts after the 200: setting a tunnel up is scenario 4's
    // subject, not this one's.
    let window = Window::open();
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

    // One buffer, sliced per write: `Bytes::slice` shares it, so the send loop
    // itself allocates nothing and the allocations counted are the pipeline's.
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

    // The transfer is over when the *target* has it, not when the client handed
    // it to quinn: everything still in flight is work this process has not done.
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
/// Loopback's RTT is tens of microseconds, so a few hundred packets is already
/// far more than the pipeline needs to stay busy; the window is here to stop the
/// queues from being the experiment.
const IN_FLIGHT: usize = 256;

/// Datagrams in flight from the client towards the target.
///
/// Deliberately below `h3::connection::INBOUND_QUEUE_DEPTH` (64), the
/// per-session channel the connection's datagram router `try_send`s into. That queue is the real
/// bound on this direction: the router drops rather than blocks, by design, so
/// letting more than 64 packets pile up in front of one session measures the
/// drop policy instead of the forwarding cost.
const UPLINK_IN_FLIGHT: usize = 48;

async fn udp_uplink(size: usize, count: u64, budget: Option<Duration>) -> Rep {
    let server = start_proxy(UNMETERED);
    let permits = Arc::new(Semaphore::new(UPLINK_IN_FLIGHT));
    let (target, delivered) = spawn_udp_sink(permits.clone()).await;
    let mut client = H3Client::connect(&server).await;
    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    // Encoded once and cloned per send: cloning `Bytes` is a refcount bump, so
    // the client contributes no per-packet allocation and what the counter sees
    // is the proxy's own.
    let payload = vec![0x5au8; size];
    let encoded = datagram::encode_udp_payload(qsid, &payload);
    assert!(
        encoded.len() <= client.quic.max_datagram_size().unwrap_or(0),
        "a {size}-byte payload does not fit this connection's datagrams"
    );

    let sent = Arc::new(AtomicU64::new(0));
    let counted = sent.clone();
    let window = Window::open();
    let started = window.wall;

    // Each datagram takes a permit that only its arrival at the target gives
    // back, so every datagram lost on the way keeps one. Once all of them are
    // kept the loop waits on the semaphore until this timeout, and a window
    // that includes that wait is not a measurement.
    let send_budget = budget.unwrap_or(Duration::from_secs(120)) + Duration::from_secs(30);
    let finished = tokio::time::timeout(send_budget, async {
        let mut n = 0u64;
        while n < count {
            let permit = permits.acquire().await.expect("the window stays open");
            // The target hands permits back explicitly, one per packet it sees.
            permit.forget();

            if client.quic.send_datagram(encoded.clone()).is_err() {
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

    // Drain: the last `UPLINK_IN_FLIGHT` packets are still in the pipeline. The end
    // instant is when the target stopped making progress, so a lossy run is not
    // charged for the time it spent waiting for packets that will never arrive.
    let mut seen = delivered.load(Ordering::Relaxed);
    let mut progressed = Instant::now();
    let end = loop {
        let now = delivered.load(Ordering::Relaxed);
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
    let arrived = delivered.load(Ordering::Relaxed).min(sent);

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

/// Replies a single request draws from the burst target.
const BURST: usize = 64;

async fn udp_downlink(size: usize, count: u64, budget: Option<Duration>) -> Rep {
    let server = start_proxy(ALLOW_PRIVATE);
    let (target, target_sent) = spawn_udp_burst_target(size, BURST).await;
    let mut client = H3Client::connect(&server).await;
    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    let request = datagram::encode_udp_payload(qsid, b"go");
    let limit = client.quic.max_datagram_size().unwrap_or(0);
    assert!(
        datagram::encoded_len(qsid, datagram::CONTEXT_ID_UDP_PAYLOAD, size) <= limit,
        "a {size}-byte reply does not fit this connection's datagrams"
    );

    let requests = count.div_ceil(BURST as u64);
    let mut requested = 0u64;
    let mut received = 0u64;
    let mut payload_bytes = 0u64;

    // A single timer for the whole loop, reset in batches: a per-packet timeout
    // would allocate once per packet and land in the number this whole harness
    // exists to measure.
    let idle = tokio::time::sleep(Duration::from_millis(400));
    tokio::pin!(idle);

    let window = Window::open();
    let started = window.wall;
    let mut last_seen = started;

    // Prime the pipe.
    while requested < requests && requested * BURST as u64 <= received + IN_FLIGHT as u64 {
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

                while requested < requests
                    && requested * BURST as u64 <= received + IN_FLIGHT as u64
                {
                    if client.quic.send_datagram(request.clone()).is_err() {
                        break;
                    }
                    requested += 1;
                }

                if received.is_multiple_of(64) {
                    last_seen = Instant::now();
                    idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(400));
                    if let Some(budget) = budget
                        && started.elapsed() >= budget
                    {
                        break last_seen;
                    }
                }
                if requested == requests && received >= requests * BURST as u64 {
                    break Instant::now();
                }
            }
            _ = &mut idle => break last_seen,
        }
    };
    let totals = window.close_at(end);

    // What the target managed to put on the wire is the honest denominator: a
    // packet loopback refused at the target was never the proxy's to lose.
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
        // Closing without a round trip would measure a tunnel that may never
        // have reached its target; a FIN answered by the target's EOF proves the
        // whole path was built and torn down.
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
    // Warm-up: the first run pays for lazily initialised crypto, thread spawns
    // and a cold allocator, none of which the steady state pays again.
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
/// The phase marker is for the profiler rather than the reader: sampling has to
/// be aimed at a steady state, and a line appearing on stdout is something a
/// script outside the process can wait for. It is printed only in the timed
/// mode, which is the only mode long enough to sample.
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
    // The warm-up pays for lazily initialised crypto, thread spawns and a cold
    // allocator; a fraction of the budget is enough for that.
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
        udp_downlink,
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
    udp_direction("udp_64_target_to_client", 64, count, budget, udp_downlink).await;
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
/// `ru_maxrss` is a high-water mark: once another benchmark in the same process
/// has pushed the peak up, a later delta reads as zero however much memory the
/// tunnels really take. Run this one on its own —
/// `--features operator-runs --test it_bench -- --ignored bench_concurrent_tunnels`
/// — and the peak it reports is its own.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_concurrent_tunnels() {
    let _bench = begin("concurrent_tunnels");
    let at_once = concurrent();
    // Before the warm-up, so the peak below counts everything this benchmark
    // added.
    let baseline = max_rss_bytes();
    // Warm-up, as the other benchmarks have: the first repetition would
    // otherwise pay the cold costs.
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
// The gate's cost per first flight, beside one handshake's (D115)
// ---------------------------------------------------------------------------

/// A first flight of `hello` sealed as one Initial per piece, as a client
/// sends it, each 1200 bytes or more.
fn sealed_flight(dcid: &[u8; 8], hello: &[u8], pieces: usize) -> Vec<Vec<u8>> {
    let run = hello.len().div_ceil(pieces);
    hello
        .chunks(run)
        .enumerate()
        .map(|(index, part)| {
            let mut frame = vec![0x06];
            let mut offset = bytes::BytesMut::new();
            varint::put_varint(&mut offset, (index * run) as u64);
            frame.extend_from_slice(&offset);
            let mut length = bytes::BytesMut::new();
            varint::put_varint(&mut length, part.len() as u64);
            frame.extend_from_slice(&length);
            frame.extend_from_slice(part);
            volto::gate::sealed_initial(dcid, index as u8, &frame)
        })
        .collect()
}

/// A rustls QUIC client offering `ech` (an ECHConfigList) or no ECH, with
/// `groups` in that order, trusting `root`.
fn rustls_quic_client(
    ech: Option<&[u8]>,
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
    root: Option<&rustls::pki_types::CertificateDer<'static>>,
) -> Arc<rustls::ClientConfig> {
    let offer = ech.map_or(common::Offer::Plain, |list| {
        common::Offer::Ech(list.to_vec())
    });
    let roots = root.map_or_else(rustls::RootCertStore::empty, common::roots_of);
    Arc::new(common::rustls_client(&offer, Some(groups), roots, &["h3"]))
}

/// A rustls QUIC client session asking for `localhost`.
fn rustls_quic_session(config: &Arc<rustls::ClientConfig>) -> rustls::quic::ClientConnection {
    rustls::quic::ClientConnection::new(
        config.clone(),
        rustls::quic::Version::V1,
        rustls::pki_types::ServerName::try_from("localhost").expect("a name"),
        vec![0x01, 0x01, 0x00],
    )
    .expect("a client")
}

/// The CPU one unauthenticated first flight costs the gate, by kind, beside
/// the CPU the server's TLS spends on one whole handshake (D115).
///
/// Single-threaded and in memory, so wall time is CPU time. The gate's work
/// runs through `gate::Screening`, which is the receive path's own
/// classification, Initial decryption, hold and judgement; the socket, the
/// batch walk and the copy into quinn's buffers are left out. Its Initial keys
/// come from rustls on aws-lc-rs where the server's come from `tls::awslc` on
/// aws-lc-rs, which derive the same keys with the same HKDF. A one-packet
/// flight carries an X25519 ClientHello, which is the most HPKE work one
/// 1200-byte datagram can ask for; a two-packet flight carries the
/// X25519MLKEM768 ClientHello Surge sends. The handshake is the server half
/// of one TLS 1.3 handshake through `tls::ProbeSession` with a rustls client
/// offering X25519MLKEM768 first, an ECDSA P-384 certificate as
/// `install-selfsigned.sh` makes, and no ECH; QUIC packet protection and
/// quinn's own work are not in it.
#[test]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
fn bench_gate_cost_per_first_flight() {
    use rustls::crypto::aws_lc_rs::kx_group;
    use volto::gate::{Names, Policy, Screened, Screening};
    use volto::tls::{EchKey, EchKeySet, ProbeSession, probe_server_config};

    let _bench = begin("gate_flight");

    let flights = env_u64("VOLTO_BENCH_FLIGHTS", 20_000);
    let handshakes = env_u64("VOLTO_BENCH_HANDSHAKES", 2_000);
    let small: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = vec![kx_group::X25519];
    let surge: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];
    let hello = |ech: Option<&[u8]>, groups: &[&'static dyn rustls::crypto::SupportedKxGroup]| {
        let mut out = Vec::new();
        rustls_quic_session(&rustls_quic_client(ech, groups, None)).write_hs(&mut out);
        out
    };

    let key = Arc::new(EchKey::generate("public.example", 7, 0).expect("a key"));
    let other = EchKey::generate("public.example", 7, 0).expect("another key");
    let keys = Arc::new(EchKeySet::new(key.clone()));
    let with_key = || Policy::new(Names::new(&[]), Some(keys.clone()), false);
    let listed = || Policy::from(Names::new(&["localhost".to_owned()]));
    let dcid = [0x5e; 8];
    let from = SocketAddr::from(([127, 0, 0, 1], 40_000));

    // Each case with what the gate makes of its last datagram the first time
    // the flight arrives, which is what says the case reaches the branch it
    // names: a case that fell through to a cheaper path would be timed as
    // that path, under this name.
    let cases: Vec<(&str, Policy, Vec<Vec<u8>>, Screened)> = vec![
        (
            "no key, stateless gate, a listed name, 1 packet",
            listed(),
            sealed_flight(&dcid, &hello(None, &small), 1),
            Screened::Passed,
        ),
        (
            "key, no ECH extension, 1 packet",
            with_key(),
            sealed_flight(&dcid, &hello(None, &small), 1),
            Screened::Released,
        ),
        (
            "key, no ECH extension, 1 packet and one byte after it",
            with_key(),
            sealed_flight(&dcid, &hello(None, &small), 1)
                .into_iter()
                .map(|mut datagram| {
                    datagram.push(0);
                    datagram
                })
                .collect(),
            Screened::Released,
        ),
        (
            "key, ECH under another key with our config_id, 1 packet",
            with_key(),
            sealed_flight(&dcid, &hello(Some(&other.config_list()), &small), 1),
            Screened::Dropped,
        ),
        (
            "key, ECH that opens, 1 packet",
            with_key(),
            sealed_flight(&dcid, &hello(Some(&key.config_list()), &small), 1),
            Screened::Released,
        ),
        (
            "no key, stateless gate, a listed name, 2 packets",
            listed(),
            sealed_flight(&dcid, &hello(None, &surge), 2),
            Screened::Passed,
        ),
        (
            "key, no ECH extension, 2 packets",
            with_key(),
            sealed_flight(&dcid, &hello(None, &surge), 2),
            Screened::Released,
        ),
        (
            "key, ECH under another key with our config_id, 2 packets",
            with_key(),
            sealed_flight(&dcid, &hello(Some(&other.config_list()), &surge), 2),
            Screened::Dropped,
        ),
        (
            "key, ECH that opens, 2 packets",
            with_key(),
            sealed_flight(&dcid, &hello(Some(&key.config_list()), &surge), 2),
            Screened::Released,
        ),
    ];

    for (what, policy, flight, expected) in cases {
        assert!(flight.iter().all(|datagram| datagram.len() >= 1200));
        let mut screening = Screening::new(policy);
        let (last, first_pass) = flight.split_last().expect("a flight of one packet or more");
        for datagram in first_pass {
            screening.receive(Duration::ZERO, from, datagram);
        }
        let (screened, drops) = screening.receive(Duration::ZERO, from, last);
        assert_eq!(screened, expected, "{what}: {drops:?}");
        screening.released();
        let mut run = |count: u64| {
            for _ in 0..count {
                for datagram in &flight {
                    std::hint::black_box(screening.receive(
                        Duration::ZERO,
                        from,
                        std::hint::black_box(datagram),
                    ));
                }
                std::hint::black_box(screening.released());
            }
        };
        run(flights / 10);
        let window = Window::open();
        run(flights);
        let totals = window.close();
        let per_flight = totals.cpu.as_secs_f64() * 1e6 / flights as f64;
        println!(
            "bench gate_flight {what}: {per_flight:.1} cpu-us/flight, {:.1} cpu-us/datagram, \
             {:.1} wall-us/flight",
            per_flight / flight.len() as f64,
            totals.wall.as_secs_f64() * 1e6 / flights as f64,
        );
    }

    // One Initial key derivation on its own.
    let crypto = common::nameless_crypto();
    let derive = |count: u64| {
        for _ in 0..count {
            std::hint::black_box(
                crypto
                    .initial_keys(1, &quicapi::ConnectionId::new(std::hint::black_box(&dcid)))
                    .expect("Initial keys"),
            );
        }
    };
    derive(flights / 10);
    let window = Window::open();
    derive(flights);
    let totals = window.close();
    println!(
        "bench gate_flight one Initial key derivation: {:.1} cpu-us",
        totals.cpu.as_secs_f64() * 1e6 / flights as f64
    );

    let signing_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("a P-384 key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .expect("certificate parameters")
        .self_signed(&signing_key)
        .expect("a self-signed certificate")
        .der()
        .clone();
    let server = probe_server_config(&cert, &signing_key.serialize_der(), None)
        .expect("a server configuration");
    let client = rustls_quic_client(None, &surge, Some(&cert));
    let params = [0x01, 0x01, 0x00];
    let handshake = |server_time: &mut Duration| {
        let mut client = rustls_quic_session(&client);
        let mut to_server = Vec::new();
        client.write_hs(&mut to_server);
        let started = Instant::now();
        let mut session = ProbeSession::new(server.clone(), &params).expect("a session");
        *server_time += started.elapsed();
        for _ in 0..8 {
            if to_server.is_empty() {
                break;
            }
            let started = Instant::now();
            assert!(session.read(&to_server), "the server reads the client");
            let out = session.write();
            *server_time += started.elapsed();
            to_server.clear();
            for (_, bytes) in out {
                client.read_hs(&bytes).expect("the client reads the server");
                loop {
                    let mut buf = Vec::new();
                    let change = client.write_hs(&mut buf);
                    let empty = buf.is_empty();
                    to_server.extend_from_slice(&buf);
                    if empty
                        && (change.is_none()
                            || matches!(change, Some(rustls::quic::KeyChange::OneRtt { .. })))
                    {
                        break;
                    }
                }
            }
        }
        assert!(!session.is_handshaking(), "the handshake completed");
    };
    let mut warm = Duration::ZERO;
    for _ in 0..handshakes / 10 {
        handshake(&mut warm);
    }
    let mut server_time = Duration::ZERO;
    let window = Window::open();
    for _ in 0..handshakes {
        handshake(&mut server_time);
    }
    let totals = window.close();
    println!(
        "bench gate_flight full handshake, server TLS only: {:.1} us/handshake; client and \
         server together {:.1} cpu-us/handshake",
        server_time.as_secs_f64() * 1e6 / handshakes as f64,
        totals.cpu.as_secs_f64() * 1e6 / handshakes as f64,
    );
}
