//! The measuring harness: CPU time, context switches, load average, peak
//! resident set, the proxy's and `bauta`'s own threads, the measurement
//! window, and the lines a repetition and a median are reported in.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::common::TestServer;
use crate::{ALLOC_BYTES, ALLOC_COUNT};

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
/// proxy's own share comes from [`threads`].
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
pub(crate) fn load_average() -> [f64; 3] {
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
pub(crate) fn max_rss_bytes() -> u64 {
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
pub(crate) const PROXY_THREAD: &str = "volto-proxy";

/// The name of every thread of [`bauta_runtime`], workers and blocking pool.
///
/// It fits in Linux's 15 bytes, as [`PROXY_THREAD`] does. On macOS the default
/// datapath is Network.framework, whose work runs on dispatch queue threads
/// that this crate does not name. So the threads of this name carry all of
/// `bauta`'s work only on the socket datapath.
pub(crate) const BAUTA_THREAD: &str = "volto-bauta";

/// The runtime in `cell`, built on first use with its threads named `name`.
///
/// Multi-thread, every driver enabled, one worker per CPU unless
/// `TOKIO_WORKER_THREADS` says otherwise. That is what
/// `tokio::runtime::Runtime::new` builds for `src/bin/bauta/main.rs`, and
/// what `volto::shutdown::runtime` builds for `src/bin/volto/main.rs`, which
/// also bounds the blocking pool. The bound is not copied: no benchmark
/// target needs name resolution, so the blocking pool stays idle. Two things
/// are added: the thread name, and an hour of keep-alive for idle blocking
/// threads. The runtime lives in a static and is never shut down, so its
/// workers exist before the first window opens and none of its threads exits
/// inside a window. [`cpu_since`] relies on both.
fn named_runtime(
    cell: &'static OnceLock<tokio::runtime::Runtime>,
    name: &'static str,
) -> &'static tokio::runtime::Handle {
    cell.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name(name)
            .thread_keep_alive(Duration::from_secs(3600))
            .build()
            .unwrap_or_else(|error| panic!("build the runtime of {name}: {error}"))
    })
    .handle()
}

/// The runtime every benchmark's proxy runs on.
fn proxy_runtime() -> &'static tokio::runtime::Handle {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    named_runtime(&RUNTIME, PROXY_THREAD)
}

/// The runtime the `bauta` of every benchmark that runs one runs on.
pub(crate) fn bauta_runtime() -> &'static tokio::runtime::Handle {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    named_runtime(&RUNTIME, BAUTA_THREAD)
}

/// Starts the proxy for one repetition on [`proxy_runtime`].
pub(crate) fn start_proxy(extra: &str) -> TestServer {
    TestServer::start_on(proxy_runtime(), extra)
}

/// On-CPU time in nanoseconds of each live thread named `name`, by thread id.
///
/// A thread is selected by its name in `/proc/self/task/<tid>/comm`. Its time
/// is the first field of `/proc/self/task/<tid>/schedstat`, the scheduler's
/// `sum_exec_runtime`: user plus system time in nanoseconds, the quantity
/// `getrusage` splits into `ru_utime` and `ru_stime`. The `utime` and `stime`
/// fields of `/proc/self/task/<tid>/stat` count clock ticks of 10 ms, which
/// is too coarse for a window of under a second summed over a dozen threads.
/// The kernel brings `sum_exec_runtime` up to date at a scheduler tick or a
/// context switch, so a thread that is running at the moment of a read can be
/// short by up to one tick. At both ends of a window the proxy and `bauta` are
/// normally idle.
///
/// `None` if a file cannot be read, which includes a kernel built without
/// `CONFIG_SCHED_INFO`.
#[cfg(target_os = "linux")]
fn threads(name: &str) -> Option<HashMap<u32, u64>> {
    let mut threads = HashMap::new();
    for entry in std::fs::read_dir("/proc/self/task").ok()? {
        let entry = entry.ok()?;
        let Some(tid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        // A thread that exited since the listing has no files left; it cannot
        // be one of a named runtime's threads, because those do not exit.
        let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        if comm.trim_end() != name {
            continue;
        }
        let schedstat = std::fs::read_to_string(entry.path().join("schedstat")).ok()?;
        let nanos = schedstat.split_whitespace().next()?.parse().ok()?;
        threads.insert(tid, nanos);
    }
    Some(threads)
}

/// No per-thread reading outside Linux, so the proxy-only and `bauta`-only
/// fields print `n/a`.
///
/// macOS has one: `proc_pidinfo` with `PROC_PIDLISTTHREADS` lists the thread
/// handles, and with `PROC_PIDTHREADINFO` gives each thread's
/// `pth_user_time`, `pth_system_time` and `pth_name`. The `libc` crate in the
/// lock file (0.2.191) declares `proc_pidinfo`, `PROC_PIDTHREADINFO` and
/// `proc_threadinfo`, but not `PROC_PIDLISTTHREADS`.
#[cfg(not(target_os = "linux"))]
fn threads(_name: &str) -> Option<HashMap<u32, u64>> {
    None
}

/// The CPU time of the threads named `name` since `open` was read.
///
/// A thread that is new since `open` counts in full, because all of its time
/// falls in the window. `None` when there was no reading, when no such thread
/// existed at `open` (no runtime of that name in this process), or when a
/// thread seen at `open` is gone, because its time inside the window is then
/// unknown.
fn cpu_since(name: &str, open: Option<&HashMap<u32, u64>>) -> Option<Duration> {
    let open = open.filter(|open| !open.is_empty())?;
    let close = threads(name)?;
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
pub(crate) struct Window {
    pub(crate) wall: Instant,
    cpu: Duration,
    involuntary: u64,
    rss: u64,
    proxy: Option<HashMap<u32, u64>>,
    /// `bauta`'s threads, in a window around a `bauta`, and `None` in any
    /// other.
    bauta: Option<Option<HashMap<u32, u64>>>,
}

impl Window {
    /// Opens the window.
    pub(crate) fn open() -> Self {
        Self::reading(false)
    }

    /// Opens a window around a `bauta`, which reads its threads too.
    pub(crate) fn open_with_bauta() -> Self {
        Self::reading(true)
    }

    /// Opens the window, and reads `bauta`'s threads if `bauta` is set.
    ///
    /// The named threads are read first and, in [`Self::close_at`], last, so
    /// the `/proc` reads and their allocations fall outside the whole-process
    /// CPU and the allocation counts.
    fn reading(bauta: bool) -> Self {
        let proxy = threads(PROXY_THREAD);
        let bauta = bauta.then(|| threads(BAUTA_THREAD));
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
            bauta,
        }
    }

    pub(crate) fn close(self) -> Totals {
        self.close_at(Instant::now())
    }

    /// Closes the window with an explicit end instant.
    ///
    /// Used where the last useful event and the moment the test notices it are
    /// not the same thing — a drain loop polling for the final packets, say.
    pub(crate) fn close_at(self, end: Instant) -> Totals {
        let usage = rusage();
        // Field initialisers run in the order written, so the named threads
        // are read after everything else.
        Totals {
            wall: end.saturating_duration_since(self.wall),
            cpu: cpu_time(&usage).saturating_sub(self.cpu),
            involuntary: involuntary_switches(&usage).saturating_sub(self.involuntary),
            allocs: ALLOC_COUNT.load(Ordering::Relaxed),
            alloc_bytes: ALLOC_BYTES.load(Ordering::Relaxed),
            rss_delta: max_rss_bytes().saturating_sub(self.rss),
            proxy_cpu: cpu_since(PROXY_THREAD, self.proxy.as_ref()),
            bauta_cpu: self
                .bauta
                .map(|open| cpu_since(BAUTA_THREAD, open.as_ref())),
        }
    }
}

/// What one repetition cost.
pub(crate) struct Totals {
    pub(crate) wall: Duration,
    pub(crate) cpu: Duration,
    /// Involuntary context switches of the whole process in the window.
    involuntary: u64,
    allocs: u64,
    alloc_bytes: u64,
    rss_delta: u64,
    /// The proxy threads' share of `cpu`, where it could be read.
    proxy_cpu: Option<Duration>,
    /// `bauta`'s threads' share of `cpu`, as `proxy_cpu`, in a window around
    /// a `bauta`, and `None` in any other.
    bauta_cpu: Option<Option<Duration>>,
}

/// One repetition's raw counts, from which every reported metric is derived.
#[derive(Clone, Copy)]
pub(crate) struct Rep {
    wall_s: f64,
    cpu_s: f64,
    proxy_cpu_s: Option<f64>,
    /// `None` for a repetition that ran no `bauta`, whose lines then have no
    /// `bauta` fields.
    bauta_cpu_s: Option<Option<f64>>,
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
    pub(crate) fn new(
        totals: Totals,
        units: f64,
        payload_bytes: f64,
        sent: f64,
        delivered: f64,
    ) -> Self {
        Self {
            wall_s: totals.wall.as_secs_f64(),
            cpu_s: totals.cpu.as_secs_f64(),
            proxy_cpu_s: totals.proxy_cpu.map(|cpu| cpu.as_secs_f64()),
            bauta_cpu_s: totals
                .bauta_cpu
                .map(|bauta| bauta.map(|cpu| cpu.as_secs_f64())),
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
pub(crate) enum Kind {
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
pub(crate) fn report(name: &str, kind: Kind, reps: &[Rep]) {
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

/// The per-unit figure of the threads `label` names, given its value: rendered
/// with the same precision as the whole-process figure next to it, and with a
/// unit that no pattern for the whole-process unit matches.
fn share_per_unit(kind: Kind, label: &str, value: f64) -> String {
    match kind {
        Kind::Bytes => format!("{value:.2} {label}-cpu-s/GB"),
        Kind::Packets => format!("{value:.2} {label}-cpu-us/pkt"),
        Kind::Cycles => format!("{value:.0} {label}-cpu-us/cycle"),
    }
}

/// The fields of the threads `label` names, whose CPU time is `cpu`, at the
/// end of one repetition's line.
fn share_fields(kind: Kind, label: &str, cpu: Option<f64>, rep: &Rep) -> String {
    match cpu {
        Some(cpu) => format!(
            ", {label} cpu {cpu:.3} s, {}, {label} {:.1}% of cpu",
            share_per_unit(kind, label, per_unit(kind, cpu, rep.units)),
            100.0 * cpu / rep.cpu_s,
        ),
        None => format!(", {label} cpu n/a"),
    }
}

/// The fields of the threads `label` names, whose CPU time `cpu` reads from a
/// repetition, at the end of a median line, or `n/a` unless every repetition
/// has them.
fn share_medians(
    kind: Kind,
    label: &str,
    cpu: impl Fn(&Rep) -> Option<f64>,
    reps: &[Rep],
) -> String {
    let Some(share) = reps
        .iter()
        .map(|r| cpu(r).map(|cpu| (r, cpu)))
        .collect::<Option<Vec<_>>>()
    else {
        return format!(", {label} cpu n/a");
    };
    format!(
        ", {}, {label} {:.1}% of cpu",
        share_per_unit(
            kind,
            label,
            median(
                share
                    .iter()
                    .map(|(r, cpu)| per_unit(kind, *cpu, r.units))
                    .collect()
            ),
        ),
        median(share.iter().map(|(r, cpu)| 100.0 * cpu / r.cpu_s).collect()),
    )
}

/// The proxy-only fields, then the `bauta`-only fields of a repetition that
/// ran a `bauta`, at the end of one repetition's line.
fn apart_fields(kind: Kind, rep: &Rep) -> String {
    let proxy = share_fields(kind, "proxy", rep.proxy_cpu_s, rep);
    match rep.bauta_cpu_s {
        Some(bauta) => proxy + &share_fields(kind, "bauta", bauta, rep),
        None => proxy,
    }
}

/// [`apart_fields`] at the end of a median line.
fn apart_medians(kind: Kind, reps: &[Rep]) -> String {
    let proxy = share_medians(kind, "proxy", |r| r.proxy_cpu_s, reps);
    if reps.iter().any(|r| r.bauta_cpu_s.is_some()) {
        proxy + &share_medians(kind, "bauta", |r| r.bauta_cpu_s.flatten(), reps)
    } else {
        proxy
    }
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
        apart_fields(kind, rep)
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
        apart_medians(kind, reps)
    )
}
