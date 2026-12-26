//! The measuring harness: CPU time, context switches, load average, peak resident set, the proxy's
//! and `bauta`'s own threads, the measurement window, and the lines a repetition and a median are
//! reported in.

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
    // SAFETY: `getrusage` fills the `rusage` it is handed; the pointer is valid and correctly
    // aligned, and the value is only read after a success return.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    assert_eq!(rc, 0, "getrusage failed");
    // SAFETY: `getrusage` returned 0, so the struct is initialised.
    unsafe { usage.assume_init() }
}

/// Process CPU time, user + system, from `usage`.
///
/// The whole process: the client, the proxy and the targets together. The proxy's own share comes
/// from [`threads`].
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
    // SAFETY: `getloadavg` writes at most the number of samples it is asked for into the buffer it
    // is handed, here all three of a three-element array.
    let filled = unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    assert_eq!(filled, 3, "getloadavg failed");
    load
}

/// Peak resident set size in bytes.
///
/// `ru_maxrss` is bytes on macOS and kibibytes on Linux, and it is a high-water mark rather than a
/// current reading -- a difference between two samples is "how much further the peak moved", never
/// a decrease.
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
/// It fits in Linux's 15 bytes, as [`PROXY_THREAD`] does. On macOS the default datapath is
/// Network.framework, whose work runs on dispatch queue threads that this crate does not name. So
/// the threads of this name carry all of `bauta`'s work only on the socket datapath.
pub(crate) const BAUTA_THREAD: &str = "volto-bauta";

/// Reads an optional per-runtime worker-count override (`VOLTO_BENCH_PROXY_WORKERS` or
/// `VOLTO_BENCH_BAUTA_WORKERS`), falling back to `TOKIO_WORKER_THREADS` / Tokio's CPU default when
/// unset or empty.
fn worker_override(var: &'static str) -> Option<usize> {
    match std::env::var(var) {
        Ok(value) if value.trim().is_empty() => None,
        Ok(value) => {
            let workers: usize = value
                .parse()
                .unwrap_or_else(|_| panic!("{var}={value:?} is not a positive whole number"));
            assert!(workers >= 1, "{var} must be at least 1");
            Some(workers)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(value)) => panic!("{var}={value:?} is not UTF-8"),
    }
}

/// The runtime in `cell`, built on first use with its threads named `name`.
///
/// Multi-thread, every driver enabled, one worker per CPU unless `workers_var` or
/// `TOKIO_WORKER_THREADS` says otherwise. That is what `tokio::runtime::Runtime::new` builds for
/// `src/bin/bauta/main.rs`, and what `volto::shutdown::runtime` builds for `src/bin/volto/main.rs`,
/// which also bounds the blocking pool. The bound is not copied: no benchmark target needs name
/// resolution, so the blocking pool stays idle. Two things are added: the thread name, and an hour
/// of keep-alive for idle blocking threads. Outside Linux the thread hooks of [`mach`] are added
/// too. The runtime lives in a static and is never shut down, so its workers exist before the first
/// window opens and none of its threads exits inside a window. [`cpu_since`] relies on both.
fn named_runtime(
    cell: &'static OnceLock<tokio::runtime::Runtime>,
    name: &'static str,
    workers_var: Option<&'static str>,
) -> &'static tokio::runtime::Handle {
    cell.get_or_init(|| {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        if let Some(workers) = workers_var.and_then(worker_override) {
            builder.worker_threads(workers);
        }
        builder
            .enable_all()
            .thread_name(name)
            .thread_keep_alive(Duration::from_secs(3600));
        #[cfg(not(target_os = "linux"))]
        mach::install(&mut builder, name);
        builder
            .build()
            .unwrap_or_else(|error| panic!("build the runtime of {name}: {error}"))
    })
    .handle()
}

/// The runtime every benchmark's proxy runs on.
pub(crate) fn proxy_runtime() -> &'static tokio::runtime::Handle {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    named_runtime(&RUNTIME, PROXY_THREAD, Some("VOLTO_BENCH_PROXY_WORKERS"))
}

/// The runtime the `bauta` of every benchmark that runs one runs on.
pub(crate) fn bauta_runtime() -> &'static tokio::runtime::Handle {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    named_runtime(&RUNTIME, BAUTA_THREAD, Some("VOLTO_BENCH_BAUTA_WORKERS"))
}

/// Starts the proxy for one repetition on [`proxy_runtime`].
pub(crate) fn start_proxy(extra: &str) -> TestServer {
    TestServer::start_on(proxy_runtime(), extra)
}

/// On-CPU time in nanoseconds of each live thread named `name`, by thread id.
///
/// A thread is selected by its name in `/proc/self/task/<tid>/comm`. Its time is the first field of
/// `/proc/self/task/<tid>/schedstat`, the scheduler's `sum_exec_runtime`: user plus system time in
/// nanoseconds, the quantity `getrusage` splits into `ru_utime` and `ru_stime`. The `utime` and
/// `stime` fields of `/proc/self/task/<tid>/stat` count clock ticks of 10 ms, which is too coarse
/// for a window of under a second summed over a dozen threads. The kernel brings
/// `sum_exec_runtime` up to date at a scheduler tick or a context switch, so a thread that is
/// running at the moment of a read can be short by up to one tick. Each scenario opens its window
/// with nothing it counts in flight, and closes it once the last unit it counts has arrived. So at
/// either end the proxy and `bauta` run at most an acknowledgement, a keep-alive, the end of a
/// stream or the start of a request.
///
/// `None` if a file cannot be read, which includes a kernel built without `CONFIG_SCHED_INFO`.
#[cfg(target_os = "linux")]
fn threads(name: &str) -> Option<HashMap<u32, u64>> {
    let mut threads = HashMap::new();
    for entry in std::fs::read_dir("/proc/self/task").ok()? {
        let entry = entry.ok()?;
        let Some(tid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        // A thread that exited since the listing has no files left; it cannot be one of a named
        // runtime's threads, because those do not exit.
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

#[cfg(not(target_os = "linux"))]
use mach::threads;

/// The per-thread reading outside Linux: Mach's `thread_info` on the port of each thread of a
/// named runtime, which each thread records as it starts.
///
/// A thread that records its own port needs no listing of the process's threads: `proc_pidinfo`
/// would need `PROC_PIDLISTTHREADS`, which `libc` 0.2.191 lacks, and `task_threads` hands back
/// port rights and memory to release. A worker reading its own `CLOCK_THREAD_CPUTIME_ID` at each
/// park would need no FFI, but it has no current figure while it runs, and a thread of the proxy or
/// `bauta` can be running at either end of a window.
#[cfg(not(target_os = "linux"))]
mod mach {
    use std::collections::HashMap;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    /// The live threads of the named runtimes: each one's runtime name and Mach port.
    static THREADS: Mutex<Vec<(&'static str, libc::mach_port_t)>> = Mutex::new(Vec::new());

    /// Adds the hooks with which each thread of the runtime named `name`, workers and blocking
    /// pool, enters [`THREADS`] as it starts and leaves it as it stops.
    pub(super) fn install(builder: &mut tokio::runtime::Builder, name: &'static str) {
        builder
            .on_thread_start(move || live().push((name, own_port())))
            .on_thread_stop(|| {
                let port = own_port();
                live().retain(|&(_, live)| live != port);
            });
    }

    fn live() -> MutexGuard<'static, Vec<(&'static str, libc::mach_port_t)>> {
        THREADS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The calling thread's Mach port.
    fn own_port() -> libc::mach_port_t {
        // SAFETY: `pthread_self` names the calling thread, which is alive for the call.
        // `pthread_mach_thread_np` returns the port the thread library holds for it and takes no
        // reference, so nothing is to be released.
        unsafe { libc::pthread_mach_thread_np(libc::pthread_self()) }
    }

    /// On-CPU time in nanoseconds of each live thread of the runtime named `name`, by Mach port.
    ///
    /// The time is `pth_user_time` plus `pth_system_time` from `thread_info` with
    /// `THREAD_EXTENDED_INFO`, the quantity `getrusage` adds up for the process. It is read from
    /// outside the thread, whether the thread is running or not. A thread running at the moment of
    /// the read can be short by the time since the kernel last brought its counters up to date.
    ///
    /// `None` if `thread_info` fails for a thread.
    pub(super) fn threads(name: &str) -> Option<HashMap<u32, u64>> {
        live()
            .iter()
            .filter(|(runtime, _)| *runtime == name)
            .map(|&(_, port)| Some((port, cpu_nanos(port)?)))
            .collect()
    }

    fn cpu_nanos(port: libc::mach_port_t) -> Option<u64> {
        let mut info = std::mem::MaybeUninit::<libc::thread_extended_info>::uninit();
        let mut count = libc::THREAD_EXTENDED_INFO_COUNT;
        // SAFETY: `port` names a live thread, because a thread leaves `THREADS`, under the lock
        // held by the caller, before it exits. `thread_info` writes at most `count` integers into
        // `info`, which is `THREAD_EXTENDED_INFO_COUNT` integers long, and `info` is read only
        // after a success return.
        let rc = unsafe {
            libc::thread_info(
                port,
                libc::THREAD_EXTENDED_INFO as libc::thread_flavor_t,
                info.as_mut_ptr().cast(),
                &mut count,
            )
        };
        if rc != libc::KERN_SUCCESS {
            return None;
        }
        // SAFETY: `thread_info` returned success, so it filled `info`.
        let info = unsafe { info.assume_init() };
        Some(info.pth_user_time + info.pth_system_time)
    }
}

/// The CPU time of the threads named `name` since `open` was read.
///
/// A thread that is new since `open` counts in full, because all of its time falls in the window.
/// `None` when there was no reading, when no such thread existed at `open` (no runtime of that name
/// in this process), or when a thread seen at `open` is gone, because its time inside the window is
/// then unknown.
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

/// An open measurement window: wall clock, CPU time, involuntary context switches and allocations.
pub(crate) struct Window {
    pub(crate) wall: Instant,
    cpu: Duration,
    involuntary: u64,
    rss: u64,
    proxy: Option<HashMap<u32, u64>>,
    /// `bauta`'s threads, in a window around a `bauta`, and `None` in any other.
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
    /// The named threads are read first and, in [`Self::close_at`], last, so their reads and the
    /// allocations of those reads fall outside the whole-process CPU and the allocation counts.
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
    /// Used where the last useful event and the moment the test notices it are not the same thing
    /// -- a drain loop polling for the final packets, say.
    pub(crate) fn close_at(self, end: Instant) -> Totals {
        let usage = rusage();
        // Field initialisers run in the order written, so the named threads are read after
        // everything else.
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
    pub(crate) allocs: u64,
    alloc_bytes: u64,
    rss_delta: u64,
    /// The proxy threads' share of `cpu`, where it could be read.
    pub(crate) proxy_cpu: Option<Duration>,
    /// `bauta`'s threads' share of `cpu`, as `proxy_cpu`, in a window around a `bauta`, and `None`
    /// in any other.
    bauta_cpu: Option<Option<Duration>>,
}

/// One repetition's raw counts, from which every reported metric is derived.
#[derive(Clone, Copy)]
pub(crate) struct Rep {
    wall_s: f64,
    cpu_s: f64,
    proxy_cpu_s: Option<f64>,
    /// `None` for a repetition that ran no `bauta`, whose lines then have no `bauta` fields.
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
    /// `units` are datagrams: report packets/s, CPU µs per packet, allocations per packet, and
    /// loss.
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

/// The spread of the rate across the repetitions above which a run is reported as disturbed: 10%.
///
/// Allocation counts per unit move by a few percent between undisturbed runs, with batching, and a
/// rate on an idle host by less than this. A host busy with other work moves the rate by 20 to 35
/// percent.
const SPREAD_WARNING: f64 = 0.10;

/// Prints one line per repetition, one for the median of each metric, and a warning when the rate's
/// spread across the repetitions is above [`SPREAD_WARNING`].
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
    if rep.wall_s <= 0.0 {
        return 0.0;
    }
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

/// The minimum and maximum rate across `reps`, and (maximum - minimum) over the median.
fn rate_spread(kind: Kind, reps: &[Rep]) -> (f64, f64, f64) {
    let rates: Vec<f64> = reps.iter().map(|rep| rate(kind, rep)).collect();
    let min = rates.iter().copied().fold(f64::INFINITY, f64::min);
    let max = rates.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let med = median(rates);
    let spread = if med > 0.0 { (max - min) / med } else { 0.0 };
    (min, max, spread)
}

/// A CPU time in seconds as the per-unit figure `kind` reports: seconds per GB, microseconds per
/// packet or microseconds per cycle.
fn per_unit(kind: Kind, cpu_s: f64, units: f64) -> f64 {
    if units <= 0.0 {
        return 0.0;
    }
    match kind {
        Kind::Bytes => cpu_s / (units / 1e9),
        Kind::Packets | Kind::Cycles => cpu_s * 1e6 / units,
    }
}

/// The per-unit figure of the threads `label` names, given its value: rendered with the same
/// precision as the whole-process figure next to it, and with a unit that no pattern for the
/// whole-process unit matches.
fn share_per_unit(kind: Kind, label: &str, value: f64) -> String {
    match kind {
        Kind::Bytes => format!("{value:.2} {label}-cpu-s/GB"),
        Kind::Packets => format!("{value:.2} {label}-cpu-us/pkt"),
        Kind::Cycles => format!("{value:.0} {label}-cpu-us/cycle"),
    }
}

/// The percentage of total CPU `cpu` represents, or `0.0` when total CPU is zero.
fn cpu_share_pct(cpu: f64, total_cpu_s: f64) -> f64 {
    if total_cpu_s > 0.0 {
        100.0 * cpu / total_cpu_s
    } else {
        0.0
    }
}

/// The fields of the threads `label` names, whose CPU time is `cpu`, at the end of one repetition's
/// line.
fn share_fields(kind: Kind, label: &str, cpu: Option<f64>, rep: &Rep) -> String {
    match cpu {
        Some(cpu) => format!(
            ", {label} cpu {cpu:.3} s, {}, {label} {:.1}% of cpu",
            share_per_unit(kind, label, per_unit(kind, cpu, rep.units)),
            cpu_share_pct(cpu, rep.cpu_s),
        ),
        None => format!(", {label} cpu n/a"),
    }
}

/// The fields of the threads `label` names, whose CPU time `cpu` reads from a repetition, at the
/// end of a median line, or `n/a` unless every repetition has them.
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
        median(
            share
                .iter()
                .map(|(r, cpu)| cpu_share_pct(*cpu, r.cpu_s))
                .collect()
        ),
    )
}

/// The proxy-only fields, then the `bauta`-only fields of a repetition that ran a `bauta`, at the
/// end of one repetition's line.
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

fn ratio(num: f64, den: f64) -> f64 {
    if den > 0.0 { num / den } else { 0.0 }
}

fn line(kind: Kind, rep: &Rep) -> String {
    let whole = match kind {
        Kind::Bytes => format!(
            "{:.1} MiB in {:.3} s -> {:.1} MB/s, cpu {:.3} s ({:.1}% of wall), {:.2} cpu-s/GB, \
             {:.0} allocs/MiB, {:.2} alloc-KiB/MiB",
            rep.units / (1024.0 * 1024.0),
            rep.wall_s,
            ratio(rep.units / 1e6, rep.wall_s),
            rep.cpu_s,
            ratio(100.0 * rep.cpu_s, rep.wall_s),
            ratio(rep.cpu_s, rep.units / 1e9),
            ratio(rep.allocs, rep.units / (1024.0 * 1024.0)),
            ratio(rep.alloc_bytes / 1024.0, rep.units / (1024.0 * 1024.0)),
        ),
        Kind::Packets => format!(
            "{:.0} pkt in {:.3} s -> {:.0} pkt/s, {:.1} MB/s payload, cpu {:.3} s \
             ({:.1}% of wall), {:.2} cpu-us/pkt, {:.2} allocs/pkt, {:.0} alloc-B/pkt, \
             loss {:.2}%",
            rep.units,
            rep.wall_s,
            ratio(rep.units, rep.wall_s),
            ratio(rep.payload_bytes / 1e6, rep.wall_s),
            rep.cpu_s,
            ratio(100.0 * rep.cpu_s, rep.wall_s),
            ratio(rep.cpu_s * 1e6, rep.units),
            ratio(rep.allocs, rep.units),
            ratio(rep.alloc_bytes, rep.units),
            100.0 * (rep.sent - rep.delivered) / rep.sent.max(1.0),
        ),
        Kind::Cycles => format!(
            "{:.0} cycles in {:.3} s -> {:.0} cycles/s, cpu {:.3} s ({:.1}% of wall), \
             {:.0} cpu-us/cycle, {:.0} allocs/cycle, {:.1} alloc-KiB/cycle, \
             peak rss +{:.1} MiB",
            rep.units,
            rep.wall_s,
            ratio(rep.units, rep.wall_s),
            rep.cpu_s,
            ratio(100.0 * rep.cpu_s, rep.wall_s),
            ratio(rep.cpu_s * 1e6, rep.units),
            ratio(rep.allocs, rep.units),
            ratio(rep.alloc_bytes / 1024.0, rep.units),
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
/// Independently rather than "the median repetition": with three repetitions of a loopback
/// benchmark the interesting failure is one metric drifting, and a per-metric median makes that
/// visible instead of hiding it behind whichever repetition won on throughput.
fn medians(kind: Kind, reps: &[Rep]) -> String {
    let pick = |f: fn(&Rep) -> f64| median(reps.iter().map(f).collect());

    let whole = match kind {
        Kind::Bytes => format!(
            "{:.1} MB/s, {:.2} cpu-s/GB, {:.0} allocs/MiB",
            pick(|r| ratio(r.units / 1e6, r.wall_s)),
            pick(|r| ratio(r.cpu_s, r.units / 1e9)),
            pick(|r| ratio(r.allocs, r.units / (1024.0 * 1024.0))),
        ),
        Kind::Packets => format!(
            "{:.0} pkt/s, {:.1} MB/s payload, {:.2} cpu-us/pkt, {:.2} allocs/pkt, loss {:.2}%",
            pick(|r| ratio(r.units, r.wall_s)),
            pick(|r| ratio(r.payload_bytes / 1e6, r.wall_s)),
            pick(|r| ratio(r.cpu_s * 1e6, r.units)),
            pick(|r| ratio(r.allocs, r.units)),
            pick(|r| 100.0 * (r.sent - r.delivered) / r.sent.max(1.0)),
        ),
        Kind::Cycles => format!(
            "{:.0} cycles/s, {:.0} cpu-us/cycle, {:.0} allocs/cycle",
            pick(|r| ratio(r.units, r.wall_s)),
            pick(|r| ratio(r.cpu_s * 1e6, r.units)),
            pick(|r| ratio(r.allocs, r.units)),
        ),
    };
    format!(
        "{whole}, {:.1}% of wall, invol {:.0}{}",
        pick(|r| ratio(100.0 * r.cpu_s, r.wall_s)),
        pick(|r| r.involuntary),
        apart_medians(kind, reps)
    )
}

/// The calling thread's CPU time in nanoseconds, user plus system: `CLOCK_THREAD_CPUTIME_ID`, a
/// source apart from the ones [`threads`] reads.
fn own_cpu_nanos() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

/// A named runtime whose workers burn a known CPU time reads that time, and one that stays idle
/// reads none.
///
/// Each task spins until its own thread's CPU clock has moved by `BURN`, so the amount burned does
/// not depend on how busy the host is. The reading may exceed the amount by what spawning, polling
/// and parking cost, a few microseconds per task; 10% allows that with room for a worker that
/// wakes to look for work. It must not exceed the whole-process figure of the same span, which
/// `getrusage` reads from another source, by more than 1 ms, which allows for the microsecond
/// resolution of `getrusage`.
#[test]
fn named_threads_read_the_cpu_their_workers_burn() {
    const NAME: &str = "volto-cpu-test";
    const TASKS: u32 = 2;
    const BURN: Duration = Duration::from_millis(200);
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

    let _serial = crate::SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let runtime = named_runtime(&RUNTIME, NAME, None);
    let workers = runtime.metrics().num_workers();
    let deadline = Instant::now() + Duration::from_secs(5);
    while threads(NAME).map_or(0, |threads| threads.len()) < workers {
        assert!(
            Instant::now() < deadline,
            "the workers of {NAME} did not start"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let measure = |work: &dyn Fn()| {
        let open = threads(NAME);
        let process = cpu_time(&rusage());
        work();
        let process = cpu_time(&rusage()) - process;
        (cpu_since(NAME, open.as_ref()).expect("a reading"), process)
    };

    let (idle, _) = measure(&|| std::thread::sleep(BURN));
    assert!(
        idle < Duration::from_millis(1),
        "idle workers read {idle:?}"
    );

    let (busy, process) = measure(&|| {
        runtime.block_on(async {
            let tasks: Vec<_> = (0..TASKS)
                .map(|_| {
                    tokio::spawn(async {
                        let start = own_cpu_nanos();
                        while own_cpu_nanos() - start < BURN.as_nanos() as u64 {
                            std::hint::spin_loop();
                        }
                    })
                })
                .collect();
            for task in tasks {
                task.await.expect("a task that burns");
            }
        });
    });
    let burned = BURN * TASKS;
    println!("named threads: idle {idle:?}, burned {burned:?}, read {busy:?}, process {process:?}");
    assert!(
        burned <= busy && busy <= burned + burned / 10,
        "{TASKS} tasks burned {burned:?} and their workers read {busy:?}"
    );
    assert!(
        busy <= process + Duration::from_millis(1),
        "the workers read {busy:?}, more than the process's {process:?}"
    );
}

#[test]
fn report_handles_zero_wall_cpu_and_units_without_nan() {
    let zero = Rep {
        wall_s: 0.0,
        cpu_s: 0.0,
        proxy_cpu_s: Some(0.0),
        bauta_cpu_s: Some(Some(0.0)),
        allocs: 0.0,
        alloc_bytes: 0.0,
        units: 0.0,
        payload_bytes: 0.0,
        sent: 0.0,
        delivered: 0.0,
        involuntary: 0.0,
        rss_delta: 0.0,
    };
    let reps = [zero, zero];
    for kind in [Kind::Bytes, Kind::Packets, Kind::Cycles] {
        report("zero", kind, &reps);
    }
}
