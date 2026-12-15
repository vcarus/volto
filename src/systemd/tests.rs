use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use super::*;

/// One datagram the receiving socket read, and when.
type Arrival = (Instant, Vec<u8>);

/// What [`heartbeat`] is expected to answer, with the error's text left out.
type Expected = Result<Option<Duration>, ()>;

/// A directory of the test's own, short enough for a socket path, removed with the socket in it
/// when this is dropped.
///
/// `sun_path` holds 104 bytes on macOS and 108 on Linux, and the temporary directory on macOS is
/// already about 50 of them.
struct SocketDir(PathBuf);

impl SocketDir {
    fn new(name: &str) -> Self {
        static MADE: AtomicU64 = AtomicU64::new(0);
        let serial = MADE.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("volto-sd-{}-{serial}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the socket directory");
        Self(dir)
    }

    /// The socket's path in the directory.
    fn socket(&self) -> PathBuf {
        self.0.join("notify")
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The environment of a unit whose notification socket is `path`.
fn notifying_to(path: &Path) -> Environment {
    Environment {
        notify_socket: Some(path.as_os_str().to_owned()),
        ..Environment::default()
    }
}

/// The next datagram on `socket`, within a few seconds.
fn next_message(socket: &UnixDatagram) -> Vec<u8> {
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set a read timeout");
    let mut buf = [0u8; 256];
    let len = socket.recv(&mut buf).expect("a notification arrives");
    buf[..len].to_vec()
}

#[test]
fn the_messages_are_the_ones_sd_notify_defines() {
    assert_eq!(READY, b"READY=1");
    assert_eq!(WATCHDOG, b"WATCHDOG=1");
}

/// Every case of the two watchdog variables, against this process's id.
#[test]
fn the_watchdog_variables_decide_the_heartbeat() {
    const OWN: u32 = 4242;
    let own = OWN.to_string();
    let ok = |period: Duration| Ok(Some(period));
    let cases: [(Option<&str>, Option<&str>, Expected); 14] = [
        // No watchdog at all.
        (None, None, Ok(None)),
        (None, Some(&own), Ok(None)),
        // Half of the value, for this process or for no process named.
        (Some("60000000"), None, ok(Duration::from_secs(30))),
        (Some("60000000"), Some(&own), ok(Duration::from_secs(30))),
        (Some("+60000000"), None, ok(Duration::from_secs(30))),
        (Some("3"), None, ok(SHORTEST_HEARTBEAT)),
        // Half of 1 microsecond is zero, which `interval` would panic on.
        (Some("1"), None, ok(SHORTEST_HEARTBEAT)),
        // Meant for another process, which an inherited variable is.
        (Some("60000000"), Some("1"), Ok(None)),
        (Some("not a number"), Some("1"), Ok(None)),
        // Unusable.
        (Some("0"), None, Err(())),
        (Some(""), None, Err(())),
        (Some("-1"), None, Err(())),
        (Some("thirty seconds"), None, Err(())),
        (Some("60000000"), Some("init"), Err(())),
    ];
    for (usec, pid, expected) in cases {
        let read = heartbeat(usec.map(OsStr::new), pid.map(OsStr::new), OWN);
        assert_eq!(
            read.map_err(|_| ()),
            expected,
            "WATCHDOG_USEC={usec:?} WATCHDOG_PID={pid:?}"
        );
    }
}

#[test]
fn an_absolute_path_is_a_socket_file() {
    assert_eq!(
        address(OsStr::new("/run/systemd/notify")),
        Ok(Address::Path(PathBuf::from("/run/systemd/notify")))
    );
}

#[test]
fn any_other_value_is_refused() {
    for value in ["", "run/systemd/notify", "./notify", "notify", "@"] {
        assert!(
            address(OsStr::new(value)).is_err(),
            "NOTIFY_SOCKET={value:?} must be refused"
        );
    }
}

/// The leading `@` names an abstract socket on Linux, and is refused elsewhere, where the kernel
/// has no such names.
#[test]
fn an_abstract_name_is_linux_only() {
    let read = address(OsStr::new("@/org/freedesktop/systemd1/notify"));
    #[cfg(target_os = "linux")]
    assert_eq!(
        read,
        Ok(Address::Abstract(
            b"/org/freedesktop/systemd1/notify".to_vec()
        ))
    );
    #[cfg(not(target_os = "linux"))]
    assert!(read.is_err(), "{read:?}");
}

#[test]
fn without_notify_socket_there_is_no_notifier() {
    assert!(Notifier::connect(&Environment::default()).is_none());
}

#[test]
fn readiness_reaches_a_socket_file_as_one_datagram() {
    let dir = SocketDir::new("ready");
    let path = dir.socket();
    let receiver = UnixDatagram::bind(&path).expect("bind the receiver");
    let notifier = Notifier::connect(&notifying_to(&path)).expect("the socket is reachable");
    runtime().block_on(notifier.ready());
    assert_eq!(next_message(&receiver), READY);
}

#[cfg(target_os = "linux")]
#[test]
fn readiness_reaches_an_abstract_socket() {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::SocketAddr;

    let name = format!("volto-sd-test-{}", std::process::id());
    let receiver = UnixDatagram::bind_addr(
        &SocketAddr::from_abstract_name(name.as_bytes()).expect("an abstract name"),
    )
    .expect("bind the receiver");
    let environment = Environment {
        notify_socket: Some(format!("@{name}").into()),
        ..Environment::default()
    };
    let notifier = Notifier::connect(&environment).expect("the socket is reachable");
    runtime().block_on(notifier.ready());
    assert_eq!(next_message(&receiver), READY);
}

/// A path where nothing listens turns notifications off rather than failing; the WARN line it
/// writes is asserted on the real binary in `tests/it_cli/`.
#[test]
fn a_socket_nobody_listens_on_turns_notifications_off() {
    let dir = SocketDir::new("absent");
    let path = dir.socket();
    assert!(Notifier::connect(&notifying_to(&path)).is_none());
}

/// What the filler of a full queue sends: a message `sd_notify(3)` does not define.
const FILLER: &[u8] = b"VOLTO_TEST_FILLER=1";

/// Fills the queue of the socket `notifier` sends to, until a send fails the way a full queue
/// fails, and returns how many fillers it holds.
fn fill_the_queue(notifier: &Notifier) -> usize {
    let mut sent = 0;
    loop {
        match notifier.send(FILLER) {
            Ok(()) => sent += 1,
            Err(error) if queue_full(&error) => return sent,
            Err(error) => panic!("filling the queue failed another way: {error}"),
        }
    }
}

/// The patience leaves the rest of the start most of the shipped unit's `TimeoutStartSec`.
#[test]
fn readiness_waits_a_third_of_the_start_timeout_at_most() {
    let timeout = Duration::from_secs(crate::shutdown::tests::shipped_unit_value(
        "TimeoutStartSec",
    ));
    assert!(
        READY_PATIENCE * 3 <= timeout,
        "READY_PATIENCE is {READY_PATIENCE:?}, more than a third of TimeoutStartSec={timeout:?}"
    );
    assert!(READY_RETRY < READY_PATIENCE);
}

/// A full queue is waited out: the receiver reads nothing until the first attempt at `READY=1` has
/// found the queue full, then reads everything, and `READY=1` arrives after the fillers.
#[test]
fn readiness_is_sent_once_a_full_queue_has_room() {
    const READ_AFTER: Duration = Duration::from_millis(300);

    let dir = SocketDir::new("full");
    let receiver = UnixDatagram::bind(dir.socket()).expect("bind the receiver");
    let notifier =
        Notifier::connect(&notifying_to(&dir.socket())).expect("the socket is reachable");
    let fillers = fill_the_queue(&notifier);

    let began = Instant::now();
    let reader = std::thread::spawn(move || {
        std::thread::sleep(READ_AFTER);
        let mut read = Vec::new();
        loop {
            let message = next_message(&receiver);
            let done = message == READY;
            read.push(message);
            if done {
                return read;
            }
        }
    });
    let sent = runtime().block_on(notifier.send_ready(READY_PATIENCE));
    let took = began.elapsed();
    let read = reader.join().expect("the reading thread");

    sent.expect("READY=1 is sent once the queue has room");
    assert!(
        took >= READ_AFTER,
        "the send returned after {took:?}, before the receiver read anything"
    );
    assert_eq!(read.len(), fillers + 1, "every filler, then READY=1");
    assert!(read[..fillers].iter().all(|message| message == FILLER));
    assert_eq!(read[fillers], READY);
}

/// A queue that never gets room is given up on within the patience, and the failure is the one
/// WARN line it was before the retry.
#[test]
fn readiness_gives_up_on_a_queue_that_stays_full() {
    const PATIENCE: Duration = Duration::from_millis(300);

    let dir = SocketDir::new("stuck");
    let _receiver = UnixDatagram::bind(dir.socket()).expect("bind the receiver");
    let notifier =
        Notifier::connect(&notifying_to(&dir.socket())).expect("the socket is reachable");
    fill_the_queue(&notifier);

    let began = Instant::now();
    let sent = runtime().block_on(notifier.send_ready(PATIENCE));
    let took = began.elapsed();
    let error = sent.expect_err("a queue that stays full is given up on");
    assert!(queue_full(&error), "the error is the full queue's: {error}");
    assert!(
        took >= PATIENCE && took < PATIENCE + Duration::from_secs(2),
        "the attempts lasted {took:?} for a patience of {PATIENCE:?}"
    );

    let logged = crate::logfmt::captured("warn", || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("build the runtime")
            .block_on(notifier.ready_within(PATIENCE));
    });
    assert_eq!(logged.lines().count(), 1, "one line: {logged}");
    assert!(logged.contains("WARN"), "{logged}");
    assert!(logged.contains("kyd7134y"), "{logged}");
}

/// `WATCHDOG_USEC` for the stall tests: a keep-alive every 50 ms.
const STALL_WATCHDOG_USEC: &str = "100000";

/// How long each stall test runs before the stall and after it.
const SETTLED: Duration = Duration::from_millis(500);

/// How long the stall lasts.
const STALL: Duration = Duration::from_millis(1500);

/// How long after the stall begins a keep-alive is still allowed to be read.
///
/// One sent just before the stall can be read by the receiving thread a little later on a loaded
/// machine. Nothing else may arrive inside the stall. After this, a full [`STALL`] leaves one
/// second to check, twenty keep-alive periods. The shortest stall [`assert_stalled`] accepts, half
/// of [`STALL`], leaves 250 ms, five periods.
const READ_LAG: Duration = Duration::from_millis(500);

/// The fewest keep-alives each side of the stall must show. Ten periods fit in [`SETTLED`], so this
/// holds on a machine that runs a third of them late.
const AT_LEAST: usize = 3;

/// Worker threads of the stall tests' runtime: `start` in `src/bin/volto/main.rs` builds the same
/// multi-thread runtime, with as many as the host has cores, and a small fixed number makes every
/// one of them reachable.
const WORKERS: usize = 2;

/// The datagrams that reach a socket file, each with the moment the receiving thread read it.
struct Arrivals {
    /// Held so the directory goes when the arrivals do.
    _dir: SocketDir,
    path: PathBuf,
    seen: Arc<Mutex<Vec<Arrival>>>,
    stop: Arc<AtomicBool>,
    reader: std::thread::JoinHandle<()>,
}

impl Arrivals {
    /// Binds a receiving socket in a directory of its own and starts reading it.
    fn listen(name: &str) -> Self {
        let dir = SocketDir::new(name);
        let path = dir.socket();
        let socket = UnixDatagram::bind(&path).expect("bind the receiver");
        socket
            .set_read_timeout(Some(Duration::from_millis(10)))
            .expect("set a read timeout");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let reader = std::thread::spawn({
            let seen = seen.clone();
            let stop = stop.clone();
            move || {
                let mut buf = [0u8; 256];
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(len) = socket.recv(&mut buf) {
                        seen.lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push((Instant::now(), buf[..len].to_vec()));
                    }
                }
            }
        });
        Self {
            _dir: dir,
            path,
            seen,
            stop,
            reader,
        }
    }

    /// Everything read, once the datagrams still in flight have landed.
    fn finish(self) -> Vec<Arrival> {
        std::thread::sleep(Duration::from_millis(100));
        self.stop.store(true, Ordering::Relaxed);
        self.reader.join().expect("the receiving thread");
        std::mem::take(&mut *self.seen.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// A notifier for the socket at `path`, with a watchdog of [`STALL_WATCHDOG_USEC`].
fn notifier(path: &Path) -> Notifier {
    Notifier::connect(&Environment {
        notify_socket: Some(path.as_os_str().to_owned()),
        watchdog_usec: Some(STALL_WATCHDOG_USEC.into()),
        watchdog_pid: Some(std::process::id().to_string().into()),
    })
    .expect("the socket is reachable")
}

/// The runtime `start` in `src/bin/volto/main.rs` builds, with [`WORKERS`] workers.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .enable_all()
        .build()
        .expect("build the runtime")
}

/// Holds a stall test's arrivals to its three phases: keep-alives before the stall, none inside it,
/// and keep-alives again after it.
#[track_caller]
fn assert_stalled(arrivals: &[Arrival], began: Instant, ended: Instant) {
    assert!(
        ended.saturating_duration_since(began) >= STALL / 2,
        "the stall lasted {:?}, so the test did not stall what it meant to",
        ended.saturating_duration_since(began)
    );
    assert!(
        arrivals.iter().all(|(_, message)| message == WATCHDOG),
        "only keep-alives are sent: {arrivals:?}"
    );
    let before = arrivals.iter().filter(|(at, _)| *at < began).count();
    let inside: Vec<Duration> = arrivals
        .iter()
        .filter(|(at, _)| *at > began + READ_LAG && *at < ended)
        .map(|(at, _)| at.duration_since(began))
        .collect();
    let after = arrivals.iter().filter(|(at, _)| *at >= ended).count();
    assert!(before >= AT_LEAST, "{before} keep-alives before the stall");
    assert!(
        inside.is_empty(),
        "keep-alives arrived during the stall, this long after it began: {inside:?}"
    );
    assert!(after >= AT_LEAST, "{after} keep-alives after the stall");
}

/// Case A: with every worker blocked, no keep-alive is sent, though the future that sends them is
/// free to run.
///
/// The accept loop's stand-in spawns one task per worker, each of which blocks its thread, and
/// awaits them. Its own thread stays free. The keep-alive's timer is turned by the workers alone,
/// so it does not fire.
#[test]
fn keep_alives_stop_while_every_worker_is_blocked() {
    let arrivals = Arrivals::listen("workers");
    let notifier = notifier(&arrivals.path);
    let (began, ended) = runtime().block_on(with_keep_alive(Some(&notifier), || (), async {
        tokio::time::sleep(SETTLED).await;
        let marks = Arc::new(Mutex::new(Vec::new()));
        let blocked: Vec<_> = (0..WORKERS)
            .map(|_| {
                let marks = marks.clone();
                tokio::spawn(async move {
                    let began = Instant::now();
                    std::thread::sleep(STALL);
                    marks
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((began, Instant::now()));
                })
            })
            .collect();
        for task in blocked {
            task.await.expect("the blocking task");
        }
        tokio::time::sleep(SETTLED).await;
        let marks = marks.lock().unwrap_or_else(PoisonError::into_inner);
        // Every worker is blocked from the last start to the first end.
        let began = marks.iter().map(|mark| mark.0).max().expect("a mark");
        let ended = marks.iter().map(|mark| mark.1).min().expect("a mark");
        (began, ended)
    }));
    assert_stalled(&arrivals.finish(), began, ended);
}

/// Case B: with the accept loop's thread blocked, no keep-alive is sent, though every worker is
/// free and the timer fires.
#[test]
fn keep_alives_stop_while_the_accept_loop_is_blocked() {
    let arrivals = Arrivals::listen("main");
    let notifier = notifier(&arrivals.path);
    let (began, ended) = runtime().block_on(with_keep_alive(Some(&notifier), || (), async {
        tokio::time::sleep(SETTLED).await;
        let began = Instant::now();
        std::thread::sleep(STALL);
        let ended = Instant::now();
        tokio::time::sleep(SETTLED).await;
        (began, ended)
    }));
    assert_stalled(&arrivals.finish(), began, ended);
}

/// Case C: with the endpoint's lock held, no keep-alive is sent, though every worker and the accept
/// loop's thread are free.
///
/// A mutex held by a thread of the test stands in for quinn's endpoint lock, held by a driver
/// stopped inside its poll, and the read is a lock of it. Without the read before each keep-alive
/// they go on through the stall, and the test fails on keep-alives inside it.
#[test]
fn keep_alives_stop_while_the_endpoint_lock_is_held() {
    let arrivals = Arrivals::listen("endpoint");
    let notifier = notifier(&arrivals.path);
    let endpoint = Arc::new(Mutex::new(()));
    let read = {
        let endpoint = endpoint.clone();
        move || drop(endpoint.lock().unwrap_or_else(PoisonError::into_inner))
    };
    let (began, ended) = runtime().block_on(with_keep_alive(Some(&notifier), read, async {
        tokio::time::sleep(SETTLED).await;
        let (held, holding) = tokio::sync::oneshot::channel();
        let driver = std::thread::spawn({
            let endpoint = endpoint.clone();
            move || {
                let _guard = endpoint.lock().unwrap_or_else(PoisonError::into_inner);
                let began = Instant::now();
                let _ = held.send(began);
                std::thread::sleep(STALL);
                (began, Instant::now())
            }
        });
        let _ = holding.await;
        // The stall ends for this future when the read lets go of it, after the lock is freed.
        tokio::time::sleep(SETTLED + STALL).await;
        driver.join().expect("the thread that holds the lock")
    }));
    assert_stalled(&arrivals.finish(), began, ended);
}

/// The read comes before every keep-alive, one read for each.
#[tokio::test(start_paused = true)]
async fn the_endpoint_is_read_before_each_keep_alive() {
    let dir = SocketDir::new("reads");
    let receiver = UnixDatagram::bind(dir.socket()).expect("bind the receiver");
    receiver
        .set_nonblocking(true)
        .expect("set the receiver non-blocking");
    let notifier = notifier(&dir.socket());
    let period = notifier.heartbeat.expect("a heartbeat");
    let reads = AtomicU64::new(0);
    // Each read checks that every keep-alive sent so far had its own read before it.
    let read = || {
        let before = reads.fetch_add(1, Ordering::Relaxed);
        let sent = keep_alives_waiting(&receiver);
        assert_eq!(
            sent,
            usize::from(before > 0),
            "one keep-alive per earlier read"
        );
    };
    with_keep_alive(Some(&notifier), read, async {
        tokio::time::sleep(period * 3 + Duration::from_millis(1)).await;
    })
    .await;
    assert_eq!(
        reads.load(Ordering::Relaxed),
        4,
        "reads in the first three periods"
    );
    assert_eq!(
        keep_alives_waiting(&receiver),
        1,
        "the keep-alive after the last read"
    );
}

/// The keep-alives waiting on `socket`, read without blocking.
fn keep_alives_waiting(socket: &UnixDatagram) -> usize {
    let mut buf = [0u8; 256];
    let mut count = 0;
    while let Ok(len) = socket.recv(&mut buf) {
        assert_eq!(&buf[..len], WATCHDOG, "only keep-alives are sent");
        count += 1;
    }
    count
}

/// The first keep-alive goes at once, and the rest follow at the period.
///
/// The clock is paused, so time moves only to the next timer, and a datagram sent to a socket file
/// is in the receiver's queue when the send returns. The work's first wait of 1 ms ends before a
/// keep-alive one period late would be due.
#[tokio::test(start_paused = true)]
async fn keep_alives_start_at_once_and_repeat() {
    let dir = SocketDir::new("repeat");
    let receiver = UnixDatagram::bind(dir.socket()).expect("bind the receiver");
    receiver
        .set_nonblocking(true)
        .expect("set the receiver non-blocking");
    let notifier = notifier(&dir.socket());
    let period = notifier.heartbeat.expect("a heartbeat");
    let (first, later) = with_keep_alive(Some(&notifier), || (), async {
        tokio::time::sleep(Duration::from_millis(1)).await;
        let first = keep_alives_waiting(&receiver);
        tokio::time::sleep(period * 3).await;
        (first, keep_alives_waiting(&receiver))
    })
    .await;
    assert_eq!(first, 1, "keep-alives sent in the first millisecond");
    assert_eq!(later, 3, "keep-alives sent in the three periods after it");
}

/// Without a heartbeat the work runs and nothing is sent.
#[test]
fn without_a_watchdog_no_keep_alive_is_sent() {
    let arrivals = Arrivals::listen("quiet");
    let notifier = Notifier::connect(&notifying_to(&arrivals.path)).expect("reachable");
    let answer = runtime().block_on(with_keep_alive(Some(&notifier), || (), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        42
    }));
    assert_eq!(answer, 42, "the work's output is handed back");
    assert!(arrivals.finish().is_empty());
}

#[test]
fn every_level_maps_to_its_syslog_severity() {
    assert_eq!(syslog_prefix(&Level::ERROR), "<3>");
    assert_eq!(syslog_prefix(&Level::WARN), "<4>");
    assert_eq!(syslog_prefix(&Level::INFO), "<6>");
    assert_eq!(syslog_prefix(&Level::DEBUG), "<7>");
    assert_eq!(syslog_prefix(&Level::TRACE), "<7>");
}

/// systemd sets the variable to `device:inode`; nothing else sets it.
#[test]
fn the_journal_is_detected_from_the_environment() {
    assert!(logs_to_journal(Some(OsStr::new("8:12345"))));
    // Not set: an interactive `cargo run`, which must be left alone.
    assert!(!logs_to_journal(None));
    // Set but empty is not a journal either.
    assert!(!logs_to_journal(Some(OsStr::new(""))));
}

/// `RUST_BACKTRACE` is read as the standard library's own hook reads it.
#[test]
fn rust_backtrace_chooses_the_backtrace_as_the_default_hook_does() {
    let cases = [
        (None, PanicBacktrace::Off),
        (Some("0"), PanicBacktrace::Off),
        (Some("1"), PanicBacktrace::Short),
        (Some(""), PanicBacktrace::Short),
        (Some("short"), PanicBacktrace::Short),
        (Some("full"), PanicBacktrace::Full),
    ];
    for (value, expected) in cases {
        assert_eq!(
            PanicBacktrace::from_variable(value.map(OsStr::new)),
            expected,
            "RUST_BACKTRACE={value:?}"
        );
    }
}

/// The variable that makes [`a_panic_is_written_at_error_on_every_line`] the child process that
/// installs the hook and panics. Its value is the child's `RUST_BACKTRACE`, empty for none.
const PANIC_CHILD: &str = "VOLTO_TEST_PANIC_CHILD";

/// The name of the thread that panics in the child.
const PANICKING_THREAD: &str = "volto-test-panicking";

/// A panic's message reaches stderr with the priority prefix of ERROR on every line, and says
/// `panicked`, with and without a backtrace.
///
/// The hook is process-wide, so it is installed in a child process: this test binary run again,
/// with only this test selected and [`PANIC_CHILD`] set. The child installs the hook the way
/// `main` does, under a journal, and a named thread of it panics with a message of two lines.
/// libtest captures what `eprint!` writes, but the hook writes to stderr itself, so the child's
/// stderr holds the hook's text alone. Without the hook the default's lines have no prefix.
#[test]
fn a_panic_is_written_at_error_on_every_line() {
    if let Some(backtrace) = std::env::var_os(PANIC_CHILD) {
        let backtrace = (!backtrace.is_empty()).then_some(backtrace.as_os_str());
        install_panic_hook(Some(OsStr::new("8:12345")), backtrace);
        let panicked = std::thread::Builder::new()
            .name(PANICKING_THREAD.into())
            .spawn(|| panic!("the first line\nthe second line"))
            .expect("spawn the thread that panics")
            .join();
        assert!(panicked.is_err(), "the thread panicked");
        return;
    }

    let (_, module) = module_path!()
        .split_once("::")
        .expect("a module below the crate");
    let name = format!("{module}::a_panic_is_written_at_error_on_every_line");
    for rust_backtrace in ["", "1"] {
        let output = std::process::Command::new(std::env::current_exe().expect("this test binary"))
            .args([name.as_str(), "--exact", "--test-threads=1"])
            .env(PANIC_CHILD, rust_backtrace)
            .env_remove("RUST_BACKTRACE")
            .env_remove("RUST_LIB_BACKTRACE")
            .output()
            .expect("run the child");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "the child failed with RUST_BACKTRACE={rust_backtrace:?}: {stderr}"
        );
        let lines: Vec<&str> = stderr.lines().collect();
        assert!(
            lines.iter().all(|line| line.starts_with("<3>")),
            "every line carries the prefix of ERROR: {stderr}"
        );
        let first = format!("<3>thread '{PANICKING_THREAD}' panicked at src/systemd/tests.rs:");
        assert!(lines[0].starts_with(&first), "{stderr}");
        assert_eq!(
            lines[1..3],
            ["<3>the first line", "<3>the second line"],
            "{stderr}"
        );
        if rust_backtrace.is_empty() {
            assert_eq!(
                lines.len(),
                3,
                "no backtrace when none is asked for: {stderr}"
            );
        } else {
            assert!(
                lines.len() > 4 && lines[3] == "<3>stack backtrace:",
                "a backtrace follows when RUST_BACKTRACE=1: {stderr}"
            );
        }
    }
}
