//! The service manager's notification protocol: readiness and the watchdog's keep-alive (D124).
//!
//! A unit of `Type=notify` sets `NOTIFY_SOCKET` in the service's environment. The value names an
//! `AF_UNIX` datagram socket, and a message is one datagram of `KEY=VALUE` assignments
//! (`sd_notify(3)`). This module sends two of them. `READY=1` goes once the listener is bound,
//! after which systemd counts the start as done. `WATCHDOG=1` goes every half of `WATCHDOG_USEC`
//! when the unit sets `WatchdogSec=`, and systemd restarts the service when one does not arrive in
//! time.
//!
//! What the keep-alive covers is decided by where it is polled and by the read of the endpoint
//! before each one, which [`with_keep_alive`] states. What it does not cover, on purpose: a full
//! blocking pool (name lookups, D90) and a connection whose own tasks wait on each other. Both are
//! partial failures, and a restart would cut every live connection for them.
//!
//! No crate is used for it. `std::os::unix::net::UnixDatagram` sends the datagram, and the kernel
//! attaches the sender's credentials, which systemd reads to accept the message from the main
//! process alone.
//!
//! `main` reads the environment once and passes its values in as an [`Environment`]. Every function
//! of the protocol takes values, so no test sets the process environment, which the tests of a
//! binary share across threads.
//!
//! The protocol exists on Unix only. On any other platform [`Notifier::connect`] returns `None` and
//! nothing is sent.
//!
//! The module also holds what the program needs to know about the journal: whether journald reads
//! this process's output (`logs_to_journal`), the priority prefix journald reads at the start of a
//! line (`syslog_prefix`), and the writer that puts it on what goes to stderr without the
//! subscriber ([`write_to_stderr`]), which the panic hook uses too ([`install_panic_hook`]).

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::time::Duration;

use tracing::Level;
#[cfg(unix)]
use tracing::warn;

/// The message that tells the service manager the listener is bound.
const READY: &[u8] = b"READY=1";

/// The watchdog's keep-alive.
const WATCHDOG: &[u8] = b"WATCHDOG=1";

/// How long [`Notifier::ready`] tries [`READY`] again while the service manager's queue is full.
///
/// A third of the shipped unit's `TimeoutStartSec=15` at most, which a test holds: the rest of the
/// start, reading the files and binding the socket, has to fit in what is left.
const READY_PATIENCE: Duration = Duration::from_secs(5);

/// The wait between two attempts at [`READY`].
const READY_RETRY: Duration = Duration::from_millis(20);

/// The shortest period the keep-alive is sent at.
///
/// `tokio::time::interval` panics on a zero period, and half of a `WATCHDOG_USEC` of 1 is zero
/// microseconds. A watchdog that short cannot be met by any period, so the floor only has to keep
/// the interval legal.
pub(crate) const SHORTEST_HEARTBEAT: Duration = Duration::from_millis(1);

/// The variable systemd sets when a service's standard streams go to the journal.
///
/// Its value is the `device:inode` of that connection (`systemd.exec(5)`); only its presence is
/// used here, see `logs_to_journal`.
pub const JOURNAL_STREAM: &str = "JOURNAL_STREAM";

/// Whether this process's log output is being read by journald.
///
/// Deliberately a presence test rather than an `fstat` of stdout compared against the
/// `device:inode` in the value: the shipped unit sends both standard streams to the journal, so
/// anything that sets the variable is a journal, and a wrong answer here costs a cosmetic prefix
/// rather than a log line. Taking the value as an argument keeps it testable without mutating the
/// environment of a running test binary.
pub(crate) fn logs_to_journal(journal_stream: Option<&OsStr>) -> bool {
    journal_stream.is_some_and(|value| !value.is_empty())
}

/// The syslog severity for a tracing level, formatted as a `printk` prefix.
///
/// Syslog has eight severities and tracing has five, so the mapping is not onto: ERROR/WARN/INFO
/// land on their namesakes (3/4/6), while DEBUG and TRACE share 7, debug, the least severe thing
/// syslog can say.
pub(crate) fn syslog_prefix(level: &Level) -> &'static str {
    match *level {
        Level::ERROR => "<3>",
        Level::WARN => "<4>",
        Level::INFO => "<6>",
        // DEBUG and TRACE.
        _ => "<7>",
    }
}

/// `text` as stderr carries it: a line break after its last line, and the priority of `level` at
/// the start of every line when `journal` is true.
///
/// Every line, because journald reads the prefix per line and a text may span several.
#[doc(hidden)]
pub fn with_priority(text: &str, level: &Level, journal: bool) -> String {
    if !journal {
        let mut out = String::with_capacity(text.len() + 1);
        out.push_str(text);
        out.push('\n');
        return out;
    }
    let lines = text
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        .saturating_add(1);
    let prefix = syslog_prefix(level);
    let mut prefixed = String::with_capacity(
        text.len()
            .saturating_add(lines.saturating_mul(prefix.len() + 1)),
    );
    for line in text.lines() {
        prefixed.push_str(prefix);
        prefixed.push_str(line);
        prefixed.push('\n');
    }
    prefixed
}

/// Writes `text` to stderr as [`with_priority`] gives it, with the priority prefix when
/// `JOURNAL_STREAM` says journald reads stderr.
///
/// For what has to reach the operator without the subscriber. Not `eprint!`, which panics when
/// stderr cannot be written, and on a failed start would turn the exit status into 101.
pub fn write_to_stderr(text: &str, level: &Level) {
    write_with_priority(
        text,
        level,
        logs_to_journal(std::env::var_os(JOURNAL_STREAM).as_deref()),
    );
}

/// Writes `text` to stderr as [`with_priority`] gives it, in one write.
///
/// The one lock this takes is the standard library's lock on stderr, and the panic hook relies on
/// what it is. That lock is reentrant, so a thread that panics while it holds it takes it again.
/// Inside it a `RefCell` is borrowed for the write system call alone, which cannot panic, so a
/// panic never arrives while that borrow is held.
fn write_with_priority(text: &str, level: &Level, journal: bool) {
    let _ = std::io::Write::write_all(
        &mut std::io::stderr(),
        with_priority(text, level, journal).as_bytes(),
    );
}

/// The backtrace a panic's message carries, chosen from `RUST_BACKTRACE` as the standard library's
/// own hook chooses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PanicBacktrace {
    /// None: the variable is absent or `0`.
    Off,
    /// The frames between the standard library's markers, which `{}` of a `Backtrace` prints.
    Short,
    /// Every frame: the variable is `full`.
    Full,
}

impl PanicBacktrace {
    /// The standard library's reading of `RUST_BACKTRACE` (`std::panic::get_backtrace_style`).
    fn from_variable(rust_backtrace: Option<&OsStr>) -> Self {
        match rust_backtrace {
            None => Self::Off,
            Some(value) if value == "0" => Self::Off,
            Some(value) if value == "full" => Self::Full,
            Some(_) => Self::Short,
        }
    }
}

/// Replaces the standard library's panic hook with one that writes the same message to stderr at
/// ERROR, with the priority prefix on every line when `journal_stream` says journald reads stderr.
///
/// The default hook writes without a prefix, and journald files such a line at `SyslogLevel=`,
/// whose default is info, so `journalctl -p err` would not show a panic. The message keeps the
/// default's first line, `thread '…' panicked at <location>:`, then the payload: scripts match on
/// `panicked`. A backtrace follows when `rust_backtrace` asks for one, read as the default hook
/// reads `RUST_BACKTRACE`. The default's note that names the variable is left out.
///
/// Both variables are read by the caller once, before any panic, so the hook takes no lock on the
/// environment. It takes no lock of the subscriber either, which writes to stdout. Its one lock is
/// stderr's, which `write_with_priority` explains. It allocates the message, its prefixed copy,
/// and the backtrace when one is asked for.
///
/// The thread's name comes from `std::thread::current`, which panics only once the thread's local
/// data is destroyed. A panic at that point is in a thread-local destructor, and the standard
/// library aborts the process for those whatever the hook does.
pub fn install_panic_hook(journal_stream: Option<&OsStr>, rust_backtrace: Option<&OsStr>) {
    let journal = logs_to_journal(journal_stream);
    let backtrace = PanicBacktrace::from_variable(rust_backtrace);
    std::panic::set_hook(Box::new(move |info| {
        write_with_priority(&panic_report(info, backtrace), &Level::ERROR, journal);
    }));
}

/// The text of a panic's message: the default hook's two parts, and the backtrace when asked.
fn panic_report(info: &std::panic::PanicHookInfo<'_>, backtrace: PanicBacktrace) -> String {
    use std::fmt::Write as _;

    let thread = std::thread::current();
    let name = thread.name().unwrap_or("<unnamed>");
    // The default hook's text for a payload that is not a string.
    let payload = info.payload_as_str().unwrap_or("Box<dyn Any>");
    let mut text = String::new();
    // Writing into a `String` cannot fail.
    let _ = match info.location() {
        Some(location) => write!(text, "thread '{name}' panicked at {location}:\n{payload}"),
        None => write!(text, "thread '{name}' panicked:\n{payload}"),
    };
    let _ = match backtrace {
        PanicBacktrace::Off => Ok(()),
        PanicBacktrace::Short => write!(
            text,
            "\nstack backtrace:\n{}",
            std::backtrace::Backtrace::force_capture()
        ),
        PanicBacktrace::Full => write!(
            text,
            "\nstack backtrace:\n{:#}",
            std::backtrace::Backtrace::force_capture()
        ),
    };
    text
}

/// What the service manager put in this process's environment, as `main` read it.
#[derive(Debug, Clone, Default)]
pub struct Environment {
    /// `NOTIFY_SOCKET`: where notifications go. Absent outside a unit of `Type=notify`, and then
    /// nothing is sent and nothing is logged.
    pub notify_socket: Option<OsString>,
    /// `WATCHDOG_USEC`: the unit's `WatchdogSec=`, in microseconds. Absent when the unit sets no
    /// watchdog.
    pub watchdog_usec: Option<OsString>,
    /// `WATCHDOG_PID`: the process the watchdog variables are meant for, when systemd says.
    pub watchdog_pid: Option<OsString>,
}

/// Computes the watchdog keep-alive period from a parsed `WATCHDOG_USEC` value: half of `usec`
/// clamped below at [`SHORTEST_HEARTBEAT`], or an error when `usec == 0`.
pub(crate) fn heartbeat_duration(usec: u64) -> Result<Duration, &'static str> {
    if usec == 0 {
        return Err("WATCHDOG_USEC is zero");
    }
    Ok(Duration::from_micros(usec / 2).max(SHORTEST_HEARTBEAT))
}

/// How often the keep-alive is sent, from `WATCHDOG_USEC` and `WATCHDOG_PID`, or why the two cannot
/// be used.
///
/// `Ok(None)` is no watchdog: `WATCHDOG_USEC` is absent, or `WATCHDOG_PID` names another process,
/// which inherited variables do. The period is half of `WATCHDOG_USEC`, so that one keep-alive can
/// be late by a whole period and systemd still hears from the server in time, with
/// [`SHORTEST_HEARTBEAT`] as its floor. A value that is not a number of microseconds above zero, or
/// a `WATCHDOG_PID` that is not a process id, is an error, which the caller writes as one WARN
/// line.
fn heartbeat(
    watchdog_usec: Option<&OsStr>,
    watchdog_pid: Option<&OsStr>,
    own_pid: u32,
) -> Result<Option<Duration>, &'static str> {
    let Some(usec) = watchdog_usec else {
        return Ok(None);
    };
    if let Some(pid) = watchdog_pid {
        let pid: u32 = pid
            .to_str()
            .and_then(|text| text.parse().ok())
            .ok_or("WATCHDOG_PID is not a process id")?;
        if pid != own_pid {
            return Ok(None);
        }
    }
    let usec: u64 = usec
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or("WATCHDOG_USEC is not a number of microseconds")?;
    heartbeat_duration(usec).map(Some)
}

/// Where `NOTIFY_SOCKET` points.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Address {
    /// A socket file, named by an absolute path.
    Path(PathBuf),
    /// A Linux abstract socket name: the value without its leading `@`.
    #[cfg(target_os = "linux")]
    Abstract(Vec<u8>),
}

/// Reads a `NOTIFY_SOCKET` value, or says why it cannot be used.
///
/// The two forms systemd sets: an absolute path, on every Unix, and an abstract socket name with a
/// leading `@`, which only Linux has. Any other value is refused, and notifications are then off.
fn address(value: &OsStr) -> Result<Address, &'static str> {
    let bytes = value.as_encoded_bytes();
    match bytes.first() {
        Some(b'/') => Ok(Address::Path(PathBuf::from(value))),
        #[cfg(target_os = "linux")]
        Some(b'@') if bytes.len() > 1 => Ok(Address::Abstract(bytes[1..].to_vec())),
        #[cfg(target_os = "linux")]
        Some(b'@') => Err("an abstract socket name has to be more than the `@`"),
        #[cfg(not(target_os = "linux"))]
        Some(b'@') => Err("it is an abstract socket name, and only Linux has those"),
        _ => Err("it is neither an absolute path nor an abstract socket name"),
    }
}

/// A connected notification socket.
#[derive(Debug)]
pub struct Notifier {
    /// Connected to the service manager's socket, and non-blocking, so a send never waits on the
    /// receiver.
    #[cfg(unix)]
    socket: std::os::unix::net::UnixDatagram,
    /// How often [`WATCHDOG`] is sent, or `None` when the unit sets no watchdog for this process.
    heartbeat: Option<Duration>,
}

impl Notifier {
    /// The notifier for `environment`, or `None` when notifications are off.
    ///
    /// Without `NOTIFY_SOCKET` that is silent. A value that cannot be used, or a socket that cannot
    /// be reached, is one WARN line, and the server runs on without notifications. Watchdog
    /// variables that cannot be used are one WARN line too, and then readiness is sent with no
    /// keep-alive.
    pub fn connect(environment: &Environment) -> Option<Self> {
        #[cfg(unix)]
        {
            let value = environment.notify_socket.as_deref()?;
            let address = match address(value) {
                Ok(address) => address,
                Err(reason) => {
                    warn!(
                        log_id = "wkj009dk",
                        notify_socket = ?value,
                        reason,
                        "NOTIFY_SOCKET cannot be used, so the service manager is not notified"
                    );
                    return None;
                }
            };
            let socket = match open(&address) {
                Ok(socket) => socket,
                Err(error) => {
                    warn!(
                        log_id = "h6ro04gv",
                        notify_socket = ?value,
                        %error,
                        "could not connect to the service manager's notification socket, \
                         so it is not notified"
                    );
                    return None;
                }
            };
            let heartbeat = heartbeat(
                environment.watchdog_usec.as_deref(),
                environment.watchdog_pid.as_deref(),
                std::process::id(),
            )
            .unwrap_or_else(|reason| {
                warn!(
                    log_id = "4s9p4dd7",
                    watchdog_usec = ?environment.watchdog_usec,
                    watchdog_pid = ?environment.watchdog_pid,
                    reason,
                    "the watchdog variables cannot be used, so no keep-alive is sent"
                );
                None
            });
            Some(Self { socket, heartbeat })
        }
        #[cfg(not(unix))]
        {
            let _ = environment;
            None
        }
    }

    /// Tells the service manager the listener is bound.
    ///
    /// The socket is non-blocking, and a send fails at once while the service manager's queue is
    /// full, which is most likely at boot. A start whose `READY=1` is lost fails at
    /// `TimeoutStartSec=`, so a full queue is tried again every `READY_RETRY` for up to
    /// `READY_PATIENCE`. The wait is a tokio timer, so no thread of the runtime is blocked by it.
    /// `main` awaits this before the accept loop starts, and a connection that arrives in the
    /// meantime waits in quinn's queue of incoming connections.
    ///
    /// A send that still fails is one WARN line and nothing more: the server serves whether or not
    /// systemd heard it.
    pub async fn ready(&self) {
        #[cfg(unix)]
        self.ready_within(READY_PATIENCE).await;
    }

    /// [`Self::ready`] with the time a full queue is waited for as a parameter, for the tests.
    #[cfg(unix)]
    async fn ready_within(&self, patience: Duration) {
        if let Err(error) = self.send_ready(patience).await {
            warn!(
                log_id = "kyd7134y",
                %error,
                "could not tell the service manager that volto is ready"
            );
        }
    }

    /// Sends [`READY`], again while [`queue_full`] says the queue had no room, until `patience` has
    /// passed. Every other error is returned at once.
    #[cfg(unix)]
    async fn send_ready(&self, patience: Duration) -> std::io::Result<()> {
        let deadline = saturating_add_instant(tokio::time::Instant::now(), patience);
        let sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(sleep);
        loop {
            match self.send(READY) {
                Err(error) if queue_full(&error) => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Err(error);
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    sleep
                        .as_mut()
                        .reset(saturating_add_instant(now, READY_RETRY.min(remaining)));
                    sleep.as_mut().await;
                }
                sent => return sent,
            }
        }
    }

    /// Sends one message as one datagram. A datagram socket sends the whole datagram or fails, so
    /// the count is not checked.
    #[cfg(unix)]
    fn send(&self, message: &[u8]) -> std::io::Result<()> {
        self.socket.send(message).map(drop)
    }
}

/// Runs `work` with the watchdog's keep-alive polled beside it, in the same future, and returns
/// what `work` returns.
///
/// Where this is polled is the design (D124). `main` awaits it inside the future it hands to
/// `block_on`, with the accept loop as `work`. That future runs on the thread that called
/// `block_on`, and the keep-alive's timer is turned by the runtime's worker threads, which drive
/// the time driver. So a keep-alive needs both: the accept loop's thread free to poll, and at least
/// one worker running. It stops when either stops, and systemd then restarts the service. A spawned
/// task would keep sending while the accept loop is stuck, and an OS thread of its own would say
/// nothing about the runtime. The stall tests below hold this arrangement to both halves.
///
/// `read_endpoint` is called before each keep-alive, on the same thread, and `main` passes a read
/// that takes the QUIC endpoint's lock (`Server::open_connections`). quinn's endpoint driver holds
/// that lock for the whole of each of its polls, and every packet goes through the driver, which
/// is one task on one worker. A driver stopped inside its poll therefore stops the keep-alive too,
/// though the other workers still turn the timer and the accept loop waits in `accept` as it does
/// on an idle server. A driver that runs holds the lock for one poll and then gives it up, so the
/// read waits about that long: quinn 0.11.12 limits a poll's receiving to the datagrams it
/// estimates take 50 µs (`RECV_TIME_BOUND`, through its `WorkLimiter`) and handles at most 160
/// events from its connections (`IO_LOOP_BOUND`). Against a keep-alive period of half the
/// watchdog's timeout, 30 s under the shipped unit, a busy endpoint cannot make the keep-alive
/// late.
pub async fn with_keep_alive<F: Future, R>(
    notifier: Option<&Notifier>,
    read_endpoint: impl Fn() -> R,
    work: F,
) -> F::Output {
    tokio::select! {
        output = work => output,
        never = keep_alive(notifier, read_endpoint) => match never {},
    }
}

/// Sends [`WATCHDOG`] every heartbeat period, the first one at once, and never returns. Each one
/// is sent after `read_endpoint` has returned, which [`with_keep_alive`] explains.
///
/// Pending for ever when there is no notifier or no heartbeat, so that [`with_keep_alive`] can poll
/// it in every case. A failed send never ends the server: it is a WARN line on the doubling
/// schedule of [`crate::logfmt::Sampler`] (D97), since a failure that lasts repeats every period.
async fn keep_alive<R>(
    notifier: Option<&Notifier>,
    read_endpoint: impl Fn() -> R,
) -> std::convert::Infallible {
    #[cfg(unix)]
    if let Some((notifier, period)) = notifier.and_then(|n| Some((n, n.heartbeat?))) {
        let mut ticks = tokio::time::interval(period);
        // After a stall, one keep-alive at once, and the period from there; not one per period
        // missed.
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let failures = crate::logfmt::Sampler::new();
        loop {
            ticks.tick().await;
            // Only for the wait: what it read does not matter.
            let _ = read_endpoint();
            if let Err(error) = notifier.send(WATCHDOG)
                && let Some(total) = failures.record()
            {
                warn!(
                    log_id = "30nndon9",
                    %error,
                    failures = total,
                    "could not send the watchdog keep-alive to the service manager; \
                     further failures are logged when the count doubles"
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (notifier, read_endpoint);
    std::future::pending().await
}

/// Whether a send failed because the receiver's queue had no room, which a later send may find.
///
/// Linux says so with `EAGAIN`, and only that is read as a full queue there. macOS answers a full
/// `AF_UNIX` datagram queue with `ENOBUFS` instead (measured on macOS 15), so on the other Unix
/// systems that is read as one too.
#[cfg(unix)]
fn queue_full(error: &std::io::Error) -> bool {
    #[cfg(not(target_os = "linux"))]
    if rustix::io::Errno::from_io_error(error) == Some(rustix::io::Errno::NOBUFS) {
        return true;
    }
    error.kind() == std::io::ErrorKind::WouldBlock
}

/// An unbound datagram socket connected to `address`, set non-blocking.
#[cfg(unix)]
fn open(address: &Address) -> std::io::Result<std::os::unix::net::UnixDatagram> {
    let socket = std::os::unix::net::UnixDatagram::unbound()?;
    match address {
        Address::Path(path) => socket.connect(path)?,
        #[cfg(target_os = "linux")]
        Address::Abstract(name) => {
            use std::os::linux::net::SocketAddrExt as _;
            let address = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
            socket.connect_addr(&address)?;
        }
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Adds `delta` to `now`, clamping by halving `delta` on overflow so `overflow-checks = true`
/// never panics and a saturated deadline stays far in the future instead of firing at `now`.
#[cfg(unix)]
fn saturating_add_instant(now: tokio::time::Instant, mut delta: Duration) -> tokio::time::Instant {
    if let Some(target) = now.checked_add(delta) {
        return target;
    }
    while !delta.is_zero() {
        delta /= 2;
        if let Some(target) = now.checked_add(delta) {
            return target;
        }
    }
    now
}

#[cfg(all(test, unix))]
mod tests;

#[cfg(all(test, unix))]
mod deadline_tests {
    use std::time::Duration;

    use super::saturating_add_instant;

    #[test]
    fn saturating_add_instant_clamps_duration_max_in_future() {
        let now = tokio::time::Instant::now();
        let clamped = saturating_add_instant(now, Duration::MAX);
        assert!(clamped > now);
        assert_eq!(
            saturating_add_instant(now, Duration::from_secs(5)),
            now.checked_add(Duration::from_secs(5)).unwrap()
        );
    }
}
