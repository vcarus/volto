//! The service manager's notification protocol: readiness and the watchdog's keep-alive (D124).
//!
//! A unit of `Type=notify` sets `NOTIFY_SOCKET` in the service's environment. The value names an
//! `AF_UNIX` datagram socket, and a message is one datagram of `KEY=VALUE` assignments
//! (`sd_notify(3)`). This module sends two of them. `READY=1` goes once the listener is bound,
//! after which systemd counts the start as done. `WATCHDOG=1` goes every half of `WATCHDOG_USEC`
//! when the unit sets `WatchdogSec=`, and systemd restarts the service when one does not arrive in
//! time.
//!
//! What the keep-alive covers is decided by where it is polled, which [`with_keep_alive`] states.
//! What it does not cover, on purpose: a full blocking pool (name lookups, D90) and a connection
//! whose own tasks wait on each other. Both are partial failures, and a restart would cut every
//! live connection for them.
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
//! this process's output ([`logs_to_journal`]), the priority prefix journald reads at the start of
//! a line ([`syslog_prefix`]), and the writer that puts it on what goes to stderr without the
//! subscriber ([`write_to_stderr`]).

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

/// The shortest period the keep-alive is sent at.
///
/// `tokio::time::interval` panics on a zero period, and half of a `WATCHDOG_USEC` of 1 is zero
/// microseconds. A watchdog that short cannot be met by any period, so the floor only has to keep
/// the interval legal.
const SHORTEST_HEARTBEAT: Duration = Duration::from_millis(1);

/// The variable systemd sets when a service's standard streams go to the journal.
///
/// Its value is the `device:inode` of that connection (`systemd.exec(5)`); only its presence is
/// used here, see [`logs_to_journal`].
pub const JOURNAL_STREAM: &str = "JOURNAL_STREAM";

/// Whether this process's log output is being read by journald.
///
/// Deliberately a presence test rather than an `fstat` of stdout compared against the
/// `device:inode` in the value: the shipped unit sends both standard streams to the journal, so
/// anything that sets the variable is a journal, and a wrong answer here costs a cosmetic prefix
/// rather than a log line. Taking the value as an argument keeps it testable without mutating the
/// environment of a running test binary.
pub fn logs_to_journal(journal_stream: Option<&OsStr>) -> bool {
    journal_stream.is_some_and(|value| !value.is_empty())
}

/// The syslog severity for a tracing level, formatted as a `printk` prefix.
///
/// Syslog has eight severities and tracing has five, so the mapping is not onto: ERROR/WARN/INFO
/// land on their namesakes (3/4/6), while DEBUG and TRACE share 7, debug, the least severe thing
/// syslog can say.
pub fn syslog_prefix(level: &Level) -> &'static str {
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
pub fn with_priority(text: &str, level: &Level, journal: bool) -> String {
    if !journal {
        return format!("{text}\n");
    }
    text.lines().fold(String::new(), |mut prefixed, line| {
        use std::fmt::Write as _;
        // Writing into a `String` cannot fail.
        let _ = writeln!(prefixed, "{}{line}", syslog_prefix(level));
        prefixed
    })
}

/// Writes `text` to stderr as [`with_priority`] gives it, with the priority prefix when
/// `JOURNAL_STREAM` says journald reads stderr.
///
/// For what has to reach the operator without the subscriber. Not `eprint!`, which panics when
/// stderr cannot be written, and on a failed start would turn the exit status into 101.
pub fn write_to_stderr(text: &str, level: &Level) {
    let journal = logs_to_journal(std::env::var_os(JOURNAL_STREAM).as_deref());
    let _ = std::io::Write::write_all(
        &mut std::io::stderr(),
        with_priority(text, level, journal).as_bytes(),
    );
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
    if usec == 0 {
        return Err("WATCHDOG_USEC is zero");
    }
    Ok(Some(
        Duration::from_micros(usec / 2).max(SHORTEST_HEARTBEAT),
    ))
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
    /// A failed send is one WARN line and nothing more: the server serves whether or not systemd
    /// heard it.
    pub fn ready(&self) {
        #[cfg(unix)]
        if let Err(error) = self.send(READY) {
            warn!(
                log_id = "kyd7134y",
                %error,
                "could not tell the service manager that volto is ready"
            );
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
pub async fn with_keep_alive<F: Future>(notifier: Option<&Notifier>, work: F) -> F::Output {
    tokio::select! {
        output = work => output,
        never = keep_alive(notifier) => match never {},
    }
}

/// Sends [`WATCHDOG`] every heartbeat period, the first one at once, and never returns.
///
/// Pending for ever when there is no notifier or no heartbeat, so that [`with_keep_alive`] can poll
/// it in every case. A failed send never ends the server: it is a WARN line on the doubling
/// schedule of [`crate::logfmt::Sampler`] (D97), since a failure that lasts repeats every period.
async fn keep_alive(notifier: Option<&Notifier>) -> std::convert::Infallible {
    #[cfg(unix)]
    if let Some((notifier, period)) = notifier.and_then(|n| Some((n, n.heartbeat?))) {
        let mut ticks = tokio::time::interval(period);
        // After a stall, one keep-alive at once, and the period from there; not one per period
        // missed.
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let failures = crate::logfmt::Sampler::new();
        loop {
            ticks.tick().await;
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
    let _ = notifier;
    std::future::pending().await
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

#[cfg(all(test, unix))]
mod tests;
