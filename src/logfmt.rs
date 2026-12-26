//! Formatting helpers for log fields.
//!
//! Operator-facing fields print the value, never Rust's `Option` spelling: a line reads `alpn=h3`,
//! not `alpn=Some("h3")`. When the value is absent the field still appears, carrying `ABSENT`.
//! Dropping it instead would make the shape of the line depend on its contents, which is exactly
//! what a `grep` or a log shipper cannot cope with.
//!
//! The rule is about *audience*, not about level: `info`/`warn` lines are read by whoever is
//! running the server, so they print values. The `debug` forensic dump in `crate::conn`
//! deliberately keeps `Debug` shapes: there the Rust spelling of a header map, or of an absent
//! `:protocol`, *is* the evidence D3 needs.
//!
//! The third rule is about *provenance*: `or_dash` prints with `Display`, which escapes nothing, so
//! it is only for values the server produced or validated itself: the ALPN it negotiated from its
//! own list, the SNI the server's TLS accepted as a DNS name (`names::host_name`), a `SocketAddr`
//! it resolved. Bytes the peer chose (the user-id of a rejected credential) are recorded as a plain
//! `str` field instead, which tracing prints quoted and `Debug`-escaped: `username="user1"`, and a
//! newline or a terminal escape sequence inside it stays on the one line, spelled out. systemd
//! splits a service's stdout on `\n`, so an unescaped newline would otherwise hand an
//! unauthenticated client a journal entry of its own.
//!
//! The fourth rule is about *size*: several of those peer-chosen values are a whole field section's
//! worth of bytes, so [`bounded`] caps what any one of them can write into the journal. Length and
//! provenance are separate concerns, and both apply to the same fields. `bounded` does not escape
//! anything, and recording its result with `%` would undo the third rule.
//!
//! Some peer bytes have no field of their own to be recorded in: they arrive already inside
//! somebody else's `Display`, and the log sees only the sentence they ended up in (a QUIC close
//! reason phrase inside the error the closing line reports, for example). The sigil cannot escape
//! those, because by the time the sigil is chosen the peer's bytes are already part of a value that
//! formats itself. [`escaped_bytes`] handles them: applied where the peer's bytes enter the value
//! rather than where the value is logged, it applies both rules at once and returns something the
//! rest of the program may print with `Display` from then on. `peer_error` applies it to the value
//! this server meets such bytes in, a QUIC connection error, so that every place one of those
//! reaches a log line applies the rule by calling the same function.

use std::borrow::Cow;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::quicapi;

/// What an absent value prints as.
pub(crate) const ABSENT: &str = "-";

/// Longest peer-chosen token echoed into a log line whole.
///
/// `connect-udp` is 11 bytes and a configured user-id is at most this long, so nothing this server
/// expects to see is cut.
///
/// Visible to the crate because one thing depends on it beyond the shape of a log line:
/// [`crate::config`] refuses a configured user-id longer than this, since a failure naming one
/// would be charged under the truncated copy [`bounded_bytes`] hands out and could never be cleared
/// by that user's own success. That rule and this bound have to be the same number.
pub(crate) const MAX_TOKEN: usize = 32;

/// Caps a peer-chosen token at what a log line can afford to carry.
///
/// Some of the tokens that reach a log line are a field section's worth of bytes (up to
/// [`crate::h3api::MAX_FIELD_SECTION_SIZE`]) from a peer that has not authenticated: the
/// `:protocol` of an extended CONNECT, the user-id of a rejected credential. Logging one whole puts
/// tens of kilobytes in the journal per request, for free, and journald's rate limiting counts
/// lines rather than bytes, so it is no backstop. The routing decision and the response still see
/// the whole value; only the log is bounded.
///
/// The length is kept because a token cut short is otherwise indistinguishable from a short one,
/// and the cut lands on a character boundary because slicing a `str` anywhere else panics.
///
/// This bounds **length only**: the result goes into a line as a `str` field or with `?`, never
/// with `%` (the third rule above).
///
/// ```
/// # use volto::logfmt::bounded;
/// assert_eq!(bounded("connect-udp"), "connect-udp");
/// ```
pub fn bounded(token: &str) -> Cow<'_, str> {
    if token.len() <= MAX_TOKEN {
        return Cow::Borrowed(token);
    }

    // The largest boundary at or below the cap. Position 0 is always one, so this is total: on a
    // logging path a defect must come out as a wrong cut, never as a panic.
    let end = token.floor_char_boundary(MAX_TOKEN);
    Cow::Owned(truncated(&token[..end], token.len()))
}

/// [`bounded`] for bytes that are not known to be UTF-8.
///
/// The cut happens before the decoding rather than after it, so a user-id the size of a field
/// section is never allocated whole just to be thrown away. Whatever character the cut lands inside
/// becomes U+FFFD, which is what every other byte an invalid user-id is made of becomes anyway.
pub fn bounded_bytes(token: &[u8]) -> Cow<'_, str> {
    if token.len() <= MAX_TOKEN {
        return String::from_utf8_lossy(token);
    }

    let head = String::from_utf8_lossy(&token[..MAX_TOKEN]);
    Cow::Owned(truncated(&head, token.len()))
}

/// [`bounded_bytes`] with the escaping applied too, for peer bytes that will be printed with
/// `Display`.
///
/// For peer bytes with no field of their own, as the module doc's last paragraph describes: a QUIC
/// close reason phrase is inside `quinn`'s error, which the closing line in [`crate::quic`] records
/// whole with `%`, and `?` there would change how every other error on that line reads. The result
/// is quoted and `Debug`-escaped, and carries the same length bound.
///
/// ```
/// # use volto::logfmt::escaped_bytes;
/// assert_eq!(escaped_bytes(b"unexpected frame"), "\"unexpected frame\"");
/// assert!(!escaped_bytes(b"a\nb").contains('\n'));
/// ```
pub fn escaped_bytes(token: &[u8]) -> String {
    use std::fmt::Write as _;

    let truncated = token.len() > MAX_TOKEN;
    let slice = if truncated {
        &token[..MAX_TOKEN]
    } else {
        token
    };

    // Decode `slice` without heap allocation: valid UTF-8 borrows directly, and invalid UTF-8
    // replaces each invalid sequence with U+FFFD (3 bytes) inside a 96-byte stack buffer.
    let mut stack = [0u8; MAX_TOKEN * 3];
    let head = match std::str::from_utf8(slice) {
        Ok(valid) => valid,
        Err(_) => {
            let mut written = 0;
            for chunk in slice.utf8_chunks() {
                let valid = chunk.valid().as_bytes();
                stack[written..written + valid.len()].copy_from_slice(valid);
                written += valid.len();
                if !chunk.invalid().is_empty() {
                    const REPLACEMENT: &[u8] = "\u{fffd}".as_bytes();
                    stack[written..written + REPLACEMENT.len()].copy_from_slice(REPLACEMENT);
                    written += REPLACEMENT.len();
                }
            }
            std::str::from_utf8(&stack[..written]).unwrap_or_default()
        }
    };

    // One pre-sized allocation for the quoted `Debug` form and optional truncation suffix.
    let suffix_cap = if truncated { 48 } else { 0 };
    let mut out = String::with_capacity(head.len() + 2 + suffix_cap);
    // `Debug` for `str` produces the quoted, control-character-escaping spelling tracing gives a
    // `str` field.
    let _ = write!(&mut out, "{head:?}");
    if truncated {
        // The truncation suffix is pure ASCII, so inserting it before the closing quote matches
        // `format!("{:?}", bounded_bytes(token))` byte for byte.
        out.pop();
        let _ = write!(&mut out, "... <truncated from {} bytes>\"", token.len());
    }
    out
}

/// Escapes a peer-written QUIC close reason phrase, avoiding heap allocation for the common empty
/// reason phrase.
fn peer_reason(reason: &[u8]) -> bytes::Bytes {
    if reason.is_empty() {
        bytes::Bytes::from_static(b"\"\"")
    } else {
        escaped_bytes(reason).into()
    }
}

/// The same error, with any reason phrase the peer wrote passed through [`escaped_bytes`].
///
/// Both kinds of QUIC close carry a reason phrase of the peer's own composition (RFC 9000 §19.19),
/// and `quinn`'s `Display` prints it as it arrived. Every path by which a `quinn::ConnectionError`
/// reaches a log line goes through here first, so that "a connection error a peer may have authored
/// is escaped where it enters this program" is one function rather than a rule to remember.
///
/// Every other variant is this server's own account of what went wrong (a timeout, a transport
/// error it raised itself) and is left alone.
pub(crate) fn peer_error(error: quicapi::ConnectionError) -> quicapi::ConnectionError {
    match error {
        quicapi::ConnectionError::ConnectionClosed(close) => {
            quicapi::ConnectionError::ConnectionClosed(quicapi::ConnectionClose {
                reason: peer_reason(&close.reason),
                ..close
            })
        }
        quicapi::ConnectionError::ApplicationClosed(close) => {
            quicapi::ConnectionError::ApplicationClosed(quicapi::ApplicationClose {
                reason: peer_reason(&close.reason),
                ..close
            })
        }
        other => other,
    }
}

/// How a token that had to be cut is spelled: its head, and its real length.
fn truncated(head: &str, whole: usize) -> String {
    format!("{head}... <truncated from {whole} bytes>")
}

/// How often a production line a peer can repeat at will is written.
///
/// The rules above bound what one line may carry. This bounds how many lines there are, which is
/// the other half of the same problem and the one an operator feels first: `journald` rate limiting
/// counts *lines*, per unit, so a peer that can buy one line per request does not merely fill a
/// disk. It spends this service's whole allowance, and the genuine lines that follow are dropped.
/// Suppressing the real signal is the more expensive half of the attack, and a peer needs no
/// privilege to run it: a refusal is a request that went nowhere, so the refusals are the cheapest
/// lines there are.
///
/// It is used for every production line a peer can repeat at will: refusals, protocol errors on a
/// connection, a stream or a session, and failures that recur on a timer. Silencing the repeats is
/// not the answer either. Such a line is often read as evidence (a client probing the private side
/// of the host, a client sitting on its tunnel limit), and evidence that reports "it happened"
/// while hiding "it happened sixty thousand times" is misleading.
///
/// So the schedule doubles: occurrence 1 is reported, then 2, 4, 8, and so on, each carrying the
/// running total. A scan of every port on a host is 16 lines instead of 65535, the first of them is
/// written immediately, and the last one *says* it was 32768. That is more than an unsampled log
/// tells anybody, since counting identical lines is left to whoever reads the journal. The cost is
/// that the count between reports is only known to within a factor of two until the next one
/// arrives.
///
/// The owner of a `Sampler` picks its scope, so a caller gives each source a peer controls a
/// sampler of its own, and one peer cannot spend another's allowance. Nothing here is ever reset:
/// the schedule covers the sampler's whole life.
#[derive(Debug, Default)]
pub(crate) struct Sampler(AtomicU64);

impl Sampler {
    /// A sampler that has seen nothing yet.
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// A sampler initialized at `count`, for symbolic verification of wraparound and power-of-two
    /// boundaries (D169).
    #[cfg(kani)]
    pub(crate) const fn with_count(count: u64) -> Self {
        Self(AtomicU64::new(count))
    }

    /// Records an occurrence: `Some(total)` when this one is to be reported.
    ///
    /// `Relaxed` because the only thing ordered against is the counter itself: two threads racing
    /// here get two distinct totals, and each is reported exactly when it is a power of two, which
    /// is all the schedule asks. Wrapping is unreachable (a `u64` of refusals is longer than the
    /// hardware lasts) and harmless if it happened: zero is not a power of two, so the pass is
    /// quiet rather than wrong.
    pub(crate) fn record(&self) -> Option<u64> {
        let total = self.0.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        total.is_power_of_two().then_some(total)
    }

    /// How many occurrences have been recorded, reported or not.
    ///
    /// Only a test asks: it is how a caller's wiring is shown to reach the sampler at all, which
    /// the log lines cannot show for a schedule whose whole point is that most occurrences produce
    /// none.
    #[cfg(test)]
    pub(crate) fn seen(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Formats an optional log field: the value itself, or [`ABSENT`].
pub(crate) fn or_dash<T: fmt::Display>(value: Option<T>) -> impl fmt::Display {
    /// Carries the option to the point tracing actually formats the field, so nothing is allocated
    /// for a field that a filter discards.
    struct OrDash<T>(Option<T>);

    impl<T: fmt::Display> fmt::Display for OrDash<T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match &self.0 {
                Some(value) => value.fmt(f),
                None => f.write_str(ABSENT),
            }
        }
    }

    OrDash(value)
}

/// How many addresses of a resolved list a log line prints.
///
/// A dual-stack name has two, a load balancer a handful; past that the list has stopped being
/// something an operator reads and become something the log has to carry.
const MAX_ADDRESSES: usize = 8;

/// Renders a resolved address list at a length a log line can afford.
///
/// The list on the two refusal lines in [`crate::tunnel`] is what the *resolver* answered, before
/// the policy filter, and nothing between `getaddrinfo` and the line bounds it: a name whose owner
/// returns four thousand records (which a DNS answer over TCP has room for) puts every one of them
/// on the line. The client picks the name, and on the blackhole line, which is deliberately not
/// sampled because it fires on ordinary ad-blocked traffic, that is tens of kilobytes of INFO per
/// request. The two `debug` lines naming the addresses a tunnel failed to reach come through here
/// as well, so that a list this server prints has one length rule rather than one per call site.
///
/// So the head is printed and the rest is counted. The count is the part worth keeping: "and 3992
/// more" is itself the diagnosis, where a line that simply stopped would look like a short list.
///
/// The addresses go in with `Display` rather than a `str` field, and may: they are `SocketAddr`s
/// this server parsed, not bytes a peer chose, which is the third rule above. Written as a lazy
/// adapter so a filtered-out line pays for none of it.
pub(crate) fn addresses(list: &[std::net::SocketAddr]) -> impl fmt::Display + '_ {
    fmt::from_fn(move |f| {
        f.write_str("[")?;
        for (index, address) in list.iter().take(MAX_ADDRESSES).enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{address}")?;
        }
        let rest = list.len().saturating_sub(MAX_ADDRESSES);
        if rest > 0 {
            write!(f, ", and {rest} more")?;
        }
        f.write_str("]")
    })
}

/// Runs `body` with `subscriber` as this thread's default: the one way a unit test under `src/`
/// installs a subscriber of its own.
///
/// tracing caches, per line, whether any subscriber wants it. While at most one dispatcher is
/// registered, tracing-core 0.1.36 takes that answer from the default of the thread that reaches
/// the line first (`Rebuilder::JustOne` in its `callsite.rs`), without a lock. Unit tests run on
/// threads of their own, most of them with no subscriber, so their answer is "never". When such a
/// test reaches a line first while another test's subscriber is the one dispatcher, that test
/// reads the line as disabled, or captures nothing. `tests/it_reload.rs` met this on a hosted
/// runner. So two dispatchers without a subscriber stay registered for the life of the process:
/// with two or more, tracing asks every registered dispatcher, under the lock a new one registers
/// with. One kept dispatcher would not do, because alone it is the single-dispatcher case again.
#[cfg(test)]
pub(crate) fn with_subscriber<T>(
    subscriber: impl tracing::Subscriber + Send + Sync + 'static,
    body: impl FnOnce() -> T,
) -> T {
    static KEPT: std::sync::OnceLock<[tracing::Dispatch; 2]> = std::sync::OnceLock::new();
    KEPT.get_or_init(|| {
        [(); 2].map(|()| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()))
    });
    tracing::subscriber::with_default(subscriber, body)
}

/// Collects everything a subscriber writes, so tests can assert on formatted log bytes directly.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct CaptureBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

#[cfg(test)]
impl CaptureBuffer {
    pub(crate) fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("buffer lock")).into_owned()
    }
}

#[cfg(test)]
impl std::io::Write for CaptureBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("buffer lock").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureBuffer {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// What `body` logs under a subscriber that `filter` configures as a target/level directive, as the
/// plain text the fmt layer writes, colours off. For the unit tests that read a log line.
#[cfg(test)]
pub(crate) fn captured(filter: &str, body: impl FnOnce()) -> String {
    use tracing_subscriber::layer::SubscriberExt as _;

    let buffer = CaptureBuffer::default();
    let targets = crate::config::parse_targets(filter).expect("valid test filter");
    let subscriber = tracing_subscriber::registry().with(targets).with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(buffer.clone()),
    );
    with_subscriber(subscriber, body);

    buffer.contents()
}

/// Runs `write` on a locked stdout and drops the error it returns.
///
/// A CLI report's reader can go before the report is written, as `volto --diagnostics | head -n 3`
/// or `bauta --check-config -c FILE | true` does. A Rust binary ignores `SIGPIPE`, so the next
/// write fails with a broken pipe, and `println!` panics on that: status 101 and a panic message
/// where the command promises its own status. Here the first failed write ends the output, and the
/// command keeps its status without the rest of the text.
#[doc(hidden)]
pub fn to_stdout(write: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<()>) {
    let _ = write(&mut std::io::stdout().lock());
}

/// [`to_stdout`] for stderr, which can be closed the same way.
#[doc(hidden)]
pub fn to_stderr(write: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<()>) {
    let _ = write(&mut std::io::stderr().lock());
}

/// A `getrlimit` value, where `None` means `RLIM_INFINITY`.
#[doc(hidden)]
pub fn or_unlimited(limit: Option<u64>) -> String {
    limit.map_or_else(|| "unlimited".to_owned(), |value| value.to_string())
}

/// The kernel's name, release and machine, the three words `uname -srm` prints, read via the
/// system call so no external `uname` binary is required.
#[doc(hidden)]
pub fn uname() -> String {
    let uts = rustix::system::uname();
    format!(
        "{} {} {}",
        uts.sysname().display(),
        uts.release().display(),
        uts.machine().display()
    )
}

/// Writes the `--check-config` warnings to `err`.
fn write_config_check_warnings(
    err: &mut dyn std::io::Write,
    warnings: &[String],
    rust_log_ignored: Option<&str>,
) -> std::io::Result<()> {
    for warning in warnings {
        writeln!(err, "warning: {warning}")?;
    }
    if let Some(reason) = rust_log_ignored {
        writeln!(
            err,
            "warning: RUST_LOG would be ignored at startup and log.level used: {reason}"
        )?;
    }
    Ok(())
}

/// Formats the `--check-config` confirmation line for `binary` at `version`.
fn format_config_check_ok(path: &std::path::Path, binary: &str, version: &str) -> String {
    format!(
        "{}: loads and validates on {binary} {version}",
        path.display()
    )
}

/// Prints the `--check-config` warnings to stderr and confirmation line to stdout.
///
/// Shared by `volto` and `bauta` so both binaries emit identical warning prefixes and status
/// wording.
#[doc(hidden)]
pub fn report_config_check(
    path: &std::path::Path,
    binary: &str,
    version: &str,
    warnings: &[String],
    rust_log_ignored: Option<&str>,
) {
    to_stderr(|err| write_config_check_warnings(err, warnings, rust_log_ignored));
    to_stdout(|out| writeln!(out, "{}", format_config_check_ok(path, binary, version)));
}

/// How `RUST_LOG` interacts with `log.level` in the diagnostics process's environment.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustLogStatus {
    /// `RUST_LOG` is not set.
    Unset,
    /// `RUST_LOG` is set and valid, so it overrides `log.level`.
    Overrides,
    /// `RUST_LOG` is set but ignored at startup in favour of `log.level`.
    Ignored(String),
    /// `RUST_LOG` is set to a value that would refuse startup.
    Invalid(String),
}

impl RustLogStatus {
    /// Reads `RUST_LOG` from the process environment and classifies how it interacts with
    /// `config_level`.
    pub fn from_env(config_level: &str) -> Self {
        let rust_log_env = std::env::var_os("RUST_LOG");
        let chosen = crate::subscriber::chosen_filter(rust_log_env.as_deref(), config_level);
        Self::classify(rust_log_env.is_some(), &chosen)
    }

    /// Classifies `RUST_LOG` from whether the environment variable is present and the outcome of
    /// [`crate::subscriber::chosen_filter`].
    pub fn classify(
        env_present: bool,
        chosen: &anyhow::Result<crate::subscriber::ChosenFilter>,
    ) -> Self {
        match (env_present, chosen) {
            (false, _) => Self::Unset,
            (true, Ok(chosen)) => match chosen.ignored.as_deref() {
                Some(reason) => Self::Ignored(reason.to_owned()),
                None => Self::Overrides,
            },
            (true, Err(error)) => Self::Invalid(format!("{error:#}")),
        }
    }

    /// Formats the `rust_log = ...` line for the `[log]` section of `--diagnostics`.
    pub fn log_line(&self) -> Cow<'static, str> {
        match self {
            Self::Unset => Cow::Borrowed("rust_log = unset"),
            Self::Overrides => Cow::Borrowed("rust_log = overrides log.level"),
            Self::Ignored(reason) => Cow::Owned(format!("rust_log = ignored ({reason})")),
            Self::Invalid(reason) => Cow::Owned(format!("rust_log = invalid ({reason})")),
        }
    }

    /// Returns the `[warnings]` line for `RUST_LOG`, or `None` when `RUST_LOG` is unset or
    /// overrides `log.level` cleanly.
    pub fn warning_line(&self) -> Option<String> {
        match self {
            Self::Ignored(reason) => Some(format!(
                "RUST_LOG would be ignored at startup and log.level used: {reason}"
            )),
            Self::Invalid(reason) => Some(format!("RUST_LOG would refuse startup: {reason}")),
            Self::Unset | Self::Overrides => None,
        }
    }
}

/// Formats decoded `ECHConfigList` entries for CLI diagnostics output.
#[doc(hidden)]
pub fn format_ech_entries(entries: &[crate::tls::EchConfigEntry]) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    for (index, entry) in entries.iter().enumerate() {
        if index > 0 {
            out.push_str("; ");
        }
        match entry {
            crate::tls::EchConfigEntry::Supported {
                config_id,
                kem,
                public_name,
                max_name_length,
            } => {
                let _ = write!(
                    out,
                    "config_id={config_id} kem={kem:#06x} public_name={public_name} \
                     max_name_length={max_name_length}"
                );
            }
            crate::tls::EchConfigEntry::Unknown { version } => {
                let _ = write!(out, "version={version:#06x} (ignored)");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
