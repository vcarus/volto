use super::*;

/// A writer that accumulates everything logged into a shared buffer.
///
/// Installed as the subscriber's `MakeWriter` by the test binaries that assert on log output.
#[derive(Clone, Default)]
pub struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    /// The buffer of the process-wide subscriber, which the first call installs at `filter`.
    ///
    /// `init` panics on a second call in a process, so every later call returns that same buffer
    /// and its filter stays the first caller's. Every caller in one binary must pass the same
    /// filter; a mismatch panics. Lines from every test of the binary land in it, so a test finds
    /// its own by a field only its own server or client can produce, such as the `remote` that
    /// [`Self::wait_for_own_line`] reads.
    pub fn shared(filter: &str) -> Self {
        static SHARED: std::sync::OnceLock<(SharedBuffer, String)> = std::sync::OnceLock::new();
        let (buffer, installed) = SHARED.get_or_init(|| {
            use tracing_subscriber::layer::SubscriberExt as _;
            use tracing_subscriber::util::SubscriberInitExt as _;

            let buffer = Self::default();
            let targets = volto::config::parse_targets(filter).expect("valid test filter");
            tracing_subscriber::registry()
                .with(targets)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_writer(buffer.clone())
                        .with_ansi(false),
                )
                .init();
            (buffer, filter.to_owned())
        });
        assert_eq!(
            installed, filter,
            "SharedBuffer::shared called with conflicting filters in one test binary: \
             {installed:?} vs {filter:?}"
        );
        buffer.clone()
    }

    /// Everything logged so far.
    pub fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("buffer lock")).into_owned()
    }

    /// How much has been logged so far, as an offset for [`Self::since`].
    ///
    /// Lines are written whole, so this is always a line boundary. Taking one before each scenario
    /// is what stops a scenario from being satisfied by an earlier scenario's line: two of them
    /// may close for the same reason.
    pub fn mark(&self) -> usize {
        self.0.lock().expect("buffer lock").len()
    }

    /// Everything logged after `mark`.
    pub fn since(&self, mark: usize) -> String {
        let buffer = self.0.lock().expect("buffer lock");
        String::from_utf8_lossy(&buffer[mark.min(buffer.len())..]).into_owned()
    }

    /// The lines logged after `mark` that contain every one of `needles`.
    pub fn lines_since(&self, mark: usize, needles: &[&str]) -> Vec<String> {
        self.since(mark)
            .lines()
            .filter(|line| needles.iter().all(|needle| line.contains(needle)))
            .map(str::to_owned)
            .collect()
    }

    /// Waits for a line logged after `mark` containing every one of `needles`.
    ///
    /// Polled rather than slept through: the server logs from its own task, so the line lands some
    /// unpredictable moment after the client sees a result.
    pub async fn wait_for_line(&self, mark: usize, needles: &[&str]) -> String {
        let deadline = Instant::now() + TIMEOUT;

        loop {
            if let Some(line) = self.lines_since(mark, needles).into_iter().next() {
                return line;
            }

            assert!(
                Instant::now() < deadline,
                "no line containing {needles:?} within {TIMEOUT:?}; log was:\n{}",
                self.since(mark)
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Waits for a line logged after `mark` that contains every one of `needles` and was written
    /// for the connection whose client is at `local`.
    ///
    /// The tests of a binary share this buffer, so a test finds its own line by the connection's
    /// `remote` field: the client's address as the server sees it, which only that client has. The
    /// field is read whole ([`maybe_field`]) and compared with `local`, so `127.0.0.1:5000` does
    /// not match a line about `remote=127.0.0.1:50001`, another test's client, as a needle of
    /// `remote=127.0.0.1:5000` would. That holds where `remote` is the last field of its line as
    /// well as where another follows.
    pub async fn wait_for_own_line(
        &self,
        mark: usize,
        local: impl std::fmt::Display,
        needles: &[&str],
    ) -> String {
        let local = local.to_string();
        let deadline = Instant::now() + TIMEOUT;

        loop {
            if let Some(line) = self
                .own_lines_since(mark, &local, needles)
                .into_iter()
                .next()
            {
                return line;
            }

            assert!(
                Instant::now() < deadline,
                "no line with remote={local} containing {needles:?} within {TIMEOUT:?}; log \
                 was:\n{}",
                self.since(mark)
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// The lines logged after `mark` that contain every one of `needles` and were written for the
    /// connection whose client is at `local`, found by the rule [`Self::wait_for_own_line`] gives.
    pub fn own_lines_since(
        &self,
        mark: usize,
        local: impl std::fmt::Display,
        needles: &[&str],
    ) -> Vec<String> {
        let local = local.to_string();
        self.lines_since(mark, needles)
            .into_iter()
            .filter(|line| is_own(line, &local))
            .collect()
    }
}

/// Whether `line` was written for the connection whose client is at `local`: its `remote` field,
/// read whole, is that address.
pub fn is_own(line: &str, local: &str) -> bool {
    maybe_field(line, "remote") == Some(local)
}

/// Reads a numeric field's value off a formatted log line.
///
/// The field is found by its whole name: `name=` at the start of the line or after whitespace, the
/// rule `tests/replay/shape_extract.py` reads fields by. A field whose name merely ends with
/// `name`, `udp_tx_bytes=` for `tx_bytes`, is not it.
#[track_caller]
pub fn numeric_field(line: &str, name: &str) -> u64 {
    field_text(line, name)
        .parse()
        .unwrap_or_else(|_| panic!("{name}= is not a number in:\n{line}"))
}

/// Reads a field's value off a formatted log line as text: everything after `name=` up to the next
/// whitespace.
///
/// For a value written with `%`, such as an address, which the line carries without quotes. The
/// field is found by its whole name, as in [`numeric_field`]. Panics when the line has no such
/// field; [`maybe_field`] is the reader for a field that may be absent.
#[track_caller]
pub fn field_text<'a>(line: &'a str, name: &str) -> &'a str {
    maybe_field(line, name).unwrap_or_else(|| panic!("no {name}= in:\n{line}"))
}

/// Reads a field's value off a formatted log line as text, or `None` if the line has no such field.
///
/// The value is everything after `name=` up to the next whitespace or the end of the line. The
/// field is found by its whole name: `name=` at the start of the line or after whitespace, so `len`
/// is not read off `encoded_len=`. The first such field on the line is the one read. A `str` value,
/// which tracing writes quoted, such as `reason="idle"`, comes back with its quotes, and one with a
/// space inside its quotes is cut at that space.
pub fn maybe_field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("{name}=");
    line.match_indices(&key)
        .find(|(at, _)| {
            line[..*at]
                .chars()
                .next_back()
                .is_none_or(char::is_whitespace)
        })
        .map(|(at, _)| {
            line[at + key.len()..]
                .split(char::is_whitespace)
                .next()
                .unwrap_or("")
        })
}

impl std::io::Write for SharedBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("buffer lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuffer {
    type Writer = SharedBuffer;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Keeps two dispatchers registered for the life of the process, so that a line another thread
/// reaches first is not lost to a thread's own subscriber.
///
/// tracing caches, per line, whether any subscriber wants it. While at most one dispatcher is
/// registered, tracing-core takes that answer from the default of the thread that reaches the line
/// first (`Rebuilder::JustOne` in its `callsite.rs`), without a lock. With two or more registered,
/// it asks every registered dispatcher, under the lock a new one registers with.
pub fn keep_two_dispatchers() {
    static KEPT: std::sync::OnceLock<[tracing::Dispatch; 2]> = std::sync::OnceLock::new();
    KEPT.get_or_init(|| {
        [(); 2].map(|()| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()))
    });
}

/// The names of the fields on a formatted log line, in the order they appear.
///
/// A field is `name=` at the start of the line or after whitespace, the rule [`field_text`] finds
/// one by, with a name of lowercase letters, digits and underscores. A value written with `%` is
/// not quoted, so a `word=` inside such a value is read as a field too, and a comparison of two
/// lines reports it as a difference.
pub fn field_names(line: &str) -> Vec<&str> {
    line.split_whitespace()
        .filter_map(|word| word.split_once('=').map(|(name, _)| name))
        .filter(|name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
        })
        .collect()
}
