use std::sync::Mutex;

use tracing::{debug, error, info};
use tracing_subscriber::fmt::MakeWriter;

use super::*;

/// The lines one handshake that never authenticates writes at the default `max_auth_failures` of
/// 5, by their index in [`BEFORE_AUTHENTICATION`]: established, five failures, the close for them,
/// and the closing line with its error.
const HANDSHAKE: [usize; 8] = [0, 1, 1, 1, 1, 1, 2, 4];

const SECOND: Duration = Duration::from_secs(1);

// The ids by name, so that no statement here is spelled `log_id = "<id>"` with the id of a production
// line: `tests/replay/shape_extract_test.py` finds the statement of a line by that text in `src/`.
const ESTABLISHED: &str = BEFORE_AUTHENTICATION[0];
const FAILED: &str = BEFORE_AUTHENTICATION[1];
const CLOSING: &str = BEFORE_AUTHENTICATION[2];
const CLOSED: &str = BEFORE_AUTHENTICATION[3];
const CLOSED_WITH_ERROR: &str = BEFORE_AUTHENTICATION[4];
/// `volto stopped`, a line of ours that is not named.
const STOPPED: &str = "fle471bm";

/// 2000 handshakes' lines spread over one second: the burst and the rate are written, and the
/// summary counts every other line under its own id.
#[test]
fn two_thousand_handshakes_in_one_second_write_the_burst_and_the_rate() {
    let budget = Budget::default();
    let start = Instant::now();
    let flood: Vec<usize> = (0..2000).flat_map(|_| HANDSHAKE).collect();
    let lines = u32::try_from(flood.len()).expect("a small count");

    let mut emitted = [0_u64; 5];
    let mut written = [0_u64; 5];
    for (n, &line) in (0_u32..).zip(&flood) {
        emitted[line] += 1;
        if budget.admit(line, start + SECOND * n / lines) {
            written[line] += 1;
        }
    }

    let total: u64 = written.iter().sum();
    assert!(
        (BURST..=BURST + RATE).contains(&total),
        "{total} lines written of {}",
        flood.len()
    );
    let withheld = budget
        .take_withheld(start + SECOND)
        .expect("lines were withheld");
    for (index, id) in BEFORE_AUTHENTICATION.iter().enumerate() {
        assert_eq!(withheld[index] + written[index], emitted[index], "{id}");
    }
}

/// A budget left alone for `BURST / RATE` seconds lets a whole burst through again, and no more.
#[test]
fn an_idle_budget_is_full_again_after_burst_over_rate_seconds() {
    let budget = Budget::default();
    let start = Instant::now();
    let burst = |at: Instant| (0..BURST + 1).filter(|_| budget.admit(0, at)).count();

    assert_eq!(burst(start), 300);
    assert_eq!(burst(start + SECOND), 50);
    assert_eq!(burst(start + SECOND * 7), 300);
}

/// No summary without a withheld line, and none within [`SUMMARY_PERIOD`] of the last one.
#[test]
fn a_summary_needs_a_withheld_line_and_the_period() {
    let budget = Budget::default();
    let start = Instant::now();
    assert_eq!(budget.take_withheld(start), None);

    budget.spend_for(start, Duration::from_secs(3600));
    assert!(!budget.admit(0, start));
    assert_eq!(budget.take_withheld(start), Some([1, 0, 0, 0, 0]));

    assert!(!budget.admit(1, start + SECOND));
    assert_eq!(budget.take_withheld(start + SUMMARY_PERIOD - SECOND), None);
    assert_eq!(
        budget.take_withheld(start + SUMMARY_PERIOD),
        Some([0, 1, 0, 0, 0])
    );
    assert_eq!(budget.take_withheld(start + SUMMARY_PERIOD * 3), None);
}

/// Collects what a subscriber writes.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("buffer lock").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Buffer {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// The lines `body` writes under the subscriber the server installs at `level`. `body` is given
/// that subscriber's withheld lines.
fn written(level: &str, body: impl FnOnce(&WithheldLines)) -> Vec<String> {
    let buffer = Buffer::default();
    let (subscriber, filter) = super::super::level_subscriber(level, buffer.clone())
        .unwrap_or_else(|error| panic!("{level} is a level: {error:#}"));
    let withheld = filter.withheld();
    crate::logfmt::with_subscriber(subscriber, || body(&withheld));
    let bytes = buffer.0.lock().expect("buffer lock").clone();
    String::from_utf8(bytes)
        .expect("the fmt layer writes UTF-8")
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The lines of one handshake that never authenticates, as [`HANDSHAKE`] lists them.
fn unauthenticated_connection() {
    info!(log_id = ESTABLISHED, "connection established");
    for _ in 0..5 {
        warn!(log_id = FAILED, "authentication failed");
    }
    warn!(log_id = CLOSING, "closing the connection");
    warn!(log_id = CLOSED_WITH_ERROR, "connection closed with error");
}

/// Two lines of a connection that has authenticated, each marked `remote="authenticated"`.
fn authenticated_connection() {
    exempt_if_authenticated(true, || {
        warn!(
            log_id = FAILED,
            remote = "authenticated",
            "authentication failed"
        );
        info!(
            log_id = CLOSED,
            remote = "authenticated",
            "connection closed"
        );
    });
}

/// The value of the numeric field `name` in `line`.
fn count(line: &str, name: &str) -> u64 {
    let (_, rest) = line
        .split_once(&format!(" {name}="))
        .unwrap_or_else(|| panic!("no {name} in {line}"));
    rest.split(' ')
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("{name} is not a count in {line}"))
}

/// The summary lines among `lines`.
fn summaries(lines: &[String]) -> Vec<&String> {
    lines
        .iter()
        .filter(|line| line.contains("log_id=\"q2piagmb\""))
        .collect()
}

/// Through the subscriber the server installs: 2000 handshakes' lines write at most the burst and
/// the rate over the time they took, an authenticated connection's lines among them are all
/// written, and one summary counts the rest. A summary asked for again within the period is not
/// written, though a line was withheld since.
#[test]
fn a_flood_writes_the_budget_and_one_summary_that_counts_the_rest() {
    const HANDSHAKES: u64 = 2000;
    let start = Instant::now();
    let mut elapsed = Duration::ZERO;
    let lines = written("info", |withheld| {
        for n in 0..HANDSHAKES {
            unauthenticated_connection();
            if n % 100 == 0 {
                authenticated_connection();
            }
        }
        elapsed = start.elapsed();
        withheld.summarise_now();

        withheld.spend_for(Duration::from_secs(3600));
        unauthenticated_connection();
        withheld.summarise_now();
    });

    let authenticated = lines
        .iter()
        .filter(|line| line.contains("remote=\"authenticated\""))
        .count();
    assert_eq!(authenticated, 40, "every authenticated line is written");

    let written_of = |id: &str| -> u64 {
        let id = format!("log_id=\"{id}\"");
        let count = lines
            .iter()
            .filter(|line| line.contains(&id) && !line.contains("remote=\"authenticated\""))
            .count();
        u64::try_from(count).expect("a small count")
    };
    let total: u64 = BEFORE_AUTHENTICATION.iter().map(|id| written_of(id)).sum();
    let seconds = elapsed.as_secs().saturating_add(1);
    assert!(
        (BURST..=BURST + RATE * seconds).contains(&total),
        "{total} lines written in {elapsed:?}"
    );

    let summaries = summaries(&lines);
    assert_eq!(summaries.len(), 1, "{summaries:#?}");
    let summary = summaries[0];
    assert!(summary.contains(" WARN "), "{summary}");
    let emitted = [HANDSHAKES, HANDSHAKES * 5, HANDSHAKES, 0, HANDSHAKES];
    for (id, emitted) in BEFORE_AUTHENTICATION.iter().zip(emitted) {
        assert_eq!(
            count(summary, &format!("withheld_{id}")) + written_of(id),
            emitted,
            "{id}: {summary}"
        );
    }
    assert_eq!(
        count(summary, "withheld"),
        HANDSHAKES * 8 - total,
        "{summary}"
    );
}

/// Each count of the summary is under the field of its own id, and a field of no withheld line is
/// written as zero.
#[test]
fn the_summary_gives_each_id_its_own_field() {
    let lines = written("info", |withheld| {
        withheld.spend_for(Duration::from_secs(3600));
        for (times, id) in (1..).zip(&BEFORE_AUTHENTICATION[..4]) {
            for _ in 0..times {
                info!(log_id = *id, "a line before authentication");
            }
        }
        withheld.summarise_now();
    });

    assert_eq!(summaries(&lines).len(), 1, "{lines:#?}");
    assert_eq!(lines.len(), 1, "every other line is withheld: {lines:#?}");
    let summary = &lines[0];
    assert_eq!(count(summary, "withheld"), 10);
    for (expected, id) in [1, 2, 3, 4, 0].into_iter().zip(BEFORE_AUTHENTICATION) {
        assert_eq!(
            count(summary, &format!("withheld_{id}")),
            expected,
            "{summary}"
        );
    }
}

/// Lines within the burst are written and draw no summary.
#[test]
fn no_summary_is_written_when_nothing_was_withheld() {
    let lines = written("info", |withheld| {
        for _ in 0..10 {
            unauthenticated_connection();
        }
        withheld.summarise_now();
    });
    assert_eq!(lines.len(), 80, "{lines:#?}");
    assert!(summaries(&lines).is_empty(), "{lines:#?}");
}

/// At `debug` a named line is withheld as at `info`. A DEBUG line, an ERROR line, another crate's
/// line and a line of ours not named are written, though they carry a named id or come in the
/// same moment.
#[test]
fn at_debug_the_same_lines_are_withheld_and_the_others_are_not() {
    let lines = written("debug", |withheld| {
        withheld.spend_for(Duration::from_secs(3600));
        info!(log_id = ESTABLISHED, "connection established");
        debug!("QUIC handshake failed");
        error!(log_id = CLOSED_WITH_ERROR, "an error with a named id");
        warn!(target: "dependency", log_id = FAILED, "a dependency's warning");
        info!(log_id = STOPPED, "volto stopped");
    });

    assert!(
        !lines
            .iter()
            .any(|line| line.contains("connection established")),
        "{lines:#?}"
    );
    for written in [
        "QUIC handshake failed",
        "an error with a named id",
        "a dependency's warning",
        "volto stopped",
    ] {
        assert!(
            lines.iter().any(|line| line.contains(written)),
            "{written}: {lines:#?}"
        );
    }
}
