//! One budget for the process for the lines a connection writes before it has authenticated (D97).
//!
//! A connection that never authenticates writes up to eight lines of ours at the default
//! `max_auth_failures`: the handshake's line, one per refused request, the line that closes it
//! after the last failure allowed, and its closing line. Each is bounded per connection, and a
//! connection costs the peer a handshake. At the accept rate D154 measured that is still 20,000 to
//! 40,000 lines a second, and journald's default allowance for a service is 10,000 lines in 30 s.
//! Past that allowance journald drops lines, those of connections that did authenticate among them.
//!
//! So the lines named in [`BEFORE_AUTHENTICATION`] draw on one token bucket for the process while
//! their connection has not authenticated: [`RATE`] lines a second, with a burst of [`BURST`]. A
//! line past the budget is counted by its `log_id` and not written. [`WithheldLines::summarise`]
//! writes one WARN line with the counts, at most once every [`SUMMARY_PERIOD`] and only when a line
//! was withheld.
//!
//! These lines are written whole, and draw nothing:
//! - a line its call site writes inside [`exempt_if_authenticated`] for a connection that has
//!   authenticated;
//! - a line at ERROR, DEBUG or TRACE;
//! - another crate's line, which `third_party` samples instead;
//! - every other line of ours, the start, reload and shutdown lines among them.
//!
//! The level of the filter in force changes nothing here: a line withheld at `info` is withheld at
//! `debug` too. A line that exists only at DEBUG or TRACE carries no `log_id` and is not named.
//!
//! The budget sits in the event formatter, keyed by the value of `log_id`, rather than at each call
//! site. The formatter sees each line the filter let through and no other, so a line the filter
//! drops spends nothing, and a second statement that writes one of the named ids is budgeted
//! without a change at its call site. `tests/it_log_lines.rs` holds [`BEFORE_AUTHENTICATION`] equal
//! to the census rows bounded `BeforeAuthentication`, so a new line that a connection can write
//! before it authenticates cannot enter the census without entering this list.
//!
//! The order a line of ours meets the bounds in: the doubling sampler at its call site
//! (`logfmt::Sampler`), which decides whether it is written at its level or at DEBUG; then the
//! filter; then this budget. None of the named lines is sampled at its call site today. Another
//! crate's line meets the filter and then `third_party`, and never this budget, so the two rules of
//! the formatter see disjoint lines and their order between them changes nothing.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber, warn};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

use super::third_party::ours;

/// The `log_id` of each line a connection can write before it has authenticated, in the order the
/// summary line gives their counts: `connection established`, `authentication failed`, `closing the
/// connection after repeated authentication failures`, `connection closed` and `connection closed
/// with error`.
///
/// `2rquy1sk` and `2l3q6ors` are left out: they are written for the operator's shutdown, once per
/// connection.
pub const BEFORE_AUTHENTICATION: [&str; 5] =
    ["7l4svyo3", "3gmzhaq7", "4fmkbtxl", "8ro19wv6", "9pds6tk6"];

/// The lines a second the budget lets through once its burst is spent.
const RATE: u64 = 50;

/// The lines the budget lets through at once when it has been unused for [`BURST`] / [`RATE`]
/// seconds.
const BURST: u64 = 300;

/// The least time between two summary lines.
const SUMMARY_PERIOD: Duration = Duration::from_secs(10);

/// The time one line costs at [`RATE`].
const INTERVAL: Duration = Duration::from_nanos(1_000_000_000 / RATE);

/// How far ahead of now [`State::full_at`] may be for a line to be written: the time of
/// `BURST - 1` lines, so a full bucket lets [`BURST`] lines through at one instant.
const TOLERANCE: Duration = Duration::from_nanos((BURST - 1) * (1_000_000_000 / RATE));

/// Maximum entries retained in a thread's [`CALLSITE_LINE`] cache before clearing it so synthetic
/// tests or dynamic callsite tables stay bounded in memory.
const MAX_THREAD_CALLSITE_CACHE: usize = 256;

thread_local! {
    /// Set by [`exempt_if_authenticated`] while it writes the line of a connection that has
    /// authenticated. Read by [`WithinBudget`], which runs on the thread that writes the line.
    static AUTHENTICATED: Cell<bool> = const { Cell::new(false) };

    /// Per-thread cache mapping each static tracing callsite to its [`BEFORE_AUTHENTICATION`]
    /// index (or `None`). Every production log statement carries a fixed `log_id` literal
    /// (enforced by `tests/it_log_lines.rs`), so resolving `log_id` once per callsite per thread
    /// avoids walking event fields on every emitted line with zero cross-thread lock contention.
    static CALLSITE_LINE: RefCell<HashMap<tracing::callsite::Identifier, Option<usize>>> =
        RefCell::new(HashMap::new());
}

/// Runs `write`, which writes one or more lines of a connection, with `authenticated` saying
/// whether that connection has authenticated. When it has, those lines draw nothing on the budget
/// and are never withheld.
///
/// For the call sites of the lines in [`BEFORE_AUTHENTICATION`] that a connection can write on
/// either side of its authentication. A line written outside it is taken as a line of a connection
/// that has not authenticated.
pub(crate) fn exempt_if_authenticated(authenticated: bool, write: impl FnOnce()) {
    /// Puts the previous value back, also when `write` panics.
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            AUTHENTICATED.set(self.0);
        }
    }

    let _restore = Restore(AUTHENTICATED.replace(authenticated));
    write();
}

/// The token bucket and the counts of the lines it withheld. One per subscriber, so one for the
/// process.
#[derive(Debug, Default)]
pub(crate) struct Budget {
    state: Mutex<State>,
    /// Optional burst tolerance override for finite-state model checks; compiled out in non-test
    /// builds so production uses [`TOLERANCE`] directly.
    #[cfg(test)]
    tolerance: Option<Duration>,
}

#[derive(Debug, Default)]
struct State {
    /// The moment the bucket is full again: each line written moves it [`INTERVAL`] later, from now
    /// when it lies in the past. `None` before the first line, which is a full bucket.
    full_at: Option<Instant>,
    /// The lines withheld since the last summary, by their index in [`BEFORE_AUTHENTICATION`].
    withheld: [u64; BEFORE_AUTHENTICATION.len()],
    /// When the last summary was taken.
    summarised: Option<Instant>,
}

impl Budget {
    /// A budget with a smaller burst capacity for exhaustive model checking (D169).
    #[cfg(test)]
    pub(crate) fn with_burst_for_tests(burst: u64) -> Self {
        assert!(burst >= 1, "a token bucket burst is at least one line");
        Self {
            state: Mutex::new(State::default()),
            tolerance: Some(Duration::from_nanos((burst - 1) * (1_000_000_000 / RATE))),
        }
    }

    /// The time one admitted line costs, for tests.
    #[cfg(test)]
    pub(crate) const TEST_INTERVAL: Duration = INTERVAL;

    /// The minimum time between withheld-line summaries, for tests.
    #[cfg(test)]
    pub(crate) const TEST_SUMMARY_PERIOD: Duration = SUMMARY_PERIOD;

    /// The effective burst tolerance for this bucket.
    fn tolerance(&self) -> Duration {
        #[cfg(test)]
        if let Some(tolerance) = self.tolerance {
            return tolerance;
        }
        TOLERANCE
    }

    /// Whether the line at `line` in [`BEFORE_AUTHENTICATION`] is written at `now`. A line that is
    /// not is counted.
    ///
    /// The bucket holds `BURST - (full_at - now) / INTERVAL` lines, so a line is written while
    /// `full_at` is at most [`TOLERANCE`] ahead of `now`.
    pub(crate) fn admit(&self, line: usize, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let full_at = state.full_at.map_or(now, |full_at| full_at.max(now));
        if full_at.saturating_duration_since(now) > self.tolerance() {
            state.withheld[line] = state.withheld[line].saturating_add(1);
            return false;
        }
        state.full_at = Some(full_at.checked_add(INTERVAL).unwrap_or(full_at));
        true
    }

    /// The counts withheld since the last summary, and zero from now on, when there are any and
    /// the last summary is at least [`SUMMARY_PERIOD`] before `now`.
    pub(crate) fn take_withheld(&self, now: Instant) -> Option<[u64; BEFORE_AUTHENTICATION.len()]> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.withheld.iter().all(|&count| count == 0) {
            return None;
        }
        if state
            .summarised
            .is_some_and(|last| now.saturating_duration_since(last) < SUMMARY_PERIOD)
        {
            return None;
        }
        state.summarised = Some(now);
        Some(std::mem::take(&mut state.withheld))
    }

    /// The current withheld-line counts without taking a summary, for tests.
    #[cfg(test)]
    pub(crate) fn withheld_for_tests(&self) -> [u64; BEFORE_AUTHENTICATION.len()] {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .withheld
    }

    /// Empties the bucket so that no line is written until `span` has passed.
    fn spend_for(&self, now: Instant, span: Duration) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let total = span
            .saturating_add(self.tolerance())
            .saturating_add(INTERVAL);
        state.full_at = Some(saturating_add_instant(now, total));
    }
}

/// Adds `delta` to `now`, clamping cleanly if `now + delta` overflows `Instant`'s range.
///
/// When `now.checked_add(delta)` overflows (for example when a caller passes `Duration::MAX`),
/// this halves `delta` until it fits so the returned deadline still lies as far in the future as
/// `Instant` can represent without panicking under `overflow-checks = true`.
fn saturating_add_instant(now: Instant, mut delta: Duration) -> Instant {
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

/// The index in [`BEFORE_AUTHENTICATION`] of the `log_id` of `event`, when it is a line of ours at
/// INFO or WARN that names one.
fn named(event: &Event<'_>) -> Option<usize> {
    /// Reads the value of `log_id`, which every line of ours at INFO and above records as a `str`.
    struct LogId(Option<usize>);
    impl Visit for LogId {
        fn record_str(&mut self, field: &Field, value: &str) {
            if field.name() == "log_id" {
                self.0 = BEFORE_AUTHENTICATION.iter().position(|id| *id == value);
            }
        }
        fn record_debug(&mut self, _: &Field, _: &dyn fmt::Debug) {}
    }

    let metadata = event.metadata();
    let level = *metadata.level();
    if !(level == Level::INFO || level == Level::WARN) || !ours(metadata.target()) {
        return None;
    }
    let callsite = metadata.callsite();
    let cached = CALLSITE_LINE.with(|cache| {
        cache
            .try_borrow()
            .ok()
            .and_then(|map| map.get(&callsite).copied())
    });
    if let Some(cached) = cached {
        return cached;
    }
    let line = if metadata.fields().field("log_id").is_some() {
        let mut log_id = LogId(None);
        event.record(&mut log_id);
        log_id.0
    } else {
        None
    };
    CALLSITE_LINE.with(|cache| {
        if let Ok(mut map) = cache.try_borrow_mut() {
            if map.len() >= MAX_THREAD_CALLSITE_CACHE {
                map.clear();
            }
            map.insert(callsite, line);
        }
    });
    line
}

/// The event formatter that applies the [`Budget`]: wraps the one that writes the line.
///
/// A withheld line is formatted to nothing, which the fmt layer writes as no bytes, as `Sampled`
/// does with a line it drops.
pub(super) struct WithinBudget<F> {
    inner: F,
    budget: Arc<Budget>,
}

impl<F> WithinBudget<F> {
    pub(super) fn new(inner: F, budget: Arc<Budget>) -> Self {
        Self { inner, budget }
    }
}

impl<S, N, F> FormatEvent<S, N> for WithinBudget<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        if !AUTHENTICATED.get()
            && let Some(line) = named(event)
            && !self.budget.admit(line, Instant::now())
        {
            return Ok(());
        }
        self.inner.format_event(ctx, writer, event)
    }
}

/// The lines the budget of a subscriber withheld, and the summary line that reports them.
///
/// Got from [`super::LogFilter::withheld`]. The server runs [`WithheldLines::summarise`] as a task
/// of its own.
#[derive(Debug, Clone)]
pub struct WithheldLines(Arc<Budget>);

/// Sums per-ID withheld counts with saturation so extreme values never overflow under
/// `overflow-checks = true` (D97).
pub(crate) fn sum_withheld(withheld: &[u64; BEFORE_AUTHENTICATION.len()]) -> u64 {
    withheld.iter().copied().fold(0u64, u64::saturating_add)
}

impl WithheldLines {
    pub(super) fn new(budget: Arc<Budget>) -> Self {
        Self(budget)
    }

    /// Writes the summary line every `SUMMARY_PERIOD` in which a line was withheld. Never
    /// returns.
    ///
    /// Each summary is taken at the instant its tick was due, and with `Delay` two ticks are at
    /// least one period apart, so two summaries are too.
    pub async fn summarise(self) {
        let mut ticks = tokio::time::interval(SUMMARY_PERIOD);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let due = ticks.tick().await;
            self.summarise_at(due.into_std());
        }
    }

    /// Writes the summary line now, if one is due.
    #[doc(hidden)]
    pub fn summarise_now(&self) {
        self.summarise_at(Instant::now());
    }

    /// Empties the budget so that no line is written until `span` has passed. For a test that has
    /// to know a line will be withheld, whatever time the test takes.
    #[doc(hidden)]
    pub fn spend_for(&self, span: Duration) {
        self.0.spend_for(Instant::now(), span);
    }

    fn summarise_at(&self, now: Instant) {
        let Some(withheld) = self.0.take_withheld(now) else {
            return;
        };
        let total: u64 = sum_withheld(&withheld);
        let [
            established,
            refused,
            refused_last,
            closed,
            closed_with_error,
        ] = withheld;
        warn!(
            log_id = "q2piagmb",
            withheld = total,
            withheld_7l4svyo3 = established,
            withheld_3gmzhaq7 = refused,
            withheld_4fmkbtxl = refused_last,
            withheld_8ro19wv6 = closed,
            withheld_9pds6tk6 = closed_with_error,
            "lines of connections that had not authenticated were withheld over the log budget"
        );
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod overflow_tests {
    use super::*;

    /// Huge `spend_for` spans such as `Duration::MAX` must saturate cleanly without panicking and
    /// still withhold subsequent lines.
    #[test]
    fn spend_for_saturates_on_duration_max() {
        let budget = Budget::default();
        let now = Instant::now();

        budget.spend_for(now, Duration::MAX);
        assert!(
            !budget.admit(0, now),
            "a saturated spend_for must still withhold lines"
        );
        assert_eq!(budget.withheld_for_tests(), [1, 0, 0, 0, 0]);

        budget.spend_for(now, Duration::from_secs(u64::MAX - 1));
        assert!(!budget.admit(1, now));
        assert_eq!(budget.withheld_for_tests(), [1, 1, 0, 0, 0]);
    }

    /// Extreme per-id withheld counts such as `[u64::MAX; 5]` must fold with saturation in
    /// [`WithheldLines::summarise_at`] rather than overflowing under `overflow-checks = true`.
    #[test]
    fn summarise_at_saturates_extreme_withheld_totals() {
        let budget = Arc::new(Budget::default());
        budget
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .withheld = [u64::MAX; BEFORE_AUTHENTICATION.len()];
        let withheld = WithheldLines::new(Arc::clone(&budget));

        let buffer = crate::logfmt::CaptureBuffer::default();
        let (subscriber, _) =
            super::super::level_subscriber("info", buffer.clone()).expect("info level subscriber");
        crate::logfmt::with_subscriber(subscriber, || {
            withheld.summarise_at(Instant::now());
        });

        let output = buffer.contents();
        let expected_total = format!("withheld={}", u64::MAX);
        assert!(
            output.contains(&expected_total),
            "summary must saturate to u64::MAX: {output}"
        );
    }

    /// Builds leaked static metadata for a synthetic `volto` INFO callsite so tests can exercise
    /// [`CALLSITE_LINE`] caching, eviction, and re-entrant borrow handling.
    fn synthetic_metadata(fields: &'static [&'static str]) -> &'static tracing::Metadata<'static> {
        struct Site(std::sync::OnceLock<&'static tracing::Metadata<'static>>);
        impl tracing::Callsite for Site {
            fn set_interest(&self, _: tracing::subscriber::Interest) {}
            fn metadata(&self) -> &tracing::Metadata<'_> {
                self.0.get().expect("set before use")
            }
        }

        let site: &'static Site = Box::leak(Box::new(Site(std::sync::OnceLock::new())));
        let metadata: &'static tracing::Metadata<'static> =
            Box::leak(Box::new(tracing::Metadata::new(
                "event",
                "volto::test",
                Level::INFO,
                None,
                None,
                None,
                tracing::field::FieldSet::new(fields, tracing::callsite::Identifier(site)),
                tracing::metadata::Kind::EVENT,
            )));
        site.0.set(metadata).expect("set once");
        metadata
    }

    /// [`CALLSITE_LINE`] clears once it reaches [`MAX_THREAD_CALLSITE_CACHE`] entries and falls
    /// back to direct field inspection without panicking when the cache is already borrowed.
    #[test]
    fn callsite_line_cache_is_bounded_and_tolerates_reentrant_borrow() {
        CALLSITE_LINE.with(|cache| cache.borrow_mut().clear());

        for _ in 0..=MAX_THREAD_CALLSITE_CACHE + 16 {
            let meta = synthetic_metadata(&[]);
            let values = meta.fields().value_set(&[]);
            let event = Event::new(meta, &values);
            assert_eq!(named(&event), None);
            let len = CALLSITE_LINE.with(|cache| cache.borrow().len());
            assert!(
                len <= MAX_THREAD_CALLSITE_CACHE,
                "cache length {len} exceeded cap {MAX_THREAD_CALLSITE_CACHE}"
            );
        }

        let meta = synthetic_metadata(&["log_id"]);
        let field = meta.fields().field("log_id").expect("log_id field");
        let id = BEFORE_AUTHENTICATION[0];
        let id_value: &dyn tracing::Value = &id;
        let entries = [(&field, Some(id_value))];
        let values = meta.fields().value_set(&entries);
        let event = Event::new(meta, &values);

        // Hold a mutable borrow to simulate a re-entrant tracing call on the same thread.
        CALLSITE_LINE.with(|cache| {
            let _guard = cache.borrow_mut();
            assert_eq!(named(&event), Some(0));
        });
    }
}
