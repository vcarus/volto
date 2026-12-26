//! D97's doubling schedule applied to the lines of other crates.
//!
//! `log.level = "info"` passes INFO and above from every crate, not only from this one. A
//! dependency's line is not sampled where it is written, and some of them can be bought one per
//! packet by a peer that has not authenticated: quinn-proto writes a WARN for every Initial whose
//! token differs from the first one's, at about 46 bytes a packet. journald counts lines per
//! service, so such a flood removes this server's own lines from the journal.
//!
//! So a line at INFO, WARN or ERROR whose target is not `volto` or under `volto::` passes a
//! [`Sampler`] kept for its call site: the 1st, 2nd, 4th, 8th ... occurrence is written, and each
//! one written carries `occurrences=` with the count so far. The count is per process. A third
//! party's line names no connection of ours, so there is no narrower scope to give it. DEBUG and
//! TRACE are not sampled, because an operator turned them on. This server's own lines are not
//! sampled here: each one has answered the D97 question in `tests/it_log_lines.rs`.
//!
//! The rule names no crate. A dependency added later is covered by the same "not ours".

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use tracing::callsite::Identifier;
use tracing::level_filters::LevelFilter;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::field::RecordFields;
use tracing_subscriber::fmt::format::{DefaultFields, Writer};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

use crate::logfmt::Sampler;

/// The target of this server's own lines. Every module's target is this followed by `::`.
const OWN_TARGET: &str = "volto";

/// Maximum entries retained in a thread's [`CALLSITE_SAMPLER`] cache before clearing it so
/// synthetic tests constructing many [`ThirdPartyLines`] instances stay bounded in memory.
const MAX_THREAD_SAMPLER_CACHE: usize = 256;

/// Monotonic identifier assigned to each [`ThirdPartyLines`] instance to key per-thread caches.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Whether `target` is this server's: `volto` or a module under it.
pub(super) fn ours(target: &str) -> bool {
    target
        .strip_prefix(OWN_TARGET)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
}

/// The samplers of the third-party call sites that have written a line, and the filter in force.
///
/// Made once per subscriber and shared by its event formatter and the [`super::LogFilter`] that
/// replaces its filter, so the counts survive a reload of `log.level`.
#[derive(Debug)]
pub(crate) struct ThirdPartyLines {
    /// Monotonic per-instance identifier preserved across [`Self::follow`] reloads so per-thread
    /// callsite caches isolate distinct subscribers without sharing state.
    id: u64,
    /// One sampler per call site, made at the call site's first line that reaches the formatter.
    /// The call sites are the static ones compiled into the binary, so the map is bounded by them.
    samplers: RwLock<HashMap<Identifier, Arc<Sampler>>>,
    /// The static directives of the filter in force, as [`crate::config::static_directives`] reads
    /// them.
    directives: RwLock<Vec<crate::config::StaticDirective>>,
    /// Whether any directive in `directives` enables `DEBUG` or `TRACE`, allowing [`Self::judge`]
    /// to skip locking `directives` on the default `info` filter (K-P1).
    any_debug: AtomicBool,
}

/// What [`ThirdPartyLines::judge`] decides for one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Written as it is: a line of ours, DEBUG or TRACE, or a target the filter in force shows at
    /// DEBUG.
    Whole,
    /// Written, with the count of the call site's occurrences so far.
    Counted(u64),
    /// Not written.
    Dropped,
}

impl ThirdPartyLines {
    /// No line seen yet, under the filter whose normalised text is `filter`.
    pub(crate) fn new(filter: &str) -> Self {
        let directives = crate::config::static_directives(filter);
        let any_debug = has_debug(&directives);
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            samplers: RwLock::new(HashMap::new()),
            directives: RwLock::new(directives),
            any_debug: AtomicBool::new(any_debug),
        }
    }

    /// Takes the filter whose normalised text is `filter` as the one in force.
    ///
    /// Called after a reload has replaced the filter. The samplers are kept.
    pub(crate) fn follow(&self, filter: &str) {
        let directives = crate::config::static_directives(filter);
        let any_debug = has_debug(&directives);
        let mut slot = self
            .directives
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *slot = directives;
        self.any_debug.store(any_debug, Ordering::Relaxed);
    }

    /// What happens to an event the filter has let through.
    ///
    /// A target the filter in force shows at DEBUG or TRACE has its INFO and above written whole
    /// too. That is the case of a bare `debug` and of a directive such as `quinn_proto=trace`. An
    /// operator who reads a crate's DEBUG lines is diagnosing that crate and needs its warnings in
    /// their place among them. The lines of that target are already as many as the peer makes, by
    /// the operator's choice, so sampling the warnings among them would bound nothing.
    fn judge(&self, metadata: &Metadata<'_>) -> Verdict {
        let target = metadata.target();
        if ours(target) || *metadata.level() > Level::INFO {
            return Verdict::Whole;
        }

        // Counted whether or not it is sampled, so `occurrences=` after a reload back to `info`
        // includes the lines written whole before it.
        let callsite = metadata.callsite();
        let key = (self.id, callsite.clone());
        let cached = CALLSITE_SAMPLER.with(|cache| {
            cache
                .try_borrow()
                .ok()
                .and_then(|map| map.get(&key).map(|sampler| sampler.record()))
        });
        let recorded = match cached {
            Some(recorded) => recorded,
            None => {
                let existing = self
                    .samplers
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&callsite)
                    .cloned();
                let sampler = existing.unwrap_or_else(|| {
                    Arc::clone(
                        self.samplers
                            .write()
                            .unwrap_or_else(PoisonError::into_inner)
                            .entry(callsite)
                            .or_insert_with(|| Arc::new(Sampler::default())),
                    )
                });
                let recorded = sampler.record();
                CALLSITE_SAMPLER.with(|cache| {
                    if let Ok(mut map) = cache.try_borrow_mut() {
                        if map.len() >= MAX_THREAD_SAMPLER_CACHE {
                            map.clear();
                        }
                        map.insert(key, sampler);
                    }
                });
                recorded
            }
        };

        let shown_at_debug = self.any_debug.load(Ordering::Relaxed)
            && shows_debug(
                &self
                    .directives
                    .read()
                    .unwrap_or_else(PoisonError::into_inner),
                target,
            );
        match recorded {
            _ if shown_at_debug => Verdict::Whole,
            Some(count) => Verdict::Counted(count),
            None => Verdict::Dropped,
        }
    }

    /// Exposes [`Self::judge`] for Tier-1 formal BFS model checking (D169).
    #[cfg(test)]
    pub(crate) fn judge_for_tests(&self, metadata: &Metadata<'_>) -> Verdict {
        self.judge(metadata)
    }

    /// Exposes the cached `any_debug` fast-path flag for Tier-1 formal BFS model checking (D169).
    #[cfg(test)]
    pub(crate) fn any_debug_for_tests(&self) -> bool {
        self.any_debug.load(Ordering::Relaxed)
    }

    /// Number of distinct third-party callsites that have allocated a [`Sampler`] so far (D169).
    #[cfg(test)]
    pub(crate) fn sampler_count_for_tests(&self) -> usize {
        self.samplers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// Allocates one static [`Metadata`] callsite for `target` and `level`, for unit and formal BFS
/// tests driving [`ThirdPartyLines`] (D169).
#[cfg(test)]
pub(crate) fn test_metadata(target: &'static str, level: Level) -> &'static Metadata<'static> {
    struct Site(std::sync::OnceLock<&'static Metadata<'static>>);
    impl tracing::Callsite for Site {
        fn set_interest(&self, _: tracing::subscriber::Interest) {}
        fn metadata(&self) -> &Metadata<'_> {
            self.0.get().expect("set before use")
        }
    }

    let site: &'static Site = Box::leak(Box::new(Site(std::sync::OnceLock::new())));
    let metadata: &'static Metadata<'static> = Box::leak(Box::new(Metadata::new(
        "event",
        target,
        level,
        None,
        None,
        None,
        tracing::field::FieldSet::new(&[], Identifier(site)),
        tracing::metadata::Kind::EVENT,
    )));
    site.0.set(metadata).expect("set once");
    metadata
}

/// Whether any directive in `directives` enables `DEBUG` or `TRACE`.
fn has_debug(directives: &[crate::config::StaticDirective]) -> bool {
    directives.iter().any(|d| d.level >= LevelFilter::DEBUG)
}

/// Whether `directives` let a DEBUG line at `target` through.
fn shows_debug(directives: &[crate::config::StaticDirective], target: &str) -> bool {
    crate::config::target_level(directives, target).is_some_and(|level| level >= LevelFilter::DEBUG)
}

thread_local! {
    /// The count [`CountedFields`] writes after the fields of the event being formatted on this
    /// thread. Set by [`Sampled`] only for the length of one call to the formatter it wraps.
    static OCCURRENCES: Cell<Option<u64>> = const { Cell::new(None) };

    /// Per-thread cache of `(ThirdPartyLines::id, Identifier) -> Arc<Sampler>` so repeated
    /// third-party log events avoid taking the shared `RwLock` on `ThirdPartyLines::samplers`.
    static CALLSITE_SAMPLER: RefCell<HashMap<(u64, Identifier), Arc<Sampler>>> =
        RefCell::new(HashMap::new());
}

/// The event formatter that applies [`ThirdPartyLines`]: wraps the one that writes the line.
///
/// A dropped line is formatted to nothing. The fmt layer then writes an empty buffer, which is no
/// bytes and no system call. A filter that removed the event earlier could not add the count to
/// the lines it keeps, and the count is what tells a reader that lines were left out.
pub(super) struct Sampled<F> {
    inner: F,
    lines: Arc<ThirdPartyLines>,
}

impl<F> Sampled<F> {
    pub(super) fn new(inner: F, lines: Arc<ThirdPartyLines>) -> Self {
        Self { inner, lines }
    }
}

impl<S, N, F> FormatEvent<S, N> for Sampled<F>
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
        match self.lines.judge(event.metadata()) {
            Verdict::Whole => self.inner.format_event(ctx, writer, event),
            Verdict::Dropped => Ok(()),
            Verdict::Counted(count) => {
                struct Restore(Option<u64>);
                impl Drop for Restore {
                    fn drop(&mut self) {
                        OCCURRENCES.set(self.0);
                    }
                }
                let _restore = Restore(OCCURRENCES.replace(Some(count)));
                self.inner.format_event(ctx, writer, event)
            }
        }
    }
}

/// tracing-subscriber's field formatter, followed by `occurrences=` when [`Sampled`] has set a
/// count for the line being written.
///
/// The fields of a line are the one place in it where another field fits, and the default format
/// writes them last, so the count is the last field on the line.
#[derive(Debug, Default)]
pub(super) struct CountedFields(DefaultFields);

impl<'writer> FormatFields<'writer> for CountedFields {
    fn format_fields<R: RecordFields>(
        &self,
        mut writer: Writer<'writer>,
        fields: R,
    ) -> fmt::Result {
        self.0.format_fields(writer.by_ref(), fields)?;
        match OCCURRENCES.take() {
            Some(count) => write!(writer, " occurrences={count}"),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reading of a filter agrees with [`tracing_subscriber::filter::Targets`] on whether a
    /// DEBUG line of a target is shown, for the targets a test can name: one of ours, one of
    /// another crate, and a module of it.
    #[test]
    fn a_debug_line_is_shown_where_the_filter_shows_it() {
        use tracing_subscriber::layer::SubscriberExt as _;

        for filter in [
            "info",
            "debug",
            "TRACE",
            "warn",
            "volto=debug",
            "info,dependency=debug",
            "info,dependency::module=trace",
            "info,dependency=",
            "info,dependency",
            "debug,dependency=info",
            "dependency=trace,dependency=info",
            "dependency=info,dependency=trace",
            "info,dependency::other=debug",
            "info,dep=debug",
            "volto=info,4",
        ] {
            let read = crate::config::static_directives(filter);
            let targets = crate::config::parse_targets(filter)
                .unwrap_or_else(|error| panic!("{filter:?} must parse: {error}"));
            let subscriber = tracing_subscriber::registry().with(targets);
            let shown = crate::logfmt::with_subscriber(subscriber, || {
                [
                    tracing::enabled!(target: "volto::quic", Level::DEBUG),
                    tracing::enabled!(target: "dependency", Level::DEBUG),
                    tracing::enabled!(target: "dependency::module", Level::DEBUG),
                ]
            });
            assert_eq!(
                [
                    shows_debug(&read, "volto::quic"),
                    shows_debug(&read, "dependency"),
                    shows_debug(&read, "dependency::module"),
                ],
                shown,
                "{filter:?}, read as {read:?}"
            );
        }

        for rejected in [
            "info,dependency[span]=debug",
            "info,dependency{field}=debug",
        ] {
            assert!(
                crate::config::parse_targets(rejected).is_err(),
                "{rejected:?} must be rejected"
            );
        }
    }

    /// Our targets are told from another crate's whose name starts with ours.
    #[test]
    fn a_target_is_ours_only_at_volto_or_under_it() {
        let lines = ThirdPartyLines::new("info");
        let judged = |target: &'static str| {
            let metadata = leaked_metadata(target, Level::WARN);
            [lines.judge(metadata), lines.judge(metadata)]
        };
        assert_eq!(judged("volto"), [Verdict::Whole; 2]);
        assert_eq!(judged("volto::quic"), [Verdict::Whole; 2]);
        assert_eq!(
            judged("volto_other"),
            [Verdict::Counted(1), Verdict::Counted(2)]
        );
    }

    /// Multi-threaded callers sharing one [`ThirdPartyLines`] observe the exact power-of-two
    /// doubling schedule across worker threads while caching samplers per thread.
    #[test]
    fn thread_local_sampler_cache_preserves_multithreaded_doubling_schedule() {
        let lines = Arc::new(ThirdPartyLines::new("info"));
        let metadata = leaked_metadata("dep::worker", Level::WARN);
        let workers = 4usize;
        let per_worker = 64usize;
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let lines = Arc::clone(&lines);
                std::thread::spawn(move || {
                    let mut counted = Vec::new();
                    for _ in 0..per_worker {
                        match lines.judge(metadata) {
                            Verdict::Counted(n) => counted.push(n),
                            Verdict::Dropped => {}
                            Verdict::Whole => panic!("unexpected Whole under info filter"),
                        }
                    }
                    counted
                })
            })
            .collect();
        let mut all_counted: Vec<u64> = handles
            .into_iter()
            .flat_map(|h| h.join().expect("worker joined"))
            .collect();
        all_counted.sort_unstable();
        assert_eq!(all_counted, vec![1, 2, 4, 8, 16, 32, 64, 128, 256]);
    }

    /// Reloading the filter via [`ThirdPartyLines::follow`] keeps sampler counts, and distinct
    /// [`ThirdPartyLines`] instances on the same thread do not share cached samplers.
    #[test]
    fn thread_local_sampler_cache_persists_across_follow_and_isolates_instances() {
        let first = ThirdPartyLines::new("info");
        let second = ThirdPartyLines::new("info");
        let metadata = leaked_metadata("dep::reload", Level::WARN);

        assert_eq!(first.judge(metadata), Verdict::Counted(1));
        assert_eq!(first.judge(metadata), Verdict::Counted(2));
        // Second instance starts at 1 despite sharing the same thread and callsite.
        assert_eq!(second.judge(metadata), Verdict::Counted(1));

        // Reload to debug: events are written whole, but the sampler still advances.
        first.follow("info,dep::reload=debug");
        assert_eq!(first.judge(metadata), Verdict::Whole);
        // Reload back to info: the 4th occurrence is emitted with occurrences=4.
        first.follow("info");
        assert_eq!(first.judge(metadata), Verdict::Counted(4));
        // Second instance remains unaffected at occurrence 2.
        assert_eq!(second.judge(metadata), Verdict::Counted(2));
    }

    /// Metadata for `target` at `level` with a call site of its own, which a sampler is keyed by.
    fn leaked_metadata(target: &'static str, level: Level) -> &'static Metadata<'static> {
        test_metadata(target, level)
    }
}
