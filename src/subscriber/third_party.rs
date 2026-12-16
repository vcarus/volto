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

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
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
pub(super) struct ThirdPartyLines {
    /// One sampler per call site, made at the call site's first line that reaches the formatter.
    /// The call sites are the static ones compiled into the binary, so the map is bounded by them.
    samplers: RwLock<HashMap<Identifier, Sampler>>,
    /// The static directives of the filter in force, as [`directives`] reads them.
    directives: RwLock<Vec<StaticDirective>>,
}

/// What [`ThirdPartyLines::judge`] decides for one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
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
    pub(super) fn new(filter: &str) -> Self {
        Self {
            samplers: RwLock::new(HashMap::new()),
            directives: RwLock::new(directives(filter)),
        }
    }

    /// Takes the filter whose normalised text is `filter` as the one in force.
    ///
    /// Called after a reload has replaced the filter. The samplers are kept.
    pub(super) fn follow(&self, filter: &str) {
        *self
            .directives
            .write()
            .unwrap_or_else(PoisonError::into_inner) = directives(filter);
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
        let recorded = self
            .samplers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&callsite)
            .map(Sampler::record);
        let recorded = recorded.unwrap_or_else(|| {
            self.samplers
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(callsite)
                .or_default()
                .record()
        });

        let shown_at_debug = shows_debug(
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
}

/// One directive of a filter without span or field filters: a target, or none for every target,
/// and the level it allows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StaticDirective {
    target: Option<String>,
    level: LevelFilter,
}

/// The static directives of the filter whose normalised text is `filter`, in the order written.
///
/// Read as `EnvFilter` reads them (tracing-subscriber 0.3.23, `filter/env/directive.rs`): a bare
/// level applies to every target, `target=level` to targets that start with `target`, a bare word
/// that is not a level is a target at TRACE, and an empty level is TRACE. A directive with a span
/// or field filter (`[...]` or `{...}`) is left out, so it never exempts a target from sampling.
/// The text has passed `Config::validate` or the `RUST_LOG` rule, so a level that does not parse
/// is not expected; such a directive is left out too.
fn directives(filter: &str) -> Vec<StaticDirective> {
    filter
        .split(',')
        .filter(|directive| !directive.is_empty() && !directive.contains(['[', '{']))
        .filter_map(|directive| match directive.split_once('=') {
            Some((target, "")) => Some(StaticDirective {
                target: Some(target.to_owned()),
                level: LevelFilter::TRACE,
            }),
            Some((target, level)) => level.parse().ok().map(|level| StaticDirective {
                target: Some(target.to_owned()),
                level,
            }),
            None => Some(match directive.parse() {
                Ok(level) => StaticDirective {
                    target: None,
                    level,
                },
                Err(_) => StaticDirective {
                    target: Some(directive.to_owned()),
                    level: LevelFilter::TRACE,
                },
            }),
        })
        .collect()
}

/// Whether `directives` let a DEBUG line at `target` through.
///
/// The most specific directive that matches decides, as in `EnvFilter`: one with a longer target
/// over a shorter one over none, and the later of two with the same target. No match is no line.
fn shows_debug(directives: &[StaticDirective], target: &str) -> bool {
    let mut deciding: Option<&StaticDirective> = None;
    for directive in directives {
        let matches = directive
            .target
            .as_deref()
            .is_none_or(|prefix| target.starts_with(prefix));
        let specificity = |d: &StaticDirective| d.target.as_deref().map(str::len);
        if matches && deciding.is_none_or(|current| specificity(directive) >= specificity(current))
        {
            deciding = Some(directive);
        }
    }
    deciding.is_some_and(|directive| directive.level >= LevelFilter::DEBUG)
}

thread_local! {
    /// The count [`CountedFields`] writes after the fields of the event being formatted on this
    /// thread. Set by [`Sampled`] only for the length of one call to the formatter it wraps.
    static OCCURRENCES: Cell<Option<u64>> = const { Cell::new(None) };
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
                let previous = OCCURRENCES.replace(Some(count));
                let written = self.inner.format_event(ctx, writer, event);
                OCCURRENCES.set(previous);
                written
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

    /// The reading of a filter agrees with `EnvFilter` on whether a DEBUG line of a target is
    /// shown, for the targets a test can name: one of ours, one of another crate, and a module of
    /// it.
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
            "info,dependency[span]=debug",
            "info,dependency{field}=debug",
            "volto=info,4",
        ] {
            let read = directives(filter);
            let env_filter = tracing_subscriber::EnvFilter::try_new(filter)
                .unwrap_or_else(|error| panic!("{filter:?} must parse: {error}"));
            let subscriber = tracing_subscriber::registry().with(env_filter);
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

    /// Metadata for `target` at `level` with a call site of its own, which a sampler is keyed by.
    fn leaked_metadata(target: &'static str, level: Level) -> &'static Metadata<'static> {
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
}
