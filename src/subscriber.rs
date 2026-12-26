//! The tracing subscriber: the filter `RUST_LOG` or `log.level` chooses, its replacement on a
//! reload, the syslog priority prefix for the journal, the sampling of other crates' lines
//! (`third_party`), and the budget for the lines a connection writes before it has authenticated
//! (`budget`).
//!
//! Both binaries install it, so `volto` and `bauta` write the same format.

use std::ffi::OsStr;
use std::fmt;
use std::io::IsTerminal as _;
use std::sync::Arc;

use crate::config::{FilterRefusal, level_filter, parse_targets};
use crate::systemd::{JOURNAL_STREAM, logs_to_journal, syslog_prefix};
use anyhow::{Context, Result, bail};
use tracing::{Event, Subscriber, warn};
#[cfg(unix)]
use tracing::{error, info};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::format::{Format, Writer};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::{Layered, SubscriberExt as _};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt as _;

#[cfg(test)]
pub(crate) use budget::Budget;
#[cfg(not(test))]
use budget::Budget;
use budget::WithinBudget;
pub(crate) use budget::exempt_if_authenticated;
#[cfg(kani)]
pub(crate) use budget::sum_withheld;
pub use budget::{BEFORE_AUTHENTICATION, WithheldLines};
#[cfg(not(test))]
use third_party::ThirdPartyLines;
use third_party::{CountedFields, Sampled};
#[cfg(test)]
pub(crate) use third_party::{ThirdPartyLines, Verdict as ThirdPartyVerdict, test_metadata};

mod budget;
mod third_party;

/// Installs the tracing subscriber.
///
/// `RUST_LOG` wins over `log.level`, here and for the life of the process, so a unit can fix the
/// filter without touching the config file. A `RUST_LOG` value that does not parse, or that parses
/// and is `FilterRefusal::NotALevel`, is not silently treated as absent: the subscriber is
/// installed on `log.level` and the reason is reported immediately after, so the operator can see
/// that the variable did not do what they meant. A value that would turn this server's own lines
/// off (`FilterRefusal::Silences`) is an error, returned before any subscriber exists, so startup
/// fails the way a refused configuration does.
///
/// Under systemd each line additionally carries a syslog priority prefix; see `JournalPriority`.
/// Off the journal, colour is used only on a terminal; see `use_colour`. Either way a line of
/// another crate at INFO or above is sampled; see `third_party`. A line a connection writes before
/// it has authenticated draws on a budget for the process; see `budget`. The server writes the
/// summary of what the budget withheld from a task of its own ([`LogFilter::withheld`]).
///
/// The filter is installed so that it can be replaced, and the means to replace it is returned for
/// the server's `SIGHUP` handler, which applies a reloaded `log.level` with it. A `RUST_LOG` that
/// chose the filter here keeps it for the life of the process.
pub fn init_tracing(level: &str) -> Result<LogFilter> {
    let chosen = chosen_filter(std::env::var_os("RUST_LOG").as_deref(), level)?;
    let ignored = chosen.ignored.clone();

    // Each branch installs its own subscriber, because the event format is part of its type.
    let log_filter = if logs_to_journal(std::env::var_os(JOURNAL_STREAM).as_deref()) {
        // The journal stores whatever bytes arrive, and the default ANSI detection only consults
        // NO_COLOR. Without `false`, colour escapes end up inside journald and the forwarded syslog
        // files.
        let (subscriber, log_filter) = assembled(
            chosen,
            level,
            JournalPriority(Format::default()),
            false,
            std::io::stdout,
        );
        subscriber.init();
        log_filter
    } else {
        // The builder writes to stdout, so that is the stream asked.
        let ansi = use_colour(
            std::io::stdout().is_terminal(),
            std::env::var_os("NO_COLOR").as_deref(),
        );
        let (subscriber, log_filter) =
            assembled(chosen, level, Format::default(), ansi, std::io::stdout);
        subscriber.init();
        log_filter
    };

    // After `init`, or the line goes nowhere. `log.level` has already been validated by
    // `Config::validate`, so `level` is the level in force.
    if let Some(error) = ignored {
        warn!(
            log_id = "c3n8kq2w",
            %error,
            level = %level,
            "RUST_LOG is set but is not a valid filter, so it was ignored; \
             log.level is in force instead. Fix or unset RUST_LOG and restart."
        );
    }

    Ok(log_filter)
}

/// The subscriber [`init_tracing`] installs when `log.level` chooses the filter and the journal
/// does not read the output, writing to `writer` without colour and not installed.
///
/// For a test that has to see what the server writes under a given `log.level`, every crate's
/// lines included, through the code the server installs. A `RUST_LOG` in the test's environment is
/// not read.
#[doc(hidden)]
pub fn level_subscriber<W>(
    level: &str,
    writer: W,
) -> Result<(impl Subscriber + Send + Sync + use<W>, LogFilter)>
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    let chosen = chosen_filter(None, level)?;
    Ok(assembled(chosen, level, Format::default(), false, writer))
}

/// The subscriber type underneath the fmt layer in [`assembled`].
type FilteredRegistry = Layered<
    tracing_subscriber::reload::Layer<Targets, tracing_subscriber::Registry>,
    tracing_subscriber::Registry,
>;

/// The subscriber over `chosen`, with `format` writing each line to `writer`, and the
/// [`LogFilter`] that replaces its filter.
///
/// A line that cannot be written is dropped and nothing is said about it. tracing-subscriber's
/// default reports the failed write with `eprintln!`, which panics when stderr cannot be written
/// either, and the panic ends the task that logged. Under systemd both streams are the one journal
/// connection, so they fail together. The main future would end the process at its next line, and
/// the signal watcher would end before it fires the shutdown trigger, which leaves a server that
/// ignores `SIGTERM`.
fn assembled<E, W>(
    chosen: ChosenFilter,
    level: &str,
    format: E,
    ansi: bool,
    writer: W,
) -> (impl Subscriber + Send + Sync + use<E, W>, LogFilter)
where
    E: FormatEvent<FilteredRegistry, CountedFields> + Send + Sync + 'static,
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    let in_force = chosen
        .rust_log
        .clone()
        .unwrap_or_else(|| crate::config::normalise_filter(level));
    let third_party = Arc::new(ThirdPartyLines::new(&in_force));
    let budget = Arc::new(Budget::default());

    let (filter_layer, handle) = tracing_subscriber::reload::Layer::new(chosen.filter);
    let fmt_layer = tracing_subscriber::fmt::layer()
        .fmt_fields(CountedFields::default())
        .log_internal_errors(false)
        .with_ansi(ansi)
        .with_writer(writer)
        .event_format(WithinBudget::new(
            Sampled::new(format, third_party.clone()),
            budget.clone(),
        ));
    let subscriber = tracing_subscriber::registry()
        .with(filter_layer)
        .with(fmt_layer);
    let replace: ReplaceFilter = Box::new(move |filter| handle.reload(filter));

    (
        subscriber,
        LogFilter::new(replace, chosen.rust_log, level, third_party, budget),
    )
}

/// Replaces the filter of the subscriber [`init_tracing`] installed.
///
/// tracing-subscriber's `reload::Handle::reload` behind a closure, because the handle's type
/// depends on the layered subscriber. The replacement rebuilds the interest cache of every call
/// site, so a line the new filter enables is written from the next event on.
type ReplaceFilter =
    Box<dyn Fn(Targets) -> Result<(), tracing_subscriber::reload::Error> + Send + Sync>;

/// What a reload needs to apply `log.level` to the installed subscriber.
///
/// Made by [`init_tracing`] and owned by the server's `SIGHUP` handler, which is the only code that
/// replaces the filter. The filter decides which lines are written, and whether a configuration
/// warning is also copied to stderr; nothing that serves a connection reads it (D131).
#[cfg(unix)]
pub struct LogFilter {
    /// Replaces the installed filter.
    replace: ReplaceFilter,
    /// The `RUST_LOG` text that chose the filter at startup, or `None` when `log.level` chose it.
    /// Fixed for the life of the process, as the environment is.
    rust_log: Option<String>,
    /// `log.level` as the file last gave it, normalised. When `rust_log` is `None` this is the text
    /// of the filter in force. When it is set, this is the value a change is judged against, so
    /// that a changed level is reported once and not at every reload.
    level: String,
    /// The sampling of other crates' lines, told of each filter that replaces the one in force.
    /// Its counts are kept across the replacement.
    third_party: Arc<ThirdPartyLines>,
    /// The budget for the lines before authentication, which a replacement of the filter keeps.
    budget: Arc<Budget>,
}

#[cfg(unix)]
impl LogFilter {
    fn new(
        replace: ReplaceFilter,
        rust_log: Option<String>,
        level: &str,
        third_party: Arc<ThirdPartyLines>,
        budget: Arc<Budget>,
    ) -> Self {
        Self {
            replace,
            rust_log,
            level: crate::config::normalise_filter(level),
            third_party,
            budget,
        }
    }

    /// Applies the `log.level` of a reload that succeeded.
    ///
    /// The normalised text is compared, because it is the text the filter is built from. When it
    /// has not changed nothing happens and nothing is written. When `log.level` chose the filter at
    /// startup, the filter is rebuilt from the new value as [`chosen_filter`] builds it, replaced,
    /// and the change is reported after the replacement, so the line is judged by the new filter.
    /// When `RUST_LOG` chose it, the filter stays, as it did at startup, and the change is reported
    /// once as a warning.
    ///
    /// The value has passed `Config::validate`, so the filter is not expected to fail to build. If
    /// it fails, or the replacement does, the filter in force stays and the level kept here does
    /// too, so the next reload tries again.
    pub fn apply(&mut self, level: &str) {
        let level = crate::config::normalise_filter(level);
        if level == self.level {
            return;
        }

        if let Some(rust_log) = &self.rust_log {
            warn!(
                log_id = "7xbev1yj",
                previous = %self.level,
                configured = %level,
                rust_log = %rust_log,
                "log.level changed, but RUST_LOG is set and overrides it; the filter in \
                 force is unchanged. Unset RUST_LOG in the service environment and restart \
                 for log.level to apply."
            );
            self.level = level;
            return;
        }

        let replaced = level_filter(&level)
            .and_then(|filter| (self.replace)(filter).context("the filter could not be replaced"));
        match replaced {
            Ok(()) => {
                self.third_party.follow(&level);
                let previous = std::mem::replace(&mut self.level, level);
                info!(
                    log_id = "retzfd0c",
                    previous = %previous,
                    level = %self.level,
                    "log.level changed, and the new filter is in force"
                );
            }
            Err(error) => error!(
                log_id = "u0squu9v",
                error = format!("{error:#}"),
                level = %level,
                "log.level could not be applied; the filter in force is unchanged"
            ),
        }
    }
}

/// Without `SIGHUP` there is no reload to apply a level, so only the budget is kept.
#[cfg(not(unix))]
pub struct LogFilter {
    budget: Arc<Budget>,
}

#[cfg(not(unix))]
impl LogFilter {
    fn new(
        _replace: ReplaceFilter,
        _rust_log: Option<String>,
        _level: &str,
        _third_party: Arc<ThirdPartyLines>,
        budget: Arc<Budget>,
    ) -> Self {
        Self { budget }
    }
}

impl LogFilter {
    /// The lines the budget of this subscriber withheld, for the task that writes their summary.
    pub fn withheld(&self) -> WithheldLines {
        WithheldLines::new(self.budget.clone())
    }
}

/// The filter [`chosen_filter`] picked, and what picked it.
pub struct ChosenFilter {
    /// The filter to install.
    filter: Targets,
    /// The normalised `RUST_LOG` text when `RUST_LOG` supplied the filter, and `None` when
    /// `log.level` did.
    rust_log: Option<String>,
    /// The reason to report when a set `RUST_LOG` was ignored for `log.level`.
    pub ignored: Option<String>,
}

/// The filter [`init_tracing`] installs, from `RUST_LOG`'s value and `log.level`, with what chose
/// it and the reason to report when a set `RUST_LOG` was ignored.
///
/// Either text is installed as `crate::config::normalise_filter` returns it, which is the text the
/// shared rule judged. Split from [`init_tracing`] so a test can ask the filter what it enables
/// without installing it.
pub fn chosen_filter(rust_log: Option<&OsStr>, level: &str) -> Result<ChosenFilter> {
    match filter_source(rust_log) {
        FilterSource::Config => Ok(ChosenFilter {
            filter: level_filter(level)?,
            rust_log: None,
            ignored: None,
        }),
        FilterSource::RustLog(text) => Ok(ChosenFilter {
            filter: parse_targets(&text)
                .context("RUST_LOG is set and parses, but could not be read back")?,
            rust_log: Some(text),
            ignored: None,
        }),
        FilterSource::InvalidRustLog(error) => Ok(ChosenFilter {
            filter: level_filter(level)?,
            rust_log: None,
            ignored: Some(error),
        }),
        FilterSource::Refused(reason) => bail!("{reason}"),
    }
}

/// What decides the filter [`init_tracing`] installs.
///
/// An unset `RUST_LOG` and a set-but-unparseable one are not the same thing: the first says nothing
/// and `log.level` is the only instruction, while the second is an operator's mistake worth a line
/// in the journal. That is why the variable's presence is read first. [`FilterSource::Refused`] is
/// the outcome that stops the start.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FilterSource {
    /// `RUST_LOG` is absent: `log.level` applies.
    Config,
    /// `RUST_LOG` is set and parses: it applies, overriding `log.level`. The text is the normalised
    /// value, the one the rule judged.
    RustLog(String),
    /// `RUST_LOG` is set and does not parse, or is [`FilterRefusal::NotALevel`]: `log.level`
    /// applies, and this is the reason to report once the subscriber exists.
    InvalidRustLog(String),
    /// `RUST_LOG` parses and turns this server's own lines off ([`FilterRefusal::Silences`]):
    /// startup fails with this reason.
    Refused(String),
}

/// Reads `RUST_LOG`'s value, as returned by `std::env::var_os`, into the decision [`init_tracing`]
/// acts on.
///
/// Split out so every outcome is testable without mutating the process environment, which this
/// binary's tests share across threads. The value is taken as an argument rather than read here for
/// the same reason.
///
/// The rule is `crate::config::filter_refusal`, the one `log.level` is held to, so a bare word must
/// be one of the five level names and nothing may turn the `volto` target off. The value is
/// normalised first, as `log.level` is, and the normalised text is what is parsed, judged and
/// installed. One thing differs, because the value comes from the environment: only a value that
/// silences this server stops the start. Any other refusal falls back to `log.level`, which has
/// already passed the same rule.
fn filter_source(rust_log: Option<&OsStr>) -> FilterSource {
    let Some(raw) = rust_log else {
        return FilterSource::Config;
    };
    let Some(text) = raw.to_str() else {
        return FilterSource::InvalidRustLog("RUST_LOG is not valid UTF-8".to_owned());
    };
    let text = crate::config::normalise_filter(text);
    let parsed = parse_targets(&text);
    match (crate::config::filter_refusal("RUST_LOG", &text), parsed) {
        (Some(FilterRefusal::NotALevel(reason)), _) => FilterSource::InvalidRustLog(reason),
        (_, Err(error)) => FilterSource::InvalidRustLog(error.to_string()),
        (Some(FilterRefusal::Silences(reason)), Ok(_)) => FilterSource::Refused(reason),
        (None, Ok(_)) => FilterSource::RustLog(text),
    }
}

/// Whether the format off the journal is written with colour: only when stdout is a terminal and
/// `NO_COLOR` is unset or empty.
///
/// tracing-subscriber's default consults `NO_COLOR` alone, so without the first condition colour
/// escapes reach a file, such as the one Surge sends an `external` process's output to.
fn use_colour(stdout_is_terminal: bool, no_color: Option<&OsStr>) -> bool {
    stdout_is_terminal && no_color.is_none_or(OsStr::is_empty)
}

/// Wraps an event formatter so each line starts with its syslog priority.
///
/// volto writes plain text to stdout, and journald files plain text as PRIORITY=6 (info) whatever
/// the line says, so without a prefix `journalctl -u volto -p warning` returns nothing. A leading
/// `<N>` fixes that: journald parses it, strips it, and files the record with that priority.
/// `SyslogLevelPrefix=` defaults to true, so the shipped unit needs no change for this to take
/// effect.
///
/// Only the prefix is ours; everything after it is the wrapped formatter's output, so the log
/// format does not fork into two. The default formatter emits exactly one line per event, which is
/// what makes writing the prefix once per event the same thing as writing it at the start of the
/// line, the only place systemd looks for it.
struct JournalPriority<F>(F);

impl<S, N, F> FormatEvent<S, N> for JournalPriority<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        writer.write_str(syslog_prefix(event.metadata().level()))?;
        self.0.format_event(ctx, writer, event)
    }
}

#[cfg(test)]
mod tests;
