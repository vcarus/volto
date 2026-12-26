//! The rule a tracing filter is held to, from `log.level` or `RUST_LOG`.

use anyhow::{Context, Result, bail};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::filter::Targets;

/// Levels accepted as a bare `log.level` or `RUST_LOG`.
const LOG_LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];

/// The target of this server's own log lines. Every module's target is this followed by `::`.
const OWN_TARGET: &str = "volto";

/// Why [`filter_refusal`] refuses a log filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FilterRefusal {
    /// The filter turns this server's own lines off, and with them every configuration warning, the
    /// open-proxy warning among them. Refused at startup from either source, so the log cannot be
    /// switched off without an error.
    Silences(String),
    /// Empty, or a single word that is not one of the five level names: a typo such as `warning` is
    /// read by the directive parser as a target name, and the digits `1` to `5` are left to the
    /// directive form (`volto=3`). `log.level` refuses it; a `RUST_LOG` of this kind is ignored
    /// with a warning and `log.level` applies.
    NotALevel(String),
}

impl FilterRefusal {
    /// The refusal, naming the source, the value and the accepted values.
    pub(crate) fn message(&self) -> &str {
        match self {
            Self::Silences(message) | Self::NotALevel(message) => message,
        }
    }
}

/// A log filter as both [`filter_refusal`] and the installed [`Targets`] filter see it: the whole
/// value and each comma-separated directive trimmed, and empty directives dropped.
///
/// Both callers normalise once, judge the result, and install the same result so whitespace around
/// a level or directive cannot turn a level name into a target name that matches no event.
pub(crate) fn normalise_filter(filter: &str) -> String {
    filter
        .split(',')
        .map(str::trim)
        .filter(|directive| !directive.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

/// Parses a single level token: case-insensitive `LevelFilter` names or single digits `0` to `5`.
fn parse_level(text: &str) -> Option<LevelFilter> {
    text.parse::<LevelFilter>().ok()
}

/// One static directive of a target/level filter: a target prefix, or `None` for the default level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StaticDirective {
    pub(crate) target: Option<String>,
    pub(crate) level: LevelFilter,
}

/// Parses a normalised filter string into static target/level directives.
///
/// Rejects span and field filter syntax (`[...]`, `{...}`), multiple `=` signs, empty targets
/// (`"=info"`), and unknown level names. An empty level (`"volto="`) means `TRACE`, and a bare
/// non-level word in a directive list means that target at `TRACE`.
pub(crate) fn parse_directives(normalised: &str) -> Result<Vec<StaticDirective>> {
    let mut out = Vec::new();
    for directive in normalised.split(',').filter(|piece| !piece.is_empty()) {
        if directive.contains(['[', ']', '{', '}']) {
            bail!(
                "span and field filters ({directive:?}) are not supported; log.level and RUST_LOG \
                 filter by target and level"
            );
        }
        match directive.split_once('=') {
            Some((_, rest)) if rest.contains('=') => {
                bail!("invalid filter directive {directive:?}: expected target=level");
            }
            Some(("", _)) => {
                bail!("invalid filter directive {directive:?}: missing target before '='");
            }
            Some((target, "")) => out.push(StaticDirective {
                target: Some(target.to_owned()),
                level: LevelFilter::TRACE,
            }),
            Some((target, level)) => {
                let level = parse_level(level)
                    .with_context(|| format!("invalid level in filter directive {directive:?}"))?;
                out.push(StaticDirective {
                    target: Some(target.to_owned()),
                    level,
                });
            }
            None => match parse_level(directive) {
                Some(level) => out.push(StaticDirective {
                    target: None,
                    level,
                }),
                None => out.push(StaticDirective {
                    target: Some(directive.to_owned()),
                    level: LevelFilter::TRACE,
                }),
            },
        }
    }
    Ok(out)
}

/// Builds a [`Targets`] filter from parsed [`StaticDirective`] entries.
fn build_targets(directives: &[StaticDirective]) -> Targets {
    let mut targets = Targets::new();
    for directive in directives {
        targets = match &directive.target {
            Some(target) => targets.with_target(target, directive.level),
            None => targets.with_default(directive.level),
        };
    }
    targets
}

/// Parses `filter` (after [`normalise_filter`]) into a static [`Targets`] filter.
#[doc(hidden)]
pub fn parse_targets(filter: &str) -> Result<Targets> {
    let normalised = normalise_filter(filter);
    let directives = parse_directives(&normalised)?;
    Ok(build_targets(&directives))
}

/// The filter `log.level` gives: its text as [`normalise_filter`] returns it, which is the text
/// [`filter_refusal`] judges.
///
/// Validation, startup and a reload build it here, so the filter installed is the one whose syntax
/// was judged, and a refusal reads the same from each.
pub(crate) fn level_filter(level: &str) -> Result<Targets> {
    let level = normalise_filter(level);
    parse_targets(&level).with_context(|| format!("log.level = {level:?} is not a valid filter"))
}

/// The rule `log.level` and `RUST_LOG` share, or `None` for a filter it accepts. `source` names the
/// key or the variable in the message.
///
/// `filter` is judged as given, so a caller passes what [`normalise_filter`] returned and installs
/// that same text.
///
/// A single word must be one of the five level names, in any letter case. `off` and `0` are
/// [`FilterRefusal::Silences`]; any other word is [`FilterRefusal::NotALevel`]. A directive list is
/// refused when it turns this server's own lines off (`silences_own_lines`). The list's syntax is
/// judged by [`parse_targets`].
pub(crate) fn filter_refusal(source: &str, filter: &str) -> Option<FilterRefusal> {
    let bare = !filter.contains([',', '=', '[', ']', '{', '}']);
    if bare && filter.is_empty() {
        return Some(FilterRefusal::NotALevel(format!(
            "{source} is empty, which enables no log line; use one of {LOG_LEVELS:?}"
        )));
    }
    if bare
        && LOG_LEVELS
            .iter()
            .any(|name| filter.eq_ignore_ascii_case(name))
    {
        return None;
    }
    if silences_own_lines(filter) && (!bare || is_off(filter)) {
        return Some(FilterRefusal::Silences(format!(
            "{source} = {filter:?} turns off this server's own log lines, and with them \
             every configuration warning, the open-proxy warning among them; use one of \
             {LOG_LEVELS:?}, or a directive list that leaves the {OWN_TARGET} target on, \
             such as \"info,quinn=off\""
        )));
    }
    if bare {
        return Some(FilterRefusal::NotALevel(format!(
            "{source} = {filter:?} is not one of {LOG_LEVELS:?}; for anything more \
             specific use a filter directive such as \"volto=debug,quinn=info\""
        )));
    }
    None
}

/// The static directives of `filter`, in the order written.
///
/// Returns an empty list if `filter` is malformed; callers that validate untrusted filter text call
/// [`parse_targets`] first.
pub(crate) fn static_directives(filter: &str) -> Vec<StaticDirective> {
    parse_directives(filter).unwrap_or_default()
}

/// The effective level `directives` grant to `target`, or `None` if no directive matches it.
///
/// The most specific directive that matches decides: one with a longer target over a shorter one
/// over none, and the later of two with the same target.
pub(crate) fn target_level(directives: &[StaticDirective], target: &str) -> Option<LevelFilter> {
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
    deciding.map(|directive| directive.level)
}

/// Whether a filter disables an ERROR event at [`OWN_TARGET`] or at one of its modules.
///
/// A directive matches an event whose target starts with the directive's target, the most specific
/// match decides (a longer target over a shorter one over none, and the later of two equal ones),
/// and an event that no directive matches is disabled. So a list that names only other targets,
/// such as a lone `quinn=off`, silences this server as surely as `volto=off`.
fn silences_own_lines(filter: &str) -> bool {
    let directives = static_directives(filter);
    if target_level(&directives, OWN_TARGET).is_none_or(|level| level == LevelFilter::OFF) {
        return true;
    }
    directives
        .iter()
        .filter_map(|directive| directive.target.as_deref())
        .filter(|target| target.starts_with("volto:"))
        .any(|target| {
            target_level(&directives, target).is_none_or(|level| level == LevelFilter::OFF)
        })
}

/// Whether a level, as written in a filter, is `off`: the word in any letter case, or a number
/// `LevelFilter` reads as 0. An empty level is `trace`.
fn is_off(level: &str) -> bool {
    !level.is_empty() && parse_level(level).is_some_and(|parsed| parsed == LevelFilter::OFF)
}

#[cfg(test)]
mod tests;
