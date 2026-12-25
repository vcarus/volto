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
    match text {
        "0" => Some(LevelFilter::OFF),
        "1" => Some(LevelFilter::ERROR),
        "2" => Some(LevelFilter::WARN),
        "3" => Some(LevelFilter::INFO),
        "4" => Some(LevelFilter::DEBUG),
        "5" => Some(LevelFilter::TRACE),
        other => other.parse::<LevelFilter>().ok(),
    }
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
mod tests {
    use super::*;

    use crate::config::validate_log_level;

    #[test]
    fn plain_log_levels_are_accepted() {
        for level in ["trace", "debug", "info", "warn", "error", "INFO"] {
            validate_log_level(level).unwrap_or_else(|e| panic!("{level} should be valid: {e}"));
        }
    }

    #[test]
    fn filter_directives_are_accepted() {
        validate_log_level("volto=debug,quinn=info").expect("directive list is valid");
    }

    #[test]
    fn a_level_typo_is_rejected_rather_than_silently_disabling_logs() {
        for level in ["warning", "verbose", "definitely not a level"] {
            let err = validate_log_level(level).expect_err("{level} must be rejected");
            assert!(err.to_string().contains("log.level"), "{err}");
        }
    }

    #[test]
    fn a_malformed_filter_directive_is_rejected() {
        for bad in [
            "volto=notalevel",
            "=info",
            "volto=info=debug",
            "[handshake]=info",
            "info,[handshake]=off",
            "info,volto::quic{field}=off",
            "volto{field}",
        ] {
            let err = validate_log_level(bad)
                .err()
                .unwrap_or_else(|| panic!("{bad:?} must be rejected"));
            assert!(err.to_string().contains("log.level"), "{bad:?}: {err}");
        }
    }

    /// The server's own log cannot be switched off: not as a bare level, not for the `volto` target
    /// or a module of it, and not by a list that matches none of this server's lines. Another crate
    /// may be turned off beside a level that keeps this server on.
    #[test]
    fn a_filter_that_silences_this_server_is_refused() {
        for level in [
            "off",
            "OFF",
            "Off",
            "0",
            "00",
            "volto=off",
            "volto=OFF",
            "volto=0",
            "vol=off",
            "volto::quic=off",
            "info,volto=off",
            "volto=info,volto::tunnel=off",
            "volto=off,volto::quic=info",
            "off,quinn=info",
            "quinn=off",
            "quinn=debug,rustls=info",
        ] {
            let err = validate_log_level(level)
                .err()
                .unwrap_or_else(|| panic!("{level:?} must be refused"));
            std::assert_matches!(
                filter_refusal("log.level", level),
                Some(FilterRefusal::Silences(_)),
                "{level}"
            );
            let message = err.to_string();
            assert!(message.contains("log.level"), "{message}");
            assert!(message.contains(&format!("{level:?}")), "{message}");
            assert!(
                message.contains(&format!("{LOG_LEVELS:?}")),
                "the accepted values must be named: {message}"
            );
        }

        for level in [
            "info,quinn=off",
            "off,volto=info",
            "volto=info,quinn=off",
            "volto=",
            "volto,quinn=off",
            "volto=3",
            "warn,volto::tunnel=error",
            "volto_other=off,info",
        ] {
            assert_eq!(filter_refusal("log.level", level), None, "{level}");
        }
    }

    /// Spaces around the value or around a directive are removed before the rule judges it, and the
    /// same text is what the server installs, so the verdict is the verdict on the filter that
    /// applies.
    #[test]
    fn a_filter_is_judged_without_the_spaces_the_filter_would_keep() {
        for (written, normalised) in [
            (" info", "info"),
            ("INFO ", "INFO"),
            ("quinn=info, info", "quinn=info,info"),
            (" volto=debug , quinn=info ,", "volto=debug,quinn=info"),
            (",,info,,", "info"),
            ("  ", ""),
        ] {
            assert_eq!(normalise_filter(written), normalised, "{written:?}");
        }

        for level in [" info", "quinn=info, info", " volto=debug , quinn=info"] {
            validate_log_level(level).unwrap_or_else(|e| panic!("{level:?} should be valid: {e}"));
        }
        for level in [" off", "quinn=info, ", " quinn=debug ,rustls=info"] {
            let err = validate_log_level(level)
                .err()
                .unwrap_or_else(|| panic!("{level:?} must be refused"));
            assert!(err.to_string().contains("turns off"), "{err}");
        }
    }

    /// The rule `log.level` and `RUST_LOG` share reads a filter's text, and [`Targets`] is what
    /// applies it, so the two have to agree on whether an ERROR line of this server still gets
    /// through, at the crate's own target and at its modules'.
    #[test]
    fn the_shared_log_rule_agrees_with_the_filter_that_applies_it() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let filters = [
            "off",
            "OFF",
            "0",
            "info",
            "WARN",
            "error",
            "trace",
            "volto=off",
            "volto=0",
            "vol=off",
            "volto::quic=off",
            "volto::quic::reload=off",
            "info,volto=off",
            "volto=info,volto::tunnel=off",
            "volto=off,volto::quic=info",
            "off,quinn=info",
            "off,volto=info",
            "quinn=off",
            "quinn=debug,rustls=info",
            "info,quinn=off",
            "volto=info,quinn=off",
            "volto=debug,quinn=info",
            "volto=",
            "volto,quinn=off",
            "volto=3",
            "volto=info,volto=off",
            "volto=off,volto=info",
            "info,volto::quic=off,volto::quic=info",
            "warn,volto::tunnel=error",
            "volto_other=off,info",
            "volto_other=info",
            " info",
            "info ",
            " INFO ",
            " off",
            "quinn=info, info",
            "quinn=info ,info",
            " volto=off",
            "info, volto=off",
            "quinn=debug, ",
        ];

        for written in filters {
            let filter = normalise_filter(written);
            let filter = filter.as_str();
            let targets = parse_targets(filter)
                .unwrap_or_else(|error| panic!("{filter:?} must parse: {error}"));
            let subscriber = tracing_subscriber::registry().with(targets);
            let through = crate::logfmt::with_subscriber(subscriber, || {
                [
                    tracing::enabled!(target: "volto", tracing::Level::ERROR),
                    tracing::enabled!(target: "volto::quic", tracing::Level::ERROR),
                    tracing::enabled!(target: "volto::quic::reload", tracing::Level::ERROR),
                    tracing::enabled!(target: "volto::tunnel", tracing::Level::ERROR),
                ]
            });
            let silenced = through.contains(&false);

            match filter_refusal("RUST_LOG", filter) {
                Some(FilterRefusal::Silences(_)) => assert!(
                    silenced,
                    "{written:?} is refused as silencing, but the filter lets all four targets through"
                ),
                None => assert!(
                    !silenced,
                    "{written:?} is accepted, but the filter drops a line of this server: \
                     {through:?} for volto, volto::quic, volto::quic::reload, volto::tunnel"
                ),
                Some(FilterRefusal::NotALevel(_)) => {}
            }
        }
    }

    /// The digits `LevelFilter` reads are refused as a bare `log.level`, as they were before the
    /// rule was shared with `RUST_LOG`; `0` is refused as `off`, and the others as words that are
    /// not level names.
    #[test]
    fn a_bare_digit_is_not_a_level_name() {
        std::assert_matches!(
            filter_refusal("log.level", "0"),
            Some(FilterRefusal::Silences(_))
        );
        for digit in ["1", "2", "3", "4", "5", "6"] {
            std::assert_matches!(
                filter_refusal("log.level", digit),
                Some(FilterRefusal::NotALevel(_)),
                "{digit}"
            );
        }
    }

    fn structured_filter() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        let piece = (
            prop::sample::select(vec![
                "",
                "volto",
                "vol",
                "volto:",
                "volto::quic",
                "volto::tunnel",
                "volto_other",
                "quinn",
            ]),
            prop::sample::select(vec!["", "=", "=="]),
            prop::sample::select(vec![
                "", "off", "OFF", "0", "error", "1", "warn", "info", "3", "debug", "trace", "bad",
                "[span]", "{field}",
            ]),
        )
            .prop_map(|(t, sep, lvl)| format!(" {t}{sep}{lvl} "));
        prop::collection::vec(piece, 0..=5).prop_map(|parts| parts.join(","))
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_and_structured_filters_never_panic_and_agree_with_targets(
            written in proptest::prop_oneof!["\\PC{0,64}", structured_filter()]
        ) {
            let filter = normalise_filter(&written);
            let refusal = filter_refusal("RUST_LOG", &filter);
            if let Ok(targets) = parse_targets(&filter) {
                let mut check = vec!["volto", "volto::quic", "volto::quic::reload", "volto::tunnel"];
                let parsed = static_directives(&filter);
                for dir in &parsed {
                    if let Some(t) = dir.target.as_deref().filter(|t| t.starts_with("volto:")) {
                        check.push(t);
                    }
                }
                let silenced = check
                    .iter()
                    .any(|target| !targets.would_enable(target, &tracing::Level::ERROR));
                match refusal {
                    None => proptest::prop_assert!(!silenced, "{written:?} accepted yet silenced"),
                    Some(FilterRefusal::Silences(_)) => {
                        proptest::prop_assert!(silenced, "{written:?} refused as silencing yet enabled")
                    }
                    Some(FilterRefusal::NotALevel(_)) => {}
                }
            }
        }
    }
}
