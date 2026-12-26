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
        let targets =
            parse_targets(filter).unwrap_or_else(|error| panic!("{filter:?} must parse: {error}"));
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
