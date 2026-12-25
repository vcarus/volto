use std::assert_matches;
use std::sync::{Arc, Mutex};

use tracing::{Level, error, info};
use tracing_subscriber::Registry;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::format::{DefaultFields, Format};

use super::*;

/// Collects everything a subscriber writes, so the formatted bytes can be asserted on directly.
#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("buffer lock")).into_owned()
    }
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

impl<'a> MakeWriter<'a> for SharedBuffer {
    type Writer = SharedBuffer;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// One event per level, captured with the given formatter, newest last.
fn capture<E>(format: E) -> String
where
    E: FormatEvent<Registry, DefaultFields> + Send + Sync + 'static,
{
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;

    let buffer = SharedBuffer::default();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(buffer.clone())
            .event_format(format)
            .with_filter(crate::config::parse_targets("trace").expect("trace filter")),
    );

    // A scoped subscriber rather than the global one: this binary's tests all share a process, and
    // a global default can only be installed once.
    crate::logfmt::with_subscriber(subscriber, || {
        error!("an error");
        warn!("a warning");
        info!("some information");
        tracing::debug!("a debug note");
        tracing::trace!("a trace note");
    });

    buffer.contents()
}

/// A `RUST_LOG` that is set but does not parse is not the same as one that is absent: the first has
/// an error worth reporting, the second does not.
#[test]
fn an_invalid_rust_log_is_told_apart_from_an_unset_one() {
    assert_eq!(filter_source(None), FilterSource::Config);
    assert_eq!(
        filter_source(Some(OsStr::new("volto=debug,quinn=info"))),
        FilterSource::RustLog("volto=debug,quinn=info".to_owned())
    );

    for bad in ["volto=notalevel", "[handshake]=info", "volto{field}=debug"] {
        match filter_source(Some(OsStr::new(bad))) {
            FilterSource::InvalidRustLog(error) => {
                assert!(
                    !error.trim().is_empty(),
                    "the parse error has to be kept for the warning: {bad:?}"
                );
            }
            other => panic!("a set but unparseable RUST_LOG={bad:?} must be invalid: {other:?}"),
        }
    }

    // An empty value is an empty directive set and enables nothing. A bare word that is not a
    // level is read as a target name, so `warning` means "the target named warning, at trace" and
    // enables nothing either. `volto` is a real target, and is refused because the filter cannot
    // tell it from such a typo. A bare digit is a level to the filter, and refused because
    // `log.level` refuses it.
    for value in ["", "  ", "warning", "volto", "3", "5"] {
        match filter_source(Some(OsStr::new(value))) {
            FilterSource::InvalidRustLog(error) => assert!(
                !error.trim().is_empty(),
                "the reason has to be kept for the warning: {value:?}"
            ),
            other => panic!("RUST_LOG={value:?} must be reported and ignored: {other:?}"),
        }
    }

    // A bare level name is still a level, in any case. A target directive is still accepted,
    // numeric levels included, which is the reason RUST_LOG is more than a level, and so is one
    // that turns another crate off while a default keeps this server on. Spaces around the value or
    // a directive are removed, and the text without them is the one that applies.
    for (value, applied) in [
        ("warn", "warn"),
        (" INFO ", "INFO"),
        ("volto=debug", "volto=debug"),
        ("volto=3", "volto=3"),
        ("volto=trace,quinn=warn", "volto=trace,quinn=warn"),
        ("info,quinn=off", "info,quinn=off"),
        ("off,volto=info", "off,volto=info"),
        ("quinn=info, info", "quinn=info,info"),
        (" volto=debug ,quinn=info,", "volto=debug,quinn=info"),
    ] {
        assert_eq!(
            filter_source(Some(OsStr::new(value))),
            FilterSource::RustLog(applied.to_owned()),
            "RUST_LOG={value:?} must still apply"
        );
    }

    // A value that turns this server's own lines off stops the start, in any letter case and in
    // tracing's numeric form, and so does a list that turns the `volto` target or one of its
    // modules off, or names only other targets and so matches none of this server's lines.
    for value in [
        "off",
        " OFF",
        "0",
        "volto=off",
        "volto=0",
        "volto::quic=off",
        "info,volto=off",
        "quinn=off",
    ] {
        match filter_source(Some(OsStr::new(value))) {
            FilterSource::Refused(reason) => {
                assert!(reason.contains("RUST_LOG"), "{reason}");
                assert!(reason.contains(value.trim()), "{reason}");
                assert!(reason.contains("\"info\""), "{reason}");
            }
            other => panic!("RUST_LOG={value:?} must stop the start: {other:?}"),
        }
    }

    // Non-UTF-8 is set but unreadable, not unset: the filter parser needs a string, so there is an
    // error to report and `log.level` to fall back to.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        assert_matches!(
            filter_source(Some(OsStr::from_bytes(b"volto=\xff"))),
            FilterSource::InvalidRustLog(_)
        );
    }
}

/// A value the rule accepts is a value whose installed filter lets this crate's INFO lines through,
/// with spaces around the value or a directive.
///
/// The filter is asked here, not the rule, for each source: `RUST_LOG`, and `log.level` when
/// `RUST_LOG` is unset or ignored.
#[test]
fn an_accepted_filter_with_spaces_enables_this_servers_lines() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let enables_own_info = |filter: tracing_subscriber::filter::Targets| {
        let subscriber = tracing_subscriber::registry().with(filter);
        crate::logfmt::with_subscriber(
            subscriber,
            || tracing::enabled!(target: "volto", tracing::Level::INFO),
        )
    };

    for rust_log in [" INFO ", " info", "info ", "quinn=info, info"] {
        let chosen = chosen_filter(Some(OsStr::new(rust_log)), "error").expect("RUST_LOG applies");
        assert_eq!(chosen.ignored, None, "RUST_LOG={rust_log:?}");
        assert_eq!(
            chosen.rust_log.as_deref(),
            Some(crate::config::normalise_filter(rust_log).as_str()),
            "RUST_LOG={rust_log:?} chose the filter"
        );
        assert!(
            enables_own_info(chosen.filter),
            "RUST_LOG={rust_log:?} is accepted but turns this server's INFO lines off"
        );
    }

    for level in [" info", "quinn=info, info"] {
        for rust_log in [None, Some(OsStr::new("warning"))] {
            let chosen = chosen_filter(rust_log, level).expect("log.level applies");
            assert_eq!(
                chosen.rust_log, None,
                "log.level = {level:?} chose the filter"
            );
            assert!(
                enables_own_info(chosen.filter),
                "log.level = {level:?} is accepted but turns this server's INFO lines off"
            );
        }
    }
}

/// A [`LogFilter`] over a reloadable filter that starts on `level`, with the subscriber it replaces
/// the filter of and the buffer that subscriber writes to. `rust_log` stands in for a `RUST_LOG`
/// that chose the filter.
///
/// The subscriber [`init_tracing`] installs off the journal, made by the same function, and not
/// the global one: this binary's tests share a process.
#[cfg(unix)]
fn reloadable(
    level: &str,
    rust_log: Option<&str>,
) -> (
    LogFilter,
    impl Subscriber + Send + Sync + use<>,
    SharedBuffer,
) {
    let chosen = chosen_filter(rust_log.map(OsStr::new), level).expect("a filter that parses");
    assert_eq!(chosen.ignored, None, "the filter is the one asked for");
    let buffer = SharedBuffer::default();
    let (subscriber, log_filter) =
        assembled(chosen, level, Format::default(), false, buffer.clone());
    (log_filter, subscriber, buffer)
}

/// Whether INFO and WARN lines are enabled at the `volto` target. `LogFilter::apply` writes from
/// `volto::subscriber`, a module under that target, and with the bare levels these tests use the
/// answer is the same for both.
#[cfg(unix)]
fn own_levels() -> (bool, bool) {
    (
        tracing::enabled!(target: "volto", Level::INFO),
        tracing::enabled!(target: "volto", Level::WARN),
    )
}

/// When `log.level` chose the filter, a reload with another level replaces it and says so once,
/// after the replacement; the same level again changes and writes nothing.
#[cfg(unix)]
#[test]
fn a_reloaded_level_replaces_the_filter_log_level_chose() {
    let (mut log_filter, subscriber, buffer) = reloadable("warn", None);
    crate::logfmt::with_subscriber(subscriber, || {
        assert_eq!(own_levels(), (false, true), "the filter starts on warn");

        log_filter.apply("info");
        assert_eq!(own_levels(), (true, true), "the filter is now info");
        let logged = buffer.contents();
        let line = logged
            .lines()
            .find(|line| line.contains("log_id=\"retzfd0c\""))
            .unwrap_or_else(|| panic!("the change is reported; log was:\n{logged}"));
        assert!(
            line.contains(" INFO ") && line.contains("previous=warn level=info"),
            "the line names both levels: {line}"
        );

        // Spaces are removed before the comparison, so this is the level in force and nothing is
        // written.
        let before = buffer.contents();
        log_filter.apply(" info ");
        assert_eq!(
            buffer.contents(),
            before,
            "an unchanged level writes nothing"
        );
        assert_eq!(own_levels(), (true, true));

        // The line is judged by the new filter, so going down to error is not reported, and the
        // filter is what shows it.
        log_filter.apply("error");
        assert_eq!(own_levels(), (false, false), "the filter is now error");
        assert_eq!(
            buffer.contents(),
            before,
            "the INFO line is hidden by error"
        );
    });
}

/// When `RUST_LOG` chose the filter, a changed level leaves the filter alone and is reported once
/// per change, not once per reload.
#[cfg(unix)]
#[test]
fn a_reloaded_level_leaves_the_filter_rust_log_chose() {
    let (mut log_filter, subscriber, buffer) = reloadable("info", Some("info"));
    let warnings = || {
        buffer
            .contents()
            .lines()
            .filter(|line| line.contains("log_id=\"7xbev1yj\""))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    crate::logfmt::with_subscriber(subscriber, || {
        assert_eq!(own_levels(), (true, true));

        log_filter.apply("error");
        assert_eq!(own_levels(), (true, true), "RUST_LOG still decides");
        let seen = warnings();
        assert_eq!(seen.len(), 1, "one warning: {seen:#?}");
        assert!(
            seen[0].contains(" WARN ")
                && seen[0].contains("previous=info configured=error rust_log=info"),
            "the warning names the file's levels and RUST_LOG: {}",
            seen[0]
        );

        log_filter.apply("error");
        assert_eq!(
            warnings().len(),
            1,
            "the same file again is not reported again"
        );

        log_filter.apply("debug");
        assert_eq!(warnings().len(), 2, "a second change is reported");
        assert_eq!(own_levels(), (true, true));
        assert!(
            !tracing::enabled!(target: "volto", Level::DEBUG),
            "RUST_LOG=info still hides debug"
        );
    });
}

/// A filter that cannot be built or replaced leaves the one in force, says so at ERROR, and is
/// tried again at the next reload.
#[cfg(unix)]
#[test]
fn a_level_that_cannot_be_applied_leaves_the_filter_in_force() {
    // A value `Config::validate` refuses, so it never reaches a real reload; here it stands for a
    // filter that does not build.
    let (mut log_filter, subscriber, buffer) = reloadable("info", None);
    let errors = |buffer: &SharedBuffer| {
        buffer
            .contents()
            .lines()
            .filter(|line| line.contains("log_id=\"u0squu9v\""))
            .count()
    };
    crate::logfmt::with_subscriber(subscriber, || {
        log_filter.apply("volto=notalevel");
        assert_eq!(own_levels(), (true, true), "the filter in force stays");
        assert_eq!(errors(&buffer), 1, "log was:\n{}", buffer.contents());
        log_filter.apply("volto=notalevel");
        assert_eq!(errors(&buffer), 2, "the level kept is still the old one");
    });

    // A subscriber that is gone refuses the replacement. The lines go to a second subscriber, which
    // is not the one replaced.
    let (mut orphan, subscriber, _) = reloadable("info", None);
    drop(subscriber);
    let (_, witness, buffer) = reloadable("info", None);
    crate::logfmt::with_subscriber(witness, || orphan.apply("warn"));
    let logged = buffer.contents();
    assert_eq!(errors(&buffer), 1, "log was:\n{logged}");
    assert!(
        logged.contains("the filter could not be replaced") && logged.contains(" ERROR "),
        "the reason is on the line: {logged}"
    );
}

/// The prefix has to be the *first* thing on the line, or journald files the line verbatim at
/// PRIORITY=6 and prints the `<N>` to the operator.
#[test]
fn each_line_starts_with_its_priority() {
    let logged = capture(JournalPriority(Format::default()));
    let lines: Vec<&str> = logged.lines().collect();

    // `with_ansi(false)` on the builder must reach the wrapped formatter: these bytes end up inside
    // journald and the forwarded syslog otherwise.
    assert!(
        !logged.contains('\u{1b}'),
        "no ANSI escapes may reach the journal; log was:\n{logged}"
    );
    assert_eq!(lines.len(), 5, "one line per event; log was:\n{logged}");
    for (line, (prefix, message)) in lines.iter().zip([
        ("<3>", "an error"),
        ("<4>", "a warning"),
        ("<6>", "some information"),
        ("<7>", "a debug note"),
        ("<7>", "a trace note"),
    ]) {
        assert!(
            line.starts_with(prefix),
            "{line:?} must start with {prefix}"
        );
        // Everything after the prefix is still the default rendering: the prefix is added to the
        // format, it does not replace it.
        assert!(line.contains(message), "{line:?} must carry its message");
    }
    assert!(lines[0].contains("ERROR"), "log was:\n{logged}");
    assert!(lines[1].contains("WARN"), "log was:\n{logged}");
}

/// Off the journal the output is byte-for-byte what it always was.
#[test]
fn without_the_wrapper_no_prefix_is_written() {
    let logged = capture(Format::default());

    for line in logged.lines() {
        assert!(
            !line.starts_with('<'),
            "a terminal must not see a priority prefix: {line:?}"
        );
    }
    assert!(logged.contains("a warning"), "log was:\n{logged}");
}

/// Colour is used only on a terminal, and only while `NO_COLOR` is unset or empty. Surge sends an
/// `external` process's output to a file, where the escapes are noise.
#[test]
fn colour_needs_a_terminal_and_no_no_color() {
    assert!(use_colour(true, None));
    assert!(use_colour(true, Some(OsStr::new(""))));
    assert!(!use_colour(true, Some(OsStr::new("1"))));
    assert!(!use_colour(false, None));
    assert!(!use_colour(false, Some(OsStr::new(""))));
    assert!(!use_colour(false, Some(OsStr::new("1"))));
}

/// What `body` wrote under the subscriber [`init_tracing`] installs at `info`, as lines.
fn lines_at_info(body: impl FnOnce()) -> Vec<String> {
    let buffer = SharedBuffer::default();
    let (subscriber, _) = level_subscriber("info", buffer.clone()).expect("info is a level");
    crate::logfmt::with_subscriber(subscriber, body);
    buffer.contents().lines().map(str::to_owned).collect()
}

/// A line of another crate at INFO and above is written at its 1st, 2nd, 4th ... occurrence, with
/// the count so far as its last field. One of ours and a DEBUG line are not sampled.
#[test]
fn a_third_party_line_is_written_as_its_count_doubles() {
    let lines = lines_at_info(|| {
        for _ in 0..64 {
            warn!(target: "dependency::module", "a dependency's warning");
            info!(target: "volto::subscriber", "one of ours");
        }
    });

    let theirs: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("a dependency's warning"))
        .collect();
    let counts: Vec<&str> = theirs
        .iter()
        .map(|line| {
            line.rsplit_once(" occurrences=")
                .map(|(_, count)| count)
                .unwrap_or_else(|| panic!("the count ends the line: {line}"))
        })
        .collect();
    assert_eq!(
        counts,
        ["1", "2", "4", "8", "16", "32", "64"],
        "{theirs:#?}"
    );
    assert!(theirs.iter().all(|line| line.contains(" WARN ")));

    let ours = lines.iter().filter(|line| line.contains("one of ours"));
    assert!(
        ours.clone().all(|line| !line.contains("occurrences=")),
        "{lines:#?}"
    );
    assert_eq!(ours.count(), 64, "our own lines are not sampled here");
}

/// Each call site has a sampler of its own, and ERROR and INFO are sampled as WARN is.
#[test]
fn each_third_party_call_site_is_counted_apart() {
    let lines = lines_at_info(|| {
        for _ in 0..4 {
            tracing::error!(target: "dependency", "an error");
            info!(target: "dependency", "a note");
            info!(target: "dependency", "another note");
        }
    });

    for message in ["an error", "a note", "another note"] {
        let written: Vec<&String> = lines
            .iter()
            .filter(|line| line.contains(&format!("{message} occurrences=")))
            .collect();
        assert_eq!(written.len(), 3, "1, 2 and 4 of {message:?}: {lines:#?}");
    }
}

/// The counts survive a reload, and a filter that shows the crate at DEBUG writes its lines whole,
/// its warnings among them, while counting them.
#[cfg(unix)]
#[test]
fn a_reload_keeps_the_counts_and_debug_on_the_crate_writes_every_line() {
    fn warn_once() {
        warn!(target: "dependency::module", "a dependency's warning");
    }
    fn debug_once() {
        tracing::debug!(target: "dependency::module", "a dependency's note");
    }

    let (mut log_filter, subscriber, buffer) = reloadable("info", None);
    let theirs = || {
        buffer
            .contents()
            .lines()
            .filter(|line| line.contains("a dependency's"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    crate::logfmt::with_subscriber(subscriber, || {
        // Occurrences 1 to 3: the first two are written.
        for _ in 0..3 {
            warn_once();
            debug_once();
        }
        assert_eq!(theirs().len(), 2, "{:#?}", theirs());

        // Occurrences 4 to 6, each written whole, and each DEBUG line with them.
        log_filter.apply("info,dependency=debug");
        for _ in 0..3 {
            warn_once();
            debug_once();
        }
        let seen = theirs();
        assert_eq!(seen.len(), 2 + 6, "{seen:#?}");
        assert!(
            seen[2..].iter().all(|line| !line.contains("occurrences=")),
            "{seen:#?}"
        );

        // Back to sampling: occurrence 7 is not written, and 8 is, with the count kept across both
        // reloads.
        log_filter.apply("warn");
        warn_once();
        warn_once();
        let seen = theirs();
        assert_eq!(seen.len(), 9, "{seen:#?}");
        assert!(
            seen[8].ends_with("a dependency's warning occurrences=8"),
            "{seen:#?}"
        );
    });
}

/// A panic while formatting a sampled third-party event restores the thread-local `OCCURRENCES`
/// cell on unwind so subsequent unrelated lines on the same thread get no spurious `occurrences=`.
#[test]
fn a_panic_while_formatting_a_sampled_event_does_not_leak_occurrences() {
    struct PanickingDisplay;
    impl std::fmt::Display for PanickingDisplay {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("boom during format");
        }
    }

    let lines = lines_at_info(|| {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            warn!(target: "dependency", bad = %PanickingDisplay, "boom");
        }));
        tracing::info!(target: "volto::subscriber", "after");
    });
    let after = lines
        .iter()
        .find(|line| line.contains("after"))
        .unwrap_or_else(|| panic!("expected 'after' line in {lines:#?}"));
    assert!(
        !after.contains("occurrences="),
        "leaked occurrences onto unrelated line: {after}"
    );
}
