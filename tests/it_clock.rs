//! Nothing this server decides may depend on the wall clock.
//!
//! The two clocks are not interchangeable. `Instant` is monotonic: it counts forward from an
//! arbitrary origin, never jumps, and is what every deadline in this tree is built on. `SystemTime`
//! is the wall clock, and on the production host it is a moving target -- `systemd-timesyncd` steps
//! it at boot and slews it afterwards, and a VM that is paused, migrated or snapshotted comes back
//! with it wherever the host says. A timeout measured against it would expire early, late, or in
//! the past.
//!
//! There is one reading of the wall clock in `src/`, and this is what keeps it the only one.
//! [`READING`] names it by its file and its code. The refusal of a replayed first packet between
//! `bauta` and the server (`quic/obfuscation.rs`) compares a time written by one host with the
//! clock of another, and two hosts share no clock but the wall clock. The reading feeds no timer
//! and no deadline. It feeds one comparison against a window of two minutes. A clock that is wrong
//! by more than the window makes the server silent to new connections of a `bauta` that holds the
//! key, until the clocks agree, and affects nothing else. A second reading, in that file or in
//! another, fails this test like any other.
//!
//! The client reads two clocks with `clock_gettime` that are not the wall clock, to tell how long
//! the machine slept (`quic/clocks.rs`): `CLOCK_MONOTONIC` on macOS and `CLOCK_BOOTTIME` on Linux.
//! The time slept is their advance past `Instant`, and no date is read. Neither is set to a date.
//! `CLOCK_BOOTTIME` follows only the frequency adjustments of time synchronisation, and macOS's
//! clock_gettime(3) contrasts `CLOCK_MONOTONIC` with a raw clock "unaffected by frequency or time
//! adjustments", so `CLOCK_MONOTONIC` may follow them. A forward step of 30 s or more reads as a
//! sleep of the client's idle timeout, and costs the open connection one close. [`SLEEP`] names
//! both readings by their file and their code, each allowed once there, as the one reading of the
//! wall clock is in its file.
//!
//! `SystemTime::now()` is the natural thing to reach for when a log line, a metric or a cache wants
//! a date, and the mistake is not the reaching -- it is that the value then gets compared to
//! another one and becomes a decision.
//!
//! Rendering a timestamp *is* the wall clock's job, and this server does that: every log line
//! carries one. It just does not do it here. The timestamp is `tracing-subscriber`'s, formatted
//! inside the subscriber `main` installs, and under systemd the journal stamps its own besides.
//! Neither is anything this crate reads back.
//!
//! A certificate's validity is a date as well. `volto ml-dsa-keygen` leaves it to AWS-LC, which
//! stamps notBefore from its own clock (`X509_gmtime_adj`), and counts notAfter from the value
//! written there. The dates go into a file and no deadline in this crate is built on them.
//!
//! # What is scanned, and what is not
//!
//! Every `.rs` file under `src/`, comments excluded -- so the paragraph you are reading does not
//! trip the gate it describes. Test code is included on purpose: a test that pinned a deadline
//! against the wall clock would be a test that fails when the host slews, and there is no reason
//! for one to exist.
//!
//! Dependencies are out of scope and are a separate matter, written down rather than enforced.
//! `quinn-proto` really does use `SystemTime`, for the issue time inside an address-validation
//! token (`token.rs`) and for the two-period bookkeeping of `BloomTokenLog` -- both of which this
//! server enables deliberately (the `bloom` feature, see `Cargo.toml`). A backwards step there
//! costs a returning client the round trip its `NEW_TOKEN` would have saved, because a token that
//! fails either check is treated as no token at all (`IncomingToken::from_header` returns the
//! unvalidated state rather than an error). That is a degradation and not a fault, it is quinn's to
//! fix if it ever becomes one, and it is bounded -- which is exactly why it is worth knowing that
//! nothing on *this* side of the boundary adds to it.

#[path = "common/scripts.rs"]
mod scripts;

use std::path::Path;

use scripts::{code_lines, read_text, rust_files, source_root};

/// The one reading of the wall clock allowed in `src/`: the file, relative to `src/`, and the line
/// of code expected there, without its indentation. It is allowed once in that file and nowhere
/// else. The module documentation says why.
const READING: (&str, &str) = (
    "quic/obfuscation.rs",
    "let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);",
);

/// The two readings of a clock that counts the machine's sleep, in the file, relative to `src/`,
/// where each is allowed once. They name `clock_gettime`, and no wall clock. The module
/// documentation says why they are there.
const SLEEP: (&str, [&str; 2]) = (
    "quic/clocks.rs",
    [
        "let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);",
        "let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);",
    ],
);

/// The identifiers that would put a wall-clock reading into this crate.
///
/// `SystemTime` and `UNIX_EPOCH` are `std`'s; `chrono` and `OffsetDateTime` are the two crates that
/// would arrive with a date type of their own, named here so that adding one is a decision rather
/// than an import.
///
/// The rest read the wall clock without naming its type. A file's modification, access and creation
/// times are `SystemTime` values, so comparing them, or asking one for its `elapsed()`, is a
/// wall-clock decision. `clock_gettime` and `Realtime` are the system call and the clock id that
/// `rustix`, already a dependency, would reach it through. `clock_gettime_dynamic`,
/// `RealtimeCoarse` and `RealtimeAlarm` are the other `rustix` names for the same clock. They are
/// listed on their own because an identifier entry matches only a whole identifier (see [`names`]).
/// `UnixTime::now(` is the call of `rustls-pki-types`, already a dependency, that reads the wall
/// clock and returns its own type, which certificate checks take.
///
/// The rest are the forms the entries above would not match. A method called by its path,
/// `Metadata::modified(&meta)`, has no `.` before its name. `libc` and `nix` are dependencies:
/// `libc::time(` and `gettimeofday` read the clock, and `CLOCK_REALTIME` and its two variants are
/// the clock id both crates spell that way, which the whole-identifier entry `Realtime` does not
/// match. `UtcDateTime` is the `time` crate's other date type, which is in the lock file, and
/// `jiff` is a date crate that would arrive with its own. `TimeProvider`, `DefaultTimeProvider` and
/// its `current_time(` are how rustls reads the clock for a certificate check without naming
/// `UnixTime`.
const WALL_CLOCK: [&str; 26] = [
    "SystemTime",
    "UNIX_EPOCH",
    "chrono",
    "OffsetDateTime",
    ".modified(",
    ".accessed(",
    ".created(",
    "clock_gettime",
    "clock_gettime_dynamic",
    "Realtime",
    "RealtimeCoarse",
    "RealtimeAlarm",
    "UnixTime::now(",
    "Metadata::modified(",
    "Metadata::accessed(",
    "Metadata::created(",
    "libc::time(",
    "gettimeofday",
    "CLOCK_REALTIME",
    "CLOCK_REALTIME_COARSE",
    "CLOCK_REALTIME_ALARM",
    "UtcDateTime",
    "jiff",
    "TimeProvider",
    "DefaultTimeProvider",
    "current_time(",
];

/// Whether `code` names the [`WALL_CLOCK`] entry `entry`.
///
/// An entry that starts with `.` or ends with `(` is a method call or a call, and it matches
/// wherever its text appears. Every other entry is an identifier. It matches only where the
/// character before it and the character after it cannot be part of an identifier. So `chrono` is
/// found in `use chrono;` and not in `synchronous`.
fn names(code: &str, entry: &str) -> bool {
    if entry.starts_with('.') || entry.ends_with('(') {
        return code.contains(entry);
    }

    let identifier_char = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(entry).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + entry.len()..].chars().next();
        !before.is_some_and(identifier_char) && !after.is_some_and(identifier_char)
    })
}

/// Every line of `text`, the file at `relative` under `src/`, that names a [`WALL_CLOCK`] entry, as
/// `src/<file>:<line>: <entry>`. In the file of [`READING`], the first line that is its code is not
/// one, and in the file of [`SLEEP`], the first line that is each of its readings.
fn offences(relative: &Path, text: &str) -> Vec<String> {
    let mut allowed = Vec::new();
    if relative == Path::new(READING.0) {
        allowed.push(READING.1);
    }
    if relative == Path::new(SLEEP.0) {
        allowed.extend(SLEEP.1);
    }
    let mut offences = Vec::new();
    for (number, code) in code_lines(text).into_iter().enumerate() {
        let Some(code) = code else {
            continue;
        };
        if let Some(at) = allowed.iter().position(|line| code.trim() == *line) {
            allowed.remove(at);
            continue;
        }
        for identifier in WALL_CLOCK {
            if names(&code, identifier) {
                offences.push(format!(
                    "src/{}:{}: {identifier}",
                    relative.display(),
                    number + 1
                ));
            }
        }
    }
    offences
}

#[test]
fn no_source_file_reads_the_wall_clock() {
    let root = source_root();

    // The way a source-scanning gate fails without saying so: it stops finding anything and reports
    // that nothing offended. `rust_files` panics on a directory it cannot read, so what is left to
    // catch here is a scan that found no file at all.
    let files = rust_files(&root);
    assert!(
        !files.is_empty(),
        "the scan found no Rust file at all in {}, which cannot be true of this \
         crate: the gate is broken, not satisfied",
        root.display()
    );

    let offences: Vec<String> = files
        .iter()
        .flat_map(|path| offences(path.trim_prefix(&root), &read_text(path)))
        .collect();

    assert!(
        offences.is_empty(),
        "the wall clock reached this crate's logic, where an NTP step or a \
         resumed VM would move it under a running deadline. Use \
         `tokio::time::Instant` for anything measured, and leave dates to the \
         tracing subscriber:\n  {}",
        offences.join("\n  ")
    );

    let has_code_line = |file: &str, expected: &str| {
        code_lines(&read_text(&root.join(file)))
            .into_iter()
            .flatten()
            .any(|line| line.trim() == expected)
    };
    assert!(
        has_code_line(READING.0, READING.1),
        "stale READING allowlist entry in src/{}: {:?}",
        READING.0,
        READING.1
    );
    for entry in SLEEP.1 {
        assert!(
            has_code_line(SLEEP.0, entry),
            "stale SLEEP allowlist entry in src/{}: {:?}",
            SLEEP.0,
            entry
        );
    }
}

/// The one allowed reading passes in its file once, and nowhere else: the same line in another file
/// fails, a second copy of it in its file fails, and another reading in its file fails.
#[test]
fn the_one_allowed_reading_is_allowed_once_and_only_in_its_file() {
    let (file, reading) = READING;
    let line = format!("    {reading}\n");
    assert_eq!(offences(Path::new(file), &line), Vec::<String>::new());
    assert_eq!(
        offences(Path::new("quic/mod.rs"), &line),
        [
            "src/quic/mod.rs:1: SystemTime",
            "src/quic/mod.rs:1: UNIX_EPOCH"
        ]
    );
    assert_eq!(
        offences(Path::new(file), &format!("{line}{line}")),
        [
            format!("src/{file}:2: SystemTime"),
            format!("src/{file}:2: UNIX_EPOCH")
        ]
    );
    assert_eq!(
        offences(
            Path::new(file),
            &format!("{line}    let later = std::time::SystemTime::now();\n")
        ),
        [format!("src/{file}:2: SystemTime")]
    );
}

/// Each reading of a clock that counts the machine's sleep passes once in its file, and nowhere
/// else, and the same call for the wall clock fails in that file.
#[test]
fn the_sleep_readings_are_allowed_once_and_only_in_their_file() {
    let (file, readings) = SLEEP;
    let both = format!("    {}\n    {}\n", readings[0], readings[1]);
    assert_eq!(offences(Path::new(file), &both), Vec::<String>::new());
    assert_eq!(
        offences(
            Path::new("client/link.rs"),
            &format!("    {}\n", readings[0])
        ),
        ["src/client/link.rs:1: clock_gettime"]
    );
    assert_eq!(
        offences(Path::new(file), &format!("{both}    {}\n", readings[1])),
        [format!("src/{file}:3: clock_gettime")]
    );
    let wall = readings[0].replace("Monotonic", "Realtime");
    assert_eq!(
        offences(Path::new(file), &format!("    {wall}\n")),
        [
            format!("src/{file}:1: clock_gettime"),
            format!("src/{file}:1: Realtime")
        ]
    );
}

/// The gate can fail, which is the half a passing gate never shows.
///
/// Both halves of the scanner are exercised: a banned identifier in code is found, and the same
/// identifier in the comment that explains why it is banned is not -- the second being the case
/// that would otherwise have made this file unable to describe itself.
#[test]
fn the_scanner_tells_code_from_the_comment_about_it() {
    // One line of source, as the gate sees it.
    let code = |line: &str| code_lines(line).pop().flatten();

    assert_eq!(
        code("    let now = SystemTime::now();").as_deref(),
        Some("    let now = SystemTime::now();")
    );
    assert_eq!(code("/// Never call SystemTime::now() here."), None);
    assert_eq!(code("//! `UNIX_EPOCH` is not a deadline."), None);
    assert_eq!(
        code("    let d = 1; // SystemTime is wrong here").as_deref(),
        Some("    let d = 1; ")
    );

    let banned = |line: &str| {
        code_lines(line)
            .into_iter()
            .flatten()
            .any(|code| WALL_CLOCK.iter().any(|entry| names(&code, entry)))
    };
    assert!(banned("use std::time::SystemTime;"));
    assert!(banned("let since = now.duration_since(UNIX_EPOCH);"));
    assert!(!banned("/// See `SystemTime` for why this is not one."));
    assert!(!banned(
        "let deadline = tokio::time::Instant::now() + budget;"
    ));

    // A wall-clock reading that never names the type.
    assert!(banned(
        "let age = std::fs::metadata(&cert)?.modified()?.elapsed();"
    ));

    // A `//` inside a string is text, so what follows it on the line is still code, and a comment
    // after the string is still a comment.
    assert!(banned(
        "let stamp = (\"https://example.invalid\", std::time::SystemTime::now());"
    ));
    assert!(!banned(
        "let home = \"https://example.invalid\"; // not SystemTime"
    ));

    // A string that continues onto the next line is still a string there, so a `//` at the start of
    // that line is text, and the text is scanned.
    assert!(banned(
        "let long = \"first \\\n // SystemTime, quoted rather than commented\";"
    ));

    // A character literal holding a quote opens no string, so the comment after it is still a
    // comment.
    assert!(!banned("let quote = '\"'; // SystemTime, in a comment"));

    // An identifier entry matches a whole identifier only. A longer word that contains it, before
    // or after, is a different word.
    assert!(!banned("let mode = \"synchronous\";"));
    assert!(!banned("let chronology = Vec::new();"));
    assert!(banned("let now = chrono::Utc::now();"));
    assert!(banned("use chrono;"));

    // The longer `rustix` names for the same clock are entries of their own.
    assert!(banned("let id = ClockId::RealtimeCoarse;"));
    assert!(banned("let now = clock_gettime_dynamic(id)?;"));

    // The forms the first entries would miss.
    assert!(banned(
        "let age = std::fs::Metadata::modified(&meta)?.elapsed();"
    ));
    assert!(banned(
        "let now = unsafe { libc::time(std::ptr::null_mut()) };"
    ));
    assert!(banned(
        "unsafe { libc::gettimeofday(&mut tv, std::ptr::null_mut()) };"
    ));
    assert!(banned("let id = libc::CLOCK_REALTIME;"));
    assert!(banned(
        "let id = nix::time::ClockId::CLOCK_REALTIME_COARSE;"
    ));
    assert!(banned("let now = time::UtcDateTime::now();"));
    assert!(banned("let now = jiff::Timestamp::now();"));
    assert!(banned("let now = DefaultTimeProvider.current_time();"));
    assert!(banned("fn clock(p: &dyn TimeProvider) {}"));
    assert!(
        !banned("let id = libc::CLOCK_MONOTONIC;"),
        "the monotonic clock is the one every deadline is built on"
    );
}
