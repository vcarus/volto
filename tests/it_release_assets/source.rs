//! Rules on the source: no citation of quinn-proto by line number, only the facade names quinn, no
//! inline test module of 300 lines or more, no call of quinn's `received_reset`, and `unsafe` only
//! in the libssl binding.

use super::*;

/// The quinn-proto source paths this crate's comments cite.
///
/// A path alone marks a line as a citation, because a citation often names the crate on the line
/// before. A path can also carry its line number after a colon, as in `src/connection/mod.rs:42`,
/// so the colon form is checked against these paths rather than against the crate name.
const QUINN_PROTO_SOURCE_PATHS: [&str; 4] = [
    "src/congestion/",
    "src/connection/",
    "src/config/mod.rs",
    "src/endpoint.rs",
];

/// Paths and names that mark a line of `src/` as a citation of quinn-proto.
///
/// The crate name, then every source path above. A marker is matched against the text of a line,
/// not against the path of the file being scanned, so `src/config/mod.rs` above is quinn-proto's
/// file. This crate's own `src/config/` files are not marked by their path, and their comments
/// speak of "line 7" in a TOML document.
const QUINN_PROTO_MARKERS: [&str; 5] = [
    "quinn-proto",
    QUINN_PROTO_SOURCE_PATHS[0],
    QUINN_PROTO_SOURCE_PATHS[1],
    QUINN_PROTO_SOURCE_PATHS[2],
    QUINN_PROTO_SOURCE_PATHS[3],
];

/// Whether `line` carries a line number.
///
/// Three spellings: `line N` or `lines N to M`, where the word starts at a word boundary and is
/// followed by a digit; a source path followed by a colon and digits, as in
/// `src/connection/mod.rs:42`, where for a directory prefix the text before the colon is the file
/// name and must contain no whitespace and a full file path may be followed by the colon directly;
/// and a permalink's `#L` anchor followed by a digit.
fn carries_a_line_number(line: &str) -> bool {
    let bytes = line.as_bytes();
    let word_form = line.match_indices("line").any(|(at, _)| {
        let starts_a_word = at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
        let rest = &line[at + "line".len()..];
        let rest = rest.trim_prefix('s');
        starts_a_word
            && rest
                .strip_prefix(' ')
                .is_some_and(|after| after.starts_with(|c: char| c.is_ascii_digit()))
    });

    let colon_form = QUINN_PROTO_SOURCE_PATHS.iter().any(|path| {
        line.match_indices(path).any(|(at, _)| {
            let rest = &line[at + path.len()..];
            rest.find(':').is_some_and(|colon| {
                let file_name = &rest[..colon];
                !file_name.chars().any(|c: char| c.is_whitespace())
                    && rest[colon + 1..]
                        .trim_start()
                        .starts_with(|c: char| c.is_ascii_digit())
            })
        })
    });

    let anchor_form = line
        .match_indices("#L")
        .any(|(at, _)| line[at + "#L".len()..].starts_with(|c: char| c.is_ascii_digit()));

    word_form || colon_form || anchor_form
}

#[test]
fn carries_a_line_number_recognizes_each_spelling() {
    // The word form.
    assert!(carries_a_line_number("see line 42"));
    assert!(carries_a_line_number("see lines 42 to 44"));

    // The colon form, with a file name after a directory prefix and with a full file path.
    assert!(carries_a_line_number(
        "quinn-proto src/connection/mod.rs:42"
    ));
    assert!(carries_a_line_number(
        "quinn-proto src/congestion/bbr.rs:42"
    ));
    assert!(carries_a_line_number("quinn-proto src/config/mod.rs:42"));
    assert!(carries_a_line_number("quinn-proto src/endpoint.rs:42"));
    assert!(carries_a_line_number(
        "quinn-proto src/connection/mod.rs: 42"
    ));

    // The anchor form of a permalink.
    assert!(carries_a_line_number(
        "https://github.com/quinn-rs/quinn/blob/main/quinn-proto/src/connection/mod.rs#L42"
    ));

    // Not a line-number citation.
    assert!(!carries_a_line_number("quinn-proto src/connection/mod.rs"));
    assert!(!carries_a_line_number(
        "quinn-proto src/connection/mod.rs: see the function"
    ));
    assert!(!carries_a_line_number(
        "quinn-proto src/connection/ has no file name"
    ));
    assert!(!carries_a_line_number(
        "quinn-proto src/connection/mod.rs#Lost"
    ));
}

/// No comment in `src/` cites quinn-proto by line number.
///
/// Asserted: no line of any `.rs` file under `src/` both names quinn-proto or one of the source
/// paths in [`QUINN_PROTO_MARKERS`] and carries a line number, in any of the spellings
/// [`carries_a_line_number`] recognizes. A citation names the file and the symbol instead: the
/// function, method, constant or field.
///
/// The check scans a three-line window, because a citation may be split over two comment lines: for
/// every line that carries a marker it looks ahead for a line number, and for every line that
/// carries a line number it looks back for a marker. The window is deliberately small so an
/// unrelated comment within a few lines does not trip it; if a real source file has such an
/// adjacent pair, name the symbol instead and do not weaken the lint.
///
/// A line number goes stale on every quinn-proto bump and a symbol does not.
#[test]
fn no_source_comment_cites_quinn_proto_by_line_number() {
    let root = source_root();
    let mut offenders = Vec::new();

    for path in rust_files(&root) {
        let relative = path
            .strip_prefix(&root)
            .expect("under src/")
            .display()
            .to_string();
        let text = read_text(&path);
        let lines: Vec<&str> = text.lines().collect();
        let mut reported = BTreeSet::new();

        for (index, line) in lines.iter().enumerate() {
            let cites_quinn_proto = QUINN_PROTO_MARKERS
                .iter()
                .any(|marker| line.contains(marker));
            let carries_number = carries_a_line_number(line);

            // The fast path: both on the same line. The insert guards against a pair already
            // reported as a split from an earlier marker line.
            if cites_quinn_proto && carries_number {
                if reported.insert(index) {
                    offenders.push(format!("src/{relative}:{}: {}", index + 1, line.trim()));
                }
                continue;
            }

            // A split citation: the marker here, the number within three lines.
            if cites_quinn_proto {
                let end = (index + 4).min(lines.len());
                if let Some(number) = (index + 1..end).find(|at| carries_a_line_number(lines[*at]))
                {
                    if reported.insert(number) {
                        offenders.push(format!(
                            "src/{relative}:{}: {} (the line number is on line {}: {})",
                            index + 1,
                            line.trim(),
                            number + 1,
                            lines[number].trim()
                        ));
                    }
                    continue;
                }
            }

            // The same split seen from the other end: the number here, the marker within the
            // previous three lines.
            if carries_number {
                let start = index.saturating_sub(3);
                if let Some(marker) = (start..index)
                    .rev()
                    .find(|at| QUINN_PROTO_MARKERS.iter().any(|m| lines[*at].contains(m)))
                    .filter(|_| reported.insert(index))
                {
                    offenders.push(format!(
                        "src/{relative}:{}: {} (the marker is on line {}: {})",
                        index + 1,
                        line.trim(),
                        marker + 1,
                        lines[marker].trim()
                    ));
                }
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "these lines cite quinn-proto by line number; name the file and the symbol \
         instead, because a line number goes stale on every quinn-proto bump:\n{}",
        offenders.join("\n")
    );
}

/// The crates whose paths only the quinn facade writes.
const QUINN_CRATES: [&str; 3] = ["quinn", "quinn_proto", "quinn_udp"];

/// Whether a line of code names one of [`QUINN_CRATES`]: as the first segment of a path
/// (`quinn::X`, `::quinn::X`), after `use` (`use quinn;`, `use ::quinn as q;`), after
/// `extern crate`, or inside a `use` group (`use ::{quinn, ...}`).
///
/// A name counts only as a whole identifier, so `myquinn::X` and `"volto=debug,quinn=info"` do not.
/// The needles are built from the bare crate names when the function runs. This file is in the scan
/// too, and so it holds none of them as a literal.
fn names_quinn(code: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    // Whether `text` ends with the word `word`.
    let ends_with_word = |text: &str, word: &str| {
        text.strip_suffix(word)
            .is_some_and(|before| !before.chars().next_back().is_some_and(ident))
    };
    QUINN_CRATES.iter().any(|name| {
        code.match_indices(name).any(|(at, _)| {
            let before = &code[..at];
            let after = &code[at + name.len()..];
            if before.chars().next_back().is_some_and(ident)
                || after.chars().next().is_some_and(ident)
            {
                return false;
            }
            let before = before.trim_end();
            let before = before.strip_suffix("::").unwrap_or(before).trim_end();
            after.trim_start().starts_with("::")
                || ends_with_word(before, "use")
                || ends_with_word(before, "crate")
                || ((before.ends_with('{') || before.ends_with(',')) && is_use(code))
        })
    })
}

/// Whether `code` is a `use` declaration, `pub` or not.
fn is_use(code: &str) -> bool {
    let code = code.trim_start();
    let code = match code.strip_prefix("pub") {
        Some(rest) if rest.starts_with('(') => rest.split_once(')').map_or("", |(_, rest)| rest),
        Some(rest) => rest,
        None => code,
    };
    code.trim_start().starts_with("use ")
}

/// The manifests whose dependencies the code of this checkout can name.
const MANIFESTS: [&str; 3] = ["Cargo.toml", "fuzz/Cargo.toml", "nwflow/Cargo.toml"];

/// The dependency lines of `manifest` (the TOML text) that take one of [`QUINN_CRATES`] under
/// another name, with `package = "..."`. Code then names the crate by that other name, which
/// [`names_quinn`] cannot see.
fn renamed_quinn(manifest: &str) -> Vec<String> {
    manifest
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| {
            let bare: String = line
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
                .collect();
            bare.match_indices("package=").any(|(at, key)| {
                let value = bare[at + key.len()..]
                    .split([',', '}'])
                    .next()
                    .unwrap_or_default();
                QUINN_CRATES
                    .iter()
                    .any(|name| value == name.replace('_', "-"))
            })
        })
        .map(str::to_owned)
        .collect()
}

/// Every file named `build.rs` under `root`, outside `target/` and `.git/`.
fn build_scripts(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", directory.display()));
        for entry in entries {
            let path = entry.expect("directory entry").path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if path.is_dir() {
                if name != "target" && name != ".git" {
                    pending.push(path);
                }
            } else if name == "build.rs" {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn names_quinn_reads_each_spelling() {
    let q = "quinn";
    assert!(names_quinn(&format!("let _ = {q}::VarInt::from_u32(0);")));
    assert!(names_quinn(&format!(
        "use {q}_proto::crypto::Session as _;"
    )));
    assert!(names_quinn(&format!("use {q}::{{Connection, VarInt}};")));
    assert!(names_quinn(&format!(
        "fn f(_: Vec<{q}_udp::RecvMeta>) {{}}"
    )));
    assert!(names_quinn(&format!("let _ = ::{q}::default_runtime();")));
    assert!(names_quinn(&format!("use ::{q};")));
    assert!(names_quinn(&format!("pub use ::{q}_proto as proto;")));
    assert!(names_quinn(&format!("extern crate {q}_udp;")));
    assert!(names_quinn(&format!("extern crate {q} as q;")));
    assert!(names_quinn(&format!("use ::{{{q}, std}};")));
    assert!(names_quinn(&format!("let _ = {q} :: VarInt::MAX;")));
    assert!(!names_quinn("let _ = volto::quicapi::VarInt::from_u32(0);"));
    assert!(!names_quinn(&format!("let _ = my{q}::VarInt::MAX;")));
    assert!(!names_quinn(&format!(
        "let filter = \"volto=debug,{q}=info\";"
    )));
    assert!(!names_quinn(&format!("let {q}_like = 1;")));
    assert!(!names_quinn(&format!("let fields = [a, {q}];")));
    assert!(!names_quinn(&format!("let users = [a, {q}];")));
    assert!(!names_quinn(&format!(
        "\"specific use a filter directive such as volto=debug,{q}=info\""
    )));
    assert!(names_quinn(&format!("pub(crate) use {{std, {q}}};")));
}

#[test]
fn renamed_quinn_reads_each_spelling() {
    let q = "quinn";
    for line in [
        format!("q = {{ package = \"{q}\", version = \"0.11\" }}"),
        format!("proto = {{ version = \"0.11\", package = \"{q}-proto\" }}"),
        format!("package='{q}-udp'"),
    ] {
        assert_eq!(
            renamed_quinn(&line),
            std::slice::from_ref(&line),
            "missed: {line}"
        );
    }
    for line in [
        format!("{q} = \"0.11\""),
        format!("# q = {{ package = \"{q}\" }}"),
        "x = { package = \"volto-nwflow\" }".to_owned(),
        format!("x = {{ package = \"{q}-like\" }}"),
    ] {
        assert!(renamed_quinn(&line).is_empty(), "not a rename: {line}");
    }
}

/// Only `src/quicapi.rs` names quinn in code, and in the tests only `tests/common/` does (D129).
///
/// The facade is the inventory of what the crate takes from quinn. It is only that if nothing else
/// names quinn, so every `.rs` file under `src/`, `tests/`, `fuzz/fuzz_targets/` and `nwflow/`, and
/// every `build.rs` in the checkout, is read here, its comments removed, and any remaining name of
/// `quinn`, `quinn_proto` or `quinn_udp` in the forms [`names_quinn`] reads fails the test with its
/// file and line. A `use` whose path starts on the next line is read as one line with it. No
/// manifest takes one of the crates under another name, which code would then name unseen. Not
/// held: a path a macro builds from pieces, such as `concat_idents!` or a `macro_rules!` that
/// pastes `$krate::`; no reader of text can see that name.
///
/// `tests/common/` is exempt because quinn's rustls provider, which the test clients and the raw
/// test servers run on, is a dev-dependency feature that the facade cannot re-export outside
/// `cfg(test)`. The other test files take quinn's types from `volto::quicapi` and the rustls side
/// from helpers in `tests/common/`.
#[test]
fn only_the_facade_names_quinn() {
    const FACADE: &str = "src/quicapi.rs";
    let root = repo_root();
    let mut offenders = Vec::new();
    let mut facade_lines = 0;

    for manifest in MANIFESTS {
        for line in renamed_quinn(&read_text(&root.join(manifest))) {
            offenders.push(format!("{manifest}: {}", line.trim()));
        }
    }

    let files: BTreeSet<PathBuf> = ["src", "tests", "fuzz/fuzz_targets", "nwflow"]
        .into_iter()
        .flat_map(|tree| rust_files(&root.join(tree)))
        .chain(build_scripts(&root))
        .collect();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("under the checkout")
            .to_string_lossy()
            .replace('\\', "/");
        if relative.split('/').any(|part| part == "target") {
            continue;
        }
        let exempt = relative == FACADE || relative.starts_with("tests/common/");
        let mut previous = String::new();
        for (index, line) in scripts::code_lines(&read_text(&path)).iter().enumerate() {
            let Some(line) = line.as_deref().filter(|line| !line.trim().is_empty()) else {
                continue;
            };
            // A `use` spread over lines: the line that completes the name is the one reported.
            let named = names_quinn(line)
                || (!names_quinn(&previous) && names_quinn(&format!("{previous} {line}")));
            previous = line.trim().to_owned();
            if !named {
                continue;
            }
            if relative == FACADE {
                facade_lines += 1;
            }
            if !exempt {
                offenders.push(format!("{relative}:{}: {}", index + 1, line.trim()));
            }
        }
    }

    assert!(
        facade_lines > 0,
        "{FACADE} names no quinn path, so the scan has stopped reading code"
    );
    assert!(
        offenders.is_empty(),
        "only {FACADE} and tests/common/ may name quinn; take the item from \
         `quicapi` (`volto::quicapi` in a test) instead:\n{}",
        offenders.join("\n")
    );
}

/// Whether `code` names `h3` as a Rust module path (`h3::`, `crate::h3`, `volto::h3`, `super::h3`,
/// `self::h3`, or `use ... h3`), without matching string literals like `"h3"` or local variables.
fn names_h3(code: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let ends_with_word = |text: &str, word: &str| {
        text.strip_suffix(word)
            .is_some_and(|before| !before.chars().next_back().is_some_and(ident))
    };
    code.match_indices("h3").any(|(at, _)| {
        let before = &code[..at];
        let after = &code[at + 2..];
        if before.chars().next_back().is_some_and(ident) || after.chars().next().is_some_and(ident)
        {
            return false;
        }
        // Ignore quoted literals like `"h3"` or `b"h3"`.
        if before.ends_with('"') || after.starts_with('"') {
            return false;
        }
        let before_trimmed = before.trim_end();
        let preceded_by_path = before_trimmed.ends_with("::");
        let before_path = before_trimmed
            .strip_suffix("::")
            .unwrap_or(before_trimmed)
            .trim_end();
        after.trim_start().starts_with("::")
            || preceded_by_path
            || ends_with_word(before_path, "use")
            || ((before_path.ends_with('{') || before_path.ends_with(',')) && is_use(code))
    })
}

/// Only `src/h3api.rs` and `src/h3/` may name `h3` as a module path (D78).
///
/// Outside `src/h3/`, every HTTP/3 type comes through `crate::h3api`. Matching whole-word
/// identifier `h3` in module-path position avoids false positives on identifiers like `h3api` or
/// ALPN literals like `"h3"` while catching `crate::h3`, `volto::h3`, `use super::h3`, and `h3::`.
/// `src/lib.rs` is exempt only for its `mod h3;` / `pub mod h3;` module declarations.
#[test]
fn only_the_facade_names_h3() {
    const FACADE: &str = "src/h3api.rs";
    let root = repo_root();
    let mut offenders = Vec::new();
    let mut facade_lines = 0;

    for path in rust_files(&root.join("src")) {
        let relative = path
            .strip_prefix(&root)
            .expect("under the checkout")
            .to_string_lossy()
            .replace('\\', "/");
        if relative.starts_with("src/h3/") {
            continue;
        }
        let mut previous = String::new();
        for (index, line) in scripts::code_lines(&read_text(&path)).iter().enumerate() {
            let Some(line) = line.as_deref().filter(|line| !line.trim().is_empty()) else {
                continue;
            };
            let named =
                names_h3(line) || (!names_h3(&previous) && names_h3(&format!("{previous} {line}")));
            previous = line.trim().to_owned();
            if !named {
                continue;
            }
            if relative == FACADE {
                facade_lines += 1;
                continue;
            }
            if relative == "src/lib.rs"
                && matches!(
                    line.trim(),
                    "mod h3;" | "pub mod h3;" | "pub(crate) mod h3;"
                )
            {
                continue;
            }
            offenders.push(format!("{relative}:{}: {}", index + 1, line.trim()));
        }
    }

    assert!(
        facade_lines > 0,
        "{FACADE} names no `h3` path, so the scan has stopped reading code"
    );
    assert!(
        offenders.is_empty(),
        "only {FACADE} and src/h3/ may name `h3` (D78); take HTTP/3 items from `crate::h3api`:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn names_h3_reads_each_spelling() {
    assert!(names_h3("use crate::h3::Status;"));
    assert!(names_h3("use super::h3;"));
    assert!(names_h3("let _ = volto::h3::frame::DATA;"));
    assert!(names_h3("let _ = h3::Status::OK;"));
    assert!(names_h3("use crate::{h3, quicapi};"));
    assert!(!names_h3("use crate::h3api::Status;"));
    assert!(!names_h3("let alpn = \"h3\";"));
    assert!(!names_h3(
        "let h3 = crate::h3api::ClientConnection::handshake();"
    ));
}

/// The longest inline `mod tests { ... }` a file under `src/` may hold, in lines, its two brace
/// lines included. A module of this many lines or more lives in `tests.rs` beside its code (D133).
const INLINE_TEST_MODULE_LINES: usize = 300;

/// Every unit test module of [`INLINE_TEST_MODULE_LINES`] or more lives in a file of its own (D133).
///
/// Asserted: no `.rs` file under `src/` holds an inline `mod tests {`, with or without a visibility,
/// whose closing brace is that many lines or more below it, counting both brace lines. The closing
/// brace is the first later line that holds `}` alone at the indentation of the `mod` line, which
/// is where `rustfmt` puts it. Comments are removed before the scan, so a module named in a comment
/// is not one. A file is reported with the count, so the move is `mod tests;` and the body in
/// `<file>/tests.rs`.
#[test]
fn no_inline_test_module_reaches_the_limit() {
    let root = source_root();
    let mut offenders = Vec::new();
    let mut modules = 0;

    for path in rust_files(&root) {
        let relative = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        let code = scripts::code_lines(&read_text(&path));
        for (index, line) in code.iter().enumerate() {
            let Some(line) = line else { continue };
            let opening = line.trim_start();
            let opening = match opening.strip_prefix("pub") {
                Some(rest) if rest.starts_with('(') => rest
                    .split_once(')')
                    .map_or("", |(_, rest)| rest.trim_start()),
                Some(rest) => rest.trim_start(),
                None => opening,
            };
            if opening.trim_end() != "mod tests {" {
                continue;
            }
            modules += 1;
            let closing = format!("{}}}", &line[..line.len() - line.trim_start().len()]);
            let end = (index + 1..code.len())
                .find(|at| code[*at].as_deref().map(str::trim_end) == Some(closing.as_str()))
                .unwrap_or_else(|| {
                    panic!("src/{relative}:{}: `mod tests {{` never closes", index + 1)
                });
            let lines = end - index + 1;
            if lines >= INLINE_TEST_MODULE_LINES {
                offenders.push(format!(
                    "src/{relative}:{}: an inline `mod tests` of {lines} lines",
                    index + 1
                ));
            }
        }
    }

    assert!(
        modules > 0,
        "no inline `mod tests {{` found under src/, so the scan has stopped reading code"
    );
    assert!(
        offenders.is_empty(),
        "a unit test module of {INLINE_TEST_MODULE_LINES} lines or more lives in `tests.rs` \
         beside its code, declared `mod tests;` with no `#[path]` (D133):\n{}",
        offenders.join("\n")
    );
}

/// No code under `src/` calls quinn's `RecvStream::received_reset`.
///
/// Every poll of it that finds no reset puts its waker in the stream's one read slot, in place of
/// the waker a parked tunnel read left there, and a `select!` that drops the call leaves it behind.
/// The read then sleeps through the data or the reset it waits for. `Reader::reset_by_peer` in
/// `src/h3/stream/reader.rs` says how the reset is watched instead. A name in a comment is not a
/// call, so comments are removed before the scan.
#[test]
fn nothing_calls_received_reset() {
    const CALL: &str = "received_reset";
    let root = source_root();
    let mut calls = Vec::new();
    for path in rust_files(&root) {
        let relative = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        for (index, line) in scripts::code_lines(&read_text(&path)).iter().enumerate() {
            let Some(line) = line else { continue };
            if has_word(line, CALL) {
                calls.push(format!("src/{relative}:{}: {}", index + 1, line.trim()));
            }
        }
    }
    assert!(
        calls.is_empty(),
        "`{CALL}` replaces the waker of a tunnel read parked on the same stream, which then misses \
         its wake-up; watch for a reset as `Reader::reset_by_peer` does:\n{}",
        calls.join("\n")
    );
}

/// A unit test under `src/` installs a subscriber of its own through `logfmt::with_subscriber`.
///
/// That function first keeps two dispatchers registered. Without them a test can read a line that
/// another test reached first as disabled, or capture nothing of it; the function's doc comment has
/// the reason. A bare `with_default` or `set_default` skips that step.
#[test]
fn a_scoped_subscriber_in_src_is_installed_by_one_function() {
    const HELPER: &str = "logfmt.rs";
    const BARE: [&str; 4] = [
        "subscriber::with_default",
        "subscriber::set_default",
        "dispatcher::with_default",
        "dispatcher::set_default",
    ];
    let root = source_root();
    let mut outside = Vec::new();
    let mut in_helper = 0;
    for path in rust_files(&root) {
        let relative = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        for (index, line) in scripts::code_lines(&read_text(&path)).iter().enumerate() {
            let Some(line) = line else { continue };
            if !BARE.iter().any(|name| line.contains(name)) {
                continue;
            }
            if relative == HELPER {
                in_helper += 1;
            } else {
                outside.push(format!("src/{relative}:{}: {}", index + 1, line.trim()));
            }
        }
    }
    assert!(
        outside.is_empty(),
        "these lines install a subscriber without `logfmt::with_subscriber`:\n{}",
        outside.join("\n")
    );
    assert!(
        in_helper >= 1,
        "src/{HELPER} no longer names the call this test looks for, so it holds nothing"
    );
}

/// Whether `code` holds `word` as a whole identifier: the keyword `unsafe` rather than
/// `unsafe_code`.
fn has_word(code: &str, word: &str) -> bool {
    code.match_indices(word).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + word.len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
            && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
    })
}

/// `unsafe` in `src/` is confined to the libssl binding, and each use of it says why it is sound.
///
/// `src/lib.rs` carries `#![deny(unsafe_code)]` rather than `forbid`, because the server's TLS
/// (D115) is a binding to AWS-LC's libssl that needs `unsafe`, and `forbid` cannot be lifted for
/// one module. What `forbid` gave by itself is asserted here instead: `bin/volto/main.rs`, the
/// binary's root, still forbids it, `lib.rs` denies it, the one `allow(unsafe_code)` in `src/` is
/// the one on `mod awslc` in `src/tls.rs`, and no file outside `src/tls/awslc/` writes the keyword.
/// Inside that directory every `unsafe` block and `unsafe impl` has a `SAFETY:` comment above it,
/// among the lines of the same statement, and every `unsafe fn` a `# Safety` section in its doc
/// comment.
#[test]
fn unsafe_code_in_src_is_confined_to_the_libssl_binding() {
    let root = source_root();
    let mut allows = Vec::new();
    let mut outside = Vec::new();
    let mut unexplained = Vec::new();
    for path in rust_files(&root) {
        let relative = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        let text = read_text(&path);
        let raw: Vec<&str> = text.lines().collect();
        let code = scripts::code_lines(&text);
        let in_binding = relative.starts_with("tls/awslc/");
        for (index, line) in code.iter().enumerate() {
            let Some(line) = line else { continue };
            if has_word(line, "unsafe_code")
                && (has_word(line, "allow") || has_word(line, "expect"))
            {
                allows.push(format!("src/{relative}"));
            }
            if !has_word(line, "unsafe") {
                continue;
            }
            if !in_binding {
                outside.push(format!("src/{relative}:{}: {}", index + 1, line.trim()));
                continue;
            }
            if !unsafe_line_is_explained(&raw, &code, index, line) {
                unexplained.push(format!("src/{relative}:{}: {}", index + 1, line.trim()));
            }
        }
    }
    assert_eq!(
        allows,
        ["src/tls.rs"],
        "allow(unsafe_code) or expect(unsafe_code) outside the one argued place"
    );
    assert!(
        outside.is_empty(),
        "`unsafe` outside src/tls/awslc/:\n{}",
        outside.join("\n")
    );
    assert!(
        unexplained.is_empty(),
        "`unsafe` without a SAFETY comment or a # Safety section:\n{}",
        unexplained.join("\n")
    );

    let code_of = |file: &Path| {
        scripts::code_lines(&read_text(file))
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
    };
    assert!(
        code_of(&root.join("bin/volto/main.rs"))
            .iter()
            .any(|l| l.trim() == "#![forbid(unsafe_code)]")
    );
    assert!(
        code_of(&root.join("bin/bauta/main.rs"))
            .iter()
            .any(|l| l.trim() == "#![forbid(unsafe_code)]")
    );
    assert!(
        code_of(&root.join("lib.rs"))
            .iter()
            .any(|l| l.trim() == "#![deny(unsafe_code)]")
    );

    // `nwflow/src/` is the second FFI boundary: it denies `unsafe_op_in_unsafe_fn` and explains
    // every `unsafe` block, `unsafe fn`, `unsafe impl`, and `unsafe extern` block.
    let nwflow_src = repo_root().join("nwflow/src");
    assert!(
        code_of(&nwflow_src.join("lib.rs"))
            .iter()
            .any(|l| l.trim() == "#![deny(unsafe_op_in_unsafe_fn)]")
    );
    let mut nwflow_unexplained = Vec::new();
    for path in rust_files(&nwflow_src) {
        let relative = path
            .strip_prefix(repo_root())
            .expect("under repo root")
            .to_string_lossy()
            .replace('\\', "/");
        let text = read_text(&path);
        let raw: Vec<&str> = text.lines().collect();
        let code = scripts::code_lines(&text);
        for (index, line) in code.iter().enumerate() {
            let Some(line) = line else { continue };
            if !has_word(line, "unsafe") {
                continue;
            }
            // Function-pointer field types (`pub cb: unsafe extern "C" fn(...)`) are type
            // annotations, not unsafe operations or declarations.
            if line.contains(": unsafe extern \"C\" fn") {
                continue;
            }
            if !unsafe_line_is_explained(&raw, &code, index, line) {
                nwflow_unexplained.push(format!("{relative}:{}: {}", index + 1, line.trim()));
            }
        }
    }
    assert!(
        nwflow_unexplained.is_empty(),
        "`unsafe` in nwflow/src/ without a SAFETY comment or a # Safety section:\n{}",
        nwflow_unexplained.join("\n")
    );
}

/// Whether the `unsafe` keyword on `code[index]` carries a `# Safety` doc section (for `unsafe fn`
/// and `unsafe extern "C" fn`) or a `// SAFETY:` comment (for `unsafe` blocks, `unsafe impl`, and
/// `unsafe extern "C" {` blocks).
fn unsafe_line_is_explained(
    raw: &[&str],
    code: &[Option<String>],
    index: usize,
    line: &str,
) -> bool {
    let is_fn_item =
        line.contains("unsafe fn") || (line.contains("unsafe extern") && line.contains("fn "));
    if is_fn_item {
        return raw[..index]
            .iter()
            .rev()
            .take_while(|l| l.trim_start().starts_with("///") || l.trim_start().starts_with("#["))
            .any(|l| l.contains("# Safety"));
    }
    // Up through the lines of the same statement to the comment above it: stop at a line whose code
    // ends a previous statement.
    for back in (0..index).rev().take(20) {
        if raw[back].trim_start().starts_with("//") {
            if raw[back].contains("SAFETY") {
                return true;
            }
            continue;
        }
        match &code[back] {
            Some(previous)
                if previous.trim_end().ends_with(';') || previous.trim_end().ends_with('}') =>
            {
                break;
            }
            _ => {}
        }
    }
    false
}

#[test]
fn has_word_tells_the_keyword_from_the_lint() {
    assert!(has_word("let x = unsafe { f() };", "unsafe"));
    assert!(has_word("unsafe impl Send for X {}", "unsafe"));
    assert!(!has_word("#![deny(unsafe_code)]", "unsafe"));
    assert!(!has_word("not_unsafe()", "unsafe"));
    assert!(has_word("recv.received_reset().await", "received_reset"));
}
