//! The prose documentation is an accounted set, not a hope.
//!
//! `docs/` is the operator's copy of what the server does; this binary checks the parts of it a
//! machine can check.
//!
//! # The five gates
//!
//! 1. **Configuration keys are one set, counted from both ends.** Every key
//!    `script/config.example.toml` assigns -- live or commented as `#key = value` -- must appear in
//!    `docs/configuration.md`, and every key that page documents must exist in the example and be
//!    accepted by [`volto::config::Config`], whose `deny_unknown_fields` makes the second half a
//!    real question rather than a formality. The "Introduced in" table under
//!    `## Version compatibility` is held to the same set: every key has a row or is in the fixed
//!    list of v0.1.0 keys, and no row names a key the page does not document.
//! 2. **Numbers quoted from the crate are the crate's numbers.** A doc page quotes a constant as
//!    `` `IDENT` = value `` -- backticked SCREAMING_SNAKE identifier, ` = `, then the value -- and
//!    this gate reads those pairs back and compares them with the items themselves.
//! 3. **Anchors resolve.** Every `docs/<page>.md#<anchor>` named in `src/`, `tests/`, `script/` or
//!    the release workflows, and every `](...#anchor)` link inside `docs/` and `README.md`, has to
//!    name a heading that exists, judged by GitHub's own slug rules.
//! 4. **A procedure written twice is written once.** The manual installation appears in
//!    `docs/deployment.md`'s `## systemd` section and again in `script/masque.service`'s header
//!    comment, and the two command sequences have to be the same one. A value the pages state for a
//!    directive of that unit, such as `WatchdogSec=60`, is the value the unit sets.
//! 5. **A default written twice is written once.** The `# Default: X` line the example writes above
//!    each optional key and the Default column of the page's reference table are the same value,
//!    and so are that line and the value the key is set to under it, except for a key the example
//!    sets away from its default on purpose, named with its reason.
//!
//! The set those five read is itself accounted for. Every `*.md` under `docs/` is either in
//! `DOC_PAGES` or exempt by name in `EXEMPT`, so a page added without a decision fails here rather
//! than going unread, the way a new file under `src/` fails `it_log_lines` by default.
//!
//! # How each set is extracted, and why that way
//!
//! `docs/configuration.md` documents keys as **markdown table rows** under a section heading:
//! `## ` + a backticked table name, then rows whose first cell is the backticked key. So that is
//! what is read -- the first cell of a row, while a heading naming a table is in force. It is
//! deliberately not "every backticked lowercase word on the page": the prose names keys constantly,
//! in sentences *about* them, and the "Introduced in" table under `## Version compatibility` writes
//! them qualified (`` `[limits].connect_timeout` ``) for a different purpose. Reading rows under a
//! table heading picks up exactly the reference tables and nothing else.
//!
//! The example configuration is read with the convention the tests in `src/config/tests.rs`
//! describe: an optional key is written `#key = value` with the `#` hard against the key, and prose
//! is `# sentence` with a space. A value that spans lines (`[auth] users`) is taken to its closing
//! bracket.
//!
//! The semantic half stays a human's job (D104).
//!
//! # Floors
//!
//! Each gate asserts a minimum count before it asserts anything about what it found (D100's lesson:
//! a gate that extracts nothing must fail, never pass quietly).
//!
//! `tests/it_bounds.rs` measures the memory figures `docs/configuration.md` quotes, and nothing
//! here checks them: gate 2 reads only a constant quoted in the `` `IDENT` = value `` notation, and
//! a measured figure is not one.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: every `as`
// here widens a crate constant from `usize` to `u64`, which loses nothing on any target the crate
// builds for.
#![allow(clippy::as_conversions)]

#[path = "common/scripts.rs"]
mod scripts;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use scripts::{read_text, repo_root, rust_files};
use volto::config::Config;

/// The prose pages this binary reads.
///
/// Named rather than globbed: a page added to `docs/` should arrive with a decision about whether
/// these gates cover it, and an empty glob would be one more way for the whole file to pass without
/// asserting anything.
///
/// `index.md` is the manual's landing page (D105) and is read like the rest, so a link it writes to
/// a section of another page is held to the same promise. `docs/SUMMARY.md` is deliberately *not*
/// here; [`EXEMPT`] carries it and the reason. That the two lists together account for every `*.md`
/// under `docs/` is itself a test, [`every_page_under_docs_is_read_or_exempt_by_name`].
const DOC_PAGES: [&str; 5] = [
    "architecture.md",
    "bauta.md",
    "configuration.md",
    "deployment.md",
    "index.md",
];

/// Keys the example must document and the page must carry, at the very least.
///
/// The floor is what stops a parser that quietly stops matching -- a heading convention changed, a
/// table reflowed -- from comparing two empty sets and calling them equal.
const KEY_FLOOR: usize = 25;

/// Anchored references the tree must contain, at the very least.
const ANCHOR_FLOOR: usize = 10;

// ---------------------------------------------------------------------------
// Reading the tree
// ---------------------------------------------------------------------------

/// `docs/<name>`.
fn doc_path(name: &str) -> PathBuf {
    repo_root().join("docs").join(name)
}

/// Pages under `docs/` that are deliberately outside [`DOC_PAGES`].
///
/// `SUMMARY.md` is the book's table of contents rather than prose: it carries no anchors, quotes no
/// constants, and the chapter files it names are checked by the site crawl in
/// `.github/workflows/docs.yml`, which fails on a chapter that does not build. D104 records the
/// exemption.
const EXEMPT: [&str; 1] = ["SUMMARY.md"];

/// Every `*.md` under `docs/` is either read by these gates or exempt by name.
///
/// Both directions, because either one alone passes on an empty scan: a page on disk that no list
/// names, and a name on a list that no file answers to.
#[test]
fn every_page_under_docs_is_read_or_exempt_by_name() {
    let dir = repo_root().join("docs");
    let entries = fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", dir.display()));

    let mut pages = BTreeSet::new();
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.extension().is_some_and(|kind| kind == "md")
            && let Some(name) = path.file_name().and_then(|name| name.to_str())
        {
            pages.insert(name.to_owned());
        }
    }

    let accounted: BTreeSet<&str> = DOC_PAGES.into_iter().chain(EXEMPT).collect();

    let unread: Vec<&String> = pages
        .iter()
        .filter(|name| !accounted.contains(name.as_str()))
        .collect();
    assert!(
        unread.is_empty(),
        "these pages are under docs/ and no gate in this binary reads them: \
         {unread:?}. Add each to `DOC_PAGES`, or to `EXEMPT` with the reason a \
         decision recorded"
    );

    let missing: Vec<&str> = accounted
        .iter()
        .copied()
        .filter(|name| !pages.contains(*name))
        .collect();
    assert!(
        missing.is_empty(),
        "`DOC_PAGES` and `EXEMPT` name pages that are not under docs/: \
         {missing:?}. A renamed page leaves this list guarding nothing"
    );
}

/// The lines of a markdown file that are prose, numbered from one.
///
/// Fenced code blocks are dropped whole. They carry shell comments that start with `#`
/// (`deployment.md` has several), which a heading scanner would read as headings, and configuration
/// snippets that a link or constant scanner would read as claims the file is making.
fn prose_lines(text: &str) -> Vec<(usize, &str)> {
    let mut lines = Vec::new();
    let mut fenced = false;

    for (index, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if !fenced {
            lines.push((index + 1, line));
        }
    }

    lines
}

// ---------------------------------------------------------------------------
// Gate 1: the configuration keys
// ---------------------------------------------------------------------------

/// The key a line assigns, if it is a table-level assignment.
///
/// Column zero and a bare `lower_snake` name, which is what keeps the `{ username = ... }` entries
/// inside the example's `users` array -- indented, and inside a value besides -- from being read as
/// keys of the table they sit in. The same rule the tests in `src/config/tests.rs` use, for the
/// same reason.
fn assigned_key(line: &str) -> Option<&str> {
    let (name, _) = line.split_once(" = ")?;
    let plausible = !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_');
    plausible.then_some(name)
}

/// How many more brackets and braces `text` opens than it closes.
fn bracket_depth(text: &str) -> i32 {
    text.chars().fold(0, |depth, c| match c {
        '[' | '{' => depth + 1,
        ']' | '}' => depth - 1,
        _ => depth,
    })
}

/// A line of the example as code: `#key = value` is a commented key and is read without its `#`,
/// and `# sentence` is prose and is left as it is.
fn example_code(line: &str) -> &str {
    match line.strip_prefix('#') {
        Some(rest) if rest.starts_with(' ') || rest.is_empty() => line,
        Some(rest) => rest,
        None => line,
    }
}

/// What a `## ` heading of `docs/configuration.md` says about the table in force: `None` for a line
/// that is not such a heading, and for one that is, the table it names when it is written
/// `` ## `[table]` ``, or `None`.
fn heading_table(line: &str) -> Option<Option<String>> {
    let heading = line.strip_prefix("## ")?;
    Some(
        heading
            .trim()
            .strip_prefix("`[")
            .and_then(|rest| rest.strip_suffix("]`"))
            .map(str::to_owned),
    )
}

/// Every key `script/config.example.toml` assigns, with the text of its value.
///
/// Commented keys are included: the file writes an optional key as `#key = value` precisely so the
/// operator can read the default, so a key that is only ever commented is still a key the page has
/// to document. A value that spans lines is taken to the line that closes its brackets, comments
/// and all -- a comment inside a TOML array is still a comment, so the collected text stays
/// parseable.
fn example_keys() -> BTreeMap<(String, String), String> {
    let path = repo_root().join("script/config.example.toml");
    let text = read_text(&path);
    let lines: Vec<&str> = text.lines().collect();

    let mut keys = BTreeMap::new();
    let mut table = String::new();
    let mut index = 0;

    while index < lines.len() {
        let code = example_code(lines[index]);

        if let Some(name) = code
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            table = name.to_owned();
            index += 1;
            continue;
        }

        let Some(key) = assigned_key(code) else {
            index += 1;
            continue;
        };
        let (_, first) = code.split_once(" = ").expect("assigned_key found one");

        let mut value = first.to_owned();
        let mut depth = bracket_depth(first);
        while depth > 0 {
            index += 1;
            let continuation = lines
                .get(index)
                .unwrap_or_else(|| panic!("{key} in the example has an unclosed value"));
            value.push('\n');
            value.push_str(continuation);
            depth += bracket_depth(continuation);
        }

        assert!(
            !table.is_empty(),
            "{key} in the example sits outside any table"
        );
        keys.insert((table.clone(), key.to_owned()), value);
        index += 1;
    }

    keys
}

/// Every key `docs/configuration.md` documents, as `(table, key)`.
///
/// Rows of the reference table under each `` ## `[table]` `` heading, and nothing else -- see the
/// module documentation for why that is the right extraction for this page.
fn documented_keys() -> BTreeSet<(String, String)> {
    let text = read_text(&doc_path("configuration.md"));
    let mut keys = BTreeSet::new();
    let mut table: Option<String> = None;

    for (_, line) in prose_lines(&text) {
        if let Some(heading) = heading_table(line) {
            table = heading;
            continue;
        }

        let (Some(table), Some(rest)) = (table.as_ref(), line.strip_prefix("| `")) else {
            continue;
        };
        let Some((key, _)) = rest.split_once('`') else {
            continue;
        };
        if !key.is_empty() && key.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
            keys.insert((table.clone(), key.to_owned()));
        }
    }

    keys
}

/// The example's keys and the page's keys are one set, and that set parses.
///
/// Both directions, because they fail differently. A key the example ships and the page omits is a
/// setting an operator can only find by reading the shipped file; a key the page documents and the
/// example does not have is advice about a key that may not exist at all -- which is why the
/// documented set is also assembled into a TOML document and handed to the deserializer, where
/// `deny_unknown_fields` answers that question directly rather than by transitivity through the
/// example.
#[test]
fn every_configuration_key_is_documented_and_every_documented_key_parses() {
    let example = example_keys();
    let documented = documented_keys();

    assert!(
        example.len() >= KEY_FLOOR,
        "only {} keys found in script/config.example.toml; the reader is broken, \
         not the file",
        example.len()
    );
    assert!(
        documented.len() >= KEY_FLOOR,
        "only {} keys found in docs/configuration.md; the reader is broken, not \
         the page",
        documented.len()
    );

    let shipped: BTreeSet<(String, String)> = example.keys().cloned().collect();
    let undocumented: Vec<String> = shipped
        .difference(&documented)
        .map(|(table, key)| format!("[{table}].{key}"))
        .collect();
    assert!(
        undocumented.is_empty(),
        "script/config.example.toml ships keys docs/configuration.md does not \
         document: {undocumented:?}"
    );

    let invented: Vec<String> = documented
        .difference(&shipped)
        .map(|(table, key)| format!("[{table}].{key}"))
        .collect();
    assert!(
        invented.is_empty(),
        "docs/configuration.md documents keys script/config.example.toml does \
         not ship: {invented:?}"
    );

    // Built from the documented set rather than from the example, so that what the deserializer
    // judges is what the page told the operator to write.
    let mut document = String::new();
    let mut current: Option<&str> = None;
    for (table, key) in &documented {
        if current != Some(table.as_str()) {
            document.push_str(&format!("[{table}]\n"));
            current = Some(table);
        }
        let value = example
            .get(&(table.clone(), key.clone()))
            .unwrap_or_else(|| panic!("[{table}].{key} has no value in the example"));
        // The example's `obfuscation_key` is a placeholder the server refuses, so that no copy of
        // the file carries a usable key. A value of the right form, base64 of 32 zero bytes, stands
        // in for it.
        let value = if (table.as_str(), key.as_str()) == ("server", "obfuscation_key") {
            "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\""
        } else {
            value.as_str()
        };
        document.push_str(&format!("{key} = {value}\n"));
    }

    let config: Config = toml::from_str(&document).unwrap_or_else(|error| {
        panic!("the keys docs/configuration.md documents must parse: {error}\n{document}")
    });
    assert_eq!(
        config.auth.users.len(),
        1,
        "the document assembled from the documented keys must carry the \
         example's values, not defaults"
    );
}

/// The keys that existed in v0.1.0, as `[table].key`.
///
/// `docs/configuration.md` gives these no row in its "Introduced in" table and covers them with one
/// sentence instead. The list is fixed: the history cannot be read at test time, and a key added
/// later belongs in a row.
const KEYS_IN_V0_1_0: [&str; 22] = [
    "[server].listen",
    "[server].cert",
    "[server].key",
    "[server].alpn",
    "[server].shutdown_grace",
    "[auth].users",
    "[limits].udp_session_timeout",
    "[limits].max_targets_per_conn",
    "[limits].max_connections",
    "[limits].max_streams_bidi",
    "[limits].max_idle_timeout",
    "[limits].keep_alive_interval",
    "[limits].initial_mtu",
    "[limits].mtu_discovery",
    "[limits].congestion_control",
    "[limits].initial_rtt_ms",
    "[security].allow_private_networks",
    "[security].denied_ports",
    "[security].unanswered_packet_budget",
    "[security].max_auth_failures",
    "[log].level",
    "[log].keylog",
];

/// The sentence that covers [`KEYS_IN_V0_1_0`] on the page.
const V0_1_0_BASELINE: &str = "Everything else has been there since v0.1.0.";

/// Every documented key has a row in the "Introduced in" table or is one of [`KEYS_IN_V0_1_0`], and
/// every key the table or the list names is documented.
///
/// A rollback past a key's release refuses the whole file, which is the reason the table exists, so
/// a key added without a row is the case it warns about. The version numbers in the rows are not
/// checked.
#[test]
fn the_introduced_in_table_accounts_for_every_key() {
    let text = read_text(&doc_path("configuration.md"));
    let section = text
        .split_once("\n## Version compatibility\n")
        .expect("docs/configuration.md has a `## Version compatibility` section")
        .1;
    assert!(
        section.contains(V0_1_0_BASELINE),
        "docs/configuration.md no longer says {V0_1_0_BASELINE:?} under \
         `## Version compatibility`, which is what KEYS_IN_V0_1_0 stands for"
    );

    // The first cell of each row under the `| Key | Introduced in |` header, where each backticked
    // span is one key.
    let rows: BTreeSet<String> = section
        .lines()
        .skip_while(|line| !line.starts_with("| Key | Introduced in |"))
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .filter_map(|row| row.split('|').nth(1))
        .flat_map(|cell| cell.split('`').skip(1).step_by(2))
        .map(str::to_owned)
        .collect();
    assert!(
        !rows.is_empty(),
        "no rows found under `| Key | Introduced in |` in docs/configuration.md; \
         the reader is broken, not the page"
    );

    let documented: BTreeSet<String> = documented_keys()
        .into_iter()
        .map(|(table, key)| format!("[{table}].{key}"))
        .collect();
    let baseline: BTreeSet<String> = KEYS_IN_V0_1_0.iter().map(|key| (*key).to_owned()).collect();

    let missing: Vec<&String> = documented
        .iter()
        .filter(|key| !rows.contains(*key) && !baseline.contains(*key))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/configuration.md documents keys that have no row in the \"Introduced \
         in\" table under `## Version compatibility`; add a row with the release \
         that introduced each: {missing:?}"
    );

    let twice: Vec<&String> = rows.intersection(&baseline).collect();
    assert!(
        twice.is_empty(),
        "the \"Introduced in\" table has rows for keys KEYS_IN_V0_1_0 in this file \
         says were there in v0.1.0: {twice:?}"
    );

    let unknown: Vec<&String> = rows
        .union(&baseline)
        .filter(|key| !documented.contains(*key))
        .collect();
    assert!(
        unknown.is_empty(),
        "the \"Introduced in\" table in docs/configuration.md or KEYS_IN_V0_1_0 in \
         this file names keys the page's reference tables do not document: {unknown:?}"
    );
}

// ---------------------------------------------------------------------------
// Gate 2: the constants the pages quote
// ---------------------------------------------------------------------------

/// The constants a doc page may quote, and what they actually are.
///
/// Every one of these is `pub` for this reason as much as any other: a number an operator reads in
/// `docs/` is part of the interface, so the item behind it is too. A page that quotes an identifier
/// missing from this table fails as loudly as one that quotes a wrong value -- otherwise a renamed
/// constant would simply stop being checked.
///
/// Read in the other direction as well, by
/// [`the_table_names_no_constant_the_pages_stopped_quoting`]: an entry no page
/// quotes any more is guarding nothing, so it comes out.
fn crate_constants() -> BTreeMap<&'static str, (u64, Dimension)> {
    BTreeMap::from([
        ("SEND_WINDOW", (volto::quic::SEND_WINDOW, Dimension::Bytes)),
        ("ANSWER_ROOM", (volto::h3api::ANSWER_ROOM, Dimension::Bytes)),
        ("FD_HEADROOM", (volto::quic::FD_HEADROOM, Dimension::Count)),
        (
            "MAX_PEER_UNI_STREAMS",
            (
                u64::from(volto::quic::MAX_PEER_UNI_STREAMS),
                Dimension::Count,
            ),
        ),
        (
            "INITIAL_BIDI_STREAMS",
            (
                u64::from(volto::quic::INITIAL_BIDI_STREAMS),
                Dimension::Count,
            ),
        ),
        (
            "INITIAL_CONNECTION_RECEIVE_WINDOW",
            (
                volto::quic::INITIAL_CONNECTION_RECEIVE_WINDOW.into_inner(),
                Dimension::Bytes,
            ),
        ),
        (
            "CONNECTION_RECEIVE_WINDOW",
            (
                volto::quic::CONNECTION_RECEIVE_WINDOW.into_inner(),
                Dimension::Bytes,
            ),
        ),
        (
            "STREAM_RECEIVE_WINDOW",
            (
                volto::quic::STREAM_RECEIVE_WINDOW.into_inner(),
                Dimension::Bytes,
            ),
        ),
        (
            "MASKED_STREAM_RECEIVE_WINDOW",
            (
                volto::quic::MASKED_STREAM_RECEIVE_WINDOW.into_inner(),
                Dimension::Bytes,
            ),
        ),
        (
            "UNACCEPTED_CONNECTIONS",
            (volto::quic::UNACCEPTED_CONNECTIONS as u64, Dimension::Count),
        ),
        (
            "UNACCEPTED_BUFFER",
            (volto::quic::UNACCEPTED_BUFFER, Dimension::Bytes),
        ),
        (
            "UNACCEPTED_BUFFER_TOTAL",
            (volto::quic::UNACCEPTED_BUFFER_TOTAL, Dimension::Bytes),
        ),
        (
            "UNAUTHENTICATED_RECEIVE_BUDGET",
            (
                volto::quic::UNAUTHENTICATED_RECEIVE_BUDGET,
                Dimension::Bytes,
            ),
        ),
        (
            "UNAUTHENTICATED_RECEIVE_TOTAL",
            (volto::quic::UNAUTHENTICATED_RECEIVE_TOTAL, Dimension::Bytes),
        ),
        (
            "UNAUTHENTICATED_RECEIVE_FLOOR",
            (volto::quic::UNAUTHENTICATED_RECEIVE_FLOOR, Dimension::Bytes),
        ),
        (
            "UNAUTHENTICATED_FRAME_CHARGE",
            (volto::quic::UNAUTHENTICATED_FRAME_CHARGE, Dimension::Bytes),
        ),
        (
            "UNAUTHENTICATED_DATAGRAM_CHARGE",
            (
                volto::quic::UNAUTHENTICATED_DATAGRAM_CHARGE,
                Dimension::Bytes,
            ),
        ),
        (
            "UNAUTHENTICATED_CLOSING_PERIOD",
            millis(volto::quic::UNAUTHENTICATED_CLOSING_PERIOD),
        ),
        (
            "MAX_FIELD_SECTION_SIZE",
            (volto::h3api::MAX_FIELD_SECTION_SIZE, Dimension::Bytes),
        ),
        (
            "HEADERS_BUFFER_BUDGET",
            (volto::h3::HEADERS_BUFFER_BUDGET as u64, Dimension::Bytes),
        ),
        (
            "READ_AHEAD_CHUNKS",
            (volto::h3api::READ_AHEAD_CHUNKS as u64, Dimension::Count),
        ),
        (
            "EARLY_DATAGRAMS",
            (
                volto::h3::connection::EARLY_DATAGRAMS as u64,
                Dimension::Count,
            ),
        ),
        (
            "CONNECTION_UNANSWERED_MULTIPLIER",
            (
                u64::from(volto::tunnel::CONNECTION_UNANSWERED_MULTIPLIER),
                Dimension::Count,
            ),
        ),
        (
            "RELAY_BUF_SIZE",
            (volto::tunnel::tcp::RELAY_BUF_SIZE as u64, Dimension::Bytes),
        ),
        (
            "RELAY_BLOCK_SIZE",
            (
                volto::tunnel::tcp::RELAY_BLOCK_SIZE as u64,
                Dimension::Bytes,
            ),
        ),
        (
            "RECV_BLOCK_SIZE",
            (volto::tunnel::udp::RECV_BLOCK_SIZE as u64, Dimension::Bytes),
        ),
        (
            "INBOUND_QUEUE_DEPTH",
            (
                volto::h3::connection::INBOUND_QUEUE_DEPTH as u64,
                Dimension::Count,
            ),
        ),
        (
            "EARLY_DATAGRAM_HOLD",
            millis(volto::h3::connection::EARLY_DATAGRAM_HOLD),
        ),
        (
            "PEER_SETTINGS_WAIT",
            millis(volto::h3::connection::PEER_SETTINGS_WAIT),
        ),
        ("HOLD_LIFETIME", millis(volto::gate::HOLD_LIFETIME)),
        (
            "BLACK_HOLE_COOLDOWN",
            millis(volto::quic::BLACK_HOLE_COOLDOWN),
        ),
        (
            "HOLD_FLIGHTS",
            (volto::gate::HOLD_FLIGHTS as u64, Dimension::Count),
        ),
        (
            "HOLD_TOTAL_BYTES",
            (volto::gate::HOLD_TOTAL_BYTES as u64, Dimension::Bytes),
        ),
        (
            "CONNECT_ATTEMPT_DELAY",
            millis(volto::tunnel::CONNECT_ATTEMPT_DELAY),
        ),
        (
            "REMEMBERED_ATTEMPT_DELAY",
            millis(volto::tunnel::REMEMBERED_ATTEMPT_DELAY),
        ),
        (
            "SINGLE_ADDRESS_RETRY_DELAY",
            millis(volto::tunnel::SINGLE_ADDRESS_RETRY_DELAY),
        ),
        (
            "MAX_ATTEMPTS_IN_FLIGHT",
            (
                volto::tunnel::MAX_ATTEMPTS_IN_FLIGHT as u64,
                Dimension::Count,
            ),
        ),
        (
            "SLOW_ADDRESS_LIFETIME",
            millis(volto::tunnel::SLOW_ADDRESS_LIFETIME),
        ),
        (
            "SLOW_ADDRESS_CAPACITY",
            (
                volto::tunnel::SLOW_ADDRESS_CAPACITY as u64,
                Dimension::Count,
            ),
        ),
        (
            "CLOSE_FLUSH_TIMEOUT",
            millis(volto::shutdown::CLOSE_FLUSH_TIMEOUT),
        ),
        ("EXIT_SLACK", millis(volto::shutdown::EXIT_SLACK)),
        (
            "DEFAULT_UDP_SESSION_TIMEOUT",
            (
                volto::config::DEFAULT_UDP_SESSION_TIMEOUT * 1000,
                Dimension::Time,
            ),
        ),
        (
            "DEFAULT_SOCKET_RECV_BUFFER",
            (
                volto::config::DEFAULT_SOCKET_RECV_BUFFER as u64,
                Dimension::Bytes,
            ),
        ),
        (
            "DEFAULT_SOCKET_SEND_BUFFER",
            (
                volto::config::DEFAULT_SOCKET_SEND_BUFFER as u64,
                Dimension::Bytes,
            ),
        ),
    ])
}

/// A time constant as the table holds it: whole milliseconds.
fn millis(duration: std::time::Duration) -> (u64, Dimension) {
    let millis = u64::try_from(duration.as_millis()).expect("a constant fits in u64 ms");
    (millis, Dimension::Time)
}

/// What a constant counts, which decides the unit words a quote of it may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dimension {
    Bytes,
    /// Held in milliseconds, whatever unit the constant is declared in.
    Time,
    /// Streams, chunks, descriptors or a multiplier: no unit at all.
    Count,
}

/// The units a quoted value may carry, the dimension each belongs to, and what each one multiplies
/// by to reach the unit the table holds it in.
///
/// A time is quoted in `s` or `ms`. A quote in minutes, or a bare number, names another number, so
/// those words are not units here and fail the gate.
const UNITS: [(&str, Dimension, u64); 8] = [
    ("B", Dimension::Bytes, 1),
    ("KiB", Dimension::Bytes, 1024),
    ("MiB", Dimension::Bytes, 1024 * 1024),
    ("GiB", Dimension::Bytes, 1024 * 1024 * 1024),
    ("kB", Dimension::Bytes, 1_000),
    ("MB", Dimension::Bytes, 1_000_000),
    ("ms", Dimension::Time, 1),
    ("s", Dimension::Time, 1_000),
];

/// The words the pages write after a unitless number, which are prose rather than a unit. Any other
/// word after a number fails the gate.
const NOUNS: [&str; 8] = [
    "of",
    "chunks",
    "descriptors",
    "times",
    "concurrent",
    "in",
    "entries",
    "handshakes",
];

/// The number a quote carries and the word after it, which may be empty.
///
/// `None` when what follows ` = ` is not a number at all, which is how prose that happens to put an
/// equals sign after a backticked word stays prose.
fn quoted_value(rest: &str) -> Option<(u64, String)> {
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '_' || *c == ',')
        .collect();
    let number: u64 = digits.replace(['_', ','], "").parse().ok()?;

    let tail = rest[digits.len()..].strip_prefix(' ').unwrap_or("");
    let word: String = tail
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();

    Some((number, word))
}

/// The value a quote of `number` followed by `word` states for a constant of `dimension`, in the
/// constant's own unit, or why the word does not fit it.
fn value_in_own_unit(number: u64, word: &str, dimension: Dimension) -> Result<u64, String> {
    match UNITS.iter().find(|(unit, _, _)| *unit == word) {
        Some((_, unit_dimension, multiplier)) if *unit_dimension == dimension => {
            Ok(number * multiplier)
        }
        Some((unit, unit_dimension, _)) => Err(format!(
            "`{unit}` is a unit of {unit_dimension:?}, and the constant is in {dimension:?}"
        )),
        None if dimension == Dimension::Time => Err(format!(
            "a time is quoted in `s` or `ms`, and this quote is followed by {word:?}"
        )),
        None if word.is_empty() || NOUNS.contains(&word) => Ok(number),
        None => Err(format!(
            "`{word}` is neither a unit nor one of the words {NOUNS:?}"
        )),
    }
}

/// One `` `IDENT` = value `` quote, and where it was found.
struct Quote {
    /// The source's path relative to the repository root.
    source: String,
    line: usize,
    name: String,
    number: u64,
    /// The word after the number: a unit, a noun, or nothing.
    word: String,
}

/// Every constant quote on the doc pages and in the example configuration.
///
/// The example is read too, and not only the pages: it is the file that lands on the host and the
/// one most operators read, so a number it quotes from the crate has to be the crate's number for
/// the same reason a page's does. `prose_lines` drops fenced blocks, of which a TOML file has none,
/// so every line of it is read.
fn quotes() -> Vec<Quote> {
    let mut found = Vec::new();

    let sources = DOC_PAGES
        .map(doc_path)
        .into_iter()
        .chain([repo_root().join("script/config.example.toml")]);

    for source in sources {
        let named = if source.extension().is_some_and(|kind| kind == "toml") {
            "script/config.example.toml".to_owned()
        } else {
            let name = DOC_PAGES
                .into_iter()
                .find(|name| source.ends_with(name))
                .expect("every markdown source is one of DOC_PAGES");
            format!("docs/{name}")
        };
        let text = read_text(&source);
        for (line, content) in prose_lines(&text) {
            let mut rest = content;
            while let Some(open) = rest.find('`') {
                let after_open = &rest[open + 1..];
                let Some(close) = after_open.find('`') else {
                    break;
                };
                let name = &after_open[..close];
                let tail = &after_open[close + 1..];

                let screaming = !name.is_empty()
                    && name.starts_with(|c: char| c.is_ascii_uppercase())
                    && name
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
                if screaming
                    && let Some(value) = tail.strip_prefix(" = ")
                    && let Some((number, word)) = quoted_value(value)
                {
                    found.push(Quote {
                        source: named.clone(),
                        line,
                        name: name.to_owned(),
                        number,
                        word,
                    });
                }

                rest = tail;
            }
        }
    }

    found
}

/// Every number a doc page quotes from the crate is the crate's number.
///
/// The notation is one thing and only one thing: a backticked SCREAMING_SNAKE identifier, ` = `,
/// then the value, optionally with a unit. That is what makes the claim checkable at all -- prose
/// can say "sixteen" and "64 KiB" in as many ways as it likes, but a quote of a *constant* has one
/// spelling, and this gate is what keeps a value from drifting away from the item it names.
#[test]
fn every_constant_quoted_in_the_docs_matches_the_crate() {
    let constants = crate_constants();
    let quotes = quotes();

    for quote in &quotes {
        let Quote {
            source,
            line,
            name,
            number,
            word,
        } = quote;
        let (actual, dimension) = constants.get(name.as_str()).unwrap_or_else(|| {
            panic!(
                "{source}:{line} quotes `{name}`, which is not a constant this \
                 gate knows; add it to `crate_constants` or fix the name"
            )
        });
        let value = value_in_own_unit(*number, word, *dimension).unwrap_or_else(|reason| {
            panic!("{source}:{line} quotes `{name}` = {number} {word}: {reason}")
        });
        assert_eq!(
            value, *actual,
            "{source}:{line} says `{name}` = {number} {word}, which is {value}, and \
             the crate says {actual}"
        );
    }
}

/// And an entry in the table that no page quotes any more is guarding nothing.
///
/// It asserts rather than reports, because a reporting test that cannot fail is a probe that
/// asserts nothing, which is the standard this file applies everywhere else.
#[test]
fn the_table_names_no_constant_the_pages_stopped_quoting() {
    let quoted: BTreeSet<String> = quotes().into_iter().map(|quote| quote.name).collect();

    let unquoted: Vec<&str> = crate_constants()
        .into_keys()
        .filter(|name| !quoted.contains(*name))
        .collect();

    assert!(
        unquoted.is_empty(),
        "`crate_constants` is the constants a doc page *may* quote, and no page \
         quotes these any more: {unquoted:?}. Drop the row, or put the quote back \
         on the page that lost it"
    );
}

// ---------------------------------------------------------------------------
// Gate 3: the anchors
// ---------------------------------------------------------------------------

/// GitHub's heading slug for `heading`.
///
/// Lowercased, formatting characters dropped, spaces hyphenated: `` ## `[log]` `` becomes `log` and
/// `### ACME with DNS-01` becomes `acme-with-dns-01`, which is what the links in these pages are
/// written against.
fn slug(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_')
        .map(|c| if c == ' ' { '-' } else { c })
        .collect()
}

/// Every anchor a markdown file offers, GitHub's duplicate suffixes included.
fn anchors_of(path: &Path) -> BTreeSet<String> {
    let text = read_text(path);
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut anchors = BTreeSet::new();

    for (_, line) in prose_lines(&text) {
        let hashes = line.chars().take_while(|c| *c == '#').count();
        if hashes == 0 || hashes > 6 || !line[hashes..].starts_with(' ') {
            continue;
        }
        let base = slug(&line[hashes..]);
        if base.is_empty() {
            continue;
        }
        let count = seen.entry(base.clone()).or_insert(0);
        anchors.insert(if *count == 0 {
            base.clone()
        } else {
            format!("{base}-{count}")
        });
        *count += 1;
    }

    anchors
}

/// One `<page>#<anchor>` reference, and where it was written.
struct Reference {
    source: String,
    page: String,
    anchor: String,
}

/// The files outside `src/` and `tests/` whose comments point at a doc section: every file in
/// `script/`, which ships in the release tarball and keeps one line per key or directive plus a
/// pointer (R8-D3), the two workflows that build that tarball, and the workflow that releases
/// `bauta`.
fn asset_files() -> Vec<PathBuf> {
    let root = repo_root();
    let mut files: Vec<PathBuf> = fs::read_dir(root.join("script"))
        .expect("script/ must be readable")
        .map(|entry| entry.expect("an entry of script/").path())
        .filter(|path| path.is_file())
        .collect();
    files.sort();
    files.extend(
        [
            ".github/workflows/release.yml",
            ".github/workflows/cross.yml",
            ".github/workflows/bauta-release.yml",
        ]
        .map(|path| root.join(path)),
    );
    files
}

/// The `docs/<page>.md#<anchor>` references written in `src/`, `tests/` and [`asset_files`].
///
/// A comment that points a reader at a section is a promise like any other, and the one thing about
/// it a machine can check is that the section is still there.
fn code_references() -> Vec<Reference> {
    let root = repo_root();
    let mut found = Vec::new();

    let files = ["src", "tests"]
        .into_iter()
        .flat_map(|directory| rust_files(&root.join(directory)))
        .chain(asset_files());

    for file in files {
        let text = read_text(&file);
        let source = file
            .strip_prefix(&root)
            .unwrap_or(&file)
            .display()
            .to_string();

        for (number, line) in text.lines().enumerate() {
            for (page, anchor) in page_anchors_in(line) {
                found.push(Reference {
                    source: format!("{source}:{}", number + 1),
                    page,
                    anchor,
                });
            }
        }
    }

    found
}

/// The `docs/<page>.md#<anchor>` references in `line`, each as the page and the anchor.
///
/// The page name is the run of letters, digits, `-`, `_` and `/` after `docs/`, and `.md#` must
/// follow it at once. A `docs/` that names a page with no anchor is skipped, so its name never
/// runs on to the `.md#` of a later reference on the same line.
fn page_anchors_in(line: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find("docs/") {
        let tail = &rest[at + "docs/".len()..];
        let page_end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/')))
            .unwrap_or(tail.len());
        let page = &tail[..page_end];
        if let Some(after) = tail[page_end..].strip_prefix(".md#") {
            let anchor: String = after
                .chars()
                .take_while(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_')
                })
                .collect();
            if !page.is_empty() && !anchor.is_empty() {
                found.push((format!("docs/{page}.md"), anchor));
            }
        }
        rest = tail;
    }
    found
}

/// A markdown link whose text names a page under docs/ is read by its URL alone.
///
/// The text of the link names the page with no anchor, and the URL names it with one. The reader
/// once took everything from the first `docs/` to the first `.md#` as the page name, and so read
/// `bauta.md](https://...docs/bauta` as a page.
#[test]
fn a_link_whose_text_names_a_page_is_read_by_its_url() {
    assert_eq!(
        page_anchors_in(
            "[docs/bauta.md](https://github.com/vcarus/volto/blob/main/docs/bauta.md#the-release-archive)"
        ),
        [("docs/bauta.md".to_owned(), "the-release-archive".to_owned())]
    );
    assert_eq!(
        page_anchors_in("docs/configuration.md#ranges-refused-unless-allow_private_networks-is-on"),
        [(
            "docs/configuration.md".to_owned(),
            "ranges-refused-unless-allow_private_networks-is-on".to_owned()
        )]
    );
}

/// The `](...#anchor)` links the documentation writes to itself.
fn link_references() -> Vec<Reference> {
    let root = repo_root();
    let mut found = Vec::new();

    let pages: Vec<(String, PathBuf)> =
        std::iter::once(("README.md".to_owned(), root.join("README.md")))
            .chain(DOC_PAGES.map(|page| (format!("docs/{page}"), doc_path(page))))
            .collect();

    for (name, path) in pages {
        let text = read_text(&path);
        for (number, line) in prose_lines(&text) {
            let mut rest = line;
            while let Some(at) = rest.find("](") {
                let tail = &rest[at + 2..];
                let Some((target, after)) = tail.split_once(')') else {
                    break;
                };
                rest = after;

                let Some((file, anchor)) = target.split_once('#') else {
                    continue;
                };
                if anchor.is_empty() {
                    continue;
                }
                // A link with no file part points inside the page it is on; one with a file part is
                // relative to that page's directory.
                let page = match file {
                    "" => name.clone(),
                    other if other.ends_with(".md") => {
                        let directory = name.rsplit_once('/').map_or("", |(head, _)| head);
                        match (directory, other.strip_prefix("docs/")) {
                            ("", Some(inside)) => format!("docs/{inside}"),
                            ("", _) => other.to_owned(),
                            (directory, _) => format!("{directory}/{other}"),
                        }
                    }
                    _ => continue,
                };
                found.push(Reference {
                    source: format!("{name}:{number}"),
                    page,
                    anchor: anchor.to_owned(),
                });
            }
        }
    }

    found
}

/// Every anchored reference in the tree names a heading that exists.
#[test]
fn every_documentation_anchor_resolves() {
    let root = repo_root();
    let mut references = code_references();
    references.extend(link_references());

    assert!(
        references.len() >= ANCHOR_FLOOR,
        "only {} anchored references found; the reader is broken, not the tree",
        references.len()
    );

    // Every page a reference names has to be one this gate reads, so a link to a page outside
    // `DOC_PAGES` is a failure rather than a silent pass.
    let mut anchors: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    anchors.insert("README.md", anchors_of(&root.join("README.md")));
    for page in DOC_PAGES {
        anchors.insert(page, anchors_of(&doc_path(page)));
    }

    for reference in &references {
        let page = reference
            .page
            .strip_prefix("docs/")
            .unwrap_or(&reference.page);
        let known = anchors.get(page).unwrap_or_else(|| {
            panic!(
                "{} points at {}#{}, which is not a page this gate reads",
                reference.source, reference.page, reference.anchor
            )
        });
        assert!(
            known.contains(&reference.anchor),
            "{} points at {}#{}, which is not a heading there; it has {known:?}",
            reference.source,
            reference.page,
            reference.anchor
        );
    }
}

/// Checks that `relative` exists under `base` with exact case on every path component, even on a
/// case-insensitive filesystem such as macOS APFS.
fn path_exists_exact_case(base: &Path, relative: &str) -> bool {
    let mut current = base.to_path_buf();
    for component in Path::new(relative).components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !current.pop() {
                    return false;
                }
            }
            std::path::Component::Normal(want) => {
                let Ok(entries) = fs::read_dir(&current) else {
                    return false;
                };
                let found = entries
                    .filter_map(Result::ok)
                    .any(|entry| entry.file_name() == want);
                if !found {
                    return false;
                }
                current.push(want);
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return false,
        }
    }
    current.exists()
}

/// Every relative local Markdown link (anchored or unanchored, including images and assets) in
/// `README.md`, `docs/SUMMARY.md`, and every `DOC_PAGES` entry resolves to a real file with exact
/// case on every path segment.
#[test]
fn every_relative_markdown_link_resolves_with_exact_case() {
    let root = repo_root();
    let mut pages: Vec<(String, PathBuf)> = vec![
        ("README.md".to_owned(), root.join("README.md")),
        ("docs/SUMMARY.md".to_owned(), doc_path("SUMMARY.md")),
    ];
    for page in DOC_PAGES {
        pages.push((format!("docs/{page}"), doc_path(page)));
    }

    let mut checked = 0usize;
    let mut broken = Vec::new();
    for (name, path) in pages {
        let base = path.parent().expect("doc page has a parent directory");
        let text = read_text(&path);
        for (number, line) in prose_lines(&text) {
            let mut rest = line;
            while let Some(at) = rest.find("](") {
                let tail = &rest[at + 2..];
                let Some((raw_target, after)) = tail.split_once(')') else {
                    break;
                };
                rest = after;
                let target = raw_target.trim();
                // Skip external URLs, mailto links, and same-page fragment links.
                if target.is_empty()
                    || target.starts_with('#')
                    || target.starts_with("http://")
                    || target.starts_with("https://")
                    || target.starts_with("mailto:")
                {
                    continue;
                }
                let file_part = target.split('#').next().unwrap_or(target);
                let file_part = file_part.split('?').next().unwrap_or(file_part);
                if file_part.is_empty() {
                    continue;
                }
                checked += 1;
                if !path_exists_exact_case(base, file_part) {
                    broken.push(format!("{name}:{number} -> `{raw_target}`"));
                }
            }
        }
    }

    assert!(
        checked >= 20,
        "only {checked} relative markdown links checked; the reader is broken"
    );
    assert!(
        broken.is_empty(),
        "relative markdown links with missing or wrong-case target:\n{}",
        broken.join("\n")
    );
}

/// Every `bauta` configuration key in `src/client/config.rs` is documented in `docs/bauta.md`, and
/// every documented key parses cleanly through `volto::client::Config::load` (using
/// `datapath = "socket"` so Linux CI validates the exact same TOML).
#[test]
fn bauta_config_keys_match_bauta_md() {
    let bauta_md = read_text(&doc_path("bauta.md"));
    let start = bauta_md
        .find("\n## The configuration file\n")
        .expect("docs/bauta.md carries `## The configuration file`");
    let section = &bauta_md[start + 1..];
    let mut doc_keys = BTreeSet::new();
    let mut doc_defaults = BTreeMap::new();
    for line in section.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            continue;
        }
        let cells: Vec<&str> = trimmed.splitn(5, '|').collect();
        let [_, first_cell, _, default_cell, ..] = cells.as_slice() else {
            continue;
        };
        let cell = first_cell.trim();
        let Some(key) = cell.strip_prefix('`').and_then(|s| s.strip_suffix('`')) else {
            continue;
        };
        if key.contains('.') {
            doc_keys.insert(key.to_owned());
            doc_defaults.insert(key.to_owned(), default_cell.trim().to_owned());
        }
    }
    assert!(
        doc_keys.len() >= 16,
        "only {} keys found in docs/bauta.md; the table parser is broken: {doc_keys:?}",
        doc_keys.len()
    );

    // Extract the serde struct fields from `src/client/config.rs` for the five config tables.
    let config_rs = read_text(&repo_root().join("src/client/config.rs"));
    let tables = [
        ("Server", "server"),
        ("Auth", "auth"),
        ("Socks5", "socks5"),
        ("Surge", "surge"),
        ("Log", "log"),
    ];
    let mut code_keys = BTreeSet::new();
    for (struct_name, table_name) in tables {
        let header = format!("struct {struct_name} {{");
        let pos = config_rs
            .find(&header)
            .unwrap_or_else(|| panic!("src/client/config.rs has no `{header}`"));
        let body = &config_rs[pos + header.len()..];
        let end = body
            .find("\n}")
            .unwrap_or_else(|| panic!("unclosed `struct {struct_name}` in src/client/config.rs"));
        for line in body[..end].lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
                continue;
            }
            if let Some((field, _)) = trimmed.split_once(':') {
                let field = field.trim().trim_start_matches("pub ").trim();
                if !field.is_empty() {
                    code_keys.insert(format!("{table_name}.{field}"));
                }
            }
        }
    }

    assert_eq!(
        doc_keys, code_keys,
        "docs/bauta.md configuration keys and src/client/config.rs fields differ"
    );

    // Build two complete TOMLs exercising every documented key (one per mutually exclusive
    // certificate fingerprint key) and validate both through `volto::client::Config::load`.
    let ech = volto::tls::EchKey::generate("public.example", 7, 0)
        .expect("generate ECH key")
        .config_list_base64();
    let fp = "00".repeat(32);
    let obf = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let make_toml = |cert_key: &str| {
        let alg_line = if cert_key == "ml_dsa_certificate_sha256" {
            "ml_dsa_algorithm = \"ml-dsa-44\"\n"
        } else {
            ""
        };
        format!(
            "[server]\n\
             address = \"192.0.2.1:443\"\n\
             sni = \"proxy.example.com\"\n\
             {cert_key} = \"{fp}\"\n\
             {alg_line}\
             ech_config = \"{ech}\"\n\
             datapath = \"socket\"\n\
             obfuscation_key = \"{obf}\"\n\
             fec = true\n\
             fec_burst_mb = 4\n\
             fec_rate_mbps = 8\n\
             initial_rtt_ms = 150\n\
             socks5_proxy = \"127.0.0.1:1089\"\n\
             \n\
             [auth]\n\
             username = \"user1\"\n\
             password = \"secret\"\n\
             \n\
             [socks5]\n\
             listen = \"127.0.0.1:1080\"\n\
             \n\
             [surge]\n\
             cli = \"/Applications/Surge.app/Contents/Applications/surge-cli\"\n\
             \n\
             [log]\n\
             level = \"info\"\n"
        )
    };

    let scratch = scripts::scratch_tree("docs", "bauta-config", &[]);
    for (idx, cert_key) in ["certificate_sha256", "ml_dsa_certificate_sha256"]
        .into_iter()
        .enumerate()
    {
        let path = scratch.join(format!("bauta-{idx}.toml"));
        fs::write(&path, make_toml(cert_key)).expect("write temp bauta config");
        volto::client::config::Config::load(&path)
            .unwrap_or_else(|err| panic!("bauta config with {cert_key} failed to load: {err:#}"));
    }

    // Verify the Default column of `docs/bauta.md` against `volto::client::config::Loaded::load`
    // on minimal valid configurations.
    let minimal_path = scratch.join("bauta-minimal.toml");
    fs::write(
        &minimal_path,
        format!(
            "[server]\n\
             address = \"192.0.2.1:443\"\n\
             sni = \"proxy.example.com\"\n\
             certificate_sha256 = \"{fp}\"\n\
             \n\
             [auth]\n\
             username = \"user1\"\n\
             password = \"secret\"\n\
             \n\
             [socks5]\n\
             listen = \"127.0.0.1:1080\"\n"
        ),
    )
    .expect("write minimal bauta config");
    let minimal = volto::client::config::Loaded::load(&minimal_path)
        .expect("minimal bauta config loads")
        .diagnostics;

    let fec_defaults_path = scratch.join("bauta-fec-defaults.toml");
    fs::write(
        &fec_defaults_path,
        format!(
            "[server]\n\
             address = \"192.0.2.1:443\"\n\
             sni = \"proxy.example.com\"\n\
             certificate_sha256 = \"{fp}\"\n\
             obfuscation_key = \"{obf}\"\n\
             fec = true\n\
             \n\
             [auth]\n\
             username = \"user1\"\n\
             password = \"secret\"\n\
             \n\
             [socks5]\n\
             listen = \"127.0.0.1:1080\"\n"
        ),
    )
    .expect("write fec-defaults bauta config");
    let fec_defaults = volto::client::config::Loaded::load(&fec_defaults_path)
        .expect("fec-defaults bauta config loads")
        .diagnostics;
    let (default_burst_mb, default_rate_mbps) =
        fec_defaults.fec.expect("fec = true enables FEC defaults");

    #[cfg(target_os = "macos")]
    {
        let surge_path = scratch.join("bauta-surge-default.toml");
        fs::write(
            &surge_path,
            format!(
                "[server]\n\
                 address = \"proxy.example.com:443\"\n\
                 sni = \"proxy.example.com\"\n\
                 certificate_sha256 = \"{fp}\"\n\
                 \n\
                 [auth]\n\
                 username = \"user1\"\n\
                 password = \"secret\"\n\
                 \n\
                 [socks5]\n\
                 listen = \"127.0.0.1:1080\"\n"
            ),
        )
        .expect("write surge-default bauta config");
        let surge_diag = volto::client::config::Loaded::load(&surge_path)
            .expect("hostname bauta config loads on macOS")
            .diagnostics;
        let expected_cli = format!(
            "`{:?}`",
            surge_diag
                .surge_cli
                .expect("hostname without socks5_proxy populates surge_cli")
        );
        assert_eq!(doc_defaults.get("surge.cli"), Some(&expected_cli));
    }

    for key in [
        "server.address",
        "server.sni",
        "auth.username",
        "auth.password",
        "socks5.listen",
    ] {
        assert_eq!(
            doc_defaults.get(key).map(String::as_str),
            Some("required"),
            "docs/bauta.md Default column for {key}"
        );
    }
    for key in [
        "server.socks5_proxy",
        "server.certificate_sha256",
        "server.ml_dsa_certificate_sha256",
        "server.ml_dsa_algorithm",
        "server.ech_config",
        "server.obfuscation_key",
    ] {
        assert_eq!(
            doc_defaults.get(key).map(String::as_str),
            Some("none"),
            "docs/bauta.md Default column for {key}"
        );
    }
    assert!(minimal.socks5_proxy.is_none());
    assert!(minimal.ech.is_none());
    assert!(!minimal.obfuscation_key_set);
    assert!(minimal.fec.is_none());
    assert_eq!(
        doc_defaults.get("server.fec").map(String::as_str),
        Some("`false`")
    );
    assert_eq!(
        doc_defaults.get("server.fec_burst_mb"),
        Some(&format!("`{default_burst_mb}`"))
    );
    assert_eq!(
        doc_defaults.get("server.fec_rate_mbps"),
        Some(&format!("`{default_rate_mbps}`"))
    );
    assert_eq!(
        doc_defaults.get("server.initial_rtt_ms"),
        Some(&format!("`{}`", minimal.initial_rtt_ms))
    );
    assert_eq!(
        doc_defaults.get("log.level"),
        Some(&format!("`{:?}`", minimal.log_level))
    );
    assert_eq!(
        doc_defaults.get("surge.cli").map(String::as_str),
        Some("`\"/Applications/Surge.app/Contents/Applications/surge-cli\"`")
    );
    let expected_datapath = if cfg!(target_os = "macos") {
        "network-framework"
    } else {
        "socket"
    };
    assert_eq!(minimal.datapath, expected_datapath);
    let datapath_cell = doc_defaults
        .get("server.datapath")
        .expect("server.datapath default cell");
    assert!(
        datapath_cell.contains("`\"network-framework\"`") && datapath_cell.contains("`\"socket\"`"),
        "unexpected server.datapath default cell: {datapath_cell}"
    );
}

/// The withheld-fuzz-target list, Kani proof count, and BFS model-checker count stated in
/// `docs/architecture.md` match `.github/workflows/{fuzz,kani}.yml` and the source tree.
#[test]
fn architecture_md_verification_counts_match_workflows_and_source() {
    let root = repo_root();
    let fuzz_yml = read_text(&root.join(".github/workflows/fuzz.yml"));
    let withheld: BTreeSet<String> = fuzz_yml
        .lines()
        .find_map(|line| line.trim().strip_prefix("WITHHELD: "))
        .expect("fuzz.yml defines WITHHELD")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    assert!(!withheld.is_empty(), "fuzz.yml WITHHELD is empty");

    let mut kani_proofs = 0usize;
    let mut bfs_models = 0usize;
    for file in rust_files(&root.join("src")) {
        for line in scripts::code_lines(&read_text(&file)).into_iter().flatten() {
            let trimmed = line.trim();
            if trimmed == "#[kani::proof]" {
                kani_proofs += 1;
            }
            if trimmed.contains("fn model_check_") {
                bfs_models += 1;
            }
        }
    }
    assert!(
        kani_proofs >= 19,
        "too few Kani proofs found: {kani_proofs}"
    );
    assert!(
        bfs_models >= 13,
        "too few BFS model checks found: {bfs_models}"
    );

    let kani_yml = read_text(&root.join(".github/workflows/kani.yml"));
    let expected_kani_grep = format!(
        "Complete - {kani_proofs} successfully verified harnesses, 0 failures, {kani_proofs} total"
    );
    assert!(
        kani_yml.contains(&expected_kani_grep),
        "kani.yml does not assert {kani_proofs} harnesses ({expected_kani_grep:?})"
    );

    let arch = read_text(&doc_path("architecture.md"));
    let fuzz_bullet = arch
        .lines()
        .find(|line| line.contains("fuzz/withhold-input.awk"))
        .expect("docs/architecture.md mentions fuzz/withhold-input.awk");
    let expected_withheld_lead = format!(
        "({} pre-authentication targets with failing inputs withheld from public CI logs by `fuzz/withhold-input.awk`:",
        withheld.len()
    );
    assert!(
        fuzz_bullet.contains(&expected_withheld_lead),
        "docs/architecture.md withheld fuzz target count drifted from fuzz.yml ({withheld:?}):\n{fuzz_bullet}"
    );
    let after_colon = fuzz_bullet
        .split_once("`fuzz/withhold-input.awk`:")
        .expect("withheld list follows colon")
        .1;
    let listed_clause = after_colon
        .split(';')
        .next()
        .expect("semicolon after withheld list");
    let doc_withheld: BTreeSet<String> = backticked(listed_clause)
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        doc_withheld, withheld,
        "docs/architecture.md withheld target names differ from fuzz.yml WITHHELD"
    );

    let formal_bullet = arch
        .lines()
        .find(|line| line.contains("Two-tier formal verification"))
        .expect("docs/architecture.md mentions Two-tier formal verification");
    let expected_bfs =
        format!("{bfs_models} exhaustive breadth-first reachable-state model checkers");
    let expected_kani = format!("{kani_proofs} bit-precise symbolic bounded model-checking proofs");
    assert!(
        formal_bullet.contains(&expected_bfs),
        "docs/architecture.md BFS model-checker count drifted from src/ ({bfs_models}):\n{formal_bullet}"
    );
    assert!(
        formal_bullet.contains(&expected_kani),
        "docs/architecture.md Kani proof count drifted from src/ ({kani_proofs}):\n{formal_bullet}"
    );
}

// ---------------------------------------------------------------------------
// Gate 4: the manual installation block
// ---------------------------------------------------------------------------

/// Commands the manual installation must be written with, at the very least.
///
/// The floor is what stops a heading renamed or a fence reflowed from comparing two empty lists and
/// calling them equal.
const INSTALL_COMMAND_FLOOR: usize = 6;

/// The `## systemd` section of `docs/deployment.md`.
///
/// Bounded by that heading and the next second-level one, both asserted, so a renamed heading fails
/// here rather than leaving this gate reading a section that is not the one it is about.
fn systemd_section(text: &str) -> &str {
    let start = text.find("\n## systemd\n").unwrap_or_else(|| {
        panic!(
            "docs/deployment.md carries no `## systemd` section, which is where \
             the manual installation this gate compares is written"
        )
    });
    let rest = &text[start + 1..];
    let end = rest.find("\n## ").unwrap_or_else(|| {
        panic!("the `## systemd` section of docs/deployment.md is the last one; this gate reads it by its bounds and needs the next heading")
    });
    &rest[..end]
}

/// The installation part of `script/masque.service`'s header comment.
///
/// Bounded by `# Install:` and the paragraph that begins `# Reload after`, both asserted. The
/// reload paragraph carries a `sudo` line of its own, which is not part of the installation and
/// must stay outside the comparison.
fn install_comment(text: &str) -> &str {
    let start = text
        .find("# Install:")
        .unwrap_or_else(|| panic!("script/masque.service carries no `# Install:` header comment"));
    let rest = &text[start..];
    let end = rest.find("\n# Reload after").unwrap_or_else(|| {
        panic!(
            "script/masque.service's header no longer carries the `# Reload after` \
             paragraph, which is what bounds the installation comment; without it \
             this gate would read the reload command as an installation step"
        )
    });
    &rest[..end]
}

/// Every line of the fenced blocks of `section` that hold a `sudo` command, in order.
///
/// A whole block, not only its `sudo` lines, so a step written without `sudo` or a line continued
/// with a backslash is compared too. The section's other blocks, a drop-in or a `journalctl` query,
/// hold no `sudo` and stay out.
fn fenced_commands(section: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut block: Vec<String> = Vec::new();
    let mut fenced = false;

    for line in section.lines() {
        if line.trim_start().starts_with("```") {
            if fenced && block.iter().any(|line| line.starts_with("sudo ")) {
                commands.append(&mut block);
            }
            block.clear();
            fenced = !fenced;
            continue;
        }
        if fenced && !line.trim().is_empty() {
            block.push(line.to_owned());
        }
    }

    commands
}

/// Every command line of `comment`, in order, with the comment marker taken off: the lines indented
/// under the prose, which is written `# ` with one space.
fn commented_commands(comment: &str) -> Vec<String> {
    comment
        .lines()
        .filter_map(|line| line.strip_prefix("#   "))
        .map(str::trim)
        .map(str::to_owned)
        .collect()
}

/// The manual installation is written twice and the two copies must agree.
///
/// `docs/deployment.md`'s `## systemd` section and `script/masque.service`'s header comment carry
/// the same sequence of commands. The copy in the unit exists so the file that lands on the host
/// explains itself without a browser, and it is worth exactly as much as the two agree, the way
/// `it_release_assets::release_yml_and_cross_yml_run_the_same_release_build` holds the mirrored
/// build step of two workflow files to the same rule.
///
/// `enable` and `start` stay separate: `enable --now` would start the server on the placeholder
/// password before the operator replaces it.
#[test]
fn the_manual_installation_is_written_the_same_way_in_both_places() {
    let page = repo_root().join("docs/deployment.md");
    let unit = repo_root().join("script/masque.service");

    let documented = fenced_commands(systemd_section(&read_text(&page)));
    let shipped = commented_commands(install_comment(&read_text(&unit)));

    for (source, commands) in [(&page, &documented), (&unit, &shipped)] {
        assert!(
            commands.len() >= INSTALL_COMMAND_FLOOR,
            "only {} installation commands were read out of {}; the reader is \
             broken, not the tree",
            commands.len(),
            source.display()
        );
    }

    assert_eq!(
        documented, shipped,
        "the manual installation in docs/deployment.md has drifted from the copy \
         in script/masque.service's header comment. Both describe the same \
         procedure to the same operator, and the unit is the copy that reaches \
         the host inside the release tarball, so a step present in one and not \
         the other is a host installed a way nobody documented.\n\n\
         docs/deployment.md:\n{documented:#?}\n\nscript/masque.service:\n{shipped:#?}"
    );

    for (source, commands) in [(&page, &documented), (&unit, &shipped)] {
        assert!(
            commands
                .iter()
                .any(|line| line == "sudo systemctl enable volto"),
            "{} no longer enables the unit without --now. `enable --now` starts \
             the server on the placeholder password script/config.example.toml \
             ships, before the operator has been told to replace it",
            source.display()
        );
        let start = commands
            .iter()
            .position(|line| line == "sudo systemctl start volto")
            .unwrap_or_else(|| {
                panic!(
                    "{} never starts the service; the installation it describes \
                     leaves the operator with a unit that is enabled and not running",
                    source.display()
                )
            });
        assert_eq!(
            start,
            commands.len() - 1,
            "{} starts the service before the end of the installation. The start \
             is last because everything before it has to have happened, the edit \
             of /etc/volto/config.toml above all",
            source.display()
        );

        // And nothing before it starts the service another way: `enable --now`, `restart` or
        // `try-restart` start it as surely as `start` does.
        let early: Vec<&String> = commands[..start]
            .iter()
            .filter(|line| {
                line.split_whitespace()
                    .any(|word| word == "--now" || word.ends_with("start"))
            })
            .collect();
        assert!(
            early.is_empty(),
            "{} starts the service before the edit of /etc/volto/config.toml: {early:?}",
            source.display()
        );
    }
}

/// What the pages quote from the shipped unit, at the very least.
const UNIT_QUOTE_FLOOR: usize = 10;

/// The directives `script/masque.service` sets, by name: every `Name=value` line at column zero. A
/// name set more than once keeps every value.
fn unit_directives() -> BTreeMap<String, Vec<String>> {
    let text = read_text(&repo_root().join("script/masque.service"));
    let mut directives: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in text.lines() {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let directive = name.starts_with(|c: char| c.is_ascii_uppercase())
            && name.chars().all(|c| c.is_ascii_alphanumeric());
        if directive {
            directives
                .entry(name.to_owned())
                .or_default()
                .push(value.trim().to_owned());
        }
    }
    directives
}

/// The text of each backticked span on `line`.
fn backticked(line: &str) -> Vec<&str> {
    line.split('`').skip(1).step_by(2).collect()
}

/// Every value a page states for a directive of the shipped unit is the value the unit sets.
///
/// Two forms are read, in the prose of `README.md` and of [`DOC_PAGES`]:
///
/// - a backticked `` `Name=value` ``, such as `` `WatchdogSec=60` ``, whose name the unit sets and
///   whose value is not empty;
/// - a sentence that says "unit uses" a value and names one directive of the unit in backticks, as
///   `docs/deployment.md` does for `TimeoutStopSec`.
///
/// Fenced blocks are not read: the drop-ins there set other values on purpose. A number that
/// restates one of these values elsewhere in the prose, such as "every half of that, 30 s", is not
/// read either.
#[test]
fn every_unit_directive_the_pages_quote_is_the_value_the_unit_sets() {
    let directives = unit_directives();
    assert!(
        directives.contains_key("WatchdogSec") && directives.len() >= 20,
        "only {} directives were read out of script/masque.service; the reader \
         is broken, not the unit",
        directives.len()
    );

    let mut pages = vec![repo_root().join("README.md")];
    pages.extend(DOC_PAGES.iter().map(|page| doc_path(page)));

    let mut read = 0;
    let mut wrong = Vec::new();
    for page in &pages {
        let text = read_text(page);
        let name = page.file_name().expect("a page").to_string_lossy();
        for (number, line) in prose_lines(&text) {
            for span in backticked(line) {
                let Some((directive, value)) = span.split_once('=') else {
                    continue;
                };
                let Some(set) = directives.get(directive) else {
                    continue;
                };
                if value.is_empty() {
                    continue;
                }
                read += 1;
                if !set.iter().any(|known| known == value) {
                    wrong.push(format!(
                        "{name}:{number}: `{span}`, and the unit sets {directive}={}",
                        set.join(", ")
                    ));
                }
            }

            for sentence in line.split(". ") {
                let Some((_, after)) = sentence.split_once("unit uses ") else {
                    continue;
                };
                let value: String = after
                    .chars()
                    .take_while(|c| !c.is_whitespace() && !matches!(c, ',' | '.' | ';' | ':'))
                    .collect();
                let named: Vec<&str> = backticked(sentence)
                    .into_iter()
                    .filter(|span| directives.contains_key(*span))
                    .collect();
                let [directive] = named.as_slice() else {
                    wrong.push(format!(
                        "{name}:{number}: a sentence says the unit uses {value:?} and names \
                         {named:?}, so the reader cannot tell which directive it means"
                    ));
                    continue;
                };
                read += 1;
                if !directives[*directive].contains(&value) {
                    wrong.push(format!(
                        "{name}:{number}: says the unit uses {value} for {directive}, and \
                         the unit sets {directive}={}",
                        directives[*directive].join(", ")
                    ));
                }
            }
        }
    }

    assert!(
        read >= UNIT_QUOTE_FLOOR,
        "only {read} values of the shipped unit were read out of the pages; the \
         reader is broken, not the pages"
    );
    assert!(
        wrong.is_empty(),
        "a page states a value of script/masque.service that the unit does not \
         set. The unit is what lands on the host, so the page or the unit is \
         wrong:\n  {}",
        wrong.join("\n  ")
    );
}

// ---------------------------------------------------------------------------
// Gate 5: the defaults the example promises and the page prints
// ---------------------------------------------------------------------------

/// Keys whose default is written in both places, at the very least.
///
/// Below the number of keys, because the three required `[server]` keys print no default and the
/// two keys the example sets with no `# Default:` line above them, `users` and `initial_rtt_ms`,
/// have no promise to count.
const DEFAULT_FLOOR: usize = 20;

/// The `# Default: …` text the example writes above each key, as `(table, key)`.
///
/// The convention is the one the file keeps everywhere: the line immediately above the assignment,
/// live or commented. Anything further up is prose about the key, which is why only the line
/// directly above counts.
///
/// The text is taken whole rather than cut at the first word: `alpn` writes
/// `["h3"], which is what Surge speaks`, and cutting it would need a rule about where a value ends
/// that this file would then have to keep.
fn example_defaults() -> BTreeMap<(String, String), String> {
    let path = repo_root().join("script/config.example.toml");
    let text = read_text(&path);

    let mut defaults = BTreeMap::new();
    let mut table = String::new();
    let mut previous = "";

    for line in text.lines() {
        let code = example_code(line);

        if let Some(name) = code
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            table = name.to_owned();
        } else if let Some(key) = assigned_key(code)
            && let Some(stated) = previous.strip_prefix("# Default: ")
        {
            defaults.insert((table.clone(), key.to_owned()), stated.trim().to_owned());
        }

        previous = line;
    }

    defaults
}

/// The Default column of `docs/configuration.md`, as `(table, key)`.
///
/// `None` for a row whose Default cell is not a backticked value, which is how the three required
/// `[server]` keys, whose cell reads `required`, stay out of the comparison rather than being
/// compared against nothing.
fn documented_defaults() -> BTreeMap<(String, String), Option<String>> {
    let text = read_text(&doc_path("configuration.md"));
    let mut defaults = BTreeMap::new();
    let mut table: Option<String> = None;

    for (_, line) in prose_lines(&text) {
        if let Some(heading) = heading_table(line) {
            table = heading;
            continue;
        }

        let (Some(table), true) = (table.as_ref(), line.starts_with("| `")) else {
            continue;
        };

        // Only the first four fields are read, so whatever the Meaning cell holds -- a table pipe
        // of its own included -- cannot move the columns this gate looks at.
        let cells: Vec<&str> = line.splitn(5, '|').collect();
        let [_, key, _, default, ..] = cells.as_slice() else {
            continue;
        };
        let Some((key, _)) = key.trim().strip_prefix('`').and_then(|r| r.split_once('`')) else {
            continue;
        };
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
            continue;
        }

        let default = default
            .trim()
            .strip_prefix('`')
            .and_then(|rest| rest.strip_suffix('`'))
            .map(str::to_owned);
        defaults.insert((table.clone(), key.to_owned()), default);
    }

    defaults
}

/// The default the example promises is the default the page prints.
///
/// It closes the last edge of a triangle. `src/config/tests.rs`'s
/// `the_example_documents_every_key_and_pins_every_default` holds the example's own values to the
/// compiled defaults, and gate 2 above holds the constants the pages quote to the crate; the page's
/// Default column was pinned by nothing, because a table cell is not the `` `IDENT` = value ``
/// notation gate 2 reads. With this edge the column is the example's promise, which is the crate's
/// value.
///
/// The comment against the value on the line under it is the next test's.
#[test]
fn every_default_the_example_promises_is_the_default_the_page_prints() {
    let promised = example_defaults();
    let printed = documented_defaults();

    assert!(
        promised.len() >= DEFAULT_FLOOR,
        "only {} `# Default:` lines were read out of script/config.example.toml; \
         the reader is broken, not the file",
        promised.len()
    );

    for ((table, key), stated) in &promised {
        let cell = printed
            .get(&(table.clone(), key.clone()))
            .unwrap_or_else(|| {
                panic!(
                    "script/config.example.toml gives [{table}].{key} a default and \
                 docs/configuration.md has no row for it. The key sets are one \
                 set, so this is a row that moved out from under its heading"
                )
            });
        let cell = cell.as_ref().unwrap_or_else(|| {
            panic!(
                "script/config.example.toml says [{table}].{key} defaults to \
                 {stated:?}, and docs/configuration.md's Default column for it \
                 carries no value. One of the two is wrong about whether this key \
                 has a default"
            )
        });

        // Either the whole line is the value, or the value followed by a comma and a sentence about
        // it, which is how `alpn` writes its own. A bare prefix test would let `2560` pass for
        // `256`; the comma is the boundary.
        let agrees = stated == cell || stated.starts_with(&format!("{cell},"));
        assert!(
            agrees,
            "docs/configuration.md prints `{cell}` as the default of \
             [{table}].{key}, and script/config.example.toml promises \
             {stated:?}. The example is the file that lands on the host and the \
             page is the one an operator reads first; they cannot say different \
             numbers"
        );
    }

    // The other direction. A Default cell with no `# Default:` line behind it drops out of the loop
    // above, so a line deleted together with a changed cell would pass. These two keys are live in
    // the example with a value of their own, and state their default in prose or not at all.
    const SET_IN_THE_EXAMPLE: [(&str, &str); 2] = [("auth", "users"), ("limits", "initial_rtt_ms")];
    for ((table, key), cell) in &printed {
        if cell.is_none() || SET_IN_THE_EXAMPLE.contains(&(table.as_str(), key.as_str())) {
            continue;
        }
        assert!(
            promised.contains_key(&(table.clone(), key.clone())),
            "docs/configuration.md prints a default for [{table}].{key}, and \
             script/config.example.toml has no `# Default:` line above it, so \
             nothing holds the two together"
        );
    }
}

/// The keys the example sets away from the default its `# Default:` line states, each on purpose.
///
/// `initial_mtu`: the program default is 1200, and the example ships 1242, which keeps the
/// handshake inside a 1270-byte IPv4 packet; the comment above the key says both.
const SET_AWAY_FROM_THE_DEFAULT: [(&str, &str); 1] = [("limits", "initial_mtu")];

/// The `# Default:` line above each key states the value the line under it assigns, live or
/// commented, except for the keys in [`SET_AWAY_FROM_THE_DEFAULT`].
///
/// With gate 5 above, which holds the comment to the page, and `src/config/tests.rs`, which holds
/// the assigned value to the compiled default, the comment, the value and the page are one value.
/// The rule for agreeing is gate 5's: the whole comment is the value, or the value followed by a
/// comma and a sentence about it.
#[test]
fn every_default_the_example_promises_is_the_value_it_assigns() {
    let promised = example_defaults();
    let assigned = example_keys();
    assert!(
        promised.len() >= DEFAULT_FLOOR,
        "only {} `# Default:` lines were read out of script/config.example.toml; \
         the reader is broken, not the file",
        promised.len()
    );

    for ((table, key), stated) in &promised {
        let value = assigned
            .get(&(table.clone(), key.clone()))
            .unwrap_or_else(|| panic!("[{table}].{key} has a `# Default:` line and no value"));
        let agrees = stated == value || stated.starts_with(&format!("{value},"));
        if SET_AWAY_FROM_THE_DEFAULT.contains(&(table.as_str(), key.as_str())) {
            assert!(
                !agrees,
                "[{table}].{key} now assigns its default {value}, so it no longer \
                 belongs in `SET_AWAY_FROM_THE_DEFAULT`"
            );
            continue;
        }
        assert!(
            agrees,
            "script/config.example.toml says [{table}].{key} defaults to {stated:?} \
             and assigns {value:?} on the line under it. A commented key is the \
             default an operator reads off the file, so the two must be the same \
             value; a key set away from its default on purpose goes in \
             `SET_AWAY_FROM_THE_DEFAULT` with the reason"
        );
    }
}

// ---------------------------------------------------------------------------
// Gate 6: CLI flags and subcommands match the operator documentation
// ---------------------------------------------------------------------------

/// Runs `bin` with `args` plus `--help` and returns stdout.
fn help_output(bin: &str, args: &[&str]) -> String {
    let output = std::process::Command::new(bin)
        .args(args)
        .arg("--help")
        .output()
        .unwrap_or_else(|error| panic!("failed to run `{bin} {args:?} --help`: {error}"));
    assert!(
        output.status.success(),
        "`{bin} {args:?} --help` exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("clap --help output must be UTF-8")
}

/// Extracts user-facing subcommands and `--long` flags from clap's `--help` output.
///
/// Clap's auto-generated `help`, `--help` and `--version` are excluded so the gate guards only
/// operator-defined CLI surface.
fn parse_help_surface(help: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        Commands,
        Options,
    }

    let mut section = Section::Other;
    let mut commands = BTreeSet::new();
    let mut flags = BTreeSet::new();

    for line in help.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            section = match trimmed {
                "Commands:" => Section::Commands,
                "Options:" => Section::Options,
                _ => Section::Other,
            };
            continue;
        }
        match section {
            Section::Commands => {
                // Clap indents command names by two spaces; wrapped descriptions start deeper.
                if let Some(rest) = line.strip_prefix("  ")
                    && !rest.starts_with(' ')
                    && let Some(cmd) = rest.split_whitespace().next()
                    && cmd != "help"
                {
                    commands.insert(cmd.to_owned());
                }
            }
            Section::Options => {
                // Clap prints `  -x, --flag`, `  --flag`, or `      --flag` on the option header
                // line (indent <= 6); wrapped descriptions start deeper.
                let trimmed_start = line.trim_start();
                let leading_spaces = line.len() - trimmed_start.len();
                let candidate = (leading_spaces <= 6)
                    .then(|| trimmed_start.split_once("--"))
                    .flatten()
                    .and_then(|(prefix, rest)| {
                        let valid_prefix = prefix.is_empty()
                            || (prefix.starts_with('-') && prefix.ends_with(", "));
                        valid_prefix.then_some(rest)
                    });
                if let Some(rest) = candidate {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                        .collect();
                    if !name.is_empty() && name != "help" && name != "version" {
                        flags.insert(format!("--{name}"));
                    }
                }
            }
            Section::Other => {}
        }
    }

    (commands, flags)
}

/// Returns true when `token` appears in `text` as a standalone CLI token (not as a prefix of a
/// longer flag or hyphenated identifier).
fn contains_cli_token(text: &str, token: &str) -> bool {
    let mut rest = text;
    while let Some(pos) = rest.find(token) {
        let before = rest[..pos].chars().next_back();
        let after = rest[pos + token.len()..].chars().next();
        let start_ok = before.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        let end_ok = after.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        if start_ok && end_ok {
            return true;
        }
        rest = &rest[pos + token.len()..];
    }
    false
}

/// Every user-facing subcommand and long `--flag` of `volto` and `bauta` is documented in the
/// tracked operator docs (`README.md` and `docs/{configuration,deployment,bauta}.md`).
#[test]
fn cli_flags_and_subcommands_are_documented() {
    let root = repo_root();
    let volto_docs: String = [
        root.join("README.md"),
        doc_path("configuration.md"),
        doc_path("deployment.md"),
        doc_path("bauta.md"),
    ]
    .into_iter()
    .map(|path| read_text(&path))
    .collect::<Vec<_>>()
    .join("\n");
    let bauta_doc = read_text(&doc_path("bauta.md"));

    let volto_bin = env!("CARGO_BIN_EXE_volto");
    let (subcommands, mut volto_flags) = parse_help_surface(&help_output(volto_bin, &[]));
    assert!(
        subcommands.len() >= 3,
        "only {} volto subcommands parsed from --help; parser is broken: {subcommands:?}",
        subcommands.len()
    );
    assert!(
        volto_flags.len() >= 3,
        "only {} top-level volto flags parsed from --help; parser is broken: {volto_flags:?}",
        volto_flags.len()
    );

    let mut missing = Vec::new();
    for sub in &subcommands {
        if !contains_cli_token(&volto_docs, sub) {
            missing.push(format!("volto subcommand `{sub}`"));
        }
        let (_, sub_flags) = parse_help_surface(&help_output(volto_bin, &[sub]));
        assert!(
            !sub_flags.is_empty(),
            "no flags parsed from `volto {sub} --help`; parser is broken"
        );
        volto_flags.extend(sub_flags);
    }
    for flag in &volto_flags {
        if !contains_cli_token(&volto_docs, flag) {
            missing.push(format!("volto flag `{flag}`"));
        }
    }

    let bauta_bin = env!("CARGO_BIN_EXE_bauta");
    let (_, bauta_flags) = parse_help_surface(&help_output(bauta_bin, &[]));
    assert!(
        bauta_flags.len() >= 3,
        "only {} bauta flags parsed from --help; parser is broken: {bauta_flags:?}",
        bauta_flags.len()
    );
    for flag in &bauta_flags {
        if !contains_cli_token(&bauta_doc, flag) {
            missing.push(format!("bauta flag `{flag}` (in docs/bauta.md)"));
        }
    }

    assert!(
        missing.is_empty(),
        "CLI flags or subcommands missing from tracked operator docs: {missing:?}"
    );
}
