use super::*;

use crate::config::Config;

/// A file that removes itself however the test ends.
///
/// The test below writes a password into the system temp directory, and a
/// plain `remove_file` after the assertions only cleans up when they all
/// pass — the failing run, the one somebody is about to go and look at, is
/// exactly the run that would leave the file behind.
struct TempConfig(std::path::PathBuf);

impl TempConfig {
    fn write(tag: &str, body: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("volto-config-{tag}-{}.toml", std::process::id()));
        std::fs::write(&path, body).expect("write the broken config");
        Self(path)
    }
}

impl Drop for TempConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Wraps `entry` in the smallest config that reaches the `[auth]` users
/// array, with the entry on line 7.
fn config_with_raw_user(entry: &str) -> String {
    format!(
        "[server]\n\
             listen = \"127.0.0.1:4433\"\n\
             cert = \"/tmp/c.pem\"\n\
             key = \"/tmp/k.pem\"\n\
             [auth]\n\
             users = [\n\
             {entry},\n\
             ]\n"
    )
}

/// [`config_with_raw_user`] with `password` written into a user table, so
/// the password is the value serde rejects — on line 7.
fn config_with_raw_password(password: &str) -> String {
    config_with_raw_user(&format!(
        "{{ username = \"user1\", password = {password} }}"
    ))
}

/// A secret written where an integer belongs, also on line 7.
///
/// Nothing in `[limits]` is a credential, but what serde does with a string
/// does not depend on the key it was written under: this is the same leak in
/// a section an operator would never think to be careful in.
fn config_with_raw_max_connections(value: &str) -> String {
    format!(
        "[server]\n\
             listen = \"127.0.0.1:4433\"\n\
             cert = \"/tmp/c.pem\"\n\
             key = \"/tmp/k.pem\"\n\
             [limits]\n\
             \n\
             max_connections = {value}\n"
    )
}

/// A secret written where an enum value belongs, on line 7, which serde
/// quotes in backticks: ``unknown variant `{value}`, expected one of ...``.
fn config_with_raw_congestion_control(value: &str) -> String {
    config_with_raw_max_connections(value).replace("max_connections", "congestion_control")
}

/// A parse error must name where it is, and must not quote what is there.
///
/// Ways of getting the quotes wrong, because they fail at different depths.
/// A bare word is rejected by the lexer, which never sees a value and so
/// cannot quote one. An integer and a boolean are *valid* TOML values of the
/// wrong type, and there serde is the one that objects, with the value in
/// its message (``invalid type: integer `8675309`, expected a string``):
/// the password on stderr by a route the caret block never touched.
///
/// The rest are the same objection about a value serde renders in double
/// quotes (`invalid type: string "user1:hunter2", expected struct User`)
/// or, for an enum value, in backticks, most of them with a quote character
/// or a phrase of the parser's own inside the secret.
///
/// Both renderings of an `anyhow` error are checked because the two print
/// different things: `{:#}` walks the chain of messages, `{:?}` adds the
/// sources and any backtrace.
#[test]
fn a_parse_error_does_not_echo_the_value_it_rejects() {
    // Tag, the broken config, what must not survive in the message, and
    // whether the parser quoted a value at all: the lexer's complaint names
    // none, so there is nothing there for the marker to replace.
    let cases: [(&str, String, &[&str], bool); 14] = [
        (
            "bare",
            config_with_raw_password("correct-horse-battery-staple"),
            &["correct-horse-battery-staple"],
            false,
        ),
        (
            "integer",
            config_with_raw_password("8675309"),
            &["8675309"],
            true,
        ),
        ("boolean", config_with_raw_password("true"), &["true"], true),
        (
            "string-for-struct",
            config_with_raw_user("\"user1:hunter2\""),
            &["hunter2"],
            true,
        ),
        (
            "string-for-integer",
            config_with_raw_max_connections("\"correct-horse-battery-staple\""),
            &["correct-horse-battery-staple"],
            true,
        ),
        // A backtick inside a double-quoted secret belongs to the
        // redaction rather than opening a segment of its own.
        (
            "backticked-string",
            config_with_raw_user("\"user1:hunter2`x\""),
            &["hunter2"],
            true,
        ),
        // A double quote inside the secret, which serde renders escaped
        // (`{:?}`). Written as a TOML literal string, which needs no
        // escaping of its own to carry one.
        (
            "quote-in-secret",
            config_with_raw_user("'user1:hun\"ter2-TAILSECRET'"),
            &["hunter2", "TAILSECRET"],
            true,
        ),
        // The same character reached through a TOML basic string, so the
        // file itself escapes it as well: the value serde sees is identical
        // and so is the rendering.
        (
            "escaped-quote-in-secret",
            config_with_raw_user("\"user1:hun\\\"ter2-TAILSECRET\""),
            &["hunter2", "TAILSECRET"],
            true,
        ),
        // A secret ending in a backslash. Its rendering ends `\\"`, so a
        // scan that skips the character after every backslash must not
        // skip the closing quote itself -- and must not run off the end
        // looking for another one.
        (
            "backslash-before-the-close",
            config_with_raw_user("'user1:hunter2-TAILSECRET\\'"),
            &["hunter2", "TAILSECRET"],
            true,
        ),
        // A backtick inside a value serde quotes in backticks. The three
        // cases are the characters a closing backtick is followed by in a
        // real message: a word, a space and a comma.
        (
            "backtick-in-enum-value",
            config_with_raw_congestion_control("\"a`hunter2-TAILSECRET\""),
            &["hunter2", "TAILSECRET"],
            true,
        ),
        (
            "backtick-space-in-enum-value",
            config_with_raw_congestion_control("\"a` hunter2-TAILSECRET\""),
            &["hunter2", "TAILSECRET"],
            true,
        ),
        (
            "backtick-comma-in-enum-value",
            config_with_raw_congestion_control("\"a`, hunter2-TAILSECRET\""),
            &["hunter2", "TAILSECRET"],
            true,
        ),
        // The two clauses serde writes after the value, inside the value.
        // A segment that ended at the first backtick followed by one of
        // them closed after `x` and printed the rest.
        (
            "expected-clause-in-enum-value",
            config_with_raw_congestion_control("\"x`, expected hunter2-TAILSECRET\""),
            &["hunter2", "TAILSECRET"],
            true,
        ),
        (
            "there-are-clause-in-enum-value",
            config_with_raw_congestion_control("\"x`, there are hunter2-TAILSECRET\""),
            &["hunter2", "TAILSECRET"],
            true,
        ),
    ];

    for (tag, body, secrets, marked) in cases {
        let file = TempConfig::write(tag, &body);
        let error = Config::load(&file.0).expect_err("a mistyped value must not load");

        for rendered in [format!("{error:#}"), format!("{error:?}")] {
            for secret in secrets {
                assert!(
                    !rendered.contains(secret),
                    "the {tag} value leaked {secret}: {rendered}"
                );
            }
            assert!(
                rendered.contains(REDACTED) == marked,
                "the {tag} value must {}leave a marker behind: {rendered}",
                if marked { "" } else { "not " }
            );
            assert!(
                rendered.contains("line 7"),
                "the operator still has to be told where the mistake is: {rendered}"
            );
        }
    }
}

/// The redaction has to leave the parser's account of the mistake behind.
///
/// A message with the value cut out of it is only useful if what is left
/// still says what went wrong, so this pins the shape rather than only the
/// absence: the type serde found, the type it wanted, and a marker where the
/// value was.
#[test]
fn a_rejected_value_is_replaced_rather_than_dropped() {
    let file = TempConfig::write("typed", &config_with_raw_password("8675309"));
    let error = Config::load(&file.0).expect_err("an integer password must not load");
    let rendered = format!("{error:#}");

    assert!(
        rendered.contains(REDACTED),
        "the value must leave a marker behind: {rendered}"
    );
    assert!(
        rendered.contains("invalid type") && rendered.contains("expected a string"),
        "the parser's account of the mistake must survive: {rendered}"
    );
}

/// Each quote kind is scanned by its own escape rules, and closing a
/// segment in the right place is what keeps the rest of the sentence alive.
///
/// A backtick segment is a `{}` rendering with no escapes: a backslash
/// inside one is just a byte, and skipping the character behind it would
/// swallow the closing backtick and take the rest of the message with it.
/// A double-quoted segment is a `{:?}` rendering where `\\` must be
/// stepped over whole — a scan that read its second half as an escape
/// would run past the real closing quote and redact the `expected` clause,
/// which is the half of the message the operator fixes the typo by.
#[test]
fn each_quote_kind_is_scanned_by_its_own_rules() {
    assert_eq!(
        redact_quoted("unknown variant `\\`, expected one of `this`, `that`"),
        format!("unknown variant {REDACTED}, expected one of {REDACTED}, {REDACTED}"),
        "a backslash inside a backtick segment is a byte, not an escape"
    );

    // A backtick segment ends only where a real message goes on. A
    // backtick followed by anything else is part of the value, and a
    // segment that never meets a real end runs to the end of the message.
    assert_eq!(
        redact_quoted("unknown variant `a`b c`, expected `x` or `y`"),
        format!("unknown variant {REDACTED}, expected {REDACTED} or {REDACTED}"),
    );
    assert_eq!(
        redact_quoted("unknown variant `a` b"),
        format!("unknown variant {REDACTED}"),
    );
    // A value that holds serde's own clause closes at the clause serde
    // wrote, the last one, and the list after it is still read as a list.
    assert_eq!(
        redact_quoted("unknown variant `x`, expected y`, expected one of `a`, `b`"),
        format!("unknown variant {REDACTED}, expected one of {REDACTED}, {REDACTED}"),
    );

    let file = TempConfig::write(
        "trailing-backslash-keeps-expected",
        &config_with_raw_user("'user1:hunter2-TAILSECRET\\'"),
    );
    let error = Config::load(&file.0).expect_err("a string where a table belongs must not load");
    let rendered = format!("{error:#}");
    assert!(
        rendered.contains(", expected struct User"),
        "the escape skip must close at the real quote, not run past it: {rendered}"
    );
}

/// A double-quoted segment with nothing closing it redacts to the end of the
/// message.
#[test]
fn an_unclosed_double_quoted_segment_runs_out_at_the_end() {
    assert_eq!(closing_quote("hunter2", '"'), None, "no quote at all");
    // The other way of reaching the end: the escape skip steps over the
    // last byte instead of landing on it.
    assert_eq!(closing_quote("hunter2\\", '"'), None, "a lone backslash");
    assert_eq!(closing_quote("hunter2\"", '"'), Some(7), "a closed segment");

    assert_eq!(
        redact_quoted("invalid type: string \"user1:hunter2"),
        format!("invalid type: string {REDACTED}"),
        "an unpaired quote redacts everything after it"
    );
}

/// A span the text cannot place must cost the position, not the message,
/// and must not become a line the fault is not on.
#[test]
fn an_unplaceable_offset_has_no_position() {
    let text = "a = \"é\"\n";

    assert_eq!(line_and_column(text, 0), Some((1, 1)));
    // Column 7 rather than the byte offset's 8: the accented character is
    // two bytes and one column, which is what an editor shows.
    assert_eq!(line_and_column(text, 7), Some((1, 7)));
    assert_eq!(line_and_column(text, 6), None, "inside a character");
    assert_eq!(line_and_column(text, 99), None, "past the end");
}
