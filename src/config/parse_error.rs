use std::path::Path;

use anyhow::anyhow;

/// Renders a TOML parse failure without the source line it points at.
///
/// The `toml` crate's `Display` for a deserialization error prints the offending
/// line under a caret, the way a compiler does. That is the wrong shape for this
/// file, and only for this file: a syntax error on a `password = ...` line puts
/// the password on stderr at startup and on every `SIGHUP` reload, and
/// `Restart=on-failure` repeats a failing start every few seconds. So the error
/// never reaches the chain at all. What is
/// reported is the parser's own message plus the position it points at, and the
/// configuration text is not in scope for either.
///
/// The file, line and column are still named. See [`redact_quoted`] for the
/// part of the message that would otherwise copy the value.
pub(crate) fn parse_error(path: &Path, text: &str, error: &toml::de::Error) -> anyhow::Error {
    let message = redact_quoted(error.message());

    // No span, or a span this text cannot place: the message is worth having
    // without a position, and a position that is not the mistake's is worse
    // than none.
    let Some((line, column)) = error
        .span()
        .and_then(|span| line_and_column(text, span.start))
    else {
        return anyhow!("failed to parse config file {}: {message}", path.display());
    };

    anyhow!(
        "failed to parse config file {} at line {line}, column {column}: {message}",
        path.display()
    )
}

/// What a redacted quoted segment is replaced by.
const REDACTED: &str = "`<redacted>`";

/// Replaces every quoted segment of a parser message with [`REDACTED`].
///
/// Keeping the source line out of the error is not enough on its own, because
/// `toml::de::Error::message` quotes the offending value itself whenever serde
/// is the one that objected. Which quotes it uses is decided by the type serde
/// found, and both kinds carry a value: `password = 8675309` renders as
/// ``invalid type: integer `8675309`, expected a string``, while anything serde
/// reads as a string keeps its double quotes, so `users = ["user1:hunter2"]`
/// renders as `invalid type: string "user1:hunter2", expected struct User`,
/// credentials included. Either way that is the password on stderr by a
/// different route.
///
/// So both characters open a segment, and a segment ends at the same character
/// that opened it: a backtick inside a double-quoted string belongs to the
/// redaction rather than starting another one, which is what keeps a password
/// containing a backtick from splitting its own rendering into "safe" halves.
/// Keys are quoted the same way and are redacted with them; that costs the
/// operator nothing the line and column do not still give them.
///
/// A double quote inside the value is the same trap one level down. serde
/// renders a string with `{:?}`, so `hun"ter2` arrives as `hun\"ter2`, and a
/// scan that stops at the first `"` it sees closes the segment in the middle of
/// the secret and puts the rest of it back in the sentence. Hence
/// [`closing_quote`], which skips the character after every backslash.
fn redact_quoted(message: &str) -> String {
    let mut redacted = String::with_capacity(message.len());
    let mut rest = message;

    while let Some(open) = rest.find(is_quote) {
        redacted.push_str(&rest[..open]);
        redacted.push_str(REDACTED);

        // Both quote characters are ASCII, so this byte is the whole character.
        let quote = char::from(rest.as_bytes()[open]);

        // An unpaired opening quote opens a segment with no end, so everything
        // after it is part of the redaction rather than part of the message.
        let Some(close) = closing_quote(&rest[open + 1..], quote) else {
            return redacted;
        };
        rest = &rest[open + 1 + close + 1..];
    }

    redacted.push_str(rest);
    redacted
}

/// The offset of the character that closes a segment `quote` opened, if there
/// is one, counted from the character after that opening quote.
///
/// Only a double-quoted segment has an escape convention to respect, because
/// only it is a `{:?}` rendering: serde spells the value it rejected with
/// `Debug`, so a double quote inside it arrives as `\"` and a backslash as
/// `\\`. Skipping the character after every backslash is what keeps both from
/// being read as the end of the segment. The last backslash before the real
/// closing quote is `\\`'s second half, so the skip lands on that quote rather
/// than over it.
///
/// A backtick segment has no escapes; see [`closing_backtick`].
///
/// Bytes rather than characters throughout. Neither the backslash nor either
/// quote can appear inside a multi-byte UTF-8 character, so a skip that lands
/// mid-character cannot be mistaken for one of them, and the offset returned
/// always points at an ASCII quote.
fn closing_quote(rest: &str, quote: char) -> Option<usize> {
    if quote != '"' {
        return closing_backtick(rest);
    }

    // An iterator rather than a hand-stepped index: every pass consumes at
    // least one byte, so the scan cannot fail to terminate, and a defect in
    // the skip is a wrong answer instead of a hung error path.
    let mut bytes = rest.bytes().enumerate();
    while let Some((index, byte)) = bytes.next() {
        match byte {
            // The skip lands on the escaped byte. A message that ends in a
            // lone backslash has nothing to skip and the iterator runs out: an
            // opening quote with no close, redacted to the end.
            b'\\' => {
                bytes.next();
            }
            b'"' => return Some(index),
            _ => {}
        }
    }

    None
}

/// The clauses serde writes after a value it quotes in backticks.
///
/// serde writes the value, then one of these, once, and nothing it quotes from
/// the file comes after it.
const CLAUSES: [&str; 2] = [", expected ", ", there are "];

/// What follows a closing backtick in a list of names serde writes, such as
/// `` `a`, `b` `` or `` `a` or `b` ``.
const LIST_SEPARATORS: [&str; 2] = [", `", " or `"];

/// The offset of the backtick that closes a backtick segment, counted like
/// [`closing_quote`].
///
/// The last backtick followed by one of [`CLAUSES`], if there is one: the value
/// comes before serde's own clause, so a value that holds a clause of its own
/// cannot close its segment before serde's. Otherwise the first backtick that
/// ends the message or is followed by one of [`LIST_SEPARATORS`], which is how
/// the names after a clause are closed. A backtick followed by anything else is
/// inside the value. `None` when no backtick qualifies, which redacts to the
/// end of the message: the lexer's own messages can end that way, and they
/// quote no value, so the cost is the rest of a sentence and never a secret.
fn closing_backtick(rest: &str) -> Option<usize> {
    let followed_by = |index: usize, phrases: &[&str]| {
        let after = &rest[index + 1..];
        phrases.iter().any(|phrase| after.starts_with(phrase))
    };
    rest.rmatch_indices('`')
        .map(|(index, _)| index)
        .find(|&index| followed_by(index, &CLAUSES))
        .or_else(|| {
            rest.match_indices('`')
                .map(|(index, _)| index)
                .find(|&index| index + 1 == rest.len() || followed_by(index, &LIST_SEPARATORS))
        })
}

/// Whether `character` is one of the two a parser message quotes with.
fn is_quote(character: char) -> bool {
    character == '`' || character == '"'
}

/// The 1-based line and column of a byte offset into `text`, if it has one.
///
/// The `toml` crate reports a span and renders the position itself, but only as
/// part of the caret block [`parse_error`] exists to avoid, so the arithmetic is
/// repeated here. Columns are counted in characters rather than bytes, which is
/// what an editor shows.
///
/// `None` for an offset past the end of `text` or one landing inside a
/// multi-byte character: the position is a convenience on the way to an error
/// message, so it must not become a panic of its own. Nor may it become a
/// fabricated line 1, column 1, which would send the operator to a line that is
/// not the one at fault.
fn line_and_column(text: &str, offset: usize) -> Option<(usize, usize)> {
    let before = text.get(..offset)?;

    let line = before.matches('\n').count() + 1;
    let column = before
        .rsplit_once('\n')
        .map_or(before, |(_, tail)| tail)
        .chars()
        .count()
        + 1;

    Some((line, column))
}

#[cfg(test)]
mod tests;
