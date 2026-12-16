//! The mark on an error that says a file was read and what it holds was refused.
//!
//! The binary exits with its own status for such an error when it fails to start, and the shipped
//! unit does not restart the service after that status, because no restart can succeed until the
//! file is edited. Every other start failure keeps the status a restart is made after. The rule
//! that decides between the two is ours: a file that could not be read at all (not found, a
//! permission, an I/O error) is not marked, because it can be readable at the next start, as when
//! the file system it is on is mounted later.

use std::error::Error;
use std::fmt;

/// An error whose cause is the content of a file the configuration names, or of the configuration
/// file itself: TOML that does not parse, a value [`super::Config::validate`] refuses, a
/// certificate or a key that does not parse, a key that does not match its certificate, an ECH key
/// file that is refused.
///
/// It wraps the error it marks and is invisible in every rendering: its `Display` is the wrapped
/// error's own message and its `source` is the wrapped error's source, so `{}`, `{:#}` and `{:?}`
/// print the same text with the mark as without it.
#[derive(Debug)]
struct Refused(anyhow::Error);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `write!` and not `Display::fmt`, so that `{:#}` on the outer error, which prints each
        // cause after this one itself, does not make this one print them as well.
        write!(f, "{}", self.0)
    }
}

impl Error for Refused {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.source()
    }
}

/// `error`, marked as a refusal of what a file holds.
pub(crate) fn refused(error: impl Into<anyhow::Error>) -> anyhow::Error {
    anyhow::Error::new(Refused(error.into()))
}

/// Whether `error`, or an error in its chain of causes, says that a file was read and what it holds
/// was refused: TOML that does not parse, a value that does not validate, a certificate or a key
/// that does not parse, a key that does not match its certificate, an ECH key file that is refused.
///
/// [`Config::load`](super::Config::load) and `Server::bind` give such errors. A file that could not
/// be read at all is not one of them, and no other failure is either.
pub fn is_refused(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<Refused>())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mark changes no text an operator reads, in any of the three renderings, and is found
    /// under the context a caller adds on top of it.
    #[test]
    fn the_mark_is_found_under_context_and_changes_no_text() {
        let plain = || {
            anyhow::Error::new(std::io::Error::other("the root cause"))
                .context("the middle")
                .context("the top")
        };
        let marked = refused(plain()).context("a caller's context");
        let unmarked = plain().context("a caller's context");

        assert!(is_refused(&marked));
        assert!(!is_refused(&unmarked));
        assert_eq!(format!("{marked}"), format!("{unmarked}"));
        assert_eq!(format!("{marked:#}"), format!("{unmarked:#}"));
        // A backtrace, printed when `RUST_BACKTRACE` asks for one, differs between two errors made
        // at two places, so only the text before it is compared.
        let debug = |error: &anyhow::Error| {
            let text = format!("{error:?}");
            text.split("\n\nStack backtrace:").next().map(str::to_owned)
        };
        assert_eq!(debug(&marked), debug(&unmarked));
        let causes =
            |error: &anyhow::Error| error.chain().map(|c| c.to_string()).collect::<Vec<_>>();
        assert_eq!(causes(&marked), causes(&unmarked));
    }
}
