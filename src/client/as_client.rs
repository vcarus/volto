//! The HTTP/3 errors as the client's own log tells them.
//!
//! [`ConnectionError`] and [`StreamError`] display a close or a reset this endpoint made as "closed
//! by this server" and "stream reset by this server". That is right in the server's log, where
//! operators and tests match those words, and wrong in `bauta`'s, where this endpoint is the
//! client. [`AsClient`] says "this client" for those two cases and leaves every other case to the
//! error's own text.

use std::fmt;

use crate::h3api::{ConnectionError, StreamError};

/// An HTTP/3 error, displayed for the client's log.
///
/// Borrowed for a log field, owned where the error goes on into an `anyhow::Error`, which keeps the
/// error's source.
#[derive(Debug)]
pub(super) struct AsClient<E>(pub(super) E);

impl fmt::Display for AsClient<&ConnectionError> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ConnectionError::Local(violation) => write!(f, "closed by this client: {violation}"),
            other => fmt::Display::fmt(other, f),
        }
    }
}

impl fmt::Display for AsClient<&StreamError> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            StreamError::Local(violation) => {
                write!(f, "stream reset by this client: {violation}")
            }
            // The prefix is `StreamError`'s own for this case.
            StreamError::Connection(error) => write!(f, "connection error: {}", AsClient(error)),
            other => fmt::Display::fmt(other, f),
        }
    }
}

impl fmt::Display for AsClient<ConnectionError> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        AsClient(&self.0).fmt(f)
    }
}

impl std::error::Error for AsClient<ConnectionError> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h3api::{Code, Violation};

    fn local_close() -> ConnectionError {
        ConnectionError::Local(Box::new(Violation::connection(
            Code::H3_SETTINGS_ERROR,
            "a setting sent twice",
        )))
    }

    fn local_reset() -> StreamError {
        StreamError::Local(Box::new(Violation::stream(
            Code::H3_FRAME_UNEXPECTED,
            "a frame out of place",
        )))
    }

    /// A close and a reset this endpoint made name the client.
    #[test]
    fn a_local_close_and_a_local_reset_name_this_client() {
        assert_eq!(
            AsClient(&local_close()).to_string(),
            "closed by this client: H3_SETTINGS_ERROR: a setting sent twice"
        );
        assert_eq!(
            AsClient(&local_reset()).to_string(),
            "stream reset by this client: H3_FRAME_UNEXPECTED: a frame out of place"
        );
        assert_eq!(
            AsClient(&StreamError::Connection(local_close())).to_string(),
            "connection error: closed by this client: H3_SETTINGS_ERROR: a setting sent twice"
        );
    }

    /// The server's own texts are unchanged, so the wrapper is the only place the client's words
    /// come from.
    #[test]
    fn the_errors_own_text_still_names_this_server() {
        assert!(local_close().to_string().contains("this server"));
        assert!(local_reset().to_string().contains("this server"));
    }

    /// Every case that is not this endpoint's own is the error's own text, nested in a stream error
    /// or not.
    #[test]
    fn every_other_case_is_the_errors_own_text() {
        let closes = [
            ConnectionError::ApplicationClose {
                code: Code::H3_NO_ERROR,
            },
            ConnectionError::Timeout,
        ];
        for close in closes {
            assert_eq!(AsClient(&close).to_string(), close.to_string());
            let nested = StreamError::Connection(close);
            assert_eq!(AsClient(&nested).to_string(), nested.to_string());
        }
        let reset = StreamError::RemoteTerminate {
            code: Code::H3_REQUEST_CANCELLED,
        };
        assert_eq!(AsClient(&reset).to_string(), reset.to_string());
    }

    /// The `sb751up7` reason is an `anyhow` chain printed with `{:#}`: an owned wrapper in it names
    /// the client.
    #[test]
    fn an_owned_close_names_this_client_in_an_error_chain() {
        let failure = anyhow::Error::new(AsClient(local_close()));
        assert_eq!(
            format!("{failure:#}"),
            "closed by this client: H3_SETTINGS_ERROR: a setting sent twice"
        );
    }
}
