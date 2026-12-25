//! Inbound request debug logging and credential redaction.

use tracing::debug;

use crate::auth;
use crate::h3api::{FieldValue, Request};
use crate::logfmt::bounded;

/// Logs every inbound request at DEBUG, with credentials redacted.
///
/// The header name and the auth scheme are kept and only the secret is redacted, so a client
/// sending the wrong scheme or field is visible in the log.
pub(super) fn log_request(req: &Request, stream_id: u64) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }

    let headers: Vec<String> = req
        .fields
        .iter()
        .map(|(name, value)| {
            let name = bounded(name);
            if auth::is_credential_field(&name) {
                return format!("{name}: {}", redact_credentials(value));
            }
            match value.to_str() {
                Some(value) => format!("{name}: {}", bounded(value)),
                None => format!("{name}: <{} non-utf8 bytes>", value.len()),
            }
        })
        .collect();

    // Every value below is the peer's, chosen before it has authenticated, so `bounded` cuts each
    // one. Those printed with `?` are escaped as well, as the 501 line in `route` does.
    let protocol = req.protocol.as_deref().map(bounded);
    let authority = req.authority.as_deref().map(bounded);
    let scheme = req.scheme.as_deref().map(bounded);

    // `:method` is a token and `:path` is pchar, `/` and `?` only, so `%` cannot forge a line with
    // either.
    debug!(
        stream_id,
        method = %bounded(req.method.as_str()),
        path = %bounded(req.path.as_deref().unwrap_or_default()),
        authority = ?authority,
        scheme = ?scheme,
        protocol = ?protocol,
        headers = ?headers,
        "inbound request"
    );
}

/// Renders a credential header value as its scheme plus the size of the secret.
///
/// The length is kept because it is diagnostic ("Basic <redacted 0 bytes>" is a client sending an
/// empty credential, which looks nothing like a wrong password), and because it reveals nothing a
/// network observer could not count for itself.
///
/// The scheme is echoed only when it is short and alphanumeric. It is attacker-controlled, so this
/// bounds what an unauthenticated peer can write into the log: without the check, a huge or
/// newline-laden "scheme" could bloat the log or forge log lines through it.
pub(super) fn redact_credentials(value: &FieldValue) -> String {
    /// Longest scheme name echoed into the log. "Negotiate" is 9.
    const MAX_SCHEME: usize = 16;

    let Some(text) = value.to_str() else {
        return format!("<redacted {} bytes>", value.len());
    };

    match text.split_once(' ') {
        Some((scheme, secret))
            if !scheme.is_empty()
                && scheme.len() <= MAX_SCHEME
                && scheme.chars().all(|c| c.is_ascii_alphanumeric()) =>
        {
            // Extra spaces between scheme and token are legal, and are not secret.
            let secret = secret.trim_start_matches(' ');
            format!("{scheme} <redacted {} bytes>", secret.len())
        }
        // No scheme, or one not worth trusting: redact the whole value.
        _ => format!("<redacted {} bytes>", text.len()),
    }
}
