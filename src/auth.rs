//! HTTP Basic authentication (RFC 7617) for CONNECT requests.
//!
//! # Which header
//!
//! Surge sends credentials on every CONNECT request, in `Proxy-Authorization`
//! (D3). `Authorization` is accepted as well, for a client that treats the
//! proxy as an origin: every value of `Proxy-Authorization` is tried first,
//! then every value of `Authorization`, and any one matching is enough.
//! [`MAX_CREDENTIAL_VALUES`] bounds how many values a request may carry.
//!
//! # Comparison discipline
//!
//! Username *and* password are compared with [`subtle::ConstantTimeEq`], and the
//! loop over configured users deliberately does not stop at the first match, so
//! neither the position of the matching user nor the length of a matching prefix
//! is observable in the response time. What does remain observable is the
//! *length* of the configured secrets: `ct_eq` reports a mismatch immediately
//! when two slices differ in length. Credentials live in the config file as
//! plaintext, so there is no way around that short of hashing them, and a length
//! oracle on a password is not a meaningful attack.
//!
//! Comparison is on raw bytes rather than decoded text, so it is independent of
//! whether the client encoded the credentials as UTF-8 or ISO-8859-1
//! (RFC 7617 §2.1 leaves that partly open).

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config;
use crate::h3api::{FieldValue, Fields};

/// The field a 407 carries its challenge in (RFC 9110 §11.7.1).
const PROXY_AUTHENTICATE: &str = "proxy-authenticate";

/// The two fields credentials are accepted in, in the order they are tried
/// (decision D3).
///
/// Public only so that the `auth` fuzz target drives the same list.
#[doc(hidden)]
pub const CREDENTIAL_FIELDS: [&str; 2] = ["proxy-authorization", "authorization"];

/// The most credential field values one request may carry.
///
/// One per accepted field name (D3). A request carrying more is refused with
/// 400 before any value is tried, and every value tried and refused is charged
/// one failure (D76), so this bounds both the work and the guesses one request
/// carries.
pub const MAX_CREDENTIAL_VALUES: usize = CREDENTIAL_FIELDS.len();

/// The challenge offered when credentials are missing or wrong.
///
/// RFC 9110 §11.7.1 requires a `Proxy-Authenticate` field on every 407. Surge
/// sends credentials up front and does not wait to be challenged, so this is for
/// interoperability and for whoever is debugging with `curl`.
///
/// RFC 7617 §2 makes `realm` required for Basic, so the challenge carries one.
/// Any peer that completes a handshake can read it, so it says no more than a
/// 407 already does: it names neither the protocol nor a product (D73).
const CHALLENGE: &str = "Basic realm=\"proxy\"";

/// Checks request credentials against the configured users.
pub struct Authenticator {
    users: Vec<config::User>,
}

/// Why a request's credentials were not accepted.
///
/// No variant carries anything derived from the password: this type exists to be
/// logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denied {
    /// Neither `Proxy-Authorization` nor `Authorization` was present.
    Missing,
    /// A credentials field was present but unusable.
    Malformed(&'static str),
    /// Well-formed credentials that match no configured user.
    Rejected {
        /// The user-id the client claimed. Not a secret, and the only way to tell
        /// a typo apart from a scan in the logs.
        ///
        /// Bounded by [`crate::logfmt::bounded_bytes`] where it is built: the
        /// peer chooses its length, up to a whole field section.
        username: String,
    },
}

impl Denied {
    /// A short, credential-free description, suitable for a log field.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Missing => "no credentials",
            Self::Malformed(reason) => reason,
            Self::Rejected { .. } => "credentials rejected",
        }
    }

    /// The user-id the client claimed, when it sent a parseable one.
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::Rejected { username } => Some(username),
            _ => None,
        }
    }
}

/// Every refusal one request's credentials drew, in the order they were tried.
///
/// One entry per credential field value that was tried and refused, the unit
/// `[security] max_auth_failures` counts. A request carrying no credential value
/// draws the single [`Denied::Missing`] entry, so there is always at least one,
/// and never more than [`MAX_CREDENTIAL_VALUES`].
///
/// Built only by [`Authenticator::authenticate`] and `From<Denied>`, which
/// never make it empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denials(Vec<Denied>);

impl Denials {
    /// The refusal that is reported.
    ///
    /// The first one, which comes from the highest-priority header, so it is the
    /// one most likely to be the client's real attempt.
    pub fn reported(&self) -> &Denied {
        &self.0[0]
    }

    /// The user-id each refused value claimed, in the order they were tried.
    ///
    /// One item per failure to charge, which is what [`Self::charged`] counts.
    pub fn claims(&self) -> impl Iterator<Item = Option<&str>> {
        self.0.iter().map(Denied::username)
    }

    /// How many authentication failures this request is charged.
    pub fn charged(&self) -> usize {
        self.0.len()
    }
}

impl From<Denied> for Denials {
    fn from(denied: Denied) -> Self {
        Self(vec![denied])
    }
}

impl Authenticator {
    /// Builds an authenticator from the `[auth]` section.
    pub fn new(auth: &config::Auth) -> Self {
        Self {
            users: auth.users.clone(),
        }
    }

    /// Whether no credentials are required at all.
    ///
    /// True when no users are configured, which makes this an open proxy;
    /// [`config::Config::warnings`] reports it at startup.
    pub fn is_disabled(&self) -> bool {
        self.users.is_empty()
    }

    /// Whether `username` is one of the configured user-ids.
    ///
    /// What a failure is charged to depends on this: a guess at a user that
    /// exists goes in that user's own bucket, and a guess at a name nobody has
    /// goes in the one no success ever clears (see [`crate::tunnel::Context`]).
    ///
    /// Compared the way [`Self::verify`] compares, under the module header's
    /// discipline and with its length caveat: the response is a 407 either way,
    /// and a name that can be found by timing reveals which user-ids exist.
    pub(crate) fn is_configured(&self, username: &str) -> bool {
        let mut configured = subtle::Choice::from(0u8);

        for user in &self.users {
            configured |= user.username.as_bytes().ct_eq(username.as_bytes());
        }

        bool::from(configured)
    }

    /// Authenticates a request's headers.
    ///
    /// `Ok(None)` means authentication is disabled, `Ok(Some(username))` names the
    /// user that matched. The error carries one entry per credential value that
    /// was tried and refused ([`Denials`]).
    ///
    /// A value that matches ends the loop, so the values after it are neither
    /// tried nor charged: this returns what the request *is*, and a request that
    /// authenticates is not a failure.
    pub fn authenticate(&self, fields: &Fields) -> Result<Option<&str>, Denials> {
        if self.is_disabled() {
            return Ok(None);
        }

        let mut denials = Vec::new();

        for value in credentials(fields) {
            match self.check(value) {
                Ok(username) => return Ok(Some(username)),
                Err(reason) => denials.push(reason),
            }
        }

        if denials.is_empty() {
            return Err(Denied::Missing.into());
        }
        Err(Denials(denials))
    }

    /// Validates one credentials field value.
    fn check(&self, value: &FieldValue) -> Result<&str, Denied> {
        let value = value
            .to_str()
            .ok_or(Denied::Malformed("credentials are not valid UTF-8"))?;

        let token = basic_token(value)?;
        let decoded = decode_base64(token.as_bytes())
            .ok_or(Denied::Malformed("credentials are not valid base64"))?;

        // RFC 7617 §2: `user-id ":" password`, split at the *first* colon since
        // a password may contain colons of its own.
        let colon = decoded
            .iter()
            .position(|byte| *byte == b':')
            .ok_or(Denied::Malformed(
                "credentials have no user-id/password colon",
            ))?;
        let (username, password) = (&decoded[..colon], &decoded[colon + 1..]);

        self.verify(username, password)
            .ok_or_else(|| Denied::Rejected {
                username: crate::logfmt::bounded_bytes(username).into_owned(),
            })
    }

    /// Constant-time lookup of a username/password pair.
    ///
    /// Runs over every configured user, whatever happens, and combines the two
    /// comparisons with a non-short-circuiting `&`.
    fn verify(&self, username: &[u8], password: &[u8]) -> Option<&str> {
        let mut matched = None;

        for user in &self.users {
            let hit =
                user.username.as_bytes().ct_eq(username) & user.password.as_bytes().ct_eq(password);

            if bool::from(hit) {
                matched = Some(user.username.as_str());
            }
        }

        matched
    }
}

/// The `Proxy-Authenticate` field a 407 response carries.
pub fn challenge_fields() -> Fields {
    let mut fields = Fields::new();
    fields.append(PROXY_AUTHENTICATE, FieldValue::from_static(CHALLENGE));
    fields
}

/// Whether a field carries credentials, and so must never be logged verbatim.
///
/// Both names [`credentials`] reads, from the same list, matched
/// case-insensitively so the redaction does not depend on the codec having
/// lowercased the name.
pub(crate) fn is_credential_field(name: &str) -> bool {
    CREDENTIAL_FIELDS
        .iter()
        .any(|field| name.eq_ignore_ascii_case(field))
}

/// Every credentials field value, in the order they are tried.
fn credentials(fields: &Fields) -> impl Iterator<Item = &FieldValue> {
    CREDENTIAL_FIELDS
        .into_iter()
        .flat_map(|name| fields.get_all(name))
}

/// How many credential field values a request carries, across both names.
///
/// Counted rather than judged here, so the caller decides what to do with the
/// number and this stays the one place that knows which fields carry
/// credentials. Compare it against [`MAX_CREDENTIAL_VALUES`].
pub fn credential_values(fields: &Fields) -> usize {
    credentials(fields).count()
}

/// Strips the `Basic` scheme, returning the base64 token.
///
/// RFC 9110 §11.1 makes the scheme name case-insensitive.
///
/// A value with no space in it is a scheme with no token or a token with no
/// scheme. The field codec trims the whitespace around a value, so `Basic `
/// arrives as `Basic` and is the first of the two.
fn basic_token(value: &str) -> Result<&str, Denied> {
    let (scheme, token) = value.split_once(' ').ok_or(Denied::Malformed(
        "credentials are not an auth scheme followed by a token",
    ))?;

    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(Denied::Malformed("auth scheme is not Basic"));
    }

    // A single space is the norm, but the grammar allows more whitespace between
    // the scheme and the token.
    Ok(token.trim_start_matches(' '))
}

/// Decodes standard base64 (RFC 4648 §4).
///
/// Hand-rolled (D13). Deliberately strict about
/// framing (length a multiple of four, padding only at the very end), because
/// the input is an authentication credential, and lenient only about the unused
/// low bits of a padded quantum, which some encoders leave non-zero.
///
/// The output is a user-id and a password, right or wrong, so it is cleared
/// when dropped, on the early returns as well. It is allocated once at its
/// final size, so no reallocation leaves an uncleared copy behind.
///
/// That clears this one copy and no other. The configured password is a plain
/// `String` in `config::User`, which every `Config` holds; [`Authenticator`]
/// keeps a clone of it; and the base64 text this decodes stays in the
/// request's `Fields`, which `conn::handle_request` holds until the tunnel the
/// request opened has ended. None of those is cleared when dropped.
pub(crate) fn decode_base64(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }

    let quanta = input.len() / 4;
    let mut out = Zeroizing::new(Vec::with_capacity(quanta * 3));

    // The length check above is what makes the remainder half of `as_chunks`
    // empty, so nothing is dropped by looking only at the quanta.
    for (index, quantum) in input.as_chunks::<4>().0.iter().enumerate() {
        let padding = if index + 1 == quanta {
            quantum.iter().filter(|byte| **byte == b'=').count()
        } else {
            0
        };
        // "====" carries nothing and "=xxx" is not padding at all.
        if padding > 2 {
            return None;
        }

        let significant = 4 - padding;
        let mut bits: u32 = 0;
        for byte in &quantum[..significant] {
            // Catches '=' inside a quantum as well as any non-alphabet byte,
            // whitespace and newlines included.
            bits = (bits << 6) | u32::from(sextet(*byte)?);
        }

        // Left-align the significant bits into a full 24-bit group.
        bits <<= 6 * padding;
        let group = bits.to_be_bytes();
        out.extend_from_slice(&group[1..4 - padding]);
    }

    Some(out)
}

/// The 6-bit value of one base64 alphabet character.
fn sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
