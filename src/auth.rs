//! HTTP Basic authentication (RFC 7617) for CONNECT requests.
//!
//! # Which header
//!
//! Surge sends credentials on every CONNECT request, in `Proxy-Authorization` (D3). `Authorization`
//! is accepted as well, for a client that treats the proxy as an origin: every value of
//! `Proxy-Authorization` is tried first, then every value of `Authorization`, and any one matching
//! is enough. [`MAX_CREDENTIAL_VALUES`] bounds how many values a request may carry.
//!
//! # Comparison discipline
//!
//! Username *and* password are compared with [`aws_lc_rs::constant_time::verify_slices_are_equal`],
//! and the loop over configured users deliberately does not stop at the first match, so neither the
//! position of the matching user nor the length of a matching prefix is observable in the response
//! time. What does remain observable is the *length* of the configured secrets:
//! `verify_slices_are_equal` reports a mismatch immediately when two slices differ in length.
//! Credentials live in the config file as plaintext, so there is no way around that short of
//! hashing them, and a length oracle on a password is not a meaningful attack.
//!
//! Comparison is on raw bytes rather than decoded text, so it is independent of whether the client
//! encoded the credentials as UTF-8 or ISO-8859-1 (RFC 7617 §2.1 leaves that partly open).

use crate::config;
use crate::h3api::{FieldValue, Fields};

/// Constant-time byte-slice equality backed by AWS-LC's `CRYPTO_memcmp`, returning `1` when equal
/// and `0` otherwise.
fn ct_eq(a: &[u8], b: &[u8]) -> u8 {
    u8::from(aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok())
}

/// The field a 407 carries its challenge in (RFC 9110 §11.7.1).
const PROXY_AUTHENTICATE: &str = "proxy-authenticate";

/// The two fields credentials are accepted in, in the order they are tried (decision D3).
///
/// Public only so that the `auth` fuzz target drives the same list.
#[doc(hidden)]
pub const CREDENTIAL_FIELDS: [&str; 2] = ["proxy-authorization", "authorization"];

/// The most credential field values one request may carry.
///
/// One per accepted field name (D3). A request carrying more is refused with 400 before any value
/// is tried. A refused request is charged one failure per value tried (D76), and a request that one
/// of its values authenticates is charged nothing, so this bounds both the work and the guesses one
/// request carries.
pub const MAX_CREDENTIAL_VALUES: usize = CREDENTIAL_FIELDS.len();

/// The challenge offered when credentials are missing or wrong.
///
/// RFC 9110 §11.7.1 requires a `Proxy-Authenticate` field on every 407. Surge sends credentials up
/// front and does not wait to be challenged, so this is for interoperability and for whoever is
/// debugging with `curl`.
///
/// RFC 7617 §2 makes `realm` required for Basic, so the challenge carries one. Any peer that
/// completes a handshake can read it, so it says no more than a 407 already does: it names neither
/// the protocol nor a product (D73).
const CHALLENGE: &str = "Basic realm=\"proxy\"";

/// Checks request credentials against the configured users.
pub struct Authenticator {
    users: Vec<config::User>,
}

/// Why a request's credentials were not accepted.
///
/// No variant carries anything derived from the password: this type exists to be logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Denied {
    /// Neither `Proxy-Authorization` nor `Authorization` was present.
    Missing,
    /// A credentials field was present but unusable.
    Malformed(&'static str),
    /// Well-formed credentials that match no configured user.
    Rejected {
        /// The user-id the client claimed. Not a secret, and the only way to tell a typo apart from
        /// a scan in the logs.
        ///
        /// Bounded by [`crate::logfmt::bounded_bytes`] where it is built: the peer chooses its
        /// length, up to a whole field section.
        username: String,
    },
}

impl Denied {
    /// A short, credential-free description, suitable for a log field.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Missing => "no credentials",
            Self::Malformed(reason) => reason,
            Self::Rejected { .. } => "credentials rejected",
        }
    }

    /// The user-id the client claimed, when it sent a parseable one.
    pub(crate) fn username(&self) -> Option<&str> {
        match self {
            Self::Rejected { username } => Some(username),
            _ => None,
        }
    }
}

/// Every refusal one request's credentials drew, in the order they were tried.
///
/// One entry per credential field value that was tried and refused, the unit
/// `[security] max_auth_failures` counts. A request carrying no credential value draws the single
/// `Denied::Missing` entry, so an error [`Denials`] always has at least one entry, and production
/// requests never exceed [`MAX_CREDENTIAL_VALUES`].
///
/// Stores up to [`MAX_CREDENTIAL_VALUES`] entries inline on the stack so 407 refusals and
/// dual-header retries allocate nothing on the heap; extra entries from tests or fuzzers spill
/// into a `Vec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denials {
    inline: [Option<Denied>; MAX_CREDENTIAL_VALUES],
    inline_len: u8,
    spill: Vec<Denied>,
}

impl Denials {
    /// An empty refusal list with zero heap allocation.
    fn empty() -> Self {
        Self {
            inline: [const { None }; MAX_CREDENTIAL_VALUES],
            inline_len: 0,
            spill: Vec::new(),
        }
    }

    /// Appends `denied`, keeping up to [`MAX_CREDENTIAL_VALUES`] entries inline on the stack.
    fn push(&mut self, denied: Denied) {
        let index = usize::from(self.inline_len);
        if index < MAX_CREDENTIAL_VALUES {
            self.inline[index] = Some(denied);
            self.inline_len += 1;
        } else {
            self.spill.push(denied);
        }
    }

    /// Whether no credential values were refused.
    pub(crate) fn is_empty(&self) -> bool {
        self.inline_len == 0
    }

    /// Iterates over every refused credential value in the order it was tried.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Denied> {
        self.inline[..usize::from(self.inline_len)]
            .iter()
            .flatten()
            .chain(self.spill.iter())
    }

    /// The refusal that is reported.
    ///
    /// The first one, which comes from the highest-priority header, so it is the one most likely to
    /// be the client's real attempt.
    pub(crate) fn reported(&self) -> &Denied {
        self.inline[0]
            .as_ref()
            .expect("error Denials always contains at least one entry")
    }

    /// The user-id each refused value claimed, in the order they were tried.
    ///
    /// One item per failure to charge, which is what [`Self::charged`] counts.
    pub fn claims(&self) -> impl Iterator<Item = Option<&str>> {
        self.iter().map(Denied::username)
    }

    /// How many authentication failures this request is charged.
    pub fn charged(&self) -> usize {
        usize::from(self.inline_len) + self.spill.len()
    }
}

impl From<Denied> for Denials {
    fn from(denied: Denied) -> Self {
        let mut denials = Self::empty();
        denials.push(denied);
        denials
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
    pub(crate) fn is_disabled(&self) -> bool {
        self.users.is_empty()
    }

    /// Whether `username` is one of the configured user-ids.
    ///
    /// What a failure is charged to depends on this: a guess at a user that exists goes in that
    /// user's own bucket, and a guess at a name nobody has goes in the one no success ever clears
    /// (see [`crate::tunnel::Context`]).
    ///
    /// Compared the way [`Self::verify`] compares, under the module header's discipline and with
    /// its length caveat: the response is a 407 either way, and a name that can be found by timing
    /// reveals which user-ids exist.
    pub(crate) fn is_configured(&self, username: &str) -> bool {
        let mut configured = 0u8;

        for user in &self.users {
            configured |= ct_eq(user.username.as_bytes(), username.as_bytes());
        }

        std::hint::black_box(configured) != 0
    }

    /// Authenticates a request's headers.
    ///
    /// `Ok(None)` means authentication is disabled, `Ok(Some(username))` names the user that
    /// matched. The error carries one entry per credential value that was tried and refused
    /// ([`Denials`]).
    ///
    /// A value that matches ends the loop, so the values after it are neither tried nor charged:
    /// this returns what the request *is*, and a request that authenticates is not a failure.
    pub fn authenticate(&self, fields: &Fields) -> Result<Option<&str>, Denials> {
        self.authenticate_detailed(fields).map(|(user, _)| user)
    }

    /// Like [`Self::authenticate`], also returning any earlier credential values that failed
    /// before a later header matched.
    pub(crate) fn authenticate_detailed(
        &self,
        fields: &Fields,
    ) -> Result<(Option<&str>, Denials), Denials> {
        if self.is_disabled() {
            return Ok((None, Denials::empty()));
        }

        let mut denials = Denials::empty();

        for value in credentials(fields) {
            match self.check(value) {
                Ok(username) => return Ok((Some(username), denials)),
                Err(reason) => denials.push(reason),
            }
        }

        if denials.is_empty() {
            return Err(Denied::Missing.into());
        }
        Err(denials)
    }

    /// Validates one credentials field value.
    fn check(&self, value: &FieldValue) -> Result<&str, Denied> {
        let value = value
            .to_str()
            .ok_or(Denied::Malformed("credentials are not valid UTF-8"))?;

        let token = basic_token(value)?;
        crate::base64::decode_with(token.as_bytes(), |decoded| {
            // RFC 7617 §2: `user-id ":" password`, split at the *first* colon since a password may
            // contain colons of its own.
            let (username, password) =
                decoded
                    .split_once(|&byte| byte == b':')
                    .ok_or(Denied::Malformed(
                        "credentials have no user-id/password colon",
                    ))?;

            self.verify(username, password)
                .ok_or_else(|| Denied::Rejected {
                    username: crate::logfmt::bounded_bytes(username).into_owned(),
                })
        })
        .ok_or(Denied::Malformed("credentials are not valid base64"))?
    }

    /// Constant-time lookup of a username/password pair.
    ///
    /// Runs over every configured user, whatever happens, and combines the two comparisons with a
    /// non-short-circuiting `&`.
    fn verify(&self, username: &[u8], password: &[u8]) -> Option<&str> {
        let mut matched = None;

        for user in &self.users {
            let hit = ct_eq(user.username.as_bytes(), username)
                & ct_eq(user.password.as_bytes(), password);

            if std::hint::black_box(hit) != 0 {
                matched = Some(user.username.as_str());
            }
        }

        matched
    }
}

/// Pre-built `Proxy-Authenticate` field list for 407 responses (zero heap allocation).
static CHALLENGE_FIELDS: [(&str, FieldValue); 1] =
    [(PROXY_AUTHENTICATE, FieldValue::from_static(CHALLENGE))];

/// The `Proxy-Authenticate` field a 407 response carries.
pub(crate) fn challenge_fields() -> Fields {
    Fields::from_static(&CHALLENGE_FIELDS)
}

/// Whether a field carries credentials, and so must never be logged verbatim.
///
/// Both names [`credentials`] reads, from the same list, matched case-insensitively so the
/// redaction does not depend on the codec having lowercased the name.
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
/// Counted rather than judged here, so the caller decides what to do with the number and this stays
/// the one place that knows which fields carry credentials. Compare it against
/// [`MAX_CREDENTIAL_VALUES`].
#[cfg(test)]
pub(crate) fn credential_values(fields: &Fields) -> usize {
    credentials(fields).count()
}

/// Strips the `Basic` scheme, returning the base64 token.
///
/// RFC 9110 §11.1 makes the scheme name case-insensitive.
///
/// A value with no space in it is a scheme with no token or a token with no scheme. The field codec
/// trims the whitespace around a value, so `Basic ` arrives as `Basic` and is the first of the two.
pub(crate) fn basic_token(value: &str) -> Result<&str, Denied> {
    let bytes = value.as_bytes();
    let mut space = 0;
    while space < bytes.len() && bytes[space] != b' ' {
        space += 1;
    }
    if space == bytes.len() {
        return Err(Denied::Malformed(
            "credentials are not an auth scheme followed by a token",
        ));
    }

    if space != 5 || !bytes[..5].eq_ignore_ascii_case(b"basic") {
        return Err(Denied::Malformed("auth scheme is not Basic"));
    }

    // A single space is the norm, but the grammar allows more whitespace between the scheme and the
    // token.
    let mut start = 6;
    while start < bytes.len() && bytes[start] == b' ' {
        start += 1;
    }
    Ok(&value[start..])
}

#[cfg(test)]
mod tests;
