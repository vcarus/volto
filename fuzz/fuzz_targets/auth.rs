//! Two modes on HTTP Basic authentication, chosen by the first byte.
//!
//! The credentials field is the one attacker-shaped byte string this server reads *before* anything
//! has authenticated, and it goes through three hand-written passes: the scheme split, the RFC 4648
//! base64 decoder that `auth.rs` owns rather than depends on, and the user-id/password split at the
//! first colon. What comes out of the last one reaches a log line, bounded by
//! [`logfmt::bounded_bytes`], which cuts a byte string on a character boundary.
//!
//! Even inputs: arbitrary field values against an arbitrary set of configured users. Both field
//! names are used, since either may carry credentials (D3).
//!
//! Odd inputs: a round trip. Up to two users are cut from the input and configured. The first
//! user's own credentials are offered back as `Basic <base64>` encoded here, so the accept path,
//! and the constant-time comparison on it, is reached rather than left to a fuzzer that would have
//! to spell valid base64 by luck. When there are two, the first user's name is also offered with
//! the second user's password, which must pass only if some configured user holds that exact pair.
//!
//! Both modes also feed the raw input to [`logfmt::bounded`] and [`logfmt::bounded_bytes`]
//! directly. A rejected user-id reaches them on its own, but only through a base64 decode, so a
//! long or oddly-cut one is far cheaper to reach from here than through the credential the peer
//! sends.

#![no_main]

use libfuzzer_sys::fuzz_target;
use volto::auth::{Authenticator, CREDENTIAL_FIELDS, MAX_CREDENTIAL_VALUES};
use volto::config::{Auth, User};
use volto::h3api::{FieldValue, Fields};
use volto::logfmt;

/// Longest user-id or password cut out of the input.
///
/// `config` refuses a user-id longer than `logfmt::MAX_TOKEN`, so a longer one is not a
/// configuration this server would have started with.
const MAX_SECRET: usize = 32;

/// Most credential fields one request built here may carry.
///
/// More than [`MAX_CREDENTIAL_VALUES`], which is all a request reaching this server may carry:
/// `conn` refuses the rest with 400 before any value is tried (D76). The extra values are kept
/// because they cost nothing and they drive the scheme split and the base64 decoder, which is what
/// this target is for.
const MAX_VALUES: usize = 8;

/// Longest a bounded token may print as: at most 32 bytes of head (`logfmt::MAX_TOKEN`, which is
/// private to the crate), each of which may decode to a three-byte replacement character, plus the
/// suffix naming the original length.
const MAX_BOUNDED: usize = 256;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };

    // The log-side bound and escaping oracle, reached with raw bytes rather than through base64.
    let bounded = logfmt::bounded_bytes(rest);
    assert!(bounded.len() < MAX_BOUNDED, "an unbounded log token");
    let escaped = logfmt::escaped_bytes(rest);
    assert_eq!(
        escaped,
        format!("{bounded:?}"),
        "escaped_bytes must match Debug-formatted bounded_bytes"
    );
    assert!(
        escaped.starts_with('"') && escaped.ends_with('"'),
        "escaped_bytes must remain quote-framed"
    );
    assert!(
        !escaped.contains('\n') && !escaped.contains('\r'),
        "escaped_bytes must never emit raw line breaks"
    );
    if let Ok(text) = std::str::from_utf8(rest) {
        assert!(
            logfmt::bounded(text).len() < MAX_BOUNDED,
            "an unbounded token"
        );
    }

    if mode & 1 == 1 {
        round_trip(rest);
        return;
    }

    let (users, rest) = cut_users(rest, usize::from(mode >> 1) % 4);
    let authenticator = authenticator(users.clone());

    let mut fields = Fields::new();
    let mut input = rest;
    while fields.len() < MAX_VALUES {
        let Some((&selector, tail)) = input.split_first() else {
            break;
        };
        let Some((&length, tail)) = tail.split_first() else {
            break;
        };
        let length = usize::from(length) % 64;
        let Some(value) = tail.get(..length) else {
            break;
        };
        input = &tail[length..];

        // A value that would not survive `h3::message` never reaches `auth`.
        let Some(value) = FieldValue::parse(value) else {
            continue;
        };
        fields.append(
            CREDENTIAL_FIELDS[usize::from(selector) % CREDENTIAL_FIELDS.len()],
            value,
        );
    }

    let verdict = authenticator.authenticate(&fields);

    // Bidirectional equivalence against an independent strict RFC 4648 §4 + RFC 7617 reference
    // oracle: `Ok(None)` iff `users` is empty, `Ok(Some(user))` iff the oracle accepts the same
    // configured user in `Proxy-Authorization`-before-`Authorization` precedence order, and on
    // refusal exact `denials.charged() == ref_charged`.
    let ref_verdict = reference_authenticate(&users, &fields);
    match (&verdict, ref_verdict) {
        (Ok(actual), Ok(expected)) => assert_eq!(
            *actual, expected,
            "Authenticator::authenticate verdict diverged from strict RFC 4648/7617 oracle"
        ),
        (Err(denials), Err(ref_charged)) => assert_eq!(
            denials.charged(),
            ref_charged,
            "Authenticator::authenticate charge diverged from strict RFC 4648/7617 oracle"
        ),
        (actual, expected) => panic!(
            "Authenticator::authenticate verdict {actual:?} diverged from strict RFC 4648/7617 oracle {expected:?}"
        ),
    }

    if users.is_empty() {
        assert_eq!(
            verdict,
            Ok(None),
            "no users configured is no authentication"
        );
    }
    if let Err(denials) = &verdict {
        // One refusal per credential value tried and refused, which is the unit the failure budget
        // charges, and never more than the request offered.
        assert!(
            denials.charged() <= fields.len().max(1),
            "more failures charged than credential values offered"
        );
        assert!(
            fields.len() > MAX_CREDENTIAL_VALUES || denials.charged() <= MAX_CREDENTIAL_VALUES,
            "a request within the limit charged more than it may"
        );
        for username in denials.claims().flatten() {
            assert!(
                username.len() < MAX_BOUNDED,
                "an unbounded user-id was kept"
            );
        }
    }

    // The same request twice is the same answer: nothing here may depend on state carried between
    // requests.
    assert_eq!(
        authenticator.authenticate(&fields),
        verdict,
        "authentication is not a function of the request"
    );
});

/// The credentials a configured user offers must be accepted on either credential header (D3),
/// including mixed wrong-then-right and right-then-wrong dual-header requests, and one user's name
/// with another user's password must not be accepted unless configured.
fn round_trip(input: &[u8]) {
    let (users, _) = cut_users(input, 2);
    let Some(user) = users.first() else {
        return;
    };
    // RFC 7617 §2 forbids a colon in a user-id; one that carries a colon would split somewhere else
    // and is a configuration `config` refuses.
    if user.username.contains(':') {
        return;
    }
    let authenticator = authenticator(users.clone());

    for field_name in CREDENTIAL_FIELDS {
        assert_eq!(
            authenticator.authenticate(&basic_on(field_name, &user.username, &user.password)),
            Ok(Some(user.username.as_str())),
            "a configured user's own credentials must be accepted on {field_name}"
        );
    }

    let wrong_password = format!("{}!", user.password);
    let wrong_is_configured = users.iter().any(|candidate| {
        candidate.username == user.username && candidate.password == wrong_password
    });
    for fields in [
        dual_basic(
            (CREDENTIAL_FIELDS[0], &user.username, &wrong_password),
            (CREDENTIAL_FIELDS[1], &user.username, &user.password),
        ),
        dual_basic(
            (CREDENTIAL_FIELDS[0], &user.username, &user.password),
            (CREDENTIAL_FIELDS[1], &user.username, &wrong_password),
        ),
        dual_basic(
            (CREDENTIAL_FIELDS[1], &user.username, &wrong_password),
            (CREDENTIAL_FIELDS[0], &user.username, &user.password),
        ),
        dual_basic(
            (CREDENTIAL_FIELDS[1], &user.username, &user.password),
            (CREDENTIAL_FIELDS[0], &user.username, &wrong_password),
        ),
    ] {
        assert_eq!(
            authenticator.authenticate(&fields),
            Ok(Some(user.username.as_str())),
            "dual-header Basic auth must accept whichever header carries valid credentials"
        );
    }
    if !wrong_is_configured {
        let both_wrong = dual_basic(
            (CREDENTIAL_FIELDS[0], &user.username, &wrong_password),
            (CREDENTIAL_FIELDS[1], &user.username, &wrong_password),
        );
        let denials = authenticator
            .authenticate(&both_wrong)
            .expect_err("two wrong Basic headers must be rejected");
        assert_eq!(
            denials.charged(),
            2,
            "two refused Basic headers must charge two failures"
        );
    }

    // Boundary round-trips crossing `base64::STACK_DECODE_CAP` (256 bytes): decoded
    // `user:password` lengths of 255 (stack path), 256 (heap fallback), and 260 (heap fallback
    // with padding) across both `Proxy-Authorization` and `Authorization`.
    let fill_byte = input.first().map_or(b'a', |b| b'a' + (b % 25));
    let fill_char = char::from(fill_byte);
    let wrong_char = if fill_byte == b'z' {
        'a'
    } else {
        char::from(fill_byte + 1)
    };
    for decoded_len in [255usize, 256, 260] {
        let pass_len = decoded_len - user.username.len() - 1;
        let boundary_password: String = std::iter::repeat_n(fill_char, pass_len).collect();
        let mut wrong_boundary = boundary_password.clone();
        wrong_boundary.pop();
        wrong_boundary.push(wrong_char);
        let boundary_auth = Authenticator::new(&Auth {
            users: vec![User {
                username: user.username.clone(),
                password: boundary_password.clone(),
            }],
        });
        for field_name in CREDENTIAL_FIELDS {
            assert_eq!(
                boundary_auth.authenticate(&basic_on(
                    field_name,
                    &user.username,
                    &boundary_password
                )),
                Ok(Some(user.username.as_str())),
                "boundary length {decoded_len} must be accepted on {field_name}"
            );
            let denials = boundary_auth
                .authenticate(&basic_on(field_name, &user.username, &wrong_boundary))
                .expect_err("wrong boundary password must be rejected");
            assert_eq!(
                denials.charged(),
                1,
                "single wrong boundary credential must charge one failure"
            );
        }
    }

    let Some(other) = users.get(1) else {
        return;
    };
    let configured = users.iter().any(|candidate| {
        candidate.username == user.username && candidate.password == other.password
    });
    for field_name in CREDENTIAL_FIELDS {
        let mixed =
            authenticator.authenticate(&basic_on(field_name, &user.username, &other.password));
        if configured {
            assert_eq!(
                mixed,
                Ok(Some(user.username.as_str())),
                "a pair some configured user holds must be accepted on {field_name}"
            );
        } else {
            assert!(
                mixed.is_err(),
                "{:?} with another user's password must not pass on {field_name}, got {mixed:?}",
                user.username
            );
        }
    }
}

/// Encodes one HTTP Basic `FieldValue` for `username` and `password`.
fn basic_value(username: &str, password: &str) -> FieldValue {
    let token = encode_base64(format!("{username}:{password}").as_bytes());
    FieldValue::parse(format!("Basic {token}").as_bytes()).expect("a field value")
}

/// A request carrying one `Basic` credential on `field_name`.
fn basic_on(field_name: &str, username: &str, password: &str) -> Fields {
    let mut fields = Fields::new();
    fields.append(field_name, basic_value(username, password));
    fields
}

/// A request carrying two `Basic` credentials in the given header order.
fn dual_basic(first: (&str, &str, &str), second: (&str, &str, &str)) -> Fields {
    let mut fields = Fields::new();
    fields.append(first.0, basic_value(first.1, first.2));
    fields.append(second.0, basic_value(second.1, second.2));
    fields
}

/// Independent strict RFC 4648 §4 + RFC 7617 Basic-auth reference oracle matching
/// [`Authenticator::authenticate`] precedence (`Proxy-Authorization` before `Authorization`) and
/// refusal charge count.
fn reference_authenticate<'a>(
    users: &'a [User],
    fields: &Fields,
) -> Result<Option<&'a str>, usize> {
    if users.is_empty() {
        return Ok(None);
    }

    let mut charged = 0usize;
    for field_name in CREDENTIAL_FIELDS {
        for value in fields.get_all(field_name) {
            if let Some((uid, pwd)) = decode_strict_basic(value)
                && let Some(matched) = users.iter().find(|user| {
                    user.username.as_bytes() == uid.as_slice()
                        && user.password.as_bytes() == pwd.as_slice()
                })
            {
                return Ok(Some(matched.username.as_str()));
            }
            charged += 1;
        }
    }

    if charged == 0 { Err(1) } else { Err(charged) }
}

/// Parses one `Basic <base64>` credential value using strict RFC 4648 §4 framing and RFC 7617 §2
/// first-colon splitting.
fn decode_strict_basic(value: &FieldValue) -> Option<(Vec<u8>, Vec<u8>)> {
    let text = value.to_str()?;
    let (scheme, rest) = text.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let token = rest.trim_start_matches(' ');
    let decoded = decode_base64_strict(token.as_bytes())?;
    let colon = decoded.iter().position(|&byte| byte == b':')?;
    Some((decoded[..colon].to_vec(), decoded[colon + 1..].to_vec()))
}

/// Strict standard base64 decoder (RFC 4648 §4): non-empty multiple of four, strict 64-char
/// alphabet, at most two trailing `=` padding bytes in the final quantum only, and unused low bits
/// in a padded quantum ignored.
fn decode_base64_strict(input: &[u8]) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }

    let quanta = input.len() / 4;
    let mut out = Vec::with_capacity(quanta * 3);
    for (idx, chunk) in input.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == quanta;
        let pad = if is_last {
            match chunk {
                [_, _, b'=', b'='] => 2,
                [_, _, _, b'='] => 1,
                _ => 0,
            }
        } else {
            0
        };
        let sig = 4 - pad;
        let mut bits: u32 = 0;
        for &byte in &chunk[..sig] {
            let sextet = ALPHABET.iter().position(|&letter| letter == byte)?;
            bits = (bits << 6) | sextet as u32;
        }
        bits <<= 6 * pad;
        let group = bits.to_be_bytes();
        out.extend_from_slice(&group[1..1 + (3 - pad)]);
    }
    Some(out)
}

/// Cuts up to `count` users out of the input, each a user-id and a password.
fn cut_users(mut input: &[u8], count: usize) -> (Vec<User>, &[u8]) {
    let mut users = Vec::new();

    for _ in 0..count {
        let Some((username, rest)) = cut_secret(input) else {
            break;
        };
        let Some((password, rest)) = cut_secret(rest) else {
            break;
        };
        input = rest;
        users.push(User { username, password });
    }

    (users, input)
}

/// One length-prefixed secret. Configured credentials are text, so bytes that are not UTF-8 end the
/// list rather than being coerced into something the config file could not have held.
fn cut_secret(input: &[u8]) -> Option<(String, &[u8])> {
    let (&length, rest) = input.split_first()?;
    let length = usize::from(length) % (MAX_SECRET + 1);
    let secret = std::str::from_utf8(rest.get(..length)?).ok()?;
    Some((secret.to_owned(), &rest[length..]))
}

fn authenticator(users: Vec<User>) -> Authenticator {
    Authenticator::new(&Auth { users })
}

/// Standard base64 (RFC 4648 §4), written here so the round trip is judged by an encoder that is
/// not the decoder under test.
fn encode_base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut out = String::new();
    for quantum in input.chunks(3) {
        let mut bits: u32 = 0;
        for index in 0..3 {
            bits = (bits << 8) | u32::from(quantum.get(index).copied().unwrap_or(0));
        }
        let significant = quantum.len() + 1;
        for index in 0..significant {
            let sextet = (bits >> (18 - 6 * index)) & 0x3f;
            out.push(char::from(ALPHABET[sextet as usize]));
        }
        for _ in significant..4 {
            out.push('=');
        }
    }
    out
}
