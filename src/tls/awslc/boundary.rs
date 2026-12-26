//! The panic boundary inside the callbacks AWS-LC calls: a panic in one ends that one handshake,
//! not the process.
//!
//! # Why
//!
//! The nine callbacks are `extern "C"` functions, and a panic cannot unwind out of one: Rust aborts
//! the process at its edge, and every connection of the process ends with it. They run on the
//! peer's handshake messages, before the peer has authenticated. No panic path reachable by a peer
//! is known in them; this boundary isolates any defect not yet found.
//!
//! # The rule
//!
//! Each callback runs its body through [`guarded`], inside `std::panic::catch_unwind`. On a panic
//! the callback returns the value AWS-LC reads as failure for that callback, and the session of the
//! SSL is marked failed (`SessionShared::mark_panicked`). libssl then ends the handshake through
//! its own error path, as it does for any refusal of a callback. No unwind crosses a frame of
//! libssl, so its state and the context's are what they are after an ordinary failed handshake.
//!
//! The values, and the sentence of AWS-LC's `ssl.h` each rests on:
//!
//! - `on_read_secret`, `on_write_secret`: 0. `SSL_QUIC_METHOD`, `set_read_secret`: "It returns one
//!   on success and zero to terminate the handshake with an error." `set_write_secret` "behaves
//!   like |set_read_secret|".
//! - `on_handshake_data`, `on_flush_flight`, `on_send_alert`: 0. `SSL_QUIC_METHOD`, each of the
//!   three: "It returns one on success and zero on error."
//! - `select_alpn`: `SSL_TLSEXT_ERR_ALERT_FATAL`. `SSL_CTX_set_alpn_select_cb`: "If the server
//!   supports ALPN, but there are no protocols in common, the callback should return
//!   |SSL_TLSEXT_ERR_ALERT_FATAL| to abort the connection with a no_application_protocol alert."
//! - `judge_client_hello`: `SSL_CLIENT_HELLO_ERROR`, under `SSL_CTX_set_client_hello_cb`. `ssl.h`:
//!   "SSL_CLIENT_HELLO_ERROR indicates that a fatal error occurred while processing the
//!   ClientHello. [...] The handshake will be aborted." The alert is left as it is: libssl sets it
//!   to `internal_error` before the call (`handshake_server.cc`).
//! - `check_pin`: `ssl_verify_invalid`. `SSL_CTX_set_custom_verify`: "If the certificate is
//!   invalid, the callback should return |ssl_verify_invalid| and optionally set |*out_alert| to an
//!   alert to send to the peer." The client sets `SSL_VERIFY_PEER`, under which that ends the
//!   handshake.
//! - `on_keylog` returns nothing (`SSL_CTX_set_keylog_callback`), and libssl goes on after it. The
//!   mark alone fails that session, at the session's next check.
//!
//! The alert libssl then asks for reaches no peer: the session ends the connection with
//! [`panic_error`], `internal_error` with [`PANIC_REASON`], whatever the callback or libssl chose.
//!
//! # The session after a panic
//!
//! The panic may leave the session's `Shared` half written, for example one secret of a pair
//! stored and the other not, and its mutex poisoned. `session::lock` takes the mutex over from a
//! panicked holder, so the mark can be written and read. The session reads the mark before it uses
//! anything a callback wrote, and from then on:
//!
//! - `read_handshake` returns [`panic_error`], now and on every later call, also when the libssl
//!   call itself succeeded, which it does after a panic in `on_keylog`. The handshake is not marked
//!   complete. quinn closes the connection with that error.
//! - `write_handshake` hands over no bytes and no keys.
//! - `transport_parameters` and `export_keying_material` return an error.
//! - `next_1rtt_keys` keeps answering. quinn-proto calls it with `expect` once it holds the 1-RTT
//!   keys (`Connection::upgrade_crypto`, `update_keys`), so `None` would be a panic inside quinn's
//!   lock. What it hands over is derived from the 1-RTT secrets quinn already holds, kept in the
//!   session itself, which no callback writes.
//!
//! A client session whose first `SSL_do_handshake` panics, which writes the ClientHello inside
//! `Session::client`, is never returned: `start_session` fails with the reason.
//!
//! # What is shared between sessions
//!
//! No callback writes to what sessions share. `select_alpn` and `judge_client_hello` read the
//! context's `CtxData` through a shared reference, and the ECH keys and the SSL_CTX are libssl's,
//! which a failed handshake leaves as it is. The session cache is off (`tls13_ctx`). The one lock a
//! callback takes on shared state is the keylog file's, in `KeyLog::write`, which takes it over
//! from a panicked holder: a panic during a write could leave a partial line in the file, and the
//! next session appends after it. The tracing subscriber that `judge_client_hello`'s lines go
//! through keeps its own state and is outside this boundary on every other path.
//!
//! # Cost
//!
//! Each callback runs once per handshake message or secret, never per packet. On the path without
//! a panic it pays the `catch_unwind`, a call with an unwind landing pad, and nothing more. The
//! session's reads of the mark are a single lock-free `Acquire` load on `SessionShared::panicked`
//! in `do_handshake`, `read_handshake`, `write_handshake`, `transport_parameters`, `failure`, and
//! `export_keying_material`, and setting the mark on panic is a lock-free `Release` store.
//! quinn-proto calls `read_handshake` per CRYPTO frame and `write_handshake` per packet of the
//! Initial and Handshake spaces (`read_crypto`, `process_early_payload`), and neither for a 1-RTT
//! packet without a CRYPTO frame.

use std::panic::{AssertUnwindSafe, catch_unwind};

use aws_lc_sys as sys;

use super::session::shared;
use super::{ALERT_INTERNAL_ERROR, tls_error};
use crate::quicapi::crypto::TransportError;

#[cfg(test)]
mod tests;

/// The reason in the CONNECTION_CLOSE of a handshake that a panic ended. It gives no detail of the
/// fault, as `h3::handle`'s text for a panic in a connection's task gives none. `quic::server`
/// matches it to write its line for the panic.
pub(crate) const PANIC_REASON: &str = "TLS: an internal error";

/// The error a session returns once a callback panicked on it: `internal_error`, RFC 8446 §6.2:
/// "internal_error: An internal error unrelated to the peer or the correctness of the protocol
/// (such as a memory allocation failure) makes it impossible to continue."
pub(crate) fn panic_error() -> TransportError {
    tls_error(ALERT_INTERNAL_ERROR, PANIC_REASON)
}

/// Whether `error`, the reason quinn gives for a connection's end, is [`panic_error`] raised by
/// this endpoint. A peer's close is a `ConnectionClosed`, never a `TransportError`, so a peer
/// cannot send this.
pub(crate) fn ended_on_panic(error: &crate::quicapi::ConnectionError) -> bool {
    matches!(
        error,
        crate::quicapi::ConnectionError::TransportError(error) if *error == panic_error()
    )
}

/// The nine callbacks, which the tests name to make one of them panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Callback {
    SelectAlpn,
    JudgeClientHello,
    CheckPin,
    ReadSecret,
    WriteSecret,
    HandshakeData,
    FlushFlight,
    SendAlert,
    Keylog,
}

/// Runs `body`, the body of `callback` on `ssl`, and returns `failed` and marks the session of
/// `ssl` failed if it panics.
///
/// `AssertUnwindSafe`: after a panic the session uses nothing a callback wrote, because each of its
/// calls reads the mark first, and the callbacks write nothing that sessions share apart from the
/// keylog file (module documentation).
///
/// # Safety
///
/// `ssl` must be the valid SSL AWS-LC passed to the callback.
#[cfg_attr(not(test), expect(unused_variables, reason = "read by tests only"))]
pub(super) unsafe fn guarded<R>(
    ssl: *const sys::SSL,
    callback: Callback,
    failed: R,
    body: impl FnOnce() -> R,
) -> R {
    let run = || {
        #[cfg(test)]
        // SAFETY: per the function contract.
        unsafe {
            tests::trip(ssl, callback);
        }
        body()
    };
    catch_unwind(AssertUnwindSafe(run)).unwrap_or_else(|_| {
        super::ffi::clear_errors();
        // SAFETY: per the function contract. Without a session there is nothing to mark, and the
        // callback still returns `failed`.
        if let Some(shared) = unsafe { shared(ssl) } {
            shared.mark_panicked();
        }
        failed
    })
}
