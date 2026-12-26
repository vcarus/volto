//! volto's own quinn crypto provider on AWS-LC's libssl (D115), for the server and for the client
//! (D139).
//!
//! rustls has client-side ECH only, so the server runs its handshakes on libssl from the same
//! `aws-lc-sys` build that backs aws-lc-rs, which quinn-proto and [`keys`] use. libssl runs the TLS
//! 1.3 state machine and hands over traffic secrets per encryption level through BoringSSL's QUIC
//! method table; [`keys`] turns those into quinn's packet and header keys. The [`server`] and
//! [`session`] modules implement quinn-proto's `crypto::ServerConfig` and `crypto::Session` over
//! it. The client side, in [`client`], implements `crypto::ClientConfig` and runs the same
//! [`Session`] as a client, so a release build of either end compiles no rustls.
//!
//! The D106 second SNI gate and the second line behind the socket gate's ECH rules (D115) are the
//! ClientHello callback `server::judge_client_hello`.
//!
//! Every `unsafe` block here carries a `SAFETY:` comment naming what makes it sound, every
//! `unsafe fn` a `# Safety` section, and `keys.rs`, which needs none, forbids it.
//!
//! # Callbacks and the state they share
//!
//! libssl calls back into Rust from inside `SSL_do_handshake` and
//! `SSL_process_quic_post_handshake`: the five QUIC method callbacks, the ALPN and ClientHello
//! callbacks on a server, the certificate callback [`client::check_pin`] on a client, and the
//! keylog callback on a server when keylog is on. Those that need per-connection state reach it
//! through the `SSL`'s ex_data slot, which holds the address of the session's `Arc<Mutex<Shared>>`
//! allocation. A callback locks that mutex for the length of its own body; the session locks it
//! only between libssl calls, never across one, so the lock is never taken twice on one thread.
//! The two callbacks that need the server's configuration (ALPN, ClientHello) receive the address
//! of the `ServerConfig`'s `Arc<CtxData>` allocation as their `arg`. The certificate callback has
//! no `arg`: the fingerprint it checks is copied into `Shared` when the session starts.
//!
//! An `Arc` rather than a `Box` holds each of the two, because a `Box` asserts unique ownership of
//! what it points at, and a raw pointer into it that outlives a move of the `Box` is outside what
//! Rust's aliasing rules allow. An `Arc` makes no such claim. Neither pointer is ever turned into a
//! `&mut`.
//!
//! A panic cannot unwind out of a callback: they are `extern "C"`, so a panic that left one would
//! abort the process. None of them calls anything known to panic on peer input. Each runs its body
//! inside the panic boundary of [`boundary`], so a panic there ends that one handshake: the
//! callback returns its failure value to libssl, and the session fails every later call.

mod boundary;
mod client;
mod ech;
mod ffi;
mod inspect;
mod keys;
mod ml_dsa;
mod probe;
mod server;
mod session;

#[cfg(test)]
mod tests;

use std::ffi::c_int;
use std::sync::OnceLock;

use anyhow::{Result, ensure};
use aws_lc_sys as sys;

use crate::quicapi::TransportErrorCode;
use crate::quicapi::crypto::TransportError;

pub(crate) use boundary::ended_on_panic;
#[cfg(test)]
pub(crate) use boundary::panic_error;
pub use client::{ClientConfig, ClientSettings, client_config};
pub use ech::{
    EchConfigEntry, EchKey, EchKeySet, fuzz_parse_ech_config_list, summarize_ech_config_list,
};
pub use inspect::{KeyMatch, fuzz_inspect_leaf_and_key};
pub(crate) use inspect::{LeafMetadata, inspect_leaf_and_key, inspect_leaf_der};
pub(crate) use keys::ClientInitialKeys;
use keys::Version;
pub use ml_dsa::{MlDsaAlgorithm, MlDsaIdentity};
pub use probe::{
    PROBE_HELD_LIMIT, ProbeSession, probe_client_config, probe_server_config,
    probe_server_config_gated,
};
pub use server::ServerConfig;
pub(crate) use server::server_config;
use session::{Level, Origin, Session, Shared, lock, shared, start};

/// What a handshake reports to `quic::establish`, which downcasts `Session::handshake_data` to this
/// type. A client session reports the same type.
#[derive(Debug)]
pub(crate) struct HandshakeData {
    /// Whether the handshake has completed: on a server, the client's Finished has been verified.
    /// Once true it stays true, after the connection closes too.
    pub(crate) complete: bool,
    /// The negotiated ALPN identifier.
    pub(crate) protocol: Option<Vec<u8>>,
    /// The SNI the client sent, if it is a DNS name (see `server_name`). The inner ClientHello's
    /// name when ECH was accepted. On a client, the name this client sent, which is the inner name
    /// when it offered ECH.
    pub(crate) server_name: Option<String>,
    /// Whether libssl accepted ECH on this handshake.
    pub(crate) ech_accepted: bool,
    /// The name of the key exchange group the handshake used, as libssl spells it
    /// (`X25519MLKEM768`), or `None` for a group it has no name for.
    pub(crate) group: Option<&'static str>,
    /// On a client, the name of the signature algorithm the server signed its CertificateVerify
    /// with, as libssl spells it (`mldsa87`). `None` on a server, whose peer sends no certificate.
    pub(crate) signature: Option<&'static str>,
}

/// The groups this server accepts: post-quantum key agreement and nothing else (D137). A client
/// that offers none of them gets a `handshake_failure` alert from libssl, and no classical group is
/// left to fall back to.
///
/// The first three are the hybrids of RFC 10024, whose abstract reads: "This document defines three
/// hybrid key agreement mechanisms for TLS 1.3 -- X25519MLKEM768, SecP256r1MLKEM768, and
/// SecP384r1MLKEM1024 -- that combine the post-quantum ML-KEM (Module-Lattice-Based Key
/// Encapsulation Mechanism) with an ECDHE (Ephemeral Elliptic Curve Diffie-Hellman) exchange." The
/// fourth is ML-KEM-1024 alone, the parameter set CNSA 2.0 names for key establishment. The values
/// are RFC 10024 §7's and AWS-LC's `SSL_GROUP_*`.
///
/// The order here decides nothing: libssl takes the first group in the client's `supported_groups`
/// that is in this set (`tls1_get_shared_group`, which walks the client's list first unless
/// `SSL_OP_CIPHER_SERVER_PREFERENCE` is set, and it is not), and asks for a new key share with a
/// HelloRetryRequest when the client sent none for it.
const GROUPS: [u16; 4] = [
    0x11ec, // X25519MLKEM768
    0x11ed, // SecP384r1MLKEM1024
    0x11eb, // SecP256r1MLKEM768
    0x0202, // MLKEM1024
];
const _: () = assert!(sys::SSL_GROUP_X25519_MLKEM768 == 0x11ec);
const _: () = assert!(sys::SSL_GROUP_SECP384R1_MLKEM1024 == 0x11ed);
const _: () = assert!(sys::SSL_GROUP_SECP256R1_MLKEM768 == 0x11eb);
const _: () = assert!(sys::SSL_GROUP_MLKEM1024 == 0x0202);
/// TLS 1.3 as a protocol version number.
const TLS13: u16 = 0x0304;
const _: () = assert!(sys::TLS1_3_VERSION == 0x0304);

/// `SSL_OP_NO_TICKET`, in the type `SSL_CTX_set_options` takes.
const OP_NO_TICKET: u32 = 0x4000;
const _: () = assert!(sys::SSL_OP_NO_TICKET == 0x4000);

/// TLS alerts this module sends or falls back to (RFC 8446 §6).
const ALERT_INTERNAL_ERROR: u8 = 80;
const _: () = assert!(sys::SSL_AD_INTERNAL_ERROR == 80);
/// The alert libssl's client sends when the server did not accept its ECH
/// (`do_finish_client_handshake`), and in no other case. RFC 9849 §6.1.6: "If both authentication
/// and the handshake complete successfully, the client MUST perform the processing described below
/// and then abort the connection with an "ech_required" alert before sending any application data
/// to the server."
const ALERT_ECH_REQUIRED: u8 = 121;
const _: () = assert!(sys::SSL_AD_ECH_REQUIRED == 121);
const ALERT_UNRECOGNIZED_NAME: c_int = sys::SSL_AD_UNRECOGNIZED_NAME;
/// The alert the second ECH line refuses with. RFC 8446 §6.2: "handshake_failure: Receipt of a
/// "handshake_failure" alert message indicates that the sender was unable to negotiate an
/// acceptable set of security parameters given the options available." Our choice: RFC 9849 defines
/// no alert for a server that will not go on without ECH, and this one says nothing about which
/// parameter it was.
const ALERT_HANDSHAKE_FAILURE: c_int = sys::SSL_AD_HANDSHAKE_FAILURE;

/// The QUIC error that carries the TLS alert `alert`, with `reason` as its text.
fn tls_error(alert: u8, reason: impl Into<String>) -> TransportError {
    TransportError {
        code: TransportErrorCode::crypto(alert),
        frame: None,
        reason: reason.into(),
    }
}

/// A new `SSL_CTX` with what the server and the client share: TLS 1.3 alone, the post-quantum
/// [`GROUPS`] alone (D137), no early data, no session tickets and no session cache, so nothing is
/// kept from one connection to the next.
///
/// The caller configures the rest before its first `SSL_new` on the context.
fn tls13_ctx() -> Result<ffi::SslCtx> {
    ffi::clear_errors();
    session_index()?;
    // SAFETY: TLS_method returns a static method table; SSL_CTX_new returns a new owned context or
    // null, which `from_ptr` turns into an error.
    let ctx = unsafe { ffi::SslCtx::from_ptr(sys::SSL_CTX_new(sys::TLS_method()), "SSL_CTX_new") }?;
    // SAFETY (every call on `ctx` in this block): `ctx` is a valid SSL_CTX that no SSL has been
    // made from and no other thread can see, so configuring it cannot race. Every pointer passed is
    // valid for the duration of its call, and AWS-LC copies what it keeps.
    unsafe {
        // RFC 9001 §4.2: "An endpoint MUST terminate the connection if a version of TLS older than
        // 1.3 is negotiated."
        ffi::check(
            sys::SSL_CTX_set_min_proto_version(ctx.as_ptr(), TLS13),
            "SSL_CTX_set_min_proto_version",
        )?;
        ffi::check(
            sys::SSL_CTX_set_max_proto_version(ctx.as_ptr(), TLS13),
            "SSL_CTX_set_max_proto_version",
        )?;
        ffi::check(
            sys::SSL_CTX_set1_group_ids(ctx.as_ptr(), GROUPS.as_ptr(), GROUPS.len()),
            "SSL_CTX_set1_group_ids",
        )?;
        // 1-RTT only. RFC 9001 §9.2 puts early data on the application protocol to justify, and
        // this one does not use it: "Disabling 0-RTT entirely is the most effective defense against
        // replay attack." Every request here is a CONNECT carrying credentials. With no session
        // tickets either (D115 item 3), 0-RTT is refused twice over; the test
        // `a_ticket_would_not_offer_early_data_either` pins the early-data switch on its own.
        sys::SSL_CTX_set_early_data_enabled(ctx.as_ptr(), 0);
        sys::SSL_CTX_set_options(ctx.as_ptr(), OP_NO_TICKET);
        sys::SSL_CTX_set_session_cache_mode(ctx.as_ptr(), sys::SSL_SESS_CACHE_OFF);
    }
    Ok(ctx)
}

/// The ex_data slot on each SSL that holds its session's [`Shared`] address, once [`session_index`]
/// has obtained it.
static SESSION_INDEX: OnceLock<c_int> = OnceLock::new();

/// The index of the slot in [`SESSION_INDEX`], obtained on the first call.
///
/// `SSL_get_ex_new_index` returns -1 when its allocation fails, and `SSL_set_ex_data` aborts the
/// process on a negative index (`CRYPTO_set_ex_data`). So a failure is an error here, and it is not
/// cached: the next call asks again. Two callers return the error. `start` returns it before any
/// SSL is given the index, and every session is made through `start`. [`tls13_ctx`] returns it
/// earlier, so that a configuration fails with the reason rather than every connection.
fn session_index() -> Result<c_int> {
    #[cfg(test)]
    if tests::EX_INDEX_FAILS.with(std::cell::Cell::get) {
        return checked_index(-1);
    }
    if let Some(&index) = SESSION_INDEX.get() {
        return Ok(index);
    }
    // SAFETY: no argument and no free callback: the slot holds a borrowed address that the session
    // owns, so AWS-LC must not free it. Returns a fresh index, or -1 when it cannot.
    let index = unsafe {
        sys::SSL_get_ex_new_index(0, std::ptr::null_mut(), std::ptr::null_mut(), None, None)
    };
    // Two threads that race here each obtain an index and one of them goes unused, which costs one
    // empty slot.
    checked_index(index).map(|index| *SESSION_INDEX.get_or_init(|| index))
}

/// `index` if `SSL_get_ex_new_index` returned one.
fn checked_index(index: c_int) -> Result<c_int> {
    ensure!(
        index >= 0,
        "SSL_get_ex_new_index failed: {}",
        ffi::error_stack()
    );
    Ok(index)
}

/// Whether the DER certificate `der` has an ML-DSA key.
pub(crate) fn has_ml_dsa_key(der: &[u8]) -> Result<bool> {
    ffi::clear_errors();
    let cert = ffi::x509_from_der(der)?;
    Ok(ffi::public_key_type(&cert) == Some(sys::EVP_PKEY_PQDSA))
}

/// The keys a QUIC v1 client protects its Initial packets with, derived from its Destination
/// Connection ID (RFC 9001 §5.2), for the socket gate, which opens a first Initial with them before
/// quinn sees it. The key code is the one every handshake of the server runs; the server's own half
/// is left out, because the gate sends nothing.
pub(crate) fn client_initial_keys(dst_cid: &[u8]) -> ClientInitialKeys {
    keys::client_initial_keys(Version::V1, dst_cid)
}
