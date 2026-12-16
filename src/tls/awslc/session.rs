//! One libssl session for quinn, on either side, and the QUIC method callbacks that libssl calls
//! during its handshake with the state they share.

use std::any::Any;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::Result;
use aws_lc_sys as sys;
use subtle::ConstantTimeEq as _;
use tracing::debug;
use zeroize::Zeroizing;

use super::boundary::{Callback, guarded, panic_error};
use super::client;
use super::ffi::{self, Ssl};
use super::keys::{self, Secret, Suite, Version};
use super::server::{KeyLog, ServerConfig, dns_name, server_name};
use super::{
    ALERT_ECH_REQUIRED, ALERT_INTERNAL_ERROR, HandshakeData, SESSION_INDEX, session_index,
    tls_error,
};
use crate::hello;
use crate::quicapi::ConnectionId;
use crate::quicapi::crypto::{
    self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Side, TransportError,
    TransportParameters,
};

/// The four QUIC encryption levels, as libssl numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Level {
    Initial,
    EarlyData,
    Handshake,
    Application,
}

impl Level {
    fn from_ffi(level: sys::ssl_encryption_level_t) -> Option<Self> {
        match level {
            sys::ssl_encryption_level_t_ssl_encryption_initial => Some(Self::Initial),
            sys::ssl_encryption_level_t_ssl_encryption_early_data => Some(Self::EarlyData),
            sys::ssl_encryption_level_t_ssl_encryption_handshake => Some(Self::Handshake),
            sys::ssl_encryption_level_t_ssl_encryption_application => Some(Self::Application),
            _ => None,
        }
    }

    fn to_ffi(self) -> sys::ssl_encryption_level_t {
        match self {
            Self::Initial => sys::ssl_encryption_level_t_ssl_encryption_initial,
            Self::EarlyData => sys::ssl_encryption_level_t_ssl_encryption_early_data,
            Self::Handshake => sys::ssl_encryption_level_t_ssl_encryption_handshake,
            Self::Application => sys::ssl_encryption_level_t_ssl_encryption_application,
        }
    }

    pub(super) fn index(self) -> usize {
        match self {
            Self::Initial => 0,
            Self::EarlyData => 1,
            Self::Handshake => 2,
            Self::Application => 3,
        }
    }
}

/// The per-connection state that the libssl callbacks and the session share.
#[derive(Default)]
pub(super) struct Shared {
    /// Secrets libssl installed and the session has not handed to quinn yet.
    pub(super) read: [Option<Secret>; 4],
    pub(super) write: [Option<Secret>; 4],
    /// Handshake bytes libssl wrote and quinn has not taken yet, per level.
    pub(super) out: [Vec<u8>; 4],
    /// The alert libssl asked to send, if any.
    pub(super) alert: Option<u8>,
    /// A failure inside a callback that has no TLS alert of its own.
    pub(super) failure: Option<String>,
    /// Where the keylog callback writes, copied from the server's configuration. `None` on a
    /// client.
    pub(super) keylog: Option<Arc<KeyLog>>,
    /// On a client, the SHA-256 fingerprint the certificate callback checks the server's leaf
    /// against, copied from the configuration. `None` on a server.
    pub(super) pinned: Option<[u8; 32]>,
    /// Set when a callback panicked on this session (`boundary::guarded`), and never cleared. The
    /// session then fails every call that would report success or hand quinn bytes or keys.
    pub(super) panicked: bool,
}

static QUIC_METHOD: sys::SSL_QUIC_METHOD = sys::SSL_QUIC_METHOD {
    set_read_secret: Some(on_read_secret),
    set_write_secret: Some(on_write_secret),
    add_handshake_data: Some(on_handshake_data),
    flush_flight: Some(on_flush_flight),
    send_alert: Some(on_send_alert),
};

/// The `Shared` an SSL's ex_data points at.
///
/// # Safety
///
/// `ssl` must be a valid SSL. When it was made by [`start`], its ex_data slot holds the address of
/// that session's `Shared`, which lives as long as the SSL does. Every session is made
/// through `start`: a server's by [`Session::new`], and a client's by `Session::client`. Any other
/// SSL's slot is null.
pub(super) unsafe fn shared<'a>(ssl: *const sys::SSL) -> Option<&'a Mutex<Shared>> {
    // Without an index no session was made, so no SSL holds a `Shared`.
    let index = *SESSION_INDEX.get()?;
    // SAFETY: per the function contract, `ssl` is valid.
    let ptr = unsafe { sys::SSL_get_ex_data(ssl, index) };
    // SAFETY: a non-null value is the address of the session's `Shared`, valid for the SSL's life;
    // only shared references are ever made from it.
    unsafe { ptr.cast::<Mutex<Shared>>().as_ref() }
}

/// Locks a `Shared`, taking it over from a panicked holder.
///
/// Only a callback holds the lock while it can panic, and the boundary then marks the session
/// failed (`Shared::panicked`), after which nothing else in `Shared` reaches quinn. So a value the
/// panic left half written is never handed on, and the lock is still taken to write and read the
/// mark.
pub(super) fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The two secret callbacks' shared body.
///
/// # Safety
///
/// `ssl` must be a valid SSL, `cipher` an AWS-LC cipher table entry, and `secret` readable for
/// `secret_len` bytes.
unsafe fn store_secret(
    ssl: *mut sys::SSL,
    level: sys::ssl_encryption_level_t,
    cipher: *const sys::SSL_CIPHER,
    secret: *const u8,
    secret_len: usize,
    write: bool,
) -> c_int {
    // SAFETY: `ssl` is valid per the contract (see `shared`).
    let Some(shared) = (unsafe { shared(ssl) }) else {
        return 0;
    };
    let mut shared = lock(shared);
    let Some(level) = Level::from_ffi(level) else {
        shared.failure = Some(format!("a secret for an unknown level {level}"));
        return 0;
    };
    // SAFETY: `cipher` is the negotiated cipher, a static AWS-LC table entry.
    let id = unsafe { sys::SSL_CIPHER_get_protocol_id(cipher) };
    let Some(suite) = Suite::from_protocol_id(id) else {
        shared.failure = Some(format!(
            "cipher suite {id:#06x} cannot protect QUIC packets"
        ));
        return 0;
    };
    // SAFETY: AWS-LC passes `secret_len` readable bytes at `secret`, valid for the duration of the
    // callback; they are copied out here.
    let bytes = Zeroizing::new(unsafe { std::slice::from_raw_parts(secret, secret_len) }.to_vec());
    let slot = if write {
        &mut shared.write[level.index()]
    } else {
        &mut shared.read[level.index()]
    };
    *slot = Some(Secret { suite, bytes });
    1
}

/// # Safety
///
/// Called by AWS-LC only, through [`QUIC_METHOD`], with the arguments the `SSL_QUIC_METHOD`
/// contract in `ssl.h` describes.
unsafe extern "C" fn on_read_secret(
    ssl: *mut sys::SSL,
    level: sys::ssl_encryption_level_t,
    cipher: *const sys::SSL_CIPHER,
    secret: *const u8,
    secret_len: usize,
) -> c_int {
    // SAFETY: AWS-LC passes the valid SSL `guarded` requires and exactly what `store_secret`
    // requires.
    unsafe {
        guarded(ssl, Callback::ReadSecret, 0, || {
            store_secret(ssl, level, cipher, secret, secret_len, false)
        })
    }
}

/// # Safety
///
/// As for [`on_read_secret`].
unsafe extern "C" fn on_write_secret(
    ssl: *mut sys::SSL,
    level: sys::ssl_encryption_level_t,
    cipher: *const sys::SSL_CIPHER,
    secret: *const u8,
    secret_len: usize,
) -> c_int {
    // SAFETY: as in `on_read_secret`.
    unsafe {
        guarded(ssl, Callback::WriteSecret, 0, || {
            store_secret(ssl, level, cipher, secret, secret_len, true)
        })
    }
}

/// # Safety
///
/// As for [`on_read_secret`].
unsafe extern "C" fn on_handshake_data(
    ssl: *mut sys::SSL,
    level: sys::ssl_encryption_level_t,
    data: *const u8,
    len: usize,
) -> c_int {
    // SAFETY: AWS-LC passes the SSL being handshaken and `len` readable bytes at `data`, which is
    // what `guarded` and `queue` require.
    unsafe {
        guarded(ssl, Callback::HandshakeData, 0, || {
            queue(ssl, level, data, len)
        })
    }
}

/// The body of [`on_handshake_data`].
///
/// # Safety
///
/// `ssl` must be a valid SSL, and `data` readable for `len` bytes.
unsafe fn queue(
    ssl: *mut sys::SSL,
    level: sys::ssl_encryption_level_t,
    data: *const u8,
    len: usize,
) -> c_int {
    // SAFETY: `ssl` is the SSL being handshaken (see `shared`).
    let Some(shared) = (unsafe { shared(ssl) }) else {
        return 0;
    };
    let Some(level) = Level::from_ffi(level) else {
        return 0;
    };
    // SAFETY: AWS-LC passes `len` readable bytes at `data` for the callback's duration; they are
    // copied into the level's queue. The queue holds this endpoint's own handshake flight, which is
    // bounded by what this side writes.
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    lock(shared).out[level.index()].extend_from_slice(bytes);
    1
}

/// # Safety
///
/// As for [`on_read_secret`].
unsafe extern "C" fn on_flush_flight(ssl: *mut sys::SSL) -> c_int {
    // quinn takes handshake bytes with `write_handshake` after every read, so there is nothing to
    // push here.
    // SAFETY: AWS-LC passes the SSL being handshaken, which is what `guarded` requires.
    unsafe { guarded(ssl, Callback::FlushFlight, 0, || 1) }
}

/// # Safety
///
/// As for [`on_read_secret`].
unsafe extern "C" fn on_send_alert(
    ssl: *mut sys::SSL,
    _level: sys::ssl_encryption_level_t,
    alert: u8,
) -> c_int {
    // SAFETY: AWS-LC passes the SSL being handshaken, which is what `guarded` and `shared`
    // require.
    unsafe {
        guarded(ssl, Callback::SendAlert, 0, || {
            let Some(shared) = shared(ssl) else {
                return 0;
            };
            lock(shared).alert = Some(alert);
            1
        })
    }
}

/// Writes one keylog line.
///
/// # Safety
///
/// Called by AWS-LC only, as registered with `SSL_CTX_set_keylog_callback`, with a valid `ssl` and
/// a NUL-terminated `line`.
pub(super) unsafe extern "C" fn on_keylog(ssl: *const sys::SSL, line: *const c_char) {
    // SAFETY: AWS-LC passes the SSL being handshaken, which is what `guarded` and `shared`
    // require, and a NUL-terminated `line` valid for the callback, which `CStr::from_ptr` requires.
    unsafe {
        guarded(ssl, Callback::Keylog, (), || {
            let Some(shared) = shared(ssl) else {
                return;
            };
            let Some(keylog) = lock(shared).keylog.clone() else {
                return;
            };
            keylog.write(CStr::from_ptr(line).to_bytes());
        });
    }
}

/// The configuration a session was made from, which also says the side it runs as. The session
/// holds it so that the SSL_CTX and the callback data its SSL uses live at least as long as the
/// SSL.
pub(super) enum Origin {
    Server(Arc<ServerConfig>),
    Client(Arc<client::ClientConfig>),
}

/// One handshake, on either side, and the connection's TLS state after it.
pub(super) struct Session {
    // Field order is drop order: the SSL goes first, while `shared` (which its ex_data points at)
    // and `origin` (whose SSL_CTX and callback data it uses) are still alive. `SSL_free` calls none
    // of the callbacks either way.
    pub(super) ssl: Ssl,
    pub(super) shared: Arc<Mutex<Shared>>,
    origin: Origin,
    version: Version,
    /// The highest level whose keys quinn holds.
    ///
    /// quinn passes `read_handshake` the CRYPTO bytes of the packet space it currently expects,
    /// which is the one whose keys `write_handshake` handed it last (`Connection::read_crypto` in
    /// quinn-proto refuses new bytes from a lower space), and it attributes the bytes
    /// `write_handshake` returns to that same space (`Connection::write_crypto`). So this one level
    /// is both the read and the write level.
    pub(super) level: Level,
    /// The next 1-RTT generation: (local, remote).
    next: Option<(Secret, Secret)>,
    pub(super) handshaking: bool,
    got_handshake_data: bool,
    /// Whether the `TLS handshake complete` debug line is enabled, read once when the session
    /// starts. When it is off, the outer ClientHello is not kept and the handshake's results are
    /// not read for the line. Always off on a client: the line and the outer ClientHello it reports
    /// are the server's.
    pub(super) debug_line: bool,
    /// Initial-level CRYPTO bytes, kept until the outer ClientHello is whole, and never more than
    /// [`hello::MAX_INITIAL_FLIGHT`], past which nothing is a ClientHello libssl reads.
    pub(super) initial: Vec<u8>,
    outer: Option<OuterHello>,
}

/// What the outer ClientHello said, for the debug line.
#[derive(Default)]
struct OuterHello {
    server_name: Option<String>,
    ech: Option<hello::EchOuter>,
}

/// A new session on the context of `origin`, on the side `origin` names, with the QUIC method
/// table, the transport parameters `encoded`, and `shared` in its SSL's ex_data slot.
///
/// # The shed handshake configuration
///
/// On a server, libssl frees the handshake configuration (certificate and key references, ALPN
/// list, local transport parameters, groups) once the handshake completes, since TLS 1.3 never
/// renegotiates (`ssl_maybe_shed_handshake_config`). Every call this session makes afterwards reads
/// `ssl->s3` or the established session, and a post-handshake message on a server ends in an alert
/// (`tls13_post_handshake`), so none of them needs it. A client keeps its configuration: what it
/// reads after the handshake has not been checked against a shed one.
pub(super) fn start(
    origin: Origin,
    shared: Shared,
    version: Version,
    encoded: &[u8],
) -> Result<Session> {
    ffi::clear_errors();
    let index = session_index()?;
    let (ctx, side) = match &origin {
        Origin::Server(config) => (&config.ctx, Side::Server),
        Origin::Client(config) => (&config.ctx, Side::Client),
    };
    // SAFETY: `ctx` is a configured SSL_CTX; SSL_new takes its own reference to it and returns a
    // new SSL or null.
    let ssl = Ssl::from_ptr(unsafe { sys::SSL_new(ctx.as_ptr()) }, "SSL_new")?;
    let shared = Arc::new(Mutex::new(shared));
    // SAFETY: `ssl` is fresh and owned here. The QUIC method table is a static; AWS-LC copies the
    // transport parameters. `index` is not negative (`session_index`), so `SSL_set_ex_data` does
    // not abort. The ex_data value is the address of the `Shared` allocation, which the `Session`
    // returned below keeps alive until after the SSL is freed (field order of `Session`).
    unsafe {
        match side {
            Side::Server => {
                sys::SSL_set_accept_state(ssl.as_ptr());
                // On a server only, libssl frees the handshake configuration once the handshake
                // completes; "The shed handshake configuration" above says why that is safe.
                sys::SSL_set_shed_handshake_config(ssl.as_ptr(), 1);
            }
            Side::Client => sys::SSL_set_connect_state(ssl.as_ptr()),
        }
        ffi::check(
            sys::SSL_set_quic_method(ssl.as_ptr(), &QUIC_METHOD),
            "SSL_set_quic_method",
        )?;
        ffi::check(
            sys::SSL_set_quic_transport_params(ssl.as_ptr(), encoded.as_ptr(), encoded.len()),
            "SSL_set_quic_transport_params",
        )?;
        // Drafts 29 to 32 carry the transport parameters under the draft codepoint, as rustls's
        // `quic::Version::V1Draft` does.
        sys::SSL_set_quic_use_legacy_codepoint(
            ssl.as_ptr(),
            c_int::from(version == Version::Draft),
        );
        let ptr = Arc::as_ptr(&shared).cast_mut().cast::<c_void>();
        ffi::check(
            sys::SSL_set_ex_data(ssl.as_ptr(), index, ptr),
            "SSL_set_ex_data",
        )?;
    }
    Ok(Session {
        ssl,
        shared,
        origin,
        version,
        level: Level::Initial,
        next: None,
        handshaking: true,
        got_handshake_data: false,
        debug_line: side == Side::Server && tracing::enabled!(tracing::Level::DEBUG),
        initial: Vec::new(),
        outer: None,
    })
}

impl Session {
    /// A server session on `config`, with `encoded` as the server's own transport parameters.
    pub(super) fn new(config: Arc<ServerConfig>, version: Version, encoded: &[u8]) -> Result<Self> {
        let shared = Shared {
            keylog: config.keylog.clone(),
            ..Shared::default()
        };
        start(Origin::Server(config), shared, version, encoded)
    }

    /// The side this session runs as.
    fn side(&self) -> Side {
        match self.origin {
            Origin::Server(_) => Side::Server,
            Origin::Client(_) => Side::Client,
        }
    }

    /// Whether this is a client that offered ECH. Such a client never completes a handshake on
    /// which ECH was not accepted.
    fn requires_ech(&self) -> bool {
        matches!(&self.origin, Origin::Client(config) if config.offers_ech())
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Shared> {
        lock(&self.shared)
    }

    /// Whether a callback panicked on this session (`boundary`).
    pub(super) fn panicked(&self) -> bool {
        self.lock().panicked
    }

    /// [`panic_error`] once a callback panicked on this session.
    fn refuse_if_panicked(&self) -> Result<(), TransportError> {
        if self.panicked() {
            return Err(panic_error());
        }
        Ok(())
    }

    /// The transport error for a failed AWS-LC call: [`panic_error`] when a callback panicked.
    fn failure(&self, what: &str) -> TransportError {
        let errors = ffi::error_stack();
        let (alert, failure) = {
            let shared = self.lock();
            if shared.panicked {
                return panic_error();
            }
            (shared.alert, shared.failure.clone())
        };
        let failure = failure.or_else(|| self.ech_rejection(alert));
        let alert = alert.unwrap_or(ALERT_INTERNAL_ERROR);
        let detail = failure.unwrap_or(errors);
        tls_error(alert, format!("TLS ({what}): {detail}"))
    }

    /// The failure text for a client whose ECH the server did not accept, or `None` for any other
    /// failure.
    ///
    /// libssl's client sends `ech_required` in exactly that case, after it has checked the server's
    /// certificate on the outer handshake and set the flag that lets `SSL_get0_ech_retry_configs`
    /// be called (`do_finish_client_handshake`). A server never sends that alert, so a server
    /// session always gets `None`. Our rule: this client does not retry with the server's retry
    /// configurations, although RFC 9849 §6.1.6 says it SHOULD. A changed key is a configuration
    /// change for the operator to make, so the text only says whether any were offered.
    fn ech_rejection(&self, alert: Option<u8>) -> Option<String> {
        if self.side() != Side::Client || alert != Some(ALERT_ECH_REQUIRED) {
            return None;
        }
        let mut configs = std::ptr::null();
        let mut len = 0usize;
        // SAFETY: `self.ssl` is valid. libssl sent `ech_required`, so the handshake ended in
        // `SSL_R_ECH_REJECTED` and the flag the getter requires is set. The getter writes a pointer
        // into the handshake's own buffer and its length; only the length is read.
        unsafe { sys::SSL_get0_ech_retry_configs(self.ssl.as_ptr(), &mut configs, &mut len) };
        let offered = if len > 0 {
            format!("it offered retry configurations ({len} bytes), which this client does not use")
        } else {
            "it offered no retry configurations".to_owned()
        };
        Some(format!(
            "the server did not accept ECH, and this client does not continue without it; \
             {offered}"
        ))
    }

    /// One `SSL_do_handshake` call: `Some(true)` once the handshake is complete, `Some(false)`
    /// while libssl waits for the peer's next bytes, and `None` for a failure, whose reason is on
    /// the error queue, or for a callback that panicked during the call, whatever libssl returned.
    pub(super) fn do_handshake(&mut self) -> Option<bool> {
        // SAFETY: `self.ssl` is valid and used by this thread alone (`&mut self`). The callbacks
        // run inside the call and lock `shared`, which is not held across it. SSL_get_error reads
        // the SSL's last result.
        let result = unsafe {
            let rc = sys::SSL_do_handshake(self.ssl.as_ptr());
            if rc == 1 {
                Some(true)
            } else {
                (sys::SSL_get_error(self.ssl.as_ptr(), rc) == sys::SSL_ERROR_WANT_READ)
                    .then_some(false)
            }
        };
        // libssl goes on after a panic in the keylog callback, which returns nothing, so without
        // this a call that completes the handshake would report it complete.
        result.filter(|_| !self.panicked())
    }

    /// Keeps Initial-level bytes until the outer ClientHello can be read.
    fn note_outer_hello(&mut self, buf: &[u8]) {
        if !self.debug_line || self.level != Level::Initial || self.outer.is_some() {
            return;
        }
        if self.initial.len() + buf.len() > hello::MAX_INITIAL_FLIGHT {
            // Longer than any ClientHello libssl reads; it refuses the flight itself. Stop keeping
            // bytes and log nothing about it.
            self.outer = Some(OuterHello::default());
            self.initial = Vec::new();
            return;
        }
        self.initial.extend_from_slice(buf);
        if let Some(body) = hello::client_hello_body(&self.initial) {
            self.outer = Some(OuterHello {
                server_name: hello::server_name(body)
                    .and_then(|name| std::str::from_utf8(name).ok())
                    .and_then(dns_name),
                ech: hello::ech_outer(body),
            });
            self.initial = Vec::new();
        }
    }

    fn log_handshake(&self) {
        if !self.debug_line {
            return;
        }
        let ech_accepted = self.ech_accepted();
        let inner = if ech_accepted { self.sni() } else { None };
        // SAFETY: `self.ssl` is valid; the getters only read the completed handshake's results, and
        // the cipher name is a static string.
        let cipher = unsafe {
            static_str(sys::SSL_CIPHER_get_name(sys::SSL_get_current_cipher(
                self.ssl.as_ptr(),
            )))
        };
        let outer = self.outer.as_ref();
        debug!(
            ech_accepted,
            inner_sni = %crate::logfmt::or_dash(inner.as_deref()),
            outer_sni = %crate::logfmt::or_dash(outer.and_then(|o| o.server_name.as_deref())),
            ech_config_id = %crate::logfmt::or_dash(outer.and_then(|o| o.ech.as_ref()).map(|e| e.config_id)),
            group = %crate::logfmt::or_dash(self.group()),
            cipher = %crate::logfmt::or_dash(cipher),
            "TLS handshake complete"
        );
    }

    /// Whether ECH was accepted on this handshake.
    pub(super) fn ech_accepted(&self) -> bool {
        // SAFETY: `self.ssl` is valid; the getter only reads.
        unsafe { sys::SSL_ech_accepted(self.ssl.as_ptr()) == 1 }
    }

    /// The server name of this handshake, if it is a DNS name (see [`server_name`]).
    fn sni(&self) -> Option<String> {
        // SAFETY: `self.ssl` is valid.
        unsafe { server_name(self.ssl.as_ptr()) }
    }

    /// The name of the key exchange group the handshake used, as libssl spells it.
    fn group(&self) -> Option<&'static str> {
        // SAFETY: `self.ssl` is valid; the getters only read, and the group name is a static
        // string.
        unsafe {
            static_str(sys::SSL_get_group_name(sys::SSL_get_group_id(
                self.ssl.as_ptr(),
            )))
        }
    }

    /// The name of the signature algorithm the peer signed its CertificateVerify with, as libssl
    /// spells it, or `None` when the peer signed nothing.
    fn signature(&self) -> Option<&'static str> {
        // SAFETY: `self.ssl` is valid; the getter only reads the session, and
        // SSL_get_signature_algorithm_name returns null or a name from a static table. `ssl.h`: it
        // "returns a human-readable name for |sigalg|, or NULL if unknown".
        unsafe {
            static_str(sys::SSL_get_signature_algorithm_name(
                sys::SSL_get_peer_signature_algorithm(self.ssl.as_ptr()),
                1,
            ))
        }
    }

    /// The negotiated ALPN identifier, or `None` while there is none.
    fn alpn(&self) -> Option<&[u8]> {
        let mut protocol = std::ptr::null();
        let mut len = 0u32;
        // SAFETY: `self.ssl` is valid. AWS-LC writes a pointer into a buffer the SSL owns (or null)
        // and its length; nothing changes that buffer while this borrow of `self` lasts.
        unsafe {
            sys::SSL_get0_alpn_selected(self.ssl.as_ptr(), &mut protocol, &mut len);
            let len = usize::try_from(len).ok()?;
            if protocol.is_null() || len == 0 {
                return None;
            }
            Some(std::slice::from_raw_parts(protocol, len))
        }
    }
}

/// A static C string from AWS-LC's tables, or `None` for null.
///
/// # Safety
///
/// `ptr` must be null or point at a NUL-terminated string that lives for the rest of the program,
/// as the group, cipher and signature algorithm name tables do.
unsafe fn static_str(ptr: *const c_char) -> Option<&'static str> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: per the contract.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        keys::initial_keys(self.version, dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(HandshakeData {
            complete: !self.handshaking,
            protocol: self.alpn().map(<[u8]>::to_vec),
            server_name: self.sni(),
            ech_accepted: self.ech_accepted(),
            group: self.group(),
            signature: self.signature(),
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        // A server asks for no client certificate. A client checks the server's certificate by its
        // fingerprint during the handshake (`client::check_pin`) and has nothing further to report.
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        // 1-RTT only (see `tls13_ctx`).
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.handshaking
    }

    /// Feeds `buf` to libssl, and returns `true` once the handshake data is ready.
    ///
    /// On a server, the handshake data is ready once libssl has processed the first ClientHello.
    /// Under QUIC that always leaves a protocol selected: libssl negotiates ALPN before it can next
    /// wait for input, and a ClientHello without a protocol in common fails before the check. The
    /// server name is set earlier in the same step, so it never decides. On a client, a protocol is
    /// selected once libssl has read the server's EncryptedExtensions, and a server that selected
    /// none fails before the check (`ext_alpn_parse_serverhello` requires ALPN under QUIC).
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.refuse_if_panicked()?;
        let level = self.level;
        self.note_outer_hello(buf);
        ffi::clear_errors();
        // SAFETY: `self.ssl` is valid and used by this thread alone (`&mut self`); `buf` is
        // readable for its length and AWS-LC copies it. The callbacks run inside `SSL_do_handshake`
        // and `SSL_process_quic_post_handshake` below and lock `shared`, which this function does
        // not hold across either call.
        let rc = unsafe {
            sys::SSL_provide_quic_data(self.ssl.as_ptr(), level.to_ffi(), buf.as_ptr(), buf.len())
        };
        if rc != 1 {
            return Err(self.failure("SSL_provide_quic_data"));
        }

        if self.handshaking {
            let Some(complete) = self.do_handshake() else {
                return Err(self.failure("SSL_do_handshake"));
            };
            if complete {
                // A client whose ECH the server rejected never gets here: libssl fails it first
                // (`ech_rejection`). The case left is an ECHConfigList that was never offered,
                // which `client::ClientConfig::new` already refuses. This guard holds the rule even
                // if that check is wrong.
                if self.requires_ech() && !self.ech_accepted() {
                    return Err(tls_error(
                        ALERT_INTERNAL_ERROR,
                        "TLS: the handshake completed without ECH, and this client does not \
                         continue without it",
                    ));
                }
                self.handshaking = false;
                self.log_handshake();
            }
        } else {
            // SAFETY: as above.
            let rc = unsafe { sys::SSL_process_quic_post_handshake(self.ssl.as_ptr()) };
            if rc != 1 {
                return Err(self.failure("SSL_process_quic_post_handshake"));
            }
        }

        // A panic in a callback whose return libssl does not read, or an alert with a call that
        // still succeeded. QUIC carries no warning alerts, so any alert ends the connection.
        let (panicked, alert) = {
            let shared = self.lock();
            (shared.panicked, shared.alert)
        };
        if panicked {
            return Err(panic_error());
        }
        if let Some(alert) = alert {
            return Err(tls_error(alert, "TLS alert"));
        }

        if !self.got_handshake_data {
            // Ready once a protocol is selected, on either side; the doc above says why.
            if self.alpn().is_some() || !self.handshaking {
                self.got_handshake_data = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.refuse_if_panicked()?;
        let mut ptr = std::ptr::null();
        let mut len = 0usize;
        // SAFETY: `self.ssl` is valid; AWS-LC points at a buffer it owns for the SSL's lifetime,
        // which outlives this borrow of `self`.
        let params = unsafe {
            sys::SSL_get_peer_quic_transport_params(self.ssl.as_ptr(), &mut ptr, &mut len);
            if ptr.is_null() || len == 0 {
                return Ok(None);
            }
            std::slice::from_raw_parts(ptr, len)
        };
        // quinn-proto reads the peer's parameters as the side doing the reading, which is how it
        // refuses server-only parameters from a client.
        Ok(Some(TransportParameters::read(
            self.side(),
            &mut std::io::Cursor::new(params),
        )?))
    }

    /// Moves the bytes queued at this level into `buf`, and returns the next level's keys once both
    /// of its secrets are installed.
    ///
    /// # When the 1-RTT keys are handed over
    ///
    /// quinn takes both directions of a space in one `Keys`. libssl installs the server's 1-RTT
    /// write secret with the server Finished (`do_send_server_finished`) and the 1-RTT read secret
    /// only once the client's Finished is verified (`do_read_client_finished`), so the 1-RTT keys
    /// are handed over then, a round trip after the write secret. The server therefore sends no
    /// 0.5-RTT packet: its first NEW_CONNECTION_ID frames leave after the client's Finished. A
    /// 1-RTT packet that arrives before the keys is discarded by quinn-proto (`unprotect_header`)
    /// and sent again by the client. RFC 9001 §5.7 forbids decrypting it earlier in any case:
    /// "Endpoints in either role MUST NOT decrypt 1-RTT packets from their peer prior to completing
    /// the handshake."
    ///
    /// A client gets both 1-RTT secrets in one step. After the server's Finished is verified,
    /// libssl writes the client's Finished and then installs the write and the read secret together
    /// (`do_complete_second_flight`). That Finished is handed over here with the 1-RTT keys, and it
    /// belongs to the Handshake space, as the comment on the queue says.
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let mut shared = self.lock();
        if shared.panicked {
            return None;
        }
        // Bytes at this level belong to the space whose keys quinn holds, even in the call that
        // returns the next level's keys: quinn reads `highest_space` before it upgrades
        // (`Connection::write_crypto`). quinn passes an empty buffer on every call, so the queue's
        // allocation is handed over rather than copied and kept for the connection's life.
        let out = &mut shared.out[self.level.index()];
        if buf.is_empty() {
            std::mem::swap(buf, out);
        } else {
            buf.append(out);
        }
        let next = match self.level {
            Level::Initial => Level::Handshake,
            Level::Handshake => Level::Application,
            Level::EarlyData | Level::Application => return None,
        };
        // quinn takes both directions of a space in one `Keys`, so the next level's keys are handed
        // over once both its secrets are installed; the doc above says when that is.
        let i = next.index();
        // Taken together or not at all, so a lone secret waits for its pair.
        if shared.write[i].is_none() || shared.read[i].is_none() {
            return None;
        }
        let (local, remote) = shared.write[i].take().zip(shared.read[i].take())?;
        drop(shared);
        self.level = next;
        if next == Level::Application {
            // quinn asks for the first key update as soon as it has the 1-RTT keys
            // (`Connection::upgrade_crypto` calls `next_1rtt_keys`).
            self.next = Some((local.updated(), remote.updated()));
        }
        Some(keys::keys(&local, &remote))
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        // Answers after a panic in a callback too, since quinn-proto expects keys here and no
        // callback writes `self.next` (`boundary`, "The session after a panic").
        // RFC 9001 §6.1, one generation ahead, as rustls's `quic::Secrets` does. The header
        // protection keys stay: "The header protection key is not updated." (RFC 9001 §6.1).
        let (local, remote) = self.next.take()?;
        let keys = keys::packet_keys(&local, &remote);
        self.next = Some((local.updated(), remote.updated()));
        Some(keys)
    }

    /// Whether a Retry packet's Retry Integrity Tag is the one RFC 9001 §5.8 computes over it.
    /// quinn-proto calls this on a client only, and it passes the packet as `header` and `payload`,
    /// the payload being the Retry Token followed by the tag.
    ///
    /// RFC 9001 §5.8: "The Retry Pseudo-Packet is not sent over the wire. It is computed by taking
    /// the transmitted Retry packet, removing the Retry Integrity Tag, and prepending the two
    /// following fields:", which are the ODCID Length and the Original Destination Connection ID
    /// that [`keys::retry_tag`] prepends. The two tags are compared in constant time.
    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_at) = payload.len().checked_sub(16) else {
            return false;
        };
        let (token, tag) = payload.split_at(tag_at);
        let mut packet = Vec::with_capacity(header.len() + token.len());
        packet.extend_from_slice(header);
        packet.extend_from_slice(token);
        let expected = keys::retry_tag(self.version, orig_dst_cid, &packet);
        expected[..].ct_eq(tag).into()
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        if self.panicked() {
            return Err(ExportKeyingMaterialError);
        }
        // SAFETY: `self.ssl` is valid; every buffer is valid for the length passed beside it, and
        // `output` is writable.
        let rc = unsafe {
            sys::SSL_export_keying_material(
                self.ssl.as_ptr(),
                output.as_mut_ptr(),
                output.len(),
                label.as_ptr().cast::<c_char>(),
                label.len(),
                context.as_ptr(),
                context.len(),
                1,
            )
        };
        if rc == 1 {
            Ok(())
        } else {
            Err(ExportKeyingMaterialError)
        }
    }
}

/// A session whose SSL could not be created: it fails its first read.
pub(super) struct FailedSession {
    pub(super) version: Version,
    pub(super) reason: String,
}

impl crypto::Session for FailedSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        keys::initial_keys(self.version, dst_cid, side)
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        None
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }
    fn early_data_accepted(&self) -> Option<bool> {
        None
    }
    fn is_handshaking(&self) -> bool {
        true
    }
    fn read_handshake(&mut self, _buf: &[u8]) -> Result<bool, TransportError> {
        Err(tls_error(ALERT_INTERNAL_ERROR, self.reason.clone()))
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(None)
    }
    fn write_handshake(&mut self, _buf: &mut Vec<u8>) -> Option<Keys> {
        None
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        None
    }
    fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
        false
    }
    fn export_keying_material(
        &self,
        _: &mut [u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}
