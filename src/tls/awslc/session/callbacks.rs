//! The QUIC method callbacks that libssl calls during its handshake and the state they share with
//! the session.

use std::ffi::{CStr, c_char, c_int};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aws_lc_sys as sys;

use super::super::SESSION_INDEX;
use super::super::boundary::{Callback, guarded};
use super::super::keys::{Secret, Suite};
use super::super::server::KeyLog;
#[cfg(doc)]
use super::{Session, start};

/// The four QUIC encryption levels, as libssl numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum Level {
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

    pub(super) fn to_ffi(self) -> sys::ssl_encryption_level_t {
        match self {
            Self::Initial => sys::ssl_encryption_level_t_ssl_encryption_initial,
            Self::EarlyData => sys::ssl_encryption_level_t_ssl_encryption_early_data,
            Self::Handshake => sys::ssl_encryption_level_t_ssl_encryption_handshake,
            Self::Application => sys::ssl_encryption_level_t_ssl_encryption_application,
        }
    }

    pub(in super::super) fn index(self) -> usize {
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
pub(in super::super) struct Shared {
    /// Secrets libssl installed and the session has not handed to quinn yet.
    pub(in super::super) read: [Option<Secret>; 4],
    pub(in super::super) write: [Option<Secret>; 4],
    /// Handshake bytes libssl wrote and quinn has not taken yet, per level.
    pub(in super::super) out: [Vec<u8>; 4],
    /// The alert libssl asked to send, if any.
    pub(in super::super) alert: Option<u8>,
    /// A failure inside a callback that has no TLS alert of its own.
    pub(in super::super) failure: Option<String>,
    /// Where the keylog callback writes, copied from the server's configuration. `None` on a
    /// client.
    pub(in super::super) keylog: Option<Arc<KeyLog>>,
    /// On a client, the SHA-256 fingerprint the certificate callback checks the server's leaf
    /// against, copied from the configuration. `None` on a server.
    pub(in super::super) pinned: Option<[u8; 32]>,
}

/// Per-session ex_data payload combining a lock-free panic latch with the mutex-guarded [`Shared`]
/// state so `Session` can reject panicked sessions without acquiring the mutex.
#[derive(Default)]
pub(in super::super) struct SessionShared {
    /// Set when a callback panicked on this session (`boundary::guarded`), and never cleared. The
    /// session then fails every call that would report success or hand quinn bytes or keys.
    panicked: AtomicBool,
    state: Mutex<Shared>,
}

impl SessionShared {
    pub(in super::super) fn new(shared: Shared) -> Self {
        Self {
            panicked: AtomicBool::new(false),
            state: Mutex::new(shared),
        }
    }

    pub(in super::super) fn mark_panicked(&self) {
        self.panicked.store(true, Ordering::Release);
    }

    pub(in super::super) fn panicked(&self) -> bool {
        self.panicked.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(in super::super) fn is_poisoned(&self) -> bool {
        self.state.is_poisoned()
    }
}

pub(super) static QUIC_METHOD: sys::SSL_QUIC_METHOD = sys::SSL_QUIC_METHOD {
    set_read_secret: Some(on_read_secret),
    set_write_secret: Some(on_write_secret),
    add_handshake_data: Some(on_handshake_data),
    flush_flight: Some(on_flush_flight),
    send_alert: Some(on_send_alert),
};

/// The [`SessionShared`] an SSL's ex_data points at.
///
/// # Safety
///
/// `ssl` must be a valid SSL. When it was made by [`start`], its ex_data slot holds the address of
/// that session's `SessionShared`, which lives as long as the SSL does. Every session is made
/// through `start`: a server's by [`Session::new`], and a client's by `Session::client`. Any other
/// SSL's slot is null.
pub(in super::super) unsafe fn shared<'a>(ssl: *const sys::SSL) -> Option<&'a SessionShared> {
    // Without an index no session was made, so no SSL holds a `SessionShared`.
    let index = *SESSION_INDEX.get()?;
    // SAFETY: per the function contract, `ssl` is valid.
    let ptr = unsafe { sys::SSL_get_ex_data(ssl, index) };
    // SAFETY: a non-null value is the address of the session's `SessionShared` behind `Arc`, valid
    // for the SSL's life; only shared references are ever made from it.
    unsafe { ptr.cast::<SessionShared>().as_ref() }
}

/// Locks a [`SessionShared`]'s inner [`Shared`], taking it over from a panicked holder.
///
/// Only a callback holds the lock while it can panic, and the boundary then marks the session
/// failed (`SessionShared::mark_panicked`), after which nothing else in `Shared` reaches quinn. So
/// a value the panic left half written is never handed on.
pub(in super::super) fn lock(shared: &SessionShared) -> MutexGuard<'_, Shared> {
    shared.state.lock().unwrap_or_else(PoisonError::into_inner)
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
    if cipher.is_null() {
        shared.failure = Some("missing cipher in traffic secret callback".to_owned());
        return 0;
    }
    // SAFETY: `cipher` is non-null and is the negotiated cipher, a static AWS-LC table entry.
    let id = unsafe { sys::SSL_CIPHER_get_protocol_id(cipher) };
    let Some(suite) = Suite::from_protocol_id(id) else {
        shared.failure = Some(format!(
            "cipher suite {id:#06x} cannot protect QUIC packets"
        ));
        return 0;
    };
    let raw = if secret_len == 0 {
        &[][..]
    } else if secret.is_null() {
        shared.failure = Some("null secret pointer with non-zero length".to_owned());
        return 0;
    } else {
        // SAFETY: `secret` is non-null and AWS-LC passes `secret_len` readable bytes valid for the
        // duration of the callback; they are copied out here.
        unsafe { std::slice::from_raw_parts(secret, secret_len) }
    };
    let Some(secret) = Secret::new(suite, raw) else {
        shared.failure = Some(format!(
            "traffic secret length {secret_len} exceeds 48 bytes"
        ));
        return 0;
    };
    let slot = if write {
        &mut shared.write[level.index()]
    } else {
        &mut shared.read[level.index()]
    };
    *slot = Some(secret);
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
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return 0;
    }
    // SAFETY: `data` is non-null and AWS-LC passes `len` readable bytes for the callback's
    // duration; they are copied into the level's queue. The queue holds this endpoint's own
    // handshake flight, which is bounded by what this side writes.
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
pub(in super::super) unsafe extern "C" fn on_keylog(ssl: *const sys::SSL, line: *const c_char) {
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
            if line.is_null() {
                return;
            }
            keylog.write(CStr::from_ptr(line).to_bytes());
        });
    }
}
