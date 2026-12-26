//! One libssl session for quinn, on either side, and the QUIC method callbacks that libssl calls
//! during its handshake with the state they share.

mod callbacks;

use std::any::Any;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::sync::{Arc, MutexGuard};

use anyhow::Result;
use aws_lc_sys as sys;
use tracing::debug;

use super::boundary::panic_error;
use super::client;
use super::ffi::{self, Ssl};
use super::keys::{self, Secret, Version};
use super::server::{ServerConfig, dns_name, server_name};
use super::{ALERT_ECH_REQUIRED, ALERT_INTERNAL_ERROR, HandshakeData, session_index, tls_error};
use crate::hello;
use crate::quicapi::ConnectionId;
use crate::quicapi::crypto::{
    self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Side, TransportError,
    TransportParameters,
};
use callbacks::QUIC_METHOD;
pub(super) use callbacks::{Level, SessionShared, Shared, lock, on_keylog, shared};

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
    pub(super) shared: Arc<SessionShared>,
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
    /// State of server-side outer ClientHello capture for the `TLS handshake complete` debug line.
    pub(super) outer: OuterCapture,
}

/// Server-side outer ClientHello capture for the `TLS handshake complete` debug line.
///
/// Initialized to `Collecting` on a server only when DEBUG logging is enabled, and always `Off` on
/// a client. Transitioning to `Recorded` drops the Initial-level scratch buffer immediately, and
/// `read_handshake` resets the state to `Off` as soon as `log_handshake` runs at completion.
pub(super) enum OuterCapture {
    Off,
    Collecting(Vec<u8>),
    Recorded(OuterHello),
}

impl OuterCapture {
    /// Bytes currently held in the Initial-level scratch buffer.
    pub(super) fn held_bytes(&self) -> usize {
        match self {
            Self::Collecting(buf) => buf.len(),
            Self::Off | Self::Recorded(_) => 0,
        }
    }
}

/// What the outer ClientHello said, for the debug line.
#[derive(Default)]
pub(super) struct OuterHello {
    server_name: Option<String>,
    ech: Option<hello::EchOuter>,
}

impl OuterHello {
    /// Extracts the outer `server_name` and ECH extension header from a complete ClientHello body.
    fn from_body(body: &[u8]) -> Self {
        Self {
            server_name: hello::server_name(body)
                .and_then(|name| std::str::from_utf8(name).ok())
                .and_then(dns_name),
            ech: hello::ech_outer(body),
        }
    }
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
    // new owned SSL or null.
    let ssl = unsafe { Ssl::from_ptr(sys::SSL_new(ctx.as_ptr()), "SSL_new") }?;
    let shared = Arc::new(SessionShared::new(shared));
    // SAFETY: `ssl` is fresh and owned here. The QUIC method table is a static; AWS-LC copies the
    // transport parameters. `index` is not negative (`session_index`), so `SSL_set_ex_data` does
    // not abort. The ex_data value is the address of the `SessionShared` allocation, which the
    // `Session` returned below keeps alive until after the SSL is freed (field order of `Session`).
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
        outer: if side == Side::Server && tracing::enabled!(tracing::Level::DEBUG) {
            OuterCapture::Collecting(Vec::new())
        } else {
            OuterCapture::Off
        },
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
        self.shared.panicked()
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
        if self.panicked() {
            ffi::clear_errors();
            return panic_error();
        }
        let errors = ffi::error_stack();
        let (alert, failure) = {
            let shared = self.lock();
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
        // this a call that completes the handshake would report it complete. Clear the error queue
        // on any panic exit because libssl pushes its own wrapper error after `guarded` returns a
        // failure sentinel, which would otherwise remain on the thread if the caller returns early.
        if self.panicked() {
            ffi::clear_errors();
            return None;
        }
        result
    }

    /// Keeps Initial-level bytes until the outer ClientHello can be read.
    ///
    /// When the first Initial CRYPTO chunk already holds a complete ClientHello, parses directly
    /// from `buf` and transitions straight to `OuterCapture::Recorded` without allocating or
    /// copying into the scratch `Vec<u8>`.
    fn note_outer_hello(&mut self, buf: &[u8]) {
        if self.level != Level::Initial {
            return;
        }
        let OuterCapture::Collecting(initial) = &mut self.outer else {
            return;
        };
        if initial.len().saturating_add(buf.len()) > hello::MAX_INITIAL_FLIGHT {
            // Longer than any ClientHello libssl reads; it refuses the flight itself. Stop keeping
            // bytes and log nothing about it.
            self.outer = OuterCapture::Recorded(OuterHello::default());
            return;
        }
        if initial.is_empty() {
            if let Some(body) = hello::client_hello_body(buf) {
                self.outer = OuterCapture::Recorded(OuterHello::from_body(body));
                return;
            }
            initial.extend_from_slice(buf);
            return;
        }
        initial.extend_from_slice(buf);
        if let Some(body) = hello::client_hello_body(initial) {
            self.outer = OuterCapture::Recorded(OuterHello::from_body(body));
        }
    }

    fn log_handshake(&self) {
        let outer = match &self.outer {
            OuterCapture::Off => return,
            OuterCapture::Collecting(_) => None,
            OuterCapture::Recorded(outer) => Some(outer),
        };
        let ech_accepted = self.ech_accepted();
        let inner = if ech_accepted { self.sni() } else { None };
        // SAFETY: `self.ssl` is valid; the getters only read the completed handshake's results, and
        // the cipher name is a static string.
        let cipher = unsafe {
            static_str(sys::SSL_CIPHER_get_name(sys::SSL_get_current_cipher(
                self.ssl.as_ptr(),
            )))
        };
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
                // Free the captured outer ClientHello (`Option<String>`) and any scratch buffer
                // immediately once logged so completed connections retain no handshake metadata.
                self.outer = OuterCapture::Off;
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
        if self.panicked() {
            return Err(panic_error());
        }
        if let Some(alert) = self.lock().alert {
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
        if self.panicked() {
            return None;
        }
        let mut shared = self.lock();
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
        // callback writes `self.next` (`boundary`, "The session after a panic"). RFC 9001 §6.1,
        // one generation ahead, as rustls's `quic::Secrets` does. The header protection keys stay:
        // "The header protection key is not updated." (RFC 9001 §6.1).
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
        let expected = keys::retry_tag(self.version, orig_dst_cid, &[header, token]);
        aws_lc_rs::constant_time::verify_slices_are_equal(&expected, tag).is_ok()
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
            ffi::clear_errors();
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

#[cfg(test)]
mod tests {
    use super::super::ProbeSession;
    use super::super::server::{Builder, Chain};
    use super::*;
    use crate::quicapi::crypto::Session as _;
    use crate::tls::Pair;

    const PARAMS: [u8; 3] = [0x01, 0x01, 0x00];

    fn test_server_config() -> Arc<ServerConfig> {
        let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate a self-signed cert");
        let cert = issued.cert.der().to_vec();
        let key = issued.signing_key.serialize_der();
        Arc::new(
            Builder::new(vec![Chain::from_der(Pair::Classical, &[&cert], &key)], None)
                .build()
                .expect("build server config"),
        )
    }

    fn minimal_client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let list_len = u16::try_from(1 + 2 + name.len()).expect("short");
        let ext_len = list_len + 2;

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        let exts_len = 4 + ext_len;
        body.extend_from_slice(&exts_len.to_be_bytes());
        body.extend_from_slice(&[0x00, 0x00]);
        body.extend_from_slice(&ext_len.to_be_bytes());
        body.extend_from_slice(&list_len.to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&u16::try_from(name.len()).expect("short").to_be_bytes());
        body.extend_from_slice(name);

        let [_, b1, b2, b3] = u32::try_from(body.len()).expect("short").to_be_bytes();
        let mut msg = vec![hello::CLIENT_HELLO, b1, b2, b3];
        msg.extend_from_slice(&body);
        msg
    }

    /// A complete single-packet ClientHello is parsed directly from `buf` without allocating or
    /// copying into the scratch buffer, while a fragmented ClientHello still falls back to
    /// buffering until complete.
    #[test]
    fn note_outer_hello_parses_single_packet_in_place_and_falls_back_on_fragments() {
        let config = test_server_config();
        let msg = minimal_client_hello("example.com");

        // Single-packet path: transitions straight to `Recorded` with zero buffered bytes.
        let mut single = Session::new(Arc::clone(&config), Version::V1, &PARAMS).expect("session");
        single.outer = OuterCapture::Collecting(Vec::new());
        single.note_outer_hello(&msg);
        assert_eq!(single.outer.held_bytes(), 0);
        match &single.outer {
            OuterCapture::Recorded(outer) => {
                assert_eq!(outer.server_name.as_deref(), Some("example.com"));
                assert!(outer.ech.is_none());
            }
            _ => panic!("single-packet ClientHello must transition directly to Recorded"),
        }

        // Fragmented path: buffers the first half and drops the scratch buffer on the second half.
        let mut frag = Session::new(config, Version::V1, &PARAMS).expect("session");
        frag.outer = OuterCapture::Collecting(Vec::new());
        let (head, tail) = msg.split_at(msg.len() / 2);
        frag.note_outer_hello(head);
        assert!(matches!(frag.outer, OuterCapture::Collecting(_)));
        assert_eq!(frag.outer.held_bytes(), head.len());

        frag.note_outer_hello(tail);
        assert_eq!(frag.outer.held_bytes(), 0);
        match &frag.outer {
            OuterCapture::Recorded(outer) => {
                assert_eq!(outer.server_name.as_deref(), Some("example.com"));
            }
            _ => panic!("completed fragmented ClientHello must transition to Recorded"),
        }
    }

    /// Under DEBUG logging, `read_handshake` logs the captured outer ClientHello at completion and
    /// immediately resets `self.outer` to `OuterCapture::Off` so completed connections pin zero
    /// outer-capture state.
    #[test]
    fn handshake_completion_releases_outer_capture_under_debug_logging() {
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::crypto::CryptoProvider;
        use rustls::crypto::aws_lc_rs::{self as provider, kx_group};
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use rustls::quic::KeyChange;
        use rustls::{DigitallySignedStruct, SignatureScheme};

        #[derive(Debug)]
        struct AcceptAny;
        impl ServerCertVerifier for AcceptAny {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Err(rustls::Error::General("no TLS 1.2".into()))
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &provider::default_provider().signature_verification_algorithms,
                )
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                provider::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        let server_cfg = test_server_config();
        let client_provider = Arc::new(CryptoProvider {
            kx_groups: vec![kx_group::X25519MLKEM768],
            ..provider::default_provider()
        });
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(client_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h3".to_vec()];

        let buffer = crate::logfmt::CaptureBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(buffer.clone())
            .finish();

        crate::logfmt::with_subscriber(subscriber, || {
            let mut server = ProbeSession(
                Session::new(server_cfg, Version::V1, &PARAMS).expect("server session"),
            );
            assert!(
                matches!(server.0.outer, OuterCapture::Collecting(_)),
                "DEBUG server session must start in Collecting"
            );
            let mut client = rustls::quic::ClientConnection::new(
                Arc::new(client_cfg),
                rustls::quic::Version::V1,
                ServerName::try_from("localhost").expect("SNI"),
                PARAMS.to_vec(),
            )
            .expect("client session");
            let mut client_space = rustls::quic::Space::Initial;
            let mut to_server = std::collections::VecDeque::new();
            let mut to_client = std::collections::VecDeque::new();

            let drain_client =
                |client: &mut rustls::quic::ClientConnection,
                 space: &mut rustls::quic::Space,
                 queue: &mut std::collections::VecDeque<Vec<u8>>| {
                    loop {
                        let mut buf = Vec::new();
                        let change = client.write_hs(&mut buf);
                        let empty = buf.is_empty();
                        if !empty {
                            queue.push_back(buf);
                        }
                        match change {
                            Some(KeyChange::Handshake { .. }) => {
                                *space = rustls::quic::Space::Handshake
                            }
                            Some(KeyChange::OneRtt { .. }) => {
                                *space = rustls::quic::Space::ApplicationData;
                            }
                            None if empty => break,
                            None => {}
                        }
                    }
                };

            drain_client(&mut client, &mut client_space, &mut to_server);
            for _ in 0..32 {
                if let Some(buf) = to_server.pop_front() {
                    server.0.read_handshake(&buf).expect("server reads");
                    for (level, out) in server.write() {
                        to_client.push_back((level, out));
                    }
                } else if let Some((level, buf)) = to_client.pop_front() {
                    let space = match level {
                        0 => rustls::quic::Space::Initial,
                        2 => rustls::quic::Space::Handshake,
                        _ => rustls::quic::Space::ApplicationData,
                    };
                    client.read_hs_in_space(&buf, space).expect("client reads");
                    drain_client(&mut client, &mut client_space, &mut to_server);
                } else {
                    break;
                }
            }

            assert!(!server.0.is_handshaking(), "handshake must complete");
            assert!(
                matches!(server.0.outer, OuterCapture::Off),
                "outer capture must reset to Off immediately after log_handshake"
            );
            assert_eq!(server.0.outer.held_bytes(), 0);
        });

        let logs = buffer.contents();
        assert!(
            logs.contains("TLS handshake complete") && logs.contains("outer_sni=localhost"),
            "debug line must log captured outer_sni before releasing it: {logs}"
        );
    }
}
