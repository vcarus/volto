//! The client side of the provider (D139): quinn-proto's `crypto::ClientConfig`
//! on libssl, running the same [`Session`] as the server, as a client.
//!
//! The server's certificate is checked by its SHA-256 fingerprint and by
//! nothing else ([`check_pin`]). The client speaks TLS 1.3 only, offers the
//! post-quantum groups of [`GROUPS`] and no others (D137), and uses no session
//! tickets, no session cache and no early data. With an ECHConfigList it
//! offers ECH and fails every handshake on which the server did not accept it.
//! Without one it sends no ECH extension, not even a GREASE one.

#[cfg(test)]
mod tests;

use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::digest;
use aws_lc_sys as sys;
use subtle::ConstantTimeEq as _;
use tracing::warn;

use super::ffi::{self, SslCtx};
use super::keys::Version;
use super::{
    GROUPS, KeyLog, Level, OP_NO_TICKET, Origin, Session, Shared, TLS13, lock, on_keylog,
    session_index, shared, start,
};
use crate::hello;
use crate::quicapi::crypto::{self, Side, TransportParameters};
use crate::quicapi::{self, ConnectError};

/// The alert a certificate that is not the pinned one is refused with. RFC
/// 8446 §6.2: "bad_certificate: A certificate was corrupt, contained
/// signatures that did not verify correctly, etc."
const ALERT_BAD_CERTIFICATE: u8 = 42;
const _: () = assert!(sys::SSL_AD_BAD_CERTIFICATE == 42);

/// The length of a SHA-256 fingerprint.
const FINGERPRINT_LEN: usize = 32;

/// Everything a client configuration is built from, already decoded.
#[derive(Debug, Clone)]
pub struct ClientSettings {
    /// The SHA-256 fingerprint of the server's leaf certificate, taken over
    /// its DER encoding. It is the only thing the client checks about the
    /// certificate.
    pub fingerprint: [u8; FINGERPRINT_LEN],
    /// The ALPN protocols to offer, in order of preference.
    pub alpn: Vec<Vec<u8>>,
    /// An ECHConfigList: what `volto ech-config` prints, base64-decoded. With
    /// one, the client offers ECH and fails every handshake on which the
    /// server did not accept it.
    pub ech_config_list: Option<Vec<u8>>,
    /// Whether to append TLS secrets to the file `SSLKEYLOGFILE` names, as the
    /// server's `[log] keylog` does.
    pub keylog: bool,
}

impl ClientSettings {
    /// Settings for a server whose leaf certificate has `fingerprint`, with
    /// ALPN `h3`, no ECH and no keylog.
    pub fn new(fingerprint: [u8; FINGERPRINT_LEN]) -> Self {
        Self {
            fingerprint,
            alpn: vec![b"h3".to_vec()],
            ech_config_list: None,
            keylog: false,
        }
    }
}

/// Builds a client configuration from `settings`, ready for
/// `Endpoint::set_default_client_config`.
///
/// A configuration that cannot work fails here rather than on every
/// connection: an empty or malformed ALPN list, and an ECHConfigList that
/// libssl does not read or that holds no ECHConfig it can use. libssl would
/// skip ECH for the second without a word, which would break the rule that a
/// client given ECH never runs without it.
pub fn client_config(settings: ClientSettings) -> Result<quicapi::ClientConfig> {
    Ok(quicapi::ClientConfig::new(ClientConfig::new(settings)?))
}

/// The client side of the provider: one `SSL_CTX`, shared by every session.
pub(super) struct ClientConfig {
    ctx: SslCtx,
    fingerprint: [u8; FINGERPRINT_LEN],
    /// The ALPN list in its wire form: each protocol after a length byte.
    alpn: Vec<u8>,
    ech_config_list: Option<Vec<u8>>,
    /// Where the keylog callback writes, when keylog is on. Each session
    /// copies it into its `Shared`, where the callback reads it.
    keylog: Option<Arc<KeyLog>>,
}

/// Placeholder transport parameters for the session [`ClientConfig::new`]
/// starts to check the configuration: max_idle_timeout = 0. libssl refuses
/// to write a QUIC ClientHello without transport parameters.
const CHECK_PARAMS: [u8; 3] = [0x01, 0x01, 0x00];

impl ClientConfig {
    fn new(settings: ClientSettings) -> Result<Arc<Self>> {
        let alpn = alpn_wire(&settings.alpn)?;
        ffi::clear_errors();
        // Here as well as in `start`, so that building the configuration
        // fails with the reason rather than every connection.
        session_index()?;
        // SAFETY: TLS_method returns a static method table; SSL_CTX_new
        // returns a new context or null, which `from_ptr` turns into an error.
        let ctx = SslCtx::from_ptr(
            unsafe { sys::SSL_CTX_new(sys::TLS_method()) },
            "SSL_CTX_new",
        )?;
        let keylog = settings.keylog.then(KeyLog::from_env).flatten();

        // SAFETY (every call on `ctx` in this block): `ctx` is a valid SSL_CTX
        // that no SSL has been made from and no other thread can see, so
        // configuring it cannot race. Every pointer passed is valid for the
        // duration of its call, and AWS-LC copies what it keeps. The two
        // callbacks are `extern "C"` functions that live for the whole
        // program.
        unsafe {
            // TLS 1.3 and nothing else. RFC 9001 §4.2: "An endpoint MUST
            // terminate the connection if a version of TLS older than 1.3 is
            // negotiated."
            ffi::check(
                sys::SSL_CTX_set_min_proto_version(ctx.as_ptr(), TLS13),
                "SSL_CTX_set_min_proto_version",
            )?;
            ffi::check(
                sys::SSL_CTX_set_max_proto_version(ctx.as_ptr(), TLS13),
                "SSL_CTX_set_max_proto_version",
            )?;
            // The server's groups, so the client offers post-quantum key
            // agreement and nothing else (D137). A server without one of them
            // cannot complete a handshake with this client.
            ffi::check(
                sys::SSL_CTX_set1_group_ids(ctx.as_ptr(), GROUPS.as_ptr(), GROUPS.len()),
                "SSL_CTX_set1_group_ids",
            )?;
            // 1-RTT only, as on the server: no early data, no tickets, no
            // session cache, so nothing is kept from one connection to the
            // next.
            sys::SSL_CTX_set_early_data_enabled(ctx.as_ptr(), 0);
            sys::SSL_CTX_set_options(ctx.as_ptr(), OP_NO_TICKET);
            sys::SSL_CTX_set_session_cache_mode(ctx.as_ptr(), sys::SSL_SESS_CACHE_OFF);
            // The certificate check replaces libssl's chain building and name
            // check. `SSL_VERIFY_PEER` makes a refusal end the handshake.
            sys::SSL_CTX_set_custom_verify(ctx.as_ptr(), sys::SSL_VERIFY_PEER, Some(check_pin));
            if keylog.is_some() {
                sys::SSL_CTX_set_keylog_callback(ctx.as_ptr(), Some(on_keylog));
            }
        }

        let config = Arc::new(Self {
            ctx,
            fingerprint: settings.fingerprint,
            alpn,
            ech_config_list: settings.ech_config_list,
            keylog,
        });
        // One session, started and dropped, runs every per-session call on
        // this configuration, so a list libssl refuses fails here.
        let session = Session::client(config.clone(), Version::V1, None, &CHECK_PARAMS)
            .context("the client configuration cannot start a session")?;
        if config.offers_ech() {
            let first = lock(&session.shared).out[Level::Initial.index()].clone();
            let offered = hello::client_hello_body(&first)
                .and_then(hello::ech_outer)
                .is_some();
            ensure!(
                offered,
                "the ECHConfigList holds no ECHConfig this client can use, so it would not offer \
                 ECH"
            );
        }
        drop(session);
        Ok(config)
    }

    /// Whether this configuration offers ECH.
    pub(super) fn offers_ech(&self) -> bool {
        self.ech_config_list.is_some()
    }
}

/// The ALPN list in its wire form, refusing a list QUIC cannot use.
///
/// libssl's client requires the server to select a protocol under QUIC
/// (`ext_alpn_parse_serverhello`), so an empty list could never complete.
fn alpn_wire(protocols: &[Vec<u8>]) -> Result<Vec<u8>> {
    ensure!(!protocols.is_empty(), "no ALPN protocol to offer");
    let mut wire = Vec::new();
    for protocol in protocols {
        let len = u8::try_from(protocol.len())
            .ok()
            .filter(|len| *len > 0)
            .with_context(|| {
                format!(
                    "the ALPN protocol {:?} is not 1 to 255 bytes long",
                    String::from_utf8_lossy(protocol)
                )
            })?;
        wire.push(len);
        wire.extend_from_slice(protocol);
    }
    Ok(wire)
}

/// What a client sends as SNI for `server_name`, or the error quinn reports.
///
/// An IP address is sent as no SNI. RFC 6066 §3: "Literal IPv4 and IPv6
/// addresses are not permitted in "HostName"." Anything else must be a DNS
/// name by the rule the server judges names with (`names::host_name`).
fn sni(server_name: &str) -> Result<Option<CString>, ConnectError> {
    if server_name.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    let invalid = || ConnectError::InvalidServerName(server_name.to_owned());
    let name = crate::names::host_name(server_name).ok_or_else(invalid)?;
    CString::new(name.as_ref()).map(Some).map_err(|_| invalid())
}

impl crypto::ClientConfig for ClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let version = Version::from_wire(version).ok_or(ConnectError::UnsupportedVersion)?;
        let name = sni(server_name)?;
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        match Session::client(self, version, name.as_deref(), &encoded) {
            Ok(session) => Ok(Box::new(session)),
            // `ClientConfig::new` ran every call this makes on the same
            // configuration, so what is left to fail is an allocation inside
            // AWS-LC. quinn's error type has no variant for that; this one
            // says that the endpoint cannot make the connection, and the
            // reason is logged.
            Err(error) => {
                warn!(
                    log_id = "36uj2u7o",
                    error = %format!("{error:#}"),
                    "TLS: a client session could not start"
                );
                Err(ConnectError::EndpointStopping)
            }
        }
    }
}

impl Session {
    /// A client session on `config` that sends `server_name` as SNI, with
    /// `encoded` as the client's own transport parameters.
    ///
    /// The ClientHello is written before this returns, because quinn-proto
    /// asks for the client's first bytes right after `start_session`
    /// (`Connection::new` calls `write_crypto` on a client) and does not call
    /// `read_handshake` until the server has answered.
    fn client(
        config: Arc<ClientConfig>,
        version: Version,
        server_name: Option<&CStr>,
        encoded: &[u8],
    ) -> Result<Self> {
        let shared = Shared {
            keylog: config.keylog.clone(),
            pinned: Some(config.fingerprint),
            ..Shared::default()
        };
        let (ssl, shared) = start(&config.ctx, Side::Client, shared, version, encoded)?;
        // SAFETY: `ssl` is fresh, owned here, and set up as a client. Every
        // pointer passed is valid for the duration of its call, and AWS-LC
        // copies the name, the ALPN list and the ECHConfigList.
        unsafe {
            if let Some(name) = server_name {
                ffi::check(
                    sys::SSL_set_tlsext_host_name(ssl.as_ptr(), name.as_ptr()),
                    "SSL_set_tlsext_host_name",
                )?;
            }
            // `ssl.h`: this one "returns zero on success and one on failure".
            if sys::SSL_set_alpn_protos(ssl.as_ptr(), config.alpn.as_ptr(), config.alpn.len()) != 0
            {
                bail!("SSL_set_alpn_protos failed: {}", ffi::error_stack());
            }
            // Off by default; set here so that the rule does not rest on a
            // default.
            sys::SSL_set_enable_ech_grease(ssl.as_ptr(), 0);
            if let Some(list) = &config.ech_config_list {
                ffi::check(
                    sys::SSL_set1_ech_config_list(ssl.as_ptr(), list.as_ptr(), list.len()),
                    "SSL_set1_ech_config_list",
                )?;
            }
        }
        let session = Self {
            ssl,
            shared,
            origin: Origin::Client(config),
            version,
            level: Level::Initial,
            next: None,
            handshaking: true,
            got_handshake_data: false,
            debug_line: false,
            initial: Vec::new(),
            outer: None,
        };
        // SAFETY: `session.ssl` is valid and used by this thread alone. The
        // QUIC method callbacks run inside the call and lock `shared`, which
        // is not held here. The first call writes the ClientHello and returns
        // to wait for the server.
        let rc = unsafe { sys::SSL_do_handshake(session.ssl.as_ptr()) };
        if rc != 1 {
            // SAFETY: as above; SSL_get_error reads the SSL's last result.
            let error = unsafe { sys::SSL_get_error(session.ssl.as_ptr(), rc) };
            if error != sys::SSL_ERROR_WANT_READ {
                bail!("SSL_do_handshake failed: {}", ffi::error_stack());
            }
        }
        Ok(session)
    }
}

/// The certificate check: the SHA-256 of the server's leaf certificate, over
/// its DER encoding, must equal the pinned fingerprint. The two are compared
/// in constant time.
///
/// Checked here: the leaf's bytes, and nothing else about the certificate. Not
/// checked: the chain, the issuer, the validity dates, the names it covers and
/// the key usage. libssl's own chain building and name check do not run,
/// because this callback replaces them (`ssl_verify_peer_cert`). What libssl
/// still checks itself: the CertificateVerify signature, against the public
/// key of this same leaf, in `tls13_process_certificate_verify`, which runs
/// after this callback accepts (`do_read_server_certificate_verify`). So a
/// server that holds the certificate but not its private key cannot complete.
///
/// A refusal sends `bad_certificate` and leaves a failure text that names the
/// pin. When the server did not accept ECH, libssl runs the outer handshake to
/// its end and calls this callback on it too; the handshake then fails on the
/// ECH rejection whatever this callback decided.
///
/// # Safety
///
/// Called by AWS-LC only, as registered with `SSL_CTX_set_custom_verify`,
/// with the SSL being handshaken and a writable alert.
pub(super) unsafe extern "C" fn check_pin(
    ssl: *mut sys::SSL,
    alert: *mut u8,
) -> sys::ssl_verify_result_t {
    // SAFETY: `ssl` is the SSL being handshaken (see `shared`).
    let Some(shared) = (unsafe { shared(ssl) }) else {
        return sys::ssl_verify_result_t_ssl_verify_invalid;
    };
    let mut shared = lock(shared);
    // SAFETY: `ssl` is the SSL being handshaken. The bytes are read before
    // this callback returns, while libssl holds them.
    let leaf = unsafe { leaf_certificate(ssl) };
    let matches = match (shared.pinned, leaf) {
        (Some(pinned), Some(der)) => {
            bool::from(digest::digest(&digest::SHA256, der).as_ref().ct_eq(&pinned))
        }
        _ => false,
    };
    if matches {
        return sys::ssl_verify_result_t_ssl_verify_ok;
    }
    shared.failure = Some(
        "the server's certificate is not the pinned one: the SHA-256 fingerprint of its leaf \
         differs from the configured fingerprint"
            .to_owned(),
    );
    // SAFETY: AWS-LC passes a writable alert slot.
    unsafe { *alert = ALERT_BAD_CERTIFICATE };
    sys::ssl_verify_result_t_ssl_verify_invalid
}

/// The DER bytes of the leaf certificate the peer sent, or `None` when it sent
/// none.
///
/// `SSL_get0_peer_certificates` is the call `ssl.h` names for a custom verify
/// callback. The stack accessors `sk_CRYPTO_BUFFER_num` and
/// `sk_CRYPTO_BUFFER_value` are inline C functions with no binding; each casts
/// the stack to `OPENSSL_STACK` and calls `OPENSSL_sk_num` or
/// `OPENSSL_sk_value` (`stack.h`), which is what this does.
///
/// # Safety
///
/// `ssl` must be a valid SSL in a handshake, and the bytes must not be used
/// after the libssl call that runs the certificate callback returns.
unsafe fn leaf_certificate<'a>(ssl: *const sys::SSL) -> Option<&'a [u8]> {
    // SAFETY: per the contract. Every pointer read here is owned by the SSL's
    // session and lives as long as the contract allows; a null at any step is
    // `None`.
    unsafe {
        let chain = sys::SSL_get0_peer_certificates(ssl).cast::<sys::OPENSSL_STACK>();
        if chain.is_null() || sys::OPENSSL_sk_num(chain) == 0 {
            return None;
        }
        let leaf = sys::OPENSSL_sk_value(chain, 0).cast::<sys::CRYPTO_BUFFER>();
        if leaf.is_null() {
            return None;
        }
        let data = sys::CRYPTO_BUFFER_data(leaf);
        if data.is_null() {
            return None;
        }
        Some(std::slice::from_raw_parts(
            data,
            sys::CRYPTO_BUFFER_len(leaf),
        ))
    }
}
