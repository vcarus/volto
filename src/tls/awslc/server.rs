//! The server side of the provider: its configuration, built once per startup or reload into one
//! `SSL_CTX`, and the callbacks that context registers.

use std::ffi::{CStr, c_int, c_void};
use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result, ensure};
use aws_lc_sys as sys;
use rustls_pki_types::CertificateDer;
use tracing::debug;
use zeroize::Zeroizing;

use super::boundary::{Callback, guarded};
use super::ffi::{self, SslCtx};
use super::keys::{self, Version};
use super::session::{FailedSession, Session, on_keylog};
use super::{ALERT_HANDSHAKE_FAILURE, ALERT_UNRECOGNIZED_NAME, EchKeySet, tls13_ctx};
use crate::config;
use crate::hello;
use crate::names::Names;
use crate::quicapi::ConnectionId;
use crate::quicapi::crypto::{self, Keys, Side, TransportParameters, UnsupportedVersion};
use crate::tls::Pair;

/// What the configuration-level callbacks read.
struct CtxData {
    /// ALPN identifiers, in server preference order.
    alpn: Vec<Vec<u8>>,
    /// The D106 list; empty means every name.
    names: Names,
    /// Whether to refuse a ClientHello that carried an ECH extension libssl did not accept. On
    /// whenever an ECH key is configured.
    refuse_unaccepted_ech: bool,
    /// `[security] require_ech`: refuse every ClientHello libssl accepted no ECH on.
    require_ech: bool,
}

/// The server side of the provider: one `SSL_CTX`, shared by every session.
pub struct ServerConfig {
    pub(super) ctx: SslCtx,
    data: Arc<CtxData>,
    /// The ECH keys the context holds. The startup line reports them and the socket gate opens ECH
    /// extensions with them before libssl is given the ClientHello, so all three use the one set
    /// loaded per build.
    ech: Option<Arc<EchKeySet>>,
    /// Where the keylog callback writes, when `[log] keylog` is on. Each session copies it into its
    /// `Shared`, where the callback reads it.
    pub(super) keylog: Option<Arc<KeyLog>>,
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("tls::ServerConfig")
            .field("alpn", &self.data.alpn)
            .field("ech", &self.ech)
            .finish_non_exhaustive()
    }
}

impl ServerConfig {
    /// The ECH keys this configuration was built with, if ECH is on.
    pub(crate) fn ech(&self) -> Option<&Arc<EchKeySet>> {
        self.ech.as_ref()
    }
}

/// Builds the provider from the configuration.
///
/// Called again on `SIGHUP`, which is how a renewed certificate or a new ECH key is picked up: the
/// files are re-read here and the result is handed to `Endpoint::set_server_config`.
/// `server.ech_previous_key` is read only beside `server.ech_key`; the configuration refuses it
/// alone (`Config::validate`).
pub(crate) fn server_config(config: &config::Config) -> Result<ServerConfig> {
    let server = &config.server;
    let chains = server
        .pairs()
        .map(|(pair, cert, key)| Chain::load(pair, cert, key))
        .collect::<Result<_>>()?;
    let ech = server
        .ech_key
        .as_deref()
        .map(|current| EchKeySet::load(current, server.ech_previous_key.as_deref()))
        .transpose()?
        .map(Arc::new);
    Builder {
        alpn: server.alpn_wire(),
        names: Names::new(&config.security.expected_sni),
        require_ech: config.security.require_ech,
        keylog: config.log.keylog.then(KeyLog::from_env).flatten(),
        ..Builder::new(chains, ech)
    }
    .build()
}

/// One configured certificate chain, leaf first, and its private key, already decoded.
pub(super) struct Chain {
    pub(super) pair: Pair,
    pub(super) certs: Vec<Vec<u8>>,
    pub(super) key: Zeroizing<Vec<u8>>,
}

impl Chain {
    /// Reads the chain of `pair` from the file `cert` and its key from the file `key`.
    fn load(pair: Pair, cert: &Path, key: &Path) -> Result<Self> {
        Ok(Self {
            pair,
            certs: super::super::load_certs(pair, cert)?
                .iter()
                .map(|c| c.as_ref().to_vec())
                .collect(),
            key: super::super::load_key(pair, key)?,
        })
    }

    /// The chain of `pair` from `certs`, leaf first, and `key`, all as DER.
    pub(super) fn from_der(pair: Pair, certs: &[impl AsRef<[u8]>], key: &[u8]) -> Self {
        Self {
            pair,
            certs: certs.iter().map(|cert| cert.as_ref().to_vec()).collect(),
            key: Zeroizing::new(key.to_vec()),
        }
    }

    /// Puts the chain into `ctx`: the leaf, then the intermediates, then the key.
    ///
    /// libssl holds one chain and key per key type, in the slot of that type, and puts a
    /// certificate or a key into the slot of its own key's type (`ssl_cert.cc`).
    /// `SSL_CTX_add1_chain_cert` appends to the slot of the certificate or key set last
    /// (`ssl_cert_append_cert` takes `cert_private_key_idx`, which `SSL_CTX_use_certificate` sets).
    /// So the intermediates go in right after their own leaf, and each chain keeps its own.
    ///
    /// # Safety
    ///
    /// `ctx` must be an SSL_CTX that no SSL has been made from and no other thread can see.
    unsafe fn install(&self, ctx: &SslCtx) -> Result<()> {
        let (name, unusable) = (self.pair.cert(), self.pair.unusable());
        let leaf = ffi::x509_from_der(&self.certs[0])
            .with_context(|| format!("the first certificate in {name} does not parse"))?;
        // SAFETY: `ctx` is unshared, by the contract. Every pointer passed is valid for the
        // duration of its call, and AWS-LC takes its own reference to what it keeps.
        unsafe {
            ffi::check(
                sys::SSL_CTX_use_certificate(ctx.as_ptr(), leaf.as_ptr()),
                "SSL_CTX_use_certificate",
            )
            .context(unusable)?;
            for (index, der) in self.certs[1..].iter().enumerate() {
                let cert = ffi::x509_from_der(der).with_context(|| {
                    format!("certificate {} in {name} does not parse", index + 2)
                })?;
                // `add1` takes its own reference, so `cert` is freed on drop.
                ffi::check(
                    sys::SSL_CTX_add1_chain_cert(ctx.as_ptr(), cert.as_ptr()),
                    "SSL_CTX_add1_chain_cert",
                )?;
            }
            let key = ffi::private_key_from_der(&self.key).context(unusable)?;
            // A key whose slot holds a certificate is checked against the leaf set last, this one
            // (`ssl_set_pkey`), so it is refused unless it is this leaf's key: KEY_VALUES_MISMATCH
            // for a key of the leaf's type, KEY_TYPE_MISMATCH for another chain's key. A key whose
            // slot is empty goes there, and `SSL_CTX_check_private_key` below, which checks that
            // slot, refuses it (NO_CERTIFICATE_ASSIGNED).
            ffi::check(
                sys::SSL_CTX_use_PrivateKey(ctx.as_ptr(), key.as_ptr()),
                "SSL_CTX_use_PrivateKey",
            )
            .context(unusable)?;
            ffi::check(
                sys::SSL_CTX_check_private_key(ctx.as_ptr()),
                "SSL_CTX_check_private_key",
            )
            .context(unusable)
        }
    }
}

/// Everything [`ServerConfig`] is built from, already decoded.
pub(super) struct Builder {
    /// The classical chain, then the ML-DSA chain when one is configured.
    ///
    /// Our rule (D146): with both loaded, a client whose `signature_algorithms` holds an algorithm
    /// the classical key can sign with in TLS 1.3 receives the classical chain, the same bytes as
    /// with the ML-DSA chain unset. Only a client that offers ML-DSA and nothing the classical key
    /// signs receives the ML-DSA chain. The server sets no signing list, because libssl's default
    /// gives that order: `tls1_choose_signature_algorithm` walks `kSignSignatureAlgorithms`, which
    /// lists every algorithm a classical key can sign with in TLS 1.3 before `SSL_SIGN_MLDSA44`,
    /// and takes the first that a held key signs and the client offered. It then serves the chain
    /// of that key (`ssl_cert_private_keys_supports_signature_algorithm` switches the slot).
    pub(super) chains: Vec<Chain>,
    pub(super) alpn: Vec<Vec<u8>>,
    pub(super) names: Names,
    pub(super) ech: Option<Arc<EchKeySet>>,
    pub(super) refuse_unaccepted_ech: bool,
    pub(super) require_ech: bool,
    pub(super) keylog: Option<Arc<KeyLog>>,
}

impl Builder {
    /// A builder for `chains` and `ech` with everything else at its default: ALPN `h3`, no gate
    /// list, the second ECH line on whenever there is an ECH key, no `require_ech` and no keylog.
    pub(super) fn new(chains: Vec<Chain>, ech: Option<Arc<EchKeySet>>) -> Self {
        Self {
            chains,
            alpn: vec![b"h3".to_vec()],
            names: Names::new(&[]),
            refuse_unaccepted_ech: ech.is_some(),
            ech,
            require_ech: false,
            keylog: None,
        }
    }

    pub(super) fn build(self) -> Result<ServerConfig> {
        ensure!(!self.chains.is_empty(), "no certificate to present");
        for chain in &self.chains {
            let leaf = chain.certs.first().context("no certificate to present")?;
            // Before libssl reads it, because libssl reads leaves webpki does not.
            super::super::check_leaf(chain.pair, &CertificateDer::from(leaf.as_slice()))?;
        }
        let ctx = tls13_ctx()?;
        let data = Arc::new(CtxData {
            alpn: self.alpn,
            names: self.names,
            refuse_unaccepted_ech: self.refuse_unaccepted_ech,
            require_ech: self.require_ech,
        });

        // SAFETY (every call on `ctx` in this block): `ctx` is a valid SSL_CTX that no SSL has been
        // created from and no other thread can see, so configuring it cannot race. Every pointer
        // passed is valid for the duration of its call; AWS-LC copies what it keeps, except the
        // callback `arg`, whose lifetime the comment at its call gives.
        unsafe {
            // A server's TLS 1.3 ticket count, zero beside `tls13_ctx`'s `SSL_OP_NO_TICKET`.
            ffi::check(
                sys::SSL_CTX_set_num_tickets(ctx.as_ptr(), 0),
                "SSL_CTX_set_num_tickets",
            )?;
            // What `install` refuses is what the two files hold: a certificate libssl does not
            // parse, a key it does not take, a key that does not match its certificate. So its
            // errors are marked as such (`config::refused`).
            for chain in &self.chains {
                chain.install(&ctx).map_err(crate::config::refused)?;
            }

            // The address of the `CtxData` allocation. It stays valid for as long as any SSL made
            // from this context can call back: the `ServerConfig` returned below owns this `Arc`,
            // and every session holds an `Arc` of that `ServerConfig` and drops its SSL first.
            let arg = Arc::as_ptr(&data).cast_mut().cast::<c_void>();
            sys::SSL_CTX_set_alpn_select_cb(ctx.as_ptr(), Some(select_alpn), arg);
            sys::SSL_CTX_set_client_hello_cb(ctx.as_ptr(), Some(judge_client_hello), arg);
            if self.keylog.is_some() {
                sys::SSL_CTX_set_keylog_callback(ctx.as_ptr(), Some(on_keylog));
            }
        }

        if let Some(set) = &self.ech {
            let keys = set.ssl_keys()?;
            // SAFETY: `keys` holds the current key's ECHConfig marked as a retry config, and the
            // previous key's after it when there is one; SSL_CTX_set1_ech_keys takes its own
            // reference to it, and the context is still unshared.
            ffi::check(
                unsafe { sys::SSL_CTX_set1_ech_keys(ctx.as_ptr(), keys.as_ptr()) },
                "SSL_CTX_set1_ech_keys",
            )?;
        }

        Ok(ServerConfig {
            ctx,
            data,
            ech: self.ech,
            keylog: self.keylog,
        })
    }
}

/// ALPN: the first of the server's identifiers that the client offered.
///
/// A client that offers none of them, or no ALPN at all, is refused with `no_application_protocol`
/// by libssl: for QUIC, `ssl_negotiate_alpn` turns a missing extension and a "no match" answer here
/// into that alert. RFC 9001 §8.1: "When using ALPN, endpoints MUST immediately close a connection
/// (see Section 10.2 of [QUIC-TRANSPORT]) with a no_application_protocol TLS alert (QUIC error code
/// 0x0178; see Section 4.8) if an application protocol is not negotiated."
///
/// # Safety
///
/// Called by AWS-LC only, as registered with `SSL_CTX_set_alpn_select_cb`, with the `arg` given
/// there and the arguments `ssl.h` describes.
unsafe extern "C" fn select_alpn(
    ssl: *mut sys::SSL,
    out: *mut *const u8,
    out_len: *mut u8,
    input: *const u8,
    input_len: std::ffi::c_uint,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: AWS-LC passes the SSL being handshaken, which `guarded` requires, and what
    // `choose_alpn` requires.
    unsafe {
        guarded(
            ssl,
            Callback::SelectAlpn,
            sys::SSL_TLSEXT_ERR_ALERT_FATAL,
            || choose_alpn(out, out_len, input, input_len, arg),
        )
    }
}

/// The body of [`select_alpn`].
///
/// # Safety
///
/// As for [`select_alpn`]: `arg` the registered `CtxData`, `input` readable for `input_len` bytes,
/// and both out-pointers writable.
unsafe fn choose_alpn(
    out: *mut *const u8,
    out_len: *mut u8,
    input: *const u8,
    input_len: std::ffi::c_uint,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: `arg` is the `CtxData` registered with this callback, alive for as long as any SSL
    // from its context (see `Builder::build`).
    let Some(data) = (unsafe { arg.cast::<CtxData>().as_ref() }) else {
        return sys::SSL_TLSEXT_ERR_ALERT_FATAL;
    };
    let Ok(input_len) = usize::try_from(input_len) else {
        return sys::SSL_TLSEXT_ERR_ALERT_FATAL;
    };
    if out.is_null() || out_len.is_null() || (input_len > 0 && input.is_null()) {
        return sys::SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    let offered = if input_len == 0 {
        &[][..]
    } else {
        // SAFETY: `input` is non-null and AWS-LC passes the client's protocol list, `input_len`
        // bytes, valid for the call. libssl has already checked that it is a well-formed list
        // (`ssl_is_valid_alpn_list`); it is parsed again here with bounds checks anyway.
        unsafe { std::slice::from_raw_parts(input, input_len) }
    };
    for ours in &data.alpn {
        let mut list = hello::Reader::new(offered);
        while let Some(len) = list.u8() {
            let start = list.position();
            let Some(protocol) = list.take(usize::from(len)) else {
                return sys::SSL_TLSEXT_ERR_ALERT_FATAL;
            };
            if protocol == ours.as_slice() {
                // SAFETY: both out-pointers are valid for writes. The pointer written points into
                // AWS-LC's own buffer, at an offset inside it, which is what `ssl.h` requires of
                // `*out`.
                unsafe {
                    *out = input.add(start);
                    *out_len = len;
                }
                return sys::SSL_TLSEXT_ERR_OK;
            }
        }
    }
    sys::SSL_TLSEXT_ERR_ALERT_FATAL
}

/// The D106 second gate and the second ECH line, run after ECH has been decided.
///
/// The ECH line comes first. With an ECH key configured, a ClientHello that carried an ECH
/// extension libssl did not accept is refused, and under `require_ech` so is every ClientHello
/// libssl accepted no ECH on. For unmasked peers the socket gate drops both before libssl sees
/// them; for `Obfuscated`-admitted `bauta` peers whose first Initial bypassed `Gate::hold` (D165),
/// this callback is the primary check. Refusing here costs an alert rather than the ECHConfigList,
/// which libssl would otherwise send as `retry_configs` in EncryptedExtensions (RFC 9849 §7.1). The
/// callback runs before the server writes any handshake message, so a refusal here sends no
/// ServerHello and no EncryptedExtensions. `SSL_client_hello_get0_ext` reads the same ClientHello
/// `SSL_get_servername` reports (below), so with ECH accepted it finds the inner variant, which the
/// rule does not ask about.
///
/// `SSL_get_servername` reports the inner ClientHello's name when ECH was accepted and the outer
/// one otherwise (`ssl.h`, `SSL_CTX_set1_ech_keys`: "If ECH is negotiated, the reported
/// |SSL_CLIENT_HELLO| structure and |SSL_get_servername| function will transparently reflect the
/// inner ClientHello."), so that is the name judged. A refusal is the alert RFC 6066 §3 names:
/// "If the server understood the ClientHello extension but does not recognize the server name, the
/// server SHOULD take one of two actions: either abort the handshake by sending a fatal-level
/// unrecognized_name(112) alert or continue the handshake."
///
/// # Safety
///
/// Called by AWS-LC only, as registered with `SSL_CTX_set_client_hello_cb`, with the `arg` given
/// there, the SSL being handshaken and a writable alert.
unsafe extern "C" fn judge_client_hello(
    ssl: *mut sys::SSL,
    alert: *mut c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: AWS-LC passes the SSL being handshaken, a writable alert and the registered `arg`,
    // which is what `guarded` and `judge` require.
    unsafe {
        guarded(
            ssl,
            Callback::JudgeClientHello,
            sys::SSL_CLIENT_HELLO_ERROR,
            || judge(ssl, alert, arg),
        )
    }
}

/// The body of [`judge_client_hello`].
///
/// # Safety
///
/// As for [`judge_client_hello`].
unsafe fn judge(ssl: *mut sys::SSL, alert: *mut c_int, arg: *mut c_void) -> c_int {
    if alert.is_null() {
        return sys::SSL_CLIENT_HELLO_ERROR;
    }
    // SAFETY: `arg` is the registered `CtxData`, alive as in `select_alpn`.
    let Some(data) = (unsafe { arg.cast::<CtxData>().as_ref() }) else {
        return sys::SSL_CLIENT_HELLO_ERROR;
    };
    // SAFETY: `ssl` is the SSL being handshaken; both getters only read it, and nothing mutates
    // `ssl` while `name` is borrowed.
    let (name, ech_accepted) =
        unsafe { (server_dns_name_str(ssl), sys::SSL_ech_accepted(ssl) == 1) };
    // SAFETY: as above. `SSL_client_hello_get0_ext` only looks the extension up in the ClientHello
    // libssl holds for this handshake, and with null out-pointers it writes nothing.
    let ech_offered = unsafe {
        sys::SSL_client_hello_get0_ext(
            ssl,
            std::ffi::c_uint::from(hello::EXT_ECH),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) == 1
    };
    if !ech_accepted && (data.require_ech || (data.refuse_unaccepted_ech && ech_offered)) {
        debug!(
            ech_offered,
            require_ech = data.require_ech,
            "TLS: refused a ClientHello whose ECH was not accepted"
        );
        // SAFETY: `alert` was checked non-null above and AWS-LC passes a writable alert slot.
        unsafe { *alert = ALERT_HANDSHAKE_FAILURE };
        return sys::SSL_CLIENT_HELLO_ERROR;
    }
    let admitted = data.names.is_empty() || name.is_some_and(|n| data.names.accepts(n));
    debug!(
        name = %crate::logfmt::or_dash(name),
        ech_accepted,
        admitted,
        "TLS: the second SNI gate judged the ClientHello"
    );
    if admitted {
        sys::SSL_CLIENT_HELLO_SUCCESS
    } else {
        // SAFETY: `alert` was checked non-null above and AWS-LC passes a writable alert slot.
        unsafe { *alert = ALERT_UNRECOGNIZED_NAME };
        sys::SSL_CLIENT_HELLO_ERROR
    }
}

/// Borrows the client's requested SNI directly from `ssl` without heap allocation, validated by
/// [`crate::names::host_name`] and stripped of any single trailing root dot.
///
/// # Safety
///
/// `ssl` must be a valid SSL, and nothing may mutate `ssl`'s servername buffer while the returned
/// `&str` is live.
unsafe fn server_dns_name_str<'a>(ssl: *const sys::SSL) -> Option<&'a str> {
    // SAFETY: per the contract. AWS-LC returns null or a NUL-terminated string owned by the SSL.
    let name = unsafe { sys::SSL_get_servername(ssl, sys::TLSEXT_NAMETYPE_host_name) };
    if name.is_null() {
        return None;
    }
    // SAFETY: `name` is non-null and NUL-terminated for the borrow's lifetime.
    let raw = unsafe { CStr::from_ptr(name) }.to_str().ok()?;
    crate::names::host_name(raw)?;
    Some(crate::names::root_relative(raw))
}

/// The server name the client asked for, if it is a DNS name.
///
/// `SSL_get_servername` returns the `host_name` bytes as the client sent them, checked only for
/// length and for a zero byte (`extract_sni`). Only a DNS name is handed on, judged by the
/// rustls-pki-types parser: the name is written into the `connection established` line with
/// `Display` (`logfmt::or_dash`), so a name carrying a newline or a terminal escape must never
/// reach it.
///
/// # Safety
///
/// `ssl` must be a valid SSL.
pub(super) unsafe fn server_name(ssl: *const sys::SSL) -> Option<String> {
    // SAFETY: per the contract; the returned string is owned before anything else touches `ssl`.
    unsafe { server_dns_name_str(ssl) }.map(str::to_owned)
}

/// `raw` if it is a DNS name by the rustls-pki-types `DnsName` rule (`names::host_name`).
pub(super) fn dns_name(raw: &str) -> Option<String> {
    crate::names::host_name(raw).map(|name| name.as_ref().to_owned())
}

/// The file `[log] keylog` writes to, opened once per configuration build.
///
/// `SSLKEYLOGFILE` is read when the configuration is built, the file is opened for appending and
/// created if missing, and an unset variable or a file that cannot be opened makes keylog a no-op
/// rather than a startup failure. The no-op is reported at debug. A file created here is readable
/// by its owner only, because it holds every traffic secret; an existing file keeps its mode.
pub(super) struct KeyLog(Mutex<File>);

impl KeyLog {
    fn from_env() -> Option<Arc<Self>> {
        use std::os::unix::fs::OpenOptionsExt as _;

        let path = std::env::var_os("SSLKEYLOGFILE")?;
        match std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => Some(Arc::new(Self(Mutex::new(file)))),
            Err(error) => {
                debug!(
                    path = ?path,
                    error = %error,
                    "TLS: SSLKEYLOGFILE cannot be opened, so no TLS secrets are written"
                );
                None
            }
        }
    }

    /// A keylog that writes to `file`, which the tests open themselves.
    #[cfg(test)]
    pub(super) fn to_file(file: File) -> Arc<Self> {
        Arc::new(Self(Mutex::new(file)))
    }

    /// Appends `line` and a newline, as one write under the lock, which is the synchronisation
    /// `ssl.h` asks of the callback.
    pub(super) fn write(&self, line: &[u8]) {
        let mut record = Zeroizing::new(Vec::with_capacity(line.len() + 1));
        record.extend_from_slice(line);
        record.push(b'\n');
        let mut file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // A failed write loses one debugging line; the handshake goes on.
        let _ = file.write_all(&record);
    }
}

impl crypto::ServerConfig for ServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        let version = Version::from_wire(version).ok_or(UnsupportedVersion)?;
        Ok(keys::initial_keys(version, dst_cid, Side::Server))
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        // quinn never asks for a version `initial_keys` refused, since it seals a Retry only for a
        // connection whose Initial it could decrypt.
        let version = Version::from_wire(version).unwrap_or(Version::V1);
        keys::retry_tag(version, orig_dst_cid, &[packet])
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let version = Version::from_wire(version).unwrap_or(Version::V1);
        let mut encoded = Vec::with_capacity(128);
        params.write(&mut encoded);
        match Session::new(self, version, &encoded) {
            Ok(session) => Box::new(session),
            // The trait has no error path. A session that failed to start fails its first
            // `read_handshake` with the reason instead.
            Err(error) => Box::new(FailedSession {
                version,
                reason: format!("{error:#}"),
            }),
        }
    }
}
