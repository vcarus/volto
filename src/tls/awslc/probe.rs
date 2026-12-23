//! A handshake driven by hand, on a server or on a client, for the `tls` and `tls_client` fuzz
//! targets, the tests and the benchmark.

use std::sync::Arc;

use anyhow::Result;

use super::client::{ClientConfig, ClientSettings, sni};
use super::keys::Version;
use super::server::{Builder, Chain, ServerConfig};
use super::session::{OuterCapture, Session};
use super::{EchKey, EchKeySet};
use crate::hello;
use crate::names::Names;
use crate::quicapi::crypto;
use crate::tls::Pair;

/// The ceiling on what one probed handshake may hold in this provider's own buffers: the outer
/// ClientHello copy, bounded by libssl's Initial flight limit `hello::MAX_INITIAL_FLIGHT`, plus the
/// handshake bytes libssl queued and quinn has not taken, which are the server's own flight (a
/// certificate chain and a few small messages). A client keeps no ClientHello copy, so what it holds
/// is its own flight, which is smaller.
pub const PROBE_HELD_LIMIT: usize = hello::MAX_INITIAL_FLIGHT + 64 * 1024;

/// A server configuration for [`ProbeSession`]: the certificate and key as DER, the ML-DSA
/// certificate and key beside them if given (D146), ALPN `h3`, no gate list, and the ECH key if
/// given, as the only key of its set. Everything else is what `server_config` builds.
pub fn probe_server_config(
    cert: &[u8],
    key: &[u8],
    ml_dsa: Option<(&[u8], &[u8])>,
    ech: Option<&Arc<EchKey>>,
) -> Result<Arc<ServerConfig>> {
    let ech = ech.map(|key| Arc::new(EchKeySet::new(key.clone())));
    probe_server_config_gated(cert, key, ml_dsa, &[], ech.as_ref(), false)
}

/// A server configuration for [`ProbeSession`] with explicit gate settings (`expected_sni`,
/// `ech`, and `require_ech`) so fuzz targets and tests can reach `judge_client_hello` directly.
pub fn probe_server_config_gated(
    cert: &[u8],
    key: &[u8],
    ml_dsa: Option<(&[u8], &[u8])>,
    expected_sni: &[String],
    ech: Option<&Arc<EchKeySet>>,
    require_ech: bool,
) -> Result<Arc<ServerConfig>> {
    let chains = std::iter::once(Chain::from_der(Pair::Classical, &[cert], key))
        .chain(ml_dsa.map(|(cert, key)| Chain::from_der(Pair::MlDsa, &[cert], key)))
        .collect();
    let mut builder = Builder::new(chains, ech.cloned());
    builder.names = Names::new(expected_sni);
    builder.require_ech = require_ech;
    builder.build().map(Arc::new)
}

/// A client configuration for [`ProbeSession::client_with_config`], built once and reused across
/// probed client handshakes.
pub fn probe_client_config(settings: ClientSettings) -> Result<Arc<ClientConfig>> {
    ClientConfig::new(settings)
}

/// One handshake driven by hand rather than by quinn, on a server or on a client.
///
/// This is how the fuzz targets reach the provider: it reads CRYPTO bytes at the level whose keys
/// quinn would hold, and writes the way quinn's `Connection::write_crypto` does, so the session
/// moves through its levels as it would on a real connection. The bytes are handshake messages,
/// with no packet protection around them. It exists for the fuzz workspace and the tests; neither
/// the server nor `bauta` uses it.
pub struct ProbeSession(pub(super) Session);

impl ProbeSession {
    /// A fresh server session on `config`, for QUIC version 1, with `transport_parameters` as the
    /// server's own encoded parameters. The debug line's work is done whatever the subscriber
    /// enables, so that the fuzz target, which installs no subscriber, reaches the outer
    /// ClientHello copy.
    pub fn new(config: Arc<ServerConfig>, transport_parameters: &[u8]) -> Result<Self> {
        let mut session = Session::new(config, Version::V1, transport_parameters)?;
        session.outer = OuterCapture::Collecting(Vec::new());
        Ok(Self(session))
    }

    /// A fresh client session on `settings`, configured as [`client_config`](super::client_config)
    /// configures `bauta`'s, for QUIC version 1, that sends `server_name` as SNI and
    /// `transport_parameters` as its own encoded parameters. Its ClientHello waits for the first
    /// [`write`](Self::write).
    pub fn client(
        settings: ClientSettings,
        server_name: &str,
        transport_parameters: &[u8],
    ) -> Result<Self> {
        let config = ClientConfig::new(settings)?;
        Self::client_with_config(config, server_name, transport_parameters)
    }

    /// A fresh client session reusing a prebuilt `config` from [`probe_client_config`].
    pub fn client_with_config(
        config: Arc<ClientConfig>,
        server_name: &str,
        transport_parameters: &[u8],
    ) -> Result<Self> {
        let name = sni(server_name)?;
        let session = Session::client(config, Version::V1, name.as_deref(), transport_parameters)?;
        Ok(Self(session))
    }

    /// Hands `bytes` to the session at its current level, as quinn hands the bytes of one CRYPTO
    /// frame. `false` when the session refused them, which ends a real connection.
    pub fn read(&mut self, bytes: &[u8]) -> bool {
        crypto::Session::read_handshake(&mut self.0, bytes).is_ok()
    }

    /// Takes everything the session has to send, as quinn does after every read: one
    /// `(level, bytes)` entry per level that had bytes, where the level is 0 for Initial, 2 for
    /// Handshake and 3 for 1-RTT.
    pub fn write(&mut self) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        loop {
            let level = self.level();
            let mut buf = Vec::new();
            let keys = crypto::Session::write_handshake(&mut self.0, &mut buf);
            let empty = buf.is_empty();
            if !empty {
                out.push((level, buf));
            }
            if keys.is_none() && empty {
                return out;
            }
        }
    }

    /// The level the session reads at: 0 Initial, 2 Handshake, 3 1-RTT.
    pub fn level(&self) -> u8 {
        u8::try_from(self.0.level.index()).expect("a level index is at most 3")
    }

    /// Whether the handshake is still running.
    pub fn is_handshaking(&self) -> bool {
        self.0.handshaking
    }

    /// Whether libssl accepted ECH on this session, which it decides when it reads a ClientHello.
    /// For the tests of the `tls` fuzz target's ECH modes: a fixture whose ECH no longer opens
    /// would leave them fuzzing the outer ClientHello alone, and this is what tells.
    pub fn ech_accepted(&self) -> bool {
        self.0.ech_accepted()
    }

    /// Whether a callback panicked on this session (`boundary`).
    pub fn panicked(&self) -> bool {
        self.0.panicked()
    }

    /// The peer's QUIC transport parameters re-encoded, or `None` if not yet received or invalid.
    pub fn transport_parameters(&self) -> Option<Vec<u8>> {
        let params = crypto::Session::transport_parameters(&self.0).ok()??;
        let mut out = Vec::new();
        params.write(&mut out);
        Some(out)
    }

    /// The bytes this provider holds for the session in its own buffers: the outer ClientHello copy
    /// and the queued handshake bytes. At most [`PROBE_HELD_LIMIT`] if buffering is bounded.
    pub fn held_bytes(&self) -> usize {
        let queued: usize = self.0.lock().out.iter().map(Vec::len).sum();
        self.0.outer.held_bytes() + queued
    }
}
