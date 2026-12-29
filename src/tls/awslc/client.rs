//! The client side of the provider (D139): quinn-proto's `crypto::ClientConfig` on libssl, running
//! the same [`Session`] as the server, as a client.
//!
//! The server's certificate is checked by its SHA-256 fingerprint and by nothing else
//! ([`check_pin`]). The client's context starts as the server's does ([`super::tls13_ctx`]): TLS
//! 1.3 only, the post-quantum groups and no others (D137), no session tickets, no session cache and
//! no early data. With an ECHConfigList it offers ECH and fails every handshake on which the server
//! did not accept it. Without one it sends no ECH extension, not even a GREASE one.
//!
//! With an ML-DSA pin the client lengthens its ClientHello with a reserved transport parameter, so
//! that the server may send its ML-DSA chain without waiting a round trip
//! ([`ml_dsa_first_datagrams`]). With the classical pin the transport parameters are quinn's, as
//! written.

#[cfg(test)]
mod tests;

use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::digest;
use aws_lc_sys as sys;
use bytes::BufMut;
use bytes::buf::UninitSlice;
use tracing::warn;

use super::boundary::{Callback, PANIC_REASON, guarded};
use super::ffi::{self, SslCtx};
use super::keys::Version;
use super::ml_dsa::MlDsaAlgorithm;
use super::{Level, Origin, Session, Shared, lock, shared, start, tls13_ctx};
use crate::hello;
use crate::quicapi::crypto::{self, TransportParameters};
use crate::quicapi::{self, ConnectError};

/// The alert a certificate that is not the pinned one is refused with. RFC 8446 §6.2:
/// "bad_certificate: A certificate was corrupt, contained signatures that did not verify correctly,
/// etc."
const ALERT_BAD_CERTIFICATE: u8 = 42;
const _: () = assert!(sys::SSL_AD_BAD_CERTIFICATE == 42);

/// The length of a SHA-256 fingerprint.
const FINGERPRINT_LEN: usize = 32;

/// The signature algorithms a client with [`Pin::MlDsa`] offers when no single parameter set is
/// chosen, strongest first: ML-DSA-87, ML-DSA-65 and ML-DSA-44 (`SSL_SIGN_MLDSA*`).
const ML_DSA: [u16; 3] = [
    MlDsaAlgorithm::MlDsa87.ssl_sign_id(),
    MlDsaAlgorithm::MlDsa65.ssl_sign_id(),
    MlDsaAlgorithm::MlDsa44.ssl_sign_id(),
];

/// The size of a datagram that carries an Initial packet of an unmasked client.
const INITIAL_DATAGRAM: usize = 1200;

/// Maximum CRYPTO payload bytes that fit inside a masked Initial datagram of at most
/// `MAX_RANDOMIZED_INITIAL_MTU` (1360) bytes after the QUIC Initial header, 16-byte first DCID,
/// 8-byte SCID, packet number, CRYPTO frame header, and 16-byte AEAD tag (at least 55 bytes).
const MAX_RANDOMIZED_INITIAL_CRYPTO: usize = 1305;

/// Extra random padding spread on a masked ML-DSA ClientHello, so the final Initial datagram's
/// wire length varies across handshakes.
const ML_DSA_RANDOM_PADDING_MAX: usize = 180;

/// Extra random padding spread on a masked classical ClientHello (whose post-quantum key share
/// already spans 2 Initial datagrams), so the second Initial datagram varies in wire length.
const CLASSICAL_RANDOM_PADDING_MAX: usize = 480;

/// The fewest Initial datagrams a client with [`Pin::MlDsa`] sends its ClientHello in for
/// `algorithm`.
///
/// Before a server has validated the client's address it sends at most three times the bytes it
/// has received (RFC 9000 §8.1). quinn-proto counts every datagram routed to the connection,
/// padding included, and starts a datagram while what it has sent is below that limit
/// (`PathData::anti_amplification_blocked`). A client pads each datagram that carries an Initial
/// packet to 1200 bytes (RFC 9000 §14.1), and `bauta`'s datagrams start at that size, so each one
/// adds 3600 bytes to the server's budget. What the budget does not cover waits for the client's
/// first Handshake packet, one round trip later.
///
/// The rule: enough datagrams for the whole first flight of a server whose ML-DSA chain is one
/// self-signed leaf for any valid DNS name up to 64 characters (`MAX_COMMON_NAME`). With no
/// algorithm set, or with ML-DSA-87, that flight is a ServerHello of 1178 bytes with its
/// X25519MLKEM768 share, then EncryptedExtensions, a Certificate with a leaf of about 7.4 kB, a
/// CertificateVerify with a signature of 4627 bytes, and Finished: 13.3 kB of TLS, which reach the
/// client as 14166 bytes of datagrams (`it_client_tls`), 12 datagrams. Four client datagrams allow
/// 14400 bytes, so that leaf may grow by about 230 bytes before the flight needs a thirteenth
/// datagram. For ML-DSA-65 the flight is 10739 bytes for `localhost`, which leaves only 61 bytes
/// under 10800 and can cross 10800 with a 64-character DNS name, so ML-DSA-65 also uses four
/// client datagrams (4 + 9 = 13 datagrams). For ML-DSA-44 the flight is 8227 bytes for `localhost`
/// and stays below 8350 bytes even with a 64-character DNS name, so three client datagrams (10800
/// bytes of budget) leave over 2400 bytes of margin and cut the handshake from 16 datagrams to 10
/// (3 + 7). A chain with an intermediate does not fit, nor does a leaf with many more names. The
/// handshake then completes one round trip later, as it does without this.
///
/// The cost: a ClientHello with a post-quantum key share takes two datagrams, and this takes three
/// or four, so one or two more datagrams of 1200 bytes leave at the start of every new connection,
/// and the server sends its flight only once all of them have arrived. A lost one costs a probe
/// timeout, as a lost datagram of the first two does. A client that returns from the same address
/// with a token from the server's NEW_TOKEN frames is validated at once and gains nothing from
/// them. The TLS layer does not see the token, so it pads every ClientHello.
const fn ml_dsa_first_datagrams(algorithm: Option<MlDsaAlgorithm>) -> usize {
    match algorithm {
        Some(MlDsaAlgorithm::MlDsa44) => 3,
        None | Some(MlDsaAlgorithm::MlDsa65 | MlDsaAlgorithm::MlDsa87) => 4,
    }
}

/// The shortest ClientHello a client with [`Pin::MlDsa`] sends for `algorithm`: one byte more than
/// `ml_dsa_first_datagrams(algorithm) - 1` datagrams can carry, since a datagram of
/// [`INITIAL_DATAGRAM`] bytes holds fewer CRYPTO bytes than that after its packet header, its AEAD
/// tag and the frame header.
///
/// The upper side has room. With quinn's 20-byte first Destination Connection ID, its 8-byte Source
/// Connection ID and a validation token, a 1200-byte Initial datagram still carries over 1070
/// CRYPTO bytes, so three hold over 3210 and four hold over 4280. That covers the server name's
/// extension, at most 262 bytes, which [`pad_parameters`] does not count.
const fn ml_dsa_hello_len(algorithm: Option<MlDsaAlgorithm>) -> usize {
    (ml_dsa_first_datagrams(algorithm) - 1) * INITIAL_DATAGRAM + 1
}

/// The shortest ClientHello a masked client with [`Pin::MlDsa`] sends for `algorithm`: one byte
/// more than `ml_dsa_first_datagrams(algorithm) - 1` datagrams at `MAX_RANDOMIZED_INITIAL_MTU` can
/// carry, guaranteeing at least `k` Initial datagrams for every `initial_mtu` in `1200..=1360` and
/// preserving the 3x anti-amplification budget for 1-RTT ML-DSA handshakes.
const fn randomized_ml_dsa_hello_len(algorithm: Option<MlDsaAlgorithm>) -> usize {
    (ml_dsa_first_datagrams(algorithm) - 1) * MAX_RANDOMIZED_INITIAL_CRYPTO + 1
}

/// The identifier of the transport parameter that lengthens the ClientHello, in its two-byte
/// variable-length encoding: 3127, which is 31 * 100 + 27. RFC 9000 §18.1 reserves identifiers of
/// the form 31 * N + 27 to exercise the rule that a receiver ignores a transport parameter it does
/// not know; such a parameter has no meaning and may carry any value. quinn-proto also writes one
/// reserved parameter, under a random identifier, which is this one about once in 2^57 connections.
const PADDING_PARAMETER: [u8; 2] = (0x4000 | (31 * 100 + 27_u16)).to_be_bytes();

/// The bytes of [`PADDING_PARAMETER`] before its value: the identifier and a two-byte length.
const PADDING_HEADER_LEN: usize = 4;

/// Maximum value length representable in a two-byte QUIC variable-length integer (RFC 9000 §16).
const MAX_TWO_BYTE_VARINT: usize = (1 << 14) - 1;

// The padding parameter's length fits the two-byte variable-length encoding it is written in.
const _: () = assert!(ml_dsa_hello_len(None) < 1 << 14);
const _: () = assert!(ml_dsa_hello_len(Some(MlDsaAlgorithm::MlDsa44)) < 1 << 14);
const _: () = assert!(ml_dsa_hello_len(Some(MlDsaAlgorithm::MlDsa65)) < 1 << 14);
const _: () = assert!(ml_dsa_hello_len(Some(MlDsaAlgorithm::MlDsa87)) < 1 << 14);
const _: () = assert!(randomized_ml_dsa_hello_len(None) + ML_DSA_RANDOM_PADDING_MAX < 1 << 14);
const _: () = assert!(
    randomized_ml_dsa_hello_len(Some(MlDsaAlgorithm::MlDsa44)) + ML_DSA_RANDOM_PADDING_MAX
        < 1 << 14
);
const _: () = assert!(CLASSICAL_RANDOM_PADDING_MAX < 1 << 14);

/// Returns the zero-byte value length for [`PADDING_PARAMETER`] so that a ClientHello of
/// `hello_base + encoded_len` bytes reaches at least `min_hello_len` wire bytes, or `None` when no
/// padding is needed. Clamped to [`MAX_TWO_BYTE_VARINT`] so the two-byte varint length field can
/// never overflow into its `0x40` prefix bits.
const fn padding_value_len(
    encoded_len: usize,
    hello_base: usize,
    min_hello_len: usize,
) -> Option<usize> {
    let short = min_hello_len.saturating_sub(hello_base.saturating_add(encoded_len));
    if short == 0 {
        return None;
    }
    let value_len = short.saturating_sub(PADDING_HEADER_LEN);
    Some(if value_len > MAX_TWO_BYTE_VARINT {
        MAX_TWO_BYTE_VARINT
    } else {
        value_len
    })
}

/// Appends [`PADDING_PARAMETER`] carrying `value_len` zero bytes to `encoded`. `value_len` is
/// clamped to [`MAX_TWO_BYTE_VARINT`] so the two-byte QUIC varint length prefix (`0x40`) is never
/// corrupted.
fn append_padding(encoded: &[u8], value_len: usize) -> Vec<u8> {
    let value_len = value_len.min(MAX_TWO_BYTE_VARINT);
    let mut padded = Vec::with_capacity(encoded.len() + PADDING_HEADER_LEN + value_len);
    padded.extend_from_slice(encoded);
    let [high, low] = u16::try_from(value_len).unwrap_or_default().to_be_bytes();
    padded.extend_from_slice(&PADDING_PARAMETER);
    padded.extend_from_slice(&[0x40 | high, low]);
    padded.resize(padded.len() + value_len, 0);
    padded
}

/// `encoded` with [`PADDING_PARAMETER`] after it, long enough that a ClientHello of `hello_base`
/// bytes plus the parameters is at least `min_hello_len` bytes long, or `None` when `encoded`
/// already reaches `min_hello_len` so the caller can borrow `encoded` without allocating.
///
/// `hello_base` is the length of the ClientHello the configuration check wrote, less its
/// transport parameters ([`ClientConfig::new`]). libssl writes the parameters as one extension
/// whose length grows byte for byte with theirs. Under ECH they are in the outer ClientHello, in
/// clear, and the encrypted inner ClientHello does not grow, because libssl writes the inner one's
/// copy as a reference to the outer extension. The server name is not counted, so the ClientHello
/// is longer than the minimum by the name's extension when it has one.
fn pad_parameters(encoded: &[u8], hello_base: usize, min_hello_len: usize) -> Option<Vec<u8>> {
    padding_value_len(encoded.len(), hello_base, min_hello_len)
        .map(|value_len| append_padding(encoded, value_len))
}

/// The server certificate a client accepts: the SHA-256 fingerprint of its leaf, taken over the
/// leaf's DER encoding, and the signature algorithms the client offers to get that certificate.
/// The fingerprint is the only thing the client checks about the certificate.
///
/// One value holds both, so the algorithms asked for and the certificate pinned cannot disagree.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Pin {
    /// A leaf of any key type, asked for with libssl's default signature algorithms.
    Any([u8; FINGERPRINT_LEN]),
    /// A leaf with an ML-DSA key, asked for by offering [`ML_DSA`] when `algorithm` is `None`, or
    /// that single ML-DSA algorithm when set, and nothing else (D146). A server with no matching
    /// ML-DSA chain fails the handshake; the client does not try again without it.
    MlDsa {
        fingerprint: [u8; FINGERPRINT_LEN],
        algorithm: Option<MlDsaAlgorithm>,
    },
}

/// Everything a client configuration is built from, already decoded.
#[derive(Debug, Clone)]
pub struct ClientSettings {
    /// The server certificate the client accepts.
    pub(crate) pin: Pin,
    /// An ECHConfigList: what `volto ech-config` prints, base64-decoded. With one, the client
    /// offers ECH and fails every handshake on which the server did not accept it.
    pub(crate) ech_config_list: Option<Vec<u8>>,
    /// Randomizes ClientHello transport-parameter padding per handshake so masked first flights do
    /// not emit a fixed wire-length pattern.
    pub(crate) randomized_hello_padding: bool,
}

impl ClientSettings {
    /// Settings for a server whose leaf certificate has `fingerprint`, with no ECH.
    pub fn new(fingerprint: [u8; FINGERPRINT_LEN]) -> Self {
        Self {
            pin: Pin::Any(fingerprint),
            ech_config_list: None,
            randomized_hello_padding: false,
        }
    }

    /// Settings for a server whose ML-DSA leaf certificate has `fingerprint`, with no ECH. The
    /// client offers all three ML-DSA algorithms and nothing else, which is what makes the server
    /// send that chain (D146).
    pub fn ml_dsa(fingerprint: [u8; FINGERPRINT_LEN]) -> Self {
        Self {
            pin: Pin::MlDsa {
                fingerprint,
                algorithm: None,
            },
            ech_config_list: None,
            randomized_hello_padding: false,
        }
    }

    /// Settings for a server whose ML-DSA leaf certificate has `fingerprint` and uses `algorithm`,
    /// with no ECH. The client offers only `algorithm`, and sizes its ClientHello padding for that
    /// parameter set.
    pub fn ml_dsa_with(algorithm: MlDsaAlgorithm, fingerprint: [u8; FINGERPRINT_LEN]) -> Self {
        Self {
            pin: Pin::MlDsa {
                fingerprint,
                algorithm: Some(algorithm),
            },
            ech_config_list: None,
            randomized_hello_padding: false,
        }
    }

    /// These settings with `ech_config_list`, so the client offers ECH and fails every handshake on
    /// which the server did not accept it. For the fuzz workspace and the tests: `bauta` sets the
    /// list from its configuration.
    pub fn with_ech(mut self, ech_config_list: Vec<u8>) -> Self {
        self.ech_config_list = Some(ech_config_list);
        self
    }

    /// Enables per-handshake randomized ClientHello padding via a reserved QUIC transport
    /// parameter, used on masked connections (`server.obfuscation_key` set) so the final Initial
    /// datagram varies in wire length.
    pub fn with_randomized_hello_padding(mut self) -> Self {
        self.randomized_hello_padding = true;
        self
    }

    /// Sets `randomized_hello_padding` explicitly so a `SIGHUP` reload matches the running
    /// endpoint's startup masking mode even if `server.obfuscation_key` was edited in the file.
    pub(crate) fn with_randomized_padding_set(mut self, enabled: bool) -> Self {
        self.randomized_hello_padding = enabled;
        self
    }
}

/// Builds a client configuration from `settings`, ready for `Endpoint::set_default_client_config`.
///
/// A configuration that cannot work fails here rather than on every connection: an ECHConfigList
/// that libssl does not read, or that holds no ECHConfig it can use. libssl would skip ECH for the
/// second without a word, which would break the rule that a client given ECH never runs without it.
pub fn client_config(settings: ClientSettings) -> Result<quicapi::ClientConfig> {
    Ok(quicapi::ClientConfig::new(ClientConfig::new(settings)?))
}

/// How [`Session::client`] pads transport parameters to shape the ClientHello length.
#[derive(Debug, Clone, Copy)]
enum HelloPadding {
    /// Unmasked [`Pin::MlDsa`]: fixed minimum ClientHello length.
    Fixed { base: usize, min_len: usize },
    /// Masked [`Pin::MlDsa`]: minimum ClientHello length sized for `MAX_RANDOMIZED_INITIAL_MTU`
    /// plus a uniform random spread in `0..=spread`.
    RandomizedMin {
        base: usize,
        min_len: usize,
        spread: usize,
    },
    /// Masked [`Pin::Any`]: appends `0..=max_extra` zero bytes of [`PADDING_PARAMETER`].
    RandomizedExtra { max_extra: usize },
}

/// The client side of the provider: one `SSL_CTX`, shared by every session.
pub struct ClientConfig {
    pub(super) ctx: SslCtx,
    fingerprint: [u8; FINGERPRINT_LEN],
    ech_config_list: Option<Vec<u8>>,
    /// ClientHello padding policy applied in [`Session::client`]. `None` for unmasked classical
    /// handshakes, where transport parameters go out as quinn wrote them.
    hello_padding: Option<HelloPadding>,
}

/// The ALPN list the client offers, in its wire form: `h3` after its length byte. The client speaks
/// HTTP/3 and nothing else.
const ALPN: &[u8] = b"\x02h3";

/// Placeholder transport parameters for the session [`ClientConfig::new`] starts to check the
/// configuration: max_idle_timeout = 0. libssl refuses to write a QUIC ClientHello without
/// transport parameters.
const CHECK_PARAMS: [u8; 3] = [0x01, 0x01, 0x00];

impl ClientConfig {
    pub(super) fn new(settings: ClientSettings) -> Result<Arc<Self>> {
        let ctx = tls13_ctx()?;
        // SAFETY (every call on `ctx` in this block): `ctx` is a valid SSL_CTX that no SSL has been
        // made from and no other thread can see, so configuring it cannot race. Every pointer
        // passed is valid for the duration of its call, and AWS-LC copies what it keeps. The
        // callback is an `extern "C"` function that lives for the whole program.
        unsafe {
            // The certificate check replaces libssl's chain building and name check.
            // `SSL_VERIFY_PEER` makes a refusal end the handshake.
            sys::SSL_CTX_set_custom_verify(ctx.as_ptr(), sys::SSL_VERIFY_PEER, Some(check_pin));
            // `ssl.h`: this "configures |ctx| to use |prefs| as the preference list when verifying
            // signatures from the peer's long-term key". A client sends the same list as its
            // signature_algorithms (`ext_sigalgs_add_clienthello`), and libssl refuses a
            // CertificateVerify signed with any other algorithm.
            if let Pin::MlDsa { algorithm, .. } = settings.pin {
                let single = algorithm.map(|alg| [alg.ssl_sign_id()]);
                let prefs = single.as_ref().map_or(&ML_DSA[..], |pair| &pair[..]);
                ffi::check(
                    sys::SSL_CTX_set_verify_algorithm_prefs(
                        ctx.as_ptr(),
                        prefs.as_ptr(),
                        prefs.len(),
                    ),
                    "SSL_CTX_set_verify_algorithm_prefs",
                )?;
            }
        }

        let (Pin::Any(fingerprint) | Pin::MlDsa { fingerprint, .. }) = settings.pin;
        let mut config = Arc::new(Self {
            ctx,
            fingerprint,
            ech_config_list: settings.ech_config_list,
            hello_padding: None,
        });
        // One session, started and dropped, runs every per-session call on this configuration, so a
        // list libssl refuses fails here.
        let session = Session::client(config.clone(), Version::V1, None, &CHECK_PARAMS)
            .context("the client configuration cannot start a session")?;
        let first = lock(&session.shared).out[Level::Initial.index()].clone();
        drop(session);
        if config.offers_ech() {
            let offered = hello::client_hello_body(&first)
                .and_then(hello::ech_outer)
                .is_some();
            ensure!(
                offered,
                "the ECHConfigList holds no ECHConfig this client can use, so it would not offer \
                 ECH"
            );
        }
        let hello_padding = match (settings.pin, settings.randomized_hello_padding) {
            (Pin::MlDsa { algorithm, .. }, false) => Some(HelloPadding::Fixed {
                base: first.len().saturating_sub(CHECK_PARAMS.len()),
                min_len: ml_dsa_hello_len(algorithm),
            }),
            (Pin::MlDsa { algorithm, .. }, true) => Some(HelloPadding::RandomizedMin {
                base: first.len().saturating_sub(CHECK_PARAMS.len()),
                min_len: randomized_ml_dsa_hello_len(algorithm),
                spread: ML_DSA_RANDOM_PADDING_MAX,
            }),
            (Pin::Any(_), true) => Some(HelloPadding::RandomizedExtra {
                max_extra: CLASSICAL_RANDOM_PADDING_MAX,
            }),
            (Pin::Any(_), false) => None,
        };
        if let Some(padding) = hello_padding {
            // The session is dropped, and nothing else holds the configuration yet.
            let Some(unique) = Arc::get_mut(&mut config) else {
                bail!("the client configuration is shared before it is built");
            };
            unique.hello_padding = Some(padding);
        }
        Ok(config)
    }

    /// Whether this configuration offers ECH.
    pub(super) fn offers_ech(&self) -> bool {
        self.ech_config_list.is_some()
    }
}

/// What a client sends as SNI for `server_name`, or the error quinn reports.
///
/// An IP address is sent as no SNI. RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted
/// in "HostName"." Anything else must be a DNS name by the rule the server judges names with
/// (`names::host_name`).
pub(super) fn sni(server_name: &str) -> Result<Option<CString>, ConnectError> {
    if server_name.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    let invalid = || ConnectError::InvalidServerName(server_name.to_owned());
    let name = crate::names::host_name(server_name).ok_or_else(invalid)?;
    CString::new(name.as_ref()).map(Some).map_err(|_| invalid())
}

/// Stack capacity for QUIC `TransportParameters` encoding in
/// [`crypto::ClientConfig::start_session`]. quinn-proto's client transport parameters fit well
/// under 128 bytes; 256 bytes keeps the common path off the heap while leaving room for future
/// extensions before spilling to `Vec<u8>`.
const STACK_PARAMS_CAP: usize = 256;

/// Stack-first [`BufMut`] buffer for encoding client `TransportParameters` without a heap
/// allocation on the common `<= 256`-byte path, spilling seamlessly to `Vec<u8>` if an encoding
/// exceeds [`STACK_PARAMS_CAP`].
struct ParamsBuf {
    stack: [u8; STACK_PARAMS_CAP],
    len: usize,
    heap: Option<Vec<u8>>,
}

impl ParamsBuf {
    const fn new() -> Self {
        Self {
            stack: [0; STACK_PARAMS_CAP],
            len: 0,
            heap: None,
        }
    }

    fn as_slice(&self) -> &[u8] {
        self.heap.as_deref().unwrap_or(&self.stack[..self.len])
    }
}

// SAFETY: `chunk_mut` returns the writable tail of `self.stack` until it reaches
// `STACK_PARAMS_CAP`, then copies `self.stack` into a heap `Vec<u8>` and delegates all subsequent
// `chunk_mut`, `advance_mut`, and `remaining_mut` calls to that `Vec<u8>`. `advance_mut` checks
// bounds before advancing `self.len`, so `as_slice` never exposes uninitialized memory.
unsafe impl BufMut for ParamsBuf {
    fn remaining_mut(&self) -> usize {
        match &self.heap {
            Some(heap) => heap.remaining_mut(),
            None => usize::MAX - self.len,
        }
    }

    /// Advances the initialized length by `cnt` bytes after writing into [`Self::chunk_mut`].
    ///
    /// # Safety
    ///
    /// The caller must have initialized at least `cnt` bytes at the start of the slice returned by
    /// the most recent [`Self::chunk_mut`] call, with `cnt <= Self::chunk_mut().len()`.
    unsafe fn advance_mut(&mut self, cnt: usize) {
        if let Some(heap) = &mut self.heap {
            // SAFETY: caller upholds `BufMut::advance_mut`'s contract that `cnt` bytes were
            // initialized in the slice returned by `chunk_mut`, which was delegated to `heap`.
            unsafe { heap.advance_mut(cnt) };
        } else {
            let next = self
                .len
                .checked_add(cnt)
                .expect("ParamsBuf::advance_mut overflow");
            assert!(
                next <= STACK_PARAMS_CAP,
                "ParamsBuf::advance_mut past stack capacity"
            );
            self.len = next;
        }
    }

    fn chunk_mut(&mut self) -> &mut UninitSlice {
        if self.heap.is_none() && self.len == STACK_PARAMS_CAP {
            let mut heap = Vec::with_capacity(STACK_PARAMS_CAP * 2);
            heap.extend_from_slice(&self.stack);
            self.heap = Some(heap);
        }
        if let Some(heap) = &mut self.heap {
            heap.chunk_mut()
        } else {
            UninitSlice::new(&mut self.stack[self.len..])
        }
    }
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
        let mut encoded = ParamsBuf::new();
        params.write(&mut encoded);
        match Session::client(self, version, name.as_deref(), encoded.as_slice()) {
            Ok(session) => Ok(Box::new(session)),
            // `ClientConfig::new` ran every call this makes on the same configuration, so what is
            // left to fail is an allocation inside AWS-LC. quinn's error type has no variant for
            // that; this one says that the endpoint cannot make the connection, and the reason is
            // logged.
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
    /// A client session on `config` that sends `server_name` as SNI, with `encoded` as the client's
    /// own transport parameters.
    ///
    /// The ClientHello is written before this returns, because quinn-proto asks for the client's
    /// first bytes right after `start_session` (`Connection::new` calls `write_crypto` on a client)
    /// and does not call `read_handshake` until the server has answered.
    pub(super) fn client(
        config: Arc<ClientConfig>,
        version: Version,
        server_name: Option<&CStr>,
        encoded: &[u8],
    ) -> Result<Self> {
        let shared = Shared {
            pinned: Some(config.fingerprint),
            ..Shared::default()
        };
        let padded = config.hello_padding.and_then(|padding| match padding {
            HelloPadding::Fixed { base, min_len } => pad_parameters(encoded, base, min_len),
            HelloPadding::RandomizedMin {
                base,
                min_len,
                spread,
            } => pad_parameters(
                encoded,
                base,
                min_len.saturating_add(crate::jitter::range_usize(0, spread)),
            ),
            HelloPadding::RandomizedExtra { max_extra } => Some(append_padding(
                encoded,
                crate::jitter::range_usize(0, max_extra),
            )),
        });
        let encoded = padded.as_deref().unwrap_or(encoded);
        let mut session = start(Origin::Client(config.clone()), shared, version, encoded)?;
        let ssl = session.ssl.as_ptr();
        // SAFETY: `ssl` is fresh, owned by `session`, and set up as a client. Every pointer passed
        // is valid for the duration of its call, and AWS-LC copies the name, the ALPN list and the
        // ECHConfigList.
        unsafe {
            if let Some(name) = server_name {
                ffi::check(
                    sys::SSL_set_tlsext_host_name(ssl, name.as_ptr()),
                    "SSL_set_tlsext_host_name",
                )?;
            }
            // `ssl.h`: this one "returns zero on success and one on failure".
            if sys::SSL_set_alpn_protos(ssl, ALPN.as_ptr(), ALPN.len()) != 0 {
                bail!("SSL_set_alpn_protos failed: {}", ffi::error_stack());
            }
            // Off by default; set here so that the rule does not rest on a default.
            sys::SSL_set_enable_ech_grease(ssl, 0);
            if let Some(list) = &config.ech_config_list {
                ffi::check(
                    sys::SSL_set1_ech_config_list(ssl, list.as_ptr(), list.len()),
                    "SSL_set1_ech_config_list",
                )?;
            }
        }
        // The first call writes the ClientHello and returns to wait for the server.
        if session.do_handshake().is_none() {
            ensure!(!session.panicked(), PANIC_REASON);
            bail!("SSL_do_handshake failed: {}", ffi::error_stack());
        }
        Ok(session)
    }
}

/// The certificate check: the SHA-256 of the server's leaf certificate, over its DER encoding, must
/// equal the pinned fingerprint. The two are compared in constant time.
///
/// Checked here: the leaf's bytes, and nothing else about the certificate. Not checked: the chain,
/// the issuer, the validity dates, the names it covers and the key usage. libssl's own chain
/// building and name check do not run, because this callback replaces them
/// (`ssl_verify_peer_cert`). What libssl still checks itself: the CertificateVerify signature,
/// against the public key of this same leaf, in `tls13_process_certificate_verify`, which runs
/// after this callback accepts (`do_read_server_certificate_verify`). So a server that holds the
/// certificate but not its private key cannot complete.
///
/// A refusal sends `bad_certificate` and leaves a failure text that names the pin.
///
/// When the server did not accept ECH, libssl runs the outer handshake and calls this callback on
/// its certificate too. If this callback refuses, the handshake ends there, with `bad_certificate`
/// and the text that names the pin. If it accepts, libssl ends the handshake with `ech_required`,
/// and the failure text says that the server did not accept ECH (`Session::ech_rejection`).
///
/// # Safety
///
/// Called by AWS-LC only, as registered with `SSL_CTX_set_custom_verify`, with the SSL being
/// handshaken and a writable alert.
pub(super) unsafe extern "C" fn check_pin(
    ssl: *mut sys::SSL,
    alert: *mut u8,
) -> sys::ssl_verify_result_t {
    // SAFETY: AWS-LC passes the SSL being handshaken and a writable alert, which is what `guarded`
    // and `compare_pin` require.
    unsafe {
        guarded(
            ssl,
            Callback::CheckPin,
            sys::ssl_verify_result_t_ssl_verify_invalid,
            || compare_pin(ssl, alert),
        )
    }
}

/// The body of [`check_pin`].
///
/// # Safety
///
/// `ssl` must be a valid SSL in a handshake, and `alert` writable.
unsafe fn compare_pin(ssl: *mut sys::SSL, alert: *mut u8) -> sys::ssl_verify_result_t {
    if alert.is_null() {
        return sys::ssl_verify_result_t_ssl_verify_invalid;
    }
    // SAFETY: `ssl` is the SSL being handshaken (see `shared`).
    let Some(shared) = (unsafe { shared(ssl) }) else {
        return sys::ssl_verify_result_t_ssl_verify_invalid;
    };
    let mut shared = lock(shared);
    // SAFETY: `ssl` is the SSL being handshaken.
    let leaf = unsafe { leaf_sha256(ssl) };
    let matches = match (shared.pinned, leaf) {
        (Some(pinned), Some(leaf)) => {
            aws_lc_rs::constant_time::verify_slices_are_equal(&leaf, &pinned).is_ok()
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
    // SAFETY: `alert` was checked non-null above and AWS-LC passes a writable alert slot.
    unsafe { *alert = ALERT_BAD_CERTIFICATE };
    sys::ssl_verify_result_t_ssl_verify_invalid
}

/// The SHA-256 of the DER bytes of the leaf certificate the peer sent, or `None` when it sent none.
///
/// `SSL_get0_peer_certificates` is the call `ssl.h` names for a custom verify callback. The stack
/// accessors `sk_CRYPTO_BUFFER_num` and `sk_CRYPTO_BUFFER_value` are inline C functions with no
/// binding; each casts the stack to `OPENSSL_STACK` and calls `OPENSSL_sk_num` or
/// `OPENSSL_sk_value` (`stack.h`), which is what this does.
///
/// # Safety
///
/// `ssl` must be a valid SSL in a handshake.
unsafe fn leaf_sha256(ssl: *const sys::SSL) -> Option<[u8; FINGERPRINT_LEN]> {
    // SAFETY: per the contract. Every pointer read here is owned by the SSL's session, which
    // libssl does not change during this call, and the bytes are hashed before it returns; a null
    // at any step is `None`.
    let der = unsafe {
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
        std::slice::from_raw_parts(data, sys::CRYPTO_BUFFER_len(leaf))
    };
    digest::digest(&digest::SHA256, der)
        .as_ref()
        .try_into()
        .ok()
}

#[cfg(kani)]
mod kani_proofs {
    use super::{MAX_TWO_BYTE_VARINT, PADDING_HEADER_LEN, padding_value_len};

    /// Proves that `padding_value_len` never overflows for arbitrary inputs, always bounds any
    /// returned value length to the RFC 9000 two-byte varint ceiling (`0x3fff`), and reaches at
    /// least `min_hello_len` wire bytes whenever `hello_base + encoded_len < min_hello_len` and
    /// the shortfall fits within `PADDING_HEADER_LEN + MAX_TWO_BYTE_VARINT`.
    #[kani::proof]
    fn proof_client_hello_padding_two_byte_varint_bounds() {
        let encoded_len: usize = kani::any();
        let hello_base: usize = kani::any();
        let min_hello_len: usize = kani::any();

        let result = padding_value_len(encoded_len, hello_base, min_hello_len);
        let current = hello_base.saturating_add(encoded_len);
        let short = min_hello_len.saturating_sub(current);

        match result {
            None => {
                assert!(current >= min_hello_len);
            }
            Some(v) => {
                assert!(v <= MAX_TWO_BYTE_VARINT);
                assert!(current < min_hello_len);
                if short <= PADDING_HEADER_LEN + MAX_TWO_BYTE_VARINT {
                    let wire_len = current.saturating_add(PADDING_HEADER_LEN).saturating_add(v);
                    assert!(wire_len >= min_hello_len);
                }
            }
        }
    }
}
