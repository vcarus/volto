//! Redacted diagnostic summary and `SIGHUP` startup-comparison types for `bauta`.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use super::Address;
use crate::config::{MAX_MTU_UPPER_BOUND, ObfuscationKey};
use crate::quic::Datapath;
use crate::tls::{EchConfigEntry, MlDsaAlgorithm};

/// The certificate pin configured in `[server]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificatePin {
    /// A classical certificate pinned by its SHA-256 fingerprint (`server.certificate_sha256`).
    Sha256([u8; 32]),
    /// An ML-DSA certificate pinned by its SHA-256 fingerprint
    /// (`server.ml_dsa_certificate_sha256`), optionally restricted to one parameter set
    /// (`server.ml_dsa_algorithm`).
    MlDsa {
        /// The configured ML-DSA parameter set, or `None` when all three are offered.
        algorithm: Option<MlDsaAlgorithm>,
        /// The SHA-256 fingerprint of the server's leaf certificate.
        fingerprint: [u8; 32],
    },
}

impl fmt::Display for CertificatePin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha256(fingerprint) => {
                f.write_str("sha256 (")?;
                write_fingerprint(f, fingerprint)?;
                f.write_str(")")
            }
            Self::MlDsa {
                algorithm,
                fingerprint,
            } => {
                let alg = match algorithm {
                    Some(MlDsaAlgorithm::MlDsa44) => "ml-dsa-44",
                    Some(MlDsaAlgorithm::MlDsa65) => "ml-dsa-65",
                    Some(MlDsaAlgorithm::MlDsa87) => "ml-dsa-87",
                    None => "any",
                };
                write!(f, "ml-dsa ({alg}: ")?;
                write_fingerprint(f, fingerprint)?;
                f.write_str(")")
            }
        }
    }
}

/// Formats a 32-byte SHA-256 fingerprint as uppercase colon-separated hexadecimal pairs.
fn write_fingerprint(f: &mut fmt::Formatter<'_>, bytes: &[u8; 32]) -> fmt::Result {
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            f.write_str(":")?;
        }
        write!(f, "{byte:02X}")?;
    }
    Ok(())
}

/// Derived QUIC MTU limits for the client endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportLimits {
    /// Bytes reserved for the upstream SOCKS5 proxy tunnel, or `0` without `server.socks5_proxy`.
    pub proxy_overhead: u16,
    /// Initial QUIC UDP payload size, in bytes.
    pub initial_mtu: u16,
    /// Path MTU discovery upper bound, in bytes.
    pub mtu_upper_bound: u16,
    /// `max_udp_payload_size` advertised by the client endpoint, in bytes.
    pub max_udp_payload_size: u16,
}

impl TransportLimits {
    /// Computes the client's effective MTU limits using the same rules as
    /// `crate::quic::client_limits` and `crate::quic::client::endpoint_config`.
    pub(super) fn derive(fec: bool, proxy_overhead: u16) -> Self {
        let limits = crate::quic::client_limits(fec, proxy_overhead);
        let mtu_upper_bound = limits.mtu_upper_bound();
        let max_udp_payload_size = if fec || proxy_overhead > 0 {
            mtu_upper_bound
        } else {
            MAX_MTU_UPPER_BOUND
        };
        Self {
            proxy_overhead,
            initial_mtu: limits.initial_mtu,
            mtu_upper_bound,
            max_udp_payload_size,
        }
    }
}

/// Redacted, secret-free diagnostic summary of a loaded `bauta` configuration.
///
/// Passwords and obfuscation keys are never stored here.
#[derive(Debug, Clone)]
pub struct Diagnostics {
    /// `server.address` as configured, with an IPv4-mapped address in its IPv4 form.
    pub address: String,
    /// How `server.address` is reached (`"direct_ip"`, `"hostname_via_surge"`, or
    /// `"socks5_proxy"`).
    pub address_mode: &'static str,
    /// `server.socks5_proxy`, if set.
    pub socks5_proxy: Option<SocketAddr>,
    /// `server.sni`.
    pub sni: String,
    /// The configured certificate pin.
    pub certificate_pin: CertificatePin,
    /// Decoded `ECHConfigList` entries, or `None` when `server.ech_config` is unset.
    pub ech: Option<Vec<EchConfigEntry>>,
    /// Effective datapath (`"network-framework"` or `"socket"`).
    pub datapath: String,
    /// Whether `server.obfuscation_key` is set.
    pub obfuscation_key_set: bool,
    /// Effective FEC ceiling `(burst_mb, rate_mbps)`, or `None` when FEC is off.
    pub fec: Option<(u32, u32)>,
    /// `server.initial_rtt_ms`.
    pub initial_rtt_ms: u64,
    /// Derived QUIC MTU limits.
    pub transport: TransportLimits,
    /// `auth.username` (never the password).
    pub username: String,
    /// `socks5.listen`.
    pub listen: SocketAddr,
    /// `surge.cli` when `server.address` is a host name without `socks5_proxy`, or `None`.
    pub surge_cli: Option<PathBuf>,
    /// `log.level`.
    pub log_level: String,
    /// Warnings produced while loading the file.
    pub warnings: Vec<String>,
}

/// Secret-safe snapshot of every setting outside `[log]`, used on `SIGHUP` to detect whether any
/// startup-only setting changed since `bauta` started.
///
/// Not `Debug`: holds the encoded credentials and obfuscation key in zeroizing buffers for
/// constant-time comparison.
pub struct StartupStamp {
    pub(super) server: Address,
    pub(super) sni: String,
    pub(super) certificate_pin: CertificatePin,
    pub(super) ech_config: Option<Vec<u8>>,
    pub(super) datapath: Datapath,
    pub(super) obfuscation_key: Option<ObfuscationKey>,
    pub(super) fec: Option<(u32, u32)>,
    pub(super) initial_rtt: Duration,
    pub(super) credentials: zeroize::Zeroizing<Vec<u8>>,
    pub(super) listen: SocketAddr,
}

impl StartupStamp {
    /// Returns `true` when every setting outside `[log]` matches `other`.
    pub fn matches(&self, other: &Self) -> bool {
        let obf_equal = match (&self.obfuscation_key, &other.obfuscation_key) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                aws_lc_rs::constant_time::verify_slices_are_equal(a.bytes(), b.bytes()).is_ok()
            }
            _ => false,
        };
        let creds_equal = aws_lc_rs::constant_time::verify_slices_are_equal(
            &self.credentials,
            &other.credentials,
        )
        .is_ok();
        self.server == other.server
            && self.sni == other.sni
            && self.certificate_pin == other.certificate_pin
            && self.ech_config == other.ech_config
            && self.datapath == other.datapath
            && obf_equal
            && self.fec == other.fec
            && self.initial_rtt == other.initial_rtt
            && creds_equal
            && self.listen == other.listen
    }
}
