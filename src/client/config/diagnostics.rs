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

impl CertificatePin {
    /// Splits the pin into the three TOML key values (`server.certificate_sha256`,
    /// `server.ml_dsa_certificate_sha256`, `server.ml_dsa_algorithm`) for
    /// [`StartupStamp::changed_keys`].
    fn toml_fields(&self) -> (Option<[u8; 32]>, Option<[u8; 32]>, Option<MlDsaAlgorithm>) {
        match *self {
            Self::Sha256(fp) => (Some(fp), None, None),
            Self::MlDsa {
                algorithm,
                fingerprint,
            } => (None, Some(fingerprint), algorithm),
        }
    }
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
    pub(crate) fn derive(fec: bool, proxy_overhead: u16) -> Self {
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

/// Read-only operational budgets derived from a `bauta` configuration without opening any socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientDerivedBudgets {
    /// Maximum concurrent UDP flows across all SOCKS5 associations
    /// (`crate::client::MAX_UDP_FLOWS`).
    pub max_udp_flows: usize,
    /// Per-stream QUIC receive window, in bytes.
    pub stream_receive_window_bytes: u64,
    /// Aggregate QUIC connection receive window, in bytes.
    pub connection_receive_window_bytes: u64,
    /// Aggregate outbound QUIC send window, in bytes.
    pub send_window_bytes: u64,
    /// Advertised QUIC idle timeout, in seconds.
    pub idle_timeout_secs: u64,
    /// Unanswered awake time before sending an active keep-alive probe, in milliseconds.
    pub stall_probe_ms: u64,
    /// Unanswered awake time before detaching a stalled connection for new requests, in
    /// milliseconds.
    pub stall_detach_ms: u64,
    /// Per-attempt randomized Initial datagram size range `(min, max)` in bytes when
    /// `server.obfuscation_key` is set, or `None` otherwise.
    pub randomized_initial_mtu_range: Option<(u16, u16)>,
}

impl Diagnostics {
    /// Computes the client's derived operational budgets from this diagnostic summary.
    pub fn derived_budgets(&self) -> ClientDerivedBudgets {
        let randomized_initial_mtu_range = self.obfuscation_key_set.then(|| {
            (
                crate::config::MIN_INITIAL_MTU,
                self.transport
                    .mtu_upper_bound
                    .min(crate::quic::MAX_RANDOMIZED_INITIAL_MTU),
            )
        });
        ClientDerivedBudgets {
            max_udp_flows: crate::client::MAX_UDP_FLOWS,
            stream_receive_window_bytes: crate::quic::CLIENT_STREAM_RECEIVE_WINDOW.into_inner(),
            connection_receive_window_bytes: crate::quic::CLIENT_CONNECTION_RECEIVE_WINDOW
                .into_inner(),
            send_window_bytes: crate::quic::SEND_WINDOW,
            idle_timeout_secs: crate::quic::CLIENT_IDLE_TIMEOUT.as_secs(),
            stall_probe_ms: u64::try_from(crate::client::stall::STALL_PROBE_AFTER.as_millis())
                .expect("stall probe fits in u64"),
            stall_detach_ms: u64::try_from(crate::client::stall::STALL_AFTER.as_millis())
                .expect("stall detach fits in u64"),
            randomized_initial_mtu_range,
        }
    }
}

/// Whether a configuration key outside `[log]` reloads on `SIGHUP` without restarting `bauta`
/// (D22).
fn is_reloadable_key(key: &str) -> bool {
    matches!(
        key,
        "server.sni"
            | "server.certificate_sha256"
            | "server.ml_dsa_certificate_sha256"
            | "server.ml_dsa_algorithm"
            | "server.ech_config"
            | "server.fec_burst_mb"
            | "server.fec_rate_mbps"
            | "server.initial_rtt_ms"
            | "auth"
            | "surge.cli"
    )
}

/// Secret-safe snapshot of every setting outside `[log]`, used on `SIGHUP` to partition hot-reloaded
/// settings from startup-only settings that require a restart (D22).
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
    /// Returns the configuration key names outside `[log]` that differ between `self` and `other`,
    /// without exposing secret values.
    ///
    /// Both `obfuscation_key` and `credentials` are compared in constant time via
    /// `aws_lc_rs::constant_time::verify_slices_are_equal`.
    pub fn changed_keys(&self, other: &Self) -> Vec<&'static str> {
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

        let mut changed = Vec::new();
        if self.server != other.server {
            match (&self.server, &other.server) {
                (
                    Address::Name {
                        name: n1,
                        port: p1,
                        cli: c1,
                    },
                    Address::Name {
                        name: n2,
                        port: p2,
                        cli: c2,
                    },
                ) => {
                    if n1 != n2 || p1 != p2 {
                        changed.push("server.address");
                    }
                    if c1 != c2 {
                        changed.push("surge.cli");
                    }
                }
                (
                    Address::Proxied {
                        target: t1,
                        proxy: p1,
                    },
                    Address::Proxied {
                        target: t2,
                        proxy: p2,
                    },
                ) => {
                    if t1 != t2 {
                        changed.push("server.address");
                    }
                    if p1 != p2 {
                        changed.push("server.socks5_proxy");
                    }
                }
                (Address::Proxied { .. }, _) | (_, Address::Proxied { .. }) => {
                    if !same_server_target(&self.server, &other.server) {
                        changed.push("server.address");
                    }
                    changed.push("server.socks5_proxy");
                }
                _ => changed.push("server.address"),
            }
        }
        if self.sni != other.sni {
            changed.push("server.sni");
        }
        let (sha1, mldsa1, alg1) = self.certificate_pin.toml_fields();
        let (sha2, mldsa2, alg2) = other.certificate_pin.toml_fields();
        if sha1 != sha2 {
            changed.push("server.certificate_sha256");
        }
        if mldsa1 != mldsa2 {
            changed.push("server.ml_dsa_certificate_sha256");
        }
        if alg1 != alg2 {
            changed.push("server.ml_dsa_algorithm");
        }
        if self.ech_config != other.ech_config {
            changed.push("server.ech_config");
        }
        if self.datapath != other.datapath {
            changed.push("server.datapath");
        }
        if !obf_equal {
            changed.push("server.obfuscation_key");
        }
        match (self.fec, other.fec) {
            (None, None) => {}
            (None, Some(_)) | (Some(_), None) => changed.push("server.fec"),
            (Some((b1, r1)), Some((b2, r2))) => {
                if b1 != b2 {
                    changed.push("server.fec_burst_mb");
                }
                if r1 != r2 {
                    changed.push("server.fec_rate_mbps");
                }
            }
        }
        if self.initial_rtt != other.initial_rtt {
            changed.push("server.initial_rtt_ms");
        }
        if !creds_equal {
            changed.push("auth");
        }
        if self.listen != other.listen {
            changed.push("socks5.listen");
        }
        changed
    }

    /// Partitions changed keys outside `[log]` between `self` and `other` into
    /// `(reloaded, startup_only)` without duplicating comparison logic (D22).
    pub fn partition_changes(&self, other: &Self) -> (Vec<&'static str>, Vec<&'static str>) {
        self.changed_keys(other)
            .into_iter()
            .partition(|key| is_reloadable_key(key))
    }

    /// Advances only the hot-reloadable fields of `self` to match `other`, keeping startup-only
    /// fields anchored to the running process so unapplied startup-only edits continue warning on
    /// subsequent `SIGHUP` reloads (D22).
    pub fn advance_reloaded(&mut self, other: &Self) {
        self.sni = other.sni.clone();
        self.certificate_pin = other.certificate_pin.clone();
        self.ech_config = other.ech_config.clone();
        self.initial_rtt = other.initial_rtt;
        self.credentials = other.credentials.clone();
        if let (Some(current_fec), Some(next_fec)) = (&mut self.fec, other.fec) {
            *current_fec = next_fec;
        }
        if let (
            Address::Name {
                cli: current_cli, ..
            },
            Address::Name { cli: next_cli, .. },
        ) = (&mut self.server, &other.server)
        {
            *current_cli = next_cli.clone();
        }
    }

    /// Returns `true` when every setting outside `[log]` matches `other`.
    pub fn matches(&self, other: &Self) -> bool {
        self.changed_keys(other).is_empty()
    }
}

/// Compares the target server endpoint across direct (`Address::Ip`, `Address::Name`) and
/// `Address::Proxied` representations, normalizing trailing root dots and ASCII case on host names.
fn same_server_target(a: &Address, b: &Address) -> bool {
    use super::super::socks5::Host;
    match (a, b) {
        (Address::Ip(addr), Address::Proxied { target, .. })
        | (Address::Proxied { target, .. }, Address::Ip(addr)) => {
            target.port == addr.port() && matches!(target.host, Host::Ip(ip) if ip == addr.ip())
        }
        (Address::Name { name, port, .. }, Address::Proxied { target, .. })
        | (Address::Proxied { target, .. }, Address::Name { name, port, .. }) => {
            target.port == *port
                && matches!(
                    &target.host,
                    Host::Name(t)
                        if crate::names::root_relative(name)
                            .eq_ignore_ascii_case(crate::names::root_relative(t))
                )
        }
        _ => a == b,
    }
}
