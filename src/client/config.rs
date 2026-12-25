//! The configuration file of `bauta`.
//!
//! The file is TOML in five tables, and every table refuses a key it does not know, as the server's
//! file does. `[surge]` and `[log]` may be left out; the other three are required.
//!
//! ```toml
//! [server]
//! address = "192.0.2.1:443"   # or "proxy.example.com:443"
//! socks5_proxy = "127.0.0.1:1089" # optional; send QUIC via SOCKS5 UDP ASSOCIATE
//! sni = "proxy.example.com"
//! certificate_sha256 = "AB:CD:..."   # or ml_dsa_certificate_sha256, not both
//! ml_dsa_algorithm = "ml-dsa-44"     # optional with ml_dsa_certificate_sha256
//! ech_config = "AEX+DQBB..."   # optional
//! datapath = "socket"          # optional; default "network-framework" on macOS
//! obfuscation_key = "AAEC..."  # optional; the server's key
//! fec = true                   # optional; default false, needs obfuscation_key
//! fec_burst_mb = 4             # optional with fec; default 4
//! fec_rate_mbps = 8            # optional with fec; default 8
//! initial_rtt_ms = 150         # optional; default 333
//!
//! [auth]
//! username = "user1"
//! password = "..."
//!
//! [socks5]
//! listen = "127.0.0.1:1080"
//!
//! [surge]                      # read only when address is a host name without socks5_proxy
//! cli = "/Applications/Surge.app/Contents/Applications/surge-cli"
//!
//! [log]
//! level = "info"
//! ```
//!
//! Loading also builds the TLS configuration, so a file whose ECHConfigList cannot work is refused
//! by `--check-config` and not by the first connection.

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use crate::config::{
    Bound, DEFAULT_INITIAL_MTU, DEFAULT_INITIAL_RTT_MS, DEFAULT_LOG_LEVEL, DEFAULT_MTU_UPPER_BOUND,
    INITIAL_RTT_RANGE_MS, MAX_MTU_UPPER_BOUND, MIN_INITIAL_MTU, ObfuscationKey,
};
use crate::h3api::{FieldValue, Fields};
use crate::quic::Datapath;
use crate::quic::fec::{Ceiling, DEPTH, MOST_DEPTH, MOST_RATE, RATE, TRAILER_LEN};
use crate::quicapi;
use crate::tls::{ClientSettings, EchConfigEntry, MlDsaAlgorithm};

/// The bytes in a megabyte of `server.fec_burst_mb`.
const MEGABYTE: u32 = 1_000_000;

/// The bytes a second in a megabit a second of `server.fec_rate_mbps`.
const MEGABIT_PER_SECOND: u32 = 125_000;

/// Where Surge installs its command line program.
const DEFAULT_SURGE_CLI: &str = "/Applications/Surge.app/Contents/Applications/surge-cli";

/// The file as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    server: Server,
    auth: Auth,
    socks5: Socks5,
    #[serde(default)]
    surge: Surge,
    #[serde(default)]
    log: Log,
}

/// `[server]`: where the server is and how it is recognised.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    /// An IP address and a port, or a host name and a port.
    address: String,
    /// An optional upstream SOCKS5 proxy whose `UDP ASSOCIATE` carries every datagram to and from
    /// `address`.
    #[serde(default)]
    socks5_proxy: Option<SocketAddr>,
    /// The name sent as SNI.
    sni: String,
    /// The SHA-256 fingerprint of the server's certificate, as
    /// `openssl x509 -noout -fingerprint -sha256` prints it, with or without the colons. Exactly
    /// one of this and `ml_dsa_certificate_sha256` is set.
    #[serde(default)]
    certificate_sha256: Option<String>,
    /// The same for the server's ML-DSA certificate, which the client then asks for by offering
    /// ML-DSA alone (D146).
    #[serde(default)]
    ml_dsa_certificate_sha256: Option<String>,
    /// The ML-DSA parameter set the server's ML-DSA certificate uses (`"ml-dsa-44"`, `"ml-dsa-65"`
    /// or `"ml-dsa-87"`), or none to offer all three. Needs `ml_dsa_certificate_sha256`.
    #[serde(default)]
    ml_dsa_algorithm: Option<crate::tls::MlDsaAlgorithm>,
    /// The base64 ECHConfigList that `volto ech-config` prints, or none.
    #[serde(default)]
    ech_config: Option<String>,
    /// What carries the packets to the server.
    #[serde(default)]
    datapath: Option<Datapath>,
    /// The key the server's `[server] obfuscation_key` also holds, or none.
    #[serde(default)]
    obfuscation_key: Option<ObfuscationKey>,
    /// Whether the client asks the server to protect the connection with forward error correction
    /// (D150).
    #[serde(default)]
    fec: bool,
    /// The burst of repairs the server may send, in megabytes, with `fec`.
    #[serde(default)]
    fec_burst_mb: Option<u32>,
    /// The rate of repairs the server may send, in megabits a second, with `fec`.
    #[serde(default)]
    fec_rate_mbps: Option<u32>,
    /// The round-trip time assumed before the first measurement, in milliseconds. The server's
    /// `limits.initial_rtt_ms` is the same key for the other direction.
    #[serde(default = "default_initial_rtt_ms")]
    initial_rtt_ms: u64,
}

fn default_initial_rtt_ms() -> u64 {
    DEFAULT_INITIAL_RTT_MS
}

/// `[auth]`: the HTTP Basic credentials every CONNECT carries.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Auth {
    username: String,
    password: String,
}

impl Drop for Auth {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.password.zeroize();
    }
}

/// `[socks5]`: the local listener.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Socks5 {
    listen: SocketAddr,
}

/// `[surge]`: how `bauta` asks Surge about a server address that is a host name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Surge {
    /// The path of Surge's command line program.
    cli: PathBuf,
}

impl Default for Surge {
    fn default() -> Self {
        Self {
            cli: DEFAULT_SURGE_CLI.into(),
        }
    }
}

/// `[log]`: the log filter.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Log {
    level: String,
}

impl Default for Log {
    fn default() -> Self {
        Self {
            level: DEFAULT_LOG_LEVEL.to_owned(),
        }
    }
}

/// The server's address, as `server.address` and `server.socks5_proxy` give it.
pub(crate) enum Address {
    /// An IP address and a port, reached directly. An IPv4-mapped address is held as the IPv4
    /// address it carries.
    Ip(SocketAddr),
    /// A host name and a port, reached directly on macOS. Every connection attempt asks Surge,
    /// through the program at `cli`, for the name's address and for the interface to send through.
    Name {
        name: String,
        port: u16,
        cli: PathBuf,
    },
    /// An IP address or a host name and a port, reached through an upstream SOCKS5 proxy's
    /// `UDP ASSOCIATE`.
    Proxied {
        target: super::socks5::Address,
        proxy: SocketAddr,
    },
}

impl Address {
    /// The port of the server.
    pub(super) fn port(&self) -> u16 {
        match self {
            Self::Ip(address) => address.port(),
            Self::Name { port, .. } => *port,
            Self::Proxied { target, .. } => target.port,
        }
    }
}

/// As the file wrote `server.address`, with an IPv4-mapped address in its IPv4 form.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(address) => address.fmt(f),
            Self::Name { name, port, .. } => write!(f, "{name}:{port}"),
            Self::Proxied { target, .. } => target.fmt(f),
        }
    }
}

/// A loaded and checked configuration.
///
/// Not `Debug`: the credentials hold the password.
pub struct Config {
    /// The server's address.
    pub(crate) server: Address,
    /// The name the client sends as SNI.
    pub(crate) sni: String,
    /// The client's TLS: the certificate pin, ALPN `h3`, and ECH when the file gives an
    /// ECHConfigList.
    pub(crate) tls: quicapi::ClientConfig,
    /// What carries the packets to the server.
    pub(crate) datapath: Datapath,
    /// The key that masks every datagram to and from the server, or none.
    pub(crate) obfuscation_key: Option<ObfuscationKey>,
    /// With `server.fec`, the ceiling on the repairs the client asks of the server, which it also
    /// sets on its own repairs to the server; `None` without.
    pub(crate) fec: Option<Ceiling>,
    /// The round-trip time the client assumes until it has measured one. Until the server's first
    /// packet arrives, a first flight that draws no answer is sent again after three times this.
    pub(crate) initial_rtt: Duration,
    /// The fields every CONNECT carries: `proxy-authorization` with the credentials.
    pub(crate) credentials: Fields,
    /// The SOCKS5 listener's address, a loopback one.
    pub(crate) listen: SocketAddr,
    /// The log filter, as `[log] level` gives it.
    pub log_level: String,
    /// Warnings to log once a subscriber exists.
    pub warnings: Vec<String>,
}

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
    /// `crate::quic::transport::client_limits` and `crate::quic::client::endpoint_config`.
    fn derive(fec: bool, proxy_overhead: u16) -> Self {
        let trailer = if fec {
            u16::try_from(TRAILER_LEN).expect("the trailer is a few bytes")
        } else {
            0
        };
        let less = trailer.saturating_add(proxy_overhead);
        let initial_mtu = DEFAULT_INITIAL_MTU
            .saturating_sub(less)
            .max(MIN_INITIAL_MTU);
        let mtu_upper_bound = DEFAULT_MTU_UPPER_BOUND
            .saturating_sub(less)
            .max(MIN_INITIAL_MTU);
        let max_udp_payload_size = if fec || proxy_overhead > 0 {
            mtu_upper_bound
        } else {
            MAX_MTU_UPPER_BOUND
        };
        Self {
            proxy_overhead,
            initial_mtu,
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

/// What `StartupStamp` keeps of `server.address`, `server.socks5_proxy`, and `surge.cli`.
#[derive(PartialEq, Eq)]
enum AddressStamp {
    Ip(SocketAddr),
    Name {
        name: String,
        port: u16,
        cli: PathBuf,
    },
    Proxied {
        target: super::socks5::Address,
        proxy: SocketAddr,
    },
}

impl From<&Address> for AddressStamp {
    fn from(address: &Address) -> Self {
        match address {
            Address::Ip(addr) => Self::Ip(*addr),
            Address::Name { name, port, cli } => Self::Name {
                name: name.clone(),
                port: *port,
                cli: cli.clone(),
            },
            Address::Proxied { target, proxy } => Self::Proxied {
                target: target.clone(),
                proxy: *proxy,
            },
        }
    }
}

/// Secret-safe snapshot of every setting outside `[log]`, used on `SIGHUP` to detect whether any
/// startup-only setting changed since `bauta` started.
///
/// Not `Debug`: holds the encoded credentials and obfuscation key in zeroizing buffers for
/// constant-time comparison.
pub struct StartupStamp {
    server: AddressStamp,
    sni: String,
    certificate_pin: CertificatePin,
    ech_config: Option<Vec<u8>>,
    datapath: Datapath,
    obfuscation_key: Option<ObfuscationKey>,
    fec: Option<(u32, u32)>,
    initial_rtt: Duration,
    credentials: zeroize::Zeroizing<Vec<u8>>,
    listen: SocketAddr,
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

/// A loaded and checked configuration paired with its redacted diagnostic summary and startup
/// comparison stamp.
///
/// Not `Debug`: `config` and `stamp` hold the encoded credentials.
pub struct Loaded {
    /// The runtime configuration.
    pub config: Config,
    /// The redacted, secret-free diagnostic summary.
    pub diagnostics: Diagnostics,
    /// The secret-safe stamp of every setting outside `[log]`, for `SIGHUP` comparison.
    pub stamp: StartupStamp,
}

impl Loaded {
    /// Reads and checks the configuration at `path`, returning both the runtime [`Config`] and its
    /// redacted [`Diagnostics`] view.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = zeroize::Zeroizing::new(
            std::fs::read(path)
                .with_context(|| format!("failed to read config file {}", path.display()))?,
        );
        let text = std::str::from_utf8(&raw)
            .with_context(|| format!("config file {} is not valid UTF-8", path.display()))?;
        let mut loaded = Self::parse(path, text)
            .with_context(|| format!("invalid config file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .map(|metadata| metadata.permissions().mode())
                .unwrap_or(0);
            let secrets = if loaded.config.obfuscation_key.is_some() {
                "the [auth] password and server.obfuscation_key"
            } else {
                "the [auth] password"
            };
            if let Some(warning) = crate::config::readable_by_others(path, mode, secrets) {
                loaded.config.warnings.push(warning.clone());
                loaded.diagnostics.warnings.push(warning);
            }
        }
        Ok(loaded)
    }

    /// Parses and checks `text`, the contents of the file at `path`.
    ///
    /// A parse error does not quote the file, which holds the password; see
    /// `crate::config::parse_error`.
    fn parse(path: &Path, text: &str) -> Result<Self> {
        let file: File =
            toml::from_str(text).map_err(|error| crate::config::parse_error(path, text, &error))?;

        let server = file.server;
        let listen = file.socks5.listen;
        if !listen.ip().is_loopback() {
            bail!(
                "socks5.listen = {listen} is not a loopback address. The SOCKS5 listener has no \
                 authentication, so it must not be reachable from another host"
            );
        }
        ensure!(
            listen.port() == 0 || listen.ip().is_loopback(),
            "socks5.listen = {listen} must be on loopback"
        );
        let socks5_proxy = match server.socks5_proxy {
            None => None,
            Some(raw) => {
                let proxy = canonical_socket_addr(raw);
                ensure!(
                    proxy.port() != 0,
                    "server.socks5_proxy = {raw} has port 0, which cannot reach a proxy"
                );
                ensure!(
                    !proxy.ip().is_unspecified(),
                    "server.socks5_proxy = {raw} is an unspecified address, which cannot reach a \
                     proxy"
                );
                ensure!(
                    proxy != canonical_socket_addr(listen),
                    "server.socks5_proxy = {raw} is socks5.listen, which would send bauta's \
                     datagrams into its own listener"
                );
                Some(proxy)
            }
        };
        let address = parse_address(&server.address, file.surge, socks5_proxy)?;
        ensure!(
            crate::names::host_name(&server.sni).is_some(),
            "server.sni = {:?} is not a DNS host name",
            server.sni
        );
        let fingerprint = |key: &str, text: &str| {
            parse_fingerprint(text).with_context(|| {
                format!(
                    "server.{key} is not a SHA-256 fingerprint: 64 hexadecimal digits, with or \
                     without a colon between each pair"
                )
            })
        };
        ensure!(
            server.ml_dsa_algorithm.is_none() || server.ml_dsa_certificate_sha256.is_some(),
            "server.ml_dsa_algorithm needs server.ml_dsa_certificate_sha256"
        );
        let (mut settings, certificate_pin) = match (
            &server.certificate_sha256,
            &server.ml_dsa_certificate_sha256,
        ) {
            (Some(text), None) => {
                let fp = fingerprint("certificate_sha256", text)?;
                (ClientSettings::new(fp), CertificatePin::Sha256(fp))
            }
            (None, Some(text)) => {
                let fp = fingerprint("ml_dsa_certificate_sha256", text)?;
                let settings = match server.ml_dsa_algorithm {
                    Some(algorithm) => ClientSettings::ml_dsa_with(algorithm, fp),
                    None => ClientSettings::ml_dsa(fp),
                };
                (
                    settings,
                    CertificatePin::MlDsa {
                        algorithm: server.ml_dsa_algorithm,
                        fingerprint: fp,
                    },
                )
            }
            (Some(_), Some(_)) => bail!(
                "server.certificate_sha256 and server.ml_dsa_certificate_sha256 are both set: give \
                 one, the fingerprint of the certificate this client asks the server for"
            ),
            (None, None) => bail!(
                "[server] needs server.certificate_sha256, or server.ml_dsa_certificate_sha256 for \
                 the server's ML-DSA certificate"
            ),
        };
        let ech_bytes = match &server.ech_config {
            Some(text) => {
                let list = crate::base64::decode(text.as_bytes())
                    .context("server.ech_config is not base64")?;
                settings.ech_config_list = Some(list.to_vec());
                Some(list)
            }
            None => None,
        };
        // The error of `client_config` names the part that failed, such as the ECHConfigList, so
        // the context names only the table.
        let tls = crate::tls::client_config(settings)
            .context("the TLS configuration cannot be built from [server]")?;
        let ech = ech_bytes
            .as_ref()
            .map(|bytes| crate::tls::summarize_ech_config_list(bytes))
            .transpose()
            .context("server.ech_config could not be summarized")?;
        let datapath = match (server.datapath, socks5_proxy) {
            (Some(Datapath::NetworkFramework), Some(_)) => bail!(
                "server.datapath = \"network-framework\" cannot be used with server.socks5_proxy: \
                 datagrams to a SOCKS5 proxy go over a plain UDP socket. Give \"socket\" or leave \
                 server.datapath out"
            ),
            (None | Some(Datapath::Socket), Some(_)) => Datapath::Socket,
            (written, None) => {
                let datapath = written.unwrap_or_default();
                ensure!(
                    cfg!(target_os = "macos") || datapath == Datapath::Socket,
                    "server.datapath = \"{datapath}\" needs macOS, the only system with \
                     Network.framework. Give \"socket\" or leave the key out"
                );
                datapath
            }
        };
        Bound {
            key: "server.initial_rtt_ms",
            value: server.initial_rtt_ms,
            range: INITIAL_RTT_RANGE_MS,
            unit: " milliseconds",
            why: "it times the resend of the first flight, and a value below the real round-trip \
                  time sends again packets that were not lost",
        }
        .check()?;

        let fec = fec_ceiling(&server)?;

        let credentials = basic_credentials(&file.auth)?;

        crate::config::validate_log_level(&file.log.level)?;

        let (address_mode, proxy_overhead, surge_cli) = match &address {
            Address::Ip(_) => ("direct_ip", 0, None),
            Address::Name { cli, .. } => ("hostname_via_surge", 0, Some(cli.clone())),
            Address::Proxied { target, .. } => {
                ("socks5_proxy", super::proxy::mtu_overhead(target), None)
            }
        };
        let transport = TransportLimits::derive(fec.is_some(), proxy_overhead);
        let fec_summary =
            fec.map(|ceiling| (ceiling.depth / MEGABYTE, ceiling.rate / MEGABIT_PER_SECOND));
        let initial_rtt = Duration::from_millis(server.initial_rtt_ms);
        let stamp_credentials = zeroize::Zeroizing::new(
            credentials
                .get("proxy-authorization")
                .map(|value| value.as_bytes().to_vec())
                .unwrap_or_default(),
        );
        let stamp = StartupStamp {
            server: AddressStamp::from(&address),
            sni: server.sni.clone(),
            certificate_pin: certificate_pin.clone(),
            ech_config: ech_bytes.map(|bytes| bytes.to_vec()),
            datapath,
            obfuscation_key: server.obfuscation_key.clone(),
            fec: fec_summary,
            initial_rtt,
            credentials: stamp_credentials,
            listen,
        };
        let diagnostics = Diagnostics {
            address: address.to_string(),
            address_mode,
            socks5_proxy,
            sni: server.sni.clone(),
            certificate_pin,
            ech,
            datapath: datapath.to_string(),
            obfuscation_key_set: server.obfuscation_key.is_some(),
            fec: fec_summary,
            initial_rtt_ms: server.initial_rtt_ms,
            transport,
            username: file.auth.username.clone(),
            listen,
            surge_cli,
            log_level: file.log.level.clone(),
            warnings: Vec::new(),
        };

        Ok(Self {
            config: Config {
                server: address,
                sni: server.sni,
                tls,
                datapath,
                obfuscation_key: server.obfuscation_key,
                fec,
                initial_rtt,
                credentials,
                listen,
                log_level: file.log.level,
                warnings: Vec::new(),
            },
            diagnostics,
            stamp,
        })
    }
}

impl Config {
    /// Reads and checks the configuration at `path`.
    pub fn load(path: &Path) -> Result<Self> {
        Ok(Loaded::load(path)?.config)
    }

    /// Parses and checks `text`, the contents of the file at `path`.
    #[cfg(test)]
    fn parse(path: &Path, text: &str) -> Result<Self> {
        Ok(Loaded::parse(path, text)?.config)
    }
}

/// The ceiling of `server.fec_burst_mb` and `server.fec_rate_mbps` with `server.fec`, or `None`
/// without it. Each needs `fec`, and `fec` needs `obfuscation_key`. A value is at least 1 and at
/// most what the server would clamp it to, so the client sets on itself what the server sets on it.
fn fec_ceiling(server: &Server) -> Result<Option<Ceiling>> {
    crate::config::validate_fec(server.fec, server.obfuscation_key.as_ref())?;
    if !server.fec {
        for (key, value) in [
            ("fec_burst_mb", server.fec_burst_mb),
            ("fec_rate_mbps", server.fec_rate_mbps),
        ] {
            ensure!(
                value.is_none(),
                "server.{key} needs server.fec = true: it bounds the repairs of forward error \
                 correction, which is off"
            );
        }
        return Ok(None);
    }
    // An absent key is the layer's own default, which is a whole number of units.
    let burst = server.fec_burst_mb.unwrap_or(DEPTH / MEGABYTE);
    let rate = server.fec_rate_mbps.unwrap_or(RATE / MEGABIT_PER_SECOND);
    let why = "the server sets no more than that";
    [
        Bound {
            key: "server.fec_burst_mb",
            value: burst.into(),
            range: 1..=(MOST_DEPTH / MEGABYTE).into(),
            unit: " megabytes",
            why,
        },
        Bound {
            key: "server.fec_rate_mbps",
            value: rate.into(),
            range: 1..=(MOST_RATE / MEGABIT_PER_SECOND).into(),
            unit: " megabits a second",
            why,
        },
    ]
    .iter()
    .try_for_each(Bound::check)?;
    // Each value is in its range, so its product is at most `MOST_DEPTH` or `MOST_RATE`.
    Ok(Some(Ceiling {
        depth: burst * MEGABYTE,
        rate: rate * MEGABIT_PER_SECOND,
    }))
}

/// `address` with an IPv4-mapped IPv6 address rewritten to the IPv4 address it carries. The plain
/// socket for an IPv6 address takes IPv6 only, so it would receive nothing on IPv4.
fn canonical_socket_addr(address: SocketAddr) -> SocketAddr {
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => SocketAddr::new(ip.into(), address.port()),
        IpAddr::V6(_) => address,
    }
}

/// `server.address` as an IP address and a port, or as a host name and a port. Without
/// `socks5_proxy`, a host name takes the program of `surge` with it and is accepted on macOS only;
/// with `socks5_proxy`, either an IP address or a DNS host name goes in the SOCKS5 UDP header on
/// every platform.
fn parse_address(text: &str, surge: Surge, socks5_proxy: Option<SocketAddr>) -> Result<Address> {
    if let Ok(address) = text.parse::<SocketAddr>() {
        ensure!(
            address.port() != 0,
            "server.address = {text:?} has port 0, which cannot reach a server"
        );
        let canonical = canonical_socket_addr(address);
        if let Some(proxy) = socks5_proxy {
            return Ok(Address::Proxied {
                target: super::socks5::Address {
                    host: super::socks5::Host::Ip(canonical.ip()),
                    port: canonical.port(),
                },
                proxy,
            });
        }
        return Ok(Address::Ip(canonical));
    }
    let (name, port) = text
        .rsplit_once(':')
        .and_then(|(name, port)| Some((name, port.parse().ok()?)))
        .with_context(|| {
            format!(
                "server.address = {text:?} is neither an IP address and a port nor a host name \
                 and a port"
            )
        })?;
    ensure!(
        port != 0,
        "server.address = {text:?} has port 0, which cannot reach a server"
    );
    let Some(dns_name) = crate::names::host_name(name) else {
        bail!("server.address = {text:?} does not start with a DNS host name");
    };
    if let Some(proxy) = socks5_proxy {
        return Ok(Address::Proxied {
            target: super::socks5::Address {
                host: super::socks5::Host::Name(dns_name.as_ref().into()),
                port,
            },
            proxy,
        });
    }
    ensure!(
        cfg!(target_os = "macos"),
        "server.address = {text:?} is a host name, which needs macOS or server.socks5_proxy: \
         without a SOCKS5 proxy bauta asks Surge for the name's address, and Surge runs on macOS. \
         Give an IP address here, or set server.socks5_proxy"
    );
    Ok(Address::Name {
        name: name.to_owned(),
        port,
        cli: surge.cli,
    })
}

/// The 32 bytes of a fingerprint written as 64 hexadecimal digits, in either case, either without
/// separators or with a colon between each pair.
fn parse_fingerprint(text: &str) -> Option<[u8; 32]> {
    let pairs: Vec<&str> = if text.contains(':') {
        text.split(':').collect()
    } else {
        // `get` returns `None` for an odd length and inside a multi-byte character, where slicing
        // would panic.
        (0..text.len())
            .step_by(2)
            .map(|start| text.get(start..start + 2))
            .collect::<Option<_>>()?
    };
    let bytes: Vec<u8> = pairs
        .iter()
        .map(|pair| {
            (pair.len() == 2 && pair.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .then(|| u8::from_str_radix(pair, 16).ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    bytes.try_into().ok()
}

/// The `proxy-authorization` field of HTTP Basic (RFC 7617) for `auth`.
fn basic_credentials(auth: &Auth) -> Result<Fields> {
    //= https://www.rfc-editor.org/rfc/rfc7617#section-2
    //# User-ids containing colons cannot be encoded in user-pass strings.
    ensure!(
        !auth.username.contains(':'),
        "auth.username contains a colon, which HTTP Basic does not allow in a user-id"
    );
    let mut raw = zeroize::Zeroizing::new(String::with_capacity(
        auth.username.len() + 1 + auth.password.len(),
    ));
    raw.push_str(&auth.username);
    raw.push(':');
    raw.push_str(&auth.password);
    let token = zeroize::Zeroizing::new(crate::base64::encode(raw.as_bytes()));
    let mut header = zeroize::Zeroizing::new(Vec::with_capacity("Basic ".len() + token.len()));
    header.extend_from_slice(b"Basic ");
    header.extend_from_slice(token.as_bytes());
    let value = FieldValue::from_vec(std::mem::take(&mut *header))
        .context("the credentials do not form a field value")?;
    Ok(Fields::from_iter([("proxy-authorization", value)]))
}
