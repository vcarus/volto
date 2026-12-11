//! The configuration file of `bauta`.
//!
//! The file is TOML in five tables, and every table refuses a key it does not know, as the server's
//! file does. `[surge]` and `[log]` may be left out; the other three are required.
//!
//! ```toml
//! [server]
//! address = "192.0.2.1:443"   # or "proxy.example.com:443"
//! sni = "proxy.example.com"
//! certificate_sha256 = "AB:CD:..."   # or ml_dsa_certificate_sha256, not both
//! ech_config = "AEX+DQBB..."   # optional
//! datapath = "socket"          # optional; default "network-framework" on macOS
//! obfuscation_key = "AAEC..."  # optional; the server's key
//! initial_rtt_ms = 150         # optional; default 333
//!
//! [auth]
//! username = "user1"
//! password = "..."
//!
//! [socks5]
//! listen = "127.0.0.1:1080"
//!
//! [surge]                      # read only when the address is a host name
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
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use crate::config::{DEFAULT_INITIAL_RTT_MS, INITIAL_RTT_RANGE_MS, ObfuscationKey};
use crate::h3api::{FieldValue, Fields};
use crate::quic::Datapath;
use crate::quicapi;
use crate::tls::ClientSettings;

/// The log filter when `[log] level` is absent, as on the server.
const DEFAULT_LOG_LEVEL: &str = "info";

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
    /// The base64 ECHConfigList that `volto ech-config` prints, or none.
    #[serde(default)]
    ech_config: Option<String>,
    /// What carries the packets to the server.
    #[serde(default)]
    datapath: Datapath,
    /// The key the server's `[server] obfuscation_key` also holds, or none.
    #[serde(default)]
    obfuscation_key: Option<ObfuscationKey>,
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

/// The server's address, as `server.address` gives it.
pub(crate) enum Address {
    /// An IP address and a port, used as they are.
    Ip(SocketAddr),
    /// A host name and a port. Every connection attempt asks Surge, through the program at `cli`,
    /// for the name's address and for the interface to send through.
    Name {
        name: String,
        port: u16,
        cli: PathBuf,
    },
}

impl Address {
    /// The port of the server.
    pub(crate) fn port(&self) -> u16 {
        match self {
            Self::Ip(address) => address.port(),
            Self::Name { port, .. } => *port,
        }
    }
}

/// As the file wrote it.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(address) => address.fmt(f),
            Self::Name { name, port, .. } => write!(f, "{name}:{port}"),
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

impl Config {
    /// Reads and checks the configuration at `path`.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut config = Self::parse(path, &text)
            .with_context(|| format!("invalid config file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .map(|metadata| metadata.permissions().mode())
                .unwrap_or(0);
            let secrets = if config.obfuscation_key.is_some() {
                "the [auth] password and server.obfuscation_key"
            } else {
                "the [auth] password"
            };
            config
                .warnings
                .extend(crate::config::readable_by_others(path, mode, secrets));
        }
        Ok(config)
    }

    /// Parses and checks `text`, the contents of the file at `path`.
    ///
    /// A parse error does not quote the file, which holds the password; see
    /// `crate::config::parse_error`.
    fn parse(path: &Path, text: &str) -> Result<Self> {
        let file: File =
            toml::from_str(text).map_err(|error| crate::config::parse_error(path, text, &error))?;

        let server = file.server;
        let address = parse_address(&server.address, file.surge)?;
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
        let mut settings = match (
            &server.certificate_sha256,
            &server.ml_dsa_certificate_sha256,
        ) {
            (Some(text), None) => ClientSettings::new(fingerprint("certificate_sha256", text)?),
            (None, Some(text)) => {
                ClientSettings::ml_dsa(fingerprint("ml_dsa_certificate_sha256", text)?)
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
        if let Some(text) = &server.ech_config {
            let list = crate::base64::decode(text.as_bytes())
                .context("server.ech_config is not base64")?;
            settings.ech_config_list = Some(list.to_vec());
        }
        // The error of `client_config` names the part that failed, such as the ECHConfigList, so
        // the context names only the table.
        let tls = crate::tls::client_config(settings)
            .context("the TLS configuration cannot be built from [server]")?;
        ensure!(
            cfg!(target_os = "macos") || server.datapath == Datapath::Socket,
            "server.datapath = \"{}\" needs macOS, the only system with Network.framework. \
             Give \"socket\" or leave the key out",
            server.datapath
        );
        ensure!(
            INITIAL_RTT_RANGE_MS.contains(&server.initial_rtt_ms),
            "server.initial_rtt_ms = {} must be between {} and {} milliseconds; it times the resend \
             of the first flight, and a value below the real round-trip time sends again packets \
             that were not lost",
            server.initial_rtt_ms,
            INITIAL_RTT_RANGE_MS.start(),
            INITIAL_RTT_RANGE_MS.end()
        );

        let credentials = basic_credentials(&file.auth)?;

        let listen = file.socks5.listen;
        if !listen.ip().is_loopback() {
            bail!(
                "socks5.listen = {listen} is not a loopback address. The SOCKS5 listener has no \
                 authentication, so it must not be reachable from another host"
            );
        }

        crate::config::validate_log_level(&file.log.level)?;

        Ok(Self {
            server: address,
            sni: server.sni,
            tls,
            datapath: server.datapath,
            obfuscation_key: server.obfuscation_key,
            initial_rtt: Duration::from_millis(server.initial_rtt_ms),
            credentials,
            listen,
            log_level: file.log.level,
            warnings: Vec::new(),
        })
    }
}

/// `server.address` as an IP address and a port, or as a host name and a port. A host name takes
/// the program of `surge` with it.
fn parse_address(text: &str, surge: Surge) -> Result<Address> {
    if let Ok(address) = text.parse() {
        return Ok(Address::Ip(address));
    }
    let (name, port) = text
        .rsplit_once(':')
        .and_then(|(name, port)| Some((name, port.parse().ok()?)))
        .with_context(|| {
            format!("server.address = {text:?} is neither an IP address and a port nor a host name and a port")
        })?;
    ensure!(
        crate::names::host_name(name).is_some(),
        "server.address = {text:?} does not start with a DNS host name"
    );
    ensure!(
        cfg!(target_os = "macos"),
        "server.address = {text:?} is a host name, which needs macOS: bauta asks Surge for the \
         name's address, and Surge runs on macOS. Give an IP address here"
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
    let token = crate::base64::encode(format!("{}:{}", auth.username, auth.password).as_bytes());
    let value = FieldValue::from_vec(format!("Basic {token}").into_bytes())
        .context("the credentials do not form a field value")?;
    Ok(Fields::from_iter([("proxy-authorization", value)]))
}
