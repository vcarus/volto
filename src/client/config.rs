//! The configuration file of `bauta`.
//!
//! The file is TOML in five tables, and every table refuses a key it does not
//! know, as the server's file does. `[surge]` and `[log]` may be left out; the
//! other three are required.
//!
//! ```toml
//! [server]
//! address = "192.0.2.1:443"   # or "proxy.example.com:443"
//! sni = "proxy.example.com"
//! certificate_sha256 = "AB:CD:..."
//! ech_config = "AEX+DQBB..."   # optional
//! datapath = "socket"          # optional; default "network-framework" on macOS
//! obfuscation_key = "AAEC..."  # optional; the server's key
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
//! Loading also builds the TLS configuration, so a file whose ECHConfigList
//! cannot work is refused by `--check-config` and not by the first
//! connection.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use crate::config::ObfuscationKey;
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
    /// The SHA-256 fingerprint of the server's certificate, as `openssl x509
    /// -noout -fingerprint -sha256` prints it, with or without the colons.
    certificate_sha256: String,
    /// The base64 ECHConfigList that `volto ech-config` prints, or none.
    #[serde(default)]
    ech_config: Option<String>,
    /// What carries the packets to the server.
    #[serde(default)]
    datapath: Datapath,
    /// The key the server's `[server] obfuscation_key` also holds, or none.
    #[serde(default)]
    obfuscation_key: Option<ObfuscationKey>,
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

/// `[surge]`: how `bauta` asks Surge about a server address that is a host
/// name.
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
    /// A host name and a port. Every connection attempt asks Surge, through
    /// the program at `cli`, for the name's address and for the interface to
    /// send through.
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
    /// The client's TLS: the certificate pin, ALPN `h3`, and ECH when the file
    /// gives an ECHConfigList.
    pub(crate) tls: quicapi::ClientConfig,
    /// What carries the packets to the server.
    pub(crate) datapath: Datapath,
    /// The key that masks every datagram to and from the server, or none.
    pub(crate) obfuscation_key: Option<ObfuscationKey>,
    /// The fields every CONNECT carries: `proxy-authorization` with the
    /// credentials.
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
        let fingerprint = parse_fingerprint(&server.certificate_sha256).context(
            "server.certificate_sha256 is not a SHA-256 fingerprint: 64 hexadecimal digits, \
             with or without a colon between each pair",
        )?;
        let mut settings = ClientSettings::new(fingerprint);
        if let Some(text) = &server.ech_config {
            let list = crate::base64::decode_base64(text.as_bytes())
                .context("server.ech_config is not base64")?;
            settings.ech_config_list = Some(list.to_vec());
        }
        // The error of `client_config` names the part that failed, such as the
        // ECHConfigList, so the context names only the table.
        let tls = crate::tls::client_config(settings)
            .context("the TLS configuration cannot be built from [server]")?;
        ensure!(
            cfg!(target_os = "macos") || server.datapath == Datapath::Socket,
            "server.datapath = \"{}\" needs macOS, the only system with Network.framework. \
             Give \"socket\" or leave the key out",
            server.datapath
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
            credentials,
            listen,
            log_level: file.log.level,
            warnings: Vec::new(),
        })
    }
}

/// `server.address` as an IP address and a port, or as a host name and a
/// port. A host name takes the program of `surge` with it.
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

/// The 32 bytes of a fingerprint written as 64 hexadecimal digits, in either
/// case, either without separators or with a colon between each pair.
fn parse_fingerprint(text: &str) -> Option<[u8; 32]> {
    let pairs: Vec<&str> = if text.contains(':') {
        text.split(':').collect()
    } else {
        // `get` returns `None` for an odd length and inside a multi-byte
        // character, where slicing would panic.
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
    let token = crate::base64::base64(format!("{}:{}", auth.username, auth.password).as_bytes());
    let value = FieldValue::from_vec(format!("Basic {token}").into_bytes())
        .context("the credentials do not form a field value")?;
    Ok(Fields::from_iter([("proxy-authorization", value)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fingerprint in the form `openssl` prints.
    const FINGERPRINT: &str = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:\
                               00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";

    /// A file with every key, with `ech_config` set to `ech`, and `extra`
    /// appended.
    fn file(ech: &str, extra: &str) -> String {
        format!(
            "[server]\n\
             address = \"192.0.2.1:443\"\n\
             sni = \"proxy.example.com\"\n\
             certificate_sha256 = \"{FINGERPRINT}\"\n\
             {ech}\n\
             [auth]\n\
             username = \"user1\"\n\
             password = \"s3cret\"\n\
             [socks5]\n\
             listen = \"127.0.0.1:1080\"\n\
             [log]\n\
             level = \"debug\"\n\
             {extra}"
        )
    }

    fn parse(text: &str) -> Result<Config> {
        Config::parse(Path::new("bauta.toml"), text)
    }

    /// The error of `text`, with its whole chain.
    fn refusal(text: &str) -> String {
        match parse(text) {
            Ok(_) => panic!("the file must be refused:\n{text}"),
            Err(error) => format!("{error:#}"),
        }
    }

    /// An ECHConfigList in base64, as `volto ech-config` prints it.
    fn ech_config() -> String {
        crate::tls::EchKey::generate("public.example", 7, 0)
            .expect("a key")
            .config_list_base64()
    }

    #[test]
    fn every_key_reaches_the_configuration() {
        let ech = format!("ech_config = \"{}\"", ech_config());
        let config = parse(&file(&ech, "")).expect("a valid file");
        assert!(
            matches!(config.server, Address::Ip(address) if address.to_string() == "192.0.2.1:443")
        );
        assert_eq!(config.sni, "proxy.example.com");
        assert_eq!(config.listen, "127.0.0.1:1080".parse().expect("an address"));
        assert_eq!(config.log_level, "debug");
        // base64("user1:s3cret")
        assert_eq!(
            config
                .credentials
                .get("proxy-authorization")
                .map(FieldValue::as_bytes),
            Some(&b"Basic dXNlcjE6czNjcmV0"[..])
        );
        assert!(config.warnings.is_empty());
        assert!(config.obfuscation_key.is_none());
    }

    #[test]
    fn the_datapath_is_the_framework_on_macos_and_the_socket_elsewhere() {
        let default = parse(&file("", "")).expect("a valid file").datapath;
        let expected = if cfg!(target_os = "macos") {
            Datapath::NetworkFramework
        } else {
            Datapath::Socket
        };
        assert_eq!(default, expected);
        let socket = parse(&file("datapath = \"socket\"", "")).expect("a valid file");
        assert_eq!(socket.datapath, Datapath::Socket);
        assert!(refusal(&file("datapath = \"nw\"", "")).contains("unknown variant"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn network_framework_is_a_datapath_on_macos() {
        let text = file("datapath = \"network-framework\"", "");
        let config = parse(&text).expect("a valid file");
        assert_eq!(config.datapath, Datapath::NetworkFramework);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn network_framework_is_refused_away_from_macos() {
        let error = refusal(&file("datapath = \"network-framework\"", ""));
        assert!(error.contains("needs macOS"), "{error}");
    }

    #[test]
    fn the_log_table_and_ech_may_be_left_out() {
        let text = file("", "").replace("[log]\nlevel = \"debug\"\n", "");
        let config = parse(&text).expect("a valid file");
        assert_eq!(config.log_level, "info");
    }

    #[test]
    fn an_unknown_key_is_refused_in_every_table() {
        for table in ["[server]", "[auth]", "[socks5]", "[log]"] {
            let text = file("", "").replace(table, &format!("{table}\ntypo = 1"));
            assert!(refusal(&text).contains("unknown field"), "{table}");
        }
        assert!(refusal(&file("", "[extra]\n")).contains("unknown field"));
    }

    /// `file` with `server.address` set to `address`, and `extra` appended.
    fn file_at(address: &str, extra: &str) -> String {
        file("", extra).replace("192.0.2.1:443", address)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_host_name_is_a_server_address() {
        let config = parse(&file_at("proxy.example.com:8443", "")).expect("a valid file");
        let Address::Name { name, port, cli } = &config.server else {
            panic!("a name is read as a name");
        };
        assert_eq!(name, "proxy.example.com");
        assert_eq!(*port, 8443);
        assert_eq!(cli, Path::new(DEFAULT_SURGE_CLI));
        assert_eq!(config.server.to_string(), "proxy.example.com:8443");
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_host_name_is_refused_away_from_macos() {
        let error = refusal(&file_at("proxy.example.com:8443", ""));
        assert!(error.contains("needs macOS"), "{error}");
    }

    #[test]
    fn an_address_that_is_neither_an_ip_nor_a_name_is_refused() {
        for address in ["proxy.example.com", "proxy.example.com:https", "192.0.2.1"] {
            let error = refusal(&file_at(address, ""));
            assert!(
                error.contains("neither an IP address and a port nor a host name and a port"),
                "{address}: {error}"
            );
        }
        for address in [
            ":443",
            "not a name:443",
            "-proxy.example.com:443",
            "proxy..example.com:443",
        ] {
            let error = refusal(&file_at(address, ""));
            assert!(
                error.contains("not start with a DNS host name"),
                "{address}: {error}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_surge_table_names_the_program() {
        let text = file_at(
            "proxy.example.com:443",
            "[surge]\ncli = \"/opt/surge-cli\"\n",
        );
        let config = parse(&text).expect("a valid file");
        let Address::Name { cli, .. } = &config.server else {
            panic!("a name is read as a name");
        };
        assert_eq!(cli, Path::new("/opt/surge-cli"));
    }

    #[test]
    fn the_surge_table_is_held_to_its_keys() {
        let error = refusal(&file("", "[surge]\ntypo = 1\n"));
        assert!(error.contains("unknown field"), "{error}");
        let error = refusal(&file("", "[surge]\n"));
        assert!(error.contains("missing field"), "{error}");
    }

    #[test]
    fn the_listener_must_be_on_loopback() {
        for listen in ["0.0.0.0:1080", "192.0.2.7:1080", "[::]:1080"] {
            let text = file("", "").replace("127.0.0.1:1080", listen);
            assert!(
                refusal(&text).contains("not a loopback address"),
                "{listen}"
            );
        }
        let text = file("", "").replace("127.0.0.1:1080", "[::1]:1080");
        parse(&text).expect("IPv6 loopback is loopback");
    }

    #[test]
    fn a_fingerprint_is_read_with_or_without_colons_in_either_case() {
        let bare = FINGERPRINT.replace(':', "");
        for written in [FINGERPRINT.to_owned(), bare.clone(), bare.to_lowercase()] {
            let parsed = parse_fingerprint(&written).expect("a fingerprint");
            assert_eq!(parsed[..2], [0x00, 0x11], "{written}");
            assert_eq!(parsed[31], 0xff, "{written}");
        }
    }

    #[test]
    fn a_malformed_fingerprint_is_refused() {
        let bare = FINGERPRINT.replace(':', "");
        for written in [
            String::new(),
            bare[..62].to_owned(),
            format!("{bare}00"),
            bare.replacen('0', "g", 1),
            format!("+{}", &bare[1..]),
            FINGERPRINT.replacen(':', "", 1),
            format!("{}é", &bare[..62]),
        ] {
            assert_eq!(parse_fingerprint(&written), None, "{written}");
        }
        let text = file("", "").replace(FINGERPRINT, &bare[..62]);
        assert!(refusal(&text).contains("not a SHA-256 fingerprint"));
    }

    #[test]
    fn a_malformed_ech_config_is_refused() {
        let error = refusal(&file("ech_config = \"not base64!\"", ""));
        assert!(error.contains("not base64"), "{error}");

        // Base64 that decodes to no ECHConfigList libssl reads.
        let error = refusal(&file("ech_config = \"AAAA\"", ""));
        assert!(
            error.contains("the TLS configuration cannot be built from [server]"),
            "{error}"
        );
        assert!(error.contains("ech_config_list"), "{error}");
    }

    #[test]
    fn the_sni_must_be_a_host_name() {
        for sni in ["192.0.2.1", "not a name", ""] {
            let text = file("", "").replace("proxy.example.com\"", &format!("{sni}\""));
            assert!(refusal(&text).contains("server.sni"), "{sni}");
        }
    }

    #[test]
    fn a_user_id_with_a_colon_is_refused() {
        let text = file("", "").replace("\"user1\"", "\"user:1\"");
        assert!(refusal(&text).contains("colon"));
    }

    #[test]
    fn a_log_level_the_server_refuses_is_refused() {
        let text = file("", "").replace("\"debug\"", "\"warning\"");
        assert!(refusal(&text).contains("log.level"));
    }

    #[test]
    fn an_obfuscation_key_loads_and_a_malformed_one_is_refused_unquoted() {
        let key = crate::config::tests::OBFUSCATION_KEY;
        let config = parse(&file(&format!("obfuscation_key = \"{key}\""), "")).expect("valid");
        assert_eq!(config.obfuscation_key.expect("a key").bytes()[31], 31);
        for value in ["not base64!", &key[4..]] {
            let error = refusal(&file(&format!("obfuscation_key = \"{value}\""), ""));
            assert!(error.contains("obfuscation_key is not base64"), "{error}");
            assert!(!error.contains(value), "{error}");
        }
    }

    #[test]
    fn a_parse_error_does_not_quote_the_password() {
        let text = file("", "").replace("\"s3cret\"", "s3cret");
        assert!(!refusal(&text).contains("s3cret"));
    }

    /// The warning names each secret the file holds: the password always,
    /// and the obfuscation key when it is set.
    #[cfg(unix)]
    #[test]
    fn a_file_others_can_read_is_warned_about() {
        use std::os::unix::fs::PermissionsExt as _;

        let key = format!(
            "obfuscation_key = \"{}\"",
            crate::config::tests::OBFUSCATION_KEY
        );
        for (server, secrets) in [
            ("", "the [auth] password in clear text"),
            (
                key.as_str(),
                "the [auth] password and server.obfuscation_key in clear text",
            ),
        ] {
            let path =
                std::env::temp_dir().join(format!("bauta-config-{}.toml", std::process::id()));
            std::fs::write(&path, file(server, "")).expect("write the file");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("open the file to others");
            let open = Config::load(&path).expect("a valid file");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("close the file to others");
            let closed = Config::load(&path).expect("a valid file");
            std::fs::remove_file(&path).expect("clean up");

            assert_eq!(open.warnings.len(), 1);
            assert!(open.warnings[0].contains(secrets), "{}", open.warnings[0]);
            assert!(closed.warnings.is_empty());
        }
    }
}
