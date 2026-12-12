//! A `bauta` in front of a [`TestServer`], for the tests of the client.
//!
//! The client's SOCKS5 listener runs in the test's runtime. A test speaks SOCKS5 to it, as Surge
//! does.
//!
//! A `bauta` runs on the default datapath, Network.framework on macOS, unless the test names one or
//! [`DATAPATH_VARIABLE`] is set for the run.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use volto::client::config::Config;
use volto::client::{Client, QuietStop};

use super::{TIMEOUT, TempDir, TestServer};

/// A running `bauta`, stopped when dropped.
pub struct Bauta {
    /// The SOCKS5 listener.
    pub addr: SocketAddr,
    /// Completes `Client::run`'s stop future.
    pub stop: Option<oneshot::Sender<()>>,
    /// Completes `Client::run`'s quiet future with the stop it sends.
    pub quiet: Option<oneshot::Sender<QuietStop>>,
    pub task: JoinHandle<()>,
    /// Holds the configuration file.
    _dir: TempDir,
}

impl Bauta {
    /// Asks the client to stop at once.
    #[track_caller]
    pub fn stop(&mut self) {
        self.stop
            .take()
            .expect("not stopped yet")
            .send(())
            .expect("the client runs");
    }

    /// Asks the client to stop once nothing has been relayed for `silence`, with a limit no test
    /// reaches.
    #[track_caller]
    pub fn stop_when_quiet(&mut self, silence: Duration) {
        self.quiet
            .take()
            .expect("no quiet stop asked for yet")
            .send(QuietStop {
                silence,
                limit: Duration::from_secs(24 * 3600),
            })
            .expect("the client runs");
    }

    /// Waits for the client's run to end, and fails after [`TIMEOUT`].
    #[track_caller]
    pub fn ends(&mut self) -> impl Future<Output = ()> + '_ {
        let caller = std::panic::Location::caller();
        async move {
            tokio::time::timeout(TIMEOUT, &mut self.task)
                .await
                .unwrap_or_else(|_| panic!("at {caller}: the run did not end within {TIMEOUT:?}"))
                .unwrap_or_else(|error| panic!("at {caller}: the run failed: {error}"));
        }
    }
}

impl Drop for Bauta {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The variable that has every `bauta` a test starts without naming a datapath run on the one it
/// names, such as `socket`. Only the tests read it.
pub const DATAPATH_VARIABLE: &str = "VOLTO_TEST_DATAPATH";

/// The datapaths of this system, the default first, for a test that runs on each.
pub const DATAPATHS: &[&str] = if cfg!(target_os = "macos") {
    &["network-framework", "socket"]
} else {
    &["socket"]
};

/// An `obfuscation_key`: base64 of the bytes 0 to 31.
pub const OBFUSCATION_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// Another `obfuscation_key`: base64 of the bytes 32 to 63.
pub const OTHER_OBFUSCATION_KEY: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

/// The `[server]` line that sets `key` as `obfuscation_key`, in a server's file or in `bauta`'s.
pub fn obfuscation(key: &str) -> String {
    format!("obfuscation_key = \"{key}\"\n")
}

/// `text`, a `bauta` configuration, with `key` as its `obfuscation_key`.
pub fn with_obfuscation(text: &str, key: &str) -> String {
    text.replacen("[server]\n", &format!("[server]\n{}", obfuscation(key)), 1)
}

/// The `[log]` section [`config_text`] writes.
const DEBUG_LOG: &str = "[log]\nlevel = \"debug\"\n";

/// `text`, a configuration [`config_text`] wrote, without its `[log]` section, so at the level the
/// binary has when the file names none.
pub fn at_default_log_level(text: &str) -> String {
    text.replacen(DEBUG_LOG, "", 1)
}

/// Connects to the SOCKS5 listener at `addr`, offers only the method that needs no authentication,
/// and returns the socket once the listener has chosen it.
pub async fn greet(addr: SocketAddr) -> TcpStream {
    let mut socket = TcpStream::connect(addr).await.expect("reach the listener");
    socket
        .write_all(&[5, 1, 0])
        .await
        .expect("send the greeting");
    let mut method = [0; 2];
    socket
        .read_exact(&mut method)
        .await
        .expect("read the method");
    assert_eq!(method, [5, 0], "the method needs no authentication");
    socket
}

/// Opens a SOCKS5 `CONNECT` through `bauta` to `target`, an IPv4 address, and returns the socket
/// once the answer is success.
pub async fn tcp_connect(bauta: &Bauta, target: SocketAddr) -> TcpStream {
    let SocketAddr::V4(target) = target else {
        panic!("an IPv4 target");
    };
    let mut socket = greet(bauta.addr).await;
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&request).await.expect("send the request");
    let mut reply = [0; 10];
    tokio::time::timeout(TIMEOUT, socket.read_exact(&mut reply))
        .await
        .expect("the reply must arrive")
        .expect("read the reply");
    assert_eq!(reply[..2], [5, 0], "success");
    socket
}

/// Opens a UDP association through `bauta`, and returns its TCP connection and the address the
/// association takes datagrams on.
pub async fn associate(bauta: &Bauta) -> (TcpStream, SocketAddr) {
    let mut control = greet(bauta.addr).await;
    // UDP ASSOCIATE, with the address 0.0.0.0:0 the client does not know yet.
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("send the request");
    let mut reply = [0; 10];
    tokio::time::timeout(TIMEOUT, control.read_exact(&mut reply))
        .await
        .expect("the reply must arrive")
        .expect("read the reply");
    assert_eq!(reply[..4], [5, 0, 0, 1], "success, with an IPv4 address");
    let [a, b, c, d, high, low] = [reply[4], reply[5], reply[6], reply[7], reply[8], reply[9]];
    let relay = SocketAddr::from((Ipv4Addr::new(a, b, c, d), u16::from_be_bytes([high, low])));
    assert!(relay.ip().is_loopback(), "{relay}");
    (control, relay)
}

/// A UDP socket on loopback, for the SOCKS5 client's side.
pub async fn client_socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind a client socket")
}

/// The length of the SOCKS5 UDP header that names an IPv4 target.
pub const UDP_HEADER: usize = 10;

/// `payload` behind the SOCKS5 UDP header that names `target`, an IPv4 address: a datagram for an
/// association.
pub fn udp_datagram(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("an IPv4 target");
    };
    let mut datagram = Vec::with_capacity(UDP_HEADER + payload.len());
    datagram.extend_from_slice(&[0, 0, 0, 1]);
    datagram.extend_from_slice(&target.ip().octets());
    datagram.extend_from_slice(&target.port().to_be_bytes());
    datagram.extend_from_slice(payload);
    datagram
}

/// `datagram`, recorded on the wire under [`OBFUSCATION_KEY`], as its receiver unmasks it.
pub fn unmasked(datagram: &[u8]) -> Vec<u8> {
    use serde::Deserialize as _;

    let text = serde::de::value::StrDeserializer::<serde::de::value::Error>::new(OBFUSCATION_KEY);
    let key = volto::config::ObfuscationKey::deserialize(text).expect("a key");
    let mut datagram = datagram.to_vec();
    volto::quic::unmask(&key, &mut datagram);
    datagram
}

/// The SHA-256 fingerprint of `ca` in lowercase hex, without colons.
fn fingerprint(ca: &CertificateDer<'_>) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, ca.as_ref())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A configuration file for a `bauta` in front of the server at `addr` whose certificate is `ca`,
/// with `password` and a SOCKS5 listener on `listen`, on the datapath [`DATAPATH_VARIABLE`] names
/// or else the default.
pub fn config_text(
    addr: SocketAddr,
    ca: &CertificateDer<'_>,
    password: &str,
    listen: &str,
) -> String {
    let datapath = std::env::var(DATAPATH_VARIABLE).ok();
    config_text_on(addr, ca, password, listen, datapath.as_deref())
}

/// [`config_text`] on `datapath`, or on the default for `None`.
pub fn config_text_on(
    addr: SocketAddr,
    ca: &CertificateDer<'_>,
    password: &str,
    listen: &str,
    datapath: Option<&str>,
) -> String {
    let datapath = datapath.map_or_else(String::new, |name| format!("datapath = \"{name}\"\n"));
    format!(
        "[server]\n\
         {datapath}\
         address = \"{}\"\n\
         sni = \"localhost\"\n\
         certificate_sha256 = \"{}\"\n\
         [auth]\n\
         username = \"user1\"\n\
         password = \"{password}\"\n\
         [socks5]\n\
         listen = \"{listen}\"\n\
         {DEBUG_LOG}",
        addr,
        fingerprint(ca),
    )
}

/// Writes `text` to a file in `dir` and returns its path.
pub fn write_config(dir: &TempDir, text: &str) -> std::path::PathBuf {
    let path = dir.path().join("bauta.toml");
    std::fs::write(&path, text).expect("write the configuration");
    path
}

/// Starts a `bauta` in front of `server` that sends `password`.
pub async fn start_bauta(server: &TestServer, password: &str) -> Bauta {
    start_bauta_at(server.addr, &server.ca, password).await
}

/// Starts a `bauta` in front of the server at `addr` whose certificate is `ca`, sending `password`.
pub async fn start_bauta_at(addr: SocketAddr, ca: &CertificateDer<'_>, password: &str) -> Bauta {
    start_bauta_with(
        TempDir::new("bauta"),
        &config_text(addr, ca, password, "127.0.0.1:0"),
    )
    .await
}

/// Starts a `bauta` in front of `server` on `datapath`.
pub async fn start_bauta_on(server: &TestServer, datapath: &str) -> Bauta {
    let text = config_text_on(
        server.addr,
        &server.ca,
        "unused",
        "127.0.0.1:0",
        Some(datapath),
    );
    start_bauta_with(TempDir::new("bauta"), &text).await
}

/// Starts a `bauta` with the configuration `text`, written to a file in `dir`, which the returned
/// value holds.
pub async fn start_bauta_with(dir: TempDir, text: &str) -> Bauta {
    start_bauta_in(&tokio::runtime::Handle::current(), dir, text).await
}

/// [`start_bauta_with`], with the client bound and run on `runtime`, so that its listener, its
/// endpoint and every task it spawns are `runtime`'s.
pub async fn start_bauta_in(runtime: &tokio::runtime::Handle, dir: TempDir, text: &str) -> Bauta {
    let path = write_config(&dir, text);
    let config = Config::load(&path).expect("the configuration loads");
    let client = runtime
        .spawn(Client::bind(config))
        .await
        .expect("the bind ran")
        .expect("bind the client");
    let addr = client.local_addr().expect("the listener's address");
    let (stop, stopped) = oneshot::channel();
    let (quiet, asked) = oneshot::channel();
    let task = runtime.spawn(client.run(
        async move {
            let _ = stopped.await;
        },
        async move {
            match asked.await {
                Ok(requested) => requested,
                Err(_) => std::future::pending().await,
            }
        },
    ));
    Bauta {
        addr,
        stop: Some(stop),
        quiet: Some(quiet),
        task,
        _dir: dir,
    }
}

/// A child process that is killed and reaped when dropped, so a test that fails while it runs
/// leaves no process behind.
pub struct KillOnDrop(pub std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The exit status of `child` once it has exited, or `None` if it is still running after `within`.
pub fn exit_within(
    child: &mut std::process::Child,
    within: std::time::Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + within;
    loop {
        if let Some(status) = child.try_wait().expect("read bauta's state") {
            return Some(status);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
