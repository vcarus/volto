//! A `bauta` in front of a [`TestServer`], for the tests of the client.
//!
//! The client's SOCKS5 listener runs in the test's runtime. A test speaks
//! SOCKS5 to it, as Surge does.

use std::net::SocketAddr;

use rustls::pki_types::CertificateDer;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use volto::client::Client;
use volto::client::config::Config;

use super::{TempDir, TestServer};

/// A running `bauta`, stopped when dropped.
pub struct Bauta {
    /// The SOCKS5 listener.
    pub addr: SocketAddr,
    /// Completes `Client::run`'s stop future.
    pub stop: Option<oneshot::Sender<()>>,
    pub task: JoinHandle<()>,
    /// Holds the configuration file.
    _dir: TempDir,
}

impl Drop for Bauta {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The SHA-256 fingerprint of `ca` in lowercase hex, without colons.
fn fingerprint(ca: &CertificateDer<'_>) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, ca.as_ref())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A configuration file for a `bauta` in front of the server at `addr` whose
/// certificate is `ca`, with `password` and a SOCKS5 listener on `listen`.
pub fn config_text(
    addr: SocketAddr,
    ca: &CertificateDer<'_>,
    password: &str,
    listen: &str,
) -> String {
    format!(
        "[server]\n\
         address = \"{}\"\n\
         sni = \"localhost\"\n\
         certificate_sha256 = \"{}\"\n\
         [auth]\n\
         username = \"user1\"\n\
         password = \"{password}\"\n\
         [socks5]\n\
         listen = \"{listen}\"\n\
         [log]\n\
         level = \"debug\"\n",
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

/// Starts a `bauta` in front of the server at `addr` whose certificate is
/// `ca`, sending `password`.
pub async fn start_bauta_at(addr: SocketAddr, ca: &CertificateDer<'_>, password: &str) -> Bauta {
    start_bauta_with(
        TempDir::new("bauta"),
        &config_text(addr, ca, password, "127.0.0.1:0"),
    )
    .await
}

/// Starts a `bauta` with the configuration `text`, written to a file in
/// `dir`, which the returned value holds.
pub async fn start_bauta_with(dir: TempDir, text: &str) -> Bauta {
    let path = write_config(&dir, text);
    let config = Config::load(&path).expect("the configuration loads");
    let client = Client::bind(config).await.expect("bind the client");
    let addr = client.local_addr().expect("the listener's address");
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(client.run(async move {
        let _ = stopped.await;
    }));
    Bauta {
        addr,
        stop: Some(stop),
        task,
        _dir: dir,
    }
}
