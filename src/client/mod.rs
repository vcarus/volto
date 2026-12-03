//! `bauta`, the client (D139): a SOCKS5 listener on loopback that carries
//! each SOCKS5 `CONNECT` as a CONNECT tunnel, and each SOCKS5 UDP
//! association as CONNECT-UDP requests, over one QUIC connection to a
//! `volto` server.
//!
//! * [`config`]: the configuration file.
//! * `socks5`: the SOCKS5 wire format.
//! * `handshake`: one SOCKS5 connection, up to its command.
//! * `link`: the QUIC connection to the server, and its replacement.
//! * `tcp`: one tunnel.
//! * `udp`: one UDP association.

pub mod config;
mod handshake;
mod link;
mod socks5;
mod tcp;
mod udp;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tracing::debug;

use crate::h3api::Fields;
use config::Config;
use link::Link;

/// The pause after a failed accept, so that a listener out of file
/// descriptors does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The SOCKS5 listener and the link behind it.
pub struct Client {
    listener: TcpListener,
    link: Arc<Link>,
    credentials: Arc<Fields>,
}

impl Client {
    /// Binds the SOCKS5 listener and the QUIC endpoint. No connection to the
    /// server is opened until the first request.
    pub async fn bind(config: Config) -> Result<Self> {
        let endpoint = crate::quic::client_endpoint(config.server, config.tls)?;
        let listener = TcpListener::bind(config.listen)
            .await
            .with_context(|| format!("failed to bind socks5.listen = {}", config.listen))?;
        Ok(Self {
            listener,
            link: Arc::new(Link::new(endpoint, config.server, config.sni)),
            credentials: Arc::new(config.credentials),
        })
    }

    /// The address the SOCKS5 listener is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.listener
            .local_addr()
            .context("failed to read the SOCKS5 listener's address")
    }

    /// Serves SOCKS5 clients until `stop` completes, then ends every tunnel
    /// and association, and closes the connection with H3_NO_ERROR.
    pub async fn run(self, stop: impl Future<Output = ()>) {
        let mut tunnels = JoinSet::new();
        tokio::pin!(stop);
        loop {
            tokio::select! {
                () = &mut stop => break,
                accepted = self.listener.accept() => match accepted {
                    Ok((local, _)) => {
                        let link = self.link.clone();
                        let credentials = self.credentials.clone();
                        tunnels.spawn(handshake::serve(local, link, credentials));
                    }
                    Err(error) => {
                        debug!(%error, "accepting a SOCKS5 connection failed");
                        tokio::time::sleep(ACCEPT_PAUSE).await;
                    }
                },
                Some(_) = tunnels.join_next(), if !tunnels.is_empty() => {}
            }
        }
        // The tunnels go first: each holds its connection, and a connection
        // that received GOAWAY is closed by the drop of its last tunnel.
        tunnels.shutdown().await;
        self.link.close().await;
    }
}
