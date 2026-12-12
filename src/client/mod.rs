//! `bauta`, the client (D139): a SOCKS5 listener on loopback that carries each SOCKS5 `CONNECT` as
//! a CONNECT tunnel, and each SOCKS5 UDP association as CONNECT-UDP requests, over one QUIC
//! connection to a `volto` server.
//!
//! * `as_client`: the HTTP/3 errors as the client's log tells them.
//! * [`config`]: the configuration file.
//! * `socks5`: the SOCKS5 wire format.
//! * `handshake`: one SOCKS5 connection, up to its command.
//! * `link`: the QUIC connection to the server, and its replacement.
//! * `quiet`: when the tunnels last relayed anything, for the stop at a quiet moment.
//! * `surge`: what the client asks Surge when the server's address is a name.
//! * `tcp`: one tunnel.
//! * `udp`: one UDP association.

mod as_client;
pub mod config;
mod handshake;
mod link;
mod quiet;
#[doc(hidden)]
pub mod socks5;
mod surge;
mod tcp;
mod udp;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::h3api::Fields;
use config::Config;
use link::Link;
use quiet::Activity;

/// `bauta`'s own version, which follows Semantic Versioning.
///
/// It moves independently of the crate's version, which is the server's. It is never sent to the
/// server.
pub const VERSION: &str = "0.5.1";

/// The pause after a failed accept, so that a listener out of file descriptors does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The most UDP flows the client keeps open at once, over every association together.
///
/// Each flow holds one request stream and one tunnel on the server until it ends, and the TCP
/// tunnels need both as well. A `volto` server allows 256 tunnels on one connection by default
/// (`limits.max_targets_per_conn`) and 1024 streams (`limits.max_streams_bidi`). 128 is half of the
/// smaller, so with the server's defaults the flows leave at least 128 tunnels for `CONNECT`. It is
/// still far more targets than most programs use at once: a resolver, a game server or a QUIC
/// server is one each.
///
/// A server whose limit is 128 or lower can still be filled by flows. Until flows end, a new
/// `CONNECT` then waits up to the client's idle timeout of 30 s for a stream and is reset, or is
/// refused with 503 and reset.
pub const MAX_UDP_FLOWS: usize = 128;

/// The SOCKS5 listener and the link behind it.
pub struct Client {
    listener: TcpListener,
    link: Arc<Link>,
    credentials: Arc<Fields>,
}

impl Client {
    /// Logs the configuration's warnings, then binds the SOCKS5 listener and the QUIC endpoint, and
    /// logs the listener's address. No connection to the server is opened until the first request.
    ///
    /// The client's own lines are written here, under the `volto` target, so that every log filter
    /// the configuration accepts keeps them.
    pub async fn bind(config: Config) -> Result<Self> {
        for warning in &config.warnings {
            warn!(log_id = "9yb31u25", "{warning}");
        }
        // A name has no address until an attempt asks Surge, and each attempt then retargets the
        // endpoint to the answer.
        let server = match config.server {
            config::Address::Ip(address) => Some(address),
            config::Address::Name { .. } => None,
        };
        let obfuscation = config.obfuscation_key.is_some();
        let endpoint = crate::quic::client_endpoint(
            server,
            config.tls,
            config.datapath,
            config.obfuscation_key.as_ref(),
            config.fec.is_some(),
            config.initial_rtt,
        )?;
        let listener = TcpListener::bind(config.listen)
            .await
            .with_context(|| format!("failed to bind socks5.listen = {}", config.listen))?;
        let client = Self {
            listener,
            link: Arc::new(Link::new(
                endpoint,
                config.server,
                config.sni,
                &config.credentials,
                config.fec,
            )),
            credentials: Arc::new(config.credentials),
        };
        info!(
            log_id = "rsrl181d",
            version = VERSION,
            listen = %client.local_addr()?,
            // Whether every datagram to the server is masked.
            obfuscation,
            // Whether the client asks the server for forward error correction.
            fec = config.fec.is_some(),
            "bauta is listening for SOCKS5 clients"
        );
        Ok(client)
    }

    /// The address the SOCKS5 listener is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.listener
            .local_addr()
            .context("failed to read the SOCKS5 listener's address")
    }

    /// Serves SOCKS5 clients until it stops, then closes every connection with H3_NO_ERROR and ends
    /// every tunnel and association.
    ///
    /// It stops when `stop` completes. Once `quiet` has completed with a time, it also stops at the
    /// first moment when no SOCKS5 connection is open, or when nothing has been relayed in either
    /// direction for that time. An accepted SOCKS5 connection counts as a relay at its accept.
    pub async fn run(self, stop: impl Future<Output = ()>, quiet: impl Future<Output = Duration>) {
        let mut tunnels = JoinSet::new();
        let activity = Arc::new(Activity::new());
        let mut asked = None;
        tokio::pin!(stop, quiet);
        loop {
            tokio::select! {
                () = &mut stop => break,
                silence = &mut quiet, if asked.is_none() => {
                    info!(
                        log_id = "wqym29sy",
                        quiet_secs = silence.as_secs(),
                        "bauta stops when its tunnels have been quiet"
                    );
                    activity.watch();
                    asked = Some(silence);
                }
                // Polled only once asked, so the default is never waited for.
                () = activity.quiet_for(asked.unwrap_or_default()), if asked.is_some() => break,
                accepted = accept(&self.listener) => match accepted {
                    Ok(local) => {
                        activity.touch();
                        let link = self.link.clone();
                        let credentials = self.credentials.clone();
                        tunnels.spawn(handshake::serve(local, link, credentials, activity.clone()));
                    }
                    Err(error) => {
                        debug!(%error, "accepting a SOCKS5 connection failed");
                        tokio::time::sleep(ACCEPT_PAUSE).await;
                    }
                },
                Some(_) = tunnels.join_next(), if !tunnels.is_empty() => {}
            }
            if asked.is_some() && tunnels.is_empty() {
                break;
            }
        }
        // The connections close before any task is aborted. An aborted task drops its request
        // stream, and on an open connection that drop finishes the stream: the server would pass a
        // clean end to the target, and a UDP flow could leave half a capsule followed by a FIN.
        self.link.close();
        tunnels.shutdown().await;
        self.link.closed().await;
        info!(log_id = "9fl3u4f6", "bauta stopped");
    }
}

/// Accepts one SOCKS5 connection, and turns off Nagle's algorithm on it.
///
/// A response reaches the client in several pieces of stream data, and each piece is written to the
/// SOCKS5 client as it arrives. With Nagle's algorithm on, the kernel holds a piece back until the
/// SOCKS5 client acknowledges the piece before it. That client has nothing to send, so its kernel
/// delays the acknowledgement, by 40 ms on Linux.
///
/// A failure to set the option is logged and the connection is served, as the server does for its
/// target sockets. The option decides when bytes leave, not which bytes leave.
///
/// It is cancel safe, as [`TcpListener::accept`] is.
async fn accept(listener: &TcpListener) -> io::Result<TcpStream> {
    let (local, _) = listener.accept().await?;
    if let Err(error) = local.set_nodelay(true) {
        debug!(%error, "failed to set TCP_NODELAY on a SOCKS5 connection");
    }
    Ok(local)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::net::{TcpListener, TcpStream};

    use super::{VERSION, accept};

    #[tokio::test]
    async fn an_accepted_connection_has_nagle_off() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a listener");
        let _client = TcpStream::connect(listener.local_addr().expect("an address"))
            .await
            .expect("a connection");
        let local = accept(&listener).await.expect("an accepted connection");
        assert!(local.nodelay().expect("the option reads back"));
    }

    #[test]
    fn version_is_three_numbers_without_leading_zeros() {
        let parts: Vec<&str> = VERSION.split('.').collect();
        assert_eq!(parts.len(), 3, "{VERSION}");
        for part in parts {
            assert!(
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
                "{VERSION}"
            );
            assert!(part == "0" || !part.starts_with('0'), "{VERSION}");
        }
    }
}
