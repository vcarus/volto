//! The client's endpoint and what carries its datagrams: a plain UDP socket, or Network.framework
//! flows on macOS, each masked when the client masks, and protected under the mask when the client
//! asks for forward error correction.

use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::sync::watch;

use super::clocks::{Clocks, SystemClocks};
use super::fec::Flows;
#[cfg(target_os = "macos")]
use super::nw;
use super::received::{self, Received};
use super::socket::SocketBuffers;
use super::{obfuscation, transport, unbatch};
use crate::quicapi;

/// A QUIC client endpoint for a server at `server`, or for a server named by a host name when it is
/// `None`, with the client's transport parameters, of which `initial_rtt` is the one a file sets,
/// and `tls`, whose packets `datapath` carries.
///
/// It starts on a [`client_socket`] of `server`'s family, IPv4 for a name, on no interface. It has
/// no SNI gate, which is the server's. Without `obfuscation` the endpoint configuration is quinn's
/// default: the reason the server's differs is the server's (`cid`). With it, every socket under
/// the endpoint is masked, the configuration is the one `obfuscation::Keys::client_endpoint_config`
/// gives, and the connection ID of a first Initial is the one `obfuscation::Keys::first_ids` makes.
///
/// With `fec` as well, every socket is protected under the mask, on one table of flows, and the
/// packets of both ends leave room for the trailer: `transport::client_limits` says how for the
/// client's, and [`endpoint_config`] for the server's. `fec` without `obfuscation` is refused by
/// the configuration, and builds nothing here.
pub(crate) fn client_endpoint(
    server: Option<SocketAddr>,
    tls: quicapi::ClientConfig,
    datapath: Datapath,
    obfuscation: Option<&crate::config::ObfuscationKey>,
    fec: bool,
    initial_rtt: Duration,
    proxy_overhead: u16,
) -> Result<ClientEndpoint> {
    client_endpoint_with_options(ClientEndpointOptions {
        server,
        tls,
        datapath,
        obfuscation,
        fec,
        initial_rtt,
        proxy_overhead,
        clocks: SystemClocks::shared(),
    })
}

/// [`client_endpoint`], whose sockets read `clocks` ([`ClientEndpoint::received`]).
#[cfg(test)]
pub(crate) fn client_endpoint_reading(
    server: Option<SocketAddr>,
    tls: quicapi::ClientConfig,
    datapath: Datapath,
    obfuscation: Option<&crate::config::ObfuscationKey>,
    fec: bool,
    initial_rtt: Duration,
    clocks: Arc<dyn Clocks>,
) -> Result<ClientEndpoint> {
    client_endpoint_with_options(ClientEndpointOptions {
        server,
        tls,
        datapath,
        obfuscation,
        fec,
        initial_rtt,
        proxy_overhead: 0,
        clocks,
    })
}

/// Internal parameter bundle for building a [`ClientEndpoint`].
struct ClientEndpointOptions<'a> {
    server: Option<SocketAddr>,
    tls: quicapi::ClientConfig,
    datapath: Datapath,
    obfuscation: Option<&'a crate::config::ObfuscationKey>,
    fec: bool,
    initial_rtt: Duration,
    proxy_overhead: u16,
    clocks: Arc<dyn Clocks>,
}

fn client_endpoint_with_options(options: ClientEndpointOptions<'_>) -> Result<ClientEndpoint> {
    let ClientEndpointOptions {
        server,
        mut tls,
        datapath,
        obfuscation,
        fec,
        initial_rtt,
        proxy_overhead,
        clocks,
    } = options;
    let bound = Binding {
        ipv6: server.is_some_and(|server| server.is_ipv6()),
        interface: None,
    };
    let keys = obfuscation.map(|key| Arc::new(obfuscation::Keys::new(key)));
    // FEC requires obfuscation; resolve the effective flag once so every MTU calculation agrees.
    let fec = keys.is_some() && fec;
    let upper_bound = transport::client_limits(fec, proxy_overhead).mtu_upper_bound();
    // The bound a framed datagram keeps within: the client's packet upper bound plus the trailer,
    // so `Flows::largest_source` equals the client's packet upper bound even when the 1200-byte
    // QUIC floor clamps `mtu_upper_bound`.
    let largest = usize::from(upper_bound) + if fec { super::fec::TRAILER_LEN } else { 0 };
    let flows = keys
        .as_ref()
        .filter(|_| fec)
        .map(|keys| Flows::new(keys.clone(), largest));
    let sockets = ClientSockets::new(keys, flows, clocks)?;
    let max_udp_payload = (fec || proxy_overhead > 0).then_some(upper_bound);
    let config = endpoint_config(sockets.keys.as_deref(), max_udp_payload)?;
    let socket = sockets.open(bound)?;
    let mut endpoint =
        quicapi::Endpoint::new_with_abstract_socket(config, None, socket, sockets.runtime.clone())
            .context("failed to build the client's QUIC endpoint")?;
    if let Some(keys) = &sockets.keys {
        tls.initial_dst_cid_provider(keys.first_ids());
    }
    tls.transport_config(Arc::new(transport::client_transport_config(
        initial_rtt,
        fec,
        proxy_overhead,
    )?));
    let randomized = sockets.keys.as_ref().map(|_| RandomizedConnect {
        base_tls: tls.clone(),
        initial_rtt,
        fec,
        proxy_overhead,
        initial_mtu_ceiling: upper_bound.min(transport::MAX_RANDOMIZED_INITIAL_MTU),
    });
    endpoint.set_default_client_config(tls);
    let under = Under { endpoint, sockets };
    let path_events = watch::Sender::new(0);
    let carrier = match datapath {
        Datapath::Socket => Carrier::Socket(std::sync::Mutex::new(bound)),
        #[cfg(target_os = "macos")]
        Datapath::NetworkFramework => Carrier::Flows(
            nw::Flows::new(&under, &path_events, server)
                .context("failed to open the client's first Network.framework flow")?,
        ),
        #[cfg(not(target_os = "macos"))]
        Datapath::NetworkFramework => anyhow::bail!("the Network.framework datapath needs macOS"),
    };
    Ok(ClientEndpoint {
        under,
        carrier,
        path_events,
        randomized,
    })
}

/// The endpoint configuration of [`client_endpoint`]: quinn's default without `keys`, the one
/// `obfuscation::Keys::client_endpoint_config` gives with them. When `max_udp_payload` is `Some`,
/// its `max_udp_payload_size` is lowered below 1436 by the FEC and SOCKS5 layers' bytes. That
/// value is the transport parameter that caps the server's packets from the handshake on (RFC 9000
/// section 18.2), so the server's are as small as the client's, and neither direction exceeds the
/// outer path ceiling. quinn sizes the endpoint's receive buffers from the same value; the FEC and
/// SOCKS5 layers read into buffers of their own (`fec::Protected`, `client::proxy`).
fn endpoint_config(
    keys: Option<&obfuscation::Keys>,
    max_udp_payload: Option<u16>,
) -> Result<quicapi::EndpointConfig> {
    let mut config = keys.map_or_else(
        quicapi::EndpointConfig::default,
        obfuscation::Keys::client_endpoint_config,
    );
    if let Some(upper_bound) = max_udp_payload {
        config
            .max_udp_payload_size(upper_bound)
            .context("the client's largest UDP payload")?;
    }
    Ok(config)
}

/// The one place that puts a socket under the client's endpoint: the layer of `unbatch` directly
/// over the socket when the socket joins datagrams, then the mask of `obfuscation` when
/// `[server] obfuscation_key` is set, protecting under it by `fec` when `[server] fec` is set too.
/// A socket that joins no datagrams with no key goes to the endpoint as it is.
///
/// Every socket the endpoint takes comes through it: the first one, the new socket of a retarget
/// ([`Under::socket`]), each Network.framework flow and the socket of the fallback (`nw`). quinn
/// sizes its receive buffers from the first socket alone, and a later one that answered more from
/// `max_receive_segments` would have its joined datagrams cut short; over the layer every socket
/// answers 1, and the mask and `fec` receive one datagram per buffer. Without the key, on a socket
/// that joins no datagrams, it changes nothing that quinn would do: `Endpoint::new` and
/// `Endpoint::rebind` are `runtime.wrap_udp_socket` followed by `new_with_abstract_socket` and
/// `rebind_abstract` (quinn 0.11.12 `src/endpoint.rs`), and this is the same runtime the endpoint
/// runs on.
#[derive(Clone)]
pub(crate) struct ClientSockets {
    runtime: Arc<dyn quicapi::Runtime>,
    keys: Option<Arc<obfuscation::Keys>>,
    /// The one table of flows every socket's layer shares, so a connection keeps its flow when it
    /// moves to another socket.
    flows: Option<Flows>,
    /// What every socket's outermost layer records: see [`ClientEndpoint::received`].
    received: Received,
}

impl ClientSockets {
    /// On quinn's runtime, masking under `keys` if there are any, and protecting the flows of
    /// `flows` under the mask if there are, with the readings of the outermost layer from `clocks`.
    pub(super) fn new(
        keys: Option<Arc<obfuscation::Keys>>,
        flows: Option<Flows>,
        clocks: Arc<dyn Clocks>,
    ) -> Result<Self> {
        let runtime = quicapi::default_runtime()
            .ok_or_else(|| anyhow!("no async runtime is available for the QUIC endpoint"))?;
        Ok(Self {
            runtime,
            keys,
            flows,
            received: Received::new(clocks),
        })
    }

    /// `socket` with the layer of `unbatch` over it if it joins datagrams, then masked if the
    /// client masks, and protected under the mask if it protects, then recorded by `received`.
    pub(super) fn wrap(
        &self,
        socket: Arc<dyn quicapi::AsyncUdpSocket>,
    ) -> Arc<dyn quicapi::AsyncUdpSocket> {
        let socket = unbatch::unbatched(socket);
        let socket: Arc<dyn quicapi::AsyncUdpSocket> = match &self.keys {
            None => socket,
            Some(keys) => Arc::new(obfuscation::Obfuscated::client(
                socket,
                keys.clone(),
                self.flows.clone(),
            )),
        };
        received::recorded(socket, self.received.clone())
    }

    /// A new [`client_socket`] bound as `binding` says, on the runtime, masked if the client masks.
    pub(super) fn open(&self, binding: Binding) -> Result<Arc<dyn quicapi::AsyncUdpSocket>> {
        let socket = client_socket(binding.ipv6, binding.interface)?;
        Ok(self.wrap(self.runtime.wrap_udp_socket(socket)?))
    }
}

/// What carries a client endpoint's packets, as `[server] datapath` names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Datapath {
    /// Network.framework flows (`nw.rs`), on macOS only, and its default.
    #[cfg_attr(target_os = "macos", default)]
    NetworkFramework,
    /// A plain UDP socket, the default everywhere else.
    #[cfg_attr(not(target_os = "macos"), default)]
    Socket,
}

/// As the configuration names it.
impl fmt::Display for Datapath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NetworkFramework => "network-framework",
            Self::Socket => "socket",
        })
    }
}

/// Where the client endpoint's packets go: the server's address, and the interface they are held
/// to, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) remote: SocketAddr,
    pub(crate) interface: Option<NonZeroU32>,
}

/// Per-attempt handshake `initial_mtu` randomization parameters for masked client endpoints.
struct RandomizedConnect {
    /// Base client configuration (TLS + `initial_dst_cid_provider`) cloned per attempt.
    base_tls: quicapi::ClientConfig,
    initial_rtt: Duration,
    fec: bool,
    proxy_overhead: u16,
    initial_mtu_ceiling: u16,
}

/// The client's endpoint, and the one owner of what carries its packets.
pub(crate) struct ClientEndpoint {
    pub(super) under: Under,
    carrier: Carrier,
    /// Advanced by the Network.framework supervisor (`nw`): see [`ClientEndpoint::path_events`].
    path_events: watch::Sender<u64>,
    /// Present when `obfuscation_key` is set, to draw a per-attempt `initial_mtu` in `connect`.
    randomized: Option<RandomizedConnect>,
}

/// What carries a client endpoint's packets, as built.
enum Carrier {
    /// A plain UDP socket, bound as this says.
    Socket(std::sync::Mutex<Binding>),
    /// Network.framework flows (`nw.rs`).
    #[cfg(target_os = "macos")]
    Flows(nw::Flows),
}

impl ClientEndpoint {
    /// Starts a QUIC connection to `addr` with `server_name`. Masked endpoints draw a fresh
    /// `initial_mtu` in `MIN_INITIAL_MTU..=initial_mtu_ceiling` per attempt so Initial datagrams
    /// vary in wire size without affecting 1-RTT DPLPMTUD.
    pub(crate) fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<quicapi::Connecting, quicapi::ConnectError> {
        let Some(randomized) = &self.randomized else {
            return self.under.endpoint.connect(addr, server_name);
        };
        let initial_mtu = crate::jitter::range_u16(
            crate::config::MIN_INITIAL_MTU,
            randomized.initial_mtu_ceiling,
        );
        let mut config = randomized.base_tls.clone();
        config.transport_config(Arc::new(
            transport::client_transport_config_with_initial_mtu(
                randomized.initial_rtt,
                randomized.fec,
                randomized.proxy_overhead,
                initial_mtu,
            ),
        ));
        self.under.endpoint.connect_with(config, addr, server_name)
    }

    /// Has the endpoint's packets go to `target` from now on. The link calls it before each
    /// connection attempt: with the address Surge gives for a server named by a host name, and with
    /// the same address every time for a server given as one, which moves nothing except after a
    /// fallback that could not open its socket (`nw`).
    ///
    /// A plain socket is replaced when `target` has another family or interface, and a
    /// Network.framework flow when it has another address or interface; quinn moves the open
    /// connections to the replacement. A new flow drops every transmit not addressed to its own
    /// target, so after a retarget to another server address a connection still open to the old one
    /// carries nothing more on the Network.framework datapath.
    pub(crate) async fn retarget(&self, target: Target) -> Result<()> {
        match &self.carrier {
            Carrier::Socket(bound) => {
                let mut bound = bound.lock().unwrap_or_else(PoisonError::into_inner);
                let wanted = Binding::of(target);
                if *bound != wanted {
                    self.under.socket(wanted)?;
                    *bound = wanted;
                }
                Ok(())
            }
            #[cfg(target_os = "macos")]
            Carrier::Flows(flows) => flows.retarget(target).await,
        }
    }

    /// What carries the endpoint's packets now: the socket after a fallback from Network.framework.
    pub(crate) fn datapath(&self) -> Datapath {
        match &self.carrier {
            Carrier::Socket(_) => Datapath::Socket,
            #[cfg(target_os = "macos")]
            Carrier::Flows(flows) => flows.datapath(),
        }
    }

    /// The table of flows of forward error correction every socket under the endpoint shares, when
    /// the client asks for it.
    pub(crate) fn fec(&self) -> Option<&Flows> {
        self.under.sockets.flows.as_ref()
    }

    /// How many path events the endpoint has seen: reports of a Network.framework flow under it
    /// that it is ready or viable. The count never moves on a plain socket, which includes the
    /// socket after a fallback.
    pub(crate) fn path_events(&self) -> u64 {
        *self.path_events.borrow()
    }

    /// A receiver that wakes on each path event, for a task that acts on one when it comes.
    pub(crate) fn path_event_receiver(&self) -> watch::Receiver<u64> {
        self.path_events.subscribe()
    }

    /// The count behind [`ClientEndpoint::path_events`], for a test to advance.
    #[cfg(test)]
    pub(crate) fn path_event_counter(&self) -> watch::Sender<u64> {
        self.path_events.clone()
    }

    /// How many datagrams in QUIC's long header form the endpoint has received, over every socket
    /// it has had. A server sends that form only before its 1-RTT keys, so an attempt that reads
    /// the same count at its start and later has received no datagram from the server.
    ///
    /// Each datagram is counted as quinn receives it, over the mask: the client's mask unmasks
    /// every datagram it receives, so a masked server's handshake datagrams count.
    pub(crate) fn handshake_datagrams(&self) -> u64 {
        self.under.sockets.received.long_headers()
    }

    /// What the outermost layer of every socket under the endpoint records (`received`), with the
    /// clocks it reads.
    pub(crate) fn received(&self) -> &Received {
        &self.under.sockets.received
    }

    /// Completes once a socket panic or fatal non-`ConnectionReset` receive error has stopped the
    /// endpoint (`received`).
    pub(crate) async fn stopped(&self) {
        self.under.sockets.received.stopped().await;
    }

    /// Handle for `client::proxy` to open UDP sockets on the endpoint's runtime and move the
    /// endpoint onto a new `AsyncUdpSocket` when a SOCKS5 `UDP ASSOCIATE` opens or renews.
    pub(crate) fn proxy_rebinder(&self) -> ProxyRebinder {
        ProxyRebinder {
            under: self.under.clone(),
            path_events: self.path_events.clone(),
        }
    }
}

/// Moves a [`ClientEndpoint`] onto a new SOCKS5 `UDP ASSOCIATE` socket (`client::proxy`).
#[derive(Clone)]
pub(crate) struct ProxyRebinder {
    under: Under,
    path_events: watch::Sender<u64>,
}

impl ProxyRebinder {
    /// Opens an unconnected UDP socket registered on the endpoint's runtime that can send and
    /// receive datagrams to and from `relay`. When `relay` is on loopback the socket binds to
    /// loopback as well, so nothing off the host can address it.
    pub(crate) fn open_udp(&self, relay: SocketAddr) -> Result<Arc<dyn quicapi::AsyncUdpSocket>> {
        let bind_ip: std::net::IpAddr = match relay {
            SocketAddr::V4(v4) => if v4.ip().is_loopback() {
                std::net::Ipv4Addr::LOCALHOST
            } else {
                std::net::Ipv4Addr::UNSPECIFIED
            }
            .into(),
            SocketAddr::V6(v6) => if v6.ip().is_loopback() {
                std::net::Ipv6Addr::LOCALHOST
            } else {
                std::net::Ipv6Addr::UNSPECIFIED
            }
            .into(),
        };
        let socket = open_client_udp(bind_ip, None, "the SOCKS5 relay UDP socket")?;
        let wrapped = self
            .under
            .sockets
            .runtime
            .wrap_udp_socket(socket)
            .context("failed to register the SOCKS5 relay UDP socket on the runtime")?;
        Ok(wrapped)
    }

    /// Wraps `socket` in the endpoint's mask, FEC and receive-accounting layers and rebinds the
    /// QUIC endpoint to it, advancing `path_events` when `notify` is set.
    pub(crate) fn rebind(
        &self,
        socket: Arc<dyn quicapi::AsyncUdpSocket>,
        notify: bool,
    ) -> Result<()> {
        let wrapped = self.under.sockets.wrap(socket);
        self.under
            .endpoint
            .rebind_abstract(wrapped)
            .context("failed to move the endpoint to the SOCKS5 relay UDP socket")?;
        if notify {
            self.path_events.send_modify(|count| *count += 1);
        }
        Ok(())
    }
}

impl std::ops::Deref for ClientEndpoint {
    type Target = quicapi::Endpoint;

    fn deref(&self) -> &quicapi::Endpoint {
        &self.under.endpoint
    }
}

/// The client's endpoint, and the [`ClientSockets`] that every socket under it goes through.
#[derive(Clone)]
pub(super) struct Under {
    pub(super) endpoint: quicapi::Endpoint,
    pub(super) sockets: ClientSockets,
}

impl Under {
    /// Moves the endpoint to a new [`client_socket`] bound as `binding` says.
    pub(super) fn socket(&self, binding: Binding) -> Result<()> {
        self.endpoint
            .rebind_abstract(self.sockets.open(binding)?)
            .context("failed to move the endpoint to the new socket")
    }
}

/// The family and the interface of a plain socket.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Binding {
    pub(super) ipv6: bool,
    pub(super) interface: Option<NonZeroU32>,
}

impl Binding {
    /// The plain socket that sends to `target`.
    pub(super) fn of(target: Target) -> Self {
        Self {
            ipv6: target.remote.is_ipv6(),
            interface: target.interface,
        }
    }
}

/// A UDP socket for the client, on the wildcard address of IPv6 or of IPv4, asking for the buffer
/// sizes the server's socket asks for by default (D56).
///
/// With `interface`, the socket sends and receives through that interface alone (`IP_BOUND_IF` or
/// `IPV6_BOUND_IF` on macOS), whatever the routing table says. An IPv6 socket takes IPv6 only.
fn client_socket(ipv6: bool, interface: Option<NonZeroU32>) -> Result<std::net::UdpSocket> {
    let bind_ip: std::net::IpAddr = if ipv6 {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    };
    open_client_udp(bind_ip, interface, "the client's UDP socket")
}

/// Opens a port-0 UDP socket on `bind_ip` (IPv6-only when `bind_ip` is IPv6), optionally bound to
/// `interface`, and requests client socket buffer sizes. `kind` names the socket in error contexts.
fn open_client_udp(
    bind_ip: std::net::IpAddr,
    interface: Option<NonZeroU32>,
    kind: &str,
) -> Result<std::net::UdpSocket> {
    use socket2::{Domain, Socket, Type};

    let ipv6 = bind_ip.is_ipv6();
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket =
        Socket::new(domain, Type::DGRAM, None).with_context(|| format!("failed to open {kind}"))?;
    if ipv6 {
        socket
            .set_only_v6(true)
            .with_context(|| format!("failed to make {kind} IPv6 only"))?;
    }
    if interface.is_some() {
        if ipv6 {
            socket.bind_device_by_index_v6(interface)
        } else {
            socket.bind_device_by_index_v4(interface)
        }
        .with_context(|| format!("failed to bind {kind} to its interface"))?;
    }
    socket
        .bind(&SocketAddr::new(bind_ip, 0).into())
        .with_context(|| format!("failed to bind {kind}"))?;
    let socket = std::net::UdpSocket::from(socket);
    SocketBuffers::request_for_client(&socket);
    Ok(socket)
}

/// The index of the network interface called `name`.
#[cfg(target_os = "macos")]
pub(crate) fn interface_index(name: &str) -> Result<NonZeroU32> {
    nix::net::if_::if_nametoindex(name)
        .ok()
        .and_then(NonZeroU32::new)
        .with_context(|| format!("this host has no network interface called {name}"))
}

/// Never called: only macOS accepts a server address that is a host name, which is what an
/// interface is looked up for.
#[cfg(not(target_os = "macos"))]
pub(crate) fn interface_index(name: &str) -> Result<NonZeroU32> {
    anyhow::bail!("looking up the network interface {name} needs macOS")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The outermost layer reads each datagram as quinn does, over the mask: a masked server's
    /// long header counts, though its first byte on the wire has the first bit clear.
    #[tokio::test]
    async fn the_received_layer_counts_over_the_mask() {
        let keys = Arc::new(obfuscation::Keys::derive(
            &[7; crate::config::OBFUSCATION_KEY_LEN],
        ));
        let sockets = ClientSockets::new(Some(keys.clone()), None, SystemClocks::shared())
            .expect("the sockets");
        let socket = sockets
            .open(Binding {
                ipv6: false,
                interface: None,
            })
            .expect("a socket");
        let mut plain = vec![0x55; 64];
        plain[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
        let body = plain.len() - 16;
        // A tail whose keystream starts with the first bit set. The keystream of a long header is
        // what unmasking zeros under that tail gives, and XORed onto the body it masks it.
        let masked = (0..=u8::MAX)
            .find_map(|seed| {
                let mut stream = vec![0; plain.len()];
                stream[body..].fill(seed);
                keys.unmask(&mut stream);
                (stream[0] & 0x80 != 0).then(|| {
                    let mut masked = stream.clone();
                    for (byte, plain) in masked[..body].iter_mut().zip(&plain) {
                        *byte ^= plain;
                    }
                    masked
                })
            })
            .expect("a tail");
        assert_eq!(masked[0] & 0x80, 0, "the first bit is clear on the wire");

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("a sender");
        let port = quicapi::AsyncUdpSocket::local_addr(&*socket)
            .expect("the socket's address")
            .port();
        let to = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        sender.send_to(&masked, to).expect("send");
        let mut buffer = vec![0; 2048];
        let mut metas = [quicapi::udp::RecvMeta::default()];
        let entries = tokio::time::timeout(
            Duration::from_secs(10),
            std::future::poll_fn(|cx| {
                let mut buffers = [std::io::IoSliceMut::new(&mut buffer)];
                quicapi::AsyncUdpSocket::poll_recv(&*socket, cx, &mut buffers, &mut metas)
            }),
        )
        .await
        .expect("the datagram arrives")
        .expect("a receive");
        assert_eq!(entries, 1);
        assert_eq!(buffer[..body], plain[..body], "unmasked");
        assert_eq!(sockets.received.long_headers(), 1);
        assert!(sockets.received.stamps().0.is_none());
    }

    /// Without `fec` a client sends what it did before the layer existed: an initial MTU of 1200
    /// and a search up to 1436. With `fec` or `proxy_overhead` the bound is lowered by those
    /// bytes, and the initial MTU stays at QUIC's floor.
    #[test]
    fn a_client_with_fec_leaves_room_for_the_trailer() {
        for (fec, overhead, upper_bound) in [
            (false, 0, 1436),
            (true, 0, 1422),
            (false, 80, 1356),
            (true, 80, 1342),
            (true, 500, 1200),
        ] {
            let limits = transport::client_limits(fec, overhead);
            assert_eq!(
                (limits.initial_mtu, limits.mtu_upper_bound()),
                (1200, upper_bound)
            );
            let transport = format!(
                "{:?}",
                transport::client_transport_config(Duration::from_millis(150), fec, overhead)
                    .expect("the client transport")
            );
            assert!(transport.contains("initial_mtu: 1200,"), "{transport}");
            assert!(
                transport.contains(&format!("upper_bound: {upper_bound},")),
                "{transport}"
            );
            if fec {
                let keys = Arc::new(obfuscation::Keys::derive(
                    &[7; crate::config::OBFUSCATION_KEY_LEN],
                ));
                let largest =
                    usize::from(limits.mtu_upper_bound()) + super::super::fec::TRAILER_LEN;
                let flows = Flows::new(keys, largest);
                assert_eq!(flows.largest_source(), usize::from(upper_bound));
            }
        }
        let keys = obfuscation::Keys::derive(&[7; crate::config::OBFUSCATION_KEY_LEN]);
        for (keys, fec, overhead, advertised) in [
            (None, false, 0, 1472),
            (Some(&keys), false, 0, 1472),
            (Some(&keys), true, 0, 1422),
            (None, false, 80, 1356),
            (Some(&keys), true, 80, 1342),
        ] {
            let max_udp_payload = (fec || overhead > 0)
                .then(|| transport::client_limits(fec, overhead).mtu_upper_bound());
            let config = format!(
                "{:?}",
                endpoint_config(keys, max_udp_payload).expect("the configuration")
            );
            assert!(
                config.contains(&format!("max_udp_payload_size: {advertised},")),
                "{config}"
            );
        }
    }

    /// Masked `ClientEndpoint::connect` unconditionally installs a per-attempt transport config
    /// with a randomized `initial_mtu` within `MIN_INITIAL_MTU..=initial_mtu_ceiling`.
    #[tokio::test]
    async fn masked_connect_randomizes_initial_mtu_within_ceiling() {
        use std::collections::HashSet;

        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind silent peer");
        let addr = silent.local_addr().expect("silent peer address");
        let (_, client_tls) =
            crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        let b64 = crate::base64::encode(&[9; crate::config::OBFUSCATION_KEY_LEN]);
        let key: crate::config::ObfuscationKey =
            serde::Deserialize::deserialize(serde::de::value::StrDeserializer::<
                serde::de::value::Error,
            >::new(&b64))
            .expect("obfuscation key");
        let endpoint = client_endpoint(
            Some(addr),
            client_tls,
            Datapath::Socket,
            Some(&key),
            false,
            Duration::from_millis(150),
            0,
        )
        .expect("masked client endpoint");
        let ceiling = endpoint
            .randomized
            .as_ref()
            .expect("masked endpoint randomizes initial_mtu")
            .initial_mtu_ceiling;
        assert_eq!(ceiling, transport::MAX_RANDOMIZED_INITIAL_MTU);

        let mut seen_lengths = HashSet::new();
        let mut buf = [0u8; 2048];
        for _ in 0..16 {
            let attempt = endpoint.connect(addr, "localhost").expect("connect");
            let (len, _) = tokio::time::timeout(Duration::from_secs(2), silent.recv_from(&mut buf))
                .await
                .expect("initial datagram arrives")
                .expect("receive initial datagram");
            assert!(
                (usize::from(crate::config::MIN_INITIAL_MTU)..=usize::from(ceiling)).contains(&len),
                "initial datagram length {len} outside {}..={ceiling}",
                crate::config::MIN_INITIAL_MTU
            );
            seen_lengths.insert(len);
            drop(attempt);
        }
        assert!(
            seen_lengths.len() > 1,
            "expected varied initial_mtu across 16 masked attempts, got {seen_lengths:?}"
        );
    }
}

/// The retarget of the plain datapath, and the socket it binds. macOS only, as a server named by a
/// host name is.
#[cfg(all(test, target_os = "macos"))]
mod plain_retarget {
    use super::*;

    fn index(name: &str) -> NonZeroU32 {
        interface_index(name).expect("an interface")
    }

    /// An interface of this host other than `lo0`. Binding a socket to it needs no address on it,
    /// and the test sends nothing.
    fn another_interface() -> NonZeroU32 {
        let lo0 = index("lo0").get();
        nix::net::if_::if_nameindex()
            .expect("the list of interfaces")
            .iter()
            .map(|interface| interface.index())
            .find(|&index| index != lo0)
            .and_then(NonZeroU32::new)
            .expect("a second interface")
    }

    /// A new socket has a new local address: a new port, or the other family for a change of
    /// family. So a local address that stays the same is a socket that stayed. The server's address
    /// alone does not matter to a plain socket.
    #[tokio::test]
    async fn the_socket_is_replaced_when_the_family_or_the_interface_changes() {
        let endpoint = ClientEndpoint {
            under: Under {
                endpoint: quicapi::Endpoint::client("0.0.0.0:0".parse().expect("an address"))
                    .expect("an endpoint"),
                sockets: ClientSockets::new(None, None, SystemClocks::shared()).expect("a runtime"),
            },
            carrier: Carrier::Socket(std::sync::Mutex::new(Binding {
                ipv6: false,
                interface: None,
            })),
            path_events: watch::Sender::new(0),
            randomized: None,
        };
        let (lo0, other) = (index("lo0"), another_interface());
        let v4 = |last| SocketAddr::from(([127, 0, 0, last], 443));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let mut before = endpoint.local_addr().expect("the local address");
        for (remote, interface, replaced) in [
            (v4(1), lo0, true),
            (v4(1), lo0, false),
            (v4(2), lo0, false),
            (v6, lo0, true),
            (v6, lo0, false),
            (v6, other, true),
            (v4(1), other, true),
            (v4(1), lo0, true),
        ] {
            let target = Target {
                remote,
                interface: Some(interface),
            };
            endpoint.retarget(target).await.expect("the retarget");
            let after = endpoint.local_addr().expect("the local address");
            assert_eq!(after.is_ipv6(), remote.is_ipv6(), "{after}");
            assert_eq!(
                after != before,
                replaced,
                "{target:?}: {before} then {after}"
            );
            before = after;
        }
    }

    /// The socket a retarget uses is bound to its interface, and one of IPv6 takes IPv6 only.
    #[test]
    fn the_new_socket_is_bound_to_its_interface() {
        let lo0 = index("lo0");
        let v4 = client_socket(false, Some(lo0)).expect("a socket");
        let v4 = socket2::SockRef::from(&v4);
        assert_eq!(v4.device_index_v4().expect("IP_BOUND_IF"), Some(lo0));

        let v6 = client_socket(true, Some(lo0)).expect("a socket");
        let v6 = socket2::SockRef::from(&v6);
        assert_eq!(v6.device_index_v6().expect("IPV6_BOUND_IF"), Some(lo0));
        assert!(v6.only_v6().expect("IPV6_V6ONLY"));

        let unbound = client_socket(false, None).expect("a socket");
        let unbound = socket2::SockRef::from(&unbound);
        assert_eq!(unbound.device_index_v4().expect("IP_BOUND_IF"), None);
    }
}
