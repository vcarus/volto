//! The client's endpoint and what carries its datagrams: a plain UDP socket, Network.framework
//! flows on Apple platforms, or an in-process [`DatagramTransport`], each masked when the client
//! masks, and protected under the mask when the client asks for forward error correction.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::{Arc, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, ensure};
use tokio::sync::watch;

use super::clocks::{Clocks, SystemClocks};
use super::fec::Flows;
#[cfg(target_vendor = "apple")]
use super::nw;
use super::received::{self, Received};
use super::socket::SocketBuffers;
use super::{obfuscation, transport, unbatch};
use crate::quicapi;

/// Readiness poller for outbound sends on a [`DatagramTransport`].
///
/// Each QUIC connection on an endpoint creates its own poller so concurrent connections (for
/// example, a draining connection after `GOAWAY` alongside its replacement) never clobber one
/// another's waker.
pub trait DatagramPoller: fmt::Debug + Send + Sync {
    /// Polls until the underlying [`DatagramTransport`] can accept a [`try_send`] call.
    ///
    /// [`try_send`]: DatagramTransport::try_send
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// Zero-sized [`DatagramPoller`] that always reports ready, for non-blocking [`DatagramTransport`]
/// implementations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReadyDatagramPoller;

impl DatagramPoller for ReadyDatagramPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Custom datagram carrier under an in-process QUIC client endpoint (D172).
///
/// Implementations carry raw QUIC UDP payloads (already masked and FEC-framed by `volto` when
/// configured) over an arbitrary outer tunnel such as an upstream UDP relay or chained proxy flow,
/// without opening a dummy OS UDP socket or exposing `quinn` types across the crate boundary
/// (D129).
pub trait DatagramTransport: fmt::Debug + Send + Sync + 'static {
    /// Outer framing overhead in bytes deducted from the client's QUIC MTU upper bound and
    /// advertised `max_udp_payload_size` so inner packets never exceed the outer path ceiling.
    fn mtu_overhead(&self) -> u16;

    /// Polls until [`Self::try_send`] can accept a datagram, for transports whose readiness wake
    /// mechanism supports multiple concurrent waiters.
    ///
    /// Transports backed by a single-waiter primitive should override [`Self::create_poller`] so
    /// each QUIC connection owns an independent waker slot.
    fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Creates a per-connection [`DatagramPoller`] for outbound backpressure.
    ///
    /// Return `None` (the default) to fall back to [`Self::poll_send_ready`].
    fn create_poller(&self) -> Option<Pin<Box<dyn DatagramPoller>>> {
        None
    }

    /// Sends one QUIC datagram without blocking, returning `io::ErrorKind::WouldBlock` when the
    /// outer transport's send queue is full.
    fn try_send(&self, datagram: &[u8]) -> io::Result<()>;

    /// Polls for the next inbound QUIC datagram, copying it into `buf` and returning its length.
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
}

impl<T: DatagramTransport + ?Sized> DatagramTransport for Box<T> {
    fn mtu_overhead(&self) -> u16 {
        (**self).mtu_overhead()
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        (**self).poll_send_ready(cx)
    }

    fn create_poller(&self) -> Option<Pin<Box<dyn DatagramPoller>>> {
        (**self).create_poller()
    }

    fn try_send(&self, datagram: &[u8]) -> io::Result<()> {
        (**self).try_send(datagram)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        (**self).poll_recv(cx, buf)
    }
}

/// Default [`DatagramPoller`] delegating to [`DatagramTransport::poll_send_ready`] for
/// `Arc<dyn DatagramTransport>`.
struct DynTransportPoller(Arc<dyn DatagramTransport>);

impl fmt::Debug for DynTransportPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DynTransportPoller").field(&self.0).finish()
    }
}

impl DatagramPoller for DynTransportPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

/// Adapts a [`DatagramPoller`] to `quicapi::UdpPoller`.
struct CustomUdpPoller(Pin<Box<dyn DatagramPoller>>);

impl fmt::Debug for CustomUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CustomUdpPoller").field(&self.0).finish()
    }
}

impl quicapi::UdpPoller for CustomUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_writable(cx)
    }
}

/// Adapts an [`Arc<dyn DatagramTransport>`] to `quicapi::AsyncUdpSocket` with a stable synthetic
/// peer address so rebinding to a replacement transport preserves open QUIC connections.
struct CustomTransportSocket {
    transport: Arc<dyn DatagramTransport>,
    quinn_peer: SocketAddr,
}

impl CustomTransportSocket {
    fn new(transport: Arc<dyn DatagramTransport>, quinn_peer: SocketAddr) -> Self {
        Self {
            transport,
            quinn_peer,
        }
    }
}

impl fmt::Debug for CustomTransportSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomTransportSocket")
            .field("transport", &self.transport)
            .field("quinn_peer", &self.quinn_peer)
            .finish()
    }
}

impl quicapi::AsyncUdpSocket for CustomTransportSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quicapi::UdpPoller>> {
        let poller = self
            .transport
            .create_poller()
            .unwrap_or_else(|| Box::pin(DynTransportPoller(self.transport.clone())));
        Box::pin(CustomUdpPoller(poller))
    }

    fn try_send(&self, transmit: &quicapi::udp::Transmit) -> io::Result<()> {
        match transmit.segment_size {
            Some(seg) if !transmit.contents.is_empty() => {
                for chunk in transmit.contents.chunks(seg.max(1)) {
                    self.transport.try_send(chunk)?;
                }
                Ok(())
            }
            _ => self.transport.try_send(transmit.contents),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [quicapi::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let limit = bufs.len().min(metas.len());
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }
        let first_len =
            std::task::ready!(self.transport.poll_recv(cx, &mut bufs[0]))?.min(bufs[0].len());
        metas[0] = quicapi::udp::RecvMeta {
            addr: self.quinn_peer,
            len: first_len,
            stride: first_len,
            ecn: None,
            dst_ip: None,
        };
        let mut handed = 1;
        while handed < limit {
            match self.transport.poll_recv(cx, &mut bufs[handed]) {
                Poll::Ready(Ok(raw_len)) => {
                    let len = raw_len.min(bufs[handed].len());
                    metas[handed] = quicapi::udp::RecvMeta {
                        addr: self.quinn_peer,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    handed += 1;
                }
                // Deliver already-copied datagrams now; the next driver poll surfaces any error or
                // re-parks on slot 0.
                Poll::Pending | Poll::Ready(Err(_)) => break,
            }
        }
        Poll::Ready(Ok(handed))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0))
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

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
        mode: EndpointMode::Direct { server, datapath },
        tls,
        obfuscation,
        fec,
        initial_rtt,
        proxy_overhead,
        clocks: SystemClocks::shared(),
    })
}

/// Builds a QUIC client endpoint directly over `transport` without opening an OS UDP socket,
/// sizing MTU limits from `transport.mtu_overhead()` and addressing packets to `quinn_peer` (D172).
pub(crate) fn client_endpoint_with_transport(
    transport: Arc<dyn DatagramTransport>,
    quinn_peer: SocketAddr,
    tls: quicapi::ClientConfig,
    obfuscation: Option<&crate::config::ObfuscationKey>,
    fec: bool,
    initial_rtt: Duration,
) -> Result<ClientEndpoint> {
    let proxy_overhead = transport.mtu_overhead();
    client_endpoint_with_options(ClientEndpointOptions {
        mode: EndpointMode::Custom {
            transport,
            quinn_peer,
        },
        tls,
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
        mode: EndpointMode::Direct { server, datapath },
        tls,
        obfuscation,
        fec,
        initial_rtt,
        proxy_overhead: 0,
        clocks,
    })
}

/// How the initial abstract socket and carrier of a [`ClientEndpoint`] are constructed.
enum EndpointMode {
    Direct {
        server: Option<SocketAddr>,
        datapath: Datapath,
    },
    Custom {
        transport: Arc<dyn DatagramTransport>,
        quinn_peer: SocketAddr,
    },
}

/// Internal parameter bundle for building a [`ClientEndpoint`].
struct ClientEndpointOptions<'a> {
    mode: EndpointMode,
    tls: quicapi::ClientConfig,
    obfuscation: Option<&'a crate::config::ObfuscationKey>,
    fec: bool,
    initial_rtt: Duration,
    proxy_overhead: u16,
    clocks: Arc<dyn Clocks>,
}

fn client_endpoint_with_options(options: ClientEndpointOptions<'_>) -> Result<ClientEndpoint> {
    let ClientEndpointOptions {
        mode,
        mut tls,
        obfuscation,
        fec,
        initial_rtt,
        proxy_overhead,
        clocks,
    } = options;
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
    enum CarrierSeed {
        Direct {
            #[cfg(target_vendor = "apple")]
            server: Option<SocketAddr>,
            datapath: Datapath,
            bound: Binding,
        },
        Custom(SocketAddr),
    }

    let (socket, carrier_seed) = match mode {
        EndpointMode::Direct { server, datapath } => {
            let bound = Binding {
                ipv6: server.is_some_and(|server| server.is_ipv6()),
                interface: None,
            };
            (
                sockets.open(bound)?,
                CarrierSeed::Direct {
                    #[cfg(target_vendor = "apple")]
                    server,
                    datapath,
                    bound,
                },
            )
        }
        EndpointMode::Custom {
            transport,
            quinn_peer,
        } => {
            let custom = Arc::new(CustomTransportSocket::new(transport, quinn_peer));
            (sockets.wrap(custom), CarrierSeed::Custom(quinn_peer))
        }
    };
    let endpoint =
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
    let initial_mtu_ceiling = upper_bound.min(transport::MAX_RANDOMIZED_INITIAL_MTU);
    let randomized_ceiling = sockets
        .keys
        .as_ref()
        .filter(|_| initial_mtu_ceiling > crate::config::MIN_INITIAL_MTU)
        .map(|_| initial_mtu_ceiling);
    let connect_config = std::sync::Mutex::new(ConnectConfig {
        base_tls: tls,
        initial_rtt,
        fec,
        proxy_overhead,
        randomized_ceiling,
    });
    let under = Under { endpoint, sockets };
    let path_events = watch::Sender::new(0);
    let carrier = match carrier_seed {
        CarrierSeed::Direct {
            datapath: Datapath::Socket,
            bound,
            ..
        } => Carrier::Socket(std::sync::Mutex::new(bound)),
        #[cfg(target_vendor = "apple")]
        CarrierSeed::Direct {
            server,
            datapath: Datapath::NetworkFramework,
            ..
        } => Carrier::Flows(
            nw::Flows::new(&under, &path_events, server)
                .context("failed to open the client's first Network.framework flow")?,
        ),
        #[cfg(not(target_vendor = "apple"))]
        CarrierSeed::Direct {
            datapath: Datapath::NetworkFramework,
            ..
        } => {
            anyhow::bail!("the Network.framework datapath needs macOS")
        }
        CarrierSeed::Custom(quinn_peer) => Carrier::Custom {
            quinn_peer,
            startup_overhead: proxy_overhead,
        },
    };
    Ok(ClientEndpoint {
        under,
        carrier,
        path_events,
        connect_config,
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
    /// Network.framework flows (`nw.rs`), on Apple platforms only, and their default.
    #[cfg_attr(target_vendor = "apple", default)]
    NetworkFramework,
    /// A plain UDP socket, the default everywhere else.
    #[cfg_attr(not(target_vendor = "apple"), default)]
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

/// Reloadable per-attempt QUIC client configuration, unifying plain and masked randomized-MTU
/// handshakes behind one lock taken once per handshake (D22, D139).
struct ConnectConfig {
    /// Base client configuration (TLS, `initial_dst_cid_provider` when masked, and default
    /// transport configuration).
    base_tls: quicapi::ClientConfig,
    initial_rtt: Duration,
    fec: bool,
    proxy_overhead: u16,
    /// Upper bound for per-attempt `initial_mtu` randomization on masked endpoints, or `None` when
    /// unmasked or clamped to `MIN_INITIAL_MTU`.
    randomized_ceiling: Option<u16>,
}

/// The client's endpoint, and the one owner of what carries its packets.
pub(crate) struct ClientEndpoint {
    pub(super) under: Under,
    carrier: Carrier,
    /// Advanced by the Network.framework supervisor (`nw`): see [`ClientEndpoint::path_events`].
    path_events: watch::Sender<u64>,
    /// Reloadable TLS and transport parameters read once per QUIC handshake (zero packet-path
    /// locks).
    connect_config: std::sync::Mutex<ConnectConfig>,
}

/// What carries a client endpoint's packets, as built.
enum Carrier {
    /// A plain UDP socket, bound as this says.
    Socket(std::sync::Mutex<Binding>),
    /// Network.framework flows (`nw.rs`).
    #[cfg(target_vendor = "apple")]
    Flows(nw::Flows),
    /// Custom in-process [`DatagramTransport`] with fixed synthetic peer and MTU budget.
    Custom {
        quinn_peer: SocketAddr,
        startup_overhead: u16,
    },
}

impl ClientEndpoint {
    /// Starts a QUIC connection to `addr` with `server_name`. Masked endpoints with a ceiling
    /// above `MIN_INITIAL_MTU` draw a fresh `initial_mtu` in `MIN_INITIAL_MTU..=ceiling` per
    /// attempt so Initial datagrams vary in wire size without affecting 1-RTT DPLPMTUD.
    pub(crate) fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<quicapi::Connecting, quicapi::ConnectError> {
        let (mut config, randomized) = {
            let current = self
                .connect_config
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                current.base_tls.clone(),
                current.randomized_ceiling.map(|ceiling| {
                    (
                        current.initial_rtt,
                        current.fec,
                        current.proxy_overhead,
                        ceiling,
                    )
                }),
            )
        };
        if let Some((initial_rtt, fec, proxy_overhead, ceiling)) = randomized {
            let initial_mtu = crate::jitter::range_u16(crate::config::MIN_INITIAL_MTU, ceiling);
            config.transport_config(Arc::new(
                transport::client_transport_config_with_initial_mtu(
                    initial_rtt,
                    fec,
                    proxy_overhead,
                    initial_mtu,
                ),
            ));
        }
        self.under.endpoint.connect_with(config, addr, server_name)
    }

    /// Whether this endpoint masks its wire datagrams (`server.obfuscation_key` set at startup).
    pub(crate) fn is_masked(&self) -> bool {
        self.under.sockets.keys.is_some()
    }

    /// Replaces the TLS and `initial_rtt` configuration for subsequent QUIC handshakes without
    /// affecting active connections (D22). Builds and validates the transport configuration before
    /// mutating state so any error leaves the running endpoint unchanged.
    pub(crate) fn reload(
        &self,
        mut tls: quicapi::ClientConfig,
        initial_rtt: Duration,
    ) -> Result<()> {
        if let Some(keys) = &self.under.sockets.keys {
            tls.initial_dst_cid_provider(keys.first_ids());
        }
        let mut guard = self
            .connect_config
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let transport = Arc::new(transport::client_transport_config(
            initial_rtt,
            guard.fec,
            guard.proxy_overhead,
        )?);
        tls.transport_config(transport);
        guard.base_tls = tls;
        guard.initial_rtt = initial_rtt;
        Ok(())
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
            #[cfg(target_vendor = "apple")]
            Carrier::Flows(flows) => flows.retarget(target).await,
            Carrier::Custom { .. } => Ok(()),
        }
    }

    /// Replaces the custom [`DatagramTransport`] under an endpoint built with
    /// [`client_endpoint_with_transport`], preserving open QUIC connections and advancing
    /// `path_events` when `notify` is set.
    pub(crate) fn rebind_transport(
        &self,
        transport: Arc<dyn DatagramTransport>,
        notify: bool,
    ) -> Result<()> {
        let Carrier::Custom {
            quinn_peer,
            startup_overhead,
        } = self.carrier
        else {
            anyhow::bail!("rebind_transport requires an endpoint built with a DatagramTransport");
        };
        let next_overhead = transport.mtu_overhead();
        ensure!(
            next_overhead <= startup_overhead,
            "replacement transport mtu_overhead ({next_overhead} B) exceeds startup budget \
             ({startup_overhead} B)"
        );
        let socket = Arc::new(CustomTransportSocket::new(transport, quinn_peer));
        self.proxy_rebinder().rebind(socket, notify)
    }

    /// What carries the endpoint's packets now: the socket after a fallback from Network.framework.
    pub(crate) fn datapath(&self) -> Datapath {
        match &self.carrier {
            Carrier::Socket(_) | Carrier::Custom { .. } => Datapath::Socket,
            #[cfg(target_vendor = "apple")]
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
            self.path_events
                .send_modify(|count| *count = count.wrapping_add(1));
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
#[cfg(target_vendor = "apple")]
pub(crate) fn interface_index(name: &str) -> Result<NonZeroU32> {
    nix::net::if_::if_nametoindex(name)
        .ok()
        .and_then(NonZeroU32::new)
        .with_context(|| format!("this host has no network interface called {name}"))
}

/// Never called on non-Apple systems, where interface-name route resolution is not used.
#[cfg(not(target_vendor = "apple"))]
pub(crate) fn interface_index(name: &str) -> Result<NonZeroU32> {
    anyhow::bail!("looking up the network interface {name} needs macOS")
}

#[cfg(test)]
mod tests;
