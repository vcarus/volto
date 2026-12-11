//! The client's endpoint and what carries its datagrams: a plain UDP socket, or Network.framework
//! flows on macOS, each masked when the client masks.

use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};

#[cfg(target_os = "macos")]
use super::nw;
use super::socket::SocketBuffers;
use super::{obfuscation, transport};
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
pub(crate) fn client_endpoint(
    server: Option<SocketAddr>,
    mut tls: quicapi::ClientConfig,
    datapath: Datapath,
    obfuscation: Option<&crate::config::ObfuscationKey>,
    initial_rtt: Duration,
) -> Result<ClientEndpoint> {
    let bound = Binding {
        ipv6: server.is_some_and(|server| server.is_ipv6()),
        interface: None,
    };
    let sockets = ClientSockets::new(obfuscation.map(|key| Arc::new(obfuscation::Keys::new(key))))?;
    let config = sockets.keys.as_deref().map_or_else(
        quicapi::EndpointConfig::default,
        obfuscation::Keys::client_endpoint_config,
    );
    let socket = sockets.open(bound)?;
    let mut endpoint =
        quicapi::Endpoint::new_with_abstract_socket(config, None, socket, sockets.runtime.clone())
            .context("failed to build the client's QUIC endpoint")?;
    tls.transport_config(Arc::new(transport::client_transport_config(initial_rtt)?));
    if let Some(keys) = &sockets.keys {
        tls.initial_dst_cid_provider(keys.first_ids());
    }
    endpoint.set_default_client_config(tls);
    let path_events = Arc::default();
    let carrier = match datapath {
        Datapath::Socket => Carrier::Socket(std::sync::Mutex::new(bound)),
        #[cfg(target_os = "macos")]
        Datapath::NetworkFramework => Carrier::Flows(
            nw::Flows::new(&endpoint, &sockets, &path_events, server)
                .context("failed to open the client's first Network.framework flow")?,
        ),
        #[cfg(not(target_os = "macos"))]
        Datapath::NetworkFramework => anyhow::bail!("the Network.framework datapath needs macOS"),
    };
    Ok(ClientEndpoint {
        endpoint,
        sockets,
        carrier,
        path_events,
    })
}

/// The one place that puts a socket under the client's endpoint, masked by `obfuscation` when
/// `[server] obfuscation_key` is set, and as it is otherwise.
///
/// Every socket the endpoint takes comes through it: the first one, the new socket of a retarget
/// ([`rebind_socket`]), each Network.framework flow and the socket of the fallback (`nw`). Without
/// the key it changes nothing that quinn would do: `Endpoint::new` and `Endpoint::rebind` are
/// `runtime.wrap_udp_socket` followed by `new_with_abstract_socket` and `rebind_abstract` (quinn
/// 0.11.12 `src/endpoint.rs`), and this is the same runtime the endpoint runs on.
#[derive(Clone)]
pub(crate) struct ClientSockets {
    runtime: Arc<dyn quicapi::Runtime>,
    keys: Option<Arc<obfuscation::Keys>>,
}

impl ClientSockets {
    /// On quinn's runtime, masking under `keys` if there are any.
    pub(super) fn new(keys: Option<Arc<obfuscation::Keys>>) -> Result<Self> {
        let runtime = quicapi::default_runtime()
            .ok_or_else(|| anyhow!("no async runtime is available for the QUIC endpoint"))?;
        Ok(Self { runtime, keys })
    }

    /// `socket`, masked if the client masks.
    pub(super) fn wrap(
        &self,
        socket: Arc<dyn quicapi::AsyncUdpSocket>,
    ) -> Arc<dyn quicapi::AsyncUdpSocket> {
        match &self.keys {
            None => socket,
            Some(keys) => Arc::new(obfuscation::Obfuscated::client(socket, keys.clone())),
        }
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

/// The client's endpoint, and the one owner of what carries its packets.
pub(crate) struct ClientEndpoint {
    pub(super) endpoint: quicapi::Endpoint,
    pub(super) sockets: ClientSockets,
    carrier: Carrier,
    /// Advanced by the Network.framework supervisor (`nw`): see [`ClientEndpoint::path_events`].
    path_events: Arc<AtomicU64>,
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
                rebind_socket(
                    &self.endpoint,
                    &self.sockets,
                    &mut bound,
                    Binding::of(target),
                )
            }
            #[cfg(target_os = "macos")]
            Carrier::Flows(flows) => {
                flows
                    .retarget(&self.endpoint, &self.sockets, &self.path_events, target)
                    .await
            }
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

    /// How many path events the endpoint has seen: reports of a Network.framework flow under it
    /// that it is ready or viable. The count never moves on a plain socket, which includes the
    /// socket after a fallback.
    pub(crate) fn path_events(&self) -> u64 {
        self.path_events.load(Ordering::Relaxed)
    }

    /// The count behind [`ClientEndpoint::path_events`], for a test to advance.
    #[cfg(test)]
    pub(crate) fn path_event_counter(&self) -> Arc<AtomicU64> {
        self.path_events.clone()
    }
}

impl std::ops::Deref for ClientEndpoint {
    type Target = quicapi::Endpoint;

    fn deref(&self) -> &quicapi::Endpoint {
        &self.endpoint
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

/// Moves `endpoint` to a new [`client_socket`] bound as `wanted` says, through `sockets`, unless
/// `bound` says its socket is one already.
pub(super) fn rebind_socket(
    endpoint: &quicapi::Endpoint,
    sockets: &ClientSockets,
    bound: &mut Binding,
    wanted: Binding,
) -> Result<()> {
    if *bound != wanted {
        endpoint
            .rebind_abstract(sockets.open(wanted)?)
            .context("failed to move the endpoint to the new socket")?;
        *bound = wanted;
    }
    Ok(())
}

/// A UDP socket for the client, on the wildcard address of IPv6 or of IPv4, asking for the buffer
/// sizes the server's socket asks for by default (D56).
///
/// With `interface`, the socket sends and receives through that interface alone (`IP_BOUND_IF` or
/// `IPV6_BOUND_IF` on macOS), whatever the routing table says. An IPv6 socket takes IPv6 only.
fn client_socket(ipv6: bool, interface: Option<NonZeroU32>) -> Result<std::net::UdpSocket> {
    use socket2::{Domain, Socket, Type};

    let (domain, wildcard) = if ipv6 {
        (Domain::IPV6, std::net::Ipv6Addr::UNSPECIFIED.into())
    } else {
        (Domain::IPV4, std::net::Ipv4Addr::UNSPECIFIED.into())
    };
    let socket =
        Socket::new(domain, Type::DGRAM, None).context("failed to open the client's UDP socket")?;
    if ipv6 {
        socket
            .set_only_v6(true)
            .context("failed to make the client's UDP socket IPv6 only")?;
    }
    if interface.is_some() {
        if ipv6 {
            socket.bind_device_by_index_v6(interface)
        } else {
            socket.bind_device_by_index_v4(interface)
        }
        .context("failed to bind the client's UDP socket to its interface")?;
    }
    socket
        .bind(&SocketAddr::new(wildcard, 0).into())
        .context("failed to bind the client's UDP socket")?;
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
            endpoint: quicapi::Endpoint::client("0.0.0.0:0".parse().expect("an address"))
                .expect("an endpoint"),
            sockets: ClientSockets::new(None).expect("a runtime"),
            carrier: Carrier::Socket(std::sync::Mutex::new(Binding {
                ipv6: false,
                interface: None,
            })),
            path_events: Arc::default(),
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
