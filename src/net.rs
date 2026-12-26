//! Socket helpers: name resolution and UDP socket setup.
//!
//! Resolution is deliberately explicit rather than left to `TcpStream::connect`'s implicit lookup.
//! Two later requirements depend on seeing the resolved addresses:
//!
//! * RFC 9298 §3.1 requires a CONNECT-UDP request to be resolved *before* the 2xx response is sent.
//! * The destination ACL ([`crate::policy`]) can only filter what it can see.
//!
//! A lookup can ask for one address family. With `ip_family_preference` at `ipv4` or `ipv6`, a
//! tunnel's name is looked up in the preferred family first
//! ([`ConnectionResolver::lookup_family`]), so the C library sends one query of that family and the
//! tunnel waits for that answer alone. The other family's lookup ([`OtherFamily`]) starts at the
//! same moment when the connection has a lookup slot to spare, and otherwise only when a tunnel
//! needs it: when the preferred family gave no usable address, or when every preferred address
//! failed to connect. With `system`, a name is one lookup of both families through `std`, as
//! `TcpStream::connect` would make it. Every lookup takes a slot of the D90 budget and holds it
//! until the resolver returns.

mod host;
mod resolve;

#[cfg(test)]
pub(crate) use host::holds_address;
pub(crate) use host::{AddressProber, connected_udp_socket};
pub use host::{fd_limits, max_open_files};
#[cfg(test)]
pub(crate) use resolve::StandIn;
#[cfg(kani)]
pub(crate) use resolve::reserved_lookups;
pub use resolve::{
    BURST_LOOKUPS, ConnectionResolver, Family, OtherFamily, ResolverBudget, SHARED_LOOKUPS,
    blocking_pool_size,
};
pub(crate) use resolve::{is_no_data, literal};
