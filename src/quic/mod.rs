//! The QUIC endpoints: the server's, with its accept loop and the closing line of each connection,
//! and the client's, with what carries its datagrams. The transport parameters of both are in
//! `transport`, and the state a connection carries before it authenticates is in `unauthenticated`.

mod cid;
mod client;
pub(crate) mod clocks;
mod close;
pub(crate) mod drivers;
pub(crate) mod fec;
#[cfg(any(target_vendor = "apple", test))]
pub(crate) mod nw;
#[cfg(kani)]
pub(crate) mod obfuscation;
#[cfg(not(kani))]
mod obfuscation;
mod received;
mod reload;
pub(crate) mod roster;
mod server;
mod socket;
mod status;
mod transport;
pub(crate) mod unauthenticated;
mod unbatch;

#[cfg(test)]
pub(crate) use client::client_endpoint_reading;
pub(crate) use client::{
    ClientEndpoint, Datapath, ProxyRebinder, Target, client_endpoint,
    client_endpoint_with_transport, interface_index,
};
#[doc(hidden)]
pub use client::{DatagramPoller, DatagramTransport, ReadyDatagramPoller};
pub(crate) use close::client_ending;
#[doc(hidden)]
pub use fec::{FecFlow, FecReceiving, FecRoom, fec_messages};
#[doc(hidden)]
pub use obfuscation::Unmasking;
#[cfg(test)]
pub(crate) use received::Stamps;
#[cfg(kani)]
pub(crate) use received::forms as received_forms;
pub(crate) use received::{Gap, Received};
pub use reload::ReloadHandle;
pub use server::Server;
pub use socket::FD_HEADROOM;
#[cfg(kani)]
pub(crate) use socket::{fd_budget, socket_buffer_was_capped_with};
pub(crate) use status::Refusals;
pub use status::{REFUSAL_SUMMARY_PERIOD, StatusHandle};
#[cfg(kani)]
pub(crate) use status::{is_crypto_error, is_crypto_error_raw};
pub use transport::{
    BLACK_HOLE_COOLDOWN, CONNECTION_RECEIVE_WINDOW, INITIAL_BIDI_STREAMS,
    INITIAL_CONNECTION_RECEIVE_WINDOW, MASKED_STREAM_RECEIVE_WINDOW, MAX_PEER_UNI_STREAMS,
    SEND_WINDOW, STREAM_RECEIVE_WINDOW,
};
pub(crate) use transport::{
    CLIENT_CONNECTION_RECEIVE_WINDOW, CLIENT_IDLE_TIMEOUT, CLIENT_KEEP_ALIVE_MAX,
    CLIENT_KEEP_ALIVE_MIN, CLIENT_STREAM_RECEIVE_WINDOW, MAX_RANDOMIZED_INITIAL_MTU,
    admit_configured_streams, client_limits,
};
pub(crate) use unauthenticated::{AuthGate, MarkOutcome};
pub use unauthenticated::{
    UNACCEPTED_BUFFER, UNACCEPTED_BUFFER_TOTAL, UNACCEPTED_CONNECTIONS,
    UNAUTHENTICATED_CLOSING_PERIOD, UNAUTHENTICATED_DATAGRAM_CHARGE, UNAUTHENTICATED_FRAME_CHARGE,
    UNAUTHENTICATED_RECEIVE_BUDGET, UNAUTHENTICATED_RECEIVE_FLOOR, UNAUTHENTICATED_RECEIVE_TOTAL,
};
#[cfg(any(test, kani))]
pub(crate) use unbatch::Held;
pub(crate) use unbatch::unbatched;

// For `nw`, and for the tests of `obfuscation`, which name them through here.
#[cfg(any(target_vendor = "apple", test))]
use client::Binding;
#[cfg(target_vendor = "apple")]
use client::Under;

/// Read-only operational budgets derived purely from a [`crate::config::Config`] without binding
/// any socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivedBudgets {
    /// File descriptors needed for every connection at its tunnel quota plus [`FD_HEADROOM`].
    pub fd_budget: u64,
    /// Blocking thread pool size reserved for name resolution.
    pub resolver_blocking_threads: usize,
    /// Per-connection unanswered UDP packet budget (`0` when disabled).
    pub unanswered_udp_connection_budget: u64,
    /// Bidirectional stream allowance before authentication.
    pub pre_auth_bidi_streams: u32,
    /// Bidirectional stream allowance after authentication.
    pub authenticated_bidi_streams: u32,
    /// Connection receive window before authentication, in bytes.
    pub pre_auth_connection_receive_window_bytes: u64,
    /// Connection receive window after authentication, in bytes.
    pub authenticated_connection_receive_window_bytes: u64,
    /// Per-stream receive window for unmasked connections, in bytes ([`STREAM_RECEIVE_WINDOW`]).
    pub stream_receive_window_bytes: u64,
    /// Per-stream receive window for connections admitted by `server.obfuscation_key`, in bytes
    /// ([`MASKED_STREAM_RECEIVE_WINDOW`]), or `None` when `server.obfuscation_key` is unset.
    pub masked_stream_receive_window_bytes: Option<u64>,
    /// Aggregate outbound send window per connection, in bytes.
    pub send_window_bytes: u64,
    /// Per-connection pre-authentication receive budget, in bytes.
    pub pre_auth_connection_receive_budget_bytes: u64,
    /// Endpoint-wide pre-authentication receive budget, in bytes.
    pub pre_auth_endpoint_receive_budget_bytes: u64,
}

impl DerivedBudgets {
    /// Computes the server's derived operational budgets from `config`.
    pub fn from_config(config: &crate::config::Config) -> Self {
        let masked_stream_receive_window_bytes = config
            .server
            .obfuscation_key
            .is_some()
            .then(|| MASKED_STREAM_RECEIVE_WINDOW.into_inner());
        Self {
            fd_budget: socket::fd_budget(
                config.limits.max_connections,
                config.limits.max_targets_per_conn,
            ),
            resolver_blocking_threads: crate::net::blocking_pool_size(
                config.limits.max_connections,
            ),
            unanswered_udp_connection_budget: u64::from(
                config
                    .security
                    .unanswered_packet_budget
                    .saturating_mul(crate::tunnel::CONNECTION_UNANSWERED_MULTIPLIER),
            ),
            pre_auth_bidi_streams: transport::initial_bidi_streams(&config.limits),
            authenticated_bidi_streams: config.limits.max_streams_bidi,
            pre_auth_connection_receive_window_bytes: INITIAL_CONNECTION_RECEIVE_WINDOW
                .into_inner(),
            authenticated_connection_receive_window_bytes: CONNECTION_RECEIVE_WINDOW.into_inner(),
            stream_receive_window_bytes: STREAM_RECEIVE_WINDOW.into_inner(),
            masked_stream_receive_window_bytes,
            send_window_bytes: SEND_WINDOW,
            pre_auth_connection_receive_budget_bytes: UNAUTHENTICATED_RECEIVE_BUDGET,
            pre_auth_endpoint_receive_budget_bytes: UNAUTHENTICATED_RECEIVE_TOTAL,
        }
    }
}

/// How [`Server::run`] or [`crate::client::Client::run`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "an endpoint that stopped on its own is a failure the caller has to report"]
pub enum Stopped {
    /// The shutdown trigger (or quiet stop) fired, and the drain ran.
    Shutdown,
    /// The QUIC endpoint stopped while the shutdown trigger had not fired.
    ///
    /// quinn's endpoint driver ends when the socket's receive call returns any error but
    /// `ConnectionReset` (quinn 0.11 `src/endpoint.rs`: `State::drive_recv`,
    /// `Drop for EndpointDriver`, `Accept::poll`). On the server `quinn::Endpoint::accept` returns
    /// `None` from then on; on `bauta` the client socket boundary signals endpoint loss. No
    /// connection can be accepted or served after that, and the caller has to end the process with
    /// an error so the service manager or Surge starts it again (D124, D161).
    EndpointLost,
}

/// Unmasks `datagram` in place as `bauta` and the server unmask what they receive under `key`
/// (`obfuscation`), for the tests that read the wire between them. Nothing in the crate calls it.
#[doc(hidden)]
pub fn unmask(key: &crate::config::ObfuscationKey, datagram: &mut [u8]) {
    obfuscation::Keys::new(key).unmask(datagram);
}

/// The flow number in the trailer of `datagram`, as it is on the wire, under `key` (`fec`), when
/// it reads as a source's, or `None`, for the tests that read the wire between `bauta` and the
/// server. The trailer is added under the mask, so it is read before any unmasking. Its check is
/// under the flow's own keys, which the wire does not show, so a datagram without a trailer reads
/// as a source about once in 2^27. Nothing in the crate calls it.
#[doc(hidden)]
pub fn fec_flow(key: &crate::config::ObfuscationKey, datagram: &[u8]) -> Option<u16> {
    fec::flow_of(&obfuscation::Keys::new(key), datagram)
}

#[cfg(test)]
pub(crate) mod tests;
