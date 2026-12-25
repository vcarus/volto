//! The facade over quinn, the QUIC library.
//!
//! Everything the crate takes from quinn, quinn-proto and quinn-udp is named here, and only here
//! (D129). Every other file in `src/` names these items as `quicapi::...`. The integration tests
//! name them as `volto::quicapi::...`, and only `tests/common/` names quinn itself, for quinn's
//! rustls provider, which the test clients and the raw test servers run on. A test in
//! `tests/it_release_assets/` fails on any other file that names quinn.
//!
//! This module re-exports quinn's own types. It does not wrap them, so their behaviour and their
//! documentation are quinn's. What it gives is the inventory: the list below is what an upgrade of
//! quinn has to check, and a renamed or moved item changes one line here.
//!
//! Every public re-export is `#[doc(no_inline)]`. rustdoc would otherwise copy quinn's page for
//! each item into this crate's documentation, and the copies link to pages of quinn's that a build
//! of this crate alone does not have.
//!
//! The provider seams are where an upgrade is felt. They are the traits volto implements and the
//! types their signatures carry: [`AsyncUdpSocket`] in `crate::gate`, in the obfuscation layer of
//! `crate::quic`, in `quic/fec.rs`, in `quic/received.rs`, in the layer that hands quinn one
//! datagram per buffer (`quic/unbatch.rs`), in the client's SOCKS5 UDP relay socket
//! (`client/proxy.rs`) and in the client's Network.framework flows (`quic/nw/socket.rs`),
//! [`UdpPoller`] in those flows, [`congestion::Controller`] in `crate::congestion`, the [`crypto`]
//! traits in `crate::tls`, and [`ConnectionIdGenerator`] in `crate::quic`. A change to one of them
//! breaks its implementor, not this file.
//!
//! [`Connection`] shares its name with `h3api::Connection`, and [`ConnectionError`] with
//! `h3api::ConnectionError`. Neither is renamed here. A file that holds both writes
//! `quicapi::Connection` and `h3api::Connection`.
//!
//! quinn's `VarInt` is quinn's type for error codes and flow-control limits. It is not
//! [`crate::varint`], which is volto's own coding of the frame and capsule headers.

// A connection and its streams: what the HTTP/3 layer, `conn` and the tunnels hold, and the integer
// quinn takes for error codes and limits. `ConnectionStats` is what `Connection::stats` returns,
// which the receive check of `crate::quic` reads.
#[doc(no_inline)]
pub use quinn::{Connection, ConnectionStats, RecvStream, SendStream, VarInt};

// The errors of a connection and of its streams, and the two close frames a `ConnectionError`
// carries. `ReadToEndError` is named only by the integration tests, which read a stream to its end.
#[doc(no_inline)]
pub use quinn::{
    ApplicationClose, ClosedStream, ConnectionClose, ConnectionError, ReadError, ReadExactError,
    ReadToEndError, SendDatagramError, StoppedError, TransportErrorCode, WriteError,
};

// The endpoint, the handshake it accepts, the configuration `crate::quic` builds for both, and the
// runtime that turns a socket into the endpoint's. `crate::quic` implements `Runtime` over quinn's
// own, so that it can end the task of a connection's driver, and `AsyncTimer` is in its signature.
#[doc(no_inline)]
pub use quinn::{
    AsyncTimer, Connecting, Endpoint, EndpointConfig, IdleTimeout, Incoming, MtuDiscoveryConfig,
    Runtime, ServerConfig, TransportConfig, ZeroRttAccepted, default_runtime,
};

// The client side of an endpoint: the configuration `crate::tls::client_config` returns, and the
// error `Endpoint::connect` returns before any packet is sent.
#[doc(no_inline)]
pub use quinn::{ClientConfig, ConnectError};

// Provider seams: the socket the endpoint runs on, which `crate::gate`, the obfuscation layer,
// `quic/unbatch.rs` and `client/proxy.rs` wrap and the client's Network.framework flows implement.
#[doc(no_inline)]
pub use quinn::{AsyncUdpSocket, UdpPoller};

// Provider seams: connection IDs, and the generator `crate::quic::cid` wraps. quinn re-exports
// `ConnectionId` and `ConnectionIdGenerator` and not the other two, so all four come from
// quinn-proto.
#[doc(no_inline)]
pub use quinn_proto::{
    ConnectionId, ConnectionIdGenerator, HashedConnectionIdGenerator, InvalidCid,
};

pub mod udp {
    //! The datagram types of quinn-udp, which a socket under the endpoint reads into and sends
    //! from.

    #[doc(no_inline)]
    pub use quinn::udp::{BATCH_SIZE, RecvMeta, Transmit};

    /// For the tests of `crate::quic::unbatch`, which check that a datagram keeps its ECN bits.
    #[cfg(test)]
    pub(crate) use quinn::udp::EcnCodepoint;
}

pub mod congestion {
    //! The congestion controller seam, and the controllers `crate::quic` offers.
    //!
    //! [`RttEstimator`] sits at quinn-proto's root. It is here because [`Controller::on_ack`] takes
    //! it, and `crate::congestion` reads it.

    #[doc(no_inline)]
    pub use quinn::congestion::{Controller, ControllerFactory, CubicConfig, NewRenoConfig};
    #[doc(no_inline)]
    pub use quinn_proto::RttEstimator;

    /// For `crate::quic`'s tests, which check which controller a connection runs.
    #[cfg(test)]
    pub(crate) use quinn::congestion::{Cubic, NewReno};
}

pub mod crypto {
    //! The crypto seam: the traits and key types `crate::tls` implements.
    //!
    //! [`Side`], [`TransportError`] and [`TransportParameters`] sit at quinn-proto's root and in
    //! its `transport_parameters` module. They are here because the signatures of [`Session`],
    //! [`ServerConfig`] and [`ClientConfig`] carry them. [`ClientConfig::start_session`] also
    //! returns [`super::ConnectError`], which is exported once, at the root.

    #[doc(no_inline)]
    pub use quinn_proto::crypto::{
        ClientConfig, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey,
        ServerConfig, Session, UnsupportedVersion,
    };
    #[doc(no_inline)]
    pub use quinn_proto::transport_parameters::TransportParameters;
    #[doc(no_inline)]
    pub use quinn_proto::{Side, TransportError};

    /// For the tests in `src/` that run quinn's rustls provider on either end of a loopback
    /// connection. The module exists only with the rustls feature the dev-dependency turns on, so
    /// it is never named outside `cfg(test)`.
    #[cfg(test)]
    pub(crate) use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
}

/// A peer's application close with `code` and `reason`, as a connection reports it.
#[cfg(test)]
pub(crate) fn application_closed(code: u32, reason: impl Into<bytes::Bytes>) -> ConnectionError {
    ConnectionError::ApplicationClosed(ApplicationClose {
        error_code: VarInt::from_u32(code),
        reason: reason.into(),
    })
}

/// A peer's transport close with `code` and `reason` and no frame type, as a connection reports it.
#[cfg(test)]
pub(crate) fn transport_closed(
    code: TransportErrorCode,
    reason: impl Into<bytes::Bytes>,
) -> ConnectionError {
    ConnectionError::ConnectionClosed(ConnectionClose {
        error_code: code,
        frame_type: None,
        reason: reason.into(),
    })
}
