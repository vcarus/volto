//! The facade over the HTTP/3 layer.
//!
//! Everything the rest of the crate needs from HTTP/3 is named here, and only here: `conn`, `quic`
//! and the tunnels use `bytes` types, quinn's types through [`crate::quicapi`], and the handful of
//! names below. It is the list of what a proxy asks of HTTP/3, and it is short.
//!
//! The vocabulary of an HTTP message ([`Request`], [`Status`], [`Fields`]) is
//! [`crate::h3::message`]'s, re-exported unwrapped, and so is the one list of connection-specific
//! field names (`CONNECTION_SPECIFIC_FIELDS`), which the tunnels and the client half both judge by.
//! Nothing outside [`crate::h3`] reaches into it, so this module is the whole of what the crate may
//! assume about HTTP/3.
//!
//! Inbound HTTP Datagrams (RFC 9297) are named here too, because the routing they need is *per
//! request stream*: a datagram carries the Quarter Stream ID of the stream it belongs to, so the
//! layer that owns request streams is the layer that can hand it to the right one. A session claims
//! its share with [`Stream::datagrams`] and holds it for as long as it holds the
//! [`DatagramReceiver`] (D79). On the server, sending is the one half that stays outside:
//! `tunnel::udp` writes datagrams straight onto the `quicapi::Connection` it already holds for the
//! send-buffer and datagram-size questions it asks. The client half sends through a
//! `DatagramSender`.
//!
//! [`DATA_HEADER_ROOM`] is the one number about frame layout a caller needs: the TCP relay leaves
//! that many bytes in front of each read, and [`Writer::send_data_in_place`] writes the DATA frame
//! header there. What the header holds stays inside [`crate::h3`].
//!
//! [`ANSWER_ROOM`] is the room this layer adds to a connection's send window while an answer or a
//! split stream's first small DATA frame is being admitted (D136). It is named here so that the
//! documentation of `quic::SEND_WINDOW` can state the bound with it.
//!
//! [`varint`] turns a [`Code`] into the QUIC error code that carries it, for a caller that closes a
//! connection or a stream through quinn directly, as the client does when it closes its endpoint.
//!
//! The layer has two halves. [`Connection`] is the server half, which the proxy uses.
//! [`ClientConnection`] is the client half, which sends classic and extended CONNECT requests. A
//! client request's [`Writer`] is handed out before its response, and [`PendingResponse::response`]
//! turns the response into a [`ConnectResponse`]. An extended CONNECT request comes as an
//! `ExtendedConnect`, with its datagrams. [`Writer`], [`Reader`], [`PeerSettings`],
//! [`DatagramReceiver`] and the error types are the same types on both halves.
//!
//! [`Violation`] is what this endpoint ended a stream or the connection for, the payload of
//! [`StreamError::Local`] and [`ConnectionError::Local`]. A caller reads its [`Violation::code`] to
//! tell one such ending from another.

pub use crate::h3::answers::ANSWER_ROOM;
pub(crate) use crate::h3::client::ExtendedConnect;
pub use crate::h3::client::{
    ClientConnection, ConnectResponse, PendingResponse, refused_after_goaway,
};
pub use crate::h3::connection::{
    Closer, Connection, DatagramDrops, DatagramReceiver, DriverWaker, DropCounts, PeerSettings,
};
pub use crate::h3::error::{Code, ConnectionError, StreamError, Violation};
#[cfg(kani)]
pub(crate) use crate::h3::frame::{DATA as FRAME_DATA, HEADERS as FRAME_HEADERS, put_header};
pub use crate::h3::frame::{DATA_HEADER_ROOM, READ_AHEAD_CHUNKS};
/// RFC 7541 Appendix B Huffman decoder and encoder for the `huffman` fuzz oracle (D78).
#[doc(hidden)]
pub use crate::h3::huffman::{
    decode as huffman_decode, encode_with_padding as huffman_encode_with_padding,
};
#[cfg(any(test, doc))]
pub(crate) use crate::h3::message::CONNECTION_SPECIFIC_FIELDS;
pub use crate::h3::message::{FieldValue, Fields, Method, Request, Status};
pub use crate::h3::settings::Extensions;
#[cfg(kani)]
pub(crate) use crate::h3::settings::InlineSeen as SettingsInlineSeen;
pub use crate::h3::stream::{Reader, Resolver, RespondError, Stream, Writer};
pub use crate::h3::{MAX_FIELD_SECTION_SIZE, varint};

/// Connection close code used when a peer exhausts its authentication attempts.
///
/// It closes the whole connection rather than a stream. The code is `H3_REQUEST_REJECTED` (0x10b),
/// which is our own choice for this close, so the peer reads a registered HTTP/3 code in the
/// CONNECTION_CLOSE frame.
pub const AUTH_FAILURE_LIMIT_CODE: Code = Code::H3_REQUEST_REJECTED;

/// The code of the peer's RESET_STREAM or STOP_SENDING, if this error is one of the two.
///
/// Both arrive as the same `RemoteTerminate`: a read meets the reset, and a write or
/// `Writer::stopped` meets the STOP_SENDING. The TCP tunnel and the UDP session rely on the second
/// when they report that the client stopped reading.
pub fn peer_reset_code(error: &StreamError) -> Option<u64> {
    match error {
        StreamError::RemoteTerminate { code, .. } => Some(code.value()),
        _ => None,
    }
}

/// For the TCP tunnel's tests, which drive its setup and its two pumps over a live request stream.
#[cfg(test)]
pub(crate) use crate::h3::stream::{read_stream, tunnel_halves};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_reset_is_told_apart_from_every_other_failure() {
        assert_eq!(
            peer_reset_code(&StreamError::RemoteTerminate {
                code: Code::H3_CONNECT_ERROR
            }),
            Some(0x10f)
        );
        assert_eq!(
            peer_reset_code(&StreamError::Connection(ConnectionError::Timeout)),
            None
        );
    }

    /// The close code is a number the peer reads, so its value on the wire is pinned here rather
    /// than left to the name it is defined by.
    #[test]
    fn the_auth_failure_close_code_is_the_one_documented() {
        assert_eq!(AUTH_FAILURE_LIMIT_CODE.value(), 0x10b);
    }
}
