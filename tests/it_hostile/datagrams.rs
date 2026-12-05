// ---------------------------------------------------------------------------
// l3: datagrams nobody can own
// ---------------------------------------------------------------------------

use super::*;

/// Two datagrams no session could ever claim, and the answer to both is silence.
///
/// The first arrives before the peer has sent SETTINGS at all -- this server does
/// not gate *receipt* on the peer's settings, so what saves it is the routing
/// table being empty rather than any check. The second names a live TCP tunnel:
/// only a CONNECT-UDP session claims a Quarter Stream ID (D79), so a tunnel can
/// never be fed datagrams however precisely they are addressed. Both are above
/// every claimed id, so both are held for a session that might still claim
/// them (D114), and dropped when their hold time ends; neither reaches anything.
///
/// Dropping is the whole behaviour. What would be wrong is a connection error --
/// RFC 9297 §2.1 keeps those for a Quarter Stream ID that cannot name a stream at
/// all, which `it_udp` pins -- or a datagram coming back.
#[tokio::test]
async fn datagrams_no_session_can_own_are_dropped() {
    let server = TestServer::start().await;

    // Before SETTINGS: a raw QUIC connection with no control stream on it yet.
    let (_endpoint, connection) = connect_quic(&server).await;
    send_udp_payload(&connection, 4321, b"for nobody");
    still_serving(&connection).await;
    assert!(
        connection.close_reason().is_none(),
        "a datagram for no session is dropped, not answered with a close"
    );

    // Addressed to a TCP tunnel, which never enters the routing table.
    let echo = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let mut tunnel = open_tcp_tunnel(&mut client, &echo.to_string()).await;

    let quarter_stream_id = datagram::quarter_stream_id(tunnel.id());
    send_udp_payload(&client.quic, quarter_stream_id, b"not a UDP session");

    assert!(
        tokio::time::timeout(Duration::from_millis(300), client.quic.read_datagram())
            .await
            .is_err(),
        "a datagram for a TCP tunnel must not be answered"
    );

    // And the tunnel itself never noticed.
    echoes(&mut tunnel, b"payload").await;
}
