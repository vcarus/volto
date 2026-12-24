//! Connection-level HTTP/3 session authentication and RFC 9114 §4.4 response order for `bauta`.

use common::bauta::{associate, client_socket, start_bauta, udp_datagram};
use common::{
    ALLOW_PRIVATE, H3Client, SharedBuffer, TIMEOUT, TestServer, auth_section, client_endpoint,
    closed_address, finish_connect, spawn_echo_target, spawn_udp_echo_target,
};
use volto::h3api::{
    ClientConnection, Code, Extensions, FieldValue, Fields, Method, Request, Status, StreamError,
};

use super::*;

/// Sends a classic CONNECT with `fields` to `authority` on `client` and returns its stream.
async fn send_connect(
    client: &mut H3Client,
    authority: &str,
    fields: Fields,
) -> common::ClientStream {
    let mut request = Request::new(Method::Connect);
    request.authority = Some(authority.into());
    request.fields = fields;
    client
        .send
        .send_request(request)
        .await
        .expect("send CONNECT")
}

/// Basic credentials for `user1:s3cret`.
fn basic_creds() -> Fields {
    let mut fields = Fields::new();
    fields.append(
        "proxy-authorization",
        FieldValue::from_static("Basic dXNlcjE6czNjcmV0"),
    );
    fields
}

/// With `[server] session_auth = true` and `[limits] answer_before_connect = true`:
///
/// 1. `bauta` authenticates on its first tunnel and omits `proxy-authorization` on later TCP
///    CONNECT and CONNECT-UDP streams of the same connection;
/// 2. a failed TCP connect through `bauta` returns `502` (logged as `refused with 502`) rather
///    than an early `200` followed by a stream reset;
/// 3. a plain HTTP/3 client that does not advertise `SETTING_VOLTO_SESSION = 1` still gets `407`
///    on a credential-less second stream and still gets an early `200` + `H3_CONNECT_ERROR` reset
///    on a refused TCP port (D139 extension isolation).
#[tokio::test]
async fn session_auth_omits_credentials_uses_rfc_order_and_isolates_other_clients() {
    let log = SharedBuffer::shared("volto=debug");
    let server = TestServer::start_with(&format!(
        "session_auth = true\n[limits]\nanswer_before_connect = true\n{ALLOW_PRIVATE}{}",
        auth_section(&[("user1", "s3cret")])
    ))
    .await;
    let tcp_target = spawn_echo_target().await;
    let udp_target = spawn_udp_echo_target().await;
    let mut bauta = start_bauta(&server, "s3cret").await;

    // First TCP tunnel: carries credentials and authenticates the connection.
    let mark1 = log.mark();
    let (mut first, reply) = connect_to(bauta.addr, tcp_target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut first, b"first").await, b"first");
    let first_inbound = log
        .wait_for_line(
            mark1,
            &[
                "inbound request",
                &format!("localhost:{}", tcp_target.port()),
            ],
        )
        .await;
    assert!(
        first_inbound.contains("proxy-authorization: Basic <redacted"),
        "first request must carry credentials: {first_inbound}"
    );
    finish(&mut first).await;

    // Second TCP tunnel on the same connection: omits credentials and still succeeds.
    let mark2 = log.mark();
    let (mut second, reply) = connect_to(bauta.addr, tcp_target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut second, b"second").await, b"second");
    let second_inbound = log
        .wait_for_line(
            mark2,
            &[
                "inbound request",
                &format!("localhost:{}", tcp_target.port()),
            ],
        )
        .await;
    assert!(
        !second_inbound.contains("proxy-authorization")
            && !second_inbound.contains("authorization"),
        "second request on an authenticated session must omit credentials: {second_inbound}"
    );
    finish(&mut second).await;

    // CONNECT-UDP flow on the same connection: omits credentials and still succeeds.
    let mark_udp = log.mark();
    let (_control, relay) = associate(&bauta).await;
    let udp_sock = client_socket().await;
    udp_sock
        .send_to(&udp_datagram(udp_target, b"ping"), relay)
        .await
        .expect("send UDP datagram");
    let mut buf = [0u8; 256];
    let (len, _) = tokio::time::timeout(TIMEOUT, udp_sock.recv_from(&mut buf))
        .await
        .expect("UDP reply arrives")
        .expect("recv UDP");
    assert_eq!(&buf[10..len], b"ping");
    let udp_inbound = log
        .wait_for_line(
            mark_udp,
            &[
                "inbound request",
                &format!("localhost:{}", server.addr.port()),
                "protocol=Some(\"connect-udp\")",
            ],
        )
        .await;
    assert!(
        !udp_inbound.contains("proxy-authorization") && !udp_inbound.contains("authorization"),
        "CONNECT-UDP on an authenticated session must omit credentials: {udp_inbound}"
    );

    // Failed TCP connect through `bauta` gets RFC-order 502 even with answer_before_connect = true.
    let closed = closed_address().await;
    let mark_refused = log.mark();
    let (mut refused_sock, reply) = connect_to(bauta.addr, closed).await;
    assert_eq!(reply, SUCCEEDED);
    assert_reset(&mut refused_sock).await;
    let ended_line = log
        .wait_for_line(
            mark_refused,
            &["tunnel ended", &format!("localhost:{}", closed.port())],
        )
        .await;
    assert!(
        ended_line.contains("refused with 502"),
        "bauta must receive RFC-order 502 when session_auth is active: {ended_line}"
    );

    // D139 extension isolation: a plain H3Client without SETTING_VOLTO_SESSION = 1 gets neither
    // credential omission nor RFC-order 502 on the very same server.
    let mut plain = H3Client::connect(&server).await;
    let mut s1 = send_connect(&mut plain, &tcp_target.to_string(), basic_creds()).await;
    assert_eq!(s1.recv_response().await.expect("200").status, Status::OK);

    let mut s2 = send_connect(&mut plain, &tcp_target.to_string(), Fields::new()).await;
    assert_eq!(
        s2.recv_response().await.expect("407").status,
        Status::PROXY_AUTHENTICATION_REQUIRED,
        "a client that did not negotiate session_auth must still get 407 without credentials"
    );

    let mut s3 = send_connect(&mut plain, &closed.to_string(), basic_creds()).await;
    match s3.recv_response().await {
        Ok(resp) => {
            assert_eq!(
                resp.status,
                Status::OK,
                "a non-session client must still get early 200 under answer_before_connect = true"
            );
            let err = s3.recv_data().await.expect_err("reset after early 200");
            assert!(
                matches!(err, StreamError::RemoteTerminate { code } if code == Code::H3_CONNECT_ERROR),
                "expected H3_CONNECT_ERROR reset after early 200, got {err}"
            );
        }
        Err(StreamError::RemoteTerminate { code }) => {
            assert_eq!(code, Code::H3_CONNECT_ERROR);
        }
        Err(other) => panic!("expected early 200 + H3_CONNECT_ERROR reset, got {other}"),
    }

    bauta.stop();
    bauta.ends().await;
}

/// With the default `[server] session_auth = false`, `bauta` keeps sending `proxy-authorization` on
/// every stream and receives early `200` + stream reset rather than `502` on a refused target.
#[tokio::test]
async fn session_auth_off_by_default_keeps_per_stream_auth_and_early_200() {
    let log = SharedBuffer::shared("volto=debug");
    let server = TestServer::start_with(&format!(
        "{ALLOW_PRIVATE}{}",
        auth_section(&[("user1", "s3cret")])
    ))
    .await;
    let target = spawn_echo_target().await;
    let mut bauta = start_bauta(&server, "s3cret").await;

    for label in ["first", "second"] {
        let mark = log.mark();
        let (mut sock, reply) = connect_to(bauta.addr, target).await;
        assert_eq!(reply, SUCCEEDED, "{label}");
        assert_eq!(echo(&mut sock, label.as_bytes()).await, label.as_bytes());
        let inbound = log
            .wait_for_line(
                mark,
                &["inbound request", &format!("localhost:{}", target.port())],
            )
            .await;
        assert!(
            inbound.contains("proxy-authorization: Basic <redacted"),
            "{label} request must carry credentials when server.session_auth = false: {inbound}"
        );
        finish(&mut sock).await;
    }

    let closed = closed_address().await;
    let mark_refused = log.mark();
    let (mut sock, reply) = connect_to(bauta.addr, closed).await;
    assert_eq!(reply, SUCCEEDED);
    assert_reset(&mut sock).await;
    let ended = log
        .wait_for_line(
            mark_refused,
            &["tunnel ended", &format!("localhost:{}", closed.port())],
        )
        .await;
    assert!(
        !ended.contains("refused with 502"),
        "early 200 + reset must remain active when server.session_auth = false: {ended}"
    );

    bauta.stop();
    bauta.ends().await;
}

/// After a server GOAWAY and restart, `bauta` opens a new QUIC connection, re-sends
/// `proxy-authorization` on the new connection's first request, and then omits credentials again
/// on its second request.
#[tokio::test]
async fn session_auth_reauthenticates_on_new_connection_after_goaway() {
    let log = SharedBuffer::shared("volto=debug");
    let mut server = TestServer::start_with(&format!(
        "session_auth = true\n{ALLOW_PRIVATE}{}",
        auth_section(&[("user1", "s3cret")])
    ))
    .await;
    let target = spawn_echo_target().await;
    let mut bauta = start_bauta(&server, "s3cret").await;

    // Authenticate connection 1 and verify stream 2 omits credentials.
    let (mut t1, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut t1, b"conn1-a").await, b"conn1-a");

    let mark_c1_b = log.mark();
    let (mut t2, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut t2, b"conn1-b").await, b"conn1-b");
    let c1_b = log
        .wait_for_line(
            mark_c1_b,
            &["inbound request", &format!("localhost:{}", target.port())],
        )
        .await;
    assert!(
        !c1_b.contains("proxy-authorization"),
        "conn 1 second request must omit credentials: {c1_b}"
    );

    // Trigger GOAWAY, let connection 1 drain, and restart the server.
    let mark_goaway = log.mark();
    server.shutdown();
    log.wait_for_line(
        mark_goaway,
        &[
            "the server sent GOAWAY",
            &format!("server={} ", server.addr),
        ],
    )
    .await;
    finish(&mut t1).await;
    finish(&mut t2).await;
    server.restart().await;

    // Connection 2 first request must re-send credentials.
    let mark_c2_a = log.mark();
    let (mut t3, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut t3, b"conn2-a").await, b"conn2-a");
    let c2_a = log
        .wait_for_line(
            mark_c2_a,
            &["inbound request", &format!("localhost:{}", target.port())],
        )
        .await;
    assert!(
        c2_a.contains("proxy-authorization: Basic <redacted"),
        "first request on a new connection after GOAWAY must re-send credentials: {c2_a}"
    );
    finish(&mut t3).await;

    // Connection 2 second request omits credentials again.
    let mark_c2_b = log.mark();
    let (mut t4, reply) = connect_to(bauta.addr, target).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(echo(&mut t4, b"conn2-b").await, b"conn2-b");
    let c2_b = log
        .wait_for_line(
            mark_c2_b,
            &["inbound request", &format!("localhost:{}", target.port())],
        )
        .await;
    assert!(
        !c2_b.contains("proxy-authorization"),
        "second request on conn 2 must omit credentials: {c2_b}"
    );
    finish(&mut t4).await;

    bauta.stop();
    bauta.ends().await;
}

/// On an authenticated `session_auth = true` connection that negotiated `SETTING_VOLTO_SESSION = 1`,
/// a later stream that explicitly carries wrong credentials still draws `407` and counts against
/// `max_auth_failures` (closing the connection once spent).
#[tokio::test]
async fn wrong_credentials_on_authenticated_session_still_draw_407_and_count() {
    let server = TestServer::start_with(&format!(
        "session_auth = true\n[security]\nallow_private_networks = true\nmax_auth_failures = 2\n{}",
        auth_section(&[("user1", "s3cret")])
    ))
    .await;
    let target = spawn_echo_target().await;
    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let quic = finish_connect(&endpoint, server.addr)
        .await
        .expect("connect");
    let client = ClientConnection::handshake_with(
        quic.clone(),
        TIMEOUT,
        volto::quic::SEND_WINDOW,
        Arc::default(),
        Extensions {
            fec: false,
            session: true,
        },
    )
    .await
    .expect("client handshake");

    // Authenticate first, then verify credential-less stream succeeds.
    let (_w1, p1) = client
        .connect(&target.to_string(), &basic_creds())
        .await
        .expect("stream 1");
    assert_eq!(p1.response().await.expect("200").status, Status::OK);

    let (_w2, p2) = client
        .connect(&target.to_string(), &Fields::new())
        .await
        .expect("stream 2");
    assert_eq!(p2.response().await.expect("200").status, Status::OK);

    // Explicit wrong credentials must still draw 407 and close on the second failure.
    let mut wrong = Fields::new();
    wrong.append(
        "proxy-authorization",
        FieldValue::from_static("Basic dXNlcjE6d3Jvbmc="),
    );
    let (_w3, p3) = client
        .connect(&target.to_string(), &wrong)
        .await
        .expect("stream 3");
    assert_eq!(
        p3.response().await.expect("407").status,
        Status::PROXY_AUTHENTICATION_REQUIRED
    );
    let (_w4, p4) = client
        .connect(&target.to_string(), &wrong)
        .await
        .expect("stream 4");
    assert!(
        p4.response().await.is_err(),
        "second wrong credential must spend max_auth_failures = 2 and close the connection"
    );
}
