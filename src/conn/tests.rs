use super::*;

fn redact(value: &str) -> String {
    redact_credentials(&FieldValue::parse(value.as_bytes()).expect("field value"))
}

/// The redaction above and the acceptance in [`auth`] read the same list, so a field accepted for
/// credentials is never printed.
#[test]
fn both_credential_headers_are_recognised() {
    assert!(auth::is_credential_field("proxy-authorization"));
    assert!(auth::is_credential_field("authorization"));
    // The wire name is lowercase (RFC 9114 §4.2); the match does not lean on that having been
    // enforced elsewhere.
    assert!(auth::is_credential_field("Proxy-Authorization"));
    assert!(auth::is_credential_field("AUTHORIZATION"));
    assert!(!auth::is_credential_field("user-agent"));
    assert!(!auth::is_credential_field("x-volto-probe"));
}

/// The scheme survives, the secret does not.
#[test]
fn the_scheme_is_kept_and_the_secret_is_not() {
    // base64("user1:s3cret") is 16 bytes.
    assert_eq!(
        redact("Basic dXNlcjE6czNjcmV0"),
        "Basic <redacted 16 bytes>"
    );
    assert_eq!(redact("Bearer abcdef"), "Bearer <redacted 6 bytes>");
    // Extra whitespace is not part of the secret.
    assert_eq!(redact("Basic   abcd"), "Basic <redacted 4 bytes>");
    // An empty credential is diagnostic in itself.
    assert_eq!(redact("Basic "), "Basic <redacted 0 bytes>");
}

#[test]
fn no_credential_material_survives_redaction() {
    for value in [
        "Basic dXNlcjE6czNjcmV0",
        "basic dXNlcjE6czNjcmV0",
        "dXNlcjE6czNjcmV0",
        "Bearer eyJhbGciOiJIUzI1NiJ9.c3VwZXItc2VjcmV0",
    ] {
        let redacted = redact(value);
        assert!(
            !redacted.contains("dXNlcjE6czNjcmV0") && !redacted.contains("c3VwZXItc2VjcmV0"),
            "{value:?} leaked as {redacted:?}"
        );
    }
}

/// A value with no scheme at all is redacted whole: there is nothing to keep, and the bytes may
/// well be a credential sent the wrong way round.
#[test]
fn a_schemeless_value_is_redacted_whole() {
    assert_eq!(redact("dXNlcjE6czNjcmV0"), "<redacted 16 bytes>");
    assert_eq!(redact(""), "<redacted 0 bytes>");
}

/// The scheme is attacker-controlled, so it cannot be echoed unconditionally: this is what stops an
/// unauthenticated peer writing arbitrary text, or a forged log line, into the log through it.
#[test]
fn an_untrustworthy_scheme_is_not_echoed() {
    let long = "S".repeat(17);
    assert_eq!(redact(&format!("{long} secret")), "<redacted 24 bytes>");

    for scheme in ["Ba-sic", "Ba_sic", "Ba.sic", "Ba\tsic", "Ba:sic"] {
        let redacted = redact(&format!("{scheme} dXNlcjE6czNjcmV0"));
        assert!(
            !redacted.contains(scheme),
            "scheme {scheme:?} must not be echoed: {redacted:?}"
        );
        assert!(!redacted.contains("dXNlcjE6czNjcmV0"), "{redacted:?}");
    }
}

/// A CONNECT request carrying the given fields.
fn request_with(fields: &[(&str, &str)]) -> Request {
    let mut request = Request::new(h3api::Method::Connect);
    request.authority = Some("example.com:443".into());
    for (name, value) in fields {
        request.fields.append(
            *name,
            FieldValue::parse(value.as_bytes()).expect("field value"),
        );
    }
    request
}

/// A request with nothing wrong in its message is left to the later phases, credentials and all.
#[test]
fn an_ordinary_message_is_not_refused() {
    assert_eq!(refused_as_a_message(&request_with(&[])), None);
    assert_eq!(
        refused_as_a_message(&request_with(&[
            ("proxy-authorization", "Basic eA=="),
            ("authorization", "Basic eQ=="),
            ("user-agent", "surge"),
        ])),
        None,
        "one value per credential field is every value D3 answers for"
    );
}

/// Each connection-specific field is named in the refusal.
#[test]
fn a_connection_specific_field_is_refused_by_name() {
    for field in [
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
    ] {
        assert_eq!(
            refused_as_a_message(&request_with(&[(field, "x")])),
            Some(MessageRefusal::ConnectionSpecificField(field)),
        );
    }
}

/// A third credential value is refused, and counted, whichever name it repeats.
#[test]
fn more_credential_values_than_allowed_are_refused() {
    let three = request_with(&[
        ("proxy-authorization", "Basic eA=="),
        ("proxy-authorization", "Basic eQ=="),
        ("authorization", "Basic ej0="),
    ]);
    assert_eq!(
        refused_as_a_message(&three),
        Some(MessageRefusal::TooManyCredentials(3))
    );
}

/// The field check is judged first, so a request failing both is refused for the field.
#[test]
fn the_field_check_comes_before_the_credential_count() {
    let both = request_with(&[
        ("authorization", "Basic eA=="),
        ("authorization", "Basic eQ=="),
        ("authorization", "Basic ej0="),
        ("upgrade", "h2c"),
    ]);
    assert_eq!(
        refused_as_a_message(&both),
        Some(MessageRefusal::ConnectionSpecificField("upgrade"))
    );
}

/// Multiple connection-specific fields keep `CONNECTION_SPECIFIC_FIELDS` precedence regardless of
/// wire order, and clean requests return the exact credential value count.
#[test]
fn check_message_keeps_precedence_and_counts_credentials() {
    let multi = request_with(&[
        ("upgrade", "h2c"),
        ("keep-alive", "timeout=5"),
        ("authorization", "Basic eA=="),
    ]);
    assert_eq!(
        check_message(&multi),
        Err(MessageRefusal::ConnectionSpecificField("keep-alive"))
    );

    let two = request_with(&[
        ("proxy-authorization", "Basic eA=="),
        ("authorization", "Basic eQ=="),
    ]);
    assert_eq!(check_message(&two), Ok(2));

    let dup = request_with(&[
        ("proxy-authorization", "Basic eA=="),
        ("proxy-authorization", "Basic eQ=="),
    ]);
    assert_eq!(check_message(&dup), Ok(2));
}

/// The request dump runs before the credentials check, so a peer that has not authenticated chooses
/// how long its `:path` and `:method` are. Both are cut to what [`bounded`] keeps, like every other
/// peer token a log line carries.
#[test]
fn the_request_dump_bounds_the_peer_path_and_method() {
    let long_path = format!("/{}", "p".repeat(4096));
    let long_method = "M".repeat(4096);
    let mut request = Request::new(h3api::Method::Other(long_method.as_str().into()));
    request.path = Some(long_path.as_str().into());

    let logged = dump(&request);
    assert!(logged.contains("inbound request"), "{logged}");
    assert!(logged.contains(bounded(&long_path).as_ref()), "{logged}");
    assert!(logged.contains(bounded(&long_method).as_ref()), "{logged}");
    assert!(
        !logged.contains(&"p".repeat(64)),
        "an unbounded :path: {logged}"
    );
    assert!(
        !logged.contains(&"M".repeat(64)),
        "an unbounded :method: {logged}"
    );
}

/// The rest of the dump is the peer's too: `:authority`, `:scheme` and every header name and value
/// are cut to what [`bounded`] keeps.
#[test]
fn the_request_dump_bounds_the_authority_scheme_and_headers() {
    let long_authority = format!("{}:443", "a".repeat(4096));
    let long_scheme = "s".repeat(4096);
    let long_name = "n".repeat(4096);
    let long_value = "v".repeat(4096);
    let mut request = request_with(&[
        ("user-agent", long_value.as_str()),
        (long_name.as_str(), "x"),
    ]);
    request.authority = Some(long_authority.as_str().into());
    request.scheme = Some(long_scheme.as_str().into());

    let logged = dump(&request);
    assert!(logged.contains("inbound request"), "{logged}");
    for (field, filler) in [
        (":authority", 'a'),
        (":scheme", 's'),
        ("a header name", 'n'),
        ("a header value", 'v'),
    ] {
        assert!(
            !logged.contains(&filler.to_string().repeat(64)),
            "an unbounded {field}: {logged}"
        );
    }
    assert!(logged.contains("<truncated from 4100 bytes>"), "{logged}");
    assert!(logged.contains("<truncated from 4096 bytes>"), "{logged}");
}

/// What [`log_request`] writes for `request` at DEBUG.
fn dump(request: &Request) -> String {
    crate::logfmt::captured("debug", || log_request(request, 0))
}

/// A non-UTF-8 value cannot be split into scheme and secret, so all of it goes.
#[test]
fn a_non_utf8_value_is_redacted_whole() {
    let value =
        FieldValue::parse(&[0x42, 0x61, 0x73, 0x69, 0x63, 0x20, 0xff, 0xfe]).expect("field value");
    assert_eq!(redact_credentials(&value), "<redacted 8 bytes>");
}

/// How long any one step of the connection tests below may take.
const PROMPTLY: Duration = Duration::from_secs(10);

/// The client's half of a test connection: its QUIC connection, and the HTTP/3 client on it.
struct Client {
    quic: quicapi::Connection,
    h3: h3api::ClientConnection,
}

/// Both HTTP/3 halves over one loopback connection, and the context the server's accept loop would
/// build for its half.
async fn connected() -> (Client, h3api::Connection, Context) {
    let (quic, server) = crate::quic::tests::default_loopback_pair().await;
    let idle = Duration::from_secs(3);
    let (client, connection) = tokio::join!(
        h3api::ClientConnection::handshake(
            quic.clone(),
            idle,
            crate::quic::SEND_WINDOW,
            Arc::default(),
            false,
        ),
        h3api::Connection::handshake(
            server.clone(),
            idle,
            crate::quic::SEND_WINDOW,
            Arc::default(),
            false,
        ),
    );
    let client = Client {
        quic,
        h3: client.expect("the client handshake"),
    };
    let connection = connection.expect("the server handshake");
    let context = Context::new(
        server,
        connection.peer_settings(),
        tunnel::Shares::for_tests(generation()),
        Arc::default(),
        Arc::default(),
    );
    (client, connection, context)
}

/// The configuration a test connection is accepted under.
fn generation() -> Arc<tunnel::Generation> {
    generation_with("")
}

/// [`generation`] with `extra` appended to its configuration text.
fn generation_with(extra: &str) -> Arc<tunnel::Generation> {
    let config: crate::config::Config = toml::from_str(&format!(
        "[server]\nlisten = \"127.0.0.1:0\"\ncert = \"unused.pem\"\nkey = \"unused.pem\"\n{extra}"
    ))
    .expect("the test configuration must parse");
    Arc::new(tunnel::Generation::new(Arc::new(config)))
}

/// Waits until the server's side of `context` has seen its connection end.
async fn until_closed(context: &Context) {
    tokio::time::timeout(PROMPTLY, context.quic.closed())
        .await
        .expect("the connection closes");
}

/// A GOAWAY written on a connection the peer has already closed returns the peer's close, so the
/// closing line grades what really ended it rather than reporting a drain.
#[tokio::test]
async fn a_goaway_on_a_connection_the_peer_closed_returns_the_close() {
    let (client, mut connection, context) = connected().await;
    client
        .quic
        .close(quicapi::VarInt::from_u32(42), b"a problem of the peer's");
    until_closed(&context).await;

    let announced = announce_goaway(&mut connection, &context, PROMPTLY).await;
    assert!(
        matches!(
            announced,
            Err(h3api::ConnectionError::ApplicationClose { code }) if code.value() == 42
        ),
        "the GOAWAY write must return the peer's close: {announced:?}"
    );
}

/// A GOAWAY written on a connection this server closed for a recorded reason returns that reason:
/// here the close for too many authentication failures, which a request task makes while the accept
/// loop is elsewhere.
#[tokio::test]
async fn a_goaway_on_a_connection_closed_for_a_recorded_reason_returns_it() {
    let (client, mut connection, context) = connected().await;
    let _request = client
        .h3
        .connect("example.test:443", &h3api::Fields::new())
        .await
        .expect("send a request");
    let resolver = tokio::time::timeout(PROMPTLY, connection.accept())
        .await
        .expect("the request arrives")
        .expect("a request stream");
    let (_req, stream) = resolver.resolve().await.expect("the request resolves");
    stream.close_connection(
        h3api::AUTH_FAILURE_LIMIT_CODE,
        "too many authentication failures",
    );
    until_closed(&context).await;

    let announced = announce_goaway(&mut connection, &context, PROMPTLY).await;
    assert!(
        matches!(
            &announced,
            Err(h3api::ConnectionError::Local(violation))
                if violation.code() == h3api::AUTH_FAILURE_LIMIT_CODE
        ),
        "the GOAWAY write must return the recorded close: {announced:?}"
    );
}

/// When the shutdown finds a connection the peer has already closed, the accept loop returns the
/// peer's close, so the closing line grades it as the close and not as a drain.
///
/// The accept loop's shutdown arm is polled first, so the order is fixed by when the loop is
/// polled. The loop is polled until the server's three unidirectional streams have reached the
/// client, which is the last thing its HTTP/3 handshake writes, and then left parked while the
/// client closes the connection with code 42. The shutdown fires once the server has seen the
/// close, and the next poll takes the shutdown arm, whose GOAWAY write meets the close.
#[tokio::test]
async fn a_shutdown_on_a_connection_the_peer_closed_returns_the_close() {
    let (client, server) = crate::quic::tests::default_loopback_pair().await;
    let (trigger, shutdown) = crate::shutdown::channel();
    let handled = handle(
        server.clone(),
        tunnel::Shares::for_tests(generation()),
        shutdown,
        Counts::default(),
        None,
    );
    let mut handled = std::pin::pin!(handled);

    // The client's control stream and an empty SETTINGS frame, so the server reads an ordinary
    // peer.
    let mut control = client
        .open_uni()
        .await
        .expect("open the client's control stream");
    control
        .write_all(&[0x00, 0x04, 0x00])
        .await
        .expect("write the client's control preface");
    let streams = async {
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(client.accept_uni().await.expect("a server stream"));
        }
        held
    };
    let _server_streams = tokio::time::timeout(PROMPTLY, async {
        tokio::select! {
            ended = &mut handled => panic!("the accept loop ended before the close: {ended:?}"),
            held = streams => held,
        }
    })
    .await
    .expect("the server's handshake reaches the client");

    client.close(quicapi::VarInt::from_u32(42), b"a problem of the peer's");
    tokio::time::timeout(PROMPTLY, server.closed())
        .await
        .expect("the server sees the close");
    trigger.fire();

    let handled = tokio::time::timeout(PROMPTLY, handled)
        .await
        .expect("the accept loop ends");
    assert!(
        matches!(
            handled,
            Err(h3api::ConnectionError::ApplicationClose { code }) if code.value() == 42
        ),
        "the accept loop must return the peer's close: {handled:?}"
    );
}

/// The first capsule on `reader`, which must be FLOW: the flow's number, which its salt follows.
async fn flow_number(reader: &mut h3api::Reader) -> u64 {
    let mut chunk = tokio::time::timeout(PROMPTLY, reader.recv_data())
        .await
        .expect("FLOW in time")
        .expect("a chunk")
        .expect("not the end");
    let mut take = || crate::varint::take_varint(&mut chunk).expect("a varint");
    assert_eq!(take(), 0x1c15_24d8, "the first capsule is FLOW");
    let _length = take();
    take()
}

/// A peer that offers the extension and authenticates gets 200 and then FLOW. A second request
/// while the flow is open gets 409. Ending the first stream drops the flow, so its number is free
/// again and the next request gets a flow. The connection's closing counts are its last flow's.
#[tokio::test]
async fn a_connection_has_one_flow_at_a_time_and_its_stream_ends_it() {
    let (quic, server) = crate::quic::tests::default_loopback_pair().await;
    let (_trigger, shutdown) = crate::shutdown::channel();
    let flows = Flows::for_tests();
    let counts = Counts::default();
    let _handled = tokio::spawn(handle(
        server,
        tunnel::Shares::for_tests(generation()),
        shutdown,
        counts.clone(),
        Some(flows.clone()),
    ));
    let client = h3api::ClientConnection::handshake(
        quic.clone(),
        PROMPTLY,
        crate::quic::SEND_WINDOW,
        Arc::default(),
        true,
    )
    .await
    .expect("the client handshake");
    let ask = || async {
        let request = client
            .extended_connect(
                crate::quic::fec::PROTOCOL,
                "localhost",
                "/",
                &h3api::Fields::new(),
            )
            .await
            .expect("the request");
        let answered = tokio::time::timeout(PROMPTLY, request.response.response())
            .await
            .expect("the answer in time")
            .expect("an answer");
        (request.writer, answered)
    };

    let (mut writer, answered) = ask().await;
    assert_eq!(answered.status, Status::OK);
    let mut reader = answered.tunnel.expect("the stream's receiving half");
    let number = flow_number(&mut reader).await;
    let number = u16::try_from(number).expect("a flow number");
    assert!(flows.join(number, 0).is_none(), "the server holds the flow");
    assert!(counts.fec().is_some(), "the closing line reads the flow");

    let (_second, refused) = ask().await;
    assert_eq!(refused.status, Status::CONFLICT);

    writer.reset(h3api::Code::H3_REQUEST_CANCELLED);
    reader.stop_receiving(h3api::Code::H3_REQUEST_CANCELLED);
    tokio::time::timeout(PROMPTLY, async {
        while flows.join(number, 0).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the flow is dropped with its stream");

    let (_third, answered) = ask().await;
    assert_eq!(answered.status, Status::OK);
    let mut reader = answered.tunnel.expect("the stream's receiving half");
    let _ = flow_number(&mut reader).await;
    assert!(quic.close_reason().is_none(), "the connection goes on");
}

/// With every flow number taken, a request for a flow gets 503, and the connection and a tunnel it
/// already carries go on.
#[tokio::test]
async fn a_request_for_a_flow_when_every_number_is_taken_gets_503() {
    let flows = Flows::for_tests();
    let taken: Vec<_> = std::iter::from_fn(|| flows.assign()).collect();
    assert_eq!(taken.len(), 2048);
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a listener");
    let target = echo.local_addr().expect("its address");
    tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await.expect("the tunnel's connection");
        let (mut read, mut write) = stream.split();
        let _ = tokio::io::copy(&mut read, &mut write).await;
    });
    let (quic, server) = crate::quic::tests::default_loopback_pair().await;
    let (_trigger, shutdown) = crate::shutdown::channel();
    let _handled = tokio::spawn(handle(
        server,
        tunnel::Shares::for_tests(generation_with(
            "[security]\nallow_private_networks = true\n",
        )),
        shutdown,
        Counts::default(),
        Some(flows.clone()),
    ));
    let client = h3api::ClientConnection::handshake(
        quic.clone(),
        PROMPTLY,
        crate::quic::SEND_WINDOW,
        Arc::default(),
        true,
    )
    .await
    .expect("the client handshake");
    let (mut writer, pending) = client
        .connect(&target.to_string(), &h3api::Fields::new())
        .await
        .expect("the CONNECT");
    let answered = tokio::time::timeout(PROMPTLY, pending.response())
        .await
        .expect("the answer in time")
        .expect("an answer");
    assert_eq!(answered.status, Status::OK);
    let mut tunnel = answered.tunnel.expect("the tunnel's receiving half");

    let refused = client
        .extended_connect(
            crate::quic::fec::PROTOCOL,
            "localhost",
            "/",
            &h3api::Fields::new(),
        )
        .await
        .expect("the request");
    let refused = tokio::time::timeout(PROMPTLY, refused.response.response())
        .await
        .expect("the answer in time")
        .expect("an answer");
    assert_eq!(refused.status, Status::SERVICE_UNAVAILABLE);

    writer
        .send_data_in_place(
            [&[0; h3api::DATA_HEADER_ROOM][..], b"still here"]
                .concat()
                .as_slice()
                .into(),
        )
        .await
        .expect("the tunnel's write");
    let mut echoed = Vec::new();
    while echoed.len() < 10 {
        let chunk = tokio::time::timeout(PROMPTLY, tunnel.recv_data())
            .await
            .expect("the echo in time")
            .expect("a chunk")
            .expect("not the end");
        echoed.extend_from_slice(&chunk);
    }
    assert_eq!(echoed, b"still here");
    assert!(quic.close_reason().is_none(), "the connection goes on");
}

/// The most bytes the future of a request task may take inline.
///
/// Our bound. A peer that has not authenticated may hold `INITIAL_BIDI_STREAMS` request tasks on
/// each connection, each for up to one idle timeout, so this size counts once for each of them on
/// every connection, in the worst case `quic::unauthenticated` sums (D153). With the stage after
/// authentication and the refusal write inline the future was 6,064 bytes in a release build and
/// 6,072 in a test build. Split as it is now, it is 632 bytes in both on the dev host. What is left
/// is the wait for the headers itself: the resolver's parts, the header read and its timer.
///
/// The test runs in the test build only. The release figure, 632 bytes, was read once from a
/// temporary print of `size_of_val` at the spawn in `conn::handle`, in a release build that is not
/// kept. Before the split the two builds differed by 8 bytes.
const HANDLE_REQUEST_FUTURE_BOUND: usize = 768;

/// The future of a request task stays small until its request has authenticated. Fails if what
/// follows the headers is put back inline in `handle_request`: the stage after authentication, the
/// refusal write, or a request or stream kept across a wait.
#[tokio::test]
async fn the_request_task_stays_small() {
    let (client, mut connection, context) = connected().await;
    let _request = client
        .h3
        .connect("example.test:443", &h3api::Fields::new())
        .await
        .expect("send a request");
    let resolver = tokio::time::timeout(PROMPTLY, connection.accept())
        .await
        .expect("the request arrives")
        .expect("a request stream");
    let context = Arc::new(context);
    let pending = context.quota.enter();

    // The future the accept loop spawns, built and dropped without a poll.
    let task = handle_request(resolver, Arc::clone(&context), None, pending);
    let size = std::mem::size_of_val(&task);
    assert!(
        size <= HANDLE_REQUEST_FUTURE_BOUND,
        "the future of a request task is {size} bytes, over {HANDLE_REQUEST_FUTURE_BOUND}"
    );
}

/// Splitting `serve` into `serve_tcp` and `serve_udp` keeps each tunnel future from reserving
/// space for the other protocol's state machine.
#[cfg(target_pointer_width = "64")]
#[test]
fn split_tunnel_futures_stay_compact() {
    fn size_of_5<A, B, C, D, E, Fut: Future>(_: fn(A, B, C, D, E) -> Fut) -> usize {
        std::mem::size_of::<Fut>()
    }
    fn size_of_6<A, B, C, D, E, G, Fut: Future>(_: fn(A, B, C, D, E, G) -> Fut) -> usize {
        std::mem::size_of::<Fut>()
    }

    let tcp = size_of_5(request::serve_tcp);
    let udp = size_of_6(request::serve_udp);
    assert!(
        udp < tcp,
        "serve_udp ({udp} B) must stay smaller than serve_tcp ({tcp} B)"
    );
    assert!(tcp <= 5632, "serve_tcp grew to {tcp} bytes");
    assert!(udp <= 4352, "serve_udp grew to {udp} bytes");
}

/// `Route::NotConnect` must bound the peer's `:method` token just like `log_request` does.
#[test]
fn route_not_connect_bounds_the_method_in_debug_log() {
    let mut request = Request::new(h3api::Method::Other("M".repeat(4096).into()));
    let logged = crate::logfmt::captured("debug", || {
        assert_eq!(route(&mut request, 0).err(), Some(Status::NOT_IMPLEMENTED));
    });
    assert!(
        !logged.contains(&"M".repeat(64)),
        "an unbounded :method in Route::NotConnect: {logged}"
    );
    assert!(
        logged.contains("<truncated from 4096 bytes>"),
        "missing truncation marker: {logged}"
    );
}

/// A connection with two users and `max_auth_failures = 1`: a request carrying a wrong credential
/// for another user followed by a valid credential for a different user charges the wrong user and
/// closes the connection, whereas a wrong credential for the same user followed by a valid one
/// succeeds without closing.
#[tokio::test]
async fn cross_user_failed_header_is_charged_while_same_user_retry_succeeds() {
    // Base64 credentials: alice:wrong, alice:good1, and bob:wrong.
    let alice_wrong = "Basic YWxpY2U6d3Jvbmc=";
    let alice_good = "Basic YWxpY2U6Z29vZDE=";
    let bob_wrong = "Basic Ym9iOndyb25n";
    let users = "[auth]\n[[auth.users]]\nusername = \"alice\"\npassword = \"good1\"\n\
                 [[auth.users]]\nusername = \"bob\"\npassword = \"good2\"\n\
                 [security]\nmax_auth_failures = 1\n";

    // Same-user retry: Proxy-Authorization alice:wrong + Authorization alice:good1 must pass.
    let (client, mut connection, _default_ctx) = connected().await;
    let _req = client
        .h3
        .connect("example.test:443", &h3api::Fields::new())
        .await
        .expect("send stream");
    let resolver = tokio::time::timeout(PROMPTLY, connection.accept())
        .await
        .expect("accept")
        .expect("stream");
    let (_req, stream) = resolver.resolve().await.expect("resolve");
    let ctx_same = Context::new(
        _default_ctx.quic.clone(),
        connection.peer_settings(),
        tunnel::Shares::for_tests(generation_with(users)),
        Arc::default(),
        Arc::default(),
    );
    let same_user = request_with(&[
        ("proxy-authorization", alice_wrong),
        ("authorization", alice_good),
    ]);
    assert_eq!(
        authenticate(&same_user, &ctx_same, &stream),
        Verdict::Pass,
        "a same-user retry must succeed without spending the failure budget"
    );
    assert!(ctx_same.is_authenticated());

    // Cross-user guess: Proxy-Authorization bob:wrong + Authorization alice:good1 must charge bob
    // and close at max_auth_failures = 1 without authenticating.
    let (client2, mut connection2, _default_ctx2) = connected().await;
    let _req2 = client2
        .h3
        .connect("example.test:443", &h3api::Fields::new())
        .await
        .expect("send stream");
    let resolver2 = tokio::time::timeout(PROMPTLY, connection2.accept())
        .await
        .expect("accept")
        .expect("stream");
    let (_req2, stream2) = resolver2.resolve().await.expect("resolve");
    let ctx_cross = Context::new(
        _default_ctx2.quic.clone(),
        connection2.peer_settings(),
        tunnel::Shares::for_tests(generation_with(users)),
        Arc::default(),
        Arc::default(),
    );
    let cross_user = request_with(&[
        ("proxy-authorization", bob_wrong),
        ("authorization", alice_good),
    ]);
    assert_eq!(
        authenticate(&cross_user, &ctx_cross, &stream2),
        Verdict::Closed,
        "a cross-user failed header must be charged and close at max_auth_failures"
    );
    assert!(
        !ctx_cross.is_authenticated(),
        "a request that spends the failure budget must not authenticate the connection"
    );
}

/// Repeated failures past `max_auth_failures` emit `3gmzhaq7` at most `max_auth_failures` times
/// and `4fmkbtxl` at most once.
#[tokio::test]
async fn failures_past_the_cap_suppress_repeated_warnings() {
    // `alice:wrong` in standard base64.
    let bad = "Basic YWxpY2U6d3Jvbmc=";
    let users = "[auth]\n[[auth.users]]\nusername = \"alice\"\npassword = \"good1\"\n\
                 [security]\nmax_auth_failures = 2\n";
    let (client, mut connection, default_ctx) = connected().await;
    let _req = client
        .h3
        .connect("example.test:443", &h3api::Fields::new())
        .await
        .expect("send stream");
    let resolver = tokio::time::timeout(PROMPTLY, connection.accept())
        .await
        .expect("accept")
        .expect("stream");
    let (_req, stream) = resolver.resolve().await.expect("resolve");
    let ctx = Context::new(
        default_ctx.quic.clone(),
        connection.peer_settings(),
        tunnel::Shares::for_tests(generation_with(users)),
        Arc::default(),
        Arc::default(),
    );
    let req = request_with(&[("proxy-authorization", bad)]);

    let logged = crate::logfmt::captured("warn", || {
        assert_eq!(authenticate(&req, &ctx, &stream), Verdict::Refuse);
        assert_eq!(authenticate(&req, &ctx, &stream), Verdict::Closed);
        assert_eq!(authenticate(&req, &ctx, &stream), Verdict::Closed);
        assert_eq!(authenticate(&req, &ctx, &stream), Verdict::Closed);
    });
    assert_eq!(
        logged.matches("3gmzhaq7").count(),
        2,
        "3gmzhaq7 must fire at most max_auth_failures times: {logged}"
    );
    assert_eq!(
        logged.matches("4fmkbtxl").count(),
        1,
        "4fmkbtxl must fire at most once: {logged}"
    );
}

/// With `[server] session_auth = true` and a peer advertising `SETTING_VOLTO_SESSION = 1`:
/// 1. an unauthenticated first stream without credentials gets 407;
/// 2. an authenticated stream passes and turns on `ClientConnection::session_authenticated`;
/// 3. a later credential-less stream succeeds without re-sending credentials;
/// 4. a later stream carrying wrong credentials still draws 407 and counts against
///    `max_auth_failures`, closing the connection once spent.
#[tokio::test]
async fn session_auth_allows_credentialless_streams_after_auth_and_still_charges_wrong_creds() {
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("echo listener");
    let target = echo.local_addr().expect("target addr").to_string();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });

    let (quic, server) = crate::quic::tests::default_loopback_pair().await;
    let (_trigger, shutdown) = crate::shutdown::channel();
    let cfg = "session_auth = true\n\
               [auth]\n\
               [[auth.users]]\n\
               username = \"alice\"\n\
               password = \"good1\"\n\
               [security]\n\
               allow_private_networks = true\n\
               max_auth_failures = 2\n";
    let _handled = tokio::spawn(handle(
        server,
        tunnel::Shares::for_tests(generation_with(cfg)),
        shutdown,
        Counts::default(),
        None,
    ));

    let client = h3api::ClientConnection::handshake_with(
        quic.clone(),
        PROMPTLY,
        crate::quic::SEND_WINDOW,
        Arc::default(),
        h3api::Extensions {
            fec: false,
            session: true,
        },
    )
    .await
    .expect("client handshake");
    client.peer_settings().read().await;

    // Stream 1: no credentials before authentication -> 407.
    let (_w1, p1) = client
        .connect(&target, &h3api::Fields::new())
        .await
        .expect("stream 1");
    assert_eq!(
        p1.response().await.expect("407").status,
        Status::PROXY_AUTHENTICATION_REQUIRED
    );
    assert!(!client.session_authenticated());

    // Stream 2: valid credentials -> 200, and client latches `session_authenticated`.
    let mut good = h3api::Fields::new();
    good.append(
        "proxy-authorization",
        FieldValue::from_static("Basic YWxpY2U6Z29vZDE="),
    );
    let (_w2, p2) = client.connect(&target, &good).await.expect("stream 2");
    assert_eq!(p2.response().await.expect("200").status, Status::OK);
    assert!(client.session_authenticated());

    // Stream 3: no credentials after authentication -> 200.
    let (_w3, p3) = client
        .connect(&target, &h3api::Fields::new())
        .await
        .expect("stream 3");
    assert_eq!(p3.response().await.expect("200").status, Status::OK);

    // Stream 4 and 5: explicit wrong credentials -> 407, then connection close at cap = 2.
    let mut wrong = h3api::Fields::new();
    wrong.append(
        "proxy-authorization",
        FieldValue::from_static("Basic YWxpY2U6d3Jvbmc="),
    );
    let (_w4, p4) = client.connect(&target, &wrong).await.expect("stream 4");
    assert_eq!(
        p4.response().await.expect("407").status,
        Status::PROXY_AUTHENTICATION_REQUIRED
    );
    let (_w5, p5) = client.connect(&target, &wrong).await.expect("stream 5");
    assert!(
        p5.response().await.is_err(),
        "second wrong credential must spend max_auth_failures = 2"
    );
    tokio::time::timeout(PROMPTLY, quic.closed())
        .await
        .expect("connection closes at failure cap");
}

/// With `[server] session_auth = false` (default), a client advertising `SETTING_VOLTO_SESSION = 1`
/// still gets 407 on a credential-less stream after authenticating and never latches
/// `session_authenticated`.
#[tokio::test]
async fn session_auth_off_by_default_refuses_credentialless_second_stream() {
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("echo listener");
    let target = echo.local_addr().expect("target addr").to_string();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });

    let (quic, server) = crate::quic::tests::default_loopback_pair().await;
    let (_trigger, shutdown) = crate::shutdown::channel();
    let cfg = "[auth]\n\
               [[auth.users]]\n\
               username = \"alice\"\n\
               password = \"good1\"\n\
               [security]\n\
               allow_private_networks = true\n";
    let _handled = tokio::spawn(handle(
        server,
        tunnel::Shares::for_tests(generation_with(cfg)),
        shutdown,
        Counts::default(),
        None,
    ));

    let client = h3api::ClientConnection::handshake_with(
        quic,
        PROMPTLY,
        crate::quic::SEND_WINDOW,
        Arc::default(),
        h3api::Extensions {
            fec: false,
            session: true,
        },
    )
    .await
    .expect("client handshake");
    client.peer_settings().read().await;

    let mut good = h3api::Fields::new();
    good.append(
        "proxy-authorization",
        FieldValue::from_static("Basic YWxpY2U6Z29vZDE="),
    );
    let (_w1, p1) = client.connect(&target, &good).await.expect("stream 1");
    assert_eq!(p1.response().await.expect("200").status, Status::OK);
    assert!(!client.session_authenticated());

    let (_w2, p2) = client
        .connect(&target, &h3api::Fields::new())
        .await
        .expect("stream 2");
    assert_eq!(
        p2.response().await.expect("407").status,
        Status::PROXY_AUTHENTICATION_REQUIRED
    );
}

/// On the rare path where peer SETTINGS have not arrived yet when a second (credential-less)
/// stream arrives after the first stream authenticated (`Next::DeferredSession`), the server waits
/// for peer SETTINGS and admits the stream iff `SETTING_VOLTO_SESSION = 1` arrives.
#[tokio::test]
async fn deferred_session_waits_for_peer_settings_before_deciding() {
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("echo listener");
    let target = echo.local_addr().expect("target addr").to_string();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });

    // Build a raw QPACK-encoded CONNECT HEADERS frame without reaching outside `h3api` (D78).
    let connect_frame = |creds: Option<&[u8]>| {
        let mut block = vec![0x00, 0x00, 0xcf, 0x50];
        block.push(u8::try_from(target.len()).expect("short authority"));
        block.extend_from_slice(target.as_bytes());
        if let Some(creds) = creds {
            // Literal name "proxy-authorization" (19 bytes -> 3-bit prefix 7 + 12).
            block.extend_from_slice(&[0x27, 0x0c]);
            block.extend_from_slice(b"proxy-authorization");
            block.push(u8::try_from(creds.len()).expect("short credential"));
            block.extend_from_slice(creds);
        }
        let mut frame = bytes::BytesMut::new();
        crate::varint::put_varint(&mut frame, 0x01);
        crate::varint::put_varint(&mut frame, crate::varint::len_u64(block.len()));
        frame.extend_from_slice(&block);
        frame.to_vec()
    };

    for send_session_setting in [true, false] {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        let (_trigger, shutdown) = crate::shutdown::channel();
        let cfg = "session_auth = true\n\
                   [auth]\n\
                   [[auth.users]]\n\
                   username = \"alice\"\n\
                   password = \"good1\"\n\
                   [security]\n\
                   allow_private_networks = true\n";
        let _handled = tokio::spawn(handle(
            server,
            tunnel::Shares::for_tests(generation_with(cfg)),
            shutdown,
            Counts::default(),
            None,
        ));

        // Open the client's control stream type byte, holding back SETTINGS until after stream 2.
        let mut control = client.open_uni().await.expect("open control stream");
        control.write_all(&[0x00]).await.expect("stream type");

        // Stream 1: authenticated CONNECT. Wait deterministically for its 200 response header so
        // `mark_authenticated` has completed before stream 2 arrives (while SETTINGS is unread).
        let (mut s1, mut r1) = client.open_bi().await.expect("stream 1");
        s1.write_all(&connect_frame(Some(b"Basic YWxpY2U6Z29vZDE=")))
            .await
            .expect("write stream 1");
        let mut s1_hdr = [0u8; 5];
        tokio::time::timeout(PROMPTLY, r1.read_exact(&mut s1_hdr))
            .await
            .expect("stream 1 response header")
            .expect("read stream 1 header");
        assert_eq!(s1_hdr, [0x01, 0x03, 0x00, 0x00, 0xd9], "stream 1 200");

        // Stream 2: credential-less CONNECT while SETTINGS has not arrived yet.
        let (mut s2, mut r2) = client.open_bi().await.expect("stream 2");
        s2.write_all(&connect_frame(None))
            .await
            .expect("write stream 2");
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Now deliver the client's SETTINGS frame (with or without SETTING_VOLTO_SESSION = 1).
        let settings_frame: &[u8] = if send_session_setting {
            &[0x04, 0x05, 0xa7, 0xc4, 0x91, 0xe3, 0x01]
        } else {
            &[0x04, 0x00]
        };
        control
            .write_all(settings_frame)
            .await
            .expect("write SETTINGS");

        // Read the response HEADERS frame on stream 2.
        let mut frame_hdr = [0u8; 2];
        tokio::time::timeout(PROMPTLY, r2.read_exact(&mut frame_hdr))
            .await
            .expect("stream 2 response header")
            .expect("read header");
        assert_eq!(frame_hdr[0], 0x01, "HEADERS frame");
        let mut block = vec![0u8; usize::from(frame_hdr[1])];
        r2.read_exact(&mut block).await.expect("read HEADERS block");
        if send_session_setting {
            assert_eq!(
                block,
                [0x00, 0x00, 0xd9],
                "stream 2 must answer 200 once SETTING_VOLTO_SESSION = 1 arrives"
            );
        } else {
            assert!(
                block.windows(3).any(|w| w == b"407"),
                "stream 2 must answer 407 when SETTINGS omits SETTING_VOLTO_SESSION: {block:02x?}"
            );
        }
    }
}

/// Exhaustively checks all 64 boolean input combinations of [`session_branch`]: an unauthenticated
/// connection never enters `Defer` or `AdmitSession`, and a request carrying credentials always
/// runs full authentication.
#[test]
fn session_branch_never_defers_or_admits_unauthenticated() {
    for mask in 0u8..64 {
        let has_credentials = (mask & 1) != 0;
        let auth_disabled = (mask & 2) != 0;
        let session_auth_config = (mask & 4) != 0;
        let is_authenticated = (mask & 8) != 0;
        let peer_settings_read = (mask & 16) != 0;
        let peer_session_auth = (mask & 32) != 0;
        let outcome = session_branch(
            has_credentials,
            auth_disabled,
            session_auth_config,
            is_authenticated,
            peer_settings_read,
            peer_session_auth,
        );
        if !is_authenticated {
            assert_eq!(outcome, SessionBranch::Authenticate, "mask={mask}");
        }
        if has_credentials || auth_disabled || !session_auth_config {
            assert_eq!(outcome, SessionBranch::Authenticate, "mask={mask}");
        }
        if outcome == SessionBranch::Defer {
            assert!(
                !has_credentials
                    && !auth_disabled
                    && session_auth_config
                    && is_authenticated
                    && !peer_settings_read,
                "mask={mask}"
            );
        }
    }
}

/// On `SessionBranch::Defer`, `judge` drops regular headers (`req.fields`) synchronously before
/// awaiting `PeerSettings::read()` (D153, D167), while preserving routing, CONNECT-UDP query
/// rejection, RFC 9297 §3.2 forbidden-field rejection, and 407 fallback once SETTINGS resolve.
#[tokio::test]
async fn deferred_session_drops_regular_fields_before_awaiting_settings() {
    let cfg = "session_auth = true\n\
               [auth]\n\
               [[auth.users]]\n\
               username = \"alice\"\n\
               password = \"good1\"\n";
    let (client, mut connection, default_ctx) = connected().await;
    let (peer_settings, release_settings) = h3api::PeerSettings::unread_for_tests(PROMPTLY);
    let ctx = Context::new(
        default_ctx.quic.clone(),
        peer_settings,
        tunnel::Shares::for_tests(generation_with(cfg)),
        Arc::default(),
        Arc::default(),
    );
    assert!(ctx.mark_authenticated(Some("alice")));

    async fn next_stream(client: &Client, connection: &mut h3api::Connection) -> h3api::Stream {
        let _req = client
            .h3
            .connect("example.test:443", &h3api::Fields::new())
            .await
            .expect("send stream");
        let resolver = tokio::time::timeout(PROMPTLY, connection.accept())
            .await
            .expect("accept")
            .expect("stream");
        let (_req, stream) = resolver.resolve().await.expect("resolve");
        stream
    }

    let filler = "x".repeat(256);
    let add_bulk_headers = |req: &mut Request| {
        for i in 0..32 {
            req.fields.append(
                format!("x-filler-{i}"),
                FieldValue::parse(filler.as_bytes()).expect("filler value"),
            );
        }
    };

    // 1. TCP CONNECT with large regular headers drops all fields before waiting, preserves
    //    `:authority`, and answers 407 once peer SETTINGS arrive without `SETTING_VOLTO_SESSION`.
    let stream1 = next_stream(&client, &mut connection).await;
    let mut tcp_req = request_with(&[]);
    add_bulk_headers(&mut tcp_req);
    let Next::DeferredSession(deferred_tcp, stream1) = judge(Ok((tcp_req, stream1)), &ctx) else {
        panic!("expected Next::DeferredSession for TCP CONNECT");
    };
    assert_eq!(deferred_tcp.fields.iter().count(), 0);
    assert_eq!(deferred_tcp.authority.as_deref(), Some("example.com:443"));

    // 2. CONNECT-UDP with large regular headers and a query string drops `req.fields` while
    //    preserving `req.query` so `udp::target` still rejects the query.
    let stream2 = next_stream(&client, &mut connection).await;
    let mut udp_query_req = Request::new(h3api::Method::Connect);
    udp_query_req.protocol = Some("connect-udp".into());
    udp_query_req.scheme = Some("https".into());
    udp_query_req.path = Some("/.well-known/masque/udp/example.com/443/".into());
    udp_query_req.query = Some("extra=1".into());
    add_bulk_headers(&mut udp_query_req);
    let Next::DeferredSession(deferred_query, _stream2) = judge(Ok((udp_query_req, stream2)), &ctx)
    else {
        panic!("expected Next::DeferredSession for CONNECT-UDP with query");
    };
    assert_eq!(deferred_query.fields.iter().count(), 0);
    assert_eq!(deferred_query.query.as_deref(), Some("extra=1"));
    assert_eq!(tunnel::udp::target(&deferred_query, 0), None);

    // 3. CONNECT-UDP with large regular headers and RFC 9297 §3.2 `content-length` drops the bulk
    //    headers while retaining the forbidden-field marker so `udp::target` still rejects it.
    let stream3 = next_stream(&client, &mut connection).await;
    let mut udp_cl_req = Request::new(h3api::Method::Connect);
    udp_cl_req.protocol = Some("connect-udp".into());
    udp_cl_req.scheme = Some("https".into());
    udp_cl_req.path = Some("/.well-known/masque/udp/example.com/443/".into());
    add_bulk_headers(&mut udp_cl_req);
    udp_cl_req.fields.append(
        "content-length",
        FieldValue::parse(filler.as_bytes()).expect("content-length value"),
    );
    let Next::DeferredSession(deferred_cl, _stream3) = judge(Ok((udp_cl_req, stream3)), &ctx)
    else {
        panic!("expected Next::DeferredSession for CONNECT-UDP with content-length");
    };
    assert_eq!(deferred_cl.fields.iter().count(), 1);
    assert!(deferred_cl.fields.contains("content-length"));
    assert_eq!(tunnel::udp::target(&deferred_cl, 0), None);

    // 4. Resolving SETTINGS without `SETTING_VOLTO_SESSION` falls back to 407.
    let _ = release_settings.send(true);
    assert!(matches!(
        decide_session(deferred_tcp, stream1, &ctx),
        Next::Refuse(None, _, Status::PROXY_AUTHENTICATION_REQUIRED, _)
    ));
}

#[tokio::test]
async fn take_slot_saturates_tunnels_counter_at_u64_max() {
    let (_client, _connection, context) = connected().await;
    context
        .tunnels
        .store(u64::MAX - 1, std::sync::atomic::Ordering::Relaxed);

    let first = request::take_slot(&context, 0).expect("first tunnel slot");
    assert_eq!(
        context.tunnels.load(std::sync::atomic::Ordering::Relaxed),
        u64::MAX
    );
    drop(first);

    let second = request::take_slot(&context, 4).expect("second tunnel slot");
    assert_eq!(
        context.tunnels.load(std::sync::atomic::Ordering::Relaxed),
        u64::MAX,
        "Context::tunnels must saturate at u64::MAX without wrapping"
    );
    drop(second);
}
