use super::*;

/// Asserts that `error` is the peer resetting the stream, with `code`.
#[track_caller]
pub fn assert_peer_reset(error: &volto::h3api::StreamError, code: u64) {
    assert_eq!(
        volto::h3api::peer_reset_code(error),
        Some(code),
        "expected the peer to reset the stream with {code:#x}, got {error:?}"
    );
}

/// Builds a classic CONNECT request: `:authority` and no more (RFC 9114 §4.4).
pub fn connect_request(authority: &str) -> Request {
    let mut request = Request::new(Method::Connect);
    request.authority = Some(authority.into());
    request
}

/// A hostname no resolver anywhere can answer for.
///
/// One 64-octet label and `.invalid`: 64 + 8 = 72 octets. A DNS label is at most 63 octets, so the
/// C library refuses the name with `EAI_NONAME` before it sends a query (seen on macOS, glibc and
/// musl), and no NXDOMAIN-hijacking resolver can answer it (D16). At 72 octets it is under
/// `MAX_HOST_LEN`, so the server takes it as a host and the request reaches the lookup. A name
/// over 255 octets is refused as malformed before any lookup. `volto::net`'s unit test uses the
/// same name.
pub fn unresolvable_host() -> String {
    "a".repeat(64) + ".invalid"
}

/// A field value from text a test authored.
#[track_caller]
pub fn field_value(value: &str) -> FieldValue {
    FieldValue::parse(value.as_bytes()).expect("a valid field value")
}

/// Adds credentials to a request, in the field decision D3 treats as primary.
///
/// Kept separate from `authorized_connect` for the requests that are not a classic CONNECT -- a
/// CONNECT-UDP one, or a credential no `basic_credentials` call could have produced.
#[track_caller]
pub fn authorize(request: &mut Request, credentials: &str) {
    request
        .fields
        .append("proxy-authorization", field_value(credentials));
}

/// A classic CONNECT carrying HTTP Basic credentials.
#[track_caller]
pub fn authorized_connect(authority: &str, username: &str, password: &str) -> Request {
    let mut request = connect_request(authority);
    authorize(&mut request, &basic_credentials(username, password));
    request
}

/// Builds a CONNECT-UDP request for `target` using the RFC 9298 §2 template.
///
/// `target_host` is percent-encoded per RFC 9298 §3, so an IPv6 literal arrives with escaped colons
/// and no brackets.
pub fn connect_udp_request(proxy: SocketAddr, host: &str, port: u16) -> Request {
    let encoded_host: String = host
        .chars()
        .map(|c| match c {
            ':' => "%3A".to_owned(),
            '[' => "%5B".to_owned(),
            ']' => "%5D".to_owned(),
            other => other.to_string(),
        })
        .collect();

    let mut request = Request::new(Method::Connect);
    request.scheme = Some("https".into());
    request.authority = Some(proxy.to_string().into());
    request.path = Some(format!("/.well-known/masque/udp/{encoded_host}/{port}/").into());
    request.protocol = Some(CONNECT_UDP.into());
    request
}

/// Sends `request` and waits for the response headers, asserting nothing about the answer.
///
/// For the tests whose subject *is* the answer: they assert on the status, or on a `Proxy-Status`
/// field, themselves. What is asserted here is only that an answer arrived within [`TIMEOUT`], and
/// a failure names the caller (D66).
#[track_caller]
pub fn respond_to(client: &mut H3Client, request: Request) -> impl Future<Output = Response> + '_ {
    let caller = Location::caller();
    async move { exchange(client, request, caller).await.0 }
}

/// [`respond_to`], keeping the request stream for cases that then use it.
#[track_caller]
pub fn send_and_respond(
    client: &mut H3Client,
    request: Request,
) -> impl Future<Output = (Response, ClientStream)> + '_ {
    exchange(client, request, Location::caller())
}

/// The body behind every helper that sends a request, with `caller` already captured.
///
/// Both halves are bounded: opening the stream waits for the server's stream credit, which a server
/// can withhold, and the response waits for the server.
async fn exchange(
    client: &mut H3Client,
    request: Request,
    caller: &'static Location<'static>,
) -> (Response, ClientStream) {
    let mut stream = tokio::time::timeout(TIMEOUT, client.send.send_request(request))
        .await
        .unwrap_or_else(|_| panic!("the request sent at {caller} was not sent within {TIMEOUT:?}"))
        .unwrap_or_else(|error| panic!("the request sent at {caller} failed: {error:?}"));

    let response = tokio::time::timeout(TIMEOUT, stream.recv_response())
        .await
        .unwrap_or_else(|_| {
            panic!("no response to the request sent at {caller} within {TIMEOUT:?}")
        })
        .unwrap_or_else(|error| {
            panic!("the response to the request sent at {caller} failed: {error:?}")
        });

    (response, stream)
}

/// The `Proxy-Status` (RFC 9209) a response carries, if it carries one.
///
/// The one spelling of the field name, and of the "a header value is text" step every reader of it
/// repeats. A value that is not ASCII text panics rather than reading as absent: this server writes
/// the field itself, so a value that cannot be read is a bug in it and not a refusal without a
/// reason.
#[track_caller]
pub fn proxy_status(response: &Response) -> Option<&str> {
    response
        .fields
        .get("proxy-status")
        .map(|value| value.to_str().expect("Proxy-Status is ASCII"))
}

/// Opens a CONNECT tunnel to `authority` and asserts it was accepted.
#[track_caller]
pub fn open_tcp_tunnel<'a>(
    client: &'a mut H3Client,
    authority: &'a str,
) -> impl Future<Output = ClientStream> + 'a {
    open_tcp_tunnel_at(client, authority, Location::caller())
}

/// The body behind [`open_tcp_tunnel`], with `caller` already captured.
pub async fn open_tcp_tunnel_at(
    client: &mut H3Client,
    authority: &str,
    caller: &'static Location<'static>,
) -> ClientStream {
    let (response, stream) = exchange(client, connect_request(authority), caller).await;
    assert_eq!(
        response.status,
        Status::OK,
        "the tunnel to {authority} opened at {caller} was refused: proxy-status={:?}",
        proxy_status(&response)
    );
    assert_tunnel_frames_no_content(&response, caller);
    stream
}

/// Asserts that a 2xx opening a TCP tunnel carries neither `Content-Length` nor
/// `Transfer-Encoding`.
///
/// RFC 9110 §8.6: "A server MUST NOT send a Content-Length header field in any 2xx (Successful)
/// response to a CONNECT request". RFC 9114 §4.1: "the Transfer-Encoding header field MUST NOT be
/// used". Protocol requirements rather than scaffolding, so every tunnel the suite opens is held to
/// them, as [`udp_session`] holds every session.
fn assert_tunnel_frames_no_content(response: &Response, caller: &'static Location<'static>) {
    assert!(
        !response.fields.contains("content-length"),
        "a 2xx to a CONNECT carries no Content-Length; tunnel opened at {caller}"
    );
    assert!(
        !response.fields.contains("transfer-encoding"),
        "an HTTP/3 response carries no Transfer-Encoding; tunnel opened at {caller}"
    );
}

/// [`open_tcp_tunnel`] against a server that requires credentials.
///
/// The same judgement, on a request built by [`authorized_connect`]: a server with `[auth]` users
/// answers an anonymous CONNECT with a 407, so a test that wants a tunnel there has to present the
/// pair it configured.
#[track_caller]
pub fn open_tcp_tunnel_as<'a>(
    client: &'a mut H3Client,
    authority: &'a str,
    username: &'a str,
    password: &'a str,
) -> impl Future<Output = ClientStream> + 'a {
    open_tcp_tunnel_as_at(client, authority, username, password, Location::caller())
}

/// The body behind [`open_tcp_tunnel_as`], with `caller` already captured.
pub async fn open_tcp_tunnel_as_at(
    client: &mut H3Client,
    authority: &str,
    username: &str,
    password: &str,
    caller: &'static Location<'static>,
) -> ClientStream {
    let request = authorized_connect(authority, username, password);
    let (response, stream) = exchange(client, request, caller).await;
    assert_eq!(
        response.status,
        Status::OK,
        "the tunnel to {authority} opened at {caller} as {username} was refused: \
         proxy-status={:?}",
        proxy_status(&response)
    );
    assert_tunnel_frames_no_content(&response, caller);
    stream
}

/// Opens a CONNECT-UDP session to `target` and returns its Quarter Stream ID.
#[track_caller]
pub fn open_udp_session<'a>(
    client: &'a mut H3Client,
    server: &'a TestServer,
    target: SocketAddr,
) -> impl Future<Output = (u64, ClientStream)> + 'a {
    let caller = Location::caller();
    udp_session(
        client,
        server,
        target.ip().to_string(),
        target.port(),
        caller,
    )
}

/// [`open_udp_session`] for a target named rather than addressed.
///
/// The RFC 9298 template carries a host, so a name is as legitimate a target as an address, and the
/// only way to let the proxy choose the family or to reach a name the resolver refuses.
#[track_caller]
pub fn open_udp_session_to<'a>(
    client: &'a mut H3Client,
    server: &'a TestServer,
    host: &str,
    port: u16,
) -> impl Future<Output = (u64, ClientStream)> + 'a + use<'a> {
    let caller = Location::caller();
    udp_session(client, server, host.to_owned(), port, caller)
}

/// The body behind both session helpers, with `caller` already captured.
pub async fn udp_session(
    client: &mut H3Client,
    server: &TestServer,
    host: String,
    port: u16,
    caller: &'static Location<'static>,
) -> (u64, ClientStream) {
    let (response, stream) = exchange(
        client,
        connect_udp_request(server.addr, &host, port),
        caller,
    )
    .await;

    assert_session_accepted(&response, &host, port, caller);

    let quarter_stream_id = datagram::quarter_stream_id(stream.id());
    (quarter_stream_id, stream)
}

/// Asserts that `response` opens the session to `host` and `port` requested at `caller`: a 200 that
/// announces the capsule protocol and frames no content.
///
/// [`udp_session`]'s judgement, for a test that reads the response itself.
pub fn assert_session_accepted(
    response: &Response,
    host: &str,
    port: u16,
    caller: &'static Location<'static>,
) {
    assert_eq!(
        response.status,
        Status::OK,
        "the session to {host}:{port} opened at {caller} was refused: proxy-status={:?}",
        proxy_status(response)
    );
    // RFC 9297 §3.4: the response should announce the capsule protocol, and §3.2 forbids
    // Content-Length, Content-Type and Transfer-Encoding on it. Protocol requirements rather than
    // scaffolding, so they belong to every session the suite opens.
    assert_eq!(
        response
            .fields
            .get("capsule-protocol")
            .and_then(FieldValue::to_str),
        Some("?1"),
        "the 2xx to the session opened at {caller} must carry Capsule-Protocol: ?1"
    );
    assert!(
        !response.fields.contains("content-length"),
        "a CONNECT-UDP response frames no content; session opened at {caller}"
    );
    assert!(
        !response.fields.contains("content-type"),
        "a CONNECT-UDP response frames no content; session opened at {caller}"
    );
    assert!(
        !response.fields.contains("transfer-encoding"),
        "a CONNECT-UDP response frames no content; session opened at {caller}"
    );
}

/// Queues one UDP payload for `quarter_stream_id` as an HTTP/3 datagram.
///
/// The outbound half of a CONNECT-UDP exchange. Queuing is asserted rather than the round trip:
/// what comes back — a reply, nothing, a drop counted somewhere — is what each caller is about, and
/// only failing to hand the datagram to quinn at all is a failure of the test rather than a result.
///
/// Takes the connection rather than an [`H3Client`] because the raw-stream tests have no client to
/// take it from.
#[track_caller]
pub fn send_udp_payload(quic: &quicapi::Connection, quarter_stream_id: u64, payload: &[u8]) {
    let caller = Location::caller();
    quic.send_datagram(datagram::encode_udp_payload(quarter_stream_id, payload))
        .unwrap_or_else(|error| panic!("the datagram sent at {caller} was not queued: {error}"));
}

/// Sends one datagram into a CONNECT-UDP session and returns what comes back.
///
/// The round trip every UDP test opens with: a payload out on `quarter_stream_id`, the target's
/// answer back on the same one. That the answer really is on the same one is asserted here rather
/// than left to each caller -- a payload delivered under another session's id is the Quarter Stream
/// ID class of bug this suite exists to catch, and no caller means to allow it.
#[track_caller]
pub fn udp_round_trip<'a>(
    client: &'a H3Client,
    quarter_stream_id: u64,
    payload: &'a [u8],
) -> impl Future<Output = Bytes> + 'a {
    udp_round_trip_at(client, quarter_stream_id, payload, Location::caller())
}

/// The body behind [`udp_round_trip`], with `caller` already captured.
pub async fn udp_round_trip_at(
    client: &H3Client,
    quarter_stream_id: u64,
    payload: &[u8],
    caller: &'static Location<'static>,
) -> Bytes {
    client
        .quic
        .send_datagram(datagram::encode_udp_payload(quarter_stream_id, payload))
        .unwrap_or_else(|error| panic!("the datagram sent at {caller} was not queued: {error}"));

    let answer = read_datagram(&client.quic, caller).await;
    assert_eq!(
        answer.quarter_stream_id, quarter_stream_id,
        "the answer to the datagram sent at {caller} arrived on another session"
    );
    answer.payload
}

/// Reads one HTTP/3 datagram off `quic` and decodes it.
///
/// The context id is checked here because RFC 9298 §5 gives a UDP payload exactly one: a datagram
/// under any other context is not a packet from the target, whatever else it may be. Which session
/// it belongs to is left to the caller, for the tests that interleave several.
#[track_caller]
pub fn recv_datagram(quic: &quicapi::Connection) -> impl Future<Output = datagram::Datagram> + '_ {
    read_datagram(quic, Location::caller())
}

/// The body behind both, with `caller` already captured.
pub async fn read_datagram(
    quic: &quicapi::Connection,
    caller: &'static Location<'static>,
) -> datagram::Datagram {
    let raw = tokio::time::timeout(TIMEOUT, quic.read_datagram())
        .await
        .unwrap_or_else(|_| panic!("no datagram reached {caller} within {TIMEOUT:?}"))
        .unwrap_or_else(|error| {
            panic!("the connection read at {caller} carries no datagrams: {error}")
        });

    let decoded = datagram::decode(raw).expect("server datagrams must be well formed");
    assert_eq!(
        decoded.context_id,
        datagram::CONTEXT_ID_UDP_PAYLOAD,
        "a UDP payload must use context 0; read at {caller}"
    );
    decoded
}

/// The payload of the next DATAGRAM capsule `decoder` can produce, if it has one.
///
/// The capsule fallback's counterpart to [`recv_datagram`], and it checks the same thing for the
/// same reason: RFC 9298 §4 reserves Context ID 0 for UDP payloads and §5 encodes them under it, so
/// a capsule under any other context is not a packet from the target.
///
/// `None` means the decoder needs more bytes, not that the stream ended, so a caller reads more and
/// asks again. Reading is left to the caller, which reads from a [`ClientStream`] or from a raw
/// `quinn::RecvStream`.
#[track_caller]
pub fn next_udp_payload(decoder: &mut volto::capsule::CapsuleDecoder) -> Option<Bytes> {
    let capsule = decoder.next_capsule().expect("well-formed capsules")?;
    let volto::capsule::Capsule::Datagram {
        context_id,
        payload,
    } = capsule;

    assert_eq!(
        context_id,
        datagram::CONTEXT_ID_UDP_PAYLOAD,
        "a UDP payload must travel under context 0"
    );
    Some(payload)
}

/// Reads from a client stream until `enough` accepts what has arrived, or until the server finishes
/// its sending side.
///
/// Returns the bytes read and whether the stream ended before `enough` did. The whole read is
/// bounded by `within`, not each chunk, so a stream that keeps delivering and never ends fails here
/// too. `caller` is the test's location, captured by the public helper that called this (D66).
async fn read_while(
    stream: &mut ClientStream,
    mut enough: impl FnMut(usize) -> bool,
    within: Duration,
    caller: &'static Location<'static>,
) -> (Vec<u8>, bool) {
    let deadline = tokio::time::Instant::now() + within;
    let mut out = Vec::new();
    while !enough(out.len()) {
        let chunk = tokio::time::timeout_at(deadline, stream.recv_data())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "the read at {caller} timed out after {} bytes and {within:?}",
                    out.len()
                )
            })
            .unwrap_or_else(|error| {
                panic!(
                    "the read at {caller} failed after {} bytes: {error:?}",
                    out.len()
                )
            });

        match chunk {
            Some(chunk) => out.extend_from_slice(&chunk),
            None => return (out, true),
        }
    }

    (out, false)
}

/// Reads from a client stream until at least `n` bytes have arrived.
#[track_caller]
pub fn read_at_least(stream: &mut ClientStream, n: usize) -> impl Future<Output = Vec<u8>> + '_ {
    at_least(stream, n, Location::caller())
}

/// The body behind [`read_at_least`] and [`echoes`], with `caller` already captured.
pub async fn at_least(
    stream: &mut ClientStream,
    n: usize,
    caller: &'static Location<'static>,
) -> Vec<u8> {
    let (out, ended) = read_while(stream, |read| read >= n, TIMEOUT, caller).await;
    assert!(
        !ended,
        "the stream read at {caller} ended after {} of {n} bytes",
        out.len()
    );
    out
}

/// Reads from a client stream until the server finishes its sending side.
#[track_caller]
pub fn read_to_end(stream: &mut ClientStream) -> impl Future<Output = Vec<u8>> + '_ {
    read_to_end_within(stream, TIMEOUT)
}

/// [`read_to_end`] with the whole read bounded by `within` rather than [`TIMEOUT`].
///
/// For the test of the bound itself, which would otherwise wait out [`TIMEOUT`] by construction.
#[track_caller]
pub fn read_to_end_within(
    stream: &mut ClientStream,
    within: Duration,
) -> impl Future<Output = Vec<u8>> + '_ {
    let caller = Location::caller();
    async move { read_while(stream, |_| false, within, caller).await.0 }
}

/// `len` bytes of a pattern that a gap or a reordering would break, for an answer a test sends.
pub fn answer_of(len: usize) -> Vec<u8> {
    (0..len)
        .map(|at| u8::try_from(at % 251).expect("under 256"))
        .collect()
}

/// Sends `payload` through an open tunnel and asserts the target echoes it.
///
/// Proves a tunnel is established rather than only answered, against a target spawned by
/// [`spawn_echo_target`].
#[track_caller]
pub fn echoes<'a>(
    stream: &'a mut ClientStream,
    payload: &'a [u8],
) -> impl Future<Output = ()> + 'a {
    echoes_at(stream, payload, Location::caller())
}

/// The body behind [`echoes`], with `caller` already captured.
pub async fn echoes_at(
    stream: &mut ClientStream,
    payload: &[u8],
    caller: &'static Location<'static>,
) {
    stream
        .send_data(Bytes::copy_from_slice(payload))
        .await
        .unwrap_or_else(|error| {
            panic!("the payload sent at {caller} did not reach the tunnel: {error}")
        });

    let echoed = at_least(stream, payload.len(), caller).await;
    assert_eq!(
        echoed, payload,
        "the tunnel used at {caller} echoed the wrong bytes"
    );
}

/// Half-closes `stream` and reads until the server finishes its own side.
///
/// The tail of a tunnel's life, and the shape of RFC 9114 §4.4's half-close as a client sees it:
/// the FIN reaches the target as a write shutdown, the target answers its own EOF, and the server
/// finishes the response stream. Returning only once that has happened is what makes a caller's
/// next assertion — a slot given back, a file descriptor closed — about a tunnel that is really
/// over.
///
/// Whatever arrived after the FIN is handed back, for the callers that assert nothing did.
#[track_caller]
pub fn close_and_drain(stream: &mut ClientStream) -> impl Future<Output = Vec<u8>> + '_ {
    close_and_drain_at(stream, Location::caller())
}

/// The body behind [`close_and_drain`], with `caller` already captured.
pub async fn close_and_drain_at(
    stream: &mut ClientStream,
    caller: &'static Location<'static>,
) -> Vec<u8> {
    stream
        .finish()
        .unwrap_or_else(|error| panic!("the stream finished at {caller} was gone: {error}"));
    read_while(stream, |_| false, TIMEOUT, caller).await.0
}

/// Waits until `counter` has reached `n`, within [`TIMEOUT`].
///
/// For a target that counts what reaches it, such as the one [`spawn_silent_udp_target`] returns.
/// The sends that feed it are fire-and-forget, so the count is waited for rather than read once. A
/// count past `n` is not a failure here; a caller that means exactly `n` asserts that afterwards.
#[track_caller]
pub fn counted_at_least(counter: &AtomicU64, n: u64) -> impl Future<Output = ()> + '_ {
    let caller = Location::caller();
    async move {
        let deadline = Instant::now() + TIMEOUT;
        while counter.load(Ordering::Relaxed) < n {
            assert!(
                Instant::now() < deadline,
                "at {caller}: the count was {} of {n} after {TIMEOUT:?}",
                counter.load(Ordering::Relaxed)
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// The `Proxy-Status` of the server's answer to a request on a connection whose tunnel slots are
/// all taken: `ProxyError::ConnectionLimitReached` in `src/tunnel/status.rs`, sent with a 503 by
/// `take_slot` in `src/conn.rs`.
const TUNNEL_LIMIT_REACHED: &str = "volto; error=connection_limit_reached";

/// Sends a CONNECT to `authority` until one is answered with a 200, for at most `within`.
///
/// For a tunnel slot the server gives back a moment after a tunnel ends: the slot returns when the
/// server-side task does, which the client cannot see, so the request is repeated every 50 ms
/// rather than sent once. Only the answer to a full tunnel table is repeated: a 503 whose
/// `Proxy-Status` is [`TUNNEL_LIMIT_REACHED`]. Any other answer fails at once and names its status
/// and its `Proxy-Status`. A failure names the caller, and a wait that runs out also names the
/// number of refusals.
#[track_caller]
pub fn connect_until_accepted<'a>(
    client: &'a mut H3Client,
    authority: &'a str,
    within: Duration,
) -> impl Future<Output = ()> + 'a {
    let caller = Location::caller();
    async move {
        let deadline = Instant::now() + within;
        let mut refusals = 0u32;
        loop {
            let (response, _) = exchange(client, connect_request(authority), caller).await;
            if response.status == Status::OK {
                return;
            }
            assert!(
                response.status == Status::SERVICE_UNAVAILABLE
                    && proxy_status(&response) == Some(TUNNEL_LIMIT_REACHED),
                "at {caller}: a CONNECT to {authority} was answered {:?} with Proxy-Status \
                 {:?}, which is not the tunnel limit's answer",
                response.status,
                proxy_status(&response)
            );
            refusals += 1;
            assert!(
                Instant::now() < deadline,
                "at {caller}: {refusals} CONNECTs to {authority} met the tunnel limit in \
                 {within:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
