use super::split_authority;
use crate::h3api::Code;
use crate::quicapi;
use crate::tunnel::lab::Answer;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;

#[test]
fn accepts_host_and_port() {
    assert_eq!(
        split_authority("example.com:443"),
        Ok(("example.com".to_owned(), 443))
    );
    assert_eq!(
        split_authority("192.0.2.1:8080"),
        Ok(("192.0.2.1".to_owned(), 8080))
    );
}

#[test]
fn accepts_bracketed_ipv6() {
    assert_eq!(
        split_authority("[2001:db8::1]:443"),
        Ok(("2001:db8::1".to_owned(), 443))
    );
    assert_eq!(split_authority("[::1]:53"), Ok(("::1".to_owned(), 53)));
}

#[test]
fn rejects_missing_or_bad_port() {
    assert!(split_authority("example.com").is_err());
    assert!(split_authority("example.com:").is_err());
    assert!(split_authority("example.com:0").is_err());
    assert!(split_authority("example.com:99999").is_err());
    assert!(split_authority("example.com:http").is_err());
    assert!(split_authority("[2001:db8::1]").is_err());
    assert!(split_authority("[2001:db8::1]443").is_err());
}

/// RFC 3986 §3.2.3 spells a port `*DIGIT`, and `u16::from_str` also takes a sign; see
/// `tunnel::parse_port`.
#[test]
fn rejects_a_port_that_is_not_digits() {
    for authority in [
        "example.com:+443",
        "example.com:-443",
        "example.com: 443",
        "example.com:443 ",
        "[2001:db8::1]:+443",
    ] {
        assert!(
            split_authority(authority).is_err(),
            "{authority} must not be dialled"
        );
    }
}

/// A port has one spelling (see `tunnel::parse_port`): a leading zero is refused as a sign is, and
/// zero alone keeps its own refusal.
#[test]
fn rejects_a_port_with_a_leading_zero() {
    for authority in [
        "example.com:0443",
        "example.com:00443",
        "example.com:080",
        "example.com:00",
        "[2001:db8::1]:0443",
    ] {
        assert_eq!(
            split_authority(authority),
            Err("port has a leading zero"),
            "{authority} must not be dialled"
        );
    }
    assert_eq!(
        split_authority("example.com:0"),
        Err("port must not be zero")
    );
    assert_eq!(
        split_authority("example.com:80"),
        Ok(("example.com".to_owned(), 80))
    );
}

#[test]
fn rejects_ambiguous_and_malformed_hosts() {
    assert!(split_authority(":443").is_err());
    assert!(split_authority("2001:db8::1:443").is_err());
    assert!(split_authority("[2001:db8::1:443").is_err());
    assert!(split_authority("user:pass@example.com:443").is_err());
}

/// A bracket anywhere but around the whole host is not part of a host.
///
/// `uri_authority` passes them through wherever RFC 3986 allows the character, so this is where the
/// shape is judged, and `example.com]` must not become `example.com` on the way to the resolver.
#[test]
fn rejects_a_stray_bracket_in_a_host() {
    assert!(split_authority("example.com]:443").is_err());
    assert!(split_authority("example.com[:443").is_err());
    assert!(split_authority("[example.com:443").is_err());
    assert!(split_authority("exa]mple.com:443").is_err());
}

/// The bracketed arm judges the same shape: `[a[b]:443` gets the 400 the unbracketed arm gives,
/// rather than reaching the resolver as `a[b`.
#[test]
fn rejects_a_stray_bracket_inside_an_ip_literal() {
    assert!(split_authority("[a[b]:443").is_err());
    assert!(split_authority("[2001:db8[::1]:443").is_err());
    assert!(split_authority("[[2001:db8::1]:443").is_err());
}

// -----------------------------------------------------------------------
// The 200 before the connect (D135)
// -----------------------------------------------------------------------
//
// `establish` on a live loopback request stream, with a dial step the test holds shut until it
// opens a gate. The gate, not a timer, decides when the target answers, so "the 200 is out before
// the target has answered" is an order the test fixes rather than a race it hopes to win.

/// The 200 as this server writes it: a HEADERS frame (type 0x01) of three bytes, the two-byte QPACK
/// prefix of an empty dynamic table, then the static table's `:status 200` (index 25, RFC 9204
/// Appendix A) as an indexed field line, 0xc0 | 25.
const ANSWERED_200: [u8; 5] = [0x01, 0x03, 0x00, 0x00, 0xd9];

/// The wait for anything that should happen promptly on loopback.
const PROMPTLY: Duration = Duration::from_secs(10);

/// What a setup test works on: the connection's context, the request stream as `establish` receives
/// it, and the client's end of that stream, whose connection is kept so that it stays open.
struct Setup {
    ctx: crate::tunnel::Context,
    stream: crate::h3api::Stream,
    send: quicapi::SendStream,
    recv: quicapi::RecvStream,
    _client: quicapi::Connection,
}

/// A request stream on a live loopback connection, and the context of that connection under
/// `limits`, the keys of a `[limits]` table. Loopback targets are allowed, as `tests/common`'s
/// `ALLOW_PRIVATE` allows them.
///
/// The client opens the stream with an empty DATA frame, which carries nothing to the target and
/// makes the stream exist for the server. With `stop_first`, the client also stops reading the
/// response before the stream is handed over, and the server has received that STOP_SENDING by
/// then, so the write of any answer fails.
async fn setup(limits: &str, stop_first: bool) -> Setup {
    setup_on(
        crate::quic::tests::default_loopback_pair().await,
        limits,
        stop_first,
    )
    .await
}

/// [`setup`] on the connection `(client, server)`.
async fn setup_on(
    (client, server): (quicapi::Connection, quicapi::Connection),
    limits: &str,
    stop_first: bool,
) -> Setup {
    let (mut send, mut recv) = client.open_bi().await.expect("open a request stream");
    send.write_all(&[0x00, 0x00])
        .await
        .expect("write an empty DATA frame");
    if stop_first {
        recv.stop(quicapi::VarInt::from_u32(0))
            .expect("stop the response direction");
    }
    let (server_send, server_recv) = server.accept_bi().await.expect("accept the stream");
    if stop_first {
        let stopped = tokio::time::timeout(PROMPTLY, server_send.stopped())
            .await
            .expect("the STOP_SENDING reaches the server");
        assert!(
            stopped.is_ok(),
            "the client stopped the stream: {stopped:?}"
        );
    }
    let stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);

    let ctx = crate::tunnel::lab::test_context(
        server,
        true,
        &format!("[security]\nallow_private_networks = true\n[limits]\n{limits}"),
    );
    Setup {
        ctx,
        stream,
        send,
        recv,
        _client: client,
    }
}

/// What the gated dial does once its gate opens.
#[derive(Clone, Copy)]
enum Then {
    /// Connects to the address it was given.
    Connects,
    /// Fails as a port nobody listens on fails.
    Refuses,
    /// Refuses on its first call and connects on every later one.
    RefusesFirst,
    /// Fails as a host with no descriptor left fails, a failure of this host's own (D89).
    Exhausted,
}

/// A dial step that counts its calls, waits for a permit of `gate`, and then does what `then` says.
fn gated_dial<'a>(
    gate: &'a std::sync::Arc<tokio::sync::Semaphore>,
    calls: &'a std::cell::Cell<usize>,
    then: Then,
) -> impl Fn(SocketAddr) -> std::pin::Pin<Box<dyn Future<Output = io::Result<TcpStream>>>> + 'a {
    move |address| {
        calls.set(calls.get() + 1);
        let first = calls.get() == 1;
        let gate = gate.clone();
        Box::pin(async move {
            let _permit = gate.acquire().await.expect("the gate stays open");
            match then {
                Then::Connects => TcpStream::connect(address).await,
                Then::RefusesFirst if !first => TcpStream::connect(address).await,
                Then::Refuses | Then::RefusesFirst => {
                    Err(io::Error::from(io::ErrorKind::ConnectionRefused))
                }
                Then::Exhausted => Err(io::Error::from(rustix::io::Errno::MFILE)),
            }
        })
    }
}

/// Reads the client's next bytes, which must be the 200 and nothing else.
async fn reads_the_200(recv: &mut quicapi::RecvStream, what: &str) {
    let mut answer = [0u8; ANSWERED_200.len()];
    tokio::time::timeout(Duration::from_secs(3), recv.read_exact(&mut answer))
        .await
        .unwrap_or_else(|_| panic!("{what}: no 200 reached the client"))
        .expect("read the 200");
    assert_eq!(answer, ANSWERED_200, "{what}: the response is the 200");
}

/// Asserts that both halves of the client's request stream were ended with `code`: the response
/// direction reset, the upload stopped.
async fn ends_with(code: Code, send: &quicapi::SendStream, recv: &mut quicapi::RecvStream) {
    let code = code.value();
    let next = tokio::time::timeout(PROMPTLY, recv.read_chunk(usize::MAX, true))
        .await
        .expect("the response direction ends");
    match next {
        Err(quicapi::ReadError::Reset(reset)) => assert_eq!(reset.into_inner(), code),
        other => panic!("after the 200 the response must be reset, not {other:?}"),
    }
    let stopped = tokio::time::timeout(PROMPTLY, send.stopped())
        .await
        .expect("the upload is stopped");
    assert_eq!(
        stopped.ok().flatten().map(quicapi::VarInt::into_inner),
        Some(code),
        "the upload must be stopped with the code the response was reset with"
    );
}

/// With the key on, the default, the 200 reaches the client while the dial is still held, and the
/// tunnel is established once the target answers.
#[tokio::test]
async fn the_200_goes_out_before_the_target_answers() {
    let Setup {
        ctx,
        mut stream,
        mut recv,
        ..
    } = setup("", false).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let authority = listener.local_addr().expect("address").to_string();
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let calls = std::cell::Cell::new(0);

    let (tcp, ()) = tokio::join!(
        super::establish(
            &authority,
            &mut stream,
            &ctx,
            gated_dial(&gate, &calls, Then::Connects)
        ),
        async {
            reads_the_200(&mut recv, "with the dial held").await;
            gate.add_permits(1);
        },
    );

    let tcp = tcp.expect("the target answered once the gate opened");
    assert_eq!(tcp.peer_addr().ok(), listener.local_addr().ok());
    assert_eq!(calls.get(), 1, "one address, one dial");
}

/// Bytes the client sends after the 200 and before the target answers reach the target, in order,
/// once it does.
///
/// They wait in the QUIC stream's receive window: nothing reads the request stream until the relay
/// splits it.
#[tokio::test]
async fn bytes_sent_behind_the_200_reach_the_target_in_order() {
    let setup = setup("", false).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let authority = listener.local_addr().expect("address").to_string();

    let calls = relays_bytes_sent_behind_the_200(setup, listener, &authority, Then::Connects).await;
    assert_eq!(calls, 1, "one address, one dial");
}

/// The same when the target's first address refuses and a later one connects.
#[tokio::test]
async fn bytes_sent_behind_the_200_survive_a_first_address_that_fails() {
    let mut setup = setup("", false).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    // The name resolves to an address the dial refuses, then to the listener's.
    setup.ctx.resolver = crate::tunnel::lab::Lab::new(
        Answer::Addresses(Duration::ZERO, vec!["127.0.0.2", "127.0.0.1"]),
        Answer::NoData(Duration::ZERO),
        Answer::Never,
    )
    .resolver;
    let authority = format!("example.test:{port}");

    let calls =
        relays_bytes_sent_behind_the_200(setup, listener, &authority, Then::RefusesFirst).await;
    assert_eq!(calls, 2, "the first address failed, the second connected");
}

/// Sets a tunnel to `authority` up with its dial held until the client has sent two DATA frames
/// behind the 200, then lets the dial do what `then` says and relays. Asserts that the target that
/// `listener` accepts reads both frames whole and in order, and returns how many dials were made.
async fn relays_bytes_sent_behind_the_200(
    Setup {
        ctx,
        mut stream,
        mut send,
        mut recv,
        ..
    }: Setup,
    listener: tokio::net::TcpListener,
    authority: &str,
    then: Then,
) -> usize {
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let calls = std::cell::Cell::new(0);

    let (tcp, ()) = tokio::join!(
        super::establish(
            authority,
            &mut stream,
            &ctx,
            gated_dial(&gate, &calls, then)
        ),
        async {
            reads_the_200(&mut recv, "with the dial held").await;
            // Two DATA frames, the first bytes a client sends once it has its 200, while the target
            // has not answered yet.
            send.write_all(&[0x00, 0x06, b'f', b'i', b'r', b's', b't', b' '])
                .await
                .expect("send the first frame");
            send.write_all(&[0x00, 0x06, b's', b'e', b'c', b'o', b'n', b'd'])
                .await
                .expect("send the second frame");
            gate.add_permits(1);
        },
    );
    let tcp = tcp.expect("the target answered once the gate opened");

    let relayed = tokio::time::timeout(PROMPTLY, async {
        tokio::join!(super::relay::relay(authority, stream, tcp, &ctx), async {
            let (mut target, _) = listener.accept().await.expect("accept");
            let mut received = [0u8; 12];
            tokio::io::AsyncReadExt::read_exact(&mut target, &mut received)
                .await
                .expect("the target reads the client's bytes");
            assert_eq!(&received, b"first second");
            // The target hangs up and the client finishes: both directions end and the relay
            // returns.
            drop(target);
            send.finish().expect("finish the upload");
        })
    })
    .await;
    assert!(relayed.is_ok(), "the relay ended");
    calls.get()
}

/// A dial that fails after the 200 ends the stream with H3_CONNECT_ERROR on both halves, sends no
/// other status, and is counted as a failed connect.
#[tokio::test]
async fn a_connect_that_fails_after_the_200_ends_both_halves_with_connect_error() {
    let ctx = fails_after_the_200(Then::Refuses, Code::H3_CONNECT_ERROR).await;
    let (resolves, connects, _) = ctx.failed_setups.read();
    assert_eq!(
        (resolves, connects),
        (0, 1),
        "one failed connect is counted"
    );
}

/// Sets a tunnel up whose dial, held until the client has read the 200, then fails as `then` says,
/// and asserts that both halves of the stream end with `code`. Returns the connection's context.
async fn fails_after_the_200(then: Then, code: Code) -> crate::tunnel::Context {
    let Setup {
        ctx,
        mut stream,
        send,
        mut recv,
        ..
    } = setup("", false).await;
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let calls = std::cell::Cell::new(0);

    let (tcp, ()) = tokio::join!(
        super::establish(
            "127.0.0.1:9",
            &mut stream,
            &ctx,
            gated_dial(&gate, &calls, then)
        ),
        async {
            reads_the_200(&mut recv, "with the dial held").await;
            gate.add_permits(1);
        },
    );

    assert!(tcp.is_none(), "a dial that fails establishes nothing");
    ends_with(code, &send, &mut recv).await;
    ctx
}

/// The budget ending after the 200 ends the stream the same way.
///
/// One second of `connect_timeout` and a dial that never completes, on the real clock: the QUIC
/// connection under the stream runs timers of its own.
#[tokio::test]
async fn the_budget_ending_after_the_200_ends_both_halves_with_connect_error() {
    let Setup {
        ctx,
        mut stream,
        send,
        mut recv,
        ..
    } = setup("connect_timeout = 1", false).await;
    let started = tokio::time::Instant::now();

    let (tcp, ()) = tokio::join!(
        super::establish("127.0.0.1:9", &mut stream, &ctx, |_| {
            std::future::pending::<io::Result<TcpStream>>()
        }),
        reads_the_200(&mut recv, "with the dial in flight"),
    );

    assert!(
        tcp.is_none(),
        "a dial that never answers establishes nothing"
    );
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "the budget, not something sooner, ended the setup"
    );
    ends_with(Code::H3_CONNECT_ERROR, &send, &mut recv).await;
    assert_eq!(ctx.failed_setups.read().1, 1);
}

/// A dial that fails after the 200 because this host has no descriptor left ends the stream with
/// H3_INTERNAL_ERROR on both halves: the failure says nothing about the target (D89).
#[tokio::test]
async fn a_local_failure_after_the_200_ends_both_halves_with_internal_error() {
    fails_after_the_200(Then::Exhausted, Code::H3_INTERNAL_ERROR).await;
}

/// A client that gives its request up after the early 200, while the target still connects, is
/// noticed once the target has answered: the established line, then the close line with
/// `ended=client_abort`, and the target meets a reset.
#[test]
fn a_client_that_leaves_after_the_200_ends_its_tunnel_as_a_client_abort() {
    let logged = crate::logfmt::captured("volto::tunnel=debug", || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let Setup {
                ctx,
                mut stream,
                mut send,
                mut recv,
                ..
            } = setup("", false).await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let authority = listener.local_addr().expect("address").to_string();
            let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
            let calls = std::cell::Cell::new(0);

            let (tcp, ()) = tokio::join!(
                super::establish(
                    &authority,
                    &mut stream,
                    &ctx,
                    gated_dial(&gate, &calls, Then::Connects)
                ),
                async {
                    reads_the_200(&mut recv, "with the dial held").await;
                    // The client gives the request up on both halves, with H3_REQUEST_CANCELLED.
                    let cancelled = quicapi::VarInt::from_u32(0x10c);
                    send.reset(cancelled).expect("reset the upload");
                    recv.stop(cancelled).expect("stop the response");
                    gate.add_permits(1);
                },
            );
            let tcp = tcp.expect("the tunnel is established once the target answers");
            let (mut target, _) = listener.accept().await.expect("accept");

            tokio::time::timeout(PROMPTLY, super::relay::relay(&authority, stream, tcp, &ctx))
                .await
                .expect("the relay ends");
            the_target_reads_a_reset(&mut target).await;
        });
    });

    let established = logged
        .find("tcp tunnel established")
        .unwrap_or_else(|| panic!("the tunnel was established:\n{logged}"));
    let closed = logged[established..]
        .lines()
        .find(|line| line.contains("tcp tunnel closed"))
        .unwrap_or_else(|| panic!("the close line follows the established one:\n{logged}"));
    assert!(
        closed.contains("ended=client_abort"),
        "the tunnel ends as a client abort: {closed}"
    );
}

/// The other family's addresses meet the destination policy before the walk dials them. The name
/// answers with a documentation address, which the open policy allows and which refuses the
/// connect, and with an IPv6 multicast address, which no setting allows: only the first is dialled.
#[tokio::test]
async fn the_other_familys_address_the_policy_refuses_is_not_dialled() {
    use crate::tunnel::lab::{Answer, Lab, at, ms};

    let mut setup = setup("", false).await;
    setup.ctx.resolver = Lab::new(
        Answer::Addresses(ms(0), vec!["192.0.2.1"]),
        Answer::Addresses(ms(0), vec!["ff02::1"]),
        Answer::Never,
    )
    .resolver;
    let dialled = std::cell::RefCell::new(Vec::new());

    let tcp = super::establish(
        "example.test:443",
        &mut setup.stream,
        &setup.ctx,
        |address| {
            dialled.borrow_mut().push(address);
            std::future::ready(Err::<TcpStream, _>(io::Error::from(
                io::ErrorKind::ConnectionRefused,
            )))
        },
    )
    .await;

    assert!(tcp.is_none(), "a refused dial establishes nothing");
    assert_eq!(dialled.into_inner(), vec![at("192.0.2.1")]);
}

/// A 200 that cannot be written starts no dial.
#[tokio::test]
async fn a_200_that_is_not_sent_dials_nothing() {
    let Setup {
        ctx, mut stream, ..
    } = setup("", true).await;
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let calls = std::cell::Cell::new(0);

    let tcp = tokio::time::timeout(
        PROMPTLY,
        super::establish(
            "127.0.0.1:9",
            &mut stream,
            &ctx,
            gated_dial(&gate, &calls, Then::Refuses),
        ),
    )
    .await
    .expect("the setup ends");

    assert!(tcp.is_none());
    assert_eq!(calls.get(), 0, "a 200 that did not land must dial nothing");
    assert_eq!(
        ctx.failed_setups.read().1,
        0,
        "no connect was tried, so none failed"
    );
}

/// With the key off, RFC 9114 §4.4's order: nothing is on the stream while the dial is held, and a
/// dial that fails is answered with a status, which is a HEADERS frame and not a reset.
#[tokio::test]
async fn with_the_key_off_the_status_follows_the_connect() {
    let Setup {
        ctx,
        mut stream,
        mut recv,
        ..
    } = setup("answer_before_connect = false", false).await;
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let calls = std::cell::Cell::new(0);

    let (tcp, ()) = tokio::join!(
        super::establish(
            "127.0.0.1:9",
            &mut stream,
            &ctx,
            gated_dial(&gate, &calls, Then::Refuses)
        ),
        async {
            let mut byte = [0u8; 1];
            let early =
                tokio::time::timeout(Duration::from_millis(300), recv.read_exact(&mut byte)).await;
            assert!(early.is_err(), "nothing may be sent before the connect");
            gate.add_permits(1);
        },
    );

    assert!(tcp.is_none());
    let mut kind = [0u8; 1];
    tokio::time::timeout(PROMPTLY, recv.read_exact(&mut kind))
        .await
        .expect("the refusal arrives")
        .expect("the refusal is a frame, not a reset");
    assert_eq!(kind, [0x01], "the refusal is a HEADERS frame");
    assert_eq!(ctx.failed_setups.read().1, 1);
}

/// Asserts that the next read on the target's end meets a TCP reset.
pub(super) async fn the_target_reads_a_reset(target: &mut TcpStream) {
    let mut buf = [0u8; 64];
    let read = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::io::AsyncReadExt::read(target, &mut buf),
    )
    .await
    .expect("the close reaches the target");
    assert!(
        matches!(&read, Err(error) if error.kind() == io::ErrorKind::ConnectionReset),
        "the target must meet a reset, not {read:?}"
    );
}

/// A loopback connection whose client grants four bytes of window per stream and reads nothing, as
/// `tests/it_setup_under_load.rs` builds one. A 200 is a HEADERS frame of five bytes
/// ([`ANSWERED_200`]), so its write stays one byte short and parks.
async fn narrow_loopback_pair() -> (quicapi::Connection, quicapi::Connection) {
    crate::tunnel::lab::loopback_pair_with_client_window(4).await
}

/// With the key off, a setup cut while its 200 is being written closes the target it reached with a
/// reset, as RFC 9114 §4.4 asks for a stream that ends under a tunnel, and not with a FIN.
///
/// The client's window holds the 200 one byte short, so the write parks after the target has
/// accepted. Dropping the setup there is what `conn::handle` does to its request tasks when the
/// connection ends.
#[tokio::test]
async fn a_setup_cut_while_its_200_is_written_resets_the_target() {
    let Setup {
        ctx,
        mut stream,
        send: _send,
        recv: _recv,
        _client: client,
    } = setup_on(
        narrow_loopback_pair().await,
        "answer_before_connect = false",
        false,
    )
    .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let authority = listener.local_addr().expect("address").to_string();

    let mut setup = Box::pin(super::establish(
        &authority,
        &mut stream,
        &ctx,
        TcpStream::connect,
    ));
    let mut target = tokio::select! {
        tcp = &mut setup => panic!("the setup ended before the target accepted: {tcp:?}"),
        accepted = tokio::time::timeout(PROMPTLY, listener.accept()) => {
            accepted.expect("the target is dialled").expect("accept").0
        }
    };
    // The client never reads, so once the server reports the 200 blocked by the window the setup
    // stays parked in its write.
    let blocked = async {
        while client.stats().frame_rx.stream_data_blocked == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        tcp = &mut setup => panic!(
            "the 200 fitted the client's window, so nothing was cut while it was written: {tcp:?}"
        ),
        waited = tokio::time::timeout(PROMPTLY, blocked) => {
            waited.expect("the server reports the 200 blocked by the client's window");
        }
    }
    drop(setup);

    the_target_reads_a_reset(&mut target).await;
}

/// With `[server] session_auth = true` and `[limits] answer_before_connect = true`, a peer that
/// negotiated `SETTING_VOLTO_SESSION = 1` receives RFC 9114 §4.4 response order (status after the
/// connect), while a peer that did not advertise the setting still receives the early 200.
#[tokio::test]
async fn session_active_overrides_answer_before_connect_while_non_session_keeps_early_200() {
    // Negotiated session_auth: no early 200 while dial is held, HEADERS refusal on failure.
    {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        let (mut send, mut recv) = client.open_bi().await.expect("open stream");
        send.write_all(&[0x00, 0x00])
            .await
            .expect("empty DATA frame");
        let (server_send, server_recv) = server.accept_bi().await.expect("accept stream");
        let mut stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);
        let shares = crate::tunnel::Shares::for_tests(std::sync::Arc::new(
            crate::tunnel::Generation::new(std::sync::Arc::new(crate::tunnel::lab::test_config(
                "session_auth = true\n[security]\nallow_private_networks = true\n\
                 [limits]\nanswer_before_connect = true\n",
            ))),
        ));
        let ctx = crate::tunnel::Context::new(
            server,
            crate::h3api::PeerSettings::for_tests_with(true, true),
            shares,
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            std::sync::Arc::new(crate::tunnel::FailedSetups::default()),
        );
        let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let calls = std::cell::Cell::new(0);

        let (tcp, ()) = tokio::join!(
            super::establish(
                "127.0.0.1:9",
                &mut stream,
                &ctx,
                gated_dial(&gate, &calls, Then::Refuses)
            ),
            async {
                let mut byte = [0u8; 1];
                let early =
                    tokio::time::timeout(Duration::from_millis(300), recv.read_exact(&mut byte))
                        .await;
                assert!(early.is_err(), "no early 200 when session_auth is active");
                gate.add_permits(1);
            },
        );
        assert!(tcp.is_none());
        let mut kind = [0u8; 1];
        tokio::time::timeout(PROMPTLY, recv.read_exact(&mut kind))
            .await
            .expect("refusal arrives")
            .expect("HEADERS frame, not a reset");
        assert_eq!(kind, [0x01], "refusal is a HEADERS frame");
    }

    // Peer without SETTING_VOLTO_SESSION = 1 on the same server config: early 200 is preserved.
    {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        let (mut send, mut recv) = client.open_bi().await.expect("open stream");
        send.write_all(&[0x00, 0x00])
            .await
            .expect("empty DATA frame");
        let (server_send, server_recv) = server.accept_bi().await.expect("accept stream");
        let mut stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);
        let shares = crate::tunnel::Shares::for_tests(std::sync::Arc::new(
            crate::tunnel::Generation::new(std::sync::Arc::new(crate::tunnel::lab::test_config(
                "session_auth = true\n[security]\nallow_private_networks = true\n\
                 [limits]\nanswer_before_connect = true\n",
            ))),
        ));
        let ctx = crate::tunnel::Context::new(
            server,
            crate::h3api::PeerSettings::for_tests_with(true, false),
            shares,
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            std::sync::Arc::new(crate::tunnel::FailedSetups::default()),
        );
        let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let calls = std::cell::Cell::new(0);

        let (tcp, ()) = tokio::join!(
            super::establish(
                "127.0.0.1:9",
                &mut stream,
                &ctx,
                gated_dial(&gate, &calls, Then::Refuses)
            ),
            async {
                reads_the_200(&mut recv, "non-session peer still gets early 200").await;
                gate.add_permits(1);
            },
        );
        assert!(tcp.is_none());
        ends_with(Code::H3_CONNECT_ERROR, &send, &mut recv).await;
    }

    // Peer whose SETTINGS frame has not arrived yet: must still receive early 200 immediately
    // without stalling on `PeerSettings::read` (D139 extension isolation).
    {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        let (mut send, mut recv) = client.open_bi().await.expect("open stream");
        send.write_all(&[0x00, 0x00])
            .await
            .expect("empty DATA frame");
        let (server_send, server_recv) = server.accept_bi().await.expect("accept stream");
        let mut stream = crate::h3api::read_stream(server.clone(), server_send, server_recv);
        let shares = crate::tunnel::Shares::for_tests(std::sync::Arc::new(
            crate::tunnel::Generation::new(std::sync::Arc::new(crate::tunnel::lab::test_config(
                "session_auth = true\n[security]\nallow_private_networks = true\n\
                 [limits]\nanswer_before_connect = true\n",
            ))),
        ));
        let (unread, _hold_open) =
            crate::h3api::PeerSettings::unread_for_tests(Duration::from_secs(5));
        let ctx = crate::tunnel::Context::new(
            server,
            unread,
            shares,
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            std::sync::Arc::new(crate::tunnel::FailedSetups::default()),
        );
        let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let calls = std::cell::Cell::new(0);

        let (tcp, ()) = tokio::join!(
            super::establish(
                "127.0.0.1:9",
                &mut stream,
                &ctx,
                gated_dial(&gate, &calls, Then::Refuses)
            ),
            async {
                tokio::time::timeout(
                    Duration::from_millis(200),
                    reads_the_200(
                        &mut recv,
                        "early 200 must not wait for unread peer SETTINGS",
                    ),
                )
                .await
                .expect("early 200 must arrive before unread SETTINGS wait expires");
                gate.add_permits(1);
            },
        );
        assert!(tcp.is_none());
        ends_with(Code::H3_CONNECT_ERROR, &send, &mut recv).await;
    }
}
