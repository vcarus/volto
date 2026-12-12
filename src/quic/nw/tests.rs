use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::decide::FAILED_FLOWS;
use super::*;
use crate::client::config::{Address, Config};
use crate::h3api::{self, Fields};

const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4443);

// ---------------------------------------------------------------------------
// The rebind, for real
// ---------------------------------------------------------------------------

/// A stream open on the first flow carries bytes both ways after the supervisor moves the endpoint
/// to a second flow, on the same connection, and the server sees the client's new port.
///
/// The move is started by telling the supervisor that the first flow waits, which it does not: on
/// loopback no path change can be made. Everything after that report is the real path: a candidate
/// flow, its ready state, the decision, and `rebind_abstract`. Without the rebind the endpoint
/// keeps its first socket and the test fails at the change of port.
#[tokio::test]
async fn a_rebind_moves_an_open_stream_to_a_second_flow() {
    let (server_config, client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = server.local_addr().unwrap();
    let mut client = quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_config);
    let (reports, inbox) = mpsc::unbounded_channel();
    let target = Target {
        remote: address,
        interface: None,
    };
    let sockets = ClientSockets::new(None, None).unwrap();
    let supervisor =
        Supervisor::new(&client, &sockets, target, reports.clone(), Arc::default()).unwrap();
    let (_targets, retargets) = mpsc::unbounded_channel();
    let supervisor = tokio::spawn(supervisor.run(inbox, retargets));

    let (connection, accepted) = tokio::join!(
        async { client.connect(address, "localhost").unwrap().await.unwrap() },
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let echo = tokio::spawn(async move {
        let (mut send, mut recv) = accepted.accept_bi().await.unwrap();
        let mut buf = vec![0; 4096];
        while let Some(read) = recv.read(&mut buf).await.unwrap() {
            send.write_all(&buf[..read]).await.unwrap();
        }
        accepted
    });
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let mut round = async |payload: &[u8]| {
        send.write_all(payload).await.unwrap();
        let mut back = vec![0; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut back))
            .await
            .expect("the echo arrives")
            .unwrap();
        assert_eq!(back, payload);
    };
    round(&[1; 50_000]).await;
    let before = client.local_addr().unwrap();

    reports
        .send((FIRST_FLOW, Report::Event(Event::Waiting(None))))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while client.local_addr().unwrap() == before {
        assert!(Instant::now() < deadline, "the endpoint never moved");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let after = client.local_addr().unwrap();
    assert_ne!(after.port(), before.port());

    round(&[2; 50_000]).await;
    round(&[3; 50_000]).await;
    send.finish().unwrap();
    let accepted = echo.await.unwrap();
    assert_eq!(
        accepted.remote_address().port(),
        after.port(),
        "the server saw the move"
    );
    assert!(connection.close_reason().is_none(), "the same connection");
    supervisor.abort();
}

// ---------------------------------------------------------------------------
// The retarget
// ---------------------------------------------------------------------------

/// Has `supervisor` act on what flow `id` reports.
fn tell(supervisor: &mut Supervisor, id: FlowId, report: Report) {
    for action in supervisor.report(id, report) {
        supervisor.act(action);
    }
}

/// A target its flow goes to already replaces nothing. Another address, or another interface,
/// replaces the current flow once and drops the candidate to the old target, and every later
/// candidate goes to the new target.
#[tokio::test]
async fn a_retarget_replaces_the_flow_once_and_later_candidates_follow_it() {
    let client = quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let (reports, _inbox) = mpsc::unbounded_channel();
    let at = |port, interface| Target {
        remote: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
        interface,
    };
    let current = |supervisor: &Supervisor| {
        (
            supervisor.current.shared.id,
            supervisor.current.shared.target,
        )
    };
    let first = at(4443, None);
    let sockets = ClientSockets::new(None, None).unwrap();
    let mut supervisor =
        Supervisor::new(&client, &sockets, first, reports, Arc::default()).unwrap();

    supervisor.retarget(first).unwrap();
    assert_eq!(current(&supervisor), (FIRST_FLOW, first));
    tell(
        &mut supervisor,
        FIRST_FLOW,
        Report::Event(Event::Waiting(None)),
    );
    assert!(
        supervisor.candidate.is_some(),
        "a candidate to the first target"
    );

    let moved = at(4444, None);
    supervisor.retarget(moved).unwrap();
    let (id, target) = current(&supervisor);
    assert_eq!(target, moved);
    assert!(supervisor.candidate.is_none(), "the old target's candidate");
    supervisor.retarget(moved).unwrap();
    assert_eq!(current(&supervisor), (id, moved));

    let lo0 = crate::quic::interface_index("lo0").expect("lo0");
    let held = at(4444, Some(lo0));
    supervisor.retarget(held).unwrap();
    let (next, target) = current(&supervisor);
    assert_eq!((next, target), (id + 1, held), "one new flow");

    tell(&mut supervisor, next, Report::Event(Event::Waiting(None)));
    let candidate = supervisor.candidate.as_ref().expect("a candidate");
    assert_eq!(candidate.shared.target, held);
}

/// A ready report and a viable one each advance the endpoint's count of path events. A report that
/// the flow is not viable, that it waits, or that a better path exists does not.
#[tokio::test]
async fn a_ready_or_viable_flow_advances_the_count_of_path_events() {
    let client = quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let (reports, _inbox) = mpsc::unbounded_channel();
    let sockets = ClientSockets::new(None, None).unwrap();
    let target = Target {
        remote: SERVER,
        interface: None,
    };
    let path_events = Arc::new(AtomicU64::new(0));
    let mut supervisor =
        Supervisor::new(&client, &sockets, target, reports, path_events.clone()).unwrap();
    let path = volto_nwflow::Path {
        interface: "lo0".into(),
        local: None,
        max_datagram: 1472,
    };
    for (event, after) in [
        (Event::Ready(path), 1),
        (Event::Viable(true), 2),
        (Event::Viable(false), 2),
        (Event::Waiting(None), 2),
        (Event::BetterPath(true), 2),
    ] {
        let name = format!("{event:?}");
        tell(&mut supervisor, FIRST_FLOW, Report::Event(event));
        assert_eq!(path_events.load(Ordering::Relaxed), after, "{name}");
    }
}

/// The ready and viable reports with which a flow a retarget opened begins are no path events. Once
/// that flow has waited, its ready state is one, and so is a viable state after a report that it is
/// not viable.
#[tokio::test]
async fn a_retargeted_flow_counts_no_path_event_until_it_is_not_usable() {
    let client = quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let (reports, _inbox) = mpsc::unbounded_channel();
    let sockets = ClientSockets::new(None, None).unwrap();
    let first = Target {
        remote: SERVER,
        interface: None,
    };
    let path_events = Arc::new(AtomicU64::new(0));
    let mut supervisor =
        Supervisor::new(&client, &sockets, first, reports, path_events.clone()).unwrap();
    supervisor
        .retarget(Target {
            remote: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), SERVER.port() + 1),
            interface: None,
        })
        .unwrap();
    let flow = supervisor.current.shared.id;
    let ready = || {
        Event::Ready(volto_nwflow::Path {
            interface: "lo0".into(),
            local: None,
            max_datagram: 1472,
        })
    };
    for (event, after) in [
        (ready(), 0),
        (Event::Viable(true), 0),
        (Event::Waiting(None), 0),
        (ready(), 1),
        (Event::Viable(false), 1),
        (Event::Viable(true), 2),
    ] {
        let name = format!("{event:?}");
        tell(&mut supervisor, flow, Report::Event(event));
        assert_eq!(path_events.load(Ordering::Relaxed), after, "{name}");
    }
}

/// A fallback whose plain socket cannot be opened leaves the endpoint marked as on
/// Network.framework, and the next target opens the socket again, even the same one: for a server
/// given as an address, the next connection attempt names that same target. Once a socket is open,
/// a target it serves already replaces nothing.
///
/// The fallback is made to fail by a target held to an interface that does not exist. A flow cannot
/// be opened to that target, so the supervisor starts on loopback and the target is changed under
/// it.
#[tokio::test]
async fn a_failed_fallback_opens_the_socket_at_the_next_target() {
    let client = quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let (reports, _inbox) = mpsc::unbounded_channel();
    let sockets = ClientSockets::new(None, None).unwrap();
    let on_loopback = Target {
        remote: SERVER,
        interface: None,
    };
    let mut supervisor =
        Supervisor::new(&client, &sockets, on_loopback, reports, Arc::default()).unwrap();
    let nowhere = Target {
        interface: NonZeroU32::new(u32::MAX),
        ..on_loopback
    };
    supervisor.target = nowhere;

    let mut fallen = supervisor
        .act(Action::FallBack {
            failed: FAILED_FLOWS,
        })
        .expect("the fallback ends the flows");
    assert!(
        !supervisor.fallen_back.load(Ordering::Relaxed),
        "no plain socket is under the endpoint"
    );
    assert!(
        fallen.retarget(nowhere).is_err(),
        "the same target tries the socket again"
    );
    assert!(!supervisor.fallen_back.load(Ordering::Relaxed));

    fallen.retarget(on_loopback).expect("a socket on loopback");
    assert!(supervisor.fallen_back.load(Ordering::Relaxed));
    let on_socket = client.local_addr().unwrap();
    assert!(
        on_socket.ip().is_unspecified() && on_socket.port() != 0,
        "a plain socket on the wildcard address: {on_socket}"
    );
    fallen.retarget(on_loopback).expect("the socket serves it");
    assert_eq!(client.local_addr().unwrap(), on_socket);
}

// ---------------------------------------------------------------------------
// The link's attempt after a failed fallback
// ---------------------------------------------------------------------------

thread_local! {
    /// The test seam of [`Flows::new`]. When a test on this thread sets it, the next `Flows::new`
    /// for a server given as an address takes it, and leaves the endpoint as
    /// [`after_a_failed_fallback`] says, with this flag as the supervisor's `fallen_back`. It is
    /// `None` for every other test.
    ///
    /// The seam exists because the real way to that state cannot be run in a test: it takes at
    /// least 15 s of failed flows (`decide::FAILED_FLOWS`), and then a plain socket for an address
    /// on no interface that cannot be opened. A test also cannot hand the state to `bauta`'s link:
    /// the link is private to `client` and this module is private to `quic`, so neither can name
    /// the other. So the test builds the public `Client`, whose endpoint is built through
    /// `Flows::new` on the test's thread.
    pub(super) static FAILED_FALLBACK: Cell<Option<Arc<AtomicBool>>> = const { Cell::new(None) };
}

/// The datapath of `endpoint` for `target` as a fallback leaves it when its plain socket cannot be
/// opened: the endpoint on a flow that failed and drops every transmit, no socket recorded, and a
/// task that answers each target through [`Fallen::retarget`], as the end of [`Supervisor::run`]
/// does.
///
/// The fallback is made to fail as in `a_failed_fallback_opens_the_socket_at_the_next_target`, by a
/// target held to an interface that does not exist. The target is then set back, so the state is
/// the one a failed fallback for `target` itself leaves.
pub(super) fn after_a_failed_fallback(
    endpoint: &quicapi::Endpoint,
    sockets: &ClientSockets,
    target: Target,
    fallen_back: Arc<AtomicBool>,
) -> io::Result<Supervised> {
    let (reports, _inbox) = mpsc::unbounded_channel();
    let mut supervisor = Supervisor::new(endpoint, sockets, target, reports, Arc::default())?;
    supervisor.fallen_back = fallen_back.clone();
    supervisor.act(Action::Fail {
        id: FIRST_FLOW,
        why: "the test fails it",
    });
    supervisor.target = Target {
        interface: NonZeroU32::new(u32::MAX),
        ..target
    };
    let mut fallen = supervisor
        .act(Action::FallBack {
            failed: FAILED_FLOWS,
        })
        .expect("the fallback ends the flows");
    assert!(fallen.bound.is_none(), "the fallback opened no socket");
    fallen.target = target;
    drop(supervisor);

    let (targets, mut retargets) = mpsc::unbounded_channel::<Retarget>();
    let task = tokio::spawn(async move {
        while let Some((target, answer)) = retargets.recv().await {
            let _ = answer.send(fallen.retarget(target));
        }
    });
    Ok(Supervised {
        targets,
        task: task.abort_handle(),
        fallen_back,
    })
}

/// A `bauta` whose server is given as an address recovers from a fallback that could not open its
/// plain socket: its next connection attempt opens the socket and reaches the server over it.
///
/// `Link::open` names the server's address to the endpoint before every attempt, and for such a
/// server only that call reaches [`Fallen::retarget`]. Without it the endpoint stays on the failed
/// flow, which drops every transmit, so the attempt ends at the link's 10 s handshake timeout and
/// the SOCKS5 client is told that its request failed.
#[tokio::test]
async fn bauta_opens_the_socket_a_failed_fallback_left_out_at_its_next_attempt() {
    let (server_config, client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = server.local_addr().unwrap();
    // The server half of each connection, held until the test ends.
    let serving = tokio::spawn(async move {
        let mut halves = Vec::new();
        while let Some(incoming) = server.accept().await {
            let Ok(quic) = incoming.await else {
                continue;
            };
            let half = h3api::Connection::handshake(
                quic,
                Duration::from_secs(5),
                crate::quic::SEND_WINDOW,
                Arc::default(),
                false,
            )
            .await;
            halves.push(half);
        }
    });

    let config = Config {
        server: Address::Ip(address),
        sni: "localhost".to_owned(),
        tls: client_config,
        datapath: Datapath::NetworkFramework,
        obfuscation_key: None,
        fec: None,
        initial_rtt: crate::config::Limits::default().initial_rtt(),
        credentials: Fields::new(),
        listen: "127.0.0.1:0".parse().unwrap(),
        log_level: "info".to_owned(),
        warnings: Vec::new(),
    };
    let fallen_back = Arc::new(AtomicBool::new(false));
    FAILED_FALLBACK.set(Some(fallen_back.clone()));
    let client = crate::client::Client::bind(config)
        .await
        .expect("bind the client");
    assert!(
        FAILED_FALLBACK.take().is_none(),
        "the client's endpoint took the seam"
    );
    assert!(
        !fallen_back.load(Ordering::Relaxed),
        "no plain socket is under the endpoint before the attempt"
    );
    let listener = client.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(client.run(
        async {
            let _ = stopped.await;
        },
        std::future::pending(),
    ));

    let mut socks = tokio::net::TcpStream::connect(listener).await.unwrap();
    socks.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    socks.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0], "no authentication");
    // A CONNECT to a documentation address, which the server half never dials. `bauta` answers it
    // once the link has a connection.
    let mut request = vec![5, 1, 0, 1, 192, 0, 2, 1];
    request.extend_from_slice(&SERVER.port().to_be_bytes());
    socks.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    tokio::time::timeout(Duration::from_secs(20), socks.read_exact(&mut reply))
        .await
        .expect("an answer within the link's handshake timeout")
        .unwrap();
    assert_eq!(
        reply[..2],
        [5, 0],
        "success, so the attempt opened a connection: {reply:?}"
    );
    assert!(
        fallen_back.load(Ordering::Relaxed),
        "a plain socket is under the endpoint"
    );

    drop(stop);
    running.await.unwrap();
    serving.abort();
}
