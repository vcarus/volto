use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::time::Duration;

use super::decide::FAILED_FLOWS;
use super::*;

const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4443);

// ---------------------------------------------------------------------------
// The rebind, for real
// ---------------------------------------------------------------------------

/// A stream open on the first flow carries bytes both ways after the
/// supervisor moves the endpoint to a second flow, on the same connection,
/// and the server sees the client's new port.
///
/// The move is started by telling the supervisor that the first flow waits,
/// which it does not: on loopback no path change can be made. Everything after
/// that report is the real path: a candidate flow, its ready state, the
/// decision, and `rebind_abstract`. Without the rebind the endpoint keeps its
/// first socket and the test fails at the change of port.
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
    let sockets = ClientSockets::new(None).unwrap();
    let supervisor = Supervisor::new(&client, &sockets, target, reports.clone()).unwrap();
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
    for action in supervisor.decide.report(id, report, Instant::now()) {
        supervisor.act(action);
    }
}

/// A target its flow goes to already replaces nothing. Another address, or
/// another interface, replaces the current flow once and drops the candidate
/// to the old target, and every later candidate goes to the new target.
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
    let sockets = ClientSockets::new(None).unwrap();
    let mut supervisor = Supervisor::new(&client, &sockets, first, reports).unwrap();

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

/// A fallback whose plain socket cannot be opened leaves the endpoint marked
/// as on Network.framework, and the next target opens the socket again, even
/// the same one: for a server given as an address, the next connection
/// attempt names that same target. Once a socket is open, a target it serves
/// already replaces nothing.
///
/// The fallback is made to fail by a target held to an interface that does
/// not exist. A flow cannot be opened to that target, so the supervisor
/// starts on loopback and the target is changed under it.
#[tokio::test]
async fn a_failed_fallback_opens_the_socket_at_the_next_target() {
    let client = quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let (reports, _inbox) = mpsc::unbounded_channel();
    let sockets = ClientSockets::new(None).unwrap();
    let on_loopback = Target {
        remote: SERVER,
        interface: None,
    };
    let mut supervisor = Supervisor::new(&client, &sockets, on_loopback, reports).unwrap();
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
