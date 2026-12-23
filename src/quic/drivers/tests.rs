use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::quic::tests::loopback_configs;

/// quinn spawns one task inside the call that accepts a connection, and that task is the
/// connection's driver: once it has ended and the server lets go of the connection, the endpoint
/// no longer holds it, and the CONNECTION_CLOSE that letting go would send never leaves.
///
/// A quinn that spawned the driver later, or spawned another task beside it, fails the first
/// `expect`. One that spawned a task other than the driver fails the last assertion: the driver
/// would still be there to send the close. The endpoint is configured as the server's is, so a
/// packet of the client that arrives once it has forgotten the connection draws no Stateless Reset
/// either (`super::super::cid`, D106).
#[tokio::test]
async fn the_accept_spawns_exactly_the_driver() {
    let (server_config, client_config) = loopback_configs(quicapi::TransportConfig::default());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind the server socket");
    let addr = socket.local_addr().expect("the server's address");
    let quinns = quicapi::default_runtime().expect("a Tokio runtime");
    let server = quicapi::Endpoint::new(
        crate::quic::cid::endpoint_config(None),
        Some(server_config),
        socket,
        Arc::new(Runtime::new(quinns)),
    )
    .expect("the server endpoint");
    let mut client =
        quicapi::Endpoint::client("127.0.0.1:0".parse().expect("an address")).expect("client");
    client.set_default_client_config(client_config);

    let connecting = client.connect(addr, "localhost").expect("start connecting");
    let incoming = server.accept().await.expect("an incoming connection");
    let (accepted, driver) = accepting(|| incoming.accept());
    let mut driver = driver.expect("the accept spawned exactly one task");
    let (client_side, server_side) =
        tokio::join!(connecting, accepted.expect("the server accepts"));
    let client_side = client_side.expect("the client's handshake");
    let server_side = server_side.expect("the server's handshake");
    assert_eq!(server.open_connections(), 1);

    driver.0.abort();
    let _ = (&mut driver.0).await;
    assert!(
        driver.is_finished(),
        "an awaited aborted driver is finished"
    );
    drop(server_side);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while server.open_connections() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the endpoint still holds the connection"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(500), client_side.closed())
            .await
            .is_err(),
        "the server's close reached the client, so the task that ended was not the driver"
    );
}

/// Whether the thread is marked as inside an [`accepting`] call.
fn marked() -> bool {
    ACCEPTING.with_borrow(|state| !matches!(state, Accepting::Idle))
}

/// A call that spawns no task, or more than one, gives no task to end; one that spawns one gives
/// it; and each call leaves the thread unmarked, so a spawn outside the call is quinn's as before.
#[tokio::test]
async fn only_a_single_spawn_inside_the_call_is_kept() {
    let runtime = Runtime::new(quicapi::default_runtime().expect("a Tokio runtime"));
    assert!(
        format!("{runtime:?}").contains("Runtime"),
        "Debug for Runtime must name Runtime"
    );
    let spawn = || {
        quicapi::Runtime::spawn(&runtime, Box::pin(std::future::pending::<()>()));
    };

    let ((), none) = accepting(|| assert!(marked(), "the thread is marked inside the call"));
    assert!(none.is_none(), "no spawn");
    assert!(
        !marked(),
        "the thread is unmarked after a call that spawned nothing"
    );
    let ((), one) = accepting(spawn);
    assert!(one.is_some(), "one spawn");
    assert!(
        !marked(),
        "the thread is unmarked after a call that spawned once"
    );
    let ((), two) = accepting(|| {
        spawn();
        spawn();
    });
    assert!(two.is_none(), "two spawns");
    assert!(
        !marked(),
        "the thread is unmarked after a call that spawned twice"
    );

    spawn();
    assert!(!marked(), "a spawn outside the call marks nothing");
}

/// A panic inside the call leaves the thread unmarked as it unwinds, so a later spawn on the
/// thread is quinn's and not counted for a call that has ended.
#[test]
fn a_panic_inside_the_call_leaves_the_thread_unmarked() {
    let unwound = std::panic::catch_unwind(|| accepting(|| panic!("a panic inside the accept")));
    assert!(unwound.is_err(), "the panic reaches the caller");
    assert!(!marked(), "the thread is still marked after the panic");
}
