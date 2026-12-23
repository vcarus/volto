//! How `bauta` recovers when the path to the server is dead as an attempt begins: the first flights
//! an attempt sends after its first, seen at a UDP forwarder between `bauta` and the server.
//!
//! Each test runs `bauta` on the plain socket datapath, which reports no path event, so every flight
//! after the first comes from the offsets of `SILENT_FLIGHTS_AT` in `client/link/flights.rs`. No
//! test masks, so the forwarder reads each long header in the clear. A flight is told by its Source
//! Connection ID, which the client chooses for each connection and puts in every long header of it,
//! and the server's answer to a flight carries that ID as its Destination Connection ID.

use crate::common;

use std::time::Duration;

use common::bauta::{Bauta, config_text_on, start_bauta_in, start_bauta_with, tcp_connect};
use common::forwarder::{Direction, Forwarder, Loss, Recorded};
use common::{TempDir, TestServer, spawn_echo_target, until};
use tokio::time::Instant;

/// The Destination and Source Connection IDs of `datagram`, when it starts with a long header.
fn connection_ids(datagram: &[u8]) -> Option<(&[u8], &[u8])> {
    if datagram.first()? & 0x80 == 0 {
        return None;
    }
    let dcid_len = usize::from(*datagram.get(5)?);
    let dcid = datagram.get(6..6 + dcid_len)?;
    let scid_len = usize::from(*datagram.get(6 + dcid_len)?);
    let scid = datagram.get(7 + dcid_len..7 + dcid_len + scid_len)?;
    Some((dcid, scid))
}

/// The client's flights in `recorded`, in the order they first appear: the Source Connection ID of
/// each, and when the forwarder first read it.
fn flights(recorded: &[Recorded]) -> Vec<(Vec<u8>, Instant)> {
    let mut flights: Vec<(Vec<u8>, Instant)> = Vec::new();
    for datagram in recorded {
        if datagram.direction != Direction::ToServer {
            continue;
        }
        let Some((_, scid)) = connection_ids(&datagram.datagram) else {
            continue;
        };
        if !flights.iter().any(|(seen, _)| seen == scid) {
            flights.push((scid.to_vec(), datagram.at));
        }
    }
    flights
}

/// The first long header from the server that the forwarder carried to the client: the flight it
/// answers, by its Destination Connection ID, and when it was read.
fn first_answer(recorded: &[Recorded]) -> Option<(Vec<u8>, Instant)> {
    recorded
        .iter()
        .filter(|datagram| datagram.direction == Direction::ToClient && datagram.carried)
        .find_map(|datagram| {
            let (dcid, _) = connection_ids(&datagram.datagram)?;
            Some((dcid.to_vec(), datagram.at))
        })
}

/// A `bauta` on the plain socket datapath that reaches `server` through `forwarder`, in this
/// runtime or in `runtime`.
async fn bauta_via(
    server: &TestServer,
    forwarder: &Forwarder,
    runtime: Option<&tokio::runtime::Handle>,
) -> Bauta {
    let text = config_text_on(
        forwarder.addr,
        &server.ca,
        "unused",
        "127.0.0.1:0",
        Some("socket"),
    );
    match runtime {
        Some(runtime) => start_bauta_in(runtime, TempDir::new("bauta-recover"), &text).await,
        None => start_bauta_with(TempDir::new("bauta-recover"), &text).await,
    }
}

/// When the forwarder first read a datagram from the client.
async fn first_sent(forwarder: &Forwarder) -> Instant {
    until("the client sends its first flight", || {
        !flights(&forwarder.recorded_in_full()).is_empty()
    })
    .await;
    flights(&forwarder.recorded_in_full())[0].1
}

/// A path dead both ways when the attempt begins, which returns right after quinn's first
/// retransmission of the first flight at about 1 s, carries the flight sent 1.8 s into the attempt.
/// The server's first answer goes to that flight, before the first flight is sent again at about 3
/// s.
///
/// The path returns when the forwarder has read the retransmission, and not at a fixed time, so a
/// loaded machine that delays quinn's timer delays the return with it. Each timing is then
/// compared with a send the forwarder read, not with a number.
#[tokio::test]
async fn a_path_back_during_an_attempt_carries_a_later_flight() {
    let server = TestServer::start().await;
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    forwarder.cut_to_server(true);
    forwarder.cut_to_client(true);
    let bauta = bauta_via(&server, &forwarder, None).await;
    let started = first_sent(&forwarder).await;
    let first = flights(&forwarder.recorded_in_full())[0].0.clone();
    let sends_of_first = |recorded: &[Recorded]| -> Vec<Instant> {
        recorded
            .iter()
            .filter(|datagram| datagram.direction == Direction::ToServer)
            .filter(|datagram| {
                connection_ids(&datagram.datagram).is_some_and(|(_, scid)| scid == first)
            })
            .map(|datagram| datagram.at)
            .collect()
    };
    // quinn's first flight is two datagrams or more, sent together; its retransmission comes about
    // 1 s later.
    until("quinn sends the first flight again", || {
        sends_of_first(&forwarder.recorded_in_full())
            .iter()
            .any(|at| *at - started > Duration::from_millis(500))
    })
    .await;
    let back = Instant::now();
    forwarder.cut_to_server(false);
    forwarder.cut_to_client(false);

    let target = spawn_echo_target().await;
    let _tunnel = tcp_connect(&bauta, target).await;
    let recorded = forwarder.recorded_in_full();
    let flights = flights(&recorded);
    let at = |recorded: &[Instant]| recorded.iter().map(|at| *at - started).collect::<Vec<_>>();
    let (answered, answered_at) = first_answer(&recorded).expect("an answer from the server");
    assert_ne!(
        answered,
        first,
        "the first answer goes to a later flight, not the first; flights at {:?}, path back at \
         {:?}",
        at(&flights.iter().map(|(_, at)| *at).collect::<Vec<_>>()),
        back - started
    );
    let first_after_back = sends_of_first(&recorded).into_iter().find(|at| *at > back);
    assert!(
        first_after_back.is_none_or(|resent| answered_at < resent),
        "answered at {:?}, before the first flight was sent again after the path came back, at \
         {:?}",
        answered_at - started,
        first_after_back.map(|resent| resent - started)
    );
}

/// A path on which the server's first datagram arrives, and its next ones are lost for a while,
/// is a live path: the attempt sends one flight only, and its handshake completes after the loss.
#[tokio::test]
async fn an_attempt_that_has_heard_the_server_sends_one_flight() {
    let server = TestServer::start().await;
    let forwarder = Forwarder::start(
        server.addr,
        Loss::AfterFirstToClient(Duration::from_millis(2500)),
    )
    .await;
    let bauta = bauta_via(&server, &forwarder, None).await;
    let started = first_sent(&forwarder).await;

    let target = spawn_echo_target().await;
    let _tunnel = tcp_connect(&bauta, target).await;
    assert!(
        started.elapsed() > Duration::from_secs(2),
        "the loss held the handshake past 1.8 s"
    );
    assert_eq!(flights(&forwarder.recorded_in_full()).len(), 1);
}

/// When two flights reach the server, the one whose handshake ends second is closed: the server
/// comes to hold one connection, and the `bauta` as many tasks as one that sent one flight.
///
/// Each condition is waited for with a deadline, so neither the client's closing period nor the
/// server's decides the test: a losing flight that is never closed fails it at the deadline.
#[tokio::test]
async fn the_losing_flight_is_closed_and_holds_no_task() {
    let runtimes = [(); 2].map(|()| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime for a bauta")
    });
    let target = spawn_echo_target().await;
    let mut alive = Vec::new();
    let mut kept = Vec::new();
    for (runtime, two_flights) in runtimes.iter().zip([false, true]) {
        let server = TestServer::start().await;
        let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
        // The server hears each flight, and its answers are lost until a second flight is out.
        forwarder.cut_to_client(two_flights);
        let bauta = bauta_via(&server, &forwarder, Some(runtime.handle())).await;
        if two_flights {
            until("the client sends a second flight", || {
                flights(&forwarder.recorded_in_full()).len() >= 2
            })
            .await;
            forwarder.cut_to_client(false);
        }
        let tunnel = tcp_connect(&bauta, target).await;
        until("the server holds one connection", || {
            server.open_connections() == 1
        })
        .await;
        if two_flights {
            assert!(flights(&forwarder.recorded_in_full()).len() >= 2);
            let one_flight = alive[0];
            let deadline = Instant::now() + Duration::from_secs(10);
            while runtime.metrics().num_alive_tasks() != one_flight && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        } else {
            // The one flight closes nothing; a moment for the tasks of the start to end.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        alive.push(runtime.metrics().num_alive_tasks());
        kept.push((server, forwarder, bauta, tunnel));
    }
    assert_eq!(alive[0], alive[1], "tasks with one flight, and with two");
    drop(kept);
    for runtime in runtimes {
        runtime.shutdown_background();
    }
}
