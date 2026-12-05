//! Load and churn regressions: concurrency, and tunnel slots that come back.
//!
//! # How a leaked slot is detected on the wire
//!
//! A leaked tunnel slot is normally invisible until the process runs out of file
//! descriptors hours later. The churn tests make it visible on the wire by
//! running with a deliberately small `max_targets_per_conn`. If every finished
//! tunnel keeps its slot, the run fails at iteration `limit + 1` with a 503. A
//! rarer leak, one cycle in a few hundred, leaves the churn running with fewer
//! slots, so after it the run opens every slot at once ([`every_slot_comes_back`])
//! and one slot that never came back fails it. That keeps the assertion on the
//! wire rather than reaching into the server's counters.
//!
//! The churn tests run the spec's §8.3 figures and are `#[ignore]`d with the
//! other heavy scenarios, so `cargo test` stays quick. At the default suite's
//! scale the same check, with descriptor samples and closing-line counters
//! added, is `it_soak`'s first phase. Run them with
//! `cargo test --test it_stress -- --ignored --nocapture`.

mod common;

use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{
    ALLOW_PRIVATE, H3Client, TIMEOUT, TestServer, close_and_drain, connect_request,
    connect_udp_request, echoes, open_tcp_tunnel, open_udp_session, proxy_status, read_at_least,
    spawn_echo_target, spawn_udp_echo_target, udp_round_trip,
};
use volto::h3api::{Request, Status};

/// Slots to run the churn tests with.
///
/// Small enough that a leak fails fast, with enough headroom that the handful of
/// server-side releases still in flight behind the client cannot be mistaken for
/// one.
const CHURN_SLOTS: u32 = 32;

/// Runs `count` tunnels at once on a single connection, each verifying that what
/// comes back is its own data.
///
/// Cross-talk between tunnels — the failure mode that a shared buffer or a
/// mis-keyed routing table produces — shows up as a payload from the wrong tunnel
/// rather than as an error.
async fn concurrent_tunnels(count: usize) {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = {}\n{ALLOW_PRIVATE}",
        count + 8
    ))
    .await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    let mut streams = Vec::with_capacity(count);
    for _ in 0..count {
        streams.push(open_tcp_tunnel(&mut client, &target.to_string()).await);
    }

    // Everything is written before anything is read, so all `count` tunnels are
    // genuinely in flight at the same time.
    let payloads: Vec<String> = (0..count).map(|i| format!("tunnel-{i:05}")).collect();
    for (stream, payload) in streams.iter_mut().zip(&payloads) {
        stream
            .send_data(Bytes::from(payload.clone()))
            .await
            .expect("send payload");
    }

    for (i, (stream, payload)) in streams.iter_mut().zip(&payloads).enumerate() {
        let echoed = read_at_least(stream, payload.len()).await;
        assert_eq!(
            String::from_utf8_lossy(&echoed),
            *payload,
            "tunnel {i} received another tunnel's data"
        );
    }
}

/// Opens every one of the connection's [`CHURN_SLOTS`] tunnel slots at once
/// with `request`, then closes them all.
///
/// An open refused with a 503 is the server still releasing a tunnel the
/// client has already seen end, so it is tried again until [`TIMEOUT`]; a
/// leaked slot never comes back, so the run fails on one.
async fn every_slot_comes_back(client: &mut H3Client, request: impl Fn() -> Request, after: &str) {
    let deadline = Instant::now() + TIMEOUT;
    let slots = usize::try_from(CHURN_SLOTS).expect("the slot count fits a usize");
    let mut held = Vec::with_capacity(slots);
    while held.len() < slots {
        let what = format!("slot {} of {CHURN_SLOTS} after {after}", held.len() + 1);
        let mut stream = tokio::time::timeout(TIMEOUT, client.send.send_request(request()))
            .await
            .unwrap_or_else(|_| panic!("{what}: not sent within {TIMEOUT:?}"))
            .unwrap_or_else(|error| panic!("{what}: the request failed: {error:?}"));
        let response = tokio::time::timeout(TIMEOUT, stream.recv_response())
            .await
            .unwrap_or_else(|_| panic!("{what}: no response within {TIMEOUT:?}"))
            .unwrap_or_else(|error| panic!("{what}: the response failed: {error:?}"));
        if response.status == Status::OK {
            held.push(stream);
            continue;
        }
        assert_eq!(
            response.status,
            Status::SERVICE_UNAVAILABLE,
            "{what} was refused with proxy-status {:?}",
            proxy_status(&response)
        );
        assert!(
            Instant::now() < deadline,
            "only {} of the connection's {CHURN_SLOTS} tunnel slots came back within \
             {TIMEOUT:?} of the end of {after}: a slot outlived its tunnel",
            held.len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for stream in &mut held {
        close_and_drain(stream).await;
    }
}

/// Opens and closes `cycles` tunnels one after another on a single connection.
async fn tcp_churn(cycles: usize) {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = {CHURN_SLOTS}\n{ALLOW_PRIVATE}"
    ))
    .await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    for i in 0..cycles {
        let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;

        let payload = format!("cycle-{i}");
        echoes(&mut stream, payload.as_bytes()).await;

        // Half-close, then wait for the server's own FIN: the tunnel is fully
        // over, and its slot must come back.
        close_and_drain(&mut stream).await;
    }

    let authority = target.to_string();
    every_slot_comes_back(
        &mut client,
        || connect_request(&authority),
        &format!("{cycles} tunnel cycles"),
    )
    .await;
}

/// Opens and closes `cycles` UDP sessions one after another on a single
/// connection.
async fn udp_churn(cycles: usize) {
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = {CHURN_SLOTS}\n{ALLOW_PRIVATE}"
    ))
    .await;
    let target = spawn_udp_echo_target().await;
    let mut client = H3Client::connect(&server).await;

    for i in 0..cycles {
        let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;

        // A round trip proves the session is really wired up, so the churn is
        // over live sessions rather than over refusals. The helper asserts the
        // answer came back on this session's quarter stream id, which is what a
        // datagram still routed to a previous session would fail.
        let payload = format!("session-{i}");
        let echoed = udp_round_trip(&client, qsid, payload.as_bytes()).await;
        assert_eq!(String::from_utf8_lossy(&echoed), payload);

        // Closing the stream ends the session, deregisters it, and frees its slot.
        close_and_drain(&mut stream).await;
    }

    let proxy = server.addr;
    every_slot_comes_back(
        &mut client,
        || connect_udp_request(proxy, &target.ip().to_string(), target.port()),
        &format!("{cycles} session cycles"),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hundred_concurrent_tunnels_stay_independent() {
    concurrent_tunnels(100).await;
}

/// The spec's §8.3 figure: 500 tunnels open at once on one connection.
///
/// Ignored by default because it needs a fd limit well above the macOS default of
/// 256 (`ulimit -n 4096`), not because it is slow.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "heavy: 500 concurrent tunnels, needs a raised fd limit"]
async fn five_hundred_concurrent_tunnels() {
    concurrent_tunnels(500).await;
}

/// The spec's §8.3 figure: 10 000 open/close cycles, each returning its tunnel
/// slot.
///
/// No descriptor count is taken here; `it_soak` samples descriptors. Past the
/// default 1024 streams, the run also needs the QUIC stream credit of each
/// finished tunnel back.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "heavy: 10 000 tunnel cycles"]
async fn ten_thousand_tcp_tunnel_cycles() {
    tcp_churn(10_000).await;
}

/// [`ten_thousand_tcp_tunnel_cycles`] for CONNECT-UDP sessions.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "heavy: 10 000 UDP session cycles"]
async fn ten_thousand_udp_session_cycles() {
    udp_churn(10_000).await;
}
