//! Tunnel log lines whose *level*, *wording* or *fields* are the product.
//!
//! The blackhole line is INFO (D44, D49), and the oversize line is the sentinel for the peer's
//! `max_datagram_frame_size` (D48 §3). The policy refusal, INFO by D111, is held by
//! `it_log_amplification`.
//!
//! None of that is visible to a test that only checks the response: the decisions behind these
//! lines (`policy::is_dns_blackhole`, and the session's `oversize_drops` sampler in
//! `tunnel::udp::path`) are unit-tested and stay green if the line they feed is renamed, demoted,
//! or bypassed entirely. That last hop is what this binary drives.
//!
//! The tunnel records (D127) are the other half: the `remote` that joins a tunnel's lines to its
//! connection, and the figures on the two close lines. A failed setup and both close lines print at
//! debug, so the binary's filter turns on the debug lines of the `volto::tunnel` target.
//!
//! The level test is one test function, for the reason `SharedBuffer::shared` gives. Each record
//! test finds its own lines by a target address or a client address that only its own sockets have.
//!
//! The tests of the wait for the end of a tunnel to be acknowledged (D147) are here too, the slow
//! downloads included, because the close line is their signal: it is written once the wait is
//! over, so a test reads or lifts its cut on the line rather than after a fixed sleep.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use common::forwarder::{Direction, Forwarder, Loss, half_closed_tunnel, tunnel_via};
use common::h3client::{arrives_whole, ends_with_reset};
use common::rawstream::{
    H3_REQUEST_CANCELLED, connect_headers_frame, connect_udp_headers_frame, park_both_pumps,
    withheld_200_is_reset,
};
use common::{
    ALLOW_PRIVATE, ClientStream, DELIBERATE, H3Client, RFC_ORDER, SharedBuffer, TestServer,
    answer_of, close_and_drain, closed_address, connect_request, echoes, field_text, numeric_field,
    open_tcp_tunnel, open_udp_session, requests_for_no_tunnel, respond_to, send_udp_payload,
    spawn_drain_then_reply_target, spawn_echo_target, spawn_reset_after_read_target,
    spawn_tcp_target, spawn_udp_target, udp_round_trip, unresolvable_host,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use volto::h3api::{Code, Status};
use volto::quicapi;

/// A name whose every address is the unspecified one: the shape a filtering resolver returns, and
/// the only thing `is_dns_blackhole` accepts.
const BLACKHOLED: &str = "0.0.0.0:443";

/// The filter every test in this binary installs: our own lines at `info` (the shipped filter is
/// `info` for every crate) with the tunnel records turned on (D127).
const FILTER: &str = "volto=info,volto::tunnel=debug";

#[tokio::test]
async fn tunnel_refusals_and_drops_are_logged_at_the_level_they_were_graded() {
    let buffer = SharedBuffer::shared(FILTER);

    blackhole_is_information(&buffer).await;
    the_oversize_sentinel_reports_on_a_doubling_schedule(&buffer).await;
}

/// D44/D49: a name the resolver blackholed is not this proxy's verdict, so its line is INFO and
/// nothing about it may reach WARN.
///
/// The server runs the *default* policy, which is the point: the unspecified address is in the
/// never-allowed bucket, so this branch is reached the same way whatever `allow_private_networks`
/// says. The policy refusal, the other INFO refusal, is held by `it_log_amplification`'s policy
/// storm.
async fn blackhole_is_information(buffer: &SharedBuffer) {
    let server = TestServer::start_with("").await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    let response = respond_to(&mut client, connect_request(BLACKHOLED)).await;
    assert_eq!(
        response.status,
        Status::OK,
        "a blackholed name is accepted and closed, not refused (D49)"
    );

    // Matched by this connection's remote as well:
    // `tunnel_lines_carry_the_remote_of_their_connection` writes the same line into the same
    // buffer, for a port of its own, while this test runs.
    let line = buffer
        .wait_for_own_line(
            mark,
            client.local_addr(),
            &[" INFO ", "every address of the target is a DNS blackhole"],
        )
        .await;
    assert_eq!(
        (field_text(&line, "host"), numeric_field(&line, "port")),
        ("\"0.0.0.0\"", 443),
        "the line must name the authority it is about: {line}"
    );

    // The half that makes the demotion worth anything: nothing about this request may still be
    // shouting. Matched on the authority so an unrelated warning from another scenario cannot
    // satisfy it.
    let warnings = buffer.lines_since(mark, &[" WARN ", BLACKHOLED]);
    assert!(
        warnings.is_empty(),
        "a blackholed name must produce no warning at all, got:\n{}",
        warnings.join("\n")
    );
}

/// D48 §2 as D97 leaves it: an oversized drop is INFO on the doubling schedule, with the two
/// numbers that make it actionable and the running total, and every drop between reports is quiet.
///
/// This is the only reading we have on whether the peer still accepts datagrams of the size we
/// assumed. Its failure mode is why it needs a test: if the line is demoted or the call site
/// bypassed, the journal shows zero occurrences -- byte for byte what "no drops are happening"
/// looks like.
///
/// Driven one packet at a time and asserted after each reported drop, so a failure names the drop.
async fn the_oversize_sentinel_reports_on_a_doubling_schedule(buffer: &SharedBuffer) {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    // Comfortably above any QUIC datagram limit on a 1200-1500 byte path.
    let target = spawn_udp_target(|_| Some(vec![0x5a; 8000])).await;
    let mut client = H3Client::connect(&server).await;
    let remote = client.local_addr().to_string();
    let mark = buffer.mark();

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    let limit = client
        .quic
        .max_datagram_size()
        .expect("the server must accept datagrams");
    assert!(limit < 8000, "the reply must not fit in a datagram");

    // Eight drops on the one session, one packet at a time. `owed` is what the schedule has
    // promised so far: a report on the 1st, 2nd, 4th and 8th drop, and nothing for the drops
    // between them.
    let mut owed = 0usize;
    for nth in 1..=8u8 {
        send_udp_payload(&client.quic, qsid, &[nth]);

        if nth.is_power_of_two() {
            owed += 1;
            let line = buffer
                .wait_for_line(
                    mark,
                    &[
                        " INFO ",
                        "target packet too large for a QUIC datagram",
                        &format!("drops={nth}"),
                    ],
                )
                .await;
            // The numbers are the reading. A line saying only "too large" would tell an operator
            // nothing about how much too large, which is what decides whether
            // `max_datagram_frame_size` moved or the targets simply got chattier -- and `drops` is
            // what says how long it has been happening, which is the half the unsampled version
            // never told anybody.
            assert!(
                line.contains("encoded_len=") && line.contains("limit=") && line.contains(" mtu="),
                "the sentinel must carry the encoded length, the datagram limit and the path MTU: {line}"
            );
            // D127: a tunnel line carries its connection's `remote`, directly after the `log_id`.
            assert!(
                line.contains(&format!(" log_id=\"ybux2nd9\" remote={remote} ")),
                "the sentinel must carry the connection's remote {remote} after its log_id: {line}"
            );

            // A drop between reports goes to DEBUG, so a line for one of them shows here as one
            // line too many.
            let sentinels = buffer.lines_since(
                mark,
                &[" INFO ", "target packet too large for a QUIC datagram"],
            );
            assert_eq!(
                sentinels.len(),
                owed,
                "after {nth} drop(s) the schedule owes {owed} line(s); got:\n{}",
                sentinels.join("\n")
            );
        }
    }

    // The drops between reports, the 3rd, 5th, 6th and 7th, are the DEBUG lines, and each names the
    // connection as the INFO line does.
    let quiet = buffer.lines_since(
        mark,
        &[" DEBUG ", "target packet too large for a QUIC datagram"],
    );
    assert_eq!(quiet.len(), 4, "{}", quiet.join("\n"));
    for line in quiet {
        assert!(
            line.contains(&format!(" remote={remote} ")),
            "a drop between reports must carry the connection's remote {remote}: {line}"
        );
    }

    // A dropped packet is not a fault: the session survived it, and nothing here is an operator's
    // problem. Read from the tunnel's own target and for this connection alone: the buffer holds
    // every test's lines. A server that another test starts inside this window writes its startup
    // warnings into it on a host whose limits draw them, and another test's tunnel warns for its
    // own reasons, as the oversized payload test's does.
    let warnings = buffer.own_lines_since(mark, &remote, &[" WARN ", "volto::tunnel"]);
    assert!(
        warnings.is_empty(),
        "dropping an oversized target packet must not warn, got:\n{}",
        warnings.join("\n")
    );
}

/// D127: every line about a tunnel carries the `remote` of the connection it is on, so a tunnel's
/// lines join to that connection's `connection established` and `connection closed` lines.
///
/// Held for the two established lines, the blackhole line, the policy refusal and the two
/// failed-setup lines a test can provoke: a target that refuses the connect and a name no resolver
/// can answer.
///
/// In RFC 9114 §4.4's order, where the refused connect is answered with its 502 (D135).
#[tokio::test]
async fn tunnel_lines_carry_the_remote_of_their_connection() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(&format!("[limits]\n{RFC_ORDER}{ALLOW_PRIVATE}")).await;
    let tcp_target = spawn_echo_target().await;
    let udp_target = spawn_udp_target(|packet| Some(packet.to_vec())).await;
    let refusing = closed_address().await;
    let mark = buffer.mark();
    let mut client = H3Client::connect(&server).await;
    let remote = client.local_addr().to_string();

    let established = buffer
        .wait_for_own_line(mark, &remote, &["connection established"])
        .await;
    assert_eq!(field_text(&established, "remote"), remote);

    let _tcp = open_tcp_tunnel(&mut client, &tcp_target.to_string()).await;
    let tcp = buffer
        .wait_for_line(
            mark,
            &[
                " INFO ",
                "tcp tunnel established",
                &format!("authority=\"{tcp_target}\""),
            ],
        )
        .await;

    let (_qsid, _udp) = open_udp_session(&mut client, &server, udp_target).await;
    let udp = buffer
        .wait_for_line(
            mark,
            &[
                " INFO ",
                "udp session established",
                &format!("target={udp_target}"),
            ],
        )
        .await;

    // A port of its own, so the level test's blackhole line on 443 is not this one.
    let response = respond_to(&mut client, connect_request("0.0.0.0:4433")).await;
    assert_eq!(response.status, Status::OK);
    let blackhole = buffer
        .wait_for_line(
            mark,
            &[
                " INFO ",
                "every address of the target is a DNS blackhole",
                "port=4433",
            ],
        )
        .await;

    let response = respond_to(&mut client, connect_request(&refusing.to_string())).await;
    assert_eq!(response.status, Status::BAD_GATEWAY);
    let unreachable = failed_connect(&buffer, mark, &remote, refusing).await;

    let unresolvable = unresolvable_host();
    let response = respond_to(&mut client, connect_request(&format!("{unresolvable}:443"))).await;
    assert_eq!(response.status, Status::BAD_GATEWAY);
    let unresolved = buffer
        .wait_for_line(
            mark,
            &[
                " DEBUG ",
                "failed to resolve target",
                &format!("host=\"{unresolvable}\""),
            ],
        )
        .await;

    for line in [&tcp, &udp, &blackhole, &unreachable, &unresolved] {
        assert_eq!(
            field_text(line, "remote"),
            field_text(&established, "remote"),
            "the tunnel line must carry its connection's remote: {line}"
        );
    }

    // The policy refusal, on a server of its own: the one above allows loopback, and this one
    // prohibits it. The first refusal on a connection is INFO. Matched by this connection's remote,
    // so another test's refusal cannot be the line found.
    let strict = TestServer::start_with("").await;
    let mut client = H3Client::connect(&strict).await;
    let remote = client.local_addr().to_string();
    let response = respond_to(&mut client, connect_request(&tcp_target.to_string())).await;
    assert_eq!(response.status, Status::FORBIDDEN);
    let prohibited = buffer
        .wait_for_own_line(
            mark,
            &remote,
            &[
                " INFO ",
                "every address of the target is prohibited by policy",
            ],
        )
        .await;
    assert_eq!(field_text(&prohibited, "remote"), remote, "{prohibited}");
    assert_eq!(numeric_field(&prohibited, "refusals"), 1, "{prohibited}");
}

/// A setup that failed says how long the client had waited, as the established lines do for a setup
/// that succeeded: `resolve_ms` on a failed lookup, `resolve_ms`, `connect_ms` and `attempts` on a
/// failed connect, and the established line's own times on a setup whose 200 was not sent.
///
/// The last one is a target that was reached for a client that did not take the answer, which
/// `rawstream::withheld_200_is_reset` provokes with a peer that grants no stream window. Without
/// these fields a reading can count such setups and cannot say whether their clients had waited 50
/// ms or 3 s.
///
/// In RFC 9114 §4.4's order, where the refused connect is answered with its 502 and a 200 that is
/// not sent follows a target that was reached (D135).
/// `a_connect_that_fails_after_the_200_is_counted_and_logged` holds the other order.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_setup_carries_the_times_the_client_waited() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(&format!("{DELIBERATE}{RFC_ORDER}{ALLOW_PRIVATE}")).await;
    let refusing = closed_address().await;
    let tcp_target = spawn_echo_target().await;
    let udp_target = spawn_udp_target(|packet| Some(packet.to_vec())).await;
    let mark = buffer.mark();

    let mut client = H3Client::connect(&server).await;
    let response = respond_to(&mut client, connect_request(&refusing.to_string())).await;
    assert_eq!(response.status, Status::BAD_GATEWAY);
    let remote = client.local_addr().to_string();
    let unreachable = failed_connect(&buffer, mark, &remote, refusing).await;
    // An IP literal on loopback that refuses at once: no lookup, one attempt.
    assert_eq!(
        numeric_field(&unreachable, "resolve_ms"),
        0,
        "{unreachable}"
    );
    assert!(
        numeric_field(&unreachable, "connect_ms") < 5_000,
        "{unreachable}"
    );
    assert_eq!(numeric_field(&unreachable, "attempts"), 1, "{unreachable}");

    // A name of this test's own, so the line found is not the other record test's: as
    // `unresolvable_host`, a label too long for any resolver to be asked.
    let unresolvable = "b".repeat(64) + ".invalid";
    let response = respond_to(&mut client, connect_request(&format!("{unresolvable}:443"))).await;
    assert_eq!(response.status, Status::BAD_GATEWAY);
    let unresolved = buffer
        .wait_for_line(
            mark,
            &[
                " DEBUG ",
                "failed to resolve target",
                &format!("host=\"{unresolvable}\""),
            ],
        )
        .await;
    assert!(
        numeric_field(&unresolved, "resolve_ms") < 60_000,
        "{unresolved}"
    );

    withheld_200_is_reset(&server, connect_headers_frame(&tcp_target.to_string())).await;
    let tcp = buffer
        .wait_for_line(
            mark,
            &[
                " DEBUG ",
                "tcp tunnel not established: the 200 was not sent",
                &format!("authority=\"{tcp_target}\""),
            ],
        )
        .await;
    assert!(!field_text(&tcp, "remote").is_empty(), "{tcp}");
    assert_eq!(field_text(&tcp, "target"), tcp_target.to_string(), "{tcp}");
    assert_eq!(numeric_field(&tcp, "resolve_ms"), 0, "{tcp}");
    assert_eq!(numeric_field(&tcp, "attempts"), 1, "{tcp}");
    assert!(
        numeric_field(&tcp, "connect_ms") <= numeric_field(&tcp, "setup_ms"),
        "`setup_ms` holds the connect and the wait for the 200: {tcp}"
    );

    withheld_200_is_reset(
        &server,
        connect_udp_headers_frame(&server.addr.to_string(), "127.0.0.1", udp_target.port()),
    )
    .await;
    let udp = buffer
        .wait_for_line(
            mark,
            &[
                " DEBUG ",
                "udp session not established: the 200 was not sent",
                &format!("target={udp_target}"),
            ],
        )
        .await;
    assert!(!field_text(&udp, "remote").is_empty(), "{udp}");
    assert!(
        numeric_field(&udp, "resolve_ms") <= numeric_field(&udp, "setup_ms"),
        "{udp}"
    );
}

/// With the 200 sent first (D135, the default), a connect that fails is still a failed setup: the
/// `failed to connect to target` line carries the times the client waited, and the connection's
/// closing line counts it.
///
/// A 200 that is not sent dials nothing, and its line carries the fields that exist before a dial
/// and none of the dial's.
///
/// Every line is matched by its connection's address, which is this test's own, so the lines found
/// are not another test's.
#[tokio::test(flavor = "multi_thread")]
async fn a_connect_that_fails_after_the_200_is_counted_and_logged() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(&format!("{DELIBERATE}{ALLOW_PRIVATE}")).await;
    let refusing = closed_address().await;
    let mark = buffer.mark();

    let mut client = H3Client::connect(&server).await;
    let remote = client.local_addr().to_string();
    // The answer is a 200 and a reset, or the reset alone when it overtakes the 200 (`it_tcp`
    // asserts the stream's ending); what is read here is the log.
    let mut request = client
        .send
        .send_request(connect_request(&refusing.to_string()))
        .await
        .expect("send the request");
    let _ = tokio::time::timeout(common::TIMEOUT, request.recv_response()).await;
    let unreachable = failed_connect(&buffer, mark, &remote, refusing).await;
    assert_eq!(
        numeric_field(&unreachable, "resolve_ms"),
        0,
        "{unreachable}"
    );
    assert!(
        numeric_field(&unreachable, "connect_ms") < 5_000,
        "{unreachable}"
    );
    assert_eq!(numeric_field(&unreachable, "attempts"), 1, "{unreachable}");

    client.quic.close(quicapi::VarInt::from_u32(0), b"");
    let closed = buffer
        .wait_for_own_line(mark, &remote, &[" INFO ", "connection closed"])
        .await;
    assert_eq!(numeric_field(&closed, "failed_connects"), 1, "{closed}");
    assert_eq!(numeric_field(&closed, "failed_resolves"), 0, "{closed}");

    // A port of this test's own that nothing listens on: a dial would fail and write a line naming
    // it.
    let unsent = closed_address().await;
    withheld_200_is_reset(&server, connect_headers_frame(&unsent.to_string())).await;
    let tcp = buffer
        .wait_for_line(
            mark,
            &[
                " DEBUG ",
                "tcp tunnel not established: the 200 was not sent",
                &format!("authority=\"{unsent}\""),
            ],
        )
        .await;
    assert!(!field_text(&tcp, "remote").is_empty(), "{tcp}");
    assert_eq!(numeric_field(&tcp, "resolve_ms"), 0, "{tcp}");
    assert!(
        numeric_field(&tcp, "resolve_ms") <= numeric_field(&tcp, "setup_ms"),
        "{tcp}"
    );
    for absent in ["target=", "connect_ms=", "attempts="] {
        assert!(!tcp.contains(absent), "nothing was dialled: {tcp}");
    }
    // The connection's closing line is written once its client has gone, after the reset and the
    // wait for the connection that follows it. A dial the request had made would have failed by
    // then, on a loopback port nothing listens on, and would be counted on that line as well as
    // logged.
    let remote = field_text(&tcp, "remote");
    let closed = buffer
        .wait_for_own_line(mark, remote, &["connection closed"])
        .await;
    assert_eq!(numeric_field(&closed, "failed_connects"), 0, "{closed}");
    let needles = failed_connect_needles(unsent);
    let dialled = buffer.own_lines_since(mark, remote, &needles.each_ref().map(String::as_str));
    assert!(
        dialled.is_empty(),
        "a 200 that was not sent must dial nothing: {dialled:?}"
    );
}

/// What finds the `failed to connect to target` line of a dial to `authority`, at any level.
///
/// Matched by the connection as well, with [`SharedBuffer::wait_for_own_line`]
/// or [`SharedBuffer::own_lines_since`]: the address is a port the system gave out and took back,
/// and it can give the same port to another test of this binary, whose refused dial then names it
/// too.
fn failed_connect_needles(authority: SocketAddr) -> [String; 2] {
    [
        "failed to connect to target".to_owned(),
        format!("authority=\"{authority}\""),
    ]
}

/// The DEBUG `failed to connect to target` line of a dial to `authority` from the connection whose
/// client is at `remote`, logged after `mark`.
async fn failed_connect(
    buffer: &SharedBuffer,
    mark: usize,
    remote: &str,
    authority: SocketAddr,
) -> String {
    let [message, authority] = failed_connect_needles(authority);
    buffer
        .wait_for_own_line(mark, remote, &[" DEBUG ", &message, &authority])
        .await
}

/// The `tcp tunnel closed` line of the tunnel to `target`, logged after `mark`.
async fn tcp_closed(buffer: &SharedBuffer, mark: usize, target: SocketAddr) -> String {
    buffer
        .wait_for_line(
            mark,
            &[
                " DEBUG ",
                "tcp tunnel closed",
                &format!("authority=\"{target}\""),
            ],
        )
        .await
}

/// The `udp session closed` line of the one session on the connection whose client the server sees
/// at `remote`, logged after `mark`.
async fn udp_closed(buffer: &SharedBuffer, mark: usize, remote: impl std::fmt::Display) -> String {
    buffer
        .wait_for_own_line(mark, remote, &[" DEBUG ", "udp session closed"])
        .await
}

/// The figures of a close line that a test can know exactly: the two counts of a TCP tunnel, or the
/// four of a UDP session, then how it ended.
fn figures<'a>(line: &'a str, counts: &[&str]) -> (Vec<u64>, &'a str) {
    let counted = counts
        .iter()
        .map(|name| numeric_field(line, name))
        .collect();
    // Present and a whole number of milliseconds; its value is the clock's.
    let _ = numeric_field(line, "life_ms");
    (counted, field_text(line, "ended"))
}

/// The two TCP counts, in the order the line prints them.
const TCP_COUNTS: [&str; 2] = ["to_target_bytes", "to_client_bytes"];

/// The four UDP counts, in the order the line prints them.
const UDP_COUNTS: [&str; 4] = [
    "to_target_packets",
    "to_target_bytes",
    "to_client_packets",
    "to_client_bytes",
];

/// D127: a TCP tunnel that ends cleanly in both directions reports the bytes it carried each way,
/// and `ended=finished`.
///
/// The target reads to the client's FIN and answers with what it read plus a suffix, so the two
/// counts differ and neither can stand in for the other.
#[tokio::test]
async fn a_finished_tcp_tunnel_reports_what_it_carried() {
    const SUFFIX: &str = "-done";
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_drain_then_reply_target(SUFFIX).await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    for chunk in 0..4u8 {
        stream
            .send_data(Bytes::from(vec![chunk; 25_000]))
            .await
            .expect("the upload reaches the tunnel");
    }
    let answer = close_and_drain(&mut stream).await;
    assert_eq!(answer.len(), 100_000 + SUFFIX.len());

    let line = tcp_closed(&buffer, mark, target).await;
    assert_eq!(
        figures(&line, &TCP_COUNTS),
        (vec![100_000, 100_005], "finished"),
        "line was:\n{line}"
    );
    assert_eq!(field_text(&line, "remote"), client.local_addr().to_string());
}

/// D127: a TCP tunnel whose target resets reports `ended=target_error`, with the bytes the target
/// took before it reset.
#[tokio::test]
async fn a_tcp_tunnel_whose_target_resets_reports_a_target_error() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_reset_after_read_target().await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    stream
        .send_data(Bytes::from_static(b"0123456789"))
        .await
        .expect("the upload reaches the tunnel");

    let line = tcp_closed(&buffer, mark, target).await;
    assert_eq!(
        figures(&line, &TCP_COUNTS),
        (vec![10, 0], "target_error"),
        "line was:\n{line}"
    );
}

/// A TCP tunnel whose target stops reading after its own EOF, while the client still uploads, is
/// cut one budget into the stalled write and reports a target error: the target is at fault.
#[tokio::test(flavor = "multi_thread")]
async fn a_tcp_tunnel_whose_target_stops_reading_after_its_eof_reports_a_target_error() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with_udp_timeout(1).await;
    let target = spawn_tcp_target(|mut socket| async move {
        let _ = socket.shutdown().await;
        // Held and never read, so the proxy's writes to it park.
        std::future::pending::<()>().await;
    })
    .await;
    let client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    let _stream = park_both_pumps(&client.quic, target).await;

    let line = tcp_closed(&buffer, mark, target).await;
    assert_eq!(
        field_text(&line, "ended"),
        "target_error",
        "line was:\n{line}"
    );
}

/// D127: a TCP tunnel that is still open when the client closes the QUIC connection writes its
/// close line, with what it carried so far.
///
/// Two tasks learn of the close at once. The tunnel's pumps watch the connection and end the tunnel
/// as a client abort. The connection's task returns and aborts the tunnel's task, which is a cut.
/// On this test's single-thread runtime the pumps run first. On the release binary's multi-thread
/// runtime either may, so both tokens are accepted here, and the cut is held on its own by
/// `tunnels_ended_from_outside_still_report`.
#[tokio::test]
async fn a_tcp_tunnel_open_when_its_client_leaves_still_reports() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    let mut stream = open_tcp_tunnel(&mut client, &target.to_string()).await;
    echoes(&mut stream, &[7; 1000]).await;
    client.quic.close(quicapi::VarInt::from_u32(0), b"");

    let line = tcp_closed(&buffer, mark, target).await;
    let (counted, ended) = figures(&line, &TCP_COUNTS);
    assert_eq!(counted, vec![1000, 1000], "line was:\n{line}");
    assert!(
        ["client_abort", "cut"].contains(&ended),
        "line was:\n{line}"
    );
}

/// D127: a tunnel whose task is ended from outside, before either peer did anything, still writes
/// its close line, with `ended=cut` and what it carried so far. Held for a TCP tunnel and a UDP
/// session together.
///
/// These are the tunnels the record is for. `crate::conn` aborts the request tasks of a connection
/// that has ended, the end of the shutdown grace drops them, and the runtime drops every task left
/// when the process stops. None of those reaches the statement after a tunnel's pumps. The test
/// stops the proxy's own runtime, which drops its tasks without polling them again: neither peer
/// has closed anything, so no pump can end the tunnel first.
#[tokio::test]
async fn tunnels_ended_from_outside_still_report() {
    let buffer = SharedBuffer::shared(FILTER);
    let proxy = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("build the proxy runtime");
    let server = TestServer::start_on(proxy.handle(), ALLOW_PRIVATE);
    let tcp_target = spawn_echo_target().await;
    let udp_target = spawn_udp_target(|packet| Some([packet, b"ack"].concat())).await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    let mut stream = open_tcp_tunnel(&mut client, &tcp_target.to_string()).await;
    echoes(&mut stream, &[7; 1000]).await;
    let (qsid, _session) = open_udp_session(&mut client, &server, udp_target).await;
    udp_round_trip(&client, qsid, &[8; 300]).await;

    proxy.shutdown_background();

    let tcp = tcp_closed(&buffer, mark, tcp_target).await;
    assert_eq!(
        figures(&tcp, &TCP_COUNTS),
        (vec![1000, 1000], "cut"),
        "line was:\n{tcp}"
    );
    let udp = udp_closed(&buffer, mark, client.local_addr()).await;
    assert_eq!(
        figures(&udp, &UDP_COUNTS),
        (vec![1, 300, 1, 303], "cut"),
        "line was:\n{udp}"
    );
}

/// D127: a UDP session reports the packets and bytes it carried each way.
///
/// Each packet waits for its answer before the next goes, so every count is settled before the
/// client closes the stream, which is the clean ending. The target adds a suffix to each answer, so
/// the two byte counts differ.
#[tokio::test]
async fn a_finished_udp_session_reports_what_it_carried() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_udp_target(|packet| Some([packet, b"ack"].concat())).await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;
    for size in [10, 200, 1000] {
        let answer = udp_round_trip(&client, qsid, &vec![1; size]).await;
        assert_eq!(answer.len(), size + 3);
    }
    stream.finish().expect("the session's stream is open");

    let line = udp_closed(&buffer, mark, client.local_addr()).await;
    assert_eq!(
        figures(&line, &UDP_COUNTS),
        (vec![3, 1210, 3, 1219], "finished"),
        "line was:\n{line}"
    );
    assert_eq!(numeric_field(&line, "quarter_stream_id"), qsid);
}

/// D127: a UDP session the client resets reports `ended=client_abort`, with what it carried before
/// the reset.
#[tokio::test]
async fn a_udp_session_the_client_resets_reports_a_client_abort() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_udp_target(|packet| Some(packet.to_vec())).await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    let (qsid, mut stream) = open_udp_session(&mut client, &server, target).await;
    udp_round_trip(&client, qsid, &[2; 64]).await;
    stream.stop_stream(Code::H3_REQUEST_CANCELLED);

    let line = udp_closed(&buffer, mark, client.local_addr()).await;
    assert_eq!(
        figures(&line, &UDP_COUNTS),
        (vec![1, 64, 1, 64], "client_abort"),
        "line was:\n{line}"
    );
}

// -----------------------------------------------------------------------
// The ending of the wait for the end to be acknowledged
// -----------------------------------------------------------------------
//
// A tunnel or session that has finished its side waits until the client has acknowledged it
// (D147). A wait cut by silence or by the end of the connection ends without the client having the
// end, and the close line says `client_abort`, never `finished`. So does a TCP tunnel whose client
// stops the stream in the wait. A UDP session whose client stops the stream in the wait keeps its
// ending: after the session's end the server owes that client nothing but the end of the stream.
// The bound on a TCP tunnel's wait is armed once the upload is over, by the client's FIN or by a
// failure of the target. In each test but the slow downloads, the forwarder loses everything the
// server sends from a moment before the end, so nothing of the end is acknowledged. The slow
// downloads lose nothing: the forwarder carries the answer slowly.

/// Time for loopback to carry what a test just did and for the server to act on it, which takes
/// microseconds.
const SETTLE: Duration = Duration::from_millis(200);

/// The one-second `udp_session_timeout` of `TestServer::start_with_udp_timeout(1)`, which bounds
/// both waits.
const BUDGET: Duration = Duration::from_secs(1);

/// Cuts the path to the client of a tunnel through `forwarder`, then has its `target` send an
/// answer and close. After [`half_closed_tunnel`] the client has nothing left to send again.
async fn answer_nobody_hears(forwarder: &Forwarder, mut target: TcpStream) {
    forwarder.cut_to_client(true);
    target
        .write_all(&[0x5a; 64 * 1024])
        .await
        .expect("send the answer");
    drop(target);
}

/// A TCP tunnel whose connection ends while it waits for its end to be acknowledged is not
/// reported finished: the client did not take the end.
///
/// The wait reads the end of the connection as a client abort. The connection's task ends the
/// tunnel's task as well, and if it runs first the line says `cut`, as
/// `a_tcp_tunnel_open_when_its_client_leaves_still_reports` says. Either is accepted. `SETTLE`
/// gives the server the time to relay the answer, finish the stream and start to wait.
#[tokio::test]
async fn a_tcp_tunnel_whose_connection_ends_in_the_wait_is_not_reported_finished() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mark = buffer.mark();
    let (client, _stream, forwarder, target) = half_closed_tunnel(&server).await;
    let authority = target.local_addr().expect("the target's address");
    answer_nobody_hears(&forwarder, target).await;
    tokio::time::sleep(SETTLE).await;

    client.quic.close(quicapi::VarInt::from_u32(0), b"");

    let line = tcp_closed(&buffer, mark, authority).await;
    let ended = field_text(&line, "ended");
    assert!(
        ["client_abort", "cut"].contains(&ended),
        "line was:\n{line}"
    );
}

/// A TCP tunnel whose client acknowledges nothing of its end for one budget is reset, and reports
/// a client abort, as a write the client stalls for one budget does.
///
/// The cut is lifted once the line is written. A server that has given up sends the reset, which
/// it put on the stream before the line.
#[tokio::test]
async fn a_tcp_tunnel_whose_end_nothing_acknowledges_is_reset_as_a_client_abort() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with_udp_timeout(1).await;
    let mark = buffer.mark();
    let (_client, mut stream, forwarder, target) = half_closed_tunnel(&server).await;
    let authority = target.local_addr().expect("the target's address");
    answer_nobody_hears(&forwarder, target).await;

    let line = tcp_closed(&buffer, mark, authority).await;
    assert_eq!(
        figures(&line, &TCP_COUNTS),
        (vec![0, 64 * 1024], "client_abort"),
        "line was:\n{line}"
    );
    forwarder.cut_to_client(false);
    ends_with_reset(
        &mut stream,
        H3_REQUEST_CANCELLED,
        "an answer the client acknowledged none of",
    )
    .await;
}

/// The silence bound on the wait of a TCP tunnel is armed only once the upload is over. A client
/// whose upload is open hears nothing for three budgets after the target's end, and still gets the
/// answer whole, with the server's FIN.
///
/// Until the upload is over, the upload pump holds the tunnel open anyway. A bound armed at the
/// target's end resets this stream one budget later, since the client sends nothing in the cut.
#[tokio::test]
async fn the_bound_on_the_wait_waits_for_the_end_of_the_upload() {
    let server = TestServer::start_with_udp_timeout(1).await;
    let (_client, mut stream, forwarder, target) = tunnel_via(&server).await;
    answer_nobody_hears(&forwarder, target).await;
    tokio::time::sleep(BUDGET * 3).await;
    forwarder.cut_to_client(false);

    arrives_whole(
        &mut stream,
        &[0x5a; 64 * 1024],
        "an answer whose client still uploads",
    )
    .await;
}

/// A failure of the target on the upload side, after it ended its answer, arms the bound on the
/// wait. The client hears nothing, so the stream is reset within a few budgets and the line says
/// `client_abort`, long before the idle timeout would end the connection.
///
/// The client's upload after the target's reset makes the server's write to the target fail. The
/// client then sends only quinn's probes of that upload, at intervals that double past a budget
/// within about two seconds. `SETTLE` gives the server the time to relay the answer and its end
/// before the reset. The cut is lifted once the line is written, after the reset.
#[tokio::test]
async fn a_target_error_after_the_answer_arms_the_bound_on_the_wait() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with_udp_timeout(1).await;
    let mark = buffer.mark();
    let (_client, mut stream, forwarder, mut target) = tunnel_via(&server).await;
    let authority = target.local_addr().expect("the target's address");

    forwarder.cut_to_client(true);
    target
        .write_all(&[0x5a; 64 * 1024])
        .await
        .expect("send the answer");
    target.shutdown().await.expect("end the answer");
    tokio::time::sleep(SETTLE).await;
    target.set_zero_linger().expect("arm a reset");
    drop(target);
    stream
        .send_data(Bytes::from_static(b"after"))
        .await
        .expect("upload after the reset");

    let line = tcp_closed(&buffer, mark, authority).await;
    assert_eq!(
        figures(&line, &TCP_COUNTS),
        (vec![0, 64 * 1024], "client_abort"),
        "line was:\n{line}"
    );
    forwarder.cut_to_client(false);
    ends_with_reset(
        &mut stream,
        H3_REQUEST_CANCELLED,
        "an answer whose target failed after it",
    )
    .await;
}

/// A TCP tunnel whose client stops reading the stream while the server waits for its end to be
/// acknowledged reports a client abort. The budget is the default, so only the stop can end the
/// wait within the time the test waits for the line.
#[tokio::test]
async fn a_tcp_tunnel_stopped_in_the_wait_reports_a_client_abort() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mark = buffer.mark();
    let (_client, stream, forwarder, target) = half_closed_tunnel(&server).await;
    let authority = target.local_addr().expect("the target's address");
    answer_nobody_hears(&forwarder, target).await;
    tokio::time::sleep(SETTLE).await;

    drop(stream);

    let line = tcp_closed(&buffer, mark, authority).await;
    assert_eq!(
        figures(&line, &TCP_COUNTS),
        (vec![0, 64 * 1024], "client_abort"),
        "line was:\n{line}"
    );
}

/// A UDP session through a forwarder, its request stream, and the forwarder, which loses
/// everything the server sends from `SETTLE` after the session opened.
async fn udp_session_nobody_hears(server: &TestServer) -> (H3Client, ClientStream, Forwarder) {
    let target = spawn_udp_target(|packet| Some(packet.to_vec())).await;
    let forwarder = Forwarder::start(server.addr, Loss::Nothing).await;
    let mut client = H3Client::connect_via(server, forwarder.addr).await;
    let (_, stream) = open_udp_session(&mut client, server, target).await;
    tokio::time::sleep(SETTLE).await;
    forwarder.cut_to_client(true);
    (client, stream, forwarder)
}

/// A UDP session that idles out and whose client acknowledges nothing of its end for one budget is
/// reset, and reports a client abort rather than the idle timeout that ended its traffic.
///
/// The session idles out one budget after it opened, which is more than `SETTLE` later. The cut is
/// lifted once the line is written, after the reset.
#[tokio::test]
async fn a_udp_session_whose_end_nothing_acknowledges_is_reset_as_a_client_abort() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with_udp_timeout(1).await;
    let mark = buffer.mark();
    let (_client, mut stream, forwarder) = udp_session_nobody_hears(&server).await;

    let line = udp_closed(&buffer, mark, forwarder.server_side).await;
    assert_eq!(
        figures(&line, &UDP_COUNTS),
        (vec![0, 0, 0, 0], "client_abort"),
        "line was:\n{line}"
    );
    forwarder.cut_to_client(false);
    ends_with_reset(
        &mut stream,
        H3_REQUEST_CANCELLED,
        "a session end the client acknowledged none of",
    )
    .await;
}

/// A UDP session whose connection ends while it waits for its end to be acknowledged is not
/// reported finished, and says `client_abort` or `cut` for the reason the TCP test above gives.
///
/// The session decides it finished before the wait starts, so this holds only while the wait keeps
/// that ending back.
#[tokio::test]
async fn a_udp_session_whose_connection_ends_in_the_wait_is_not_reported_finished() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mark = buffer.mark();
    let (client, mut stream, forwarder) = udp_session_nobody_hears(&server).await;
    stream.finish().expect("finish the request stream");
    tokio::time::sleep(SETTLE).await;

    client.quic.close(quicapi::VarInt::from_u32(0), b"");

    let line = udp_closed(&buffer, mark, forwarder.server_side).await;
    let ended = field_text(&line, "ended");
    assert!(
        ["client_abort", "cut"].contains(&ended),
        "line was:\n{line}"
    );
}

/// A UDP session whose client stops reading the request stream while the server waits for its end
/// to be acknowledged keeps the ending it had: the client's FIN made it `finished`. Dropping the
/// stream sends the STOP_SENDING, which is how `bauta` ends a flow.
#[tokio::test]
async fn a_udp_session_stopped_in_the_wait_keeps_its_ending() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mark = buffer.mark();
    let (_client, mut stream, forwarder) = udp_session_nobody_hears(&server).await;
    stream.finish().expect("finish the request stream");
    tokio::time::sleep(SETTLE).await;

    drop(stream);

    let line = udp_closed(&buffer, mark, forwarder.server_side).await;
    assert_eq!(field_text(&line, "ended"), "finished", "line was:\n{line}");
}

/// A download that is still arriving several budgets after the client's FIN reaches the client
/// whole, with the server's FIN, under the default controller.
#[tokio::test]
async fn a_slow_download_after_the_clients_fin_arrives_whole() {
    let server = TestServer::start_with_udp_timeout(1).await;
    slow_download_arrives_whole(&server).await;
}

/// The same download under a controller that fills the forwarder's queue.
///
/// Slow start meets no loss on the forwarder, so the server sends the whole answer within about the
/// first half of its delivery and then sends no STREAM frame while the rest drains from the queue.
/// Only the client's acknowledgements say that the answer is still arriving. A wait that also asked
/// for STREAM frames sent resets this stream about one budget after the last one. The longest hold
/// in the queue says that the controller filled it.
#[tokio::test]
async fn a_slow_download_that_waits_in_a_queue_arrives_whole() {
    let server = TestServer::start_with(&format!(
        "[limits]\nudp_session_timeout = 1\ncongestion_control = \"cubic\"\n{ALLOW_PRIVATE}"
    ))
    .await;
    let forwarder = slow_download_arrives_whole(&server).await;
    assert!(
        forwarder.longest_hold() > BUDGET,
        "the answer must wait in the queue for more than a budget to say anything: the longest \
         hold was {:?}",
        forwarder.longest_hold()
    );
}

/// Sends an answer through a tunnel on `server` whose client has finished its half, over a path
/// that carries one datagram per `GAP`, and asserts that it arrives whole with the server's FIN and
/// a close line that says `finished`. Returns the forwarder, for what it saw.
///
/// The answer is below the client's stream window and the server's send window, so the relay hands
/// all of it to quinn at once and reaches the target's EOF while almost none of it has been
/// delivered. The delivery then takes about four budgets while something reaches the client in
/// every one of them. A wait bounded by its own length resets this stream after one budget.
///
/// The client reads only once the close line is written, which is once the client has acknowledged
/// the end or the stream was reset. The forwarder keeps the server's order, so a reset sent after
/// the last STREAM frame arrives behind every byte of the answer, and a client that read as the
/// bytes came would have them all before it. quinn drops what a stream holds unread when its reset
/// arrives, so a client that reads later sees the reset instead.
async fn slow_download_arrives_whole(server: &TestServer) -> Forwarder {
    const GAP: Duration = Duration::from_millis(10);

    let buffer = SharedBuffer::shared(FILTER);
    let mark = buffer.mark();
    let (_client, mut stream, forwarder, mut target) = half_closed_tunnel(server).await;
    let authority = target.local_addr().expect("the target's address");
    let to_client = || {
        forwarder
            .recorded()
            .iter()
            .filter(|(direction, _)| *direction == Direction::ToClient)
            .count()
    };

    forwarder.slow_to_client(Some(GAP));
    let before = to_client();
    let answer = answer_of(512 * 1024);
    target.write_all(&answer).await.expect("send the answer");
    drop(target);

    let line = tcp_closed(&buffer, mark, authority).await;
    assert_eq!(
        figures(&line, &TCP_COUNTS),
        (vec![0, 512 * 1024], "finished"),
        "line was:\n{line}"
    );
    arrives_whole(&mut stream, &answer, "a slow download").await;
    // Without this the test could pass by being too fast to reach the bound at all. The forwarder
    // carries one datagram per `GAP`, so their count is the least time the delivery took.
    let took = GAP * u32::try_from(to_client() - before).expect("a few hundred datagrams");
    assert!(
        took > 2 * BUDGET,
        "the answer must take more than two budgets to arrive to say anything: it took {took:?}"
    );
    forwarder
}

/// D72: a request that names no tunnel this server serves is answered 501 before it takes a slot,
/// so the connection's closing line does not count it in `tunnels`.
#[tokio::test]
async fn a_request_for_no_tunnel_is_not_counted_on_the_closing_line() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start().await;
    let mark = buffer.mark();
    let mut client = H3Client::connect(&server).await;
    let remote = client.local_addr().to_string();

    for request in requests_for_no_tunnel(&server) {
        let response = respond_to(&mut client, request).await;
        assert_eq!(response.status, Status::NOT_IMPLEMENTED);
    }

    client.quic.close(quicapi::VarInt::from_u32(0), b"");
    let closed = buffer
        .wait_for_own_line(mark, &remote, &[" INFO ", "connection closed"])
        .await;
    assert_eq!(numeric_field(&closed, "tunnels"), 0, "{closed}");
}

/// D127: the warning that a connection is at its tunnel limit carries the `remote` of that
/// connection, which is what an operator acts on.
#[tokio::test]
async fn the_tunnel_limit_warning_carries_the_remote() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = 1\n{ALLOW_PRIVATE}"
    ))
    .await;
    let target = spawn_echo_target().await;
    let mark = buffer.mark();
    let mut client = H3Client::connect(&server).await;
    let remote = client.local_addr().to_string();

    let _held = open_tcp_tunnel(&mut client, &target.to_string()).await;
    let refused = respond_to(&mut client, connect_request(&target.to_string())).await;
    assert_eq!(refused.status, Status::SERVICE_UNAVAILABLE);

    buffer
        .wait_for_own_line(
            mark,
            &remote,
            &[" WARN ", "connection is at its tunnel limit"],
        )
        .await;
}

/// D127: the warning that a client sent a UDP payload too large for a UDP datagram carries the
/// `remote` of its connection, directly after its `log_id`. The Quarter Stream ID on the line is
/// per connection, so without `remote` the line cannot be joined to the connection it was on.
///
/// The payload is 65528 bytes in one context-0 capsule, one past what RFC 9298 §5 lets a session
/// carry, which aborts the session.
#[tokio::test]
async fn the_oversized_payload_warning_carries_the_remote() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let target = spawn_udp_target(|packet| Some(packet.to_vec())).await;
    let mut client = H3Client::connect(&server).await;
    let remote = client.local_addr().to_string();
    let mark = buffer.mark();

    let (_, mut stream) = open_udp_session(&mut client, &server, target).await;
    stream
        .send_data(volto::capsule::encode_datagram(
            volto::datagram::CONTEXT_ID_UDP_PAYLOAD,
            &vec![0x5c; 65528],
        ))
        .await
        .expect("send a payload one byte past the maximum size");

    let line = buffer
        .wait_for_line(mark, &[" WARN ", "log_id=\"wh1im9zt\"", " length=65528"])
        .await;
    assert!(
        line.contains(&format!(" log_id=\"wh1im9zt\" remote={remote} ")),
        "the warning must carry the connection's remote {remote} after its log_id: {line}"
    );
}
