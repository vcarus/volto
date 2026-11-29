//! Tunnel log lines whose *level*, *wording* or *fields* are the product.
//!
//! The blackhole line is INFO (D44, D49), and the oversize line is the sentinel
//! for the peer's `max_datagram_frame_size` (D48 §3). The policy refusal, INFO
//! by D111, is held by `it_log_amplification`.
//!
//! None of that is visible to a test that only checks the response: the decision
//! functions behind these lines (`policy::is_dns_blackhole`, `tunnel::udp::path::grade`)
//! are unit-tested and stay green if the line they feed is renamed, demoted, or
//! bypassed entirely. That last hop is what this binary drives.
//!
//! The tunnel records (D127) are the other half: the `remote` that joins a
//! tunnel's lines to its connection. A failed setup prints at debug, so the
//! binary's filter turns on the debug lines of the `volto::tunnel` target.
//!
//! The level test is one test function, for the reason `SharedBuffer::shared`
//! gives. Each record test finds its own lines by a target address or a client
//! address that only its own sockets have.

mod common;

use common::{
    ALLOW_PRIVATE, H3Client, SharedBuffer, TestServer, closed_address, connect_request, field_text,
    numeric_field, open_tcp_tunnel, open_udp_session, respond_to, send_udp_payload,
    spawn_echo_target, spawn_udp_target, unresolvable_host,
};
use volto::h3api::Status;

/// A name whose every address is the unspecified one: the shape a filtering
/// resolver returns, and the only thing `is_dns_blackhole` accepts.
const BLACKHOLED: &str = "0.0.0.0:443";

/// The filter every test in this binary installs: the shipped `volto=info`
/// with the tunnel records turned on (D127).
const FILTER: &str = "volto=info,volto::tunnel=debug";

#[tokio::test]
async fn tunnel_refusals_and_drops_are_logged_at_the_level_they_were_graded() {
    let buffer = SharedBuffer::shared(FILTER);

    blackhole_is_information(&buffer).await;
    the_oversize_sentinel_reports_on_a_doubling_schedule(&buffer).await;
}

/// D44/D49: a name the resolver blackholed is not this proxy's verdict, so its
/// line is INFO and nothing about it may reach WARN.
///
/// The server runs the *default* policy, which is the point: the unspecified
/// address is in the never-allowed bucket, so this branch is reached the same way
/// whatever `allow_private_networks` says. The policy refusal, the other INFO
/// refusal, is held by `it_log_amplification`'s policy storm.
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

    let line = buffer
        .wait_for_line(
            mark,
            &[" INFO ", "every address of the target is a DNS blackhole"],
        )
        .await;
    assert_eq!(
        (field_text(&line, "host"), numeric_field(&line, "port")),
        ("\"0.0.0.0\"", 443),
        "the line must name the authority it is about: {line}"
    );

    // The half that makes the demotion worth anything: nothing about this
    // request may still be shouting. Matched on the authority so an unrelated
    // warning from another scenario cannot satisfy it.
    let warnings = buffer.lines_since(mark, &[" WARN ", BLACKHOLED]);
    assert!(
        warnings.is_empty(),
        "a blackholed name must produce no warning at all, got:\n{}",
        warnings.join("\n")
    );
}

/// D48 §2 as D97 leaves it: an oversized drop is INFO on the doubling schedule,
/// with the two numbers that make it actionable and the running total, and every
/// drop between reports is quiet.
///
/// This is the only reading we have on whether the peer still accepts datagrams
/// of the size we assumed. Its failure mode is why it needs a test: if the line
/// is demoted or the call site bypassed, the journal shows zero occurrences —
/// byte for byte what "no drops are happening" looks like.
///
/// Driven one packet at a time and asserted after each reported drop, so a
/// failure names the drop.
async fn the_oversize_sentinel_reports_on_a_doubling_schedule(buffer: &SharedBuffer) {
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    // Comfortably above any QUIC datagram limit on a 1200-1500 byte path.
    let target = spawn_udp_target(|_| Some(vec![0x5a; 8000])).await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

    let limit = client
        .quic
        .max_datagram_size()
        .expect("the server must accept datagrams");
    assert!(limit < 8000, "the reply must not fit in a datagram");

    // Eight drops on the one session, one packet at a time. `owed` is what the
    // schedule has promised so far: a report on the 1st, 2nd, 4th and 8th drop,
    // and nothing for the drops between them.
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
            // The numbers are the reading. A line saying only "too large" would
            // tell an operator nothing about how much too large, which is what
            // decides whether `max_datagram_frame_size` moved or the targets
            // simply got chattier — and `drops` is what says how long it has
            // been happening, which is the half the unsampled version never
            // told anybody.
            assert!(
                line.contains("encoded_len=") && line.contains("limit=") && line.contains(" mtu="),
                "the sentinel must carry the encoded length, the datagram limit and the path MTU: {line}"
            );

            // A drop between reports goes to DEBUG, so a line for one of them
            // shows here as one line too many.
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

    // A dropped packet is not a fault: the session survived it, and nothing here
    // is an operator's problem.
    let warnings = buffer.lines_since(mark, &[" WARN "]);
    assert!(
        warnings.is_empty(),
        "dropping an oversized target packet must not warn, got:\n{}",
        warnings.join("\n")
    );
}

/// D127: every line about a tunnel carries the `remote` of the connection it
/// is on, so a tunnel's lines join to that connection's `connection
/// established` and `connection closed` lines.
///
/// Held for the two established lines, the blackhole line and the two
/// failed-setup lines a test can provoke: a target that refuses the connect
/// and a name no resolver can answer.
#[tokio::test]
async fn tunnel_lines_carry_the_remote_of_their_connection() {
    let buffer = SharedBuffer::shared(FILTER);
    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let tcp_target = spawn_echo_target().await;
    let udp_target = spawn_udp_target(|packet| Some(packet.to_vec())).await;
    let refusing = closed_address().await;
    let mark = buffer.mark();
    let mut client = H3Client::connect(&server).await;
    let remote = client.local_addr().to_string();

    let established = buffer
        .wait_for_line(
            mark,
            &["connection established", &format!("remote={remote} ")],
        )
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

    // A port of its own, so the level test's blackhole line on 443 is not this
    // one.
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
    let unreachable = buffer
        .wait_for_line(
            mark,
            &[
                " DEBUG ",
                "failed to connect to target",
                &format!("authority=\"{refusing}\""),
            ],
        )
        .await;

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
}
