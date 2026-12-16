//! How a connection ended must decide the level its closing line is logged at.
//!
//! An idle timeout is the everyday goodbye (Surge abandons connections without a CONNECTION_CLOSE),
//! and so is a peer that closes cleanly. Neither is a fault, so neither may reach WARN; anything
//! else still has to.
//!
//! Only a test that drives a real idle timeout and reads the real line can tell a graded close from
//! one read off `close_reason()` (`quic::close::graded`, D36).

mod common;

use common::rawstream::{STREAM_PUSH, authenticate, open_uni_stream};
use common::{
    ALLOW_PRIVATE, H3Client, IMPATIENT, RFC_ORDER, STOP_TIMEOUT, SharedBuffer, TIMEOUT, TestServer,
    closed_address, connect_quic, connect_request, echoes, field_names, field_text, numeric_field,
    open_tcp_tunnel, open_udp_session, recv_datagram, respond_to, send_udp_payload,
    spawn_echo_target, spawn_udp_echo_target,
};
use std::assert_matches;
use volto::datagram;
use volto::h3api::Status;
use volto::quicapi;
use volto::varint;

/// The eight ways a connection ends, each with the level and reason it earns.
#[tokio::test]
async fn close_logs_are_graded_by_how_the_connection_ended() {
    // The production level, with the controller's record line turned on as an operator turns it on.
    let buffer = SharedBuffer::shared("volto=info,volto::congestion::record=debug");

    // RFC 9114 §4.4's order, so the refused connect of 2b is answered with its 502 (D135).
    let mut server =
        TestServer::start_with(&format!("{IMPATIENT}{RFC_ORDER}{ALLOW_PRIVATE}")).await;
    let echo = spawn_echo_target().await;

    // 1. The peer goes silent and the idle timeout expires. This is the case the production logs
    //    were full of, misfiled as an error.
    {
        let mark = buffer.mark();
        let client = H3Client::connect(&server).await;
        let error = tokio::time::timeout(TIMEOUT, client.quic.closed())
            .await
            .expect("a 1s idle timeout must close the connection well within 10s");
        assert_matches!(
            error,
            quicapi::ConnectionError::TimedOut,
            "expected an idle timeout, got {error}"
        );

        let line = buffer
            .wait_for_line(mark, &[" INFO ", "connection closed", "reason=\"idle\""])
            .await;
        // Nothing was ever tunnelled over this connection, and the counter has to say so rather
        // than fall to whatever the previous one held.
        assert!(
            line.contains("tunnels=0"),
            "a connection that opened no tunnel must report none; line was:\n{line}"
        );
        // No request authenticated on it, so the line has no count at the first authentication.
        assert!(
            !line.contains(" auth_"),
            "a connection that never authenticated writes no auth_ field; line was:\n{line}"
        );
    }

    // 2. The peer closes cleanly with application error code 0x0, which is what Surge sends.
    //    Nothing slow may happen between connecting and closing, or the 1s idle timeout would
    //    decide this scenario instead.
    //
    //    This is also the one connection here that does any work — a tunnel with
    //    a payload echoed back through it — so it is where the traffic counters
    //    are read with something in them.
    {
        let mark = buffer.mark();
        let mut client = H3Client::connect(&server).await;
        let mut tunnel = open_tcp_tunnel(&mut client, &echo.to_string()).await;
        echoes(&mut tunnel, b"payload").await;
        client.quic.close(quicapi::VarInt::from_u32(0), b"");

        let line = buffer
            .wait_for_line(
                mark,
                &[" INFO ", "connection closed", "reason=\"peer_close\""],
            )
            .await;
        // One request took a tunnel slot on this connection, and only one.
        assert!(
            line.contains("tunnels=1"),
            "the connection that opened one tunnel must report one; line was:\n{line}"
        );
        // Bytes and packets are read off the transport, so a connection that completed a handshake
        // and echoed a payload cannot report zero in either direction.
        assert!(
            numeric_field(&line, "tx_bytes") > 0,
            "a connection that answered must have sent UDP bytes; line was:\n{line}"
        );
        assert!(
            numeric_field(&line, "rx_bytes") > 0,
            "a connection that was driven must have received UDP bytes; line was:\n{line}"
        );
        assert!(
            numeric_field(&line, "sent_packets") > 0,
            "a connection that answered must have sent packets; line was:\n{line}"
        );
        // What the controller counted is on the DEBUG line under `volto::congestion::record`, which
        // this binary's filter turns on, written just before the close line and joined to it by
        // `remote`.
        let remote = field_text(&line, "remote");
        let logged = buffer.since(mark);
        let record = logged
            .lines()
            .find(|candidate| {
                candidate.contains(" DEBUG volto::congestion::record: controller record at close")
                    && field_text(candidate, "remote") == remote
            })
            .unwrap_or_else(|| panic!("a record line for remote={remote}; log was:\n{logged}"));
        assert!(
            logged.find(record) < logged.find(line.as_str()),
            "the record line comes before the close line; log was:\n{logged}"
        );
        assert_eq!(
            field_names(record),
            RECORD_FIELDS,
            "the record line carries `remote` and the twelve readings in order: {record}"
        );
        // A tunnel that echoes seven bytes never has more to send than its window lets out, so no
        // time is counted, at the floor or above it. The values are numbers under `bbr`, the
        // default; `it_log_fields` shows there is no line under another controller.
        for field in &RECORD_FIELDS[1..5] {
            assert_eq!(
                numeric_field(record, field),
                0,
                "a connection the window never held counts nothing; line was:\n{record}"
            );
        }
        // The five readings that are means have nothing to be a mean of, and say so with a dash,
        // not with a zero that would read as a measurement.
        for field in &RECORD_FIELDS[5..10] {
            assert_eq!(
                field_text(record, field),
                "-",
                "a mean over no time has no value; line was:\n{record}"
            );
        }
        // The count of samples set aside is a number, which `numeric_field` checks. Its value is
        // not asserted: the client's close, which acknowledges the echo, can come later than the
        // rule's limit when the host is busy, and then one sample is set aside.
        numeric_field(record, RECORD_FIELDS[10]);
        // A tunnel that never fills the window sends nothing past it.
        assert_eq!(
            numeric_field(record, RECORD_FIELDS[11]),
            0,
            "a window never full has no send past it; line was:\n{record}"
        );
        // A tunnel that echoes seven bytes never closes a loss window of 2000 packets, so the gain
        // is never lowered and its guard never fires.
        assert_eq!(
            numeric_field(record, RECORD_FIELDS[12]),
            0,
            "a gain never lowered is never given up; line was:\n{record}"
        );
        // Every setup on this connection succeeded.
        for field in ["failed_resolves", "failed_connects", "failed_setup_ms"] {
            assert_eq!(
                numeric_field(&line, field),
                0,
                "no setup failed on this connection; line was:\n{line}"
            );
        }
        received_at_first_authentication(&line);
    }

    // 2b. A connection whose tunnel setups failed says how many and for how
    //     long. At the production level a failed setup prints no line of its
    //     own, so this is the only trace of it: one name that cannot be
    //     resolved and one address that refuses the connection.
    {
        let mark = buffer.mark();
        let mut client = H3Client::connect(&server).await;
        let unresolvable = format!("{}:443", common::unresolvable_host());
        let refused = respond_to(&mut client, connect_request(&unresolvable)).await;
        assert_eq!(refused.status, Status::BAD_GATEWAY);
        let closed = closed_address().await;
        let refused = respond_to(&mut client, connect_request(&closed.to_string())).await;
        assert_eq!(refused.status, Status::BAD_GATEWAY);
        client.quic.close(quicapi::VarInt::from_u32(0), b"");

        let line = buffer
            .wait_for_line(
                mark,
                &[" INFO ", "connection closed", "reason=\"peer_close\""],
            )
            .await;
        assert_eq!(
            (
                numeric_field(&line, "failed_resolves"),
                numeric_field(&line, "failed_connects")
            ),
            (1, 1),
            "one failed lookup and one refused connect; line was:\n{line}"
        );
        // Both fail at once on loopback, so only the field's presence and a sane value are judged.
        assert!(
            numeric_field(&line, "failed_setup_ms") < 5_000,
            "the time the failed setups took; line was:\n{line}"
        );
    }

    // 3. Any other application error code is the peer reporting a problem, and still deserves a
    //    warning.
    {
        let mark = buffer.mark();
        let client = H3Client::connect(&server).await;
        client.quic.close(quicapi::VarInt::from_u32(42), b"");

        buffer
            .wait_for_line(
                mark,
                &[" WARN ", "connection closed with error", "ApplicationClose"],
            )
            .await;
    }

    // 4. H3_NO_ERROR (0x100), which RFC 9114 §8.1 defines as "No error. This is used when the
    //    connection or stream needs to be closed, but there is no error to signal." Surge sends 0x0
    //    (scenario 2), so only this test holds the 0x100 branch.
    {
        let mark = buffer.mark();
        let client = H3Client::connect(&server).await;
        client.quic.close(quicapi::VarInt::from_u32(0x100), b"");

        buffer
            .wait_for_line(
                mark,
                &[" INFO ", "connection closed", "reason=\"peer_close\""],
            )
            .await;
    }

    // 5. The peer breaks a protocol rule and this server is the one that hangs up. The level is not
    //    in doubt — a violation is a fault — but the reason is: all the accept loop is told is that
    //    the connection was closed locally, and the violation that caused it is kept on the
    //    connection rather than in that error. A line that has lost it reports only that this
    //    endpoint hung up, which is the one thing an operator reading a warning already knows.
    {
        let mark = buffer.mark();
        let (_endpoint, connection) = connect_quic(&server).await;

        // Only a server may open a push stream (RFC 9114 §6.2.2), so the stream type is the whole
        // offence and no frame need follow it.
        let _push = open_uni_stream(&connection, STREAM_PUSH, &[]).await;

        let line = buffer
            .wait_for_line(mark, &[" WARN ", "connection closed with error"])
            .await;
        assert!(
            line.contains("closed by this server"),
            "a close this server decided on must be reported as its own, not as \
             the transport's; line was:\n{line}"
        );
        assert!(
            line.contains("H3_STREAM_CREATION_ERROR") && line.contains("push stream"),
            "the line must carry the violation the connection was closed for; line was:\n{line}"
        );
    }

    // 5b. The same violation after a request authenticated. The WARN line carries what the
    //     connection had received when it authenticated, as the INFO line does.
    {
        let mark = buffer.mark();
        let (_endpoint, connection) = connect_quic(&server).await;
        authenticate(&connection, None).await;
        let _push = open_uni_stream(&connection, STREAM_PUSH, &[]).await;

        let line = buffer
            .wait_for_line(mark, &[" WARN ", "connection closed with error"])
            .await;
        assert!(
            line.contains("H3_STREAM_CREATION_ERROR"),
            "the line must carry the violation the connection was closed for; line was:\n{line}"
        );
        received_at_first_authentication(&line);
    }

    // 6. A connection that had inbound datagrams dropped — an unknown Context ID, a truncated one,
    //    a Quarter Stream ID no session claims — reports how many on its closing line. The drops
    //    themselves are silent by design (RFC 9298 §5 says drop, RFC 9297 §2.1 permits it), so this
    //    counter is the only production-visible trace a misdirected flood leaves. Scenario 2's
    //    warning applies here doubled: this connection does a session handshake and five datagrams
    //    under the same 1 s idle timeout, so nothing below may wait.
    {
        let mark = buffer.mark();
        let mut client = H3Client::connect(&server).await;
        let target = spawn_udp_echo_target().await;
        let (qsid, _stream) = open_udp_session(&mut client, &server, target).await;

        // Two datagrams no session claims, one with a context this server never registered, one cut
        // short of any Context ID at all. All four must be dropped, and counted.
        send_udp_payload(&client.quic, qsid + 55, b"nowhere");
        send_udp_payload(&client.quic, qsid + 56, b"nowhere");
        client
            .quic
            .send_datagram(datagram::encode(qsid, 7, b"unknown context"))
            .expect("send an unknown-context datagram");
        let mut truncated = bytes::BytesMut::new();
        varint::put_varint(&mut truncated, qsid);
        client
            .quic
            .send_datagram(truncated.freeze())
            .expect("send a truncated datagram");

        // A round trip on the live session, sent after the four: the router handles a connection's
        // datagrams in arrival order, so the echo coming back proves all four were judged before
        // the close below. The two for unclaimed ids are above every claimed one, so they are held
        // for a session that never comes (D114) and counted when the connection drops its hold,
        // which is before the closing line.
        send_udp_payload(&client.quic, qsid, b"fence");
        let fenced = recv_datagram(&client.quic).await;
        assert_eq!(&fenced.payload[..], b"fence");

        client.quic.close(quicapi::VarInt::from_u32(0), b"");
        let line = buffer
            .wait_for_line(
                mark,
                &[" INFO ", "connection closed", "reason=\"peer_close\""],
            )
            .await;
        assert_eq!(
            numeric_field(&line, "dropped_datagrams"),
            4,
            "four datagrams were dropped on this connection; line was:\n{line}"
        );
        // The kinds: the two held for ids no session claimed are let go with the connection, and
        // the unknown and the truncated Context ID are the peer's. The five sum to the total.
        let kinds = [
            ("dropped_early", 2),
            ("dropped_unclaimed", 0),
            ("dropped_ended", 0),
            ("dropped_queue_full", 0),
            ("dropped_other", 2),
        ];
        for (field, count) in kinds {
            assert_eq!(
                numeric_field(&line, field),
                count,
                "{field}; line was:\n{line}"
            );
        }
        assert_eq!(
            kinds
                .iter()
                .map(|(field, _)| numeric_field(&line, field))
                .sum::<u64>(),
            numeric_field(&line, "dropped_datagrams"),
            "the kinds sum to the total; line was:\n{line}"
        );
    }

    // 7. The peer moves to a new address mid-connection, and the closing line reports both:
    //    `remote` is where the connection was accepted from and `remote_now` is where it ended. A
    //    `remote_now` read from the accepted address would look correct in every other scenario
    //    here, because no other client moves. The echo after the move makes the server validate the
    //    new path and send from it, which is when its peer address changes.
    {
        let mark = buffer.mark();
        let mut client = H3Client::connect(&server).await;
        let mut tunnel = open_tcp_tunnel(&mut client, &echo.to_string()).await;
        echoes(&mut tunnel, b"before the move").await;
        let moved_to = client.rebind();
        echoes(&mut tunnel, b"after the move").await;
        client.quic.close(quicapi::VarInt::from_u32(0), b"");

        let line = buffer
            .wait_for_line(
                mark,
                &[" INFO ", "connection closed", "reason=\"peer_close\""],
            )
            .await;
        assert_ne!(
            field_text(&line, "remote"),
            moved_to.to_string(),
            "the connection was accepted before the move; line was:\n{line}"
        );
        assert_eq!(
            field_text(&line, "remote_now"),
            moved_to.to_string(),
            "the connection ended at the address it moved to; line was:\n{line}"
        );
    }

    // 7b. A client that is dropped after a request ends as scenario 2 does. The
    //     drop finishes the client's control stream, so the test client has to
    //     close the connection first, or the server would rightly close it with
    //     H3_CLOSED_CRITICAL_STREAM and warn.
    {
        let mark = buffer.mark();
        let mut client = H3Client::connect(&server).await;
        let mut tunnel = open_tcp_tunnel(&mut client, &echo.to_string()).await;
        echoes(&mut tunnel, b"payload").await;
        drop(tunnel);
        drop(client);

        buffer
            .wait_for_line(
                mark,
                &[" INFO ", "connection closed", "reason=\"peer_close\""],
            )
            .await;
    }

    // 8. The server shuts down: GOAWAY goes out, there is nothing to drain, and the accept loop
    //    returns `Ok(())` on its own terms rather than through an error. Last, because it stops the
    //    server.
    {
        let mark = buffer.mark();
        let client = H3Client::connect(&server).await;
        server.shutdown();

        buffer
            .wait_for_line(mark, &[" INFO ", "connection closed", "reason=\"drained\""])
            .await;

        // The line says the server has closed, not that this client has read what the server sent
        // before the close. Waiting for the close here holds the GOAWAY path to the control-stream
        // rules as well.
        client.closed_by_server().await;
        server.wait_until_stopped(STOP_TIMEOUT).await;
    }

    // Every close carries the transport fields, read after `conn::handle` has dropped the HTTP/3
    // layer.
    let logged = buffer.contents();
    let closes: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains(" INFO ") && line.contains("connection closed"))
        .collect();
    assert_eq!(
        closes.len(),
        8,
        "six of the eight ways to end are routine, and scenarios 2b and 7b end as \
         scenario 2 does; log was:\n{logged}"
    );
    for line in &closes {
        assert!(
            line.contains("rtt_ms="),
            "a close log must carry the measured RTT; line was:\n{line}"
        );
        // The packet size DPLPMTUD settled on, which is how an operator tells a path that carried
        // the probes from one that black-holed them. Never below the QUIC floor, so a value under
        // it is a placeholder rather than a measurement.
        assert!(
            numeric_field(line, "mtu") >= 1200,
            "a close log must carry the path MTU discovery settled on; line was:\n{line}"
        );
        // Loopback drops nothing, so the detector has nothing to fire on: the count is a real zero,
        // and its presence is what is being pinned.
        assert!(
            line.contains("mtu_black_holes=0"),
            "a close log must carry the black-hole detector's count; line was:\n{line}"
        );
        // The real address, not an empty or default one. Scenario 7 checks that it follows the peer
        // when the peer moves.
        assert!(
            line.contains("remote_now=127.0.0.1:"),
            "a close log must carry the address the peer ended on; line was:\n{line}"
        );
        // How much this connection carried: one tunnel count and four transport counters, all taken
        // from the same snapshot as the fields above. Their values depend on what the scenario did
        // — scenario 2 is where they are checked against real traffic — but every close line owes
        // them.
        for field in [
            "remote=",
            "tunnels=",
            "dropped_datagrams=",
            "dropped_early=",
            "dropped_unclaimed=",
            "dropped_ended=",
            "dropped_queue_full=",
            "dropped_other=",
            "tx_bytes=",
            "rx_bytes=",
            "sent_packets=",
            "lost_packets=",
            "failed_resolves=",
            "failed_connects=",
            "failed_setup_ms=",
        ] {
            assert!(
                line.contains(field),
                "a close log must carry {field}; line was:\n{line}"
            );
        }
    }

    // Exactly three closes were worth a warning: the peer reporting a problem and the peer causing
    // one, before and after a request authenticated.
    let warnings: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("connection closed with error"))
        .collect();
    assert_eq!(
        warnings.len(),
        3,
        "only the non-zero application close and the two protocol violations may warn; \
         log was:\n{logged}"
    );

    // The two statements of `log_connection_closed` each spell their fields out, so this is what
    // holds them equal: the WARN line carries the INFO line's fields in the same order, with
    // `error` where the INFO line has `reason`. A connection on which a request authenticated
    // carries the four `auth_` fields on either line, so each WARN line is held to an INFO line of
    // its own kind: scenario 1's, which never authenticated, or the first that did.
    let as_warning = |line: &str| -> Vec<String> {
        field_names(line)
            .into_iter()
            .map(|name| if name == "reason" { "error" } else { name }.to_owned())
            .collect()
    };
    let authenticated = closes
        .iter()
        .find(|line| line.contains(" auth_count="))
        .expect("an INFO close line of a connection that authenticated");
    for line in &warnings {
        let reference = if line.contains(" auth_count=") {
            authenticated
        } else {
            &closes[0]
        };
        let names: Vec<String> = field_names(line).into_iter().map(str::to_owned).collect();
        assert_eq!(
            names,
            as_warning(reference),
            "a WARN close line must carry the INFO line's fields; lines were:\n{reference}\n{line}",
        );
    }
    assert_eq!(
        warnings
            .iter()
            .filter(|line| line.contains(" auth_count="))
            .count(),
        1,
        "only scenario 5b's warning follows an authenticated request; log was:\n{logged}"
    );
    // The fields of the INFO line, in order, which the WARN line shares. The controller's readings
    // are not among them.
    assert_eq!(
        field_names(closes[0]),
        CLOSE_FIELDS,
        "the INFO close line's fields; line was:\n{}",
        closes[0]
    );

    // Every close under `bbr` follows the record line of the same `remote`.
    for line in closes.iter().chain(&warnings) {
        let remote = field_text(line, "remote");
        let at = logged.find(line).expect("the close line is in the log");
        assert!(
            logged[..at].lines().any(|candidate| {
                candidate.contains("controller record at close")
                    && field_text(candidate, "remote") == remote
            }),
            "no record line for remote={remote} before its close line:\n{line}"
        );
    }
}

/// Checks the count a connection's closing `line` gives for the moment its first request
/// authenticated: a real handshake and one CONNECT of this suite's client.
///
/// The count is the receive budget's, so it is the bytes plus the two charges, and the code says
/// what a client counts then. From below: quinn does not put the datagram a connection is accepted
/// on in its received counts, and this client's ClientHello, which carries an ML-KEM key share,
/// fills a second Initial datagram of at least 1200 bytes. That datagram and the one that carries
/// the client's Finished are at least two datagrams. Their CRYPTO frames and the STREAM frame of
/// the request are at least three frames. From above: `UNAUTHENTICATED_RECEIVE_FLOOR` is set so
/// that no client reaches it before its first request authenticates. And each connection this is
/// asked of received more after its first request authenticated, the echo of scenario 2 or the
/// stream of scenario 5b, so the bytes are strictly fewer than what it received by its end: a
/// reading taken at the close would equal them.
fn received_at_first_authentication(line: &str) {
    let count = numeric_field(line, "auth_count");
    let bytes = numeric_field(line, "auth_rx_bytes");
    let datagrams = numeric_field(line, "auth_rx_datagrams");
    let frames = numeric_field(line, "auth_rx_frames");
    assert_eq!(
        count,
        bytes
            + datagrams * volto::quic::UNAUTHENTICATED_DATAGRAM_CHARGE
            + frames * volto::quic::UNAUTHENTICATED_FRAME_CHARGE,
        "the count is the bytes and the two charges; line was:\n{line}"
    );
    assert!(
        bytes >= 1200 && datagrams >= 2 && frames >= 3,
        "a handshake and a request were counted; line was:\n{line}"
    );
    assert!(
        count < volto::quic::UNAUTHENTICATED_RECEIVE_FLOOR,
        "a client is under the floor when its first request authenticates; line was:\n{line}"
    );
    assert!(
        bytes < numeric_field(line, "rx_bytes"),
        "the count was read when the first request authenticated, not at the close; \
         line was:\n{line}"
    );
}

/// The fields of the INFO close line `8ro19wv6`, in the order it writes them.
const CLOSE_FIELDS: [&str; 21] = [
    "log_id",
    "remote",
    "remote_now",
    "reason",
    "rtt_ms",
    "mtu",
    "mtu_black_holes",
    "tunnels",
    "dropped_datagrams",
    "dropped_early",
    "dropped_unclaimed",
    "dropped_ended",
    "dropped_queue_full",
    "dropped_other",
    "tx_bytes",
    "rx_bytes",
    "sent_packets",
    "lost_packets",
    "failed_resolves",
    "failed_connects",
    "failed_setup_ms",
];

/// The fields of the DEBUG line `controller record at close`, in order: `remote`, the four counts,
/// then the five readings that are means or a highest value, then the samples that were no reading
/// after a silence, the sends past the window during one, and the firings of the gain's guard.
const RECORD_FIELDS: [&str; 13] = [
    "remote",
    "window_limited_ms",
    "window_floor_ms",
    "window_floor_lossless_ms",
    "peak_bytes_per_sec",
    "window_turnover_permille",
    "flight_over_min_rtt_permille",
    "base_loss_mean_ppm",
    "base_loss_peak_ppm",
    "gain_mean_permille",
    "silence_samples",
    "silence_sends",
    "gain_guard_firings",
];
