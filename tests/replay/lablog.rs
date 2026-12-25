//! Reading the lab server's own log back into the counts the run asserts on.

use std::collections::{BTreeMap, HashMap};

use crate::common::maybe_field;

// --------------------------------------------------------------------------
// Reading the lab's own log
// --------------------------------------------------------------------------

/// What the server said about itself, read back off its own log lines.
///
/// The same lines production writes, read the same way: this is a Rust-side summary for the
/// assertions, and the log is written out whole so `shape_extract.py` can build a full profile from
/// it and put that beside the production one.
#[derive(Default, Debug)]
pub(crate) struct LabLog {
    pub(crate) established: u64,
    pub(crate) closed: u64,
    pub(crate) by_reason: HashMap<String, u64>,
    /// The peer's application closes with H3_GENERAL_PROTOCOL_ERROR: the ones the plan injects.
    pub(crate) violations: u64,
    /// Closes this server decided on with a WARN (`9pds6tk6`), such as a protocol violation it
    /// detected or the authentication failure budget. INFO close reasons (`receive_budget`,
    /// `evicted`, `grace_expired`) land in `by_reason`.
    pub(crate) server_decided: Vec<String>,
    /// Closes the peer decided on with some code the plan never sends.
    pub(crate) unexpected_peer_codes: Vec<String>,
    /// Everything else the transport reported, counted by text.
    ///
    /// A stateless reset lands here, and one shows up every few hundred connections: the replay
    /// opens a client endpoint per connection and lets it go when the connection ends, so an
    /// ephemeral port comes back round to a fresh endpoint that answers a straggling packet the way
    /// RFC 9000 §10.3 says an endpoint with no matching connection should. It is the harness's
    /// churn, not the server's doing, so the run lets it pass. Every other text here fails the run
    /// ([`Self::transport_endings_that_are_news`]).
    pub(crate) transport_endings: BTreeMap<String, u64>,
    pub(crate) tunnels: u64,
    pub(crate) dropped_datagrams: u64,
    pub(crate) dropped_early: u64,
    pub(crate) dropped_unclaimed: u64,
    pub(crate) dropped_ended: u64,
    pub(crate) dropped_queue_full: u64,
    pub(crate) dropped_other: u64,
    pub(crate) refusal_summaries: u64,
    pub(crate) refused_total: u64,
    pub(crate) handshake_failed: u64,
    pub(crate) handshake_peer: u64,
    pub(crate) handshake_crypto: u64,
    pub(crate) handshake_other: u64,
    pub(crate) handshake_timeout: u64,
    pub(crate) lost_packets: u64,
    pub(crate) sent_packets: u64,

    /// The round trip the server itself measured, one sample per closing line.
    ///
    /// This is the check on the injection, and the reason it is collected at all: the shaping is
    /// done by the kernel, outside this process, on a device the harness cannot see the state of
    /// once the run is under way. What it *can* see is that the server's own smoothed round trip
    /// came out where the qdisc was told to put it. On loopback these are zero; if they are still
    /// zero with netem installed, the run measured nothing and says so.
    pub(crate) rtt_ms: Vec<u64>,
    /// The path MTU each connection settled on.
    pub(crate) mtu: Vec<u64>,
    /// How often quinn's black-hole detector fired, summed over connections.
    ///
    /// The path this harness builds has no black hole -- `lo` carries 1500 and the server probes to
    /// 1464 -- so on a lossy run this is the D81 question asked directly: does loss alone make the
    /// detector give up an MTU that was never actually unreachable?
    pub(crate) mtu_black_holes: u64,
    /// Connections that saw at least one, so the sum is readable.
    pub(crate) connections_with_black_holes: u64,
}

impl LabLog {
    /// Takes the per-connection totals off a closing line of either kind.
    fn absorb(&mut self, line: &str) {
        self.closed += 1;
        self.tunnels += number(line, "tunnels");
        self.dropped_datagrams += number(line, "dropped_datagrams");
        self.dropped_early += number(line, "dropped_early");
        self.dropped_unclaimed += number(line, "dropped_unclaimed");
        self.dropped_ended += number(line, "dropped_ended");
        self.dropped_queue_full += number(line, "dropped_queue_full");
        self.dropped_other += number(line, "dropped_other");
        self.lost_packets += number(line, "lost_packets");
        self.sent_packets += number(line, "sent_packets");
        self.rtt_ms.push(number(line, "rtt_ms"));
        self.mtu.push(number(line, "mtu"));
        let black_holes = number(line, "mtu_black_holes");
        self.mtu_black_holes += black_holes;
        if black_holes > 0 {
            self.connections_with_black_holes += 1;
        }
    }

    /// The transport endings that neither end of a replay should cause: every one but the stateless
    /// reset [`Self::transport_endings`] explains.
    ///
    /// `aborted by peer: ...` is the client's QUIC stack closing because it found fault with the
    /// server, and a transport error the server raised itself is its QUIC stack finding fault with
    /// the client. Either is the news this run exists to catch.
    pub(crate) fn transport_endings_that_are_news(&self) -> Vec<String> {
        self.transport_endings
            .keys()
            .filter(|ending| ending.as_str() != "reset by peer")
            .cloned()
            .collect()
    }

    /// The middle of a set of samples, or zero if there are none.
    pub(crate) fn median(samples: &[u64]) -> u64 {
        if samples.is_empty() {
            return 0;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        sorted[sorted.len() / 2]
    }
}

/// The numeric field `key` of `line`, quoted or not, or 0 if the line has no such field or its
/// value is not a number.
fn number(line: &str, key: &str) -> u64 {
    maybe_field(line, key)
        .and_then(|value| value.trim_matches('"').parse().ok())
        .unwrap_or(0)
}

pub(crate) fn read_log(text: &str) -> LabLog {
    let mut log = LabLog::default();

    for line in text.lines() {
        if line.contains("connection established") {
            log.established += 1;
        } else if line.contains("summarised pre-handshake and handshake refusals") {
            log.refusal_summaries += 1;
            log.refused_total += number(line, "total");
            log.handshake_failed += number(line, "handshake_failed");
            log.handshake_peer += number(line, "handshake_peer");
            log.handshake_crypto += number(line, "handshake_crypto");
            log.handshake_other += number(line, "handshake_other");
            log.handshake_timeout += number(line, "handshake_timeout");
        } else if line.contains("connection closed with error") {
            log.absorb(line);

            let error = line
                .split(" error=")
                .nth(1)
                .map(|rest| rest.split(" rtt_ms=").next().unwrap_or(rest).to_owned())
                .unwrap_or_default();
            // Which end decided this, and on what. The cases are kept apart because only a close
            // this server decided on is ever its fault. That is tested first: such a close may
            // carry H3_GENERAL_PROTOCOL_ERROR too, and it must not be counted with the closes the
            // plan injects, which are the peer's application close with exactly that code.
            if error.starts_with("closed by this server:") {
                log.server_decided.push(error);
            } else if error == "ApplicationClose: H3_GENERAL_PROTOCOL_ERROR" {
                log.violations += 1;
            } else if error.starts_with("ApplicationClose:") {
                log.unexpected_peer_codes.push(error);
            } else {
                *log.transport_endings.entry(error).or_default() += 1;
            }
        } else if line.contains("connection closed") {
            log.absorb(line);
            let reason = maybe_field(line, "reason")
                .unwrap_or("?")
                .trim_matches('"')
                .to_owned();
            *log.by_reason.entry(reason).or_default() += 1;
        }
    }

    log
}

/// Closing lines in the shape `src/quic/close.rs` writes them, one per bucket `read_log` files them
/// in. The addresses are documentation ones.
const CLOSING_LINES: &str = "\
2026-12-05T10:00:01.000000Z  INFO volto::quic::close: connection closed log_id=\"8ro19wv6\" remote=192.0.2.1:51001 remote_now=192.0.2.1:51001 reason=\"idle\" rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=3 dropped_datagrams=3 dropped_early=0 dropped_unclaimed=0 dropped_ended=2 dropped_queue_full=1 dropped_other=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:01.500000Z  INFO volto::quic::status: summarised pre-handshake and handshake refusals log_id=\"m4r8k2p9\" total=5 mask_time=1 mask_other=0 gate_ech_required=0 gate_ech_failed=0 gate_sni=0 gate_replay=0 gate_other=0 full_refused=0 handshake_failed=3 handshake_peer=1 handshake_crypto=1 handshake_other=1 handshake_timeout=1
2026-12-05T10:00:02.000000Z  INFO volto::quic::close: connection closed log_id=\"8ro19wv6\" remote=192.0.2.2:40002 remote_now=192.0.2.2:40002 reason=\"grace_expired\" rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=1 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:03.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.3:40003 remote_now=192.0.2.3:40003 error=closed by this server: H3_FRAME_UNEXPECTED: a frame a request stream may not carry rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:04.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.4:40004 remote_now=192.0.2.4:40004 error=ApplicationClose: H3_GENERAL_PROTOCOL_ERROR rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:05.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.5:40005 remote_now=192.0.2.5:40005 error=ApplicationClose: H3_REQUEST_CANCELLED rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:06.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.6:40006 remote_now=192.0.2.6:40006 error=reset by peer rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:07.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.7:40007 remote_now=192.0.2.7:40007 error=aborted by peer: received more data than permitted in advertised data limits rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
";

/// Each closing line lands in its own bucket, and only the stateless reset is a transport ending
/// the run lets pass.
#[test]
fn read_log_files_each_closing_line_by_who_decided_it() {
    let log = read_log(CLOSING_LINES);

    assert_eq!(log.closed, 7);
    assert_eq!(log.tunnels, 4);
    assert_eq!(log.dropped_datagrams, 3);
    assert_eq!(
        (
            log.dropped_early,
            log.dropped_unclaimed,
            log.dropped_ended,
            log.dropped_queue_full,
            log.dropped_other,
        ),
        (0, 0, 2, 1, 0)
    );
    assert_eq!(
        (
            log.refusal_summaries,
            log.refused_total,
            log.handshake_failed,
            log.handshake_peer,
            log.handshake_crypto,
            log.handshake_other,
            log.handshake_timeout,
        ),
        (1, 5, 3, 1, 1, 1, 1)
    );
    let mut reasons: Vec<_> = log.by_reason.iter().collect();
    reasons.sort();
    assert_eq!(
        reasons,
        [(&"grace_expired".to_owned(), &1), (&"idle".to_owned(), &1)]
    );
    assert_eq!(
        log.server_decided,
        ["closed by this server: H3_FRAME_UNEXPECTED: a frame a request stream may not carry"]
    );
    assert_eq!(log.violations, 1);
    assert_eq!(
        log.unexpected_peer_codes,
        ["ApplicationClose: H3_REQUEST_CANCELLED"]
    );
    assert_eq!(
        log.transport_endings.keys().collect::<Vec<_>>(),
        [
            "aborted by peer: received more data than permitted in advertised data limits",
            "reset by peer"
        ]
    );
    assert_eq!(
        log.transport_endings_that_are_news(),
        ["aborted by peer: received more data than permitted in advertised data limits"]
    );
}

// --------------------------------------------------------------------------
// The field reader `read_log` shares with `tests/common`
// --------------------------------------------------------------------------

/// The cases where a reader of log fields could go wrong, on `common::maybe_field`, which `number`
/// and `read_log` read through, and `common::field_text`, which every other binary reads through.
/// Here because a test in `tests/common` would run once in every binary that loads it.
const FIELDS: &str = "x_remote=192.0.2.1:51001 remote=192.0.2.2:40002 encoded_len=1464 len=20 reason=\"idle\" tunnels=3";

/// A value ends at the next space, or at the end of the line.
#[test]
fn a_field_value_ends_at_a_space_or_the_end_of_the_line() {
    assert_eq!(maybe_field(FIELDS, "remote"), Some("192.0.2.2:40002"));
    assert_eq!(maybe_field(FIELDS, "tunnels"), Some("3"));
    assert_eq!(maybe_field("tunnels=", "tunnels"), Some(""));
}

/// A quoted value comes back with its quotes; `number` reads through them.
#[test]
fn a_quoted_field_value_keeps_its_quotes() {
    assert_eq!(maybe_field(FIELDS, "reason"), Some("\"idle\""));
    assert_eq!(number("rtt_ms=\"7\"", "rtt_ms"), 7);
}

/// A field is found by its whole name: `remote` is not read off `x_remote=`, nor `len` off
/// `encoded_len=`, even where those come first.
#[test]
fn a_field_is_found_by_its_whole_name() {
    assert_eq!(maybe_field(FIELDS, "len"), Some("20"));
    assert_eq!(maybe_field("encoded_len=1464 mtu=1464", "len"), None);
    assert_eq!(maybe_field("x_remote=192.0.2.1:51001", "remote"), None);
}

/// A field at the start of the line is a field.
#[test]
fn a_field_at_the_start_of_the_line_is_read() {
    assert_eq!(maybe_field(FIELDS, "x_remote"), Some("192.0.2.1:51001"));
}

/// A line is a connection's own when its `remote` field is that address exactly: at the end of the
/// line or before another field, and never for an address that only begins with it.
#[test]
fn a_line_is_own_by_its_whole_remote_field() {
    use crate::common::is_own;
    assert!(is_own(
        "dropping a first flight remote=192.0.2.1:5000",
        "192.0.2.1:5000"
    ));
    assert!(is_own(
        "connection closed remote=192.0.2.1:5000 reason=\"idle\"",
        "192.0.2.1:5000"
    ));
    assert!(!is_own(
        "connection closed remote=192.0.2.1:50001 reason=\"idle\"",
        "192.0.2.1:5000"
    ));
    assert!(!is_own(
        "dropping a first flight remote=192.0.2.1:50001",
        "192.0.2.1:5000"
    ));
    assert!(!is_own("x_remote=192.0.2.1:5000 len=20", "192.0.2.1:5000"));
}

/// A missing field is `None` to `maybe_field`, 0 to `number`, and a panic that names the field to
/// `field_text`.
#[test]
#[should_panic(expected = "no mtu= in:")]
fn a_missing_field_is_none_zero_or_a_panic() {
    assert_eq!(maybe_field(FIELDS, "mtu"), None);
    assert_eq!(number(FIELDS, "mtu"), 0);
    crate::common::field_text(FIELDS, "mtu");
}
