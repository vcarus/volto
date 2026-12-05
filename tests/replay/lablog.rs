//! Reading the lab server's own log back into the counts the run asserts on.

use std::collections::{BTreeMap, HashMap};

// --------------------------------------------------------------------------
// Reading the lab's own log
// --------------------------------------------------------------------------

/// What the server said about itself, read back off its own log lines.
///
/// The same lines production writes, read the same way: this is a Rust-side
/// summary for the assertions, and the log is written out whole so
/// `shape_extract.py` can build a full profile from it and put that beside the
/// production one.
#[derive(Default, Debug)]
pub(crate) struct LabLog {
    pub(crate) established: u64,
    pub(crate) closed: u64,
    pub(crate) by_reason: HashMap<String, u64>,
    /// The peer's application closes with H3_GENERAL_PROTOCOL_ERROR: the ones
    /// the plan injects.
    pub(crate) violations: u64,
    /// Closes this server decided on: a protocol violation it detected, or the
    /// authentication budget. The only kind that would be news.
    pub(crate) server_decided: Vec<String>,
    /// Closes the peer decided on with some code the plan never sends.
    pub(crate) unexpected_peer_codes: Vec<String>,
    /// Everything else the transport reported, counted by text.
    ///
    /// A stateless reset lands here, and one shows up every few hundred
    /// connections: the replay opens a client endpoint per connection and lets
    /// it go when the connection ends, so an ephemeral port comes back round to
    /// a fresh endpoint that answers a straggling packet the way RFC 9000 §10.3
    /// says an endpoint with no matching connection should. It is the harness's
    /// churn, not the server's doing, so the run lets it pass. Every other text
    /// here fails the run ([`Self::transport_endings_that_are_news`]).
    pub(crate) transport_endings: BTreeMap<String, u64>,
    pub(crate) tunnels: u64,
    pub(crate) dropped_datagrams: u64,
    pub(crate) lost_packets: u64,
    pub(crate) sent_packets: u64,

    /// The round trip the server itself measured, one sample per closing line.
    ///
    /// This is the check on the injection, and the reason it is collected at
    /// all: the shaping is done by the kernel, outside this process, on a device
    /// the harness cannot see the state of once the run is under way. What it
    /// *can* see is that the server's own smoothed round trip came out where the
    /// qdisc was told to put it. On loopback these are zero; if they are still
    /// zero with netem installed, the run measured nothing and says so.
    pub(crate) rtt_ms: Vec<u64>,
    /// The path MTU each connection settled on.
    pub(crate) mtu: Vec<u64>,
    /// How often quinn's black-hole detector fired, summed over connections.
    ///
    /// The path this harness builds has no black hole -- `lo` carries 1500 and
    /// the server probes to 1464 -- so on a lossy run this is the D81 question
    /// asked directly: does loss alone make the detector give up an MTU that was
    /// never actually unreachable?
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

    /// The transport endings that neither end of a replay should cause: every
    /// one but the stateless reset [`Self::transport_endings`] explains.
    ///
    /// `aborted by peer: ...` is the client's QUIC stack closing because it
    /// found fault with the server, and a transport error the server raised
    /// itself is its QUIC stack finding fault with the client. Either is the
    /// news this run exists to catch.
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

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!(" {key}=");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    Some(rest.split(' ').next().unwrap_or(rest))
}

fn number(line: &str, key: &str) -> u64 {
    field(line, key)
        .and_then(|value| value.trim_matches('"').parse().ok())
        .unwrap_or(0)
}

pub(crate) fn read_log(text: &str) -> LabLog {
    let mut log = LabLog::default();

    for line in text.lines() {
        if line.contains("connection established") {
            log.established += 1;
        } else if line.contains("connection closed with error") {
            log.absorb(line);

            let error = line
                .split(" error=")
                .nth(1)
                .map(|rest| rest.split(" rtt_ms=").next().unwrap_or(rest).to_owned())
                .unwrap_or_default();
            // Which end decided this, and on what. The cases are kept apart
            // because only a close this server decided on is ever its fault.
            // That is tested first: such a close may carry
            // H3_GENERAL_PROTOCOL_ERROR too, and it must not be counted with
            // the closes the plan injects, which are the peer's application
            // close with exactly that code.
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
            let reason = field(line, "reason")
                .unwrap_or("?")
                .trim_matches('"')
                .to_owned();
            *log.by_reason.entry(reason).or_default() += 1;
        }
    }

    log
}

/// Closing lines in the shape `src/quic/close.rs` writes them, one per bucket
/// `read_log` files them in. The addresses are documentation ones.
const CLOSING_LINES: &str = "\
2026-12-05T10:00:01.000000Z  INFO volto::quic::close: connection closed log_id=\"8ro19wv6\" remote=192.0.2.1:51001 remote_now=192.0.2.1:51001 reason=\"idle\" rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=3 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:02.000000Z  INFO volto::quic::close: connection closed log_id=\"8ro19wv6\" remote=192.0.2.2:40002 remote_now=192.0.2.2:40002 reason=\"grace_expired\" rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=1 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:03.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.3:40003 remote_now=192.0.2.3:40003 error=closed by this server: H3_FRAME_UNEXPECTED: a frame a request stream may not carry rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:04.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.4:40004 remote_now=192.0.2.4:40004 error=ApplicationClose: H3_GENERAL_PROTOCOL_ERROR rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:05.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.5:40005 remote_now=192.0.2.5:40005 error=ApplicationClose: H3_REQUEST_CANCELLED rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:06.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.6:40006 remote_now=192.0.2.6:40006 error=reset by peer rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:07.000000Z  WARN volto::quic::close: connection closed with error log_id=\"9pds6tk6\" remote=192.0.2.7:40007 remote_now=192.0.2.7:40007 error=aborted by peer: received more data than permitted in advertised data limits rtt_ms=1 mtu=1464 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 tx_bytes=9000 rx_bytes=8000 sent_packets=20 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
";

/// Each closing line lands in its own bucket, and only the stateless reset
/// is a transport ending the run lets pass.
#[test]
fn read_log_files_each_closing_line_by_who_decided_it() {
    let log = read_log(CLOSING_LINES);

    assert_eq!(log.closed, 7);
    assert_eq!(log.tunnels, 4);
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
