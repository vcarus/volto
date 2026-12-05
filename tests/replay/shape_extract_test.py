#!/usr/bin/env python3
"""Checks shape_extract.py against log lines in the shape the server writes now.

`cargo test --test it_replay` runs it, and so does
`python3 tests/replay/shape_extract_test.py`. The fixture lines are
made up: the addresses are from the documentation ranges and the names are
under `.example`. Each line copies the message text and the field names of the
statement it stands for, so a change to either in `src/` that the extractor
does not follow shows up here.
"""

import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import shape_extract  # noqa: E402

# One process, two connections. The first has a target refused by policy and
# is closed by this server for a protocol violation; the second is closed by
# its peer with H3_GENERAL_PROTOCOL_ERROR.
FIXTURE = """\
2026-11-28T10:00:00.000000Z  INFO volto::quic: accepting QUIC connections log_id="h3ld0001" version="1.8.6"
2026-11-28T10:00:01.000000Z  INFO volto::quic: connection established log_id="7l4svyo3" remote=192.0.2.10:40000 alpn=h3 server_name=proxy.example ech=false rtt_ms=80
2026-11-28T10:00:02.000000Z  INFO volto::tunnel: every address of the target is prohibited by policy; further refusals on this connection are logged at debug level until the count doubles log_id="ucmaf4w6" stream_id=0 host="mail.example" port=25 addresses=[198.51.100.7:25] refusals=1
2026-11-28T10:00:03.000000Z  WARN volto::quic: connection closed with error log_id="9pds6tk6" remote=192.0.2.10:40000 remote_now=192.0.2.10:40000 error=closed by this server: H3_GENERAL_PROTOCOL_ERROR: a frame a request stream may not carry rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=1 dropped_datagrams=0
2026-11-28T10:00:04.000000Z  INFO volto::quic: connection established log_id="7l4svyo3" remote=192.0.2.11:50001 alpn=h3 server_name=proxy.example ech=false rtt_ms=90
2026-11-28T10:00:05.000000Z  WARN volto::quic: connection closed with error log_id="9pds6tk6" remote=192.0.2.11:50001 remote_now=192.0.2.11:50001 error=ApplicationClose: H3_GENERAL_PROTOCOL_ERROR rtt_ms=90 mtu=1350 mtu_black_holes=0 tunnels=0 dropped_datagrams=0
"""


# The two forms a connection cut by the shutdown grace takes. Releases up to
# v2.1.0 write the WARN line with quinn's `LocallyClosed`, whose `Display` is
# `closed`; later ones write the INFO line with `reason="grace_expired"`. A
# capture across the deploy that changes it holds both.
GRACE_CUT = """\
2026-12-05T10:00:00.000000Z  INFO volto::quic::server: connection established log_id="7l4svyo3" remote=192.0.2.20:40000 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=80
2026-12-05T10:00:01.000000Z  INFO volto::quic::server: connection established log_id="7l4svyo3" remote=192.0.2.21:51001 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=80
2026-12-05T10:00:02.000000Z  WARN volto::quic::close: connection closed with error log_id="9pds6tk6" remote=192.0.2.20:40000 remote_now=192.0.2.20:40000 error=closed rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=2 dropped_datagrams=0 tx_bytes=52000 rx_bytes=31000 sent_packets=60 lost_packets=1 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:03.000000Z  INFO volto::quic::close: connection closed log_id="8ro19wv6" remote=192.0.2.21:51001 remote_now=192.0.2.21:51001 reason="grace_expired" rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=3 dropped_datagrams=0 tx_bytes=52000 rx_bytes=31000 sent_packets=60 lost_packets=1 failed_resolves=0 failed_connects=0 failed_setup_ms=0
"""

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def reconstructed(text=None):
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "fixture.log")
        with open(path, "w") as handle:
            handle.write(FIXTURE if text is None else text)
        events, counts = shape_extract.read_events([path], None)
    assert counts.get("lines_unparsed", 0) == 0, counts
    return shape_extract.reconstruct(events)


def source(relative):
    with open(os.path.join(ROOT, relative)) as handle:
        return handle.read()


class CurrentLogShape(unittest.TestCase):
    def test_a_policy_refusal_counts_as_a_tunnel_attempt(self):
        # The INFO line carries a suffix about its sampling after the
        # stable text; the DEBUG line between two INFO ones does not.
        kinds = [tunnel["kind"] for tunnel in reconstructed()["tunnels"]]
        self.assertEqual(kinds, ["policy_denied"])

    def test_a_close_this_server_decided_is_not_one_the_peer_reported(self):
        outcomes = [c.outcome for c in reconstructed()["connections"]]
        self.assertEqual(outcomes, ["server_violation", "protocol_violation"])

    def test_the_grace_cut_has_one_name_in_every_release(self):
        outcomes = [c.outcome for c in reconstructed(GRACE_CUT)["connections"]]
        self.assertEqual(outcomes, ["server_shutdown", "server_shutdown"])


class CloseOutcome(unittest.TestCase):
    """`close_outcome` per branch, each answer one of `OUTCOMES`."""

    CASES = [
        ({"reason": '"idle"'}, "idle"),
        ({"reason": '"peer_close"'}, "peer_close"),
        ({"reason": '"drained"'}, "drained"),
        ({"reason": '"evicted"'}, "evicted"),
        ({"reason": '"grace_expired"'}, "server_shutdown"),
        ({"idle": "true"}, "idle"),
        ({"idle": "false"}, "peer_close"),
        ({}, "unrecorded"),
        (
            {"error": "closed by this server: H3_FRAME_UNEXPECTED: a frame a request stream may not carry"},
            "server_violation",
        ),
        ({"error": "ApplicationClose: H3_GENERAL_PROTOCOL_ERROR"}, "protocol_violation"),
        (
            {"error": "aborted by peer: a failure of protocol compliance"},
            "protocol_violation",
        ),
        ({"error": "Timeout"}, "idle"),
        ({"error": "ApplicationClose: 0x0"}, "peer_close"),
        ({"error": "ApplicationClose: H3_NO_ERROR"}, "peer_close"),
        ({"error": "ApplicationClose: H3_REQUEST_CANCELLED"}, "peer_error"),
        ({"error": "closed"}, "server_shutdown"),
        ({"error": "reset by peer"}, "other_error"),
    ]

    def test_each_branch_names_its_outcome(self):
        for fields, outcome in self.CASES:
            with self.subTest(fields=fields):
                self.assertEqual(shape_extract.close_outcome(fields), outcome)
                self.assertIn(outcome, shape_extract.OUTCOMES)

    def test_every_outcome_has_a_case(self):
        self.assertEqual(
            sorted(set(outcome for _, outcome in self.CASES)),
            sorted(shape_extract.OUTCOMES),
        )

    def test_every_reason_the_server_writes_has_a_name(self):
        # The `reason` values are the strings `CloseReason::as_str` returns.
        # Read from the source, so a reason added or renamed there and not
        # named here fails this test rather than reaching a profile unnamed.
        text = source("src/quic/close.rs")
        body = text[text.index("const fn as_str(self)") :]
        body = body[: body.index("\n    }\n")]
        written = sorted(re.findall(r'Self::\w+ => "(\w+)"', body))
        self.assertTrue(written, "no reason strings found in close.rs")
        self.assertEqual(written, sorted(shape_extract.REASONS))

    def test_the_planner_has_an_ending_for_every_outcome(self):
        # `ending_of` in shape.rs has one arm per name, and its own unit test
        # pins which ending each gets. This checks the arms cover the names.
        text = source("tests/replay/shape.rs")
        body = text[text.index("fn ending_of(") :]
        body = body[: body.index("\n}\n")]
        named = set(re.findall(r'"(\w+)"', body))
        self.assertEqual(sorted(named), sorted(shape_extract.OUTCOMES))


if __name__ == "__main__":
    unittest.main()
