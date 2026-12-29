#!/usr/bin/env python3
"""Checks shape_extract.py against log lines in the shape the server writes now.

`cargo test --test it_replay` runs it, and so does
`python3 tests/replay/shape_extract_test.py`. The fixture lines are
made up: the addresses are from the documentation ranges and the names are
under `.example`. `FIXTURE` has one line for each message the extractor reads.
Each line carries the `log_id`, level, target, message text and field names,
in order, of the statement it stands for, and `FixtureLinesAreTheSourceLines`
reads that statement out of `src/` and compares the two. So a message or a
field changed in `src/` fails here until the fixture follows it, and the
extractor is then checked against the line the server writes.
"""

import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import shape_extract  # noqa: E402

# One process, three connections, one line per message the extractor reads.
# The first connection carries a tunnel of each kind, an oversize drop and an
# eviction, and is closed by its peer; the second is closed by this server for
# a protocol violation; the third is sent a GOAWAY and then closed by its peer
# with H3_GENERAL_PROTOCOL_ERROR. The first connection had a flow of forward
# error correction, so its close line carries the counts of that flow.
FIXTURE = """\
2026-12-05T10:00:00.000000Z  INFO volto::quic::server: accepting QUIC connections log_id="77jqt7xj" version="2.1.0" listen=0.0.0.0:443 alpn=["h3"] expected_sni=[] grace_secs=5 so_rcvbuf=7340032 so_sndbuf=7340032 cert=/etc/volto/cert.pem ml_dsa_cert=- ech=true ech_config_id=7 ech_previous_config_id=- ech_public_name=public.example require_ech=true obfuscation=false fec=false session_auth=false
2026-12-05T10:00:01.000000Z  INFO volto::quic::server::serve: connection established log_id="7l4svyo3" remote=192.0.2.10:40000 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=80
2026-12-05T10:00:01.100000Z  INFO volto::tunnel::tcp: tcp tunnel established log_id="rr3u3t70" remote=192.0.2.10:40000 stream_id=0 authority="www.example:443" target=198.51.100.7:443 resolve_ms=3 connect_ms=12 attempts=1 setup_ms=16
2026-12-05T10:00:01.200000Z  INFO volto::tunnel::udp::setup: udp session established log_id="uemzs420" remote=192.0.2.10:40000 stream_id=4 quarter_stream_id=1 host="dns.example" port=853 target=198.51.100.8:853 datagrams_at_setup=true resolve_ms=2 setup_ms=3
2026-12-05T10:00:01.300000Z  INFO volto::tunnel::admit: every address of the target is a DNS blackhole log_id="t9hu0cd2" remote=192.0.2.10:40000 stream_id=8 host="ads.example" port=443 addresses=[0.0.0.0:443]
2026-12-05T10:00:01.400000Z  INFO volto::tunnel::admit: every address of the target is prohibited by policy; further refusals on this connection are logged at debug level until the count doubles log_id="ucmaf4w6" remote=192.0.2.10:40000 stream_id=12 host="mail.example" port=25 addresses=[198.51.100.9:25, 198.51.100.10:25] refusals=1
2026-12-05T10:00:01.500000Z  INFO volto::tunnel::udp::path: target packet too large for a QUIC datagram, dropping; further drops on this session are logged at debug level until the count doubles log_id="ybux2nd9" remote=192.0.2.10:40000 quarter_stream_id=1 encoded_len=1400 limit=1180 mtu=1252 drops=1
2026-12-05T10:00:01.600000Z  INFO volto::tunnel::udp::path: QUIC datagram send buffer full, older datagrams evicted; further evictions on this session are logged at debug level until the count doubles log_id="zh8bm6bi" remote=192.0.2.10:40000 stream_id=4 quarter_stream_id=1 space=100 len=1200 evictions=1
2026-12-05T10:00:02.000000Z  INFO volto::quic::close: connection closed log_id="8ro19wv6" remote=192.0.2.10:40000 remote_now=192.0.2.10:40000 reason="peer_close" rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=4 dropped_datagrams=3 dropped_early=0 dropped_unclaimed=0 dropped_ended=2 dropped_queue_full=1 dropped_other=0 tx_bytes=52000 rx_bytes=31000 sent_packets=60 lost_packets=1 failed_resolves=0 failed_connects=0 failed_setup_ms=0 fec_sent=900 fec_protected=640 fec_over=0 fec_bursts=40 fec_repairs_sent=160 fec_repairs_extra=4 fec_repairs_refused=0 fec_covered=3200 fec_arrived=1180 fec_lost=20 fec_recovered=18 fec_repairs_received=150 fec_asked=8 fec_asked_most=8 fec_peer_lost=12 fec_peer_recovered=11
2026-12-05T10:00:02.500000Z  INFO volto::quic::status: summarised pre-handshake and handshake refusals log_id="m4r8k2p9" total=6 mask_time=1 mask_other=0 gate_ech_required=0 gate_ech_failed=0 gate_sni=1 gate_replay=0 gate_other=0 full_refused=0 handshake_failed=3 handshake_peer=1 handshake_crypto=1 handshake_other=1 handshake_timeout=1
2026-12-05T10:00:02.600000Z  INFO volto::quic::status: live server status log_id="p6n3v8t4" open_connections=0 living_slots=0 closing_slots=0 unauthenticated_charge=0 fec_flows=0 fec_active_senders=0 fec_active_receivers=0 refused_mask_time=1 refused_mask_other=0 refused_gate_ech_required=0 refused_gate_ech_failed=0 refused_gate_sni=1 refused_gate_replay=0 refused_gate_other=0 refused_full=0 refused_handshake_failed=3 refused_handshake_peer=1 refused_handshake_crypto=1 refused_handshake_other=1 refused_handshake_timeout=1
2026-12-05T10:00:03.000000Z  INFO volto::quic::server::serve: connection established log_id="7l4svyo3" remote=192.0.2.11:50001 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=90
2026-12-05T10:00:04.000000Z  WARN volto::quic::close: connection closed with error log_id="9pds6tk6" remote=192.0.2.11:50001 remote_now=192.0.2.11:50001 error=closed by this server: H3_FRAME_UNEXPECTED: a frame a request stream may not carry rtt_ms=90 mtu=1350 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=4000 rx_bytes=3000 sent_packets=9 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:05.000000Z  INFO volto::quic::server::serve: connection established log_id="7l4svyo3" remote=192.0.2.12:50002 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=85
2026-12-05T10:00:06.000000Z  INFO volto::conn: sent GOAWAY, draining tunnels log_id="2rquy1sk" remote=192.0.2.12:50002 live_tunnels=0
2026-12-05T10:00:07.000000Z  WARN volto::quic::close: connection closed with error log_id="9pds6tk6" remote=192.0.2.12:50002 remote_now=192.0.2.12:50002 error=ApplicationClose: H3_GENERAL_PROTOCOL_ERROR rtt_ms=85 mtu=1350 mtu_black_holes=0 tunnels=0 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=4000 rx_bytes=3000 sent_packets=9 lost_packets=0 failed_resolves=0 failed_connects=0 failed_setup_ms=0
"""


# The two forms a connection cut by the shutdown grace takes. Releases up to
# v2.1.0 write the WARN line with quinn's `LocallyClosed`, whose `Display` is
# `closed`; later ones write the INFO line with `reason="grace_expired"`. A
# capture across the deploy that changes it holds both.
GRACE_CUT = """\
2026-12-05T10:00:00.000000Z  INFO volto::quic::server::serve: connection established log_id="7l4svyo3" remote=192.0.2.20:40000 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=80
2026-12-05T10:00:01.000000Z  INFO volto::quic::server::serve: connection established log_id="7l4svyo3" remote=192.0.2.21:51001 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=80
2026-12-05T10:00:02.000000Z  WARN volto::quic::close: connection closed with error log_id="9pds6tk6" remote=192.0.2.20:40000 remote_now=192.0.2.20:40000 error=closed rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=2 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=52000 rx_bytes=31000 sent_packets=60 lost_packets=1 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T10:00:03.000000Z  INFO volto::quic::close: connection closed log_id="8ro19wv6" remote=192.0.2.21:51001 remote_now=192.0.2.21:51001 reason="grace_expired" rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=3 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=52000 rx_bytes=31000 sent_packets=60 lost_packets=1 failed_resolves=0 failed_connects=0 failed_setup_ms=0
"""

# Lines on a doubling schedule. The server writes a policy refusal, an
# oversize drop and an eviction at INFO only when the count on its connection
# or session reaches a power of two, and puts the count on the line; the
# others are at DEBUG and not in an INFO capture. Here one connection has had
# 4 refusals, 4 oversize drops and 2 evictions, of which 3, 3 and 2 lines show.
SAMPLED = """\
2026-12-05T11:00:00.000000Z  INFO volto::quic::server::serve: connection established log_id="7l4svyo3" remote=192.0.2.30:40000 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=80
2026-12-05T11:00:01.000000Z  INFO volto::tunnel::admit: every address of the target is prohibited by policy; further refusals on this connection are logged at debug level until the count doubles log_id="ucmaf4w6" remote=192.0.2.30:40000 stream_id=0 host="mail.example" port=25 addresses=[198.51.100.9:25] refusals=1
2026-12-05T11:00:02.000000Z  INFO volto::tunnel::admit: every address of the target is prohibited by policy; further refusals on this connection are logged at debug level until the count doubles log_id="ucmaf4w6" remote=192.0.2.30:40000 stream_id=4 host="mail.example" port=25 addresses=[198.51.100.9:25] refusals=2
2026-12-05T11:00:04.000000Z  INFO volto::tunnel::admit: every address of the target is prohibited by policy; further refusals on this connection are logged at debug level until the count doubles log_id="ucmaf4w6" remote=192.0.2.30:40000 stream_id=12 host="mail.example" port=25 addresses=[198.51.100.9:25] refusals=4
2026-12-05T11:00:05.000000Z  INFO volto::tunnel::udp::setup: udp session established log_id="uemzs420" remote=192.0.2.30:40000 stream_id=16 quarter_stream_id=4 host="dns.example" port=853 target=198.51.100.8:853 datagrams_at_setup=true resolve_ms=2 setup_ms=3
2026-12-05T11:00:06.000000Z  INFO volto::tunnel::udp::path: target packet too large for a QUIC datagram, dropping; further drops on this session are logged at debug level until the count doubles log_id="ybux2nd9" remote=192.0.2.30:40000 quarter_stream_id=4 encoded_len=1400 limit=1180 mtu=1252 drops=1
2026-12-05T11:00:07.000000Z  INFO volto::tunnel::udp::path: target packet too large for a QUIC datagram, dropping; further drops on this session are logged at debug level until the count doubles log_id="ybux2nd9" remote=192.0.2.30:40000 quarter_stream_id=4 encoded_len=1400 limit=1180 mtu=1252 drops=2
2026-12-05T11:00:08.000000Z  INFO volto::tunnel::udp::path: target packet too large for a QUIC datagram, dropping; further drops on this session are logged at debug level until the count doubles log_id="ybux2nd9" remote=192.0.2.30:40000 quarter_stream_id=4 encoded_len=1400 limit=1180 mtu=1252 drops=4
2026-12-05T11:00:09.000000Z  INFO volto::tunnel::udp::path: QUIC datagram send buffer full, older datagrams evicted; further evictions on this session are logged at debug level until the count doubles log_id="zh8bm6bi" remote=192.0.2.30:40000 stream_id=16 quarter_stream_id=4 space=100 len=1200 evictions=1
2026-12-05T11:00:10.000000Z  INFO volto::tunnel::udp::path: QUIC datagram send buffer full, older datagrams evicted; further evictions on this session are logged at debug level until the count doubles log_id="zh8bm6bi" remote=192.0.2.30:40000 stream_id=16 quarter_stream_id=4 space=100 len=1200 evictions=2
2026-12-05T11:00:11.000000Z  INFO volto::quic::close: connection closed log_id="8ro19wv6" remote=192.0.2.30:40000 remote_now=192.0.2.30:40000 reason="peer_close" rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=5 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=52000 rx_bytes=31000 sent_packets=60 lost_packets=1 failed_resolves=0 failed_connects=0 failed_setup_ms=0
"""

# Two connections open at once, each with two tunnels. Every tunnel line names
# its connection's `remote`, as the server's have since D127.
OVERLAPPING = """\
2026-12-05T12:00:00.000000Z  INFO volto::quic::server::serve: connection established log_id="7l4svyo3" remote=192.0.2.40:40000 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=80
2026-12-05T12:00:01.000000Z  INFO volto::quic::server::serve: connection established log_id="7l4svyo3" remote=192.0.2.41:51001 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=80
2026-12-05T12:00:02.000000Z  INFO volto::tunnel::tcp: tcp tunnel established log_id="rr3u3t70" remote=192.0.2.40:40000 stream_id=0 authority="www.example:443" target=198.51.100.7:443 resolve_ms=3 connect_ms=12 attempts=1 setup_ms=16
2026-12-05T12:00:03.000000Z  INFO volto::tunnel::tcp: tcp tunnel established log_id="rr3u3t70" remote=192.0.2.41:51001 stream_id=0 authority="www.example:443" target=198.51.100.7:443 resolve_ms=3 connect_ms=12 attempts=1 setup_ms=16
2026-12-05T12:00:05.000000Z  INFO volto::tunnel::tcp: tcp tunnel established log_id="rr3u3t70" remote=192.0.2.40:40000 stream_id=4 authority="mail.example:443" target=198.51.100.9:443 resolve_ms=3 connect_ms=12 attempts=1 setup_ms=16
2026-12-05T12:00:06.000000Z  INFO volto::tunnel::admit: every address of the target is a DNS blackhole log_id="t9hu0cd2" remote=192.0.2.41:51001 stream_id=4 host="ads.example" port=443 addresses=[0.0.0.0:443]
2026-12-05T12:00:07.000000Z  INFO volto::quic::close: connection closed log_id="8ro19wv6" remote=192.0.2.40:40000 remote_now=192.0.2.40:40000 reason="peer_close" rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=2 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=52000 rx_bytes=31000 sent_packets=60 lost_packets=1 failed_resolves=0 failed_connects=0 failed_setup_ms=0
2026-12-05T12:00:08.000000Z  INFO volto::quic::close: connection closed log_id="8ro19wv6" remote=192.0.2.41:51001 remote_now=192.0.2.41:51001 reason="peer_close" rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=2 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=52000 rx_bytes=31000 sent_packets=60 lost_packets=1 failed_resolves=0 failed_connects=0 failed_setup_ms=0
"""

# Every fixture above, for the check against the source.
FIXTURES = [FIXTURE, GRACE_CUT, SAMPLED, OVERLAPPING]

# A tunnel line as releases before v1.8.9 wrote it, with no `remote`, on the
# only connection open. Not in `FIXTURES`: the statement in src/ has moved on.
BEFORE_REMOTE = """\
2026-11-20T10:00:00.000000Z  INFO volto::quic::server: connection established log_id="7l4svyo3" remote=192.0.2.50:40000 alpn=h3 server_name=proxy.example ech=true rtt_ms=80
2026-11-20T10:00:01.000000Z  INFO volto::tunnel::tcp: tcp tunnel established log_id="rr3u3t70" stream_id=0 authority="www.example:443" target=198.51.100.7:443 resolve_ms=3 connect_ms=12 setup_ms=16
2026-11-20T10:00:03.000000Z  INFO volto::tunnel::tcp: tcp tunnel established log_id="rr3u3t70" stream_id=4 authority="www.example:443" target=198.51.100.7:443 resolve_ms=3 connect_ms=12 setup_ms=16
2026-11-20T10:00:04.000000Z  INFO volto::quic::close: connection closed log_id="8ro19wv6" remote=192.0.2.50:40000 remote_now=192.0.2.50:40000 reason="peer_close" rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=2 dropped_datagrams=0
"""

# A capture at debug level. The server writes each sampled event once: at INFO
# with the count when the count reaches a power of two, and at DEBUG otherwise,
# without a `log_id` or the count. Here one connection has had 8 refusals
# (INFO at 1, 2, 4 and 8, DEBUG at 3, 5, 6 and 7), 4 oversize drops (INFO at
# 1, 2 and 4, DEBUG at 3) and 3 evictions (INFO at 1 and 2, DEBUG at 3, after
# the last INFO line). Not in `FIXTURES`: a DEBUG line has no `log_id` to find
# its statement by.
DEBUG_CAPTURE = """\
2026-12-05T13:00:00.000000Z  INFO volto::quic::server::serve: connection established log_id="7l4svyo3" remote=192.0.2.60:40000 alpn=h3 server_name=proxy.example ech=true group=X25519MLKEM768 rtt_ms=80
2026-12-05T13:00:01.000000Z  INFO volto::tunnel::admit: every address of the target is prohibited by policy; further refusals on this connection are logged at debug level until the count doubles log_id="ucmaf4w6" remote=192.0.2.60:40000 stream_id=0 host="mail.example" port=25 addresses=[198.51.100.9:25] refusals=1
2026-12-05T13:00:02.000000Z  INFO volto::tunnel::admit: every address of the target is prohibited by policy; further refusals on this connection are logged at debug level until the count doubles log_id="ucmaf4w6" remote=192.0.2.60:40000 stream_id=4 host="mail.example" port=25 addresses=[198.51.100.9:25] refusals=2
2026-12-05T13:00:03.000000Z DEBUG volto::tunnel::admit: every address of the target is prohibited by policy remote=192.0.2.60:40000 stream_id=8 host="mail.example" port=25 addresses=[198.51.100.9:25]
2026-12-05T13:00:04.000000Z  INFO volto::tunnel::admit: every address of the target is prohibited by policy; further refusals on this connection are logged at debug level until the count doubles log_id="ucmaf4w6" remote=192.0.2.60:40000 stream_id=12 host="mail.example" port=25 addresses=[198.51.100.9:25] refusals=4
2026-12-05T13:00:05.000000Z DEBUG volto::tunnel::admit: every address of the target is prohibited by policy remote=192.0.2.60:40000 stream_id=16 host="mail.example" port=25 addresses=[198.51.100.9:25]
2026-12-05T13:00:06.000000Z DEBUG volto::tunnel::admit: every address of the target is prohibited by policy remote=192.0.2.60:40000 stream_id=20 host="mail.example" port=25 addresses=[198.51.100.9:25]
2026-12-05T13:00:07.000000Z DEBUG volto::tunnel::admit: every address of the target is prohibited by policy remote=192.0.2.60:40000 stream_id=24 host="mail.example" port=25 addresses=[198.51.100.9:25]
2026-12-05T13:00:08.000000Z  INFO volto::tunnel::admit: every address of the target is prohibited by policy; further refusals on this connection are logged at debug level until the count doubles log_id="ucmaf4w6" remote=192.0.2.60:40000 stream_id=28 host="mail.example" port=25 addresses=[198.51.100.9:25] refusals=8
2026-12-05T13:00:09.000000Z  INFO volto::tunnel::udp::setup: udp session established log_id="uemzs420" remote=192.0.2.60:40000 stream_id=32 quarter_stream_id=8 host="dns.example" port=853 target=198.51.100.8:853 datagrams_at_setup=true resolve_ms=2 setup_ms=3
2026-12-05T13:00:10.000000Z  INFO volto::tunnel::udp::path: target packet too large for a QUIC datagram, dropping; further drops on this session are logged at debug level until the count doubles log_id="ybux2nd9" remote=192.0.2.60:40000 quarter_stream_id=8 encoded_len=1400 limit=1180 mtu=1252 drops=1
2026-12-05T13:00:11.000000Z  INFO volto::tunnel::udp::path: target packet too large for a QUIC datagram, dropping; further drops on this session are logged at debug level until the count doubles log_id="ybux2nd9" remote=192.0.2.60:40000 quarter_stream_id=8 encoded_len=1400 limit=1180 mtu=1252 drops=2
2026-12-05T13:00:12.000000Z DEBUG volto::tunnel::udp::path: target packet too large for a QUIC datagram, dropping remote=192.0.2.60:40000 quarter_stream_id=8 encoded_len=1400 limit=1180
2026-12-05T13:00:13.000000Z  INFO volto::tunnel::udp::path: target packet too large for a QUIC datagram, dropping; further drops on this session are logged at debug level until the count doubles log_id="ybux2nd9" remote=192.0.2.60:40000 quarter_stream_id=8 encoded_len=1400 limit=1180 mtu=1252 drops=4
2026-12-05T13:00:14.000000Z  INFO volto::tunnel::udp::path: QUIC datagram send buffer full, older datagrams evicted; further evictions on this session are logged at debug level until the count doubles log_id="zh8bm6bi" remote=192.0.2.60:40000 stream_id=32 quarter_stream_id=8 space=100 len=1200 evictions=1
2026-12-05T13:00:15.000000Z  INFO volto::tunnel::udp::path: QUIC datagram send buffer full, older datagrams evicted; further evictions on this session are logged at debug level until the count doubles log_id="zh8bm6bi" remote=192.0.2.60:40000 stream_id=32 quarter_stream_id=8 space=100 len=1200 evictions=2
2026-12-05T13:00:16.000000Z DEBUG volto::tunnel::udp::path: QUIC datagram send buffer full, older datagrams evicted remote=192.0.2.60:40000 stream_id=32 quarter_stream_id=8 space=100 len=1200
2026-12-05T13:00:16.500000Z DEBUG volto::congestion::record: controller record at close remote=192.0.2.60:40000 intervals=10 window_limited=4 loss_events=0 min_rtt_us=80000 max_rate_bps=12500000
2026-12-05T13:00:17.000000Z  INFO volto::quic::close: connection closed log_id="8ro19wv6" remote=192.0.2.60:40000 remote_now=192.0.2.60:40000 reason="peer_close" rtt_ms=80 mtu=1350 mtu_black_holes=0 tunnels=9 dropped_datagrams=0 dropped_early=0 dropped_unclaimed=0 dropped_ended=0 dropped_queue_full=0 dropped_other=0 tx_bytes=52000 rx_bytes=31000 sent_packets=60 lost_packets=1 failed_resolves=0 failed_connects=0 failed_setup_ms=0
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


# --------------------------------------------------------------------------
# The statements in src/ the fixture lines stand for
# --------------------------------------------------------------------------


def module_of(path):
    """`src/tunnel/udp/path.rs` to `volto::tunnel::udp::path`."""
    parts = os.path.relpath(path, os.path.join(ROOT, "src"))[: -len(".rs")].split(os.sep)
    if parts[-1] in ("mod", "lib"):
        parts = parts[:-1]
    return "::".join(["volto"] + parts)


def skip_string(text, start):
    """The index just past the string literal that opens at `start`."""
    cursor = start + 1
    while text[cursor] != '"':
        cursor += 2 if text[cursor] == "\\" else 1
    return cursor + 1


def macro_arguments(text, open_paren):
    """The top-level arguments of the macro call whose `(` is at `open_paren`.

    Commas inside brackets and string literals do not split, and `//`
    comments are left out.
    """
    items, current, depth, cursor = [], [], 0, open_paren + 1
    while True:
        char = text[cursor]
        if char == '"':
            end = skip_string(text, cursor)
            current.append(text[cursor:end])
            cursor = end
            continue
        if text.startswith("//", cursor):
            cursor = text.index("\n", cursor)
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        if char == "," and depth == 0:
            items.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        cursor += 1
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return items


def statement(log_id):
    """`(level, target, message, field names)` of the statement with `log_id`.

    Read from the source as `tracing` prints it: the level in capitals, the
    target from the module path, the message with Rust's line continuations
    joined, and the field names in the order the statement writes them.
    """
    needle = f'log_id = "{log_id}"'
    for directory, _, names in os.walk(os.path.join(ROOT, "src")):
        for name in sorted(names):
            if not name.endswith(".rs"):
                continue
            path = os.path.join(directory, name)
            with open(path) as handle:
                text = handle.read()
            at = text.find(needle)
            if at < 0:
                continue
            opening = max(text.rfind(f"{level}!(", 0, at) for level in ("info", "warn"))
            level = text[opening : text.index("!", opening)].upper()
            items = macro_arguments(text, text.index("(", opening))
            message = re.sub(r"\\\n\s*", "", items[-1][1:-1])
            fields = []
            for item in items[:-1]:
                if item[0] in "%?":
                    fields.append(item[1:].strip())
                else:
                    fields.append(item.split("=", 1)[0].strip())
            return level, module_of(path), message, fields
    raise AssertionError(f"no statement in src/ carries log_id {log_id}")


class FixtureLinesAreTheSourceLines(unittest.TestCase):
    """Each fixture line has the level, target, message and fields, in order,
    of the statement in src/ that carries its `log_id`.

    So a message reworded or a field renamed, added or moved in src/ fails
    here, and the fixture has to be brought back to what the server writes
    before the extractor is checked against it again.

    The `fec_` fields of a close line are the counts of the connection's flow
    of forward error correction. The server writes all of them for a connection
    that had a flow and none for one that had not, so a fixture line carries
    all or none. The `auth_` fields of a close line are what the connection had
    received when its first request authenticated. The server writes all of
    them for a connection on which a request authenticated and none for one on
    which none did, so a fixture line carries all or none of them too.
    """

    def test_every_fixture_line_matches_its_statement(self):
        for text in FIXTURES:
            for line in text.splitlines():
                match = shape_extract.LINE.match(line)
                self.assertIsNotNone(match, line)
                message, fields = shape_extract.split_fields(match.group("rest"))
                log_id = shape_extract.unquote(fields["log_id"])
                level, target, text, names = statement(log_id)
                for group in ("fec_", "auth_"):
                    if not any(name.startswith(group) for name in fields):
                        names = [name for name in names if not name.startswith(group)]
                with self.subTest(log_id=log_id):
                    self.assertEqual(
                        (match.group("level"), match.group("target"), message, list(fields)),
                        (level, target, text, names),
                    )

    def test_every_message_the_extractor_reads_has_a_fixture_line(self):
        messages = [
            shape_extract.split_fields(shape_extract.LINE.match(line).group("rest"))[0]
            for line in FIXTURE.splitlines()
        ]
        for name in dir(shape_extract):
            if name.startswith("MSG_"):
                text = getattr(shape_extract, name)
                with self.subTest(message=text):
                    self.assertTrue(any(m.startswith(text) for m in messages))


class CurrentLogShape(unittest.TestCase):
    def test_each_tunnel_line_is_read_as_its_kind(self):
        # The policy refusal's INFO line carries a suffix about its sampling
        # after the stable text; the DEBUG line between two INFO ones does not.
        kinds = [tunnel["kind"] for tunnel in reconstructed()["tunnels"]]
        self.assertEqual(kinds, ["tcp", "udp", "blackhole", "policy_denied"])

    def test_the_tunnel_targets_are_read(self):
        tunnels = reconstructed()["tunnels"]
        self.assertEqual(
            [tunnel["port_class"] for tunnel in tunnels], ["443", "853", "443", "other"]
        )
        self.assertEqual([tunnel["name_len"] for tunnel in tunnels], [11, 11, 11, 12])

    def test_a_close_this_server_decided_is_not_one_the_peer_reported(self):
        outcomes = [c.outcome for c in reconstructed()["connections"]]
        self.assertEqual(outcomes, ["peer_close", "server_violation", "protocol_violation"])

    def test_the_info_closing_line_is_read_whole(self):
        connection = reconstructed()["connections"][0]
        self.assertEqual(connection.outcome, "peer_close")
        self.assertEqual(connection.tunnels, 4)
        self.assertEqual((connection.tx_bytes, connection.rx_bytes), (52000, 31000))
        self.assertEqual((connection.sent_packets, connection.lost_packets), (60, 1))
        self.assertEqual((connection.rtt_open_ms, connection.rtt_close_ms), (80, 80))
        self.assertEqual(connection.mtu, 1350)
        self.assertEqual(
            (
                connection.dropped_datagrams,
                connection.dropped_early,
                connection.dropped_unclaimed,
                connection.dropped_ended,
                connection.dropped_queue_full,
                connection.dropped_other,
            ),
            (3, 0, 0, 2, 1, 0),
        )

    def test_the_lifecycle_and_datagram_lines_are_counted(self):
        world = reconstructed()
        self.assertEqual(dict(world["versions"]), {"2.1.0": 1})
        self.assertEqual(len(world["restarts"]), 1)
        self.assertEqual(world["refusal_lines"], 1)
        self.assertEqual(world["status_snapshots"], 1)
        self.assertEqual(
            (
                world["refusal_totals"]["total"],
                world["refusal_totals"]["handshake_failed"],
                world["refusal_totals"]["handshake_peer"],
                world["refusal_totals"]["handshake_crypto"],
                world["refusal_totals"]["handshake_other"],
                world["refusal_totals"]["handshake_timeout"],
            ),
            (6, 3, 1, 1, 1, 1),
        )
        self.assertEqual(world["goaways"], 1)
        self.assertEqual(world["oversize_drops"], 1)
        self.assertEqual(world["datagram_evictions"], 1)

    def test_the_joint_table_is_built_from_the_closing_lines(self):
        world = reconstructed()
        profile = shape_extract.build_profile("fixture", world, {}, [])
        self.assertEqual(profile["connections"]["joint"]["connections"], 3)
        self.assertEqual(profile["tunnels"]["reported_by_closing_lines"], 4)

    def test_a_sampled_line_counts_the_events_since_the_last_one(self):
        # A line with `refusals=N` stands for N - N // 2 refusals: 1 + 1 + 2.
        profile = shape_extract.build_profile("fixture", reconstructed(SAMPLED), {}, [])
        self.assertEqual(profile["tunnels"]["kind"], {"policy_denied": 4, "udp": 1})
        self.assertEqual(profile["tunnels"]["attempts"], 5)
        self.assertEqual(profile["tunnels"]["attempts_logged"], 4)
        self.assertEqual(profile["tunnels"]["policy_denied_share_of_attempts"], 0.8)
        # The mirror on the UDP path: `drops=` and `evictions=` likewise.
        self.assertEqual(profile["datagrams"]["oversize_drops"], 4)
        self.assertEqual(profile["datagrams"]["oversize_drops_logged"], 3)
        self.assertEqual(profile["datagrams"]["send_buffer_evictions"], 2)
        self.assertEqual(profile["datagrams"]["send_buffer_evictions_logged"], 2)

    def test_a_debug_capture_counts_a_sampled_event_once(self):
        # The INFO line with count N stands for every event since the one
        # before it, the DEBUG ones between them included, so the DEBUG lines
        # add nothing: 8 refusals, 4 drops, and the 2 evictions the last INFO
        # line counts.
        profile = shape_extract.build_profile("fixture", reconstructed(DEBUG_CAPTURE), {}, [])
        self.assertEqual(profile["tunnels"]["kind"], {"policy_denied": 8, "udp": 1})
        self.assertEqual(profile["tunnels"]["attempts"], 9)
        self.assertEqual(profile["tunnels"]["attempts_logged"], 5)
        self.assertEqual(profile["datagrams"]["oversize_drops"], 4)
        self.assertEqual(profile["datagrams"]["oversize_drops_logged"], 3)
        self.assertEqual(profile["datagrams"]["send_buffer_evictions"], 2)
        self.assertEqual(profile["datagrams"]["send_buffer_evictions_logged"], 2)

    def test_a_tunnel_line_with_remote_joins_its_own_connection(self):
        world = reconstructed(OVERLAPPING)
        first, second = world["connections"]
        self.assertEqual((first.attributed_tunnels, second.attributed_tunnels), (2, 2))
        self.assertEqual(first.attributed_gaps_us, [3_000_000])
        self.assertEqual(second.attributed_gaps_us, [3_000_000])
        self.assertEqual(len(set(first.attributed_targets)), 2)
        self.assertEqual(
            (world["tunnels_by_remote"], world["tunnels_by_solo_epoch"]), (4, 0)
        )
        self.assertEqual(world["tunnels_unattributed"], 0)
        spacing = shape_extract.build_profile("fixture", world, {}, [])["tunnels"][
            "spacing_within_connection"
        ]
        self.assertEqual((spacing["by_remote"], spacing["by_remote_share"]), (4, 1.0))

    def test_a_tunnel_line_without_remote_is_joined_in_a_solo_epoch(self):
        world = reconstructed(BEFORE_REMOTE)
        (connection,) = world["connections"]
        self.assertEqual(connection.attributed_tunnels, 2)
        self.assertEqual(connection.attributed_gaps_us, [2_000_000])
        self.assertEqual(
            (world["tunnels_by_remote"], world["tunnels_by_solo_epoch"]), (0, 2)
        )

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
        ({"reason": '"receive_budget"'}, "receive_budget"),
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

    def test_shape_compare_lists_every_outcome(self):
        import shape_compare

        compared = sorted(
            path.removeprefix("connections/outcome_share/")
            for _, path, _ in shape_compare.ROWS
            if path and path.startswith("connections/outcome_share/")
        )
        self.assertEqual(compared, sorted(shape_extract.OUTCOMES))


if __name__ == "__main__":
    unittest.main()
