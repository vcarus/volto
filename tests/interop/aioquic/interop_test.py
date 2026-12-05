#!/usr/bin/env python3
"""Cross-implementation interop checks: aioquic drives volto.

The masque-go suite next door already removes the volto-on-both-ends symmetry
for CONNECT-UDP, but it leaves three holes this suite covers:

- masque-go speaks only CONNECT-UDP, so the plain CONNECT (TCP) tunnel has no
  cross-implementation check at all without this suite.
- masque-go owns the whole datagram encoding, so it cannot send a datagram
  with a non-zero Context ID and watch it being ignored; here the Context ID
  prefix is applied by hand, which is exactly what makes that test possible.
- masque-go sends datagrams only on a session its Dial has already opened, so
  it cannot send one before the request it belongs to; aioquic can name a
  stream that does not exist yet, by writing the QUIC DATAGRAM frame itself.

aioquic shares no code, no QUIC stack and no reading of the RFCs with either
volto or quic-go, so agreement here is a third independent vote.

Like the Go suite, this one is driven by the `interop` job of ci.yml, and
also by the `installed` job of cross.yml against the release binary that
`script/install-selfsigned.sh` installed under systemd. In both a real volto
process is started outside this suite, and its address, SNI, certificate and
credentials arrive in the environment. One test starts a server of its own,
from VOLTO_BINARY, to stop it, and skips where that variable is not set.
"""

import asyncio
import base64
import inspect
import os
import signal
import sys

from aioquic.buffer import encode_uint_var
from aioquic.h3.connection import ErrorCode, Setting
from aioquic.h3.events import DataReceived, DatagramReceived, StopReceived

from proxy_client import (
    DENIED_PORT,
    SURPLUS_WAIT,
    tcp_request,
    udp_request,
    Refused,
    proxy_connection,
    start_tagged_udp_echo,
    start_tagged_tcp_echo,
)


class Skipped(Exception):
    """A test that cannot run against the server under test; carries why."""


# --- tests -----------------------------------------------------------------


async def test_tcp_tunnel_round_trips():
    """The one path no other independent implementation exercises.

    Several round trips (a tunnel that is only right for the first write is a
    real failure mode), then the RFC 9114 §4.4 half-close: the client's FIN
    must reach the target as a write-shutdown, the reply the target writes
    after its EOF must still arrive, and the target's close must come back as
    end of the response. Neither may tear the other down early.
    """
    after_eof = b"volto-aioquic-tcp-after-eof"
    server, host, port = await start_tagged_tcp_echo(0xD0, after_eof)
    try:
        async with proxy_connection() as client:
            stream_id = await client.connect_tcp(f"{host}:{port}")

            for i in range(8):
                payload = f"volto-aioquic-tcp-{i}".encode()
                client.send_stream(stream_id, payload)
                got = b""
                want = bytes([0xD0]) + payload
                while len(got) < len(want):
                    data, ended = await client.recv_stream(stream_id)
                    assert not ended, "the tunnel ended mid-exchange"
                    got += data
                assert got == want, f"round {i}: {got!r} != {want!r}"

            # Half-close: FIN towards the target, which answers its EOF with
            # one reply and then closes. The reply has to arrive, and then
            # the end of the response.
            client.send_stream(stream_id, b"", end_stream=True)
            got = b""
            while True:
                data, ended = await client.recv_stream(stream_id)
                got += data
                if ended:
                    break
            want = bytes([0xD0]) + after_eof
            assert got == want, f"after the FIN: {got!r} != {want!r}"
    finally:
        server.close()


async def test_tcp_tunnels_do_not_cross_talk():
    """TCP mirror of the Go suite's concurrent-sessions test.

    Two tunnels on one connection, both written before either is read, each
    reply checked for its own target's tag: a stream mix-up delivers to the
    wrong tunnel, not to nowhere.
    """
    tags = [0xD1, 0xD2]
    servers = []
    try:
        async with proxy_connection() as client:
            streams = []
            for tag in tags:
                server, host, port = await start_tagged_tcp_echo(tag)
                servers.append(server)
                streams.append(await client.connect_tcp(f"{host}:{port}"))

            for round_number in range(4):
                payloads = []
                for stream_id in streams:
                    payload = f"tunnel-{stream_id}-round-{round_number}".encode()
                    payloads.append(payload)
                    client.send_stream(stream_id, payload)

                for stream_id, payload, tag in zip(streams, payloads, tags):
                    got = b""
                    want = bytes([tag]) + payload
                    while len(got) < len(want):
                        data, ended = await client.recv_stream(stream_id)
                        assert not ended, "a tunnel ended mid-exchange"
                        got += data
                    assert got == want, f"{got!r} != {want!r} (misrouted tunnel data)"
    finally:
        for server in servers:
            server.close()


async def test_udp_session_round_trips():
    """Baseline: the tunnel carries UDP payloads both ways unmodified."""
    transport, host, port = await start_tagged_udp_echo(0xA0)
    try:
        async with proxy_connection() as client:
            stream_id = await client.connect_udp(host, port)
            for i in range(8):
                payload = f"volto-aioquic-udp-{i}".encode()
                client.send_udp(stream_id, payload)
                reply = await client.recv_udp(stream_id)
                want = bytes([0xA0]) + payload
                assert reply == want, f"round {i}: {reply!r} != {want!r}"
    finally:
        transport.close()


async def udp_sessions_do_not_cross_talk(client, streams, tags):
    """Four rounds on the sessions on streams, each opened to an echo target
    that tags its replies with the byte of the same index in tags.

    Every session is written to before any is read, so the datagrams are in
    flight together, and each reply has to carry its own session's tag and
    payload.
    """
    for round_number in range(4):
        payloads = []
        for stream_id in streams:
            payload = f"session-{stream_id}-round-{round_number}".encode()
            payloads.append(payload)
            client.send_udp(stream_id, payload)

        for stream_id, payload, tag in zip(streams, payloads, tags):
            reply = await client.recv_udp(stream_id)
            want = bytes([tag]) + payload
            assert reply == want, (
                f"{reply!r} != {want!r} (a reply tagged for another "
                "session means datagrams are misrouted)"
            )

    # The replies above must be the only ones. A reply delivered twice, or to
    # every session, in the last round has no later round to show it, and a
    # datagram the server sent on a Quarter Stream ID with no session lands in
    # a queue nobody reads. So after a wait that bounds loopback delivery,
    # every queue is taken: a session's must be empty, and no other may hold a
    # datagram.
    await asyncio.sleep(SURPLUS_WAIT)
    for stream_id, queued in client._events.items():
        events = []
        while not queued.empty():
            events.append(queued.get_nowait())
        if stream_id in streams:
            assert not events, (
                f"session {stream_id}: a datagram beyond its own replies "
                f"arrived: {events!r}"
            )
        else:
            strays = [e for e in events if isinstance(e, DatagramReceived)]
            assert not strays, (
                f"stream {stream_id} holds no session and received datagrams: "
                f"{strays!r}"
            )


async def test_udp_sessions_do_not_cross_talk():
    """Twenty sessions on one connection: the Quarter-Stream-ID baseline.

    Twenty, as the Rust baseline in tests/it_udp.rs has. Before a request on a
    connection passes the credentials check, the server allows it 16
    concurrent request streams (docs/architecture.md), and the first request
    that passes raises that limit. So the last four sessions exist only if the
    raise reached this client, and the routing holds twenty sessions at once
    rather than three.
    """
    tags = list(range(0xB1, 0xB1 + 20))
    transports = []
    try:
        async with proxy_connection() as client:
            streams = []
            for tag in tags:
                transport, host, port = await start_tagged_udp_echo(tag)
                transports.append(transport)
                streams.append(await client.connect_udp(host, port))

            await udp_sessions_do_not_cross_talk(client, streams, tags)
    finally:
        for transport in transports:
            transport.close()


async def test_udp_sessions_past_quarter_stream_id_64_do_not_cross_talk():
    """The baseline's check on Quarter Stream IDs that take two bytes.

    RFC 9000 §16 encodes a variable-length integer of 64 or more in two bytes,
    so a session on stream 256 or later carries a two-byte Quarter Stream ID,
    as most sessions on a busy production connection do. Sixty-four refused
    requests use up streams 0 to 252 first. Each refusal ends its stream, so
    the connection never holds more than one tunnel while they run.
    """
    tags = [0xF1, 0xF2, 0xF3]
    transports = []
    try:
        async with proxy_connection() as client:
            for _ in range(64):
                try:
                    await client.connect_udp("127.0.0.1", DENIED_PORT)
                except Refused as refusal:
                    assert refusal.status == 403, f"status {refusal.status}, want 403"
                else:
                    raise AssertionError(f"CONNECT-UDP to port {DENIED_PORT} succeeded")

            streams = []
            for tag in tags:
                transport, host, port = await start_tagged_udp_echo(tag)
                transports.append(transport)
                stream_id = await client.connect_udp(host, port)
                assert stream_id // 4 >= 64, f"stream {stream_id} has a one-byte quarter"
                streams.append(stream_id)

            await udp_sessions_do_not_cross_talk(client, streams, tags)
    finally:
        for transport in transports:
            transport.close()


async def test_unknown_context_id_is_dropped_silently():
    """RFC 9298 §5: an unknown Context ID is dropped, never answered and
    never fatal: the session must keep working afterwards."""
    transport, host, port = await start_tagged_udp_echo(0xC5)
    try:
        async with proxy_connection() as client:
            stream_id = await client.connect_udp(host, port)

            client.send_udp(stream_id, b"should-never-reach-the-target", context_id=7)
            client.send_udp(stream_id, b"should-arrive")

            reply = await client.recv_udp(stream_id)
            want = bytes([0xC5]) + b"should-arrive"
            assert reply == want, (
                f"{reply!r} != {want!r} (the context-7 datagram must be "
                "dropped, not forwarded or answered)"
            )
            # The context-7 payload is not merely ordered after the other one:
            # nothing else comes back at all.
            later = await client.datagrams_after(stream_id)
            assert not later, f"the context-7 datagram was answered: {later!r}"
    finally:
        transport.close()


async def test_a_quarter_stream_id_past_2_60_closes_the_connection():
    """RFC 9297 §2.1: "The largest legal QUIC stream ID value is 2^62-1, so
    the largest legal value of the Quarter Stream ID field is 2^60-1. Receipt
    of an HTTP/3 Datagram that includes a larger value MUST be treated as an
    HTTP/3 connection error of type H3_DATAGRAM_ERROR (0x33)." With a session
    open, a QUIC DATAGRAM frame whose Quarter Stream ID is 2^60 closes the
    connection with that code."""
    transport, host, port = await start_tagged_udp_echo(0xD3)
    try:
        async with proxy_connection() as client:
            stream_id = await client.connect_udp(host, port)
            await udp_round_trip(client, stream_id, 0xD3, b"before-the-close")

            # 2^60 as an eight-byte varint (RFC 9000 §16), then Context ID 0.
            quarter_stream_id = bytes.fromhex("d000000000000000")
            client._quic.send_datagram_frame(quarter_stream_id + encode_uint_var(0) + b"out of range")
            client.transmit()
            event = await client.terminated()
            assert event.error_code == ErrorCode.H3_DATAGRAM_ERROR, (
                f"closed with {event.error_code:#x}: {event}"
            )
    finally:
        transport.close()


async def test_a_truncated_context_id_is_dropped():
    """A datagram whose Quarter Stream ID names a session and which ends
    before its Context ID is dropped, and the session carries on. RFC 9297
    §2.1 states its connection errors about the Quarter Stream ID field
    alone, so this is not one of them."""
    transport, host, port = await start_tagged_udp_echo(0xD4)
    try:
        async with proxy_connection() as client:
            stream_id = await client.connect_udp(host, port)

            client._quic.send_datagram_frame(encode_uint_var(stream_id // 4))
            client.transmit()

            await udp_round_trip(client, stream_id, 0xD4, b"after-the-truncated-one")
            later = await client.datagrams_after(stream_id)
            assert not later, f"the truncated datagram was answered: {later!r}"
    finally:
        transport.close()


async def test_datagram_before_its_request_is_delivered():
    """RFC 9297 §2.1 lets the receiver hold a datagram whose request stream
    does not exist yet, and volto does: a datagram sent before the request's
    HEADERS reaches the target once the session is open, sent once and never
    repeated."""
    transport, host, port = await start_tagged_udp_echo(0xE1)
    try:
        async with proxy_connection() as client:
            # RFC 9297 §2.1.1: no DATAGRAM frame before the server's SETTINGS
            # have arrived with SETTINGS_H3_DATAGRAM = 1.
            await client.settings()

            # The stream the next request will open, named before it exists.
            stream_id = client._quic.get_next_available_stream_id()
            client.send_udp_before_request(stream_id, b"sent-before-the-request")
            # What puts the datagram before the stream: a bounded wait, since
            # the client cannot see when the server routes it. Well inside
            # volto's hold time of 333 ms.
            await asyncio.sleep(0.05)

            opened = await client.connect_udp(host, port)
            assert opened == stream_id, f"the request opened {opened}, not {stream_id}"

            reply = await client.recv_udp(stream_id)
            want = bytes([0xE1]) + b"sent-before-the-request"
            assert reply == want, (
                f"{reply!r} != {want!r} (a datagram sent before its request must "
                "be held until the session is open, then forwarded)"
            )

            # Delivered once: no second copy arrives for the session.
            repeats = await client.datagrams_after(stream_id)
            assert not repeats, f"the held datagram was delivered again: {repeats!r}"
    finally:
        transport.close()


async def test_missing_credentials_are_challenged():
    """Credentials are checked before routing; omitting them draws a 407."""
    if not os.environ.get("VOLTO_USER"):
        raise Skipped("VOLTO_USER is not set, authentication is disabled")
    transport, host, port = await start_tagged_udp_echo(0xC0)
    try:
        async with proxy_connection() as client:
            try:
                await client.connect_udp(host, port, credential_header=None)
            except Refused as refusal:
                assert refusal.status == 407, f"status {refusal.status}, want 407"
                challenge = refusal.headers.get(b"proxy-authenticate")
                assert challenge == b'Basic realm="proxy"', challenge
            else:
                raise AssertionError("an unauthenticated CONNECT-UDP succeeded")
    finally:
        transport.close()


async def test_denied_target_is_refused_with_proxy_status():
    """A policy refusal is a well-formed 403 with a machine-readable reason
    (RFC 9209), not a dropped stream."""
    async with proxy_connection() as client:
        try:
            await client.connect_udp("127.0.0.1", DENIED_PORT)
        except Refused as refusal:
            assert refusal.status == 403, f"status {refusal.status}, want 403"
            proxy_status = refusal.headers.get(b"proxy-status")
            assert proxy_status == b"volto; error=http_request_denied", proxy_status
        else:
            raise AssertionError(f"CONNECT-UDP to port {DENIED_PORT} succeeded")


async def udp_round_trip(client, stream_id, tag, payload):
    """Sends payload on a session and asserts its tagged echo comes back."""
    client.send_udp(stream_id, payload)
    reply = await client.recv_udp(stream_id)
    want = bytes([tag]) + payload
    assert reply == want, f"{reply!r} != {want!r}"


async def test_datagram_capsule_without_a_context_id_is_a_malformed_message():
    """A DATAGRAM capsule on the request stream carries a payload, and one
    whose value ends before its Context ID resets the stream with
    H3_MESSAGE_ERROR: RFC 9297 §3.3 treats such a capsule "as it if were a
    malformed or incomplete message", which RFC 9114 §4.1.2 answers with that
    code."""
    transport, host, port = await start_tagged_udp_echo(0xC7)
    try:
        async with proxy_connection() as client:
            stream_id = await client.connect_udp(host, port)

            # RFC 9297 §3.5: type 0x00, length, then Context ID 0 and the
            # payload. The reply comes back as a QUIC datagram.
            value = encode_uint_var(0) + b"in-a-capsule"
            client.send_stream(stream_id, encode_uint_var(0) + encode_uint_var(len(value)) + value)
            reply = await client.recv_udp(stream_id)
            assert reply == bytes([0xC7]) + b"in-a-capsule", reply

            # Type 0x00 with a length of 0: no room for the Context ID.
            client.send_stream(stream_id, encode_uint_var(0) + encode_uint_var(0))
            code = await client.reset_code(stream_id)
            assert code == ErrorCode.H3_MESSAGE_ERROR, f"reset with {code:#x}"
    finally:
        transport.close()


async def test_a_payload_over_65527_bytes_aborts_its_session():
    """RFC 9298 §5: "An endpoint that receives an HTTP Datagram using Context
    ID zero whose UDP Proxying Payload field is longer than 65527 MUST abort
    the corresponding stream." A DATAGRAM capsule with Context ID 0 and 65528
    payload bytes resets its stream with H3_DATAGRAM_ERROR, and a new session
    on the same connection carries datagrams."""
    transport, host, port = await start_tagged_udp_echo(0xCD)
    try:
        async with proxy_connection() as client:
            stream_id = await client.connect_udp(host, port)

            # RFC 9297 §3.5: type 0x00, length, then Context ID 0 and the
            # payload, one byte past the limit.
            value = encode_uint_var(0) + b"\x00" * 65528
            client.send_stream(stream_id, encode_uint_var(0) + encode_uint_var(len(value)) + value)
            code = await client.reset_code(stream_id)
            assert code == ErrorCode.H3_DATAGRAM_ERROR, f"reset with {code:#x}"

            stream_id = await client.connect_udp(host, port)
            await udp_round_trip(client, stream_id, 0xCD, b"after-the-abort")
    finally:
        transport.close()


async def test_replies_come_as_capsules_to_a_client_without_datagrams():
    """A client that offers no QUIC datagrams can still use CONNECT-UDP: RFC
    9297 §3.5 carries an HTTP Datagram in a DATAGRAM capsule on the request
    stream, and the server answers in the same form. The capsule the client
    sends reaches the target, and the reply comes back whole as one capsule
    with Context ID 0."""
    transport, host, port = await start_tagged_udp_echo(0xD5)
    try:
        async with proxy_connection(datagrams=False) as client:
            stream_id = await client.connect_udp(host, port)

            payload = b"volto-aioquic-capsule"
            value = encode_uint_var(0) + payload
            client.send_stream(stream_id, encode_uint_var(0) + encode_uint_var(len(value)) + value)

            reply = encode_uint_var(0) + bytes([0xD5]) + payload
            want = encode_uint_var(0) + encode_uint_var(len(reply)) + reply
            got = b""
            while len(got) < len(want):
                data, ended = await client.recv_stream(stream_id)
                assert not ended, f"the session ended after {got!r}"
                got += data
            assert got == want, f"{got!r} != {want!r}"
    finally:
        transport.close()


async def test_a_percent_sign_without_two_hex_digits_is_refused_on_its_stream():
    """RFC 3986 §2.1 writes a percent-encoded octet as "%" HEXDIG HEXDIG. A
    request whose path holds a "%" without two hex digits after it is
    malformed, and its stream is reset with H3_MESSAGE_ERROR (RFC 9114
    §4.1.2). The connection carries on: a session whose host is a complete
    escape, 127.0.0.%31, is decoded to 127.0.0.1 and works."""
    transport, host, port = await start_tagged_udp_echo(0xC8)
    try:
        async with proxy_connection() as client:
            stream_id = client.send_request(udp_request("a%zz", port))
            code = await client.reset_code(stream_id)
            assert code == ErrorCode.H3_MESSAGE_ERROR, f"reset with {code:#x}"

            assert host == "127.0.0.1", host
            stream_id = await client.connect_udp("127.0.0.%31", port)
            await udp_round_trip(client, stream_id, 0xC8, b"after-the-refusal")
    finally:
        transport.close()


async def test_a_request_outside_the_template_is_a_400():
    """A CONNECT-UDP request whose path is not the RFC 9298 §2 template, whose
    port is 0, or whose host carries a bracket that is not an enclosing pair,
    is answered 400 on its own stream. The connection carries on: a session
    on it then carries datagrams."""
    transport, host, port = await start_tagged_udp_echo(0xCF)
    try:
        async with proxy_connection() as client:
            not_the_template = [
                (name, b"/not-masque/1.2.3.4/53/" if name == b":path" else value)
                for name, value in udp_request(host, port)
            ]
            for what, request in [
                ("a path that is not the template", not_the_template),
                ("port 0", udp_request(host, 0)),
                # Percent-encoded, as a template expansion writes it. A bare
                # bracket makes the :path malformed, and the stream is reset
                # instead of answered.
                ("a stray bracket", udp_request(f"{host}%5D", port)),
            ]:
                stream_id = client.send_request(request)
                fields, _, _ = await client.response(stream_id)
                assert fields[b":status"] == b"400", f"{what}: {fields}"

            stream_id = await client.connect_udp(host, port)
            await udp_round_trip(client, stream_id, 0xCF, b"after-the-400s")
    finally:
        transport.close()


async def test_a_blackholed_target_is_accepted_then_closed():
    """D49: a target whose every address is the unspecified one draws a 200
    and the end of the stream, with no data, as a target that accepts and
    hangs up at once would. This is the answer Surge sees for a name its DNS
    blackholed."""
    async with proxy_connection() as client:
        stream_id = client.send_request(tcp_request("0.0.0.0:9"))
        fields, stopped, ended = await client.response(stream_id)
        assert fields[b":status"] == b"200", fields
        assert b"proxy-status" not in fields, fields
        assert stopped in (None, ErrorCode.H3_NO_ERROR), stopped
        while not ended:
            event = await client._next_event(stream_id)
            if isinstance(event, StopReceived):
                assert event.error_code == ErrorCode.H3_NO_ERROR, event
                continue
            assert isinstance(event, DataReceived) and not event.data, (
                f"expected the end of the stream and nothing else, got {event}"
            )
            ended = event.stream_ended


async def test_denied_tcp_target_is_refused_with_proxy_status():
    """The CONNECT (TCP) mirror of the CONNECT-UDP refusal: 403 with the
    same Proxy-Status."""
    async with proxy_connection() as client:
        try:
            await client.connect_tcp(f"127.0.0.1:{DENIED_PORT}")
        except Refused as refusal:
            assert refusal.status == 403, f"status {refusal.status}, want 403"
            proxy_status = refusal.headers.get(b"proxy-status")
            assert proxy_status == b"volto; error=http_request_denied", proxy_status
        else:
            raise AssertionError(f"CONNECT to port {DENIED_PORT} succeeded")


async def test_credentials_in_authorization_pass_after_a_challenge():
    """The server reads HTTP Basic from Authorization as well as from
    Proxy-Authorization, and a 407 costs only its own request: the next one
    on the same connection, with credentials, opens a session."""
    if not os.environ.get("VOLTO_USER"):
        raise Skipped("VOLTO_USER is not set, authentication is disabled")
    transport, host, port = await start_tagged_udp_echo(0xC9)
    try:
        async with proxy_connection() as client:
            try:
                await client.connect_udp(host, port, credential_header=None)
            except Refused as refusal:
                assert refusal.status == 407, f"status {refusal.status}, want 407"
            else:
                raise AssertionError("an unauthenticated CONNECT-UDP succeeded")

            stream_id = await client.connect_udp(host, port, credential_header=b"authorization")
            await udp_round_trip(client, stream_id, 0xC9, b"authorized")
    finally:
        transport.close()


async def test_a_wrong_password_is_challenged_under_either_header():
    """A wrong password draws the same 407 and challenge as missing
    credentials, whether it arrives in Proxy-Authorization or in
    Authorization. One connection per header, because the server closes a
    connection after a number of refused credentials."""
    user = os.environ.get("VOLTO_USER")
    if not user:
        raise Skipped("VOLTO_USER is not set, authentication is disabled")
    plain = f"{user}:not-{os.environ.get('VOLTO_PASSWORD', '')}".encode()
    wrong = b"Basic " + base64.b64encode(plain)
    transport, host, port = await start_tagged_udp_echo(0xCE)
    try:
        for header in (b"proxy-authorization", b"authorization"):
            async with proxy_connection() as client:
                request = udp_request(host, port, credential_header=None) + [(header, wrong)]
                try:
                    await client._request(request)
                except Refused as refusal:
                    assert refusal.status == 407, f"{header!r}: status {refusal.status}, want 407"
                    challenge = refusal.headers.get(b"proxy-authenticate")
                    assert challenge == b'Basic realm="proxy"', f"{header!r}: {challenge!r}"
                else:
                    raise AssertionError(f"a wrong password in {header!r} opened a session")
    finally:
        transport.close()


async def test_a_session_the_client_resets_leaves_the_connection_working():
    """A client that resets a CONNECT-UDP stream (RFC 9000 §19.4) and stops
    reading it ends that session only: a new session on the same connection
    carries datagrams."""
    transport, host, port = await start_tagged_udp_echo(0xCA)
    try:
        async with proxy_connection() as client:
            first = await client.connect_udp(host, port)
            await udp_round_trip(client, first, 0xCA, b"before-the-reset")
            client._quic.reset_stream(first, ErrorCode.H3_REQUEST_CANCELLED)
            client._quic.stop_stream(first, ErrorCode.H3_REQUEST_CANCELLED)
            client.transmit()

            second = await client.connect_udp(host, port)
            await udp_round_trip(client, second, 0xCA, b"after-the-reset")
    finally:
        transport.close()


async def test_unknown_stream_and_frame_types_are_ignored():
    """RFC 9114 §6.2.3 and §7.2.8 reserve stream and frame types of the form
    0x1f * N + 0x21, and "Endpoints MUST NOT consider these streams to have
    any meaning upon receipt", and the same of frames. One of each, the frame
    on the client's control stream, leaves the connection working."""
    reserved = 0x1F * 3 + 0x21
    transport, host, port = await start_tagged_udp_echo(0xCB)
    try:
        async with proxy_connection() as client:
            await client.settings()
            unknown = client._h3._create_uni_stream(reserved)
            client._quic.send_stream_data(unknown, b"no meaning")
            control = client._h3._local_control_stream_id
            client._quic.send_stream_data(
                control, encode_uint_var(reserved) + encode_uint_var(10) + b"no meaning"
            )
            client.transmit()

            stream_id = await client.connect_udp(host, port)
            await udp_round_trip(client, stream_id, 0xCB, b"after-unknown-types")
    finally:
        transport.close()


async def test_settings_carry_what_a_masque_client_needs():
    """SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220 §3) and SETTINGS_H3_DATAGRAM
    (RFC 9297 §2.1.1) at 1, the zero QPACK dynamic table this server keeps,
    and its 64 KiB field section limit."""
    async with proxy_connection() as client:
        settings = await client.settings()
    assert settings.get(Setting.ENABLE_CONNECT_PROTOCOL) == 1, settings
    assert settings.get(Setting.H3_DATAGRAM) == 1, settings
    assert settings.get(Setting.QPACK_MAX_TABLE_CAPACITY, 0) == 0, settings
    assert settings.get(Setting.MAX_FIELD_SECTION_SIZE) == 64 * 1024, settings


async def test_an_oversized_field_section_costs_only_its_request():
    """RFC 9114 §4.2.2 sizes a field section as each field's name and value
    "plus an overhead of 32 bytes for each field", so many one-byte fields
    pass the advertised limit in a small frame. The server answers 431, stops
    the rest of the request with H3_EXCESSIVE_LOAD, and the connection
    carries on."""
    transport, host, port = await start_tagged_udp_echo(0xCC)
    try:
        async with proxy_connection() as client:
            limit = (await client.settings())[Setting.MAX_FIELD_SECTION_SIZE]
            padding = [(b"a", b"b")] * (limit // 34 + 1)
            stream_id = client.send_request(udp_request(host, port) + padding)
            fields, stopped, _ = await client.response(stream_id)
            assert fields[b":status"] == b"431", fields
            while stopped is None:
                event = await client._next_event(stream_id)
                if isinstance(event, StopReceived):
                    stopped = event.error_code
                else:
                    assert isinstance(event, DataReceived) and not event.data, (
                        f"expected a stop, got {event}"
                    )
            assert stopped == ErrorCode.H3_EXCESSIVE_LOAD, f"stopped with {stopped:#x}"

            stream_id = await client.connect_udp(host, port)
            await udp_round_trip(client, stream_id, 0xCC, b"after-the-431")
    finally:
        transport.close()


async def tcp_round_trip(client, stream_id, tag, payload):
    """Writes payload on a TCP tunnel and asserts its tagged echo comes back."""
    client.send_stream(stream_id, payload)
    got = b""
    want = bytes([tag]) + payload
    while len(got) < len(want):
        data, ended = await client.recv_stream(stream_id)
        assert not ended, f"the tunnel ended after {got!r}"
        got += data
    assert got == want, f"{got!r} != {want!r}"


async def test_goaway_at_shutdown_keeps_the_tunnel_and_rejects_later_requests():
    """On SIGTERM the server sends GOAWAY with the stream after the last
    request it accepted, the tunnel open on that request keeps working, and a
    request at the identifier is rejected. RFC 9114 §5.2: "Requests or pushes
    with the indicated identifier or greater are rejected (Section 4.1.1) by
    the sender of the GOAWAY." tests/it_shutdown.rs pins the same facts with
    the in-tree client.

    The server is a process of this test's own, started from VOLTO_BINARY
    with the configuration VOLTO_SHUTDOWN_CONFIG names, which `serve.sh
    prepare-shutdown` writes. Its log goes to server-shutdown.log beside that
    file, for `serve.sh check`."""
    names = ("VOLTO_BINARY", "VOLTO_SHUTDOWN_CONFIG", "VOLTO_SHUTDOWN_ADDR")
    binary, config, addr = (os.environ.get(name) for name in names)
    if not (binary or config or addr):
        raise Skipped(f"none of {', '.join(names)} is set: no server to stop")
    assert binary and config and addr, f"{', '.join(names)} are set together or not at all"

    log_path = os.path.join(os.path.dirname(config), "server-shutdown.log")
    server, host, port = await start_tagged_tcp_echo(0xD6)
    with open(log_path, "wb") as log:
        process = await asyncio.create_subprocess_exec(
            binary, "--config", config, stdout=log, stderr=log
        )
    try:
        for _ in range(60):
            with open(log_path, "rb") as text:
                if b"accepting QUIC connections" in text.read():
                    break
            assert process.returncode is None, f"the server exited; see {log_path}"
            await asyncio.sleep(0.5)
        else:
            raise AssertionError(f"the server did not become ready; see {log_path}")

        async with proxy_connection(addr=addr) as client:
            held = await client.connect_tcp(f"{host}:{port}")
            await tcp_round_trip(client, held, 0xD6, b"before")

            process.send_signal(signal.SIGTERM)
            identifier = await client.goaway()
            assert identifier == held + 4, (
                f"GOAWAY names {identifier}, want {held + 4}, the stream after "
                f"the last request the server accepted ({held})"
            )
            await tcp_round_trip(client, held, 0xD6, b"after-the-goaway")

            late = client.send_request_past_goaway(tcp_request(f"{host}:{port}"))
            assert late >= identifier, f"stream {late} is below the identifier {identifier}"
            code = await client.reset_code(late)
            assert code == ErrorCode.H3_REQUEST_REJECTED, f"reset with {code:#x}"
            await tcp_round_trip(client, held, 0xD6, b"after-the-rejection")

            # The end of the tunnel ends the drain, well inside the grace.
            client.send_stream(held, b"", end_stream=True)
            ended = False
            while not ended:
                _, ended = await client.recv_stream(held)
        assert await asyncio.wait_for(process.wait(), timeout=15) == 0, (
            f"the server exited with {process.returncode}; see {log_path}"
        )
    except BaseException:
        # The CI job prints the logs of the servers it started, not this one.
        with open(log_path, "rb") as text:
            print(text.read().decode(errors="replace"))
        raise
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
        server.close()


# Written out rather than derived, because the order is the reading order: the
# two tunnel kinds and their isolation checks first, then the edge cases.
# `check_tests_are_accounted_for` is what makes the hand-written list safe.
TESTS = [
    test_tcp_tunnel_round_trips,
    test_tcp_tunnels_do_not_cross_talk,
    test_udp_session_round_trips,
    test_udp_sessions_do_not_cross_talk,
    test_udp_sessions_past_quarter_stream_id_64_do_not_cross_talk,
    test_unknown_context_id_is_dropped_silently,
    test_a_quarter_stream_id_past_2_60_closes_the_connection,
    test_a_truncated_context_id_is_dropped,
    test_datagram_before_its_request_is_delivered,
    test_missing_credentials_are_challenged,
    test_denied_target_is_refused_with_proxy_status,
    test_datagram_capsule_without_a_context_id_is_a_malformed_message,
    test_a_payload_over_65527_bytes_aborts_its_session,
    test_replies_come_as_capsules_to_a_client_without_datagrams,
    test_a_percent_sign_without_two_hex_digits_is_refused_on_its_stream,
    test_a_request_outside_the_template_is_a_400,
    test_a_blackholed_target_is_accepted_then_closed,
    test_denied_tcp_target_is_refused_with_proxy_status,
    test_credentials_in_authorization_pass_after_a_challenge,
    test_a_wrong_password_is_challenged_under_either_header,
    test_a_session_the_client_resets_leaves_the_connection_working,
    test_unknown_stream_and_frame_types_are_ignored,
    test_settings_carry_what_a_masque_client_needs,
    test_an_oversized_field_section_costs_only_its_request,
    test_goaway_at_shutdown_keeps_the_tunnel_and_rejects_later_requests,
]


def check_tests_are_accounted_for():
    """TESTS names every test in this file, and nothing that is not one.

    This suite is its own runner rather than a discovery-based one: the Go half
    is driven by `go test`, which finds every `TestXxx` by itself, and nothing
    here does that. A `test_*` added to the file and not added to `TESTS` would
    simply never run, silently, on the half that carries the whole independent
    coverage of the plain CONNECT path.

    Both directions, because either one alone passes over an empty scan: a
    coroutine defined here that the list does not name, and a name on the list
    that this module does not define, which is what a rename leaves behind. Same
    latch as `it_docs.every_page_under_docs_is_read_or_exempt_by_name` in the
    Rust suite, for the same reason.
    """
    defined = {
        name
        for name, value in globals().items()
        if name.startswith("test_") and inspect.iscoroutinefunction(value)
    }
    listed = [test.__name__ for test in TESTS]

    if not TESTS:
        sys.exit("TESTS is empty, so this suite would pass having run nothing")

    unlisted = sorted(defined - set(listed))
    if unlisted:
        sys.exit(
            f"these tests are defined in {os.path.basename(__file__)} and are not "
            f"in TESTS, so they never run: {unlisted}"
        )

    missing = sorted(set(listed) - defined)
    if missing:
        sys.exit(f"TESTS names tests this module does not define: {missing}")

    duplicated = sorted({name for name in listed if listed.count(name) > 1})
    if duplicated:
        sys.exit(f"TESTS names the same test more than once: {duplicated}")


async def main():
    # Every verdict here is an assert, and -O or PYTHONOPTIMIZE removes them.
    if not __debug__:
        sys.exit("run this suite without -O: its checks are assert statements")
    check_tests_are_accounted_for()
    failures = 0
    skipped = 0
    for test in TESTS:
        print(f"=== {test.__name__}")
        try:
            await asyncio.wait_for(test(), timeout=60)
        except Skipped as skip:
            skipped += 1
            print(f"--- SKIP {test.__name__}: {skip}")
        except Exception:  # noqa: BLE001 - a test failure, whatever its type
            import traceback

            traceback.print_exc()
            failures += 1
            print(f"--- FAIL {test.__name__}")
        else:
            print(f"--- PASS {test.__name__}")
    if skipped:
        print(f"{skipped} of {len(TESTS)} tests skipped")
    if failures:
        sys.exit(f"{failures} of {len(TESTS)} tests failed")


if __name__ == "__main__":
    asyncio.run(main())
