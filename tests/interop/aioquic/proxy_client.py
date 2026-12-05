"""The aioquic client the interop suite drives volto with: one QUIC
connection per ProxyClient, the request fields it sends, and the echo
targets its tests reach through the server."""

import asyncio
import base64
import os
import sys

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.buffer import Buffer, encode_uint_var
from aioquic.h3.connection import (
    H3_ALPN,
    ErrorCode,
    FrameType,
    H3Connection,
    encode_frame,
)
from aioquic.h3.events import (
    DataReceived,
    DatagramReceived,
    GoAwayReceived,
    HeadersReceived,
    ResetReceived,
    StopReceived,
)
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, StopSendingReceived, StreamReset

# Bound on any single exchange. Everything is loopback; this fires only when
# something is actually broken.
EXCHANGE_TIMEOUT = 10.0

# A port volto's default policy refuses (SMTP), used to drive a refusal.
DENIED_PORT = 25

# How long a check that nothing more arrives waits first. Loopback delivers in
# well under a millisecond.
SURPLUS_WAIT = 0.3


def env_addr():
    addr = os.environ.get("VOLTO_ADDR")
    if not addr:
        sys.exit("VOLTO_ADDR is not set: this suite tests a server started by CI")
    host, _, port = addr.rpartition(":")
    return host, int(port)


def env_sni():
    return os.environ.get("VOLTO_SNI", "localhost")


def basic_credentials():
    """The Proxy-Authorization value for the configured user, or None."""
    user = os.environ.get("VOLTO_USER", "")
    if not user:
        return None
    plain = f"{user}:{os.environ.get('VOLTO_PASSWORD', '')}".encode()
    return b"Basic " + base64.b64encode(plain)


def tcp_request(authority):
    """The fields of a plain CONNECT request (RFC 9114 §4.4) to authority."""
    headers = [(b":method", b"CONNECT"), (b":authority", authority.encode())]
    credentials = basic_credentials()
    if credentials:
        headers.append((b"proxy-authorization", credentials))
    return headers


def udp_request(host, port, credential_header=b"proxy-authorization"):
    """The fields of a CONNECT-UDP request (RFC 9298) for host and port.

    host goes into the well-known template as given, so a caller may
    percent-encode it. The credentials go in credential_header, or nowhere
    when it is None.
    """
    authority = f"{env_sni()}:{env_addr()[1]}"
    path = f"/.well-known/masque/udp/{host}/{port}/"
    headers = [
        (b":method", b"CONNECT"),
        (b":protocol", b"connect-udp"),
        (b":scheme", b"https"),
        (b":authority", authority.encode()),
        (b":path", path.encode()),
    ]
    credentials = basic_credentials()
    if credential_header and credentials:
        headers.append((credential_header, credentials))
    return headers


class Refused(Exception):
    """A request drew a non-200 response; carries the response fields."""

    def __init__(self, status, headers):
        super().__init__(f"status {status}")
        self.status = status
        self.headers = headers


class ProxyClient(QuicConnectionProtocol):
    """One QUIC connection to volto, multiplexing any number of tunnels.

    The HTTP/3 layer is aioquic's own; this class only routes its per-stream
    events into queues the tests can await.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # HTTP/3 datagrams (RFC 9297) and nothing more. WebTransport would also
        # advertise an extension this client does not use, and would accept a
        # bidirectional stream the server opens. RFC 9114 §6.1: "Clients MUST
        # treat receipt of a server-initiated bidirectional stream as a
        # connection error of type H3_STREAM_CREATION_ERROR unless such an
        # extension has been negotiated."
        # A connection opened without QUIC datagrams gets no HTTP/3 datagrams
        # either.
        datagrams = bool(self._quic.configuration.max_datagram_frame_size)
        self._h3 = H3Connection(self._quic, enable_datagrams=datagrams)
        self._events = {}  # stream_id -> asyncio.Queue of H3 events
        # Set once the server's SETTINGS have been read.
        self._settings_received = asyncio.Event()
        # The connection's close, once it has happened.
        self._terminated = asyncio.get_running_loop().create_future()
        # The identifier of the first GOAWAY the server sends.
        self._goaway = asyncio.get_running_loop().create_future()
        # Request streams written past aioquic's HTTP/3 layer, which reports
        # nothing for a stream it did not open.
        self._raw_streams = set()

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated) and not self._terminated.done():
            self._terminated.set_result(event)
        if isinstance(event, (StreamReset, StopSendingReceived)) and event.stream_id in self._raw_streams:
            kind = ResetReceived if isinstance(event, StreamReset) else StopReceived
            self._queue(event.stream_id).put_nowait(
                kind(error_code=event.error_code, stream_id=event.stream_id)
            )
        for h3_event in self._h3.handle_event(event):
            # A GOAWAY's stream_id is the identifier it carries, not a stream
            # it arrived on, so it is not filed under that stream.
            if isinstance(h3_event, GoAwayReceived):
                if not self._goaway.done():
                    self._goaway.set_result(h3_event.stream_id)
                continue
            stream_id = getattr(h3_event, "stream_id", None)
            if stream_id is not None:
                self._queue(stream_id).put_nowait(h3_event)
        if self._h3.received_settings is not None:
            self._settings_received.set()

    def _queue(self, stream_id):
        return self._events.setdefault(stream_id, asyncio.Queue())

    async def _next_event(self, stream_id):
        return await asyncio.wait_for(
            self._queue(stream_id).get(), timeout=EXCHANGE_TIMEOUT
        )

    async def settings(self):
        """Waits for the server's SETTINGS; returns them as a dict."""
        try:
            await asyncio.wait_for(
                self._settings_received.wait(), timeout=EXCHANGE_TIMEOUT
            )
        except asyncio.TimeoutError:
            raise AssertionError("no SETTINGS from the server") from None
        return self._h3.received_settings

    async def terminated(self):
        """Waits for the connection to close; returns aioquic's event for it."""
        return await asyncio.wait_for(
            asyncio.shield(self._terminated), timeout=EXCHANGE_TIMEOUT
        )

    async def goaway(self):
        """Waits for the server's GOAWAY; returns the identifier it carries."""
        return await asyncio.wait_for(asyncio.shield(self._goaway), timeout=EXCHANGE_TIMEOUT)

    def send_request_past_goaway(self, headers):
        """Sends request headers on the next request stream after a GOAWAY.

        aioquic refuses to start a request once it has read a GOAWAY, so the
        HEADERS frame is written on the QUIC stream directly, and the reset
        and stop the server answers with are queued as aioquic's own events.
        For a test of how the server answers a request it said it would not
        serve.
        """
        stream_id = self._quic.get_next_available_stream_id()
        self._raw_streams.add(stream_id)
        frame = encode_frame(FrameType.HEADERS, self._h3._encode_headers(stream_id, headers))
        self._quic.send_stream_data(stream_id, frame)
        self.transmit()
        return stream_id

    def send_request(self, headers):
        """Sends request headers on the next request stream; returns its id."""
        stream_id = self._quic.get_next_available_stream_id()
        self._h3.send_headers(stream_id, headers, end_stream=False)
        self.transmit()
        return stream_id

    async def response(self, stream_id):
        """Waits for the response on a request stream.

        Returns (fields, stopped, ended): the response fields, the code of a
        STOP_SENDING that aioquic reported before them or None, and whether
        the response ended the stream.
        """
        event = await self._next_event(stream_id)
        stopped = None
        if isinstance(event, StopReceived):
            stopped = event.error_code
            event = await self._next_event(stream_id)
        assert isinstance(event, HeadersReceived), f"expected headers, got {event}"
        return dict(event.headers), stopped, event.stream_ended

    async def reset_code(self, stream_id):
        """Waits for the server to reset a request stream; returns the code.

        A STOP_SENDING may come first. A response or data instead fails.
        """
        while True:
            event = await self._next_event(stream_id)
            if isinstance(event, ResetReceived):
                return event.error_code
            assert isinstance(event, StopReceived), f"expected a reset, got {event}"

    async def _request(self, headers):
        """Sends a CONNECT-shaped request and waits for the response fields.

        Returns the stream id on a 200; raises Refused otherwise.
        """
        stream_id = self.send_request(headers)
        fields, stopped, _ = await self.response(stream_id)
        # RFC 9114 §4.1: "When the server does not need to receive the
        # remainder of the request, it MAY abort reading the request stream,
        # send a complete response, and cleanly close the sending part of the
        # stream. The error code H3_NO_ERROR SHOULD be used when requesting
        # that the client stop sending on the request stream." volto does
        # this with a refusal, and aioquic can report the STOP_SENDING before
        # the response it belongs to.
        assert stopped in (None, ErrorCode.H3_NO_ERROR), stopped
        status = int(fields[b":status"])
        if status != 200:
            raise Refused(status, fields)
        return stream_id, fields

    async def connect_tcp(self, authority):
        """Opens a plain CONNECT tunnel (RFC 9114 §4.4) to authority."""
        stream_id, _ = await self._request(tcp_request(authority))
        return stream_id

    async def connect_udp(self, host, port, credential_header=b"proxy-authorization"):
        """Opens a CONNECT-UDP session (RFC 9298) via the well-known template.

        The credentials go in credential_header, or nowhere when it is None.
        """
        stream_id, fields = await self._request(udp_request(host, port, credential_header))

        # RFC 9297 §3.2 and §3.4: the response advertises the capsule protocol
        # and must not frame a body length.
        assert fields.get(b"capsule-protocol") == b"?1", fields
        for name in (b"content-length", b"content-type", b"transfer-encoding"):
            assert name not in fields, f"{name} must be absent, got {fields}"
        return stream_id

    def send_stream(self, stream_id, data, end_stream=False):
        self._h3.send_data(stream_id, data, end_stream=end_stream)
        self.transmit()

    async def recv_stream(self, stream_id):
        """Waits for the next DATA chunk; returns (bytes, stream_ended)."""
        event = await self._next_event(stream_id)
        assert isinstance(event, DataReceived), f"expected data, got {event}"
        return event.data, event.stream_ended

    def send_udp(self, stream_id, payload, context_id=0):
        """Sends one HTTP Datagram with an explicit Context ID prefix.

        The prefix is applied by hand on purpose: RFC 9298 §5's "drop
        silently" rule for unknown Context IDs can only be tested by a client
        allowed to send one.
        """
        self._h3.send_datagram(stream_id, encode_uint_var(context_id) + payload)
        self.transmit()

    def send_udp_before_request(self, stream_id, payload):
        """Sends one HTTP Datagram for a request stream not yet opened.

        aioquic's HTTP/3 layer refuses a datagram for a stream that has sent
        no HEADERS, so this writes the QUIC DATAGRAM frame itself: the
        Quarter Stream ID, then Context ID 0, then the payload (RFC 9297
        §2.1, RFC 9298 §5).
        """
        quarter_stream_id = encode_uint_var(stream_id // 4)
        self._quic.send_datagram_frame(quarter_stream_id + encode_uint_var(0) + payload)
        self.transmit()

    async def recv_udp(self, stream_id):
        """Waits for the next datagram on a session; returns its UDP payload."""
        event = await self._next_event(stream_id)
        assert isinstance(event, DatagramReceived), f"expected datagram, got {event}"
        buffer = Buffer(data=event.data)
        context_id = buffer.pull_uint_var()
        assert context_id == 0, f"context id {context_id} on a proxied payload"
        return event.data[buffer.tell() :]

    async def datagrams_after(self, stream_id, wait=0.3):
        """Waits, then takes the datagrams queued for a session meanwhile.

        For a check that something did not arrive: wait bounds how long it
        could still take on loopback.
        """
        await asyncio.sleep(wait)
        queued = self._queue(stream_id)
        datagrams = []
        while not queued.empty():
            event = queued.get_nowait()
            if isinstance(event, DatagramReceived):
                datagrams.append(event.data)
        return datagrams


def proxy_connection(datagrams=True, addr=None):
    """An async context manager holding one connection to the server under test.

    With datagrams False the client offers no QUIC DATAGRAM support, and so
    no HTTP/3 datagrams either. addr, as host:port, names another server than
    the one VOLTO_ADDR names.
    """
    if addr:
        host, _, port = addr.rpartition(":")
        port = int(port)
    else:
        host, port = env_addr()
    cert = os.environ.get("VOLTO_CERT")
    if not cert:
        sys.exit("VOLTO_CERT is not set: the certificate has to be trusted explicitly")

    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=H3_ALPN,
        server_name=env_sni(),
        # QUIC datagram support is a transport parameter; without it the
        # DATAGRAM frames the UDP tests depend on cannot flow at all.
        max_datagram_frame_size=65536 if datagrams else None,
    )
    configuration.load_verify_locations(cafile=cert)
    return connect(host, port, configuration=configuration, create_protocol=ProxyClient)


async def start_tagged_udp_echo(tag):
    """A UDP target echoing each packet back with tag prepended.

    The tag turns "a packet came back" into "the packet came back from the
    target this session was opened for", which is the Quarter-Stream-ID
    regression shape, the same as in the Go suite.
    """
    loop = asyncio.get_running_loop()

    class Echo(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            self.transport.sendto(bytes([tag]) + data, addr)

    transport, _ = await loop.create_datagram_endpoint(
        Echo, local_addr=("127.0.0.1", 0)
    )
    host, port = transport.get_extra_info("sockname")[:2]
    return transport, host, port


async def start_tagged_tcp_echo(tag, after_eof=b""):
    """A TCP target echoing each read back with tag prepended, closing on EOF.

    With after_eof set, the target writes tag followed by after_eof once it
    has read EOF, and only then closes. That reply can reach the client only
    if the client's FIN reached the target as a write-shutdown and left the
    target's own sending side open.
    """

    async def serve(reader, writer):
        # A tunnel still open when its QUIC connection closes is aborted
        # towards the target, so a reset here is an ordinary ending.
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(bytes([tag]) + data)
                await writer.drain()
            if after_eof:
                writer.write(bytes([tag]) + after_eof)
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    host, port = server.sockets[0].getsockname()[:2]
    return server, host, port
