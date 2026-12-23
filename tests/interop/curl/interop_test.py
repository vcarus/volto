#!/usr/bin/env python3
"""Cross-implementation interop checks: curl drives volto.

curl is the fourth client of the `interop` job and the only one on ngtcp2 and
nghttp3, so it shares no QUIC stack, no HTTP/3 layer and no reading of the
RFCs with volto, with quic-go (masque-go, sing-box) or with aioquic. It is
also the only one that is a finished program used as its users use it: the
other suites build their requests by hand or through a library, and this one
gives curl a proxy URL and a target URL and reads what comes back.

What it covers:

- Plain CONNECT (RFC 9114 section 4.4) carrying an HTTP/1.1 exchange, small
  and large, with HTTP Basic credentials in `Proxy-Authorization`.
- CONNECT-UDP (RFC 9298) carrying a whole QUIC connection: curl is asked for
  an HTTP/3 URL, opens a UDP tunnel through the proxy, and completes a QUIC
  and TLS handshake and an HTTP/3 request inside it. The HTTP/3 server at the
  far end is the volto under test, reached on loopback, because it is the one
  HTTP/3 server this job already has. It answers a request that is not a
  CONNECT with 501, and that status, read over HTTP/3, is the proof that
  datagrams crossed the tunnel in both directions.
- The refusals: 407 without credentials and 403 with a Proxy-Status for a
  denied port, on both tunnel kinds.

What it does not cover: curl opens one QUIC connection to the proxy for each
tunnel, so two sessions never share a connection here, and the cross-talk
checks of the other three suites have no counterpart in this one.

The curl binary is built by ./build.sh, because the HTTP/3 proxy support is a
build option that is off by default. Like the other suites, this one is driven
by the `interop` job of ci.yml: a real volto process is started by CI and its
address, SNI, certificate and credentials arrive in the environment. Nothing
here starts a proxy. The one server this suite starts is the HTTP/1.1 origin
the TCP tunnels reach.

The verdicts on a refusal are read from curl's verbose output, because curl
reports a refused tunnel over an HTTP/3 proxy as a failed connect (exit code
7) and leaves `%{http_connect}` at 000. Those lines are curl's wording in the
release build.sh pins, so a move of that pin is the moment to read them again.
"""

import base64
import hashlib
import http.server
import inspect
import os
import subprocess
import sys
import tempfile
import threading

# Bound on one curl run. Everything is loopback; this fires only when
# something is actually broken.
RUN_TIMEOUT = 60

# A port volto's default policy refuses (SMTP), used to drive a refusal.
DENIED_PORT = 25

HELLO = b"hello from the origin\n"


def env(name):
    value = os.environ.get(name)
    if not value:
        sys.exit(f"{name} is not set: this suite tests a server started by CI")
    return value


def proxy_addr():
    host, _, port = env("VOLTO_ADDR").rpartition(":")
    return host, int(port)


def sni():
    return os.environ.get("VOLTO_SNI", "localhost")


def credentials():
    return f"{env('VOLTO_USER')}:{os.environ.get('VOLTO_PASSWORD', '')}"


class Origin(http.server.BaseHTTPRequestHandler):
    """The HTTP/1.1 server at the far end of the TCP tunnels.

    GET answers a fixed body and POST answers the body it was sent, so a
    tunnel is judged on bytes that crossed it in both directions.
    """

    protocol_version = "HTTP/1.1"
    requests = 0

    def answer(self, body):
        type(self).requests += 1
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - the name http.server looks up
        self.answer(HELLO)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        self.answer(self.rfile.read(length))

    def handle(self):
        """Serves the connection until the tunnel that carries it ends.

        curl ends a transfer by closing its QUIC connection to the proxy, and
        does not end the tunnel's stream first. The proxy then resets the
        connection to its target, as it does whenever a client's upload ends
        any other way than with the client's FIN, so this server reads a reset
        where a direct client would have closed. That is the expected end of
        every tunnel here and not a failure.
        """
        try:
            super().handle()
        except ConnectionError:
            pass

    def log_message(self, *args):
        """Quiet: the server log this job checks is volto's."""


ORIGIN = None


def origin_port():
    return ORIGIN.server_address[1]


class Run:
    """One finished curl run."""

    def __init__(self, completed, body):
        self.exit = completed.returncode
        self.body = body
        self.trace = completed.stderr.decode(errors="replace")
        fields = completed.stdout.decode().split()
        self.status, self.version, self.proxy_used = (fields + ["", "", ""])[:3]

    def traced(self, text):
        """Whether curl's verbose output has `text`, compared without case."""
        return text.lower() in self.trace.lower()

    def __str__(self):
        return (
            f"exit={self.exit} status={self.status} version={self.version} "
            f"proxy_used={self.proxy_used}\n{self.trace}"
        )


def curl(url, *args, user=None):
    """Runs curl for `url` through the proxy under test and returns the run.

    `user` is the `--proxy-user` value, or None to send no credentials.

    The proxy is named by the certificate's name and pinned to the address the
    server listens on with `--resolve`, so curl validates the certificate
    against the name and tries no other address family first. `--noproxy ""`
    and the cleared variables keep the run on this proxy whatever the host's
    environment says. The proxy's certificate is checked against the one CI
    generated, as a real client would check it.
    """
    host, port = proxy_addr()
    environment = {
        name: value
        for name, value in os.environ.items()
        if not name.lower().endswith("_proxy")
    }
    with tempfile.NamedTemporaryFile() as body:
        command = [
            env("VOLTO_CURL"),
            "-q",
            "--silent",
            "--show-error",
            "--verbose",
            "--max-time",
            str(RUN_TIMEOUT - 10),
            "--noproxy",
            "",
            "--proxy",
            f"https://{sni()}:{port}/",
            "--proxy-http3",
            "--proxy-cacert",
            env("VOLTO_CERT"),
            "--resolve",
            f"{sni()}:{port}:{host}",
            "--output",
            body.name,
            "--write-out",
            "%{http_code} %{http_version} %{proxy_used}",
        ]
        if user is not None:
            command += ["--proxy-user", user]
        command += [*args, url]
        completed = subprocess.run(
            command,
            env=environment,
            capture_output=True,
            timeout=RUN_TIMEOUT,
            check=False,
        )
        return Run(completed, body.read())


def tcp(path, *args, user=None, port=None):
    """An HTTP/1.1 request to the origin through a CONNECT tunnel.

    `--proxytunnel` makes curl send CONNECT for an `http:` URL, where it would
    otherwise hand the request itself to the proxy.
    """
    port = origin_port() if port is None else port
    return curl(f"http://127.0.0.1:{port}{path}", "--proxytunnel", *args, user=user)


def udp(url, *args, user=None):
    """An HTTP/3 request through a CONNECT-UDP tunnel.

    `--http3-only` leaves curl one way to reach the URL: QUIC, which over this
    proxy is a UDP tunnel. Without it curl could settle for HTTP/1.1 through a
    CONNECT tunnel and the run would say nothing about CONNECT-UDP.
    """
    return curl(url, "--http3-only", *args, user=user)


def inner_credentials():
    """The header that authenticates the request sent inside a UDP tunnel.

    The far end of that tunnel is volto, which checks credentials before it
    routes a request. With them the answer is the 501 a request that is not a
    CONNECT gets. curl sends a `--header` to the target and not to the proxy.
    """
    value = base64.b64encode(credentials().encode()).decode()
    return ["--header", f"Proxy-Authorization: Basic {value}"]


def test_tcp_tunnel_round_trips():
    before = Origin.requests
    run = tcp("/hello", user=credentials())
    assert run.exit == 0, run
    assert run.status == "200" and run.proxy_used == "1", run
    assert run.traced("CONNECT tunnel established, response 200"), run
    assert run.body == HELLO, run.body
    assert Origin.requests == before + 1, "the origin did not see the request"


def test_tcp_tunnel_carries_a_megabyte_each_way():
    # Larger than every flow control window either side starts with, so both
    # directions have to be granted more credit while the tunnel runs.
    sent = os.urandom(1 << 20)
    with tempfile.NamedTemporaryFile() as upload:
        upload.write(sent)
        upload.flush()
        run = tcp(
            "/echo",
            "--data-binary",
            f"@{upload.name}",
            "--header",
            "Content-Type: application/octet-stream",
            "--header",
            "Expect:",
            user=credentials(),
        )
    assert run.exit == 0, run
    assert run.status == "200", run
    assert len(run.body) == len(sent), (len(run.body), len(sent))
    assert hashlib.sha256(run.body).digest() == hashlib.sha256(sent).digest()


def test_missing_credentials_are_challenged():
    before = Origin.requests
    run = tcp("/hello")
    assert run.exit != 0, run
    assert run.traced("CONNECT Response Status 407"), run
    assert run.traced("proxy-authenticate: Basic"), run
    assert Origin.requests == before, "a request reached the origin without credentials"


def test_denied_tcp_target_is_refused_with_proxy_status():
    run = tcp("/", user=credentials(), port=DENIED_PORT)
    assert run.exit != 0, run
    assert run.traced("CONNECT Response Status 403"), run
    assert run.traced("error=http_request_denied"), run


def test_udp_session_carries_an_http3_exchange():
    _, port = proxy_addr()
    run = udp(
        f"https://{sni()}:{port}/",
        "--cacert",
        env("VOLTO_CERT"),
        *inner_credentials(),
        user=credentials(),
    )
    assert run.exit == 0, run
    assert run.traced("CONNECT-UDP tunnel established, response 200"), run
    assert run.traced("capsule-protocol: ?1"), run
    assert run.version == "3", run
    assert run.status == "501", run


def test_udp_session_to_an_ip_literal_carries_an_http3_exchange():
    # The target is written as an address, so the proxy asks no resolver. The
    # certificate names the host and not the address; `--insecure` applies to
    # this inner connection only, and the proxy's certificate is still checked.
    host, port = proxy_addr()
    run = udp(
        f"https://{host}:{port}/",
        "--insecure",
        *inner_credentials(),
        user=credentials(),
    )
    assert run.exit == 0, run
    assert run.traced("CONNECT-UDP tunnel established, response 200"), run
    assert run.version == "3", run
    assert run.status == "501", run


def test_missing_credentials_are_challenged_on_a_udp_session():
    _, port = proxy_addr()
    run = udp(f"https://{sni()}:{port}/", "--cacert", env("VOLTO_CERT"))
    assert run.exit != 0, run
    assert run.traced("CONNECT-UDP Response Status 407"), run
    assert not run.traced("CONNECT-UDP tunnel established"), run


def test_denied_udp_target_is_refused_with_proxy_status():
    run = udp(f"https://127.0.0.1:{DENIED_PORT}/", "--insecure", user=credentials())
    assert run.exit != 0, run
    assert run.traced("CONNECT-UDP Response Status 403"), run
    assert run.traced("error=http_request_denied"), run


TESTS = [
    test_tcp_tunnel_round_trips,
    test_tcp_tunnel_carries_a_megabyte_each_way,
    test_missing_credentials_are_challenged,
    test_denied_tcp_target_is_refused_with_proxy_status,
    test_udp_session_carries_an_http3_exchange,
    test_udp_session_to_an_ip_literal_carries_an_http3_exchange,
    test_missing_credentials_are_challenged_on_a_udp_session,
    test_denied_udp_target_is_refused_with_proxy_status,
]


def check_tests_are_accounted_for():
    """TESTS names every test in this file, and nothing that is not one.

    The same latch as the aioquic suite's, for the same reason: this suite is
    its own runner, so a `test_*` that is defined and not listed would never
    run, and a listed name left behind by a rename would hide that.
    """
    defined = {
        name
        for name, value in globals().items()
        if name.startswith("test_") and inspect.isfunction(value)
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


def check_curl_can_use_an_http3_proxy():
    """The curl under test reports the feature the whole suite rests on."""
    version = subprocess.run(
        [env("VOLTO_CURL"), "--version"], capture_output=True, check=True, timeout=30
    ).stdout.decode()
    if "proxy-HTTP3" not in version:
        sys.exit(f"VOLTO_CURL has no HTTP/3 proxy support; build it with build.sh\n{version}")
    print(version.splitlines()[0])


def main():
    global ORIGIN  # noqa: PLW0603 - one server for the whole run
    # Every verdict here is an assert, and -O or PYTHONOPTIMIZE removes them.
    if not __debug__:
        sys.exit("run this suite without -O: its checks are assert statements")
    check_tests_are_accounted_for()
    check_curl_can_use_an_http3_proxy()

    ORIGIN = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=ORIGIN.serve_forever, daemon=True).start()

    failures = 0
    for test in TESTS:
        print(f"=== {test.__name__}")
        try:
            test()
        except Exception:  # noqa: BLE001 - a test failure, whatever its type
            import traceback

            traceback.print_exc()
            failures += 1
        else:
            print("ok")
    ORIGIN.shutdown()

    if failures:
        sys.exit(f"{failures} of {len(TESTS)} curl interop tests failed")
    print(f"all {len(TESTS)} curl interop tests passed")


if __name__ == "__main__":
    main()
