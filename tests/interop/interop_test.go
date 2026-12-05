// Cross-implementation interop checks: a third-party MASQUE client drives
// CONNECT-UDP sessions through a running volto server.
//
// The Rust tests have volto on both ends: the in-process
// HTTP/3 client in `tests/common/h3client.rs` is built on the server's own
// HTTP/3 codec, so the two agree by construction even where both are wrong.
// This suite removes that symmetry: the client is Go's
// github.com/quic-go/masque-go on top of quic-go, an implementation that shares
// no code, no QUIC stack and no reading of the RFCs with volto.
//
// It is driven by the `interop` job of .github/workflows/ci.yml, which starts a
// real volto process and passes its address, SNI and certificate in the
// environment. Nothing here starts or configures the server.
package interop

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	masque "github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

const (
	// Address the volto server under test listens on, as host:port.
	envAddr = "VOLTO_ADDR"
	// Name to validate the server certificate against. Defaults to "localhost".
	envSNI = "VOLTO_SNI"
	// PEM file holding the server's self-signed certificate, which is trusted
	// as a root here rather than skipping verification: an interop test that
	// does not verify the certificate would not notice a TLS regression.
	envCert = "VOLTO_CERT"
	// Credentials sent as HTTP Basic on every CONNECT request. Both empty means
	// the server under test has authentication disabled.
	envUser     = "VOLTO_USER"
	envPassword = "VOLTO_PASSWORD"
)

// Bound on any single exchange. Everything here is loopback, so this only ever
// fires when something is actually broken.
const exchangeTimeout = 10 * time.Second

// How long a session is read after its last expected reply, to show that
// nothing more arrives. Loopback delivers in well under a millisecond.
const surplusWait = 300 * time.Millisecond

// A port volto's default policy refuses (SMTP), used to drive a refusal.
const deniedPort = 25

// dialProxy opens one QUIC connection to the server under test.
//
// The connection is returned as a masque.ClientConn, on which any number of
// CONNECT-UDP sessions can be opened — that multiplexing is the whole point of
// MASQUE, and the case this suite cares most about.
func dialProxy(t *testing.T, ctx context.Context) *masque.ClientConn {
	t.Helper()

	conn, err := dialQUIC(t, ctx, nil)
	if err != nil {
		t.Fatalf("QUIC handshake with %s failed: %v", os.Getenv(envAddr), err)
	}
	return clientOn(t, conn)
}

// clientOn wraps an established QUIC connection in masque-go's client and
// closes the connection when the test ends.
func clientOn(t *testing.T, conn *quic.Conn) *masque.ClientConn {
	t.Helper()

	t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
	client, err := (&masque.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatalf("HTTP/3 client connection: %v", err)
	}
	return client
}

// dialQUIC runs the QUIC handshake with the server under test and returns its
// result. curves is the key exchange groups the client offers, in that order;
// nil leaves Go's own list, which starts with X25519MLKEM768.
func dialQUIC(t *testing.T, ctx context.Context, curves []tls.CurveID) (*quic.Conn, error) {
	t.Helper()

	addr := os.Getenv(envAddr)
	if addr == "" {
		t.Fatalf("%s is not set: this suite tests a server started by CI, it does not start one", envAddr)
	}

	return quic.DialAddr(ctx, addr, &tls.Config{
		RootCAs:          trustedRoots(t),
		ServerName:       sni(),
		NextProtos:       []string{http3.NextProtoH3},
		CurvePreferences: curves,
	}, &quic.Config{
		EnableDatagrams: true,
		// Large enough that a tunnelled QUIC handshake would still fit; also
		// what masque-go's own Transport defaults to.
		InitialPacketSize: 1350,
	})
}

// trustedRoots is a pool holding the server's self-signed certificate, read
// from the file VOLTO_CERT names.
func trustedRoots(t *testing.T) *x509.CertPool {
	t.Helper()

	certPath := os.Getenv(envCert)
	if certPath == "" {
		t.Fatalf("%s is not set: the server certificate has to be trusted explicitly", envCert)
	}
	pem, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("reading %s = %q: %v", envCert, certPath, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatalf("%s = %q contains no certificate", envCert, certPath)
	}
	return roots
}

// sni is the name to validate the server certificate against.
func sni() string {
	if name := os.Getenv(envSNI); name != "" {
		return name
	}
	return "localhost"
}

// proxyTemplate builds the RFC 9298 §2 default URI template for the server
// under test.
func proxyTemplate(t *testing.T) *uritemplate.Template {
	t.Helper()
	return templateFor(t, os.Getenv(envAddr))
}

// templateFor builds the RFC 9298 §2 default URI template for the server
// listening on addr.
//
// Surge has no way to configure a template either, so this is the same URI
// shape the production client uses.
func templateFor(t *testing.T, addr string) *uritemplate.Template {
	t.Helper()

	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("server address %q is not host:port: %v", addr, err)
	}

	raw := fmt.Sprintf("https://%s/.well-known/masque/udp/{target_host}/{target_port}/", net.JoinHostPort(sni(), port))
	tmpl, err := uritemplate.New(raw)
	if err != nil {
		t.Fatalf("parsing URI template %q: %v", raw, err)
	}
	return tmpl
}

// newRequest builds a CONNECT-UDP request for target, carrying credentials when
// the environment supplies them.
func newRequest(t *testing.T, ctx context.Context, tmpl *uritemplate.Template, target string) *masque.Request {
	t.Helper()

	req, err := masque.NewRequest(ctx, tmpl, target)
	if err != nil {
		t.Fatalf("building a CONNECT-UDP request for %s: %v", target, err)
	}
	if user := os.Getenv(envUser); user != "" {
		// The header Surge was observed to use. Sending it from an unrelated
		// client is what proves the server does not depend on anything
		// Surge-specific about how it is framed.
		req.Header().Set("Proxy-Authorization", basicCredentials(user, os.Getenv(envPassword)))
	}
	return req
}

// basicCredentials renders an HTTP Basic field value (RFC 7617).
func basicCredentials(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// startEchoTarget runs a UDP server that echoes each packet back with tag
// prepended, and returns its address.
//
// The tag is what turns "a packet came back" into "the packet came back from
// the target this session was opened for": with several sessions in flight on
// one QUIC connection, a Quarter Stream ID mix-up shows up as a reply carrying
// somebody else's tag rather than as a lost packet.
func startEchoTarget(t *testing.T, tag byte) string {
	t.Helper()

	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("binding a UDP echo target: %v", err)
	}
	return serveEcho(t, socket, tag)
}

// serveEcho echoes each packet socket receives back with tag prepended, until
// the test ends, and returns the socket's address.
func serveEcho(t *testing.T, socket net.PacketConn, tag byte) string {
	t.Helper()
	t.Cleanup(func() { _ = socket.Close() })

	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := socket.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := append([]byte{tag}, buf[:n]...)
			if _, err := socket.WriteTo(reply, from); err != nil {
				return
			}
		}
	}()

	return socket.LocalAddr().String()
}

// exchange sends payload through a session and returns what came back.
func exchange(t *testing.T, session *masque.Conn, payload []byte) []byte {
	t.Helper()

	if err := session.SetReadDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		t.Fatalf("setting a read deadline: %v", err)
	}
	if _, err := session.WriteTo(payload, nil); err != nil {
		t.Fatalf("sending %d bytes to the target: %v", len(payload), err)
	}

	buf := make([]byte, 65535)
	n, _, err := session.ReadFrom(buf)
	if err != nil {
		t.Fatalf("reading the reply to %q: %v", payload, err)
	}
	return buf[:n]
}

// checkCapsuleResponse asserts the response fields RFC 9297 §3.2 and §3.4 require of a
// message whose body is a capsule sequence.
func checkCapsuleResponse(t *testing.T, rsp *http.Response) {
	t.Helper()

	if got := rsp.Header.Get("Capsule-Protocol"); got != "?1" {
		t.Errorf("Capsule-Protocol = %q, want %q", got, "?1")
	}
	// RFC 9297 §3.2: a capsule-carrying message must not frame a body length.
	for _, name := range []string{"Content-Length", "Content-Type", "Transfer-Encoding"} {
		if got := rsp.Header.Get(name); got != "" {
			t.Errorf("%s = %q, want it absent", name, got)
		}
	}
}

// One session, several round trips: the baseline that the tunnel carries UDP
// payloads in both directions unmodified.
//
// More than one round trip on purpose. A Context ID or Quarter Stream ID that
// is only right for the first packet is a real failure mode, and a
// single-exchange test would pass straight through it.
func TestSingleSessionRoundTrips(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	client := dialProxy(t, ctx)
	tmpl := proxyTemplate(t)
	target := startEchoTarget(t, 0xA0)

	session, rsp, err := client.Dial(newRequest(t, ctx, tmpl, target))
	if err != nil {
		t.Fatalf("CONNECT-UDP to %s: %v", target, err)
	}
	defer session.Close()

	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", rsp.StatusCode)
	}
	checkCapsuleResponse(t, rsp)

	for i := 0; i < 8; i++ {
		payload := []byte(fmt.Sprintf("volto-interop-packet-%d", i))
		reply := exchange(t, session, payload)

		want := append([]byte{0xA0}, payload...)
		if string(reply) != string(want) {
			t.Fatalf("round %d: reply = %q, want %q", i, reply, want)
		}
	}
}

// Each hybrid group of RFC 10024 completes a handshake and carries a session,
// from a client that offers that group alone.
//
// Go's TLS is the one client here that implements all three. The server's own
// test suite runs X25519MLKEM768 and SecP256r1MLKEM768 from rustls, which has
// no SecP384r1MLKEM1024, so this is the only test of that group.
func TestEachHybridGroupCarriesASession(t *testing.T) {
	for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		t.Run(group.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()

			conn, err := dialQUIC(t, ctx, []tls.CurveID{group})
			if err != nil {
				t.Fatalf("QUIC handshake offering %s alone: %v", group, err)
			}
			client := clientOn(t, conn)
			if got := conn.ConnectionState().TLS.CurveID; got != group {
				t.Fatalf("negotiated group = %s, want %s", got, group)
			}

			target := startEchoTarget(t, 0xC0)
			session, rsp, err := client.Dial(newRequest(t, ctx, proxyTemplate(t), target))
			if err != nil {
				t.Fatalf("CONNECT-UDP to %s: %v", target, err)
			}
			defer session.Close()
			if rsp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", rsp.StatusCode)
			}

			payload := []byte("volto-interop-" + group.String())
			reply := exchange(t, session, payload)
			if want := append([]byte{0xC0}, payload...); string(reply) != string(want) {
				t.Fatalf("reply = %q, want %q", reply, want)
			}
		})
	}
}

// A client that offers classical groups only is refused in the handshake.
//
// The server accepts post-quantum key agreement and nothing else. The three
// groups here are what a TLS 1.3 client without ML-KEM offers, and the answer
// is a handshake_failure alert, which QUIC carries as CRYPTO_ERROR 0x100 + 40
// (RFC 9001, Section 4.8).
func TestClassicalKeyExchangeIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	conn, err := dialQUIC(t, ctx, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384})
	if err == nil {
		_ = conn.CloseWithError(0, "")
		t.Fatalf("the handshake completed on %s; want it refused", conn.ConnectionState().TLS.CurveID)
	}
	var refused *quic.TransportError
	if !errors.As(err, &refused) {
		t.Fatalf("handshake error = %v (%T), want a QUIC transport error", err, err)
	}
	if want := quic.TransportErrorCode(0x100 + 40); refused.ErrorCode != want {
		t.Fatalf("error code = %#x, want %#x (handshake_failure): %v", uint64(refused.ErrorCode), uint64(want), err)
	}
}

// Three sessions on one QUIC connection, each with its own target.
//
// This is the regression baseline for the Quarter-Stream-ID class of bug: with
// every session multiplexed onto the same connection, misrouting a datagram
// does not lose it, it delivers it to the wrong session — which the per-target
// tag makes visible. All three sessions are written to before any of them is
// read, so the packets really are in flight at the same time.
func TestConcurrentSessionsDoNotCrossTalk(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	client := dialProxy(t, ctx)
	tmpl := proxyTemplate(t)

	tags := []byte{0xB1, 0xB2, 0xB3}
	sessions := make([]*masque.Conn, len(tags))
	for i, tag := range tags {
		target := startEchoTarget(t, tag)
		session, rsp, err := client.Dial(newRequest(t, ctx, tmpl, target))
		if err != nil {
			t.Fatalf("session %d: CONNECT-UDP to %s: %v", i, target, err)
		}
		defer session.Close()

		if rsp.StatusCode != http.StatusOK {
			t.Fatalf("session %d: status = %d, want 200", i, rsp.StatusCode)
		}
		checkCapsuleResponse(t, rsp)
		sessions[i] = session
	}

	assertSessionsDoNotCrossTalk(t, sessions, tags)
}

// assertSessionsDoNotCrossTalk runs four rounds on sessions, each opened to an
// echo target that tags its replies with the byte of the same index in tags.
// Every session is written to before any is read, so the packets are in flight
// together, and each reply has to carry its own session's tag and payload.
func assertSessionsDoNotCrossTalk(t *testing.T, sessions []*masque.Conn, tags []byte) {
	t.Helper()

	for round := 0; round < 4; round++ {
		payloads := make([][]byte, len(sessions))
		for i, session := range sessions {
			payloads[i] = []byte(fmt.Sprintf("session-%d-round-%d", i, round))
			if err := session.SetReadDeadline(time.Now().Add(exchangeTimeout)); err != nil {
				t.Fatalf("session %d: setting a read deadline: %v", i, err)
			}
			if _, err := session.WriteTo(payloads[i], nil); err != nil {
				t.Fatalf("session %d: sending: %v", i, err)
			}
		}

		for i, session := range sessions {
			buf := make([]byte, 65535)
			n, _, err := session.ReadFrom(buf)
			if err != nil {
				t.Fatalf("session %d round %d: reading the reply: %v", i, round, err)
			}

			want := append([]byte{tags[i]}, payloads[i]...)
			if string(buf[:n]) != string(want) {
				t.Fatalf("session %d round %d: reply = %q, want %q (a reply tagged for another session means datagrams are misrouted)",
					i, round, buf[:n], want)
			}
		}
	}

	// The replies above must be the only ones. A reply delivered twice, or to
	// every session, in the last round has no later round to show it, so
	// each session is read once more, and the read has to run out of time.
	// masque-go returns os.ErrDeadlineExceeded when it does. Each read gets a
	// deadline of its own: once a deadline has passed, masque-go can report
	// it even with a datagram waiting.
	for i, session := range sessions {
		if err := session.SetReadDeadline(time.Now().Add(surplusWait)); err != nil {
			t.Fatalf("session %d: setting a read deadline: %v", i, err)
		}
		buf := make([]byte, 65535)
		n, _, err := session.ReadFrom(buf)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("session %d: a datagram beyond its own replies arrived: %q (%v)", i, buf[:n], err)
		}
	}
}

// The baseline's check on Quarter Stream IDs that take two bytes.
//
// RFC 9000 §16 encodes a variable-length integer of 64 or more in two bytes, so
// a session on stream 256 or later carries a two-byte Quarter Stream ID, as most
// sessions on a busy production connection do. quic-go numbers a connection's
// request streams in order from 0, so 64 refused requests use up streams 0 to
// 252 and the three sessions open on 256, 260 and 264. masque-go cancels a
// refused request's stream, so the connection never holds more than one tunnel
// while they run.
func TestSessionsPastQuarterStreamID64DoNotCrossTalk(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	client := dialProxy(t, ctx)
	tmpl := proxyTemplate(t)

	denied := net.JoinHostPort("127.0.0.1", fmt.Sprint(deniedPort))
	for i := 0; i < 64; i++ {
		session, rsp, err := client.Dial(newRequest(t, ctx, tmpl, denied))
		if err == nil {
			session.Close()
			t.Fatalf("refusal %d: CONNECT-UDP to %s succeeded", i, denied)
		}
		if rsp == nil || rsp.StatusCode != http.StatusForbidden {
			t.Fatalf("refusal %d: want a 403, got %v (%v)", i, rsp, err)
		}
	}

	tags := []byte{0xF1, 0xF2, 0xF3}
	sessions := make([]*masque.Conn, len(tags))
	ports := make([]int, len(tags))
	offset := logOffset(t)
	for i, tag := range tags {
		target := startEchoTarget(t, tag)
		ports[i] = portOf(t, target)
		session, rsp, err := client.Dial(newRequest(t, ctx, tmpl, target))
		if err != nil {
			t.Fatalf("session %d: CONNECT-UDP to %s: %v", i, target, err)
		}
		defer session.Close()
		if rsp.StatusCode != http.StatusOK {
			t.Fatalf("session %d: status = %d, want 200", i, rsp.StatusCode)
		}
		sessions[i] = session
	}

	assertSessionsDoNotCrossTalk(t, sessions, tags)

	// masque-go keeps a session's stream to itself, so the server's log is
	// where the two-byte Quarter Stream IDs are seen.
	for port, lines := range sessionLines(t, offset, ports) {
		for _, line := range lines {
			if line.quarterStreamID < 64 {
				t.Fatalf("the session to port %d has Quarter Stream ID %d, want 64 or more", port, line.quarterStreamID)
			}
		}
	}
}

// portOf returns the port of addr, a host:port string.
func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("%q is not host:port: %v", addr, err)
	}
	number, err := strconv.Atoi(port)
	if err != nil {
		t.Fatalf("%q: %v", addr, err)
	}
	return number
}

// An IPv6 target goes through the template as masque-go's URI template library
// expands it, percent-encoding each colon of the address (RFC 9298 §3), and
// the server has to decode it back to ::1. The test skips where the host has no
// IPv6 loopback, except under CI=true: the GitHub runner has one, and a skip
// there would leave the case untested without a failure.
func TestIPv6TargetIsDecodedFromTheTemplate(t *testing.T) {
	socket, err := net.ListenPacket("udp", "[::1]:0")
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("no IPv6 loopback on the runner: %v", err)
		}
		t.Skipf("no IPv6 loopback on this host: %v", err)
	}
	target := serveEcho(t, socket, 0xA6)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	client := dialProxy(t, ctx)
	session, rsp, err := client.Dial(newRequest(t, ctx, proxyTemplate(t), target))
	if err != nil {
		t.Fatalf("CONNECT-UDP to %s: %v", target, err)
	}
	defer session.Close()
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", rsp.StatusCode)
	}

	payload := []byte("volto-interop-ipv6")
	if reply, want := exchange(t, session, payload), append([]byte{0xA6}, payload...); string(reply) != string(want) {
		t.Fatalf("reply = %q, want %q", reply, want)
	}
}

// A refusal has to be a well-formed HTTP response, not a dropped stream: a
// third-party client must be able to tell "denied" from "broken".
func TestDeniedTargetIsRefusedWithProxyStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	client := dialProxy(t, ctx)
	tmpl := proxyTemplate(t)
	target := net.JoinHostPort("127.0.0.1", fmt.Sprint(deniedPort))

	session, rsp, err := client.Dial(newRequest(t, ctx, tmpl, target))
	if err == nil {
		session.Close()
		t.Fatalf("CONNECT-UDP to %s succeeded, want a refusal", target)
	}
	if rsp == nil {
		t.Fatalf("CONNECT-UDP to %s failed without a response: %v", target, err)
	}
	if rsp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rsp.StatusCode)
	}
	// RFC 9209: the reason is machine-readable, which is what makes a refusal
	// diagnosable from the client side.
	if got := rsp.Header.Get("Proxy-Status"); got != "volto; error=http_request_denied" {
		t.Errorf("Proxy-Status = %q, want %q", got, "volto; error=http_request_denied")
	}
}

// Credentials are checked before the request is routed, so a client that omits
// them is challenged rather than tunnelled.
//
// Skipped when the server under test has authentication disabled.
func TestMissingCredentialsAreChallenged(t *testing.T) {
	if os.Getenv(envUser) == "" {
		t.Skipf("%s is not set: the server under test has authentication disabled", envUser)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	client := dialProxy(t, ctx)
	tmpl := proxyTemplate(t)
	target := startEchoTarget(t, 0xC0)

	// Deliberately built without newRequest, so no credentials are attached.
	req, err := masque.NewRequest(ctx, tmpl, target)
	if err != nil {
		t.Fatalf("building a CONNECT-UDP request: %v", err)
	}

	session, rsp, err := client.Dial(req)
	if err == nil {
		session.Close()
		t.Fatal("an unauthenticated CONNECT-UDP succeeded, want 407")
	}
	if rsp == nil {
		t.Fatalf("CONNECT-UDP failed without a response: %v", err)
	}
	if rsp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status = %d, want 407", rsp.StatusCode)
	}
	if got := rsp.Header.Get("Proxy-Authenticate"); got != `Basic realm="proxy"` {
		t.Errorf("Proxy-Authenticate = %q, want %q", got, `Basic realm="proxy"`)
	}
}
