// Cross-implementation interop checks with sing-box, the client the
// documentation tells users to run where Surge is not available.
//
// sing-box 1.15 speaks HTTP/3 CONNECT for TCP and RFC 9298 CONNECT-UDP for UDP
// from its `http` outbound with `"version": 3`. Its HTTP/3 layer is its own,
// on a fork of quic-go, so it shares no code with volto, with masque-go or with
// aioquic. This suite runs it the way a user does: the pinned release built as
// a binary from this module's go.mod, started as a subprocess with a JSON
// configuration, and driven through its SOCKS5 inbounds.
//
// The SOCKS5 client is written here (RFC 1928, CONNECT and UDP ASSOCIATE),
// because the standard library has no SOCKS5 UDP client.
//
// It is driven by the `interop` job of .github/workflows/ci.yml and by
// ../run-local.sh, which start the two volto servers and pass their addresses,
// SNI, credentials and certificate in the same VOLTO_* environment the
// masque-go suite in ../ reads. Nothing here starts or configures volto.
package singbox

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

const (
	// Address the plain volto server listens on, as host:port.
	envAddr = "VOLTO_ADDR"
	// The name in the server certificate, sent as the SNI. Defaults to
	// "localhost".
	envSNI = "VOLTO_SNI"
	// PEM file holding the server's self-signed certificate. sing-box is told
	// to trust it by the SHA-256 of its DER encoding, the form
	// script/install-selfsigned.sh prints for a sing-box user.
	envCert = "VOLTO_CERT"
	// Credentials sent as HTTP Basic on every CONNECT request. An empty user
	// means the server under test has authentication disabled.
	envUser     = "VOLTO_USER"
	envPassword = "VOLTO_PASSWORD"
	// Address of the second server, which holds an ECH key and requires ECH.
	envECHAddr = "VOLTO_ECH_ADDR"
	// That server's ECHConfigList in standard base64, as `volto ech-keygen`
	// prints it.
	envECHConfig = "VOLTO_ECH_CONFIG"
)

// The sing-box main package. Its version is the one this module's go.mod
// requires, so Dependabot moves it and go.sum pins every hash.
const singBoxPackage = "github.com/sagernet/sing-box/cmd/sing-box"

// Bound on any single exchange. Everything is on loopback, so this fires only
// when something is broken.
const exchangeTimeout = 10 * time.Second

// How long a session is read after its last expected reply, to show that
// nothing more arrives. Loopback delivers in well under a millisecond.
const surplusWait = 300 * time.Millisecond

// How long sing-box has to open its SOCKS5 inbounds after it starts.
const startTimeout = 30 * time.Second

// A port volto's default policy refuses (SMTP), used to drive a refusal.
const deniedPort = 25

// The size of the bulk transfer in each direction.
const transferSize = 4 << 20

// The outbound and inbound tags. One SOCKS5 inbound per outbound, routed by
// inbound, so a test chooses the server by the port it connects to.
const (
	tagPlain     = "volto"
	tagECH       = "volto-ech"
	tagAnonymous = "volto-anonymous"
)

// --- targets ------------------------------------------------------------------

// startUDPEcho runs a UDP server that echoes each packet back with tag
// prepended, and returns its address. The tag is what turns "a packet came
// back" into "the packet came back from the target this session was opened
// for", as in the masque-go suite.
func startUDPEcho(t *testing.T, tag byte) *net.UDPAddr {
	t.Helper()
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("binding a UDP echo target: %v", err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := socket.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := socket.WriteToUDP(append([]byte{tag}, buf[:n]...), from); err != nil {
				return
			}
		}
	}()
	return socket.LocalAddr().(*net.UDPAddr)
}

// startTCPEcho runs a TCP target that echoes each read back with tag prepended.
// When it reads EOF it writes tag followed by afterEOF and closes. That last
// reply reaches the client only if the client's FIN reached the target as a
// write shutdown and left the target's sending side open.
func startTCPEcho(t *testing.T, tag byte, afterEOF []byte) *net.TCPAddr {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("binding a TCP echo target: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 65536)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						if _, werr := conn.Write(append([]byte{tag}, buf[:n]...)); werr != nil {
							return
						}
					}
					if errors.Is(err, io.EOF) {
						if len(afterEOF) > 0 {
							_, _ = conn.Write(append([]byte{tag}, afterEOF...))
						}
						return
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr)
}

// roundTripTCP writes payload on conn and reads back tag and payload.
func roundTripTCP(t *testing.T, conn *net.TCPConn, tag byte, payload []byte) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(exchangeTimeout))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("writing %q: %v", payload, err)
	}
	want := append([]byte{tag}, payload...)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("reading the reply to %q: %v", payload, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("reply = %q, want %q", got, want)
	}
}

// --- tests --------------------------------------------------------------------

// A TCP tunnel by address: several round trips, then the RFC 9114 section 4.4
// half-close, as in the aioquic suite's test_tcp_tunnel_round_trips. The
// client's FIN must reach the target as a write shutdown, the reply the target
// writes after its EOF must still arrive, and the target's close must come back
// as the end of the stream.
func TestTCPTunnelRoundTrips(t *testing.T) {
	afterEOF := []byte("volto-singbox-tcp-after-eof")
	target := startTCPEcho(t, 0xD0, afterEOF)
	conn := dialTCP(t, tagPlain, target.IP.String(), target.Port)

	for i := range 8 {
		roundTripTCP(t, conn, 0xD0, fmt.Appendf(nil, "volto-singbox-tcp-%d", i))
	}

	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("half-closing the tunnel: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(exchangeTimeout))
	rest, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("reading after the FIN: %v", err)
	}
	if want := append([]byte{0xD0}, afterEOF...); !bytes.Equal(rest, want) {
		t.Fatalf("after the FIN: %q, want %q", rest, want)
	}
}

// A TCP tunnel to a target named by a host name: sing-box passes the name to
// the proxy in the CONNECT request, and volto resolves it.
func TestTCPTunnelToATargetByName(t *testing.T) {
	target := startTCPEcho(t, 0xD1, nil)
	conn := dialTCP(t, tagPlain, "localhost", target.Port)
	roundTripTCP(t, conn, 0xD1, []byte("volto-singbox-tcp-by-name"))
}

// Four MiB in each direction at the same time, compared by digest at both
// ends. A tunnel that drops, repeats or reorders a byte under flow control
// fails here and not in the short exchanges above.
func TestTCPTransferInBothDirections(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("binding the transfer target: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	toTarget := make([]byte, transferSize)
	toClient := make([]byte, transferSize)
	_, _ = rand.Read(toTarget)
	_, _ = rand.Read(toClient)

	// What the target received, by digest, or why it could not read it all.
	received := make(chan any, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			received <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Minute))
		go func() { _, _ = conn.Write(toClient) }()
		hash := sha256.New()
		if _, err := io.CopyN(hash, conn, transferSize); err != nil {
			received <- err
			return
		}
		received <- [32]byte(hash.Sum(nil))
		// Held open until the client has read everything and closes.
		_, _ = io.Copy(io.Discard, conn)
	}()

	target := listener.Addr().(*net.TCPAddr)
	conn := dialTCP(t, tagPlain, target.IP.String(), target.Port)
	_ = conn.SetDeadline(time.Now().Add(time.Minute))

	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(toTarget)
		writeErr <- err
	}()
	hash := sha256.New()
	if _, err := io.CopyN(hash, conn, transferSize); err != nil {
		t.Fatalf("reading the target's %d bytes: %v", transferSize, err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("writing %d bytes to the target: %v", transferSize, err)
	}
	if got, want := [32]byte(hash.Sum(nil)), sha256.Sum256(toClient); got != want {
		t.Fatalf("the client received %x, the target sent %x", got, want)
	}
	switch got := (<-received).(type) {
	case error:
		t.Fatalf("the target could not read the client's %d bytes: %v", transferSize, got)
	case [32]byte:
		if want := sha256.Sum256(toTarget); got != want {
			t.Fatalf("the target received %x, the client sent %x", got, want)
		}
	}
}

// One UDP association, several round trips at sizes from 16 to 1200 bytes. More
// than one round trip on purpose, as in the masque-go test of the same name: a
// Context ID or Quarter Stream ID that is right only for the first packet is a
// real failure mode. 1200 bytes plus the tag fits the datagram limit volto
// computes at its default MTU; a larger payload is dropped by that limit, which
// is a property of the server's path and not of this client.
func TestSingleSessionRoundTrips(t *testing.T) {
	target := startUDPEcho(t, 0xA0)
	session := associate(t, tagPlain)

	for i, size := range []int{16, 64, 256, 512, 1000, 1200, 16, 1200} {
		payload := bytes.Repeat([]byte{byte('a' + i)}, size)
		copy(payload, fmt.Sprintf("round-%d-", i))
		session.send(t, target, payload)
		reply := session.receive(t)
		if want := append([]byte{0xA0}, payload...); !bytes.Equal(reply, want) {
			t.Fatalf("round %d, %d bytes: reply of %d bytes, want %d bytes tagged %#x",
				i, size, len(reply), len(want), 0xA0)
		}
	}
}

// Eight UDP associations at once, each to its own target, on the one QUIC
// connection sing-box keeps to the server.
//
// The Quarter-Stream-ID regression baseline, from a fourth implementation:
// with every session multiplexed onto one connection, a misrouted datagram is
// not lost but delivered to the wrong session, which the per-target tag shows.
// Every association is written to before any is read, so the packets are in
// flight together.
//
// That sing-box keeps one QUIC connection and sends datagrams on it is how the
// pinned release behaves, not a rule, so the server's log is read for it: one
// session line per target, all from one client address, with eight Quarter
// Stream IDs and datagrams on.
func TestConcurrentSessionsDoNotCrossTalk(t *testing.T) {
	const count = 8
	offset := logOffset(t)
	sessions := make([]*association, count)
	targets := make([]*net.UDPAddr, count)
	for i := range count {
		targets[i] = startUDPEcho(t, byte(0xB0+i))
		sessions[i] = associate(t, tagPlain)
	}

	for round := range 4 {
		payloads := make([][]byte, count)
		for i, session := range sessions {
			payloads[i] = fmt.Appendf(nil, "session-%d-round-%d", i, round)
			session.send(t, targets[i], payloads[i])
		}
		for i, session := range sessions {
			ip, port, reply := session.receiveFrom(t)
			if want := append([]byte{byte(0xB0 + i)}, payloads[i]...); !bytes.Equal(reply, want) {
				t.Fatalf("session %d round %d: reply = %q, want %q (a reply tagged for another session means datagrams are misrouted)",
					i, round, reply, want)
			}
			if !ip.Equal(targets[i].IP) || port != targets[i].Port {
				t.Fatalf("session %d round %d: the reply names %s, want its target %s",
					i, round, net.JoinHostPort(ip.String(), strconv.Itoa(port)), targets[i])
			}
		}
	}

	// The replies above must be the only ones. A reply delivered twice, or to
	// every session, in the last round has no later round to show it, so each
	// association is read once more, and the read has to run out of time.
	for i, session := range sessions {
		_ = session.socket.SetReadDeadline(time.Now().Add(surplusWait))
		buf := make([]byte, 65535)
		n, err := session.socket.Read(buf)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("session %d: a datagram beyond its own replies arrived: %x (%v)", i, buf[:n], err)
		}
	}

	ports := make([]int, count)
	for i, target := range targets {
		ports[i] = target.Port
	}
	lines := sessionLines(t, offset, ports)
	remotes := map[string]bool{}
	quarters := map[uint64]bool{}
	for i, target := range targets {
		got := lines[target.Port]
		if len(got) != 1 {
			t.Fatalf("session %d: the server log has %d session lines for port %d, want one", i, len(got), target.Port)
		}
		if !got[0].datagrams {
			t.Fatalf("session %d: the server set it up without datagrams", i)
		}
		remotes[got[0].remote] = true
		quarters[got[0].quarterStreamID] = true
	}
	if len(remotes) != 1 {
		t.Fatalf("the %d sessions came from %d client addresses, want one QUIC connection: %v", count, len(remotes), remotes)
	}
	if len(quarters) != count {
		t.Fatalf("the %d sessions have %d Quarter Stream IDs, want %d: %v", count, len(quarters), count, quarters)
	}
}

// A target on a port volto's default policy refuses: the server answers 403,
// and sing-box fails the SOCKS5 request rather than reporting a tunnel.
func TestDeniedTargetIsRefused(t *testing.T) {
	f := proxy(t)
	conn := socksGreet(t, f.inbound(t, tagPlain))
	code, _, _, err := socksRequest(conn, 0x01, "127.0.0.1", deniedPort)
	if err == nil && code == socksSucceeded {
		t.Fatalf("SOCKS5 CONNECT to port %d succeeded, want a refusal", deniedPort)
	}
	// sing-box names the status it was refused with; the SOCKS5 reply cannot.
	f.waitForLog(t, fmt.Sprintf("open connection to 127.0.0.1:%d using outbound/http[%s]: unexpected status: 403 Forbidden", deniedPort, tagPlain))
}

// An outbound without credentials draws the 407 challenge, and sing-box fails
// the SOCKS5 request. Skipped when the server under test has authentication
// disabled.
func TestMissingCredentialsAreChallenged(t *testing.T) {
	if os.Getenv(envUser) == "" {
		t.Skipf("%s is not set: the server under test has authentication disabled", envUser)
	}
	f := proxy(t)
	target := startTCPEcho(t, 0xC0, nil)
	conn := socksGreet(t, f.inbound(t, tagAnonymous))
	code, _, _, err := socksRequest(conn, 0x01, target.IP.String(), target.Port)
	if err == nil && code == socksSucceeded {
		t.Fatal("a CONNECT without credentials succeeded, want 407")
	}
	// sing-box reports a 407 in these words, not by the status line, and the
	// server log shows the 407 itself (log_id 3gmzhaq7, reason "no
	// credentials"), which serve.sh check permits.
	f.waitForLog(t, fmt.Sprintf("open connection to %s using outbound/http[%s]: authentication required", target, tagAnonymous))
}

// With the server's ECHConfigList, sing-box completes the handshake on the inner
// ClientHello and carries a UDP session, against a server with require_ech,
// which answers no client that does not offer ECH under its key.
func TestECHWithTheServersListIsAcceptedUnderRequireECH(t *testing.T) {
	target := startUDPEcho(t, 0xE0)
	session := associate(t, tagECH)
	payload := []byte("volto-singbox-over-ech")
	session.send(t, target, payload)
	if reply, want := session.receive(t), append([]byte{0xE0}, payload...); !bytes.Equal(reply, want) {
		t.Fatalf("reply = %q, want %q", reply, want)
	}
}

// The TCP path through the ECH server.
func TestTCPTunnelOverECH(t *testing.T) {
	target := startTCPEcho(t, 0xE1, nil)
	conn := dialTCP(t, tagECH, target.IP.String(), target.Port)
	roundTripTCP(t, conn, 0xE1, []byte("volto-singbox-tcp-over-ech"))
}
