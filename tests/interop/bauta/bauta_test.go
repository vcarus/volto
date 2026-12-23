// Package bauta drives the `bauta` binary, this crate's client, against a
// server made of other people's code.
//
// Every other test of `bauta` runs it against volto, which shares its HTTP/3
// and its TLS. Here the server is the judge in judge_test.go: quic-go's HTTP/3
// and Go's crypto/tls, serving classic CONNECT in the order RFC 9114 section
// 4.4 describes, with the 200 sent only after the target has connected, and
// CONNECT-UDP through masque-go's proxy. The UDP cases are in udp_test.go.
// `bauta` answers its SOCKS5 client before the server answers. In the
// early-bytes case the judge holds its answer until those first bytes have
// arrived, so the case fails if `bauta` waits for the 200.
//
// Each test starts a judge, writes a configuration file pinned to the judge's
// certificate, runs the binary that VOLTO_BAUTA names, and speaks SOCKS5 to
// it. The judge and the targets live in the test process; nothing outside
// loopback is used.
package bauta

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
)

// listen runs serve on each connection a loopback TCP listener accepts, and
// returns the listener's address. The listener closes when the test ends.
func listen(t *testing.T, serve func(*net.TCPConn)) netip.AddrPort {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("binding a target: %v", err)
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
				serve(conn.(*net.TCPConn))
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).AddrPort()
}

// echo sends back what it reads, and ends its side at the client's end.
func echo(conn *net.TCPConn) {
	_, _ = io.Copy(conn, conn)
	_ = conn.CloseWrite()
}

// refusing returns a loopback address where nothing listens.
func refusing(t *testing.T) netip.AddrPort {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("binding a port to free: %v", err)
	}
	_ = listener.Close()
	return listener.Addr().(*net.TCPAddr).AddrPort()
}

// random returns n random bytes.
func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// roundTrip writes payload to conn and checks that the same bytes come back.
func roundTrip(t *testing.T, conn *net.TCPConn, payload []byte) {
	t.Helper()

	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("writing %d bytes: %v", len(payload), err)
	}
	back := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, back); err != nil {
		t.Fatalf("reading the echo of %d bytes: %v", len(payload), err)
	}
	if !bytes.Equal(back, payload) {
		t.Fatalf("the echo differs from the %d bytes sent", len(payload))
	}
}

// open opens a tunnel through proxy to target and checks the SOCKS5 answer
// is success.
func open(t *testing.T, proxy string, target netip.AddrPort) *net.TCPConn {
	t.Helper()

	conn, reply := socks5(t, proxy, target)
	if reply != succeeded {
		t.Fatalf("SOCKS5 reply = %d, want success", reply)
	}
	return conn
}

// finish ends the client's side of conn and checks that the tunnel then ends
// cleanly with nothing more to read.
func finish(t *testing.T, conn *net.TCPConn) {
	t.Helper()

	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("ending the client's side: %v", err)
	}
	if rest, err := io.ReadAll(conn); err != nil || len(rest) != 0 {
		t.Fatalf("after the client's end: %d more bytes, error %v; want a clean end", len(rest), err)
	}
}

// assertReset checks that the next read on conn fails with a reset.
func assertReset(t *testing.T, conn *net.TCPConn) {
	t.Helper()

	n, err := conn.Read(make([]byte, 64))
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("read = %d bytes, error %v; want a reset", n, err)
	}
}

// The first bytes go out right after the SOCKS5 answer, and the judge holds
// its 200 until they have arrived, so they are sent before the answer. The
// echo comes back, and the client's end reaches the target as a clean end.
func TestEarlyBytesAreEchoedAndTheEndReachesTheTarget(t *testing.T) {
	j := startJudge(t)
	j.holdAnswer.Store(true)
	ended := make(chan error, 1)
	target := listen(t, func(conn *net.TCPConn) {
		_, err := io.Copy(conn, conn)
		ended <- err
		_ = conn.CloseWrite()
	})
	proxy := startBauta(t, j.config())

	conn := open(t, proxy, target)
	roundTrip(t, conn, []byte("first bytes"))
	roundTrip(t, conn, []byte("second bytes"))
	finish(t, conn)
	if err := <-ended; err != nil {
		t.Fatalf("the target read %v, want a clean end", err)
	}
}

// 8 MiB down and 2 MiB up through one tunnel at the same time arrive whole,
// which needs flow control to work against quic-go in both directions.
func TestBulkTransferBothWays(t *testing.T) {
	j := startJudge(t)
	up, down := random(2<<20), random(8<<20)
	received := make(chan [sha256.Size]byte, 1)
	target := listen(t, func(conn *net.TCPConn) {
		sent := make(chan struct{})
		go func() {
			_, _ = conn.Write(down)
			_ = conn.CloseWrite()
			close(sent)
		}()
		hash := sha256.New()
		_, _ = io.Copy(hash, conn)
		received <- [sha256.Size]byte(hash.Sum(nil))
		<-sent
	})
	proxy := startBauta(t, j.config())

	conn := open(t, proxy, target)
	writeErr := make(chan error, 1)
	go func() {
		if _, err := conn.Write(up); err != nil {
			writeErr <- fmt.Errorf("writing %d bytes up: %w", len(up), err)
			return
		}
		if err := conn.CloseWrite(); err != nil {
			writeErr <- fmt.Errorf("ending the upload: %w", err)
			return
		}
		writeErr <- nil
	}()
	hash := sha256.New()
	if n, err := io.Copy(hash, conn); err != nil || n != int64(len(down)) {
		t.Fatalf("read %d bytes down (%v), want %d and a clean end", n, err, len(down))
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	if [sha256.Size]byte(hash.Sum(nil)) != sha256.Sum256(down) {
		t.Fatal("the bytes down differ from what the target sent")
	}
	if <-received != sha256.Sum256(up) {
		t.Fatal("the bytes the target received differ from what was sent up")
	}
}

// Several tunnels open at once on one connection each get their own bytes
// back. Every tunnel is written to before any is read.
func TestConcurrentTunnelsDoNotCross(t *testing.T) {
	j := startJudge(t)
	target := listen(t, echo)
	proxy := startBauta(t, j.config())

	conns := make([]*net.TCPConn, 4)
	for i := range conns {
		conns[i] = open(t, proxy, target)
	}
	for round := range 8 {
		payloads := make([][]byte, len(conns))
		for i, conn := range conns {
			payloads[i] = append([]byte(fmt.Sprintf("tunnel %d round %d ", i, round)), random(16<<10)...)
			if _, err := conn.Write(payloads[i]); err != nil {
				t.Fatalf("tunnel %d: writing: %v", i, err)
			}
		}
		for i, conn := range conns {
			back := make([]byte, len(payloads[i]))
			if _, err := io.ReadFull(conn, back); err != nil {
				t.Fatalf("tunnel %d round %d: reading: %v", i, round, err)
			}
			if !bytes.Equal(back, payloads[i]) {
				t.Fatalf("tunnel %d round %d: the echo differs from what this tunnel sent", i, round)
			}
		}
	}
	for _, conn := range conns {
		finish(t, conn)
	}
}

// With a wrong password the SOCKS5 answer is success, because it is sent
// before the judge's 407, and the socket is then reset.
func TestWrongPasswordResetsTheSocket(t *testing.T) {
	j := startJudge(t)
	config := j.config()
	config.password = "wrong"
	proxy := startBauta(t, config)

	conn := open(t, proxy, listen(t, echo))
	assertReset(t, conn)
	if n := j.proxyAuth.Load(); n < 1 {
		t.Fatalf("the judge answered %d 407s, want the reset to follow one", n)
	}
}

// A target that refuses gets a 502 from the judge. The SOCKS5 answer is
// success, because it is sent before the 502, and the socket is then reset.
func TestRefusingTargetResetsTheSocket(t *testing.T) {
	j := startJudge(t)
	proxy := startBauta(t, j.config())

	conn := open(t, proxy, refusing(t))
	assertReset(t, conn)
	if n := j.badGateway.Load(); n < 1 {
		t.Fatalf("the judge answered %d 502s, want the reset to follow one", n)
	}
}

// A fingerprint that is not the judge's certificate's fails the handshake,
// and the SOCKS5 answer is a failure.
func TestWrongFingerprintIsASOCKS5Failure(t *testing.T) {
	j := startJudge(t)
	config := j.config()
	config.fingerprint = fmt.Sprintf("%064x", 0)
	proxy := startBauta(t, config)

	if _, reply := socks5(t, proxy, listen(t, echo)); reply == succeeded {
		t.Fatal("SOCKS5 reply = success, want a failure")
	}
	assertFailedInTheHandshake(t, j)
}

// assertFailedInTheHandshake checks that `bauta` reached the judge and sent
// no request: the judge read a ClientHello and served nothing.
func assertFailedInTheHandshake(t *testing.T, j *judge) {
	t.Helper()

	if hellos, requests := j.clientHellos.Load(), j.requests.Load(); hellos < 1 || requests != 0 {
		t.Fatalf("the judge read %d ClientHellos and served %d requests, want at least one and none", hellos, requests)
	}
}

// After the judge is stopped and started again on the same port, the next
// request opens a new connection and works.
func TestRestartedJudgeIsReachedAgain(t *testing.T) {
	j := startJudge(t)
	target := listen(t, echo)
	proxy := startBauta(t, j.config())

	conn := open(t, proxy, target)
	roundTrip(t, conn, []byte("before"))
	finish(t, conn)

	j.stop()
	j.start(t)

	conn = open(t, proxy, target)
	roundTrip(t, conn, []byte("after"))
	finish(t, conn)
}

// During the judge's graceful shutdown the open tunnel goes on and ends
// cleanly, the shutdown returns, and after a restart on the same port a new
// request works.
//
// quic-go sends the GOAWAY from a goroutine of its own, so the round trip
// after the shutdown starts may pass before the GOAWAY reaches `bauta`.
// quic-go's shutdown returns only once the client has closed the connection.
func TestGracefulShutdownLetsTheOpenTunnelFinish(t *testing.T) {
	j := startJudge(t)
	target := listen(t, echo)
	proxy := startBauta(t, j.config())

	conn := open(t, proxy, target)
	roundTrip(t, conn, []byte("before"))

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	shutdown := make(chan error, 1)
	go func() { shutdown <- j.server.Shutdown(ctx) }()

	roundTrip(t, conn, []byte("during"))
	finish(t, conn)
	if err := <-shutdown; err != nil {
		t.Fatalf("the graceful shutdown ended with %v, want it to return once bauta closes the connection", err)
	}

	j.stop()
	j.start(t)
	conn = open(t, proxy, target)
	roundTrip(t, conn, []byte("after"))
	finish(t, conn)
}

// With the judge's ECHConfigList the handshake completes, the judge sees ECH
// accepted, and the tunnel works. This is the only check of `bauta`'s ECH
// against an implementation other than this crate's.
func TestECHWithTheJudgesListIsAccepted(t *testing.T) {
	j := startJudge(t)
	config := j.config()
	config.echList = j.echList
	proxy := startBauta(t, config)

	conn := open(t, proxy, listen(t, echo))
	roundTrip(t, conn, []byte("over ECH"))
	finish(t, conn)
	if !j.lastTLS().ECHAccepted {
		t.Fatal("the judge did not accept ECH")
	}
}

// With the ECHConfigList of a key the judge does not hold, the judge goes on
// without ECH, `bauta` refuses to continue, and the SOCKS5 answer is a
// failure.
func TestECHWithAnotherKeyIsASOCKS5Failure(t *testing.T) {
	j := startJudge(t)
	_, other := newECHKey(t)
	config := j.config()
	config.echList = other
	proxy := startBauta(t, config)

	if _, reply := socks5(t, proxy, listen(t, echo)); reply == succeeded {
		t.Fatal("SOCKS5 reply = success, want a failure")
	}
	assertFailedInTheHandshake(t, j)
}

// The key exchange group the judge saw is a post-quantum hybrid.
func TestKeyExchangeIsAPostQuantumHybrid(t *testing.T) {
	j := startJudge(t)
	proxy := startBauta(t, j.config())

	conn := open(t, proxy, listen(t, echo))
	roundTrip(t, conn, []byte("hybrid"))
	finish(t, conn)
	switch group := j.lastTLS().CurveID; group {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		t.Logf("group: %s", group)
	default:
		t.Fatalf("group = %s, want a post-quantum hybrid", group)
	}
}
