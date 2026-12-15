package bauta

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// resend is how long exchange waits for a reply before it sends again.
// `bauta` sends every payload to a new target as a DATAGRAM capsule on the
// request stream until the judge's 200 has arrived, and masque-go v0.6.0
// discards every capsule it reads. So the first payload to a new target never
// comes back, and the one sent again after the 200 goes as a QUIC datagram. A
// reply on loopback comes far sooner than resend, so a payload is sent again
// only when it was lost.
const resend = time.Second

// echoUDP binds a loopback UDP socket that sends each datagram back to its
// sender, and returns its address. The socket closes when the test ends.
func echoUDP(t *testing.T) netip.AddrPort {
	t.Helper()

	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("binding a UDP target: %v", err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	go func() {
		datagram := make([]byte, 2048)
		for {
			n, from, err := socket.ReadFrom(datagram)
			if err != nil {
				return
			}
			_, _ = socket.WriteTo(datagram[:n], from)
		}
	}()
	return socket.LocalAddr().(*net.UDPAddr).AddrPort()
}

// exchange sends payload to target through a until the same payload comes
// back, and returns the payloads that came back before it. Every reply must
// name target in its header.
func (a association) exchange(t *testing.T, target netip.AddrPort, payload []byte) [][]byte {
	t.Helper()

	var before [][]byte
	for end := time.Now().Add(timeout); time.Now().Before(end); {
		a.send(t, target, payload)
		for {
			from, reply, ok := a.receive(t, time.Now().Add(resend))
			if !ok {
				break
			}
			if from != target {
				t.Fatalf("a reply names %s, want %s", from, target)
			}
			if bytes.Equal(reply, payload) {
				return before
			}
			before = append(before, reply)
		}
	}
	t.Fatalf("%q sent to %s did not come back", payload, target)
	return nil
}

// A datagram to an echo target comes back with a header that names the
// target.
func TestUDPDatagramComesBackFromItsTarget(t *testing.T) {
	j := startJudge(t)
	target := echoUDP(t)
	a := associate(t, startBauta(t, j.config()))

	a.exchange(t, target, []byte("one datagram"))
}

// Two associations at once, each with the same two targets, get only their
// own replies. Each payload names its association and its target, and both
// associations send a burst on both of their flows before any reply is read.
// This is the client's side of the cross-talk baseline, judged by masque-go.
func TestUDPFlowsDoNotCross(t *testing.T) {
	j := startJudge(t)
	targets := []netip.AddrPort{echoUDP(t), echoUDP(t)}
	proxy := startBauta(t, j.config())
	associations := []association{associate(t, proxy), associate(t, proxy)}
	name := func(a, i int) string { return fmt.Sprintf("association %d target %d ", a, i) }

	// One exchange on each flow first, so that the judge is proxying every
	// flow before the burst.
	for a, association := range associations {
		for i, target := range targets {
			association.exchange(t, target, []byte(name(a, i)+"first"))
		}
	}
	const burst = 8
	for k := range burst {
		for a, association := range associations {
			for i, target := range targets {
				association.send(t, target, []byte(name(a, i)+fmt.Sprint(k)))
			}
		}
	}
	for a, association := range associations {
		pending := map[string]bool{}
		for i := range targets {
			for k := range burst {
				pending[name(a, i)+fmt.Sprint(k)] = true
			}
		}
		for len(pending) > 0 {
			from, payload, ok := association.receive(t, time.Now().Add(timeout))
			if !ok {
				t.Fatalf("association %d: %d payloads did not come back", a, len(pending))
			}
			// A second reply to a resent first payload is the flow's own.
			i := slices.Index(targets, from)
			if i < 0 || !strings.HasPrefix(string(payload), name(a, i)) {
				t.Fatalf("association %d: %q came back from %s, want only its own payloads", a, payload, from)
			}
			delete(pending, string(payload))
		}
	}
}

// Several payloads sent at once to a new target all go out before the judge
// has answered, so `bauta` sends each as a DATAGRAM capsule on the request
// stream, and masque-go discards each one it reads (see
// TestUDPPayloadInACapsuleIsDiscardedAndTheFlowGoesOn for the log line). Every
// early payload is accounted for: it came back once, or the judge discarded a
// capsule for it. A payload can come back only if it left after the 200, which
// on loopback is not expected, and the case logs how many did. The flow then
// carries a datagram on the same request.
func TestUDPEarlyPayloadsGoAsCapsulesAndComeBackAtMostOnce(t *testing.T) {
	logged := &lockedBuffer{}
	previous := log.Writer()
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(previous) })

	j := startJudge(t)
	target := echoUDP(t)
	a := associate(t, startBauta(t, j.config()))

	const early = 8
	sent := map[string]bool{}
	for k := range early {
		payload := fmt.Sprintf("early %d", k)
		sent[payload] = true
		a.send(t, target, []byte(payload))
	}
	before := a.exchange(t, target, []byte("after"))
	for _, payload := range before {
		if !sent[string(payload)] {
			t.Fatalf("%q came back, which was not sent or came back before", payload)
		}
		delete(sent, string(payload))
	}
	t.Logf("%d of %d early payloads came back", len(before), early)
	if n := j.udpRequests.Load(); n != 1 {
		t.Fatalf("the judge served %d CONNECT-UDP requests, want 1", n)
	}
	// The first send of "after" may be a discarded capsule too, so this is at
	// least, not exactly.
	discarded := early - len(before)
	waitForDiscards(t, logged, discarded)
}

// masque-go answers 200 for a loopback port where nothing listens, because
// connecting a UDP socket sends nothing. Datagrams to that port draw no reply,
// and another target in the same association works. The first payload to that
// port goes before the 200 as a capsule, which masque-go discards, so a second
// one goes after the echo has answered once.
func TestUDPUnreachableTargetLeavesTheAssociationWorking(t *testing.T) {
	j := startJudge(t)
	target := echoUDP(t)
	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("binding a port to free: %v", err)
	}
	_ = closed.Close()
	a := associate(t, startBauta(t, j.config()))

	for _, payload := range []string{"first", "second"} {
		a.send(t, closed.LocalAddr().(*net.UDPAddr).AddrPort(), []byte("to nobody"))
		a.exchange(t, target, []byte(payload))
	}
}

// When the association's TCP connection closes, `bauta` ends the request of
// each of its flows, and the judge sees every request stream end.
func TestUDPAssociationEndsWithItsTCPConnection(t *testing.T) {
	j := startJudge(t)
	a := associate(t, startBauta(t, j.config()))
	for i, target := range []netip.AddrPort{echoUDP(t), echoUDP(t)} {
		a.exchange(t, target, fmt.Appendf(nil, "target %d", i))
	}
	if n := j.udpRequests.Load(); n != 2 {
		t.Fatalf("the judge served %d CONNECT-UDP requests, want 2", n)
	}

	_ = a.control.Close()
	ended := make(chan struct{})
	go func() {
		j.udpOpen.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(timeout):
		t.Fatal("the judge's CONNECT-UDP requests did not end after the TCP connection closed")
	}
}

// A payload of 1500 bytes does not fit in a QUIC datagram, because the
// judge's quic-go announces a maximum UDP payload of 1452 bytes, so `bauta`
// sends it as a DATAGRAM capsule on the request stream even after the 200.
// masque-go's proxy reads every capsule a client sends and discards it. So the
// payload draws no reply, and the request goes on: a small datagram to the
// same target then comes back.
//
// masque-go v0.6.0 writes "skipping capsule of type %d" to the standard logger
// for each capsule it discards, and that line is what shows the payload
// reached the judge as a capsule. The flow is opened first by an exchange,
// whose first send goes before the 200 as a capsule and is discarded too; its
// line is written before the resend a second later comes back, so the large
// payload's line is the one after the count read then. The capsule travels on
// the stream and the small payload in a datagram, so their order is not fixed
// and the log is polled. The logger is the package's, which is safe to
// redirect because the tests here do not run in parallel.
func TestUDPPayloadInACapsuleIsDiscardedAndTheFlowGoesOn(t *testing.T) {
	logged := &lockedBuffer{}
	previous := log.Writer()
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(previous) })

	j := startJudge(t)
	target := echoUDP(t)
	a := associate(t, startBauta(t, j.config()))

	a.exchange(t, target, []byte("open"))
	opened := discards(logged)
	a.send(t, target, random(1500))
	if before := a.exchange(t, target, []byte("small")); len(before) != 0 {
		t.Fatalf("%d payloads came back before the small one, want none", len(before))
	}
	if n := j.udpRequests.Load(); n != 1 {
		t.Fatalf("the judge served %d CONNECT-UDP requests, want 1", n)
	}
	waitForDiscards(t, logged, opened+1)
}

// discards is how many DATAGRAM capsules masque-go has logged as discarded.
func discards(logged *lockedBuffer) int {
	return strings.Count(logged.String(), "skipping capsule of type 0")
}

// waitForDiscards waits until masque-go has logged at least want discarded
// DATAGRAM capsules. The judge reads the request stream on its own, so the
// lines can come after the replies the test waited for.
func waitForDiscards(t *testing.T, logged *lockedBuffer, want int) {
	t.Helper()
	for end := time.Now().Add(timeout); discards(logged) < want; {
		if time.Now().After(end) {
			t.Fatalf("the judge discarded %d DATAGRAM capsules from bauta, want at least %d; masque-go logged:\n%s", discards(logged), want, logged.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// lockedBuffer is a bytes.Buffer that a logger and a test can share.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
