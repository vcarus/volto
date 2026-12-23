package bauta

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

// The credentials the judge accepts.
const (
	username = "judge"
	password = "judge-password-not-a-secret"
)

// The config_id and the public_name of every ECH key here. The lists of two
// keys differ in the key alone, so the judge has to run HPKE to tell them
// apart.
const (
	echConfigID   = 7
	echPublicName = "public.example"
)

// judge is an HTTP/3 server made of quic-go and Go's crypto/tls that serves
// classic CONNECT (RFC 9114 section 4.4), and CONNECT-UDP (RFC 9298) through
// masque-go's proxy.
//
// It answers classic CONNECT in the order that section describes: it dials
// the target first, and answers 200 only once the target has connected, or
// 502 when the target refuses. A request without the right
// Proxy-Authorization is answered 407 before any dial.
type judge struct {
	// addr is the UDP address, kept across a restart.
	addr string
	// fingerprint is the SHA-256 of the certificate, in hex.
	fingerprint string
	// echList is the ECHConfigList of the judge's ECH key.
	echList []byte
	tls     *tls.Config
	// holdAnswer makes the judge read the tunnel's first bytes before it
	// dials and answers. A client that waits for the 200 before it sends is
	// then never answered. Atomic, because a test sets it while the judge
	// serves.
	holdAnswer atomic.Bool

	// template is the default template of RFC 9298 section 2 for j.addr.
	template *uritemplate.Template
	proxy    masque.Proxy
	// udpRequests counts the CONNECT-UDP requests served.
	udpRequests atomic.Int64
	// clientHellos counts the ClientHellos the judge has read, requests the
	// requests that reached ServeHTTP, proxyAuth the 407s it answered, and
	// badGateway the 502s. A failure test reads them to see that `bauta`
	// failed at the step the test is named for.
	clientHellos atomic.Int64
	requests     atomic.Int64
	proxyAuth    atomic.Int64
	badGateway   atomic.Int64
	// udpOpen counts the CONNECT-UDP requests that have not ended.
	udpOpen sync.WaitGroup

	server *http3.Server
	socket net.PacketConn

	mu sync.Mutex
	// seen is the TLS state of the connection of the last request.
	seen tls.ConnectionState
}

// startJudge starts a judge on a free loopback port and stops it when the
// test ends.
func startJudge(t *testing.T) *judge {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generating the certificate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating the certificate: %v", err)
	}
	fingerprint := sha256.Sum256(der)

	echKey, echList := newECHKey(t)
	j := &judge{
		addr:        "127.0.0.1:0",
		fingerprint: hex.EncodeToString(fingerprint[:]),
		echList:     echList,
		tls: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
			// No retry configs, so a client offering another key's list
			// has nothing to retry with.
			EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{echKey},
		},
	}
	// quic-go keeps a GetConfigForClient of the caller's, and a nil
	// configuration from it leaves the judge's own in use.
	j.tls.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		j.clientHellos.Add(1)
		return nil, nil
	}
	j.start(t)
	t.Cleanup(j.stop)
	return j
}

// start serves on j.addr.
func (j *judge) start(t *testing.T) {
	t.Helper()

	socket, err := net.ListenPacket("udp", j.addr)
	if err != nil {
		t.Fatalf("binding the judge to %s: %v", j.addr, err)
	}
	j.addr = socket.LocalAddr().String()
	j.socket = socket
	// `bauta` names the server by its SNI and its port.
	_, port, _ := net.SplitHostPort(j.addr)
	j.template = uritemplate.MustNew("https://localhost:" + port + "/.well-known/masque/udp/{target_host}/{target_port}/")
	j.server = &http3.Server{
		Handler:         j,
		TLSConfig:       http3.ConfigureTLSConfig(j.tls),
		EnableDatagrams: true,
	}
	go j.server.Serve(socket)
}

// stop closes every connection with CONNECTION_CLOSE, then the socket.
func (j *judge) stop() {
	_ = j.server.Close()
	_ = j.socket.Close()
}

// lastTLS returns the TLS state of the connection of the last request.
func (j *judge) lastTLS() tls.ConnectionState {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.seen
}

func (j *judge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	j.requests.Add(1)
	j.mu.Lock()
	j.seen = *r.TLS
	j.mu.Unlock()

	// quic-go sets Proto to the :protocol of an extended CONNECT.
	if r.Method != http.MethodConnect || r.Proto != "HTTP/3.0" && r.Proto != "connect-udp" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(username+":"+password)) {
		j.proxyAuth.Add(1)
		w.Header().Set("Proxy-Authenticate", `Basic realm="judge"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	if r.Proto == "connect-udp" {
		j.proxyUDP(w, r)
		return
	}
	// quic-go's request body reads the stream itself, with no buffer of its
	// own, so the relay below goes on where this read stops.
	var first []byte
	if j.holdAnswer.Load() {
		first = make([]byte, 1024)
		n, _ := r.Body.Read(first)
		first = first[:n]
	}
	target, err := net.DialTimeout("tcp", r.Host, timeout)
	if err != nil {
		j.badGateway.Add(1)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	_, _ = target.Write(first)
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	relay(w.(http3.HTTPStreamer).HTTPStream(), target.(*net.TCPConn))
}

// proxyUDP serves a CONNECT-UDP request with masque-go's proxy. The proxy
// answers 200 once it has a UDP socket for the target, and returns once the
// request stream has ended. The writer it gets sends that 200 at once (see
// statusFlusher).
func (j *judge) proxyUDP(w http.ResponseWriter, r *http.Request) {
	j.udpRequests.Add(1)
	j.udpOpen.Add(1)
	defer j.udpOpen.Done()

	parsed, err := masque.ParseProxyRequest(r, j.template)
	if err != nil {
		w.WriteHeader(err.(*masque.ProxyRequestParseError).HTTPStatus)
		return
	}
	_ = j.proxy.Proxy(r.Context(), statusFlusher{w}, parsed)
}

// statusFlusher passes masque-go's proxy the judge's response writer, and
// sends the status as soon as the proxy sets it. quic-go v0.66.0 keeps a final
// status in its buffer until the first write or flush, and masque-go v0.6.0
// does neither while it proxies, so without this the 200 would reach the
// client only when the request ends. `bauta` sends its payloads as DATAGRAM
// capsules until the 200 has come, and masque-go discards every capsule, so
// without the 200 no payload would reach a target.
type statusFlusher struct{ http.ResponseWriter }

func (w statusFlusher) WriteHeader(status int) {
	w.ResponseWriter.WriteHeader(status)
	w.ResponseWriter.(http.Flusher).Flush()
}

// HTTPStream gives masque-go the request stream, as the writer it wraps does.
func (w statusFlusher) HTTPStream() *http3.Stream {
	return w.ResponseWriter.(http3.HTTPStreamer).HTTPStream()
}

// relay copies both directions until both have ended. The end of one
// direction is passed on as a clean end.
func relay(stream *http3.Stream, target *net.TCPConn) {
	up := make(chan struct{})
	go func() {
		_, _ = io.Copy(target, stream)
		_ = target.CloseWrite()
		close(up)
	}()
	_, _ = io.Copy(stream, target)
	_ = stream.Close()
	<-up
	_ = target.Close()
}

// newECHKey generates an ECH key and returns it with its ECHConfigList, in
// the layout of RFC 9849 section 4. The KEM is DHKEM(X25519, HKDF-SHA256),
// as in the keys `volto ech-keygen` writes, with HKDF-SHA256 and AES-128-GCM.
func newECHKey(t *testing.T) (tls.EncryptedClientHelloKey, []byte) {
	t.Helper()

	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating an ECH key: %v", err)
	}
	public := private.PublicKey().Bytes()

	contents := []byte{echConfigID}
	contents = binary.BigEndian.AppendUint16(contents, 0x0020) // KEM: DHKEM(X25519, HKDF-SHA256)
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(public)))
	contents = append(contents, public...)
	contents = binary.BigEndian.AppendUint16(contents, 4)      // one cipher suite:
	contents = binary.BigEndian.AppendUint16(contents, 0x0001) // KDF HKDF-SHA256
	contents = binary.BigEndian.AppendUint16(contents, 0x0001) // AEAD AES-128-GCM
	contents = append(contents, 0, byte(len(echPublicName)))   // maximum_name_length, public_name
	contents = append(contents, echPublicName...)
	contents = binary.BigEndian.AppendUint16(contents, 0) // no extensions

	config := binary.BigEndian.AppendUint16(nil, 0xfe0d) // version
	config = binary.BigEndian.AppendUint16(config, uint16(len(contents)))
	config = append(config, contents...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(config)))
	list = append(list, config...)

	return tls.EncryptedClientHelloKey{Config: config, PrivateKey: private.Bytes()}, list
}
