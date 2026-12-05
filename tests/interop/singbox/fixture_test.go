package singbox

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fixture is the running sing-box process and the SOCKS5 address of each
// inbound it serves.
type fixture struct {
	cmd *exec.Cmd
	log *syncBuffer
	// work is the temporary directory that holds the binary and its
	// configuration, removed once the process has exited.
	work string
	// SOCKS5 address per outbound tag. A tag is absent when the environment
	// does not supply what its outbound needs.
	inbounds map[string]string
	// Why the ECH outbound is absent, when it is.
	echMissing string
	exited     chan struct{}
}

var (
	setupOnce sync.Once
	running   *fixture
	setupErr  error
)

// TestMain stops sing-box after the last test, and prints its log when a test
// failed: the log is the client half of a failure, where volto's log is the
// server half.
func TestMain(m *testing.M) {
	code := m.Run()
	if running != nil {
		_ = running.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-running.exited:
		case <-time.After(5 * time.Second):
			_ = running.cmd.Process.Kill()
			<-running.exited
		}
		if code != 0 {
			fmt.Fprintf(os.Stderr, "--- sing-box log ---\n%s--- end of sing-box log ---\n", running.log.String())
		}
		_ = os.RemoveAll(running.work)
	}
	os.Exit(code)
}

// proxy returns the running sing-box, building and starting it on the first
// call. A missing variable fails the test that needs it, as in the masque-go
// suite.
func proxy(t *testing.T) *fixture {
	t.Helper()
	if os.Getenv(envAddr) == "" {
		t.Fatalf("%s is not set: this suite tests a server started by CI, it does not start one", envAddr)
	}
	if os.Getenv(envCert) == "" {
		t.Fatalf("%s is not set: the server certificate has to be trusted explicitly", envCert)
	}
	setupOnce.Do(func() { running, setupErr = start() })
	if setupErr != nil {
		t.Fatalf("starting sing-box: %v", setupErr)
	}
	return running
}

// inbound returns the SOCKS5 address that routes to the outbound tag.
func (f *fixture) inbound(t *testing.T, tag string) string {
	t.Helper()
	addr, ok := f.inbounds[tag]
	if !ok {
		switch tag {
		case tagECH:
			t.Fatal(f.echMissing)
		default:
			t.Fatalf("no inbound for %s", tag)
		}
	}
	return addr
}

// waitForLog waits until sing-box's log holds text, and fails the test when it
// does not within a few seconds. A refusal reaches the SOCKS5 client before
// sing-box has finished logging it.
func (f *fixture) waitForLog(t *testing.T, text string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(f.log.String(), text) {
		if time.Now().After(deadline) {
			t.Fatalf("sing-box did not log %q", text)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// sni is the name sent to the server and the name in its certificate.
func sni() string {
	if name := os.Getenv(envSNI); name != "" {
		return name
	}
	return "localhost"
}

// certificateSHA256 is the base64 SHA-256 of the DER certificate in VOLTO_CERT,
// the value of sing-box's `certificate_sha256`.
func certificateSHA256() (string, error) {
	path := os.Getenv(envCert)
	text, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading %s = %q: %w", envCert, path, err)
	}
	block, _ := pem.Decode(text)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("%s = %q contains no PEM certificate", envCert, path)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", fmt.Errorf("%s = %q: %w", envCert, path, err)
	}
	sum := sha256.Sum256(block.Bytes)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

// The outbound, in the shape script/install-selfsigned.sh prints it, plus the
// tag. sing-box refuses an unknown field, so a renamed field fails the run.
type httpOutbound struct {
	Type                   string     `json:"type"`
	Tag                    string     `json:"tag"`
	Server                 string     `json:"server"`
	ServerPort             int        `json:"server_port"`
	Version                int        `json:"version"`
	DisableVersionFallback bool       `json:"disable_version_fallback"`
	Username               string     `json:"username,omitempty"`
	Password               string     `json:"password,omitempty"`
	TLS                    tlsOptions `json:"tls"`
}

type tlsOptions struct {
	Enabled           bool        `json:"enabled"`
	ServerName        string      `json:"server_name"`
	CertificateSHA256 []string    `json:"certificate_sha256"`
	ECH               *echOptions `json:"ech,omitempty"`
}

type echOptions struct {
	Enabled bool `json:"enabled"`
	// The lines of a PEM block around the ECHConfigList. sing-box joins them
	// with newlines and decodes the result as PEM.
	Config []string `json:"config"`
}

// echPEMLines wraps an ECHConfigList given in base64 into the lines sing-box's
// `ech.config` takes, in the form the installer prints.
func echPEMLines(list string) []string {
	return []string{"-----BEGIN ECH CONFIGS-----", list, "-----END ECH CONFIGS-----"}
}

// newOutbound is the outbound for the volto server at addr.
func newOutbound(tag, addr, user, password, pin string) (httpOutbound, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return httpOutbound{}, fmt.Errorf("server address %q is not host:port: %w", addr, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return httpOutbound{}, fmt.Errorf("server address %q: %w", addr, err)
	}
	return httpOutbound{
		Type:       "http",
		Tag:        tag,
		Server:     host,
		ServerPort: port,
		Version:    3,
		// volto serves HTTP/3 alone, so a fallback to HTTP/2 or HTTP/1.1 over
		// TCP could only hide a failure of the HTTP/3 path this suite tests.
		DisableVersionFallback: true,
		Username:               user,
		Password:               password,
		TLS: tlsOptions{
			Enabled:           true,
			ServerName:        sni(),
			CertificateSHA256: []string{pin},
		},
	}, nil
}

// freePort returns a loopback port that is free for both TCP and UDP at the
// moment of the call. The SOCKS5 inbound listens on both. The sockets close
// before sing-box binds, so another process could take the port in between;
// sing-box then exits and the wait reports it.
func freePort() (int, error) {
	for range 32 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := listener.Addr().(*net.TCPAddr).Port
		packet, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		_ = listener.Close()
		if err == nil {
			_ = packet.Close()
			return port, nil
		}
	}
	return 0, errors.New("no loopback port free for both TCP and UDP")
}

// start builds sing-box, writes its configuration and starts it, then waits
// until every SOCKS5 inbound accepts. On an error no process is left running,
// and the temporary directory is removed.
func start() (_ *fixture, err error) {
	work, err := os.MkdirTemp("", "volto-singbox-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(work)
		}
	}()
	binary := filepath.Join(work, "sing-box")
	// `with_quic` is the build tag that includes HTTP/3. The official release
	// builds carry it as well.
	build := exec.Command("go", "build", "-tags", "with_quic", "-o", binary, singBoxPackage)
	if output, err := build.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("go build %s: %v\n%s", singBoxPackage, err, output)
	}

	pin, err := certificateSHA256()
	if err != nil {
		return nil, err
	}
	user, password := os.Getenv(envUser), os.Getenv(envPassword)

	f := &fixture{log: &syncBuffer{}, work: work, inbounds: map[string]string{}, exited: make(chan struct{})}
	var outbounds []httpOutbound

	plain, err := newOutbound(tagPlain, os.Getenv(envAddr), user, password, pin)
	if err != nil {
		return nil, err
	}
	outbounds = append(outbounds, plain)

	switch echAddr, echList := os.Getenv(envECHAddr), os.Getenv(envECHConfig); {
	case echAddr == "":
		f.echMissing = fmt.Sprintf("%s is not set: this suite tests a server started by CI, it does not start one", envECHAddr)
	case echList == "":
		f.echMissing = fmt.Sprintf("%s is not set", envECHConfig)
	default:
		if _, err := base64.StdEncoding.DecodeString(echList); err != nil {
			f.echMissing = fmt.Sprintf("%s is not base64: %v", envECHConfig, err)
			break
		}
		ech, err := newOutbound(tagECH, echAddr, user, password, pin)
		if err != nil {
			return nil, err
		}
		ech.TLS.ECH = &echOptions{Enabled: true, Config: echPEMLines(echList)}
		outbounds = append(outbounds, ech)
	}

	// An outbound with no username, for the 407 test. Only when the server
	// has authentication on.
	if user != "" {
		anonymous, err := newOutbound(tagAnonymous, os.Getenv(envAddr), "", "", pin)
		if err != nil {
			return nil, err
		}
		outbounds = append(outbounds, anonymous)
	}

	var inbounds, rules []map[string]any
	for _, outbound := range outbounds {
		port, err := freePort()
		if err != nil {
			return nil, err
		}
		inboundTag := "in-" + outbound.Tag
		inbounds = append(inbounds, map[string]any{
			"type":        "socks",
			"tag":         inboundTag,
			"listen":      "127.0.0.1",
			"listen_port": port,
		})
		rules = append(rules, map[string]any{
			"inbound":  []string{inboundTag},
			"outbound": outbound.Tag,
		})
		f.inbounds[outbound.Tag] = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	}

	config, err := json.MarshalIndent(map[string]any{
		"log":       map[string]any{"level": "debug", "timestamp": true},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     map[string]any{"rules": rules, "final": tagPlain},
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	configPath := filepath.Join(work, "config.json")
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		return nil, err
	}

	f.cmd = exec.Command(binary, "run", "-c", configPath)
	f.cmd.Stdout = f.log
	f.cmd.Stderr = f.log
	if err := f.cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		_ = f.cmd.Wait()
		close(f.exited)
	}()

	deadline := time.Now().Add(startTimeout)
	for _, addr := range f.inbounds {
		for {
			conn, err := net.DialTimeout("tcp", addr, time.Second)
			if err == nil {
				_ = conn.Close()
				break
			}
			select {
			case <-f.exited:
				return nil, fmt.Errorf("sing-box exited during startup:\n%s", f.log.String())
			default:
			}
			if time.Now().After(deadline) {
				_ = f.cmd.Process.Kill()
				<-f.exited
				return nil, fmt.Errorf("sing-box did not open %s within %s:\n%s", addr, startTimeout, f.log.String())
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return f, nil
}

// syncBuffer is a bytes.Buffer that sing-box's output and the tests can share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
