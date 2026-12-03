package bauta

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// envBinary names the environment variable that holds the path of the
// `bauta` binary under test.
const envBinary = "VOLTO_BAUTA"

// The SOCKS5 reply code for success (RFC 1928 section 6).
const succeeded = 0

// timeout bounds each tunnel and each wait. Everything here is on loopback.
const timeout = 30 * time.Second

// listening finds the SOCKS5 address in the line `bauta` logs once its
// listener is bound.
var listening = regexp.MustCompile(`bauta is listening for SOCKS5 clients.* listen=(\S+)`)

// bautaConfig is what a test sets in `bauta`'s configuration file.
type bautaConfig struct {
	server      string
	fingerprint string
	password    string
	// echList is an ECHConfigList, or nil for none.
	echList []byte
}

// config returns a configuration that is right for j, without ECH.
func (j *judge) config() bautaConfig {
	return bautaConfig{server: j.addr, fingerprint: j.fingerprint, password: password}
}

// String renders the file, with a SOCKS5 listener on a free loopback port.
func (c bautaConfig) String() string {
	ech := ""
	if c.echList != nil {
		ech = fmt.Sprintf("ech_config = %q\n", base64.StdEncoding.EncodeToString(c.echList))
	}
	return fmt.Sprintf(`[server]
address = %q
sni = "localhost"
certificate_sha256 = %q
%s
[auth]
username = %q
password = %q

[socks5]
listen = "127.0.0.1:0"

[log]
level = "debug"
`, c.server, c.fingerprint, ech, username, c.password)
}

// startBauta runs the `bauta` binary with config, and returns the address of
// its SOCKS5 listener. The process is killed when the test ends, and its log
// is printed if the test failed.
func startBauta(t *testing.T, config bautaConfig) string {
	t.Helper()

	binary := os.Getenv(envBinary)
	if binary == "" {
		t.Fatalf("%s is not set: build bauta with `cargo build` and set %s to target/debug/bauta", envBinary, envBinary)
	}
	path := filepath.Join(t.TempDir(), "bauta.toml")
	if err := os.WriteFile(path, []byte(config.String()), 0o600); err != nil {
		t.Fatalf("writing the configuration: %v", err)
	}

	cmd := exec.Command(binary, "--config", path)
	// The log is plain text only without colour.
	cmd.Env = []string{"NO_COLOR=1"}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("a pipe for bauta's output: %v", err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %s: %v", binary, err)
	}

	// The log is read to its end, which comes when the process exits.
	address := make(chan string, 1)
	var log strings.Builder
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		lines := bufio.NewScanner(output)
		for lines.Scan() {
			if match := listening.FindStringSubmatch(lines.Text()); match != nil {
				address <- match[1]
			}
			log.WriteString(lines.Text() + "\n")
		}
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-ended
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("bauta's log:\n%s", log.String())
		}
	})

	select {
	case addr := <-address:
		return addr
	case <-ended:
		t.Fatal("bauta exited before its listener was bound")
	case <-time.After(timeout):
		t.Fatal("bauta did not bind its listener in time")
	}
	return ""
}

// socks5 opens a SOCKS5 connection through proxy to target, and returns it
// with the reply code. The connection is closed when the test ends, and every
// read and write on it is bound by timeout.
func socks5(t *testing.T, proxy string, target netip.AddrPort) (*net.TCPConn, byte) {
	t.Helper()

	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatalf("reaching bauta's listener at %s: %v", proxy, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// The greeting offers "no authentication" alone.
	method := make([]byte, 2)
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("sending the greeting: %v", err)
	}
	if _, err := io.ReadFull(conn, method); err != nil || method[0] != 5 || method[1] != 0 {
		t.Fatalf("method = %x (%v), want 0500", method, err)
	}

	// CONNECT to an IPv4 address.
	ip := target.Addr().As4()
	request := append([]byte{5, 1, 0, 1}, ip[:]...)
	request = binary.BigEndian.AppendUint16(request, target.Port())
	reply := make([]byte, 10)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("sending the request: %v", err)
	}
	if _, err := io.ReadFull(conn, reply); err != nil || reply[0] != 5 {
		t.Fatalf("reply = %x (%v), want a SOCKS5 reply", reply, err)
	}
	return conn.(*net.TCPConn), reply[1]
}
