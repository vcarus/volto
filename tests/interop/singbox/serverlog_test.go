// A copy of ../serverlog_test.go. This directory is a Go module of its own,
// so it cannot import a test file of the module above it.

package singbox

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// envLog names the file the server under test writes its log to. The tests
// that read it check facts a client cannot see, such as the Quarter Stream ID
// the server gave a session.
const envLog = "VOLTO_LOG"

// How long a test waits for the server to write the lines it looks for.
const logWait = 5 * time.Second

// The colour codes the server writes when its output is not a journal.
var ansiCode = regexp.MustCompile("\x1b\\[[0-9;]*m")

// The fields of the server's "udp session established" line, log_id
// uemzs420 in src/tunnel/udp/setup.rs.
var (
	sessionLineID   = regexp.MustCompile(`log_id="uemzs420"`)
	sessionRemote   = regexp.MustCompile(`\bremote=(\S+)`)
	sessionQuarter  = regexp.MustCompile(`\bquarter_stream_id=(\d+)\b`)
	sessionPort     = regexp.MustCompile(`\bport=(\d+)\b`)
	sessionDatagram = regexp.MustCompile(`\bdatagrams_at_setup=(true|false)\b`)
)

// sessionLine is what one "udp session established" line says.
type sessionLine struct {
	remote          string
	quarterStreamID uint64
	port            int
	datagrams       bool
}

// serverLog returns the path of the server log. A test that needs it fails
// when the variable is unset.
func serverLog(t *testing.T) string {
	t.Helper()
	path := os.Getenv(envLog)
	if path == "" {
		t.Fatalf("%s is not set: this test reads the log of the server started by CI", envLog)
	}
	return path
}

// logOffset returns the size of the server log now. A later read from this
// offset sees only lines written after it, so a line another test drew for a
// port the system has since given out again is not counted.
func logOffset(t *testing.T) int64 {
	t.Helper()
	info, err := os.Stat(serverLog(t))
	if err != nil {
		t.Fatalf("reading the server log: %v", err)
	}
	return info.Size()
}

// sessionLines waits until the server log, from offset on, holds a session
// line for each of ports, and returns the lines it holds for them by port.
// It fails the test when one is still missing after logWait.
func sessionLines(t *testing.T, offset int64, ports []int) map[int][]sessionLine {
	t.Helper()
	path := serverLog(t)
	deadline := time.Now().Add(logWait)
	for {
		found := map[int][]sessionLine{}
		for _, line := range readLogFrom(t, path, offset) {
			if session, ok := parseSessionLine(t, line); ok {
				found[session.port] = append(found[session.port], session)
			}
		}
		missing := 0
		for _, port := range ports {
			if len(found[port]) == 0 {
				missing = port
				break
			}
		}
		if missing == 0 {
			byPort := map[int][]sessionLine{}
			for _, port := range ports {
				byPort[port] = found[port]
			}
			return byPort
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server log has no line with log_id=\"uemzs420\" for port %d", missing)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// readLogFrom returns the lines of the log at path from offset on, with the
// colour codes removed.
func readLogFrom(t *testing.T, path string, offset int64) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the server log: %v", err)
	}
	if offset > int64(len(data)) {
		t.Fatalf("the server log is shorter than it was")
	}
	text := ansiCode.ReplaceAllString(string(data[offset:]), "")
	return strings.Split(text, "\n")
}

// parseSessionLine reads a "udp session established" line, and says whether
// line is one. A line with the log_id and without one of the fields fails the
// test.
func parseSessionLine(t *testing.T, line string) (sessionLine, bool) {
	t.Helper()
	if !sessionLineID.MatchString(line) {
		return sessionLine{}, false
	}
	remote := sessionRemote.FindStringSubmatch(line)
	quarter := sessionQuarter.FindStringSubmatch(line)
	port := sessionPort.FindStringSubmatch(line)
	datagrams := sessionDatagram.FindStringSubmatch(line)
	if remote == nil || quarter == nil || port == nil || datagrams == nil {
		t.Fatalf("a session line without remote, quarter_stream_id, port or datagrams_at_setup: %s", line)
	}
	quarterStreamID, err := strconv.ParseUint(quarter[1], 10, 64)
	if err != nil {
		t.Fatalf("quarter_stream_id in %s: %v", line, err)
	}
	portNumber, err := strconv.Atoi(port[1])
	if err != nil {
		t.Fatalf("port in %s: %v", line, err)
	}
	return sessionLine{
		remote:          remote[1],
		quarterStreamID: quarterStreamID,
		port:            portNumber,
		datagrams:       datagrams[1] == "true",
	}, true
}
