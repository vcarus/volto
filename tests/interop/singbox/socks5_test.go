package singbox

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// --- SOCKS5 (RFC 1928) ------------------------------------------------------

// The reply code of a successful request (RFC 1928 section 6).
const socksSucceeded = 0x00

// socksGreet opens a TCP connection to the SOCKS5 server at proxyAddr and
// negotiates "no authentication required".
func socksGreet(t *testing.T, proxyAddr string) *net.TCPConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, exchangeTimeout)
	if err != nil {
		t.Fatalf("connecting to the SOCKS5 inbound %s: %v", proxyAddr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(exchangeTimeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("SOCKS5 greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("SOCKS5 method selection: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("SOCKS5 method selection = %x, want 0500", reply)
	}
	return conn.(*net.TCPConn)
}

// socksAddress encodes host and port as a SOCKS5 address: an IPv4 or IPv6
// literal by its family, anything else as a domain name.
func socksAddress(host string, port int) []byte {
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append([]byte{0x01}, v4...)
		} else {
			out = append([]byte{0x04}, ip.To16()...)
		}
	} else {
		out = append([]byte{0x03, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(out, uint16(port))
}

// readSocksAddress reads a SOCKS5 address from r.
func readSocksAddress(r io.Reader) (net.IP, int, error) {
	kind := make([]byte, 1)
	if _, err := io.ReadFull(r, kind); err != nil {
		return nil, 0, err
	}
	var length int
	switch kind[0] {
	case 0x01:
		length = 4
	case 0x04:
		length = 16
	case 0x03:
		size := make([]byte, 1)
		if _, err := io.ReadFull(r, size); err != nil {
			return nil, 0, err
		}
		length = int(size[0])
	default:
		return nil, 0, fmt.Errorf("unknown SOCKS5 address type %#x", kind[0])
	}
	raw := make([]byte, length+2)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, 0, err
	}
	port := int(binary.BigEndian.Uint16(raw[length:]))
	if kind[0] == 0x03 {
		return nil, port, nil
	}
	return net.IP(raw[:length]), port, nil
}

// socksRequest sends request command cmd for host:port on conn and returns the
// reply code and the bound address. An error means the server closed the
// connection, or sent something that is not a reply, before a reply code.
func socksRequest(conn *net.TCPConn, cmd byte, host string, port int) (byte, net.IP, int, error) {
	request := append([]byte{0x05, cmd, 0x00}, socksAddress(host, port)...)
	if _, err := conn.Write(request); err != nil {
		return 0, nil, 0, err
	}
	head := make([]byte, 3)
	if _, err := io.ReadFull(conn, head); err != nil {
		return 0, nil, 0, err
	}
	if head[0] != 0x05 {
		return 0, nil, 0, fmt.Errorf("SOCKS5 reply version %#x", head[0])
	}
	ip, boundPort, err := readSocksAddress(conn)
	return head[1], ip, boundPort, err
}

// dialTCP opens a TCP tunnel to host:port through the SOCKS5 inbound of the
// outbound tag, and fails the test when the request is not granted.
func dialTCP(t *testing.T, tag, host string, port int) *net.TCPConn {
	t.Helper()
	conn := socksGreet(t, proxy(t).inbound(t, tag))
	code, _, _, err := socksRequest(conn, 0x01, host, port)
	if err != nil {
		t.Fatalf("SOCKS5 CONNECT to %s through %s: %v", net.JoinHostPort(host, strconv.Itoa(port)), tag, err)
	}
	if code != socksSucceeded {
		t.Fatalf("SOCKS5 CONNECT to %s through %s: reply %#x, want success", net.JoinHostPort(host, strconv.Itoa(port)), tag, code)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}

// association is one SOCKS5 UDP ASSOCIATE: the TCP connection that holds it
// open and the UDP socket that sends through it.
type association struct {
	control *net.TCPConn
	socket  *net.UDPConn
	relay   *net.UDPAddr
}

// associate opens a UDP association through the SOCKS5 inbound of the outbound
// tag.
func associate(t *testing.T, tag string) *association {
	t.Helper()
	inbound := proxy(t).inbound(t, tag)
	control := socksGreet(t, inbound)
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("binding the client's UDP socket: %v", err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	local := socket.LocalAddr().(*net.UDPAddr)
	code, ip, port, err := socksRequest(control, 0x03, local.IP.String(), local.Port)
	if err != nil {
		t.Fatalf("SOCKS5 UDP ASSOCIATE through %s: %v", tag, err)
	}
	if code != socksSucceeded {
		t.Fatalf("SOCKS5 UDP ASSOCIATE through %s: reply %#x, want success", tag, code)
	}
	if ip == nil || ip.IsUnspecified() {
		// RFC 1928 section 6 leaves the relay address to the server; an
		// unspecified one means the address the client connected to.
		host, _, _ := net.SplitHostPort(inbound)
		ip = net.ParseIP(host)
	}
	_ = control.SetDeadline(time.Time{})
	return &association{control: control, socket: socket, relay: &net.UDPAddr{IP: ip, Port: port}}
}

// send sends payload to target through the association.
func (a *association) send(t *testing.T, target *net.UDPAddr, payload []byte) {
	t.Helper()
	datagram := append([]byte{0x00, 0x00, 0x00}, socksAddress(target.IP.String(), target.Port)...)
	datagram = append(datagram, payload...)
	if _, err := a.socket.WriteToUDP(datagram, a.relay); err != nil {
		t.Fatalf("sending %d bytes to %s: %v", len(payload), target, err)
	}
}

// receive returns the next payload that comes back through the association.
func (a *association) receive(t *testing.T) []byte {
	t.Helper()
	_, _, payload := a.receiveFrom(t)
	return payload
}

// receiveFrom returns the next payload that comes back through the
// association, with the address its SOCKS5 header names. The IP is nil when
// the header names a domain.
func (a *association) receiveFrom(t *testing.T) (net.IP, int, []byte) {
	t.Helper()
	_ = a.socket.SetReadDeadline(time.Now().Add(exchangeTimeout))
	buf := make([]byte, 65535)
	n, err := a.socket.Read(buf)
	if err != nil {
		t.Fatalf("reading a reply through the association: %v", err)
	}
	reader := bytes.NewReader(buf[:n])
	head := make([]byte, 3)
	if _, err := io.ReadFull(reader, head); err != nil || head[2] != 0 {
		t.Fatalf("a SOCKS5 UDP reply without a valid header: %x", buf[:n])
	}
	ip, port, err := readSocksAddress(reader)
	if err != nil {
		t.Fatalf("a SOCKS5 UDP reply with an unreadable address: %v", err)
	}
	payload, _ := io.ReadAll(reader)
	return ip, port, payload
}
