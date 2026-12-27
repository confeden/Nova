package masque

// Foreign-exit QUIC Connection Migration ("handoff") for MASQUE over HTTP/3.
//
// Original implementation for Nova PC:
//   1. Opens a short-lived bootstrap MASQUE HTTP/2 CONNECT-IP tunnel to Cloudflare through
//      an existing free foreign TCP proxy (SOCKS5 or HTTP CONNECT).
//   2. Inside that tunnel, establishes an inner HTTP/3 (QUIC) CONNECT-IP session so Cloudflare
//      binds the session's egress country to the foreign proxy's location.
//   3. Sends a 20-byte RFC 5389 STUN Binding Request on a fresh direct local UDP socket
//      (prevents ISP/TSPU DPI from dropping the migrated short-header UDP flow after ~12 packets,
//      measured live on 2026-12-27: 0/262KB without STUN vs 262KB in 400-700ms with STUN).
//   4. Switches the QUIC socket to the direct UDP socket (NAT rebinding / RFC 9000 migration),
//      waits for both direct UDP rx and decrypted CONNECT-IP datagram confirmation, then closes
//      the bootstrap H2 tunnel and proxy connection completely.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
)

const (
	handoffBootstrapTimeout = 5 * time.Second
	handoffSettleTimeout    = 1500 * time.Millisecond
	handoffMigrateTimeout   = 10 * time.Second
	handoffMigrateTryBudget = 1800 * time.Millisecond
	handoffProbeInterval    = 400 * time.Millisecond
	handoffSTUNSettleDelay  = 120 * time.Millisecond
	handoffSTUNIdleReopen   = 15 * time.Second
	handoffFallbackEdge     = "162.159.198.2"
)

var handoffBootstrapPorts = []int{443}

// handoffProxy is a parsed --handshake-via proxy URL. Credentials never appear in String().
type handoffProxy struct {
	scheme   string // socks5 | socks5h | http | https
	host     string
	port     string
	username string
	password string
	hasAuth  bool
}

func (p *handoffProxy) address() string { return net.JoinHostPort(p.host, p.port) }

func (p *handoffProxy) String() string { return p.scheme + "://" + p.address() }

// parseHandoffProxy parses socks5://, socks5h://, http://, or https:// URLs without leaking credentials.
func parseHandoffProxy(raw string) (*handoffProxy, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty --handshake-via proxy URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("--handshake-via proxy URL could not be parsed")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks5", "socks5h", "http", "https":
	default:
		return nil, fmt.Errorf("--handshake-via scheme %q must be socks5, socks5h, http, or https", scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("--handshake-via proxy URL has no host")
	}
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			port = "1080"
		}
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("--handshake-via port %q is invalid", port)
	}
	hp := &handoffProxy{scheme: scheme, host: host, port: port}
	if u.User != nil {
		hp.username = u.User.Username()
		hp.password, _ = u.User.Password()
		hp.hasAuth = true
	}
	return hp, nil
}

type bufferedNetConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedNetConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// dialTCPViaHandoffProxy opens a raw TCP tunnel to target ("ip:port") through p.
func dialTCPViaHandoffProxy(ctx context.Context, p *handoffProxy, target string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", p.address())
	if err != nil {
		return nil, fmt.Errorf("connect handoff proxy %s: %w", p, err)
	}
	stopWatch := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopWatch()

	conn := raw
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	dl := time.Now().Add(8 * time.Second)
	if ctxDL, has := ctx.Deadline(); has && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)

	switch p.scheme {
	case "socks5", "socks5h":
		if err := handoffSOCKS5Connect(conn, p, target); err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		ok = true
		return conn, nil

	case "https":
		tlsConn := tls.Client(raw, &tls.Config{ServerName: p.host, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("tls to handoff proxy %s: %w", p, err)
		}
		conn = tlsConn
		fallthrough
	case "http":
		var req strings.Builder
		req.WriteString("CONNECT " + target + " HTTP/1.1\r\n")
		req.WriteString("Host: " + target + "\r\n")
		if p.hasAuth {
			cred := p.username + ":" + p.password
			req.WriteString("Proxy-Authorization: Basic " + basicAuthEncode(cred) + "\r\n")
		}
		req.WriteString("\r\n")
		if _, err := conn.Write([]byte(req.String())); err != nil {
			return nil, fmt.Errorf("write CONNECT to %s: %w", p, err)
		}
		br := bufio.NewReader(conn)
		rsp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			return nil, fmt.Errorf("read CONNECT response from %s: %w", p, err)
		}
		_ = rsp.Body.Close()
		if rsp.StatusCode/100 != 2 {
			return nil, fmt.Errorf("handoff proxy %s refused CONNECT: %s", p, rsp.Status)
		}
		_ = conn.SetDeadline(time.Time{})
		ok = true
		if br.Buffered() > 0 {
			return &bufferedNetConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	default:
		return nil, fmt.Errorf("unsupported handoff proxy scheme %q", p.scheme)
	}
}

func basicAuthEncode(s string) string {
	const tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := []byte(s)
	out := make([]byte, 0, (len(b)+2)/3*4)
	for i := 0; i < len(b); i += 3 {
		var v uint32
		rem := len(b) - i
		v |= uint32(b[i]) << 16
		if rem > 1 {
			v |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			v |= uint32(b[i+2])
		}
		out = append(out, tbl[(v>>18)&0x3f], tbl[(v>>12)&0x3f])
		if rem > 1 {
			out = append(out, tbl[(v>>6)&0x3f])
		} else {
			out = append(out, '=')
		}
		if rem > 2 {
			out = append(out, tbl[v&0x3f])
		} else {
			out = append(out, '=')
		}
	}
	return string(out)
}

func handoffSOCKS5Connect(conn net.Conn, p *handoffProxy, target string) error {
	if p.hasAuth {
		if _, err := conn.Write([]byte{5, 2, 0, 2}); err != nil {
			return fmt.Errorf("socks5 greeting: %w", err)
		}
	} else {
		if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
			return fmt.Errorf("socks5 greeting: %w", err)
		}
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		return fmt.Errorf("socks5 greeting reply: %w", err)
	}
	if method[0] != 5 {
		return errors.New("socks5 server returned unexpected version")
	}
	if method[1] == 2 {
		if !p.hasAuth {
			return errors.New("socks5 server required authentication")
		}
		if len(p.username) > 255 || len(p.password) > 255 {
			return errors.New("socks5 credentials too long")
		}
		auth := make([]byte, 0, 3+len(p.username)+len(p.password))
		auth = append(auth, 1, byte(len(p.username)))
		auth = append(auth, p.username...)
		auth = append(auth, byte(len(p.password)))
		auth = append(auth, p.password...)
		if _, err := conn.Write(auth); err != nil {
			return fmt.Errorf("socks5 auth write: %w", err)
		}
		var ar [2]byte
		if _, err := io.ReadFull(conn, ar[:]); err != nil {
			return fmt.Errorf("socks5 auth reply: %w", err)
		}
		if ar[1] != 0 {
			return errors.New("socks5 authentication rejected")
		}
	} else if method[1] != 0 {
		return fmt.Errorf("socks5 server refused auth method (0x%02x)", method[1])
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("socks5 target: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("socks5 target port %q invalid", portStr)
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 5, 1, 0)
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		a4 := ip.As4()
		req = append(req, 1, a4[0], a4[1], a4[2], a4[3])
	} else if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		a16 := ip.As16()
		req = append(req, 4)
		req = append(req, a16[:]...)
	} else {
		if len(host) > 255 {
			return errors.New("socks5 hostname too long")
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5 connect reply: %w", err)
	}
	if hdr[1] != 0 {
		return fmt.Errorf("socks5 connect refused (code %d)", hdr[1])
	}
	switch hdr[3] {
	case 1:
		_, err = io.CopyN(io.Discard, conn, 6)
	case 4:
		_, err = io.CopyN(io.Discard, conn, 18)
	case 3:
		var l [1]byte
		if _, err = io.ReadFull(conn, l[:]); err == nil {
			_, err = io.CopyN(io.Discard, conn, int64(l[0])+2)
		}
	default:
		err = fmt.Errorf("socks5 unknown address type %d", hdr[3])
	}
	return err
}

// ---- IPv4/UDP & probe packet builders ----------------------------------------------------------

func ipChecksum16(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildIPv4UDP(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := uint16(8 + len(payload))
	totalLen := uint16(20) + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], totalLen)
	var id [2]byte
	_, _ = rand.Read(id[:])
	copy(pkt[4:6], id[:])
	pkt[6] = 0x40 // DF
	pkt[8] = 64
	pkt[9] = 17
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum16(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], udpLen)
	copy(pkt[28:], payload)

	pseudo := make([]byte, 12+int(udpLen))
	copy(pseudo[0:4], s4[:])
	copy(pseudo[4:8], d4[:])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], udpLen)
	copy(pseudo[12:], pkt[20:])
	ucsum := ipChecksum16(pseudo)
	if ucsum == 0 {
		ucsum = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[26:28], ucsum)
	return pkt
}

func parseIPv4UDP(pkt []byte) (srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, payload []byte, ok bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return
	}
	srcIP = netip.AddrFrom4([4]byte(pkt[12:16]))
	dstIP = netip.AddrFrom4([4]byte(pkt[16:20]))
	srcPort = binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if udpLen < 8 || len(pkt) < ihl+udpLen {
		return
	}
	payload = pkt[ihl+8 : ihl+udpLen]
	ok = true
	return
}

func buildSmallDNSProbe(srcIP netip.Addr) []byte {
	var b [2]byte
	_, _ = rand.Read(b[:])
	q, err := buildDNSQuery("cloudflare.com.", dnsmessage.TypeA)
	if err != nil {
		return nil
	}
	sport := 40000 + binary.BigEndian.Uint16(b[:])%20000
	return buildIPv4UDP(srcIP, netip.MustParseAddr("1.1.1.1"), sport, 53, q)
}

func buildPaddedDNSProbe(srcIP netip.Addr, targetIPLen int) []byte {
	var b [2]byte
	_, _ = rand.Read(b[:])
	var dns []byte
	dns = append(dns, b[0], b[1])
	dns = append(dns, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01)
	dns = append(dns, 10)
	dns = append(dns, "cloudflare"...)
	dns = append(dns, 3)
	dns = append(dns, "com"...)
	dns = append(dns, 0x00, 0x00, 0x01, 0x00, 0x01)

	const minOptOverhead = 15
	maxUDP := targetIPLen - 28
	pad := maxUDP - (len(dns) + minOptOverhead)
	if pad < 0 {
		pad = 0
	}
	rdlen := uint16(4 + pad)
	dns = append(dns, 0x00, 0x00, 41, 0x04, 0xd0, 0, 0, 0, 0) // OPT, UDP payload=1232
	dns = append(dns, byte(rdlen>>8), byte(rdlen))
	dns = append(dns, 0, 12, byte(pad>>8), byte(pad)) // RFC 7830 padding option
	dns = append(dns, make([]byte, pad)...)

	var pb [2]byte
	_, _ = rand.Read(pb[:])
	sport := 40000 + binary.BigEndian.Uint16(pb[:])%20000
	return buildIPv4UDP(srcIP, netip.MustParseAddr("1.1.1.1"), sport, 53, dns)
}

// buildSTUNBindingRequest builds a 20-byte RFC 5389 STUN Binding Request.
// Sending this on a fresh direct UDP socket before migrated 1-RTT QUIC packets
// lets ISP/TSPU DPI classify the 5-tuple as a call instead of cutting it after ~12 packets.
func buildSTUNBindingRequest() [20]byte {
	var msg [20]byte
	binary.BigEndian.PutUint16(msg[0:2], 0x0001)     // Binding Request
	binary.BigEndian.PutUint32(msg[4:8], 0x2112a442) // Magic Cookie
	_, _ = rand.Read(msg[8:20])                      // Transaction ID
	return msg
}

// ---- switchablePacketConn ----------------------------------------------------------------------

type handoffRxPkt struct {
	data []byte
	from net.Addr
}

// switchablePacketConn starts backed by a bootstrap CONNECT-IP tunnel (wrapping QUIC UDP
// datagrams in IPv4+UDP packets) and switches seamlessly to a direct local *net.UDPConn.
// Hiding *net.UDPConn from quic-go intentionally disables OOB/recvmmsg fast paths so switching
// sockets never races with cmsg buffers.
type switchablePacketConn struct {
	localIP   netip.Addr
	localPort uint16
	peer      netip.AddrPort
	peerUDP   *net.UDPAddr
	localAddr *net.UDPAddr

	mu          sync.RWMutex
	direct      *net.UDPConn
	directGen   uint64
	lastDirect  atomic.Int64 // unix nanos of last direct write (for idle STUN keep-open)
	bootstrap   *connectip.Conn
	bootstrapRx atomic.Int64
	bootstrapTx atomic.Int64
	directRx    atomic.Int64
	directTx    atomic.Int64
	bytesOut    atomic.Int64
	bytesIn     atomic.Int64

	rxCh      chan handoffRxPkt
	done      chan struct{}
	closeOnce sync.Once

	deadlineMu   sync.RWMutex
	readDeadline time.Time
	deadlineCh   chan struct{}
}

func newSwitchablePacketConn(localIP netip.Addr, localPort uint16, peer netip.AddrPort, bootstrap *connectip.Conn) *switchablePacketConn {
	c := &switchablePacketConn{
		localIP:    localIP,
		localPort:  localPort,
		peer:       peer,
		peerUDP:    net.UDPAddrFromAddrPort(peer),
		localAddr:  &net.UDPAddr{IP: net.IP(localIP.AsSlice()), Port: int(localPort)},
		bootstrap:  bootstrap,
		rxCh:       make(chan handoffRxPkt, 512),
		done:       make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
	go c.readBootstrap()
	return c
}

func (c *switchablePacketConn) readBootstrap() {
	for {
		pkt, err := c.bootstrap.ReadPacketZeroCopy(true)
		if err != nil {
			return
		}
		srcIP, sp, _, dp, payload, ok := parseIPv4UDP(pkt)
		if !ok || srcIP != c.peer.Addr() || sp != c.peer.Port() || dp != c.localPort {
			continue
		}
		cp := make([]byte, len(payload))
		copy(cp, payload)
		c.bootstrapRx.Add(1)
		c.bytesIn.Add(int64(len(cp)))
		select {
		case c.rxCh <- handoffRxPkt{data: cp, from: c.peerUDP}:
		case <-c.done:
			return
		default:
		}
	}
}

func (c *switchablePacketConn) switchToDirect(u *net.UDPConn) {
	c.mu.Lock()
	old := c.direct
	c.direct = u
	c.directGen++
	gen := c.directGen
	c.lastDirect.Store(time.Now().UnixNano())
	c.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	go c.readDirect(u, gen)
}

func (c *switchablePacketConn) readDirect(u *net.UDPConn, gen uint64) {
	buf := make([]byte, 65535)
	for {
		n, _, err := u.ReadFromUDP(buf)
		if err != nil {
			return
		}
		c.mu.RLock()
		curGen := c.directGen
		c.mu.RUnlock()
		if curGen != gen {
			return
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		c.directRx.Add(1)
		c.bytesIn.Add(int64(n))
		select {
		case c.rxCh <- handoffRxPkt{data: cp, from: c.peerUDP}:
		case <-c.done:
			return
		default:
		}
	}
}

func (c *switchablePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.deadlineMu.RLock()
		dl := c.readDeadline
		dch := c.deadlineCh
		c.deadlineMu.RUnlock()

		var timer *time.Timer
		var tch <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			tch = timer.C
		}
		select {
		case pkt := <-c.rxCh:
			if timer != nil {
				timer.Stop()
			}
			return copy(p, pkt.data), pkt.from, nil
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-dch:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-tch:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (c *switchablePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.RLock()
	d := c.direct
	c.mu.RUnlock()
	if d != nil {
		now := time.Now().UnixNano()
		prev := c.lastDirect.Swap(now)
		if prev != 0 && time.Duration(now-prev) >= handoffSTUNIdleReopen {
			stun := buildSTUNBindingRequest()
			_, _ = d.WriteToUDP(stun[:], c.peerUDP)
		}
		n, err := d.WriteToUDP(p, c.peerUDP)
		if err == nil {
			c.directTx.Add(1)
			c.bytesOut.Add(int64(n))
		}
		return n, err
	}
	pkt := buildIPv4UDP(c.localIP, c.peer.Addr(), c.localPort, c.peer.Port(), p)
	if _, err := c.bootstrap.WritePacket(pkt); err != nil {
		return 0, err
	}
	c.bootstrapTx.Add(1)
	c.bytesOut.Add(int64(len(p)))
	return len(p), nil
}

func (c *switchablePacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		c.mu.Lock()
		if c.direct != nil {
			_ = c.direct.Close()
		}
		c.mu.Unlock()
	})
	return nil
}

func (c *switchablePacketConn) LocalAddr() net.Addr { return c.localAddr }

func (c *switchablePacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *switchablePacketConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *switchablePacketConn) SetWriteDeadline(_ time.Time) error { return nil }

func (c *switchablePacketConn) totals() (sent, recv int64) {
	return c.bootstrapTx.Load() + c.directTx.Load(), c.bootstrapRx.Load() + c.directRx.Load()
}

// ---- bootstrap + handoff dialer ----------------------------------------------------------------

type bootstrapH2 struct {
	conn  *connectip.Conn
	close func()
}

func openHandoffBootstrap(ctx context.Context, proxy *handoffProxy, peer netip.AddrPort, tlsConf *tls.Config, log *Logger) (*bootstrapH2, error) {
	addrs := []netip.Addr{peer.Addr()}
	if fb := netip.MustParseAddr(handoffFallbackEdge); fb != peer.Addr() {
		addrs = append(addrs, fb)
	}
	var lastErr error
	for _, port := range handoffBootstrapPorts {
		for _, ip := range addrs {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			target := netip.AddrPortFrom(ip, uint16(port)).String()
			actx, cancel := context.WithTimeout(ctx, handoffBootstrapTimeout)
			raw, err := dialTCPViaHandoffProxy(actx, proxy, target)
			if err != nil {
				cancel()
				lastErr = err
				log.Debug("handoff bootstrap tcp failed", "proxy", proxy, "target", target, "err", err)
				continue
			}
			h2TLS := tlsConf.Clone()
			h2TLS.NextProtos = []string{"h2"}
			// Empty SNI prevents SNI-sniffing foreign proxies (SS/VLESS/Mihomo) from redirecting
			// 162.159.198.2:443 to the decoy host instead of Cloudflare MASQUE; endpoint public-key
			// pinning stays active in VerifyPeerCertificate.
			h2TLS.ServerName = ""
			tlsConn := tls.Client(raw, h2TLS)
			if err := tlsConn.HandshakeContext(actx); err != nil {
				cancel()
				_ = tlsConn.Close()
				lastErr = fmt.Errorf("bootstrap tls %s: %w", target, err)
				log.Debug("handoff bootstrap tls failed", "target", target, "err", err)
				continue
			}
			t2 := &http2.Transport{ReadIdleTimeout: 15 * time.Second, PingTimeout: 5 * time.Second}
			cc, err := t2.NewClientConn(tlsConn)
			if err != nil {
				cancel()
				_ = tlsConn.Close()
				lastErr = fmt.Errorf("bootstrap h2 %s: %w", target, err)
				continue
			}
			sessCtx, sessCancel := context.WithCancel(context.Background())
			type resT struct {
				c   *connectip.Conn
				rsp *http.Response
				err error
			}
			resCh := make(chan resT, 1)
			go func() {
				c, rsp, err := connectip.DialH2(sessCtx, &http.Client{Transport: h2SingleConn{cc}}, uritemplate.MustNew(connectURI),
					http.Header{"cf-connect-proto": []string{connectIPProtocol}, "pq-enabled": []string{"false"}, "User-Agent": []string{""}})
				resCh <- resT{c, rsp, err}
			}()
			var res resT
			select {
			case res = <-resCh:
			case <-actx.Done():
				cancel()
				sessCancel()
				_ = cc.Close()
				_ = tlsConn.Close()
				go func() {
					if late := <-resCh; late.c != nil {
						_ = late.c.Close()
					}
				}()
				lastErr = fmt.Errorf("bootstrap connect-ip timeout %s", target)
				continue
			}
			cancel()
			if res.err != nil || res.rsp == nil || res.rsp.StatusCode/100 != 2 {
				if res.c != nil {
					_ = res.c.Close()
				}
				sessCancel()
				_ = cc.Close()
				_ = tlsConn.Close()
				if res.err != nil {
					lastErr = fmt.Errorf("bootstrap connect-ip %s: %w", target, res.err)
				} else {
					status := 0
					if res.rsp != nil {
						status = res.rsp.StatusCode
					}
					lastErr = fmt.Errorf("bootstrap connect-ip %s status %d", target, status)
				}
				continue
			}
			var once sync.Once
			closer := func() {
				once.Do(func() {
					_ = res.c.Close()
					sessCancel()
					_ = cc.Close()
					_ = tlsConn.Close()
				})
			}
			return &bootstrapH2{conn: res.c, close: closer}, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no handoff bootstrap edge answered")
	}
	return nil, lastErr
}

// handoffDownlinkTarget receives packets once socksRuntime attaches the netstack.
type handoffDownlinkTarget struct {
	dev     packetDevice
	rxTotal *atomic.Int64
	log     *Logger
}

// dialH3Handoff opens an HTTP/3 CONNECT-IP session through proxyURL, settles it, migrates it to a
// direct local UDP socket (preceded by a STUN Binding Request opener), and closes the proxy tunnel.
func dialH3Handoff(ctx context.Context, spec dialSpec, tlsConf *tls.Config, proxy *handoffProxy, localIPv4 string, o dialOptions, log *Logger) (*session, *dialOutcome) {
	if !spec.endpoint.Addr().Is4() {
		return nil, &dialOutcome{stage: StageDial, class: ClassConfig, err: errors.New("handoff requires an IPv4 endpoint")}
	}
	localIP, err := netip.ParseAddr(strings.TrimSpace(localIPv4))
	if err != nil || !localIP.Is4() {
		return nil, &dialOutcome{stage: StageDial, class: ClassConfig, err: errors.New("handoff requires a valid IPv4 tunnel address")}
	}

	started := time.Now()
	boot, err := openHandoffBootstrap(ctx, proxy, spec.endpoint, tlsConf, log)
	if err != nil {
		return nil, &dialOutcome{stage: StageDial, class: classifyError(StageDial, transportH2, err), err: err}
	}
	log.Debug("handoff bootstrap H2 established", "proxy", proxy, "endpoint", spec.endpoint, "ms", time.Since(started).Milliseconds())

	var pb [2]byte
	_, _ = rand.Read(pb[:])
	innerPort := 40000 + binary.BigEndian.Uint16(pb[:])%20000

	sw := newSwitchablePacketConn(localIP, innerPort, spec.endpoint, boot.conn)
	qt := &quic.Transport{Conn: sw, ConnectionIDLength: o.cidLen}
	remote := net.UDPAddrFromAddrPort(spec.endpoint)
	outcome := func(stage string, err error) *dialOutcome {
		sent, recv := sw.totals()
		return &dialOutcome{stage: stage, class: classifyError(stage, transportH3, err), err: err, sent: sent, recv: recv}
	}

	hsStarted := time.Now()
	qconn, err := qt.Dial(ctx, remote, tlsConf, quicConfig(o))
	if err != nil {
		boot.close()
		_ = qt.Close()
		_ = sw.Close()
		return nil, outcome(StageDial, fmt.Errorf("handoff inner QUIC dial: %w", err))
	}
	handshakeMs := time.Since(hsStarted).Milliseconds()

	h3 := &http3.Transport{
		EnableDatagrams:    true,
		AdditionalSettings: map[uint64]uint64{settingsH3Datagram: 1},
		DisableCompression: true,
	}
	hconn := h3.NewClientConn(qconn)
	closeAll := func(msg string) {
		boot.close()
		_ = qconn.CloseWithError(0, msg)
		_ = h3.Close()
		_ = qt.Close()
		_ = sw.Close()
	}

	openCtx, openCancel := context.WithTimeout(ctx, o.connectIPTimeout)
	defer openCancel()

	settingsStarted := time.Now()
	select {
	case <-hconn.ReceivedSettings():
	case <-hconn.Context().Done():
		cause := context.Cause(hconn.Context())
		closeAll("")
		oc := outcome(StageSettings, fmt.Errorf("handoff closed before HTTP/3 SETTINGS: %w", cause))
		oc.handshakeMs = handshakeMs
		return nil, oc
	case <-openCtx.Done():
		closeAll("settings timeout")
		oc := outcome(StageSettings, fmt.Errorf("handoff timed out waiting for HTTP/3 SETTINGS"))
		oc.handshakeMs = handshakeMs
		return nil, oc
	}
	settingsMs := time.Since(settingsStarted).Milliseconds()

	connectStarted := time.Now()
	type connectRes struct {
		conn *connectip.Conn
		rsp  *http.Response
		err  error
	}
	results := make(chan connectRes, 1)
	template := uritemplate.MustNew(connectURI)
	go func() {
		c, rsp, err := connectip.Dial(openCtx, hconn, template, connectIPProtocol, http.Header{"User-Agent": []string{""}}, true)
		results <- connectRes{c, rsp, err}
	}()
	var res connectRes
	select {
	case res = <-results:
	case <-openCtx.Done():
		go func() {
			if late := <-results; late.conn != nil {
				_ = late.conn.Close()
			}
		}()
		closeAll("connect-ip timeout")
		oc := outcome(StageConnectIP, fmt.Errorf("handoff %w", errConnectIPNoAnswer))
		oc.handshakeMs, oc.settingsMs = handshakeMs, settingsMs
		return nil, oc
	}
	connectIPMs := time.Since(connectStarted).Milliseconds()
	if res.err != nil || res.rsp == nil || res.rsp.StatusCode/100 != 2 {
		if res.conn != nil {
			_ = res.conn.Close()
		}
		closeAll("")
		err := res.err
		if err == nil {
			err = errors.New("handoff connect-ip: no response")
		}
		oc := outcome(StageConnectIP, err)
		if res.rsp != nil {
			oc.status = res.rsp.StatusCode
		}
		oc.handshakeMs, oc.settingsMs, oc.connectIPMs = handshakeMs, settingsMs, connectIPMs
		return nil, oc
	}

	s := newSession(spec, res.conn)
	s.status = res.rsp.StatusCode
	s.handshakeMs, s.settingsMs, s.connectIPMs = handshakeMs, settingsMs, connectIPMs
	s.handoff = true
	s.sentPackets = sw.totals
	s.addCloser(func() { _ = res.conn.Close() })
	s.addCloser(func() { closeAll("") })

	// Single reader goroutine owns ReadPacketZeroCopy for the entire session lifetime:
	// before downlink attaches, packets notify the settle/migration wait; after attach,
	// packets go straight to the gVisor netstack.
	s.handoffReader = true
	rxNotify := make(chan struct{}, 64)
	var totalRx atomic.Int64
	go func() {
		for {
			pkt, rerr := s.ipConn.ReadPacketZeroCopy(true)
			if rerr != nil {
				s.fail(ClassClosed, rerr)
				return
			}
			if len(pkt) == 0 {
				continue
			}
			totalRx.Add(1)
			if tgt := s.handoffTarget.Load(); tgt != nil {
				if _, werr := tgt.dev.Write([][]byte{pkt}, 0); werr != nil {
					tgt.log.Debug("netstack rejected an inbound packet", "err", werr, "len", len(pkt))
					continue
				}
				s.rx.Add(int64(len(pkt)))
				s.rxPackets.Add(1)
				tgt.rxTotal.Add(int64(len(pkt)))
			} else {
				select {
				case rxNotify <- struct{}{}:
				default:
				}
			}
		}
	}()

	// 1. Settle inside bootstrap H2 so Cloudflare binds egress location to the foreign proxy.
	if probe := buildSmallDNSProbe(localIP); probe != nil {
		_, _ = res.conn.WritePacket(probe)
	}
	settleTimer := time.NewTimer(handoffSettleTimeout)
	select {
	case <-rxNotify:
		log.Debug("handoff bootstrap settled", "endpoint", spec.endpoint, "total_rx", totalRx.Load())
	case <-settleTimer.C:
		log.Debug("handoff bootstrap settle timed out; attempting migration anyway", "endpoint", spec.endpoint)
	case <-ctx.Done():
		settleTimer.Stop()
		s.close()
		return nil, outcome(StageProbe, ctx.Err())
	}
	settleTimer.Stop()

	// 2. Migrate to a direct local UDP socket preceded by a 20-byte STUN Binding Request.
	migDeadline := time.Now().Add(handoffMigrateTimeout)
	migrated := false
	for attempt := 1; time.Now().Before(migDeadline) && !migrated; attempt++ {
		if ctx.Err() != nil {
			s.close()
			return nil, outcome(StageProbe, ctx.Err())
		}
		directUDP, uerr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		if uerr != nil {
			s.close()
			return nil, outcome(StageDial, fmt.Errorf("handoff open direct UDP: %w", uerr))
		}
		stun := buildSTUNBindingRequest()
		_, _ = directUDP.WriteToUDP(stun[:], sw.peerUDP)
		stunTimer := time.NewTimer(handoffSTUNSettleDelay)
		select {
		case <-stunTimer.C:
		case <-ctx.Done():
			stunTimer.Stop()
			_ = directUDP.Close()
			s.close()
			return nil, outcome(StageProbe, ctx.Err())
		}
		stunTimer.Stop()

		rxBefore := totalRx.Load()
		dRxBefore := sw.directRx.Load()
		sw.switchToDirect(directUDP)
		log.Debug("handoff switched to direct UDP", "attempt", attempt, "local", directUDP.LocalAddr(), "peer", spec.endpoint)

		_, _ = res.conn.WritePacket(buildPaddedDNSProbe(localIP, 1100))
		tryEnd := time.Now().Add(handoffMigrateTryBudget)
		ticker := time.NewTicker(handoffProbeInterval)
		probeIdx := 0
	tryLoop:
		for time.Now().Before(tryEnd) && time.Now().Before(migDeadline) {
			if sw.directRx.Load() > dRxBefore && totalRx.Load() > rxBefore {
				migrated = true
				break tryLoop
			}
			select {
			case <-rxNotify:
			case <-ticker.C:
				probeIdx++
				if probeIdx%2 == 1 {
					if p := buildSmallDNSProbe(localIP); p != nil {
						_, _ = res.conn.WritePacket(p)
					}
				} else {
					_, _ = res.conn.WritePacket(buildPaddedDNSProbe(localIP, 1100))
				}
			case <-s.done:
				break tryLoop
			case <-ctx.Done():
				break tryLoop
			}
		}
		ticker.Stop()
		if s.closed() {
			break
		}
	}

	// Close the bootstrap H2 tunnel and proxy TCP connection immediately either way.
	boot.close()

	if !migrated {
		s.close()
		return nil, outcome(StageProbe, errors.New("handoff direct UDP migration did not confirm inbound data"))
	}
	log.Info("handoff migrated to direct UDP", "proxy", proxy, "endpoint", spec.endpoint,
		"ms", time.Since(started).Milliseconds(), "direct_rx", sw.directRx.Load())
	return s, nil
}
