//go:build live

package masque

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
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func liveIPChecksum(data []byte) uint16 {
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

func liveBuildIPv4UDP(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := uint16(8 + len(payload))
	totalLen := uint16(20) + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], totalLen)
	var id [2]byte
	_, _ = rand.Read(id[:])
	copy(pkt[4:6], id[:])
	pkt[6] = 0x40
	pkt[8] = 64
	pkt[9] = 17
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], liveIPChecksum(pkt[:20]))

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
	ucsum := liveIPChecksum(pseudo)
	if ucsum == 0 {
		ucsum = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[26:28], ucsum)
	return pkt
}

func liveParseIPv4UDP(pkt []byte) (srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, payload []byte, ok bool) {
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

func liveBuildPaddedDNSProbe(srcIP netip.Addr, targetIPLen int) []byte {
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

	minOpt := 15
	maxUDP := targetIPLen - 28
	pad := maxUDP - (len(dns) + minOpt)
	if pad < 0 {
		pad = 0
	}
	rdlen := uint16(4 + pad)
	dns = append(dns, 0x00, 0x00, 41, 0x04, 0xd0, 0, 0, 0, 0) // OPT, UDP=1232
	dns = append(dns, byte(rdlen>>8), byte(rdlen))
	dns = append(dns, 0, 12, byte(pad>>8), byte(pad)) // EDNS0 padding option
	dns = append(dns, make([]byte, pad)...)

	var pb [2]byte
	_, _ = rand.Read(pb[:])
	sport := 40000 + binary.BigEndian.Uint16(pb[:])%20000
	return liveBuildIPv4UDP(srcIP, netip.MustParseAddr("1.1.1.1"), sport, 53, dns)
}

func liveBuildSmallDNSProbe(srcIP netip.Addr) []byte {
	var b [2]byte
	_, _ = rand.Read(b[:])
	q, _ := buildDNSQuery("cloudflare.com.", dnsmessage.TypeA)
	sport := 40000 + binary.BigEndian.Uint16(b[:])%20000
	return liveBuildIPv4UDP(srcIP, netip.MustParseAddr("1.1.1.1"), sport, 53, q)
}

func liveDialTCPViaProxy(ctx context.Context, proxyURL, target string) (net.Conn, error) {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
			_ = conn.Close()
			return nil, err
		}
		var reply [2]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if reply[0] != 5 || reply[1] != 0 {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 auth rejected: %v", reply)
		}
		host, portStr, err := net.SplitHostPort(target)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		var port uint16
		_, _ = fmt.Sscanf(portStr, "%d", &port)
		req := []byte{5, 1, 0}
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
			a4 := ip.As4()
			req = append(req, 1, a4[0], a4[1], a4[2], a4[3])
		} else {
			req = append(req, 3, byte(len(host)))
			req = append(req, host...)
		}
		req = append(req, byte(port>>8), byte(port))
		if _, err := conn.Write(req); err != nil {
			_ = conn.Close()
			return nil, err
		}
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if hdr[1] != 0 {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 connect failed code=%d", hdr[1])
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
		}
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
	case "http":
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if _, err := conn.Write([]byte(req)); err != nil {
			_ = conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		rsp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if rsp.StatusCode/100 != 2 {
			_ = conn.Close()
			return nil, fmt.Errorf("http proxy CONNECT failed: %s", rsp.Status)
		}
		if br.Buffered() > 0 {
			_ = conn.SetDeadline(time.Time{})
			return &liveBufferedConn{Conn: conn, r: br}, nil
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

type liveBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *liveBufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

type liveRxPkt struct {
	data []byte
	from net.Addr
}

type liveSwitchPacketConn struct {
	localIP   netip.Addr
	localPort uint16
	peer      netip.AddrPort
	peerUDP   *net.UDPAddr
	localAddr *net.UDPAddr

	mu          sync.RWMutex
	direct      *net.UDPConn
	directGen   uint64
	bootstrap   *connectip.Conn
	directRx    atomic.Int64
	bootstrapRx atomic.Int64
	directTx    atomic.Int64
	bootstrapTx atomic.Int64

	rxCh      chan liveRxPkt
	done      chan struct{}
	closeOnce sync.Once

	deadlineMu   sync.RWMutex
	readDeadline time.Time
	deadlineCh   chan struct{}
}

func newLiveSwitchPacketConn(localIP netip.Addr, localPort uint16, peer netip.AddrPort, bootstrap *connectip.Conn) *liveSwitchPacketConn {
	c := &liveSwitchPacketConn{
		localIP:    localIP,
		localPort:  localPort,
		peer:       peer,
		peerUDP:    net.UDPAddrFromAddrPort(peer),
		localAddr:  &net.UDPAddr{IP: net.IP(localIP.AsSlice()), Port: int(localPort)},
		bootstrap:  bootstrap,
		rxCh:       make(chan liveRxPkt, 512),
		done:       make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
	go c.readBootstrap()
	return c
}

func (c *liveSwitchPacketConn) readBootstrap() {
	for {
		pkt, err := c.bootstrap.ReadPacketZeroCopy(true)
		if err != nil {
			return
		}
		srcIP, sp, _, dp, payload, ok := liveParseIPv4UDP(pkt)
		if !ok || srcIP != c.peer.Addr() || sp != c.peer.Port() || dp != c.localPort {
			continue
		}
		cp := make([]byte, len(payload))
		copy(cp, payload)
		c.bootstrapRx.Add(1)
		select {
		case c.rxCh <- liveRxPkt{data: cp, from: c.peerUDP}:
		case <-c.done:
			return
		default:
		}
	}
}

func (c *liveSwitchPacketConn) switchToDirect(u *net.UDPConn) {
	c.mu.Lock()
	old := c.direct
	c.direct = u
	c.directGen++
	gen := c.directGen
	c.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	go c.readDirect(u, gen)
}

func (c *liveSwitchPacketConn) readDirect(u *net.UDPConn, gen uint64) {
	// Log every direct RX/TX count & packet size
	fmt.Fprintf(os.Stderr, "[readDirect gen=%d addr=%s] started\n", gen, u.LocalAddr())
	buf := make([]byte, 65535)
	for {
		n, _, err := u.ReadFromUDP(buf)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[readDirect gen=%d addr=%s] err: %v\n", gen, u.LocalAddr(), err)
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
		cnt := c.directRx.Add(1)
		if cnt <= 20 {
			fmt.Fprintf(os.Stderr, "[readDirect gen=%d] rx #%d len=%d b0=0x%02x\n", gen, cnt, n, buf[0])
		}
		select {
		case c.rxCh <- liveRxPkt{data: cp, from: c.peerUDP}:
		case <-c.done:
			return
		default:
		}
	}
}

func (c *liveSwitchPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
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
			n := copy(p, pkt.data)
			return n, pkt.from, nil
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

func (c *liveSwitchPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.RLock()
	d := c.direct
	c.mu.RUnlock()
	if d != nil {
		// Check timeout / short download test
		n, err := d.WriteToUDP(p, c.peerUDP)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[WriteTo direct] err: %v\n", err)
		} else {
			cnt := c.directTx.Add(1)
			if cnt <= 25 {
				fmt.Fprintf(os.Stderr, "[WriteTo direct] tx #%d len=%d b0=0x%02x\n", cnt, len(p), p[0])
			}
		}
		return n, err
	}
	pkt := liveBuildIPv4UDP(c.localIP, c.peer.Addr(), c.localPort, c.peer.Port(), p)
	_, err := c.bootstrap.WritePacket(pkt)
	if err != nil {
		return 0, err
	}
	c.bootstrapTx.Add(1)
	return len(p), nil
}

func (c *liveSwitchPacketConn) Close() error {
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

func (c *liveSwitchPacketConn) LocalAddr() net.Addr { return c.localAddr }

func (c *liveSwitchPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *liveSwitchPacketConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *liveSwitchPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func liveRunHandoffCase(t *testing.T, id Identity, crypto *Crypto, proxyURL, label string) {
	t.Helper()
	t.Logf("=== HANDOFF TEST: %s (%s) ===", label, proxyURL)
	port := uint16(443)
	if pStr := os.Getenv("NOVA_HANDOFF_PORT"); pStr != "" {
		var pv uint16
		if _, err := fmt.Sscanf(pStr, "%d", &pv); err == nil && pv > 0 {
			port = pv
		}
	}
	peer := netip.AddrPortFrom(netip.MustParseAddr(id.EndpointV4), port)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	tlsConf, err := NewTLSConfig(crypto, "www.google.com", false)
	if err != nil {
		t.Logf("[%s] NewTLSConfig err: %v", label, err)
		return
	}
	h2TLS := tlsConf.Clone()
	h2TLS.NextProtos = []string{"h2"}

	started := time.Now()
	h2Target := net.JoinHostPort(id.EndpointV4, "443")
	rawTCP, err := liveDialTCPViaProxy(ctx, proxyURL, h2Target)
	if err != nil {
		t.Logf("[%s] proxy TCP dial err: %v", label, err)
		return
	}
	tlsConn := tls.Client(rawTCP, h2TLS)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		t.Logf("[%s] H2 TLS handshake err: %v", label, err)
		return
	}
	t2 := &http2.Transport{ReadIdleTimeout: 15 * time.Second, PingTimeout: 5 * time.Second}
	cc, err := t2.NewClientConn(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		t.Logf("[%s] H2 client err: %v", label, err)
		return
	}
	h2Ctx, h2Cancel := context.WithCancel(context.Background())
	bootConn, rsp, err := connectip.DialH2(h2Ctx, &http.Client{Transport: h2SingleConn{cc}}, uritemplate.MustNew(connectURI),
		http.Header{"cf-connect-proto": []string{connectIPProtocol}, "pq-enabled": []string{"false"}, "User-Agent": []string{""}})
	if err != nil || rsp == nil || rsp.StatusCode/100 != 2 {
		h2Cancel()
		_ = cc.Close()
		_ = tlsConn.Close()
		t.Logf("[%s] H2 CONNECT-IP err=%v rsp=%v", label, err, rsp)
		return
	}
	closeBootstrap := func() {
		_ = bootConn.Close()
		h2Cancel()
		_ = cc.Close()
		_ = tlsConn.Close()
	}
	t.Logf("[%s] bootstrap H2 up in %s (status=%d)", label, time.Since(started).Round(time.Millisecond), rsp.StatusCode)

	localIP := netip.MustParseAddr(id.IPv4)
	var pb [2]byte
	_, _ = rand.Read(pb[:])
	innerPort := 40000 + binary.BigEndian.Uint16(pb[:])%20000

	sw := newLiveSwitchPacketConn(localIP, innerPort, peer, bootConn)
	qt := &quic.Transport{Conn: sw, ConnectionIDLength: 20}
	qcfg := &quic.Config{
		EnableDatagrams:   true,
		InitialPacketSize: 1242,
		MaxIdleTimeout:    30 * time.Second,
		KeepAlivePeriod:   5 * time.Second,
	}
	qconn, err := qt.Dial(ctx, net.UDPAddrFromAddrPort(peer), tlsConf, qcfg)
	if err != nil {
		closeBootstrap()
		_ = qt.Close()
		_ = sw.Close()
		t.Logf("[%s] QUIC dial over H2 err: %v (bootTx=%d bootRx=%d)", label, err, sw.bootstrapTx.Load(), sw.bootstrapRx.Load())
		return
	}
	h3t := &http3.Transport{
		EnableDatagrams:    true,
		AdditionalSettings: map[uint64]uint64{settingsH3Datagram: 1},
		DisableCompression: true,
	}
	hconn := h3t.NewClientConn(qconn)
	select {
	case <-hconn.ReceivedSettings():
	case <-ctx.Done():
		_ = qconn.CloseWithError(0, "settings timeout")
		closeBootstrap()
		t.Logf("[%s] H3 SETTINGS timeout", label)
		return
	}
	ipConn, h3rsp, err := connectip.Dial(ctx, hconn, uritemplate.MustNew(connectURI), connectIPProtocol, http.Header{"User-Agent": []string{""}}, true)
	if err != nil || h3rsp == nil || h3rsp.StatusCode/100 != 2 {
		_ = qconn.CloseWithError(0, "connect-ip failed")
		closeBootstrap()
		t.Logf("[%s] H3 CONNECT-IP err=%v rsp=%v", label, err, h3rsp)
		return
	}
	t.Logf("[%s] inner H3 CONNECT-IP up in %s (bootTx=%d bootRx=%d)", label, time.Since(started).Round(time.Millisecond), sw.bootstrapTx.Load(), sw.bootstrapRx.Load())

	tunDev, tunNet, err := netstack.CreateNetTUN([]netip.Addr{localIP}, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1179)
	if err != nil {
		_ = ipConn.Close()
		_ = qconn.CloseWithError(0, "netstack err")
		_ = h3t.Close()
		_ = qt.Close()
		_ = sw.Close()
		t.Logf("[%s] netstack err: %v", label, err)
		return
	}
	sess := newSession(dialSpec{endpoint: peer, transport: transportH3, sni: "www.google.com"}, ipConn)
	var cur atomic.Pointer[session]
	cur.Store(sess)
	var txTot, rxTot atomic.Int64
	up := &uplink{dev: tunDev, allowedV4: net.ParseIP(id.IPv4).To4(), current: &cur, log: NewLogger(io.Discard, false), txTotal: &txTot}
	go func() { _ = up.run(65535) }()

	// Single reader goroutine: feeds rxNotify during settle/migration AND writes to tunDev afterwards.
	var totalRx atomic.Int64
	var toTun atomic.Bool
	rxNotify := make(chan struct{}, 64)
	go func() {
		for {
			pkt, rerr := ipConn.ReadPacketZeroCopy(true)
			if rerr != nil {
				return
			}
			if len(pkt) == 0 {
				continue
			}
			totalRx.Add(1)
	// Check if sustained tunnel drops: do NOT spam TUN RX logs
			if toTun.Load() {
				if _, werr := tunDev.Write([][]byte{pkt}, 0); werr == nil {
					sess.rx.Add(int64(len(pkt)))
					sess.rxPackets.Add(1)
					rxTot.Add(int64(len(pkt)))
				}
			} else {
				select {
				case rxNotify <- struct{}{}:
				default:
				}
			}
		}
	}()

	// Settle through bootstrap H2
	_, _ = ipConn.WritePacket(liveBuildSmallDNSProbe(localIP))
	settleTimer := time.NewTimer(1500 * time.Millisecond)
	select {
	case <-rxNotify:
		t.Logf("[%s] bootstrap settle OK (totalRx=%d)", label, totalRx.Load())
	case <-settleTimer.C:
		t.Logf("[%s] bootstrap settle timeout (continuing to migrate)", label)
	}
	settleTimer.Stop()

	// Switch to direct UDP and probe
	migStart := time.Now()
	migDeadline := migStart.Add(8 * time.Second)
	migrated := false
	portTry := 0
	for time.Now().Before(migDeadline) && !migrated {
		portTry++
		directUDP, uerr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		if uerr != nil {
			t.Logf("[%s] ListenUDP err: %v", label, uerr)
			break
		}
		rxBefore := totalRx.Load()
		dRxBefore := sw.directRx.Load()
		if os.Getenv("NOVA_OPENER") == "1" {
		// Send STUN Binding Request on the direct socket BEFORE any 1-RTT packet!
		var stun [20]byte
		stun[0], stun[1] = 0x00, 0x01
		stun[4], stun[5], stun[6], stun[7] = 0x21, 0x12, 0xa4, 0x42
		_, _ = rand.Read(stun[8:])
		_, _ = directUDP.WriteToUDP(stun[:], sw.peerUDP)
		time.Sleep(150 * time.Millisecond)
	}
	if os.Getenv("NOVA_OPENER") == "qv2" {
		// Send a QUIC v2 Long Header packet (RFC 9369 version 0x6b3343cf) padded to 1200 bytes.
		var qv2 [1200]byte
		qv2[0] = 0xd0 // long header, fixed bit, type=Initial
		binary.BigEndian.PutUint32(qv2[1:5], 0x6b3343cf)
		qv2[5] = 8
		_, _ = rand.Read(qv2[6:14])
		_, _ = directUDP.WriteToUDP(qv2[:], sw.peerUDP)
		time.Sleep(150 * time.Millisecond)
	}
	if os.Getenv("NOVA_OPENER") == "sip" {
		// Send a benign SIP OPTIONS/INVITE packet
		sip := []byte("INVITE sip:bob@biloxi.com SIP/2.0\r\nVia: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\nMax-Forwards: 70\r\nTo: Bob <sip:bob@biloxi.com>\r\nFrom: Alice <sip:alice@atlanta.com>;tag=1928301774\r\nCall-ID: a84b4c76e66710@pc33.atlanta.com\r\nCSeq: 314159 INVITE\r\nContent-Length: 0\r\n\r\n")
		_, _ = directUDP.WriteToUDP(sip, sw.peerUDP)
		time.Sleep(150 * time.Millisecond)
	}
	sw.switchToDirect(directUDP)
		t.Logf("[%s] switched to direct UDP %s (attempt %d)", label, directUDP.LocalAddr(), portTry)

		padded := liveBuildPaddedDNSProbe(localIP, 1100)
		_, _ = ipConn.WritePacket(padded)
		tryEnd := time.Now().Add(1800 * time.Millisecond)
		probeIdx := 0
		ticker := time.NewTicker(400 * time.Millisecond)
		for time.Now().Before(tryEnd) && time.Now().Before(migDeadline) {
			if sw.directRx.Load() > dRxBefore && totalRx.Load() > rxBefore {
				migrated = true
				break
			}
			select {
			case <-rxNotify:
			case <-ticker.C:
				probeIdx++
				if probeIdx%2 == 1 {
					_, _ = ipConn.WritePacket(liveBuildSmallDNSProbe(localIP))
				} else {
					_, _ = ipConn.WritePacket(liveBuildPaddedDNSProbe(localIP, 1100))
				}
			}
		}
		ticker.Stop()
	}

	dTx := sw.directTx.Load()
	dRx := sw.directRx.Load()
	t.Logf("[%s] migration result=%v in %s (directTx=%d directRx=%d totalRx=%d)", label, migrated, time.Since(migStart).Round(time.Millisecond), dTx, dRx, totalRx.Load())

	// Also check if QUIC-level logging shows anything: enable DisablePathMTUDiscovery? No, test as-is first,
	// AND test direct H3 through 18378 vs without closing bootstrap!
	if os.Getenv("NOVA_KEEP_BOOTSTRAP") == "1" {
		defer closeBootstrap()
		t.Logf("[%s] KEEPING bootstrap H2 OPEN for comparison", label)
	} else {
		closeBootstrap()
		t.Logf("[%s] bootstrap H2 + proxy CLOSED completely", label)
	}

	if !migrated {
		_ = ipConn.Close()
		_ = qconn.CloseWithError(0, "mig failed")
		_ = h3t.Close()
		_ = qt.Close()
		_ = sw.Close()
		return
	}

	toTun.Store(true)
	defer func() {
		_ = ipConn.Close()
		_ = qconn.CloseWithError(0, "done")
		_ = h3t.Close()
		_ = qt.Close()
		_ = sw.Close()
	}()

	// Check sustained traffic: 3 sequential HTTP traces (0s, 2s, 4s) + HTTPS + whatismyip.help!
	var cfIP string
	{
		dnsConn, derr := tunNet.DialContext(ctx, "udp", "1.1.1.1:53")
		if derr == nil {
			q, _ := buildDNSQuery("www.cloudflare.com.", dnsmessage.TypeA)
			_ = dnsConn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, werr := dnsConn.Write(q); werr == nil {
				var dbuf [1500]byte
				if n, rerr := dnsConn.Read(dbuf[:]); rerr == nil {
					var m dnsmessage.Message
					if m.Unpack(dbuf[:n]) == nil {
						for _, ans := range m.Answers {
							if a, ok := ans.Body.(*dnsmessage.AResource); ok {
								cfIP = netip.AddrFrom4(a.A).String()
								break
							}
						}
					}
				}
			}
			_ = dnsConn.Close()
		}
		if cfIP == "" {
			cfIP = "104.16.124.96"
		}
		t.Logf("[%s] using cfIP=%s", label, cfIP)
	}

	rawClient := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(cctx context.Context, network, addr string) (net.Conn, error) {
				host, port, _ := net.SplitHostPort(addr)
				if host == "www.cloudflare.com" {
					addr = net.JoinHostPort(cfIP, port)
				}
				return tunNet.DialContext(cctx, network, addr)
			},
		},
	}
	_ = rawClient
	_ = cfIP
	// Test 1: send 256KB download FIRST (before req #1) to distinguish 16KB/15-packet TSPU cut vs TCP-FIN/idle bug!
	if os.Getenv("NOVA_OPENER") == "1" {
		// Wait: STUN already sent before switchToDirect below.
	}
	tDL := time.Now()
	rdl, errDL := (&http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(cctx context.Context, network, addr string) (net.Conn, error) {
				host, port, _ := net.SplitHostPort(addr)
				r := &net.Resolver{PreferGo: true, Dial: func(dctx context.Context, netw, _ string) (net.Conn, error) {
					return tunNet.DialContext(dctx, "udp", "1.1.1.1:53")
				}}
				if ips, rerr := r.LookupNetIP(cctx, "ip4", host); rerr == nil && len(ips) > 0 {
					addr = net.JoinHostPort(ips[0].String(), port)
				}
				return tunNet.DialContext(cctx, network, addr)
			},
		},
	}).Get("https://speed.cloudflare.com/__down?bytes=262144")
	if errDL != nil {
		t.Logf("[%s] FIRST 256KB download ERR: %v (dTx=%d dRx=%d rxBytes=%d txBytes=%d qctxErr=%v)",
			label, errDL, sw.directTx.Load(), sw.directRx.Load(), rxTot.Load(), txTot.Load(), context.Cause(qconn.Context()))
	} else {
		n, rerr := io.Copy(io.Discard, rdl.Body)
		_ = rdl.Body.Close()
		dt := time.Since(tDL)
		t.Logf("[%s] FIRST 256KB download: n=%d err=%v in %s (%.1f Mbps, dTx=%d dRx=%d)",
			label, n, rerr, dt.Round(time.Millisecond), float64(n)*8/dt.Seconds()/1e6, sw.directTx.Load(), sw.directRx.Load())
	}

	// Acceptance gate: wait 5 seconds, then verify BOTH cloudflare trace AND whatismyip.help!
	time.Sleep(5 * time.Second)
	tTrace := time.Now()
	if rt, rerr := rawClient.Get("https://www.cloudflare.com/cdn-cgi/trace"); rerr != nil {
		t.Logf("[%s] AFTER 5s TRACE ERR: %v (dTx=%d dRx=%d)", label, rerr, sw.directTx.Load(), sw.directRx.Load())
	} else {
		b, _ := io.ReadAll(rt.Body)
		_ = rt.Body.Close()
		var lines []string
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, "ip=") || strings.HasPrefix(ln, "colo=") || strings.HasPrefix(ln, "loc=") || strings.HasPrefix(ln, "warp=") {
				lines = append(lines, strings.TrimSpace(ln))
			}
		}
		t.Logf("[%s] AFTER 5s TRACE OK in %s: %s (dTx=%d dRx=%d)", label, time.Since(tTrace).Round(time.Millisecond), strings.Join(lines, " "), sw.directTx.Load(), sw.directRx.Load())
	}
	wClient := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(cctx context.Context, network, addr string) (net.Conn, error) {
				host, port, _ := net.SplitHostPort(addr)
				r := &net.Resolver{PreferGo: true, Dial: func(dctx context.Context, netw, _ string) (net.Conn, error) {
					return tunNet.DialContext(dctx, "udp", "1.1.1.1:53")
				}}
				if ips, rerr := r.LookupNetIP(cctx, "ip4", host); rerr == nil && len(ips) > 0 {
					addr = net.JoinHostPort(ips[0].String(), port)
				}
				return tunNet.DialContext(cctx, network, addr)
			},
		},
	}
	tW := time.Now()
	if rw, werr := wClient.Get("https://whatismyip.help/txt"); werr != nil {
		t.Logf("[%s] AFTER 5s WHATISMYIP ERR: %v", label, werr)
	} else {
		wb, _ := io.ReadAll(rw.Body)
		_ = rw.Body.Close()
		t.Logf("[%s] AFTER 5s WHATISMYIP OK in %s: %s", label, time.Since(tW).Round(time.Millisecond), strings.TrimSpace(string(wb)))
	}
}

func TestLiveForeignExit(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "profiles", "MASQUE", "Cloudflare MASQUE 1.json")
	id, _, err := LoadIdentityFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadIdentityFile: %v", err)
	}
	crypto, err := PrepareCrypto(id)
	if err != nil {
		t.Fatalf("PrepareCrypto: %v", err)
	}

	// Check 1C: Direct MASQUE H3 LocalPrefixes + IPv6 / NAT64
	t.Run("1C_LocalPrefixes_And_NAT64", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		peer := netip.MustParseAddrPort(id.EndpointV4 + ":443")
		tlsConf, err := NewTLSConfig(crypto, "www.google.com", false)
		if err != nil {
			t.Fatal(err)
		}
		sess, oc := dialH3(ctx, dialSpec{endpoint: peer, transport: transportH3, sni: "www.google.com"}, tlsConf, dialOptions{
			connectIPTimeout:  5 * time.Second,
			cidLen:            20,
			wrapSocket:        true,
			initialPacketSize: 1242,
			keepAlive:         5 * time.Second,
			idleTimeout:       30 * time.Second,
		}, NewLogger(io.Discard, false))
		if sess == nil {
			t.Fatalf("direct H3 failed: %+v", oc)
		}
		defer sess.close()

		lpCtx, lpCancel := context.WithTimeout(ctx, 4*time.Second)
		prefixes, lpErr := sess.ipConn.LocalPrefixes(lpCtx)
		lpCancel()
		t.Logf("LocalPrefixes: %v (err=%v) | profile ipv4=%s ipv6=%s", prefixes, lpErr, id.IPv4, id.IPv6)

		var addrs []netip.Addr
		if id.IPv4 != "" {
			addrs = append(addrs, netip.MustParseAddr(id.IPv4))
		}
		if id.IPv6 != "" {
			addrs = append(addrs, netip.MustParseAddr(id.IPv6))
		}
		tunDev, tunNet, err := netstack.CreateNetTUN(addrs, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1179)
		if err != nil {
			t.Fatal(err)
		}
		var cur atomic.Pointer[session]
		cur.Store(sess)
		var txTot, rxTot atomic.Int64
		up := &uplink{dev: tunDev, allowedV4: net.ParseIP(id.IPv4).To4(), allowedV6: net.ParseIP(id.IPv6).To16(), current: &cur, log: NewLogger(io.Discard, false), txTotal: &txTot}
		go func() { _ = up.run(65535) }()
		go downlink(sess, tunDev, &rxTot, NewLogger(io.Discard, false))

		targets := []struct {
			name string
			addr string
		}{
			{"CF_V6_DIRECT", "[2606:4700:4700::1111]:443"},
			{"NAT64_NL", "[2a00:1098:2b::1:101:101]:443"},
			{"NAT64_GB", "[2a00:1098:2c::5:101:101]:443"},
			{"NAT64_FI", "[2a01:4f9:c010:3f02:64::101:101]:443"},
		}
		for _, tg := range targets {
			dctx, dcancel := context.WithTimeout(ctx, 4*time.Second)
			ap := netip.MustParseAddrPort(tg.addr)
			c, derr := tunNet.DialContextTCPAddrPort(dctx, ap)
			dcancel()
			if derr != nil {
				t.Logf("%s (%s): FAIL %v", tg.name, tg.addr, derr)
			} else {
				_ = c.Close()
				t.Logf("%s (%s): OK TCP connected!", tg.name, tg.addr)
			}
		}
	})

	// Check 1A: same colo (1370 Proton NO, colo=ARN)
	t.Run("1A_SameColo_1370", func(t *testing.T) {
		if _, err := net.DialTimeout("tcp", "127.0.0.1:1370", time.Second); err != nil {
			t.Skipf("127.0.0.1:1370 not listening: %v", err)
		}
		liveRunHandoffCase(t, id, crypto, "socks5://127.0.0.1:1370", "1370_Proton_NO")
	})

	// Check 1B1: Secondary Nova List (1379)
	t.Run("1B_Secondary_1379", func(t *testing.T) {
		if _, err := net.DialTimeout("tcp", "127.0.0.1:1379", time.Second); err != nil {
			t.Skipf("127.0.0.1:1379 not listening: %v", err)
		}
		liveRunHandoffCase(t, id, crypto, "socks5://127.0.0.1:1379", "1379_Secondary")
	})

	// Check 1B2: Opera EU (bootstrapped via 1370 if listening)
	t.Run("1B_Opera_EU", func(t *testing.T) {
		operaExe := filepath.Join("..", "..", "bin", "opera-proxy.windows-amd64.exe")
		if _, err := os.Stat(operaExe); err != nil {
			t.Skipf("opera-proxy not found: %v", err)
		}
		args := []string{"-country", "EU", "-bind-address", "127.0.0.1:18378", "-server-selection", "first"}
		if _, err := net.DialTimeout("tcp", "127.0.0.1:1370", 500*time.Millisecond); err == nil {
			args = append(args, "-proxy", "socks5://127.0.0.1:1370")
		}
		cmd := exec.Command(operaExe, args...)
		if err := cmd.Start(); err != nil {
			t.Skipf("opera start failed: %v", err)
		}
		defer func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}()
		ready := false
		for i := 0; i < 20; i++ {
			time.Sleep(400 * time.Millisecond)
			c, err := net.DialTimeout("tcp", "127.0.0.1:18378", 300*time.Millisecond)
			if err == nil {
				_ = c.Close()
				ready = true
				break
			}
		}
		if !ready {
			t.Logf("Opera EU did not open 127.0.0.1:18378 in time")
			return
		}
		liveRunHandoffCase(t, id, crypto, "http://127.0.0.1:18378", "Opera_EU")
	})

	_ = errors.New
}
