package masque

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseHandoffProxy(t *testing.T) {
	cases := []struct {
		raw     string
		wantOK  bool
		wantStr string
		auth    bool
	}{
		{"socks5://127.0.0.1:1379", true, "socks5://127.0.0.1:1379", false},
		{"socks5h://127.0.0.1:9050", true, "socks5h://127.0.0.1:9050", false},
		{"http://user:secret@127.0.0.1:1373", true, "http://127.0.0.1:1373", true},
		{"https://proxy.example.com", true, "https://proxy.example.com:443", false},
		{"", false, "", false},
		{"ftp://127.0.0.1:21", false, "", false},
		{"socks5://:1080", false, "", false},
		{"http://127.0.0.1:99999", false, "", false},
	}
	for _, tc := range cases {
		p, err := parseHandoffProxy(tc.raw)
		if tc.wantOK {
			if err != nil {
				t.Fatalf("parseHandoffProxy(%q) unexpected error: %v", tc.raw, err)
			}
			if p.String() != tc.wantStr {
				t.Fatalf("parseHandoffProxy(%q).String() = %q, want %q", tc.raw, p.String(), tc.wantStr)
			}
			if strings.Contains(p.String(), "secret") || strings.Contains(p.String(), "user") {
				t.Fatalf("credentials leaked in String(): %q", p.String())
			}
			if p.hasAuth != tc.auth {
				t.Fatalf("parseHandoffProxy(%q).hasAuth = %v, want %v", tc.raw, p.hasAuth, tc.auth)
			}
		} else if err == nil {
			t.Fatalf("parseHandoffProxy(%q) expected error, got %v", tc.raw, p)
		}
	}
}

func TestIPv4UDPRoundTripAndChecksum(t *testing.T) {
	src := netip.MustParseAddr("172.16.0.2")
	dst := netip.MustParseAddr("162.159.198.2")
	payload := []byte("hello quic handoff")
	pkt := buildIPv4UDP(src, dst, 45678, 443, payload)

	// IPv4 header checksum verifies to 0
	if ipChecksum16(pkt[:20]) != 0 {
		t.Fatalf("IPv4 header checksum invalid: 0x%04x", ipChecksum16(pkt[:20]))
	}
	gs, gsp, gd, gdp, gp, ok := parseIPv4UDP(pkt)
	if !ok {
		t.Fatal("parseIPv4UDP failed")
	}
	if gs != src || gd != dst || gsp != 45678 || gdp != 443 || !bytes.Equal(gp, payload) {
		t.Fatalf("round trip mismatch: %v:%d -> %v:%d payload=%q", gs, gsp, gd, gdp, gp)
	}
	// Reject truncated / wrong version
	if _, _, _, _, _, ok := parseIPv4UDP(pkt[:10]); ok {
		t.Fatal("expected truncated packet to be rejected")
	}
	bad := append([]byte(nil), pkt...)
	bad[0] = 0x60
	if _, _, _, _, _, ok := parseIPv4UDP(bad); ok {
		t.Fatal("expected IPv6 packet to be rejected")
	}
}

func TestBuildPaddedDNSProbe(t *testing.T) {
	src := netip.MustParseAddr("172.16.0.2")
	pkt := buildPaddedDNSProbe(src, 1100)
	if len(pkt) != 1100 {
		t.Fatalf("padded probe len = %d, want 1100", len(pkt))
	}
	gs, _, gd, gdp, gp, ok := parseIPv4UDP(pkt)
	if !ok || gs != src || gd != netip.MustParseAddr("1.1.1.1") || gdp != 53 {
		t.Fatalf("invalid padded probe header: ok=%v %v -> %v:%d", ok, gs, gd, gdp)
	}
	if len(gp) < 40 {
		t.Fatalf("DNS payload too short: %d", len(gp))
	}
}

func TestBuildSTUNBindingRequest(t *testing.T) {
	msg := buildSTUNBindingRequest()
	if binary.BigEndian.Uint16(msg[0:2]) != 0x0001 {
		t.Fatalf("STUN type = 0x%04x, want 0x0001", binary.BigEndian.Uint16(msg[0:2]))
	}
	if binary.BigEndian.Uint16(msg[2:4]) != 0 {
		t.Fatalf("STUN length = %d, want 0", binary.BigEndian.Uint16(msg[2:4]))
	}
	if binary.BigEndian.Uint32(msg[4:8]) != 0x2112a442 {
		t.Fatalf("STUN magic cookie = 0x%08x, want 0x2112a442", binary.BigEndian.Uint32(msg[4:8]))
	}
}

func TestSwitchablePacketConnConcurrentDirectSwitch(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = srv.WriteToUDP(buf[:n], addr)
		}
	}()

	srvAP := netip.MustParseAddrPort(srv.LocalAddr().String())
	sw := &switchablePacketConn{
		localIP:    netip.MustParseAddr("172.16.0.2"),
		localPort:  45000,
		peer:       srvAP,
		peerUDP:    net.UDPAddrFromAddrPort(srvAP),
		localAddr:  &net.UDPAddr{IP: net.IPv4(172, 16, 0, 2), Port: 45000},
		rxCh:       make(chan handoffRxPkt, 64),
		done:       make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
	defer sw.Close()

	u1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	sw.switchToDirect(u1)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		u2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
		sw.switchToDirect(u2)
	}()

	_ = sw.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := sw.WriteTo([]byte("ping-direct"), srv.LocalAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	var buf [64]byte
	n, from, err := sw.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "ping-direct" {
		t.Fatalf("echo = %q, want ping-direct", string(buf[:n]))
	}
	if from.String() != srvAP.String() {
		t.Fatalf("from = %s, want %s", from, srvAP)
	}
	wg.Wait()
}

func TestHandoffCellsPreferNon443(t *testing.T) {
	targets := []endpointTarget{
		{addr: netip.MustParseAddr("162.159.198.2"), noH2: false},
	}
	matrix := buildMatrix(targets, []int{443, 8443, 4443}, TransportAuto)
	got := handoffCells(matrix)
	if len(got) != 3 {
		t.Fatalf("handoffCells len = %d, want 3: %v", len(got), got)
	}
	wantPorts := []uint16{8443, 4443, 443}
	for i, want := range wantPorts {
		if got[i].endpoint.Port() != want || got[i].transport != transportH3 {
			t.Fatalf("handoffCells[%d] = %v, want h3 port %d", i, got[i], want)
		}
	}

	// Only H2 on 443 in matrix -> falls back to that IPv4 cell forced to H3.
	h2Only := []dialSpec{{endpoint: netip.MustParseAddrPort("162.159.198.2:443"), transport: transportH2}}
	fb := handoffCells(h2Only)
	if len(fb) != 1 || fb[0].transport != transportH3 || fb[0].endpoint.Port() != 443 {
		t.Fatalf("handoffCells h2Only fallback = %v", fb)
	}

	// IPv6-only matrix -> nil.
	v6Only := []dialSpec{{endpoint: netip.MustParseAddrPort("[2606:4700:103::2]:443"), transport: transportH3}}
	if got := handoffCells(v6Only); got != nil {
		t.Fatalf("handoffCells v6Only = %v, want nil", got)
	}
}
