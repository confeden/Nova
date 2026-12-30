package masque

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type mockDNSServer struct {
	udpConn *net.PacketConn
	tcpLn   net.Listener
	udpAddr string
	tcpAddr string

	udpCalls atomic.Int32
	tcpCalls atomic.Int32
}

func startMockDNS(t *testing.T, udpHandler func(name string, qtype dnsmessage.Type) (rcode dnsmessage.RCode, ipv4 [4]byte, drop bool),
	tcpHandler func(name string, qtype dnsmessage.Type) (rcode dnsmessage.RCode, ipv4 [4]byte, drop bool)) *mockDNSServer {
	t.Helper()
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udpPC.Close()
		t.Fatal(err)
	}
	s := &mockDNSServer{
		udpConn: &udpPC,
		tcpLn:   tcpLn,
		udpAddr: udpPC.LocalAddr().String(),
		tcpAddr: tcpLn.Addr().String(),
	}
	t.Cleanup(func() {
		_ = udpPC.Close()
		_ = tcpLn.Close()
	})

	buildResp := func(req []byte, h func(string, dnsmessage.Type) (dnsmessage.RCode, [4]byte, bool)) ([]byte, bool) {
		var msg dnsmessage.Message
		if err := msg.Unpack(req); err != nil || len(msg.Questions) == 0 {
			return nil, true
		}
		q := msg.Questions[0]
		rcode, ip, drop := h(q.Name.String(), q.Type)
		if drop {
			return nil, true
		}
		resp := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:                 msg.Header.ID,
				Response:           true,
				RecursionDesired:   true,
				RecursionAvailable: true,
				RCode:              rcode,
			},
			Questions: []dnsmessage.Question{q},
		}
		if rcode == dnsmessage.RCodeSuccess && q.Type == dnsmessage.TypeA && ip != ([4]byte{}) {
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.AResource{A: ip},
			}}
		}
		b, err := resp.Pack()
		if err != nil {
			return nil, true
		}
		return b, false
	}

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			s.udpCalls.Add(1)
			if resp, drop := buildResp(buf[:n], udpHandler); !drop {
				_, _ = udpPC.WriteTo(resp, addr)
			}
		}
	}()

	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				reqLen := int(binary.BigEndian.Uint16(lenBuf[:]))
				req := make([]byte, reqLen)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				s.tcpCalls.Add(1)
				if resp, drop := buildResp(req, tcpHandler); !drop {
					var out [2]byte
					binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
					_, _ = c.Write(out[:])
					_, _ = c.Write(resp)
				}
			}()
		}
	}()
	return s
}

func newTestResolver(dnsList []netip.Addr, hasV4, hasV6 bool, dial func(context.Context, string, string) (net.Conn, error)) *tunnelResolver {
	rt := &socksRuntime{
		o: socksOptions{
			dnsTimeout: 350 * time.Millisecond,
			localDNS:   false,
		},
		log:     NewLogger(io.Discard, false),
		dnsList: dnsList,
		hasV4:   hasV4,
		hasV6:   hasV6,
	}
	rt.serving.Store(true)
	return &tunnelResolver{rt: rt, dial: dial}
}

func TestTunnelResolverNXDOMAINSkipsTCPFallback(t *testing.T) {
	srv := startMockDNS(t,
		func(_ string, _ dnsmessage.Type) (dnsmessage.RCode, [4]byte, bool) {
			return dnsmessage.RCodeNameError, [4]byte{}, false
		},
		func(_ string, _ dnsmessage.Type) (dnsmessage.RCode, [4]byte, bool) {
			return dnsmessage.RCodeNameError, [4]byte{}, false
		},
	)
	var tcpDials atomic.Int32
	r := newTestResolver(
		[]netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")},
		true, false,
		func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network == "tcp" || network == "tcp4" || network == "tcp6" {
				tcpDials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, "tcp4", srv.tcpAddr)
			}
			return (&net.Dialer{}).DialContext(ctx, "udp4", srv.udpAddr)
		},
	)
	start := time.Now()
	_, ip, err := r.Resolve(context.Background(), "missing.invalid")
	elapsed := time.Since(start)
	if err == nil || ip != nil {
		t.Fatalf("expected NXDOMAIN error, got ip=%v err=%v", ip, err)
	}
	if !isDNSNotFound(err) {
		t.Fatalf("expected IsNotFound error, got %v", err)
	}
	if tcpDials.Load() != 0 {
		t.Fatalf("NXDOMAIN triggered %d TCP dials (G82 regression)", tcpDials.Load())
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("NXDOMAIN took %v, expected immediate return", elapsed)
	}
}

func TestTunnelResolverUDPTimeoutFallsBackToTCP(t *testing.T) {
	srv := startMockDNS(t,
		func(_ string, _ dnsmessage.Type) (dnsmessage.RCode, [4]byte, bool) {
			return dnsmessage.RCodeSuccess, [4]byte{}, true // drop UDP
		},
		func(_ string, qtype dnsmessage.Type) (dnsmessage.RCode, [4]byte, bool) {
			if qtype == dnsmessage.TypeA {
				return dnsmessage.RCodeSuccess, [4]byte{203, 0, 113, 9}, false
			}
			return dnsmessage.RCodeSuccess, [4]byte{}, false
		},
	)
	var tcpDials atomic.Int32
	r := newTestResolver(
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		true, false,
		func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network == "tcp" || network == "tcp4" || network == "tcp6" {
				tcpDials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, "tcp4", srv.tcpAddr)
			}
			return (&net.Dialer{}).DialContext(ctx, "udp4", srv.udpAddr)
		},
	)
	_, ip, err := r.Resolve(context.Background(), "fallback.example")
	if err != nil || ip.String() != "203.0.113.9" {
		t.Fatalf("expected 203.0.113.9 via TCP fallback, got ip=%v err=%v", ip, err)
	}
	if tcpDials.Load() == 0 {
		t.Fatal("expected TCP fallback dial after UDP timeout")
	}
}

func TestTunnelResolverSkipsIPv6ServersWhenHasV6False(t *testing.T) {
	srv := startMockDNS(t,
		func(_ string, qtype dnsmessage.Type) (dnsmessage.RCode, [4]byte, bool) {
			if qtype == dnsmessage.TypeA {
				return dnsmessage.RCodeSuccess, [4]byte{198, 51, 100, 7}, false
			}
			return dnsmessage.RCodeSuccess, [4]byte{}, false
		},
		func(_ string, _ dnsmessage.Type) (dnsmessage.RCode, [4]byte, bool) {
			return dnsmessage.RCodeSuccess, [4]byte{}, true
		},
	)
	var v6Dials atomic.Int32
	r := newTestResolver(
		[]netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")},
		true, false,
		func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			if parsed := net.ParseIP(host); parsed != nil && parsed.To4() == nil {
				v6Dials.Add(1)
			}
			return (&net.Dialer{}).DialContext(ctx, "udp4", srv.udpAddr)
		},
	)
	_, ip, err := r.Resolve(context.Background(), "v4only.example")
	if err != nil || ip.String() != "198.51.100.7" {
		t.Fatalf("unexpected resolve result: ip=%v err=%v", ip, err)
	}
	if v6Dials.Load() != 0 {
		t.Fatalf("IPv6 DNS server was dialed %d times with hasV6=false", v6Dials.Load())
	}
}

func TestTunnelResolverIPLiteralAndPositiveCache(t *testing.T) {
	srv := startMockDNS(t,
		func(_ string, qtype dnsmessage.Type) (dnsmessage.RCode, [4]byte, bool) {
			if qtype == dnsmessage.TypeA {
				return dnsmessage.RCodeSuccess, [4]byte{192, 0, 2, 42}, false
			}
			return dnsmessage.RCodeSuccess, [4]byte{}, false
		},
		func(_ string, _ dnsmessage.Type) (dnsmessage.RCode, [4]byte, bool) {
			return dnsmessage.RCodeSuccess, [4]byte{}, true
		},
	)
	var dials atomic.Int32
	r := newTestResolver(
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		true, false,
		func(ctx context.Context, _ string, _ string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "udp4", srv.udpAddr)
		},
	)
	// IP literal: zero dials.
	_, ip, err := r.Resolve(context.Background(), "1.1.1.1")
	if err != nil || ip.String() != "1.1.1.1" || dials.Load() != 0 {
		t.Fatalf("literal resolve failed: ip=%v err=%v dials=%d", ip, err, dials.Load())
	}
	// First domain lookup: hits DNS.
	_, ip, err = r.Resolve(context.Background(), "Cached.Example")
	if err != nil || ip.String() != "192.0.2.42" {
		t.Fatalf("first resolve failed: ip=%v err=%v", ip, err)
	}
	firstDials := dials.Load()
	if firstDials == 0 {
		t.Fatal("expected at least one DNS dial for uncached domain")
	}
	// Second lookup (different case): cache hit, no extra dials.
	_, ip, err = r.Resolve(context.Background(), "cached.example")
	if err != nil || ip.String() != "192.0.2.42" || dials.Load() != firstDials {
		t.Fatalf("second resolve did not hit cache: ip=%v err=%v dials=%d (was %d)", ip, err, dials.Load(), firstDials)
	}
	// Expired entry: re-queries DNS.
	r.mu.Lock()
	r.cache["cached.example"] = dnsCacheEntry{ip: net.IPv4(192, 0, 2, 42), expires: time.Now().Add(-time.Second)}
	r.mu.Unlock()
	_, ip, err = r.Resolve(context.Background(), "cached.example")
	if err != nil || ip.String() != "192.0.2.42" || dials.Load() <= firstDials {
		t.Fatalf("expired resolve did not re-query: ip=%v err=%v dials=%d (was %d)", ip, err, dials.Load(), firstDials)
	}
}
