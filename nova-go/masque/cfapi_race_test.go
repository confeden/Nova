package masque

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"nova-pc/nova-go/internal/apistate"
)

func raceRequest() apiRequest {
	return apiRequest{label: "device", method: http.MethodGet, path: apiRegPath + "/x", token: "secret-token-value"}
}

// stalledListener accepts TCP and never speaks: a filter that swallows the ClientHello.
func stalledListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()
	return ln.Addr().String()
}

func newRaceClient(t *testing.T, api *fakeAPI, deadFirstAddress bool) *APIClient {
	t.Helper()
	c, err := newAPIClient(APIModeDirect, nil, NewLogger(io.Discard, false))
	if err != nil {
		t.Fatal(err)
	}
	c.state = nil
	c.rootCAs = api.roots
	c.hedgeStep = 40 * time.Millisecond
	stalled := stalledListener(t)
	c.directDial = func(ctx context.Context, ip netip.Addr) (net.Conn, error) {
		target := api.addr()
		if deadFirstAddress && ip == apiPinnedIPs[0] {
			target = stalled
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", target)
	}
	return c
}

func TestDirectRaceDoesNotWaitOutAStalledAddress(t *testing.T) {
	api := newFakeAPI(t, "", "peer")
	c := newRaceClient(t, api, true)
	started := time.Now()
	resp, err := c.do(t.Context(), raceRequest())
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Fatalf("took %s: the stalled address was waited out (its handshake timeout is 9 s)", elapsed)
	}
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Via, apiHost+"/"+apiPinnedIPs[1].String()+"/") {
		t.Fatalf("answer = %d via %q, want the second address", resp.StatusCode, resp.Via)
	}
	if w := c.winnerLabel(); !strings.HasPrefix(w, apiHost+"/"+apiPinnedIPs[1].String()+"/") {
		t.Fatalf("winner = %q", w)
	}
}

func TestDirectRaceSendsTheRequestOnce(t *testing.T) {
	api := newFakeAPI(t, "", "peer")
	c := newRaceClient(t, api, false)
	c.hedgeStep = time.Millisecond
	if _, err := c.do(t.Context(), raceRequest()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // a late second request would land here
	api.mu.Lock()
	n := len(api.requests)
	api.mu.Unlock()
	if n != 1 {
		t.Fatalf("server saw %d requests, want exactly 1 (a registration creates a device)", n)
	}
}

func TestUnreachableErrorStartsWithASummary(t *testing.T) {
	api := newFakeAPI(t, "", "peer")
	c := newRaceClient(t, api, false)
	c.directDial = func(context.Context, netip.Addr) (net.Conn, error) { return nil, errors.New("blocked") }
	c.hedgeStep = time.Millisecond
	_, err := c.do(t.Context(), raceRequest())
	if !errors.Is(err, ErrAPIUnreachable) {
		t.Fatalf("err = %v", err)
	}
	n := strconv.Itoa(len(apiProfiles()))
	want := "direct " + apiDevicesPinnedIPs[0].String() + ": " + n + "xtcp-dial; direct " + apiDevicesPinnedIPs[1].String() + ": " + n + "xtcp-dial"
	if !strings.Contains(err.Error(), ErrAPIUnreachable.Error()+": "+want) {
		t.Fatalf("err = %q, want it to lead with %q", err.Error(), want)
	}
}

func TestRoutesInterleaveAddressesAndRememberTheWinner(t *testing.T) {
	c, err := newAPIClient(APIModeDirect, nil, NewLogger(io.Discard, false))
	if err != nil {
		t.Fatal(err)
	}
	c.state = apistate.Open(filepath.Join(t.TempDir(), "state.json"))
	routes := c.routes(t.Context())
	if routes[0].profile.label != routes[1].profile.label || routes[0].ip == routes[1].ip {
		t.Fatalf("first two routes = %s, %s: want one profile on both addresses", routes[0].label(), routes[1].label())
	}
	c.state.NoteWinnerHost(apiHost, apiPinnedIPs[1].String(), "chrome-multisplit-540")
	routes = c.routes(t.Context())
	wantTotal := (len(apiDevicesPinnedIPs) + len(apiLegacyPinnedIPs)) * len(apiProfiles())
	if routes[0].label() != apiHost+"/"+apiPinnedIPs[1].String()+"/chrome-multisplit-540" || len(routes) != wantTotal {
		t.Fatalf("remembered route not first: %s (%d routes)", routes[0].label(), len(routes))
	}
	// Legacy entry without host matches by ip/profile suffix.
	c.state.NoteWinner(apiLegacyPinnedIPs[0].String(), "chrome-multisplit-540")
	routes = c.routes(t.Context())
	if routes[0].label() != apiFallbackHost+"/"+apiLegacyPinnedIPs[0].String()+"/chrome-multisplit-540" {
		t.Fatalf("legacy remembered route not first: %s", routes[0].label())
	}
}

func TestDirectFallsBackToLegacyHostOnlyOnTransportError(t *testing.T) {
	api := newFakeAPI(t, "", "peer")
	c := newRaceClient(t, api, false)
	c.hedgeStep = time.Millisecond
	// Fail all primary IPs at TCP dial so direct must fall back to api.cloudflareclient.com.
	c.directDial = func(ctx context.Context, ip netip.Addr) (net.Conn, error) {
		if ip == apiDevicesPinnedIPs[0] || ip == apiDevicesPinnedIPs[1] {
			return nil, errors.New("primary blocked")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", api.addr())
	}
	resp, err := c.do(t.Context(), raceRequest())
	if err != nil {
		t.Fatalf("fallback failed: %v", err)
	}
	if !strings.HasPrefix(resp.Via, apiFallbackHost+"/") {
		t.Fatalf("via = %q, want fallback host %s", resp.Via, apiFallbackHost)
	}

	// Non-200 HTTP answer on primary must NOT retry on the fallback host.
	badAPI := newFakeAPI(t, "", "peer")
	badAPI.mu.Lock()
	badAPI.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badAPI.mu.Lock()
		badAPI.requests = append(badAPI.requests, r.Method+" "+r.URL.Path)
		badAPI.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"success":false,"errors":["bad"]}`)
	})
	badAPI.mu.Unlock()
	c2 := newRaceClient(t, badAPI, false)
	resp2, err := c2.do(t.Context(), raceRequest())
	if err != nil || resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("resp2=%+v err=%v", resp2, err)
	}
	badAPI.mu.Lock()
	n := len(badAPI.requests)
	badAPI.mu.Unlock()
	if n != 1 {
		t.Fatalf("server saw %d requests, want 1 (HTTP 400 ends the direct group)", n)
	}
}

func TestProxy403FallsBackToLegacyHost(t *testing.T) {
	api := newFakeAPI(t, "", "peer")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				line := strings.SplitN(string(buf[:n]), "\r\n", 2)[0]
				if strings.Contains(line, apiHost+":443") {
					_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
					return
				}
				if strings.Contains(line, apiFallbackHost+":443") {
					up, err := net.Dial("tcp4", api.addr())
					if err != nil {
						return
					}
					defer up.Close()
					_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
					go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
					_, _ = io.Copy(c, up)
				}
			}(conn)
		}
	}()
	c, err := newAPIClient(APIModeProxy, []string{"http://" + ln.Addr().String()}, NewLogger(io.Discard, false))
	if err != nil {
		t.Fatal(err)
	}
	c.state = nil
	c.rootCAs = api.roots
	resp, err := c.do(t.Context(), raceRequest())
	if err != nil {
		t.Fatalf("proxy fallback failed: %v", err)
	}
	if !strings.HasSuffix(resp.Via, "/"+apiFallbackHost) {
		t.Fatalf("via = %q, want fallback host %s", resp.Via, apiFallbackHost)
	}
}

func TestQuarantinedProxyIsSkippedWithoutProbing(t *testing.T) {
	c, err := newAPIClient(APIModeAuto, []string{"https://u:secret@relay.test:2053"}, NewLogger(io.Discard, false))
	if err != nil {
		t.Fatal(err)
	}
	c.state = apistate.Open(filepath.Join(t.TempDir(), "state.json"))
	c.state.NoteProxyDead("https://relay.test:2053")

	started := time.Now()
	routes := c.routes(t.Context())
	if time.Since(started) > time.Second {
		t.Fatal("a quarantined proxy was probed")
	}
	for _, r := range routes {
		if r.kind == "proxy" {
			t.Fatal("a quarantined proxy was offered")
		}
	}
	notes := c.takeSkipNotes()
	if len(notes) != 1 || notes[0].class != "skipped" || strings.Contains(notes[0].text+notes[0].label, "secret") {
		t.Fatalf("notes = %+v", notes)
	}
	// A dead remote proxy found by the probe is quarantined for the next run.
	c2, _ := newAPIClient(APIModeAuto, []string{"http://127.0.0.1:1"}, NewLogger(io.Discard, false))
	c2.state = apistate.Open(filepath.Join(t.TempDir(), "state2.json"))
	c2.routes(t.Context())
	if _, dead := c2.state.ProxyDead("http://127.0.0.1:1"); dead {
		t.Fatal("a loopback proxy must never be quarantined")
	}
}
