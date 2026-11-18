package probe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func loopbackTransport() (*http.Transport, error) {
	return &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
	}, nil
}

func TestProbeNowPrimaryAndDirect(t *testing.T) {
	// Mock HTTP proxy that forwards requests to mock target server and marks a header.
	var proxyHits atomic.Int32
	mockTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Via-Mock-Proxy") == "1" {
			_, _ = w.Write([]byte(`{
				"ip": "104.28.214.89",
				"success": true,
				"country_code": "us",
				"city": "San Jose",
				"connection": {"asn": 209242}
			}`))
			return
		}
		_, _ = w.Write([]byte(`{
			"ip": "203.0.113.25",
			"success": true,
			"country_code": "CN",
			"city": "Beijing",
			"connection": {"asn": 64514}
		}`))
	}))
	defer mockTarget.Close()

	mockProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		outReq.Header.Set("X-Via-Mock-Proxy", "1")
		resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer mockProxy.Close()

	mockClash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/connections" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connections": []map[string]any{
				{
					"metadata": map[string]any{
						"host":          "api.anthropic.com",
						"destinationIP": "160.79.104.10",
					},
					"chains":      []string{"美国-01", "Proxy"},
					"rule":        "DOMAIN-SUFFIX",
					"rulePayload": "anthropic.com",
				},
				{
					"metadata": map[string]any{
						"host":          "statsig.anthropic.com",
						"destinationIP": "34.120.88.21",
					},
					"chains": []string{"DIRECT"},
					"rule":   "MATCH",
				},
			},
		})
	}))
	defer mockClash.Close()

	proxyHostPort := strings.TrimPrefix(mockProxy.URL, "http://")
	mgr := NewManager("", mockClash.URL, "test-secret")
	mgr.detectSystemProxyFn = func(context.Context) string { return proxyHostPort }
	mgr.clashCandidates = nil
	mgr.endpoints = []probeEndpoint{{url: mockTarget.URL, kind: endpointIPWho}}
	mgr.directTransportFn = loopbackTransport

	snap := mgr.ProbeNow(context.Background())

	if !snap.SystemProxyEnabled {
		t.Fatal("expected SystemProxyEnabled=true")
	}
	if snap.DetectedProxy != proxyHostPort {
		t.Fatalf("DetectedProxy = %q, want %q", snap.DetectedProxy, proxyHostPort)
	}
	if proxyHits.Load() == 0 {
		t.Fatal("expected mock proxy to be hit by proxy exit probe")
	}

	if snap.ProxyExit.Error != "" {
		t.Fatalf("unexpected ProxyExit error: %s", snap.ProxyExit.Error)
	}
	if snap.ProxyExit.IP != "104.28.214.89" || snap.ProxyExit.CountryCode != "US" || snap.ProxyExit.City != "San Jose" || snap.ProxyExit.ASN != "AS209242" {
		t.Fatalf("unexpected ProxyExit: %+v", snap.ProxyExit)
	}
	if snap.ProxyExit.ProbedAt.IsZero() {
		t.Error("expected non-zero ProxyExit.ProbedAt")
	}

	if snap.TUNExit.Error != "" || snap.TUNExit.IP != "203.0.113.25" {
		t.Fatalf("unexpected TUNExit: %+v", snap.TUNExit)
	}

	if snap.DirectExit.Error != "" {
		t.Fatalf("unexpected DirectExit error: %s", snap.DirectExit.Error)
	}
	if snap.DirectExit.IP != "203.0.113.25" || snap.DirectExit.CountryCode != "CN" || snap.DirectExit.City != "Beijing" || snap.DirectExit.ASN != "AS64514" {
		t.Fatalf("unexpected DirectExit: %+v", snap.DirectExit)
	}

	if !snap.ClashActive || snap.ClashAPI != mockClash.URL {
		t.Fatalf("expected ClashActive=true and ClashAPI=%q, got active=%v api=%q", mockClash.URL, snap.ClashActive, snap.ClashAPI)
	}

	// Verify LookupClashRoute by domain (case-insensitive, trailing dot) and by dstIP.
	info, ok := mgr.LookupClashRoute("API.ANTHROPIC.COM.", "")
	if !ok || info.NodeName != "美国-01" || info.IsDirect || info.Rule != "DOMAIN-SUFFIX,anthropic.com" {
		t.Fatalf("unexpected Clash route by domain: ok=%v info=%+v", ok, info)
	}

	infoIP, ok := mgr.LookupClashRoute("", "34.120.88.21")
	if !ok || infoIP.NodeName != "DIRECT" || !infoIP.IsDirect || infoIP.Rule != "MATCH" {
		t.Fatalf("unexpected Clash route by dstIP: ok=%v info=%+v", ok, infoIP)
	}

	if _, ok := mgr.LookupClashRoute("unseen.example.com", "9.9.9.9"); ok {
		t.Fatal("expected unseen host/IP not to match Clash cache")
	}

	// Snapshot() matches ProbeNow result.
	gotSnap := mgr.Snapshot()
	if gotSnap.ProxyExit.IP != snap.ProxyExit.IP || gotSnap.DirectExit.IP != snap.DirectExit.IP {
		t.Fatalf("Snapshot mismatch: %+v vs %+v", gotSnap, snap)
	}
}

func TestProbeEndpointFallbacks(t *testing.T) {
	// 1. ipwho.is returns success=false -> fallback to ipinfo.io
	ipwhoFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success": false, "message": "rate limit"}`))
	}))
	defer ipwhoFail.Close()

	ipinfoOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip": "45.76.198.12", "country": "jp", "city": "Tokyo", "org": "AS20473 Vultr Holdings, LLC"}`))
	}))
	defer ipinfoOK.Close()

	ipifyOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip": "1.2.3.4"}`))
	}))
	defer ipifyOK.Close()

	mgr := NewManager("", "", "")
	mgr.detectSystemProxyFn = func(context.Context) string { return "" }
	mgr.clashCandidates = nil
	mgr.directTransportFn = loopbackTransport
	mgr.endpoints = []probeEndpoint{
		{url: ipwhoFail.URL, kind: endpointIPWho},
		{url: ipinfoOK.URL, kind: endpointIPInfo},
		{url: ipifyOK.URL, kind: endpointIPIfy},
	}

	snap := mgr.ProbeNow(context.Background())
	if snap.ProxyExit.IP != "" {
		t.Fatalf("expected empty ProxyExit when system proxy is off, got %+v", snap.ProxyExit)
	}
	if snap.TUNExit.Error != "" {
		t.Fatalf("unexpected TUNExit error: %s", snap.TUNExit.Error)
	}
	if snap.TUNExit.IP != "45.76.198.12" || snap.TUNExit.CountryCode != "JP" || snap.TUNExit.City != "Tokyo" || snap.TUNExit.ASN != "AS20473" {
		t.Fatalf("fallback to ipinfo failed: %+v", snap.TUNExit)
	}

	// 2. Both ipwho and ipinfo fail -> fallback to ipify
	ipinfoFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
	}))
	defer ipinfoFail.Close()

	mgr.endpoints = []probeEndpoint{
		{url: ipwhoFail.URL, kind: endpointIPWho},
		{url: ipinfoFail.URL, kind: endpointIPInfo},
		{url: ipifyOK.URL, kind: endpointIPIfy},
	}
	snap2 := mgr.ProbeNow(context.Background())
	if snap2.TUNExit.Error != "" || snap2.TUNExit.IP != "1.2.3.4" {
		t.Fatalf("fallback to ipify failed: %+v", snap2.TUNExit)
	}
}

func TestSOCKS5ProxyDial(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip": "8.8.4.4"}`))
	}))
	defer targetSrv.Close()

	// Minimal in-process SOCKS5 server accepting NO-AUTH CONNECT.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	defer ln.Close()

	var socksHits atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				var greet [2]byte
				if _, err := io.ReadFull(client, greet[:]); err != nil {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(client, methods); err != nil {
					return
				}
				_, _ = client.Write([]byte{0x05, 0x00})

				var hdr [4]byte
				if _, err := io.ReadFull(client, hdr[:]); err != nil {
					return
				}
				var host string
				switch hdr[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(client, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(client, l[:]); err != nil {
						return
					}
					b := make([]byte, l[0])
					if _, err := io.ReadFull(client, b); err != nil {
						return
					}
					host = string(b)
				default:
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(client, portBuf[:]); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBuf[:])

				up, err := net.Dial("tcp", net.JoinHostPort(host, strconvItoa(int(port))))
				if err != nil {
					_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				socksHits.Add(1)
				_, _ = client.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

				go func() { _, _ = io.Copy(up, client) }()
				_, _ = io.Copy(client, up)
			}(c)
		}
	}()

	mgr := NewManager("socks5://"+ln.Addr().String(), "", "")
	mgr.detectSystemProxyFn = func(context.Context) string { return "" }
	mgr.clashCandidates = nil
	mgr.directTransportFn = loopbackTransport
	mgr.endpoints = []probeEndpoint{{url: targetSrv.URL, kind: endpointIPIfy}}

	snap := mgr.ProbeNow(context.Background())
	if snap.ProxyExit.Error != "" || snap.ProxyExit.IP != "8.8.4.4" {
		t.Fatalf("SOCKS5 probe failed: %+v", snap.ProxyExit)
	}
	if socksHits.Load() == 0 {
		t.Fatal("expected SOCKS5 server to handle connection")
	}
}

func TestClashAutoDetectAndUpdateSettings(t *testing.T) {
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"connections":[{"metadata":{"host":"claude.ai","destinationIP":"104.18.42.19"},"chains":["日本-02","GLOBAL"],"rule":"DOMAIN-SUFFIX"}]}`))
	}))
	defer clashSrv.Close()

	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"1.1.1.1"}`))
	}))
	defer ipSrv.Close()

	mgr := NewManager("", "", "")
	mgr.detectSystemProxyFn = func(context.Context) string { return "" }
	mgr.clashCandidates = []string{"http://127.0.0.1:1", clashSrv.URL}
	mgr.directTransportFn = loopbackTransport
	mgr.endpoints = []probeEndpoint{{url: ipSrv.URL, kind: endpointIPIfy}}

	snap := mgr.ProbeNow(context.Background())
	if !snap.ClashActive || snap.ClashAPI != clashSrv.URL {
		t.Fatalf("auto-detect Clash failed: active=%v api=%q", snap.ClashActive, snap.ClashAPI)
	}
	info, ok := mgr.LookupClashRoute("claude.ai", "")
	if !ok || info.NodeName != "日本-02" {
		t.Fatalf("expected 日本-02 from auto-detected Clash, got ok=%v info=%+v", ok, info)
	}

	// UpdateSettings pointing to unreachable Clash clears cache and marks inactive.
	mgr.UpdateSettings("", "127.0.0.1:1", "new-secret")
	if _, ok := mgr.LookupClashRoute("claude.ai", ""); ok {
		t.Fatal("expected Clash cache cleared after UpdateSettings")
	}
	snap2 := mgr.ProbeNow(context.Background())
	if snap2.ClashActive {
		t.Fatal("expected ClashActive=false for unreachable controller")
	}
}

func TestStartBackgroundUpdatesAndCancelsCleanly(t *testing.T) {
	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.5"}`))
	}))
	defer ipSrv.Close()

	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"connections":[{"metadata":{"host":"api.claude.ai","destinationIP":"160.79.104.10"},"chains":["美国-01"],"rule":"DOMAIN"}]}`))
	}))
	defer clashSrv.Close()

	mgr := NewManager("", clashSrv.URL, "")
	mgr.detectSystemProxyFn = func(context.Context) string { return "" }
	mgr.clashCandidates = nil
	mgr.directTransportFn = loopbackTransport
	mgr.clashPollInterval = 40 * time.Millisecond
	mgr.endpoints = []probeEndpoint{{url: ipSrv.URL, kind: endpointIPIfy}}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	updates := make(chan Snapshot, 8)
	mgr.StartBackground(ctx, 80*time.Millisecond, func(s Snapshot) {
		select {
		case updates <- s:
		default:
		}
	})

	// Wait for at least 2 updates (initial + 1 periodic tick).
	for i := 0; i < 2; i++ {
		select {
		case s := <-updates:
			if s.TUNExit.IP != "203.0.113.5" || !s.ClashActive {
				t.Fatalf("unexpected background snapshot #%d: %+v", i, s)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for background update #%d", i)
		}
	}

	cancel()
}

func TestParseScutilProxy(t *testing.T) {
	disabled := `<dictionary> {
  FTPPassive : 1
  HTTPEnable : 0
  HTTPSEnable : 0
  ProxyAutoConfigEnable : 0
  SOCKSEnable : 0
}`
	if got := parseScutilProxy(disabled); got != "" {
		t.Fatalf("expected empty when disabled, got %q", got)
	}

	httpsEnabled := `<dictionary> {
  ExceptionsList : <array> {
    0 : 127.0.0.1
    1 : localhost
  }
  HTTPEnable : 1
  HTTPPort : 7897
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7897
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7897
  SOCKSProxy : 127.0.0.1
}`
	if got := parseScutilProxy(httpsEnabled); got != "127.0.0.1:7897" {
		t.Fatalf("expected 127.0.0.1:7897, got %q", got)
	}

	socksOnly := `<dictionary> {
  HTTPEnable : 0
  HTTPSEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}`
	if got := parseScutilProxy(socksOnly); got != "socks5://127.0.0.1:7891" {
		t.Fatalf("expected socks5://127.0.0.1:7891, got %q", got)
	}
}

func TestThreePathSeparationAndObservedProxy(t *testing.T) {
	// Target server distinguishes 3 paths via custom header / proxy forwarding.
	var proxyHits atomic.Int32
	mockTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("X-Via-Proxy") == "1":
			_, _ = w.Write([]byte(`{"ip":"198.51.100.42","success":true,"country_code":"US","city":"Washington","connection":{"asn":64512}}`))
		case r.Header.Get("X-Via-Path") == "tun":
			_, _ = w.Write([]byte(`{"ip":"192.0.2.14","success":true,"country_code":"SG","city":"Singapore","connection":{"asn":64513}}`))
		default:
			_, _ = w.Write([]byte(`{"ip":"203.0.113.25","success":true,"country_code":"CN","city":"Beijing","connection":{"asn":64514}}`))
		}
	}))
	defer mockTarget.Close()

	// Idle proxy server (e.g. Clash Verge listening on 7897 with System Proxy OFF).
	mockProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		outReq.Header.Set("X-Via-Proxy", "1")
		resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer mockProxy.Close()

	// Dedicated mock TUN server returning SG IP so TUN and Direct return distinct IPs.
	mockTUNTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"192.0.2.14","success":true,"country_code":"SG","city":"Singapore","connection":{"asn":64513}}`))
	}))
	defer mockTUNTarget.Close()

	tunTransport := func() (*http.Transport, error) {
		tunAddr := strings.TrimPrefix(mockTUNTarget.URL, "http://")
		return &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, tunAddr)
			},
		}, nil
	}

	mgr := NewManager("", "", "")
	mgr.detectSystemProxyFn = func(context.Context) string { return "" }
	mgr.clashCandidates = nil
	mgr.tunTransportFn = tunTransport
	mgr.directTransportFn = loopbackTransport
	mgr.endpoints = []probeEndpoint{{url: mockTarget.URL, kind: endpointIPWho}}

	// 1. System Proxy OFF and no observed loopback proxy: idle proxy must NOT be probed.
	snap1 := mgr.ProbeNow(context.Background())
	if proxyHits.Load() != 0 {
		t.Fatalf("expected idle proxy not to be probed, got %d hits", proxyHits.Load())
	}
	if snap1.SystemProxyEnabled || snap1.DetectedProxy != "" || snap1.ProxyExit.IP != "" {
		t.Fatalf("expected empty proxy state when disabled, got %+v", snap1)
	}
	if snap1.TUNExit.IP != "192.0.2.14" || snap1.TUNExit.CountryCode != "SG" {
		t.Fatalf("expected TUNExit=192.0.2.14(SG), got %+v", snap1.TUNExit)
	}
	if snap1.DirectExit.IP != "203.0.113.25" || snap1.DirectExit.CountryCode != "CN" {
		t.Fatalf("expected DirectExit=203.0.113.25(CN), got %+v", snap1.DirectExit)
	}

	// 2. When a monitored flow explicitly connects to local proxy, NoteObservedProxy populates ProxyExit
	// without disturbing TUNExit or DirectExit.
	proxyAddr := strings.TrimPrefix(mockProxy.URL, "http://")
	updatedCh := make(chan Snapshot, 2)
	mgr.mu.Lock()
	mgr.onUpdate = func(s Snapshot) {
		select {
		case updatedCh <- s:
		default:
		}
	}
	mgr.mu.Unlock()

	mgr.NoteObservedProxy(proxyAddr)
	select {
	case snap2 := <-updatedCh:
		if snap2.SystemProxyEnabled {
			t.Fatal("expected SystemProxyEnabled to remain false for observed-only proxy")
		}
		if snap2.DetectedProxy != proxyAddr {
			t.Fatalf("DetectedProxy = %q, want %q", snap2.DetectedProxy, proxyAddr)
		}
		if snap2.ProxyExit.IP != "198.51.100.42" || snap2.ProxyExit.CountryCode != "US" {
			t.Fatalf("expected ProxyExit=198.51.100.42(US), got %+v", snap2.ProxyExit)
		}
		if snap2.TUNExit.IP != "192.0.2.14" || snap2.TUNExit.CountryCode != "SG" {
			t.Fatalf("expected TUNExit unchanged=192.0.2.14(SG), got %+v", snap2.TUNExit)
		}
		if snap2.DirectExit.IP != "203.0.113.25" || snap2.DirectExit.CountryCode != "CN" {
			t.Fatalf("expected DirectExit unchanged=203.0.113.25(CN), got %+v", snap2.DirectExit)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for NoteObservedProxy async probe")
	}
}

func TestDarwinDirectInterfaceHelper(t *testing.T) {
	// Verify boundInterfaceControl compiles and direct interface helper handles darwin cleanly.
	iface, err := findDirectInterface()
	if err == nil && iface != nil {
		if iface.Index <= 0 {
			t.Fatalf("expected positive interface index, got %d", iface.Index)
		}
		if !strings.HasPrefix(iface.Name, "en") {
			t.Fatalf("expected en* interface, got %q", iface.Name)
		}
	}
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
