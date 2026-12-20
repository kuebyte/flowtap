package guard

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/probe"
	"github.com/kouxh/flowtap/core/internal/rules"
)

func reserveFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startMockHTTPUpstream(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method == http.MethodConnect {
			upConn, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = upConn.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, _, err := hj.Hijack()
			if err != nil {
				_ = upConn.Close()
				return
			}
			_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() {
				defer upConn.Close()
				defer clientConn.Close()
				relayBidirectional(clientConn, clientConn, upConn)
			}()
			return
		}
		// Plain HTTP proxy forwarding
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
}

func TestGatewayHTTPConnectAndCountryLockFailClosed(t *testing.T) {
	// Echo TCP server as ultimate target
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var upHits atomic.Int32
	mockUp := startMockHTTPUpstream(t, &upHits)
	defer mockUp.Close()

	var currentCountry atomic.Value
	currentCountry.Store("US")

	port := reserveFreePort(t)
	gw := NewGateway(config.GuardConfig{
		Enabled:          true,
		ListenPort:       port,
		UpstreamAddr:     strings.TrimPrefix(mockUp.URL, "http://"),
		AllowedCountries: []string{"US"},
		FailClosed:       true,
	}, nil, nil)
	gw.sysProxyFn = nil
	gw.probeFn = func(_ context.Context, _ string) probe.ExitInfo {
		cc := currentCountry.Load().(string)
		return probe.ExitInfo{
			IP:          "198.51.100.42",
			CountryCode: cc,
			City:        "Washington",
			ASN:         "AS64512",
			LatencyMs:   42,
			ProbedAt:    time.Now(),
		}
	}
	defer gw.Close()

	if err := gw.ApplyConfig(gw.cfg); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	st := gw.ProbeUpstream(context.Background())
	if !st.Healthy || st.State != StateReady {
		t.Fatalf("expected healthy/ready state, got %+v", st)
	}

	// 1. Allowed US exit: HTTP CONNECT tunnel succeeds and echoes payload
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial gateway: %v", err)
	}
	_, _ = io.WriteString(conn, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoLn.Addr().String(), echoLn.Addr().String()))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected CONNECT 200, got resp=%v err=%v", resp, err)
	}
	_, _ = io.WriteString(conn, "hello-guard")
	buf := make([]byte, 11)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "hello-guard" {
		t.Fatalf("echo mismatch: %q err=%v", string(buf), err)
	}
	_ = conn.Close()
	if upHits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", upHits.Load())
	}

	// 2. Country drifts to SG -> Fail-Closed MUST trip and block with 503 without touching upstream!
	currentCountry.Store("SG")
	st2 := gw.ProbeUpstream(context.Background())
	if st2.Healthy || st2.State != StateTripped {
		t.Fatalf("expected tripped state on country drift, got %+v", st2)
	}

	conn2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial gateway 2: %v", err)
	}
	defer conn2.Close()
	_, _ = io.WriteString(conn2, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoLn.Addr().String(), echoLn.Addr().String()))
	resp2, err := http.ReadResponse(bufio.NewReader(conn2), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read blocked response: %v", err)
	}
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable when tripped, got %d", resp2.StatusCode)
	}
	if upHits.Load() != 1 {
		t.Fatalf("expected upstream NOT to be hit while tripped; hits=%d", upHits.Load())
	}
	finalSt := gw.Status()
	if finalSt.BlockedCount != 1 || finalSt.ForwardedCount != 1 {
		t.Fatalf("unexpected counters: forwarded=%d blocked=%d", finalSt.ForwardedCount, finalSt.BlockedCount)
	}
}

func TestGatewaySOCKS5ClientAndDomainAllowlist(t *testing.T) {
	// Plain HTTP backend target
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-from-target")
	}))
	defer targetSrv.Close()

	var upHits atomic.Int32
	mockUp := startMockHTTPUpstream(t, &upHits)
	defer mockUp.Close()

	rEngine := rules.NewEngine(nil, []config.DomainRule{
		{ID: "d1", Pattern: "*.anthropic.com", Enabled: true},
	})

	port := reserveFreePort(t)
	gw := NewGateway(config.GuardConfig{
		Enabled:          true,
		ListenPort:       port,
		UpstreamAddr:     strings.TrimPrefix(mockUp.URL, "http://"),
		FailClosed:       true,
		OnlyAllowedHosts: true,
	}, rEngine, nil)
	gw.sysProxyFn = nil
	gw.probeFn = func(_ context.Context, _ string) probe.ExitInfo {
		return probe.ExitInfo{IP: "198.51.100.42", CountryCode: "US", ProbedAt: time.Now()}
	}
	defer gw.Close()

	if err := gw.ApplyConfig(gw.cfg); err != nil {
		t.Fatal(err)
	}
	gw.ProbeUpstream(context.Background())

	// 1. SOCKS5 client attempting disallowed domain -> MUST receive 0x02 blocked
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	var gReply [2]byte
	if _, err := io.ReadFull(c, gReply[:]); err != nil || gReply != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected socks5 greeting reply: %v err=%v", gReply, err)
	}
	dom := "blocked.example.com"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(dom))}, dom...)
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], 443)
	req = append(req, pbuf[:]...)
	_, _ = c.Write(req)
	var cReply [10]byte
	if _, err := io.ReadFull(c, cReply[:]); err != nil {
		t.Fatalf("read socks5 connect reply: %v", err)
	}
	if cReply[1] != 0x02 {
		t.Fatalf("expected socks5 reply 0x02 (not allowed), got 0x%02x", cReply[1])
	}
	_ = c.Close()

	// 2. Disable strict block -> non-AI host passes through directly without hitting upstream proxy!
	cfg2 := gw.cfg
	cfg2.OnlyAllowedHosts = false
	if err := gw.ApplyConfig(cfg2); err != nil {
		t.Fatal(err)
	}
	gw.ProbeUpstream(context.Background())

	hitsBefore := upHits.Load()
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}
	resp, err := client.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("plain HTTP passthrough via gateway failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok-from-target" {
		t.Fatalf("unexpected body: %q", string(body))
	}
	if upHits.Load() != hitsBefore {
		t.Fatalf("expected non-AI host to passthrough directly, but upstream hits increased from %d to %d", hitsBefore, upHits.Load())
	}
	if st := gw.Status(); st.PassthroughCount != 1 {
		t.Fatalf("expected PassthroughCount=1, got %d", st.PassthroughCount)
	}
}

func TestGatewayPerProviderUpstreamAndSystemProxyLifecycle(t *testing.T) {
	var defHits, openaiHits atomic.Int32
	defUp := startMockHTTPUpstream(t, &defHits)
	defer defUp.Close()
	openaiUp := startMockHTTPUpstream(t, &openaiHits)
	defer openaiUp.Close()

	defAddr := strings.TrimPrefix(defUp.URL, "http://")
	openaiAddr := strings.TrimPrefix(openaiUp.URL, "http://")

	provs := []config.AIProvider{
		{ID: "claude", Name: "Claude", Domains: []string{"*.anthropic.com"}, Enabled: true, GuardEnabled: true},
		{ID: "openai", Name: "OpenAI", Domains: []string{"*.openai.com"}, Enabled: true, GuardEnabled: true, UpstreamAddr: openaiAddr},
	}
	rEngine := rules.NewProviderEngine(provs, nil)

	var sysProxyEvents []bool
	var sysProxyURLs []string
	port := reserveFreePort(t)
	gw := NewGateway(config.GuardConfig{
		Enabled:      true,
		ListenPort:   port,
		UpstreamAddr: defAddr,
		FailClosed:   true,
		SystemProxy:  true,
	}, rEngine, nil)
	gw.probeFn = func(_ context.Context, addr string) probe.ExitInfo {
		if addr == openaiAddr {
			return probe.ExitInfo{IP: "45.76.198.12", CountryCode: "JP", ProbedAt: time.Now()}
		}
		return probe.ExitInfo{IP: "198.51.100.42", CountryCode: "US", ProbedAt: time.Now()}
	}
	gw.sysProxyFn = func(enabled bool, _ int, pacURL string) (bool, error) {
		sysProxyEvents = append(sysProxyEvents, enabled)
		if pacURL != "" {
			sysProxyURLs = append(sysProxyURLs, pacURL)
		}
		return enabled, nil
	}
	gw.sysProxyInspectFn = func(int) SystemProxyInspection {
		return SystemProxyInspection{PACActive: true}
	}

	if err := gw.ApplyConfig(gw.cfg); err != nil {
		t.Fatal(err)
	}
	st := gw.ProbeUpstream(context.Background())
	if !st.SystemProxyActive {
		t.Fatal("expected SystemProxyActive=true")
	}
	if len(sysProxyURLs) != 1 || !strings.Contains(sysProxyURLs[0], fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?v=1", port)) {
		t.Fatalf("unexpected PAC URL: %v", sysProxyURLs)
	}

	// Verify GET /proxy.pac serves valid PAC script routing guarded domains to PROXY and others to DIRECT.
	pacResp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 2 * time.Second}).Get(fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", port))
	if err != nil {
		t.Fatalf("GET /proxy.pac failed: %v", err)
	}
	pacBytes, _ := io.ReadAll(pacResp.Body)
	_ = pacResp.Body.Close()
	pacText := string(pacBytes)
	if pacResp.StatusCode != http.StatusOK || !strings.Contains(pacResp.Header.Get("Content-Type"), "proxy-autoconfig") {
		t.Fatalf("unexpected PAC headers: status=%d ct=%q", pacResp.StatusCode, pacResp.Header.Get("Content-Type"))
	}
	if !strings.Contains(pacText, `"anthropic.com"`) ||
		!strings.Contains(pacText, `".openai.com"`) ||
		!strings.Contains(pacText, fmt.Sprintf(`"PROXY 127.0.0.1:%d"`, port)) ||
		!strings.Contains(pacText, `return "DIRECT";`) {
		t.Fatalf("unexpected PAC script:\n%s", pacText)
	}

	// NotifyProvidersUpdated bumps PAC URL version so macOS reloads rules immediately.
	gw.NotifyProvidersUpdated()
	if len(sysProxyURLs) < 2 || !strings.Contains(sysProxyURLs[1], "?v=2") {
		t.Fatalf("expected PAC version bump on NotifyProvidersUpdated, got %v", sysProxyURLs)
	}

	if st.ProviderExits["claude"].IP != "198.51.100.42" || st.ProviderExits["openai"].IP != "45.76.198.12" {
		t.Fatalf("unexpected ProviderExits: %+v", st.ProviderExits)
	}

	// Verify route decisions cleanly split default upstream vs per-provider upstream vs passthrough.
	act1, up1, _ := gw.resolveRoute("api.anthropic.com")
	if act1 != routeActionForward || up1 != defAddr {
		t.Fatalf("claude route = (%v, %q), want forward via %q", act1, up1, defAddr)
	}
	act2, up2, _ := gw.resolveRoute("api.openai.com")
	if act2 != routeActionForward || up2 != openaiAddr {
		t.Fatalf("openai route = (%v, %q), want forward via %q", act2, up2, openaiAddr)
	}
	act3, _, _ := gw.resolveRoute("github.com")
	if act3 != routeActionPassthrough {
		t.Fatalf("github.com route = %v, want passthrough", act3)
	}

	gw.Close()
	if len(sysProxyEvents) < 2 || !sysProxyEvents[0] || sysProxyEvents[len(sysProxyEvents)-1] {
		t.Fatalf("expected sysProxy enable then disable on Close, got %v", sysProxyEvents)
	}
}

func TestGatewayRejectsSelfLoop(t *testing.T) {
	gw := NewGateway(config.GuardConfig{}, nil, nil)
	gw.sysProxyFn = nil
	err := gw.ApplyConfig(config.GuardConfig{
		Enabled:      true,
		ListenPort:   18900,
		UpstreamAddr: "127.0.0.1:18900",
		FailClosed:   true,
	})
	if err == nil {
		t.Fatal("expected self-loop error when UpstreamAddr points to ListenPort")
	}
}

func TestSeatbeltProfileAndEnv(t *testing.T) {
	p := BuildSeatbeltProfile(18900)
	if !strings.Contains(p, `(deny network-outbound)`) ||
		!strings.Contains(p, `/var/run/mDNSResponder`) ||
		!strings.Contains(p, `"localhost:18900"`) {
		t.Fatalf("unexpected seatbelt profile:\n%s", p)
	}

	env := BuildGuardEnv([]string{"PATH=/usr/bin", "NO_PROXY=*.anthropic.com", "HTTPS_PROXY=http://old:1234"}, 18900)
	kv := make(map[string]string)
	for _, e := range env {
		if k, v, ok := strings.Cut(e, "="); ok {
			kv[k] = v
		}
	}
	if kv["HTTPS_PROXY"] != "http://127.0.0.1:18900" || kv["ALL_PROXY"] != "http://127.0.0.1:18900" || kv["all_proxy"] != "http://127.0.0.1:18900" {
		t.Fatalf("unexpected proxy env: %+v", kv)
	}
	if kv["NO_PROXY"] != "" || kv["no_proxy"] != "" {
		t.Fatalf("expected NO_PROXY cleared, got %q / %q", kv["NO_PROXY"], kv["no_proxy"])
	}
	if kv["FLOWTAP_GUARD_ACTIVE"] != "1" {
		t.Fatalf("expected FLOWTAP_GUARD_ACTIVE=1")
	}
	if kv["NODE_USE_ENV_PROXY"] != "1" {
		t.Fatalf("expected NODE_USE_ENV_PROXY=1")
	}
}

func TestGatewayTransientProbeTimeoutDoesNotBlock(t *testing.T) {
	var upHits atomic.Int32
	mockUp := startMockHTTPUpstream(t, &upHits)
	defer mockUp.Close()
	upAddr := strings.TrimPrefix(mockUp.URL, "http://")

	var probeMode atomic.Int32 // 0=ok(US), 1=timeout, 2=ip-only(no country), 3=country-drift(SG)
	var tcpAlive atomic.Bool
	tcpAlive.Store(true)
	initProbeGate := make(chan struct{})
	var initProbeDone atomic.Bool
	initProbeFinished := make(chan struct{})

	port := reserveFreePort(t)
	gw := NewGateway(config.GuardConfig{
		Enabled:          true,
		ListenPort:       port,
		UpstreamAddr:     upAddr,
		AllowedCountries: []string{"US"},
		FailClosed:       true,
	}, nil, nil)
	gw.sysProxyFn = nil
	gw.tcpReachableFn = func(_ string) bool { return tcpAlive.Load() }
	gw.SetCountryLookup(func(ip string) string {
		if ip == "198.51.100.42" {
			return "US"
		}
		return ""
	})
	gw.probeFn = func(_ context.Context, _ string) probe.ExitInfo {
		<-initProbeGate
		if initProbeDone.CompareAndSwap(false, true) {
			defer close(initProbeFinished)
		}
		switch probeMode.Load() {
		case 1:
			return probe.ExitInfo{ProbedAt: time.Now(), Error: "context deadline exceeded"}
		case 2:
			return probe.ExitInfo{IP: "198.51.100.42", ProbedAt: time.Now()}
		case 3:
			return probe.ExitInfo{IP: "192.0.2.14", CountryCode: "SG", ProbedAt: time.Now()}
		default:
			return probe.ExitInfo{IP: "198.51.100.42", CountryCode: "US", ProbedAt: time.Now()}
		}
	}
	defer gw.Close()

	if err := gw.ApplyConfig(gw.cfg); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}

	// 0. Before initial probe finishes, route still forwards through reachable upstream instead of dropping with 503.
	if act, gotUp, _ := gw.resolveRoute("api.openai.com"); act != routeActionForward || gotUp != upAddr {
		t.Fatalf("expected forward during initial probing while TCP reachable, got (%v, %q)", act, gotUp)
	}

	// Release ApplyConfig's initial background probe and wait for it to settle cleanly.
	close(initProbeGate)
	<-initProbeFinished

	// 1. Initial good probe -> Ready.
	st := gw.ProbeUpstream(context.Background())
	if !st.Healthy || st.State != StateReady {
		t.Fatalf("expected ready, got %+v", st)
	}

	// 2. Transient probe timeout #1 & #2 while TCP is alive -> MUST stay Ready & keep forwarding!
	probeMode.Store(1)
	for i := 1; i <= 2; i++ {
		st = gw.ProbeUpstream(context.Background())
		if !st.Healthy || st.State != StateReady {
			t.Fatalf("transient timeout #%d unexpectedly tripped guard: %+v", i, st)
		}
		if act, _, _ := gw.resolveRoute("daily-cloudcode-pa.googleapis.com"); act != routeActionForward {
			t.Fatalf("transient timeout #%d blocked request instead of forwarding", i)
		}
	}

	// 3. IP-only fallback (e.g. api.ipify.org) gets enriched via offline GeoIP -> resets fail counter & stays Ready.
	probeMode.Store(2)
	st = gw.ProbeUpstream(context.Background())
	if !st.Healthy || st.State != StateReady || st.UpstreamExit.CountryCode != "US" {
		t.Fatalf("expected offline GeoIP fallback to resolve US, got %+v", st)
	}

	// 4. Three consecutive probe timeouts -> trips Fail-Closed.
	probeMode.Store(1)
	_ = gw.ProbeUpstream(context.Background())
	_ = gw.ProbeUpstream(context.Background())
	st = gw.ProbeUpstream(context.Background())
	if st.Healthy || st.State != StateTripped {
		t.Fatalf("expected tripped after %d consecutive probe timeouts, got %+v", maxTransientProbeFails, st)
	}

	// 5. Recover then verify dead TCP port trips IMMEDIATELY on first failure.
	probeMode.Store(0)
	st = gw.ProbeUpstream(context.Background())
	if !st.Healthy {
		t.Fatalf("expected recovery, got %+v", st)
	}
	tcpAlive.Store(false)
	probeMode.Store(1)
	st = gw.ProbeUpstream(context.Background())
	if st.Healthy || st.State != StateTripped {
		t.Fatalf("expected immediate trip when upstream TCP port is dead, got %+v", st)
	}

	// 6. Recover then verify positive country drift trips IMMEDIATELY.
	tcpAlive.Store(true)
	probeMode.Store(0)
	_ = gw.ProbeUpstream(context.Background())
	probeMode.Store(3)
	st = gw.ProbeUpstream(context.Background())
	if st.Healthy || st.State != StateTripped {
		t.Fatalf("expected immediate trip on real country drift, got %+v", st)
	}
}

func TestGatewayDisabledSilentPassthrough(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct-passthrough-ok")
	}))
	defer targetSrv.Close()

	var upHits atomic.Int32
	mockUp := startMockHTTPUpstream(t, &upHits)
	defer mockUp.Close()
	upAddr := strings.TrimPrefix(mockUp.URL, "http://")

	provs := []config.AIProvider{
		{ID: "openai", Name: "OpenAI", Domains: []string{"*.chatgpt.com"}, Enabled: true, GuardEnabled: true},
	}
	rEngine := rules.NewProviderEngine(provs, nil)

	var sysProxyStates []bool
	port := reserveFreePort(t)
	gw := NewGateway(config.GuardConfig{
		Enabled:      true,
		ListenPort:   port,
		UpstreamAddr: upAddr,
		FailClosed:   true,
		SystemProxy:  true,
	}, rEngine, nil)
	gw.probeFn = func(_ context.Context, _ string) probe.ExitInfo {
		return probe.ExitInfo{IP: "198.51.100.42", CountryCode: "US", ProbedAt: time.Now()}
	}
	gw.sysProxyFn = func(enabled bool, _ int, _ string) (bool, error) {
		sysProxyStates = append(sysProxyStates, enabled)
		return enabled, nil
	}
	defer gw.Close()

	if err := gw.ApplyConfig(gw.cfg); err != nil {
		t.Fatal(err)
	}
	gw.ProbeUpstream(context.Background())

	// Turn Guard OFF: PAC must be disabled, /proxy.pac must return pure DIRECT,
	// and existing clients still using 127.0.0.1:<port> must seamlessly passthrough without hitting upstream.
	offCfg := gw.cfg
	offCfg.Enabled = false
	offCfg.SystemProxy = false
	if err := gw.ApplyConfig(offCfg); err != nil {
		t.Fatal(err)
	}

	if len(sysProxyStates) < 2 || sysProxyStates[len(sysProxyStates)-1] {
		t.Fatalf("expected system proxy disabled on turn-off, got %v", sysProxyStates)
	}
	if st := gw.Status(); st.Enabled || st.State != StateDisabled {
		t.Fatalf("expected disabled status, got %+v", st)
	}

	// /proxy.pac should return pure DIRECT when disabled.
	pacResp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 2 * time.Second}).Get(fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", port))
	if err != nil {
		t.Fatalf("GET /proxy.pac while disabled failed: %v", err)
	}
	pacBody, _ := io.ReadAll(pacResp.Body)
	_ = pacResp.Body.Close()
	if strings.Contains(string(pacBody), "PROXY 127.0.0.1") {
		t.Fatalf("expected pure DIRECT PAC when disabled, got:\n%s", string(pacBody))
	}

	// Existing client sending traffic to 127.0.0.1:<port> still succeeds via silent passthrough (zero upstream hits!).
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 3 * time.Second}
	resp, err := client.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("expected silent passthrough when disabled, got error: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "direct-passthrough-ok" {
		t.Fatalf("unexpected passthrough body: %q", string(body))
	}
	if upHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits in silent passthrough mode, got %d", upHits.Load())
	}
}

func TestGatewayFallbackProxyPACAndRouting(t *testing.T) {
	var aiHits, fbHits atomic.Int32
	aiUp := startMockHTTPUpstream(t, &aiHits)
	defer aiUp.Close()
	fbUp := startMockHTTPUpstream(t, &fbHits)
	defer fbUp.Close()

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-from-site")
	}))
	defer targetSrv.Close()

	aiAddr := strings.TrimPrefix(aiUp.URL, "http://")
	fbAddr := strings.TrimPrefix(fbUp.URL, "http://")

	provs := []config.AIProvider{
		{ID: "claude", Name: "Claude", Domains: []string{"*.anthropic.com"}, Enabled: true, GuardEnabled: true},
	}
	rEngine := rules.NewProviderEngine(provs, nil)

	port := reserveFreePort(t)
	gw := NewGateway(config.GuardConfig{
		Enabled:       true,
		ListenPort:    port,
		UpstreamAddr:  aiAddr,
		FallbackProxy: fbAddr,
		FailClosed:    true,
		SystemProxy:   false,
	}, rEngine, nil)
	gw.sysProxyFn = nil
	gw.probeFn = func(_ context.Context, _ string) probe.ExitInfo {
		return probe.ExitInfo{IP: "198.51.100.42", CountryCode: "US", ProbedAt: time.Now()}
	}
	defer gw.Close()

	if err := gw.ApplyConfig(gw.cfg); err != nil {
		t.Fatal(err)
	}
	gw.ProbeUpstream(context.Background())

	// 1. Self-loop fallback proxy must be rejected.
	badCfg := gw.cfg
	badCfg.FallbackProxy = fmt.Sprintf("127.0.0.1:%d", port)
	if err := gw.ApplyConfig(badCfg); err == nil {
		t.Fatal("expected self-loop error for FallbackProxy pointing to ListenPort")
	}

	// 2. PAC routes AI to FlowTap (no DIRECT fallback), LAN to DIRECT, and other sites to FallbackProxy; DIRECT.
	pacResp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 2 * time.Second}).Get(fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", port))
	if err != nil {
		t.Fatalf("GET /proxy.pac failed: %v", err)
	}
	pacBytes, _ := io.ReadAll(pacResp.Body)
	_ = pacResp.Body.Close()
	pac := string(pacBytes)
	wantAI := fmt.Sprintf(`if (guarded) return "PROXY 127.0.0.1:%d";`, port)
	wantFB := fmt.Sprintf(`return "PROXY %s; DIRECT";`, fbAddr)
	if !strings.Contains(pac, wantAI) || !strings.Contains(pac, wantFB) || !strings.Contains(pac, `isPlainHostName(h)`) {
		t.Fatalf("unexpected PAC with fallback:\n%s", pac)
	}

	// Verify BuildPACScript compiles prefix/mid globs into anchored regex and excludes ignoredDomains.
	globPAC := BuildPACScript(
		port,
		[]config.AIProvider{{
			ID:           "gemini",
			Name:         "Gemini",
			Domains:      []string{"*-aiplatform.googleapis.com", "aiplatform.*.rep.googleapis.com", "oauth2.googleapis.com"},
			Enabled:      true,
			GuardEnabled: true,
		}},
		[]config.DomainRule{{ID: "ign1", Pattern: "oauth2.googleapis.com", Enabled: true}},
		fbAddr,
	)
	if !strings.Contains(globPAC, `/^[a-z0-9-]+-aiplatform\.googleapis\.com$/.test(h)`) ||
		!strings.Contains(globPAC, `/^aiplatform\.[a-z0-9-]+\.rep\.googleapis\.com$/.test(h)`) ||
		!strings.Contains(globPAC, `var ignored = h === "oauth2.googleapis.com";`) {
		t.Fatalf("unexpected glob/ignored PAC:\n%s", globPAC)
	}

	// 3. Route decision: AI -> aiAddr, public non-AI -> passthrough via fbAddr, private LAN -> direct passthrough ("").
	act1, up1, _ := gw.resolveRoute("api.anthropic.com")
	if act1 != routeActionForward || up1 != aiAddr {
		t.Fatalf("claude route = (%v, %q), want forward via %q", act1, up1, aiAddr)
	}
	act2, up2, _ := gw.resolveRoute("github.com")
	if act2 != routeActionPassthrough || up2 != fbAddr {
		t.Fatalf("github.com route = (%v, %q), want passthrough via %q", act2, up2, fbAddr)
	}
	act3, up3, _ := gw.resolveRoute("10.1.11.241")
	if act3 != routeActionPassthrough || up3 != "" {
		t.Fatalf("private LAN route = (%v, %q), want direct passthrough", act3, up3)
	}
	act4, up4, _ := gw.resolveRoute("127.0.0.1")
	if act4 != routeActionPassthrough || up4 != "" {
		t.Fatalf("loopback route = (%v, %q), want direct passthrough", act4, up4)
	}

	// 4. Localhost target through gateway skips fallback proxy and goes direct.
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 3 * time.Second}
	resp, err := client.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("localhost passthrough failed: %v", err)
	}
	_ = resp.Body.Close()
	if fbHits.Load() != 0 || aiHits.Load() != 0 {
		t.Fatalf("expected loopback request to skip both proxies, got fb=%d ai=%d", fbHits.Load(), aiHits.Load())
	}

	// 5. Public non-AI CONNECT request routes via fallback proxy (NOT AI upstream).
	// Use a dedicated local echo server reached through mock fallback proxy by requesting a non-private host via dialPassthroughTarget.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	echoPort, _ := strconv.Atoi(echoPortStr)
	conn, err := dialPassthroughTarget(context.Background(), fbAddr, echoHost, uint16(echoPort))
	if err != nil {
		t.Fatalf("dialPassthroughTarget via fallback failed: %v", err)
	}
	_, _ = io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo mismatch: %q err=%v", string(buf), err)
	}
	_ = conn.Close()
	if fbHits.Load() != 1 || aiHits.Load() != 0 {
		t.Fatalf("expected 1 fallback hit and 0 AI hits, got fb=%d ai=%d", fbHits.Load(), aiHits.Load())
	}

	// 6. If fallback proxy is offline, dialPassthroughTarget gracefully falls back to direct instead of failing!
	deadPort := reserveFreePort(t)
	echoLn2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn2.Close()
	go func() {
		c, err := echoLn2.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	eh2, ep2Str, _ := net.SplitHostPort(echoLn2.Addr().String())
	ep2, _ := strconv.Atoi(ep2Str)
	conn2, err := dialPassthroughTarget(context.Background(), fmt.Sprintf("127.0.0.1:%d", deadPort), eh2, uint16(ep2))
	if err != nil {
		t.Fatalf("expected graceful direct fallback when daily proxy is offline, got %v", err)
	}
	_ = conn2.Close()
}

func TestStrictFailClosedExactIPLockAndClashRules(t *testing.T) {
	var hits atomic.Int32
	mockUp := startMockHTTPUpstream(t, &hits)
	defer mockUp.Close()

	re := rules.NewProviderEngine(config.DefaultProviders(), nil)
	port := reserveFreePort(t)
	gw := NewGateway(config.GuardConfig{
		Enabled:          true,
		ListenPort:       port,
		UpstreamAddr:     strings.TrimPrefix(mockUp.URL, "http://"),
		AllowedCountries: []string{"US"},
		AllowedIPs:       []string{"198.51.100.42"},
		FailClosed:       true,
		StrictFailClosed: true,
	}, re, nil)
	gw.sysProxyFn = nil
	gw.sysProxyInspectFn = nil
	gw.tcpReachableFn = func(string) bool { return true }

	blockedCh := make(chan BlockedEvent, 4)
	gw.SetOnBlocked(func(ev BlockedEvent) {
		blockedCh <- ev
	})

	var currentIP atomic.Value
	currentIP.Store("198.51.100.42")
	gw.probeFn = func(_ context.Context, _ string) probe.ExitInfo {
		return probe.ExitInfo{
			IP:          currentIP.Load().(string),
			CountryCode: "US",
			LatencyMs:   30,
			ProbedAt:    time.Now(),
		}
	}
	defer gw.Close()

	// 未完成首次探测前，严格模式必须拦截首包。
	if err := gw.ApplyConfig(gw.cfg); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	if _, err := gw.DialGuarded(t.Context(), "api.anthropic.com", 443); err == nil {
		t.Fatalf("strict fail-closed 模式下首次探测未完成应拦截首包")
	}
	select {
	case ev := <-blockedCh:
		if ev.ProviderID != "claude" || ev.TargetHost != "api.anthropic.com" {
			t.Fatalf("unexpected blocked event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected onBlocked callback to fire")
	}

	// 探测通过且精确 IP 命中后进入 ready。
	st := gw.ProbeUpstream(t.Context())
	if !st.Healthy || st.State != StateReady {
		t.Fatalf("expected ready state when exact IP matches, got %+v", st)
	}

	// 哪怕国家仍为 US，但出口 IP 变动时，精确 IP 锁必须熔断。
	currentIP.Store("203.0.113.99")
	st2 := gw.ProbeUpstream(t.Context())
	if st2.Healthy || st2.State != StateTripped || !strings.Contains(st2.TrippedReason, "出口 IP 漂移") {
		t.Fatalf("expected tripped on exact IP drift, got %+v", st2)
	}

	// 验证 /clash-rules.yaml 端点正确输出规则并过滤忽略域名。
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Get(fmt.Sprintf("http://127.0.0.1:%d/clash-rules.yaml", port))
	if err != nil {
		t.Fatalf("GET /clash-rules.yaml failed: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	body := string(raw)
	if !strings.Contains(body, "DOMAIN-SUFFIX,anthropic.com") || !strings.Contains(body, "DOMAIN,generativelanguage.googleapis.com") {
		t.Fatalf("unexpected clash rules yaml:\n%s", body)
	}
}

func TestParseScutilProxyInspection(t *testing.T) {
	cleanPAC := `<dictionary> {
  HTTPEnable : 0
  HTTPSEnable : 0
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://127.0.0.1:18900/proxy.pac?v=2
  SOCKSEnable : 0
}`
	if res := parseScutilProxyInspection(cleanPAC, 18900); !res.PACActive || res.ConflictReason != "" {
		t.Fatalf("expected clean PAC active, got %+v", res)
	}

	wipedByClash := `<dictionary> {
  HTTPEnable : 0
  HTTPSEnable : 0
  ProxyAutoConfigEnable : 0
  SOCKSEnable : 0
}`
	if res := parseScutilProxyInspection(wipedByClash, 18900); res.PACActive || res.ConflictReason == "" {
		t.Fatalf("expected conflict when PAC wiped, got %+v", res)
	}

	overriddenByClash := `<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7897
  HTTPProxy : 127.0.0.1
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://127.0.0.1:18900/proxy.pac?v=2
}`
	if res := parseScutilProxyInspection(overriddenByClash, 18900); res.PACActive || !strings.Contains(res.ConflictReason, "127.0.0.1:7897") {
		t.Fatalf("expected manual proxy override conflict, got %+v", res)
	}
}
