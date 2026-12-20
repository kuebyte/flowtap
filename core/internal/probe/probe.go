package probe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ExitInfo struct {
	IP          string    `json:"ip"`
	CountryCode string    `json:"countryCode"`
	City        string    `json:"city"`
	ASN         string    `json:"asn"`
	NodeName    string    `json:"nodeName"`
	LatencyMs   int       `json:"latencyMs"`
	ProbedAt    time.Time `json:"probedAt"`
	Error       string    `json:"error,omitempty"`
}

type ClashConnInfo struct {
	NodeName string // leaf proxy node name or "DIRECT"
	Rule     string
	IsDirect bool
}

type Snapshot struct {
	ProxyExit          ExitInfo `json:"proxyExit"`
	TUNExit            ExitInfo `json:"tunExit"`
	DirectExit         ExitInfo `json:"directExit"`
	DetectedProxy      string   `json:"detectedProxy"`
	SystemProxyEnabled bool     `json:"systemProxyEnabled"`
	ClashAPI           string   `json:"clashApi"`
	ClashActive        bool     `json:"clashActive"`
}

type endpointKind string

const (
	endpointIPWho  endpointKind = "ipwho"
	endpointIPInfo endpointKind = "ipinfo"
	endpointIPIfy  endpointKind = "ipify"
)

type probeEndpoint struct {
	url  string
	kind endpointKind
}

type cachedClashEntry struct {
	info   ClashConnInfo
	seenAt time.Time
}

const (
	defaultProbeOverallTimeout = 10 * time.Second
	defaultEndpointTimeout     = 3500 * time.Millisecond
	clashDetectTimeout         = 500 * time.Millisecond
	clashPollTimeout           = 1500 * time.Millisecond
	defaultClashPollInterval   = 2 * time.Second
	defaultProbeInterval       = 30 * time.Second
	clashCacheTTL              = 30 * time.Second
	observedProxyTTL           = 10 * time.Minute
	observedProxyCooldown      = 5 * time.Second
	maxProbeResponseBytes      = 64 * 1024
	maxClashResponseBytes      = 4 * 1024 * 1024
)

var (
	defaultClashCandidates = []string{
		"http://127.0.0.1:9090",
		"http://127.0.0.1:9097",
	}
	defaultEndpoints = []probeEndpoint{
		{url: "https://ipwho.is/", kind: endpointIPWho},
		{url: "https://ipinfo.io/json", kind: endpointIPInfo},
		{url: "https://api.ipify.org?format=json", kind: endpointIPIfy},
	}
)

type Manager struct {
	mu               sync.RWMutex
	localProxyAddr   string
	clashAPIAddr     string
	clashSecret      string
	ignoredProxyPort uint16

	observedProxy       string
	observedProxyAt     time.Time
	lastObservedTrigger time.Time

	bgCtx    context.Context
	onUpdate func(Snapshot)

	snapshot Snapshot

	clashByDomain map[string]cachedClashEntry
	clashByIP     map[string]cachedClashEntry

	// Internal hooks for deterministic unit testing.
	endpoints           []probeEndpoint
	clashCandidates     []string
	detectSystemProxyFn func(context.Context) string
	tunTransportFn      func() (*http.Transport, error)
	directTransportFn   func() (*http.Transport, error)
	clashPollInterval   time.Duration
}

func NewManager(localProxyAddr, clashAPIAddr, clashSecret string) *Manager {
	return &Manager{
		localProxyAddr:      strings.TrimSpace(localProxyAddr),
		clashAPIAddr:        normalizeClashBaseURL(clashAPIAddr),
		clashSecret:         strings.TrimSpace(clashSecret),
		clashByDomain:       make(map[string]cachedClashEntry),
		clashByIP:           make(map[string]cachedClashEntry),
		endpoints:           defaultEndpoints,
		clashCandidates:     defaultClashCandidates,
		detectSystemProxyFn: detectSystemProxy,
		tunTransportFn:      func() (*http.Transport, error) { return newProxyOrSystemTransport("") },
		directTransportFn:   newDirectTransport,
		clashPollInterval:   defaultClashPollInterval,
	}
}

// SetIgnoredProxyPort prevents ProbeNow from treating FlowTap's own local Guard Gateway
// port (when macOS System Proxy points to it) as an external system proxy.
func (m *Manager) SetIgnoredProxyPort(port uint16) {
	m.mu.Lock()
	m.ignoredProxyPort = port
	m.mu.Unlock()
}

func (m *Manager) UpdateSettings(localProxyAddr, clashAPIAddr, clashSecret string) {
	proxy := strings.TrimSpace(localProxyAddr)
	clashAPI := normalizeClashBaseURL(clashAPIAddr)
	secret := strings.TrimSpace(clashSecret)

	m.mu.Lock()
	clashChanged := m.clashAPIAddr != clashAPI || m.clashSecret != secret
	m.localProxyAddr = proxy
	m.clashAPIAddr = clashAPI
	m.clashSecret = secret
	if clashChanged {
		m.snapshot.ClashAPI = clashAPI
		m.snapshot.ClashActive = false
		m.clashByDomain = make(map[string]cachedClashEntry)
		m.clashByIP = make(map[string]cachedClashEntry)
	}
	m.mu.Unlock()
}

// NoteObservedProxy records a loopback proxy address actually used by a monitored flow
// (e.g. an app setting HTTPS_PROXY=127.0.0.1:7897 while macOS System Proxy is OFF) and
// triggers a rate-limited background probe if ProxyExit is missing or switched ports.
func (m *Manager) NoteObservedProxy(addr string) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return
	}
	now := time.Now()

	m.mu.Lock()
	m.observedProxy = addr
	m.observedProxyAt = now

	alreadyProbed := m.snapshot.DetectedProxy == addr && m.snapshot.ProxyExit.IP != ""
	needProbe := m.localProxyAddr == "" &&
		!alreadyProbed &&
		now.Sub(m.lastObservedTrigger) >= observedProxyCooldown
	var (
		bgCtx    context.Context
		onUpdate func(Snapshot)
	)
	if needProbe {
		m.lastObservedTrigger = now
		bgCtx = m.bgCtx
		onUpdate = m.onUpdate
	}
	m.mu.Unlock()

	if !needProbe {
		return
	}
	if bgCtx == nil {
		bgCtx = context.Background()
	}
	if bgCtx.Err() != nil {
		return
	}
	go func() {
		snap := m.ProbeNow(bgCtx)
		if onUpdate != nil && bgCtx.Err() == nil {
			onUpdate(snap)
		}
	}()
}

// ProbeNow independently refreshes TUN/System-default exit, Local Proxy exit (only when
// configured, enabled in macOS System Proxy, or actively observed on loopback), Direct
// (physical en* via IP_BOUND_IF) exit, and Clash controller status/routes.
func (m *Manager) ProbeNow(ctx context.Context) Snapshot {
	probeCtx, cancel := context.WithTimeout(ctx, defaultProbeOverallTimeout)
	defer cancel()

	m.mu.RLock()
	cfgProxy := m.localProxyAddr
	ignoredPort := m.ignoredProxyPort
	observedProxy := ""
	if m.observedProxy != "" && time.Since(m.observedProxyAt) <= observedProxyTTL {
		observedProxy = m.observedProxy
	}
	endpoints := m.endpoints
	detectSystemProxyFn := m.detectSystemProxyFn
	tunTransportFn := m.tunTransportFn
	directTransportFn := m.directTransportFn
	m.mu.RUnlock()

	var (
		wg                 sync.WaitGroup
		proxyExit          ExitInfo
		proxyHostUsed      string
		tunExit            ExitInfo
		tunHostUsed        string
		detectedProxy      string
		systemProxyEnabled bool
		directExit         ExitInfo
	)

	// 1. TUN / System default route exit probe (Proxy: nil -> traverses active utun* cleanly)
	wg.Add(1)
	go func() {
		defer wg.Done()
		tr, err := tunTransportFn()
		if err != nil {
			tunExit = ExitInfo{ProbedAt: time.Now(), Error: err.Error()}
			return
		}
		defer tr.CloseIdleConnections()
		tunExit, tunHostUsed = probeEndpoints(probeCtx, tr, endpoints)
	}()

	// 2. Local Proxy exit probe (only when explicitly configured, macOS System Proxy is ON,
	// or a monitored flow actually connected to a loopback proxy port)
	wg.Add(1)
	go func() {
		defer wg.Done()
		sysProxy := ""
		if detectSystemProxyFn != nil {
			sysProxy = strings.TrimSpace(detectSystemProxyFn(probeCtx))
		}
		if ignoredPort > 0 && proxyAddrMatchesPort(sysProxy, ignoredPort) {
			sysProxy = ""
		}
		systemProxyEnabled = sysProxy != ""

		effectiveProxy := cfgProxy
		if effectiveProxy == "" {
			effectiveProxy = sysProxy
		}
		if effectiveProxy == "" {
			effectiveProxy = observedProxy
		}
		detectedProxy = effectiveProxy
		if effectiveProxy == "" {
			return
		}

		tr, err := newProxyOrSystemTransport(effectiveProxy)
		if err != nil {
			proxyExit = ExitInfo{ProbedAt: time.Now(), Error: err.Error()}
			return
		}
		defer tr.CloseIdleConnections()
		proxyExit, proxyHostUsed = probeEndpoints(probeCtx, tr, endpoints)
	}()

	// 3. Direct (physical en* IP_BOUND_IF) exit probe
	wg.Add(1)
	go func() {
		defer wg.Done()
		tr, err := directTransportFn()
		if err != nil {
			directExit = ExitInfo{ProbedAt: time.Now(), Error: err.Error()}
			return
		}
		defer tr.CloseIdleConnections()
		directExit, _ = probeEndpoints(probeCtx, tr, endpoints)
		if directExit.Error == "" && directExit.IP != "" && directExit.NodeName == "" {
			directExit.NodeName = "DIRECT"
		}
	}()

	// 4. Clash / Mihomo External Controller detection + /connections refresh
	wg.Add(1)
	go func() {
		defer wg.Done()
		m.refreshClash(probeCtx)
	}()

	wg.Wait()

	// Enrich NodeName from Clash routes when available.
	if proxyExit.Error == "" && proxyExit.IP != "" && proxyExit.NodeName == "" && proxyHostUsed != "" {
		if info, ok := m.LookupClashRoute(proxyHostUsed, ""); ok && !info.IsDirect && info.NodeName != "" {
			proxyExit.NodeName = info.NodeName
		}
	}
	if tunExit.Error == "" && tunExit.IP != "" && tunExit.NodeName == "" && tunHostUsed != "" {
		if info, ok := m.LookupClashRoute(tunHostUsed, ""); ok && !info.IsDirect && info.NodeName != "" {
			tunExit.NodeName = info.NodeName
		}
	}

	m.mu.Lock()
	m.snapshot.ProxyExit = proxyExit
	m.snapshot.TUNExit = tunExit
	m.snapshot.DirectExit = directExit
	m.snapshot.DetectedProxy = detectedProxy
	m.snapshot.SystemProxyEnabled = systemProxyEnabled
	snap := m.snapshot
	m.mu.Unlock()
	return snap
}

func (m *Manager) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snapshot
}

// LookupClashRoute checks cached Clash/Mihomo /connections (refreshed every 2s when active)
// for a matching domain or dstIP.
func (m *Manager) LookupClashRoute(domain, dstIP string) (ClashConnInfo, bool) {
	normDom := normalizeDomain(domain)
	ip := strings.TrimSpace(dstIP)
	now := time.Now()

	m.mu.RLock()
	defer m.mu.RUnlock()

	if !m.snapshot.ClashActive {
		return ClashConnInfo{}, false
	}
	if normDom != "" {
		if entry, ok := m.clashByDomain[normDom]; ok && now.Sub(entry.seenAt) <= clashCacheTTL {
			return entry.info, true
		}
	}
	if ip != "" {
		if entry, ok := m.clashByIP[ip]; ok && now.Sub(entry.seenAt) <= clashCacheTTL {
			return entry.info, true
		}
	}
	return ClashConnInfo{}, false
}

// StartBackground runs periodic ProbeNow and Clash /connections polling until ctx is canceled.
func (m *Manager) StartBackground(ctx context.Context, interval time.Duration, onUpdate func(Snapshot)) {
	if interval <= 0 {
		interval = defaultProbeInterval
	}

	m.mu.Lock()
	m.bgCtx = ctx
	m.onUpdate = onUpdate
	clashInterval := m.clashPollInterval
	m.mu.Unlock()
	if clashInterval <= 0 {
		clashInterval = defaultClashPollInterval
	}

	go func() {
		// Immediate initial probe.
		snap := m.ProbeNow(ctx)
		if onUpdate != nil && ctx.Err() == nil {
			onUpdate(snap)
		}

		probeTicker := time.NewTicker(interval)
		clashTicker := time.NewTicker(clashInterval)
		defer probeTicker.Stop()
		defer clashTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-probeTicker.C:
				snap := m.ProbeNow(ctx)
				if onUpdate != nil && ctx.Err() == nil {
					onUpdate(snap)
				}
			case <-clashTicker.C:
				prevAPI, prevActive := m.clashState()
				m.refreshClash(ctx)
				curAPI, curActive := m.clashState()
				if (prevAPI != curAPI || prevActive != curActive) && onUpdate != nil && ctx.Err() == nil {
					onUpdate(m.Snapshot())
				}
			}
		}
	}()
}

func (m *Manager) clashState() (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snapshot.ClashAPI, m.snapshot.ClashActive
}

// ProbeProxyExit probes the real outbound IP/Country/City/ASN through a specific
// upstream proxy address (http://, https://, socks5://, socks5h://, or bare host:port).
func ProbeProxyExit(ctx context.Context, proxyAddr string) ExitInfo {
	proxyAddr = strings.TrimSpace(proxyAddr)
	if proxyAddr == "" {
		return ExitInfo{ProbedAt: time.Now(), Error: "upstream proxy address is empty"}
	}
	probeCtx, cancel := context.WithTimeout(ctx, defaultProbeOverallTimeout)
	defer cancel()

	tr, err := newProxyOrSystemTransport(proxyAddr)
	if err != nil {
		return ExitInfo{ProbedAt: time.Now(), Error: err.Error()}
	}
	defer tr.CloseIdleConnections()

	info, _ := probeEndpoints(probeCtx, tr, defaultEndpoints)
	return info
}

func newProxyOrSystemTransport(proxyAddr string) (*http.Transport, error) {
	proxyAddr = strings.TrimSpace(proxyAddr)
	if proxyAddr == "" {
		// System default route (passes through active TUN when enabled).
		return &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: defaultEndpointTimeout, KeepAlive: -1}).DialContext,
			TLSHandshakeTimeout: defaultEndpointTimeout,
			DisableKeepAlives:   true,
		}, nil
	}

	rawURL := proxyAddr
	if !strings.Contains(rawURL, "://") {
		_, port, err := net.SplitHostPort(rawURL)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy address %q: %w", proxyAddr, err)
		}
		if port == "1080" {
			rawURL = "socks5://" + rawURL
		} else {
			rawURL = "http://" + rawURL
		}
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse proxy url %q: %w", proxyAddr, err)
	}

	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return &http.Transport{
			Proxy:               http.ProxyURL(u),
			DialContext:         (&net.Dialer{Timeout: defaultEndpointTimeout, KeepAlive: -1}).DialContext,
			TLSHandshakeTimeout: defaultEndpointTimeout,
			DisableKeepAlives:   true,
		}, nil
	case "socks5", "socks5h":
		return &http.Transport{
			Proxy:               nil,
			DialContext:         newSOCKS5DialContext(u),
			TLSHandshakeTimeout: defaultEndpointTimeout,
			DisableKeepAlives:   true,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
}

func newSOCKS5DialContext(proxyURL *url.URL) func(ctx context.Context, network, addr string) (net.Conn, error) {
	proxyHost := proxyURL.Host
	var username, password string
	if proxyURL.User != nil {
		username = proxyURL.User.Username()
		password, _ = proxyURL.User.Password()
	}

	return func(ctx context.Context, _, targetAddr string) (net.Conn, error) {
		dialer := &net.Dialer{Timeout: defaultEndpointTimeout}
		conn, err := dialer.DialContext(ctx, "tcp", proxyHost)
		if err != nil {
			return nil, fmt.Errorf("dial socks5 proxy %s: %w", proxyHost, err)
		}

		deadline, hasDeadline := ctx.Deadline()
		if !hasDeadline {
			deadline = time.Now().Add(defaultEndpointTimeout)
		}
		_ = conn.SetDeadline(deadline)

		if err := socks5Handshake(conn, targetAddr, username, password); err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
}

func socks5Handshake(conn net.Conn, targetAddr, username, password string) error {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 0 || portNum > 65535 {
		return fmt.Errorf("invalid target port %q", portStr)
	}

	// Greeting
	methods := []byte{0x00}
	if username != "" {
		methods = append(methods, 0x02)
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5 write greeting: %w", err)
	}

	var methodReply [2]byte
	if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
		return fmt.Errorf("socks5 read greeting reply: %w", err)
	}
	if methodReply[0] != 0x05 {
		return fmt.Errorf("socks5 invalid version 0x%02x", methodReply[0])
	}

	switch methodReply[1] {
	case 0x00:
		// No auth required.
	case 0x02:
		if len(username) > 255 || len(password) > 255 {
			return errors.New("socks5 credentials too long")
		}
		authReq := make([]byte, 0, 3+len(username)+len(password))
		authReq = append(authReq, 0x01, byte(len(username)))
		authReq = append(authReq, username...)
		authReq = append(authReq, byte(len(password)))
		authReq = append(authReq, password...)
		if _, err := conn.Write(authReq); err != nil {
			return fmt.Errorf("socks5 write auth: %w", err)
		}
		var authReply [2]byte
		if _, err := io.ReadFull(conn, authReply[:]); err != nil {
			return fmt.Errorf("socks5 read auth reply: %w", err)
		}
		if authReply[1] != 0x00 {
			return errors.New("socks5 authentication failed")
		}
	default:
		return fmt.Errorf("socks5 unsupported auth method 0x%02x", methodReply[1])
	}

	// CONNECT request
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("socks5 target domain too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 write connect: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5 read connect reply: %w", err)
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("socks5 unexpected reply version 0x%02x", hdr[0])
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed with code 0x%02x", hdr[1])
	}

	// Drain bound address + port
	switch hdr[3] {
	case 0x01:
		var discard [6]byte
		_, err = io.ReadFull(conn, discard[:])
	case 0x04:
		var discard [18]byte
		_, err = io.ReadFull(conn, discard[:])
	case 0x03:
		var lenBuf [1]byte
		if _, err = io.ReadFull(conn, lenBuf[:]); err == nil {
			discard := make([]byte, int(lenBuf[0])+2)
			_, err = io.ReadFull(conn, discard)
		}
	default:
		return fmt.Errorf("socks5 unsupported bound address type 0x%02x", hdr[3])
	}
	if err != nil {
		return fmt.Errorf("socks5 read bound addr: %w", err)
	}
	return nil
}

func probeEndpoints(ctx context.Context, tr *http.Transport, endpoints []probeEndpoint) (ExitInfo, string) {
	client := &http.Client{
		Transport: tr,
		Timeout:   defaultEndpointTimeout,
	}

	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		info, err := queryEndpoint(ctx, client, ep)
		if err == nil {
			host := ""
			if u, perr := url.Parse(ep.url); perr == nil {
				host = u.Hostname()
			}
			return info, host
		}
		lastErr = err
	}

	errMsg := "exit probe failed"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	return ExitInfo{
		ProbedAt: time.Now(),
		Error:    errMsg,
	}, ""
}

func queryEndpoint(ctx context.Context, client *http.Client, ep probeEndpoint) (ExitInfo, error) {
	epCtx, cancel := context.WithTimeout(ctx, defaultEndpointTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(epCtx, http.MethodGet, ep.url, nil)
	if err != nil {
		return ExitInfo{}, err
	}
	req.Header.Set("User-Agent", "flowtapd/1.0")
	req.Header.Set("Accept", "application/json")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return ExitInfo{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeResponseBytes))
	if err != nil {
		return ExitInfo{}, err
	}
	latencyMs := int(time.Since(start).Milliseconds())

	if resp.StatusCode != http.StatusOK {
		return ExitInfo{}, fmt.Errorf("%s: HTTP %d", ep.url, resp.StatusCode)
	}

	var info ExitInfo
	switch ep.kind {
	case endpointIPWho:
		info, err = parseIPWho(body)
	case endpointIPInfo:
		info, err = parseIPInfo(body)
	case endpointIPIfy:
		info, err = parseIPIfy(body)
	default:
		return ExitInfo{}, fmt.Errorf("unknown endpoint kind %q", ep.kind)
	}
	if err != nil {
		return ExitInfo{}, err
	}
	if strings.TrimSpace(info.IP) == "" {
		return ExitInfo{}, fmt.Errorf("%s: empty ip in response", ep.url)
	}

	info.LatencyMs = latencyMs
	info.ProbedAt = time.Now()
	return info, nil
}

func parseIPWho(data []byte) (ExitInfo, error) {
	var raw struct {
		IP          string `json:"ip"`
		Success     *bool  `json:"success"`
		Message     string `json:"message"`
		CountryCode string `json:"country_code"`
		City        string `json:"city"`
		Connection  struct {
			ASN any `json:"asn"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return ExitInfo{}, fmt.Errorf("decode ipwho.is: %w", err)
	}
	if raw.Success != nil && !*raw.Success {
		msg := strings.TrimSpace(raw.Message)
		if msg == "" {
			msg = "success=false"
		}
		return ExitInfo{}, fmt.Errorf("ipwho.is: %s", msg)
	}
	return ExitInfo{
		IP:          strings.TrimSpace(raw.IP),
		CountryCode: strings.ToUpper(strings.TrimSpace(raw.CountryCode)),
		City:        strings.TrimSpace(raw.City),
		ASN:         formatASN(raw.Connection.ASN),
	}, nil
}

func parseIPInfo(data []byte) (ExitInfo, error) {
	var raw struct {
		IP      string `json:"ip"`
		Country string `json:"country"`
		City    string `json:"city"`
		Org     string `json:"org"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return ExitInfo{}, fmt.Errorf("decode ipinfo.io: %w", err)
	}
	return ExitInfo{
		IP:          strings.TrimSpace(raw.IP),
		CountryCode: strings.ToUpper(strings.TrimSpace(raw.Country)),
		City:        strings.TrimSpace(raw.City),
		ASN:         extractASNFromOrg(raw.Org),
	}, nil
}

func parseIPIfy(data []byte) (ExitInfo, error) {
	var raw struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return ExitInfo{}, fmt.Errorf("decode ipify: %w", err)
	}
	return ExitInfo{
		IP: strings.TrimSpace(raw.IP),
	}, nil
}

func formatASN(v any) string {
	switch x := v.(type) {
	case float64:
		n := int64(x)
		if n <= 0 {
			return ""
		}
		return fmt.Sprintf("AS%d", n)
	case int:
		if x <= 0 {
			return ""
		}
		return fmt.Sprintf("AS%d", x)
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return ""
		}
		up := strings.ToUpper(s)
		if strings.HasPrefix(up, "AS") {
			return up
		}
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return "AS" + s
		}
		return s
	default:
		return ""
	}
}

func extractASNFromOrg(org string) string {
	org = strings.TrimSpace(org)
	if org == "" {
		return ""
	}
	fields := strings.Fields(org)
	if len(fields) > 0 {
		first := strings.ToUpper(fields[0])
		if strings.HasPrefix(first, "AS") && len(first) > 2 {
			if _, err := strconv.ParseInt(first[2:], 10, 64); err == nil {
				return first
			}
		}
	}
	return org
}

type clashConnectionsResp struct {
	Connections []struct {
		Metadata struct {
			Host          string `json:"host"`
			DestinationIP string `json:"destinationIP"`
		} `json:"metadata"`
		Chains      []string `json:"chains"`
		Rule        string   `json:"rule"`
		RulePayload string   `json:"rulePayload"`
	} `json:"connections"`
}

func (m *Manager) refreshClash(ctx context.Context) {
	m.mu.RLock()
	cfgAddr := m.clashAPIAddr
	secret := m.clashSecret
	currentAPI := m.snapshot.ClashAPI
	currentActive := m.snapshot.ClashActive
	candidates := m.clashCandidates
	m.mu.RUnlock()

	var targets []string
	if cfgAddr != "" {
		targets = []string{cfgAddr}
	} else {
		// 仅在使用默认候选列表时自动扫描 Clash Verge Unix Socket，确保单测覆盖 clashCandidates 时完全确定。
		var all []string
		if slices.Equal(candidates, defaultClashCandidates) {
			if matches, err := filepath.Glob("/var/run/clash-verge-service/users/*/verge-mihomo.sock"); err == nil {
				for _, m := range matches {
					if info, statErr := os.Stat(m); statErr == nil && (info.Mode()&os.ModeSocket) != 0 {
						all = append(all, "unix://"+m)
					}
				}
			}
		}
		all = append(all, candidates...)
		if currentActive && currentAPI != "" {
			targets = append(targets, currentAPI)
			for _, c := range all {
				if c != currentAPI {
					targets = append(targets, c)
				}
			}
		} else {
			targets = all
		}
	}

	timeout := clashPollTimeout
	if cfgAddr == "" && !currentActive {
		timeout = clashDetectTimeout
	}

	for _, base := range targets {
		if ctx.Err() != nil {
			return
		}
		tr := &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
		}
		reqBase := base
		if sockPath, ok := strings.CutPrefix(base, "unix://"); ok {
			tr.DialContext = func(dctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: timeout, KeepAlive: -1}).DialContext(dctx, "unix", sockPath)
			}
			reqBase = "http://localhost"
		} else {
			tr.DialContext = (&net.Dialer{Timeout: timeout, KeepAlive: -1}).DialContext
		}
		client := &http.Client{Transport: tr, Timeout: timeout}
		resp, err := fetchClashConnections(ctx, client, reqBase, secret)
		tr.CloseIdleConnections()
		if err != nil {
			continue
		}

		now := time.Now()
		m.mu.Lock()
		// Prune expired entries first.
		for k, e := range m.clashByDomain {
			if now.Sub(e.seenAt) > clashCacheTTL {
				delete(m.clashByDomain, k)
			}
		}
		for k, e := range m.clashByIP {
			if now.Sub(e.seenAt) > clashCacheTTL {
				delete(m.clashByIP, k)
			}
		}
		for _, c := range resp.Connections {
			if len(c.Chains) == 0 {
				continue
			}
			nodeName := strings.TrimSpace(c.Chains[0])
			if nodeName == "" {
				continue
			}
			ruleStr := strings.TrimSpace(c.Rule)
			if payload := strings.TrimSpace(c.RulePayload); payload != "" {
				if ruleStr != "" {
					ruleStr = ruleStr + "," + payload
				} else {
					ruleStr = payload
				}
			}
			entry := cachedClashEntry{
				info: ClashConnInfo{
					NodeName: nodeName,
					Rule:     ruleStr,
					IsDirect: strings.EqualFold(nodeName, "DIRECT"),
				},
				seenAt: now,
			}
			if h := normalizeDomain(c.Metadata.Host); h != "" {
				m.clashByDomain[h] = entry
			}
			if ip := strings.TrimSpace(c.Metadata.DestinationIP); ip != "" {
				m.clashByIP[ip] = entry
			}
		}
		m.snapshot.ClashAPI = base
		m.snapshot.ClashActive = true
		m.mu.Unlock()
		return
	}

	// None responded successfully.
	m.mu.Lock()
	m.snapshot.ClashActive = false
	if cfgAddr != "" {
		m.snapshot.ClashAPI = cfgAddr
	} else {
		m.snapshot.ClashAPI = ""
	}
	m.mu.Unlock()
}

func fetchClashConnections(ctx context.Context, client *http.Client, baseURL, secret string) (*clashConnectionsResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/connections", nil)
	if err != nil {
		return nil, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clash %s/connections: HTTP %d", baseURL, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxClashResponseBytes))
	if err != nil {
		return nil, err
	}
	var parsed clashConnectionsResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode clash /connections: %w", err)
	}
	return &parsed, nil
}

func normalizeClashBaseURL(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		addr = "http://" + addr
	}
	return strings.TrimRight(addr, "/")
}

func proxyAddrMatchesPort(raw string, port uint16) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || port == 0 {
		return false
	}
	hp := raw
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return false
		}
		hp = u.Host
	}
	_, pStr, err := net.SplitHostPort(hp)
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(pStr)
	return err == nil && p == int(port)
}

func normalizeDomain(d string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(d)), ".")
}
