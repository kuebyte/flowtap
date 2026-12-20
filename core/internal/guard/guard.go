package guard

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/probe"
	"github.com/kouxh/flowtap/core/internal/rules"
)

const (
	StateDisabled     = "disabled"
	StateUnconfigured = "unconfigured"
	StateProbing      = "probing"
	StateReady        = "ready"
	StateTripped      = "tripped"

	defaultHealthInterval    = 30 * time.Second
	sysProxyInspectInterval  = 5 * time.Second
	transientProbeRetryDelay = 5 * time.Second
	strictQuickRetryDelay    = 1 * time.Second
	maxTransientProbeFails   = 3
	upstreamTCPCheckTimeout  = 300 * time.Millisecond
	clientHandshakeWait      = 10 * time.Second
)

// BlockedEvent 描述一次由防封网关拦截的违规出口请求，供审计流与系统通知使用。
type BlockedEvent struct {
	ProviderID string
	TargetHost string
	TargetPort uint16
	Reason     string
	Exit       probe.ExitInfo
}

type routeAction int

const (
	routeActionBlock routeAction = iota
	routeActionForward
	routeActionPassthrough
)

// Status represents the live state of FlowTap's AI Provider Guard Gateway.
type Status struct {
	Enabled             bool                      `json:"enabled"`
	Listening           bool                      `json:"listening"`
	ListenAddr          string                    `json:"listenAddr"`
	ListenError         string                    `json:"listenError,omitempty"`
	UpstreamAddr        string                    `json:"upstreamAddr"`
	FallbackProxy       string                    `json:"fallbackProxy,omitempty"`
	AllowedCountries    []string                  `json:"allowedCountries"`
	AllowedIPs          []string                  `json:"allowedIps,omitempty"`
	FailClosed          bool                      `json:"failClosed"`
	StrictFailClosed    bool                      `json:"strictFailClosed"`
	KeepBlockingOnQuit  bool                      `json:"keepBlockingOnQuit,omitempty"`
	OnlyAllowedHosts    bool                      `json:"onlyAllowedHosts"`
	SystemProxy         bool                      `json:"systemProxy"`
	SystemProxyActive   bool                      `json:"systemProxyActive"`
	SystemProxyError    string                    `json:"systemProxyError,omitempty"`
	SystemProxyConflict string                    `json:"systemProxyConflict,omitempty"`
	IntegrationMode     string                    `json:"integrationMode,omitempty"`
	AITunEnabled        bool                      `json:"aiTunEnabled,omitempty"`
	AITunActive         bool                      `json:"aiTunActive,omitempty"`
	AITunError          string                    `json:"aiTunError,omitempty"`
	ClashTargetNode     string                    `json:"clashTargetNode,omitempty"`
	ClashLinked         bool                      `json:"clashLinked,omitempty"`
	Healthy             bool                      `json:"healthy"`
	State               string                    `json:"state"`
	TrippedReason       string                    `json:"trippedReason,omitempty"`
	UpstreamExit        probe.ExitInfo            `json:"upstreamExit"`
	ProviderExits       map[string]probe.ExitInfo `json:"providerExits,omitempty"`
	ForwardedCount      uint64                    `json:"forwardedCount"`
	PassthroughCount    uint64                    `json:"passthroughCount"`
	BlockedCount        uint64                    `json:"blockedCount"`
	LastBlockedTarget   string                    `json:"lastBlockedTarget,omitempty"`
	LastBlockedReason   string                    `json:"lastBlockedReason,omitempty"`
}

// Gateway runs a mixed HTTP CONNECT + SOCKS5h proxy on 127.0.0.1:<ListenPort>.
// Connections matching a guarded AI Provider are strictly routed through that
// provider's clean upstream proxy (with Country Lock + Fail-Closed enforcement);
// non-AI hosts pass through cleanly to the OS default route unless strict mode is on.
type Gateway struct {
	mu             sync.RWMutex
	probeMu        sync.Mutex
	cfg            config.GuardConfig
	rulesEngine    *rules.Engine
	onStatusChange func(Status)
	onBlocked      func(BlockedEvent)

	bgCtx      context.Context
	ln         net.Listener
	listenAddr string
	listenPort int
	listenErr  string

	systemProxyActive   bool
	systemProxyErr      string
	systemProxyConflict string
	pacVersion          uint64
	aiTunActive         bool
	aiTunErr            string
	clashLinked         bool

	probedUpstreams   map[string]bool
	exitByUpstream    map[string]probe.ExitInfo
	consecutiveFails  map[string]int
	retryScheduled    map[string]bool
	forwardedCount    uint64
	passthroughCount  uint64
	blockedCount      uint64
	lastBlockedTarget string
	lastBlockedReason string

	// Hooks (offline GeoIP fallback & test seams).
	countryLookupFn   func(ip string) string
	probeFn           func(ctx context.Context, upstream string) probe.ExitInfo
	tcpReachableFn    func(upstream string) bool
	sysProxyFn        func(enabled bool, listenPort int, pacURL string) (bool, error)
	sysProxyInspectFn func(listenPort int) SystemProxyInspection
}

func NewGateway(cfg config.GuardConfig, rulesEngine *rules.Engine, onStatusChange func(Status)) *Gateway {
	config.NormalizeGuardConfig(&cfg)
	return &Gateway{
		cfg:               cfg,
		rulesEngine:       rulesEngine,
		onStatusChange:    onStatusChange,
		probedUpstreams:   make(map[string]bool),
		exitByUpstream:    make(map[string]probe.ExitInfo),
		consecutiveFails:  make(map[string]int),
		retryScheduled:    make(map[string]bool),
		probeFn:           probe.ProbeProxyExit,
		tcpReachableFn:    isUpstreamTCPReachable,
		sysProxyFn:        applyMacSystemProxy,
		sysProxyInspectFn: InspectMacSystemProxy,
	}
}

// SetOnBlocked 注册拦截回调，每次网关熔断阻断请求时触发。
func (g *Gateway) SetOnBlocked(fn func(BlockedEvent)) {
	g.mu.Lock()
	g.onBlocked = fn
	g.mu.Unlock()
}

// SetRuntimeStatus 同步外部模块（AI-Only 轻 TUN 与 Clash 联动）的实时状态并广播。
func (g *Gateway) SetRuntimeStatus(aiTunActive bool, aiTunErr string, clashLinked bool) {
	g.mu.Lock()
	changed := g.aiTunActive != aiTunActive || g.aiTunErr != aiTunErr || g.clashLinked != clashLinked
	g.aiTunActive = aiTunActive
	g.aiTunErr = aiTunErr
	g.clashLinked = clashLinked
	cb := g.onStatusChange
	st := g.statusLocked()
	g.mu.Unlock()
	if changed && cb != nil {
		cb(st)
	}
}

// SetCountryLookup registers an offline GeoIP fallback (e.g. DB-IP Lite) so IP-only
// probe endpoints like api.ipify.org still resolve a valid ISO country code.
func (g *Gateway) SetCountryLookup(fn func(ip string) string) {
	g.mu.Lock()
	g.countryLookupFn = fn
	g.mu.Unlock()
}

func (g *Gateway) Start(ctx context.Context) error {
	g.mu.Lock()
	g.bgCtx = ctx
	cfg := g.cfg
	g.mu.Unlock()

	err := g.ApplyConfig(cfg)

	go func() {
		<-ctx.Done()
		g.Close()
	}()

	go func() {
		ticker := time.NewTicker(defaultHealthInterval)
		sysTicker := time.NewTicker(sysProxyInspectInterval)
		defer ticker.Stop()
		defer sysTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if g.hasAnyUpstreamToProbe() {
					g.ProbeUpstream(ctx)
				}
			case <-sysTicker.C:
				g.RefreshSystemProxyStatus()
			}
		}
	}()

	return err
}

// RefreshSystemProxyStatus 巡检 macOS 活跃网卡真实的 PAC 与手动代理冲突状态，绝不伪报“已接管”。
func (g *Gateway) RefreshSystemProxyStatus() {
	g.mu.RLock()
	wantInspect := g.cfg.Enabled && g.cfg.SystemProxy && g.ln != nil && g.listenPort > 0 && g.sysProxyFn != nil && g.sysProxyInspectFn != nil
	port := g.listenPort
	inspectFn := g.sysProxyInspectFn
	g.mu.RUnlock()

	if !wantInspect {
		g.mu.Lock()
		hadConflict := g.systemProxyConflict != ""
		g.systemProxyConflict = ""
		cb := g.onStatusChange
		st := g.statusLocked()
		g.mu.Unlock()
		if hadConflict && cb != nil {
			cb(st)
		}
		return
	}

	res := inspectFn(port)
	g.mu.Lock()
	changed := g.systemProxyActive != res.PACActive || g.systemProxyConflict != res.ConflictReason
	g.systemProxyActive = res.PACActive
	g.systemProxyConflict = res.ConflictReason
	cb := g.onStatusChange
	st := g.statusLocked()
	g.mu.Unlock()
	if changed && cb != nil {
		cb(st)
	}
}

func (g *Gateway) Close() {
	g.mu.Lock()
	ln := g.ln
	port := g.listenPort
	wasSysProxy := g.systemProxyActive
	sysProxyFn := g.sysProxyFn
	g.ln = nil
	g.listenAddr = ""
	g.listenPort = 0
	g.systemProxyActive = false
	g.mu.Unlock()

	if wasSysProxy && port > 0 && sysProxyFn != nil {
		_, _ = sysProxyFn(false, port, "")
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func (g *Gateway) hasAnyUpstreamToProbe() bool {
	g.mu.RLock()
	enabled := g.cfg.Enabled
	defUp := g.cfg.UpstreamAddr
	re := g.rulesEngine
	g.mu.RUnlock()
	if !enabled {
		return false
	}
	if defUp != "" {
		return true
	}
	if re != nil {
		provs, _ := re.SnapshotProviders()
		for _, p := range provs {
			if p.Enabled && p.GuardEnabled && strings.TrimSpace(p.UpstreamAddr) != "" {
				return true
			}
		}
	}
	return false
}

// NotifyProvidersUpdated re-probes any newly added per-provider custom upstream ports
// and bumps the PAC URL version so macOS & browsers reload updated PAC rules immediately.
func (g *Gateway) NotifyProvidersUpdated() {
	g.mu.Lock()
	enabled := g.cfg.Enabled
	sysActive := g.systemProxyActive && g.cfg.SystemProxy
	curPort := g.listenPort
	sysProxyFn := g.sysProxyFn
	bgCtx := g.bgCtx
	var pacURL string
	if enabled && sysActive && curPort > 0 {
		g.pacVersion++
		pacURL = fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?v=%d", curPort, g.pacVersion)
	}
	g.mu.Unlock()

	if pacURL != "" && sysProxyFn != nil {
		_, _ = sysProxyFn(true, curPort, pacURL)
	}
	if !enabled {
		return
	}
	pctx := bgCtx
	if pctx == nil {
		pctx = context.Background()
	}
	go g.ProbeUpstream(pctx)
}

func (g *Gateway) ApplyConfig(next config.GuardConfig) error {
	config.NormalizeGuardConfig(&next)

	if next.UpstreamAddr != "" {
		up, err := parseUpstream(next.UpstreamAddr)
		if err != nil {
			return err
		}
		if isSelfLoop(up.hostPort, next.ListenPort) {
			return fmt.Errorf("上游代理不能指向防护网关自身端口 127.0.0.1:%d", next.ListenPort)
		}
	}
	if next.FallbackProxy != "" {
		fb, err := parseUpstream(next.FallbackProxy)
		if err != nil {
			return fmt.Errorf("非 AI 日常代理格式无效：%w", err)
		}
		if isSelfLoop(fb.hostPort, next.ListenPort) {
			return fmt.Errorf("非 AI 日常代理不能指向防护网关自身端口 127.0.0.1:%d", next.ListenPort)
		}
	}

	g.mu.Lock()
	prev := g.cfg
	prevPort := g.listenPort
	wasSysProxy := g.systemProxyActive
	sysProxyFn := g.sysProxyFn
	g.cfg = next
	bgCtx := g.bgCtx

	upstreamChanged := prev.UpstreamAddr != next.UpstreamAddr
	if upstreamChanged || !next.Enabled {
		delete(g.exitByUpstream, prev.UpstreamAddr)
		delete(g.probedUpstreams, prev.UpstreamAddr)
		delete(g.consecutiveFails, prev.UpstreamAddr)
		delete(g.retryScheduled, prev.UpstreamAddr)
	}

	wantAddr := fmt.Sprintf("127.0.0.1:%d", next.ListenPort)
	// Keep 127.0.0.1:<ListenPort> bound in Silent Passthrough-Only mode even when Guard is
	// disabled (if it was previously listening or has a configured upstream) so already-open
	// terminals/apps/pi with cached proxy env never hit "connection refused" when FlowTap turns off.
	wantListen := next.ListenPort > 0 && (next.Enabled || next.UpstreamAddr != "" || g.ln != nil)
	var oldLn net.Listener
	var newLn net.Listener
	var bindErr error

	if !wantListen {
		oldLn = g.ln
		g.ln = nil
		g.listenAddr = ""
		g.listenPort = 0
		g.listenErr = ""
	} else if g.ln == nil || g.listenAddr != wantAddr {
		oldLn = g.ln
		g.ln = nil
		g.listenAddr = ""
		g.listenPort = 0
		ln, err := net.Listen("tcp", wantAddr)
		if err != nil {
			g.listenErr = err.Error()
			bindErr = err
		} else {
			g.ln = ln
			g.listenAddr = ln.Addr().String()
			if tc, ok := ln.Addr().(*net.TCPAddr); ok {
				g.listenPort = tc.Port
			} else {
				g.listenPort = next.ListenPort
			}
			g.listenErr = ""
			newLn = ln
		}
	}

	curPort := g.listenPort
	isListening := g.ln != nil
	shouldProbe := next.Enabled && (upstreamChanged || !prev.Enabled || (next.UpstreamAddr != "" && !g.probedUpstreams[next.UpstreamAddr]))
	g.mu.Unlock()

	if oldLn != nil {
		_ = oldLn.Close()
	}
	if newLn != nil {
		go g.acceptLoop(newLn)
	}

	// Synchronize macOS PAC Auto Proxy cleanly (disable old port first if changed or turned off).
	if sysProxyFn != nil {
		wantSysProxy := next.Enabled && next.SystemProxy && isListening && curPort > 0
		if wasSysProxy && (!wantSysProxy || prevPort != curPort) && prevPort > 0 {
			_, _ = sysProxyFn(false, prevPort, "")
		}
		var sysActive bool
		var sysErrStr string
		var sysConflict string
		if wantSysProxy {
			g.mu.Lock()
			g.pacVersion++
			pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?v=%d", curPort, g.pacVersion)
			inspectFn := g.sysProxyInspectFn
			g.mu.Unlock()
			ok, err := sysProxyFn(true, curPort, pacURL)
			sysActive = ok
			if err != nil {
				sysErrStr = err.Error()
			} else if inspectFn != nil {
				// 立即校验活跃网卡真实状态，第一时间发现 Clash 手动代理覆盖等冲突。
				insp := inspectFn(curPort)
				sysActive = insp.PACActive
				sysConflict = insp.ConflictReason
			}
		} else if curPort > 0 {
			// Ensure any legacy global proxy or stale PAC on curPort is cleanly cleared when turned off.
			_, _ = sysProxyFn(false, curPort, "")
		}
		g.mu.Lock()
		g.systemProxyActive = sysActive
		g.systemProxyErr = sysErrStr
		g.systemProxyConflict = sysConflict
		g.mu.Unlock()
	}

	g.mu.RLock()
	cb := g.onStatusChange
	st := g.statusLocked()
	g.mu.RUnlock()
	if cb != nil {
		cb(st)
	}

	if shouldProbe && g.hasAnyUpstreamToProbe() {
		pctx := bgCtx
		if pctx == nil {
			pctx = context.Background()
		}
		go g.ProbeUpstream(pctx)
	}
	return bindErr
}

// ProbeUpstream probes default upstream and any unique per-provider upstream ports concurrently.
func (g *Gateway) ProbeUpstream(ctx context.Context) Status {
	g.probeMu.Lock()
	defer g.probeMu.Unlock()

	g.mu.RLock()
	defUp := g.cfg.UpstreamAddr
	strictMode := g.cfg.StrictFailClosed
	probeFn := g.probeFn
	tcpReachableFn := g.tcpReachableFn
	countryLookupFn := g.countryLookupFn
	re := g.rulesEngine
	bgCtx := g.bgCtx
	g.mu.RUnlock()

	targets := make([]string, 0, 4)
	seen := make(map[string]struct{})
	addTarget := func(addr string) {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return
		}
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		targets = append(targets, addr)
	}
	addTarget(defUp)
	if re != nil {
		provs, _ := re.SnapshotProviders()
		for _, p := range provs {
			if p.Enabled && p.GuardEnabled {
				addTarget(p.UpstreamAddr)
			}
		}
	}

	if len(targets) == 0 {
		return g.Status()
	}

	type probeOutcome struct {
		info     probe.ExitInfo
		tcpAlive bool
	}
	results := make(map[string]probeOutcome, len(targets))
	var resMu sync.Mutex
	var wg sync.WaitGroup
	for _, up := range targets {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			info := probeFn(ctx, addr)
			if (info.Error != "" || info.IP == "") && strictMode && ctx.Err() == nil {
				// 严格模式下探测失败仅做一次 1 秒快速复探，复探仍失败立即熔断。
				select {
				case <-ctx.Done():
				case <-time.After(strictQuickRetryDelay):
					retryInfo := probeFn(ctx, addr)
					if retryInfo.Error == "" && retryInfo.IP != "" {
						info = retryInfo
					}
				}
			}
			if info.Error == "" && info.IP != "" && strings.TrimSpace(info.CountryCode) == "" && countryLookupFn != nil {
				if cc := strings.TrimSpace(countryLookupFn(info.IP)); cc != "" {
					info.CountryCode = strings.ToUpper(cc)
				}
			}
			tcpAlive := true
			if info.Error != "" || info.IP == "" {
				if tcpReachableFn != nil {
					tcpAlive = tcpReachableFn(addr)
				}
			}
			resMu.Lock()
			results[addr] = probeOutcome{info: info, tcpAlive: tcpAlive}
			resMu.Unlock()
		}(up)
	}
	wg.Wait()

	var retryAddrs []string
	g.mu.Lock()
	for addr, outcome := range results {
		info := outcome.info
		if info.Error == "" && info.IP != "" {
			g.consecutiveFails[addr] = 0
			g.retryScheduled[addr] = false
			g.exitByUpstream[addr] = info
			g.probedUpstreams[addr] = true
			continue
		}

		prev, hadPrev := g.exitByUpstream[addr]
		prevGood := hadPrev && prev.Error == "" && prev.IP != ""
		if !strictMode && prevGood && outcome.tcpAlive {
			g.consecutiveFails[addr]++
			if g.consecutiveFails[addr] < maxTransientProbeFails {
				// 非严格模式下保留 3 次宽容，防止单次第三方 IP 查询超时误断。
				if !g.retryScheduled[addr] {
					g.retryScheduled[addr] = true
					retryAddrs = append(retryAddrs, addr)
				}
				continue
			}
		}

		g.exitByUpstream[addr] = info
		g.probedUpstreams[addr] = true
	}
	cb := g.onStatusChange
	st := g.statusLocked()
	g.mu.Unlock()

	if len(retryAddrs) > 0 && bgCtx != nil {
		go func(addrs []string) {
			timer := time.NewTimer(transientProbeRetryDelay)
			defer timer.Stop()
			select {
			case <-bgCtx.Done():
				return
			case <-timer.C:
			}
			g.mu.Lock()
			for _, a := range addrs {
				g.retryScheduled[a] = false
			}
			g.mu.Unlock()
			if g.hasAnyUpstreamToProbe() {
				g.ProbeUpstream(bgCtx)
			}
		}(retryAddrs)
	}

	if cb != nil {
		cb(st)
	}
	return st
}

func (g *Gateway) Status() Status {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.statusLocked()
}

func (g *Gateway) ListenPort() uint16 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.ln == nil || g.listenPort <= 0 {
		return 0
	}
	return uint16(g.listenPort)
}

// ExitForProvider returns the verified upstream ExitInfo used for a specific AI provider
// (or false if that provider is not currently guarded and instead passes through).
func (g *Gateway) ExitForProvider(providerID string) (probe.ExitInfo, bool) {
	g.mu.RLock()
	enabled := g.cfg.Enabled
	listening := g.ln != nil
	defUp := g.cfg.UpstreamAddr
	re := g.rulesEngine
	g.mu.RUnlock()

	if !enabled || !listening {
		return probe.ExitInfo{}, false
	}

	upAddr := defUp
	if re != nil && providerID != "" {
		provs, _ := re.SnapshotProviders()
		found := false
		for _, p := range provs {
			if p.ID == providerID {
				if !p.Enabled || !p.GuardEnabled {
					return probe.ExitInfo{}, false
				}
				found = true
				if strings.TrimSpace(p.UpstreamAddr) != "" {
					upAddr = strings.TrimSpace(p.UpstreamAddr)
				}
				break
			}
		}
		if !found && len(provs) > 0 {
			return probe.ExitInfo{}, false
		}
	}
	if upAddr == "" {
		return probe.ExitInfo{}, false
	}

	g.mu.RLock()
	info := g.exitByUpstream[upAddr]
	g.mu.RUnlock()
	return info, true
}

func (g *Gateway) statusLocked() Status {
	allowed := slices.Clone(g.cfg.AllowedCountries)
	if allowed == nil {
		allowed = []string{}
	}
	allowedIPs := slices.Clone(g.cfg.AllowedIPs)

	addr := g.listenAddr
	if addr == "" {
		addr = fmt.Sprintf("127.0.0.1:%d", g.cfg.ListenPort)
	}

	defExit := g.exitByUpstream[g.cfg.UpstreamAddr]
	defProbed := g.probedUpstreams[g.cfg.UpstreamAddr]
	state, healthy, reason := evaluateState(g.cfg, g.cfg.UpstreamAddr, defProbed, defExit)

	var provExits map[string]probe.ExitInfo
	if g.rulesEngine != nil {
		provs, _ := g.rulesEngine.SnapshotProviders()
		for _, p := range provs {
			if !p.Enabled || !p.GuardEnabled {
				continue
			}
			up := strings.TrimSpace(p.UpstreamAddr)
			if up == "" {
				up = g.cfg.UpstreamAddr
			}
			if info, ok := g.exitByUpstream[up]; ok && info.IP != "" {
				if provExits == nil {
					provExits = make(map[string]probe.ExitInfo)
				}
				provExits[p.ID] = info
			}
		}
	}

	return Status{
		Enabled:             g.cfg.Enabled,
		Listening:           g.cfg.Enabled && g.ln != nil,
		ListenAddr:          addr,
		ListenError:         g.listenErr,
		UpstreamAddr:        g.cfg.UpstreamAddr,
		FallbackProxy:       g.cfg.FallbackProxy,
		AllowedCountries:    allowed,
		AllowedIPs:          allowedIPs,
		FailClosed:          g.cfg.FailClosed,
		StrictFailClosed:    g.cfg.StrictFailClosed,
		KeepBlockingOnQuit:  g.cfg.KeepBlockingOnQuit,
		OnlyAllowedHosts:    g.cfg.OnlyAllowedHosts,
		SystemProxy:         g.cfg.SystemProxy,
		SystemProxyActive:   g.systemProxyActive,
		SystemProxyError:    g.systemProxyErr,
		SystemProxyConflict: g.systemProxyConflict,
		IntegrationMode:     g.cfg.IntegrationMode,
		AITunEnabled:        g.cfg.AITunEnabled,
		AITunActive:         g.aiTunActive,
		AITunError:          g.aiTunErr,
		ClashTargetNode:     g.cfg.ClashTargetNode,
		ClashLinked:         g.clashLinked,
		Healthy:             healthy,
		State:               state,
		TrippedReason:       reason,
		UpstreamExit:        defExit,
		ProviderExits:       provExits,
		ForwardedCount:      g.forwardedCount,
		PassthroughCount:    g.passthroughCount,
		BlockedCount:        g.blockedCount,
		LastBlockedTarget:   g.lastBlockedTarget,
		LastBlockedReason:   g.lastBlockedReason,
	}
}

func evaluateState(cfg config.GuardConfig, upstreamAddr string, probedOnce bool, exit probe.ExitInfo) (state string, healthy bool, reason string) {
	if !cfg.Enabled {
		return StateDisabled, false, ""
	}
	if strings.TrimSpace(upstreamAddr) == "" {
		return StateUnconfigured, false, "未配置上游代理端口"
	}
	if !probedOnce {
		return StateProbing, false, "正在校验上游出口 IP 与归属地"
	}
	if exit.Error != "" || exit.IP == "" {
		msg := exit.Error
		if msg == "" {
			msg = "上游出口探测失败"
		}
		return StateTripped, false, "上游代理不可达：" + msg
	}
	// 优先校验精确 IP 锁（比国家锁更严格，防止同国换 IP 触发风控）。
	if len(cfg.AllowedIPs) > 0 && !slices.Contains(cfg.AllowedIPs, strings.TrimSpace(exit.IP)) {
		return StateTripped, false, fmt.Sprintf("出口 IP 漂移：当前为 %s，仅允许 %s", exit.IP, strings.Join(cfg.AllowedIPs, "/"))
	}
	if len(cfg.AllowedCountries) > 0 && !countryAllowed(exit.CountryCode, cfg.AllowedCountries) {
		actual := exit.CountryCode
		if actual == "" {
			actual = "未知"
		}
		return StateTripped, false, fmt.Sprintf("出口国家漂移：当前为 %s，仅允许 %s", actual, strings.Join(cfg.AllowedCountries, "/"))
	}
	return StateReady, true, ""
}

func countryAllowed(cc string, allowed []string) bool {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if cc == "" {
		return false
	}
	for _, a := range allowed {
		if strings.EqualFold(cc, a) {
			return true
		}
	}
	return false
}

func isSelfLoop(upstreamHostPort string, listenPort int) bool {
	host, portStr, err := net.SplitHostPort(upstreamHostPort)
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p != listenPort {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func (g *Gateway) resolveRoute(targetHost string) (action routeAction, upstreamAddr string, reason string) {
	g.mu.RLock()
	cfg := g.cfg
	rulesEng := g.rulesEngine
	clashLinked := g.clashLinked
	g.mu.RUnlock()

	if !cfg.Enabled {
		// 严格退出阻断模式开启时，暂停/关闭防护仍拦截受保护 AI 域名，宁可断网绝不漏流量。
		if cfg.KeepBlockingOnQuit {
			if rulesEng == nil {
				return routeActionBlock, "", "防护已关闭，严格模式保持阻断 AI 流量"
			}
			if _, matched := rulesEng.MatchGuardProvider(targetHost); matched {
				return routeActionBlock, "", "防护已关闭，严格模式保持阻断 AI 流量"
			}
		}
		// Clash 联动模式下暂停防护时，受保护 AI 流量仍转发给专属上游口，避免无外网 Wi-Fi 断网。
		if clashLinked && cfg.UpstreamAddr != "" {
			if rulesEng != nil {
				if prov, matched := rulesEng.MatchGuardProvider(targetHost); matched {
					up := strings.TrimSpace(prov.UpstreamAddr)
					if up == "" {
						up = cfg.UpstreamAddr
					}
					return routeActionForward, up, ""
				}
			}
		}
		// 静默透传模式：关闭防护或退出 App 后，已有进程通过默认路由平稳退出，不报 connection refused。
		return routeActionPassthrough, "", ""
	}

	effectiveUpstream := cfg.UpstreamAddr
	if rulesEng != nil {
		prov, matched := rulesEng.MatchGuardProvider(targetHost)
		if !matched {
			if cfg.OnlyAllowedHosts {
				return routeActionBlock, "", "非受保护服务域名已拦截：" + targetHost
			}
			fb := ""
			if cfg.FallbackProxy != "" && !isLocalOrPrivateHost(targetHost) {
				fb = cfg.FallbackProxy
			}
			return routeActionPassthrough, fb, ""
		}
		if strings.TrimSpace(prov.UpstreamAddr) != "" {
			effectiveUpstream = strings.TrimSpace(prov.UpstreamAddr)
		}
	}

	if effectiveUpstream == "" {
		return routeActionBlock, "", "未配置上游代理端口"
	}

	if cfg.FailClosed {
		g.mu.RLock()
		probedOnce := g.probedUpstreams[effectiveUpstream]
		exit := g.exitByUpstream[effectiveUpstream]
		tcpReachableFn := g.tcpReachableFn
		g.mu.RUnlock()

		state, healthy, tripReason := evaluateState(cfg, effectiveUpstream, probedOnce, exit)
		if !healthy {
			// 非严格模式下，首次启动探测期间若本地代理口可达则先放行；
			// 严格模式（StrictFailClosed=true）下，未验证出合法出口 IP 前一律阻断首包。
			if !cfg.StrictFailClosed && state == StateProbing && (tcpReachableFn == nil || tcpReachableFn(effectiveUpstream)) {
				return routeActionForward, effectiveUpstream, ""
			}
			if state == StateProbing && cfg.StrictFailClosed {
				tripReason = "正在校验出口 IP，严格模式已拦截首包"
			}
			if tripReason == "" {
				tripReason = "熔断保护生效 (" + state + ")"
			}
			return routeActionBlock, "", tripReason
		}
	}
	return routeActionForward, effectiveUpstream, ""
}

// DialGuarded 供 AI-Only 轻 TUN 复用的统一出口拨号入口，执行与代理网关完全一致的锁区、IP 锁与熔断策略。
func (g *Gateway) DialGuarded(ctx context.Context, targetHost string, targetPort uint16) (net.Conn, error) {
	action, upstreamAddr, reason := g.resolveRoute(targetHost)
	if action == routeActionBlock {
		g.recordBlocked(targetHost, targetPort, reason)
		return nil, fmt.Errorf("FlowTap 已拦截 %s：%s", targetHost, reason)
	}
	var (
		upConn net.Conn
		err    error
	)
	if action == routeActionPassthrough {
		upConn, err = dialPassthroughTarget(ctx, upstreamAddr, targetHost, targetPort)
	} else {
		upConn, err = dialUpstreamTarget(ctx, upstreamAddr, targetHost, targetPort)
	}
	if err != nil {
		if action == routeActionForward {
			g.recordBlocked(targetHost, targetPort, err.Error())
		}
		return nil, err
	}
	if action == routeActionPassthrough {
		g.recordPassthrough()
	} else {
		g.recordForwarded()
	}
	return upConn, nil
}

func isUpstreamTCPReachable(rawUpstream string) bool {
	up, err := parseUpstream(rawUpstream)
	if err != nil {
		return false
	}
	conn, err := net.DialTimeout("tcp", up.hostPort, upstreamTCPCheckTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func isLocalOrPrivateHost(host string) bool {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".local") || !strings.Contains(h, ".") && net.ParseIP(h) == nil {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
	}
	return false
}

// dialPassthroughTarget connects a non-AI request either via the optional daily fallback
// proxy (gracefully falling back to direct if the daily proxy is offline) or directly.
func dialPassthroughTarget(ctx context.Context, fallbackProxy, targetHost string, targetPort uint16) (net.Conn, error) {
	if fallbackProxy != "" {
		if conn, err := dialUpstreamTarget(ctx, fallbackProxy, targetHost, targetPort); err == nil {
			return conn, nil
		}
	}
	return (&net.Dialer{Timeout: upstreamDialTimeout, KeepAlive: 30 * time.Second}).DialContext(
		ctx, "tcp", net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort))),
	)
}

func (g *Gateway) recordForwarded() {
	g.mu.Lock()
	g.forwardedCount++
	g.mu.Unlock()
}

func (g *Gateway) recordPassthrough() {
	g.mu.Lock()
	g.passthroughCount++
	g.mu.Unlock()
}

func (g *Gateway) recordBlocked(target string, targetPort uint16, reason string) {
	g.mu.Lock()
	g.blockedCount++
	g.lastBlockedTarget = target
	g.lastBlockedReason = reason
	cb := g.onStatusChange
	blkCB := g.onBlocked
	re := g.rulesEngine
	defUp := g.cfg.UpstreamAddr
	exitByUp := g.exitByUpstream
	st := g.statusLocked()
	var (
		providerID string
		exitInfo   probe.ExitInfo
	)
	upAddr := defUp
	if re != nil {
		if prov, ok := re.MatchProvider(target); ok {
			providerID = prov.ID
			if strings.TrimSpace(prov.UpstreamAddr) != "" {
				upAddr = strings.TrimSpace(prov.UpstreamAddr)
			}
		}
	}
	if info, ok := exitByUp[upAddr]; ok {
		exitInfo = info
	}
	g.mu.Unlock()

	if blkCB != nil {
		go blkCB(BlockedEvent{
			ProviderID: providerID,
			TargetHost: target,
			TargetPort: targetPort,
			Reason:     reason,
			Exit:       exitInfo,
		})
	}
	if cb != nil {
		cb(st)
	}
}

func (g *Gateway) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go g.handleClient(conn)
	}
}

func (g *Gateway) handleClient(clientConn net.Conn) {
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(clientHandshakeWait))

	br := bufio.NewReader(clientConn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}

	if first[0] == 0x05 {
		g.handleSOCKS5(clientConn, br)
		return
	}
	g.handleHTTP(clientConn, br)
}

func (g *Gateway) handleHTTP(clientConn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = clientConn.SetDeadline(time.Time{})

	// Serve dynamic PAC script directly on http://127.0.0.1:<port>/proxy.pac
	if strings.EqualFold(req.Method, http.MethodGet) && isPACRequest(req) {
		g.servePAC(clientConn)
		return
	}
	// 提供 Clash / Mihomo 动态规则集端点 http://127.0.0.1:<port>/clash-rules.yaml
	if strings.EqualFold(req.Method, http.MethodGet) && isClashRulesRequest(req) {
		g.serveClashRules(clientConn)
		return
	}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		host, port, err := splitHostPortDefault(req.Host, 443)
		if err != nil {
			writeHTTPError(clientConn, http.StatusBadRequest, "FlowTap Proxy Error", "invalid CONNECT target")
			return
		}
		action, upstreamAddr, reason := g.resolveRoute(host)
		if action == routeActionBlock {
			g.recordBlocked(host, port, reason)
			writeHTTPError(clientConn, http.StatusServiceUnavailable, "FlowTap Guard Blocked", reason)
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), upstreamDialTimeout)
		var upConn net.Conn
		if action == routeActionPassthrough {
			upConn, err = dialPassthroughTarget(ctx, upstreamAddr, host, port)
		} else {
			upConn, err = dialUpstreamTarget(ctx, upstreamAddr, host, port)
		}
		cancel()
		if err != nil {
			if action == routeActionForward {
				g.recordBlocked(host, port, err.Error())
				writeHTTPError(clientConn, http.StatusBadGateway, "FlowTap Guard Upstream Error", err.Error())
			} else {
				writeHTTPError(clientConn, http.StatusBadGateway, "FlowTap Passthrough Error", err.Error())
			}
			return
		}
		defer upConn.Close()

		if action == routeActionPassthrough {
			g.recordPassthrough()
		} else {
			g.recordForwarded()
		}
		if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		clientReader := io.Reader(clientConn)
		if br.Buffered() > 0 {
			clientReader = br
		}
		relayBidirectional(clientConn, clientReader, upConn)
		return
	}

	// Plain HTTP proxy request
	rawHost := req.URL.Host
	if rawHost == "" {
		rawHost = req.Host
	}
	host, port, err := splitHostPortDefault(rawHost, 80)
	if err != nil {
		writeHTTPError(clientConn, http.StatusBadRequest, "FlowTap Proxy Error", "invalid HTTP target host")
		return
	}
	action, upstreamAddr, reason := g.resolveRoute(host)
	if action == routeActionBlock {
		g.recordBlocked(host, port, reason)
		writeHTTPError(clientConn, http.StatusServiceUnavailable, "FlowTap Guard Blocked", reason)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), upstreamDialTimeout)
	defer cancel()

	if action == routeActionPassthrough {
		if upstreamAddr != "" {
			if up, perr := parseUpstream(upstreamAddr); perr == nil && up.scheme == "http" {
				if upConn, derr := (&net.Dialer{Timeout: upstreamDialTimeout}).DialContext(ctx, "tcp", up.hostPort); derr == nil {
					defer upConn.Close()
					req.Header.Del("Proxy-Authorization")
					if up.username != "" || up.password != "" {
						cred := base64.StdEncoding.EncodeToString([]byte(up.username + ":" + up.password))
						req.Header.Set("Proxy-Authorization", "Basic "+cred)
					}
					req.Header.Set("Connection", "close")
					req.Header.Del("Proxy-Connection")
					if err := req.WriteProxy(upConn); err != nil {
						return
					}
					g.recordPassthrough()
					_, _ = io.Copy(clientConn, upConn)
					return
				}
			}
		}
		upConn, err := dialPassthroughTarget(ctx, upstreamAddr, host, port)
		if err != nil {
			writeHTTPError(clientConn, http.StatusBadGateway, "FlowTap Passthrough Error", err.Error())
			return
		}
		defer upConn.Close()

		req.RequestURI = ""
		req.URL.Scheme = ""
		req.URL.Host = ""
		req.Header.Del("Proxy-Connection")
		req.Header.Del("Proxy-Authorization")
		req.Header.Set("Connection", "close")
		if err := req.Write(upConn); err != nil {
			return
		}
		g.recordPassthrough()
		_, _ = io.Copy(clientConn, upConn)
		return
	}

	up, err := parseUpstream(upstreamAddr)
	if err != nil {
		g.recordBlocked(host, port, err.Error())
		writeHTTPError(clientConn, http.StatusBadGateway, "FlowTap Guard Upstream Error", err.Error())
		return
	}

	if up.scheme == "http" {
		upConn, err := (&net.Dialer{Timeout: upstreamDialTimeout}).DialContext(ctx, "tcp", up.hostPort)
		if err != nil {
			g.recordBlocked(host, port, err.Error())
			writeHTTPError(clientConn, http.StatusBadGateway, "FlowTap Guard Upstream Error", err.Error())
			return
		}
		defer upConn.Close()

		req.Header.Del("Proxy-Authorization")
		if up.username != "" || up.password != "" {
			cred := base64.StdEncoding.EncodeToString([]byte(up.username + ":" + up.password))
			req.Header.Set("Proxy-Authorization", "Basic "+cred)
		}
		req.Header.Set("Connection", "close")
		req.Header.Del("Proxy-Connection")

		if err := req.WriteProxy(upConn); err != nil {
			return
		}
		g.recordForwarded()
		_, _ = io.Copy(clientConn, upConn)
		return
	}

	upConn, err := dialUpstreamTarget(ctx, upstreamAddr, host, port)
	if err != nil {
		g.recordBlocked(host, port, err.Error())
		writeHTTPError(clientConn, http.StatusBadGateway, "FlowTap Guard Upstream Error", err.Error())
		return
	}
	defer upConn.Close()

	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")

	if err := req.Write(upConn); err != nil {
		return
	}
	g.recordForwarded()
	_, _ = io.Copy(clientConn, upConn)
}

func isPACRequest(req *http.Request) bool {
	if req.URL == nil || req.URL.Path != "/proxy.pac" {
		return false
	}
	if req.URL.Host == "" {
		return true
	}
	h := strings.ToLower(req.URL.Hostname())
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func (g *Gateway) servePAC(conn net.Conn) {
	g.mu.RLock()
	enabled := g.cfg.Enabled
	port := g.listenPort
	if port <= 0 {
		port = g.cfg.ListenPort
	}
	fallbackProxy := g.cfg.FallbackProxy
	re := g.rulesEngine
	g.mu.RUnlock()

	var providers []config.AIProvider
	var ignored []config.DomainRule
	if enabled && re != nil {
		providers, ignored = re.SnapshotProviders()
	} else {
		fallbackProxy = ""
	}
	body := BuildPACScript(port, providers, ignored, fallbackProxy)
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig; charset=utf-8\r\nCache-Control: no-store, no-cache, must-revalidate\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body),
		body,
	)
	_, _ = io.WriteString(conn, resp)
}

func isClashRulesRequest(req *http.Request) bool {
	if req.URL == nil || req.URL.Path != "/clash-rules.yaml" {
		return false
	}
	if req.URL.Host == "" {
		return true
	}
	h := strings.ToLower(req.URL.Hostname())
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func (g *Gateway) serveClashRules(conn net.Conn) {
	g.mu.RLock()
	re := g.rulesEngine
	g.mu.RUnlock()

	var providers []config.AIProvider
	var ignored []config.DomainRule
	if re != nil {
		providers, ignored = re.SnapshotProviders()
	}
	body := BuildClashRulesYAML(providers, ignored)
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: text/yaml; charset=utf-8\r\nCache-Control: no-store, no-cache, must-revalidate\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body),
		body,
	)
	_, _ = io.WriteString(conn, resp)
}

func (g *Gateway) handleSOCKS5(clientConn net.Conn, br *bufio.Reader) {
	var greet [2]byte
	if _, err := io.ReadFull(br, greet[:]); err != nil || greet[0] != 0x05 {
		return
	}
	methods := make([]byte, greet[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := clientConn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	if hdr[1] != 0x01 {
		_, _ = clientConn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var targetHost string
	switch hdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		targetHost = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		targetHost = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		targetHost = string(dom)
	default:
		_, _ = clientConn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	targetPort := binary.BigEndian.Uint16(portBuf[:])
	_ = clientConn.SetDeadline(time.Time{})

	action, upstreamAddr, reason := g.resolveRoute(targetHost)
	if action == routeActionBlock {
		g.recordBlocked(targetHost, targetPort, reason)
		_, _ = clientConn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), upstreamDialTimeout)
	var upConn net.Conn
	var err error
	if action == routeActionPassthrough {
		upConn, err = dialPassthroughTarget(ctx, upstreamAddr, targetHost, targetPort)
	} else {
		upConn, err = dialUpstreamTarget(ctx, upstreamAddr, targetHost, targetPort)
	}
	cancel()
	if err != nil {
		if action == routeActionForward {
			g.recordBlocked(targetHost, targetPort, err.Error())
		}
		_, _ = clientConn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upConn.Close()

	if action == routeActionPassthrough {
		g.recordPassthrough()
	} else {
		g.recordForwarded()
	}
	if _, err := clientConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}

	clientReader := io.Reader(clientConn)
	if br.Buffered() > 0 {
		clientReader = br
	}
	relayBidirectional(clientConn, clientReader, upConn)
}

func relayBidirectional(clientConn net.Conn, clientReader io.Reader, upConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, clientReader)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	}()
	wg.Wait()
}

func splitHostPortDefault(raw string, defaultPort uint16) (string, uint16, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, errors.New("empty host")
	}
	if host, portStr, err := net.SplitHostPort(raw); err == nil {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", portStr)
		}
		return host, uint16(p), nil
	}
	trimmed := strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "[")
	if trimmed == "" {
		return "", 0, errors.New("empty host")
	}
	return trimmed, defaultPort, nil
}

func writeHTTPError(conn net.Conn, status int, title, reason string) {
	cleanReason := strings.ReplaceAll(strings.ReplaceAll(reason, "\r", " "), "\n", " ")
	body := fmt.Sprintf("%s: %s\n", title, cleanReason)
	resp := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nX-FlowTap-Guard: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status,
		http.StatusText(status),
		title,
		len(body),
		body,
	)
	_, _ = io.WriteString(conn, resp)
}
