package audit

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kouxh/flowtap/core/internal/capture"
	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/geoip"
	"github.com/kouxh/flowtap/core/internal/probe"
	"github.com/kouxh/flowtap/core/internal/proc"
	"github.com/kouxh/flowtap/core/internal/rules"
	"github.com/kouxh/flowtap/core/internal/sniffer"
)

type RoutePathKind string

const (
	PathProxy   RoutePathKind = "proxy"
	PathTUN     RoutePathKind = "tun"
	PathDirect  RoutePathKind = "direct"
	PathBlocked RoutePathKind = "blocked"
)

// FlowRecord mirrors Swift FlowTapApp/IPC/Protocol.swift 1-to-1.
type FlowRecord struct {
	ID               string        `json:"id"`
	Timestamp        time.Time     `json:"timestamp"`
	AppRuleID        string        `json:"appRuleID"`
	ProcessName      string        `json:"processName"`
	PID              int32         `json:"pid"`
	CommandLine      string        `json:"commandLine"`
	TargetDomain     string        `json:"targetDomain"`
	TargetIP         string        `json:"targetIP"`
	TargetPort       uint16        `json:"targetPort"`
	ExitIP           string        `json:"exitIP"`
	ExitCountryCode  string        `json:"exitCountryCode"`
	ExitCity         string        `json:"exitCity"`
	ExitASN          string        `json:"exitASN"`
	ExitNode         string        `json:"exitNode"`
	LatencyMs        int           `json:"latencyMs"`
	PathKind         RoutePathKind `json:"pathKind"`
	BytesTransferred uint64        `json:"bytesTransferred"`
	BlockReason      string        `json:"blockReason,omitempty"`
}

type connKey struct {
	pid     int32
	proto   capture.Proto
	srcPort uint16
	dstIP   netip.Addr
	dstPort uint16
}

type flowAggKey struct {
	appRuleID string
	pid       int32
	target    string
	dstPort   uint16
	pathKind  RoutePathKind
}

type connDomainEntry struct {
	domain string
	seenAt time.Time
}

type Engine struct {
	mu           sync.RWMutex
	monitoring   atomic.Bool
	selfPID      int32
	maxFlows     int
	proxyPorts   map[uint16]struct{}
	localIPs     map[netip.Addr]struct{}
	localIPsAt   time.Time
	procResolver *proc.Resolver
	dnsCache     *sniffer.DNSCache
	rulesEngine  *rules.Engine
	geoDB         *geoip.DB
	probeMgr      *probe.Manager
	guardPortFn   func() uint16
	guardExitFn   func(providerID string) (exit probe.ExitInfo, guarded bool)

	connDomains map[connKey]connDomainEntry
	activeFlows map[flowAggKey]int // index into flows slice? no, keyed by record ID
	flowByID    map[string]*FlowRecord
	flowOrder   []string // newest first
	aggToID     map[flowAggKey]string
	aggLastSeen map[flowAggKey]time.Time

	nextID atomic.Uint64
	onFlow func(FlowRecord)
}

var commonProxyPorts = []uint16{
	7890, 7891, 7897, 6152, 6153, 1080, 1086, 1087, 8080, 8118, 9910, 20170, 20171, 20172,
}

func NewEngine(
	procResolver *proc.Resolver,
	dnsCache *sniffer.DNSCache,
	rulesEngine *rules.Engine,
	geoDB *geoip.DB,
	probeMgr *probe.Manager,
	localProxyAddr string,
	onFlow func(FlowRecord),
) *Engine {
	e := &Engine{
		selfPID:      int32(os.Getpid()),
		maxFlows:     500,
		proxyPorts:   make(map[uint16]struct{}),
		localIPs:     make(map[netip.Addr]struct{}),
		procResolver: procResolver,
		dnsCache:     dnsCache,
		rulesEngine:  rulesEngine,
		geoDB:        geoDB,
		probeMgr:     probeMgr,
		connDomains:  make(map[connKey]connDomainEntry),
		flowByID:     make(map[string]*FlowRecord),
		aggToID:      make(map[flowAggKey]string),
		aggLastSeen:  make(map[flowAggKey]time.Time),
		onFlow:       onFlow,
	}
	e.monitoring.Store(true)
	for _, p := range commonProxyPorts {
		e.proxyPorts[p] = struct{}{}
	}
	e.addProxyPortFromAddr(localProxyAddr)
	e.refreshLocalIPsLocked(time.Now())
	return e
}

func (e *Engine) refreshLocalIPsLocked(now time.Time) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return
	}
	next := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			next[addr.Unmap()] = struct{}{}
		}
	}
	e.localIPs = next
	e.localIPsAt = now
}

func (e *Engine) isLocalHostIP(ip netip.Addr, now time.Time) bool {
	ip = ip.Unmap()
	e.mu.RLock()
	stale := now.Sub(e.localIPsAt) > 30*time.Second
	_, found := e.localIPs[ip]
	e.mu.RUnlock()
	if stale {
		e.mu.Lock()
		if now.Sub(e.localIPsAt) > 30*time.Second {
			e.refreshLocalIPsLocked(now)
		}
		_, found = e.localIPs[ip]
		e.mu.Unlock()
	}
	return found
}

// SetGuardExitProvider registers FlowTap's local Guard Gateway so flows routed through
// 127.0.0.1:<guardPort> are recognized and attributed to the exact provider upstream exit
// (or to TUN/system route when passed through for non-guarded providers).
func (e *Engine) SetGuardExitProvider(
	portFn func() uint16,
	exitFn func(providerID string) (exit probe.ExitInfo, guarded bool),
) {
	e.mu.Lock()
	e.guardPortFn = portFn
	e.guardExitFn = exitFn
	e.mu.Unlock()
}

// BackfillGuardExits updates any pending flows routed through guardPort once upstream probe completes.
func (e *Engine) BackfillGuardExits(guardPort uint16, lookup func(providerID string) (probe.ExitInfo, bool)) bool {
	if guardPort == 0 || lookup == nil {
		return false
	}
	changed := false
	e.mu.Lock()
	for _, rec := range e.flowByID {
		if rec.PathKind != PathProxy || rec.TargetPort != guardPort {
			continue
		}
		if rec.ExitIP != "" && rec.ExitIP != "探测中" {
			continue
		}
		info, guarded := lookup(rec.AppRuleID)
		if !guarded || info.IP == "" {
			continue
		}
		rec.ExitIP = info.IP
		cc := info.CountryCode
		city := info.City
		if cc == "" && e.geoDB != nil {
			if addr, err := netip.ParseAddr(info.IP); err == nil {
				res := e.geoDB.Lookup(addr)
				cc = res.CountryCode
				if city == "" {
					city = res.City
				}
			}
		}
		if cc != "" {
			rec.ExitCountryCode = cc
		}
		if city != "" {
			rec.ExitCity = city
		}
		if info.ASN != "" {
			rec.ExitASN = info.ASN
		}
		if info.LatencyMs > 0 {
			rec.LatencyMs = info.LatencyMs
		}
		rec.ExitNode = "出口锁"
		changed = true
	}
	e.mu.Unlock()
	return changed
}

func (e *Engine) guardPort() uint16 {
	e.mu.RLock()
	fn := e.guardPortFn
	e.mu.RUnlock()
	if fn == nil {
		return 0
	}
	return fn()
}

func (e *Engine) guardExitForProvider(providerID string) (probe.ExitInfo, bool) {
	e.mu.RLock()
	fn := e.guardExitFn
	e.mu.RUnlock()
	if fn == nil {
		return probe.ExitInfo{}, false
	}
	return fn(providerID)
}

// BackfillPendingExits updates any early flows recorded as "探测中" once the corresponding path probe finishes.
func (e *Engine) BackfillPendingExits(snap probe.Snapshot) bool {
	changed := false
	e.mu.Lock()
	for _, rec := range e.flowByID {
		if rec.ExitIP != "" && rec.ExitIP != "探测中" {
			continue
		}
		var info probe.ExitInfo
		switch rec.PathKind {
		case PathDirect:
			info = snap.DirectExit
		case PathTUN:
			info = snap.TUNExit
		case PathProxy:
			info = snap.ProxyExit
		}
		if info.IP == "" {
			continue
		}
		rec.ExitIP = info.IP
		cc := info.CountryCode
		city := info.City
		if cc == "" && e.geoDB != nil {
			if addr, err := netip.ParseAddr(info.IP); err == nil {
				res := e.geoDB.Lookup(addr)
				cc = res.CountryCode
				if city == "" {
					city = res.City
				}
			}
		}
		if cc != "" {
			rec.ExitCountryCode = cc
		}
		if city != "" {
			rec.ExitCity = city
		}
		if info.ASN != "" {
			rec.ExitASN = info.ASN
		}
		if info.LatencyMs > 0 {
			rec.LatencyMs = info.LatencyMs
		}
		if rec.PathKind != PathDirect && info.NodeName != "" {
			rec.ExitNode = info.NodeName
		}
		changed = true
	}
	e.mu.Unlock()
	return changed
}

func (e *Engine) addProxyPortFromAddr(addr string) {
	if p, ok := extractPortFromAddr(addr); ok {
		e.mu.Lock()
		e.proxyPorts[p] = struct{}{}
		e.mu.Unlock()
	}
}

func extractPortFromAddr(addr string) (uint16, bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0, false
	}
	hostPort := addr
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil || u.Host == "" {
			return 0, false
		}
		hostPort = u.Host
	}
	_, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return 0, false
	}
	return uint16(p), true
}

func (e *Engine) SetMonitoring(enabled bool) {
	e.monitoring.Store(enabled)
}

func (e *Engine) IsMonitoring() bool {
	return e.monitoring.Load()
}

func (e *Engine) ClearFlows() {
	e.mu.Lock()
	e.flowByID = make(map[string]*FlowRecord)
	e.flowOrder = nil
	e.aggToID = make(map[flowAggKey]string)
	e.aggLastSeen = make(map[flowAggKey]time.Time)
	e.mu.Unlock()
}

// RecordBlocked 将网关熔断拦截事件写入实时审计流，并在短窗口内聚合避免重试刷屏。
func (e *Engine) RecordBlocked(providerID, targetDomain string, targetPort uint16, exitInfo probe.ExitInfo, reason string) {
	now := time.Now()
	dom := strings.TrimSpace(targetDomain)
	if dom == "" {
		return
	}
	if providerID == "" && e.rulesEngine != nil {
		if p, ok := e.rulesEngine.MatchProvider(dom); ok {
			providerID = p.ID
		}
	}

	exitIP := strings.TrimSpace(exitInfo.IP)
	if exitIP == "" {
		exitIP = "已拦截"
	}
	exitCC := strings.ToUpper(strings.TrimSpace(exitInfo.CountryCode))
	if exitCC == "" && exitInfo.IP != "" && e.geoDB != nil {
		if addr, err := netip.ParseAddr(exitInfo.IP); err == nil {
			exitCC = e.geoDB.Lookup(addr).CountryCode
		}
	}

	aggKey := flowAggKey{
		appRuleID: providerID,
		pid:       0,
		target:    dom,
		dstPort:   targetPort,
		pathKind:  PathBlocked,
	}

	var emitted FlowRecord
	e.mu.Lock()
	existingID, hasAgg := e.aggToID[aggKey]
	lastSeen := e.aggLastSeen[aggKey]
	if hasAgg && now.Sub(lastSeen) < 5*time.Second {
		if rec, ok := e.flowByID[existingID]; ok {
			rec.Timestamp = now
			rec.BlockReason = reason
			rec.ExitIP = exitIP
			rec.ExitCountryCode = exitCC
			e.aggLastSeen[aggKey] = now
			e.promoteFlowLocked(existingID)
			emitted = *rec
			e.mu.Unlock()
			if e.onFlow != nil {
				e.onFlow(emitted)
			}
			return
		}
	}

	id := fmt.Sprintf("blk-%d", e.nextID.Add(1))
	rec := &FlowRecord{
		ID:              id,
		Timestamp:       now,
		AppRuleID:       providerID,
		ProcessName:     "FlowTap 拦截",
		PID:             0,
		CommandLine:     reason,
		TargetDomain:    dom,
		TargetIP:        dom,
		TargetPort:      targetPort,
		ExitIP:          exitIP,
		ExitCountryCode: exitCC,
		ExitCity:        exitInfo.City,
		ExitASN:         exitInfo.ASN,
		ExitNode:        "已拦截",
		LatencyMs:       exitInfo.LatencyMs,
		PathKind:        PathBlocked,
		BlockReason:     reason,
	}
	e.flowByID[id] = rec
	e.flowOrder = append([]string{id}, e.flowOrder...)
	e.aggToID[aggKey] = id
	e.aggLastSeen[aggKey] = now
	if len(e.flowOrder) > e.maxFlows {
		evictID := e.flowOrder[len(e.flowOrder)-1]
		e.flowOrder = e.flowOrder[:len(e.flowOrder)-1]
		delete(e.flowByID, evictID)
	}
	emitted = *rec
	e.mu.Unlock()

	if e.onFlow != nil {
		e.onFlow(emitted)
	}
}

func (e *Engine) SnapshotFlows() []FlowRecord {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]FlowRecord, 0, len(e.flowOrder))
	for _, id := range e.flowOrder {
		if rec, ok := e.flowByID[id]; ok {
			out = append(out, *rec)
		}
	}
	return out
}

func (e *Engine) UpdateProviders(providers []config.AIProvider, ignoredDomains []config.DomainRule) {
	_, _, curProcs := e.rulesEngine.SnapshotAll()
	e.UpdateRules(providers, ignoredDomains, curProcs)
}

func (e *Engine) UpdateRules(providers []config.AIProvider, ignoredDomains, ignoredProcesses []config.DomainRule) {
	e.rulesEngine.UpdateRules(providers, ignoredDomains, ignoredProcesses)

	// Immediately prune any existing flows that are now ignored (by process or domain)
	// or no longer match any enabled provider.
	e.mu.Lock()
	keptOrder := make([]string, 0, len(e.flowOrder))
	for _, id := range e.flowOrder {
		rec, ok := e.flowByID[id]
		if !ok {
			continue
		}
		if e.rulesEngine.IsIgnoredProcess(rules.ProcessMeta{Name: rec.ProcessName, CommandLine: rec.CommandLine}) {
			delete(e.flowByID, id)
			continue
		}
		if e.rulesEngine.IsIgnoredDomain(rec.TargetDomain) {
			delete(e.flowByID, id)
			continue
		}
		if p, matched := e.rulesEngine.MatchProvider(rec.TargetDomain); !matched {
			delete(e.flowByID, id)
			continue
		} else {
			rec.AppRuleID = p.ID
		}
		keptOrder = append(keptOrder, id)
	}
	e.flowOrder = keptOrder
	for k, id := range e.aggToID {
		if _, ok := e.flowByID[id]; !ok {
			delete(e.aggToID, k)
			delete(e.aggLastSeen, k)
		}
	}
	e.mu.Unlock()
}

// HandlePacket processes a single captured pktap packet cleanly and non-blockingly.
func (e *Engine) HandlePacket(pkt capture.Packet) {
	// 1. Always ingest DNS responses from ANY process (including mDNSResponder) to keep IP->Domain cache warm.
	if pkt.SrcPort == 53 && len(pkt.Payload) > 12 {
		dnsPayload := pkt.Payload
		if pkt.Proto == capture.ProtoTCP && len(dnsPayload) > 2 {
			dnsPayload = dnsPayload[2:]
		}
		e.dnsCache.IngestDNSResponse(dnsPayload)
		return
	}

	if !e.monitoring.Load() {
		return
	}

	// Only inspect outbound connections or inbound replies for byte accounting; focus on outbound for flow creation.
	if pkt.Direction == capture.DirInbound {
		return
	}

	// Skip own traffic & non-TCP/UDP & local discovery protocols.
	pid := pkt.PID
	comm := pkt.Comm
	if pid <= 0 && pkt.EPID > 0 {
		pid = pkt.EPID
		comm = pkt.EComm
	}
	if pid == e.selfPID || pid <= 0 {
		return
	}
	if pkt.Proto != capture.ProtoTCP && pkt.Proto != capture.ProtoUDP {
		return
	}

	now := pkt.Timestamp
	if now.IsZero() {
		now = time.Now()
	}

	// Inbound reply check: on macOS utun interfaces pktap may leave Direction=DirUnknown (0)
	// on return packets destined for this Mac's own local interface IP (e.g. 100.64.x.x on utun6).
	// Never create an outbound flow with our own local IP as target; credit response bytes instead.
	if pkt.DstIP.IsValid() && !pkt.DstIP.IsLoopback() && e.isLocalHostIP(pkt.DstIP, now) {
		e.creditInboundBytes(pid, pkt.SrcIP, pkt.SrcPort, pkt.Length)
		return
	}

	if pkt.DstPort == 53 || pkt.DstPort == 5353 || pkt.DstPort == 1900 || pkt.DstPort == 67 || pkt.DstPort == 68 || pkt.DstPort == 123 {
		return
	}
	if !pkt.DstIP.IsValid() || pkt.DstIP.IsMulticast() || pkt.DstIP.IsLinkLocalUnicast() || pkt.DstIP.IsLinkLocalMulticast() || pkt.DstIP.IsUnspecified() {
		return
	}

	// 2. Sniff protocol-level domain (TLS SNI, HTTP CONNECT/Host, SOCKS5) and cache per connection.
	ck := connKey{
		pid:     pid,
		proto:   pkt.Proto,
		srcPort: pkt.SrcPort,
		dstIP:   pkt.DstIP,
		dstPort: pkt.DstPort,
	}

	sniffedDomain := ""
	sniffedProxyHandshake := false
	if len(pkt.Payload) > 0 {
		if sni := sniffer.ExtractTLSSNI(pkt.Payload); sni != "" {
			sniffedDomain = sni
		} else if httpHost := sniffer.ExtractHTTPDomain(pkt.Payload); httpHost != "" {
			sniffedDomain = httpHost
			if strings.HasPrefix(string(pkt.Payload), "CONNECT ") {
				sniffedProxyHandshake = true
			}
		} else if socksHost := sniffer.ExtractSOCKS5Domain(pkt.Payload); socksHost != "" {
			sniffedDomain = socksHost
			sniffedProxyHandshake = true
		}
	}

	domain := sniffedDomain
	e.mu.Lock()
	if domain != "" {
		if len(e.connDomains) > 4096 {
			e.pruneConnDomainsLocked(now)
		}
		e.connDomains[ck] = connDomainEntry{domain: domain, seenAt: now}
	} else if cached, ok := e.connDomains[ck]; ok && now.Sub(cached.seenAt) < 2*time.Minute {
		domain = cached.domain
	}
	e.mu.Unlock()

	if domain == "" {
		if d, ok := e.dnsCache.Lookup(pkt.DstIP); ok {
			domain = d
		}
	}

	// 3. Classify path (proxy / tun / direct) and ignore irrelevant LAN/loopback dev traffic.
	pathKind, ok := e.classifyPath(pkt.IfName, pkt.DstIP, pkt.DstPort, sniffedProxyHandshake)
	if !ok {
		return
	}

	// 4. Resolve macOS process metadata (path, KERN_PROCARGS2 cmdline, parent tree).
	pinfo := e.procResolver.Resolve(pid, comm)
	// Skip loopback server-side echo packets attributed to the local proxy core itself
	// (e.g. verge-mihomo receiving flowtapd's forwarded CONNECT on 127.0.0.1:7897), while
	// still capturing any real en0/utun outbound leaks made by that proxy core!
	if pathKind == PathProxy && pkt.DstIP.IsLoopback() && isLocalProxyCoreName(pinfo.Name, comm) {
		return
	}
	pmeta := toRulesProcessMeta(pinfo)

	// 5. Match against configured App OR Domain rules.
	match := e.rulesEngine.Match(pmeta, domain)
	if !match.Matched {
		return
	}

	// 6. Determine target label and resolve Our Exit IP + Country + Node from Probe/Clash.
	targetDomain := domain
	if targetDomain == "" {
		if pkt.DstIP.IsLoopback() {
			// Skip bare loopback proxy handshake ACK packets that haven't revealed target domain yet
			return
		}
		targetDomain = pkt.DstIP.String()
	}

	guardPort := e.guardPort()
	isGuardPort := pathKind == PathProxy && pkt.DstIP.IsLoopback() && guardPort > 0 && pkt.DstPort == guardPort

	if pathKind == PathProxy && !isGuardPort && e.probeMgr != nil && pkt.DstIP.IsLoopback() && pkt.DstPort > 0 {
		e.probeMgr.NoteObservedProxy(net.JoinHostPort(pkt.DstIP.String(), strconv.Itoa(int(pkt.DstPort))))
	}

	var exitIP, exitCC, exitCity, exitASN, exitNode string
	var latencyMs int
	var effectivePath RoutePathKind
	if isGuardPort {
		if guardExit, guarded := e.guardExitForProvider(match.AppRuleID); guarded {
			exitIP, exitCC, exitCity, exitASN, exitNode, latencyMs = e.formatGuardExit(guardExit)
			effectivePath = PathProxy
		} else {
			// Traffic hit local Guard Gateway for a non-guarded AI provider -> passed through via OS default route.
			exitIP, exitCC, exitCity, exitASN, exitNode, latencyMs, effectivePath = e.resolveExitInfo(PathTUN, targetDomain, pkt.DstIP)
			if exitNode == "TUN" {
				exitNode = "透传"
			}
		}
	} else {
		exitIP, exitCC, exitCity, exitASN, exitNode, latencyMs, effectivePath = e.resolveExitInfo(pathKind, targetDomain, pkt.DstIP)
	}

	// 7. Aggregate into flow window (30s per logical flow) and broadcast update.
	aggKey := flowAggKey{
		appRuleID: match.AppRuleID,
		pid:       pid,
		target:    targetDomain,
		dstPort:   pkt.DstPort,
		pathKind:  effectivePath,
	}

	var emitted FlowRecord
	e.mu.Lock()
	existingID, hasAgg := e.aggToID[aggKey]
	lastSeen := e.aggLastSeen[aggKey]
	if hasAgg && now.Sub(lastSeen) < 30*time.Second {
		if rec, ok := e.flowByID[existingID]; ok {
			rec.Timestamp = now
			rec.BytesTransferred += uint64(max(pkt.Length, 0))
			if rec.ExitIP == "" || rec.ExitIP == "探测中" {
				rec.ExitIP = exitIP
				rec.ExitCountryCode = exitCC
				rec.ExitCity = exitCity
				rec.ExitASN = exitASN
				rec.ExitNode = exitNode
				rec.LatencyMs = latencyMs
			}
			e.aggLastSeen[aggKey] = now
			e.promoteFlowLocked(existingID)
			emitted = *rec
			e.mu.Unlock()
			if e.onFlow != nil {
				e.onFlow(emitted)
			}
			return
		}
	}

	id := fmt.Sprintf("f-%d", e.nextID.Add(1))
	displayProc := pinfo.Name
	if displayProc == "" {
		displayProc = comm
	}
	cmdLine := pinfo.CommandLine
	if cmdLine == "" {
		cmdLine = pinfo.Path
	}

	rec := &FlowRecord{
		ID:               id,
		Timestamp:        now,
		AppRuleID:        match.AppRuleID,
		ProcessName:      displayProc,
		PID:              pid,
		CommandLine:      cmdLine,
		TargetDomain:     targetDomain,
		TargetIP:         pkt.DstIP.String(),
		TargetPort:       pkt.DstPort,
		ExitIP:           exitIP,
		ExitCountryCode:  exitCC,
		ExitCity:         exitCity,
		ExitASN:          exitASN,
		ExitNode:         exitNode,
		LatencyMs:        latencyMs,
		PathKind:         effectivePath,
		BytesTransferred: uint64(max(pkt.Length, 0)),
	}
	e.flowByID[id] = rec
	e.flowOrder = append([]string{id}, e.flowOrder...)
	e.aggToID[aggKey] = id
	e.aggLastSeen[aggKey] = now
	if len(e.flowOrder) > e.maxFlows {
		evictID := e.flowOrder[len(e.flowOrder)-1]
		e.flowOrder = e.flowOrder[:len(e.flowOrder)-1]
		delete(e.flowByID, evictID)
	}
	emitted = *rec
	e.mu.Unlock()

	if e.onFlow != nil {
		e.onFlow(emitted)
	}
}

func (e *Engine) classifyPath(ifName string, dstIP netip.Addr, dstPort uint16, sawProxyHandshake bool) (RoutePathKind, bool) {
	ifNameLower := strings.ToLower(ifName)

	// Loopback: ONLY treat as local proxy traffic if destination port is a proxy port or proxy handshake was observed.
	if ifNameLower == "lo0" || dstIP.IsLoopback() {
		if sawProxyHandshake {
			return PathProxy, true
		}
		e.mu.RLock()
		_, isProxyPort := e.proxyPorts[dstPort]
		e.mu.RUnlock()
		if isProxyPort {
			return PathProxy, true
		}
		if gp := e.guardPort(); gp > 0 && dstPort == gp {
			return PathProxy, true
		}
		if e.probeMgr != nil {
			snap := e.probeMgr.Snapshot()
			if p, ok := extractPortFromAddr(snap.DetectedProxy); ok && p == dstPort {
				return PathProxy, true
			}
		}
		return "", false
	}

	// Virtual TUN interface (Clash / Surge / sing-box / WireGuard)
	if strings.HasPrefix(ifNameLower, "utun") || strings.HasPrefix(ifNameLower, "tun") {
		if isPrivateLAN(dstIP) {
			return "", false
		}
		return PathTUN, true
	}

	// Physical network interfaces (en0, en1, bridge0, etc.) -> Direct public internet
	if isPrivateLAN(dstIP) || isFakeIP(dstIP) {
		return "", false
	}
	return PathDirect, true
}

func (e *Engine) formatGuardExit(info probe.ExitInfo) (ip, cc, city, asn, node string, latency int) {
	ip = fallbackStr(info.IP, "探测中")
	cc = info.CountryCode
	city = info.City
	asn = info.ASN
	node = "出口锁"
	latency = info.LatencyMs
	if cc == "" && e.geoDB != nil {
		if addr, err := netip.ParseAddr(info.IP); err == nil {
			res := e.geoDB.Lookup(addr)
			cc = res.CountryCode
			if city == "" {
				city = res.City
			}
		}
	}
	return
}

func (e *Engine) resolveExitInfo(pathKind RoutePathKind, domain string, dstIP netip.Addr) (ip, cc, city, asn, node string, latency int, effectivePath RoutePathKind) {
	effectivePath = pathKind
	var snap probe.Snapshot
	if e.probeMgr != nil {
		snap = e.probeMgr.Snapshot()
	}

	// If Clash/Mihomo controller is active, refine node & detect DIRECT rules cleanly.
	if (pathKind == PathProxy || pathKind == PathTUN) && e.probeMgr != nil {
		if clashInfo, ok := e.probeMgr.LookupClashRoute(domain, dstIP.String()); ok {
			if clashInfo.IsDirect {
				effectivePath = PathDirect
			} else if clashInfo.NodeName != "" {
				node = clashInfo.NodeName
			}
		}
	}

	var info probe.ExitInfo
	switch effectivePath {
	case PathDirect:
		info = snap.DirectExit
		node = "直连"
	case PathTUN:
		info = snap.TUNExit
	case PathProxy:
		info = snap.ProxyExit
	}

	ip = fallbackStr(info.IP, "探测中")
	cc = info.CountryCode
	city = info.City
	asn = info.ASN
	if node == "" {
		node = fallbackStr(info.NodeName, effectivePathLabel(effectivePath))
	}
	latency = info.LatencyMs
	if cc == "" && e.geoDB != nil {
		if addr, err := netip.ParseAddr(info.IP); err == nil {
			res := e.geoDB.Lookup(addr)
			cc = res.CountryCode
			if city == "" {
				city = res.City
			}
		}
	}
	return
}

func (e *Engine) creditInboundBytes(pid int32, remoteIP netip.Addr, remotePort uint16, length int) {
	if length <= 0 || !remoteIP.IsValid() {
		return
	}
	remoteStr := remoteIP.Unmap().String()
	e.mu.Lock()
	for _, id := range e.flowOrder {
		rec, ok := e.flowByID[id]
		if !ok {
			continue
		}
		if rec.PID == pid && rec.TargetIP == remoteStr && rec.TargetPort == remotePort {
			rec.BytesTransferred += uint64(length)
			break
		}
	}
	e.mu.Unlock()
}

func (e *Engine) promoteFlowLocked(id string) {
	for i, existing := range e.flowOrder {
		if existing == id {
			if i == 0 {
				return
			}
			copy(e.flowOrder[1:i+1], e.flowOrder[0:i])
			e.flowOrder[0] = id
			return
		}
	}
}

func (e *Engine) pruneConnDomainsLocked(now time.Time) {
	for k, v := range e.connDomains {
		if now.Sub(v.seenAt) > 2*time.Minute {
			delete(e.connDomains, k)
		}
	}
}

func toRulesProcessMeta(p proc.Info) rules.ProcessMeta {
	anc := make([]rules.AncestorMeta, 0, len(p.Ancestors))
	for _, a := range p.Ancestors {
		anc = append(anc, rules.AncestorMeta{
			PID:         a.PID,
			Name:        a.Name,
			Path:        a.Path,
			CommandLine: a.CommandLine,
		})
	}
	return rules.ProcessMeta{
		PID:         p.PID,
		Name:        p.Name,
		Path:        p.Path,
		CommandLine: p.CommandLine,
		Ancestors:   anc,
	}
}

func isLocalProxyCoreName(resolvedName, comm string) bool {
	for _, raw := range []string{resolvedName, comm} {
		n := strings.ToLower(strings.TrimSpace(raw))
		switch n {
		case "verge-mihomo", "mihomo", "clash", "clash-meta", "sing-box", "flowtapd":
			return true
		}
	}
	return false
}

func isPrivateLAN(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsLoopback() {
		return true
	}
	return false
}

func isFakeIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	return b[0] == 198 && (b[1] == 18 || b[1] == 19)
}

func fallbackStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func effectivePathLabel(p RoutePathKind) string {
	switch p {
	case PathTUN:
		return "TUN"
	case PathProxy:
		return "本地代理"
	default:
		return "直连"
	}
}
