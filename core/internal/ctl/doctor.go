package ctl

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/ipc"
	"github.com/kouxh/flowtap/core/internal/ruleset"
)

const (
	PresetAuto           = "auto"
	PresetDirectFallback = "direct-fallback"
	PresetProxyFallback  = "proxy-fallback"
)

// Finding is a structured diagnostic item produced by `flowtap doctor`.
type Finding struct {
	Severity string `json:"severity"` // "error" | "warning" | "info"
	Code     string `json:"code"`
	Summary  string `json:"summary"`
	Detail   string `json:"detail,omitempty"`
}

// Recommendation is the exact golden configuration suggested by `flowtap doctor`.
type Recommendation struct {
	Preset           string   `json:"preset"`
	Upstream         string   `json:"upstream"`
	Fallback         string   `json:"fallback"`
	Countries        []string `json:"countries"`
	FailClosed       bool     `json:"failClosed"`
	SystemProxy      bool     `json:"systemProxy"`
	ShellEnv         bool     `json:"shellEnv"`
	Reason           string   `json:"reason"`
	SuggestedCommand string   `json:"suggestedCommand"`
}

// DoctorReport is returned by `flowtap doctor`.
type DoctorReport struct {
	Healthy        bool           `json:"healthy"`
	Findings       []Finding      `json:"findings"`
	Environment    HostEnv        `json:"environment"`
	Recommendation Recommendation `json:"recommendation"`
	CurrentGuard   config.GuardConfig `json:"currentGuard"`
	RecentLeaks    int            `json:"recentLeaks"`
}

// SetupOptions captures CLI inputs for `flowtap setup`.
type SetupOptions struct {
	Preset           string
	Upstream         string
	Fallback         string
	FallbackSet      bool
	Countries        []string
	CountriesSet     bool
	AllowedIPs       []string
	AllowedIPsSet    bool
	FailClosed       bool
	FailClosedSet    bool
	AITun            bool
	AITunSet         bool
	SystemProxy      bool
	SystemProxySet   bool
	ShellEnv         bool
	ShellEnvSet      bool
	UpdateRuleset    bool
	DryRun           bool
	AllowUnsafe      bool
}

// ConfigChange records one human + machine readable field transition.
type ConfigChange struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// SetupPlan is the computed, validated target state produced before executing `setup`.
type SetupPlan struct {
	Preset        string             `json:"preset"`
	Reason        string             `json:"reason"`
	TargetGuard   config.GuardConfig `json:"targetGuard"`
	TargetShell   bool               `json:"targetShellEnv"`
	UpdateRuleset bool               `json:"updateRuleset"`
	Changes       []ConfigChange     `json:"changes"`
}

// GuardConfigFromSnapshot extracts a normalized GuardConfig from a daemon snapshot.
func GuardConfigFromSnapshot(snap ipc.EventMessage) config.GuardConfig {
	if snap.Status == nil {
		return config.Default().Guard
	}
	g := snap.Status.Guard
	port := parseListenPort(g.ListenAddr)
	if port <= 0 {
		port = config.DefaultGuardListenPort
	}
	cfg := config.GuardConfig{
		Enabled:            g.Enabled,
		ListenPort:         port,
		UpstreamAddr:       strings.TrimSpace(g.UpstreamAddr),
		FallbackProxy:      strings.TrimSpace(g.FallbackProxy),
		AllowedCountries:   append([]string(nil), g.AllowedCountries...),
		AllowedIPs:         append([]string(nil), g.AllowedIPs...),
		FailClosed:         g.FailClosed,
		StrictFailClosed:   g.StrictFailClosed,
		KeepBlockingOnQuit: g.KeepBlockingOnQuit,
		OnlyAllowedHosts:   g.OnlyAllowedHosts,
		SystemProxy:        g.SystemProxy,
		IntegrationMode:    strings.TrimSpace(g.IntegrationMode),
		AITunEnabled:       g.AITunEnabled,
		ClashTargetNode:    strings.TrimSpace(g.ClashTargetNode),
	}
	config.NormalizeGuardConfig(&cfg)
	return cfg
}

func parseListenPort(addr string) int {
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return 0
	}
	p, err := strconv.Atoi(strings.TrimSpace(addr[idx+1:]))
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

// Analyze inspects a live daemon snapshot and host environment to surface misconfigurations
// and compute the single best recommended FlowTap setup.
func Analyze(snap ipc.EventMessage, env HostEnv) DoctorReport {
	cur := GuardConfigFromSnapshot(snap)
	findings := make([]Finding, 0, 8)
	hasError := false
	addFinding := func(sev, code, summary, detail string) {
		if sev == "error" {
			hasError = true
		}
		findings = append(findings, Finding{
			Severity: sev,
			Code:     code,
			Summary:  summary,
			Detail:   detail,
		})
	}

	dedicated := findProxy(env.DetectedProxies, true, "")
	general := findProxy(env.DetectedProxies, false, "")
	// 仅当存在真实带 IPv4 的 VPN/TUN 网卡，或系统默认出口 IP 明确不同于物理网卡直连 IP 时，才判定存在 VPN/TUN。
	// 避免普通宽带环境下 Probe.TUNExit 返回默认直连公网 IP 导致误判。
	hasRealTUN := snap.Status != nil &&
		snap.Status.Probe.TUNExit.IP != "" &&
		snap.Status.Probe.DirectExit.IP != "" &&
		snap.Status.Probe.TUNExit.IP != snap.Status.Probe.DirectExit.IP
	hasVPN := env.HasVPN || hasRealTUN

	// 1. Guard enabled & upstream availability
	if !cur.Enabled {
		addFinding("warning", "guard_disabled", "代理防护当前未开启", "受保护的 AI 服务流量不会经过 FlowTap 出口锁，建议开启代理防护。")
	}
	if cur.UpstreamAddr == "" {
		addFinding("error", "missing_upstream", "未配置 AI 代理上游地址", "请先启动本地代理（如 Clash），并将上游指向专属端口 127.0.0.1:17890。")
	} else if snap.Status != nil && cur.Enabled && !snap.Status.Guard.Healthy {
		detail := snap.Status.Guard.TrippedReason
		if detail == "" {
			detail = fmt.Sprintf("当前状态：%s", snap.Status.Guard.State)
		}
		addFinding("error", "upstream_unhealthy", fmt.Sprintf("AI 代理上游 %s 当前不可用或未通过国家校验", cur.UpstreamAddr), detail)
	}

	// 2. Catch port-swap / dedicated port misused as fallback (classic slowdown bug!)
	if cur.FallbackProxy != "" && IsDedicatedProxyAddress(cur.FallbackProxy) {
		addFinding("error", "fallback_uses_dedicated_port",
			fmt.Sprintf("其余流量误指向了专属节点端口 %s", cur.FallbackProxy),
			"17890 是锁死单节点的 AI 专属监听口，不走分流规则；将其作为其余流量备用代理会导致内网与大陆网站绕行海外且极慢。")
	} else if cur.FallbackProxy != "" && cur.UpstreamAddr != "" && sameProxyAddr(cur.FallbackProxy, cur.UpstreamAddr) {
		addFinding("error", "fallback_equals_upstream",
			fmt.Sprintf("其余流量代理与 AI 上游重复（%s）", cur.FallbackProxy),
			"其余流量不应复用 AI 独占代理端口；存在 VPN 时请改为直连，纯代理场景请指向规则分流端口（如 127.0.0.1:7897）。")
	}

	// 3. Prefer dedicated 17890 over general Clash port for AI upstream
	if dedicated != nil && cur.UpstreamAddr != "" && !sameProxyAddr(cur.UpstreamAddr, dedicated.Address) {
		addFinding("warning", "prefer_dedicated_upstream",
			fmt.Sprintf("检测到本机存在专属代理口 %s，但 AI 上游仍指向 %s", dedicated.Address, cur.UpstreamAddr),
			"将 AI 上游切换到 127.0.0.1:17890 后，即使 Clash 切换规则/全局模式，AI 出口也不会漂移。")
	}
	if dedicated == nil && general != nil {
		addFinding("info", "no_dedicated_listener",
			"未检测到独立专线端口 127.0.0.1:17890",
			"当前可使用默认分流口 "+general.Address+"；如需与日常规则完全隔离，建议在 Clash 配置 listeners 中增加 17890 独立专线端口。")
	}

	// 4. VPN vs fallbackProxy consistency
	if hasVPN && cur.FallbackProxy != "" && !IsDedicatedProxyAddress(cur.FallbackProxy) {
		addFinding("warning", "vpn_with_fallback_proxy",
			fmt.Sprintf("检测到系统 VPN/TUN 在线，但其余流量仍指向备用代理 %s", cur.FallbackProxy),
			"存在全局 VPN 时建议将其余流量设为「直连」，避免内网和大陆网站再经本地代理中转或消耗额外代理流量。")
	} else if !hasVPN && cur.FallbackProxy == "" && general != nil && dedicated != nil {
		addFinding("info", "no_vpn_direct_fallback",
			"当前未检测到系统 VPN，其余流量为直连模式",
			fmt.Sprintf("若日常访问其他海外网站需要分流代理，可切换为 proxy-fallback（其余流量走 %s）。", general.Address))
	}

	// 5. Country lock & fail-closed guardrails
	if cur.Enabled && len(cur.AllowedCountries) == 0 {
		addFinding("warning", "country_lock_disabled", "未开启出口国家锁定", "上游节点漂移或切错地区时不会自动熔断，建议锁定目标出口国家（如 US）。")
	}
	if cur.Enabled && !cur.FailClosed {
		addFinding("warning", "fail_closed_disabled", "未开启断网防漏（Fail-Closed）", "上游代理失效时可能存在漏连风险，建议保持 failClosed=true。")
	}

	// 6. System PAC & ~/.zshrc shell env
	if cur.Enabled && snap.Status != nil && strings.TrimSpace(snap.Status.Guard.SystemProxyConflict) != "" {
		addFinding("error", "system_proxy_conflict", "系统代理接管冲突，浏览器可能已绕过 FlowTap", snap.Status.Guard.SystemProxyConflict)
	}
	clashLinked := snap.Status != nil && snap.Status.Guard.ClashLinked
	aiTunActive := snap.Status != nil && snap.Status.Guard.AITunActive
	if cur.Enabled && !cur.SystemProxy && !clashLinked && !aiTunActive {
		addFinding("warning", "system_proxy_off", "未开启系统代理按需分流（PAC）", "浏览器和桌面端 AI 应用不会自动走 FlowTap 出口锁，建议开启 Clash 联动或 PAC 分流。")
	}
	if !env.ShellEnv.Enabled && !aiTunActive && !clashLinked {
		addFinding("warning", "shell_env_off", "未接管终端环境变量（~/.zshrc）", "终端 CLI（claude / codex / agy / pi 等）可能绕过 FlowTap 防护出口。")
	} else if env.ShellEnv.Enabled && env.ShellEnv.NeedsUpgrade {
		reason := "缺少小写代理变量、内网 NO_PROXY CIDR 或 NODE_USE_ENV_PROXY=1"
		if env.ShellEnv.LegacySocks5 {
			reason = "包含旧版 ALL_PROXY=socks5h://，会导致未装 socksio 的 Python httpx 报错"
		}
		addFinding("warning", "shell_env_legacy", "终端 ~/.zshrc 代理配置块版本偏旧", reason+"，运行 setup 可自动平滑升级。")
	} else if env.ShellEnv.ListenPort > 0 && env.ShellEnv.ListenPort != cur.ListenPort {
		addFinding("warning", "shell_env_port_mismatch",
			fmt.Sprintf("~/.zshrc 代理端口（%d）与守护进程监听端口（%d）不一致", env.ShellEnv.ListenPort, cur.ListenPort),
			"运行 setup 可自动同步端口。")
	}

	// 7. Guardrail domain check in current providers
	var blockedFound []string
	for _, p := range snap.Providers {
		for _, dom := range p.Domains {
			if ruleset.IsBlockedDomain(dom) {
				blockedFound = append(blockedFound, fmt.Sprintf("%s:%s", p.ID, dom))
			}
		}
	}
	if len(blockedFound) > 0 {
		addFinding("error", "guardrail_blocked_domain",
			fmt.Sprintf("监听服务中存在高危宽泛/噪音域名（%s）", strings.Join(blockedFound, ", ")),
			"这类域名会导致模拟器或系统服务产生大量误报和误代理，建议移除并运行 ruleset update。")
	}

	// 8. Recent flow leak check (guarded provider exiting outside locked country or direct)
	recentLeaks := countRecentLeaks(snap, cur)
	if recentLeaks > 0 {
		addFinding("warning", "recent_country_leak",
			fmt.Sprintf("最近流量中检测到 %d 条非目标出口或直连访问", recentLeaks),
			"请确认相关进程已重启并继承 ~/.zshrc 代理环境，或检查是否需忽略噪音进程。")
	}

	rec := buildRecommendation(snap, env, cur, hasVPN)
	return DoctorReport{
		Healthy:        !hasError,
		Findings:       findings,
		Environment:    env,
		Recommendation: rec,
		CurrentGuard:   cur,
		RecentLeaks:    recentLeaks,
	}
}

func countRecentLeaks(snap ipc.EventMessage, cur config.GuardConfig) int {
	if len(snap.Flows) == 0 {
		return 0
	}
	allowed := make(map[string]struct{}, len(cur.AllowedCountries))
	for _, cc := range cur.AllowedCountries {
		allowed[strings.ToUpper(cc)] = struct{}{}
	}
	leaks := 0
	for _, f := range snap.Flows {
		if f.PathKind == "direct" {
			leaks++
			continue
		}
		if len(allowed) > 0 && f.ExitCountryCode != "" {
			if _, ok := allowed[strings.ToUpper(f.ExitCountryCode)]; !ok {
				leaks++
			}
		}
	}
	return leaks
}

func buildRecommendation(snap ipc.EventMessage, env HostEnv, cur config.GuardConfig, hasVPN bool) Recommendation {
	dedicated := findProxy(env.DetectedProxies, true, "")
	general := findProxy(env.DetectedProxies, false, "")

	upstream := cur.UpstreamAddr
	if dedicated != nil {
		upstream = dedicated.Address
	} else if upstream == "" && general != nil {
		upstream = general.Address
	}

	preset := PresetDirectFallback
	fallback := ""
	reason := ""
	if hasVPN {
		preset = PresetDirectFallback
		fallback = ""
		reason = "检测到系统 VPN/TUN 在线：AI 流量锁死独立代理出口，其余流量保持直连，兼顾内网速度且不消耗额外代理流量。"
	} else if dedicated != nil && general != nil && !sameProxyAddr(dedicated.Address, general.Address) {
		preset = PresetProxyFallback
		fallback = general.Address
		reason = fmt.Sprintf("未检测到系统 VPN 且本机同时具备专属口（%s）与日常分流口（%s）：AI 锁死专属出口，其余流量交由日常代理按规则分流。", dedicated.Address, general.Address)
	} else {
		preset = PresetDirectFallback
		fallback = ""
		reason = "AI 流量经 FlowTap 锁死目标代理出口，其余流量保持直连（局域网与常规网页零中转）。"
	}

	countries := append([]string(nil), cur.AllowedCountries...)
	if len(countries) == 0 {
		if snap.Status != nil && len(snap.Status.Guard.UpstreamExit.CountryCode) == 2 {
			countries = []string{strings.ToUpper(snap.Status.Guard.UpstreamExit.CountryCode)}
		} else {
			countries = []string{"US"}
		}
	}

	cmdParts := []string{"flowtap", "setup", "--preset", preset}
	if upstream != "" {
		cmdParts = append(cmdParts, "--upstream", upstream)
	}
	if fallback != "" {
		cmdParts = append(cmdParts, "--fallback", fallback)
	}
	if len(countries) > 0 {
		cmdParts = append(cmdParts, "--country", strings.Join(countries, ","))
	}

	return Recommendation{
		Preset:           preset,
		Upstream:         upstream,
		Fallback:         fallback,
		Countries:        countries,
		FailClosed:       true,
		SystemProxy:      true,
		ShellEnv:         true,
		Reason:           reason,
		SuggestedCommand: strings.Join(cmdParts, " "),
	}
}

// PlanSetup computes and validates the target GuardConfig + shell state + structured diff.
func PlanSetup(snap ipc.EventMessage, env HostEnv, opts SetupOptions) (SetupPlan, error) {
	cur := GuardConfigFromSnapshot(snap)
	hasRealTUN := snap.Status != nil &&
		snap.Status.Probe.TUNExit.IP != "" &&
		snap.Status.Probe.DirectExit.IP != "" &&
		snap.Status.Probe.TUNExit.IP != snap.Status.Probe.DirectExit.IP
	hasVPN := env.HasVPN || hasRealTUN
	rec := buildRecommendation(snap, env, cur, hasVPN)

	preset := strings.ToLower(strings.TrimSpace(opts.Preset))
	if preset == "" || preset == PresetAuto {
		preset = rec.Preset
	}
	switch preset {
	case PresetDirectFallback, PresetProxyFallback:
	default:
		return SetupPlan{}, fmt.Errorf("不支持的 preset=%q（可选：auto | direct-fallback | proxy-fallback）", opts.Preset)
	}

	target := cur
	target.Enabled = true
	if target.ListenPort <= 0 {
		target.ListenPort = config.DefaultGuardListenPort
	}

	// Upstream selection
	if strings.TrimSpace(opts.Upstream) != "" {
		target.UpstreamAddr = strings.TrimSpace(opts.Upstream)
	} else if rec.Upstream != "" {
		target.UpstreamAddr = rec.Upstream
	}
	if target.UpstreamAddr == "" {
		return SetupPlan{}, errors.New("未找到可用的本地代理端口，请先启动本地代理或通过 --upstream 显式指定地址")
	}

	// Fallback selection
	switch preset {
	case PresetDirectFallback:
		if opts.FallbackSet && strings.TrimSpace(opts.Fallback) != "" {
			return SetupPlan{}, errors.New("direct-fallback 预设下不能同时指定 --fallback（请改用 --preset proxy-fallback）")
		}
		target.FallbackProxy = ""
	case PresetProxyFallback:
		if opts.FallbackSet {
			target.FallbackProxy = strings.TrimSpace(opts.Fallback)
		} else if gen := findProxy(env.DetectedProxies, false, target.UpstreamAddr); gen != nil {
			target.FallbackProxy = gen.Address
		} else if cur.FallbackProxy != "" && !IsDedicatedProxyAddress(cur.FallbackProxy) && !sameProxyAddr(cur.FallbackProxy, target.UpstreamAddr) {
			target.FallbackProxy = cur.FallbackProxy
		} else {
			return SetupPlan{}, errors.New("proxy-fallback 预设需要可用的日常分流代理端口（如 127.0.0.1:7897），请先启动代理或通过 --fallback 指定")
		}
	}

	// Safety guardrails on fallback proxy
	if target.FallbackProxy != "" && !opts.AllowUnsafe {
		if IsDedicatedProxyAddress(target.FallbackProxy) {
			return SetupPlan{}, fmt.Errorf("安全拦截：禁止将其余流量备用代理指向专属单节点端口 %s（会导致内网和大陆网站全部绕行海外）；如确需强制覆盖请加 --allow-unsafe", target.FallbackProxy)
		}
		if sameProxyAddr(target.FallbackProxy, target.UpstreamAddr) {
			return SetupPlan{}, fmt.Errorf("安全拦截：其余流量备用代理不能与 AI 上游 %s 相同；如确需强制覆盖请加 --allow-unsafe", target.FallbackProxy)
		}
	}

	// Country lock
	if opts.CountriesSet {
		clean := normalizeCountries(opts.Countries)
		if len(clean) == 0 && !opts.AllowUnsafe {
			return SetupPlan{}, errors.New("安全拦截：禁止静默关闭国家锁定（--country none 需显式加 --allow-unsafe）")
		}
		target.AllowedCountries = clean
	} else if len(target.AllowedCountries) == 0 {
		target.AllowedCountries = append([]string(nil), rec.Countries...)
	}

	// Exact IP lock
	if opts.AllowedIPsSet {
		cleanIPs := make([]string, 0, len(opts.AllowedIPs))
		for _, raw := range opts.AllowedIPs {
			for part := range strings.SplitSeq(raw, ",") {
				s := strings.TrimSpace(part)
				if s == "" || strings.EqualFold(s, "none") || strings.EqualFold(s, "off") {
					continue
				}
				cleanIPs = append(cleanIPs, s)
			}
		}
		target.AllowedIPs = cleanIPs
	}

	// Fail-closed
	if opts.FailClosedSet {
		if !opts.FailClosed && !opts.AllowUnsafe {
			return SetupPlan{}, errors.New("安全拦截：禁止静默关闭断网防漏（--fail-closed=false 需显式加 --allow-unsafe）")
		}
		target.FailClosed = opts.FailClosed
	} else {
		target.FailClosed = true
	}
	target.StrictFailClosed = target.FailClosed

	// AI-Only 轻 TUN
	if opts.AITunSet {
		target.AITunEnabled = opts.AITun
	}

	// System PAC proxy
	if opts.SystemProxySet {
		target.SystemProxy = opts.SystemProxy
	} else {
		target.SystemProxy = true
	}

	// Shell env (~/.zshrc)
	targetShell := true
	if opts.ShellEnvSet {
		targetShell = opts.ShellEnv
	}

	config.NormalizeGuardConfig(&target)

	changes := diffSetup(cur, env.ShellEnv, target, targetShell)
	return SetupPlan{
		Preset:        preset,
		Reason:        rec.Reason,
		TargetGuard:   target,
		TargetShell:   targetShell,
		UpdateRuleset: opts.UpdateRuleset,
		Changes:       changes,
	}, nil
}

func diffSetup(cur config.GuardConfig, curShell ShellEnvState, target config.GuardConfig, targetShell bool) []ConfigChange {
	changes := make([]ConfigChange, 0)
	add := func(field, from, to string) {
		if from != to {
			changes = append(changes, ConfigChange{Field: field, From: from, To: to})
		}
	}
	add("guard.enabled", strconv.FormatBool(cur.Enabled), strconv.FormatBool(target.Enabled))
	add("guard.upstream_addr", cur.UpstreamAddr, target.UpstreamAddr)
	add("guard.fallback_proxy", fallbackDisplay(cur.FallbackProxy), fallbackDisplay(target.FallbackProxy))
	add("guard.allowed_countries", strings.Join(cur.AllowedCountries, ","), strings.Join(target.AllowedCountries, ","))
	add("guard.allowed_ips", strings.Join(cur.AllowedIPs, ","), strings.Join(target.AllowedIPs, ","))
	add("guard.fail_closed", strconv.FormatBool(cur.FailClosed), strconv.FormatBool(target.FailClosed))
	add("guard.ai_tun_enabled", strconv.FormatBool(cur.AITunEnabled), strconv.FormatBool(target.AITunEnabled))
	add("guard.system_proxy", strconv.FormatBool(cur.SystemProxy), strconv.FormatBool(target.SystemProxy))

	shellFrom := "disabled"
	if curShell.Enabled {
		if curShell.NeedsUpgrade {
			shellFrom = fmt.Sprintf("enabled(legacy,port=%d)", curShell.ListenPort)
		} else {
			shellFrom = fmt.Sprintf("enabled(port=%d)", curShell.ListenPort)
		}
	}
	shellTo := "disabled"
	if targetShell {
		shellTo = fmt.Sprintf("enabled(port=%d)", target.ListenPort)
	}
	add("shell_env (~/.zshrc)", shellFrom, shellTo)
	return changes
}

func fallbackDisplay(addr string) string {
	if strings.TrimSpace(addr) == "" {
		return "(direct)"
	}
	return addr
}

func normalizeCountries(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			cc := strings.ToUpper(strings.TrimSpace(part))
			if cc == "" || cc == "NONE" || cc == "OFF" {
				continue
			}
			if len(cc) != 2 {
				continue
			}
			if _, dup := seen[cc]; dup {
				continue
			}
			seen[cc] = struct{}{}
			out = append(out, cc)
		}
	}
	return out
}

func findProxy(proxies []DetectedProxy, dedicated bool, excludeAddr string) *DetectedProxy {
	for i := range proxies {
		if proxies[i].Dedicated != dedicated {
			continue
		}
		if excludeAddr != "" && sameProxyAddr(proxies[i].Address, excludeAddr) {
			continue
		}
		return &proxies[i]
	}
	return nil
}

func sameProxyAddr(a, b string) bool {
	return canonicalProxyHostPort(a) != "" && canonicalProxyHostPort(a) == canonicalProxyHostPort(b)
}

func canonicalProxyHostPort(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return s
}
