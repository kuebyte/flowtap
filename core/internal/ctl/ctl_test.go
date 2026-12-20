package ctl

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/kouxh/flowtap/core/internal/audit"
	"github.com/kouxh/flowtap/core/internal/clash"
	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/guard"
	"github.com/kouxh/flowtap/core/internal/ipc"
	"github.com/kouxh/flowtap/core/internal/probe"
)

func sampleSnapshot(g guard.Status, providers []config.AIProvider, flows []audit.FlowRecord) ipc.EventMessage {
	if providers == nil {
		providers = config.DefaultProviders()
	}
	return ipc.EventMessage{
		Type: "snapshot",
		Status: &ipc.StatusPayload{
			Monitoring:     true,
			GeoIPReady:     true,
			RulesetVersion: "2026.12.18.1",
			Guard:          g,
		},
		Providers: providers,
		Flows:     flows,
	}
}

func TestAnalyzeDetectsPortSwapAndVPNRecommendation(t *testing.T) {
	snap := sampleSnapshot(guard.Status{
		Enabled:          true,
		ListenAddr:       "127.0.0.1:18900",
		UpstreamAddr:     "127.0.0.1:7897",
		FallbackProxy:    "127.0.0.1:17890", // Misconfigured: dedicated node used as fallback!
		AllowedCountries: []string{"US"},
		FailClosed:       true,
		SystemProxy:      true,
		Healthy:          true,
		State:            guard.StateReady,
		UpstreamExit:     probe.ExitInfo{IP: "198.51.100.42", CountryCode: "US"},
	}, nil, nil)

	env := HostEnv{
		DetectedProxies: []DetectedProxy{
			{Address: "127.0.0.1:17890", Port: 17890, Label: "独立专线", Dedicated: true},
			{Address: "127.0.0.1:7897", Port: 7897, Label: "默认分流口", Dedicated: false},
		},
		HasVPN:        true,
		VPNInterfaces: []string{"utun8 (172.27.28.183)"},
		ShellEnv:      ShellEnvState{Path: "/tmp/.zshrc", Enabled: true, ListenPort: 18900},
	}

	report := Analyze(snap, env)
	if report.Healthy {
		t.Fatalf("expected unhealthy report when fallback uses dedicated 17890")
	}

	codes := map[string]bool{}
	for _, f := range report.Findings {
		codes[f.Code] = true
	}
	if !codes["fallback_uses_dedicated_port"] {
		t.Fatalf("expected fallback_uses_dedicated_port finding, got %+v", report.Findings)
	}
	if !codes["prefer_dedicated_upstream"] {
		t.Fatalf("expected prefer_dedicated_upstream finding, got %+v", report.Findings)
	}

	if report.Recommendation.Preset != PresetDirectFallback {
		t.Fatalf("expected direct-fallback preset when VPN is active, got %q", report.Recommendation.Preset)
	}
	if report.Recommendation.Upstream != "127.0.0.1:17890" {
		t.Fatalf("expected recommended upstream 127.0.0.1:17890, got %q", report.Recommendation.Upstream)
	}
	if report.Recommendation.Fallback != "" {
		t.Fatalf("expected empty fallback when VPN is active, got %q", report.Recommendation.Fallback)
	}
}

func TestAnalyzeRecommendsProxyFallbackWithoutVPN(t *testing.T) {
	snap := sampleSnapshot(guard.Status{
		Enabled:          true,
		ListenAddr:       "127.0.0.1:18900",
		UpstreamAddr:     "127.0.0.1:17890",
		FallbackProxy:    "",
		AllowedCountries: []string{"US"},
		FailClosed:       true,
		SystemProxy:      true,
		Healthy:          true,
		State:            guard.StateReady,
	}, nil, nil)

	env := HostEnv{
		DetectedProxies: []DetectedProxy{
			{Address: "127.0.0.1:17890", Port: 17890, Label: "独立专线", Dedicated: true},
			{Address: "127.0.0.1:7897", Port: 7897, Label: "默认分流口", Dedicated: false},
		},
		HasVPN:   false,
		ShellEnv: ShellEnvState{Enabled: true, ListenPort: 18900},
	}

	report := Analyze(snap, env)
	if !report.Healthy {
		t.Fatalf("expected healthy report, got findings: %+v", report.Findings)
	}
	if report.Recommendation.Preset != PresetProxyFallback {
		t.Fatalf("expected proxy-fallback when no VPN and both 17890+7897 exist, got %q", report.Recommendation.Preset)
	}
	if report.Recommendation.Fallback != "127.0.0.1:7897" {
		t.Fatalf("expected recommended fallback 127.0.0.1:7897, got %q", report.Recommendation.Fallback)
	}
}

func TestPlanSetupSafetyGuardrails(t *testing.T) {
	snap := sampleSnapshot(guard.Status{
		Enabled:          true,
		ListenAddr:       "127.0.0.1:18900",
		UpstreamAddr:     "127.0.0.1:17890",
		AllowedCountries: []string{"US"},
		FailClosed:       true,
		SystemProxy:      true,
	}, nil, nil)

	env := HostEnv{
		DetectedProxies: []DetectedProxy{
			{Address: "127.0.0.1:17890", Port: 17890, Dedicated: true},
			{Address: "127.0.0.1:7897", Port: 7897, Dedicated: false},
		},
	}

	// 1. Refuse dedicated 17890 as fallback without --allow-unsafe
	if _, err := PlanSetup(snap, env, SetupOptions{
		Preset:      PresetProxyFallback,
		Upstream:    "127.0.0.1:7897",
		Fallback:    "127.0.0.1:17890",
		FallbackSet: true,
	}); err == nil {
		t.Fatalf("expected safety rejection when fallback is dedicated 17890")
	}

	// 2. Refuse fallback == upstream
	if _, err := PlanSetup(snap, env, SetupOptions{
		Preset:      PresetProxyFallback,
		Upstream:    "127.0.0.1:7897",
		Fallback:    "127.0.0.1:7897",
		FallbackSet: true,
	}); err == nil {
		t.Fatalf("expected safety rejection when fallback equals upstream")
	}

	// 3. Refuse disabling country lock silently
	if _, err := PlanSetup(snap, env, SetupOptions{
		Preset:       PresetDirectFallback,
		Countries:    []string{"none"},
		CountriesSet: true,
	}); err == nil {
		t.Fatalf("expected safety rejection when disabling country lock without --allow-unsafe")
	}

	// 4. Refuse disabling fail-closed silently
	if _, err := PlanSetup(snap, env, SetupOptions{
		Preset:        PresetDirectFallback,
		FailClosed:    false,
		FailClosedSet: true,
	}); err == nil {
		t.Fatalf("expected safety rejection when disabling fail-closed without --allow-unsafe")
	}

	// 5. Valid proxy-fallback plan
	plan, err := PlanSetup(snap, env, SetupOptions{
		Preset: PresetProxyFallback,
	})
	if err != nil {
		t.Fatalf("unexpected PlanSetup error: %v", err)
	}
	if plan.TargetGuard.UpstreamAddr != "127.0.0.1:17890" || plan.TargetGuard.FallbackProxy != "127.0.0.1:7897" {
		t.Fatalf("unexpected target guard: %+v", plan.TargetGuard)
	}
}

func TestShellEnvRoundTripAndLegacyUpgrade(t *testing.T) {
	zshrc := filepath.Join(t.TempDir(), ".zshrc")
	legacy := `export FOO=bar

# >>> FlowTap Guard >>>
export HTTPS_PROXY="http://127.0.0.1:18900"
export ALL_PROXY="socks5h://127.0.0.1:18900"
# <<< FlowTap Guard <<<

export BAZ=1
`
	if err := os.WriteFile(zshrc, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}

	st := InspectShellEnv(zshrc)
	if !st.Enabled || !st.LegacySocks5 || !st.NeedsUpgrade {
		t.Fatalf("expected legacy socks5 detection, got %+v", st)
	}

	if err := SetShellEnv(zshrc, true, 18900); err != nil {
		t.Fatalf("SetShellEnv upgrade failed: %v", err)
	}
	st2 := InspectShellEnv(zshrc)
	if !st2.Enabled || st2.LegacySocks5 || st2.NeedsUpgrade || st2.ListenPort != 18900 {
		t.Fatalf("expected upgraded clean shell block, got %+v", st2)
	}

	raw, _ := os.ReadFile(zshrc)
	if !strings.Contains(string(raw), "export FOO=bar") || !strings.Contains(string(raw), "export BAZ=1") {
		t.Fatalf("user lines in .zshrc were lost:\n%s", string(raw))
	}

	if err := SetShellEnv(zshrc, false, 18900); err != nil {
		t.Fatalf("SetShellEnv disable failed: %v", err)
	}
	st3 := InspectShellEnv(zshrc)
	if st3.Enabled {
		t.Fatalf("expected disabled shell block, got %+v", st3)
	}
}

type mockDaemonHandler struct {
	mu           sync.Mutex
	guardCfg     config.GuardConfig
	providers    []config.AIProvider
	ignoredDoms  []config.DomainRule
	ignoredProcs []config.DomainRule
	rollbackCnt  int
	rulesetCnt   int
}

func (m *mockDaemonHandler) Snapshot() (ipc.StatusPayload, []audit.FlowRecord, []config.AIProvider, []config.DomainRule, []config.DomainRule) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return ipc.StatusPayload{
		Monitoring:     true,
		GeoIPReady:     true,
		RulesetVersion: "2026.12.18.1",
		Guard: guard.Status{
			Enabled:          m.guardCfg.Enabled,
			Listening:        true,
			ListenAddr:       "127.0.0.1:18900",
			UpstreamAddr:     m.guardCfg.UpstreamAddr,
			FallbackProxy:    m.guardCfg.FallbackProxy,
			AllowedCountries: slices.Clone(m.guardCfg.AllowedCountries),
			FailClosed:       m.guardCfg.FailClosed,
			SystemProxy:      m.guardCfg.SystemProxy,
			Healthy:          true,
			State:            guard.StateReady,
			UpstreamExit:     probe.ExitInfo{IP: "198.51.100.42", CountryCode: "US"},
		},
	}, nil, slices.Clone(m.providers), slices.Clone(m.ignoredDoms), slices.Clone(m.ignoredProcs)
}
func (m *mockDaemonHandler) SetMonitoring(bool) {}
func (m *mockDaemonHandler) ProbeNow(context.Context) ipc.StatusPayload {
	st, _, _, _, _ := m.Snapshot()
	return st
}
func (m *mockDaemonHandler) UpdateProviders(p []config.AIProvider, d, pr []config.DomainRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.providers = slices.Clone(p)
	m.ignoredDoms = slices.Clone(d)
	m.ignoredProcs = slices.Clone(pr)
	return nil
}
func (m *mockDaemonHandler) UpdateRuleset(context.Context, string) (string, error) {
	m.mu.Lock()
	m.rulesetCnt++
	m.mu.Unlock()
	return "已是最新名单 v2026.12.18.1", nil
}
func (m *mockDaemonHandler) UpdateGuard(g config.GuardConfig) error {
	m.mu.Lock()
	m.guardCfg = g
	m.mu.Unlock()
	return nil
}
func (m *mockDaemonHandler) Rollback() (string, error) {
	m.mu.Lock()
	m.rollbackCnt++
	m.mu.Unlock()
	return "已回滚到上一次配置备份", nil
}
func (m *mockDaemonHandler) getGuardCfg() config.GuardConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.guardCfg
}
func (m *mockDaemonHandler) getCounts() (rulesetCnt, rollbackCnt int, ignoredProcs []config.DomainRule) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rulesetCnt, m.rollbackCnt, slices.Clone(m.ignoredProcs)
}
func (m *mockDaemonHandler) ProbeGuard(context.Context) ipc.StatusPayload {
	st, _, _, _, _ := m.Snapshot()
	return st
}
func (m *mockDaemonHandler) ClearFlows()     {}
func (m *mockDaemonHandler) RequestRestart() {}
func (m *mockDaemonHandler) ClashInspect(context.Context) clash.InspectResult {
	return clash.InspectResult{}
}
func (m *mockDaemonHandler) ClashApplyLink(context.Context, string, int) (string, clash.InspectResult, error) {
	return "ok", clash.InspectResult{Linked: true}, nil
}
func (m *mockDaemonHandler) ClashRemoveLink(context.Context) (string, clash.InspectResult, error) {
	return "ok", clash.InspectResult{Linked: false}, nil
}
func (m *mockDaemonHandler) SelfCheck(context.Context) ipc.SelfCheckResult {
	return ipc.SelfCheckResult{GeneralOK: true, AIOK: true}
}
func (m *mockDaemonHandler) CheckIPQuality(context.Context, bool) probe.IPQualityReport {
	return probe.IPQualityReport{IP: "198.51.100.42", RiskLevel: "low", RiskScore: 0, SummaryBadge: "住宅 IP · 低风险"}
}

func TestCLIEndToEndWithIPCServer(t *testing.T) {
	// Keep Unix socket path short (<104 bytes on macOS sun_path limit).
	dir, err := os.MkdirTemp("/tmp", "ft-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	zshrc := filepath.Join(dir, ".zshrc")

	h := &mockDaemonHandler{
		guardCfg: config.GuardConfig{
			Enabled:          true,
			ListenPort:       18900,
			UpstreamAddr:     "127.0.0.1:7897",
			FallbackProxy:    "127.0.0.1:17890",
			AllowedCountries: []string{"US"},
			FailClosed:       true,
			SystemProxy:      true,
		},
		providers: config.DefaultProviders(),
	}

	srv := ipc.NewServer(sock, h)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start ipc server: %v", err)
	}
	defer srv.Close()

	prober := func(p string) HostEnv {
		return HostEnv{
			DetectedProxies: []DetectedProxy{
				{Address: "127.0.0.1:17890", Port: 17890, Dedicated: true},
				{Address: "127.0.0.1:7897", Port: 7897, Dedicated: false},
			},
			HasVPN:   true,
			ShellEnv: InspectShellEnv(p),
		}
	}

	run := func(args ...string) (int, map[string]any) {
		var out, errBuf bytes.Buffer
		code := RunWithOptions(args, "0.2.0-test", Options{
			SocketPath: sock,
			ZshrcPath:  zshrc,
			Stdout:     &out,
			Stderr:     &errBuf,
			EnvProber:  prober,
		})
		var parsed map[string]any
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatalf("args=%v stdout not valid JSON (%v): %q stderr=%q", args, err, out.String(), errBuf.String())
		}
		return code, parsed
	}

	// 1. doctor --json catches port swap
	code, doc := run("doctor", "--json")
	if code != 0 || doc["healthy"] != false {
		t.Fatalf("expected doctor unhealthy, code=%d doc=%v", code, doc)
	}

	// 2. setup --preset auto --dry-run --json leaves state untouched
	code, dry := run("setup", "--preset", "auto", "--dry-run", "--json")
	if code != 0 || dry["dryRun"] != true {
		t.Fatalf("expected dry-run success, code=%d dry=%v", code, dry)
	}
	if got := h.getGuardCfg(); got.UpstreamAddr != "127.0.0.1:7897" {
		t.Fatalf("dry-run must not mutate guard config")
	}

	// 3. setup --preset auto --json applies golden VPN config + ~/.zshrc + ruleset
	code, applied := run("--json", "setup", "--preset", "auto")
	if code != 0 || applied["ok"] != true {
		t.Fatalf("expected setup success, code=%d applied=%v", code, applied)
	}
	if got := h.getGuardCfg(); got.UpstreamAddr != "127.0.0.1:17890" || got.FallbackProxy != "" {
		t.Fatalf("expected upstream=17890 and direct fallback, got %+v", got)
	}
	if !InspectShellEnv(zshrc).Enabled {
		t.Fatalf("expected setup to write ~/.zshrc")
	}
	if rsCnt, _, _ := h.getCounts(); rsCnt != 1 {
		t.Fatalf("expected ruleset update once, got %d", rsCnt)
	}

	// 4. provider add-domain blocks *.googleapis.com guardrail
	code, blocked := run("provider", "add-domain", "gemini", "*.googleapis.com", "--json")
	if code == 0 || blocked["ok"] != false {
		t.Fatalf("expected guardrail block for *.googleapis.com, code=%d res=%v", code, blocked)
	}

	// 5. provider add-domain allows safe AI domain
	code, added := run("provider", "add-domain", "gemini", "test-ai.google.dev", "--json")
	if code != 0 || added["ok"] != true {
		t.Fatalf("expected safe domain add success, code=%d res=%v", code, added)
	}

	// 6. ignore-process add & rm
	code, _ = run("ignore-process", "add", "my-emulator-*", "--json")
	if _, _, procs := h.getCounts(); code != 0 || len(procs) != 1 {
		t.Fatalf("expected ignore-process add, code=%d procs=%+v", code, procs)
	}
	code, _ = run("ignore-process", "rm", "my-emulator-*", "--json")
	if _, _, procs := h.getCounts(); code != 0 || len(procs) != 0 {
		t.Fatalf("expected ignore-process rm, code=%d procs=%+v", code, procs)
	}

	// 7. rollback
	code, rb := run("rollback", "--json")
	if _, rbCnt, _ := h.getCounts(); code != 0 || rb["ok"] != true || rbCnt != 1 {
		t.Fatalf("expected rollback success, code=%d rb=%v cnt=%d", code, rb, rbCnt)
	}
}

func TestAnalyzeNoFalseVPNWhenTUNEqualsDirect(t *testing.T) {
	snap := sampleSnapshot(guard.Status{
		Enabled:             true,
		ListenAddr:          "127.0.0.1:18900",
		UpstreamAddr:        "127.0.0.1:17890",
		FallbackProxy:       "127.0.0.1:7897",
		AllowedCountries:    []string{"US"},
		FailClosed:          true,
		SystemProxy:         true,
		SystemProxyConflict: "活跃网卡（如 Wi-Fi）的自动代理 PAC 已被外部关闭或清空",
		Healthy:             true,
		State:               guard.StateReady,
	}, nil, nil)
	// 无 VPN 时，Probe.TUNExit 与 DirectExit 返回同一公网直连 IP，不得误判 VPN 在线。
	snap.Status.Probe.TUNExit = probe.ExitInfo{IP: "114.114.114.114", CountryCode: "CN"}
	snap.Status.Probe.DirectExit = probe.ExitInfo{IP: "114.114.114.114", CountryCode: "CN"}

	env := HostEnv{
		DetectedProxies: []DetectedProxy{
			{Address: "127.0.0.1:17890", Port: 17890, Label: "独立专线", Dedicated: true},
			{Address: "127.0.0.1:7897", Port: 7897, Label: "默认分流口", Dedicated: false},
		},
		HasVPN:   false,
		ShellEnv: ShellEnvState{Path: "/tmp/.zshrc", Enabled: true, ListenPort: 18900},
	}

	report := Analyze(snap, env)
	if report.Recommendation.Preset != PresetProxyFallback {
		t.Fatalf("expected proxy-fallback when TUNExit==DirectExit and HasVPN=false, got %q", report.Recommendation.Preset)
	}
	if report.Healthy {
		t.Fatalf("expected unhealthy report when systemProxyConflict is present")
	}
	foundConflict := false
	for _, f := range report.Findings {
		if f.Code == "system_proxy_conflict" && f.Severity == "error" {
			foundConflict = true
		}
	}
	if !foundConflict {
		t.Fatalf("expected system_proxy_conflict error finding, got %+v", report.Findings)
	}
}
