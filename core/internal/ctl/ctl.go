package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/ipc"
	"github.com/kouxh/flowtap/core/internal/ruleset"
)

// Options holds runtime dependencies for RunWithOptions (testable seam).
type Options struct {
	SocketPath string
	ZshrcPath  string
	Stdout     io.Writer
	Stderr     io.Writer
	EnvProber  func(zshrcPath string) HostEnv
}

// Run executes the `flowtap` control CLI and returns a process exit code.
func Run(args []string, version string) int {
	return RunWithOptions(args, version, Options{
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	})
}

// RunWithOptions executes the CLI with injectable I/O, socket, and environment prober.
func RunWithOptions(args []string, version string, opts Options) int {
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if opts.EnvProber == nil {
		opts.EnvProber = ProbeHostEnv
	}

	jsonOut, sockOverride, rest := extractGlobalFlags(args)
	if sockOverride != "" {
		opts.SocketPath = sockOverride
	}
	if strings.TrimSpace(opts.SocketPath) == "" {
		opts.SocketPath = DefaultSocketPath()
	}
	if strings.TrimSpace(opts.ZshrcPath) == "" {
		opts.ZshrcPath = DefaultZshrcPath()
	}

	if len(rest) == 0 {
		printHelp(opts.Stdout)
		return 0
	}

	cmd := rest[0]
	subArgs := rest[1:]

	switch cmd {
	case "help", "-h", "--help":
		printHelp(opts.Stdout)
		return 0
	case "version", "-v", "--version":
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "version": version})
		} else {
			fmt.Fprintf(opts.Stdout, "flowtap %s\n", version)
		}
		return 0
	}

	client := NewClient(opts.SocketPath)
	var err error
	switch cmd {
	case "status":
		err = cmdStatus(client, opts, jsonOut)
	case "doctor":
		err = cmdDoctor(client, opts, jsonOut)
	case "setup":
		err = cmdSetup(client, opts, subArgs, jsonOut)
	case "ruleset":
		err = cmdRuleset(client, opts, subArgs, jsonOut)
	case "provider":
		err = cmdProvider(client, opts, subArgs, jsonOut)
	case "ignore-domain":
		err = cmdIgnore(client, opts, subArgs, false, jsonOut)
	case "ignore-process":
		err = cmdIgnore(client, opts, subArgs, true, jsonOut)
	case "clash":
		err = cmdClash(client, opts, subArgs, jsonOut)
	case "self-check":
		err = cmdSelfCheck(client, opts, jsonOut)
	case "ip-check":
		err = cmdIPCheck(client, opts, subArgs, jsonOut)
	case "rollback":
		err = cmdRollback(client, opts, jsonOut)
	default:
		err = fmt.Errorf("未知子命令 %q（运行 `flowtap help` 查看全部命令）", cmd)
	}

	if err != nil {
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": false, "error": err.Error()})
		} else {
			fmt.Fprintf(opts.Stderr, "错误：%v\n", err)
		}
		return 1
	}
	return 0
}

// extractGlobalFlags strips --json and --socket from any position in argv so both
// `flowtap --json doctor` and `flowtap doctor --json` work identically.
func extractGlobalFlags(args []string) (jsonOut bool, socketPath string, rest []string) {
	rest = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json" || a == "-json":
			jsonOut = true
		case a == "--socket" || a == "-socket":
			if i+1 < len(args) {
				socketPath = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--socket="):
			socketPath = strings.TrimPrefix(a, "--socket=")
		case strings.HasPrefix(a, "-socket="):
			socketPath = strings.TrimPrefix(a, "-socket=")
		default:
			rest = append(rest, a)
		}
	}
	return jsonOut, socketPath, rest
}

func cmdStatus(client *Client, opts Options, jsonOut bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	snap, err := client.Snapshot(ctx)
	if err != nil {
		return err
	}
	shell := InspectShellEnv(opts.ZshrcPath)
	curGuard := GuardConfigFromSnapshot(snap)
	leaks := countRecentLeaks(snap, curGuard)

	type providerSummary struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Enabled      bool   `json:"enabled"`
		GuardEnabled bool   `json:"guardEnabled"`
		UpstreamAddr string `json:"upstreamAddr,omitempty"`
		DomainCount  int    `json:"domainCount"`
	}
	provs := make([]providerSummary, 0, len(snap.Providers))
	for _, p := range snap.Providers {
		provs = append(provs, providerSummary{
			ID:           p.ID,
			Name:         p.Name,
			Enabled:      p.Enabled,
			GuardEnabled: p.GuardEnabled,
			UpstreamAddr: p.UpstreamAddr,
			DomainCount:  len(p.Domains),
		})
	}

	payload := map[string]any{
		"ok":               true,
		"monitoring":       snap.Status.Monitoring,
		"rulesetVersion":   snap.Status.RulesetVersion,
		"rulesetUrl":       snap.Status.RulesetURL,
		"guard":            snap.Status.Guard,
		"shellEnv":         shell,
		"providers":        provs,
		"ignoredDomains":   len(snap.IgnoredDomains),
		"ignoredProcesses": len(snap.IgnoredProcesses),
		"recentFlows":      len(snap.Flows),
		"recentLeaks":      leaks,
	}
	if jsonOut {
		writeJSON(opts.Stdout, payload)
		return nil
	}

	g := snap.Status.Guard
	fmt.Fprintf(opts.Stdout, "FlowTap 状态\n")
	fmt.Fprintf(opts.Stdout, "  代理防护:   enabled=%v  state=%s  healthy=%v\n", g.Enabled, g.State, g.Healthy)
	fmt.Fprintf(opts.Stdout, "  监听地址:   %s\n", g.ListenAddr)
	fmt.Fprintf(opts.Stdout, "  AI 上游:    %s  (出口: %s %s)\n", g.UpstreamAddr, g.UpstreamExit.IP, g.UpstreamExit.CountryCode)
	fmt.Fprintf(opts.Stdout, "  其余流量:   %s\n", fallbackDisplay(g.FallbackProxy))
	fmt.Fprintf(opts.Stdout, "  国家锁定:   %v  (failClosed=%v)\n", g.AllowedCountries, g.FailClosed)
	fmt.Fprintf(opts.Stdout, "  系统 PAC:   config=%v  active=%v\n", g.SystemProxy, g.SystemProxyActive)
	fmt.Fprintf(opts.Stdout, "  终端环境:   enabled=%v  port=%d  needsUpgrade=%v\n", shell.Enabled, shell.ListenPort, shell.NeedsUpgrade)
	fmt.Fprintf(opts.Stdout, "  规则版本:   v%s  (%d 个服务 / %d 忽略域名 / %d 忽略进程)\n",
		snap.Status.RulesetVersion, len(provs), len(snap.IgnoredDomains), len(snap.IgnoredProcesses))
	if leaks > 0 {
		fmt.Fprintf(opts.Stdout, "  最近告警:   %d 条非目标出口或直连记录\n", leaks)
	}
	return nil
}

func cmdDoctor(client *Client, opts Options, jsonOut bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	snap, err := client.Snapshot(ctx)
	if err != nil {
		return err
	}
	env := opts.EnvProber(opts.ZshrcPath)
	report := Analyze(snap, env)

	if jsonOut {
		writeJSON(opts.Stdout, map[string]any{
			"ok":             true,
			"healthy":        report.Healthy,
			"findings":       report.Findings,
			"environment":    report.Environment,
			"currentGuard":   report.CurrentGuard,
			"recentLeaks":    report.RecentLeaks,
			"recommendation": report.Recommendation,
		})
		return nil
	}

	statusLabel := "健康"
	if !report.Healthy {
		statusLabel = "存在错误配置"
	} else if len(report.Findings) > 0 {
		statusLabel = "可用（有优化建议）"
	}
	fmt.Fprintf(opts.Stdout, "FlowTap 体检结果：%s\n", statusLabel)
	if len(report.Findings) == 0 {
		fmt.Fprintf(opts.Stdout, "  未发现配置问题。\n")
	} else {
		for _, f := range report.Findings {
			fmt.Fprintf(opts.Stdout, "  [%s] %s (%s)\n", strings.ToUpper(f.Severity), f.Summary, f.Code)
			if f.Detail != "" {
				fmt.Fprintf(opts.Stdout, "        %s\n", f.Detail)
			}
		}
	}
	fmt.Fprintf(opts.Stdout, "\n推荐方案（%s）：\n", report.Recommendation.Preset)
	fmt.Fprintf(opts.Stdout, "  说明: %s\n", report.Recommendation.Reason)
	fmt.Fprintf(opts.Stdout, "  建议执行: %s --dry-run\n", report.Recommendation.SuggestedCommand)
	return nil
}

func cmdSetup(client *Client, opts Options, args []string, jsonOut bool) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	preset := fs.String("preset", PresetAuto, "auto | direct-fallback | proxy-fallback")
	upstream := fs.String("upstream", "", "AI proxy upstream address")
	fallback := fs.String("fallback", "", "non-AI fallback proxy address")
	country := fs.String("country", "", "comma-separated ISO-2 allowed countries (or 'none' with --allow-unsafe)")
	allowedIPs := fs.String("ip", "", "comma-separated exact allowed exit IPs (or 'none' to clear)")
	failClosed := fs.Bool("fail-closed", true, "enforce fail-closed on upstream/country failure")
	aiTun := fs.Bool("ai-tun", false, "enable AI-only selective TUN (198.19.0.0/16)")
	systemProxy := fs.Bool("system-proxy", true, "enable macOS PAC system proxy")
	shellEnv := fs.Bool("shell-env", true, "manage ~/.zshrc terminal proxy exports")
	updateRuleset := fs.Bool("update-ruleset", true, "sync latest curated AI domain ruleset")
	dryRun := fs.Bool("dry-run", false, "preview diff without modifying config or ~/.zshrc")
	allowUnsafe := fs.Bool("allow-unsafe", false, "allow weakening guardrails (disabling country lock/fail-closed or dedicated fallback)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	setupOpts := SetupOptions{
		Preset:         *preset,
		Upstream:       *upstream,
		Fallback:       *fallback,
		FallbackSet:    setFlags["fallback"],
		Countries:      []string{*country},
		CountriesSet:   setFlags["country"],
		AllowedIPs:     []string{*allowedIPs},
		AllowedIPsSet:  setFlags["ip"],
		FailClosed:     *failClosed,
		FailClosedSet:  setFlags["fail-closed"],
		AITun:          *aiTun,
		AITunSet:       setFlags["ai-tun"],
		SystemProxy:    *systemProxy,
		SystemProxySet: setFlags["system-proxy"],
		ShellEnv:       *shellEnv,
		ShellEnvSet:    setFlags["shell-env"],
		UpdateRuleset:  *updateRuleset,
		DryRun:         *dryRun,
		AllowUnsafe:    *allowUnsafe,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	snap, err := client.Snapshot(ctx)
	if err != nil {
		return err
	}
	env := opts.EnvProber(opts.ZshrcPath)
	plan, err := PlanSetup(snap, env, setupOpts)
	if err != nil {
		return err
	}

	if *dryRun {
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{
				"ok":            true,
				"dryRun":        true,
				"preset":        plan.Preset,
				"reason":        plan.Reason,
				"targetGuard":   plan.TargetGuard,
				"targetShell":   plan.TargetShell,
				"updateRuleset": plan.UpdateRuleset,
				"changes":       plan.Changes,
			})
			return nil
		}
		fmt.Fprintf(opts.Stdout, "[Dry-Run] 预设：%s\n", plan.Preset)
		fmt.Fprintf(opts.Stdout, "  说明：%s\n", plan.Reason)
		if len(plan.Changes) == 0 {
			fmt.Fprintf(opts.Stdout, "  当前配置已与目标方案一致，无需修改。\n")
		} else {
			for _, ch := range plan.Changes {
				fmt.Fprintf(opts.Stdout, "  - %s: %s -> %s\n", ch.Field, ch.From, ch.To)
			}
		}
		return nil
	}

	// 1. Apply guard config via root daemon IPC (auto-backs up config.yaml.bak + reloads PAC)
	if _, err := client.Call(ctx, ipc.ClientRequest{
		Method: "update_guard",
		Guard:  &plan.TargetGuard,
	}); err != nil {
		return fmt.Errorf("应用防护配置失败：%w", err)
	}

	// 2. Sync ~/.zshrc shell environment if state/port/legacy differs
	shellChanged := false
	needShellSync := (env.ShellEnv.Enabled != plan.TargetShell) ||
		(plan.TargetShell && (env.ShellEnv.NeedsUpgrade || env.ShellEnv.ListenPort != plan.TargetGuard.ListenPort))
	if needShellSync {
		if err := SetShellEnv(opts.ZshrcPath, plan.TargetShell, plan.TargetGuard.ListenPort); err != nil {
			return fmt.Errorf("更新 %s 失败：%w", opts.ZshrcPath, err)
		}
		shellChanged = true
	}

	// 3. Best-effort ruleset sync
	rulesetMsg := ""
	rulesetWarn := ""
	if plan.UpdateRuleset {
		rCtx, rCancel := context.WithTimeout(ctx, 18*time.Second)
		ack, rErr := client.Call(rCtx, ipc.ClientRequest{Method: "update_ruleset"})
		rCancel()
		if rErr != nil {
			rulesetWarn = rErr.Error()
		} else {
			rulesetMsg = ack.Message
		}
	}

	// 4. Trigger guard exit probe and wait briefly for live exit state
	_, _ = client.Call(ctx, ipc.ClientRequest{Method: "probe_guard"})
	finalSnap := waitForSettledGuard(ctx, client, 4*time.Second)

	if jsonOut {
		res := map[string]any{
			"ok":           true,
			"dryRun":       false,
			"preset":       plan.Preset,
			"changes":      plan.Changes,
			"shellChanged": shellChanged,
			"guard":        finalSnap.Status.Guard,
		}
		if rulesetMsg != "" {
			res["rulesetMessage"] = rulesetMsg
		}
		if rulesetWarn != "" {
			res["rulesetWarning"] = rulesetWarn
		}
		writeJSON(opts.Stdout, res)
		return nil
	}

	g := finalSnap.Status.Guard
	fmt.Fprintf(opts.Stdout, "已按 %s 预设完成配置：\n", plan.Preset)
	if len(plan.Changes) == 0 {
		fmt.Fprintf(opts.Stdout, "  配置无差异，已重新校验。\n")
	} else {
		for _, ch := range plan.Changes {
			fmt.Fprintf(opts.Stdout, "  - %s: %s -> %s\n", ch.Field, ch.From, ch.To)
		}
	}
	fmt.Fprintf(opts.Stdout, "  当前出口：%s (%s)  状态=%s  健康=%v\n",
		g.UpstreamExit.IP, g.UpstreamExit.CountryCode, g.State, g.Healthy)
	if rulesetMsg != "" {
		fmt.Fprintf(opts.Stdout, "  规则名单：%s\n", rulesetMsg)
	}
	if rulesetWarn != "" {
		fmt.Fprintf(opts.Stdout, "  规则名单提示：在线更新未完成（%s），继续沿用本地版本\n", rulesetWarn)
	}
	if shellChanged && plan.TargetShell {
		fmt.Fprintf(opts.Stdout, "  提示：已更新 %s，已有终端可执行 `source ~/.zshrc` 立即生效。\n", opts.ZshrcPath)
	}
	return nil
}

func waitForSettledGuard(ctx context.Context, client *Client, maxWait time.Duration) ipc.EventMessage {
	deadline := time.Now().Add(maxWait)
	var latest ipc.EventMessage
	for {
		snap, err := client.Snapshot(ctx)
		if err == nil && snap.Status != nil {
			latest = snap
			if snap.Status.Guard.State != "probing" && snap.Status.Guard.UpstreamExit.IP != "" {
				return snap
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return latest
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func cmdRuleset(client *Client, opts Options, args []string, jsonOut bool) error {
	if len(args) == 0 || args[0] != "update" {
		return errors.New("用法：flowtap ruleset update [--url <ruleset-url>] [--json]")
	}
	fs := flag.NewFlagSet("ruleset update", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	customURL := fs.String("url", "", "custom ruleset JSON URL")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	ack, err := client.Call(ctx, ipc.ClientRequest{
		Method:     "update_ruleset",
		RulesetURL: strings.TrimSpace(*customURL),
	})
	if err != nil {
		return err
	}
	snap, _ := client.Snapshot(ctx)
	ver := ""
	if snap.Status != nil {
		ver = snap.Status.RulesetVersion
	}
	if jsonOut {
		writeJSON(opts.Stdout, map[string]any{
			"ok":             true,
			"message":        ack.Message,
			"rulesetVersion": ver,
		})
		return nil
	}
	fmt.Fprintf(opts.Stdout, "%s\n", ack.Message)
	return nil
}

func cmdProvider(client *Client, opts Options, args []string, jsonOut bool) error {
	if len(args) == 0 {
		return errors.New("用法：flowtap provider <list|enable|disable|add-domain|rm-domain|set-upstream> ...")
	}
	action := args[0]
	rest := args[1:]

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	snap, err := client.Snapshot(ctx)
	if err != nil {
		return err
	}

	if action == "list" {
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "providers": snap.Providers})
			return nil
		}
		for _, p := range snap.Providers {
			up := p.UpstreamAddr
			if up == "" {
				up = "默认"
			}
			fmt.Fprintf(opts.Stdout, "  %-10s %-12s enabled=%-5v guard=%-5v domains=%-2d upstream=%s\n",
				p.ID, p.Name, p.Enabled, p.GuardEnabled, len(p.Domains), up)
		}
		return nil
	}

	switch action {
	case "enable", "disable":
		fs := flag.NewFlagSet("provider "+action, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		guardOnly := fs.Bool("guard-only", false, "only toggle guardEnabled instead of monitoring enabled")
		// Support both `provider enable claude --guard-only` and `provider enable --guard-only claude`
		pos, flagArgs := splitPositionalAndFlags(rest, map[string]bool{})
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 1 {
			return fmt.Errorf("用法：flowtap provider %s <provider-id> [--guard-only]", action)
		}
		id := strings.ToLower(strings.TrimSpace(pos[0]))
		on := (action == "enable")
		idx := findProviderIdx(snap.Providers, id)
		if idx < 0 {
			return fmt.Errorf("未找到服务 %q", id)
		}
		if *guardOnly {
			snap.Providers[idx].GuardEnabled = on
		} else {
			snap.Providers[idx].Enabled = on
			snap.Providers[idx].GuardEnabled = on
		}
		if _, err := client.Call(ctx, ipc.ClientRequest{
			Method:           "update_providers",
			Providers:        snap.Providers,
			IgnoredDomains:   snap.IgnoredDomains,
			IgnoredProcesses: snap.IgnoredProcesses,
		}); err != nil {
			return err
		}
		msg := fmt.Sprintf("已更新服务 %s（enabled=%v, guardEnabled=%v）", snap.Providers[idx].ID, snap.Providers[idx].Enabled, snap.Providers[idx].GuardEnabled)
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "message": msg, "provider": snap.Providers[idx]})
		} else {
			fmt.Fprintln(opts.Stdout, msg)
		}
		return nil

	case "add-domain", "rm-domain":
		fs := flag.NewFlagSet("provider "+action, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		allowUnsafe := fs.Bool("allow-unsafe", false, "bypass blocked broad domain guardrail")
		pos, flagArgs := splitPositionalAndFlags(rest, map[string]bool{})
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 2 {
			return fmt.Errorf("用法：flowtap provider %s <provider-id> <domain-pattern>", action)
		}
		id := strings.ToLower(strings.TrimSpace(pos[0]))
		pattern := strings.TrimRight(strings.ToLower(strings.TrimSpace(pos[1])), ".")
		if pattern == "" {
			return errors.New("域名模式不能为空")
		}
		idx := findProviderIdx(snap.Providers, id)
		if idx < 0 {
			return fmt.Errorf("未找到服务 %q", id)
		}
		if action == "add-domain" {
			if ruleset.IsBlockedDomain(pattern) && !*allowUnsafe {
				return fmt.Errorf("安全拦截：%q 命中高危宽泛/噪音域名护栏（会导致系统/模拟器误报）；如确需强行添加请加 --allow-unsafe", pattern)
			}
			exists := false
			for _, d := range snap.Providers[idx].Domains {
				if strings.EqualFold(d, pattern) {
					exists = true
					break
				}
			}
			if !exists {
				snap.Providers[idx].Domains = append(snap.Providers[idx].Domains, pattern)
			}
		} else {
			filtered := make([]string, 0, len(snap.Providers[idx].Domains))
			removed := false
			for _, d := range snap.Providers[idx].Domains {
				if strings.EqualFold(d, pattern) {
					removed = true
					continue
				}
				filtered = append(filtered, d)
			}
			if !removed {
				return fmt.Errorf("服务 %s 中未包含域名 %q", id, pattern)
			}
			snap.Providers[idx].Domains = filtered
		}
		if _, err := client.Call(ctx, ipc.ClientRequest{
			Method:           "update_providers",
			Providers:        snap.Providers,
			IgnoredDomains:   snap.IgnoredDomains,
			IgnoredProcesses: snap.IgnoredProcesses,
		}); err != nil {
			return err
		}
		msg := fmt.Sprintf("已更新服务 %s 域名列表（共 %d 条）", snap.Providers[idx].ID, len(snap.Providers[idx].Domains))
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "message": msg, "provider": snap.Providers[idx]})
		} else {
			fmt.Fprintln(opts.Stdout, msg)
		}
		return nil

	case "set-upstream":
		if len(rest) < 2 {
			return errors.New("用法：flowtap provider set-upstream <provider-id> <addr|default>")
		}
		id := strings.ToLower(strings.TrimSpace(rest[0]))
		addr := strings.TrimSpace(rest[1])
		if strings.EqualFold(addr, "default") || strings.EqualFold(addr, "none") {
			addr = ""
		}
		idx := findProviderIdx(snap.Providers, id)
		if idx < 0 {
			return fmt.Errorf("未找到服务 %q", id)
		}
		snap.Providers[idx].UpstreamAddr = addr
		if _, err := client.Call(ctx, ipc.ClientRequest{
			Method:           "update_providers",
			Providers:        snap.Providers,
			IgnoredDomains:   snap.IgnoredDomains,
			IgnoredProcesses: snap.IgnoredProcesses,
		}); err != nil {
			return err
		}
		msg := fmt.Sprintf("已将服务 %s 独立上游设为 %q", snap.Providers[idx].ID, addr)
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "message": msg, "provider": snap.Providers[idx]})
		} else {
			fmt.Fprintln(opts.Stdout, msg)
		}
		return nil

	default:
		return fmt.Errorf("未知 provider 子命令 %q", action)
	}
}

func cmdIgnore(client *Client, opts Options, args []string, isProcess bool, jsonOut bool) error {
	noun := "忽略域名"
	cmdName := "ignore-domain"
	prefix := "ign-dom"
	if isProcess {
		noun = "忽略进程"
		cmdName = "ignore-process"
		prefix = "ign-proc"
	}
	if len(args) == 0 {
		return fmt.Errorf("用法：flowtap %s <list|add|rm> [pattern]", cmdName)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	snap, err := client.Snapshot(ctx)
	if err != nil {
		return err
	}

	list := snap.IgnoredDomains
	if isProcess {
		list = snap.IgnoredProcesses
	}

	switch args[0] {
	case "list":
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "items": list})
			return nil
		}
		if len(list) == 0 {
			fmt.Fprintf(opts.Stdout, "暂无%s。\n", noun)
			return nil
		}
		for _, item := range list {
			fmt.Fprintf(opts.Stdout, "  %s\n", item.Pattern)
		}
		return nil

	case "add":
		if len(args) < 2 {
			return fmt.Errorf("用法：flowtap %s add <pattern>", cmdName)
		}
		pat := strings.TrimSpace(args[1])
		if !isProcess {
			pat = strings.TrimRight(strings.ToLower(pat), ".")
		}
		if pat == "" {
			return fmt.Errorf("%s不能为空", noun)
		}
		exists := false
		for _, item := range list {
			if strings.EqualFold(item.Pattern, pat) {
				exists = true
				break
			}
		}
		if !exists {
			list = append(list, config.DomainRule{
				ID:      fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()),
				Pattern: pat,
				Enabled: true,
			})
		}
		if isProcess {
			snap.IgnoredProcesses = list
		} else {
			snap.IgnoredDomains = list
		}
		if _, err := client.Call(ctx, ipc.ClientRequest{
			Method:           "update_providers",
			Providers:        snap.Providers,
			IgnoredDomains:   snap.IgnoredDomains,
			IgnoredProcesses: snap.IgnoredProcesses,
		}); err != nil {
			return err
		}
		msg := fmt.Sprintf("已添加%s：%s", noun, pat)
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "message": msg, "items": list})
		} else {
			fmt.Fprintln(opts.Stdout, msg)
		}
		return nil

	case "rm", "remove", "del":
		if len(args) < 2 {
			return fmt.Errorf("用法：flowtap %s rm <pattern>", cmdName)
		}
		pat := strings.TrimSpace(args[1])
		filtered := make([]config.DomainRule, 0, len(list))
		removed := false
		for _, item := range list {
			if strings.EqualFold(item.Pattern, pat) {
				removed = true
				continue
			}
			filtered = append(filtered, item)
		}
		if !removed {
			return fmt.Errorf("未在%s中找到 %q", noun, pat)
		}
		if isProcess {
			snap.IgnoredProcesses = filtered
		} else {
			snap.IgnoredDomains = filtered
		}
		if _, err := client.Call(ctx, ipc.ClientRequest{
			Method:           "update_providers",
			Providers:        snap.Providers,
			IgnoredDomains:   snap.IgnoredDomains,
			IgnoredProcesses: snap.IgnoredProcesses,
		}); err != nil {
			return err
		}
		msg := fmt.Sprintf("已移除%s：%s", noun, pat)
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "message": msg, "items": filtered})
		} else {
			fmt.Fprintln(opts.Stdout, msg)
		}
		return nil

	default:
		return fmt.Errorf("未知 %s 子命令 %q", cmdName, args[0])
	}
}

func cmdClash(client *Client, opts Options, args []string, jsonOut bool) error {
	action := "inspect"
	var rest []string
	if len(args) > 0 {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	switch action {
	case "inspect", "status":
		ack, err := client.Call(ctx, ipc.ClientRequest{Method: "clash_inspect"})
		if err != nil {
			return err
		}
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "clash": ack.Clash})
			return nil
		}
		if ack.Clash == nil {
			fmt.Fprintln(opts.Stdout, "未检测到 Clash 信息")
			return nil
		}
		c := ack.Clash
		fmt.Fprintf(opts.Stdout, "Clash 状态：%s (installed=%v running=%v linked=%v node=%q)\n", c.ClientName, c.Installed, c.Running, c.Linked, c.LinkedNode)
		if len(c.Nodes) > 0 {
			fmt.Fprintf(opts.Stdout, "  可用节点：%d 个（当前选中：%s）\n", len(c.Nodes), c.SelectedNode)
		}
		return nil

	case "link":
		fs := flag.NewFlagSet("clash link", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		node := fs.String("node", "", "target Clash node name")
		port := fs.Int("port", 17890, "dedicated listener port")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		targetNode := strings.TrimSpace(*node)
		if targetNode == "" && fs.NArg() > 0 {
			targetNode = strings.TrimSpace(fs.Arg(0))
		}
		ack, err := client.Call(ctx, ipc.ClientRequest{
			Method:        "clash_apply_link",
			TargetNode:    targetNode,
			DedicatedPort: *port,
		})
		if err != nil {
			return err
		}
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "message": ack.Message, "clash": ack.Clash})
			return nil
		}
		fmt.Fprintln(opts.Stdout, ack.Message)
		return nil

	case "unlink":
		ack, err := client.Call(ctx, ipc.ClientRequest{Method: "clash_remove_link"})
		if err != nil {
			return err
		}
		if jsonOut {
			writeJSON(opts.Stdout, map[string]any{"ok": true, "message": ack.Message, "clash": ack.Clash})
			return nil
		}
		fmt.Fprintln(opts.Stdout, ack.Message)
		return nil

	default:
		return fmt.Errorf("未知 clash 子命令 %q（可选：inspect | link | unlink）", action)
	}
}

func cmdSelfCheck(client *Client, opts Options, jsonOut bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	ack, err := client.Call(ctx, ipc.ClientRequest{Method: "self_check"})
	if err != nil && ack.SelfCheck == nil {
		return err
	}
	if jsonOut {
		ok := ack.SelfCheck != nil && ack.SelfCheck.GeneralOK && ack.SelfCheck.AIOK
		writeJSON(opts.Stdout, map[string]any{"ok": ok, "selfCheck": ack.SelfCheck})
		return nil
	}
	if sc := ack.SelfCheck; sc != nil {
		fmt.Fprintf(opts.Stdout, "连通性自检：普通外网=%v  AI 出口=%v (%s %s)\n", sc.GeneralOK, sc.AIOK, sc.AIExitIP, sc.AICountry)
		if sc.GeneralError != "" {
			fmt.Fprintf(opts.Stdout, "  普通外网错误：%s\n", sc.GeneralError)
		}
		if sc.AIError != "" {
			fmt.Fprintf(opts.Stdout, "  AI 出口错误：%s\n", sc.AIError)
		}
	}
	return nil
}

func cmdIPCheck(client *Client, opts Options, args []string, jsonOut bool) error {
	fs := flag.NewFlagSet("ip-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	force := fs.Bool("force", false, "bypass local IP quality cache")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ack, err := client.Call(ctx, ipc.ClientRequest{Method: "ip_quality", Force: *force})
	if err != nil && ack.IPQuality == nil {
		return err
	}
	if jsonOut {
		ok := ack.IPQuality != nil && ack.IPQuality.Error == ""
		writeJSON(opts.Stdout, map[string]any{"ok": ok, "ipQuality": ack.IPQuality})
		return nil
	}
	if rep := ack.IPQuality; rep != nil {
		scoreStr := "—"
		if rep.RiskScore >= 0 {
			scoreStr = fmt.Sprintf("%d/100", rep.RiskScore)
		}
		fmt.Fprintf(opts.Stdout, "出口 IP 体检：%s  [%s]  风险分：%s\n", rep.IP, rep.SummaryBadge, scoreStr)
		fmt.Fprintf(opts.Stdout, "  类型：%s  原生度：%s  归属：%s %s\n", rep.IPTypeLabel, rep.NativeLabel, rep.ASN, rep.Org)
		for _, p := range rep.Providers {
			fmt.Fprintf(opts.Stdout, "  %-7s %-8s (%dms) %s\n", p.Name, p.Summary, p.LatencyMs, p.Detail)
		}
	}
	return nil
}

func cmdRollback(client *Client, opts Options, jsonOut bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ack, err := client.Call(ctx, ipc.ClientRequest{Method: "rollback"})
	if err != nil {
		return err
	}
	snap, _ := client.Snapshot(ctx)
	if jsonOut {
		res := map[string]any{
			"ok":      true,
			"message": ack.Message,
		}
		if snap.Status != nil {
			res["guard"] = snap.Status.Guard
		}
		writeJSON(opts.Stdout, res)
		return nil
	}
	fmt.Fprintln(opts.Stdout, ack.Message)
	return nil
}

func findProviderIdx(list []config.AIProvider, id string) int {
	for i, p := range list {
		if strings.EqualFold(p.ID, id) || strings.EqualFold(p.Name, id) {
			return i
		}
	}
	return -1
}

// splitPositionalAndFlags lets flags appear after positional args (e.g. `provider add-domain gemini foo --allow-unsafe`).
func splitPositionalAndFlags(args []string, valueFlags map[string]bool) (pos []string, flags []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
		} else {
			pos = append(pos, a)
		}
	}
	return pos, flags
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func printHelp(w io.Writer) {
	fmt.Fprint(w, `FlowTap 控制命令行（AI & 自动化配置接口）

用法：
  flowtap <command> [options] [--json] [--socket <path>]

常用命令：
  status                       查看当前防护、出口、规则版本与终端环境状态
  doctor                       体检代理端口、VPN/TUN、PAC、~/.zshrc 与泄露风险并给出推荐方案
  setup [flags]                按推荐或指定预设一键配置防护、PAC、~/.zshrc 与规则名单
    --preset <mode>              auto（默认）| direct-fallback | proxy-fallback
    --upstream <addr>            AI 代理上游（如 127.0.0.1:17890）
    --fallback <addr>            其余流量备用代理（仅 proxy-fallback，如 127.0.0.1:7897）
    --country <codes>            锁定出口国家，逗号分隔（如 US）
    --ip <ips>                   锁定精确出口 IP，逗号分隔（或 none 清除）
    --ai-tun=true|false          启用 AI-Only 轻 TUN（198.19.0.0/16，默认 false）
    --system-proxy=true|false    接管系统 PAC 分流（默认 true）
    --shell-env=true|false       写入/清理 ~/.zshrc 接管段（默认 true）
    --update-ruleset=true|false  同步最新官方 AI 域名名单（默认 true）
    --dry-run                    仅输出变更差异，不写入配置
    --allow-unsafe               允许覆盖安全护栏（默认禁止）
  clash inspect|link|unlink    检测、一键联动或撤销本机 Clash Verge AI 分流联动
  self-check                   并发检测普通外网与 AI 防护出口连通性
  ip-check [--force]           检测当前出口 IP 类型、风险分与三大 AI 风控状态
  ruleset update [--url <u >]  在线拉取并热更新 AI 域名名单
  provider list                查看已配置的服务及域名数量
  provider enable|disable <id> [--guard-only]
  provider add-domain <id> <pattern> [--allow-unsafe]
  provider rm-domain <id> <pattern>
  provider set-upstream <id> <addr|default>
  ignore-domain list|add|rm [pattern]
  ignore-process list|add|rm [pattern]
  rollback                     一键回滚到上一次配置备份（config.yaml.bak）
  version                      显示版本号
`)
}
