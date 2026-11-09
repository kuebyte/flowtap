package rules

import (
	"sync"
	"testing"

	"github.com/kouxh/flowtap/core/internal/config"
)

func TestEngineDefaultRules(t *testing.T) {
	cfg := config.Default()
	eng := NewEngine(cfg.AppRules, cfg.DomainRules)

	tests := []struct {
		name        string
		proc        ProcessMeta
		domain      string
		wantMatched bool
		wantRuleID  string
		wantReason  string
	}{
		{
			name: "Claude CLI under node matched by commandKeyword",
			proc: ProcessMeta{
				PID:         48210,
				Name:        "node",
				Path:        "/opt/homebrew/bin/node",
				CommandLine: "/opt/homebrew/bin/node /Users/alice/.local/share/claude-code/cli.js --model sonnet",
			},
			domain:      "sentry.io",
			wantMatched: true,
			wantRuleID:  "claude-cli",
			wantReason:  "app:commandKeyword",
		},
		{
			name: "Claude CLI child curl matched via ancestor",
			proc: ProcessMeta{
				PID:         48225,
				Name:        "curl",
				Path:        "/usr/bin/curl",
				CommandLine: "curl https://example.com",
				Ancestors: []AncestorMeta{
					{
						PID:         48210,
						Name:        "node",
						Path:        "/opt/homebrew/bin/node",
						CommandLine: "node /Users/alice/.local/share/claude-code/cli.js",
					},
				},
			},
			domain:      "example.com",
			wantMatched: true,
			wantRuleID:  "claude-cli",
			wantReason:  "app:ancestor",
		},
		{
			name: "Claude.app Helper matched by bundlePath (preferred over claude keyword)",
			proc: ProcessMeta{
				PID:         31105,
				Name:        "Claude Helper (Renderer)",
				Path:        "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)",
				CommandLine: "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)",
			},
			domain:      "cdn.claudeusercontent.com",
			wantMatched: true,
			wantRuleID:  "claude-app",
			wantReason:  "app:bundlePath",
		},
		{
			name: "Claude.app case-insensitive bundlePath",
			proc: ProcessMeta{
				PID:  31109,
				Name: "Claude",
				Path: "/applications/claude.app/Contents/MacOS/Claude",
			},
			domain:      "example.org",
			wantMatched: true,
			wantRuleID:  "claude-app",
			wantReason:  "app:bundlePath",
		},
		{
			name: "Claude.app external child process matched by ancestor bundlePath",
			proc: ProcessMeta{
				PID:         31199,
				Name:        "python3",
				Path:        "/usr/bin/python3",
				CommandLine: "python3 /tmp/mcp_server.py",
				Ancestors: []AncestorMeta{
					{
						PID:  31105,
						Name: "Claude",
						Path: "/Applications/Claude.app/Contents/MacOS/Claude",
					},
				},
			},
			domain:      "pypi.org",
			wantMatched: true,
			wantRuleID:  "claude-app",
			wantReason:  "app:ancestor",
		},
		{
			name: "Unrelated node process hitting non-Claude domain NOT matched",
			proc: ProcessMeta{
				PID:         55123,
				Name:        "node",
				Path:        "/opt/homebrew/bin/node",
				CommandLine: "node server.js --port 3000",
			},
			domain:      "registry.npmjs.org",
			wantMatched: false,
		},
		{
			name: "Chrome hitting claude.ai matched by domain and mapped to chrome domainOnly rule",
			proc: ProcessMeta{
				PID:         19302,
				Name:        "Google Chrome Helper",
				Path:        "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
				CommandLine: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper",
			},
			domain:      "claude.ai",
			wantMatched: true,
			wantRuleID:  "chrome",
			wantReason:  "domain:*.claude.ai",
		},
		{
			name: "Chrome hitting unrelated domain NOT matched (domainOnly rule does not capture non-Claude traffic)",
			proc: ProcessMeta{
				PID:  19302,
				Name: "Google Chrome Helper",
				Path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			},
			domain:      "github.com",
			wantMatched: false,
		},
		{
			name: "Unconfigured app hitting api.anthropic.com gets domain:<lowerProcName>",
			proc: ProcessMeta{
				PID:         70001,
				Name:        "Safari",
				Path:        "/Applications/Safari.app/Contents/MacOS/Safari",
				CommandLine: "/Applications/Safari.app/Contents/MacOS/Safari",
			},
			domain:      "API.ANTHROPIC.COM.",
			wantMatched: true,
			wantRuleID:  "domain:safari",
			wantReason:  "domain:*.anthropic.com",
		},
		{
			name: "Exact domain rule statsig.anthropic.com matches specifically",
			proc: ProcessMeta{
				PID:  70002,
				Name: "curl",
				Path: "/usr/bin/curl",
			},
			domain:      "statsig.anthropic.com.",
			wantMatched: true,
			wantRuleID:  "domain:curl",
			wantReason:  "domain:statsig.anthropic.com",
		},
		{
			name: "Wildcard domain does not false-match lookalike suffix",
			proc: ProcessMeta{
				PID:  70003,
				Name: "curl",
				Path: "/usr/bin/curl",
			},
			domain:      "notanthropic.com",
			wantMatched: false,
		},
		{
			name: "Wildcard matches apex domain anthropic.com",
			proc: ProcessMeta{
				PID:  70004,
				Name: "curl",
				Path: "/usr/bin/curl",
			},
			domain:      "anthropic.com",
			wantMatched: true,
			wantRuleID:  "domain:curl",
			wantReason:  "domain:*.anthropic.com",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := eng.Match(tc.proc, tc.domain)
			if got.Matched != tc.wantMatched {
				t.Fatalf("Matched = %v, want %v (full result: %+v)", got.Matched, tc.wantMatched, got)
			}
			if got.AppRuleID != tc.wantRuleID {
				t.Errorf("AppRuleID = %q, want %q", got.AppRuleID, tc.wantRuleID)
			}
			if got.Reason != tc.wantReason {
				t.Errorf("Reason = %q, want %q", got.Reason, tc.wantReason)
			}
		})
	}
}

func TestDisabledRulesAndIncludeChildrenFalse(t *testing.T) {
	appRules := []config.AppRule{
		{
			ID:              "disabled-cli",
			Name:            "Disabled CLI",
			MatchKind:       config.MatchCommandKeyword,
			Pattern:         "claude",
			IncludeChildren: true,
			Enabled:         false,
		},
		{
			ID:              "no-children-app",
			Name:            "No Children App",
			MatchKind:       config.MatchBundlePath,
			Pattern:         "/Applications/MyTool.app",
			IncludeChildren: false,
			Enabled:         true,
		},
		{
			ID:              "disabled-chrome",
			Name:            "Disabled Chrome",
			MatchKind:       config.MatchDomainOnly,
			Pattern:         "/Applications/Google Chrome.app",
			IncludeChildren: false,
			Enabled:         false,
		},
	}
	domainRules := []config.DomainRule{
		{ID: "d-disabled", Pattern: "*.anthropic.com", Enabled: false},
		{ID: "d-enabled", Pattern: "exact.example.com", Enabled: true},
	}

	eng := NewEngine(appRules, domainRules)

	// Disabled CLI rule should not match.
	res := eng.Match(ProcessMeta{Name: "claude", Path: "/usr/local/bin/claude"}, "api.anthropic.com")
	if res.Matched {
		t.Fatalf("expected disabled rules not to match, got %+v", res)
	}

	// IncludeChildren=false should NOT match child process.
	res = eng.Match(ProcessMeta{
		Name: "curl",
		Path: "/usr/bin/curl",
		Ancestors: []AncestorMeta{
			{PID: 100, Name: "MyTool", Path: "/Applications/MyTool.app/Contents/MacOS/MyTool"},
		},
	}, "other.com")
	if res.Matched {
		t.Fatalf("expected IncludeChildren=false not to match ancestor, got %+v", res)
	}

	// Disabled MatchDomainOnly rule should fall back to "domain:<lowerProcName>".
	res = eng.Match(ProcessMeta{
		Name: "Chrome",
		Path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	}, "exact.example.com")
	if !res.Matched || res.AppRuleID != "domain:chrome" || res.Reason != "domain:exact.example.com" {
		t.Fatalf("unexpected match when MatchDomainOnly disabled: %+v", res)
	}

	// Exact domain should not match subdomain.
	res = eng.Match(ProcessMeta{Name: "curl"}, "sub.exact.example.com")
	if res.Matched {
		t.Fatalf("expected exact domain not to match subdomain, got %+v", res)
	}
}

func TestEngineUpdateSnapshotAndConcurrency(t *testing.T) {
	eng := NewEngine(nil, nil)

	if res := eng.Match(ProcessMeta{Name: "claude"}, "api.anthropic.com"); res.Matched {
		t.Fatalf("empty engine should not match, got %+v", res)
	}

	cfg := config.Default()
	eng.Update(cfg.AppRules, cfg.DomainRules)

	apps, doms := eng.Snapshot()
	if len(apps) != len(cfg.AppRules) || len(doms) != len(cfg.DomainRules) {
		t.Fatalf("Snapshot length mismatch: apps=%d doms=%d", len(apps), len(doms))
	}

	// Mutating returned snapshot must not affect engine internals.
	apps[0].Enabled = false
	doms[0].Enabled = false

	res := eng.Match(ProcessMeta{Name: "claude"}, "")
	if !res.Matched || res.AppRuleID != "claude-cli" {
		t.Fatalf("snapshot mutation leaked into engine: %+v", res)
	}

	// Concurrent Match + Update stress test (verify race-free under -race).
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = eng.Match(ProcessMeta{
					Name:        "node",
					Path:        "/opt/homebrew/bin/node",
					CommandLine: "node claude-code",
				}, "api.anthropic.com")
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 50; j++ {
			eng.Update(cfg.AppRules, cfg.DomainRules)
			_, _ = eng.Snapshot()
		}
	}()
	wg.Wait()
}

func TestOnlyMatchedDomainsAndIgnoredDomains(t *testing.T) {
	cfg := config.Default()
	ignored := []config.DomainRule{
		{ID: "i1", Pattern: "*.cnki.net", Enabled: true},
		{ID: "i2", Pattern: "server.zgocloud.cc", Enabled: true},
	}
	eng := NewEngineWithIgnored(cfg.AppRules, cfg.DomainRules, ignored)

	antiProc := ProcessMeta{
		PID:  11664,
		Name: "Antigravity Helper",
		Path: "/Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper",
	}

	if res := eng.Match(antiProc, "p-ananas-chaoxing.com"); res.Matched {
		t.Fatalf("expected non-AI domain on Antigravity to be filtered out, got %+v", res)
	}
	if res := eng.Match(antiProc, "daily-cloudcode-pa.googleapis.com"); !res.Matched || res.AppRuleID != "antigravity" {
		t.Fatalf("expected Antigravity googleapis hit -> rule=antigravity, got %+v", res)
	}

	claudeProc := ProcessMeta{
		PID:         48210,
		Name:        "node",
		CommandLine: "node /Users/dev/claude-code/cli.js",
	}
	if res := eng.Match(claudeProc, "t.cnki.net"); res.Matched {
		t.Fatalf("expected globally ignored *.cnki.net to be suppressed, got %+v", res)
	}
	if res := eng.Match(claudeProc, "server.zgocloud.cc"); res.Matched {
		t.Fatalf("expected globally ignored server.zgocloud.cc to be suppressed, got %+v", res)
	}
	if res := eng.Match(claudeProc, "api.anthropic.com"); !res.Matched || res.AppRuleID != "claude-cli" {
		t.Fatalf("expected non-ignored domain on claude-cli to still match, got %+v", res)
	}
}
