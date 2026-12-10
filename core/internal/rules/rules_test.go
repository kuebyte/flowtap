package rules

import (
	"sync"
	"testing"

	"github.com/kouxh/flowtap/core/internal/config"
)

func TestProviderMatchingAcrossAnyClientProcess(t *testing.T) {
	eng := NewProviderEngine(config.DefaultProviders(), nil)

	tests := []struct {
		name         string
		procName     string
		domain       string
		wantMatched  bool
		wantProvider string
	}{
		{"pi hitting chatgpt -> openai", "pi", "chatgpt.com", true, "openai"},
		{"codex hitting api.openai.com -> openai", "codex", "api.openai.com", true, "openai"},
		{"chrome hitting claude.ai -> claude", "Google Chrome", "claude.ai", true, "claude"},
		{"curl hitting API.ANTHROPIC.COM. -> claude", "curl", "API.ANTHROPIC.COM.", true, "claude"},
		{"agy hitting daily-cloudcode-pa.googleapis.com -> gemini", "agy", "daily-cloudcode-pa.googleapis.com", true, "gemini"},
		{"browser hitting aistudio.google.com -> gemini", "Safari", "aistudio.google.com", true, "gemini"},
		{"non-AI site github.com not matched", "Google Chrome", "github.com", false, ""},
		{"non-AI site cnki.net not matched", "Antigravity", "t.cnki.net", false, ""},
		{"lookalike suffix not matched", "curl", "notanthropic.com", false, ""},
		{"empty domain not matched", "codex", "", false, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := eng.Match(ProcessMeta{Name: tc.procName}, tc.domain)
			if got.Matched != tc.wantMatched {
				t.Fatalf("Matched = %v, want %v (res=%+v)", got.Matched, tc.wantMatched, got)
			}
			if got.ProviderID != tc.wantProvider || got.AppRuleID != tc.wantProvider {
				t.Fatalf("ProviderID/AppRuleID = %q/%q, want %q", got.ProviderID, got.AppRuleID, tc.wantProvider)
			}
		})
	}
}

func TestProviderGuardAndIgnorePrecedence(t *testing.T) {
	provs := config.DefaultProviders()
	provs[1].GuardEnabled = false // Disable guard for OpenAI, keep monitoring enabled
	provs[2].Enabled = false      // Disable monitoring for Gemini completely
	ignored := []config.DomainRule{
		{ID: "i1", Pattern: "statsig.anthropic.com", Enabled: true},
	}

	eng := NewProviderEngine(provs, ignored)

	// Ignored domain suppressed from monitoring
	if res := eng.Match(ProcessMeta{Name: "claude"}, "statsig.anthropic.com"); res.Matched {
		t.Fatalf("expected ignored domain suppressed, got %+v", res)
	}
	// Claude monitored AND guarded
	if p, ok := eng.MatchGuardProvider("api.anthropic.com"); !ok || p.ID != "claude" {
		t.Fatalf("expected Claude guard match, got ok=%v p=%+v", ok, p)
	}
	// OpenAI monitored, NOT guarded
	if res := eng.Match(ProcessMeta{Name: "pi"}, "api.openai.com"); !res.Matched || res.ProviderID != "openai" {
		t.Fatalf("expected OpenAI monitoring match, got %+v", res)
	}
	if _, ok := eng.MatchGuardProvider("api.openai.com"); ok {
		t.Fatal("expected OpenAI not to match guard when GuardEnabled=false")
	}
	// Gemini disabled completely
	if res := eng.Match(ProcessMeta{Name: "agy"}, "generativelanguage.googleapis.com"); res.Matched {
		t.Fatalf("expected disabled Gemini not to match, got %+v", res)
	}
}

func TestProviderSpecificityAndConcurrency(t *testing.T) {
	provs := []config.AIProvider{
		{ID: "google-all", Name: "Google", Domains: []string{"*.google.com"}, Enabled: true, GuardEnabled: true},
		{ID: "gemini", Name: "Gemini", Domains: []string{"*.gemini.google.com"}, Enabled: true, GuardEnabled: true},
	}
	eng := NewProviderEngine(provs, nil)

	res := eng.Match(ProcessMeta{Name: "Chrome"}, "app.gemini.google.com")
	if !res.Matched || res.ProviderID != "gemini" {
		t.Fatalf("expected more specific wildcard *.gemini.google.com to win, got %+v", res)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = eng.Match(ProcessMeta{Name: "pi"}, "app.gemini.google.com")
				_, _ = eng.MatchGuardProvider("app.gemini.google.com")
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 40; j++ {
			eng.UpdateProviders(provs, nil)
			_, _ = eng.SnapshotProviders()
		}
	}()
	wg.Wait()
}

func TestDomainGlobsAndIgnoredProcesses(t *testing.T) {
	provs := []config.AIProvider{
		{
			ID:           "gemini",
			Name:         "Gemini",
			Domains:      []string{"*-aiplatform.googleapis.com", "aiplatform.*.rep.googleapis.com", "*-cloudcode-pa.googleapis.com", "oauth2.googleapis.com"},
			Enabled:      true,
			GuardEnabled: true,
		},
		{
			ID:           "openai",
			Name:         "OpenAI",
			Domains:      []string{"chatgpt-async-webps-prod-*.webpubsub.azure.com"},
			Enabled:      true,
			GuardEnabled: true,
		},
	}
	ignDoms := []config.DomainRule{
		{ID: "d1", Pattern: "oauth2.googleapis.com", Enabled: true},
	}
	ignProcs := config.DefaultIgnoredProcesses()

	eng := NewProviderEngine(provs, ignDoms)
	eng.UpdateRules(provs, ignDoms, ignProcs)

	// 1. Prefix / mid-label globs match regional Vertex, Cloud Code, and OpenAI Web PubSub accurately.
	for _, tc := range []struct {
		dom  string
		want string
	}{
		{"us-central1-aiplatform.googleapis.com", "gemini"},
		{"aiplatform.us.rep.googleapis.com", "gemini"},
		{"daily-cloudcode-pa.googleapis.com", "gemini"},
		{"chatgpt-async-webps-prod-eastus-01.webpubsub.azure.com", "openai"},
	} {
		res := eng.Match(ProcessMeta{Name: "agy"}, tc.dom)
		if !res.Matched || res.ProviderID != tc.want {
			t.Fatalf("expected %q to match %q, got %+v", tc.dom, tc.want, res)
		}
		if p, ok := eng.MatchGuardProvider(tc.dom); !ok || p.ID != tc.want {
			t.Fatalf("expected guard match for %q -> %q, got ok=%v p=%+v", tc.dom, tc.want, ok, p)
		}
	}

	// 2. Glob MUST NOT cross dot boundaries or match unrelated googleapis hosts.
	for _, bad := range []string{
		"a.b-aiplatform.googleapis.com",
		"safebrowsing.googleapis.com",
		"android.googleapis.com",
		"optimizationguide-pa.googleapis.com",
	} {
		if res := eng.Match(ProcessMeta{Name: "Chrome"}, bad); res.Matched {
			t.Fatalf("unexpected match for unrelated host %q: %+v", bad, res)
		}
	}

	// 3. Ignored domain ALWAYS overrides MatchProvider & MatchGuardProvider too.
	if _, ok := eng.MatchGuardProvider("oauth2.googleapis.com"); ok {
		t.Fatal("ignored domain oauth2.googleapis.com should be excluded from guard too")
	}

	// 4. Ignored processes (Android Emulator: qemu-system-aarch64, netsimd, emulator) are suppressed!
	for _, noisyProc := range []ProcessMeta{
		{Name: "qemu-system-aarch64"},
		{Name: "netsimd"},
		{Name: "emulator", Path: "/Users/test/Library/Android/sdk/emulator/emulator"},
		{Name: "wrapper", Path: "/opt/android/qemu-system-x86_64"},
	} {
		if res := eng.Match(noisyProc, "us-central1-aiplatform.googleapis.com"); res.Matched {
			t.Fatalf("expected noisy emulator process %+v suppressed, got %+v", noisyProc, res)
		}
	}
}
