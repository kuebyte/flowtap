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
