package ruleset

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kouxh/flowtap/core/internal/config"
)

func TestBaselineValidAndMatchesRepoFile(t *testing.T) {
	base := Baseline()
	if err := Validate(base); err != nil {
		t.Fatalf("embedded baseline failed validation: %v", err)
	}
	if len(base.Providers) < 3 {
		t.Fatalf("expected at least 3 baseline providers, got %d", len(base.Providers))
	}
	if len(base.DefaultIgnoredProcesses) == 0 {
		t.Fatal("expected default ignored processes (Android emulator binaries)")
	}

	repoPath := filepath.Join("..", "..", "..", "rulesets", "ai-domains.json")
	repoBytes, err := os.ReadFile(repoPath)
	if err != nil {
		t.Fatalf("read repo ruleset %s: %v", repoPath, err)
	}
	if !bytes.Equal(bytes.TrimSpace(baselineRaw), bytes.TrimSpace(repoBytes)) {
		t.Fatalf("embedded baseline.json drifted from %s — keep them byte-identical", repoPath)
	}
}

func TestValidateRejectsGuardrailBlockedDomains(t *testing.T) {
	dangerous := []string{
		"*.googleapis.com",
		"*.google.com",
		"apis.google.com",
		"safebrowsing.googleapis.com",
		"optimizationguide-pa.googleapis.com",
		"play.googleapis.com",
		"ai.com",
		"*.sentry.io",
		"*.stripe.com",
	}
	for _, bad := range dangerous {
		rs := Baseline()
		rs.Providers[0].Domains = append([]string{bad}, rs.Providers[0].Domains...)
		if err := Validate(rs); err == nil {
			t.Fatalf("expected Validate to reject dangerous domain %q", bad)
		}
	}
}

func TestMergeIntoProvidersPreservesUserCustomizationsAndRespectsIgnored(t *testing.T) {
	base := Baseline()
	existing := []config.AIProvider{
		{
			ID:           "gemini",
			Name:         "Gemini",
			Domains:      []string{"*.gemini.google.com", "*.googleapis.com", "custom-gemini.example.com"},
			Enabled:      true,
			GuardEnabled: true,
			UpstreamAddr: "127.0.0.1:17890",
		},
		{
			ID:           "custom-deepseek",
			Name:         "DeepSeek",
			Domains:      []string{"*.deepseek.com"},
			Enabled:      true,
			GuardEnabled: false,
		},
	}
	ignored := []config.DomainRule{
		{ID: "i1", Pattern: "oauth2.googleapis.com", Enabled: true},
	}

	merged, added, removed := MergeIntoProviders(existing, base, ignored)
	if removed != 1 {
		t.Fatalf("expected 1 legacy broad domain (*.googleapis.com) removed, got %d", removed)
	}
	if added == 0 {
		t.Fatal("expected new curated gemini domains to be merged")
	}
	if len(merged) != 2 {
		t.Fatalf("expected 2 providers preserved, got %d", len(merged))
	}

	gem := merged[0]
	if gem.UpstreamAddr != "127.0.0.1:17890" {
		t.Fatalf("lost custom UpstreamAddr: %q", gem.UpstreamAddr)
	}
	var hasCustom, hasWildcardGoogle, hasIgnoredOAuth, hasPrefixAIPlatform bool
	for _, d := range gem.Domains {
		switch d {
		case "custom-gemini.example.com":
			hasCustom = true
		case "*.googleapis.com":
			hasWildcardGoogle = true
		case "oauth2.googleapis.com":
			hasIgnoredOAuth = true
		case "*-aiplatform.googleapis.com":
			hasPrefixAIPlatform = true
		}
	}
	if !hasCustom {
		t.Fatal("lost user custom domain")
	}
	if hasWildcardGoogle {
		t.Fatal("legacy *.googleapis.com was not stripped")
	}
	if hasIgnoredOAuth {
		t.Fatal("user-ignored oauth2.googleapis.com should not be re-added")
	}
	if !hasPrefixAIPlatform {
		t.Fatal("expected *-aiplatform.googleapis.com merged from curated ruleset")
	}
	if merged[1].ID != "custom-deepseek" || merged[1].GuardEnabled {
		t.Fatalf("custom provider mutated: %+v", merged[1])
	}
}

func TestFetchRemoteValidatesAndCachesAtomically(t *testing.T) {
	goodRS := Baseline()
	goodRS.Version = "2099.01.01.1"
	goodBytes, _ := json.Marshal(goodRS)

	badRS := Baseline()
	badRS.Providers[0].Domains = append(badRS.Providers[0].Domains, "*.googleapis.com")
	badBytes, _ := json.Marshal(badRS)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/bad.json") {
			_, _ = w.Write(badBytes)
			return
		}
		_, _ = w.Write(goodBytes)
	}))
	defer srv.Close()

	cachePath := filepath.Join(t.TempDir(), "ruleset-cache.json")

	// Bad ruleset MUST be rejected and NOT overwrite cache.
	if _, err := FetchRemote(context.Background(), srv.URL+"/bad.json", nil, cachePath); err == nil {
		t.Fatal("expected guardrail error for bad remote ruleset")
	}
	if _, err := os.Stat(cachePath); err == nil {
		t.Fatal("cache file should not exist after failed validation")
	}

	// Valid ruleset succeeds and persists atomically.
	got, err := FetchRemote(context.Background(), srv.URL+"/good.json", nil, cachePath)
	if err != nil {
		t.Fatalf("FetchRemote failed: %v", err)
	}
	if got.Version != "2099.01.01.1" {
		t.Fatalf("unexpected version: %q", got.Version)
	}

	loaded := LoadCachedOrBaseline(cachePath)
	if loaded.Version != "2099.01.01.1" {
		t.Fatalf("LoadCachedOrBaseline did not load newer cache: %q", loaded.Version)
	}
}
