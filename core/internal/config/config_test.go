package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDefaultConfigPath(t *testing.T) {
	p := DefaultConfigPath()
	if !strings.HasSuffix(p, filepath.Join(".config", "flowtap", "config.yaml")) {
		t.Fatalf("unexpected DefaultConfigPath: %q", p)
	}
}

func TestDefaultPreloadedRules(t *testing.T) {
	cfg := Default()
	if cfg.SocketPath == "" {
		t.Fatal("expected non-empty SocketPath")
	}
	if cfg.GeoIPPath == "" {
		t.Fatal("expected non-empty GeoIPPath")
	}
	if cfg.ProbeIntervalSeconds <= 0 {
		t.Fatalf("expected positive ProbeIntervalSeconds, got %d", cfg.ProbeIntervalSeconds)
	}

	var hasClaudeCLI, hasClaudeApp bool
	for _, r := range cfg.AppRules {
		if r.ID == "claude-cli" && r.MatchKind == MatchCommandKeyword && r.Enabled {
			hasClaudeCLI = true
		}
		if r.ID == "claude-app" && r.MatchKind == MatchBundlePath && r.Enabled {
			hasClaudeApp = true
		}
	}
	if !hasClaudeCLI || !hasClaudeApp {
		t.Fatalf("expected claude-cli and claude-app rules in Default(), got %+v", cfg.AppRules)
	}

	wantDomains := []string{
		"*.anthropic.com",
		"*.claude.ai",
		"*.claude.com",
		"*.claudeusercontent.com",
		"statsig.anthropic.com",
	}
	gotDomains := make(map[string]bool, len(cfg.DomainRules))
	for _, d := range cfg.DomainRules {
		if d.Enabled {
			gotDomains[d.Pattern] = true
		}
	}
	for _, wd := range wantDomains {
		if !gotDomains[wd] {
			t.Errorf("missing default domain rule %q", wd)
		}
	}
}

func TestLoadNonExistentReturnsDefault(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist", "config.yaml")
	cfg, err := Load(missing)
	if err != nil {
		t.Fatalf("expected nil error for non-existent config, got %v", err)
	}
	want := Default()
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("expected Default() config;\ngot:  %+v\nwant: %+v", cfg, want)
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "flowtap", "config.yaml")

	want := Default()
	want.SocketPath = filepath.Join(dir, "flowtapd.sock")
	want.GeoIPPath = filepath.Join(dir, "geoip.mmdb")
	want.LocalProxyAddr = "127.0.0.1:7890"
	want.ClashAPIAddr = "http://127.0.0.1:9090"
	want.ClashAPISecret = "super-secret"
	want.InterfaceSpec = "en0,utun4"
	want.ProbeIntervalSeconds = 15
	want.AppRules = append(want.AppRules, AppRule{
		ID:              "cursor",
		Name:            "Cursor",
		MatchKind:       MatchBundlePath,
		Pattern:         "/Applications/Cursor.app",
		IncludeChildren: true,
		Enabled:         false,
	})

	if err := Save(path, want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Ensure no leftover temp files in directory.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.yaml" {
		t.Fatalf("expected only config.yaml after atomic save, found %v", entries)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func TestLoadPartialYAMLAndExampleFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "partial.yaml")
	content := "local_proxy_addr: 127.0.0.1:7897\nprobe_interval_seconds: 45\napp_rules: []\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load partial failed: %v", err)
	}
	if cfg.LocalProxyAddr != "127.0.0.1:7897" {
		t.Errorf("got LocalProxyAddr=%q, want 127.0.0.1:7897", cfg.LocalProxyAddr)
	}
	if cfg.ProbeIntervalSeconds != 45 {
		t.Errorf("got ProbeIntervalSeconds=%d, want 45", cfg.ProbeIntervalSeconds)
	}
	if len(cfg.AppRules) != 0 {
		t.Errorf("expected explicit empty app_rules, got %+v", cfg.AppRules)
	}
	if len(cfg.DomainRules) == 0 {
		t.Errorf("expected omitted domain_rules to inherit defaults")
	}

	// Verify configs/config.example.yaml parses cleanly and matches Default().
	examplePath := filepath.Join("..", "..", "..", "configs", "config.example.yaml")
	exampleCfg, err := Load(examplePath)
	if err != nil {
		t.Fatalf("Load config.example.yaml failed: %v", err)
	}
	if !reflect.DeepEqual(exampleCfg, Default()) {
		t.Fatalf("config.example.yaml does not match Default():\ngot:  %+v\nwant: %+v", exampleCfg, Default())
	}
}

func TestLoadInvalidYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(path, []byte(":::not: [valid yaml"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for invalid YAML")
	}
}
