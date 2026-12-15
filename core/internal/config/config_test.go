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

func TestDefaultPreloadedProviders(t *testing.T) {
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

	byID := make(map[string]AIProvider, len(cfg.Providers))
	for _, p := range cfg.Providers {
		byID[p.ID] = p
	}
	for _, wantID := range []string{"claude", "openai", "gemini"} {
		p, ok := byID[wantID]
		if !ok || !p.Enabled || !p.GuardEnabled || len(p.Domains) == 0 {
			t.Fatalf("expected enabled built-in provider %q with domains, got %+v", wantID, p)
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
	want.Providers = append(want.Providers, AIProvider{
		ID:           "grok",
		Name:         "xAI Grok",
		Domains:      []string{"*.x.ai", "*.grok.com"},
		Enabled:      true,
		GuardEnabled: true,
		UpstreamAddr: "127.0.0.1:17891",
	})

	if err := Save(path, want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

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

func TestLoadLegacyYAMLAndExampleFile(t *testing.T) {
	// Legacy config without `providers:` should seamlessly inherit DefaultProviders().
	path := filepath.Join(t.TempDir(), "legacy.yaml")
	content := "local_proxy_addr: 127.0.0.1:7897\nprobe_interval_seconds: 45\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load legacy failed: %v", err)
	}
	if cfg.LocalProxyAddr != "127.0.0.1:7897" || cfg.ProbeIntervalSeconds != 45 {
		t.Fatalf("unexpected legacy fields: %+v", cfg)
	}
	if len(cfg.Providers) != 3 {
		t.Fatalf("expected legacy config to inherit 3 default AI providers, got %d", len(cfg.Providers))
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

func TestGuardConfigNormalizationAndRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.yaml")
	cfg := Default()
	cfg.Guard = GuardConfig{
		Enabled:          true,
		ListenPort:       18901,
		UpstreamAddr:     "  127.0.0.1:17890  ",
		AllowedCountries: []string{" us ", "JP", "us", "invalid"},
		FailClosed:       true,
		OnlyAllowedHosts: true,
		SystemProxy:      true,
	}
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !loaded.Guard.Enabled || !loaded.Guard.SystemProxy || loaded.Guard.ListenPort != 18901 || loaded.Guard.UpstreamAddr != "127.0.0.1:17890" {
		t.Fatalf("unexpected loaded GuardConfig: %+v", loaded.Guard)
	}
	wantCC := []string{"US", "JP"}
	if !reflect.DeepEqual(loaded.Guard.AllowedCountries, wantCC) {
		t.Fatalf("AllowedCountries = %v, want %v", loaded.Guard.AllowedCountries, wantCC)
	}
}

func TestSaveCreatesBackupAndRestoreBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	first := Default()
	first.Guard.UpstreamAddr = "127.0.0.1:17890"
	first.Guard.FallbackProxy = ""
	if err := Save(path, first); err != nil {
		t.Fatalf("first Save failed: %v", err)
	}
	if _, err := os.Stat(BackupPath(path)); !os.IsNotExist(err) {
		t.Fatalf("first Save should not create .bak yet")
	}

	second := first
	second.Guard.UpstreamAddr = "127.0.0.1:7897"
	second.Guard.FallbackProxy = "127.0.0.1:17890"
	if err := Save(path, second); err != nil {
		t.Fatalf("second Save failed: %v", err)
	}
	if _, err := os.Stat(BackupPath(path)); err != nil {
		t.Fatalf("expected backup file after second Save: %v", err)
	}

	restored, err := RestoreBackup(path)
	if err != nil {
		t.Fatalf("RestoreBackup failed: %v", err)
	}
	if restored.Guard.UpstreamAddr != "127.0.0.1:17890" || restored.Guard.FallbackProxy != "" {
		t.Fatalf("unexpected restored guard: %+v", restored.Guard)
	}
}
