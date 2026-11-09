package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type AppMatchKind string

const (
	MatchBundlePath     AppMatchKind = "bundlePath"
	MatchCommandKeyword AppMatchKind = "commandKeyword"
	MatchDomainOnly     AppMatchKind = "domainOnly"
)

type AppRule struct {
	ID                 string       `yaml:"id" json:"id"`
	Name               string       `yaml:"name" json:"name"`
	MatchKind          AppMatchKind `yaml:"match_kind" json:"matchKind"`
	Pattern            string       `yaml:"pattern" json:"pattern"`
	IncludeChildren    bool         `yaml:"include_children" json:"includeChildren"`
	OnlyMatchedDomains bool         `yaml:"only_matched_domains" json:"onlyMatchedDomains"`
	Enabled            bool         `yaml:"enabled" json:"enabled"`
}

type DomainRule struct {
	ID      string `yaml:"id" json:"id"`
	Pattern string `yaml:"pattern" json:"pattern"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

type Config struct {
	SocketPath           string       `yaml:"socket_path" json:"socketPath"`
	GeoIPPath            string       `yaml:"geoip_path" json:"geoipPath"`
	LocalProxyAddr       string       `yaml:"local_proxy_addr" json:"localProxyAddr"`
	ClashAPIAddr         string       `yaml:"clash_api_addr" json:"clashApiAddr"`
	ClashAPISecret       string       `yaml:"clash_api_secret" json:"clashApiSecret"`
	InterfaceSpec        string       `yaml:"interface_spec" json:"interfaceSpec"`
	ProbeIntervalSeconds int          `yaml:"probe_interval_seconds" json:"probeIntervalSeconds"`
	AppRules             []AppRule    `yaml:"app_rules" json:"appRules"`
	DomainRules          []DomainRule `yaml:"domain_rules" json:"domainRules"`
	IgnoredDomains       []DomainRule `yaml:"ignored_domains" json:"ignoredDomains"`
}

const (
	defaultSocketPath           = "/var/run/flowtapd.sock"
	defaultInterfaceSpec        = "auto"
	defaultProbeIntervalSeconds = 30
)

func configDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".config", "flowtap")
	}
	return filepath.Join(home, ".config", "flowtap")
}

// DefaultConfigPath returns ~/.config/flowtap/config.yaml.
func DefaultConfigPath() string {
	return filepath.Join(configDir(), "config.yaml")
}

// Default returns the default configuration preloaded with Claude Code CLI,
// Claude.app, Chrome (domain-only), and Claude/Anthropic domains.
func Default() Config {
	return Config{
		SocketPath:           defaultSocketPath,
		GeoIPPath:            filepath.Join(configDir(), "dbip-country-lite.mmdb"),
		LocalProxyAddr:       "",
		ClashAPIAddr:         "",
		ClashAPISecret:       "",
		InterfaceSpec:        defaultInterfaceSpec,
		ProbeIntervalSeconds: defaultProbeIntervalSeconds,
		AppRules: []AppRule{
			{
				ID:              "claude-cli",
				Name:            "Claude Code CLI",
				MatchKind:       MatchCommandKeyword,
				Pattern:         "claude",
				IncludeChildren: true,
				Enabled:         true,
			},
			{
				ID:              "claude-app",
				Name:            "Claude.app",
				MatchKind:       MatchBundlePath,
				Pattern:         "/Applications/Claude.app",
				IncludeChildren: true,
				Enabled:         true,
			},
			{
				ID:                 "chrome",
				Name:               "Chrome（域名命中）",
				MatchKind:          MatchDomainOnly,
				Pattern:            "/Applications/Google Chrome.app",
				IncludeChildren:    false,
				OnlyMatchedDomains: true,
				Enabled:            true,
			},
			{
				ID:                 "antigravity",
				Name:               "Antigravity",
				MatchKind:          MatchBundlePath,
				Pattern:            "/Applications/Antigravity.app",
				IncludeChildren:    true,
				OnlyMatchedDomains: true,
				Enabled:            true,
			},
			{
				ID:                 "codex",
				Name:               "Codex",
				MatchKind:          MatchCommandKeyword,
				Pattern:            "codex",
				IncludeChildren:    true,
				OnlyMatchedDomains: false,
				Enabled:            true,
			},
		},
		DomainRules: []DomainRule{
			{ID: "d1", Pattern: "*.anthropic.com", Enabled: true},
			{ID: "d2", Pattern: "*.claude.ai", Enabled: true},
			{ID: "d3", Pattern: "*.claude.com", Enabled: true},
			{ID: "d4", Pattern: "*.claudeusercontent.com", Enabled: true},
			{ID: "d5", Pattern: "statsig.anthropic.com", Enabled: true},
			{ID: "d6", Pattern: "*.googleapis.com", Enabled: true},
			{ID: "d7", Pattern: "*.openai.com", Enabled: true},
			{ID: "d8", Pattern: "*.chatgpt.com", Enabled: true},
		},
		IgnoredDomains: []DomainRule{},
	}
}

// Load reads configuration from path. If the file does not exist, Default() is
// returned without error.
func Load(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigPath()
	} else {
		path = expandHome(path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Default(), nil
		}
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}

	cfg := Default()
	if len(bytes.TrimSpace(data)) > 0 {
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	normalize(&cfg)
	return cfg, nil
}

// Save writes cfg atomically (temp file + rename) to path, creating parent directories.
func Save(path string, cfg Config) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigPath()
	} else {
		path = expandHome(path)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create config directory %q: %w", dir, err)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		_ = enc.Close()
		return fmt.Errorf("marshal config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("close yaml encoder: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".config-*.yaml.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename config file into place: %w", err)
	}
	cleanup = false
	return nil
}

func normalize(cfg *Config) {
	if strings.TrimSpace(cfg.SocketPath) == "" {
		cfg.SocketPath = defaultSocketPath
	} else {
		cfg.SocketPath = expandHome(cfg.SocketPath)
	}
	if strings.TrimSpace(cfg.GeoIPPath) == "" {
		cfg.GeoIPPath = filepath.Join(configDir(), "dbip-country-lite.mmdb")
	} else {
		cfg.GeoIPPath = expandHome(cfg.GeoIPPath)
	}
	if strings.TrimSpace(cfg.InterfaceSpec) == "" {
		cfg.InterfaceSpec = defaultInterfaceSpec
	}
	if cfg.ProbeIntervalSeconds <= 0 {
		cfg.ProbeIntervalSeconds = defaultProbeIntervalSeconds
	}
	if cfg.AppRules == nil {
		cfg.AppRules = []AppRule{}
	}
	if cfg.DomainRules == nil {
		cfg.DomainRules = []DomainRule{}
	}
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return p
		}
		if p == "~" {
			return home
		}
		return filepath.Join(home, p[2:])
	}
	return p
}
