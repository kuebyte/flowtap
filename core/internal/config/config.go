package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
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

type AIProvider struct {
	ID           string   `yaml:"id" json:"id"`
	Name         string   `yaml:"name" json:"name"`
	Domains      []string `yaml:"domains" json:"domains"`
	Enabled      bool     `yaml:"enabled" json:"enabled"`
	GuardEnabled bool     `yaml:"guard_enabled" json:"guardEnabled"`
	UpstreamAddr string   `yaml:"upstream_addr,omitempty" json:"upstreamAddr,omitempty"`
}

type GuardConfig struct {
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	ListenPort         int      `yaml:"listen_port" json:"listenPort"`
	UpstreamAddr       string   `yaml:"upstream_addr" json:"upstreamAddr"`
	FallbackProxy      string   `yaml:"fallback_proxy,omitempty" json:"fallbackProxy,omitempty"`
	AllowedCountries   []string `yaml:"allowed_countries" json:"allowedCountries"`
	AllowedIPs         []string `yaml:"allowed_ips,omitempty" json:"allowedIps,omitempty"`
	FailClosed         bool     `yaml:"fail_closed" json:"failClosed"`
	StrictFailClosed   bool     `yaml:"strict_fail_closed" json:"strictFailClosed"`
	OnlyAllowedHosts   bool     `yaml:"only_allowed_hosts" json:"onlyAllowedHosts"`
	SystemProxy        bool     `yaml:"system_proxy" json:"systemProxy"`
	IntegrationMode    string   `yaml:"integration_mode,omitempty" json:"integrationMode,omitempty"`
	AITunEnabled       bool     `yaml:"ai_tun_enabled,omitempty" json:"aiTunEnabled,omitempty"`
	ClashTargetNode    string   `yaml:"clash_target_node,omitempty" json:"clashTargetNode,omitempty"`
	KeepBlockingOnQuit bool     `yaml:"keep_blocking_on_quit,omitempty" json:"keepBlockingOnQuit,omitempty"`
}

type Config struct {
	SocketPath           string       `yaml:"socket_path" json:"socketPath"`
	GeoIPPath            string       `yaml:"geoip_path" json:"geoipPath"`
	LocalProxyAddr       string       `yaml:"local_proxy_addr" json:"localProxyAddr"`
	ClashAPIAddr         string       `yaml:"clash_api_addr" json:"clashApiAddr"`
	ClashAPISecret       string       `yaml:"clash_api_secret" json:"clashApiSecret"`
	InterfaceSpec        string       `yaml:"interface_spec" json:"interfaceSpec"`
	ProbeIntervalSeconds int          `yaml:"probe_interval_seconds" json:"probeIntervalSeconds"`
	Guard                GuardConfig  `yaml:"guard" json:"guard"`
	RulesetURL           string       `yaml:"ruleset_url,omitempty" json:"rulesetUrl,omitempty"`
	RulesetVersion       string       `yaml:"ruleset_version,omitempty" json:"rulesetVersion,omitempty"`
	Providers            []AIProvider `yaml:"providers" json:"providers"`
	AppRules             []AppRule    `yaml:"app_rules,omitempty" json:"appRules,omitempty"`
	DomainRules          []DomainRule `yaml:"domain_rules,omitempty" json:"domainRules,omitempty"`
	IgnoredDomains       []DomainRule `yaml:"ignored_domains" json:"ignoredDomains"`
	IgnoredProcesses     []DomainRule `yaml:"ignored_processes" json:"ignoredProcesses"`
}

const (
	defaultSocketPath           = "/var/run/flowtapd.sock"
	defaultInterfaceSpec        = "auto"
	defaultProbeIntervalSeconds = 30
	DefaultGuardListenPort      = 18900
	DefaultRulesetURL           = "https://raw.githubusercontent.com/kuebyte/flowtap/main/rulesets/ai-domains.json"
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

// DefaultRulesetCachePath returns ~/.config/flowtap/ruleset-cache.json.
func DefaultRulesetCachePath() string {
	return filepath.Join(configDir(), "ruleset-cache.json")
}

// RulesetCachePathForConfig resolves ruleset-cache.json alongside cfgPath so root
// LaunchDaemon instances (with unset HOME and read-only "/" cwd) never write relative paths.
func RulesetCachePathForConfig(cfgPath string) string {
	if p := strings.TrimSpace(cfgPath); p != "" {
		return filepath.Join(filepath.Dir(p), "ruleset-cache.json")
	}
	return DefaultRulesetCachePath()
}

// DefaultIgnoredProcesses returns default noisy VM/emulator processes suppressed from monitoring & leak alerts.
func DefaultIgnoredProcesses() []DomainRule {
	return []DomainRule{
		{ID: "ign-proc-1", Pattern: "qemu-system-*", Enabled: true},
		{ID: "ign-proc-2", Pattern: "netsimd", Enabled: true},
		{ID: "ign-proc-3", Pattern: "emulator", Enabled: true},
		{ID: "ign-proc-4", Pattern: "emulator-*", Enabled: true},
	}
}

// DefaultProviders returns the built-in AI vendor provider definitions.
func DefaultProviders() []AIProvider {
	return []AIProvider{
		{
			ID:           "claude",
			Name:         "Claude",
			Domains:      []string{"*.anthropic.com", "*.claude.ai", "*.claude.com", "*.claudeusercontent.com", "statsig.anthropic.com"},
			Enabled:      true,
			GuardEnabled: true,
		},
		{
			ID:           "openai",
			Name:         "OpenAI",
			Domains:      []string{"*.openai.com", "*.chatgpt.com", "*.oaistatic.com", "*.oaiusercontent.com"},
			Enabled:      true,
			GuardEnabled: true,
		},
		{
			ID:   "gemini",
			Name: "Gemini",
			Domains: []string{
				"*.gemini.google.com",
				"aistudio.google.com",
				"generativelanguage.googleapis.com",
				"aiplatform.googleapis.com",
				"aicode.googleapis.com",
				"daily-cloudcode-pa.googleapis.com",
				"cloudcode-pa.googleapis.com",
				"jetski-webchannel.googleapis.com",
				"oauth2.googleapis.com",
			},
			Enabled:      true,
			GuardEnabled: true,
		},
	}
}

// Default returns the default configuration centered around AI providers (Claude, OpenAI, Gemini).
func Default() Config {
	return Config{
		SocketPath:           defaultSocketPath,
		GeoIPPath:            filepath.Join(configDir(), "dbip-country-lite.mmdb"),
		LocalProxyAddr:       "",
		ClashAPIAddr:         "",
		ClashAPISecret:       "",
		InterfaceSpec:        defaultInterfaceSpec,
		ProbeIntervalSeconds: defaultProbeIntervalSeconds,
		Guard: GuardConfig{
			Enabled:            false,
			ListenPort:         DefaultGuardListenPort,
			UpstreamAddr:       "",
			AllowedCountries:   []string{},
			AllowedIPs:         []string{},
			FailClosed:         true,
			StrictFailClosed:   true,
			OnlyAllowedHosts:   false,
			SystemProxy:        false,
			IntegrationMode:    "auto",
			AITunEnabled:       false,
			ClashTargetNode:    "",
			KeepBlockingOnQuit: false,
		},
		RulesetURL:       DefaultRulesetURL,
		Providers:        DefaultProviders(),
		IgnoredDomains:   []DomainRule{},
		IgnoredProcesses: DefaultIgnoredProcesses(),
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
	cfg.Providers = nil
	cfg.IgnoredProcesses = nil
	if len(bytes.TrimSpace(data)) > 0 {
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config %q: %w", path, err)
		}
	}
	if cfg.Providers == nil {
		cfg.Providers = DefaultProviders()
	}
	if cfg.IgnoredProcesses == nil {
		cfg.IgnoredProcesses = DefaultIgnoredProcesses()
	}
	if strings.TrimSpace(cfg.RulesetURL) == "" {
		cfg.RulesetURL = DefaultRulesetURL
	}

	normalize(&cfg)
	return cfg, nil
}

// BackupPath returns the sibling automatic backup path for a config file.
func BackupPath(path string) string {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigPath()
	} else {
		path = expandHome(path)
	}
	return path + ".bak"
}

// Save writes cfg atomically (temp file + rename) to path, creating parent directories.
// If path already exists with different content, the previous file is preserved at path + ".bak".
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

	// Preserve previous file as .bak whenever content changes so rollback always has a clean point.
	if prevBytes, readErr := os.ReadFile(path); readErr == nil && len(prevBytes) > 0 && !bytes.Equal(prevBytes, buf.Bytes()) {
		_ = writeFileAtomic(BackupPath(path), prevBytes, 0o644)
	}

	return writeFileAtomic(path, buf.Bytes(), 0o644)
}

// RestoreBackup loads path + ".bak", validates it, swaps it into place atomically,
// and saves the displaced current file to path + ".bak" so rollback is reversible.
func RestoreBackup(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigPath()
	} else {
		path = expandHome(path)
	}
	bakPath := BackupPath(path)
	if _, err := os.Stat(bakPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, errors.New("未找到可回滚的配置备份（config.yaml.bak）")
		}
		return Config{}, fmt.Errorf("read backup metadata: %w", err)
	}
	restored, err := Load(bakPath)
	if err != nil {
		return Config{}, fmt.Errorf("load backup config: %w", err)
	}
	if err := Save(path, restored); err != nil {
		return Config{}, fmt.Errorf("restore backup config: %w", err)
	}
	return restored, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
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

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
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
	NormalizeGuardConfig(&cfg.Guard)
	cfg.Providers = NormalizeProviders(cfg.Providers)
	if cfg.IgnoredDomains == nil {
		cfg.IgnoredDomains = []DomainRule{}
	}
}

// NormalizeProviders cleans IDs, names, domains, and upstream overrides.
func NormalizeProviders(list []AIProvider) []AIProvider {
	if list == nil {
		return []AIProvider{}
	}
	out := make([]AIProvider, 0, len(list))
	seenID := make(map[string]struct{}, len(list))
	for _, p := range list {
		p.ID = strings.TrimSpace(p.ID)
		p.Name = strings.TrimSpace(p.Name)
		p.UpstreamAddr = strings.TrimSpace(p.UpstreamAddr)
		if p.ID == "" || p.Name == "" {
			continue
		}
		if _, dup := seenID[p.ID]; dup {
			continue
		}
		seenID[p.ID] = struct{}{}

		seenDom := make(map[string]struct{}, len(p.Domains))
		cleanDoms := make([]string, 0, len(p.Domains))
		for _, d := range p.Domains {
			nd := strings.TrimRight(strings.ToLower(strings.TrimSpace(d)), ".")
			if nd == "" {
				continue
			}
			if _, dup := seenDom[nd]; dup {
				continue
			}
			seenDom[nd] = struct{}{}
			cleanDoms = append(cleanDoms, nd)
		}
		p.Domains = cleanDoms
		out = append(out, p)
	}
	return out
}

// NormalizeGuardConfig 规范化监听端口、上游地址、允许国家、精确 IP 与接入模式。
func NormalizeGuardConfig(g *GuardConfig) {
	if g.ListenPort <= 0 || g.ListenPort > 65535 {
		g.ListenPort = DefaultGuardListenPort
	}
	g.UpstreamAddr = strings.TrimSpace(g.UpstreamAddr)
	g.FallbackProxy = strings.TrimSpace(g.FallbackProxy)
	g.ClashTargetNode = strings.TrimSpace(g.ClashTargetNode)

	switch strings.ToLower(strings.TrimSpace(g.IntegrationMode)) {
	case "clash", "pac", "auto":
		g.IntegrationMode = strings.ToLower(strings.TrimSpace(g.IntegrationMode))
	default:
		g.IntegrationMode = "auto"
	}

	seen := make(map[string]struct{}, len(g.AllowedCountries))
	cleaned := make([]string, 0, len(g.AllowedCountries))
	for _, raw := range g.AllowedCountries {
		cc := strings.ToUpper(strings.TrimSpace(raw))
		if len(cc) != 2 {
			continue
		}
		if _, dup := seen[cc]; dup {
			continue
		}
		seen[cc] = struct{}{}
		cleaned = append(cleaned, cc)
	}
	g.AllowedCountries = cleaned

	seenIP := make(map[string]struct{}, len(g.AllowedIPs))
	cleanedIPs := make([]string, 0, len(g.AllowedIPs))
	for _, raw := range g.AllowedIPs {
		s := strings.TrimSpace(raw)
		addr, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		norm := addr.Unmap().String()
		if _, dup := seenIP[norm]; dup {
			continue
		}
		seenIP[norm] = struct{}{}
		cleanedIPs = append(cleanedIPs, norm)
	}
	g.AllowedIPs = cleanedIPs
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
