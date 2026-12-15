package ruleset

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kouxh/flowtap/core/internal/config"
)

//go:embed baseline.json
var baselineRaw []byte

const (
	SupportedSchemaVersion = 1
	DefaultRemoteURL       = "https://raw.githubusercontent.com/kuebyte/flowtap/main/rulesets/ai-domains.json"
	maxRulesetBytes        = 2 * 1024 * 1024
	fetchAttemptTimeout    = 8 * time.Second
)

type ProviderEntry struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

type Ruleset struct {
	SchemaVersion           int             `json:"schemaVersion"`
	Version                 string          `json:"version"`
	UpdatedAt               string          `json:"updatedAt,omitempty"`
	Source                  string          `json:"source,omitempty"`
	GuardrailBlockedDomains []string        `json:"guardrailBlockedDomains,omitempty"`
	DefaultIgnoredProcesses []string        `json:"defaultIgnoredProcesses,omitempty"`
	Providers               []ProviderEntry `json:"providers"`
}

// hardBlockedDomains are never allowed inside curated default provider rules because
// they cause severe false positives (Android Emulator, Chrome updates/SafeBrowsing,
// multi-GB background ML downloads, or shared global SaaS).
var hardBlockedDomains = map[string]struct{}{
	"*.googleapis.com":                        {},
	"googleapis.com":                          {},
	"*.google.com":                            {},
	"google.com":                              {},
	"apis.google.com":                         {},
	"safebrowsing.googleapis.com":             {},
	"update.googleapis.com":                   {},
	"clientservices.googleapis.com":           {},
	"play.googleapis.com":                     {},
	"firebaseinstallations.googleapis.com":    {},
	"firebaselogging-pa.googleapis.com":       {},
	"optimizationguide-pa.googleapis.com":     {},
	"android.googleapis.com":                  {},
	"notifications-pa.googleapis.com":         {},
	"discover-pa.googleapis.com":              {},
	"deviceintegritytokens-pa.googleapis.com": {},
	"remoteprovisioning.googleapis.com":       {},
	"youtubei.googleapis.com":                 {},
	"ai.com":                                  {},
	"*.sentry.io":                             {},
	"sentry.io":                               {},
	"*.stripe.com":                            {},
	"stripe.com":                              {},
	"*.auth0.com":                             {},
	"auth0.com":                               {},
}

// IsBlockedDomain reports whether pattern is blocked by FlowTap's built-in domain safety guardrail
// (e.g. overly broad *.googleapis.com / *.google.com or noisy non-AI SaaS/telemetry endpoints).
func IsBlockedDomain(pattern string) bool {
	np := normalizePattern(pattern)
	if np == "" {
		return false
	}
	if _, ok := hardBlockedDomains[np]; ok {
		return true
	}
	for _, b := range Baseline().GuardrailBlockedDomains {
		if normalizePattern(b) == np {
			return true
		}
	}
	return false
}

// Baseline returns the compiled-in offline AI domain ruleset.
func Baseline() Ruleset {
	var rs Ruleset
	if err := json.Unmarshal(baselineRaw, &rs); err != nil {
		panic(fmt.Sprintf("invalid embedded baseline ruleset: %v", err))
	}
	return rs
}

// Validate checks schema version, structural integrity, and safety guardrails.
func Validate(rs Ruleset) error {
	if rs.SchemaVersion != SupportedSchemaVersion {
		return fmt.Errorf("不支持的规则集 schemaVersion=%d（仅支持 %d）", rs.SchemaVersion, SupportedSchemaVersion)
	}
	if strings.TrimSpace(rs.Version) == "" {
		return errors.New("规则集缺少 version 字段")
	}
	if len(rs.Providers) == 0 {
		return errors.New("规则集 providers 为空")
	}

	blocked := make(map[string]struct{}, len(hardBlockedDomains)+len(rs.GuardrailBlockedDomains))
	for k := range hardBlockedDomains {
		blocked[k] = struct{}{}
	}
	for _, b := range rs.GuardrailBlockedDomains {
		if nb := normalizePattern(b); nb != "" {
			blocked[nb] = struct{}{}
		}
	}

	seenID := make(map[string]struct{}, len(rs.Providers))
	for _, p := range rs.Providers {
		id := strings.ToLower(strings.TrimSpace(p.ID))
		if id == "" || strings.TrimSpace(p.Name) == "" {
			return errors.New("规则集存在空的 provider id 或 name")
		}
		if _, dup := seenID[id]; dup {
			return fmt.Errorf("规则集存在重复 provider id: %s", id)
		}
		seenID[id] = struct{}{}
		if len(p.Domains) == 0 {
			return fmt.Errorf("规则集 provider %q 的 domains 为空", id)
		}
		for _, rawDom := range p.Domains {
			d := normalizePattern(rawDom)
			if d == "" || d == "*" || d == "*.*" {
				return fmt.Errorf("规则集包含非法域名规则: %q", rawDom)
			}
			if _, bad := blocked[d]; bad {
				return fmt.Errorf("安全护栏拦截：规则集 provider %q 含高噪音/过宽域名 %q", id, d)
			}
		}
	}
	return nil
}

// LoadCachedOrBaseline loads a verified cached ruleset when present and newer than (or equal to)
// the bundled baseline; otherwise returns Baseline().
func LoadCachedOrBaseline(cachePath string) Ruleset {
	base := Baseline()
	cachePath = strings.TrimSpace(cachePath)
	if cachePath == "" {
		return base
	}
	data, err := os.ReadFile(cachePath)
	if err != nil {
		return base
	}
	var cached Ruleset
	if err := json.Unmarshal(data, &cached); err != nil {
		return base
	}
	if err := Validate(cached); err != nil {
		return base
	}
	if cached.Version < base.Version {
		return base
	}
	return cached
}

// DefaultProviders builds config.AIProvider defaults from the embedded baseline.
func DefaultProviders() []config.AIProvider {
	base := Baseline()
	out := make([]config.AIProvider, 0, len(base.Providers))
	for _, p := range base.Providers {
		doms := make([]string, len(p.Domains))
		copy(doms, p.Domains)
		out = append(out, config.AIProvider{
			ID:           p.ID,
			Name:         p.Name,
			Domains:      doms,
			Enabled:      true,
			GuardEnabled: true,
		})
	}
	return out
}

// DefaultIgnoredProcesses builds default process exclusions (e.g. Android Emulator binaries).
func DefaultIgnoredProcesses() []config.DomainRule {
	base := Baseline()
	out := make([]config.DomainRule, 0, len(base.DefaultIgnoredProcesses))
	for i, pat := range base.DefaultIgnoredProcesses {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		out = append(out, config.DomainRule{
			ID:      fmt.Sprintf("ign-proc-%d", i+1),
			Pattern: pat,
			Enabled: true,
		})
	}
	return out
}

// GuardrailDomains returns the union of hardcoded guardrail patterns and any extra ones
// declared by the active ruleset.
func GuardrailDomains(rs Ruleset) []string {
	seen := make(map[string]struct{}, len(hardBlockedDomains)+len(rs.GuardrailBlockedDomains))
	out := make([]string, 0, len(hardBlockedDomains)+len(rs.GuardrailBlockedDomains))
	for k := range hardBlockedDomains {
		seen[k] = struct{}{}
		out = append(out, k)
	}
	for _, b := range rs.GuardrailBlockedDomains {
		nb := normalizePattern(b)
		if nb == "" {
			continue
		}
		if _, dup := seen[nb]; dup {
			continue
		}
		seen[nb] = struct{}{}
		out = append(out, nb)
	}
	return out
}

// MergeIntoProviders updates existing providers with curated domains from rs while
// preserving all user custom providers, custom domains, toggles, and upstream overrides,
// respecting user ignoredDomains, and removing any legacy guardrail-blocked broad entries.
func MergeIntoProviders(
	existing []config.AIProvider,
	rs Ruleset,
	ignoredDomains []config.DomainRule,
) (merged []config.AIProvider, addedCount int, removedBlocked int) {
	ignoredSet := make(map[string]struct{}, len(ignoredDomains))
	for _, ign := range ignoredDomains {
		if !ign.Enabled {
			continue
		}
		if n := normalizePattern(ign.Pattern); n != "" {
			ignoredSet[n] = struct{}{}
		}
	}

	blockedSet := make(map[string]struct{}, len(hardBlockedDomains)+len(rs.GuardrailBlockedDomains))
	for k := range hardBlockedDomains {
		blockedSet[k] = struct{}{}
	}
	for _, b := range rs.GuardrailBlockedDomains {
		if n := normalizePattern(b); n != "" {
			blockedSet[n] = struct{}{}
		}
	}

	rsByID := make(map[string]ProviderEntry, len(rs.Providers))
	for _, p := range rs.Providers {
		rsByID[strings.ToLower(strings.TrimSpace(p.ID))] = p
	}

	out := make([]config.AIProvider, 0, len(existing))
	seenProv := make(map[string]struct{}, len(existing))
	for _, p := range existing {
		cp := p
		id := strings.ToLower(strings.TrimSpace(p.ID))
		seenProv[id] = struct{}{}

		rsEntry, hasUpstream := rsByID[id]
		doms := make([]string, 0, len(p.Domains)+len(rsEntry.Domains))
		seenDom := make(map[string]struct{}, len(p.Domains)+len(rsEntry.Domains))
		for _, raw := range p.Domains {
			n := normalizePattern(raw)
			if n == "" {
				continue
			}
			// Remove legacy over-broad entries (e.g. *.googleapis.com) from built-in upstream providers.
			if hasUpstream {
				if _, bad := blockedSet[n]; bad {
					removedBlocked++
					continue
				}
			}
			if _, dup := seenDom[n]; dup {
				continue
			}
			seenDom[n] = struct{}{}
			doms = append(doms, n)
		}

		if hasUpstream {
			for _, raw := range rsEntry.Domains {
				n := normalizePattern(raw)
				if n == "" {
					continue
				}
				if _, ign := ignoredSet[n]; ign {
					continue
				}
				if _, dup := seenDom[n]; dup {
					continue
				}
				seenDom[n] = struct{}{}
				doms = append(doms, n)
				addedCount++
			}
		}

		cp.Domains = doms
		out = append(out, cp)
	}

	// If existing was empty, seed all baseline providers.
	if len(out) == 0 {
		for _, p := range rs.Providers {
			doms := make([]string, 0, len(p.Domains))
			for _, raw := range p.Domains {
				n := normalizePattern(raw)
				if n == "" {
					continue
				}
				if _, ign := ignoredSet[n]; ign {
					continue
				}
				doms = append(doms, n)
				addedCount++
			}
			out = append(out, config.AIProvider{
				ID:           p.ID,
				Name:         p.Name,
				Domains:      doms,
				Enabled:      true,
				GuardEnabled: true,
			})
		}
	}

	return config.NormalizeProviders(out), addedCount, removedBlocked
}

// FetchRemote downloads a remote ai-domains.json (trying direct first, then any configured
// local proxies if direct fails), validates guardrails, and atomically persists to cachePath.
func FetchRemote(ctx context.Context, rawURL string, proxyAddrs []string, cachePath string) (Ruleset, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		rawURL = DefaultRemoteURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return Ruleset{}, fmt.Errorf("无效规则集地址: %q", rawURL)
	}

	attempts := []string{""}
	seenProxy := map[string]struct{}{"": {}}
	for _, p := range proxyAddrs {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, dup := seenProxy[p]; dup {
			continue
		}
		seenProxy[p] = struct{}{}
		attempts = append(attempts, p)
	}

	var body []byte
	var lastErr error
	for _, pAddr := range attempts {
		attemptCtx, cancel := context.WithTimeout(ctx, fetchAttemptTimeout)
		data, err := fetchOnce(attemptCtx, rawURL, pAddr)
		cancel()
		if err == nil {
			body = data
			lastErr = nil
			break
		}
		lastErr = err
	}
	if lastErr != nil {
		return Ruleset{}, fmt.Errorf("拉取远程规则集失败：%w", lastErr)
	}

	var rs Ruleset
	if err := json.Unmarshal(body, &rs); err != nil {
		return Ruleset{}, fmt.Errorf("解析规则集 JSON 失败：%w", err)
	}
	if err := Validate(rs); err != nil {
		return Ruleset{}, err
	}
	if rs.Source == "" {
		rs.Source = rawURL
	}

	if strings.TrimSpace(cachePath) != "" {
		if err := writeAtomicJSON(cachePath, rs); err != nil {
			return Ruleset{}, err
		}
	}
	return rs, nil
}

func fetchOnce(ctx context.Context, rawURL, proxyAddr string) ([]byte, error) {
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
		TLSHandshakeTimeout: 4 * time.Second,
		DisableKeepAlives:   true,
	}
	if proxyAddr != "" {
		rawProxy := proxyAddr
		if !strings.Contains(rawProxy, "://") {
			rawProxy = "http://" + rawProxy
		}
		if pu, err := url.Parse(rawProxy); err == nil && (pu.Scheme == "http" || pu.Scheme == "https") {
			tr.Proxy = http.ProxyURL(pu)
		} else {
			return nil, fmt.Errorf("不支持的代理格式 %q", proxyAddr)
		}
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "flowtapd/ruleset-updater")
	req.Header.Set("Accept", "application/json")

	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRulesetBytes))
	if err != nil {
		return nil, err
	}
	return data, nil
}

func writeAtomicJSON(path string, rs Ruleset) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create ruleset cache dir: %w", err)
	}
	data, err := json.MarshalIndent(rs, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write ruleset temp file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit ruleset cache: %w", err)
	}
	return nil
}

func normalizePattern(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimRight(s, ".")
	return s
}
