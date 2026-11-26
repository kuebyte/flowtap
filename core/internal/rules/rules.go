package rules

import (
	"sort"
	"strings"
	"sync"

	"github.com/kouxh/flowtap/core/internal/config"
)

type AncestorMeta struct {
	PID         int32
	Name        string
	Path        string
	CommandLine string
}

type ProcessMeta struct {
	PID         int32
	Name        string
	Path        string
	CommandLine string
	Ancestors   []AncestorMeta
}

type MatchResult struct {
	Matched    bool
	AppRuleID  string // AI Provider ID (e.g. "claude", "openai", "gemini")
	ProviderID string // Alias of AppRuleID for clarity
	Reason     string // "provider:<id>:<pattern>"
}

type compiledProviderDomain struct {
	provider config.AIProvider
	pattern  string // normalized lowercase without trailing dot
	wildcard bool
	suffix   string
}

type compiledIgnoredDomain struct {
	pattern  string
	wildcard bool
	suffix   string
}

type Engine struct {
	mu             sync.RWMutex
	providers      []config.AIProvider
	ignoredDomains []config.DomainRule

	exactDomains    []compiledProviderDomain
	wildcardDomains []compiledProviderDomain // sorted longest suffix first
	exactIgnored    []compiledIgnoredDomain
	wildcardIgnored []compiledIgnoredDomain
}

func NewProviderEngine(providers []config.AIProvider, ignoredDomains []config.DomainRule) *Engine {
	e := &Engine{}
	e.UpdateProviders(providers, ignoredDomains)
	return e
}

// NewEngine builds an Engine from AI providers or (for legacy callers/tests) converts domain rules into a default provider.
func NewEngine(appRules []config.AppRule, domainRules []config.DomainRule) *Engine {
	if len(domainRules) > 0 {
		doms := make([]string, 0, len(domainRules))
		for _, d := range domainRules {
			if d.Enabled {
				doms = append(doms, d.Pattern)
			}
		}
		return NewProviderEngine([]config.AIProvider{{
			ID:           "default",
			Name:         "Default",
			Domains:      doms,
			Enabled:      true,
			GuardEnabled: true,
		}}, nil)
	}
	return NewProviderEngine(config.DefaultProviders(), nil)
}

func (e *Engine) UpdateProviders(providers []config.AIProvider, ignoredDomains []config.DomainRule) {
	provCopy := config.NormalizeProviders(providers)
	ignCopy := make([]config.DomainRule, len(ignoredDomains))
	copy(ignCopy, ignoredDomains)

	var exact, wildcard []compiledProviderDomain
	for _, p := range provCopy {
		if !p.Enabled {
			continue
		}
		for _, raw := range p.Domains {
			norm := normalizeDomain(raw)
			if norm == "" {
				continue
			}
			if strings.HasPrefix(norm, "*.") {
				suffix := strings.TrimPrefix(norm, "*.")
				if suffix == "" {
					continue
				}
				wildcard = append(wildcard, compiledProviderDomain{
					provider: p,
					pattern:  norm,
					wildcard: true,
					suffix:   suffix,
				})
			} else {
				exact = append(exact, compiledProviderDomain{
					provider: p,
					pattern:  norm,
				})
			}
		}
	}
	// Prefer more specific wildcards (e.g. *.gemini.google.com before *.google.com).
	sort.SliceStable(wildcard, func(i, j int) bool {
		return len(wildcard[i].suffix) > len(wildcard[j].suffix)
	})

	exactIgn, wildcardIgn := compileIgnored(ignCopy)

	e.mu.Lock()
	e.providers = provCopy
	e.ignoredDomains = ignCopy
	e.exactDomains = exact
	e.wildcardDomains = wildcard
	e.exactIgnored = exactIgn
	e.wildcardIgnored = wildcardIgn
	e.mu.Unlock()
}

func compileIgnored(list []config.DomainRule) (exact []compiledIgnoredDomain, wildcard []compiledIgnoredDomain) {
	for _, dr := range list {
		if !dr.Enabled {
			continue
		}
		norm := normalizeDomain(dr.Pattern)
		if norm == "" {
			continue
		}
		if strings.HasPrefix(norm, "*.") {
			suffix := strings.TrimPrefix(norm, "*.")
			if suffix == "" {
				continue
			}
			wildcard = append(wildcard, compiledIgnoredDomain{pattern: norm, wildcard: true, suffix: suffix})
		} else {
			exact = append(exact, compiledIgnoredDomain{pattern: norm})
		}
	}
	return exact, wildcard
}

func (e *Engine) SnapshotProviders() ([]config.AIProvider, []config.DomainRule) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	provs := make([]config.AIProvider, len(e.providers))
	for i, p := range e.providers {
		cp := p
		cp.Domains = append([]string(nil), p.Domains...)
		provs[i] = cp
	}
	ign := make([]config.DomainRule, len(e.ignoredDomains))
	copy(ign, e.ignoredDomains)
	return provs, ign
}

func (e *Engine) IsIgnoredDomain(domain string) bool {
	norm := normalizeDomain(domain)
	if norm == "" {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return matchIgnored(norm, e.exactIgnored, e.wildcardIgnored)
}

func (e *Engine) MatchesMonitoredDomain(domain string) bool {
	_, ok := e.MatchProvider(domain)
	return ok
}

// MatchProvider finds the enabled AIProvider responsible for domain (ignoring process identity).
func (e *Engine) MatchProvider(domain string) (config.AIProvider, bool) {
	norm := normalizeDomain(domain)
	if norm == "" {
		return config.AIProvider{}, false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if hit := matchCompiledProvider(norm, e.exactDomains, e.wildcardDomains); hit != nil {
		return hit.provider, true
	}
	return config.AIProvider{}, false
}

// MatchGuardProvider returns the AIProvider if domain matches an enabled provider with GuardEnabled=true.
func (e *Engine) MatchGuardProvider(domain string) (config.AIProvider, bool) {
	p, ok := e.MatchProvider(domain)
	if !ok || !p.GuardEnabled {
		return config.AIProvider{}, false
	}
	return p, true
}

// Match classifies a network connection by AI Provider domain regardless of client process
// (pi, codex, claude, Chrome, Antigravity, Python, curl, etc.).
func (e *Engine) Match(_ ProcessMeta, domain string) MatchResult {
	norm := normalizeDomain(domain)
	if norm == "" {
		return MatchResult{}
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if matchIgnored(norm, e.exactIgnored, e.wildcardIgnored) {
		return MatchResult{}
	}

	hit := matchCompiledProvider(norm, e.exactDomains, e.wildcardDomains)
	if hit == nil {
		return MatchResult{}
	}
	return MatchResult{
		Matched:    true,
		AppRuleID:  hit.provider.ID,
		ProviderID: hit.provider.ID,
		Reason:     "provider:" + hit.provider.ID + ":" + hit.pattern,
	}
}

func matchCompiledProvider(normDom string, exact, wildcard []compiledProviderDomain) *compiledProviderDomain {
	for i := range exact {
		if normDom == exact[i].pattern {
			return &exact[i]
		}
	}
	for i := range wildcard {
		dr := &wildcard[i]
		if normDom == dr.suffix || strings.HasSuffix(normDom, "."+dr.suffix) {
			return dr
		}
	}
	return nil
}

func matchIgnored(normDom string, exact, wildcard []compiledIgnoredDomain) bool {
	for i := range exact {
		if normDom == exact[i].pattern {
			return true
		}
	}
	for i := range wildcard {
		dr := &wildcard[i]
		if normDom == dr.suffix || strings.HasSuffix(normDom, "."+dr.suffix) {
			return true
		}
	}
	return false
}

func normalizeDomain(d string) string {
	d = strings.TrimSpace(d)
	d = strings.ToLower(d)
	d = strings.TrimRight(d, ".")
	return d
}
