package rules

import (
	"path/filepath"
	"regexp"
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
	wildcard bool   // leading "*." suffix match
	suffix   string
	globRe   *regexp.Regexp // prefix/mid glob match (e.g. "*-aiplatform.googleapis.com")
}

type compiledPattern struct {
	pattern  string
	wildcard bool
	suffix   string
	globRe   *regexp.Regexp
}

type Engine struct {
	mu               sync.RWMutex
	providers        []config.AIProvider
	ignoredDomains   []config.DomainRule
	ignoredProcesses []config.DomainRule

	exactDomains    []compiledProviderDomain
	wildcardDomains []compiledProviderDomain // sorted longest suffix first
	globDomains     []compiledProviderDomain // prefix/mid wildcards, sorted longest pattern first

	exactIgnored     []compiledPattern
	wildcardIgnored  []compiledPattern
	globIgnored      []compiledPattern
	ignoredProcRules []compiledPattern
}

func NewProviderEngine(providers []config.AIProvider, ignoredDomains []config.DomainRule) *Engine {
	e := &Engine{}
	e.UpdateRules(providers, ignoredDomains, nil)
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

// UpdateProviders updates providers & ignoredDomains while keeping existing ignoredProcesses intact.
func (e *Engine) UpdateProviders(providers []config.AIProvider, ignoredDomains []config.DomainRule) {
	e.mu.RLock()
	curProcs := make([]config.DomainRule, len(e.ignoredProcesses))
	copy(curProcs, e.ignoredProcesses)
	e.mu.RUnlock()
	e.UpdateRules(providers, ignoredDomains, curProcs)
}

// UpdateRules atomically replaces providers, ignoredDomains, and ignoredProcesses.
func (e *Engine) UpdateRules(providers []config.AIProvider, ignoredDomains, ignoredProcesses []config.DomainRule) {
	provCopy := config.NormalizeProviders(providers)
	ignCopy := make([]config.DomainRule, len(ignoredDomains))
	copy(ignCopy, ignoredDomains)
	procCopy := make([]config.DomainRule, len(ignoredProcesses))
	copy(procCopy, ignoredProcesses)

	var exact, wildcard, globs []compiledProviderDomain
	for _, p := range provCopy {
		if !p.Enabled {
			continue
		}
		for _, raw := range p.Domains {
			norm := normalizeDomain(raw)
			if norm == "" {
				continue
			}
			if isSuffixWildcard(norm) {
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
			} else if strings.Contains(norm, "*") {
				if re := compileDomainGlob(norm); re != nil {
					globs = append(globs, compiledProviderDomain{
						provider: p,
						pattern:  norm,
						globRe:   re,
					})
				}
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
	sort.SliceStable(globs, func(i, j int) bool {
		return len(globs[i].pattern) > len(globs[j].pattern)
	})

	exactIgn, wildcardIgn, globIgn := compileIgnoredDomains(ignCopy)
	procIgn := compileIgnoredProcesses(procCopy)

	e.mu.Lock()
	e.providers = provCopy
	e.ignoredDomains = ignCopy
	e.ignoredProcesses = procCopy
	e.exactDomains = exact
	e.wildcardDomains = wildcard
	e.globDomains = globs
	e.exactIgnored = exactIgn
	e.wildcardIgnored = wildcardIgn
	e.globIgnored = globIgn
	e.ignoredProcRules = procIgn
	e.mu.Unlock()
}

func isSuffixWildcard(norm string) bool {
	if !strings.HasPrefix(norm, "*.") {
		return false
	}
	rest := strings.TrimPrefix(norm, "*.")
	return rest != "" && !strings.Contains(rest, "*")
}

// compileDomainGlob converts a domain glob (e.g. "*-aiplatform.googleapis.com",
// "aiplatform.*.rep.googleapis.com", "chatgpt-async-webps-prod-*.webpubsub.azure.com")
// into an anchored label-safe regexp where each '*' matches [a-z0-9-]+ (never crossing dots).
func compileDomainGlob(norm string) *regexp.Regexp {
	parts := strings.Split(norm, "*")
	var sb strings.Builder
	sb.WriteString("^")
	for i, part := range parts {
		if i > 0 {
			sb.WriteString("[a-z0-9-]+")
		}
		sb.WriteString(regexp.QuoteMeta(part))
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		return nil
	}
	return re
}

func compileProcessGlob(norm string) *regexp.Regexp {
	parts := strings.Split(norm, "*")
	var sb strings.Builder
	sb.WriteString("^")
	for i, part := range parts {
		if i > 0 {
			sb.WriteString(".*")
		}
		sb.WriteString(regexp.QuoteMeta(part))
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		return nil
	}
	return re
}

func compileIgnoredDomains(list []config.DomainRule) (exact, wildcard, globs []compiledPattern) {
	for _, dr := range list {
		if !dr.Enabled {
			continue
		}
		norm := normalizeDomain(dr.Pattern)
		if norm == "" {
			continue
		}
		if isSuffixWildcard(norm) {
			suffix := strings.TrimPrefix(norm, "*.")
			wildcard = append(wildcard, compiledPattern{pattern: norm, wildcard: true, suffix: suffix})
		} else if strings.Contains(norm, "*") {
			if re := compileDomainGlob(norm); re != nil {
				globs = append(globs, compiledPattern{pattern: norm, globRe: re})
			}
		} else {
			exact = append(exact, compiledPattern{pattern: norm})
		}
	}
	return exact, wildcard, globs
}

func compileIgnoredProcesses(list []config.DomainRule) []compiledPattern {
	out := make([]compiledPattern, 0, len(list))
	for _, pr := range list {
		if !pr.Enabled {
			continue
		}
		norm := strings.ToLower(strings.TrimSpace(pr.Pattern))
		if norm == "" {
			continue
		}
		if strings.Contains(norm, "*") {
			if re := compileProcessGlob(norm); re != nil {
				out = append(out, compiledPattern{pattern: norm, globRe: re})
			}
		} else {
			out = append(out, compiledPattern{pattern: norm})
		}
	}
	return out
}

func (e *Engine) SnapshotProviders() ([]config.AIProvider, []config.DomainRule) {
	provs, ignDom, _ := e.SnapshotAll()
	return provs, ignDom
}

func (e *Engine) SnapshotAll() ([]config.AIProvider, []config.DomainRule, []config.DomainRule) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	provs := make([]config.AIProvider, len(e.providers))
	for i, p := range e.providers {
		cp := p
		cp.Domains = append([]string(nil), p.Domains...)
		provs[i] = cp
	}
	ignDom := make([]config.DomainRule, len(e.ignoredDomains))
	copy(ignDom, e.ignoredDomains)
	ignProc := make([]config.DomainRule, len(e.ignoredProcesses))
	copy(ignProc, e.ignoredProcesses)
	return provs, ignDom, ignProc
}

func (e *Engine) IsIgnoredDomain(domain string) bool {
	norm := normalizeDomain(domain)
	if norm == "" {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return matchIgnoredDomain(norm, e.exactIgnored, e.wildcardIgnored, e.globIgnored)
}

// IsIgnoredProcess returns true when the process name or binary basename matches an enabled
// process-exclusion rule (e.g. Android Emulator "qemu-system-*", "netsimd", "emulator").
func (e *Engine) IsIgnoredProcess(meta ProcessMeta) bool {
	e.mu.RLock()
	rules := e.ignoredProcRules
	e.mu.RUnlock()
	if len(rules) == 0 {
		return false
	}

	candidates := make([]string, 0, 2)
	if n := strings.ToLower(strings.TrimSpace(meta.Name)); n != "" {
		candidates = append(candidates, n)
	}
	if p := strings.TrimSpace(meta.Path); p != "" {
		base := strings.ToLower(filepath.Base(p))
		if base != "" && base != "." && base != "/" {
			candidates = append(candidates, base)
		}
	}
	if len(candidates) == 0 {
		return false
	}

	for _, c := range candidates {
		for i := range rules {
			r := &rules[i]
			if r.globRe != nil {
				if r.globRe.MatchString(c) {
					return true
				}
			} else if c == r.pattern {
				return true
			}
		}
	}
	return false
}

func (e *Engine) MatchesMonitoredDomain(domain string) bool {
	_, ok := e.MatchProvider(domain)
	return ok
}

// MatchProvider finds the enabled AIProvider responsible for domain (user ignoredDomains always win).
func (e *Engine) MatchProvider(domain string) (config.AIProvider, bool) {
	norm := normalizeDomain(domain)
	if norm == "" {
		return config.AIProvider{}, false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if matchIgnoredDomain(norm, e.exactIgnored, e.wildcardIgnored, e.globIgnored) {
		return config.AIProvider{}, false
	}
	if hit := matchCompiledProvider(norm, e.exactDomains, e.wildcardDomains, e.globDomains); hit != nil {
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

// Match classifies a network connection by AI Provider domain unless suppressed by ignoredProcesses
// or ignoredDomains.
func (e *Engine) Match(proc ProcessMeta, domain string) MatchResult {
	norm := normalizeDomain(domain)
	if norm == "" {
		return MatchResult{}
	}
	if e.IsIgnoredProcess(proc) {
		return MatchResult{}
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if matchIgnoredDomain(norm, e.exactIgnored, e.wildcardIgnored, e.globIgnored) {
		return MatchResult{}
	}

	hit := matchCompiledProvider(norm, e.exactDomains, e.wildcardDomains, e.globDomains)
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

func matchCompiledProvider(normDom string, exact, wildcard, globs []compiledProviderDomain) *compiledProviderDomain {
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
	for i := range globs {
		if globs[i].globRe != nil && globs[i].globRe.MatchString(normDom) {
			return &globs[i]
		}
	}
	return nil
}

func matchIgnoredDomain(normDom string, exact, wildcard, globs []compiledPattern) bool {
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
	for i := range globs {
		if globs[i].globRe != nil && globs[i].globRe.MatchString(normDom) {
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
