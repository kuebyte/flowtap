package rules

import (
	"path/filepath"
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
	Matched   bool
	AppRuleID string // matched rule ID, or "domain:<lowerProcName>" for domain-only hit on an unconfigured app
	Reason    string // "app:bundlePath" | "app:commandKeyword" | "app:ancestor" | "domain:<pattern>"
}

type compiledAppRule struct {
	rule       config.AppRule
	patternLow string
	bundleBase string // lowercase bundle name without ".app", when pattern is a path
}

type compiledDomainRule struct {
	rule     config.DomainRule
	pattern  string // normalized lowercase without trailing dot
	wildcard bool
	suffix   string // for wildcard "*.example.com", suffix is "example.com"
}

type Engine struct {
	mu             sync.RWMutex
	appRules       []config.AppRule
	domainRules    []config.DomainRule
	ignoredDomains []config.DomainRule

	bundleRules     []compiledAppRule
	keywordRules    []compiledAppRule
	domainOnlyRules []compiledAppRule
	exactDomains    []compiledDomainRule
	wildcardDomains []compiledDomainRule
	exactIgnored    []compiledDomainRule
	wildcardIgnored []compiledDomainRule
}

func NewEngine(appRules []config.AppRule, domainRules []config.DomainRule) *Engine {
	return NewEngineWithIgnored(appRules, domainRules, nil)
}

func NewEngineWithIgnored(appRules []config.AppRule, domainRules []config.DomainRule, ignoredDomains []config.DomainRule) *Engine {
	e := &Engine{}
	e.UpdateAll(appRules, domainRules, ignoredDomains)
	return e
}

func (e *Engine) Update(appRules []config.AppRule, domainRules []config.DomainRule) {
	e.mu.RLock()
	curIgnored := make([]config.DomainRule, len(e.ignoredDomains))
	copy(curIgnored, e.ignoredDomains)
	e.mu.RUnlock()
	e.UpdateAll(appRules, domainRules, curIgnored)
}

func (e *Engine) UpdateAll(appRules []config.AppRule, domainRules []config.DomainRule, ignoredDomains []config.DomainRule) {
	appCopy := make([]config.AppRule, len(appRules))
	copy(appCopy, appRules)

	domCopy := make([]config.DomainRule, len(domainRules))
	copy(domCopy, domainRules)

	ignCopy := make([]config.DomainRule, len(ignoredDomains))
	copy(ignCopy, ignoredDomains)

	var bundleRules, keywordRules, domainOnlyRules []compiledAppRule
	for _, r := range appCopy {
		if !r.Enabled {
			continue
		}
		pat := strings.TrimSpace(r.Pattern)
		if pat == "" {
			continue
		}
		if r.MatchKind == config.MatchDomainOnly || r.OnlyMatchedDomains {
			patLow := strings.ToLower(pat)
			var base string
			if strings.HasPrefix(patLow, "/") {
				patLow = normalizePathPrefix(pat)
				base = strings.TrimSuffix(strings.ToLower(filepath.Base(strings.TrimRight(pat, "/"))), ".app")
			}
			domainOnlyRules = append(domainOnlyRules, compiledAppRule{
				rule:       r,
				patternLow: patLow,
				bundleBase: base,
			})
			continue
		}
		switch r.MatchKind {
		case config.MatchBundlePath:
			patLow := normalizePathPrefix(pat)
			if patLow == "" {
				continue
			}
			bundleRules = append(bundleRules, compiledAppRule{
				rule:       r,
				patternLow: patLow,
			})
		case config.MatchCommandKeyword:
			keywordRules = append(keywordRules, compiledAppRule{
				rule:       r,
				patternLow: strings.ToLower(pat),
			})
		}
	}

	exactDomains, wildcardDomains := compileDomainRules(domCopy)
	exactIgnored, wildcardIgnored := compileDomainRules(ignCopy)

	e.mu.Lock()
	e.appRules = appCopy
	e.domainRules = domCopy
	e.ignoredDomains = ignCopy
	e.bundleRules = bundleRules
	e.keywordRules = keywordRules
	e.domainOnlyRules = domainOnlyRules
	e.exactDomains = exactDomains
	e.wildcardDomains = wildcardDomains
	e.exactIgnored = exactIgnored
	e.wildcardIgnored = wildcardIgnored
	e.mu.Unlock()
}

func compileDomainRules(list []config.DomainRule) (exact []compiledDomainRule, wildcard []compiledDomainRule) {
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
			wildcard = append(wildcard, compiledDomainRule{
				rule:     dr,
				pattern:  norm,
				wildcard: true,
				suffix:   suffix,
			})
		} else {
			exact = append(exact, compiledDomainRule{
				rule:    dr,
				pattern: norm,
			})
		}
	}
	return exact, wildcard
}

func (e *Engine) Snapshot() ([]config.AppRule, []config.DomainRule) {
	apps, doms, _ := e.SnapshotAll()
	return apps, doms
}

func (e *Engine) SnapshotAll() ([]config.AppRule, []config.DomainRule, []config.DomainRule) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	apps := make([]config.AppRule, len(e.appRules))
	copy(apps, e.appRules)

	doms := make([]config.DomainRule, len(e.domainRules))
	copy(doms, e.domainRules)

	ign := make([]config.DomainRule, len(e.ignoredDomains))
	copy(ign, e.ignoredDomains)

	return apps, doms, ign
}

func (e *Engine) IsIgnoredDomain(domain string) bool {
	norm := normalizeDomain(domain)
	if norm == "" {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return matchCompiledDomain(norm, e.exactIgnored, e.wildcardIgnored) != nil
}

func (e *Engine) MatchesMonitoredDomain(domain string) bool {
	norm := normalizeDomain(domain)
	if norm == "" {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return matchCompiledDomain(norm, e.exactDomains, e.wildcardDomains) != nil
}

func matchCompiledDomain(normDom string, exact, wildcard []compiledDomainRule) *compiledDomainRule {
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

func (e *Engine) Match(proc ProcessMeta, domain string) MatchResult {
	e.mu.RLock()
	defer e.mu.RUnlock()

	// 0. Global IgnoredDomains always suppress reporting & leak alerts first.
	normDom := normalizeDomain(domain)
	if normDom != "" && matchCompiledDomain(normDom, e.exactIgnored, e.wildcardIgnored) != nil {
		return MatchResult{}
	}

	procPathLow := strings.ToLower(strings.TrimSpace(proc.Path))
	procNameLow := strings.ToLower(strings.TrimSpace(proc.Name))
	procCmdLow := strings.ToLower(proc.CommandLine)

	// 1. Direct MatchBundlePath (most specific)
	if procPathLow != "" {
		for _, cr := range e.bundleRules {
			if strings.HasPrefix(procPathLow, cr.patternLow) {
				return MatchResult{
					Matched:   true,
					AppRuleID: cr.rule.ID,
					Reason:    "app:bundlePath",
				}
			}
		}
	}

	// 2. Direct MatchCommandKeyword
	for _, cr := range e.keywordRules {
		if matchesKeyword(procNameLow, procPathLow, procCmdLow, cr.patternLow) {
			return MatchResult{
				Matched:   true,
				AppRuleID: cr.rule.ID,
				Reason:    "app:commandKeyword",
			}
		}
	}

	// 3. Ancestor MatchBundlePath (when IncludeChildren is true)
	if len(proc.Ancestors) > 0 {
		for _, cr := range e.bundleRules {
			if !cr.rule.IncludeChildren {
				continue
			}
			for _, anc := range proc.Ancestors {
				ancPathLow := strings.ToLower(strings.TrimSpace(anc.Path))
				if ancPathLow != "" && strings.HasPrefix(ancPathLow, cr.patternLow) {
					return MatchResult{
						Matched:   true,
						AppRuleID: cr.rule.ID,
						Reason:    "app:ancestor",
					}
				}
			}
		}

		// 4. Ancestor MatchCommandKeyword (when IncludeChildren is true)
		for _, cr := range e.keywordRules {
			if !cr.rule.IncludeChildren {
				continue
			}
			for _, anc := range proc.Ancestors {
				if matchesKeyword(
					strings.ToLower(strings.TrimSpace(anc.Name)),
					strings.ToLower(strings.TrimSpace(anc.Path)),
					strings.ToLower(anc.CommandLine),
					cr.patternLow,
				) {
					return MatchResult{
						Matched:   true,
						AppRuleID: cr.rule.ID,
						Reason:    "app:ancestor",
					}
				}
			}
		}
	}

	// 5. DomainRules (also serves all apps with OnlyMatchedDomains=true / MatchDomainOnly)
	if normDom == "" {
		return MatchResult{}
	}

	matchedDomain := matchCompiledDomain(normDom, e.exactDomains, e.wildcardDomains)
	if matchedDomain == nil {
		return MatchResult{}
	}

	// Domain matched: check enabled domain-scoped app rules first.
	for _, cr := range e.domainOnlyRules {
		if matchesDomainOnlyRule(proc, procNameLow, procPathLow, procCmdLow, cr) {
			return MatchResult{
				Matched:   true,
				AppRuleID: cr.rule.ID,
				Reason:    "domain:" + matchedDomain.rule.Pattern,
			}
		}
	}

	fallbackName := procNameLow
	if fallbackName == "" {
		fallbackName = "unknown"
	}
	return MatchResult{
		Matched:   true,
		AppRuleID: "domain:" + fallbackName,
		Reason:    "domain:" + matchedDomain.rule.Pattern,
	}
}

func matchesKeyword(nameLow, pathLow, cmdLow, kwLow string) bool {
	return strings.Contains(nameLow, kwLow) ||
		strings.Contains(pathLow, kwLow) ||
		strings.Contains(cmdLow, kwLow)
}

func matchesDomainOnlyRule(proc ProcessMeta, procNameLow, procPathLow, procCmdLow string, cr compiledAppRule) bool {
	if strings.HasPrefix(cr.patternLow, "/") {
		if procPathLow != "" && strings.HasPrefix(procPathLow, cr.patternLow) {
			return true
		}
		if procPathLow == "" && procNameLow != "" && cr.bundleBase != "" && procNameLow == cr.bundleBase {
			return true
		}
		if cr.rule.IncludeChildren {
			for _, anc := range proc.Ancestors {
				ancPathLow := strings.ToLower(strings.TrimSpace(anc.Path))
				if ancPathLow != "" && strings.HasPrefix(ancPathLow, cr.patternLow) {
					return true
				}
			}
		}
		return false
	}

	if matchesKeyword(procNameLow, procPathLow, procCmdLow, cr.patternLow) {
		return true
	}
	if cr.rule.IncludeChildren {
		for _, anc := range proc.Ancestors {
			if matchesKeyword(
				strings.ToLower(anc.Name),
				strings.ToLower(anc.Path),
				strings.ToLower(anc.CommandLine),
				cr.patternLow,
			) {
				return true
			}
		}
	}
	return false
}

func normalizePathPrefix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if p != "/" {
		p = strings.TrimRight(p, "/")
	}
	return strings.ToLower(p)
}

func normalizeDomain(d string) string {
	d = strings.TrimSpace(d)
	d = strings.ToLower(d)
	d = strings.TrimRight(d, ".")
	return d
}
