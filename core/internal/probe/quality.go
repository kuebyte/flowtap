package probe

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultQualityCacheTTL       = 6 * time.Hour
	defaultQualityOverallTimeout = 10 * time.Second
	defaultQualityReqTimeout     = 5 * time.Second
	maxQualityBodyBytes          = 128 * 1024
	qualityBrowserUA             = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

// ProviderRiskCheck 描述单个 AI 平台经由当前出口实测的风控与连通状态。
type ProviderRiskCheck struct {
	ID         string `json:"id"`                   // claude | openai | gemini
	Name       string `json:"name"`                 // Claude | OpenAI | Gemini
	Status     string `json:"status"`               // ok | challenge | blocked | error
	Summary    string `json:"summary"`              // 简短结论，如「正常放行」「触发 CF 盾」「地区受限」
	Detail     string `json:"detail,omitempty"`     // 补充说明
	HTTPStatus int    `json:"httpStatus,omitempty"` // 实测 HTTP 状态码
	LatencyMs  int    `json:"latencyMs,omitempty"`  // 实测耗时
}

// IPQualityReport 汇总当前出口 IP 的身份类型、风险分、原生一致性与三大 AI 实测结果。
type IPQualityReport struct {
	IP             string              `json:"ip"`
	ProxyAddr      string              `json:"proxyAddr,omitempty"`
	RiskLevel      string              `json:"riskLevel"` // low | medium | high | unknown
	RiskScore      int                 `json:"riskScore"` // 0..100，-1 表示暂无评分
	SummaryBadge   string              `json:"summaryBadge"`
	IPType         string              `json:"ipType"` // residential | isp | mobile | business | hosting | vpn | unknown
	IPTypeLabel    string              `json:"ipTypeLabel"`
	RawType        string              `json:"rawType,omitempty"`
	CountryCode    string              `json:"countryCode,omitempty"`
	City           string              `json:"city,omitempty"`
	ASN            string              `json:"asn,omitempty"`
	Org            string              `json:"org,omitempty"`
	ISP            string              `json:"isp,omitempty"`
	CloudflareLoc  string              `json:"cloudflareLoc,omitempty"`
	CloudflareColo string              `json:"cloudflareColo,omitempty"`
	IsNative       bool                `json:"isNative"`
	NativeLabel    string              `json:"nativeLabel"`
	IsHosting      bool                `json:"isHosting"`
	IsProxy        bool                `json:"isProxy"`
	IsMobile       bool                `json:"isMobile"`
	Sources        []string            `json:"sources,omitempty"`
	Providers      []ProviderRiskCheck `json:"providers"`
	CheckedAt      time.Time           `json:"checkedAt"`
	Cached         bool                `json:"cached"`
	Error          string              `json:"error,omitempty"`
}

type qualityEndpoints struct {
	proxyCheckBase string // 默认 https://proxycheck.io/v2/
	ipAPIBase      string // 默认 http://ip-api.com/json/
	cfTraceURL     string // 默认 https://claude.ai/cdn-cgi/trace
	anthropicAPI   string // 默认 https://api.anthropic.com/v1/models
	openaiAPI      string // 默认 https://api.openai.com/v1/models
	chatgptWeb     string // 默认 https://chatgpt.com/
	geminiWeb      string // 默认 https://gemini.google.com/
}

func defaultQualityEndpoints() qualityEndpoints {
	return qualityEndpoints{
		proxyCheckBase: "https://proxycheck.io/v2/",
		ipAPIBase:      "http://ip-api.com/json/",
		cfTraceURL:     "https://claude.ai/cdn-cgi/trace",
		anthropicAPI:   "https://api.anthropic.com/v1/models",
		openaiAPI:      "https://api.openai.com/v1/models",
		chatgptWeb:     "https://chatgpt.com/",
		geminiWeb:      "https://gemini.google.com/",
	}
}

type qualityInFlight struct {
	done   chan struct{}
	report IPQualityReport
}

// QualityAnalyzer 负责按需执行出口 IP 质量体检与三大 AI 平台风控实测，并按 IP 本地缓存。
type QualityAnalyzer struct {
	mu          sync.Mutex
	cache       map[string]IPQualityReport
	inFlight    map[string]*qualityInFlight
	cacheTTL    time.Duration
	endpoints   qualityEndpoints
	transportFn func(proxyAddr string) (*http.Transport, error)
}

func NewQualityAnalyzer() *QualityAnalyzer {
	return &QualityAnalyzer{
		cache:       make(map[string]IPQualityReport),
		inFlight:    make(map[string]*qualityInFlight),
		cacheTTL:    defaultQualityCacheTTL,
		endpoints:   defaultQualityEndpoints(),
		transportFn: newProxyOrSystemTransport,
	}
}

func qualityCacheKey(ip, proxyAddr string) string {
	return strings.TrimSpace(ip) + "|" + strings.TrimSpace(proxyAddr)
}

// CachedFor 返回指定出口 IP 在有效期内的缓存体检结果（无缓存或已过期返回 nil）。
func (a *QualityAnalyzer) CachedFor(ip, proxyAddr string) *IPQualityReport {
	if a == nil || strings.TrimSpace(ip) == "" {
		return nil
	}
	key := qualityCacheKey(ip, proxyAddr)
	a.mu.Lock()
	defer a.mu.Unlock()
	rep, ok := a.cache[key]
	if !ok || time.Since(rep.CheckedAt) > a.cacheTTL {
		return nil
	}
	rep.Cached = true
	return &rep
}

// HasCacheOrInFlight 判断指定 IP 是否已有有效缓存或正在后台检测，避免重复并发触发。
func (a *QualityAnalyzer) HasCacheOrInFlight(ip, proxyAddr string) bool {
	if a == nil || strings.TrimSpace(ip) == "" {
		return true
	}
	key := qualityCacheKey(ip, proxyAddr)
	a.mu.Lock()
	defer a.mu.Unlock()
	if rep, ok := a.cache[key]; ok && time.Since(rep.CheckedAt) <= a.cacheTTL {
		return true
	}
	_, running := a.inFlight[key]
	return running
}

// Analyze 经由指定代理（为空时走系统默认路由）对出口 IP 做身份/风控与三家 AI 实测。
// 当 force 为 false 时优先命中 6 小时本地缓存；并发请求同一 IP 时自动合并为单次探测。
func (a *QualityAnalyzer) Analyze(ctx context.Context, proxyAddr, knownIP, knownCountry string, force bool) IPQualityReport {
	proxyAddr = strings.TrimSpace(proxyAddr)
	knownIP = strings.TrimSpace(knownIP)
	knownCountry = strings.ToUpper(strings.TrimSpace(knownCountry))

	key := qualityCacheKey(knownIP, proxyAddr)
	a.mu.Lock()
	if !force && knownIP != "" {
		if rep, ok := a.cache[key]; ok && time.Since(rep.CheckedAt) <= a.cacheTTL {
			a.mu.Unlock()
			rep.Cached = true
			return rep
		}
	}
	if !force {
		if call, ok := a.inFlight[key]; ok {
			a.mu.Unlock()
			select {
			case <-call.done:
				rep := call.report
				rep.Cached = true
				return rep
			case <-ctx.Done():
				return IPQualityReport{
					IP:           knownIP,
					ProxyAddr:    proxyAddr,
					RiskLevel:    "unknown",
					RiskScore:    -1,
					SummaryBadge: "检测已取消",
					IPType:       "unknown",
					IPTypeLabel:  "未知",
					NativeLabel:  "待确认",
					CheckedAt:    time.Now(),
					Error:        ctx.Err().Error(),
				}
			}
		}
	}
	call := &qualityInFlight{done: make(chan struct{})}
	a.inFlight[key] = call
	a.mu.Unlock()

	rep := a.runAnalysis(ctx, proxyAddr, knownIP, knownCountry)

	a.mu.Lock()
	call.report = rep
	close(call.done)
	if cur, ok := a.inFlight[key]; ok && cur == call {
		delete(a.inFlight, key)
	}
	// 仅在结果有效（拿到了 IP 且未整体失败）时写入长缓存，避免断网瞬间污染缓存。
	if rep.IP != "" && rep.Error == "" {
		a.cache[qualityCacheKey(rep.IP, proxyAddr)] = rep
		if knownIP != "" && knownIP != rep.IP {
			a.cache[key] = rep
		}
	}
	a.mu.Unlock()
	return rep
}

type proxyCheckResult struct {
	OK           bool
	IP           string
	ASN          string
	Provider     string
	Organisation string
	CountryCode  string
	City         string
	Proxy        bool
	RawType      string
	Risk         int
	HasRisk      bool
}

type ipAPIResult struct {
	OK          bool
	IP          string
	CountryCode string
	City        string
	ISP         string
	Org         string
	ASN         string
	Mobile      bool
	Proxy       bool
	Hosting     bool
}

type cfTraceResult struct {
	OK   bool
	IP   string
	Loc  string
	Colo string
	Warp string
}

func (a *QualityAnalyzer) runAnalysis(ctx context.Context, proxyAddr, knownIP, knownCountry string) IPQualityReport {
	runCtx, cancel := context.WithTimeout(ctx, defaultQualityOverallTimeout)
	defer cancel()

	tr, err := a.transportFn(proxyAddr)
	if err != nil {
		return IPQualityReport{
			IP:           knownIP,
			ProxyAddr:    proxyAddr,
			RiskLevel:    "unknown",
			RiskScore:    -1,
			SummaryBadge: "代理不可用",
			IPType:       "unknown",
			IPTypeLabel:  "未知",
			NativeLabel:  "待确认",
			Providers:    []ProviderRiskCheck{},
			CheckedAt:    time.Now(),
			Error:        err.Error(),
		}
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   defaultQualityReqTimeout,
	}

	var (
		wg         sync.WaitGroup
		pcRes      proxyCheckResult
		ipAPIRes   ipAPIResult
		cfRes      cfTraceResult
		claudeChk  ProviderRiskCheck
		openaiChk  ProviderRiskCheck
		geminiChk  ProviderRiskCheck
		anthropicR apiProbeRaw
	)

	wg.Add(6)
	go func() {
		defer wg.Done()
		pcRes = a.fetchProxyCheck(runCtx, client, knownIP)
	}()
	go func() {
		defer wg.Done()
		ipAPIRes = a.fetchIPAPI(runCtx, client, knownIP)
	}()
	go func() {
		defer wg.Done()
		cfRes = a.fetchCFTrace(runCtx, client)
	}()
	go func() {
		defer wg.Done()
		anthropicR = a.probeHTTP(runCtx, client, a.endpoints.anthropicAPI, map[string]string{
			"anthropic-version": "2023-06-01",
		}, false)
	}()
	go func() {
		defer wg.Done()
		openaiChk = a.checkOpenAI(runCtx, client)
	}()
	go func() {
		defer wg.Done()
		geminiChk = a.checkGemini(runCtx, client)
	}()
	wg.Wait()

	claudeChk = evaluateClaude(anthropicR, cfRes)

	// 汇总最终出口 IP 与基础归属信息
	resolvedIP := cmp.Or(knownIP, cfRes.IP, ipAPIRes.IP, pcRes.IP)
	country := strings.ToUpper(cmp.Or(knownCountry, ipAPIRes.CountryCode, pcRes.CountryCode, cfRes.Loc))
	city := cmp.Or(ipAPIRes.City, pcRes.City)
	asn := cmp.Or(pcRes.ASN, extractASNFromOrg(ipAPIRes.ASN))
	isp := cmp.Or(ipAPIRes.ISP, pcRes.Provider)
	org := cmp.Or(ipAPIRes.Org, pcRes.Organisation, isp)

	var sources []string
	if pcRes.OK {
		sources = append(sources, "proxycheck")
	}
	if ipAPIRes.OK {
		sources = append(sources, "ip-api")
	}
	if cfRes.OK {
		sources = append(sources, "Cloudflare")
	}

	// 判断 IP 类型与风险标记
	isProxy := pcRes.Proxy || ipAPIRes.Proxy
	isHosting := ipAPIRes.Hosting || looksLikeHostingType(pcRes.RawType)
	isMobile := ipAPIRes.Mobile || looksLikeMobileType(pcRes.RawType)
	ipType, ipTypeLabel, shortType := classifyIPType(pcRes, ipAPIRes, isProxy, isHosting, isMobile)

	// 计算综合风险分（优先采用 proxycheck 0~100 真实评分，不可用时根据 ip-api 标记兜底估算）
	riskScore := -1
	if pcRes.OK && pcRes.HasRisk {
		riskScore = pcRes.Risk
	} else if ipAPIRes.OK {
		est := 5
		if ipAPIRes.Proxy {
			est += 65
		}
		if ipAPIRes.Hosting {
			est += 30
		}
		if est > 100 {
			est = 100
		}
		riskScore = est
	}

	// 对比多库定位国家判断原生一致性 / 广播 IP 嫌疑
	isNative, nativeLabel, geoMismatch := evaluateNativeness(knownCountry, pcRes.CountryCode, ipAPIRes.CountryCode, cfRes.Loc)

	providers := []ProviderRiskCheck{claudeChk, openaiChk, geminiChk}
	riskLevel, summaryBadge := evaluateOverallRisk(riskScore, ipType, shortType, isProxy, isHosting, geoMismatch, providers, len(sources) > 0)

	rep := IPQualityReport{
		IP:             resolvedIP,
		ProxyAddr:      proxyAddr,
		RiskLevel:      riskLevel,
		RiskScore:      riskScore,
		SummaryBadge:   summaryBadge,
		IPType:         ipType,
		IPTypeLabel:    ipTypeLabel,
		RawType:        pcRes.RawType,
		CountryCode:    country,
		City:           city,
		ASN:            asn,
		Org:            org,
		ISP:            isp,
		CloudflareLoc:  cfRes.Loc,
		CloudflareColo: cfRes.Colo,
		IsNative:       isNative,
		NativeLabel:    nativeLabel,
		IsHosting:      isHosting,
		IsProxy:        isProxy,
		IsMobile:       isMobile,
		Sources:        sources,
		Providers:      providers,
		CheckedAt:      time.Now(),
		Cached:         false,
	}

	// 若全部外部情报源与三家 AI 实测都失败，标记错误避免缓存坏结果。
	allProvidersErrored := true
	for _, p := range providers {
		if p.Status != "error" {
			allProvidersErrored = false
			break
		}
	}
	if len(sources) == 0 && allProvidersErrored {
		rep.Error = "所有 IP 质量与 AI 探测请求均失败，请检查代理连通性"
		rep.SummaryBadge = "检测失败"
		rep.RiskLevel = "unknown"
	}

	return rep
}

func (a *QualityAnalyzer) fetchProxyCheck(ctx context.Context, client *http.Client, ip string) proxyCheckResult {
	base := strings.TrimRight(a.endpoints.proxyCheckBase, "/") + "/"
	target := base + url.PathEscape(ip) + "?vpn=1&asn=1&risk=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return proxyCheckResult{}
	}
	req.Header.Set("User-Agent", qualityBrowserUA)
	resp, err := client.Do(req)
	if err != nil {
		return proxyCheckResult{}
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, maxQualityBodyBytes))
	_ = resp.Body.Close()
	if rErr != nil || resp.StatusCode != http.StatusOK {
		return proxyCheckResult{}
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return proxyCheckResult{}
	}
	var status string
	if rawStatus, ok := top["status"]; ok {
		_ = json.Unmarshal(rawStatus, &status)
	}
	if status != "ok" && status != "warning" {
		return proxyCheckResult{}
	}

	// proxycheck.io 把具体 IP 作为顶层键返回；未指定 IP 时遍历找到第一个对象节点。
	var entryKey string
	var entryRaw json.RawMessage
	if ip != "" {
		if raw, ok := top[ip]; ok {
			entryKey = ip
			entryRaw = raw
		}
	}
	if len(entryRaw) == 0 {
		for k, v := range top {
			if k == "status" || k == "message" || k == "node" || k == "query time" {
				continue
			}
			if len(v) > 0 && v[0] == '{' {
				entryKey = k
				entryRaw = v
				break
			}
		}
	}
	if len(entryRaw) == 0 {
		return proxyCheckResult{}
	}

	var entry struct {
		ASN          string `json:"asn"`
		Provider     string `json:"provider"`
		Organisation string `json:"organisation"`
		ISOCode      string `json:"isocode"`
		City         string `json:"city"`
		Proxy        string `json:"proxy"`
		Type         string `json:"type"`
		Risk         *int   `json:"risk"`
	}
	if err := json.Unmarshal(entryRaw, &entry); err != nil {
		return proxyCheckResult{}
	}

	res := proxyCheckResult{
		OK:           true,
		IP:           entryKey,
		ASN:          formatASN(entry.ASN),
		Provider:     strings.TrimSpace(entry.Provider),
		Organisation: strings.TrimSpace(entry.Organisation),
		CountryCode:  strings.ToUpper(strings.TrimSpace(entry.ISOCode)),
		City:         strings.TrimSpace(entry.City),
		Proxy:        strings.EqualFold(strings.TrimSpace(entry.Proxy), "yes"),
		RawType:      strings.TrimSpace(entry.Type),
	}
	if entry.Risk != nil {
		res.Risk = *entry.Risk
		res.HasRisk = true
	}
	return res
}

func (a *QualityAnalyzer) fetchIPAPI(ctx context.Context, client *http.Client, ip string) ipAPIResult {
	base := strings.TrimRight(a.endpoints.ipAPIBase, "/") + "/"
	target := base + url.PathEscape(ip) + "?fields=status,country,countryCode,regionName,city,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return ipAPIResult{}
	}
	req.Header.Set("User-Agent", qualityBrowserUA)
	resp, err := client.Do(req)
	if err != nil {
		return ipAPIResult{}
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, maxQualityBodyBytes))
	_ = resp.Body.Close()
	if rErr != nil || resp.StatusCode != http.StatusOK {
		return ipAPIResult{}
	}
	var raw struct {
		Status      string `json:"status"`
		CountryCode string `json:"countryCode"`
		City        string `json:"city"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		AS          string `json:"as"`
		Mobile      bool   `json:"mobile"`
		Proxy       bool   `json:"proxy"`
		Hosting     bool   `json:"hosting"`
		Query       string `json:"query"`
	}
	if err := json.Unmarshal(body, &raw); err != nil || !strings.EqualFold(raw.Status, "success") {
		return ipAPIResult{}
	}
	return ipAPIResult{
		OK:          true,
		IP:          strings.TrimSpace(raw.Query),
		CountryCode: strings.ToUpper(strings.TrimSpace(raw.CountryCode)),
		City:        strings.TrimSpace(raw.City),
		ISP:         strings.TrimSpace(raw.ISP),
		Org:         strings.TrimSpace(raw.Org),
		ASN:         strings.TrimSpace(raw.AS),
		Mobile:      raw.Mobile,
		Proxy:       raw.Proxy,
		Hosting:     raw.Hosting,
	}
}

func (a *QualityAnalyzer) fetchCFTrace(ctx context.Context, client *http.Client) cfTraceResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.endpoints.cfTraceURL, nil)
	if err != nil {
		return cfTraceResult{}
	}
	req.Header.Set("User-Agent", qualityBrowserUA)
	resp, err := client.Do(req)
	if err != nil {
		return cfTraceResult{}
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()
	if rErr != nil || resp.StatusCode != http.StatusOK {
		return cfTraceResult{}
	}
	res := cfTraceResult{OK: true}
	for line := range strings.SplitSeq(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			res.IP = strings.TrimSpace(v)
		case "loc":
			res.Loc = strings.ToUpper(strings.TrimSpace(v))
		case "colo":
			res.Colo = strings.ToUpper(strings.TrimSpace(v))
		case "warp":
			res.Warp = strings.TrimSpace(v)
		}
	}
	if res.IP == "" && res.Loc == "" {
		res.OK = false
	}
	return res
}

type apiProbeRaw struct {
	StatusCode  int
	FinalURL    string
	CFMitigated string
	BodySnippet string
	LatencyMs   int
	Err         error
}

func (a *QualityAnalyzer) probeHTTP(ctx context.Context, baseClient *http.Client, targetURL string, headers map[string]string, followRedirects bool) apiProbeRaw {
	client := *baseClient
	if !followRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		client.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return apiProbeRaw{Err: err}
	}
	req.Header.Set("User-Agent", qualityBrowserUA)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := client.Do(req)
	latency := int(time.Since(start).Milliseconds())
	if err != nil {
		return apiProbeRaw{LatencyMs: latency, Err: err}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()

	finalURL := targetURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return apiProbeRaw{
		StatusCode:  resp.StatusCode,
		FinalURL:    finalURL,
		CFMitigated: strings.ToLower(strings.TrimSpace(resp.Header.Get("cf-mitigated"))),
		BodySnippet: string(body),
		LatencyMs:   latency,
	}
}

var aiRestrictedCountries = []string{"CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"}

func hasCloudflareChallenge(r apiProbeRaw) bool {
	if strings.Contains(r.CFMitigated, "challenge") {
		return true
	}
	low := strings.ToLower(r.BodySnippet)
	return strings.Contains(low, "just a moment...") ||
		strings.Contains(low, "cf-challenge") ||
		strings.Contains(low, "attention required! | cloudflare")
}

func hasRegionBlockText(body string) bool {
	low := strings.ToLower(body)
	return strings.Contains(low, "unsupported_country") ||
		strings.Contains(low, "not available in your country") ||
		strings.Contains(low, "isn't currently supported in your country") ||
		strings.Contains(low, "not supported in your country") ||
		strings.Contains(low, "country, region, or territory not supported") ||
		strings.Contains(low, "request not allowed")
}

func evaluateClaude(apiRaw apiProbeRaw, cf cfTraceResult) ProviderRiskCheck {
	chk := ProviderRiskCheck{
		ID:         "claude",
		Name:       "Claude",
		HTTPStatus: apiRaw.StatusCode,
		LatencyMs:  apiRaw.LatencyMs,
	}
	if apiRaw.Err != nil {
		chk.Status = "error"
		chk.Summary = "连接失败"
		chk.Detail = shortErr(apiRaw.Err)
		return chk
	}
	if cf.OK && cf.Loc != "" && slices.Contains(aiRestrictedCountries, cf.Loc) {
		chk.Status = "blocked"
		chk.Summary = "地区受限"
		chk.Detail = fmt.Sprintf("Cloudflare 识别为受限地区 (%s)", cf.Loc)
		return chk
	}
	if hasCloudflareChallenge(apiRaw) {
		chk.Status = "challenge"
		chk.Summary = "触发 CF 盾"
		chk.Detail = "Anthropic 入口触发 Cloudflare 验证"
		return chk
	}
	if apiRaw.StatusCode == http.StatusUnavailableForLegalReasons ||
		(apiRaw.StatusCode == http.StatusForbidden && hasRegionBlockText(apiRaw.BodySnippet)) {
		chk.Status = "blocked"
		chk.Summary = "地区或 IP 受限"
		chk.Detail = fmt.Sprintf("API 返回 HTTP %d 拒访", apiRaw.StatusCode)
		return chk
	}
	if apiRaw.StatusCode == http.StatusUnauthorized || (apiRaw.StatusCode >= 200 && apiRaw.StatusCode < 400) {
		chk.Status = "ok"
		chk.Summary = "正常放行"
		if cf.OK && cf.Colo != "" && cf.Loc != "" {
			chk.Detail = fmt.Sprintf("API 放行 · CF %s (%s)", cf.Colo, cf.Loc)
		} else {
			chk.Detail = "API 入口正常响应"
		}
		return chk
	}
	if apiRaw.StatusCode == http.StatusForbidden {
		chk.Status = "blocked"
		chk.Summary = "出口被拒 (403)"
		chk.Detail = "Anthropic 返回 403，可能触发 IP 风控"
		return chk
	}
	chk.Status = "error"
	chk.Summary = fmt.Sprintf("异常状态 (%d)", apiRaw.StatusCode)
	return chk
}

func (a *QualityAnalyzer) checkOpenAI(ctx context.Context, client *http.Client) ProviderRiskCheck {
	var (
		wg     sync.WaitGroup
		apiRaw apiProbeRaw
		webRaw apiProbeRaw
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		apiRaw = a.probeHTTP(ctx, client, a.endpoints.openaiAPI, nil, false)
	}()
	go func() {
		defer wg.Done()
		webRaw = a.probeHTTP(ctx, client, a.endpoints.chatgptWeb, nil, false)
	}()
	wg.Wait()

	chk := ProviderRiskCheck{
		ID:         "openai",
		Name:       "OpenAI",
		HTTPStatus: apiRaw.StatusCode,
		LatencyMs:  apiRaw.LatencyMs,
	}
	if apiRaw.Err != nil && webRaw.Err != nil {
		chk.Status = "error"
		chk.Summary = "连接失败"
		chk.Detail = shortErr(apiRaw.Err)
		return chk
	}
	if apiRaw.StatusCode == http.StatusUnavailableForLegalReasons ||
		(apiRaw.StatusCode == http.StatusForbidden && hasRegionBlockText(apiRaw.BodySnippet)) ||
		webRaw.StatusCode == http.StatusUnavailableForLegalReasons ||
		hasRegionBlockText(webRaw.BodySnippet) {
		chk.Status = "blocked"
		chk.Summary = "地区受限"
		chk.Detail = "OpenAI 返回不支持的地区或 IP 拒访"
		return chk
	}
	if hasCloudflareChallenge(apiRaw) {
		chk.Status = "challenge"
		chk.Summary = "触发 CF 盾"
		chk.Detail = "OpenAI API 触发 Cloudflare 验证"
		return chk
	}
	apiOK := apiRaw.Err == nil && (apiRaw.StatusCode == http.StatusUnauthorized || (apiRaw.StatusCode >= 200 && apiRaw.StatusCode < 400))
	webChallenge := webRaw.Err == nil && hasCloudflareChallenge(webRaw)
	webBlocked := webRaw.Err == nil && webRaw.StatusCode == http.StatusForbidden && !webChallenge
	webOK := webRaw.Err == nil && webRaw.StatusCode >= 200 && webRaw.StatusCode < 400

	switch {
	case apiOK && webOK:
		chk.Status = "ok"
		chk.Summary = "正常放行"
		chk.Detail = "API 与 ChatGPT 网页均直通"
	case apiOK && webChallenge:
		chk.Status = "challenge"
		chk.Summary = "网页吃盾"
		chk.Detail = "API 放行，但 chatgpt.com 触发 CF 验证"
	case apiOK && webBlocked:
		chk.Status = "blocked"
		chk.Summary = "网页受限"
		chk.Detail = "API 放行，但 chatgpt.com 返回 403"
	case apiOK:
		chk.Status = "ok"
		chk.Summary = "API 放行"
		chk.Detail = "OpenAI API 入口正常响应"
	case webChallenge:
		chk.Status = "challenge"
		chk.Summary = "触发 CF 盾"
		chk.Detail = "chatgpt.com 触发 Cloudflare 验证"
	case apiRaw.StatusCode == http.StatusForbidden:
		chk.Status = "blocked"
		chk.Summary = "出口被拒 (403)"
		chk.Detail = "OpenAI API 返回 403"
	default:
		chk.Status = "error"
		chk.Summary = "探测异常"
		if apiRaw.Err != nil {
			chk.Detail = shortErr(apiRaw.Err)
		}
	}
	return chk
}

func (a *QualityAnalyzer) checkGemini(ctx context.Context, client *http.Client) ProviderRiskCheck {
	webRaw := a.probeHTTP(ctx, client, a.endpoints.geminiWeb, nil, true)
	chk := ProviderRiskCheck{
		ID:         "gemini",
		Name:       "Gemini",
		HTTPStatus: webRaw.StatusCode,
		LatencyMs:  webRaw.LatencyMs,
	}
	if webRaw.Err != nil {
		chk.Status = "error"
		chk.Summary = "连接失败"
		chk.Detail = shortErr(webRaw.Err)
		return chk
	}
	lowURL := strings.ToLower(webRaw.FinalURL)
	if strings.Contains(lowURL, "/sorry") || webRaw.StatusCode == http.StatusTooManyRequests {
		chk.Status = "challenge"
		chk.Summary = "触发验证"
		chk.Detail = "Google 触发人机验证（sorry/429）"
		return chk
	}
	if webRaw.StatusCode == http.StatusUnavailableForLegalReasons ||
		webRaw.StatusCode == http.StatusForbidden ||
		strings.Contains(lowURL, "/faq") ||
		strings.Contains(lowURL, "support.google.com") ||
		hasRegionBlockText(webRaw.BodySnippet) {
		chk.Status = "blocked"
		chk.Summary = "地区受限"
		chk.Detail = "Gemini 重定向至地区不支持提示"
		return chk
	}
	if webRaw.StatusCode >= 200 && webRaw.StatusCode < 400 {
		chk.Status = "ok"
		chk.Summary = "正常放行"
		chk.Detail = "gemini.google.com 正常直通"
		return chk
	}
	chk.Status = "error"
	chk.Summary = fmt.Sprintf("异常状态 (%d)", webRaw.StatusCode)
	return chk
}

func looksLikeHostingType(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	return strings.Contains(low, "hosting") || strings.Contains(low, "datacenter") || strings.Contains(low, "cloud")
}

func looksLikeMobileType(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	return strings.Contains(low, "wireless") || strings.Contains(low, "mobile") || strings.Contains(low, "cellular")
}

func classifyIPType(pc proxyCheckResult, ipAPI ipAPIResult, isProxy, isHosting, isMobile bool) (code, fullLabel, shortLabel string) {
	lowRaw := strings.ToLower(strings.TrimSpace(pc.RawType))
	switch {
	case isProxy || strings.Contains(lowRaw, "vpn") || strings.Contains(lowRaw, "tor") || strings.Contains(lowRaw, "compromised"):
		return "vpn", "代理 / VPN 出口", "代理 IP"
	case isHosting:
		return "hosting", "机房 / 云主机", "机房 IP"
	case isMobile:
		return "mobile", "移动蜂窝网络", "移动 IP"
	case strings.Contains(lowRaw, "residential"):
		return "residential", "住宅 / 非机房", "住宅 IP"
	case strings.Contains(lowRaw, "business"):
		return "business", "商业宽带", "商业 IP"
	case pc.OK && pc.RawType != "":
		return "isp", "ISP / 非机房", "宽带 IP"
	case ipAPI.OK && !ipAPI.Hosting && !ipAPI.Proxy:
		return "isp", "ISP / 非机房", "宽带 IP"
	default:
		return "unknown", "未知类型", "IP 体检"
	}
}

func evaluateNativeness(knownCountry, pcCC, ipAPICC, cfLoc string) (isNative bool, label string, mismatch bool) {
	seen := make(map[string]struct{}, 4)
	for _, cc := range []string{knownCountry, pcCC, ipAPICC, cfLoc} {
		c := strings.ToUpper(strings.TrimSpace(cc))
		if len(c) == 2 {
			seen[c] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return false, "待确认", false
	}
	if len(seen) == 1 {
		if cfLoc != "" {
			return true, "原生一致", false
		}
		return true, "定位一致", false
	}
	return false, "疑似广播 IP", true
}

func evaluateOverallRisk(
	score int,
	ipType, shortType string,
	isProxy, isHosting, geoMismatch bool,
	providers []ProviderRiskCheck,
	hasIntel bool,
) (riskLevel, badge string) {
	hasBlocked := false
	hasChallenge := false
	for _, p := range providers {
		switch p.Status {
		case "blocked":
			hasBlocked = true
		case "challenge":
			hasChallenge = true
		}
	}

	switch {
	case hasBlocked:
		return "high", shortType + " · 地区受限"
	case isProxy || score >= 67:
		return "high", shortType + " · 高风险"
	case hasChallenge:
		return "medium", shortType + " · 吃盾风险"
	case isHosting || score >= 33 || geoMismatch:
		return "medium", shortType + " · 中风险"
	case hasIntel || score >= 0:
		return "low", shortType + " · 低风险"
	default:
		return "unknown", "待体检"
	}
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(err.Error())
	if len(s) > 72 {
		return s[:72] + "…"
	}
	return s
}
