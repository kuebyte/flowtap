package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestQualityAnalyzerCleanResidentialAndCache(t *testing.T) {
	var proxyCheckHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxycheck/198.51.100.42":
			proxyCheckHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","198.51.100.42":{"asn":"AS64512","provider":"Example ISP","organisation":"Example ISP","isocode":"US","city":"Los Angeles","proxy":"no","type":"Residential","risk":0}}`))
		case "/ipapi/198.51.100.42":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","countryCode":"US","city":"Los Angeles","isp":"Example ISP","org":"Example ISP","as":"AS64512 Example ISP","mobile":false,"proxy":false,"hosting":false,"query":"198.51.100.42"}`))
		case "/cftrace":
			_, _ = w.Write([]byte("ip=198.51.100.42\ncolo=LAX\nloc=US\nwarp=off\n"))
		case "/anthropic":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}`))
		case "/openai-api":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"Missing bearer authentication in header"}}`))
		case "/chatgpt-web":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<!doctype html><html><body>ChatGPT</body></html>`))
		case "/gemini":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<!doctype html><html><body>Gemini</body></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	a := NewQualityAnalyzer()
	a.endpoints = qualityEndpoints{
		proxyCheckBase: srv.URL + "/proxycheck/",
		ipAPIBase:      srv.URL + "/ipapi/",
		cfTraceURL:     srv.URL + "/cftrace",
		anthropicAPI:   srv.URL + "/anthropic",
		openaiAPI:      srv.URL + "/openai-api",
		chatgptWeb:     srv.URL + "/chatgpt-web",
		geminiWeb:      srv.URL + "/gemini",
	}
	a.transportFn = func(string) (*http.Transport, error) {
		return &http.Transport{}, nil
	}

	rep := a.Analyze(context.Background(), "127.0.0.1:17890", "198.51.100.42", "US", false)
	if rep.Error != "" {
		t.Fatalf("unexpected error: %s", rep.Error)
	}
	if rep.RiskLevel != "low" || rep.RiskScore != 0 {
		t.Fatalf("expected low/0, got %s/%d", rep.RiskLevel, rep.RiskScore)
	}
	if rep.IPType != "residential" || rep.SummaryBadge != "住宅 IP · 低风险" {
		t.Fatalf("unexpected type/badge: %s / %s", rep.IPType, rep.SummaryBadge)
	}
	if !rep.IsNative || rep.NativeLabel != "原生一致" || rep.CloudflareColo != "LAX" {
		t.Fatalf("unexpected native/cf: native=%v label=%q colo=%q", rep.IsNative, rep.NativeLabel, rep.CloudflareColo)
	}
	if len(rep.Providers) != 3 {
		t.Fatalf("expected 3 providers, got %d", len(rep.Providers))
	}
	for _, p := range rep.Providers {
		if p.Status != "ok" {
			t.Fatalf("expected provider %s ok, got %s (%s)", p.ID, p.Status, p.Summary)
		}
	}

	// 二次调用应命中缓存，不重复打 proxycheck。
	cached := a.Analyze(context.Background(), "127.0.0.1:17890", "198.51.100.42", "US", false)
	if !cached.Cached {
		t.Fatalf("expected second call to return Cached=true")
	}
	if proxyCheckHits.Load() != 1 {
		t.Fatalf("expected 1 proxycheck hit with cache, got %d", proxyCheckHits.Load())
	}

	// force=true 应跳过缓存重新请求。
	forced := a.Analyze(context.Background(), "127.0.0.1:17890", "198.51.100.42", "US", true)
	if forced.Cached {
		t.Fatalf("expected force=true to return Cached=false")
	}
	if proxyCheckHits.Load() != 2 {
		t.Fatalf("expected 2 proxycheck hits after force, got %d", proxyCheckHits.Load())
	}
}

func TestQualityAnalyzerChallengeBlockedAndFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxycheck/1.2.3.4":
			// 模拟 proxycheck 限流，验证自动降级到 ip-api。
			w.WriteHeader(http.StatusTooManyRequests)
		case "/ipapi/1.2.3.4":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","countryCode":"US","city":"San Jose","isp":"Cloud Corp","org":"Cloud Corp","as":"AS14061 Cloud Corp","mobile":false,"proxy":false,"hosting":true,"query":"1.2.3.4"}`))
		case "/cftrace":
			// 模拟广播 IP：ip-api 说是 US，Cloudflare 识别为 HK。
			_, _ = w.Write([]byte("ip=1.2.3.4\ncolo=HKG\nloc=HK\nwarp=off\n"))
		case "/anthropic":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error"}}`))
		case "/openai-api":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"Missing bearer"}}`))
		case "/chatgpt-web":
			w.Header().Set("cf-mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<title>Just a moment...</title>`))
		case "/gemini":
			http.Redirect(w, r, "/faq", http.StatusFound)
		case "/faq":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`Gemini is not available in your country`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	a := NewQualityAnalyzer()
	a.endpoints = qualityEndpoints{
		proxyCheckBase: srv.URL + "/proxycheck/",
		ipAPIBase:      srv.URL + "/ipapi/",
		cfTraceURL:     srv.URL + "/cftrace",
		anthropicAPI:   srv.URL + "/anthropic",
		openaiAPI:      srv.URL + "/openai-api",
		chatgptWeb:     srv.URL + "/chatgpt-web",
		geminiWeb:      srv.URL + "/gemini",
	}
	a.transportFn = func(string) (*http.Transport, error) {
		return &http.Transport{}, nil
	}

	rep := a.Analyze(context.Background(), "127.0.0.1:7897", "1.2.3.4", "US", false)
	if rep.IPType != "hosting" || !rep.IsHosting {
		t.Fatalf("expected hosting IP, got %s (hosting=%v)", rep.IPType, rep.IsHosting)
	}
	if rep.IsNative || rep.NativeLabel != "疑似广播 IP" {
		t.Fatalf("expected broadcast suspicion, got native=%v label=%q", rep.IsNative, rep.NativeLabel)
	}
	if rep.RiskLevel != "high" {
		t.Fatalf("expected high risk when Claude/Gemini blocked, got %s (%s)", rep.RiskLevel, rep.SummaryBadge)
	}
	if rep.Providers[0].Status != "blocked" {
		t.Fatalf("expected Claude blocked by CF loc=HK, got %+v", rep.Providers[0])
	}
	if rep.Providers[1].Status != "challenge" {
		t.Fatalf("expected OpenAI web challenge, got %+v", rep.Providers[1])
	}
	if rep.Providers[2].Status != "blocked" {
		t.Fatalf("expected Gemini blocked by /faq redirect, got %+v", rep.Providers[2])
	}
}
