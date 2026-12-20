package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/kouxh/flowtap/core/internal/audit"
	"github.com/kouxh/flowtap/core/internal/clash"
	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/probe"
)

type fakeHandler struct {
	mu           sync.Mutex
	monitoring   bool
	flows        []audit.FlowRecord
	providers    []config.AIProvider
	ignored      []config.DomainRule
	ignoredProcs []config.DomainRule
}

func (f *fakeHandler) Snapshot() (StatusPayload, []audit.FlowRecord, []config.AIProvider, []config.DomainRule, []config.DomainRule) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return StatusPayload{Monitoring: f.monitoring, GeoIPReady: true},
		slices.Clone(f.flows),
		slices.Clone(f.providers),
		slices.Clone(f.ignored),
		slices.Clone(f.ignoredProcs)
}
func (f *fakeHandler) SetMonitoring(enabled bool) {
	f.mu.Lock()
	f.monitoring = enabled
	f.mu.Unlock()
}
func (f *fakeHandler) ProbeNow(ctx context.Context) StatusPayload {
	f.mu.Lock()
	mon := f.monitoring
	f.mu.Unlock()
	return StatusPayload{Monitoring: mon, GeoIPReady: true}
}
func (f *fakeHandler) UpdateProviders(p []config.AIProvider, ign, ignProcs []config.DomainRule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.providers = slices.Clone(p)
	f.ignored = slices.Clone(ign)
	if ignProcs != nil {
		f.ignoredProcs = slices.Clone(ignProcs)
	}
	return nil
}
func (f *fakeHandler) UpdateRuleset(ctx context.Context, customURL string) (string, error) {
	return "已是最新规则名单", nil
}
func (f *fakeHandler) UpdateGuard(g config.GuardConfig) error { return nil }
func (f *fakeHandler) Rollback() (string, error)              { return "已回滚", nil }
func (f *fakeHandler) ProbeGuard(ctx context.Context) StatusPayload {
	f.mu.Lock()
	mon := f.monitoring
	f.mu.Unlock()
	return StatusPayload{Monitoring: mon, GeoIPReady: true}
}
func (f *fakeHandler) ClearFlows() {
	f.mu.Lock()
	f.flows = nil
	f.mu.Unlock()
}
func (f *fakeHandler) RequestRestart() {}
func (f *fakeHandler) ClashInspect(context.Context) clash.InspectResult {
	return clash.InspectResult{}
}
func (f *fakeHandler) ClashApplyLink(context.Context, string, int) (string, clash.InspectResult, error) {
	return "ok", clash.InspectResult{Linked: true}, nil
}
func (f *fakeHandler) ClashRemoveLink(context.Context) (string, clash.InspectResult, error) {
	return "ok", clash.InspectResult{Linked: false}, nil
}
func (f *fakeHandler) SelfCheck(context.Context) SelfCheckResult {
	return SelfCheckResult{GeneralOK: true, AIOK: true}
}
func (f *fakeHandler) CheckIPQuality(context.Context, bool) probe.IPQualityReport {
	return probe.IPQualityReport{IP: "198.51.100.42", RiskLevel: "low", RiskScore: 0, SummaryBadge: "住宅 IP · 低风险"}
}

func TestUnixSocketIPC(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "flowtapd.sock")
	h := &fakeHandler{
		monitoring: true,
		providers:  config.DefaultProviders(),
	}
	srv := NewServer(sock, h)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer srv.Close()

	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	var snap EventMessage
	if err := json.Unmarshal(line, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if snap.Type != "snapshot" || snap.Status == nil || !snap.Status.Monitoring {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Send set_monitoring=false
	_, _ = conn.Write([]byte(`{"id":"1","method":"set_monitoring","enabled":false}` + "\n"))
	line, err = reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read ack: %v", err)
	}
	var ack EventMessage
	_ = json.Unmarshal(line, &ack)
	if ack.Type != "ack" || ack.OK == nil || !*ack.OK {
		t.Fatalf("unexpected ack: %+v", ack)
	}

	// Broadcast a live flow
	srv.BroadcastFlow(audit.FlowRecord{
		ID:           "f-1",
		Timestamp:    time.Now(),
		TargetDomain: "api.anthropic.com",
		ExitIP:       "104.28.214.89",
		PathKind:     audit.PathProxy,
	})

	// Expect status + flow
	sawFlow := false
	for i := 0; i < 3; i++ {
		line, err = reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read event %d: %v", i, err)
		}
		var ev EventMessage
		_ = json.Unmarshal(line, &ev)
		if ev.Type == "flow" && ev.Flow != nil && ev.Flow.TargetDomain == "api.anthropic.com" {
			sawFlow = true
			break
		}
	}
	if !sawFlow {
		t.Fatalf("did not receive broadcast flow event")
	}
}
