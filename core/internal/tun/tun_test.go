package tun

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/rules"
)

func buildTestDNSQuery(domain string, qtype uint16) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], 0x1234) // ID
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	for lbl := range strings.SplitSeq(strings.TrimSuffix(domain, "."), ".") {
		pkt = append(pkt, byte(len(lbl)))
		pkt = append(pkt, lbl...)
	}
	pkt = append(pkt, 0x00)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	pkt = append(pkt, tail[:]...)
	return pkt
}

func TestFakeIPPoolAndDNSResponses(t *testing.T) {
	re := rules.NewProviderEngine(config.DefaultProviders(), nil)
	pool := NewFakeIPPool()
	srv := NewDNSServer(0, pool, re)

	// 1. A 查询命中受保护 AI 域名应分配 198.19.x.x 且反向可查。
	reqA := buildTestDNSQuery("api.anthropic.com", 1)
	respA := srv.handleQuery(reqA)
	if len(respA) < len(reqA)+16 {
		t.Fatalf("expected A record answer, got len=%d", len(respA))
	}
	if anCount := binary.BigEndian.Uint16(respA[6:8]); anCount != 1 {
		t.Fatalf("expected ANCOUNT=1, got %d", anCount)
	}
	ipBytes := respA[len(respA)-4:]
	gotIP := netip.AddrFrom4([4]byte{ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3]})
	if !strings.HasPrefix(gotIP.String(), "198.19.") {
		t.Fatalf("expected 198.19.x.x fake IP, got %s", gotIP)
	}
	if dom, ok := pool.Lookup(gotIP); !ok || dom != "api.anthropic.com" {
		t.Fatalf("reverse lookup failed: ok=%v dom=%q", ok, dom)
	}

	// 2. AAAA 查询应返回 NOERROR + 0 条记录（NODATA），阻断 IPv6 绕过。
	reqAAAA := buildTestDNSQuery("api.anthropic.com", 28)
	respAAAA := srv.handleQuery(reqAAAA)
	if rcode := binary.BigEndian.Uint16(respAAAA[2:4]) & 0x0F; rcode != 0 {
		t.Fatalf("expected NOERROR for AAAA NODATA, got rcode=%d", rcode)
	}
	if anCount := binary.BigEndian.Uint16(respAAAA[6:8]); anCount != 0 {
		t.Fatalf("expected ANCOUNT=0 for AAAA, got %d", anCount)
	}
}

func TestResolverExtractSyncAndCleanup(t *testing.T) {
	provs := []config.AIProvider{
		{
			ID:           "claude",
			Name:         "Claude",
			Domains:      []string{"*.anthropic.com", "statsig.anthropic.com", "*.claude.ai"},
			Enabled:      true,
			GuardEnabled: true,
		},
		{
			ID:           "gemini",
			Name:         "Gemini",
			Domains:      []string{"generativelanguage.googleapis.com", "*-aiplatform.googleapis.com", "*.googleapis.com"},
			Enabled:      true,
			GuardEnabled: true,
		},
	}

	doms := ExtractResolverDomains(provs)
	// statsig.anthropic.com 已被 anthropic.com 折叠；*-aiplatform 与 *.googleapis.com 应被过滤。
	want := []string{"anthropic.com", "claude.ai", "generativelanguage.googleapis.com"}
	if !slices.Equal(doms, want) {
		t.Fatalf("ExtractResolverDomains mismatch:\ngot:  %v\nwant: %v", doms, want)
	}

	dir := t.TempDir()
	// 模拟用户已有的非 FlowTap resolver 文件，必须保留绝不覆盖或删除。
	customPath := filepath.Join(dir, "corp.internal")
	if err := os.WriteFile(customPath, []byte("nameserver 10.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := SyncResolvers(dir, 18953, doms); err != nil {
		t.Fatalf("SyncResolvers failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "anthropic.com"))
	if err != nil || !strings.Contains(string(raw), "port 18953") || !strings.HasPrefix(string(raw), managedResolverHeader) {
		t.Fatalf("unexpected resolver file content: err=%v raw=%q", err, string(raw))
	}

	// 清理后只删除 FlowTap 文件，保留用户自有文件。
	if err := CleanupResolvers(dir); err != nil {
		t.Fatalf("CleanupResolvers failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "anthropic.com")); !os.IsNotExist(err) {
		t.Fatalf("expected managed resolver file to be removed")
	}
	if _, err := os.Stat(customPath); err != nil {
		t.Fatalf("user custom resolver file should remain intact: %v", err)
	}
}
