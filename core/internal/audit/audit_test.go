package audit

import (
	"net/netip"
	"testing"
	"time"

	"github.com/kouxh/flowtap/core/internal/capture"
	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/geoip"
	"github.com/kouxh/flowtap/core/internal/probe"
	"github.com/kouxh/flowtap/core/internal/proc"
	"github.com/kouxh/flowtap/core/internal/rules"
	"github.com/kouxh/flowtap/core/internal/sniffer"
)

func TestEngineClassifiesProxyTUNAndDirect(t *testing.T) {
	cfg := config.Default()
	rEngine := rules.NewEngine(cfg.AppRules, cfg.DomainRules)
	dnsCache := sniffer.NewDNSCache(1024, time.Minute)
	dnsCache.Put(netip.MustParseAddr("198.18.0.42"), "claude.ai", time.Minute)
	dnsCache.Put(netip.MustParseAddr("34.120.88.21"), "statsig.anthropic.com", time.Minute)

	db, _ := geoip.Open("")
	var emitted []FlowRecord
	eng := NewEngine(
		proc.NewResolver(time.Second),
		dnsCache,
		rEngine,
		db,
		nil,
		"127.0.0.1:7890",
		func(f FlowRecord) { emitted = append(emitted, f) },
	)

	now := time.Now()

	// 1. Local proxy HTTP CONNECT on lo0:7890 by claude process
	eng.HandlePacket(capture.Packet{
		Timestamp: now,
		IfName:    "lo0",
		Direction: capture.DirOutbound,
		PID:       999991,
		Comm:      "claude",
		Proto:     capture.ProtoTCP,
		SrcIP:     netip.MustParseAddr("127.0.0.1"),
		SrcPort:   54321,
		DstIP:     netip.MustParseAddr("127.0.0.1"),
		DstPort:   7890,
		Payload:   []byte("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"),
		Length:    200,
	})

	// 2. Direct en0 leak to statsig.anthropic.com
	eng.HandlePacket(capture.Packet{
		Timestamp: now.Add(time.Second),
		IfName:    "en0",
		Direction: capture.DirOutbound,
		PID:       999991,
		Comm:      "claude",
		Proto:     capture.ProtoTCP,
		SrcIP:     netip.MustParseAddr("192.168.1.10"),
		SrcPort:   54322,
		DstIP:     netip.MustParseAddr("34.120.88.21"),
		DstPort:   443,
		Length:    512,
	})

	// 3. TUN Fake-IP hit from Chrome matching claude.ai domain rule
	eng.HandlePacket(capture.Packet{
		Timestamp: now.Add(2 * time.Second),
		IfName:    "utun4",
		Direction: capture.DirOutbound,
		PID:       999992,
		Comm:      "Google Chrome",
		Proto:     capture.ProtoTCP,
		SrcIP:     netip.MustParseAddr("198.18.0.1"),
		SrcPort:   54323,
		DstIP:     netip.MustParseAddr("198.18.0.42"),
		DstPort:   443,
		Length:    1024,
	})

	// 4. Local dev server on lo0:3000 MUST be ignored
	eng.HandlePacket(capture.Packet{
		Timestamp: now.Add(3 * time.Second),
		IfName:    "lo0",
		Direction: capture.DirOutbound,
		PID:       999991,
		Comm:      "claude",
		Proto:     capture.ProtoTCP,
		SrcIP:     netip.MustParseAddr("127.0.0.1"),
		SrcPort:   54324,
		DstIP:     netip.MustParseAddr("127.0.0.1"),
		DstPort:   3000,
		Length:    128,
	})

	flows := eng.SnapshotFlows()
	if len(flows) != 3 {
		t.Fatalf("expected 3 flows, got %d: %+v", len(flows), flows)
	}

	// Newest first: utun4 (chrome/claude.ai), en0 (direct/statsig), lo0 (proxy/api.anthropic.com)
	if flows[0].PathKind != PathTUN || flows[0].TargetDomain != "claude.ai" {
		t.Errorf("unexpected flow[0]: %+v", flows[0])
	}
	if flows[1].PathKind != PathDirect || flows[1].TargetDomain != "statsig.anthropic.com" {
		t.Errorf("unexpected flow[1]: %+v", flows[1])
	}
	if flows[2].PathKind != PathProxy || flows[2].TargetDomain != "api.anthropic.com" {
		t.Errorf("unexpected flow[2]: %+v", flows[2])
	}
	if len(emitted) != 3 {
		t.Errorf("expected 3 callbacks, got %d", len(emitted))
	}
}

func TestEngineDropsInboundToLocalInterfaceIPAndBackfillsExit(t *testing.T) {
	cfg := config.Default()
	rEngine := rules.NewEngine(cfg.AppRules, cfg.DomainRules)
	dnsCache := sniffer.NewDNSCache(256, time.Minute)
	db, _ := geoip.Open("")
	eng := NewEngine(proc.NewResolver(time.Second), dnsCache, rEngine, db, nil, "", nil)

	// Simulate this Mac's own utun6 local IP 100.64.195.221
	localTunIP := netip.MustParseAddr("100.64.195.221")
	eng.mu.Lock()
	eng.localIPs[localTunIP] = struct{}{}
	eng.localIPsAt = time.Now()
	eng.mu.Unlock()

	now := time.Now()
	// Outbound packet on utun6 -> remote 30.100.19.254:443
	eng.HandlePacket(capture.Packet{
		Timestamp: now,
		IfName:    "utun6",
		Direction: capture.DirUnknown,
		PID:       77777,
		Comm:      "codex",
		Proto:     capture.ProtoTCP,
		SrcIP:     localTunIP,
		SrcPort:   60312,
		DstIP:     netip.MustParseAddr("30.100.19.254"),
		DstPort:   443,
		Length:    200,
	})

	// Return inbound packet on utun6 with DirUnknown -> DstIP is our localTunIP!
	eng.HandlePacket(capture.Packet{
		Timestamp: now.Add(50 * time.Millisecond),
		IfName:    "utun6",
		Direction: capture.DirUnknown,
		PID:       77777,
		Comm:      "codex",
		Proto:     capture.ProtoTCP,
		SrcIP:     netip.MustParseAddr("30.100.19.254"),
		SrcPort:   443,
		DstIP:     localTunIP,
		DstPort:   60312,
		Length:    800,
	})

	flows := eng.SnapshotFlows()
	if len(flows) != 1 {
		t.Fatalf("expected exactly 1 outbound flow (inbound reply dropped), got %d: %+v", len(flows), flows)
	}
	if flows[0].BytesTransferred != 1000 {
		t.Errorf("expected inbound 800 bytes credited to outbound flow (total 1000), got %d", flows[0].BytesTransferred)
	}
	if flows[0].ExitIP != "探测中" {
		t.Errorf("expected initial ExitIP='探测中', got %q", flows[0].ExitIP)
	}

	changed := eng.BackfillPendingExits(probe.Snapshot{
		ProxyExit:  probe.ExitInfo{IP: "198.51.100.42", CountryCode: "US", City: "Washington", ASN: "AS64512", LatencyMs: 250},
		TUNExit:    probe.ExitInfo{IP: "192.0.2.14", CountryCode: "SG", City: "Singapore", ASN: "AS64513", LatencyMs: 120},
		DirectExit: probe.ExitInfo{IP: "203.0.113.25", CountryCode: "CN", City: "Beijing", ASN: "AS64514", LatencyMs: 25},
	})
	if !changed {
		t.Fatal("expected BackfillPendingExits to report changed=true")
	}
	flows = eng.SnapshotFlows()
	if flows[0].ExitIP != "192.0.2.14" || flows[0].ExitCountryCode != "SG" {
		t.Errorf("expected TUN flow backfilled with TUNExit 192.0.2.14 (SG), not ProxyExit; got %s (%s)", flows[0].ExitIP, flows[0].ExitCountryCode)
	}
}

func TestEngineSeparatesTUNProxyAndDirectExits(t *testing.T) {
	cfg := config.Default()
	rEngine := rules.NewEngine(cfg.AppRules, cfg.DomainRules)
	dnsCache := sniffer.NewDNSCache(256, time.Minute)
	dnsCache.Put(netip.MustParseAddr("30.100.40.209"), "chatgpt.com", time.Minute)
	dnsCache.Put(netip.MustParseAddr("34.120.88.21"), "statsig.anthropic.com", time.Minute)
	db, _ := geoip.Open("")
	eng := NewEngine(proc.NewResolver(time.Second), dnsCache, rEngine, db, nil, "", nil)

	now := time.Now()
	// 1. TUN flow on utun6
	eng.HandlePacket(capture.Packet{
		Timestamp: now,
		IfName:    "utun6",
		Direction: capture.DirOutbound,
		PID:       88881,
		Comm:      "codex",
		Proto:     capture.ProtoTCP,
		SrcIP:     netip.MustParseAddr("100.64.195.221"),
		SrcPort:   50001,
		DstIP:     netip.MustParseAddr("30.100.40.209"),
		DstPort:   443,
		Length:    300,
	})
	// 2. Proxy flow on lo0:7897
	eng.HandlePacket(capture.Packet{
		Timestamp: now.Add(time.Second),
		IfName:    "lo0",
		Direction: capture.DirOutbound,
		PID:       88882,
		Comm:      "claude",
		Proto:     capture.ProtoTCP,
		SrcIP:     netip.MustParseAddr("127.0.0.1"),
		SrcPort:   50002,
		DstIP:     netip.MustParseAddr("127.0.0.1"),
		DstPort:   7897,
		Payload:   []byte("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"),
		Length:    200,
	})
	// 3. Direct flow on en0
	eng.HandlePacket(capture.Packet{
		Timestamp: now.Add(2 * time.Second),
		IfName:    "en0",
		Direction: capture.DirOutbound,
		PID:       88882,
		Comm:      "claude",
		Proto:     capture.ProtoTCP,
		SrcIP:     netip.MustParseAddr("172.27.30.162"),
		SrcPort:   50003,
		DstIP:     netip.MustParseAddr("34.120.88.21"),
		DstPort:   443,
		Length:    150,
	})

	snap := probe.Snapshot{
		ProxyExit:  probe.ExitInfo{IP: "198.51.100.42", CountryCode: "US", City: "Washington", ASN: "AS64512"},
		TUNExit:    probe.ExitInfo{IP: "192.0.2.14", CountryCode: "SG", City: "Singapore", ASN: "AS64513"},
		DirectExit: probe.ExitInfo{IP: "203.0.113.25", CountryCode: "CN", City: "Beijing", ASN: "AS64514"},
	}
	if !eng.BackfillPendingExits(snap) {
		t.Fatal("expected backfill to update all 3 pending flows")
	}

	byPath := make(map[RoutePathKind]FlowRecord)
	for _, f := range eng.SnapshotFlows() {
		byPath[f.PathKind] = f
	}
	if got := byPath[PathTUN]; got.ExitIP != "192.0.2.14" || got.ExitCountryCode != "SG" {
		t.Errorf("PathTUN got %s (%s), want 192.0.2.14 (SG)", got.ExitIP, got.ExitCountryCode)
	}
	if got := byPath[PathProxy]; got.ExitIP != "198.51.100.42" || got.ExitCountryCode != "US" {
		t.Errorf("PathProxy got %s (%s), want 198.51.100.42 (US)", got.ExitIP, got.ExitCountryCode)
	}
	if got := byPath[PathDirect]; got.ExitIP != "203.0.113.25" || got.ExitCountryCode != "CN" {
		t.Errorf("PathDirect got %s (%s), want 203.0.113.25 (CN)", got.ExitIP, got.ExitCountryCode)
	}
}
