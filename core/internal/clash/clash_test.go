package clash

import (
	"strings"
	"testing"
)

func TestInjectAndStripVergeScriptIdempotent(t *testing.T) {
	orig := `// Define main function (script entry)

function main(config, profileName) {
  return config;
}
`
	block := BuildVergeScriptBlock(18900, 17890, "US-West-01")
	injected := InjectVergeScript(orig, block)

	linked, node := ParseScriptLinkState(injected)
	if !linked || node != "US-West-01" {
		t.Fatalf("expected linked node US-West-01, got linked=%v node=%q", linked, node)
	}
	if !strings.Contains(injected, "RULE-SET,flowtap-ai,FlowTap-Guard") {
		t.Fatalf("missing rule-set injection:\n%s", injected)
	}
	if !strings.Contains(injected, "udp: false") {
		t.Fatalf("expected udp: false to block QUIC bypass")
	}

	// 二次注入应保持幂等，不产生重复块。
	block2 := BuildVergeScriptBlock(18900, 17890, "US-Clean-2")
	injected2 := InjectVergeScript(injected, block2)
	if strings.Count(injected2, scriptMarkerStart) != 1 {
		t.Fatalf("expected exactly 1 marker block after re-inject, got:\n%s", injected2)
	}
	linked2, node2 := ParseScriptLinkState(injected2)
	if !linked2 || node2 != "US-Clean-2" {
		t.Fatalf("expected updated node US-Clean-2, got linked=%v node=%q", linked2, node2)
	}

	// 撤销后应无损还原原始内容。
	restored := StripVergeScript(injected2)
	if restored != orig {
		t.Fatalf("expected exact restoration:\ngot:\n%q\nwant:\n%q", restored, orig)
	}
}
