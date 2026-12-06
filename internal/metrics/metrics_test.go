package metrics

import (
	"strings"
	"testing"
)

// pro_receipt 系列是「本地 Pro × 服务端 free」排障的核心观测面(2026-12-05
// 生产 422 取证时该指标缺席):渲染必须带 reason/outcome 双 label。
func TestRenderIncludesProReceipts(t *testing.T) {
	m := New()
	m.IncProReceipt("environment", "rejected")
	m.IncProReceipt("grace", "verified")
	m.IncProReceipt("missing", "missing")
	out := m.Render()
	for _, want := range []string{
		`devpilot_pro_receipt_total{reason="environment",outcome="rejected"} 1`,
		`devpilot_pro_receipt_total{reason="grace",outcome="verified"} 1`,
		`devpilot_pro_receipt_total{reason="missing",outcome="missing"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing series %s in:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "# HELP devpilot_pro_receipt_total") {
		t.Fatalf("missing HELP line:\n%s", out)
	}
}
