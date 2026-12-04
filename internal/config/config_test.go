
package config

import "testing"

// TestQuotaDefaults20261204 日配额计量策略（2026-12-04 拍板）的默认值钉子：
// 审批推送豁免退居应急开关默认关闭；超限提示默认开启；category 默认串。
func TestQuotaDefaults20261204(t *testing.T) {
	t.Setenv("QUOTA_EXEMPT_APPROVAL_PUSHES", "")
	t.Setenv("QUOTA_EXHAUSTED_NOTICE", "")
	t.Setenv("APNS_QUOTA_CATEGORY", "")
	c, err := FromEnv()
	if err != nil {
		t.Fatalf("from env: %v", err)
	}
	if c.QuotaExemptApprovalPushes {
		t.Fatal("QUOTA_EXEMPT_APPROVAL_PUSHES 默认应为 false(审批计入日配额)")
	}
	if !c.QuotaExhaustedNotice {
		t.Fatal("QUOTA_EXHAUSTED_NOTICE 默认应为 true(触顶提示)")
	}
	if c.APNSQuotaCategory != "DEVPILOT_QUOTA" {
		t.Fatalf("APNS_QUOTA_CATEGORY 默认 = %q", c.APNSQuotaCategory)
	}
	if c.QuotaDailyFree != 10 || c.QuotaDailyPro != 3000 {
		t.Fatalf("日配额默认 = free %d / pro %d, want 10/3000", c.QuotaDailyFree, c.QuotaDailyPro)
	}
}

// TestSTUNConfig 直连配套的配置语义：显式 listen 原样保留；只设公网地址时
// 隐式补默认监听；二者都空 = responder 关闭。
func TestSTUNConfig(t *testing.T) {
	t.Setenv("STUN_LISTEN", ":3478")
	t.Setenv("STUN_PUBLIC_ADDR", "relay.example.com:3478")
	c, err := FromEnv()
	if err != nil {
		t.Fatalf("from env: %v", err)
	}
	if c.STUNListen != ":3478" || c.STUNPublicAddr != "relay.example.com:3478" {
		t.Fatalf("explicit listen rewritten: %+v", c)
	}

	t.Setenv("STUN_LISTEN", "")
	c, err = FromEnv()
	if err != nil {
		t.Fatalf("from env: %v", err)
	}
	if c.STUNListen != ":3478" {
		t.Fatalf("public addr should imply default listen, got %q", c.STUNListen)
	}

	t.Setenv("STUN_PUBLIC_ADDR", "")
	c, err = FromEnv()
	if err != nil {
		t.Fatalf("from env: %v", err)
	}
	if c.STUNListen != "" || c.STUNPublicAddr != "" {
		t.Fatalf("default must be disabled, got listen=%q public=%q", c.STUNListen, c.STUNPublicAddr)
	}
}
