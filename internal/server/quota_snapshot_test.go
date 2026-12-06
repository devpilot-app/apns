package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/devpilot-app/apns/internal/quota"
	"github.com/devpilot-app/apns/internal/store"
	"github.com/devpilot-app/apns/pkg/wire"
)

// getPending 以设备凭据拉一次对账,解码 ResyncResult。
func getPending(t *testing.T, env *testEnv) wire.ResyncResult {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/pending", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+env.deviceCr)
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pending HTTP %d", resp.StatusCode)
	}
	var result wire.ResyncResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

// TestPendingCarriesQuotaSnapshot 配额引擎在场时 /v1/pending 附带日配额
// 快照(加性字段):used 与引擎计数一致,limit 按 daemon 档位,resetAt 是
// 下一个 UTC 零点。
func TestPendingCarriesQuotaSnapshot(t *testing.T) {
	eng := quota.New(quota.Config{QuotaDailyFree: 10, QuotaDailyPro: 3000})
	env := newTestEnvFull(t, nil, eng)
	env.registerAndPair(t)

	// 预扣 3 次推送,快照应如实回 3/10。
	for range 3 {
		eng.AllowPush(store.TierFree, testDaemonID)
	}
	result := getPending(t, env)
	if result.Quota == nil {
		t.Fatal("quota snapshot missing from /v1/pending")
	}
	if result.Quota.Used != 3 || result.Quota.Limit != 10 {
		t.Fatalf("quota = %+v, want used=3 limit=10", result.Quota)
	}
	today := time.Now().UTC().Unix() / 86400
	if result.Quota.ResetAt != (today+1)*86400 {
		t.Fatalf("reset_at = %d, want next UTC midnight %d", result.Quota.ResetAt, (today+1)*86400)
	}

	// 升 pro 后快照跟随档位(limit=3000)。
	if err := env.store.SetDaemonTier(testDaemonID, store.TierPro, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if result = getPending(t, env); result.Quota == nil || result.Quota.Limit != 3000 {
		t.Fatalf("pro quota = %+v, want limit=3000", result.Quota)
	}
}

// TestPendingOmitsQuotaWhenLimitZeroOrNoEngine 自建部署语义:无引擎、或日闸
// 关闭(limit=0)时 quota 字段整个缺席——客户端零感知。
func TestPendingOmitsQuotaWhenLimitZeroOrNoEngine(t *testing.T) {
	// 无引擎。
	env := newTestEnv(t)
	env.registerAndPair(t)
	if result := getPending(t, env); result.Quota != nil {
		t.Fatalf("no engine: quota must be absent, got %+v", result.Quota)
	}

	// 引擎在场但日闸关闭。
	eng := quota.New(quota.Config{QuotaDailyFree: 0, QuotaDailyPro: 0})
	env2 := newTestEnvFull(t, nil, eng)
	env2.registerAndPair(t)
	if result := getPending(t, env2); result.Quota != nil {
		t.Fatalf("limit 0: quota must be absent, got %+v", result.Quota)
	}
}

// —— tier 快照(2026-12-06) ——

// tier 与 quota 同以引擎在场为官方托管部署标志,但 tier 是档位事实、不受
// 日闸开关约束:free/pro 跟随 daemon 档位,limit=0 时 quota 缺席而 tier 照发。
func TestPendingCarriesTierFreeAndPro(t *testing.T) {
	eng := quota.New(quota.Config{QuotaDailyFree: 10, QuotaDailyPro: 3000})
	env := newTestEnvFull(t, nil, eng)
	env.registerAndPair(t)

	if result := getPending(t, env); result.Tier != "free" {
		t.Fatalf("tier = %q, want free", result.Tier)
	}
	if err := env.store.SetDaemonTier(testDaemonID, store.TierPro, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if result := getPending(t, env); result.Tier != "pro" {
		t.Fatalf("tier = %q, want pro", result.Tier)
	}
}

// 日闸关闭(limit=0):quota 缺席,tier 照发——App 的档位不同步横幅不能因
// 运维关闸而失明。
func TestPendingCarriesTierWhenDailyGateOff(t *testing.T) {
	eng := quota.New(quota.Config{QuotaDailyFree: 0, QuotaDailyPro: 0})
	env := newTestEnvFull(t, nil, eng)
	env.registerAndPair(t)

	result := getPending(t, env)
	if result.Quota != nil {
		t.Fatalf("limit 0: quota must be absent, got %+v", result.Quota)
	}
	if result.Tier != "free" {
		t.Fatalf("tier = %q, want free (gate-off must not hide tier)", result.Tier)
	}
}

// 无引擎(自建部署):tier 与 quota 一并缺席。
func TestPendingOmitsTierWithoutQuotaEngine(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)
	if result := getPending(t, env); result.Tier != "" {
		t.Fatalf("no engine: tier must be absent, got %q", result.Tier)
	}
}
