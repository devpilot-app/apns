package quota

import (
	"sync"
	"testing"
	"time"

	"github.com/devpilot-app/apns/internal/store"
	"github.com/devpilot-app/apns/pkg/wire"
)

// testClock 单线程测试用的假时钟。
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

const daemonID = "dd_0123456789abcdef0123456789abcdef"

func newEngine(t *testing.T, mutate func(*Config)) (*Engine, *testClock) {
	t.Helper()
	clk := &testClock{t: time.Unix(1_760_000_000, 0)}
	cfg := Config{
		RateEventFree:   3,
		RateEventPro:    6,
		RateEventWindow: time.Minute,
		QuotaDailyFree:  5,
		QuotaDailyPro:   10,
		Now:             clk.Now,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	return New(cfg), clk
}

func TestEventRateLimit(t *testing.T) {
	e, clk := newEngine(t, nil)
	for range 3 {
		if !e.AllowEvent(store.TierFree, daemonID, wire.EventToolRunning) {
			t.Fatal("窗口内前 3 个事件应放行")
		}
	}
	if e.AllowEvent(store.TierFree, daemonID, wire.EventToolRunning) {
		t.Fatal("第 4 个事件应被速率闸拒绝")
	}
	// 一个窗口后线性补充,应再次放行。
	clk.Advance(time.Minute)
	if !e.AllowEvent(store.TierFree, daemonID, wire.EventToolRunning) {
		t.Fatal("窗口滚过后应放行")
	}
}

func TestApprovalExemptFromRate(t *testing.T) {
	e, _ := newEngine(t, func(c *Config) { c.ExemptApprovals = true })
	for range 3 {
		e.AllowEvent(store.TierFree, daemonID, wire.EventToolRunning)
	}
	if e.AllowEvent(store.TierFree, daemonID, wire.EventToolRunning) {
		t.Fatal("普通遥测应被限流")
	}
	// 审批类豁免速率闸,且豁免不消耗令牌。
	for range 5 {
		if !e.AllowEvent(store.TierFree, daemonID, wire.EventApprovalRequired) {
			t.Fatal("审批事件不应被速率闸拦截")
		}
	}
	if !e.AllowEvent(store.TierFree, daemonID, wire.EventTaskComplete) {
		t.Fatal("任务完成事件不应被速率闸拦截")
	}
	if e.AllowEvent(store.TierFree, daemonID, wire.EventToolRunning) {
		t.Fatal("豁免事件不该消耗令牌,普通事件仍应被拒")
	}
}

func TestApprovalNotExemptWhenDisabled(t *testing.T) {
	e, _ := newEngine(t, nil) // ExemptApprovals 缺省 false
	for range 3 {
		e.AllowEvent(store.TierFree, daemonID, wire.EventApprovalRequired)
	}
	if e.AllowEvent(store.TierFree, daemonID, wire.EventApprovalRequired) {
		t.Fatal("未开启豁免时审批也应被限流")
	}
}

func TestTierLimitsAndEmptyTier(t *testing.T) {
	e, _ := newEngine(t, func(c *Config) { c.ExemptApprovals = true })
	// pro 档 6 个;free 档第 4 个就拒。
	for range 6 {
		if !e.AllowEvent(store.TierPro, daemonID, wire.EventToolRunning) {
			t.Fatal("pro 档前 6 个应放行")
		}
	}
	if e.AllowEvent(store.TierPro, daemonID, wire.EventToolRunning) {
		t.Fatal("pro 档第 7 个应拒绝")
	}
	// 空档位(legacy)按 free。
	if e.AllowEvent(store.Tier(""), daemonID, wire.EventToolRunning) {
		t.Fatal("空档位应按 free 限额(此 daemon 的 free 桶已耗尽)")
	}
}

func TestDailyPushQuota(t *testing.T) {
	e, clk := newEngine(t, nil)
	for range 5 {
		if !e.AllowPush(store.TierFree, daemonID) {
			t.Fatal("日内前 5 次推送应放行")
		}
	}
	if e.AllowPush(store.TierFree, daemonID) {
		t.Fatal("第 6 次推送应被日配额拒绝")
	}
	// 同日推进 1 小时仍拒;跨过 UTC 零点后重置。
	clk.Advance(time.Hour)
	if e.AllowPush(store.TierFree, daemonID) {
		t.Fatal("同一 UTC 日内不应重置")
	}
	now := clk.Now()
	nextMidnight := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	clk.Advance(nextMidnight.Sub(now))
	if !e.AllowPush(store.TierFree, daemonID) {
		t.Fatal("跨 UTC 零点后应重置放行")
	}
}

func TestDailyQuotaPerTierSharedState(t *testing.T) {
	e, _ := newEngine(t, nil)
	// free 打满后升 pro:计数按 daemon 累计,不因升档清零。
	for range 5 {
		e.AllowPush(store.TierFree, daemonID)
	}
	if !e.AllowPush(store.TierPro, daemonID) {
		t.Fatal("pro 档日配额 10,应还能推 5 次")
	}
	for range 5 {
		e.AllowPush(store.TierPro, daemonID)
	}
	if e.AllowPush(store.TierPro, daemonID) {
		t.Fatal("pro 档第 11 次应拒绝")
	}
}

func TestDisabledGates(t *testing.T) {
	e, _ := newEngine(t, func(c *Config) {
		c.RateEventFree, c.RateEventPro = 0, 0
		c.QuotaDailyFree, c.QuotaDailyPro = 0, 0
	})
	for range 100 {
		if !e.AllowEvent(store.TierFree, daemonID, wire.EventToolRunning) {
			t.Fatal("速率闸关闭时应全放行")
		}
		if !e.AllowPush(store.TierPro, daemonID) {
			t.Fatal("日配额关闭时应全放行")
		}
	}
}

func TestPruneStaleStates(t *testing.T) {
	e, clk := newEngine(t, func(c *Config) { c.QuotaDailyFree = 1 })
	today := clk.Now().UTC().Unix() / 86400
	// 直接构造两类状态:昨日推送残留(应清)、今日活跃(应留)。
	e.mu.Lock()
	e.states["dd_stale00000000000000000000000"] = &daemonState{day: daily{day: today - 2}}
	e.states["dd_fresh00000000000000000000000"] = &daemonState{
		rate: bucket{tokens: 3, last: clk.Now()}, day: daily{day: today},
	}
	e.pruneLocked(today)
	_, staleKept := e.states["dd_stale00000000000000000000000"]
	_, freshKept := e.states["dd_fresh00000000000000000000000"]
	e.mu.Unlock()
	if staleKept {
		t.Fatal("昨日残留状态应被清理")
	}
	if !freshKept {
		t.Fatal("今日活跃状态不应被清理")
	}
}

// TestPushUsageReadOnlyAndDayRollover PushUsage 只读返回当日用量/限额/复位点:
// 不创建状态、跨 UTC 零点归零、limit<=0 时按关闭上报。
func TestPushUsageReadOnlyAndDayRollover(t *testing.T) {
	e, clk := newEngine(t, nil) // free 5 / pro 10
	// 未活跃 daemon:只读查询,不得插状态。
	used, limit, resetAt := e.PushUsage(store.TierFree, daemonID)
	if used != 0 || limit != 5 {
		t.Fatalf("初始用量 = %d/%d, want 0/5", used, limit)
	}
	e.mu.Lock()
	_, created := e.states[daemonID]
	e.mu.Unlock()
	if created {
		t.Fatal("PushUsage 只读,不得创建 daemon 状态")
	}
	today := clk.Now().UTC().Unix() / 86400
	if resetAt != (today+1)*86400 {
		t.Fatalf("resetAt = %d, want 下一个 UTC 零点 %d", resetAt, (today+1)*86400)
	}
	// 消耗 3 次 → 用量 3;pro 档限额 10。
	for range 3 {
		e.AllowPush(store.TierFree, daemonID)
	}
	used, limit, _ = e.PushUsage(store.TierFree, daemonID)
	if used != 3 || limit != 5 {
		t.Fatalf("free 用量 = %d/%d, want 3/5", used, limit)
	}
	if _, limit, _ = e.PushUsage(store.TierPro, daemonID); limit != 10 {
		t.Fatalf("pro 限额 = %d, want 10", limit)
	}
	// 跨日归零。
	now := clk.Now()
	nextMidnight := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	clk.Advance(nextMidnight.Sub(now))
	if used, _, _ = e.PushUsage(store.TierFree, daemonID); used != 0 {
		t.Fatalf("跨日用量 = %d, want 0", used)
	}
}

// TestPushUsageLimitZero 日闸关闭(limit<=0)时 limit 按配置原样返回,调用方
// (server)据此省略 quota 快照。
func TestPushUsageLimitZero(t *testing.T) {
	e, _ := newEngine(t, func(c *Config) { c.QuotaDailyFree, c.QuotaDailyPro = 0, 0 })
	used, limit, _ := e.PushUsage(store.TierFree, daemonID)
	if used != 0 || limit != 0 {
		t.Fatalf("关闭态 = %d/%d, want 0/0", used, limit)
	}
}

// TestClaimExhaustedNoticeOncePerUTCDay 超限提示名额:同 UTC 日仅首次 true,
// Release 后可再认领,跨日自动复位。
func TestClaimExhaustedNoticeOncePerUTCDay(t *testing.T) {
	e, clk := newEngine(t, nil)
	if !e.ClaimExhaustedNotice(daemonID) {
		t.Fatal("首次认领应成功")
	}
	if e.ClaimExhaustedNotice(daemonID) {
		t.Fatal("同日第二次认领应失败")
	}
	e.ReleaseExhaustedNotice(daemonID)
	if !e.ClaimExhaustedNotice(daemonID) {
		t.Fatal("释放后应可重新认领")
	}
	// 跨 UTC 零点:名额随日复位。
	now := clk.Now()
	nextMidnight := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	clk.Advance(nextMidnight.Sub(now))
	if !e.ClaimExhaustedNotice(daemonID) {
		t.Fatal("跨日后应重新可认领")
	}
	// 不同 daemon 互不影响。
	if !e.ClaimExhaustedNotice("dd_other000000000000000000000000") {
		t.Fatal("其他 daemon 应有独立名额")
	}
}

// TestAllowPushConcurrentExactlyLimit 并发扣减不超额(-race 下验证互斥)。
func TestAllowPushConcurrentExactlyLimit(t *testing.T) {
	e, _ := newEngine(t, func(c *Config) { c.QuotaDailyFree = 10 })
	const workers = 50
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.AllowPush(store.TierFree, daemonID) {
				mu.Lock()
				granted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if granted != 10 {
		t.Fatalf("并发放行 = %d, want 恰好 10", granted)
	}
	used, _, _ := e.PushUsage(store.TierFree, daemonID)
	if used != 10 {
		t.Fatalf("PushUsage = %d, want 10", used)
	}
}
