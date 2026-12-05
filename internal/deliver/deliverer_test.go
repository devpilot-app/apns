package deliver

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devpilot-app/apns/internal/apns"
	"github.com/devpilot-app/apns/internal/metrics"
	"github.com/devpilot-app/apns/internal/pairing"
	"github.com/devpilot-app/apns/internal/quota"
	"github.com/devpilot-app/apns/internal/store"
	"github.com/devpilot-app/apns/pkg/wire"
)

const (
	testDaemon = "dd_0123456789abcdef0123456789abcdef"
	testCode   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	testNow    = int64(1_760_000_000)
	alertTopic = "com.twotwoba.devpilot"
	laTopic    = "com.twotwoba.devpilot.push-type.liveactivity"
)

type fakePusher struct {
	mu      sync.Mutex
	calls   []apns.Request
	respond func(apns.Request) (apns.Result, error)
}

func (f *fakePusher) Send(_ context.Context, req apns.Request) (apns.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	respond := f.respond
	f.mu.Unlock()
	if respond != nil {
		return respond(req)
	}
	return apns.Result{Status: 200}, nil
}

func (f *fakePusher) TopicFor() string          { return alertTopic }
func (f *fakePusher) LiveActivityTopic() string { return laTopic }
func (f *fakePusher) snapshot() []apns.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]apns.Request, len(f.calls))
	copy(out, f.calls)
	return out
}

// setupStore 创建 daemon + device，并返回设备记录。
func setupStore(t *testing.T, apnsToken string) (*store.Store, store.Device) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.RegisterPairingSession(store.PairingSession{
		CodeHash: pairing.CodeHash(testCode), DaemonID: testDaemon, DaemonName: "mac",
		CredHash:  pairing.SecretHash("0123456789abcdef0123456789abcdef"),
		ExpiresAt: testNow + 900, CreatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	dev := store.Device{
		ID: "dv_0123456789abcdef", CredHash: pairing.SecretHash(strings.Repeat("s", 32)),
		APNSToken: apnsToken, Name: "iPhone",
	}
	if _, _, _, err := s.Pair(pairing.CodeHash(testCode), dev, store.TierFree, testNow, false); err != nil {
		t.Fatal(err)
	}
	got, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	return s, got
}

func newDeliverer(t *testing.T, s *store.Store, p Pusher, clock *testClock, throttle time.Duration) (*Deliverer, *metrics.Metrics) {
	return newDelivererWithQuota(t, s, p, clock, throttle, nil)
}

func newDelivererWithQuota(t *testing.T, s *store.Store, p Pusher, clock *testClock, throttle time.Duration, eng *quota.Engine) (*Deliverer, *metrics.Metrics) {
	t.Helper()
	m := metrics.New()
	d := New(Config{
		Store: s, Pusher: p, Metrics: m, Quota: eng,
		Now: clock.Now, Throttle: throttle,
	})
	return d, m
}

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

func event(typ wire.EventType, approvalID string) wire.Envelope {
	return wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_1", EventID: "ev_1",
		ApprovalID: approvalID, Type: typ, Agent: wire.AgentClaude,
		DaemonID: testDaemon, SessionID: "sess_1", TS: testNow,
		Payload: wire.Payload{
			SessionTitle: "Refactor auth module", ToolName: "Bash",
			CommandSummary: "rm -rf build", ReplySummary: "Refactor done",
		},
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestApprovalAlert(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{}
	d, m := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	calls := f.snapshot()
	if len(calls) != 1 {
		t.Fatalf("calls = %d", len(calls))
	}
	req := calls[0]
	if req.DeviceToken != "apns-token" || req.Topic != alertTopic {
		t.Fatalf("req = %+v", req)
	}
	if req.PushType != "alert" || req.Priority != 10 || req.Expiration != testNow+120 {
		t.Fatalf("push params mismatch: %+v", req)
	}
	if req.CollapseID != "apv-apv_1" {
		t.Fatalf("collapse = %q", req.CollapseID)
	}
	payload, ok := req.Payload.(map[string]any)
	if !ok {
		t.Fatalf("payload type = %T", req.Payload)
	}
	aps := payload["aps"].(map[string]any)
	if aps["interruption-level"] != "time-sensitive" || aps["thread-id"] != "approval" {
		t.Fatalf("aps = %+v", aps)
	}
	alert := aps["alert"].(map[string]string)
	if alert["title"] != "Refactor auth module" || !strings.Contains(alert["body"], "Bash") {
		t.Fatalf("alert = %+v", alert)
	}
	if payload["approval_id"] != "apv_1" || payload["daemon_id"] != testDaemon {
		t.Fatalf("custom fields = %+v", payload)
	}
	if !strings.Contains(m.Render(), `devpilot_apns_pushes_total{kind="alert",status="200"} 1`) {
		t.Fatalf("metrics missing push counter:\n%s", m.Render())
	}
}

func TestTaskCompleteAlertPriority(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	d.Notify(context.Background(), dev, event(wire.EventTaskComplete, ""))
	calls := f.snapshot()
	if len(calls) != 1 {
		t.Fatalf("calls = %d", len(calls))
	}
	if calls[0].Priority != 5 || calls[0].Expiration != testNow+86400 {
		t.Fatalf("params = %+v", calls[0])
	}
	if calls[0].CollapseID != "task-sess_1" {
		t.Fatalf("collapse = %q", calls[0].CollapseID)
	}
	payload := calls[0].Payload.(map[string]any)
	alert := payload["aps"].(map[string]any)["alert"].(map[string]string)
	if alert["body"] != "Refactor done" {
		t.Fatalf("body = %q", alert["body"])
	}
}

func TestToolEventSendsNoAlert(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	d.Notify(context.Background(), dev, event(wire.EventToolRunning, ""))
	time.Sleep(50 * time.Millisecond)
	if len(f.snapshot()) != 0 {
		t.Fatal("tool_running should not send alert")
	}
}

func TestLiveActivityThrottleLatestWins(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	d, _ := newDeliverer(t, s, f, clock, 100*time.Millisecond)

	d.Notify(context.Background(), dev, event(wire.EventSessionStarted, ""))
	d.Notify(context.Background(), dev, event(wire.EventToolRunning, ""))
	d.Notify(context.Background(), dev, event(wire.EventSessionEnded, ""))

	waitFor(t, "at least one Live Activity push", func() bool { return len(f.snapshot()) >= 1 })
	time.Sleep(300 * time.Millisecond)

	calls := f.snapshot()
	// 只统计会话进度卡(legacy LA)的推送:云审批卡走独立节流键,session_ended
	// 会另发一条 end,不属本测试的节流断言范围。
	var legacy []apns.Request
	for _, c := range calls {
		if _, ok := c.Payload.(wire.LiveActivityPush); ok {
			legacy = append(legacy, c)
		}
	}
	if len(legacy) > 2 {
		t.Fatalf("too many pushes within 1s: %d", len(legacy))
	}
	last := legacy[len(legacy)-1]
	if last.PushType != "liveactivity" || last.Topic != laTopic || last.DeviceToken != "la-token" {
		t.Fatalf("last = %+v", last)
	}
	push, ok := last.Payload.(wire.LiveActivityPush)
	if !ok {
		t.Fatalf("payload type = %T", last.Payload)
	}
	if push.APS.Event != "end" || push.APS.ContentState.StatusText == "" {
		t.Fatalf("latest event overwritten by stale event: %+v", push.APS)
	}
	if push.APS.ContentState.UpdatedAt != testNow || push.APS.Timestamp != testNow {
		t.Fatalf("timestamps should be relay send time: %+v", push.APS)
	}
}

func TestLiveActivityPruneOn410(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "dead-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{respond: func(req apns.Request) (apns.Result, error) {
		if req.PushType == "liveactivity" {
			return apns.Result{Status: 410, Reason: "Unregistered", Prune: true}, nil
		}
		return apns.Result{Status: 200}, nil
	}}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, 10*time.Millisecond)

	d.Notify(context.Background(), dev, event(wire.EventToolRunning, ""))
	waitFor(t, "LA token pruned", func() bool {
		tokens, err := s.LATokensForDaemon(testDaemon)
		return err == nil && len(tokens) == 0
	})
}

func TestAlertPruneClearsDeviceToken(t *testing.T) {
	s, dev := setupStore(t, "dead-token")
	f := &fakePusher{respond: func(apns.Request) (apns.Result, error) {
		return apns.Result{Status: 410, Reason: "Unregistered", Prune: true}, nil
	}}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	got, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.APNSToken != "" {
		t.Fatalf("stale token not cleared: %q", got.APNSToken)
	}
}

func TestDeviceWithoutAlertTokenStillGetsLiveActivity(t *testing.T) {
	s, dev := setupStore(t, "")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, 10*time.Millisecond)

	d.Notify(context.Background(), dev, event(wire.EventToolRunning, ""))
	waitFor(t, "only LA push", func() bool { return len(f.snapshot()) == 1 })
	req := f.snapshot()[0]
	if req.PushType != "liveactivity" || req.DeviceToken != "la-token" {
		t.Fatalf("req = %+v", req)
	}
}

// TestDailyQuotaBlocksAlert 日配额打满后 alert 不再发,APNs 零调用。
func TestDailyQuotaBlocksAlert(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d, m := newDelivererWithQuota(t, s, f, clock, time.Second, eng)

	// alert 路径同步执行:第一条发出,第二条被日配额拦截。
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_2"))
	if calls := f.snapshot(); len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
	if !strings.Contains(m.Render(), `devpilot_quota_rejected_total{kind="push_alert"} 1`) {
		t.Fatalf("metrics missing quota rejection counter:\n%s", m.Render())
	}
	// 被拒推送不触碰 token(无 prune 副作用)。
	got, err := s.Device(dev.ID)
	if err != nil || got.APNSToken != "apns-token" {
		t.Fatalf("token should not be modified: %+v %v", got, err)
	}
}

// TestDailyQuotaBlocksLiveActivity 日配额同样约束 LA 推送(最频繁的成本来源)。
func TestDailyQuotaBlocksLiveActivity(t *testing.T) {
	s, dev := setupStore(t, "")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d, m := newDelivererWithQuota(t, s, f, clock, 10*time.Millisecond, eng)

	d.Notify(context.Background(), dev, event(wire.EventToolRunning, ""))
	waitFor(t, "first LA push", func() bool { return len(f.snapshot()) == 1 })
	d.Notify(context.Background(), dev, event(wire.EventToolFinished, ""))
	time.Sleep(100 * time.Millisecond)
	if calls := f.snapshot(); len(calls) != 1 {
		t.Fatalf("LA push should be blocked after daily quota is exhausted: %d", len(calls))
	}
	if !strings.Contains(m.Render(), `devpilot_quota_rejected_total{kind="push_liveactivity"} 1`) {
		t.Fatalf("metrics missing LA quota rejection counter:\n%s", m.Render())
	}
}

func TestThrottlerLatestWins(t *testing.T) {
	th := NewThrottler(20*time.Millisecond, time.Second)
	var mu sync.Mutex
	var ran []int
	for i := range 3 {
		idx := i
		th.Do("k", func() {
			mu.Lock()
			ran = append(ran, idx)
			mu.Unlock()
		})
	}
	waitFor(t, "executed at least once", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(ran) >= 1
	})
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(ran) > 2 {
		t.Fatalf("execution count = %v", ran)
	}
	if ran[len(ran)-1] != 2 {
		t.Fatalf("latest action did not win: %v", ran)
	}
}

// TestApprovalClosedReplacementAlert close 替换推送：只发给「确实收到过这条
// 审批 alert」的设备（同一 Deliverer 先投过 approval_required），同 collapse-id
// 让已投递横幅「变脸」，无声、无打断级别、60s 短过期，正文按 close reason
// 映射，category 不带动作按钮（审批已终结）。
func TestApprovalClosedReplacementAlert(t *testing.T) {
	s, dev := setupStore(t, "apns-token")

	cases := []struct {
		reason string
		body   string
	}{
		{wire.CloseReasonApproved, "Approved"},
		{wire.CloseReasonDenied, "Denied"},
		{wire.CloseReasonExpired, "Missed approval — open the session to continue"},
		{wire.CloseReasonCancelled, "Answered at terminal"},
	}
	for i, c := range cases {
		f := &fakePusher{}
		d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

		// 先投审批 alert：设备没有 push-to-start token，审批走通知面。
		d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
		env := event(wire.EventApprovalClosed, "apv_1")
		env.Payload.StatusText = c.reason
		d.Notify(context.Background(), dev, env)
		calls := f.snapshot()
		if len(calls) != 2 {
			t.Fatalf("case %d (%s): calls = %d, want [approval alert, replacement]", i, c.reason, len(calls))
		}
		req := calls[1]
		if req.PushType != "alert" || req.Priority != 10 || req.Expiration != testNow+closeExpiry {
			t.Fatalf("params = %+v", req)
		}
		if req.CollapseID != "apv-apv_1" {
			t.Fatalf("collapse = %q (must replace the original approval banner)", req.CollapseID)
		}
		aps := req.Payload.(map[string]any)["aps"].(map[string]any)
		if _, ok := aps["sound"]; ok {
			t.Fatal("replacement push must be silent")
		}
		if _, ok := aps["interruption-level"]; ok {
			t.Fatal("replacement push must not interrupt")
		}
		if aps["thread-id"] != "approval" {
			t.Fatalf("aps = %+v", aps)
		}
		if aps["category"] != defaultResolvedCategory {
			t.Fatalf("replacement category = %v, want action-less %s", aps["category"], defaultResolvedCategory)
		}
		if got := aps["alert"].(map[string]string)["body"]; got != c.body {
			t.Fatalf("body = %q, want %q", got, c.body)
		}
	}
}

// TestCloseNoReplacementWithoutApprovalAlert 卡面承载的审批收场不补通知：
// 该设备没收到过审批 alert（LA 已覆盖），close 不得凭空造出一条 Approved。
func TestCloseNoReplacementWithoutApprovalAlert(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	for _, reason := range []string{wire.CloseReasonApproved, wire.CloseReasonDenied, wire.CloseReasonCancelled} {
		env := event(wire.EventApprovalClosed, "apv_1")
		env.Payload.StatusText = reason
		d.Notify(context.Background(), dev, env)
		if calls := f.snapshot(); len(calls) != 0 {
			t.Fatalf("%s: 没发过审批 alert 的设备不得收到替换通知，实际 %d 条", reason, len(calls))
		}
	}
}

// TestCloseNoReplacementToOriginDevice 决策发起设备不收替换通知：用户点按
// 动作时系统已移除那条通知，再推就是新造一条 Approved（2026-11-23 真机）。
// 来源是别的设备/未知时，收到过 alert 的设备照常收到替换通知。
func TestCloseNoReplacementToOriginDevice(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	closeEnv := event(wire.EventApprovalClosed, "apv_1")
	closeEnv.Payload.StatusText = wire.CloseReasonApproved

	// 每个子用例独立的 Deliverer（alerted 记忆是实例态），审批 alert 都先投递。
	run := func(origin string) int {
		f := &fakePusher{}
		d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)
		d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
		d.NotifyResolved(context.Background(), dev, closeEnv, origin)
		return len(f.snapshot())
	}
	if got := run(dev.ID); got != 1 {
		t.Fatalf("决策发起设备不得收到替换通知，实际 %d 条", got)
	}
	if got := run("dv_other"); got != 2 {
		t.Fatalf("其他来源的 close 应发替换通知，实际 %d 条", got)
	}
	if got := run(""); got != 2 {
		t.Fatalf("来源未知的 close 应发替换通知，实际 %d 条", got)
	}
}

// TestMissedApprovalStillNotifiesWithoutAlert expired 是例外：审批由 LA 卡
// 承载、用户错过时，卡被收走后仍要有一条「Missed approval」提醒。
func TestMissedApprovalStillNotifiesWithoutAlert(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	env := event(wire.EventApprovalClosed, "apv_missed")
	env.Payload.StatusText = wire.CloseReasonExpired
	d.Notify(context.Background(), dev, env)
	calls := f.snapshot()
	if len(calls) != 1 {
		t.Fatalf("没发过 alert 的设备，expired 仍应提醒，实际 %d 条", len(calls))
	}
	aps := calls[0].Payload.(map[string]any)["aps"].(map[string]any)
	if got := aps["alert"].(map[string]string)["body"]; got != "Missed approval — open the session to continue" {
		t.Fatalf("body = %q", got)
	}
}

// TestApprovalAlertEnrichment expires_at/主机富集键透传,APNs 过期对齐等待窗;
// category 配置化:配置后用新串,未配置回落旧串(存量 App 分期切换)。
func TestApprovalAlertEnrichment(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	d := New(Config{
		Store: s, Pusher: f, Metrics: metrics.New(), Now: clock.Now, Throttle: time.Second,
		APNSCategory: "DEVPILOT_APPROVAL",
	})

	env := event(wire.EventApprovalRequired, "apv_1")
	env.ExpiresAt = testNow + 1800
	env.Payload.Hostname = "Erics-MacBook.local"
	env.Payload.TmuxSession = "main"
	env.Payload.Cwd = "/Users/eric/Desktop/DevPilot"
	d.Notify(context.Background(), dev, env)

	calls := f.snapshot()
	if len(calls) != 1 {
		t.Fatalf("calls = %d", len(calls))
	}
	if req := calls[0]; req.Expiration != testNow+1800 {
		t.Fatalf("expiration = %d, want wait-window end", req.Expiration)
	}
	payload := calls[0].Payload.(map[string]any)
	if payload["hostname"] != "Erics-MacBook.local" ||
		payload["tmux_session"] != "main" ||
		payload["cwd"] != "/Users/eric/Desktop/DevPilot" ||
		payload["expires_at"] != int64(testNow+1800) {
		t.Fatalf("enrichment keys = %+v", payload)
	}
	if aps := payload["aps"].(map[string]any); aps["category"] != "DEVPILOT_APPROVAL" {
		t.Fatalf("category = %v", aps["category"])
	}

	// 未配置 category → 回落旧串(存量 App 只注册旧 category)。
	f2 := &fakePusher{}
	d2 := New(Config{Store: s, Pusher: f2, Metrics: metrics.New(), Now: clock.Now, Throttle: time.Second})
	d2.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_2"))
	aps2 := f2.snapshot()[0].Payload.(map[string]any)["aps"].(map[string]any)
	if aps2["category"] != legacyApprovalCategory {
		t.Fatalf("fallback category = %v", aps2["category"])
	}
}

// TestQuestionApprovalUsesQuestionCategory 问题类审批走独立 category:
// 审批 category 在 App 侧注册了 Approve/Deny 动作,而问题没有 yes/no 语义
// ——误点 Approve 就是替用户放行 + 让模型猜答案(2026-11-11 拍板)。问题
// 串在 App 侧注册为空动作,点通知本体直达收件箱对应卡。
func TestQuestionApprovalUsesQuestionCategory(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	clock := &testClock{t: time.Unix(testNow, 0)}
	categoryOf := func(f *fakePusher) any {
		t.Helper()
		calls := f.snapshot()
		if len(calls) != 1 {
			t.Fatalf("calls = %d", len(calls))
		}
		return calls[0].Payload.(map[string]any)["aps"].(map[string]any)["category"]
	}
	question := func(approvalID string) wire.Envelope {
		env := event(wire.EventApprovalRequired, approvalID)
		env.Payload.ToolName = "AskUserQuestion"
		env.Payload.Options = []string{"Postgres", "SQLite"}
		return env
	}

	// 默认:问题类 → 问题串，不是审批串
	f := &fakePusher{}
	d := New(Config{Store: s, Pusher: f, Metrics: metrics.New(), Now: clock.Now,
		Throttle: time.Second, APNSCategory: "DEVPILOT_APPROVAL"})
	d.Notify(context.Background(), dev, question("apv_q1"))
	if got := categoryOf(f); got != defaultQuestionCategory {
		t.Fatalf("question category = %v, want %s", got, defaultQuestionCategory)
	}

	// 配置可覆盖（自建部署自定义 category）
	f2 := &fakePusher{}
	d2 := New(Config{Store: s, Pusher: f2, Metrics: metrics.New(), Now: clock.Now,
		Throttle: time.Second, APNSCategory: "DEVPILOT_APPROVAL",
		APNSQuestionCategory: "CUSTOM_QUESTION"})
	d2.Notify(context.Background(), dev, question("apv_q2"))
	if got := categoryOf(f2); got != "CUSTOM_QUESTION" {
		t.Fatalf("configured question category = %v", got)
	}

	// 普通权限审批不受影响
	f3 := &fakePusher{}
	d3 := New(Config{Store: s, Pusher: f3, Metrics: metrics.New(), Now: clock.Now,
		Throttle: time.Second, APNSCategory: "DEVPILOT_APPROVAL"})
	d3.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_perm"))
	if got := categoryOf(f3); got != "DEVPILOT_APPROVAL" {
		t.Fatalf("permission category = %v", got)
	}
}

// TestQuestionExpiredCloseIsSilent 问题类过期不发「Missed approval」通知：
// daemon 的 notify-only 让终端答题不产生决策回流，relay 只能等 pending 过期，
// 这条 expired 不代表用户错过（2026-11-12 真机误报）。
func TestQuestionExpiredCloseIsSilent(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	clock := &testClock{t: time.Unix(testNow, 0)}

	// 问题类 expired close：0 条推送（LA end 无 token 也不会出）
	f := &fakePusher{}
	d := New(Config{Store: s, Pusher: f, Metrics: metrics.New(), Now: clock.Now,
		Throttle: time.Second, APNSCategory: "DEVPILOT_APPROVAL"})
	q := event(wire.EventApprovalClosed, "apv_q_expired")
	q.Payload.ToolName = "AskUserQuestion"
	q.Payload.StatusText = wire.CloseReasonExpired
	d.Notify(context.Background(), dev, q)
	if calls := f.snapshot(); len(calls) != 0 {
		t.Fatalf("问题类 expired close 不得再发通知，实际 %d 条", len(calls))
	}

	// 权限类 expired close：照常提醒（用户真可能错过）
	f2 := &fakePusher{}
	d2 := New(Config{Store: s, Pusher: f2, Metrics: metrics.New(), Now: clock.Now,
		Throttle: time.Second, APNSCategory: "DEVPILOT_APPROVAL"})
	p := event(wire.EventApprovalClosed, "apv_perm_expired")
	p.Payload.StatusText = wire.CloseReasonExpired
	d2.Notify(context.Background(), dev, p)
	if calls := f2.snapshot(); len(calls) != 1 {
		t.Fatalf("权限类 expired 仍应通知，实际 %d 条", len(calls))
	}
}

// TestApprovalPushesExemptFromDailyQuotaKillSwitchOptIn 应急开关（v0.10 旧行为，
// 2026-12-04 起默认关）：QuotaExemptApprovalPushes 置 true 时审批范围推送
// 整体豁免日配额——免费档 1 条/日也能连发审批 alert 与 close 替换。
func TestApprovalPushesExemptFromDailyQuotaKillSwitchOptIn(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	m := metrics.New()
	d := New(Config{Store: s, Pusher: f, Metrics: m, Quota: eng, Now: clock.Now,
		Throttle: time.Second, QuotaExemptApprovalPushes: true})

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_2"))
	closeEnv := event(wire.EventApprovalClosed, "apv_1")
	closeEnv.Payload.StatusText = wire.CloseReasonApproved
	d.Notify(context.Background(), dev, closeEnv)
	if calls := f.snapshot(); len(calls) != 3 {
		t.Fatalf("approval-scope pushes should bypass daily quota: %d", len(calls))
	}
	// HELP 头对零值指标也会出现,须匹配样本行。
	if strings.Contains(m.Render(), "devpilot_quota_rejected_total{") {
		t.Fatalf("unexpected quota rejection:\n%s", m.Render())
	}
}

// TestTelemetryLAStillQuotaCounted 豁免只覆盖审批范围:遥测 LA 照常计数扣配额。
func TestTelemetryLAStillQuotaCounted(t *testing.T) {
	s, dev := setupStore(t, "")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	m := metrics.New()
	d := New(Config{Store: s, Pusher: f, Metrics: m, Quota: eng, Now: clock.Now,
		Throttle: 10 * time.Millisecond, QuotaExemptApprovalPushes: true})

	d.Notify(context.Background(), dev, event(wire.EventToolRunning, ""))
	waitFor(t, "first LA push", func() bool { return len(f.snapshot()) == 1 })
	d.Notify(context.Background(), dev, event(wire.EventToolFinished, ""))
	time.Sleep(100 * time.Millisecond)
	if calls := f.snapshot(); len(calls) != 1 {
		t.Fatalf("telemetry LA should still consume quota: %d", len(calls))
	}
	if !strings.Contains(m.Render(), `devpilot_quota_rejected_total{kind="push_liveactivity"} 1`) {
		t.Fatalf("metrics missing LA quota rejection:\n%s", m.Render())
	}
}

// TestCloudApprovalPushToStart 设备级 push-to-start:无会话 token 时
// approval_required 由 relay 发 start 起卡(attributes-type 必带、stale 对齐
// 等待窗);close 无卡可收,只发通知替换,不碰设备级 token。
func TestCloudApprovalPushToStart(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.SetPushToStartToken(dev.ID, "pts-token", testNow); err != nil {
		t.Fatal(err)
	}
	// Notify 拿到的是事件时刻的设备快照(生产路径 notify() 现查 store),重取。
	dev, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	env := event(wire.EventApprovalRequired, "apv_1")
	env.ExpiresAt = testNow + 1800
	env.Payload.Hostname = "Erics-MacBook.local"
	// 路由线索随卡走：Answer at Terminal 的导航目标必须在卡上（App 冷启动时
	// 收件箱里还没有这张卡）。
	env.Payload.TmuxSession, env.Payload.TmuxWindow = "0", "0"
	env.Payload.TmuxPane, env.Payload.Cwd = "%0", "/Users/eric/Desktop/DevPilot_App/DevPilot-APNS"
	env.Payload.ProjectDir = "/Users/eric/Desktop/DevPilot_App"
	env.Payload.HostIP, env.Payload.User = "192.168.1.134", "eric"
	d.Notify(context.Background(), dev, env)

	calls := f.snapshot()
	var cloud apns.Request
	sawLA := false
	for _, c := range calls {
		if c.PushType == "liveactivity" {
			sawLA = true
			cloud = c
		}
	}
	if !sawLA {
		t.Fatalf("push-to-start LA push missing: %+v", calls)
	}
	if len(calls) != 1 {
		t.Fatalf("卡面已交出去就不得再发审批 alert（卡+通知双份）: %+v", calls)
	}
	if cloud.DeviceToken != "pts-token" || cloud.Topic != laTopic || cloud.Priority != 10 {
		t.Fatalf("cloud push params = %+v", cloud)
	}
	push, ok := cloud.Payload.(wire.CloudApprovalPush)
	if !ok {
		t.Fatalf("payload type = %T", cloud.Payload)
	}
	if push.APS.Event != "start" || push.APS.AttributesType != wire.CloudApprovalAttributesType {
		t.Fatalf("aps = %+v", push.APS)
	}
	if push.APS.Attributes["sessionId"] != "sess_1" || push.APS.Attributes["daemonId"] != testDaemon {
		t.Fatalf("attributes = %+v", push.APS.Attributes)
	}
	st := push.APS.ContentState
	if st.State != wire.CloudStateNeedsYou || st.ExpiresAt != testNow+1800 ||
		st.HostName != "Erics-MacBook.local" || st.ApprovalID != "apv_1" {
		t.Fatalf("content-state = %+v", st)
	}
	if st.TmuxSession != "0" || st.TmuxWindow != "0" || st.TmuxPane != "%0" ||
		st.Cwd != "/Users/eric/Desktop/DevPilot_App/DevPilot-APNS" ||
		st.ProjectDir != "/Users/eric/Desktop/DevPilot_App" || st.HostIP != "192.168.1.134" ||
		st.User != "eric" || st.Agent != string(wire.AgentClaude) {
		t.Fatalf("路由线索必须随卡走: %+v", st)
	}
	if push.APS.StaleDate != testNow+1800+60 {
		t.Fatalf("stale-date = %d", push.APS.StaleDate)
	}

	// close：卡面承载的审批收场不补通知（这台设备没收到过审批 alert），也
	// 不向设备级 token 发 LA。App 未上报该审批的卡 token 时无卡可收，卡面
	// 清理由 App 侧对账兜底。
	before := len(f.snapshot())
	closeEnv := event(wire.EventApprovalClosed, "apv_1")
	closeEnv.Payload.StatusText = wire.CloseReasonApproved
	d.Notify(context.Background(), dev, closeEnv)
	if calls = f.snapshot(); len(calls) != before {
		t.Fatalf("close must not fabricate a replacement alert for a card-covered approval: %d -> %d", before, len(calls))
	}
}

// TestApprovalCardStartNotAcceptedFallsBackToAlert 出卡裁决看 APNs 实际结果：
// start 推送没被受理（传输失败 / 5xx）时回落审批 alert，绝不「无卡无通知」。
func TestApprovalCardStartNotAcceptedFallsBackToAlert(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.SetPushToStartToken(dev.ID, "pts-token", testNow); err != nil {
		t.Fatal(err)
	}
	dev, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{respond: func(req apns.Request) (apns.Result, error) {
		if req.PushType == "liveactivity" {
			return apns.Result{Status: 503, Reason: "ServiceUnavailable"}, nil
		}
		return apns.Result{Status: 200}, nil
	}}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	calls := f.snapshot()
	if len(calls) != 2 || calls[0].PushType != "liveactivity" || calls[1].PushType != "alert" {
		t.Fatalf("want [rejected start, fallback alert], got %+v", calls)
	}
	if calls[1].CollapseID != "apv-apv_1" {
		t.Fatalf("fallback alert collapse = %q", calls[1].CollapseID)
	}
	// push-to-start token 不因 5xx 被剪（只有 410 才剪）。
	got, _ := s.Device(dev.ID)
	if got.PushToStartToken != "pts-token" {
		t.Fatalf("push-to-start token wrongly cleared on 5xx: %q", got.PushToStartToken)
	}
}

// TestApprovalCardPerApprovalLifecycle 一审批一卡：App 为每条审批上报自己的
// 卡 token；close 只 end 对应那张卡（dismissal-date 在过去 = 立即移除），
// 发完剪 token，不波及同会话另一条待决的卡。
func TestApprovalCardPerApprovalLifecycle(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	for approvalID, token := range map[string]string{"apv_a": "la-a", "apv_b": "la-b"} {
		if err := s.PutLAToken(store.LAToken{
			DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
			ApprovalID: approvalID, PushToken: token, UpdatedAt: testNow,
		}); err != nil {
			t.Fatal(err)
		}
	}
	f := &fakePusher{}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	closeEnv := event(wire.EventApprovalClosed, "apv_a")
	closeEnv.Payload.StatusText = wire.CloseReasonApproved
	d.Notify(context.Background(), dev, closeEnv)

	calls := f.snapshot()
	if len(calls) != 1 {
		t.Fatalf("close 只应 end 该审批自己的卡: %+v", calls)
	}
	push := calls[0].Payload.(wire.CloudApprovalPush)
	if calls[0].DeviceToken != "la-a" || calls[0].PushType != "liveactivity" {
		t.Fatalf("end push must target apv_a's card token: %+v", calls[0])
	}
	if push.APS.Event != "end" || push.APS.ContentState.ApprovalID != "apv_a" ||
		push.APS.ContentState.State != wire.CloudStateApproved {
		t.Fatalf("end push = %+v", push.APS)
	}
	if push.APS.DismissalDate >= push.APS.Timestamp {
		t.Fatalf("dismissal-date 必须在过去（立即移除）: %+v", push.APS)
	}
	if _, ok, _ := s.LATokenForApproval(dev.ID, "apv_a"); ok {
		t.Fatal("收场后该审批的卡 token 应被剪除")
	}
	if tok, ok, _ := s.LATokenForApproval(dev.ID, "apv_b"); !ok || tok.PushToken != "la-b" {
		t.Fatalf("同会话另一条审批的卡 token 不得被波及: ok=%v %+v", ok, tok)
	}

	// 重复 close 无 token 可用：不再推送。
	d.Notify(context.Background(), dev, closeEnv)
	if calls = f.snapshot(); len(calls) != 1 {
		t.Fatalf("重复 close 不应再次推送: %+v", calls)
	}
}

// TestSessionEndedEndsAllApprovalCards 会话结束是安全网：该会话名下每条审批
// 自己的卡都收到 end，其他会话的不动。
func TestSessionEndedEndsAllApprovalCards(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	tokens := []store.LAToken{
		{DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1", ApprovalID: "apv_a", PushToken: "la-a", UpdatedAt: testNow},
		{DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1", ApprovalID: "apv_b", PushToken: "la-b", UpdatedAt: testNow},
		{DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_2", ApprovalID: "apv_c", PushToken: "la-c", UpdatedAt: testNow},
	}
	for _, tok := range tokens {
		if err := s.PutLAToken(tok); err != nil {
			t.Fatal(err)
		}
	}
	f := &fakePusher{}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	env := event(wire.EventSessionEnded, "")
	env.SessionID = "sess_1"
	d.Notify(context.Background(), dev, env)

	ended := map[string]bool{}
	for _, c := range f.snapshot() {
		if p, ok := c.Payload.(wire.CloudApprovalPush); ok && p.APS.Event == "end" {
			ended[c.DeviceToken] = true
		}
	}
	if len(ended) != 2 || !ended["la-a"] || !ended["la-b"] {
		t.Fatalf("sess_1 的两张审批卡都应被 end: %v", ended)
	}
	if _, ok, _ := s.LATokenForApproval(dev.ID, "apv_c"); !ok {
		t.Fatal("其他会话的卡 token 不得被剪")
	}
}

// TestSendLiveActivitySkipsApprovalTokens 审批级 token 属于云审批卡：L1 会话
// 进度卡推送不得打到它上面（content-state 形状不同，属隐性串线）。
func TestSendLiveActivitySkipsApprovalTokens(t *testing.T) {
	s, dev := setupStore(t, "")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		ApprovalID: "apv_1", PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	d.Notify(context.Background(), dev, event(wire.EventToolRunning, ""))
	if calls := f.snapshot(); len(calls) != 0 {
		t.Fatalf("L1 推送不得打到审批级 token: %+v", calls)
	}
}

// TestPushToStartPruneOn410 push-to-start token 失效(APNs 410)时立即剪枝,
// 等待 App 下次启动重报。
func TestPushToStartPruneOn410(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.SetPushToStartToken(dev.ID, "pts-token", testNow); err != nil {
		t.Fatal(err)
	}
	dev, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{respond: func(req apns.Request) (apns.Result, error) {
		if req.PushType == "liveactivity" {
			return apns.Result{Status: 410, Reason: "Unregistered", Prune: true}, nil
		}
		return apns.Result{Status: 200}, nil
	}}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	got, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PushToStartToken != "" {
		t.Fatalf("stale push-to-start token not cleared: %q", got.PushToStartToken)
	}
}

// TestCloudApprovalDeadSessionTokenFallsToPushToStart 会话级 token 已死
// (410)时,approval_required 必须剪枝并落 push-to-start 起卡——update 打在
// 死卡上等于什么都没发,若就此返回 true 还会抑制 alert,审批就「无卡无
// 通知」(2026-11-20 真机:锁屏按钮 end 卡后 Intent 侧不注销 token,App
// 挂起错过重报,同会话后续审批对手机完全不可见)。
func TestCloudApprovalDeadSessionTokenFallsToPushToStart(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.SetPushToStartToken(dev.ID, "pts-token", testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	dev, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{respond: func(req apns.Request) (apns.Result, error) {
		if req.DeviceToken == "la-token" {
			return apns.Result{Status: 410, Reason: "Unregistered", Prune: true}, nil
		}
		return apns.Result{Status: 200}, nil
	}}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, time.Second)

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))

	waitFor(t, "push-to-start start push", func() bool {
		for _, c := range f.snapshot() {
			if p, ok := c.Payload.(wire.CloudApprovalPush); ok &&
				c.DeviceToken == "pts-token" && p.APS.Event == "start" {
				return true
			}
		}
		return false
	})
	got, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PushToStartToken != "pts-token" {
		t.Fatalf("push-to-start token wrongly cleared: %q", got.PushToStartToken)
	}
	tokens, err := s.LATokensForDaemon(testDaemon)
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range tokens {
		if tok.SessionID == "sess_1" && tok.PushToken == "la-token" {
			t.Fatalf("dead session token not pruned: %+v", tok)
		}
	}
}

// TestCloudApprovalSessionTokenPreferred 旧版 App 的会话级 token 优先于
// push-to-start：approval_required 走 update(无 start 属性)，close 走
// end(dismissal-date 在过去 = 立即移除)。
func TestCloudApprovalSessionTokenPreferred(t *testing.T) {
	s, dev := setupStore(t, "")
	if err := s.SetPushToStartToken(dev.ID, "pts-token", testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	d, _ := newDeliverer(t, s, f, &testClock{t: time.Unix(testNow, 0)}, 10*time.Millisecond)

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	waitFor(t, "cloud update push", func() bool { return len(f.snapshot()) >= 2 })

	time.Sleep(50 * time.Millisecond) // 越过节流间隔,让 close 的 end 推送放行
	closeEnv := event(wire.EventApprovalClosed, "apv_1")
	closeEnv.Payload.StatusText = wire.CloseReasonDenied
	d.Notify(context.Background(), dev, closeEnv)
	waitFor(t, "cloud end push", func() bool {
		for _, c := range f.snapshot() {
			if p, ok := c.Payload.(wire.CloudApprovalPush); ok && p.APS.Event == "end" {
				return true
			}
		}
		return false
	})

	var update, end wire.CloudApprovalPush
	var endReq apns.Request
	for _, c := range f.snapshot() {
		p, ok := c.Payload.(wire.CloudApprovalPush)
		if !ok {
			continue
		}
		switch p.APS.Event {
		case "update":
			update = p
		case "end":
			end = p
			endReq = c
		}
	}
	if update.APS.AttributesType != "" || update.APS.Attributes != nil {
		t.Fatalf("session-token update must not carry start attributes: %+v", update.APS)
	}
	if update.APS.ContentState.State != wire.CloudStateNeedsYou {
		t.Fatalf("update state = %+v", update.APS.ContentState)
	}
	if end.APS.ContentState.State != wire.CloudStateDenied {
		t.Fatalf("end state = %+v", end.APS.ContentState)
	}
	if end.APS.DismissalDate != testNow-1 {
		t.Fatalf("dismissal-date = %d（应为过去时间，立即移除）", end.APS.DismissalDate)
	}
	if endReq.DeviceToken != "la-token" {
		t.Fatalf("end push should target the session token: %+v", endReq)
	}
}

// TestApprovalBodyBranches 通知正文按工具给自然语言,并剥离 Markdown/JSON 记号。
func TestApprovalBodyBranches(t *testing.T) {
	cases := []struct {
		name    string
		agent   wire.Agent
		tool    string
		summary string
		want    string
	}{
		{"plan", wire.AgentClaude, "ExitPlanMode", "## Plan\n- **Step one**", "Plan ready for review — Plan • Step one"},
		{"plan empty", wire.AgentClaude, "ExitPlanMode", "", "Plan ready for review"},
		{"question", wire.AgentClaude, "AskUserQuestion", "Which database?\n- Postgres", "Claude has a question — Which database? • Postgres"},
		{"tool", wire.AgentCodex, "Bash", "rm -rf build", "Codex wants to run Bash: rm -rf build"},
		{"no tool", wire.Agent(""), "", "", "Agent wants to run a tool"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := wire.Envelope{Agent: tc.agent, Payload: wire.Payload{ToolName: tc.tool, CommandSummary: tc.summary}}
			if got := wire.ApprovalBody(env); got != tc.want {
				t.Fatalf("ApprovalBody = %q want %q", got, tc.want)
			}
		})
	}
}

// putSessionPending 落一条同会话待决审批（ts 可区分到场先后）。
func putSessionPending(t *testing.T, s *store.Store, approvalID string, ts int64) {
	t.Helper()
	env := event(wire.EventApprovalRequired, approvalID)
	env.TS = ts
	env.ExpiresAt = testNow + 1800
	if err := s.PutPending(store.Pending{
		ApprovalID: approvalID, DaemonID: testDaemon, Event: env,
		Status: "pending", CreatedAt: ts, ExpiresAt: testNow + 1800,
	}); err != nil {
		t.Fatal(err)
	}
}

// cloudCalls 过滤出云审批卡（CloudApprovalPush）的推送。
func cloudCalls(t *testing.T, calls []apns.Request) []wire.CloudApprovalPush {
	t.Helper()
	var out []wire.CloudApprovalPush
	for _, c := range calls {
		if p, ok := c.Payload.(wire.CloudApprovalPush); ok {
			out = append(out, p)
		}
	}
	return out
}

// TestApprovalRequiredCarriesSessionPendingCount 并行工具调用同秒多条审批：
// approval_required 推送必须带同会话待决总数（2026-11-22 真机：两条 Read
// 并行，锁屏只见到卡面那条，用户不知道还有第二条）。
func TestApprovalRequiredCarriesSessionPendingCount(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	putSessionPending(t, s, "apv_first", testNow)
	putSessionPending(t, s, "apv_second", testNow+1)
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow+2, 0)}
	d, _ := newDeliverer(t, s, f, clock, 0)

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_second"))
	waitFor(t, "cloud push", func() bool { return len(cloudCalls(t, f.snapshot())) > 0 })

	pushes := cloudCalls(t, f.snapshot())
	last := pushes[len(pushes)-1]
	if last.APS.Event != "update" {
		t.Fatalf("会话 token 在场应为 update: %+v", last.APS)
	}
	if got := last.APS.ContentState.PendingCount; got != 2 {
		t.Fatalf("PendingCount = %d, want 2（同会话两条待决）", got)
	}
}

// TestCloseHandsOffFaceToNextPending 收场分流（2026-11-22 真机案核心）：
// close 时同会话还有待决 → 推「下一条待决」的 update（卡面切过去并带计数），
// 而不是 end 把整张卡收走——否则剩下的审批在锁屏零可见（alert 又被
// 「卡面曾覆盖」抑制过），它的 hook 挂在终端等成「点了没反应」。
func TestCloseHandsOffFaceToNextPending(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	putSessionPending(t, s, "apv_hook", testNow)   // ② DevPilot-Hook/go.mod 位
	putSessionPending(t, s, "apv_apns", testNow+1) // ③ DevPilot-APNS/go.mod 位
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow+2, 0)}
	d, _ := newDeliverer(t, s, f, clock, 0)

	// 用户批掉卡面那条（③），relay 收到它的 close——注意 store 里 ③ 仍
	// pending（daemon 自发 close 路径不落标记），分流查询必须排除本条。
	closeEnv := event(wire.EventApprovalClosed, "apv_apns")
	closeEnv.Payload.StatusText = wire.CloseReasonApproved
	d.Notify(context.Background(), dev, closeEnv)
	waitFor(t, "cloud push", func() bool { return len(cloudCalls(t, f.snapshot())) > 0 })

	pushes := cloudCalls(t, f.snapshot())
	last := pushes[len(pushes)-1]
	if last.APS.Event != "update" {
		t.Fatalf("同会话仍有待决时 close 必须分流为 update, 不是 end: %+v", last.APS)
	}
	if got := last.APS.ContentState.ApprovalID; got != "apv_hook" {
		t.Fatalf("卡面应切到下一条待决 apv_hook, 实际 %q", got)
	}
	if got := last.APS.ContentState.State; got != wire.CloudStateNeedsYou {
		t.Fatalf("分流卡面应为 needsYou, 实际 %q", got)
	}
	if got := last.APS.ContentState.PendingCount; got != 0 {
		t.Fatalf("剩余单条待决时计数 ≤1 应省略(omitempty), 实际 %d", got)
	}
}

// TestCloseHandsOffKeepsCountWhenTwoRemain 收场分流后剩两条：计数必须为 2
// （徽标继续提示「还有下一条」）。
func TestCloseHandsOffKeepsCountWhenTwoRemain(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	putSessionPending(t, s, "apv_a", testNow)
	putSessionPending(t, s, "apv_b", testNow+1)
	putSessionPending(t, s, "apv_c", testNow+2)
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow+3, 0)}
	d, _ := newDeliverer(t, s, f, clock, 0)

	closeEnv := event(wire.EventApprovalClosed, "apv_c")
	closeEnv.Payload.StatusText = wire.CloseReasonDenied
	d.Notify(context.Background(), dev, closeEnv)
	waitFor(t, "cloud push", func() bool { return len(cloudCalls(t, f.snapshot())) > 0 })

	pushes := cloudCalls(t, f.snapshot())
	last := pushes[len(pushes)-1]
	if last.APS.Event != "update" || last.APS.ContentState.ApprovalID != "apv_b" {
		t.Fatalf("卡面应切到最新待决 apv_b: %+v", last.APS)
	}
	if got := last.APS.ContentState.PendingCount; got != 2 {
		t.Fatalf("剩余两条待决计数应为 2, 实际 %d", got)
	}
}

// TestCloseEndsCardWhenSessionDrained 全部收场：无待决时 close 走原 end
// 语义（终态短暂停留后收卡），分流不得改变 drained 会话的收卡行为。
func TestCloseEndsCardWhenSessionDrained(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow+3, 0)}
	d, _ := newDeliverer(t, s, f, clock, 0)

	closeEnv := event(wire.EventApprovalClosed, "apv_only")
	closeEnv.Payload.StatusText = wire.CloseReasonApproved
	d.Notify(context.Background(), dev, closeEnv)
	waitFor(t, "cloud push", func() bool { return len(cloudCalls(t, f.snapshot())) > 0 })

	pushes := cloudCalls(t, f.snapshot())
	last := pushes[len(pushes)-1]
	if last.APS.Event != "end" {
		t.Fatalf("会话已无待决, close 必须仍为 end: %+v", last.APS)
	}
	if last.APS.DismissalDate >= last.APS.Timestamp {
		t.Fatalf("end 推送的 dismissal-date 必须在过去（立即移除）: %+v", last.APS)
	}
}

// TestNotifyOnlyUsesQuestionCategory v0.6.0:notify_only 等待卡(TerminalOnly
// agent 的 PermissionRequest 通知)与问题卡同串——手机上没有可点的决定,
// 复用空动作 category;普通审批卡不受影响。
func TestNotifyOnlyUsesQuestionCategory(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	clock := &testClock{t: time.Unix(testNow, 0)}
	categoryOf := func(f *fakePusher) any {
		t.Helper()
		calls := f.snapshot()
		if len(calls) != 1 {
			t.Fatalf("calls = %d", len(calls))
		}
		return calls[0].Payload.(map[string]any)["aps"].(map[string]any)["category"]
	}
	waiting := func(approvalID string, agent wire.Agent) wire.Envelope {
		env := event(wire.EventApprovalRequired, approvalID)
		env.Agent = agent
		env.Payload.ToolName = "run_shell_command"
		env.Payload.NotifyOnly = true
		return env
	}

	f := &fakePusher{}
	d := New(Config{Store: s, Pusher: f, Metrics: metrics.New(), Now: clock.Now,
		Throttle: time.Second, APNSCategory: "DEVPILOT_APPROVAL"})
	d.Notify(context.Background(), dev, waiting("apv_n1", wire.AgentGemini))
	if got := categoryOf(f); got != defaultQuestionCategory {
		t.Fatalf("notify_only category = %v, want %s", got, defaultQuestionCategory)
	}

	// 闸门模式的审批(不带 notify_only)保持审批串
	f2 := &fakePusher{}
	d2 := New(Config{Store: s, Pusher: f2, Metrics: metrics.New(), Now: clock.Now,
		Throttle: time.Second, APNSCategory: "DEVPILOT_APPROVAL"})
	gate := waiting("apv_n2", wire.AgentGrok)
	gate.Payload.NotifyOnly = false
	d2.Notify(context.Background(), dev, gate)
	if got := categoryOf(f2); got != "DEVPILOT_APPROVAL" {
		t.Fatalf("gate category = %v", got)
	}
}

// TestNotifyOnlyExpiredCloseIsSilent notify_only 等待卡过期不发「Missed
// approval」:用户在终端处置,决策不回流,relay 只能等 pending 过期,
// 这条 expired 不代表用户错过。
func TestNotifyOnlyExpiredCloseIsSilent(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	clock := &testClock{t: time.Unix(testNow, 0)}

	f := &fakePusher{}
	d := New(Config{Store: s, Pusher: f, Metrics: metrics.New(), Now: clock.Now,
		Throttle: time.Second, APNSCategory: "DEVPILOT_APPROVAL"})
	n := event(wire.EventApprovalClosed, "apv_n_expired")
	n.Payload.NotifyOnly = true
	n.Payload.StatusText = wire.CloseReasonExpired
	d.Notify(context.Background(), dev, n)
	if calls := f.snapshot(); len(calls) != 0 {
		t.Fatalf("notify_only expired close 不得再发通知,实际 %d 条", len(calls))
	}
}

// ---------- 日配额计量（2026-12-04 拍板：一次投递 = 1 单位；收场无条件豁免）----------

// isNotice 从请求载荷识别超限提示推送（alerts 的 type 是 wire.EventType 串，
// 提示的 type 是 quota_exhausted，天然可区分）。
func isNotice(req apns.Request) bool {
	m, ok := req.Payload.(map[string]any)
	if !ok {
		return false
	}
	typ, _ := m["type"].(string)
	return typ == quotaNoticeType
}

func countNotices(calls []apns.Request) int {
	n := 0
	for _, c := range calls {
		if isNotice(c) {
			n++
		}
	}
	return n
}

// TestApprovalCard410FallbackRidesSingleQuotaUnit 起卡 410 回落 alert 共用
// 同一配额单位:免费档 1 条/日也必须「有卡或通知」二选一送达,绝不因 410
// 回落把第 10 条烧掉后 alert 又撞墙（不变量 I1:无卡无通知）。
func TestApprovalCard410FallbackRidesSingleQuotaUnit(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.SetPushToStartToken(dev.ID, "pts-token", testNow); err != nil {
		t.Fatal(err)
	}
	dev, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{respond: func(req apns.Request) (apns.Result, error) {
		if req.PushType == "liveactivity" {
			return apns.Result{Status: 410, Reason: "Unregistered", Prune: true}, nil
		}
		return apns.Result{Status: 200}, nil
	}}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d, m := newDelivererWithQuota(t, s, f, clock, time.Second, eng)

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	calls := f.snapshot()
	if len(calls) != 2 || calls[0].PushType != "liveactivity" || calls[1].PushType != "alert" {
		t.Fatalf("want [410 start, fallback alert], got %+v", calls)
	}
	if strings.Contains(m.Render(), "devpilot_quota_rejected_total{") {
		t.Fatalf("回落 alert 不得再扣配额:\n%s", m.Render())
	}
	if used, _, _ := eng.PushUsage(store.TierFree, testDaemon); used != 1 {
		t.Fatalf("一次投递应恰好扣 1 单位,实际 %d", used)
	}
}

// TestQuotaBlockedDeliveryDeniesOnceAndSkipsFallback 超限后起卡被拒:
// 只记一次拒绝指标,alert 回落不再二次扣减/重复提示。
func TestQuotaBlockedDeliveryDeniesOnceAndSkipsFallback(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.SetPushToStartToken(dev.ID, "pts-token", testNow); err != nil {
		t.Fatal(err)
	}
	dev, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d, m := newDelivererWithQuota(t, s, f, clock, time.Second, eng)

	// 第 1 条:起卡成功,烧掉唯一配额。
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	// 第 2 条:起卡被拒,alert 回落同样短路——APNs 零调用。
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_2"))
	calls := f.snapshot()
	if len(calls) != 1 {
		t.Fatalf("超限后不得再出任何 APNs 调用,实际 %+v", calls)
	}
	if !strings.Contains(m.Render(), `devpilot_quota_rejected_total{kind="push_liveactivity:cloud"} 1`) {
		t.Fatalf("应恰好记一次拒绝:\n%s", m.Render())
	}
	if strings.Count(m.Render(), "devpilot_quota_rejected_total{") != 1 {
		t.Fatalf("拒绝指标只能有一行(回落腿不重复计):\n%s", m.Render())
	}
}

// TestTaskCompleteAlertAndLegacyLAOneUnit task_complete 的 alert + 云卡 end +
// 遗留会话 LA end 三条腿共用同一单位(旧版 App 设备)。
func TestTaskCompleteAlertAndLegacyLAOneUnit(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	if err := s.PutLAToken(store.LAToken{
		DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d, _ := newDelivererWithQuota(t, s, f, clock, 10*time.Millisecond, eng)

	d.Notify(context.Background(), dev, event(wire.EventTaskComplete, ""))
	waitFor(t, "all three legs delivered", func() bool { return len(f.snapshot()) >= 3 })
	time.Sleep(50 * time.Millisecond)
	if calls := f.snapshot(); len(calls) != 3 {
		t.Fatalf("task_complete 三腿(alert+云end+遗留LA)都应送达: %d", len(calls))
	}
	if used, _, _ := eng.PushUsage(store.TierFree, testDaemon); used != 1 {
		t.Fatalf("三条腿应共用 1 单位,实际 %d", used)
	}
}

// TestCloseAndSessionEndedAlwaysExempt 收场/会话结束无条件免计日配额:
// 配额打满后审批卡的 end 与残留卡安全网收场仍全部送达(不变量 I4:
// 别处收场也消失,僵尸卡不得因超限滞留)。
func TestCloseAndSessionEndedAlwaysExempt(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	for approvalID, token := range map[string]string{"apv_a": "la-a", "apv_b": "la-b"} {
		if err := s.PutLAToken(store.LAToken{
			DeviceID: dev.ID, DaemonID: testDaemon, SessionID: "sess_1",
			ApprovalID: approvalID, PushToken: token, UpdatedAt: testNow,
		}); err != nil {
			t.Fatal(err)
		}
	}
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d, m := newDelivererWithQuota(t, s, f, clock, time.Second, eng)

	// 烧掉唯一配额(审批 alert,无卡可起)。
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_x"))
	if used, _, _ := eng.PushUsage(store.TierFree, testDaemon); used != 1 {
		t.Fatalf("前置:配额应已耗尽,实际 %d", used)
	}
	// 超限状态下 close apv_a:end 推送必须送达并剪 token。
	closeA := event(wire.EventApprovalClosed, "apv_a")
	closeA.Payload.StatusText = wire.CloseReasonApproved
	d.Notify(context.Background(), dev, closeA)
	// session_ended 安全网:同会话残留的 apv_b 卡也要收走。
	sessEnd := event(wire.EventSessionEnded, "")
	sessEnd.SessionID = "sess_1"
	d.Notify(context.Background(), dev, sessEnd)

	ended := map[string]bool{}
	for _, c := range f.snapshot() {
		if p, ok := c.Payload.(wire.CloudApprovalPush); ok && p.APS.Event == "end" {
			ended[c.DeviceToken] = true
		}
	}
	if !ended["la-a"] || !ended["la-b"] {
		t.Fatalf("超限下两张审批卡仍必须被 end(I4): %v", ended)
	}
	if strings.Contains(m.Render(), "devpilot_quota_rejected_total{") {
		t.Fatalf("收场推送不得记任何拒绝:\n%s", m.Render())
	}
	if used, _, _ := eng.PushUsage(store.TierFree, testDaemon); used != 1 {
		t.Fatalf("收场推送不得扣配额,实际 %d", used)
	}
	if _, ok, _ := s.LATokenForApproval(dev.ID, "apv_a"); ok {
		t.Fatal("送达的 end 应照常剪除卡 token")
	}
}

// TestQuotaChargedPerDevice 配额按设备计:同一事件对两台设备的投递各扣
// 1 单位(与「用户收到的推送条数」口径一致)。
func TestQuotaChargedPerDevice(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	// 第二台设备:注册第二个配对会话并兑换。
	code2 := "ZYXWVUTSRQPONMLKJIHG"
	if err := s.RegisterPairingSession(store.PairingSession{
		CodeHash: pairing.CodeHash(code2), DaemonID: testDaemon, DaemonName: "mac2",
		CredHash:  pairing.SecretHash("fedcba9876543210fedcba9876543210"),
		ExpiresAt: testNow + 900, CreatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	dev2 := store.Device{
		ID: "dv_0123456789abcdef_2", CredHash: pairing.SecretHash(strings.Repeat("t", 32)),
		APNSToken: "apns-token-2", Name: "iPad",
	}
	if _, _, _, err := s.Pair(pairing.CodeHash(code2), dev2, store.TierFree, testNow, true); err != nil {
		t.Fatal(err)
	}
	dev2, err := s.Device(dev2.ID)
	if err != nil {
		t.Fatal(err)
	}

	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d, m := newDelivererWithQuota(t, s, f, clock, time.Second, eng)

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	d.Notify(context.Background(), dev2, event(wire.EventApprovalRequired, "apv_1"))
	calls := f.snapshot()
	if len(calls) != 1 || calls[0].DeviceToken != "apns-token" {
		t.Fatalf("第二台设备应被配额拦截: %+v", calls)
	}
	if !strings.Contains(m.Render(), `devpilot_quota_rejected_total{kind="push_alert"} 1`) {
		t.Fatalf("metrics:\n%s", m.Render())
	}
}

// TestQuotaExhaustedNoticeOncePerDay 免费档首次触顶发一条一次性提示:
// 同 UTC 日不重复、不占配额、载荷无审批键;次日配额重置后不再提示。
func TestQuotaExhaustedNoticeOncePerDay(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 2, Now: clock.Now})
	m := metrics.New()
	d := New(Config{Store: s, Pusher: f, Metrics: m, Quota: eng,
		Now: clock.Now, Throttle: time.Second, QuotaExhaustedNotice: true})

	// 前两条正常送达。
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_2"))
	if n := countNotices(f.snapshot()); n != 0 {
		t.Fatalf("未触顶不得发提示: %d", n)
	}
	// 第 3 条被拒 → 触发提示。
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_3"))
	calls := f.snapshot()
	if len(calls) != 3 {
		t.Fatalf("want [alert, alert, 拒绝+提示], got %+v", calls)
	}
	notice := calls[2]
	if !isNotice(notice) {
		t.Fatalf("第 3 条推送应是超限提示: %+v", notice)
	}
	if notice.PushType != "alert" || notice.Priority != 10 {
		t.Fatalf("notice params = %+v", notice)
	}
	if notice.CollapseID != "quota-"+strconv.FormatInt(testNow/86400, 10) {
		t.Fatalf("collapse = %q", notice.CollapseID)
	}
	payload := notice.Payload.(map[string]any)
	if payload["approval_id"] != nil || payload["event_id"] != nil {
		t.Fatalf("提示不得携带审批键(永不成审批面): %+v", payload)
	}
	if payload["daemon_id"] != testDaemon || payload["limit"] != int64(2) {
		t.Fatalf("payload = %+v", payload)
	}
	aps := payload["aps"].(map[string]any)
	if aps["category"] != defaultQuotaCategory || aps["thread-id"] != "quota" {
		t.Fatalf("aps = %+v", aps)
	}
	if _, hasSound := aps["sound"]; !hasSound {
		t.Fatal("提示应有声音")
	}
	if _, hasInterrupt := aps["interruption-level"]; hasInterrupt {
		t.Fatal("提示不得抢占打断级别")
	}
	// 提示不占配额:用量仍是 2。
	if used, _, _ := eng.PushUsage(store.TierFree, testDaemon); used != 2 {
		t.Fatalf("提示不得扣配额,实际 %d", used)
	}
	// 第 4 条同日被拒:不重复提示。
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_4"))
	if n := countNotices(f.snapshot()); n != 1 {
		t.Fatalf("同日提示只能一条,实际 %d", n)
	}
	if !strings.Contains(m.Render(), `devpilot_apns_pushes_total{kind="quota_notice",status="200"} 1`) {
		t.Fatalf("metrics:\n%s", m.Render())
	}
	// 跨 UTC 零点:配额重置,推送放行且不再有新提示。
	// (apv_4 被拒时 alert 腿短路、无提示——当日累计调用 = 3 alert + 1 提示。)
	now := clock.Now()
	nextMidnight := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	clock.Advance(nextMidnight.Sub(now))
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_5"))
	calls = f.snapshot()
	if len(calls) != 4 || countNotices(calls) != 1 {
		t.Fatalf("次日应恢复推送且无新提示: %+v", calls)
	}
}

// TestQuotaExhaustedNoticeSkippedForProAndWithoutAlertToken Pro 档与无 alert
// token 的设备不发提示(名额也不被无 token 设备消耗)。
func TestQuotaExhaustedNoticeSkippedForProAndWithoutAlertToken(t *testing.T) {
	// Pro 档:收据验签不在 deliverer 层,直接落库 tier=pro。
	s, dev := setupStore(t, "apns-token")
	if err := s.SetDaemonTier(testDaemon, store.TierPro, testNow); err != nil {
		t.Fatal(err)
	}
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyPro: 1, Now: clock.Now})
	d := New(Config{Store: s, Pusher: f, Metrics: metrics.New(), Quota: eng,
		Now: clock.Now, Throttle: time.Second, QuotaExhaustedNotice: true})

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_2"))
	calls := f.snapshot()
	if len(calls) != 1 || countNotices(calls) != 0 {
		t.Fatalf("Pro 触顶不得发提示: %+v", calls)
	}

	// 仅 LA token 的设备(无 alert token):拒绝时不发提示。
	s2, dev2 := setupStore(t, "")
	if err := s2.PutLAToken(store.LAToken{
		DeviceID: dev2.ID, DaemonID: testDaemon, SessionID: "sess_1",
		PushToken: "la-token", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	f2 := &fakePusher{}
	eng2 := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d2 := New(Config{Store: s2, Pusher: f2, Metrics: metrics.New(), Quota: eng2,
		Now: clock.Now, Throttle: 10 * time.Millisecond, QuotaExhaustedNotice: true})
	d2.Notify(context.Background(), dev2, event(wire.EventToolRunning, ""))
	waitFor(t, "first LA push", func() bool { return len(f2.snapshot()) == 1 })
	d2.Notify(context.Background(), dev2, event(wire.EventToolFinished, ""))
	time.Sleep(100 * time.Millisecond)
	if n := countNotices(f2.snapshot()); n != 0 {
		t.Fatalf("无 alert token 的设备不得发提示: %+v", f2.snapshot())
	}
}

// TestQuotaExhaustedNotice410PrunesToken 提示遇 410:剪 alert token 并释放
// 当日名额,同日后续触顶可补发。
func TestQuotaExhaustedNotice410PrunesToken(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{respond: func(req apns.Request) (apns.Result, error) {
		if isNotice(req) {
			return apns.Result{Status: 410, Reason: "Unregistered", Prune: true}, nil
		}
		return apns.Result{Status: 200}, nil
	}}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d := New(Config{Store: s, Pusher: f, Metrics: metrics.New(), Quota: eng,
		Now: clock.Now, Throttle: time.Second, QuotaExhaustedNotice: true})

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_2"))
	got, err := s.Device(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.APNSToken != "" {
		t.Fatalf("失效 token 应被剪除: %q", got.APNSToken)
	}
	// 名额已释放:apv_3 触顶再次尝试提示。
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_3"))
	if n := countNotices(f.snapshot()); n != 2 {
		t.Fatalf("释放后同日应可补发提示,实际 %d 次: %+v", n, f.snapshot())
	}
}

// TestQuotaExhaustedNoticeTransportFailureReleasesClaim 提示传输失败:释放
// 名额让同日后续触顶重试。
func TestQuotaExhaustedNoticeTransportFailureReleasesClaim(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{respond: func(req apns.Request) (apns.Result, error) {
		if isNotice(req) {
			return apns.Result{}, errors.New("connection reset")
		}
		return apns.Result{Status: 200}, nil
	}}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d := New(Config{Store: s, Pusher: f, Metrics: metrics.New(), Quota: eng,
		Now: clock.Now, Throttle: time.Second, QuotaExhaustedNotice: true})

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_2"))
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_3"))
	if n := countNotices(f.snapshot()); n != 2 {
		t.Fatalf("传输失败应释放名额供后续重试,实际 %d 次", n)
	}
}

// TestQuotaExhaustedNoticePayloadCarriesNoApprovalKeys 超限提示永不成审批面
// (不变量 I1/I2 的钉子):载荷不带 approval_id/event_id,topic 走 alert 主题,
// category 空动作串——审批路由分支无从命中,卡面/通知面不可能被它伪造。
func TestQuotaExhaustedNoticePayloadCarriesNoApprovalKeys(t *testing.T) {
	s, dev := setupStore(t, "apns-token")
	f := &fakePusher{}
	clock := &testClock{t: time.Unix(testNow, 0)}
	eng := quota.New(quota.Config{QuotaDailyFree: 1, Now: clock.Now})
	d := New(Config{Store: s, Pusher: f, Metrics: metrics.New(), Quota: eng,
		Now: clock.Now, Throttle: time.Second, QuotaExhaustedNotice: true})

	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_1"))
	d.Notify(context.Background(), dev, event(wire.EventApprovalRequired, "apv_2"))
	notice := f.snapshot()[1]
	if !isNotice(notice) {
		t.Fatalf("第二次投递应触发提示: %+v", notice)
	}
	payload := notice.Payload.(map[string]any)
	for _, key := range []string{"approval_id", "event_id", "session_id"} {
		if _, ok := payload[key]; ok {
			t.Fatalf("提示不得携带 %s(永不成审批面): %+v", key, payload)
		}
	}
	if notice.Topic != alertTopic || notice.CollapseID == "" {
		t.Fatalf("notice = %+v", notice)
	}
}
