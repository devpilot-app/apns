package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/devpilot-app/apns/internal/store"
	"github.com/devpilot-app/apns/pkg/wire"
)

// daemonEvent 构造形态合法的上行事件。
func daemonEvent(msgID, eventID string) wire.Envelope {
	return wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: msgID, EventID: eventID,
		Type: wire.EventTaskComplete, Agent: wire.AgentClaude,
		DaemonID: testDaemonID, SessionID: "sess_1", TS: time.Now().Unix(),
		Payload: wire.Payload{ReplySummary: "done"},
	}
}

// seedPendingApproval 落一条待决审批(relay 侧 store 直种,决策测试共用底座)。
func seedPendingApproval(t *testing.T, env *testEnv, approvalID string) store.Pending {
	t.Helper()
	now := time.Now().Unix()
	ev := wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_seed", EventID: "ev_" + approvalID,
		ApprovalID: approvalID, Type: wire.EventApprovalRequired, Agent: wire.AgentClaude,
		DaemonID: testDaemonID, SessionID: "sess_1", TS: now,
		Payload: wire.Payload{ToolName: "Bash"},
	}
	if _, _, err := env.store.AppendInbox(testDaemonID, ev, now); err != nil {
		t.Fatal(err)
	}
	p := store.Pending{
		ApprovalID: approvalID, DaemonID: testDaemonID, Event: ev, Status: "pending",
		CreatedAt: now, ExpiresAt: now + 1800,
	}
	if err := env.store.PutPending(p); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestEventsBatchAndAcks 批量上报:逐条 ingest、按序 ack、accepted 清账、
// 重复事件 dedup-accepted、坏 envelope / 跨 daemon 逐条 rejected。
func TestEventsBatchAndAcks(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	batch := []wire.Envelope{
		daemonEvent("m_1", "ev_1"),
		daemonEvent("m_2", "ev_2"),
		daemonEvent("m_3", "ev_1"),   // 重复 event_id → dedup accepted
		{V: 99, Kind: wire.KindEvent, MsgID: "m_4", EventID: "ev_4", // 坏版本
			Type: wire.EventTaskComplete, Agent: wire.AgentClaude,
			DaemonID: testDaemonID, SessionID: "s", TS: 1},
		func() wire.Envelope { e := daemonEvent("m_5", "ev_5"); e.DaemonID = "dd_other"; return e }(), // 跨 daemon
	}
	resp, body := env.post(t, "/v1/events", wire.EventsRequest{Events: batch}, env.cred)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("batch should 200: %d %s", resp.StatusCode, body)
	}
	var out wire.EventsResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode acks: %v (%s)", err, body)
	}
	if len(out.Acks) != len(batch) {
		t.Fatalf("acks must be same order/size: %d vs %d", len(out.Acks), len(batch))
	}
	for i, want := range []wire.AckStatus{wire.AckAccepted, wire.AckAccepted, wire.AckAccepted, wire.AckRejected, wire.AckRejected} {
		if out.Acks[i].Status != want {
			t.Fatalf("ack[%d] = %s, want %s", i, out.Acks[i].Status, want)
		}
		if out.Acks[i].EventID != batch[i].EventID {
			t.Fatalf("ack[%d] event_id mismatch", i)
		}
	}
	if events, _, err := env.store.InboxSince(testDaemonID, 0, 0, 100); err != nil || len(events) != 2 {
		t.Fatalf("inbox should hold the 2 unique events: %v, %d", err, len(events))
	}

	// 空 batch 400 / 超批量 413。
	resp, _ = env.post(t, "/v1/events", wire.EventsRequest{}, env.cred)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty batch should 400: %d", resp.StatusCode)
	}
	big := make([]wire.Envelope, wire.MaxBatchEvents+1)
	for i := range big {
		big[i] = daemonEvent("mb", "evb")
	}
	resp, _ = env.post(t, "/v1/events", wire.EventsRequest{Events: big}, env.cred)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized batch should 413: %d", resp.StatusCode)
	}
}

// TestWaitReplaysUndeliveredDecisions 决策补发即时返回(WSS replayDecisions
// 的 HTTP 等价物);acks 之后不再重放。
func TestWaitReplaysUndeliveredDecisions(t *testing.T) {
	env := newTestEnvOpts(t, testEnvOpts{WaitTimeout: 300 * time.Millisecond})
	env.registerAndPair(t)
	seedPendingApproval(t, env, "apv_wait1")

	// 设备决策(REST 与 WSS 共路)→ 落 pending + DeliverUntil。
	resp, body := env.post(t, "/v1/decisions", map[string]any{
		"approval_id": "apv_wait1", "decision": "allow"}, env.deviceCr)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "accepted") {
		t.Fatalf("decide should accept: %d %s", resp.StatusCode, body)
	}

	// daemon 首次 wait:补发立即可见。
	resp, body = env.doXFF(t, http.MethodGet, "/v1/daemon/wait", nil, env.cred, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("wait should 200 with decisions: %d %s", resp.StatusCode, body)
	}
	var out wire.WaitResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode wait: %v (%s)", err, body)
	}
	if len(out.Decisions) != 1 || out.Decisions[0].ApprovalID != "apv_wait1" {
		t.Fatalf("decision replay missing: %+v", out.Decisions)
	}
	if out.ServerTS <= 0 {
		t.Fatalf("server_ts missing")
	}

	// 回执 → 不再补发(下一拍 204)。
	resp, body = env.post(t, "/v1/daemon/acks", wire.AcksRequest{Acks: []wire.DecisionAck{
		{ApprovalID: "apv_wait1", Status: wire.AckAccepted}}}, env.cred)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("acks should 204: %d %s", resp.StatusCode, body)
	}
	resp, body = env.doXFF(t, http.MethodGet, "/v1/daemon/wait", nil, env.cred, "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("wait after ack should 204: %d %s", resp.StatusCode, body)
	}
}

// TestWaitParksAndWakesByDecision 空载挂起 → 决策落地唤醒 → 同请求返回补发
// (长轮询的核心闭环)。
func TestWaitParksAndWakesByDecision(t *testing.T) {
	env := newTestEnvOpts(t, testEnvOpts{WaitTimeout: 5 * time.Second})
	env.registerAndPair(t)
	seedPendingApproval(t, env, "apv_wake1")

	type result struct {
		status int
		body   []byte
	}
	done := make(chan result, 1)
	go func() {
		resp, body := env.doXFF(t, http.MethodGet, "/v1/daemon/wait?timeout=5", nil, env.cred, "")
		done <- result{resp.StatusCode, body}
	}()

	// 等 wait 确实挂上(presence 落地)再决策。
	deadline := time.Now().Add(5 * time.Second)
	for env.hub.HTTPDaemonsPresent() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if env.hub.HTTPDaemonsPresent() != 1 {
		t.Fatal("wait should register presence")
	}
	resp, body := env.post(t, "/v1/decisions", map[string]any{
		"approval_id": "apv_wake1", "decision": "allow"}, env.deviceCr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decide: %d %s", resp.StatusCode, body)
	}

	select {
	case got := <-done:
		if got.status != http.StatusOK {
			t.Fatalf("woken wait should 200: %d %s", got.status, got.body)
		}
		var out wire.WaitResponse
		if err := json.Unmarshal(got.body, &out); err != nil {
			t.Fatalf("decode: %v (%s)", err, got.body)
		}
		if len(out.Decisions) != 1 || out.Decisions[0].ApprovalID != "apv_wake1" {
			t.Fatalf("woken decisions mismatch: %+v", out.Decisions)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("parked wait never woke")
	}
}

// TestWaitSuperseded 每 daemon 一挂起:第二个 wait 到达立即顶掉第一个
// (旧请求醒来空收集 → 204)。
func TestWaitSuperseded(t *testing.T) {
	env := newTestEnvOpts(t, testEnvOpts{WaitTimeout: 10 * time.Second})
	env.registerAndPair(t)

	type result struct {
		status int
	}
	first := make(chan result, 1)
	go func() {
		resp, _ := env.doXFF(t, http.MethodGet, "/v1/daemon/wait?timeout=10", nil, env.cred, "")
		first <- result{resp.StatusCode}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for env.hub.HTTPDaemonsPresent() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	// 第二个 wait:顶掉第一个。
	resp, _ := env.doXFF(t, http.MethodGet, "/v1/daemon/wait?timeout=1", nil, env.cred, "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("second wait (empty store) should 204: %d", resp.StatusCode)
	}
	select {
	case got := <-first:
		if got.status != http.StatusNoContent {
			t.Fatalf("superseded wait should 204: %d", got.status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("superseded wait never settled")
	}
}

// TestSignalCompletesRendezvous 全链路:hook 无 WS、只挂 wait → 设备 offer
// 经 rendezvous 入队 → wait 领取 → hook answer 经 /v1/signal 完成挂起请求
// (answer 在手机的 HTTP 响应里落地)。
func TestSignalCompletesRendezvous(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	// hook 形态:无 WS 连接,只有长轮询在挂。
	type waitResult struct {
		status int
		body   []byte
	}
	waitCh := make(chan waitResult, 1)
	go func() {
		resp, body := env.doXFF(t, http.MethodGet, "/v1/daemon/wait?timeout=5", nil, env.cred, "")
		waitCh <- waitResult{resp.StatusCode, body}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for env.hub.HTTPDaemonsPresent() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	// 设备发起会合:offer 经 rendezvous → SignalToDaemon 入队 → wait 唤醒。
	type rdvResult struct {
		status int
		body   []byte
	}
	rdvCh := make(chan rdvResult, 1)
	go func() {
		resp, body := env.post(t, "/v1/rendezvous", offerFor(testDaemonID), env.deviceCr)
		rdvCh <- rdvResult{resp.StatusCode, body}
	}()

	var waitGot waitResult
	select {
	case waitGot = <-waitCh:
	case <-time.After(10 * time.Second):
		t.Fatal("wait never woke after rendezvous offer")
	}
	if waitGot.status != http.StatusOK {
		t.Fatalf("wait should 200 with signals: %d %s", waitGot.status, waitGot.body)
	}
	var out wire.WaitResponse
	if err := json.Unmarshal(waitGot.body, &out); err != nil {
		t.Fatalf("decode wait: %v (%s)", err, waitGot.body)
	}
	if len(out.Signals) != 1 || out.Signals[0].DeviceID != env.deviceID {
		t.Fatalf("queued signal missing/stamped wrong: %+v", out.Signals)
	}

	// hook answer(每次新 msg_id,DeviceID 回填目标设备)→ 挂起的 rendezvous
	// 在同一响应里拿到 answer。
	answer := wire.P2PSignal{
		V: wire.Version, Kind: wire.KindP2PSignal, MsgID: "m_answer_http",
		DaemonID: testDaemonID, DeviceID: env.deviceID,
		Body: `{"version":1,"phase":"answer"}`, TS: time.Now().Unix(),
	}
	resp, body := env.post(t, "/v1/signal", answer, env.cred)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("signal should 204 (completes parked rendezvous): %d %s", resp.StatusCode, body)
	}

	select {
	case got := <-rdvCh:
		if got.status != http.StatusOK {
			t.Fatalf("rendezvous should 200: %d %s", got.status, got.body)
		}
		var sig wire.P2PSignal
		if err := json.Unmarshal(got.body, &sig); err != nil {
			t.Fatalf("answer body: %v (%s)", err, got.body)
		}
		if sig.Body != answer.Body {
			t.Fatalf("answer mismatch: %s", sig.Body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("rendezvous never completed")
	}
}

// TestSignalWithoutWaiter 未绑定设备 403;无挂起会合且无 WS App 时 202
// (受理无投递,与 WSS 静默丢弃语义对齐)。
func TestSignalWithoutWaiter(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	answer := func(deviceID string) wire.P2PSignal {
		return wire.P2PSignal{
			V: wire.Version, Kind: wire.KindP2PSignal, MsgID: "m_a",
			DaemonID: testDaemonID, DeviceID: deviceID,
			Body: `{"version":1,"phase":"answer"}`, TS: time.Now().Unix(),
		}
	}

	resp, _ := env.post(t, "/v1/signal", answer("dv_unbound"), env.cred)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unbound device should 403: %d", resp.StatusCode)
	}
	resp, _ = env.post(t, "/v1/signal", answer(env.deviceID), env.cred)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("no waiter should 202: %d", resp.StatusCode)
	}
}

// TestPresenceCoversParkWindow 挂起窗内 presence 恒 1：在场证明是「挂起
// 本身」，按 park 开始 +5s 宽限判定会把 25s 挂起窗变成 20% 占空比——
// rendezvous 会把在线 hook 误判离线（真机 2a 部署当晚实锤的 bug）。
func TestPresenceCoversParkWindow(t *testing.T) {
	env := newTestEnvOpts(t, testEnvOpts{WaitTimeout: 8 * time.Second})
	env.registerAndPair(t)

	done := make(chan int, 1)
	go func() {
		resp, _ := env.doXFF(t, http.MethodGet, "/v1/daemon/wait?timeout=8", nil, env.cred, "")
		done <- resp.StatusCode
	}()
	deadline := time.Now().Add(5 * time.Second)
	for env.hub.HTTPDaemonsPresent() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if env.hub.HTTPDaemonsPresent() != 1 {
		t.Fatal("park 后 presence 应立即为 1")
	}

	// 7s 处采样：远超旧判据的 5s 宽限，但仍在挂起窗内——必须仍在场。
	time.Sleep(7 * time.Second)
	if env.hub.HTTPDaemonsPresent() != 1 {
		t.Fatal("挂起窗内 presence 不得掉 0（占空比 bug 回归钉）")
	}

	select {
	case code := <-done:
		if code != http.StatusNoContent {
			t.Fatalf("park 超时应 204: %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("wait never settled")
	}
	// 过期 + 宽限后掉 0（离线判定）。
	time.Sleep(6 * time.Second)
	if env.hub.HTTPDaemonsPresent() != 0 {
		t.Fatal("挂起过期且超宽限后 presence 应为 0")
	}
}
