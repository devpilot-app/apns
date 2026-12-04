package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/devpilot-app/apns/pkg/wire"
)

// TestDaemonCloseFlipsPendingAndReconciliationOmitsIt 钉 2026-11-28 真机滞卡案的
// relay 侧修复：daemon 自发 approval_closed 必须翻转 pending 状态——否则
// /v1/pending、对账 pending[] 把已收场审批当 open，sweeper 到期还会补发 expired。
// 2b：ingest 走批量 HTTP 口；对账断言走 GET /v1/pending（WS resync 的等价物）。
func TestDaemonCloseFlipsPendingAndReconciliationOmitsIt(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	approvalID := "apv_" + strings.Repeat("c", 26)
	now := time.Now().Unix()
	required := wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_req", EventID: "ev_req",
		ApprovalID: approvalID, Type: wire.EventApprovalRequired, Agent: wire.AgentClaude,
		DaemonID: testDaemonID, SessionID: "sess_close", TS: now,
		Payload: wire.Payload{ToolName: "Bash", CommandSummary: "sed -i '' …"},
	}
	closed := wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_cls", EventID: "close-" + approvalID,
		ApprovalID: approvalID, Type: wire.EventApprovalClosed, Agent: wire.AgentClaude,
		DaemonID: testDaemonID, SessionID: "sess_close", TS: now + 10,
		Payload: wire.Payload{ToolName: "Bash", CommandSummary: "sed -i '' …", StatusText: wire.CloseReasonCancelled},
	}
	resp, body := env.post(t, "/v1/events", wire.EventsRequest{Events: []wire.Envelope{required, closed}}, env.cred)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ingest HTTP %d: %s", resp.StatusCode, body)
	}
	var out wire.EventsResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	for i, ack := range out.Acks {
		if ack.Status != wire.AckAccepted {
			t.Fatalf("ack[%d] = %s", i, ack.Status)
		}
	}

	p, err := env.store.GetPending(approvalID)
	if err != nil || p.Status != "cancelled" {
		t.Fatalf("pending row after daemon close: status=%q err=%v", p.Status, err)
	}

	// 对账：pending[] 不再包含该审批；events 含 required + closed 两条。
	resp, body = env.doXFF(t, http.MethodGet, "/v1/pending", nil, env.deviceCr, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pending HTTP %d: %s", resp.StatusCode, body)
	}
	var rs wire.ResyncResult
	if err := json.Unmarshal(body, &rs); err != nil {
		t.Fatal(err)
	}
	if len(rs.Pending) != 0 {
		t.Fatalf("closed approval still in reconciliation pending: %+v", rs.Pending)
	}
	if len(rs.Events) != 2 || rs.Events[1].Type != wire.EventApprovalClosed ||
		rs.Events[1].EventID != "close-"+approvalID {
		t.Fatalf("reconciliation events = %+v", rs.Events)
	}

	// 手机迟到点击同一条审批：不作为新决策（App 端收到 expired ack）。
	resp, body = env.post(t, "/v1/decisions",
		map[string]any{"approval_id": approvalID, "decision": "allow"}, env.deviceCr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("late decision HTTP %d: %s", resp.StatusCode, body)
	}
	var st struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	if st.Status != string(wire.AckExpired) {
		t.Fatalf("late decision status = %q (want expired)", st.Status)
	}
}

// TestLateLATokenForClosedApprovalTriggersRetroactiveEnd 钉迟到 token 补发：
// push-to-start 起卡在先、App 上报 per-approval token 在后；token 落库时审批
// 已被 daemon 收场 → 必须对该设备补发 approval_closed end，卡才收得掉。
func TestLateLATokenForClosedApprovalTriggersRetroactiveEnd(t *testing.T) {
	n := newOriginNotifier()
	env := newTestEnvWithNotifier(t, n)
	env.registerAndPair(t)

	approvalID := "apv_" + strings.Repeat("l", 26)
	now := time.Now().Unix()
	required := wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_req", EventID: "ev_req",
		ApprovalID: approvalID, Type: wire.EventApprovalRequired, Agent: wire.AgentClaude,
		DaemonID: testDaemonID, SessionID: "sess_late", TS: now,
		Payload: wire.Payload{ToolName: "Read", CommandSummary: "/tmp/a.jpg"},
	}
	closed := wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_cls", EventID: "close-" + approvalID,
		ApprovalID: approvalID, Type: wire.EventApprovalClosed, Agent: wire.AgentClaude,
		DaemonID: testDaemonID, SessionID: "sess_late", TS: now + 5,
		Payload: wire.Payload{ToolName: "Read", CommandSummary: "/tmp/a.jpg", StatusText: wire.CloseReasonCancelled},
	}
	resp, body := env.post(t, "/v1/events", wire.EventsRequest{Events: []wire.Envelope{required, closed}}, env.cred)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ingest HTTP %d: %s", resp.StatusCode, body)
	}
	// 第一腿：当时的 close 扇出（App 未上报 token，真机上是 zero-push，桩里
	// 表现为一次 Notify 调用）。排空它。
	<-n.ch

	// App 迟到上报一审批一卡 token（锁屏 push-to-start 唤醒后 adopt 路径）。
	resp, body = env.post(t, "/v1/la-tokens", map[string]any{
		"daemon_id": testDaemonID, "session_id": "sess_late",
		"approval_id": approvalID, "push_token": "late-token-00", "event": "start",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("la-tokens HTTP %d: %s", resp.StatusCode, body)
	}

	// 补发腿：该设备收到 approval_closed（end）。
	select {
	case got := <-n.ch:
		if got.env.Type != wire.EventApprovalClosed || got.env.ApprovalID != approvalID ||
			got.env.Payload.StatusText != wire.CloseReasonCancelled {
			t.Fatalf("retroactive close = %+v", got.env)
		}
		if got.device.ID != env.deviceID {
			t.Fatalf("retroactive close went to %s, want %s", got.device.ID, env.deviceID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no retroactive end push after late la-token")
	}

	// token 已随 end 落库（补发路径经 deliverer 剪除在真桩里不生效，这里只
	// 验证 store 里 token 存在，证明落库未被打断）。
	if _, ok, err := env.store.LATokenForApproval(env.deviceID, approvalID); err != nil || !ok {
		t.Fatalf("token not stored: ok=%v err=%v", ok, err)
	}
}
