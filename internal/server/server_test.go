package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devpilot-app/apns/internal/approval"
	"github.com/devpilot-app/apns/internal/daemonlink"
	"github.com/devpilot-app/apns/internal/metrics"
	"github.com/devpilot-app/apns/internal/pairing"
	"github.com/devpilot-app/apns/internal/proentitlement"
	"github.com/devpilot-app/apns/internal/quota"
	"github.com/devpilot-app/apns/internal/ratelimit"
	"github.com/devpilot-app/apns/internal/rendezvous"
	"github.com/devpilot-app/apns/internal/store"
	"github.com/devpilot-app/apns/pkg/wire"
)

const (
	testDaemonID = "dd_0123456789abcdef0123456789abcdef"
	testCode     = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	testSecret   = "0123456789abcdef0123456789abcdef"
)

type testEnv struct {
	ts       *httptest.Server
	store    *store.Store
	links    *daemonlink.Registry
	cred     string // daemon 凭据
	deviceID string
	deviceCr string
	client   *http.Client
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWithNotifier(t, nil)
}

func newTestEnvWithNotifier(t *testing.T, notifier approval.Notifier) *testEnv {
	return newTestEnvOpts(t, testEnvOpts{Notifier: notifier})
}

func newTestEnvFull(t *testing.T, notifier approval.Notifier, q *quota.Engine) *testEnv {
	return newTestEnvOpts(t, testEnvOpts{Notifier: notifier, Quota: q})
}

type testEnvOpts struct {
	Notifier          approval.Notifier
	Quota             *quota.Engine
	Bans              *ratelimit.BanManager
	TrustedProxyCount int
	MetricsToken      string
	// ProVerifier 非 nil 模拟官方部署的收据验签闸(见 pro_receipt_test.go)。
	ProVerifier *proentitlement.Verifier
	// DirectFeatures 透传给 hub，hello_ack 能力位测试用。
	DirectFeatures []string
	// RendezvousTimeout 覆盖会合挂起窗默认值(超时用例缩短到毫秒级)。
	RendezvousTimeout time.Duration
	// WaitTimeout 覆盖 daemon 长轮询挂起窗默认值(超时用例缩短到毫秒级)。
	WaitTimeout time.Duration
}

func newTestEnvOpts(t *testing.T, o testEnvOpts) *testEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	m := metrics.New()
	// Links 与 Server 必须共用同一注册表(wait 挂起/在场/信令队列)——与
	// main.go 的装配同构。
	rdv := rendezvous.New()
	links := daemonlink.New(daemonlink.Config{})
	engine := approval.New(approval.Config{Store: st, Metrics: m, Notifier: o.Notifier, Quota: o.Quota, Links: links})
	srv, err := New(Config{
		Store: st, Approval: engine, Links: links, Metrics: m,
		Features: o.DirectFeatures,
		Quota:    o.Quota,
		Bans: o.Bans, TrustedProxyCount: o.TrustedProxyCount, MetricsToken: o.MetricsToken,
		ProVerifier: o.ProVerifier, Rendezvous: rdv, RendezvousTimeout: o.RendezvousTimeout,
		WaitTimeout: o.WaitTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testEnv{ts: ts, store: st, links: links, client: ts.Client()}
}

func (e *testEnv) post(t *testing.T, path string, body any, token string) (*http.Response, []byte) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, e.ts.URL+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

// registerAndPair 完成 daemon 注册 + App 兑换，填充测试上下文。
func (e *testEnv) registerAndPair(t *testing.T) {
	t.Helper()
	e.cred = pairing.DaemonCredential(testDaemonID, testSecret)
	resp, body := e.post(t, "/v1/pairing/sessions", map[string]any{
		"code": testCode, "daemon_id": testDaemonID,
		"daemon_cred_hash": pairing.SecretHash(testSecret),
		"daemon_name":      "Eric's MacBook",
		"expires_at":       time.Now().Add(10 * time.Minute).Unix(),
	}, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register pairing session HTTP %d: %s", resp.StatusCode, body)
	}

	resp, body = e.post(t, "/v1/pair", map[string]any{
		"code": testCode, "apns_token": "fake-token", "device_name": "iPhone",
	}, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("pair HTTP %d: %s", resp.StatusCode, body)
	}
	var paired struct {
		DeviceID         string `json:"device_id"`
		DeviceCredential string `json:"device_credential"`
	}
	if err := json.Unmarshal(body, &paired); err != nil {
		t.Fatal(err)
	}
	if paired.DeviceID == "" || paired.DeviceCredential == "" {
		t.Fatalf("pair response missing fields: %s", body)
	}
	e.deviceID = paired.DeviceID
	e.deviceCr = paired.DeviceCredential
}

type recordingNotifier struct {
	ch chan notifyCall
}

type notifyCall struct {
	device store.Device
	env    wire.Envelope
}

func newRecordingNotifier() *recordingNotifier {
	return &recordingNotifier{ch: make(chan notifyCall, 8)}
}

func (n *recordingNotifier) Notify(_ context.Context, device store.Device, env wire.Envelope) {
	n.ch <- notifyCall{device: device, env: env}
}

// TestApprovalFansOutToNotifier 事件 ingest 后必须扇出到 APNs（通知/起卡
// 的唯一投递腿；对账拉取之外 App 事件的另一半）。
func TestApprovalFansOutToNotifier(t *testing.T) {
	n := newRecordingNotifier()
	env := newTestEnvWithNotifier(t, n)
	env.registerAndPair(t)

	approvalID := "apv_" + strings.Repeat("b", 26)
	resp, body := env.post(t, "/v1/events", wire.EventsRequest{Events: []wire.Envelope{{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_ev_n", EventID: "ev_n",
		ApprovalID: approvalID, Type: wire.EventApprovalRequired, Agent: wire.AgentClaude,
		DaemonID: testDaemonID, SessionID: "sess_1", TS: time.Now().Unix(),
		Payload: wire.Payload{ToolName: "Bash", CommandSummary: "rm -rf build"},
	}}}, env.cred)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ingest HTTP %d: %s", resp.StatusCode, body)
	}

	select {
	case got := <-n.ch:
		if got.device.ID != env.deviceID || got.device.APNSToken != "fake-token" {
			t.Fatalf("device = %+v", got.device)
		}
		if got.env.EventID != "ev_n" || got.env.ApprovalID != approvalID {
			t.Fatalf("env = %+v", got.env)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("notifier not called")
	}
}

// 无 choice 的纯 deny = 真拒绝：close 恒 CloseReasonDenied（选项作答
// deny+choice 已分流为 cancelled）。App 离线也经收件箱对账恢复终态。
func TestPlainDenyClosesAsDenied(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	now := time.Now().Unix()
	approvalID := "apv_" + strings.Repeat("d", 26)
	ev := wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_plaindeny", EventID: "ev_plaindeny",
		ApprovalID: approvalID, Type: wire.EventApprovalRequired, Agent: wire.AgentClaude,
		DaemonID: testDaemonID, SessionID: "sess_1", TS: now,
		Payload: wire.Payload{ToolName: "Bash"},
	}
	if _, _, err := env.store.AppendInbox(testDaemonID, ev, now); err != nil {
		t.Fatal(err)
	}
	if err := env.store.PutPending(store.Pending{
		ApprovalID: approvalID, DaemonID: testDaemonID, Event: ev, Status: "pending",
		CreatedAt: now, ExpiresAt: now + 300,
	}); err != nil {
		t.Fatal(err)
	}

	resp, body := env.post(t, "/v1/decisions", map[string]any{"approval_id": approvalID, "decision": "deny"}, env.deviceCr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decide HTTP %d: %s", resp.StatusCode, body)
	}
	// close 已合成入箱（App 离线也能经对账恢复终态）。
	events, _, err := env.store.InboxSince(testDaemonID, 0, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	sawClose := false
	for _, e := range events {
		if e.Type == wire.EventApprovalClosed {
			sawClose = e.EventID == "close-"+approvalID && e.Payload.StatusText == wire.CloseReasonDenied
		}
	}
	if !sawClose {
		t.Fatalf("approval_closed(denied) missing from inbox: %+v", events)
	}
	p, err := env.store.GetPending(approvalID)
	if err != nil || p.Status != "denied" {
		t.Fatalf("pending row after deny: status=%q err=%v", p.Status, err)
	}
}

func TestUnpairedDaemonRejected(t *testing.T) {
	env := newTestEnv(t)
	resp, _ := env.post(t, "/v1/events", wire.EventsRequest{Events: []wire.Envelope{daemonEvent("m_x", "ev_x")}},
		"dpd_dd_ffffffffffffffffffffffffffffffff_"+strings.Repeat("a", 32))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unregistered daemon should 401: %d", resp.StatusCode)
	}
}

func TestPairingCodeOneTime(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)
	resp, body := env.post(t, "/v1/pair", map[string]any{"code": testCode}, "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("reuse code HTTP %d: %s", resp.StatusCode, body)
	}
}

func TestPairingRotationRequiresAuth(t *testing.T) {
	env := newTestEnv(t)
	seedSecret := strings.Repeat("c", 32)
	body := map[string]any{
		"code": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "daemon_id": testDaemonID,
		"daemon_cred_hash": pairing.SecretHash(seedSecret), "daemon_name": "mac",
	}
	if resp, b := env.post(t, "/v1/pairing/sessions", body, ""); resp.StatusCode != http.StatusCreated {
		t.Fatalf("first registration HTTP %d: %s", resp.StatusCode, b)
	}
	// 无旧凭据不能轮换。
	body["code"] = "ZZZZZZZZZZZZZZZZZZZZZZZZZZ"
	body["daemon_cred_hash"] = pairing.SecretHash("newnewnewnewnewnewnewnewnewnewnewnew")
	if resp, b := env.post(t, "/v1/pairing/sessions", body, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated rotation should 401, got %d: %s", resp.StatusCode, b)
	}
	// 持有旧凭据可以轮换。
	oldCred := pairing.DaemonCredential(testDaemonID, seedSecret)
	if resp, b := env.post(t, "/v1/pairing/sessions", body, oldCred); resp.StatusCode != http.StatusCreated {
		t.Fatalf("credential rotation HTTP %d: %s", resp.StatusCode, b)
	}
	if _, ok := env.store.VerifyDaemon(testDaemonID, "newnewnewnewnewnewnewnewnewnewnewnew"); !ok {
		t.Fatal("new credential not active")
	}
	if _, ok := env.store.VerifyDaemon(testDaemonID, seedSecret); ok {
		t.Fatal("old credential still valid")
	}
}

// pairingHintsJSON 解析兑换响应里的主机线索(缺失键 = 空串)。
type pairingHintsJSON struct {
	DeviceID  string `json:"device_id"`
	HostIP    string `json:"host_ip"`
	PublicIP  string `json:"public_ip"`
	Hostname  string `json:"hostname"`
	User      string `json:"user"`
	RawHasKey map[string]json.RawMessage
}

func decodePairingHints(t *testing.T, body []byte) pairingHintsJSON {
	t.Helper()
	var out pairingHintsJSON
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	out.RawHasKey = map[string]json.RawMessage{}
	_ = json.Unmarshal(body, &out.RawHasKey)
	return out
}

// registerHintsAndPair 以给定主机线索登记配对会话并兑换,返回兑换响应体。
func registerHintsAndPair(t *testing.T, env *testEnv, code string, hints map[string]any) []byte {
	t.Helper()
	body := map[string]any{
		"code": code, "daemon_id": testDaemonID,
		"daemon_cred_hash": pairing.SecretHash(testSecret),
		"daemon_name":      "ip-172-31-42-119",
		"expires_at":       time.Now().Add(10 * time.Minute).Unix(),
	}
	for k, v := range hints {
		body[k] = v
	}
	if resp, b := env.post(t, "/v1/pairing/sessions", body, ""); resp.StatusCode != http.StatusCreated {
		t.Fatalf("register pairing session HTTP %d: %s", resp.StatusCode, b)
	}
	resp, respBody := env.post(t, "/v1/pair", map[string]any{
		"code": code, "apns_token": "fake-token", "device_name": "iPhone",
	}, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("pair HTTP %d: %s", resp.StatusCode, respBody)
	}
	return respBody
}

// TestPairingHostHintsRoundTrip 主机线索随配对握手带到兑换响应——云服务器
// 上 App 据此预填可路由地址(此前只有一个不可路由的内部主机名)。
func TestPairingHostHintsRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	env.cred = pairing.DaemonCredential(testDaemonID, testSecret)
	body := registerHintsAndPair(t, env, testCode, map[string]any{
		"host_ip": "172.31.42.119", "public_ip": "52.95.10.7",
		"hostname": "ip-172-31-42-119", "user": "ubuntu",
	})
	got := decodePairingHints(t, body)
	if got.HostIP != "172.31.42.119" || got.PublicIP != "52.95.10.7" ||
		got.Hostname != "ip-172-31-42-119" || got.User != "ubuntu" {
		t.Fatalf("主机线索未随兑换响应带回: %+v", got)
	}
	if got.DeviceID == "" {
		t.Fatalf("既有字段不得受影响: %s", body)
	}
}

// TestPairingHostHintsLegacyOmitted 旧 hook 不发线索:会话照常 201、兑换照常
// 成功,且响应**整组键不发**(而不是发空串——旧 App 忽略未知键,新 App 解出 nil)。
func TestPairingHostHintsLegacyOmitted(t *testing.T) {
	env := newTestEnv(t)
	env.cred = pairing.DaemonCredential(testDaemonID, testSecret)
	body := registerHintsAndPair(t, env, testCode, nil)
	got := decodePairingHints(t, body)
	for _, key := range []string{"host_ip", "public_ip", "hostname", "user"} {
		if _, present := got.RawHasKey[key]; present {
			t.Fatalf("旧 hook 的会话不应带线索键 %q: %s", key, body)
		}
	}
}

// TestPairingHostHintsSanitized 自报线索的形状校验:两个 IP 必须是 IPv4 字面量,
// 主机名/用户名限长。不合规则的值**静默丢弃**而不是拒绝整个会话——线索是
// 尽力而为的预填依据,App 会把用户密码发往该地址的 sshd,形状必须严格。
func TestPairingHostHintsSanitized(t *testing.T) {
	env := newTestEnv(t)
	env.cred = pairing.DaemonCredential(testDaemonID, testSecret)
	code := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	body := registerHintsAndPair(t, env, code, map[string]any{
		"host_ip":   "not-an-ip",
		"public_ip": "52.95.10.7:22", // 带端口 → 非字面量
		"hostname":  strings.Repeat("h", 200),
		"user":      "  ubuntu  ",
	})
	got := decodePairingHints(t, body)
	if _, present := got.RawHasKey["host_ip"]; present {
		t.Fatalf("非 IPv4 字面量应被丢弃: %s", body)
	}
	if _, present := got.RawHasKey["public_ip"]; present {
		t.Fatalf("带端口的地址应被丢弃: %s", body)
	}
	if n := len([]rune(got.Hostname)); n != maxHostHintRunes {
		t.Fatalf("hostname 应截断到 %d,实际 %d", maxHostHintRunes, n)
	}
	if got.User != "ubuntu" {
		t.Fatalf("user 应 trim,得到 %q", got.User)
	}
}

// TestIpv4LiteralShapes 钉 ipv4Literal 的边界:IPv4 字面量原样放行;主机名、
// IPv6、带端口/掩码、前后空白、非规范写法(前导零)一律拒。
func TestIpv4LiteralShapes(t *testing.T) {
	cases := map[string]string{
		"52.95.10.7":       "52.95.10.7",
		"172.31.42.119":    "172.31.42.119",
		"  10.0.0.5  ":     "10.0.0.5",
		"ip-172-31-42-119": "",
		"::1":              "",
		"2001:db8::1":      "",
		"52.95.10.7:22":    "",
		"52.95.10.0/24":    "",
		"052.95.10.7":      "",
		"52.95.10":         "",
		"":                 "",
		"999.1.1.1":        "",
	}
	for in, want := range cases {
		if got := ipv4Literal(in); got != want {
			t.Errorf("ipv4Literal(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHealthAndMetrics(t *testing.T) {
	env := newTestEnv(t)
	for path, want := range map[string]int{
		"/healthz": http.StatusOK,
		"/readyz":  http.StatusOK,
		"/metrics": http.StatusOK,
	} {
		resp, err := env.client.Get(env.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s = %d", path, resp.StatusCode)
		}
	}
}

func TestLATokenREST(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)
	resp, body := env.post(t, "/v1/la-tokens", map[string]any{
		"daemon_id": testDaemonID, "session_id": "sess_1",
		"push_token": "la-token", "event": "start",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("LA token HTTP %d: %s", resp.StatusCode, body)
	}
	tokens, err := env.store.LATokensForDaemon(testDaemonID)
	if err != nil || len(tokens) != 1 || tokens[0].PushToken != "la-token" {
		t.Fatalf("tokens = %+v err=%v", tokens, err)
	}
	resp, _ = env.post(t, "/v1/la-tokens", map[string]any{
		"daemon_id": testDaemonID, "session_id": "sess_1", "event": "end",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("end LA token HTTP %d", resp.StatusCode)
	}
	tokens, _ = env.store.LATokensForDaemon(testDaemonID)
	if len(tokens) != 0 {
		t.Fatal("LA token not deleted")
	}
}

// TestLATokenRESTApprovalScoped 一审批一卡：带 approval_id 的 token 按审批
// 存取——同会话两条审批各自的 token 互不覆盖，也不被会话级 end 误删。
func TestLATokenRESTApprovalScoped(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)
	post := func(body map[string]any) *http.Response {
		resp, bodyBytes := env.post(t, "/v1/la-tokens", body, env.deviceCr)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("la-tokens HTTP %d: %s", resp.StatusCode, bodyBytes)
		}
		return resp
	}
	for _, approvalID := range []string{"apv_a", "apv_b"} {
		post(map[string]any{
			"daemon_id": testDaemonID, "session_id": "sess_1", "approval_id": approvalID,
			"push_token": "la-" + approvalID, "event": "start",
		})
	}
	if tok, ok, err := env.store.LATokenForApproval(env.deviceID, "apv_a"); err != nil || !ok || tok.PushToken != "la-apv_a" {
		t.Fatalf("apv_a token = %+v ok=%v err=%v", tok, ok, err)
	}
	if tok, ok, _ := env.store.LATokenForApproval(env.deviceID, "apv_b"); !ok || tok.PushToken != "la-apv_b" {
		t.Fatalf("apv_b token 被同会话的另一条审批覆盖: %+v", tok)
	}
	// 会话级 end（旧版 App 语义）不得误删审批级 token。
	post(map[string]any{"daemon_id": testDaemonID, "session_id": "sess_1", "event": "end"})
	if _, ok, _ := env.store.LATokenForApproval(env.deviceID, "apv_a"); !ok {
		t.Fatal("会话级 end 不得删除审批级 token")
	}
	// 审批级 end 只删自己那条。
	post(map[string]any{
		"daemon_id": testDaemonID, "session_id": "sess_1", "approval_id": "apv_a", "event": "end",
	})
	if _, ok, _ := env.store.LATokenForApproval(env.deviceID, "apv_a"); ok {
		t.Fatal("审批级 end 未删除对应 token")
	}
	if _, ok, _ := env.store.LATokenForApproval(env.deviceID, "apv_b"); !ok {
		t.Fatal("审批级 end 不得波及另一条审批的 token")
	}
}

// originNotifier 同时实现 approval.Notifier 与 approval.OriginAwareNotifier，记录每条
// 事件合成 close 时的决策来源设备。
type originNotifier struct {
	ch chan originCall
}

type originCall struct {
	device store.Device
	env    wire.Envelope
	origin string
}

func newOriginNotifier() *originNotifier {
	return &originNotifier{ch: make(chan originCall, 8)}
}

func (n *originNotifier) Notify(_ context.Context, device store.Device, env wire.Envelope) {
	n.ch <- originCall{device: device, env: env}
}

func (n *originNotifier) NotifyResolved(_ context.Context, device store.Device, env wire.Envelope, originDeviceID string) {
	n.ch <- originCall{device: device, env: env, origin: originDeviceID}
}

// TestDecisionRESTCarriesOriginDevice REST 决策合成的 close 必须带上发起
// 设备：投递层据此不再给这台设备补发 Approved 替换通知（它点按动作时系统
// 已经移除那条通知、决策管线已收卡）。
func TestDecisionRESTCarriesOriginDevice(t *testing.T) {
	n := newOriginNotifier()
	env := newTestEnvWithNotifier(t, n)
	env.registerAndPair(t)

	now := time.Now().Unix()
	approvalID := "apv_" + strings.Repeat("o", 26)
	ev := wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_origin", EventID: "ev_origin",
		ApprovalID: approvalID, Type: wire.EventApprovalRequired, Agent: wire.AgentClaude,
		DaemonID: testDaemonID, SessionID: "sess_1", TS: now,
		Payload: wire.Payload{ToolName: "Bash"},
	}
	if _, _, err := env.store.AppendInbox(testDaemonID, ev, now); err != nil {
		t.Fatal(err)
	}
	if err := env.store.PutPending(store.Pending{
		ApprovalID: approvalID, DaemonID: testDaemonID, Event: ev, Status: "pending",
		CreatedAt: now, ExpiresAt: now + 1800,
	}); err != nil {
		t.Fatal(err)
	}

	resp, body := env.post(t, "/v1/decisions",
		map[string]any{"approval_id": approvalID, "decision": "allow"}, env.deviceCr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decide HTTP %d: %s", resp.StatusCode, body)
	}
	select {
	case got := <-n.ch:
		if got.env.Type != wire.EventApprovalClosed || got.env.ApprovalID != approvalID {
			t.Fatalf("env = %+v", got.env)
		}
		if got.origin != env.deviceID {
			t.Fatalf("close 必须带上决策发起设备，实际 origin=%q", got.origin)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("notifier not called for synthesized close")
	}
}

// TestEventRateLimitAck 端到端验证速率闸:超限回 AckRejected 且不落库,审批类豁免。
// TestEventRateLimitAck 配额闸走批量口的逐条 ack:前两条遥测 accepted、
// 第三条 rejected、审批类豁免 accepted;被拒事件不落库。
func TestEventRateLimitAck(t *testing.T) {
	eng := quota.New(quota.Config{
		RateEventFree: 2, RateEventPro: 2, RateEventWindow: time.Minute,
		QuotaDailyFree: 100, QuotaDailyPro: 100,
		ExemptApprovals: true,
	})
	env := newTestEnvFull(t, nil, eng)
	env.registerAndPair(t) // 未传 tier → free 档

	mk := func(i int, typ wire.EventType) wire.Envelope {
		return wire.Envelope{
			V: wire.Version, Kind: wire.KindEvent,
			MsgID: fmt.Sprintf("m_rl_%d", i), EventID: fmt.Sprintf("ev_rl_%d", i),
			ApprovalID: fmt.Sprintf("apv_rl_%d", i), Type: typ, Agent: wire.AgentClaude,
			DaemonID: testDaemonID, SessionID: "sess_1", TS: time.Now().Unix(),
			Payload: wire.Payload{ToolName: "Bash"},
		}
	}
	batch := []wire.Envelope{mk(1, wire.EventToolRunning), mk(2, wire.EventToolRunning),
		mk(3, wire.EventToolRunning), mk(4, wire.EventApprovalRequired)}
	resp, body := env.post(t, "/v1/events", wire.EventsRequest{Events: batch}, env.cred)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("batch HTTP %d: %s", resp.StatusCode, body)
	}
	var out wire.EventsResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	want := []wire.AckStatus{wire.AckAccepted, wire.AckAccepted, wire.AckRejected, wire.AckAccepted}
	if len(out.Acks) != len(want) {
		t.Fatalf("acks = %d, want %d", len(out.Acks), len(want))
	}
	for i, w := range want {
		if out.Acks[i].Status != w {
			t.Fatalf("ack[%d] = %s, want %s", i, out.Acks[i].Status, w)
		}
	}
	// 被拒事件不落库:收件箱只有 2 条遥测 + 1 条审批。
	events, _, err := env.store.InboxSince(testDaemonID, 0, 0, 10)
	if err != nil || len(events) != 3 {
		t.Fatalf("inbox should have 3 events: %d err=%v", len(events), err)
	}
}

// TestDeviceLifecycle token 重报与设备自助解绑。
func TestDeviceLifecycle(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	resp, body := env.post(t, "/v1/devices/token", map[string]any{"apns_token": "new-token-xyz"}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("token re-report HTTP %d: %s", resp.StatusCode, body)
	}
	dev, err := env.store.Device(env.deviceID)
	if err != nil || dev.APNSToken != "new-token-xyz" {
		t.Fatalf("token not updated: %+v %v", dev, err)
	}
	// 无凭据 401;空 token 400。
	resp, _ = env.post(t, "/v1/devices/token", map[string]any{"apns_token": "x"}, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing credential should 401: %d", resp.StatusCode)
	}
	resp, _ = env.post(t, "/v1/devices/token", map[string]any{"apns_token": " "}, env.deviceCr)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("blank token should 400: %d", resp.StatusCode)
	}

	// 自助解绑:设备与 LA token 级联删除。
	req, err := http.NewRequest(http.MethodDelete, env.ts.URL+"/v1/device", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+env.deviceCr)
	resp2, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNoContent {
		t.Fatalf("unbind HTTP %d", resp2.StatusCode)
	}
	if _, err := env.store.Device(env.deviceID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("device should be deleted: %v", err)
	}
}

// TestDeleteDaemonRevokesAll daemon 吊销:级联注销,daemon/device 凭据全部失效。
func TestDeleteDaemonRevokesAll(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	req, err := http.NewRequest(http.MethodDelete, env.ts.URL+"/v1/daemon", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+env.cred)
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke HTTP %d", resp.StatusCode)
	}
	if _, err := env.store.Daemon(testDaemonID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("daemon should be cascade-revoked: %v", err)
	}
	// 设备凭据随之失效。
	req2, err := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/pending", nil)
	if err != nil {
		t.Fatal(err)
	}
	req2.Header.Set("Authorization", "Bearer "+env.deviceCr)
	resp2, err := env.client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("device credential should be invalid after revoke: %d", resp2.StatusCode)
	}
	// daemon 凭据同样失效(HTTP 401)。
	resp3, _ := env.post(t, "/v1/events", wire.EventsRequest{Events: []wire.Envelope{daemonEvent("m_revoke_x", "ev_revoke_x")}}, env.cred)
	if resp3.StatusCode != http.StatusUnauthorized {
		t.Fatalf("daemon credential should be invalid after revoke: %d", resp3.StatusCode)
	}
}

// TestDeviceTokenUpdatesTier token 端点顺带刷新 daemon 档位:升级/降级
// 落库;缺 tier 字段旧版兼容不动档;非法档 400 且不落库。HTTP 每请求重
// 鉴权并现读 tier,无连接缓存需踢(WS 时代 KickDaemon 的职责随连接层消失)。
func TestDeviceTokenUpdatesTier(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	resp, body := env.post(t, "/v1/devices/token", map[string]any{
		"apns_token": "tok-1", "tier": "pro",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("upgrade HTTP %d: %s", resp.StatusCode, body)
	}
	d, err := env.store.Daemon(testDaemonID)
	if err != nil || d.Tier != store.TierPro {
		t.Fatalf("tier not upgraded: %+v err=%v", d, err)
	}

	// 降级对称可逆。
	resp, _ = env.post(t, "/v1/devices/token", map[string]any{
		"apns_token": "tok-2", "tier": "free",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("downgrade HTTP %d", resp.StatusCode)
	}
	if d, err = env.store.Daemon(testDaemonID); err != nil || d.Tier != store.TierFree {
		t.Fatalf("tier not downgraded: %+v err=%v", d, err)
	}

	resp, _ = env.post(t, "/v1/devices/token", map[string]any{
		"apns_token": "tok-3", "tier": "vip",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid tier should 400: %d", resp.StatusCode)
	}
	if d, err = env.store.Daemon(testDaemonID); err != nil || d.Tier != store.TierFree {
		t.Fatalf("invalid tier should not persist: %+v err=%v", d, err)
	}
	resp, _ = env.post(t, "/v1/devices/token", map[string]any{"apns_token": "tok-4"}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("missing tier should 204: %d", resp.StatusCode)
	}
	if d, err = env.store.Daemon(testDaemonID); err != nil || d.Tier != store.TierFree {
		t.Fatalf("missing tier should not change tier: %+v err=%v", d, err)
	}
}

// doXFF 带可选 Bearer 与 X-Forwarded-For 的通用请求(限流/封禁测试用)。
func (e *testEnv) doXFF(t *testing.T, method, path string, body any, token, xff string) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

func TestRealIP(t *testing.T) {
	cases := []struct {
		name    string
		remote  string
		xff     string
		trusted int
		want    string
	}{
		{"direct public ignores XFF", "203.0.113.9", "1.2.3.4", 1, "203.0.113.9"},
		{"zero trusted ignores XFF", "10.0.0.2", "1.2.3.4", 0, "10.0.0.2"},
		{"single proxy takes rightmost", "127.0.0.1", "1.2.3.4", 1, "1.2.3.4"},
		{"spoofed left entries ignored", "127.0.0.1", "6.6.6.6, 1.2.3.4", 1, "1.2.3.4"},
		{"two-hop chain takes second from right", "127.0.0.1", "5.5.5.5, 1.2.3.4, 10.0.0.9", 2, "1.2.3.4"},
		{"garbage XFF falls back", "127.0.0.1", "garbage", 1, "127.0.0.1"},
		{"portless RemoteAddr passthrough", "203.0.113.9", "", 0, "203.0.113.9"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := realIP(c.remote, c.xff, c.trusted); got != c.want {
				t.Fatalf("realIP(%q,%q,%d) = %q, want %q", c.remote, c.xff, c.trusted, got, c.want)
			}
		})
	}
}

// TestBanMiddleware fail2ban 闭环:失败累计→封禁→403;环回豁免;他人不受牵连。
func TestBanMiddleware(t *testing.T) {
	bans := ratelimit.NewBanManager(ratelimit.BanConfig{Threshold: 3, Window: time.Minute, TTL: time.Hour})
	env := newTestEnvOpts(t, testEnvOpts{Bans: bans, TrustedProxyCount: 1})

	// 以 XFF 标记客户端 203.0.113.7,连打 3 次非法配对(400 计失败)。
	for range 3 {
		resp, _ := env.doXFF(t, http.MethodPost, "/v1/pairing/sessions",
			map[string]any{"code": "BAD"}, "", "203.0.113.7")
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid pairing should 400: %d", resp.StatusCode)
		}
	}
	// 已封禁:任何端点 403(封禁检查在失败豁免之前)。
	resp, _ := env.doXFF(t, http.MethodGet, "/healthz", nil, "", "203.0.113.7")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("banned should 403: %d", resp.StatusCode)
	}
	if bans.Active() != 1 {
		t.Fatalf("Active = %d", bans.Active())
	}
	// 环回直连豁免(容器 HEALTHCHECK 形态)。
	resp, _ = env.doXFF(t, http.MethodGet, "/healthz", nil, "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("loopback should be exempt: %d", resp.StatusCode)
	}
	// 其他 IP 不受牵连。
	resp, _ = env.doXFF(t, http.MethodGet, "/healthz", nil, "", "198.51.100.5")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unbanned IP should not be affected: %d", resp.StatusCode)
	}
}

// 422 是预期业务结果(档位收据被拒,客户端 settled 等下次同步收敛),
// 不计入封禁失败——否则自动补投的正常用户 IP 会被灌进封禁表(2026-12-06)。
func TestBanIgnoresUnprocessableEntity(t *testing.T) {
	bans := ratelimit.NewBanManager(ratelimit.BanConfig{Threshold: 3, Window: time.Minute, TTL: time.Hour})
	fx := buildProFixture(t)
	env := newTestEnvOpts(t, testEnvOpts{Bans: bans, TrustedProxyCount: 1, ProVerifier: fx.verifier})
	env.registerAndPair(t)

	const ip = "203.0.113.11"
	for range 5 {
		resp, _ := env.doXFF(t, http.MethodPost, "/v1/devices/token",
			map[string]any{"apns_token": "tok", "tier": "pro"}, env.deviceCr, ip)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("receipt-less upgrade should 422: %d", resp.StatusCode)
		}
	}
	if bans.Active() != 0 {
		t.Fatalf("422s must not ban, got %d active bans", bans.Active())
	}
	// 对照:401 照旧计数(3 次即封)。
	for range 3 {
		env.doXFF(t, http.MethodGet, "/v1/features", nil, "bogus", ip)
	}
	if bans.Active() != 1 {
		t.Fatalf("401s must still ban, got %d active bans", bans.Active())
	}
}

func TestMetricsToken(t *testing.T) {	env := newTestEnvOpts(t, testEnvOpts{MetricsToken: "s3cret"})
	resp, _ := env.doXFF(t, http.MethodGet, "/metrics", nil, "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token should 401: %d", resp.StatusCode)
	}
	resp, body := env.doXFF(t, http.MethodGet, "/metrics", nil, "s3cret", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "devpilot_events_total") {
		t.Fatalf("with token should 200: %d %s", resp.StatusCode, body)
	}
}

// TestDecisionREST REST 决策通道(LA 按钮/App Intent 与通知按钮的回落路径):
// 认证、参数校验、first-wins、unknown、daemon 转发与 close 合成均与 WSS 共路。
func TestDecisionREST(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	now := time.Now().Unix()
	approvalID := "apv_" + strings.Repeat("r", 26)
	ev := wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_rest", EventID: "ev_rest",
		ApprovalID: approvalID, Type: wire.EventApprovalRequired, Agent: wire.AgentClaude,
		DaemonID: testDaemonID, SessionID: "sess_1", TS: now,
		Payload: wire.Payload{ToolName: "Bash"},
	}
	if _, _, err := env.store.AppendInbox(testDaemonID, ev, now); err != nil {
		t.Fatal(err)
	}
	if err := env.store.PutPending(store.Pending{
		ApprovalID: approvalID, DaemonID: testDaemonID, Event: ev, Status: "pending",
		CreatedAt: now, ExpiresAt: now + 1800,
	}); err != nil {
		t.Fatal(err)
	}

	// 无凭据 401;非法 decision 400;缺 approval_id 400。
	resp, _ := env.post(t, "/v1/decisions", map[string]any{"approval_id": approvalID, "decision": "allow"}, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing credential should 401: %d", resp.StatusCode)
	}
	resp, _ = env.post(t, "/v1/decisions", map[string]any{"approval_id": approvalID, "decision": "maybe"}, env.deviceCr)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid decision should 400: %d", resp.StatusCode)
	}
	resp, _ = env.post(t, "/v1/decisions", map[string]any{"decision": "allow"}, env.deviceCr)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing approval_id should 400: %d", resp.StatusCode)
	}

	// 决策落账:daemon 离线也不丢——决策经下一次 wait 补发,这里以 daemon
	// 身份挂一次短 wait,补发立即可见。
	var body []byte
	resp, body = env.post(t, "/v1/decisions",
		map[string]any{"approval_id": approvalID, "decision": "allow"}, env.deviceCr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decide HTTP %d: %s", resp.StatusCode, body)
	}
	var out struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Status != string(wire.AckAccepted) {
		t.Fatalf("status = %q (%s)", out.Status, body)
	}
	resp, body = env.doXFF(t, http.MethodGet, "/v1/daemon/wait?timeout=1", nil, env.cred, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("wait HTTP %d: %s", resp.StatusCode, body)
	}
	var wr wire.WaitResponse
	if err := json.Unmarshal(body, &wr); err != nil {
		t.Fatal(err)
	}
	if len(wr.Decisions) != 1 || wr.Decisions[0].ApprovalID != approvalID || wr.Decisions[0].Decision != wire.DecisionAllow {
		t.Fatalf("wait decisions = %+v", wr.Decisions)
	}

	// close 事件进收件箱:App 离线也能经对账恢复终态。
	events, _, err := env.store.InboxSince(testDaemonID, 0, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	sawClose := false
	for _, e := range events {
		if e.Type == wire.EventApprovalClosed {
			sawClose = e.EventID == "close-"+approvalID && e.Payload.StatusText == wire.CloseReasonApproved
		}
	}
	if !sawClose {
		t.Fatalf("approval_closed missing from inbox: %+v", events)
	}

	// first-wins 与 unknown。
	resp, body = env.post(t, "/v1/decisions",
		map[string]any{"approval_id": approvalID, "decision": "deny"}, env.deviceCr)
	if err := json.Unmarshal(body, &out); err != nil || out.Status != string(wire.AckAlreadyDecided) {
		t.Fatalf("duplicate decision status = %q (%s)", out.Status, body)
	}
	resp, body = env.post(t, "/v1/decisions",
		map[string]any{"approval_id": "apv_nope", "decision": "deny"}, env.deviceCr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unknown decision HTTP %d: %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Status != string(wire.AckUnknown) {
		t.Fatalf("unknown status = %q (%s)", out.Status, body)
	}
}

// TestLATokenPushStartREST push_start 上报设备级云审批 LA token:
// 允许空 session_id(App 未起任何 activity);缺 push_token 400;未知 event 400。
func TestLATokenPushStartREST(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	resp, body := env.post(t, "/v1/la-tokens", map[string]any{
		"daemon_id": testDaemonID, "event": "push_start", "push_token": "pts-token",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("push_start HTTP %d: %s", resp.StatusCode, body)
	}
	dev, err := env.store.Device(env.deviceID)
	if err != nil || dev.PushToStartToken != "pts-token" {
		t.Fatalf("device = %+v err=%v", dev, err)
	}

	resp, _ = env.post(t, "/v1/la-tokens", map[string]any{
		"daemon_id": testDaemonID, "event": "push_start",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("push_start without token should 400: %d", resp.StatusCode)
	}
	resp, _ = env.post(t, "/v1/la-tokens", map[string]any{
		"daemon_id": testDaemonID, "session_id": "sess_1", "event": "bogus", "push_token": "x",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown event should 400: %d", resp.StatusCode)
	}
	resp, _ = env.post(t, "/v1/la-tokens", map[string]any{"event": "push_start", "push_token": "x"}, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing credential should 401: %d", resp.StatusCode)
	}
}

// TestDaemonWSRecordsObservedIP daemon WSS 建连即记录观测源 IP
// (v3 增量字段,NAT 后公网地址仅作路由提示)。
// TestDaemonWaitRecordsObservedIP wait 端点承担在线副作用:观测 IP 与
// LastSeenAt 落库（WSS 建连的 SetDaemonObservedIP 职责搬迁）。
func TestDaemonWaitRecordsObservedIP(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	resp, _ := env.doXFF(t, http.MethodGet, "/v1/daemon/wait?timeout=1", nil, env.cred, "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("wait should 204: %d", resp.StatusCode)
	}
	d, err := env.store.Daemon(testDaemonID)
	if err != nil || d.LastIP == "" {
		t.Fatalf("daemon last_ip not recorded: %+v err=%v", d, err)
	}
}

// TestAPNSEnvPerDevice 配对与 token 上报都接受 apns_env 并落库;非法值 400
// 且不消费配对码/不改原值;缺省(旧 App)保持原样回落全局环境。
func TestAPNSEnvPerDevice(t *testing.T) {
	env := newTestEnv(t)
	env.post(t, "/v1/pairing/sessions", map[string]any{
		"code": testCode, "daemon_id": testDaemonID,
		"daemon_cred_hash": pairing.SecretHash(testSecret),
		"daemon_name":      "Mac", "expires_at": time.Now().Add(10 * time.Minute).Unix(),
	}, "")

	// 非法环境先试:配对码不能被消费。
	resp, body := env.post(t, "/v1/pair", map[string]any{
		"code": testCode, "apns_token": "tok", "apns_env": "staging",
	}, "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid pair apns_env should 400: %d %s", resp.StatusCode, body)
	}

	resp, body = env.post(t, "/v1/pair", map[string]any{
		"code": testCode, "apns_token": "tok", "apns_env": "sandbox",
	}, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("pair HTTP %d: %s", resp.StatusCode, body)
	}
	var paired struct {
		DeviceID         string `json:"device_id"`
		DeviceCredential string `json:"device_credential"`
	}
	if err := json.Unmarshal(body, &paired); err != nil {
		t.Fatal(err)
	}
	dev, err := env.store.Device(paired.DeviceID)
	if err != nil || dev.APNSEnv != "sandbox" {
		t.Fatalf("pair apns_env not stored: %+v err=%v", dev, err)
	}

	// token 上报覆盖环境。
	resp, _ = env.post(t, "/v1/devices/token", map[string]any{
		"apns_token": "tok2", "apns_env": "production",
	}, paired.DeviceCredential)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("token re-report HTTP %d", resp.StatusCode)
	}
	if dev, _ = env.store.Device(paired.DeviceID); dev.APNSEnv != "production" {
		t.Fatalf("token apns_env not stored: %+v", dev)
	}

	// 非法值 400 且不改原值。
	resp, _ = env.post(t, "/v1/devices/token", map[string]any{
		"apns_token": "tok3", "apns_env": "bogus",
	}, paired.DeviceCredential)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid token apns_env should 400: %d", resp.StatusCode)
	}
	if dev, _ = env.store.Device(paired.DeviceID); dev.APNSEnv != "production" || dev.APNSToken != "tok2" {
		t.Fatalf("invalid env must not mutate: %+v", dev)
	}

	// 缺省保持原值(旧 App)。
	resp, _ = env.post(t, "/v1/devices/token", map[string]any{
		"apns_token": "tok4",
	}, paired.DeviceCredential)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("token without env HTTP %d", resp.StatusCode)
	}
	if dev, _ = env.store.Device(paired.DeviceID); dev.APNSEnv != "production" || dev.APNSToken != "tok4" {
		t.Fatalf("missing env should preserve: %+v", dev)
	}
}

// TestPairKeepOtherDaemonsFlag 多主机支持:/v1/pair 缺省不带 keep_other_daemons
// 时维持存量换绑机语义(跨 daemon 同 token 行驱逐——旧 App 兼容回归钉);
// 显式 true 时保留,同一台手机可同时绑定多台开发机。
func TestPairKeepOtherDaemonsFlag(t *testing.T) {
	env := newTestEnv(t)
	pairWithToken := func(code, daemonID, token string, keep bool) string {
		t.Helper()
		resp, body := env.post(t, "/v1/pairing/sessions", map[string]any{
			"code": code, "daemon_id": daemonID,
			"daemon_cred_hash": pairing.SecretHash(testSecret),
			"daemon_name":      "machine",
			"expires_at":       time.Now().Add(10 * time.Minute).Unix(),
		}, pairing.DaemonCredential(daemonID, testSecret))
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register session HTTP %d: %s", resp.StatusCode, body)
		}
		req := map[string]any{"code": code, "apns_token": token, "device_name": "iPhone"}
		if keep {
			req["keep_other_daemons"] = true
		}
		resp, body = env.post(t, "/v1/pair", req, "")
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("pair HTTP %d: %s", resp.StatusCode, body)
		}
		var paired struct {
			DeviceID string `json:"device_id"`
		}
		if err := json.Unmarshal(body, &paired); err != nil {
			t.Fatal(err)
		}
		return paired.DeviceID
	}

	daemonA := "dd_0123456789abcdef0123456789abcdef"
	daemonB := "dd_fedcba9876543210fedcba9876543210"
	daemonC := "dd_11111111111111111111111111111111"

	// 缺省路径:同 token 配到 daemon B,daemon A 的行被驱逐(存量语义)。
	idA := pairWithToken("ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonA, "tok-iphone", false)
	idB := pairWithToken("ABCDEFGHIJKLMNOPQRSTUV", daemonB, "tok-iphone", false)
	if _, err := env.store.Device(idA); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("default pair must evict cross-daemon same-token row, err = %v", err)
	}
	if _, err := env.store.Device(idB); err != nil {
		t.Fatalf("new device row missing: %v", err)
	}

	// keep=true:同 token 配到 daemon C,daemon B 的行保留(多主机绑定)。
	idC := pairWithToken("ZYXWVUTSRQPONMLKJIHGFEDCBA", daemonC, "tok-iphone", true)
	if _, err := env.store.Device(idB); err != nil {
		t.Fatalf("keep_other_daemons=true must keep the other daemon's row: %v", err)
	}
	if _, err := env.store.Device(idC); err != nil {
		t.Fatalf("new device row missing: %v", err)
	}
}
