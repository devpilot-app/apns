package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/devpilot-app/apns/internal/ratelimit"
	"github.com/devpilot-app/apns/pkg/wire"
)

// offerFor 构造一条形态合法的直连 offer 信封。
func offerFor(daemonID string) wire.P2PSignal {
	return wire.P2PSignal{
		V: wire.Version, Kind: wire.KindP2PSignal, MsgID: "m_offer",
		DaemonID: daemonID, Body: `{"version":1,"phase":"offer"}`, TS: time.Now().Unix(),
	}
}

// TestRendezvousDaemonOffline409 Mac 不在线时即时 409——不再像 WSS 时代
// 静默丢包让手机干等。
func TestRendezvousDaemonOffline409(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	resp, body := env.post(t, "/v1/rendezvous", offerFor(testDaemonID), env.deviceCr)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("offline rendezvous should 409: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "daemon_offline") {
		t.Fatalf("expected daemon_offline error, got %s", body)
	}
}

// TestRendezvousRoundTripViaDaemonWS 全链路:offer 经 daemon 在线 WS 转发,
// answer 回流时在同一 HTTP 响应里返回;DeviceID 以凭据盖章,自报值被覆盖。
func TestRendezvousRoundTripViaDaemonWS(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	daemon := dial(t, env.ts, "/ws/daemon", env.cred)
	hello(t, daemon, wire.Hello{
		V: wire.Version, Kind: wire.KindHello, MsgID: "m_hello_d",
		Role: wire.RoleDaemon, DaemonID: testDaemonID, TS: time.Now().Unix(),
	})

	type result struct {
		status int
		body   []byte
	}
	done := make(chan result, 1)
	go func() {
		resp, body := env.post(t, "/v1/rendezvous", offerFor(testDaemonID), env.deviceCr)
		done <- result{resp.StatusCode, body}
	}()

	// daemon 侧收到盖章后的 offer。
	forwarded, ok := recv(t, daemon).(*wire.P2PSignal)
	if !ok {
		t.Fatal("daemon should receive the forwarded offer")
	}
	if forwarded.DeviceID != env.deviceID {
		t.Fatalf("offer device_id should be stamped to %q, got %q", env.deviceID, forwarded.DeviceID)
	}
	if forwarded.Body != `{"version":1,"phase":"offer"}` {
		t.Fatalf("offer body altered: %s", forwarded.Body)
	}

	// daemon 回 answer（MsgID 每次新造,DeviceID 回填目标设备）。
	answer := wire.P2PSignal{
		V: wire.Version, Kind: wire.KindP2PSignal, MsgID: "m_answer_fresh",
		DaemonID: testDaemonID, DeviceID: env.deviceID,
		Body: `{"version":1,"phase":"answer","addrs":["/ip4/10.0.0.5/udp/4001/quic-v1"]}`,
		TS:   time.Now().Unix(),
	}
	send(t, daemon, answer)

	select {
	case got := <-done:
		if got.status != http.StatusOK {
			t.Fatalf("rendezvous should 200: %d %s", got.status, got.body)
		}
		var sig wire.P2PSignal
		if err := json.Unmarshal(got.body, &sig); err != nil {
			t.Fatalf("answer body not a P2PSignal: %v (%s)", err, got.body)
		}
		if sig.DeviceID != env.deviceID || sig.Body != answer.Body {
			t.Fatalf("answer round-trip mismatch: %+v", sig)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("rendezvous request never completed")
	}
}

// TestRendezvousAnswerTimeout504 daemon 在线但 answer 未回流 → 挂起窗到点 504。
func TestRendezvousAnswerTimeout504(t *testing.T) {
	env := newTestEnvOpts(t, testEnvOpts{RendezvousTimeout: 200 * time.Millisecond})
	env.registerAndPair(t)

	daemon := dial(t, env.ts, "/ws/daemon", env.cred)
	hello(t, daemon, wire.Hello{
		V: wire.Version, Kind: wire.KindHello, MsgID: "m_hello_d",
		Role: wire.RoleDaemon, DaemonID: testDaemonID, TS: time.Now().Unix(),
	})

	start := time.Now()
	resp, body := env.post(t, "/v1/rendezvous", offerFor(testDaemonID), env.deviceCr)
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("unanswered rendezvous should 504: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "answer_timeout") {
		t.Fatalf("expected answer_timeout error, got %s", body)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
}

// TestRendezvousSuperseded 同设备第二个 offer 顶掉挂起中的第一个请求。
func TestRendezvousSuperseded(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	daemon := dial(t, env.ts, "/ws/daemon", env.cred)
	hello(t, daemon, wire.Hello{
		V: wire.Version, Kind: wire.KindHello, MsgID: "m_hello_d",
		Role: wire.RoleDaemon, DaemonID: testDaemonID, TS: time.Now().Unix(),
	})

	type result struct {
		status int
		body   []byte
	}
	first := make(chan result, 1)
	go func() {
		resp, body := env.post(t, "/v1/rendezvous", offerFor(testDaemonID), env.deviceCr)
		first <- result{resp.StatusCode, body}
	}()
	// 等第一个请求确实挂上槽（daemon 收到转发即成立）。
	forwarded, ok := recv(t, daemon).(*wire.P2PSignal)
	if !ok {
		t.Fatal("daemon should receive the first offer")
	}
	_ = forwarded

	// 同设备第二个请求:Park 顶掉第一个槽。
	second := make(chan result, 1)
	go func() {
		offer := offerFor(testDaemonID)
		offer.MsgID = "m_offer_2"
		resp, body := env.post(t, "/v1/rendezvous", offer, env.deviceCr)
		second <- result{resp.StatusCode, body}
	}()
	if _, ok := recv(t, daemon).(*wire.P2PSignal); !ok {
		t.Fatal("daemon should receive the second offer")
	}

	select {
	case got := <-first:
		if got.status != http.StatusConflict || !strings.Contains(string(got.body), "superseded") {
			t.Fatalf("first request should 409 superseded: %d %s", got.status, got.body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first request never settled")
	}

	// answer 只完成第二个（在场槽）。
	send(t, daemon, wire.P2PSignal{
		V: wire.Version, Kind: wire.KindP2PSignal, MsgID: "m_answer_2",
		DaemonID: testDaemonID, DeviceID: env.deviceID,
		Body: `{"version":1,"phase":"answer"}`, TS: time.Now().Unix(),
	})
	select {
	case got := <-second:
		if got.status != http.StatusOK {
			t.Fatalf("second request should 200: %d %s", got.status, got.body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("second request never completed")
	}
}

// TestRendezvousValidation 归属与形态校验:跨 daemon 400、坏信封 400。
func TestRendezvousValidation(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	// 跨 daemon:信令只能发往自己的 daemon。
	resp, body := env.post(t, "/v1/rendezvous", offerFor("dd_ffffffffffffffffffffffffffffffff"), env.deviceCr)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cross-daemon rendezvous should 400: %d %s", resp.StatusCode, body)
	}

	// 坏版本。
	bad := offerFor(testDaemonID)
	bad.V = 99
	resp, _ = env.post(t, "/v1/rendezvous", bad, env.deviceCr)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad version should 400: %d", resp.StatusCode)
	}

	// 超长 body(> 4KiB)。
	big := offerFor(testDaemonID)
	big.Body = strings.Repeat("x", 5<<10)
	resp, _ = env.post(t, "/v1/rendezvous", big, env.deviceCr)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized body should 400: %d", resp.StatusCode)
	}
}

// TestRendezvousRateLimited429 超出每设备 20 条/10s 令牌后 429。
func TestRendezvousRateLimited429(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	for i := range 20 {
		resp, _ := env.post(t, "/v1/rendezvous", offerFor(testDaemonID), env.deviceCr)
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("call %d should 409 (daemon offline): %d", i+1, resp.StatusCode)
		}
	}
	resp, _ := env.post(t, "/v1/rendezvous", offerFor(testDaemonID), env.deviceCr)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("call 21 should 429: %d", resp.StatusCode)
	}
}

// TestFeaturesEndpoint 能力位下发:配对凭据 200 且与 hello_ack 同源;无凭据 401。
func TestFeaturesEndpoint(t *testing.T) {
	env := newTestEnvOpts(t, testEnvOpts{DirectFeatures: []string{"direct", "stun=relay.example.com:443"}})
	env.registerAndPair(t)

	resp, body := env.doXFF(t, http.MethodGet, "/v1/features", nil, env.deviceCr, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("features should 200: %d %s", resp.StatusCode, body)
	}
	var got wire.FeaturesResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("features body: %v (%s)", err, body)
	}
	if len(got.Features) != 2 || got.Features[0] != "direct" || got.Features[1] != "stun=relay.example.com:443" {
		t.Fatalf("features mismatch: %+v", got.Features)
	}
	if got.ServerTS <= 0 {
		t.Fatalf("server_ts missing: %+v", got)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("features must be no-store, got %q", cc)
	}

	resp, _ = env.doXFF(t, http.MethodGet, "/v1/features", nil, "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated features should 401: %d", resp.StatusCode)
	}
}

// TestPendingNoStore 对账响应必须禁缓存(审批事件不该进任何中间缓存)。
func TestPendingNoStore(t *testing.T) {
	env := newTestEnv(t)
	env.registerAndPair(t)

	resp, body := env.doXFF(t, http.MethodGet, "/v1/pending", nil, env.deviceCr, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pending should 200: %d %s", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("pending must be no-store, got %q", cc)
	}
}

// TestBanIgnoresRendezvousExpectedFailures 会合的预期失败(409/504)不得计入
// fail2ban——Mac 停机时的正常重试不该把用户 IP 灌进封禁表。
func TestBanIgnoresRendezvousExpectedFailures(t *testing.T) {
	bans := ratelimit.NewBanManager(ratelimit.BanConfig{Threshold: 3, Window: time.Minute, TTL: time.Hour})
	env := newTestEnvOpts(t, testEnvOpts{Bans: bans, TrustedProxyCount: 1, RendezvousTimeout: 200 * time.Millisecond})
	env.registerAndPair(t)

	const ip = "203.0.113.9"

	// daemon 在线但永不回 answer:504 同样豁免。
	daemon := dial(t, env.ts, "/ws/daemon", env.cred)
	hello(t, daemon, wire.Hello{
		V: wire.Version, Kind: wire.KindHello, MsgID: "m_hello_d",
		Role: wire.RoleDaemon, DaemonID: testDaemonID, TS: time.Now().Unix(),
	})
	_ = daemon

	// 连打 5 次:1 次 504(前 200ms 窗)之后 daemon 在线依旧 504…实际全部 504。
	// 简化断言:5 次 504 后不得封禁。
	for i := range 5 {
		resp, body := env.doXFF(t, http.MethodPost, "/v1/rendezvous", offerFor(testDaemonID), env.deviceCr, ip)
		if resp.StatusCode != http.StatusGatewayTimeout {
			t.Fatalf("call %d should 504: %d %s", i+1, resp.StatusCode, body)
		}
	}
	resp, _ := env.doXFF(t, http.MethodGet, "/healthz", nil, "", ip)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 504s must not ban: healthz %d", resp.StatusCode)
	}
	if bans.Active() != 0 {
		t.Fatalf("no IP should be banned, got %d", bans.Active())
	}

	// 对照:401 照旧计数(3 次即封,与既有 TestBanMiddleware 同参数)。
	for range 3 {
		env.doXFF(t, http.MethodGet, "/v1/features", nil, "bogus", ip)
	}
	resp, _ = env.doXFF(t, http.MethodGet, "/healthz", nil, "", ip)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("401s must still ban: healthz %d", resp.StatusCode)
	}
}
