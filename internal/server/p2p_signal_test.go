package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/devpilot-app/apns/pkg/wire"
)

// signalBody 是与 hook pkg/direct.Signal 同构的最小 offer 载荷（relay 不解析，
// 这里只为验证「原样转发」）。
const signalBody = `{"v":1,"phase":"offer","peer_id":"12D3KooWPhoneSide","addrs":["/ip4/112.86.92.155/udp/6339/quic-v1"]}`

func appSignal(daemonID, body string) wire.P2PSignal {
	return wire.P2PSignal{
		V: wire.Version, Kind: wire.KindP2PSignal, MsgID: "sig-" + body[:8],
		DaemonID: daemonID, DeviceID: "dv_forged_should_be_overwritten",
		Body: body, TS: 1760770010,
	}
}

func daemonSignal(daemonID, deviceID string) wire.P2PSignal {
	return wire.P2PSignal{
		V: wire.Version, Kind: wire.KindP2PSignal, MsgID: "sig-answer",
		DaemonID: daemonID, DeviceID: deviceID,
		Body: `{"v":1,"phase":"answer","peer_id":"12D3KooWMacSide","addrs":["/ip4/153.35.147.59/udp/62458/quic-v1"],"ssh_fps":["SHA256:abc"]}`,
		TS:   1760770010,
	}
}

// startReader 起后台读 goroutine 把消息泵进 channel。负向断言（期待静默）
// 不能用带超时 ctx 的 Read——coder/websocket 的 ctx 超时会直接关闭连接，
// 会让连接死于断言本身。
func startReader(c *websocket.Conn) <-chan any {
	ch := make(chan any, 32)
	go func() {
		defer close(ch)
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			_, data, err := c.Read(ctx)
			cancel()
			if err != nil {
				return
			}
			msg, err := wire.Decode(data)
			if err != nil {
				continue
			}
			ch <- msg
		}
	}()
	return ch
}

// expectSignal 在超时内等到一条 P2PSignal。
func expectSignal(t *testing.T, ch <-chan any, timeout time.Duration) *wire.P2PSignal {
	t.Helper()
	select {
	case msg, ok := <-ch:
		if !ok {
			t.Fatal("connection closed while waiting for signal")
		}
		sig, ok := msg.(*wire.P2PSignal)
		if !ok {
			t.Fatalf("received %T, want *wire.P2PSignal", msg)
		}
		return sig
	case <-time.After(timeout):
		t.Fatal("signal did not arrive in time")
		return nil
	}
}

// expectSilence 在超时内不等到任何消息（负向断言）。
func expectSilence(t *testing.T, ch <-chan any, timeout time.Duration) {
	t.Helper()
	select {
	case msg, ok := <-ch:
		if ok {
			t.Fatalf("expected silence, leaked %T %+v", msg, msg)
		}
	case <-time.After(timeout):
	}
}

// TestP2PSignalForwardingMatrix 直连信令转发的授权矩阵：
//   - app→daemon：原样转发 + DeviceID 无条件盖章为连接身份；
//   - daemon→已绑定 device：原样转发；
//   - daemon→未绑定 device：丢弃；
//   - app 报错 daemon（跨 daemon 越权）：丢弃。
func TestP2PSignalForwardingMatrix(t *testing.T) {
	e := newTestEnv(t)
	e.registerAndPair(t)

	daemon := dial(t, e.ts, "/ws/daemon", e.cred)
	hello(t, daemon, wire.Hello{V: wire.Version, Kind: wire.KindHello, Role: wire.RoleDaemon, DaemonID: testDaemonID})
	app := dial(t, e.ts, "/ws/app", e.deviceCr)
	hello(t, app, wire.Hello{V: wire.Version, Kind: wire.KindHello, Role: wire.RoleApp, DeviceID: e.deviceID})

	daemonCh := startReader(daemon)
	appCh := startReader(app)
	// hello_ack 已被 hello() 同步消费；channel 里此时应为空
	expectSilence(t, daemonCh, 200*time.Millisecond)
	expectSilence(t, appCh, 200*time.Millisecond)

	// app→daemon：转发，DeviceID 被盖章为发送方设备（伪造值被覆盖）
	send(t, app, appSignal(testDaemonID, signalBody))
	sig := expectSignal(t, daemonCh, 2*time.Second)
	if sig.DeviceID != e.deviceID {
		t.Fatalf("DeviceID not stamped to conn identity: %q", sig.DeviceID)
	}
	if sig.Body != signalBody {
		t.Fatalf("body altered: %q", sig.Body)
	}

	// daemon→已绑定 device：转发
	send(t, daemon, daemonSignal(testDaemonID, e.deviceID))
	ans := expectSignal(t, appCh, 2*time.Second)
	if ans.DeviceID != e.deviceID || !json.Valid([]byte(ans.Body)) {
		t.Fatalf("answer envelope mismatch: %+v", ans)
	}

	// daemon→未绑定 device：丢弃（app 侧 1s 内不应收到任何消息）
	send(t, daemon, daemonSignal(testDaemonID, "dv_not_bound_to_anything"))
	expectSilence(t, appCh, time.Second)

	// app 报别人的 daemon（跨 daemon 越权）：丢弃
	send(t, app, appSignal("dd_someone_else_000000000000000000", signalBody))
	expectSilence(t, daemonCh, time.Second)
}

// TestP2PSignalRateLimited 超过每连接令牌桶的信号被静默丢弃。
func TestP2PSignalRateLimited(t *testing.T) {
	e := newTestEnv(t)
	e.registerAndPair(t)

	daemon := dial(t, e.ts, "/ws/daemon", e.cred)
	hello(t, daemon, wire.Hello{V: wire.Version, Kind: wire.KindHello, Role: wire.RoleDaemon, DaemonID: testDaemonID})
	app := dial(t, e.ts, "/ws/app", e.deviceCr)
	hello(t, app, wire.Hello{V: wire.Version, Kind: wire.KindHello, Role: wire.RoleApp, DeviceID: e.deviceID})

	daemonCh := startReader(daemon)

	// 打满桶（容量 20）：前 20 条应全部转发，之后开始丢弃
	for i := 0; i < 20; i++ {
		send(t, app, appSignal(testDaemonID, signalBody))
	}
	for i := 0; i < 20; i++ {
		expectSignal(t, daemonCh, 2*time.Second)
	}
	// 桶已空：额外一条不应转发
	send(t, app, appSignal(testDaemonID, signalBody))
	expectSilence(t, daemonCh, time.Second)
}

// TestHelloAckFeatures 直连能力位按配置出现在 hello_ack。
func TestHelloAckFeatures(t *testing.T) {
	e := newTestEnvOpts(t, testEnvOpts{DirectFeatures: []string{"direct", "stun=relay.example.com:3478"}})
	e.registerAndPair(t)

	daemon := dial(t, e.ts, "/ws/daemon", e.cred)
	send(t, daemon, wire.Hello{V: wire.Version, Kind: wire.KindHello, Role: wire.RoleDaemon, DaemonID: testDaemonID})
	msg := recv(t, daemon)
	ack, ok := msg.(*wire.HelloAck)
	if !ok {
		t.Fatalf("received %T, want *wire.HelloAck", msg)
	}
	if len(ack.Features) != 2 || ack.Features[0] != "direct" || ack.Features[1] != "stun=relay.example.com:3478" {
		t.Fatalf("features mismatch: %v", ack.Features)
	}

	// 未配置的 env：features 应缺省为空（json omitempty 不落键）
	e2 := newTestEnv(t)
	e2.registerAndPair(t)
	daemon2 := dial(t, e2.ts, "/ws/daemon", e2.cred)
	send(t, daemon2, wire.Hello{V: wire.Version, Kind: wire.KindHello, Role: wire.RoleDaemon, DaemonID: testDaemonID})
	msg2 := recv(t, daemon2)
	ack2, ok := msg2.(*wire.HelloAck)
	if !ok {
		t.Fatalf("received %T, want *wire.HelloAck", msg2)
	}
	if len(ack2.Features) != 0 {
		t.Fatalf("features should be empty by default, got %v", ack2.Features)
	}
}
