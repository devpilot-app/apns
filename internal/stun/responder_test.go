package stun

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/pion/stun/v3"
)

// TestResponderEchoesBinding 起真实 responder，从客户端 socket 探测，断言
// 返回的映射端口等于客户端本端口（回环无 NAT）。
func TestResponderEchoesBinding(t *testing.T) {
	r, err := Listen("127.0.0.1:0", slog.Default())
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = r.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = r.Run(ctx) }()
	server := r.conn.LocalAddr().(*net.UDPAddr)

	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("client listen: %v", err)
	}
	defer func() { _ = client.Close() }()

	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	if _, err := client.WriteTo(req.Raw, server); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 1500)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var m stun.Message
	m.Raw = buf[:n]
	if err := m.Decode(); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.Type != stun.BindingSuccess {
		t.Fatalf("type = %v, want BindingSuccess", m.Type)
	}
	var xor stun.XORMappedAddress
	if err := xor.GetFrom(&m); err != nil {
		t.Fatalf("xor: %v", err)
	}
	local := client.LocalAddr().(*net.UDPAddr)
	if xor.Port != local.Port || !xor.IP.Equal(local.IP) {
		t.Fatalf("mapping %v:%d != local %v:%d", xor.IP, xor.Port, local.IP, local.Port)
	}
}

// TestResponderIgnoresGarbage 非法包不应让 responder 崩溃或回包。
func TestResponderIgnoresGarbage(t *testing.T) {
	r, err := Listen("127.0.0.1:0", slog.Default())
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = r.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = r.Run(ctx) }()

	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("client listen: %v", err)
	}
	defer func() { _ = client.Close() }()

	for _, garbage := range [][]byte{[]byte("not stun at all"), nil, make([]byte, 1500)} {
		if _, err := client.WriteTo(garbage, r.conn.LocalAddr()); err != nil {
			t.Fatalf("write garbage: %v", err)
		}
	}
	// 之后合法探测仍然可用（responder 没被垃圾包弄坏）
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	if _, err := client.WriteTo(req.Raw, r.conn.LocalAddr()); err != nil {
		t.Fatalf("write probe: %v", err)
	}
	buf := make([]byte, 1500)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatalf("probe after garbage: %v", err)
	}
	var m stun.Message
	m.Raw = buf[:n]
	if err := m.Decode(); err != nil || m.Type != stun.BindingSuccess {
		t.Fatalf("expected binding success after garbage, got err=%v type=%v", err, m.Type)
	}
}
