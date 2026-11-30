// Package stun 提供自建的 STUN Binding responder（P2P 直连配套）。
//
// 用途单一：直连双方从各自 QUIC 共用 socket 发 Binding Request，这里回
// Binding Success + XOR-MAPPED-ADDRESS——两端据此得知自己的公网映射，用于
// 候选交换与打洞（Stage 2，P2P 直连方案）。
//
// 刻意不实现完整 RFC 8489：只回应 Binding Request，无认证、无allocation、
// 无 TURN 语义。串行处理（单 goroutine 收发）——部署形态是单实例 relay，
// 信令与探测流量都到不了需要并发的量级；串行还天然规避了响应乱序。
package stun

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/pion/stun/v3"
)

// Responder 是监听在 UDP 地址上的最小 STUN responder。
type Responder struct {
	conn *net.UDPConn
	log  *slog.Logger
}

// Listen 绑定 UDP 地址。
func Listen(addr string, log *slog.Logger) (*Responder, error) {
	if addr == "" {
		return nil, errors.New("stun: empty listen address")
	}
	if log == nil {
		log = slog.Default()
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("stun: resolve %q: %w", addr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("stun: listen %q: %w", addr, err)
	}
	return &Responder{conn: conn, log: log}, nil
}

// Run 服务循环直到 ctx 取消（读错误时退避重试，只有关闭才返回）。
func (r *Responder) Run(ctx context.Context) error {
	buf := make([]byte, 1500)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		// 周期性读超时用来检查 ctx；正常流量下每次 Read 都会提前返回
		_ = r.conn.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("stun: read: %w", err)
		}
		r.handle(buf[:n], addr)
	}
}

// handle 处理单个数据包：只回应合法的 Binding Request。
func (r *Responder) handle(packet []byte, addr *net.UDPAddr) {
	var m stun.Message
	m.Raw = append([]byte(nil), packet...)
	if m.Decode() != nil || m.Type != stun.BindingRequest {
		return
	}
	out, err := stun.Build(
		stun.NewTransactionIDSetter(m.TransactionID),
		stun.BindingSuccess,
	)
	if err != nil {
		return
	}
	xor := stun.XORMappedAddress{IP: addr.IP, Port: addr.Port}
	if xor.AddTo(out) != nil {
		return
	}
	if _, err := r.conn.WriteToUDP(out.Raw, addr); err != nil {
		r.log.Debug("stun: write failed", "addr", addr, "err", err)
	}
}

// Close 关闭监听 socket。
func (r *Responder) Close() error { return r.conn.Close() }
