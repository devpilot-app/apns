// Package wss 实现 relay 的 WebSocket 接入、路由与审批状态推进。
package wss

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/devpilot-app/apns/internal/id"
	"github.com/devpilot-app/apns/internal/metrics"
	"github.com/devpilot-app/apns/internal/rendezvous"
	"github.com/devpilot-app/apns/internal/quota"
	"github.com/devpilot-app/apns/internal/store"
	"github.com/devpilot-app/apns/pkg/wire"
)

const (
	readLimit    = 1 << 20
	writeTimeout = 10 * time.Second
	sendTimeout  = 5 * time.Second
	helloTimeout = 15 * time.Second
	pingInterval = 30 * time.Second
	outBuffer    = 128
	resyncLimit  = 200
	// p2pSignalRate/p2pSignalWindow 是每连接直连信令的令牌桶参数。
	// 一次正常配对交互只有 2-4 条信令，20 条/10s 对滥用足够紧、对正常使用
	// 毫无感知（既定参数见方案 Stage 2）。
	p2pSignalRate   = 20
	p2pSignalWindow = 10 * time.Second
)

// Notifier 负责把事件推给 APNs（P4 注入；测试时可为 nil）。
type Notifier interface {
	Notify(ctx context.Context, device store.Device, env wire.Envelope)
}

// OriginAwareNotifier 是 Notifier 的可选增强：投递层能区分「由某台设备
// 自己的决策合成的 approval_closed」，不再给那台设备补发收场替换通知。
// Hub 按能力探测调用——测试桩只需实现 Notifier。
type OriginAwareNotifier interface {
	NotifyResolved(ctx context.Context, device store.Device, env wire.Envelope, originDeviceID string)
}

// Config 是 Hub 依赖。
type Config struct {
	Store    *store.Store
	Logger   *slog.Logger
	Metrics  *metrics.Metrics
	Notifier Notifier
	// Quota 为空表示不限流(自部署单用户场景可关)。
	Quota *quota.Engine
	Now   func() time.Time
	// DirectFeatures 是 hello_ack 里广播给两端的服务端能力位（加性字段）。
	// main 装配为 ["direct"] + ["stun=<公网地址>"]（STUN responder 已启用时）；
	// nil/空 = 不广播（客户端视为「本 relay 不支持直连」）。
	DirectFeatures []string
	// Rendezvous 是 HTTP 直连会合的挂起槽注册表（nil = 未启用：answer 只走
	// legacy WS 扇出，旧版部署零影响）。daemon→app 方向的 answer 到达时
	// 先尝试完成挂起的 HTTP 请求，未命中再走 WS。
	Rendezvous *rendezvous.Registry
}

// Hub 维护在线连接并驱动事件/决策路由。
type Hub struct {
	cfg Config
	log *slog.Logger
	now func() time.Time

	mu      sync.RWMutex
	daemons map[string]*Conn
	apps    map[string]*Conn
}

// New 创建 Hub。
func New(cfg Config) *Hub {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Metrics == nil {
		cfg.Metrics = metrics.New()
	}
	return &Hub{
		cfg:     cfg,
		log:     cfg.Logger,
		now:     cfg.Now,
		daemons: make(map[string]*Conn),
		apps:    make(map[string]*Conn),
	}
}

// ErrDaemonOffline 表示 daemon 当前没有在线连接（HTTP 会合用）。
var ErrDaemonOffline = errors.New("wss: daemon offline")

// Features 返回 hello_ack 广播的能力位（GET /v1/features 同源下发）。
func (h *Hub) Features() []string { return h.cfg.DirectFeatures }

// SignalToDaemon 把直连信令经 daemon 的在线连接送出（HTTP 会合用：
// App 的 offer 走 REST 进来，answer 仍从 daemon 的 WS 回流）。
func (h *Hub) SignalToDaemon(daemonID string, sig wire.P2PSignal) error {
	h.mu.RLock()
	c := h.daemons[daemonID]
	h.mu.RUnlock()
	if c == nil {
		return ErrDaemonOffline
	}
	return c.Send(sig)
}

// KickDevice 主动断开指定设备的在线连接（设备解绑后调用）：
// 防止已注销 device 的僵尸连接继续收事件。close 幂等，Serve 的
// ws.Read 立即出错退出，由其 defer unregister 完成摘除。
func (h *Hub) KickDevice(deviceID string) {
	h.mu.RLock()
	c := h.apps[deviceID]
	h.mu.RUnlock()
	if c != nil {
		c.close()
	}
}

// KickDaemon 主动断开 daemon 自身及其名下全部设备的在线连接
// （daemon 吊销级联删除后调用）。锁内只收集，close 在锁外执行。
func (h *Hub) KickDaemon(daemonID string) {
	h.mu.RLock()
	targets := make([]*Conn, 0, 1)
	if c := h.daemons[daemonID]; c != nil {
		targets = append(targets, c)
	}
	for _, c := range h.apps {
		if c.DaemonID == daemonID {
			targets = append(targets, c)
		}
	}
	h.mu.RUnlock()
	for _, c := range targets {
		c.close()
	}
}

// Counts 返回在线连接数（指标用）。
func (h *Hub) Counts() (daemons, apps int) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.daemons), len(h.apps)
}

// Conn 是一条已鉴权的 WSS 连接。
type Conn struct {
	Role     wire.Role
	ID       string
	DaemonID string
	Tier     store.Tier // daemon 连接缓存档位(App 连接为空,事件只来自 daemon)

	// signalLimiter 是 p2p_signal 的每连接令牌桶（直连信令专用限流）。
	signalLimiter *connLimiter

	ws   *websocket.Conn
	out  chan []byte
	done chan struct{}
	once sync.Once
}

// Serve 处理一条已鉴权连接直到断开。tier 为 daemon 的配额档位,建连时缓存。
func (h *Hub) Serve(parent context.Context, ws *websocket.Conn, role wire.Role, id, daemonID string, tier store.Tier) {
	c := &Conn{
		Role: role, ID: id, DaemonID: daemonID, Tier: tier,
		signalLimiter: newConnLimiter(p2pSignalRate, p2pSignalWindow),
		ws:            ws, out: make(chan []byte, outBuffer), done: make(chan struct{}),
	}
	h.register(c)
	defer h.unregister(c)
	defer c.close()

	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	go c.writeLoop()

	ws.SetReadLimit(readLimit)
	if !h.handshake(ctx, c) {
		return
	}

	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			if ctx.Err() == nil {
				h.log.Debug("connection closed", "role", role, "id", id, "err", err)
			}
			return
		}
		msg, err := wire.Decode(data)
		if err != nil {
			h.log.Warn("received undecodable message", "role", role, "id", id, "err", err)
			continue
		}
		h.dispatch(ctx, c, msg)
	}
}

// handshake 要求第一条消息是 hello，并校验身份与鉴权结果一致。
func (h *Hub) handshake(ctx context.Context, c *Conn) bool {
	hctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	_, data, err := c.ws.Read(hctx)
	if err != nil {
		h.log.Warn("failed to wait for hello", "role", c.Role, "id", c.ID, "err", err)
		return false
	}
	msg, err := wire.Decode(data)
	if err != nil {
		h.log.Warn("hello is undecodable", "err", err)
		return false
	}
	hello, ok := msg.(*wire.Hello)
	if !ok || hello.Role != c.Role {
		h.log.Warn("first message must be a hello with matching role", "role", c.Role, "id", c.ID)
		return false
	}
	if c.Role == wire.RoleDaemon && hello.DaemonID != c.DaemonID {
		h.log.Warn("hello daemon_id does not match credential", "cred", c.DaemonID, "hello", hello.DaemonID)
		return false
	}
	if c.Role == wire.RoleApp && hello.DeviceID != c.ID {
		h.log.Warn("hello device_id does not match credential", "cred", c.ID, "hello", hello.DeviceID)
		return false
	}

	if err := c.Send(wire.HelloAck{
		V: wire.Version, Kind: wire.KindHelloAck, MsgID: id.New(),
		RefMsgID: hello.MsgID, ServerTS: h.now().Unix(),
		Features: h.cfg.DirectFeatures,
	}); err != nil {
		return false
	}

	switch c.Role {
	case wire.RoleDaemon:
		h.replayDecisions(c)
	case wire.RoleApp:
		if hello.Resync {
			// 对账游标随行（2026-11-03）：App 上报上次对账的最新 seq，回放从
			// 游标之后起；空 = 全新档回最新窗口。旧版 App 无此键 = 零游标，
			// 行为与旧版一致（从最老事件起的有界回放）
			h.sendResync(c, wire.Resync{
				V: wire.Version, Kind: wire.KindResync, MsgID: id.New(),
				Cursor: hello.Cursor, TS: h.now().Unix(),
			})
		}
	}
	return true
}

func (h *Hub) register(c *Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.Role == wire.RoleDaemon {
		if old := h.daemons[c.ID]; old != nil {
			old.close()
		}
		h.daemons[c.ID] = c
	} else {
		if old := h.apps[c.ID]; old != nil {
			old.close()
		}
		h.apps[c.ID] = c
	}
}

func (h *Hub) unregister(c *Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.Role == wire.RoleDaemon {
		if h.daemons[c.ID] == c {
			delete(h.daemons, c.ID)
		}
	} else if h.apps[c.ID] == c {
		delete(h.apps, c.ID)
	}
}

func (c *Conn) close() {
	c.once.Do(func() {
		close(c.done)
		c.ws.CloseNow()
	})
}

func (c *Conn) writeLoop() {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case data := <-c.out:
			ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
			err := c.ws.Write(ctx, websocket.MessageText, data)
			cancel()
			if err != nil {
				c.close()
				return
			}
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
			err := c.ws.Ping(ctx)
			cancel()
			if err != nil {
				c.close()
				return
			}
		}
	}
}

// Send 序列化并投递；慢客户端会阻塞至多 sendTimeout。
func (c *Conn) Send(v any) error {
	data, err := wire.Encode(v)
	if err != nil {
		return err
	}
	timer := time.NewTimer(sendTimeout)
	defer timer.Stop()
	select {
	case c.out <- data:
		return nil
	case <-c.done:
		return errors.New("wss: connection closed")
	case <-timer.C:
		return errors.New("wss: send queue full")
	}
}

func (h *Hub) dispatch(ctx context.Context, c *Conn, msg any) {
	switch m := msg.(type) {
	case *wire.Envelope:
		h.onEvent(ctx, c, m)
	case *wire.Decision:
		h.onDecision(c, m)
	case *wire.Ack:
		h.onAck(c, m)
	case *wire.Resync:
		if c.Role == wire.RoleApp {
			h.sendResync(c, *m)
		}
	case *wire.LAToken:
		h.onLAToken(c, m)
	case *wire.P2PSignal:
		h.onP2PSignal(c, m)
	case *wire.Ping:
		_ = c.Send(wire.Pong{V: wire.Version, Kind: wire.KindPong, RefTime: m.TS, TS: h.now().Unix()})
	case *wire.Pong:
		// 心跳应答，无需处理。
	default:
		h.log.Debug("ignoring unknown message", "role", c.Role, "id", c.ID)
	}
}
