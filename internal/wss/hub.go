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

	// ---- daemon HTTP 传输的在途状态（Stage 2a）----
	// waiters 是长轮询的唤醒信箱（每 daemon 一挂起，新 wait 顶旧）；
	// parkUntil 是 presence 依据（当前挂起的截止时刻——**不是**开始时刻：
	// 挂起本身就是在场的证明，按开始时刻 + 5s 宽限会把 25s 挂起窗里的
	// presence 变成 20% 占空比，rendezvous 会把在线 hook 误判离线）；
	// signalQueue 收留给无 WS 连接 daemon 的直连信令（rendezvous 转投，
	// wait 领取）。
	httpMu      sync.Mutex
	waiters     map[string][]chan struct{}
	parkUntil   map[string]time.Time
	signalQueue map[string][]wire.P2PSignal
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
		cfg:         cfg,
		log:         cfg.Logger,
		now:         cfg.Now,
		daemons:     make(map[string]*Conn),
		apps:        make(map[string]*Conn),
		waiters:     make(map[string][]chan struct{}),
		parkUntil:   make(map[string]time.Time),
		signalQueue: make(map[string][]wire.P2PSignal),
	}
}

// ErrDaemonOffline 表示 daemon 当前没有在线连接（HTTP 会合用）。
var ErrDaemonOffline = errors.New("wss: daemon offline")

// waitGrace 是挂起 wait 过期后的在场宽限窗：hook 每轮 204 后立即重新
// park（间隔 ~1 RTT），宽限只兜响应与重 park 之间的缝。
const waitGrace = 5 * time.Second

// maxQueuedSignals 是单个 daemon 信令队列的容量（rendezvous 的 20 条/10s
// 每设备限流已在上游兜住量级，这里只防异常堆积）。
const maxQueuedSignals = 32

// Features 返回 hello_ack 广播的能力位（GET /v1/features 同源下发）。
func (h *Hub) Features() []string { return h.cfg.DirectFeatures }

// SignalToDaemon 把直连信令送给 daemon：优先在线 WS 连接（Stage 1 形态）；
// 无 WS 但有挂起 wait（Stage 2a HTTP daemon）则入队并唤醒，wait 响应领取；
// 两者皆无 = 离线。
func (h *Hub) SignalToDaemon(daemonID string, sig wire.P2PSignal) error {
	h.mu.RLock()
	c := h.daemons[daemonID]
	h.mu.RUnlock()
	if c != nil {
		return c.Send(sig)
	}
	if h.QueueSignal(daemonID, sig) {
		return nil
	}
	return ErrDaemonOffline
}

// SignalToApp 把 answer 送给在线 App 的 WS 连接（legacy 扇出；HTTP 会合
// 优先在 server 层的 rendezvous Resolve）。App 离线返回错误（调用方 202）。
func (h *Hub) SignalToApp(sig wire.P2PSignal) error {
	h.mu.RLock()
	c := h.apps[sig.DeviceID]
	h.mu.RUnlock()
	if c == nil {
		return errors.New("wss: app offline")
	}
	return c.Send(sig)
}

// ParkWait 为该 daemon 登记一个长轮询挂起。timeout 是本次挂起窗（handler
// 把钳制后的实际值传入）：在场证明 = 挂起本身，截止 = now + timeout。
// 返回唤醒通道与解除登记的 cancel（请求收尾 defer 调）。旧挂起被关闭——
// 等待方醒来后重新收集，通常为空即回 204。
func (h *Hub) ParkWait(daemonID string, timeout time.Duration) (<-chan struct{}, func()) {
	wake := make(chan struct{})
	h.httpMu.Lock()
	olds := h.waiters[daemonID]
	h.waiters[daemonID] = []chan struct{}{wake}
	h.parkUntil[daemonID] = h.now().Add(timeout)
	h.httpMu.Unlock()
	for _, old := range olds {
		close(old) // 顶替：旧请求醒来走 204 收场
	}
	return wake, func() {
		h.httpMu.Lock()
		defer h.httpMu.Unlock()
		if ws := h.waiters[daemonID]; len(ws) == 1 && ws[0] == wake {
			delete(h.waiters, daemonID)
		} else {
			for i, w := range ws {
				if w == wake {
					h.waiters[daemonID] = append(ws[:i], ws[i+1:]...)
					break
				}
			}
		}
	}
}

// present 判断该 daemon 是否在场：挂起未到期，或到期后仍在宽限窗内
// （hook 在 204 与下一轮 park 之间只有 ~1 RTT 的空档）。
func (h *Hub) present(daemonID string) bool {
	until := h.parkUntil[daemonID]
	now := h.now()
	return now.Before(until) || now.Sub(until) < waitGrace
}

// WakeDaemon 唤醒该 daemon 的全部挂起 wait（decision 落地 / 信令入队后调）。
// 唤醒方不保证队列有货（可能是顶替唤醒），等待方醒来重收集、空则 204。
func (h *Hub) WakeDaemon(daemonID string) {
	h.httpMu.Lock()
	ws := h.waiters[daemonID]
	delete(h.waiters, daemonID)
	h.httpMu.Unlock()
	for _, w := range ws {
		close(w)
	}
}

// DrainWaits 关停时唤醒全部挂起（http.Server Shutdown 的 10s 预算不被
// 25s 挂起窗占满）。
func (h *Hub) DrainWaits() {
	h.httpMu.Lock()
	all := h.waiters
	h.waiters = make(map[string][]chan struct{})
	h.httpMu.Unlock()
	for _, ws := range all {
		for _, w := range ws {
			close(w)
		}
	}
}

// QueueSignal 把发往无 WS 连接 daemon 的信令入队（daemon 需在场——挂起
// 窗或宽限内）。队列满或不在场返回 false（调用方按离线处理）。
func (h *Hub) QueueSignal(daemonID string, sig wire.P2PSignal) bool {
	h.httpMu.Lock()
	defer h.httpMu.Unlock()
	if !h.present(daemonID) {
		return false
	}
	q := append(h.signalQueue[daemonID], sig)
	if len(q) > maxQueuedSignals {
		h.log.Warn("daemon signal queue overflow, dropping oldest", "daemon_id", daemonID)
		q = q[1:]
	}
	h.signalQueue[daemonID] = q
	// 队列有货立即唤醒（锁外 WakeDaemon 会再取锁——先出锁）
	go h.WakeDaemon(daemonID)
	return true
}

// TakeSignals 领走该 daemon 排队的全部信令（wait 响应组装时调）。
func (h *Hub) TakeSignals(daemonID string) []wire.P2PSignal {
	h.httpMu.Lock()
	defer h.httpMu.Unlock()
	sigs := h.signalQueue[daemonID]
	delete(h.signalQueue, daemonID)
	return sigs
}

// HTTPDaemonsPresent 返回在场（挂起窗或宽限内）的 daemon 数（指标：
// devpilot_daemon_http_presence，2b 的发版闸门看它与 ws 连接数此消彼长）。
func (h *Hub) HTTPDaemonsPresent() int {
	h.httpMu.Lock()
	defer h.httpMu.Unlock()
	n := 0
	for id := range h.parkUntil {
		if h.present(id) {
			n++
		}
	}
	return n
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
