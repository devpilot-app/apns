// Package daemonlink 维护 daemon HTTP 传输的在途状态：长轮询挂起、在场
// 判定、直连信令队列（WSS 退役 2b——WS 连接表删除后，这是 daemon「在线」
// 的唯一事实源）。
//
// 槽语义与 2a 相同：
//   - 每 daemon 一挂起，新 wait 顶旧（旧请求立即以 Drop 收场，空收集 → 204）；
//   - 在场证明是「挂起本身」：ParkWait 记挂起截止时刻（不是开始时刻——
//     按开始 +5s 宽限会把 25s 挂起窗变成 20% 占空比，rendezvous 会把在线
//     hook 误判离线，v0.9.1 实锤）；
//   - 信令队列收留 rendezvous 转投的 offer，wait 响应领取；容量满丢最旧。
package daemonlink

import (
	"log/slog"
	"sync"
	"time"

	"github.com/devpilot-app/apns/pkg/wire"
)

// waitGrace 是挂起过期后的在场宽限窗：hook 每轮 204 后立即重新 park
// （间隔 ~1 RTT），宽限只兜响应与重 park 之间的缝。
const waitGrace = 5 * time.Second

// maxQueuedSignals 是单个 daemon 信令队列的容量（rendezvous 的 20 条/10s
// 每设备限流已在上游兜住量级，这里只防异常堆积）。
const maxQueuedSignals = 32

// Registry 是 daemon → 在途状态的并发安全注册表。
type Registry struct {
	log *slog.Logger
	now func() time.Time

	mu          sync.Mutex
	waiters     map[string][]chan struct{}
	parkUntil   map[string]time.Time
	signalQueue map[string][]wire.P2PSignal
}

// Config 是注册表依赖。
type Config struct {
	Logger *slog.Logger
	Now    func() time.Time
}

// New 创建空注册表。
func New(cfg Config) *Registry {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Registry{
		log:         cfg.Logger,
		now:         cfg.Now,
		waiters:     make(map[string][]chan struct{}),
		parkUntil:   make(map[string]time.Time),
		signalQueue: make(map[string][]wire.P2PSignal),
	}
}

// ParkWait 为该 daemon 登记一个长轮询挂起。timeout 是本次挂起窗（handler
// 把钳制后的实际值传入）。返回唤醒通道与解除登记的 cancel（请求收尾
// defer 调）。同 daemon 的旧挂起被关闭——等待方醒来后重新收集，通常为空
// 即回 204。
func (r *Registry) ParkWait(daemonID string, timeout time.Duration) (<-chan struct{}, func()) {
	wake := make(chan struct{})
	r.mu.Lock()
	olds := r.waiters[daemonID]
	r.waiters[daemonID] = []chan struct{}{wake}
	r.parkUntil[daemonID] = r.now().Add(timeout)
	r.mu.Unlock()
	for _, old := range olds {
		close(old) // 顶替：旧请求醒来走 204 收场
	}
	return wake, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if ws := r.waiters[daemonID]; len(ws) == 1 && ws[0] == wake {
			delete(r.waiters, daemonID)
		} else {
			for i, w := range ws {
				if w == wake {
					r.waiters[daemonID] = append(ws[:i], ws[i+1:]...)
					break
				}
			}
		}
	}
}

// WakeDaemon 唤醒该 daemon 的全部挂起 wait（decision 落地后调）。
// 唤醒方不保证队列有货（可能是顶替唤醒），等待方醒来重收集、空则 204。
func (r *Registry) WakeDaemon(daemonID string) {
	r.mu.Lock()
	ws := r.waiters[daemonID]
	delete(r.waiters, daemonID)
	r.mu.Unlock()
	for _, w := range ws {
		close(w)
	}
}

// DrainWaits 关停时唤醒全部挂起（http.Server Shutdown 的 10s 预算不被
// 25s 挂起窗占满）。
func (r *Registry) DrainWaits() {
	r.mu.Lock()
	all := r.waiters
	r.waiters = make(map[string][]chan struct{})
	r.mu.Unlock()
	for _, ws := range all {
		for _, w := range ws {
			close(w)
		}
	}
}

// QueueSignal 把发往 daemon 的直连信令入队（daemon 需在场——挂起窗或
// 宽限内）。队列满或不在场返回 false（调用方按离线处理）。
func (r *Registry) QueueSignal(daemonID string, sig wire.P2PSignal) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.present(daemonID) {
		return false
	}
	q := append(r.signalQueue[daemonID], sig)
	if len(q) > maxQueuedSignals {
		r.log.Warn("daemon signal queue overflow, dropping oldest", "daemon_id", daemonID)
		q = q[1:]
	}
	r.signalQueue[daemonID] = q
	// 队列有货立即唤醒（锁外 WakeDaemon 会再取锁——先出锁）
	go r.WakeDaemon(daemonID)
	return true
}

// TakeSignals 领走该 daemon 排队的全部信令（wait 响应组装时调）。
func (r *Registry) TakeSignals(daemonID string) []wire.P2PSignal {
	r.mu.Lock()
	defer r.mu.Unlock()
	sigs := r.signalQueue[daemonID]
	delete(r.signalQueue, daemonID)
	return sigs
}

// DropDaemon daemon 吊销时收场其全部在途状态（挂起唤醒排空、队列清空、
// 在场摘除）。
func (r *Registry) DropDaemon(daemonID string) {
	r.mu.Lock()
	ws := r.waiters[daemonID]
	delete(r.waiters, daemonID)
	delete(r.parkUntil, daemonID)
	delete(r.signalQueue, daemonID)
	r.mu.Unlock()
	for _, w := range ws {
		close(w)
	}
}

// Present 判断该 daemon 是否在场：挂起未到期，或到期后仍在宽限窗内。
func (r *Registry) Present(daemonID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.present(daemonID)
}

// present 要求调用方持 mu。
func (r *Registry) present(daemonID string) bool {
	until := r.parkUntil[daemonID]
	now := r.now()
	return now.Before(until) || now.Sub(until) < waitGrace
}

// Count 返回在场的 daemon 数（指标 devpilot_daemon_connections /
// devpilot_daemon_http_presence 的数据源）。
func (r *Registry) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id := range r.parkUntil {
		if r.present(id) {
			n++
		}
	}
	return n
}
