// Package rendezvous 维护 App 直连会合（HTTP rendezvous）的挂起请求：
// offer 已经转发给 daemon，HTTP 请求在 relay 挂起，等 hook 的 answer
// 回流时完成对应请求（answer 直接放在响应里返回给手机）。
//
// 生命周期与槽语义：
//   - 每台设备一个槽：同一设备的新 offer 顶掉旧槽（旧请求立即以
//     superseded 收场）——App 侧 per-daemon 单飞，正常永远用不到顶替；
//     它同时清掉「客户端本地已超时返回、relay 这边还挂着」的陈旧槽。
//   - 槽键是 device_id 而不是 answer 的 msg_id：answer 的 MsgID 由 hook
//     每次新造（engine.HandleOffer 里 id.New()），不能当关联键；answer 的
//     DeviceID 才是稳定路由键（hook 原样回填 offer 的 DeviceID）。
//   - Close 幂等且自摘槽：请求处理函数 defer 调用，保证超时 / 断开 /
//     出错后不留陈旧槽（否则迟到 answer 会被吞进无人读取的槽）。
//   - 设备解绑 / daemon 吊销时 Cancel 收场挂起请求，客户端凭据已死，
//     无需关心响应码。
package rendezvous

import (
	"sync"

	"github.com/devpilot-app/apns/pkg/wire"
)

// Slot 是一个挂起中的会合请求。
type Slot struct {
	reg      *Registry
	deviceID string
	daemonID string

	// Done 收到 answer 时投递一次（缓冲 1：Resolve 只投一次且随即摘槽）。
	Done chan wire.P2PSignal
	// Drop 在槽被顶替 / 取消 / 关闭时关闭。等待方据此以 409 收场，
	// 不必区分原因——顶替是客户端重复发起，取消时凭据已死。
	Drop chan struct{}
	once sync.Once
}

// Close 幂等收场：从注册表摘除自己（若仍是登记中的那个槽）并关闭 Drop。
func (s *Slot) Close() {
	s.once.Do(func() {
		s.reg.removeIfCurrent(s)
		close(s.Drop)
	})
}

// Registry 是设备 → 挂起槽的并发安全注册表。
type Registry struct {
	mu    sync.Mutex
	slots map[string]*Slot // device_id → 槽
}

// New 创建空注册表。
func New() *Registry {
	return &Registry{slots: make(map[string]*Slot)}
}

// Park 为该设备注册会合槽。同设备的旧槽立即被顶替（旧请求以 Drop 收场）。
func (r *Registry) Park(deviceID, daemonID string) *Slot {
	slot := &Slot{
		reg:      r,
		deviceID: deviceID,
		daemonID: daemonID,
		Done:     make(chan wire.P2PSignal, 1),
		Drop:     make(chan struct{}),
	}
	r.mu.Lock()
	old := r.slots[deviceID]
	r.slots[deviceID] = slot
	r.mu.Unlock()
	// 顶替在锁外收场：Close 内部要取锁，持锁调用会自锁死。
	// removeIfCurrent 的「仅当仍是登记槽才删」保证它删不掉刚装上的新槽。
	if old != nil {
		old.Close()
	}
	return slot
}

// Resolve 用 answer 完成挂起槽。返回是否命中（false = 该设备无挂起请求，
// 例如已超时摘槽——调用方回落 legacy WS 扇出）。
func (r *Registry) Resolve(sig wire.P2PSignal) bool {
	r.mu.Lock()
	slot := r.slots[sig.DeviceID]
	if slot != nil {
		delete(r.slots, sig.DeviceID)
	}
	r.mu.Unlock()
	if slot == nil {
		return false
	}
	slot.Done <- sig
	slot.Close()
	return true
}

// CancelDevice 设备解绑时收场其挂起请求。
func (r *Registry) CancelDevice(deviceID string) {
	r.mu.Lock()
	slot := r.slots[deviceID]
	delete(r.slots, deviceID)
	r.mu.Unlock()
	if slot != nil {
		slot.Close()
	}
}

// CancelDaemon daemon 吊销时收场其名下全部设备的挂起请求。
func (r *Registry) CancelDaemon(daemonID string) {
	r.mu.Lock()
	var victims []*Slot
	for id, slot := range r.slots {
		if slot.daemonID == daemonID {
			victims = append(victims, slot)
			delete(r.slots, id)
		}
	}
	r.mu.Unlock()
	for _, slot := range victims {
		slot.Close()
	}
}

// removeIfCurrent 仅当 deviceID 仍登记为 s 时摘除（顶替后旧槽的 Close
// 不得误删新槽）。
func (r *Registry) removeIfCurrent(s *Slot) {
	r.mu.Lock()
	if r.slots[s.deviceID] == s {
		delete(r.slots, s.deviceID)
	}
	r.mu.Unlock()
}
