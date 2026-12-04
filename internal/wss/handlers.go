package wss

import (
	"context"
	"errors"
	"strconv"

	"github.com/devpilot-app/apns/internal/id"
	"github.com/devpilot-app/apns/internal/store"
	"github.com/devpilot-app/apns/pkg/wire"
)

// onEvent 处理 daemon 上行事件（WSS 通道）：共用 ingest 管线，回 ack。
func (h *Hub) onEvent(ctx context.Context, c *Conn, env *wire.Envelope) {
	if c.Role != wire.RoleDaemon {
		h.ack(c, env.MsgID, env.EventID, env.ApprovalID, wire.AckRejected)
		return
	}
	status := h.Ingest(ctx, c.DaemonID, c.Tier, env)
	h.ack(c, env.MsgID, env.EventID, env.ApprovalID, status)
}

// Ingest 是 daemon 上行事件的唯一处理管线（WSS onEvent 与 POST /v1/events
// 共用）：归属校验 → 配额 → 分配 seq 落库 → pending/close 状态机 → WS 扇出
// + APNs。返回逐条 ack 状态。
func (h *Hub) Ingest(ctx context.Context, daemonID string, tier store.Tier, env *wire.Envelope) wire.AckStatus {
	if env.DaemonID != daemonID {
		return wire.AckRejected
	}
	// 速率闸最前、AppendInbox 之前：被拒不烧 seq、不写收件箱、不扇出 APNs。
	// daemon 收到 rejected 即终态丢弃（删 WAL），无重试风暴。
	if h.cfg.Quota != nil && !h.cfg.Quota.AllowEvent(tier, daemonID, env.Type) {
		h.cfg.Metrics.IncQuotaRejected("rate_event")
		h.log.Warn("event rejected by rate limit", "daemon_id", daemonID,
			"event_id", env.EventID, "type", env.Type)
		return wire.AckRejected
	}
	now := h.now().Unix()
	stored, duplicate, err := h.cfg.Store.AppendInbox(daemonID, *env, now)
	if err != nil {
		h.log.Error("failed to append inbox", "event_id", env.EventID, "err", err)
		return wire.AckRejected
	}
	h.cfg.Metrics.IncEvent(string(env.Type))
	if duplicate {
		// 重复事件不重复入箱、不重复推送；ack 让 daemon 清 WAL。
		h.cfg.Metrics.IncDedup()
		return wire.AckAccepted
	}

	if stored.Type == wire.EventApprovalRequired {
		p := store.Pending{
			ApprovalID: stored.ApprovalID,
			DaemonID:   stored.DaemonID,
			Event:      stored,
			Status:     "pending",
			CreatedAt:  now,
			ExpiresAt:  now + pendingTTL(stored, now),
		}
		if err := h.cfg.Store.PutPending(p); err != nil {
			h.log.Error("failed to record pending approval", "approval_id", stored.ApprovalID, "err", err)
			return wire.AckRejected
		}
		h.log.Info("approval created", "approval_id", stored.ApprovalID,
			"daemon_id", stored.DaemonID, "session_id", stored.SessionID,
			"agent", string(stored.Agent), "expires_at", p.ExpiresAt)
	}
	if stored.Type == wire.EventApprovalClosed {
		// daemon 自发收场（终端里已答完 / hook 超时取消）也要落账：状态不翻
		// 的话 /v1/pending、resync pending[]、指标、legacy handoff 全把已收场
		// 审批当 open，sweeper 到期还会补发一条 expired close（2026-11-28
		// 真机：四张终端已答完的卡滞留 30 分钟即此洞）。须在扇出前翻转，
		// sendSessionCard 的 handoff 计数才能看到正确状态。
		flipped, err := h.cfg.Store.ClosePending(stored.ApprovalID, stored.DaemonID, stored.Payload.StatusText, now)
		if err != nil {
			// 落账失败不阻断扇出：inbox 里已有 close，App 端对账仍能收卡；
			// 但状态错误要留痕。
			h.log.Error("failed to close pending approval", "approval_id", stored.ApprovalID, "err", err)
		}
		h.log.Info("approval closed", "approval_id", stored.ApprovalID,
			"reason", stored.Payload.StatusText, "source", "daemon", "flipped", flipped)
	}

	h.sendToApps(stored.DaemonID, stored)
	h.notify(ctx, stored, "")
	return wire.AckAccepted
}

// onDecision 处理 App 决策：first-wins 落库，必要时转发给 daemon。
func (h *Hub) onDecision(c *Conn, d *wire.Decision) {
	if c.Role != wire.RoleApp {
		h.ack(c, d.MsgID, "", d.ApprovalID, wire.AckRejected)
		return
	}
	status, err := h.ApplyDeviceDecision(c.DaemonID, d.ApprovalID, d.Decision, d.Choice, h.now().Unix(), c.ID)
	if err != nil {
		h.log.Error("failed to apply decision", "approval_id", d.ApprovalID, "err", err)
		h.ack(c, d.MsgID, "", d.ApprovalID, wire.AckRejected)
		return
	}
	h.cfg.Metrics.IncDecision(string(d.Decision), string(status))
	h.ack(c, d.MsgID, "", d.ApprovalID, status)
}

// ApplyDeviceDecision 是设备决策的唯一入口(WSS onDecision 与 REST /v1/decisions 共用):
// first-wins 落库 → 转发 daemon(离线则待重连补发) → 合成 approval_closed 广播手机。
// choice 是选项型审批的所选标签(可空),透传落库并随转发/补发回放,本层不解释语义。
// originDeviceID 是发起这次决策的设备:合成 close 时投递层据此不再给这台设备
// 补发「Approved/Denied」替换通知(它已经自己撤掉了审批面)。可空 = 未知来源。
func (h *Hub) ApplyDeviceDecision(daemonID, approvalID string, decision wire.DecisionKind, choice string, now int64, originDeviceID string) (wire.AckStatus, error) {
	status, p, err := h.cfg.Store.ApplyDecision(approvalID, daemonID, string(decision), choice, now)
	if err != nil {
		return status, err
	}
	if status != wire.AckAccepted {
		return status, nil
	}
	h.forwardDecision(p.DaemonID, wire.Decision{
		V: wire.Version, Kind: wire.KindDecision, MsgID: id.New(),
		ApprovalID: approvalID, Decision: decision, Choice: choice, TS: now,
	})
	reason := wire.CloseReasonApproved
	if decision == wire.DecisionDeny {
		// deny+choice 是选项作答的 wire 历史语义，不是真拒绝：按 cancelled
		// 收场。否则锁屏卡/inbox 会把「用户选了 SQLite」渲染成红色 Denied
		// （2026-11-11 用户反馈）；App 侧 cancelled 恰好映射 "Answered at
		// terminal" 文案。
		if choice != "" {
			reason = wire.CloseReasonCancelled
		} else {
			reason = wire.CloseReasonDenied
		}
	}
	h.SynthesizeClose(p, reason, originDeviceID)
	return status, nil
}

// SynthesizeClose 为一条已终结的审批合成 approval_closed 事件并广播:
// 入箱(确定性 event_id 去重,与 daemon 自发路径收敛)→ WSS 扇出 → APNs 替换推送/LA 收场。
// 供决策落地(手机/REST)、过期清理循环两个来源调用;daemon 自发的 close 走 onEvent 常规路径。
// originDeviceID 见 ApplyDeviceDecision;过期清理等非设备决策来源传空。
func (h *Hub) SynthesizeClose(p store.Pending, reason string, originDeviceID string) {
	if p.ApprovalID == "" {
		return
	}
	now := h.now().Unix()
	// 主机路由字段原样带回:App 端收件箱行点击仍可路由到主机/会话。
	pl := p.Event.Payload
	pl.StatusText = reason
	closeEnv := wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: id.New(),
		EventID: "close-" + p.ApprovalID,
		ApprovalID: p.ApprovalID,
		Type:      wire.EventApprovalClosed,
		Agent:     p.Event.Agent,
		DaemonID:  p.DaemonID,
		SessionID: p.Event.SessionID,
		Payload:   pl,
		TS:        now,
	}
	stored, duplicate, err := h.cfg.Store.AppendInbox(p.DaemonID, closeEnv, now)
	if err != nil {
		h.log.Error("failed to append approval_closed", "approval_id", p.ApprovalID, "err", err)
		return
	}
	if duplicate {
		// daemon 已自发同 ID 的 close(或另一路径先合成):收敛,不重复广播。
		return
	}
	h.cfg.Metrics.IncEvent(string(wire.EventApprovalClosed))
	// source 判据：reason=expired 只可能来自过期清理循环；其余来自决策落地。
	source := "decision"
	if reason == wire.CloseReasonExpired {
		source = "expired"
	}
	h.log.Info("approval closed", "approval_id", p.ApprovalID,
		"reason", reason, "source", source)
	h.sendToApps(p.DaemonID, stored)
	h.notify(context.Background(), stored, originDeviceID)
}

// pendingTTL 由 envelope.expires_at 派生等待窗时长;旧 daemon 无该字段或值离谱时回落旧常量。
func pendingTTL(env wire.Envelope, now int64) int64 {
	if env.ExpiresAt > now && env.ExpiresAt <= now+wire.MaxApprovalWaitSeconds {
		return env.ExpiresAt - now
	}
	return wire.PendingTTLSeconds
}

// onAck 处理 daemon 对决策的确认，标记为已送达，重连时不再重发。
func (h *Hub) onAck(c *Conn, a *wire.Ack) {
	if c.Role != wire.RoleDaemon || a.ApprovalID == "" {
		return
	}
	if err := h.cfg.Store.MarkDecisionDelivered(a.ApprovalID); err != nil {
		h.log.Warn("failed to mark decision delivered", "approval_id", a.ApprovalID, "err", err)
	}
}

// onLAToken 登记/注销 Live Activity push token。
func (h *Hub) onLAToken(c *Conn, l *wire.LAToken) {
	status := wire.AckAccepted
	switch {
	case c.Role != wire.RoleApp || l.DaemonID != c.DaemonID:
		status = wire.AckRejected
	case l.Event == wire.LAEnd:
		if err := h.cfg.Store.DeleteLAToken(c.ID, l.SessionID); err != nil {
			h.log.Warn("failed to delete LA token", "session_id", l.SessionID, "err", err)
			status = wire.AckRejected
		}
	default:
		// ApprovalID 非空 = 新版 App 的一审批一卡 token（只用于该审批的收场
		// end）；空 = 旧版 App 的会话级 token。落库按键空间分流见 store.LAToken。
		token := store.LAToken{
			DeviceID: c.ID, DaemonID: l.DaemonID, SessionID: l.SessionID,
			ApprovalID: l.ApprovalID,
			PushToken:  l.PushToken, UpdatedAt: h.now().Unix(),
		}
		if err := h.cfg.Store.PutLAToken(token); err != nil {
			h.log.Warn("failed to save LA token", "session_id", l.SessionID, "err", err)
			status = wire.AckRejected
			break
		}
		// 设备行可能已解绑（解绑与上报竞态）：解绑则无从补发，跳过即可。
		if token.ApprovalID != "" {
			if dev, err := h.cfg.Store.Device(c.ID); err == nil {
				h.retroactiveEndIfClosed(context.Background(), dev, token)
			}
		}
	}
	_ = c.Send(wire.LATokenAck{
		V: wire.Version, Kind: wire.KindLATokenAck, MsgID: id.New(),
		RefID: l.MsgID, Status: status, TS: h.now().Unix(),
	})
}

// RegisterApprovalLAToken 是 REST /v1/la-tokens 的落库入口，与 WSS onLAToken
// 同路；落库后做同样的迟到 token 补发（见 retroactiveEndIfClosed）。
func (h *Hub) RegisterApprovalLAToken(device store.Device, token store.LAToken) error {
	token.DeviceID = device.ID
	token.UpdatedAt = h.now().Unix()
	if err := h.cfg.Store.PutLAToken(token); err != nil {
		return err
	}
	if token.ApprovalID != "" {
		h.retroactiveEndIfClosed(context.Background(), device, token)
	}
	return nil
}

// retroactiveEndIfClosed 补发收场 end：push-to-start 起卡的是 relay，而收场
// end 需要的 per-approval token 必须等 App 上报——token 迟到时审批可能已被
// （手机决策 / daemon 终端收场 / 过期）终结，当时的 end 推送因查无 token 被
// 静默跳过，卡只能干等到 App 自行对账。这里在 token 落库后复查状态：非
// pending 即对该设备补发 approval_closed end 推送（notifyDevice 单设备扇出，
// 后台执行不阻塞读循环；alert 腿因卡路径从未发过 alert 天然静默，I1/I2 不破）。
// 审批行在 ExpiresAt+10min 后被清理：查无记录说明早过收场窗，交给 App 侧
// 僵尸对账兜底。
func (h *Hub) retroactiveEndIfClosed(ctx context.Context, device store.Device, token store.LAToken) {
	p, err := h.cfg.Store.GetPending(token.ApprovalID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			h.log.Warn("failed to read pending approval for late LA token",
				"approval_id", token.ApprovalID, "device_id", device.ID, "err", err)
		}
		return
	}
	if p.Status == "pending" {
		return
	}
	pl := p.Event.Payload
	pl.StatusText = p.Status
	closeEnv := wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: id.New(),
		EventID:    "close-" + p.ApprovalID,
		ApprovalID: p.ApprovalID,
		Type:       wire.EventApprovalClosed,
		Agent:      p.Event.Agent,
		DaemonID:   p.DaemonID,
		SessionID:  p.Event.SessionID,
		Payload:    pl,
		TS:         h.now().Unix(),
	}
	h.log.Info("retroactive card end for late LA token", "approval_id", p.ApprovalID,
		"device_id", device.ID, "status", p.Status)
	go h.notifyDevice(ctx, device, closeEnv, "")
}

// sendResync 返回 pending 审批与收件箱增量。
func (h *Hub) sendResync(c *Conn, r wire.Resync) {
	h.cfg.Metrics.IncResync()
	now := h.now().Unix()
	pending, err := h.cfg.Store.PendingForDaemon(c.DaemonID, now)
	if err != nil {
		h.log.Error("failed to read pending approvals", "daemon_id", c.DaemonID, "err", err)
	}
	cursor, _ := strconv.ParseInt(r.Cursor, 10, 64)
	events, next, err := h.cfg.Store.InboxSince(c.DaemonID, cursor, r.Since, resyncLimit)
	if err != nil {
		h.log.Error("failed to read inbox", "daemon_id", c.DaemonID, "err", err)
	}

	result := wire.ResyncResult{
		V: wire.Version, Kind: wire.KindResyncResult, MsgID: id.New(),
		RefMsgID: r.MsgID, Events: events, TS: now,
	}
	for _, p := range pending {
		result.Pending = append(result.Pending, p.Event)
	}
	if next > 0 {
		result.NextCursor = strconv.FormatInt(next, 10)
	}
	if err := c.Send(result); err != nil {
		h.log.Warn("failed to send resync result", "device_id", c.ID, "err", err)
	}
}

// replayDecisions 在 daemon 重连时补发尚未确认的决策。
func (h *Hub) replayDecisions(c *Conn) {
	items, err := h.cfg.Store.UndeliveredDecisions(c.DaemonID, h.now().Unix())
	if err != nil {
		h.log.Error("failed to read undelivered decisions", "daemon_id", c.DaemonID, "err", err)
		return
	}
	for _, p := range items {
		if err := c.Send(wire.Decision{
			V: wire.Version, Kind: wire.KindDecision, MsgID: id.New(),
			ApprovalID: p.ApprovalID, Decision: wire.DecisionKind(p.Decision),
			Choice: p.Choice, TS: h.now().Unix(),
		}); err != nil {
			h.log.Warn("failed to replay decision", "approval_id", p.ApprovalID, "err", err)
			return
		}
	}
}

func (h *Hub) forwardDecision(daemonID string, d wire.Decision) {
	h.mu.RLock()
	c := h.daemons[daemonID]
	h.mu.RUnlock()
	if c == nil {
		// daemon 离线：决策已落库，重连/下一次 wait 由补发通道取走
		// （WS = replayDecisions；HTTP = UndeliveredDecisions）。
		h.log.Info("daemon offline; decision will replay on reconnect", "daemon_id", daemonID, "approval_id", d.ApprovalID)
	}
	if c != nil {
		if err := c.Send(d); err != nil {
			h.log.Warn("failed to forward decision", "daemon_id", daemonID, "approval_id", d.ApprovalID, "err", err)
		}
	}
	// HTTP daemon 的挂起 wait 醒来重读 UndeliveredDecisions（WS daemon 无
	// 挂起，唤醒是 no-op）。
	h.WakeDaemon(daemonID)
}

func (h *Hub) sendToApps(daemonID string, env wire.Envelope) {
	h.mu.RLock()
	targets := make([]*Conn, 0, 1)
	for _, c := range h.apps {
		if c.DaemonID == daemonID {
			targets = append(targets, c)
		}
	}
	h.mu.RUnlock()
	// 防御性复核：连接注册表只按 daemon_id 匹配，device 可能已被解绑
	// 而连接尚未被 kick（解绑与扇出的竞态窗口、或旧版 server 未接 kick）。
	// 现查 store 取存活设备集合；读库失败按仍在线投递（可用性优先，
	// 僵尸连接由 KickDevice 主路径兜底）。
	var live map[string]struct{}
	if devices, err := h.cfg.Store.DevicesForDaemon(daemonID); err != nil {
		h.log.Error("failed to verify live devices, delivering anyway", "daemon_id", daemonID, "err", err)
	} else {
		live = make(map[string]struct{}, len(devices))
		for _, d := range devices {
			live[d.ID] = struct{}{}
		}
	}
	for _, c := range targets {
		if live != nil {
			if _, ok := live[c.ID]; !ok {
				// 设备已注销：不再投递，顺手断开这条僵尸连接。
				h.log.Info("skipping unbound device, closing its connection", "device_id", c.ID, "event_id", env.EventID)
				h.KickDevice(c.ID)
				continue
			}
		}
		if err := c.Send(env); err != nil {
			h.log.Warn("failed to push event to app", "device_id", c.ID, "event_id", env.EventID, "err", err)
		}
	}
}

// notify 异步扇出到 APNs，不阻塞 hook 的等待链路。originDeviceID 非空表示
// 这条 approval_closed 由该设备的决策合成（见 OriginAwareNotifier）。
func (h *Hub) notify(ctx context.Context, env wire.Envelope, originDeviceID string) {
	if h.cfg.Notifier == nil {
		return
	}
	devices, err := h.cfg.Store.DevicesForDaemon(env.DaemonID)
	if err != nil {
		h.log.Error("failed to list devices", "daemon_id", env.DaemonID, "err", err)
		return
	}
	// 同 APNs token 的多行 device 记录是反复重配对的残影：每配对一次新建
	// 一行，旧行 credential 已死但 token 与现役行相同。扇出按 token 归一，
	// 只投 LastSeenAt 最新的行——否则每条残影行各自走一遍抑制判定：旧行
	// 缺 push-to-start token 时必然落入「fail-safe 发 alert」分支，同一
	// 审批横幅按残影行数重复轰炸（2026-11-20 真机：1 条审批事件、alert
	// 推送 ×11 且全部 200 = 同 token 多行全被 APNs 受理，collapse-id 折叠
	// 成一条反复刷新，用户点它 = 通知默认动作 = 进 App）。
	byToken := make(map[string]store.Device, len(devices))
	for _, d := range devices {
		if d.APNSToken == "" {
			// 无 token 行收不到 alert，原样保留（不占 token 桶）。
			byToken[d.ID] = d
			continue
		}
		if cur, ok := byToken[d.APNSToken]; !ok || d.LastSeenAt > cur.LastSeenAt {
			byToken[d.APNSToken] = d
		}
	}
	for _, d := range byToken {
		device := d
		// 不继承连接的 ctx：daemon 断线不应取消已排队的 APNs 投递。
		go h.notifyDevice(context.Background(), device, env, originDeviceID)
	}
}

// notifyDevice 对单台设备投递：投递层支持 OriginAwareNotifier 时把决策
// 来源交给它，否则退回普通 Notify（测试桩）。
func (h *Hub) notifyDevice(ctx context.Context, device store.Device, env wire.Envelope, originDeviceID string) {
	if originDeviceID != "" {
		if n, ok := h.cfg.Notifier.(OriginAwareNotifier); ok {
			n.NotifyResolved(ctx, device, env, originDeviceID)
			return
		}
	}
	h.cfg.Notifier.Notify(ctx, device, env)
}

func (h *Hub) ack(c *Conn, ref, eventID, approvalID string, status wire.AckStatus) {
	ack := wire.Ack{
		V: wire.Version, Kind: wire.KindAck, MsgID: id.New(), RefMsgID: ref,
		EventID: eventID, ApprovalID: approvalID, Status: status, TS: h.now().Unix(),
	}
	if err := c.Send(ack); err != nil {
		h.log.Debug("failed to send ack", "id", c.ID, "err", err)
	}
}

// onP2PSignal 转发直连信令（Stage 2，P2P 直连方案）。纯转发：Body 不解析、
// 不落盘，对端离线直接丢弃——信令层的重试由发起方负责。
//
// 授权矩阵（在既有连接鉴权之上）：
//   - app→daemon：DaemonID 必须等于连接自己的 daemon；DeviceID 无条件覆盖为
//     连接身份（客户端自报值不可信，防止伪造他人设备）；
//   - daemon→app：DaemonID 必须等于连接自己的 daemon（恒真，daemon 连接的
//     DaemonID 就是它）；DeviceID 必须是该 daemon 的已绑定设备，否则丢弃。
//
// 每连接令牌桶限流（p2pSignalRate/Window），超限静默丢弃并打 Warn。
func (h *Hub) onP2PSignal(c *Conn, m *wire.P2PSignal) {
	if c.signalLimiter != nil && !c.signalLimiter.allow(h.now()) {
		h.log.Warn("p2p_signal rate limited", "role", c.Role, "id", c.ID)
		return
	}
	if m.DaemonID != c.DaemonID {
		// 信令只允许在「自己的 daemon ↔ 自己的绑定设备」之间走，跨 daemon
		// 一律丢弃（与 onEvent/onDecision 的既有校验同级）。
		h.log.Warn("p2p_signal daemon mismatch", "role", c.Role, "id", c.ID,
			"conn_daemon", c.DaemonID, "msg_daemon", m.DaemonID)
		return
	}
	switch c.Role {
	case wire.RoleApp:
		m.DeviceID = c.ID // 无条件盖章：发送方设备身份以连接为准
		h.mu.RLock()
		daemon := h.daemons[m.DaemonID]
		h.mu.RUnlock()
		if daemon == nil {
			// daemon 离线：信令不可存储（设计如此），手机侧重试窗会重发。
			h.log.Info("p2p_signal dropped; daemon offline", "daemon_id", m.DaemonID)
			return
		}
		if err := daemon.Send(*m); err != nil {
			h.log.Warn("failed to forward p2p_signal to daemon", "daemon_id", m.DaemonID, "err", err)
		}
	case wire.RoleDaemon:
		devices, err := h.cfg.Store.DevicesForDaemon(m.DaemonID)
		if err != nil {
			h.log.Error("failed to read devices for p2p_signal", "daemon_id", m.DaemonID, "err", err)
			return
		}
		bound := false
		for _, d := range devices {
			if d.ID == m.DeviceID {
				bound = true
				break
			}
		}
		if !bound {
			h.log.Warn("p2p_signal to unbound device dropped", "daemon_id", m.DaemonID, "device_id", m.DeviceID)
			return
		}
		// HTTP 会合优先：answer 若命中挂起中的 rendezvous 请求，直接在该
		// 请求的响应里返回给手机（新版 App 的通道）；未命中（设备无挂起
		// 请求或已超时摘槽）再走 legacy WS 扇出（旧版 App）。
		if h.cfg.Rendezvous != nil && h.cfg.Rendezvous.Resolve(*m) {
			return
		}
		h.mu.RLock()
		app := h.apps[m.DeviceID]
		h.mu.RUnlock()
		if app == nil {
			// 设备离线：丢弃（手机重开 App 会重新发起 offer）。
			h.log.Info("p2p_signal dropped; device offline", "device_id", m.DeviceID)
			return
		}
		if err := app.Send(*m); err != nil {
			h.log.Warn("failed to forward p2p_signal to device", "device_id", m.DeviceID, "err", err)
		}
	}
}
