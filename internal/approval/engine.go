// Package approval 承载审批事件的唯一处理管线（WSS 退役 2b：原 internal/wss
// hub 中的状态机部分，WS 扇出删除后事件面 = APNs 推送 + App 对账拉取）。
//
// Ingest 是 daemon 上行事件的唯一入口（POST /v1/events 调用；配额 → 落库 →
// pending/close 状态机 → APNs）。ApplyDeviceDecision 是设备决策的唯一入口
// （REST /v1/decisions 调用；first-wins → 转发 daemon（离线则落库待补发，
// 唤醒挂起 wait）→ 合成 approval_closed）。SynthesizeClose / 迟到 token 补发
// 与 2a 前语义逐字一致。
package approval

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/devpilot-app/apns/internal/daemonlink"
	"github.com/devpilot-app/apns/internal/id"
	"github.com/devpilot-app/apns/internal/metrics"
	"github.com/devpilot-app/apns/internal/quota"
	"github.com/devpilot-app/apns/internal/store"
	"github.com/devpilot-app/apns/pkg/wire"
)

// Notifier 负责把事件推给 APNs（测试时可为 nil）。
type Notifier interface {
	Notify(ctx context.Context, device store.Device, env wire.Envelope)
}

// OriginAwareNotifier 是 Notifier 的可选增强：投递层能区分「由某台设备
// 自己的决策合成的 approval_closed」，不再给那台设备补发收场替换通知。
// Engine 按能力探测调用——测试桩只需实现 Notifier。
type OriginAwareNotifier interface {
	NotifyResolved(ctx context.Context, device store.Device, env wire.Envelope, originDeviceID string)
}

// Config 是引擎依赖。
type Config struct {
	Store    *store.Store
	Logger   *slog.Logger
	Metrics  *metrics.Metrics
	Notifier Notifier
	// Quota 为空表示不限流(自部署单用户场景可关)。
	Quota *quota.Engine
	// Links 是 daemon 在途状态注册表：决策落地后唤醒挂起的 wait。
	Links *daemonlink.Registry
	Now   func() time.Time
}

// Engine 是审批状态机。
type Engine struct {
	cfg Config
	log *slog.Logger
	now func() time.Time
}

// New 创建引擎。
func New(cfg Config) *Engine {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Metrics == nil {
		cfg.Metrics = metrics.New()
	}
	return &Engine{cfg: cfg, log: cfg.Logger, now: cfg.Now}
}

// Ingest 是 daemon 上行事件的唯一处理管线：归属校验 → 配额 → 分配 seq
// 落库 → pending/close 状态机 → APNs。返回逐条 ack 状态。
// 速率闸最前、AppendInbox 之前：被拒不烧 seq、不写收件箱、不扇出 APNs。
// daemon 收到 rejected 即终态丢弃（删 WAL），无重试风暴。
func (e *Engine) Ingest(ctx context.Context, daemonID string, tier store.Tier, env *wire.Envelope) wire.AckStatus {
	if env.DaemonID != daemonID {
		return wire.AckRejected
	}
	if e.cfg.Quota != nil && !e.cfg.Quota.AllowEvent(tier, daemonID, env.Type) {
		e.cfg.Metrics.IncQuotaRejected("rate_event")
		e.log.Warn("event rejected by rate limit", "daemon_id", daemonID,
			"event_id", env.EventID, "type", env.Type)
		return wire.AckRejected
	}
	now := e.now().Unix()
	stored, duplicate, err := e.cfg.Store.AppendInbox(daemonID, *env, now)
	if err != nil {
		e.log.Error("failed to append inbox", "event_id", env.EventID, "err", err)
		return wire.AckRejected
	}
	e.cfg.Metrics.IncEvent(string(env.Type))
	if duplicate {
		// 重复事件不重复入箱、不重复推送；ack 让 daemon 清 WAL。
		e.cfg.Metrics.IncDedup()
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
		if err := e.cfg.Store.PutPending(p); err != nil {
			e.log.Error("failed to record pending approval", "approval_id", stored.ApprovalID, "err", err)
			return wire.AckRejected
		}
		e.log.Info("approval created", "approval_id", stored.ApprovalID,
			"daemon_id", stored.DaemonID, "session_id", stored.SessionID,
			"agent", string(stored.Agent), "expires_at", p.ExpiresAt)
	}
	if stored.Type == wire.EventApprovalClosed {
		// daemon 自发收场（终端里已答完 / hook 超时取消）也要落账：状态不翻
		// 的话 /v1/pending、对账 pending[]、指标、legacy handoff 全把已收场
		// 审批当 open，sweeper 到期还会补发一条 expired close（2026-11-28
		// 真机：四张终端已答完的卡滞留 30 分钟即此洞）。须在扇出前翻转，
		// sendSessionCard 的 handoff 计数才能看到正确状态。
		flipped, err := e.cfg.Store.ClosePending(stored.ApprovalID, stored.DaemonID, stored.Payload.StatusText, now)
		if err != nil {
			// 落账失败不阻断扇出：inbox 里已有 close，App 端对账仍能收卡；
			// 但状态错误要留痕。
			e.log.Error("failed to close pending approval", "approval_id", stored.ApprovalID, "err", err)
		}
		e.log.Info("approval closed", "approval_id", stored.ApprovalID,
			"reason", stored.Payload.StatusText, "source", "daemon", "flipped", flipped)
	}

	e.notify(ctx, stored, "")
	return wire.AckAccepted
}

// ApplyDeviceDecision 是设备决策的唯一入口（REST /v1/decisions 共路）:
// first-wins 落库 → 决策落账（daemon 在场即唤醒挂起 wait；离线则落库，
// 其下一次 wait 经 UndeliveredDecisions 补发）→ 合成 approval_closed 广播。
// choice 是选项型审批的所选标签(可空),透传落库并随转发/补发回放,本层不
// 解释语义。originDeviceID 是发起这次决策的设备:合成 close 时投递层据此
// 不再给这台设备补发「Approved/Denied」替换通知。可空 = 未知来源。
func (e *Engine) ApplyDeviceDecision(daemonID, approvalID string, decision wire.DecisionKind, choice string, now int64, originDeviceID string) (wire.AckStatus, error) {
	status, p, err := e.cfg.Store.ApplyDecision(approvalID, daemonID, string(decision), choice, now)
	if err != nil {
		return status, err
	}
	if status != wire.AckAccepted {
		return status, nil
	}
	e.log.Info("decision accepted; daemon will pick it up on next wait",
		"daemon_id", p.DaemonID, "approval_id", approvalID)
	if e.cfg.Links != nil {
		e.cfg.Links.WakeDaemon(p.DaemonID)
	}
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
	e.SynthesizeClose(p, reason, originDeviceID)
	return status, nil
}

// SynthesizeClose 为一条已终结的审批合成 approval_closed 事件:
// 入箱(确定性 event_id 去重,与 daemon 自发路径收敛)→ APNs 替换推送/LA 收场。
// 供决策落地(手机/REST)、过期清理循环两个来源调用;daemon 自发的 close 走
// Ingest 常规路径。originDeviceID 见 ApplyDeviceDecision;过期清理等非设备
// 决策来源传空。
func (e *Engine) SynthesizeClose(p store.Pending, reason string, originDeviceID string) {
	if p.ApprovalID == "" {
		return
	}
	now := e.now().Unix()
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
	stored, duplicate, err := e.cfg.Store.AppendInbox(p.DaemonID, closeEnv, now)
	if err != nil {
		e.log.Error("failed to append approval_closed", "approval_id", p.ApprovalID, "err", err)
		return
	}
	if duplicate {
		// daemon 已自发同 ID 的 close(或另一路径先合成):收敛,不重复广播。
		return
	}
	e.cfg.Metrics.IncEvent(string(wire.EventApprovalClosed))
	// source 判据：reason=expired 只可能来自过期清理循环；其余来自决策落地。
	source := "decision"
	if reason == wire.CloseReasonExpired {
		source = "expired"
	}
	e.log.Info("approval closed", "approval_id", p.ApprovalID,
		"reason", reason, "source", source)
	e.notify(context.Background(), stored, originDeviceID)
}

// pendingTTL 由 envelope.expires_at 派生等待窗时长;旧 daemon 无该字段或值
// 离谱时回落旧常量。
func pendingTTL(env wire.Envelope, now int64) int64 {
	if env.ExpiresAt > now && env.ExpiresAt <= now+wire.MaxApprovalWaitSeconds {
		return env.ExpiresAt - now
	}
	return wire.PendingTTLSeconds
}

// RegisterApprovalLAToken 是 REST /v1/la-tokens 的落库入口；落库后做迟到
// token 补发（见 retroactiveEndIfClosed）。
func (e *Engine) RegisterApprovalLAToken(device store.Device, token store.LAToken) error {
	token.DeviceID = device.ID
	token.UpdatedAt = e.now().Unix()
	if err := e.cfg.Store.PutLAToken(token); err != nil {
		return err
	}
	if token.ApprovalID != "" {
		e.retroactiveEndIfClosed(context.Background(), device, token)
	}
	return nil
}

// retroactiveEndIfClosed 补发收场 end：push-to-start 起卡的是 relay，而收场
// end 需要的 per-approval token 必须等 App 上报——token 迟到时审批可能已被
// （手机决策 / daemon 终端收场 / 过期）终结，当时的 end 推送因查无 token 被
// 静默跳过，卡只能干等到 App 自行对账。这里在 token 落库后复查状态：非
// pending 即对该设备补发 approval_closed end 推送（notifyDevice 单设备扇出，
// 后台执行不阻塞读路径；alert 腿因卡路径从未发过 alert 天然静默，I1/I2 不破）。
// 审批行在 ExpiresAt+10min 后被清理：查无记录说明早过收场窗，交给 App 侧
// 僵尸对账兜底。
func (e *Engine) retroactiveEndIfClosed(ctx context.Context, device store.Device, token store.LAToken) {
	p, err := e.cfg.Store.GetPending(token.ApprovalID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			e.log.Warn("failed to read pending approval for late LA token",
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
		TS:         e.now().Unix(),
	}
	e.log.Info("retroactive card end for late LA token", "approval_id", p.ApprovalID,
		"device_id", device.ID, "status", p.Status)
	go e.notifyDevice(ctx, device, closeEnv, "")
}

// notify 异步扇出到 APNs，不阻塞调用方。originDeviceID 非空表示这条
// approval_closed 由该设备的决策合成（见 OriginAwareNotifier）。
func (e *Engine) notify(ctx context.Context, env wire.Envelope, originDeviceID string) {
	if e.cfg.Notifier == nil {
		return
	}
	devices, err := e.cfg.Store.DevicesForDaemon(env.DaemonID)
	if err != nil {
		e.log.Error("failed to list devices", "daemon_id", env.DaemonID, "err", err)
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
		// 不继承调用方的 ctx：daemon 断线不应取消已排队的 APNs 投递。
		go e.notifyDevice(context.Background(), device, env, originDeviceID)
	}
}

// notifyDevice 对单台设备投递：投递层支持 OriginAwareNotifier 时把决策
// 来源交给它，否则退回普通 Notify（测试桩）。
func (e *Engine) notifyDevice(ctx context.Context, device store.Device, env wire.Envelope, originDeviceID string) {
	if originDeviceID != "" {
		if n, ok := e.cfg.Notifier.(OriginAwareNotifier); ok {
			n.NotifyResolved(ctx, device, env, originDeviceID)
			return
		}
	}
	e.cfg.Notifier.Notify(ctx, device, env)
}
