package wire

// 云审批 Live Activity（CloudApprovalAttributes）推送契约。
//
// 与 liveactivity.go（AgentActivityAttributes，本地 SSH 会话进度卡）并存：
// 本结构面向「随时可批」的审批卡——锁屏/灵动岛常驻、needsYou 态带
// Approve/Deny 按钮与倒计时，决策后变形为终态并由 end 推送收场。
//
// 注意：字段名使用 camelCase，以匹配 Swift 端 CloudApprovalAttributes.ContentState
// 的默认 Codable 键名；时间一律 Unix epoch 秒（整数），理由同 liveactivity.go 头注。

// 云审批卡状态机取值。iOS 端按 state 渲染按钮/倒计时/终态文案。
const (
	CloudStateWorking   = "working"   // 会话运行中（非审批等待）
	CloudStateNeedsYou  = "needsYou"  // 等待用户审批：显示 Approve/Deny + 倒计时
	CloudStateApproved  = "approved"  // 已批准（终态）
	CloudStateDenied    = "denied"    // 已拒绝（终态）
	CloudStateExpired   = "expired"   // 等待超时（终态，收件箱转 Missed）
	CloudStateCancelled = "cancelled" // 终端侧取消（终态）
	CloudStateSent      = "sent"      // App Intent 本地已发决策、等 relay 确认
)

// CloudApprovalAttributesType 是 push-to-start 推送必须携带的 attributes-type，
// 值须与 Xcode 端 ActivityAttributes 类型名逐字一致（含模块无关的短名）。
const CloudApprovalAttributesType = "CloudApprovalAttributes"

// CloudApprovalState 与 iOS 端 CloudApprovalAttributes.ContentState 一一对应。
type CloudApprovalState struct {
	Title          string `json:"title"`
	ToolName       string `json:"toolName,omitempty"`
	CommandSummary string `json:"commandSummary,omitempty"`
	HostName       string `json:"hostName,omitempty"`
	// PublicIP 是云 daemon 上报的公网 IPv4（与 Payload.PublicIP 同源）：
	// 锁屏卡「Answer at Terminal」在收件箱还没有这张卡时只靠随卡线索
	// 路由，公网 IP 必须随卡走。omitempty：Mac daemon 恒空不落键。
	PublicIP   string `json:"publicIP,omitempty"`
	ApprovalID string `json:"approvalId,omitempty"`
	// Options 是选项型审批（AskUserQuestion）的候选标签：锁屏卡直接出
	// 选项钮，不再只有 Approve/Deny 二值（2026-11-11 用户反馈）。旧 App
	// 不解码该键，向后兼容。
	Options []string `json:"options,omitempty"`
	// NotifyOnly 标记「只通知不阻塞」的卡（与 Payload.NotifyOnly 同源，
	// 见 types.go）：锁屏/灵动岛据此只出 Answer at Terminal 按钮，不出
	// Approve/Deny（v0.6.0 增量字段；旧 App 忽略未知键）。
	NotifyOnly bool   `json:"notifyOnly,omitempty"`
	State      string `json:"state"`
	// ExpiresAt 是倒计时终点（Unix 秒）；仅 needsYou 态有意义。
	ExpiresAt int64 `json:"expiresAt,omitempty"`
	// PendingCount 是同会话待决审批总数（含本条）。并行工具调用会在同一秒
	// 产生多条审批，而手机端一会话只一张卡——iOS 侧据此在卡面出徽标提示
	// 「批完这条还有下一条」（2026-11-22 真机：批掉卡面那条后另一条在
	// 锁屏零可见，Claude Code 等它 7 分钟「没反应」）。omitempty：≤1 不
	// 发键，旧 App 解码回落 1，新 App 对旧 relay 同样回落，双向兼容。
	PendingCount int   `json:"pendingCount,omitempty"`
	UpdatedAt    int64 `json:"updatedAt"`

	// 路由线索（一审批一卡）：「Answer at Terminal」的导航目标随卡走。
	// App 被 push-to-start 拉起、或冷启动时收件箱里还没有这张卡，按钮若
	// 只拿 approval_id 去查卡就会查空、落回收件箱。键名与 iOS
	// CloudApprovalAttributes.ContentState 的 Codable 键逐字对齐；全部
	// omitempty，旧 App 忽略未知键。
	TmuxSession string `json:"tmuxSession,omitempty"`
	TmuxWindow  string `json:"tmuxWindow,omitempty"`
	TmuxPane    string `json:"tmuxPane,omitempty"`
	Cwd         string `json:"cwd,omitempty"`
	// ProjectDir 是会话启动时的项目根。Cwd 会跟随 agent 的 `cd`；App 为无
	// tmux 线索的会话派生会话名时必须用它，否则会话后半程的卡片会按子目录
	// 改姓。
	ProjectDir string `json:"projectDir,omitempty"`
	HostIP     string `json:"hostIP,omitempty"`
	User       string `json:"user,omitempty"`
	Agent      string `json:"agent,omitempty"`
}

// CloudApprovalAlert 是 start 事件必需的 alert 体。
//
// Apple 文档对 start 事件明写「Include an alert in the JSON payload」:
// 缺这一个键 APNs 依然回 200,但 iOS 端会静默丢弃整次起卡——2026-11-10 实测
// (两次 push-to-start 均 200,锁屏无卡)。故意不带 sound:同一事件另有一条
// 真正的审批 alert 推送(带声音+按钮),这里只补足起卡必需的文案。
type CloudApprovalAlert struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// CloudApprovalAPS 是 APNs liveactivity 推送的 aps 体（云审批卡）。
type CloudApprovalAPS struct {
	Timestamp      int64               `json:"timestamp"`
	Event          string              `json:"event"` // start|update|end
	ContentState   CloudApprovalState  `json:"content-state"`
	Alert          *CloudApprovalAlert `json:"alert,omitempty"`           // 仅 start 必需
	Attributes     map[string]any      `json:"attributes,omitempty"`      // 仅 push-to-start 的 start 事件需要
	AttributesType string              `json:"attributes-type,omitempty"` // 同上，= CloudApprovalAttributesType
	StaleDate      int64               `json:"stale-date,omitempty"`
	DismissalDate  int64               `json:"dismissal-date,omitempty"`
}

// CloudApprovalPush 是完整的云审批 LA 推送体。
type CloudApprovalPush struct {
	APS CloudApprovalAPS `json:"aps"`
}

// CloudStateFor 把事件纯函数式映射为云审批卡状态。
func CloudStateFor(env Envelope) string {
	switch env.Type {
	case EventApprovalRequired:
		return CloudStateNeedsYou
	case EventApprovalClosed:
		// 终态映射：StatusText 携带 CloseReason 取值。
		switch env.Payload.StatusText {
		case CloseReasonApproved:
			return CloudStateApproved
		case CloseReasonDenied:
			return CloudStateDenied
		case CloseReasonExpired:
			return CloudStateExpired
		case CloseReasonCancelled:
			return CloudStateCancelled
		default:
			return CloudStateApproved
		}
	default:
		// tool_running / task_complete 等非审批事件到达时卡片回到进行中形态；
		// 终局由 deliverer 用 end 推送收场，状态值本身不再是重点。
		return CloudStateWorking
	}
}

// CloudApprovalStateFor 把事件映射为完整 ContentState。
func CloudApprovalStateFor(env Envelope, now int64) CloudApprovalState {
	title := env.Payload.SessionTitle
	if title == "" {
		title = env.Payload.Title
	}
	if title == "" {
		title = env.Payload.Hostname
	}
	if title == "" {
		title = Truncate(env.SessionID, 8)
	}
	var expires int64
	if CloudStateFor(env) == CloudStateNeedsYou {
		expires = env.ExpiresAt
	}
	return CloudApprovalState{
		Title:          Truncate(title, MaxTitleRunes),
		ToolName:       env.Payload.ToolName,
		CommandSummary: Truncate(env.Payload.CommandSummary, MaxCommandRunes),
		HostName:       env.Payload.Hostname,
		ApprovalID:     env.ApprovalID,
		Options:        env.Payload.Options,
		NotifyOnly:     env.IsNotifyOnly(),
		State:          CloudStateFor(env),
		ExpiresAt:      expires,
		// 统一用发送时刻打点，避免 daemon 与 relay 时钟差导致卡片时间倒退。
		UpdatedAt: now,
		// 路由线索随卡走（见 CloudApprovalState 字段注释）。
		TmuxSession: env.Payload.TmuxSession,
		TmuxWindow:  env.Payload.TmuxWindow,
		TmuxPane:    env.Payload.TmuxPane,
		Cwd:         env.Payload.Cwd,
		ProjectDir:  env.Payload.ProjectDir,
		HostIP:      env.Payload.HostIP,
		PublicIP:    env.Payload.PublicIP,
		User:        env.Payload.User,
		Agent:       string(env.Agent),
	}
}

// CloudApprovalPushFor 生成一次云审批卡推送体。
//
// isStart 为 true 时生成 push-to-start 的 start 事件（带 attributes 与
// attributes-type，App 被杀也能起卡）；否则按事件类型生成 update / end。
func CloudApprovalPushFor(env Envelope, now int64, isStart bool) CloudApprovalPush {
	event := "update"
	var dismissal int64
	switch env.Type {
	case EventApprovalClosed, EventTaskComplete, EventSessionEnded:
		event = "end"
		// Apple 文档：dismissal-date 给过去的时间 = end 后立即从锁屏移除
		// （缺省或给未来时间则停留，最长 4 小时）。审批已收场，卡不该再占屏。
		dismissal = now - 1
	}

	stale := int64(0)
	if event == "start" || event == "update" {
		if env.Type == EventApprovalRequired && env.ExpiresAt > now {
			// 等待窗走完 + 60s 宽限后卡片标旧（终局 close 推送会先到）。
			stale = env.ExpiresAt + 60
		} else {
			stale = now + LiveActivityStaleSeconds
		}
	}

	aps := CloudApprovalAPS{
		Timestamp:     now,
		Event:         event,
		ContentState:  CloudApprovalStateFor(env, now),
		StaleDate:     stale,
		DismissalDate: dismissal,
	}
	if isStart {
		aps.Event = "start"
		aps.Attributes = map[string]any{
			"sessionId": env.SessionID,
			"daemonId":  env.DaemonID,
		}
		aps.AttributesType = CloudApprovalAttributesType
		// start 必须带 alert,否则系统静默不起卡(见 CloudApprovalAlert 注释)。
		aps.Alert = &CloudApprovalAlert{
			Title: ApprovalTitle(env),
			Body:  ApprovalBody(env),
		}
	}
	return CloudApprovalPush{APS: aps}
}
