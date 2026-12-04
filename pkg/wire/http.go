package wire

// 本文件是 HTTP 传输（WSS 退役）新增的请求/响应体契约。它们不是
// kind 消息、不走 Decode/Encode，只作为 JSON 请求/响应体在三端间传输；
// 契约向量在 testdata/http_contracts.json（不进 vectors/——那里每个文件
// 都会被 TestVectorsRoundTrip 喂给 Decode，非 kind JSON 会直接红），
// 与 iOS 的 TestsApp/Fixtures/Wire/ 逐字节同步。

// FeaturesResponse 是 GET /v1/features 的响应体：能力位下发（WSS
// hello_ack.features 的 HTTP 等价物）。App 在发起直连会合前取一次，
// 解析 "direct" 与 "stun=<host>:<port>"，规则与 hello_ack 完全一致。
type FeaturesResponse struct {
	// Features 与 hello_ack.Features 同源同语义；空 = 本 relay 不支持直连。
	Features []string `json:"features,omitempty"`
	// ServerTS 是响应快照时刻（Unix 秒）。App 用它校准时钟偏移
	// （hello_ack.ServerTS 的 HTTP 等价物）。
	ServerTS int64 `json:"server_ts"`
}

// MaxBatchEvents 是 POST /v1/events 单批事件数上限（WAL flush 的批量口）。
// WAL 正常积压量级是个位数（断线重连后一次性补发），100 足够。
const MaxBatchEvents = 100

// EventsRequest 是 POST /v1/events 的请求体：daemon 的 WAL 批量上报。
// 逐条 envelope 走与 WSS onEvent 完全相同的 ingest（配额/落库/扇出），
// 响应按序回 ack。daemon 专用（Stage 2a）。
type EventsRequest struct {
	Events []Envelope `json:"events"`
}

// EventsResponse 是 POST /v1/events 的响应体：逐条 ack，与请求 events
// 同序同下标。
type EventsResponse struct {
	Acks []Ack `json:"acks"`
}

// WaitResponse 是 GET /v1/daemon/wait 的响应体（daemon 长轮询下行口）：
// 决策补发 + 直连信令 + 能力位 + 服务器时刻，一次拿全。空载挂起到超时
// 回 204。
type WaitResponse struct {
	// ServerTS 是响应快照时刻（Unix 秒）。
	ServerTS int64 `json:"server_ts"`
	// Features 与 hello_ack.Features 同源（能力位下发；每轮随行,
	// 客户端去重后才回调,防 STUN 保活循环被反复重启）。
	Features []string `json:"features,omitempty"`
	// Decisions 是尚未确认的决策补发（= WSS replayDecisions 同源）。
	Decisions []Decision `json:"decisions,omitempty"`
	// Signals 是排队的直连信令（daemon 无 WS 连接时 rendezvous 转投队列）。
	Signals []P2PSignal `json:"signals,omitempty"`
}

// DecisionAck 是 daemon 对单条决策的回执（POST /v1/daemon/acks 批量体）。
type DecisionAck struct {
	ApprovalID string    `json:"approval_id"`
	Status     AckStatus `json:"status"`
}

// AcksRequest 是 POST /v1/daemon/acks 的请求体。
type AcksRequest struct {
	Acks []DecisionAck `json:"acks"`
}
