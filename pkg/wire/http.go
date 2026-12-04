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
