// Package server 暴露 relay 的 HTTP/WebSocket 端点。
package server

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/devpilot-app/apns/internal/approval"
	"github.com/devpilot-app/apns/internal/daemonlink"
	"github.com/devpilot-app/apns/internal/id"
	"github.com/devpilot-app/apns/internal/metrics"
	"github.com/devpilot-app/apns/internal/pairing"
	"github.com/devpilot-app/apns/internal/proentitlement"
	"github.com/devpilot-app/apns/internal/quota"
	"github.com/devpilot-app/apns/internal/ratelimit"
	"github.com/devpilot-app/apns/internal/rendezvous"
	"github.com/devpilot-app/apns/internal/store"
	"github.com/devpilot-app/apns/pkg/wire"
)

const (
	maxBodyBytes = 64 << 10
	maxNameRunes = 80
	// 配对端点限流收紧(防爆破,锚点 fail2ban 宽于人工误操作)。
	pairLimit    = 15 // 每 IP 每分钟
	pairAttempts = 10
	// rendezvousLimit 是直连会合的每设备限流(20 条/10s,与 WSS 时代的
	// p2p_signal 每连接令牌桶同参数:一次正常配对交互只有 2-4 条信令)。
	rendezvousLimit      = 20
	rendezvousWindow     = 10 * time.Second
	pendingLimit         = 60 // 对账拉取:每设备每分钟
	featuresLimit        = 30 // 能力位:每设备每分钟
	defaultRendezvousTTL = 12 * time.Second
	// daemon HTTP 传输(Stage 2a)。正常节奏:wait 2-4 次/min(挂起窗 25s),
	// events/acks 只在有事时打。
	eventsLimit       = 240 // WAL 批量上报:每 daemon 每分钟
	waitLimit         = 200 // 长轮询:每 daemon 每分钟
	daemonAcksLimit   = 120 // 决策回执:每 daemon 每分钟
	daemonSignalLimit = 60  // answer 上行:每 daemon 每分钟
	// maxEventsBodyBytes 是 POST /v1/events 的独立 body 帽(全局 64KiB
	// 装不下批量 envelope;与 WSS readLimit 同参数)。
	maxEventsBodyBytes = 1 << 20
	defaultWaitTimeout = 25 * time.Second
	maxWaitTimeout     = 25 * time.Second
)

// Config 是 server 依赖。
type Config struct {
	Store          *store.Store
	// Approval 是审批状态机（Ingest/决策/合成 close/APNs 扇出）。
	Approval *approval.Engine
	// Links 是 daemon 在途状态（长轮询挂起/在场/信令队列）。
	Links   *daemonlink.Registry
	// Features 是服务端能力位（原 hello_ack.features 的装配源头）。
	Features []string
	Metrics        *metrics.Metrics
	Logger         *slog.Logger
	PublicBaseURL  string
	Now            func() time.Time
	PairLimiter    *ratelimit.Limiter
	AttemptLimiter *ratelimit.Limiter
	// Bans 非 nil 时启用 fail2ban 式 IP 封禁;TrustedProxyCount 是可信反代数
	// (Caddy 部署设 1;0 表示忽略 X-Forwarded-For)。
	Bans              *ratelimit.BanManager
	TrustedProxyCount int
	// MetricsToken 非空时 /metrics 需要 Bearer(常量时间比较)。
	MetricsToken string
	// Ready 是额外的就绪检查（如 APNs 密钥可用性）；为空时只检查数据库。
	Ready func() error
	// ProVerifier 非 nil 时启用 Pro 档位收据验签(官方部署):客户端自报
	// tier=pro 必须附 Apple 签名的 StoreKit 2 交易 JWS,验签通过才落 pro,
	// 否则配对静默降 free、token 改档 422。nil = 不验(自建部署,客户端
	// 自报直通——v1 行为)。
	ProVerifier *proentitlement.Verifier
	// Rendezvous 是直连会合的挂起槽注册表;nil 时 New 补默认(测试可注入假件)。
	Rendezvous *rendezvous.Registry
	// 客户端面与 daemon 面限流器;nil 时 New 补默认。
	RendezvousLimiter *ratelimit.Limiter
	PendingLimiter    *ratelimit.Limiter
	FeaturesLimiter   *ratelimit.Limiter
	EventsLimiter     *ratelimit.Limiter
	WaitLimiter       *ratelimit.Limiter
	AcksLimiter       *ratelimit.Limiter
	DaemonSignalLimiter *ratelimit.Limiter
	// RendezvousTimeout 是会合请求挂起等待 answer 的时长;0 时 New 补默认。
	// 12s < 客户端 URLSession 超时(15s),保证 relay 先于客户端收敛。
	RendezvousTimeout time.Duration
	// Quota 是托管多租户配额引擎;非 nil 时 GET /v1/pending 附带日配额快照
	// （ResyncResult.Quota，加性字段；自建单用户不传 → 快照缺席）。
	Quota *quota.Engine
	// WaitTimeout 是 daemon 长轮询的挂起窗上限;0 时 New 补默认 25s
	// (低于常规 NAT/载运商 ~30s 空闲超时,客户端超时另留余量)。
	WaitTimeout time.Duration
}

// Server 实现 http.Handler。
type Server struct {
	cfg Config
	log *slog.Logger
	now func() time.Time
	// snapshotMu 在线快照防重入(POST /admin/snapshot):bbolt 读事务
	// 本身不挡写路径,但重复快照纯属浪费磁盘 IO,并发触发直接 409。
	snapshotMu sync.Mutex
}

// New 构造 server。
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil || cfg.Approval == nil || cfg.Links == nil {
		return nil, errors.New("server: Store, Approval and Links must not be nil")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Metrics == nil {
		cfg.Metrics = metrics.New()
	}
	if cfg.PairLimiter == nil {
		cfg.PairLimiter = ratelimit.New(pairLimit, time.Minute, cfg.Now)
	}
	if cfg.AttemptLimiter == nil {
		cfg.AttemptLimiter = ratelimit.New(pairAttempts, time.Minute, cfg.Now)
	}
	if cfg.Rendezvous == nil {
		cfg.Rendezvous = rendezvous.New()
	}
	if cfg.RendezvousLimiter == nil {
		cfg.RendezvousLimiter = ratelimit.New(rendezvousLimit, rendezvousWindow, cfg.Now)
	}
	if cfg.PendingLimiter == nil {
		cfg.PendingLimiter = ratelimit.New(pendingLimit, time.Minute, cfg.Now)
	}
	if cfg.FeaturesLimiter == nil {
		cfg.FeaturesLimiter = ratelimit.New(featuresLimit, time.Minute, cfg.Now)
	}
	if cfg.RendezvousTimeout <= 0 {
		cfg.RendezvousTimeout = defaultRendezvousTTL
	}
	if cfg.EventsLimiter == nil {
		cfg.EventsLimiter = ratelimit.New(eventsLimit, time.Minute, cfg.Now)
	}
	if cfg.WaitLimiter == nil {
		cfg.WaitLimiter = ratelimit.New(waitLimit, time.Minute, cfg.Now)
	}
	if cfg.AcksLimiter == nil {
		cfg.AcksLimiter = ratelimit.New(daemonAcksLimit, time.Minute, cfg.Now)
	}
	if cfg.DaemonSignalLimiter == nil {
		cfg.DaemonSignalLimiter = ratelimit.New(daemonSignalLimit, time.Minute, cfg.Now)
	}
	if cfg.WaitTimeout <= 0 {
		cfg.WaitTimeout = defaultWaitTimeout
	}
	m := cfg.Metrics
	// devpilot_daemon_connections 语义随 2b 收窄为「在场 daemon 数」
	// （HTTP 长轮询）；http_presence 与其同源双发，跑定位与旧看板兼容。
	m.DaemonConns = cfg.Links.Count
	m.HTTPDaemons = cfg.Links.Count
	m.HTTPDaemons = cfg.Links.Count
	m.Pending = func() int { n, _ := cfg.Store.CountPending(cfg.Now().Unix()); return n }
	return &Server{cfg: cfg, log: cfg.Logger, now: cfg.Now}, nil
}

// Handler 返回带中间件的路由。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/pairing/sessions", s.handlePairingSession)
	mux.HandleFunc("POST /v1/pair", s.handlePair)
	mux.HandleFunc("POST /v1/la-tokens", s.handleLATokenREST)
	mux.HandleFunc("GET /v1/pending", s.handlePending)
	mux.HandleFunc("GET /v1/features", s.handleFeatures)
	mux.HandleFunc("POST /v1/rendezvous", s.handleRendezvous)
	mux.HandleFunc("POST /v1/decisions", s.handleDecisionREST)
	mux.HandleFunc("POST /v1/devices/token", s.handleDeviceToken)
	mux.HandleFunc("DELETE /v1/device", s.handleDeleteDevice)
	mux.HandleFunc("DELETE /v1/daemon", s.handleDeleteDaemon)
	mux.HandleFunc("POST /v1/events", s.handleEvents)
	mux.HandleFunc("GET /v1/daemon/wait", s.handleDaemonWait)
	mux.HandleFunc("POST /v1/daemon/acks", s.handleDaemonAcks)
	mux.HandleFunc("POST /v1/signal", s.handleDaemonSignal)
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("POST /admin/snapshot", s.handleAdminSnapshot)
	return s.logging(s.recoverPanics(s.banGuard(mux)))
}

// ---------- 配对 ----------

type pairingSessionRequest struct {
	Code           string `json:"code"`
	DaemonID       string `json:"daemon_id"`
	DaemonCredHash string `json:"daemon_cred_hash"`
	DaemonName     string `json:"daemon_name"`
	ExpiresAt      int64  `json:"expires_at"`
	// 主机线索(daemon 自报,v0.13 加性字段;旧 hook 不发即空)。App 兑换后据此
	// 判断「这台主机是否已建过」并预填新建主机表单——此前握手里只有一个
	// 展示名,App 只能把它当地址填(云服务器上是不可路由的内部主机名)。
	HostIP   string `json:"host_ip,omitempty"`
	PublicIP string `json:"public_ip,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	User     string `json:"user,omitempty"`
}

// maxHostHintRunes 是主机名/用户名线索的长度上限(沿用展示名口径)。
const maxHostHintRunes = maxNameRunes

// ipv4Literal 校验并规范化一个自报的 IPv4 线索:非 IPv4 字面量返回空串。
// 地址由 daemon 自报且 App 会把用户密码发往该地址的 sshd,形状必须严格——
// 拒绝主机名、IPv6、带端口/掩码的写法与一切非字面量形态。
func ipv4Literal(raw string) string {
	raw = strings.TrimSpace(raw)
	ip := net.ParseIP(raw)
	if ip == nil || ip.To4() == nil || ip.String() != raw {
		return ""
	}
	return raw
}

func (s *Server) handlePairingSession(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.PairLimiter.Allow(s.ipOf(r)) {
		writeError(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	var req pairingSessionRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	now := s.now().Unix()
	code := canonicalCode(req.Code)
	if !validCode(code) || !validDaemonID(req.DaemonID) || !validHash(req.DaemonCredHash) {
		writeError(w, http.StatusBadRequest, "invalid pairing session parameters")
		return
	}
	if req.ExpiresAt == 0 {
		req.ExpiresAt = now + int64(pairing.CodeTTL.Seconds())
	}
	if req.ExpiresAt <= now+60 || req.ExpiresAt > now+int64((30*time.Minute).Seconds()) {
		writeError(w, http.StatusBadRequest, "invalid pairing session expiry")
		return
	}
	name := truncateRunes(strings.TrimSpace(req.DaemonName), maxNameRunes)
	if name == "" {
		name = "devpilot-daemon"
	}

	// 主机线索只做形状规整,不合规则的值静默丢弃而不是拒绝整个会话:线索是
	// 尽力而为的预填依据,旧 hook/异常环境下的坏值不该让配对失败。
	hints := store.PairingHostHints{
		HostIP:   ipv4Literal(req.HostIP),
		PublicIP: ipv4Literal(req.PublicIP),
		Hostname: truncateRunes(strings.TrimSpace(req.Hostname), maxHostHintRunes),
		User:     truncateRunes(strings.TrimSpace(req.User), maxHostHintRunes),
	}
	var hintsPtr *store.PairingHostHints
	if hints != (store.PairingHostHints{}) {
		hintsPtr = &hints
	}

	// 已注册的 daemon 轮换凭据时必须证明持有旧凭据，防止他人抢占 daemon_id。
	if _, err := s.cfg.Store.Daemon(req.DaemonID); err == nil {
		if _, ok := s.authDaemon(r); !ok {
			writeError(w, http.StatusUnauthorized, "credential rotation requires the current daemon credential")
			return
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internal(w, "failed to read daemon", err)
		return
	}

	if err := s.cfg.Store.RegisterPairingSession(store.PairingSession{
		CodeHash:   pairing.CodeHash(code),
		DaemonID:   req.DaemonID,
		DaemonName: name,
		CredHash:   req.DaemonCredHash,
		ExpiresAt:  req.ExpiresAt,
		CreatedAt:  now,
		HostHints:  hintsPtr,
	}); err != nil {
		s.internal(w, "failed to register pairing session", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"daemon_id":  req.DaemonID,
		"expires_at": req.ExpiresAt,
		"server_ts":  now,
	})
}

type pairRequest struct {
	Code       string `json:"code"`
	APNSToken  string `json:"apns_token"`
	DeviceName string `json:"device_name"`
	// APNSEnv 是 token 的签发环境（production / sandbox）。旧 App 不带 →
	// 空串 → 落库为空，发送时回落全局 APNS_ENVIRONMENT。
	APNSEnv string `json:"apns_env,omitempty"`
	Tier    string `json:"tier"`
	// ProJWS Apple 签名的 StoreKit 2 交易凭证(ProStore.currentEntitlements
	// 的 jwsRepresentation)。仅 ENFORCE_PRO_TIER 部署消费,自建忽略。
	ProJWS string `json:"pro_jws,omitempty"`
	// KeepOtherDaemons 多主机支持(v0.4.16):true 时保留「其它 daemon 名下同
	// APNs token」的设备行,让同一台手机同时绑定多台开发机。缺席(false)=旧行为
	// (驱逐,换绑机防幽灵横幅)——不能用 replace+默认 true:Go 零值陷阱会把旧 App
	// 的缺席请求解码成 false 之外的语义反转,这里缺席必须严格等于存量行为。
	KeepOtherDaemons bool `json:"keep_other_daemons,omitempty"`
}

func (s *Server) handlePair(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AttemptLimiter.Allow(s.ipOf(r)) {
		writeError(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	var req pairRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validCode(canonicalCode(req.Code)) {
		writeError(w, http.StatusBadRequest, "invalid pairing code format")
		return
	}
	apnsEnv, ok := parseAPNSEnv(req.APNSEnv)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid apns_env (production|sandbox)")
		return
	}
	// 档位由 App 配对时提交(空=free;非法值拒绝,防拼写错误静默降档)。
	// 验签部署(verifier 非 nil)上自报 pro 还须过收据闸(缺失/失败降 free,
	// 配对不因此失败);自建部署 verifier 为 nil 直通。
	tier, ok := store.ParseTier(req.Tier)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid tier (empty or free|pro)")
		return
	}
	name := truncateRunes(strings.TrimSpace(req.DeviceName), maxNameRunes)
	if name == "" {
		name = "iPhone"
	}
	// device_name 先算好再进档位闸:拒收 WARN 在 Pair 落库前发生,拿不到
	// daemon_id,用设备侧字段定位(2026-12-05 排障教训:WARN 无 id 归不了因)。
	tier, _, _ = s.resolveTier(tier, req.ProJWS, "device_name", name)
	now := s.now().Unix()
	secret, err := pairing.NewSecret()
	if err != nil {
		s.internal(w, "failed to generate device credential", err)
		return
	}
	deviceID := pairing.NewDeviceID()
	device := store.Device{
		ID:        deviceID,
		CredHash:  pairing.SecretHash(secret),
		APNSToken: strings.TrimSpace(req.APNSToken),
		APNSEnv:   apnsEnv,
		Name:      name,
	}
	daemon, _, hostHints, err := s.cfg.Store.Pair(pairing.CodeHash(canonicalCode(req.Code)), device, tier, now, req.KeepOtherDaemons)
	switch {
	case errors.Is(err, store.ErrCodeExpired):
		writeError(w, http.StatusGone, "pairing code expired")
		return
	case errors.Is(err, store.ErrCodeInvalid):
		writeError(w, http.StatusNotFound, "pairing code invalid or already used")
		return
	case err != nil:
		s.internal(w, "pairing failed", err)
		return
	}
	s.log.Info("device paired", "daemon_id", daemon.ID, "device_id", deviceID, "device_name", name, "tier", tier)
	// tier 回显实际落库档位:验签部署上客户端声称 pro 被降 free 时可对齐
	resp := map[string]any{
		"device_id":         deviceID,
		"device_credential": pairing.DeviceCredential(deviceID, secret),
		"daemon_id":         daemon.ID,
		"daemon_name":       daemon.Name,
		"tier":              string(tier),
		"server_ts":         now,
	}
	// 主机线索(daemon 自报)随兑换响应带回。旧 hook 的会话没有线索 → 整组
	// 键不发,旧 App 忽略未知键、新 App 对旧 relay 解出 nil。
	if hostHints != nil {
		if hostHints.HostIP != "" {
			resp["host_ip"] = hostHints.HostIP
		}
		if hostHints.PublicIP != "" {
			resp["public_ip"] = hostHints.PublicIP
		}
		if hostHints.Hostname != "" {
			resp["hostname"] = hostHints.Hostname
		}
		if hostHints.User != "" {
			resp["user"] = hostHints.User
		}
	}
	writeJSON(w, http.StatusCreated, resp)
}

// resolveTier Pro 档位收据闸(pair 与 token 升档共用的唯一裁决点):
// 验签部署上自报 pro 必须持有 Apple 签名的有效交易 JWS;缺失/失败降 free
// 并记结构化日志(logFields 由调用方补 daemon/device 上下文——pair 在
// Store.Pair 之前拿不到 daemon_id,传 device 侧字段;2026-12-05 排障确认
// WARN 无 id 是拒收归因的最大障碍)。free 恒放行(降档永远不该被挡);
// verifier 为 nil(自建)直通。结果同时落 devpilot_pro_receipt_total 指标。
func (s *Server) resolveTier(claimed store.Tier, proJWS string, logFields ...any) (store.Tier, *proentitlement.Entitlement, proentitlement.Reason) {
	if s.cfg.ProVerifier == nil || claimed != store.TierPro {
		return claimed, nil, proentitlement.ReasonNone
	}
	if strings.TrimSpace(proJWS) == "" {
		s.cfg.Metrics.IncProReceipt(string(proentitlement.ReasonMissing), "missing")
		s.log.Warn("pro tier claimed without receipt, downgrading to free",
			append([]any{"reason", string(proentitlement.ReasonMissing)}, logFields...)...)
		return store.TierFree, nil, proentitlement.ReasonMissing
	}
	ent, err := s.cfg.ProVerifier.Verify(proJWS)
	if err != nil {
		reason := proentitlement.ReasonOf(err)
		s.cfg.Metrics.IncProReceipt(string(reason), "rejected")
		s.log.Warn("pro receipt verification failed, downgrading to free",
			append([]any{"reason", string(reason), "err", err}, logFields...)...)
		return store.TierFree, nil, reason
	}
	metricReason := "none"
	if ent.InGracePeriod {
		metricReason = "grace"
	}
	s.cfg.Metrics.IncProReceipt(metricReason, "verified")
	s.log.Info("pro receipt verified",
		append([]any{"product_id", ent.ProductID, "environment", ent.Environment, "grace", ent.InGracePeriod}, logFields...)...)
	return store.TierPro, &ent, proentitlement.ReasonNone
}

// ---------- WebSocket ----------

// push-to-start token(云审批 LA 用,session_id 留空);start/update/end 对应
// 会话级 activity token 的生命周期。
type laTokenRequest struct {
	DaemonID  string `json:"daemon_id"`
	SessionID string `json:"session_id"`
	// ApprovalID 非空 = 新版 App 的一审批一卡 token（只用于该审批的收场
	// end）；空 = 旧版 App 的会话级 token。加性字段。
	ApprovalID string       `json:"approval_id,omitempty"`
	PushToken  string       `json:"push_token"`
	Event      wire.LAEvent `json:"event"`
}

func (s *Server) handleLATokenREST(w http.ResponseWriter, r *http.Request) {
	device, ok := s.authDevice(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid device credential")
		return
	}
	var req laTokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Event == "" {
		req.Event = wire.LAUpdate
	}
	// push_start 上报设备级 token:允许不带 session_id(App 未起任何 activity)。
	if req.Event == wire.LAPushStart {
		if req.PushToken == "" {
			writeError(w, http.StatusBadRequest, "missing push_token")
			return
		}
		if err := s.cfg.Store.SetPushToStartToken(device.ID, req.PushToken, s.now().Unix()); err != nil {
			s.internal(w, "failed to save push-to-start token", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if req.DaemonID != device.DaemonID || req.SessionID == "" {
		writeError(w, http.StatusBadRequest, "invalid la_token parameters")
		return
	}
	switch req.Event {
	case wire.LAStart, wire.LAUpdate:
		if req.PushToken == "" {
			writeError(w, http.StatusBadRequest, "missing push_token")
			return
		}
		// 经审批引擎同路落库：token 迟到而审批已收场时，顺手对该设备补发收场
		// end（push-to-start 起卡与 App 上报 token 之间的竞态兜底）。
		if err := s.cfg.Approval.RegisterApprovalLAToken(device, store.LAToken{
			DaemonID: device.DaemonID, SessionID: req.SessionID,
			ApprovalID: strings.TrimSpace(req.ApprovalID),
			PushToken:  req.PushToken,
		}); err != nil {
			s.internal(w, "failed to save LA token", err)
			return
		}
	case wire.LAEnd:
		var err error
		if approvalID := strings.TrimSpace(req.ApprovalID); approvalID != "" {
			err = s.cfg.Store.DeleteApprovalLAToken(device.ID, approvalID)
		} else {
			err = s.cfg.Store.DeleteLAToken(device.ID, req.SessionID)
		}
		if err != nil {
			s.internal(w, "failed to delete LA token", err)
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "unknown la event")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePending(w http.ResponseWriter, r *http.Request) {
	device, ok := s.authDevice(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid device credential")
		return
	}
	if !s.cfg.PendingLimiter.Allow(device.ID) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	now := s.now().Unix()
	// 在线副作用从 WSS 建连搬到对账请求：LastSeenAt 喂两处——APNs 扇出按
	// token 归一时的「最新行」判定、身份 TTL 清理。60s 节流（device 行自带
	// 上次时刻，读库免费），轮询风暴下不放大写放大。
	if now-device.LastSeenAt > 60 {
		_ = s.cfg.Store.TouchDevice(device.ID, now)
	}
	w.Header().Set("Cache-Control", "no-store")
	s.cfg.Metrics.IncResync()
	pending, err := s.cfg.Store.PendingForDaemon(device.DaemonID, now)
	if err != nil {
		s.internal(w, "failed to read pending approvals", err)
		return
	}
	cursor, _ := strconv.ParseInt(r.URL.Query().Get("cursor"), 10, 64)
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	events, next, err := s.cfg.Store.InboxSince(device.DaemonID, cursor, since, 200)
	if err != nil {
		s.internal(w, "failed to read inbox", err)
		return
	}
	result := wire.ResyncResult{
		V: wire.Version, Kind: wire.KindResyncResult, MsgID: "rest-" + strconv.FormatInt(now, 10),
		Events: events, TS: now,
	}
	for _, p := range pending {
		result.Pending = append(result.Pending, p.Event)
	}
	if next > 0 {
		result.NextCursor = strconv.FormatInt(next, 10)
	}
	// 档位 + 日配额快照(加性字段):App 据此展示当日用量/触顶与升级入口,
	// 并以 tier 识别「本地 Pro × 服务端 free」的档位不同步(2026-12-06)。
	// tier 与 quota 同以引擎在场为官方托管部署标志,但 tier 不受日闸开关
	// 约束——档位是事实,quota 是政策(limit=0 时 quota 缺席、tier 照发)。
	if s.cfg.Quota != nil {
		if daemon, err := s.cfg.Store.Daemon(device.DaemonID); err == nil {
			result.Tier = string(daemon.Tier)
			if used, limit, resetAt := s.cfg.Quota.PushUsage(daemon.Tier, device.DaemonID); limit > 0 {
				result.Quota = &wire.PushQuota{Used: used, Limit: limit, ResetAt: resetAt}
			}
		}
	}
	writeJSON(w, http.StatusOK, result)
}

// handleFeatures 下发能力位与服务器时刻：hello_ack.features / server_ts 的
// HTTP 等价物，App 发起直连会合前取一次（同时校准时钟偏移）。
func (s *Server) handleFeatures(w http.ResponseWriter, r *http.Request) {
	device, ok := s.authDevice(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid device credential")
		return
	}
	if !s.cfg.FeaturesLimiter.Allow(device.ID) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, wire.FeaturesResponse{
		Features: s.cfg.Features,
		ServerTS: s.now().Unix(),
	})
}

// handleRendezvous 是直连信令的 HTTP 会合：请求体携带 offer，answer 放在
// 响应里返回——WSS 时代 offer/answer 各占一跳，这里一请求一响应共四跳，
// 时延持平；冷启动还省掉 WS 握手的两个 RTT。
//
// 流程：鉴权 → daemon 归属校验 → 盖章 DeviceID（与 WSS onP2PSignal 同款
// 授权，客户端自报值不可信）→ 挂槽 → 经 daemon 的在线连接转发 offer →
// 挂起等 hook 的 answer 回流（wss onP2PSignal 的 daemon→app 分支 Resolve）。
//
// 预期失败也是即时响应（不再像 WSS 时代静默丢包让手机白等）：
//   - 409 daemon_offline：Mac 不在线（hook 停机 / 正在重连）；
//   - 409 superseded：同设备新 offer 顶掉了本槽；
//   - 504 answer_timeout：挂起窗内 answer 未回流。
// 三者都不计入 banGuard（见 banGuard 注释）。
func (s *Server) handleRendezvous(w http.ResponseWriter, r *http.Request) {
	device, ok := s.authDevice(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid device credential")
		return
	}
	if !s.cfg.RendezvousLimiter.Allow(device.ID) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	var sig wire.P2PSignal
	if !decodeJSON(w, r, &sig) {
		return
	}
	if err := sig.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid p2p_signal envelope")
		return
	}
	if sig.DaemonID != device.DaemonID {
		// 信令只允许发往自己的 daemon（与 onEvent/onDecision 的既有校验同级）。
		writeError(w, http.StatusBadRequest, "daemon_id does not match this device")
		return
	}
	sig.DeviceID = device.ID // 无条件盖章：发送方设备身份以凭据为准

	slot := s.cfg.Rendezvous.Park(device.ID, device.DaemonID)
	defer slot.Close()
	// daemon 在场即入队（长轮询立即唤醒领取）；不在场 = 离线，即时 409。
	if !s.cfg.Links.QueueSignal(device.DaemonID, sig) {
		writeError(w, http.StatusConflict, "daemon_offline")
		return
	}
	timer := time.NewTimer(s.cfg.RendezvousTimeout)
	defer timer.Stop()
	select {
	case answer := <-slot.Done:
		writeJSON(w, http.StatusOK, answer)
	case <-slot.Drop:
		writeError(w, http.StatusConflict, "superseded")
	case <-timer.C:
		writeError(w, http.StatusGatewayTimeout, "answer_timeout")
	case <-r.Context().Done():
		// 客户端断开：defer slot.Close 已摘槽，无需响应。
	}
}

// ---------- 决策(LA 按钮 / 通知快捷钮的 REST 通道) ----------

type decisionRequest struct {
	ApprovalID string `json:"approval_id"`
	Decision   string `json:"decision"`
	// Choice 选项型审批所选标签（可空）；长度校验在 wire.Decision.Validate。
	Choice string `json:"choice,omitempty"`
}

// handleDecisionREST 是 App 侧无需 WSS 的决策入口:LA 按钮(App Intent 进程)与
// 通知快捷钮在网络在而 WSS 断连时的回落通道。语义与 WSS decision 完全一致
// (first-wins、合成 close、daemon 离线则待补发),经审批引擎共路。
func (s *Server) handleDecisionREST(w http.ResponseWriter, r *http.Request) {
	device, ok := s.authDevice(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid device credential")
		return
	}
	var req decisionRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	decision := wire.DecisionKind(strings.TrimSpace(req.Decision))
	if strings.TrimSpace(req.ApprovalID) == "" || !decision.Valid() {
		writeError(w, http.StatusBadRequest, "approval_id and decision (allow|deny) are required")
		return
	}
	choice := strings.TrimSpace(req.Choice)
	// choice 超帽 = 畸形请求：与 wire.Decision.Validate 同一钳制口径。
	if len([]rune(choice)) > wire.MaxOptionRunes {
		writeError(w, http.StatusBadRequest, "choice too long")
		return
	}
	// originDeviceID = 这台设备自己：合成 close 的收场替换通知不再回给它。
	status, err := s.cfg.Approval.ApplyDeviceDecision(device.DaemonID, strings.TrimSpace(req.ApprovalID), decision, choice, s.now().Unix(), device.ID)
	if err != nil {
		s.internal(w, "failed to apply decision", err)
		return
	}
	s.cfg.Metrics.IncDecision(string(decision), string(status))
	writeJSON(w, http.StatusOK, map[string]string{"status": string(status)})
}

// ---------- daemon HTTP 传输(Stage 2a:WAL 上报 / 长轮询 / 回执 / answer) ----------

// decodeJSONLimit 是 decodeJSON 的独立 body 帽变体(/v1/events 批量口需要
// 1MiB;其余端点沿用全局 64KiB)。
func decodeJSONLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "request body is not valid JSON")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "request body contains trailing data")
		return false
	}
	return true
}

// handleEvents 是 daemon 的 WAL 批量上报口(替代 WSS event 帧的 pump)。
// 逐条走与 WSS onEvent 完全相同的 ingest(归属/配额/落库/扇出),响应按序
// 回 ack——daemon 收 accepted 即删 WAL 条目,rejected 终态丢弃,与 WSS 语义
// 逐字一致。
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	daemon, ok := s.authDaemon(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid daemon credential")
		return
	}
	if !s.cfg.EventsLimiter.Allow(daemon.ID) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	var req wire.EventsRequest
	if !decodeJSONLimit(w, r, &req, maxEventsBodyBytes) {
		return
	}
	if len(req.Events) == 0 {
		writeError(w, http.StatusBadRequest, "events must not be empty")
		return
	}
	if len(req.Events) > wire.MaxBatchEvents {
		writeError(w, http.StatusRequestEntityTooLarge, "too many events in one batch")
		return
	}
	now := s.now().Unix()
	resp := wire.EventsResponse{Acks: make([]wire.Ack, 0, len(req.Events))}
	for i := range req.Events {
		env := &req.Events[i]
		status := wire.AckRejected
		if err := env.Validate(); err != nil {
			s.log.Warn("event envelope invalid (batch)", "daemon_id", daemon.ID,
				"event_id", env.EventID, "err", err)
		} else {
			status = s.cfg.Approval.Ingest(r.Context(), daemon.ID, daemon.Tier, env)
		}
		resp.Acks = append(resp.Acks, wire.Ack{
			V: wire.Version, Kind: wire.KindAck, MsgID: id.New(),
			RefMsgID: env.MsgID, EventID: env.EventID, ApprovalID: env.ApprovalID,
			Status: status, TS: now,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

// handleDaemonWait 是 daemon 的长轮询下行口(替代 WSS 的 readLoop):
// 决策补发 + 直连信令 + 能力位一次拿全;空载挂起到超时回 204。每 daemon
// 一挂起,新 wait 顶旧(旧请求立即 204 收场)。在线副作用(观察 IP/时刻)
// 从 WSS 建连搬到本端点,60s 节流。
func (s *Server) handleDaemonWait(w http.ResponseWriter, r *http.Request) {
	daemon, ok := s.authDaemon(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid daemon credential")
		return
	}
	if !s.cfg.WaitLimiter.Allow(daemon.ID) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	// 在线副作用无节流：wait 节奏 2-4 次/min，写放大可忽略；且配对刚发生
	// 时 LastSeenAt 太新，带节流会把首小时的 IP/在场时间戳漏掉。
	_ = s.cfg.Store.SetDaemonObservedIP(daemon.ID, s.ipOf(r), s.now().Unix())
	timeout := s.cfg.WaitTimeout
	if raw := r.URL.Query().Get("timeout"); raw != "" {
		if secs, err := strconv.ParseInt(raw, 10, 64); err == nil && secs >= 1 {
			timeout = min(time.Duration(secs)*time.Second, maxWaitTimeout)
		}
	}
	wake, cancel := s.cfg.Links.ParkWait(daemon.ID, timeout)
	defer cancel()

	collect := func() wire.WaitResponse {
		resp := wire.WaitResponse{
			ServerTS: s.now().Unix(),
			Features: s.cfg.Features,
		}
		if items, err := s.cfg.Store.UndeliveredDecisions(daemon.ID, s.now().Unix()); err != nil {
			s.log.Error("failed to read undelivered decisions", "daemon_id", daemon.ID, "err", err)
		} else {
			for _, p := range items {
				resp.Decisions = append(resp.Decisions, wire.Decision{
					V: wire.Version, Kind: wire.KindDecision, MsgID: id.New(),
					ApprovalID: p.ApprovalID, Decision: wire.DecisionKind(p.Decision),
					Choice: p.Choice, TS: s.now().Unix(),
				})
			}
		}
		resp.Signals = s.cfg.Links.TakeSignals(daemon.ID)
		return resp
	}

	respond := func(resp wire.WaitResponse) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, resp)
	}
	resp := collect()
	if len(resp.Decisions) > 0 || len(resp.Signals) > 0 {
		respond(resp)
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-wake:
		// 唤醒可能是顶替或空唤醒:重收集,有货 200,无货 204(客户端循环继续)
		if resp := collect(); len(resp.Decisions) > 0 || len(resp.Signals) > 0 {
			respond(resp)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case <-timer.C:
		w.WriteHeader(http.StatusNoContent)
	case <-r.Context().Done():
		// 客户端断开(升级 hook/停机排空等),无需响应
	}
}

// handleDaemonAcks 是 daemon 的决策回执口(替代 WSS ack 帧):
// 标记已送达,重连/补发不再重放。与 WSS onAck 同语义:approval_id 为空的
// 条目跳过,其余无论 status 一律标记(accepted/expired/unknown 都是终态)。
func (s *Server) handleDaemonAcks(w http.ResponseWriter, r *http.Request) {
	daemon, ok := s.authDaemon(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid daemon credential")
		return
	}
	if !s.cfg.AcksLimiter.Allow(daemon.ID) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	var req wire.AcksRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	for _, a := range req.Acks {
		if a.ApprovalID == "" {
			continue
		}
		if err := s.cfg.Store.MarkDecisionDelivered(a.ApprovalID); err != nil {
			s.log.Warn("failed to mark decision delivered", "approval_id", a.ApprovalID, "err", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDaemonSignal 是 hook answer 的上行口(替代 WSS p2p_signal daemon→app):
// 优先完成挂起的 HTTP 会合请求(answer 直接返回给手机);未命中走 legacy WS
// App 扇出;两者皆无 = 该设备根本不在收(202 = 已受理无投递,与 WSS 静默
// 丢弃语义对齐——hook 不重试 answer)。
func (s *Server) handleDaemonSignal(w http.ResponseWriter, r *http.Request) {
	daemon, ok := s.authDaemon(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid daemon credential")
		return
	}
	if !s.cfg.DaemonSignalLimiter.Allow(daemon.ID) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	var sig wire.P2PSignal
	if !decodeJSON(w, r, &sig) {
		return
	}
	if err := sig.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid p2p_signal envelope")
		return
	}
	if sig.DaemonID != daemon.ID {
		writeError(w, http.StatusBadRequest, "daemon_id does not match this credential")
		return
	}
	// 与 WSS onP2PSignal 的 daemon→app 分支同款授权:目标必须是已绑定设备。
	devices, err := s.cfg.Store.DevicesForDaemon(daemon.ID)
	if err != nil {
		s.internal(w, "failed to read devices for p2p_signal", err)
		return
	}
	bound := false
	for _, d := range devices {
		if d.ID == sig.DeviceID {
			bound = true
			break
		}
	}
	if !bound {
		writeError(w, http.StatusForbidden, "device not bound")
		return
	}
	// 完成挂起的 HTTP 会合(answer 在手机的请求响应里返回)；无挂起 = 该设备
	// 不在收(202 受理无投递——hook 不重试 answer,手机侧重试窗兜底)。
	if s.cfg.Rendezvous.Resolve(sig) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.log.Info("signal without parked rendezvous; accepted with no delivery", "daemon_id", daemon.ID, "device_id", sig.DeviceID)
	w.WriteHeader(http.StatusAccepted)
}

// ---------- 生命周期 ----------

type deviceTokenRequest struct {
	APNSToken string `json:"apns_token"`
	// APNSEnv 是 token 的签发环境；空串不触碰原值（旧 App 兼容）。
	APNSEnv string `json:"apns_env,omitempty"`
	// Tier 可选:App 权益翻转时同步档位;留空不触碰(旧版 App 兼容)。
	Tier string `json:"tier,omitempty"`
	// ProJWS 升 pro 时验签用;降 free 不需要(降档不该被挡)。
	ProJWS string `json:"pro_jws,omitempty"`
}

// parseAPNSEnv 校验 App 上报的 APNs 环境。空串合法（旧 App 不带字段），
// 其余只认 production / sandbox——token 只在签发环境有效，写错会导致
// 全部推送 BadDeviceToken。
func parseAPNSEnv(raw string) (string, bool) {
	env := strings.TrimSpace(raw)
	switch env {
	case "", "production", "sandbox":
		return env, true
	default:
		return "", false
	}
}

// handleDeviceToken App 重新上报 APNs token(410 剪枝后、重装、换机)。
func (s *Server) handleDeviceToken(w http.ResponseWriter, r *http.Request) {
	device, ok := s.authDevice(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid device credential")
		return
	}
	var req deviceTokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	token := strings.TrimSpace(req.APNSToken)
	if token == "" || len(token) > 256 {
		writeError(w, http.StatusBadRequest, "invalid apns_token")
		return
	}
	apnsEnv, ok := parseAPNSEnv(req.APNSEnv)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid apns_env (production|sandbox)")
		return
	}
	// 先校验再动库:非法 tier 400 时 token 也不写(参数级错误全拒)。
	var tier store.Tier
	if req.Tier != "" {
		var ok bool
		if tier, ok = store.ParseTier(req.Tier); !ok {
			writeError(w, http.StatusBadRequest, "invalid tier")
			return
		}
	}
	// 先写 token 再裁档位(2026-12-06 语义变更):验签失败只挡档位,不连坐
	// APNs token——收据被拒的 Pro 用户(账单宽限期/环境白名单误伤)仍要能
	// 完成 token 轮换与重装自愈,连坐会让他们在 410 剪枝后彻底收不到推送。
	// 升 pro 被拒时 422 带 machine-readable reason(与 resolveTier 的 WARN
	// 同源),客户端据此 settled(同一 JWS 不重试)。
	if err := s.cfg.Store.UpdateDeviceAPNSToken(device.ID, token, apnsEnv, s.now().Unix()); err != nil {
		s.internal(w, "failed to update APNs token", err)
		return
	}
	if req.Tier != "" {
		// 验签部署上升 pro 须过收据闸。与 pair 的「静默降级」不同,这里是
		// 422:客户端在「权益同步」语义下需要知道升档没成(好下次再收敛)。
		// token 已先行落库,422 只表示档位未变。
		if s.cfg.ProVerifier != nil && tier == store.TierPro {
			applied, _, reason := s.resolveTier(tier, req.ProJWS,
				"daemon_id", device.DaemonID, "device_id", device.ID, "path", "token")
			if applied != store.TierPro {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
					"error":  "pro tier requires a valid receipt",
					"reason": string(reason),
				})
				return
			}
		}
		if err := s.cfg.Store.SetDaemonTier(device.DaemonID, tier, s.now().Unix()); err != nil {
			s.internal(w, "failed to update tier", err)
			return
		}
		// HTTP 每请求重鉴权并现读 tier，无缓存可踢（WS 时代此处 KickDaemon
		// 是为了驱使连接重建刷新 Conn.Tier）。
		s.log.Info("daemon tier updated", "daemon_id", device.DaemonID, "tier", tier)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteDevice 设备自助解绑:级联删 LA token,凭据即刻失效。
func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	device, ok := s.authDevice(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid device credential")
		return
	}
	if err := s.cfg.Store.DeleteDevice(device.ID); err != nil {
		s.internal(w, "failed to unbind device", err)
		return
	}
	// HTTP 无常驻连接可踢；收场该设备挂起中的直连会合请求（凭据已死，
	// 客户端无需响应码）。
	s.cfg.Rendezvous.CancelDevice(device.ID)
	s.log.Info("device unbound", "device_id", device.ID, "daemon_id", device.DaemonID)
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteDaemon daemon 吊销(devpilot-hook unpair 调用):
// 级联删 devices/la_tokens/inbox/event_ids/pending。
func (s *Server) handleDeleteDaemon(w http.ResponseWriter, r *http.Request) {
	daemon, ok := s.authDaemon(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid daemon credential")
		return
	}
	if err := s.cfg.Store.DeleteDaemonCascade(daemon.ID); err != nil {
		s.internal(w, "failed to revoke daemon", err)
		return
	}
	// 级联删除后凭据已失效：收场其全部在途状态（挂起 wait 排空、信令
	// 队列清空）与挂起中的直连会合请求。
	s.cfg.Links.DropDaemon(daemon.ID)
	s.cfg.Rendezvous.CancelDaemon(daemon.ID)
	s.log.Info("daemon revoked", "daemon_id", daemon.ID)
	w.WriteHeader(http.StatusNoContent)
}

// ---------- 健康检查与指标 ----------

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

func (s *Server) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if err := s.cfg.Store.Ping(); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	if s.cfg.Ready != nil {
		if err := s.cfg.Ready(); err != nil {
			writeError(w, http.StatusServiceUnavailable, "dependency unavailable")
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ready\n")
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	// 常量时间比较,防时序侧信道猜 token。
	if s.cfg.MetricsToken != "" &&
		subtle.ConstantTimeCompare([]byte(bearerToken(r)), []byte(s.cfg.MetricsToken)) != 1 {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = io.WriteString(w, s.cfg.Metrics.Render())
}

// handleAdminSnapshot 进程内 bbolt 一致性快照(在线备份通道)。
//
// 旧 `relay snapshot` 子命令是第二进程 bolt.Open 同一个数据库——常驻 relay
// 持 flock 独占,必然超时(bbolt 无 WAL,运行中直接 cp 文件是撕裂副本,官方
// 唯一认可的在线备份就是本进程读事务里 WriteTo)。CLI 子命令保留给停机
// 恢复场景,在线备份一律走这里。
//
// 鉴权复用 METRICS_TOKEN(同 ops 信任面,零新配置);token 未设时整个端点
// 禁用——快照触发磁盘写,不允许匿名触达。路由挂 /admin 不进 /v1(客户端面)。
// 输出落在数据库同级的 snapshots/ 目录:relay-<UTC 时间戳>.db。
func (s *Server) handleAdminSnapshot(w http.ResponseWriter, r *http.Request) {
	if s.cfg.MetricsToken == "" {
		writeError(w, http.StatusServiceUnavailable, "snapshot disabled: no admin token configured")
		return
	}
	// 常量时间比较,与 /metrics 同一 pattern,防时序侧信道猜 token。
	if subtle.ConstantTimeCompare([]byte(bearerToken(r)), []byte(s.cfg.MetricsToken)) != 1 {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !s.snapshotMu.TryLock() {
		writeError(w, http.StatusConflict, "snapshot already in progress")
		return
	}
	defer s.snapshotMu.Unlock()
	start := s.now()
	out := filepath.Join(
		filepath.Dir(s.cfg.Store.Path()), "snapshots",
		fmt.Sprintf("relay-%s.db", start.UTC().Format("20060102T150405Z")))
	if err := s.cfg.Store.Snapshot(out); err != nil {
		s.internal(w, "snapshot failed", err)
		return
	}
	info, err := os.Stat(out)
	if err != nil {
		s.internal(w, "snapshot stat failed", err)
		return
	}
	s.log.Info("snapshot written", "path", out, "bytes", info.Size())
	writeJSON(w, http.StatusCreated, map[string]any{
		"path":        out,
		"bytes":       info.Size(),
		"duration_ms": s.now().Sub(start).Milliseconds(),
	})
}

// ---------- 鉴权 ----------

func (s *Server) authDaemon(r *http.Request) (store.Daemon, bool) {
	token := bearerToken(r)
	id, secret, ok := pairing.ParseCredential(token, pairing.DaemonPrefix, pairing.DaemonIDPrefix)
	if !ok {
		return store.Daemon{}, false
	}
	return s.cfg.Store.VerifyDaemon(id, secret)
}

func (s *Server) authDevice(r *http.Request) (store.Device, bool) {
	token := bearerToken(r)
	id, secret, ok := pairing.ParseCredential(token, pairing.DevicePrefix, pairing.DeviceIDPrefix)
	if !ok {
		return store.Device{}, false
	}
	return s.cfg.Store.VerifyDevice(id, secret)
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(h[len(prefix):])
}

// ---------- 中间件与工具 ----------

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap 让 http.ResponseController 能穿透包装取到底层连接。
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Flush 透传给底层实现。
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// banGuard fail2ban 式 IP 封禁:失败累积达阈值的 IP 全端点 403(不泄露原因)。
// 健康与指标端点不计失败(监控探测不得引发封禁);环回地址整体豁免
// (容器 HEALTHCHECK 直连 127.0.0.1,绝不能被自己打死)。
func (s *Server) banGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.cfg.Bans.Enabled() {
			next.ServeHTTP(w, r)
			return
		}
		ip := s.ipOf(r)
		if pip := net.ParseIP(ip); pip != nil && pip.IsLoopback() {
			next.ServeHTTP(w, r)
			return
		}
		key := ratelimit.AggregateKey(ip)
		if s.cfg.Bans.Banned(key) {
			s.log.Debug("banned IP rejected", "ip", ip, "path", r.URL.Path)
			writeError(w, http.StatusForbidden, "request rejected")
			return
		}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		switch r.URL.Path {
		case "/healthz", "/readyz", "/metrics", "/admin/snapshot":
			// ops 面(健康/指标/快照)不计失败:监控与备份 cron 的过期
			// token 不得把部署机自己 IP 灌进封禁表(自打 DEAD)。
			return
		}
		// 409/504/422 不计失败：直连会合的 daemon_offline / superseded /
		// answer_timeout 与档位收据 422 都是预期业务结果（Mac 停机、手机重试、
		// answer 慢、收据被拒等下次同步收敛）——计入会把正常用户的 IP 灌进
		// 封禁表（100 次/300s 对连续重试的直连很容易触顶）。401/429 等照旧计数。
		if sw.status >= 400 && sw.status != http.StatusConflict && sw.status != http.StatusGatewayTimeout && sw.status != http.StatusUnprocessableEntity {
			s.cfg.Bans.RecordFailure(key)
		}
	})
}

func (s *Server) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		// 只记录元数据，绝不记录请求体（其中可能含配对码）。
		s.log.Debug("http",
			"method", r.Method, "path", r.URL.Path, "status", sw.status,
			"remote", s.ipOf(r), "duration", s.now().Sub(start).String())
	})
}

func (s *Server) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("panic handling request", "path", r.URL.Path, "panic", v)
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "request body is not valid JSON")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "request body contains trailing data")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) internal(w http.ResponseWriter, msg string, err error) {
	s.log.Error(msg, "err", err)
	writeError(w, http.StatusInternalServerError, msg)
}

// realIP 从 RemoteAddr 与 X-Forwarded-For 推断客户端真实 IP(纯函数,表驱动测试)。
//
// XFF 左侧可被客户端任意伪造;可信反代数为 trusted 时取右数第 trusted 项
// (最右项由最外层可信代理追加)。仅当 RemoteAddr 是私网/环回——即流量确实
// 经过我们的反代——才采信 XFF;直连公网一律用 RemoteAddr。
func realIP(remoteHost, xff string, trusted int) string {
	ip := net.ParseIP(remoteHost)
	if ip == nil || trusted <= 0 || xff == "" || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return remoteHost
	}
	parts := strings.Split(xff, ",")
	idx := max(len(parts)-trusted, 0)
	if cand := strings.TrimSpace(parts[idx]); cand != "" && net.ParseIP(cand) != nil {
		return cand
	}
	return remoteHost
}

// ipOf 是 realIP 的请求封装,限流/封禁/日志统一取址入口。
func (s *Server) ipOf(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	return realIP(host, r.Header.Get("X-Forwarded-For"), s.cfg.TrustedProxyCount)
}

func validCode(code string) bool {
	if len(code) < 16 || len(code) > 64 {
		return false
	}
	for _, r := range code {
		switch {
		case r >= 'A' && r <= 'Z', r >= '2' && r <= '7':
		default:
			return false
		}
	}
	return true
}

// canonicalCode 统一大小写并去掉用户可能输入的分隔符。
func canonicalCode(code string) string {
	code = strings.ReplaceAll(strings.TrimSpace(code), "-", "")
	return strings.ToUpper(code)
}

func validDaemonID(id string) bool {
	if !strings.HasPrefix(id, pairing.DaemonIDPrefix) || len(id) < 8 || len(id) > 64 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
		default:
			return false
		}
	}
	return true
}

func validHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}
