// Package config 从环境变量读取 relay 配置。
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config 是 relay 的运行配置。所有字段都可以通过环境变量覆盖。
type Config struct {
	ListenAddr    string
	DataDir       string
	PublicBaseURL string
	LogLevel      string

	// —— P2P 直连配套（Stage 2，全部可选，缺省关闭）——
	// STUNListen 非空（如 ":3478"）时启动自建 STUN responder（仅 Binding）。
	STUNListen string
	// STUNPublicAddr 是 responder 的公网地址（如 "relay.devpilot.app:3478"），
	// 经 hello_ack features（"stun=<addr>"）广播给直连两端。设置它而 STUNListen
	// 为空时，隐式补 STUNListen=":3478"（绝大多数部署监听全部接口）。
	STUNPublicAddr string

	APNSKeyPath           string
	APNSKeyID             string
	APNSTeamID            string
	APNSBundleID          string
	APNSLiveActivityTopic string
	APNSEnvironment       string
	APNSMock              bool
	// APNSCategory 是审批通知的 category 标识。默认 DEVPILOT_APPROVAL(修正拼写);
	// 存量 App 只注册旧串 DEVPLOT_APPROVAL,App 新版上线前部署侧应显式设旧值,
	// 新版铺开后再移除该 env 回归默认。
	APNSCategory string
	// APNSQuestionCategory 是问题类审批(AskUserQuestion)的 category 标识。
	// 默认 DEVPILOT_QUESTION:App 只注册空动作,通知本体点击直达收件箱对应卡。
	// 与审批 category 分开,是因为审批 category 注册了 Approve/Deny 快捷动作,
	// 而问题没有 yes/no 语义——点 Approve 等于替用户放行 + 让模型猜答案
	// (2026-11-11 拍板)。存量 App 不认识该串时 iOS 也不展示任何自定义动作,
	// 降级行为天然安全。
	APNSQuestionCategory string
	// APNSResolvedCategory 是审批收场「替换通知」的 category（无动作按钮）。
	// 默认 DEVPILOT_RESOLVED。存量 App 不认识该串时 iOS 不展示任何自定义
	// 动作，降级行为同样安全（已终结的审批本来就不该再出 Approve/Deny）。
	APNSResolvedCategory string

	// —— 托管多租户:per-daemon 配额(0=关闭对应闸)——
	RateEventFree   int           // free 档每窗口事件数
	RateEventPro    int           // pro 档每窗口事件数
	RateEventWindow time.Duration // 令牌桶补充窗口
	QuotaDailyFree  int64         // free 档 UTC 日推送上限
	QuotaDailyPro   int64         // pro 档 UTC 日推送上限
	// QuotaExemptApprovals 时审批类事件豁免速率闸(不豁免日配额)。
	QuotaExemptApprovals bool
	// QuotaExemptApprovalPushes 时审批范围推送(approval_required/closed)豁免
	// UTC 日配额——v0.10 旧行为,2026-12-04 起默认关闭:日配额改按「一次投递
	// = 1 单位」计量且收场推送无条件豁免,审批不再整体逃逸配额。仅作应急
	// 回滚开关保留(置 1 恢复 v0.10 审批全免语义)。
	QuotaExemptApprovalPushes bool
	// QuotaExhaustedNotice 时免费档日配额首次触顶发一条一次性 APNs 提示
	// (同 UTC 日至多 1 条;Pro / 无 alert token 不发)。0 关闭。
	QuotaExhaustedNotice bool
	// APNSQuotaCategory 是超限提示通知的 category(空值回落 DEVPILOT_QUOTA;
	// App 注册空动作,点通知直达付费墙)。
	APNSQuotaCategory string

	// —— Pro 档位收据验签(官方部署专用)——
	// EnforceProTier 开启后,客户端自报 tier=pro 必须附 Apple 签名的
	// StoreKit 2 交易 JWS(/v1/pair 与 /v1/devices/token 均带 pro_jws),
	// 验签通过才落 pro;缺失/失败配对静默降 free(配对不因此失败),
	// token 改档返回 422。自建部署保持默认 false——行为与 v1 完全一致
	// (客户端自报;自建恒 pro 由 App 侧 canonical 判定保证)。
	EnforceProTier bool
	// ProProductIDs 允许落 pro 的产品白名单(PRO_PRODUCT_IDS,逗号分隔)。
	ProProductIDs []string
	// JWSAllowedEnvironments 允许的交易环境(JWS_ALLOWED_ENVIRONMENTS,逗号
	// 分隔;生产默认仅 Production。staging 联调可放 Sandbox——TestFlight
	// 内购走 Sandbox 环境)。
	JWSAllowedEnvironments []string
	// ResetTiersOnBoot 一次性运维开关:启动时把所有 daemon 档位清回 free。
	// 部署 enforcement 前清掉存量自报档位;正版用户 App 升级后经权益同步
	// 自动回 pro。清完移除该 env 再重启。
	ResetTiersOnBoot bool

	// —— 生命周期 TTL(天;0=禁用,首发部署保持 0 观察)——
	DaemonTTLDays int
	DeviceTTLDays int

	// —— 防滥用与运维 ——
	TrustedProxyCount int // TRUSTED_PROXY_COUNT 可信反代数(Caddy 部署设 1;0=忽略 XFF)
	PairSessionLimit  int // 每 IP 每分钟配对会话登记
	PairAttemptLimit  int // 每 IP 每分钟配对尝试
	BanEnabled        bool
	BanThreshold      int   // 窗口内 4xx/5xx 次数阈值
	BanWindowSeconds  int64 // 失败计数窗口
	BanTTLSeconds     int64 // 封禁时长
	MetricsToken      string
}

// FromEnv 读取环境变量并做基本校验。
func FromEnv() (*Config, error) {
	c := &Config{
		ListenAddr:            env("LISTEN_ADDR", ":8080"),
		DataDir:               env("DATA_DIR", "./data"),
		PublicBaseURL:         strings.TrimRight(env("PUBLIC_BASE_URL", ""), "/"),
		LogLevel:              env("LOG_LEVEL", "info"),
		STUNListen:            env("STUN_LISTEN", ""),
		STUNPublicAddr:        env("STUN_PUBLIC_ADDR", ""),
		APNSKeyPath:           env("APNS_KEY_PATH", ""),
		APNSKeyID:             env("APNS_KEY_ID", ""),
		APNSTeamID:            env("APNS_TEAM_ID", ""),
		APNSBundleID:          env("APNS_BUNDLE_ID", "com.twotwoba.devpilot"),
		APNSLiveActivityTopic: env("APNS_LIVEACTIVITY_TOPIC", "com.twotwoba.devpilot.push-type.liveactivity"),
		APNSEnvironment:       env("APNS_ENVIRONMENT", "production"),
		APNSCategory:          env("APNS_CATEGORY", "DEVPILOT_APPROVAL"),
		APNSQuestionCategory:  env("APNS_QUESTION_CATEGORY", "DEVPILOT_QUESTION"),
		APNSResolvedCategory:  env("APNS_RESOLVED_CATEGORY", "DEVPILOT_RESOLVED"),
	}
	mock, err := strconv.ParseBool(env("APNS_MOCK", "false"))
	if err != nil {
		return nil, fmt.Errorf("config: APNS_MOCK is not a valid boolean: %w", err)
	}
	c.APNSMock = mock

	// 配额参数:锚点 free 10 事件/60s + 10 推送/天,Pro 60/60s + 3000/天。
	if c.RateEventFree, err = envInt("RATE_EVENT_FREE", 10); err != nil {
		return nil, err
	}
	if c.RateEventPro, err = envInt("RATE_EVENT_PRO", 60); err != nil {
		return nil, err
	}
	var windowSec int64
	if windowSec, err = envInt64("RATE_EVENT_WINDOW_SECONDS", 60); err != nil {
		return nil, err
	}
	c.RateEventWindow = time.Duration(windowSec) * time.Second
	if c.QuotaDailyFree, err = envInt64("QUOTA_DAILY_FREE", 10); err != nil {
		return nil, err
	}
	if c.QuotaDailyPro, err = envInt64("QUOTA_DAILY_PRO", 3000); err != nil {
		return nil, err
	}
	if c.QuotaExemptApprovals, err = envBool("QUOTA_EXEMPT_APPROVALS", true); err != nil {
		return nil, err
	}
	if c.QuotaExemptApprovalPushes, err = envBool("QUOTA_EXEMPT_APPROVAL_PUSHES", false); err != nil {
		return nil, err
	}
	if c.QuotaExhaustedNotice, err = envBool("QUOTA_EXHAUSTED_NOTICE", true); err != nil {
		return nil, err
	}
	c.APNSQuotaCategory = env("APNS_QUOTA_CATEGORY", "DEVPILOT_QUOTA")
	if c.EnforceProTier, err = envBool("ENFORCE_PRO_TIER", false); err != nil {
		return nil, err
	}
	c.ProProductIDs = envCSV("PRO_PRODUCT_IDS",
		"com.devpilot.pro.monthly,com.devpilot.pro.annual,com.devpilot.pro.lifetime")
	c.JWSAllowedEnvironments = envCSV("JWS_ALLOWED_ENVIRONMENTS", "Production")
	if c.ResetTiersOnBoot, err = envBool("RESET_TIERS_ON_BOOT", false); err != nil {
		return nil, err
	}
	if c.EnforceProTier && len(c.ProProductIDs) == 0 {
		return nil, fmt.Errorf("config: PRO_PRODUCT_IDS must not be empty when ENFORCE_PRO_TIER is on")
	}
	if c.DaemonTTLDays, err = envInt("DAEMON_TTL_DAYS", 0); err != nil {
		return nil, err
	}
	if c.DeviceTTLDays, err = envInt("DEVICE_TTL_DAYS", 0); err != nil {
		return nil, err
	}

	// 防滥用参数:锚点 Bark「5min 1000 次失败 → 封 24h」,阈值放宽到 100 次防误伤共享 NAT。
	if c.TrustedProxyCount, err = envInt("TRUSTED_PROXY_COUNT", 0); err != nil {
		return nil, err
	}
	if c.PairSessionLimit, err = envInt("PAIR_SESSION_LIMIT", 15); err != nil {
		return nil, err
	}
	if c.PairAttemptLimit, err = envInt("PAIR_ATTEMPT_LIMIT", 10); err != nil {
		return nil, err
	}
	if c.BanEnabled, err = envBool("BAN_ENABLED", true); err != nil {
		return nil, err
	}
	if c.BanThreshold, err = envInt("BAN_THRESHOLD", 100); err != nil {
		return nil, err
	}
	if c.BanWindowSeconds, err = envInt64("BAN_WINDOW_SECONDS", 300); err != nil {
		return nil, err
	}
	if c.BanTTLSeconds, err = envInt64("BAN_TTL_SECONDS", 86400); err != nil {
		return nil, err
	}
	c.MetricsToken = env("METRICS_TOKEN", "")

	switch c.APNSEnvironment {
	case "production", "sandbox":
	default:
		return nil, fmt.Errorf("config: APNS_ENVIRONMENT must be production or sandbox")
	}
	if c.ListenAddr == "" {
		return nil, fmt.Errorf("config: LISTEN_ADDR must not be empty")
	}
	if c.DataDir == "" {
		return nil, fmt.Errorf("config: DATA_DIR must not be empty")
	}
	// STUN 公网地址隐式启用 responder（广播了地址却不监听等于谎报能力位）
	if c.STUNPublicAddr != "" && c.STUNListen == "" {
		c.STUNListen = ":3478"
	}
	return c, nil
}

// APNSEnabled 表示是否具备真实推送凭据。
func (c *Config) APNSEnabled() bool {
	return c.APNSMock || (c.APNSKeyPath != "" && c.APNSKeyID != "" && c.APNSTeamID != "")
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// envInt 解析整型环境变量;0 是合法值(表示关闭对应闸)。
func envInt(key string, def int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("config: %s is not a valid integer: %w", key, err)
	}
	return v, nil
}

// envCSV 逗号分隔列表环境变量(空段剔除,去首尾空白)。
func envCSV(key, def string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		raw = def
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func envInt64(key string, def int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("config: %s is not a valid integer: %w", key, err)
	}
	return v, nil
}

func envBool(key string, def bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("config: %s is not a valid boolean: %w", key, err)
	}
	return v, nil
}
