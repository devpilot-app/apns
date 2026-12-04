// Package main 是 DevPilot relay 的入口。
//
// 子命令：
//
//	relay serve       启动服务（默认）
//	relay healthcheck 容器 HEALTHCHECK 用
//	relay snapshot    导出 bbolt 一致性快照
//	relay version
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/devpilot-app/apns/internal/apns"
	"github.com/devpilot-app/apns/internal/approval"
	"github.com/devpilot-app/apns/internal/daemonlink"
	"github.com/devpilot-app/apns/internal/config"
	"github.com/devpilot-app/apns/internal/deliver"
	"github.com/devpilot-app/apns/internal/metrics"
	"github.com/devpilot-app/apns/internal/proentitlement"
	"github.com/devpilot-app/apns/internal/quota"
	"github.com/devpilot-app/apns/internal/rendezvous"
	"github.com/devpilot-app/apns/internal/stun"
	"github.com/devpilot-app/apns/internal/ratelimit"
	"github.com/devpilot-app/apns/internal/server"
	"github.com/devpilot-app/apns/internal/store"
	"github.com/devpilot-app/apns/pkg/wire"
)

// Version 由 goreleaser 注入。
var Version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd = args[0]
		args = args[1:]
	}
	switch cmd {
	case "serve":
		return runServe(args)
	case "healthcheck":
		return runHealthcheck()
	case "snapshot":
		return runSnapshot(args)
	case "test-push":
		return runTestPush(args)
	case "version", "--version", "-v":
		fmt.Println(Version)
		return 0
	case "help", "--help", "-h":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", cmd)
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `devpilot-relay - DevPilot cloud push relay

Usage:
  devpilot-relay serve       start the relay (configured via environment variables)
  devpilot-relay healthcheck check /healthz (for container HEALTHCHECK)
  devpilot-relay snapshot    export a bbolt snapshot [--out PATH]
                             (offline use only: while the relay is running,
                              POST /admin/snapshot instead — bbolt flock)
  devpilot-relay test-push   send a test push to a real device
                             [--relay URL] [--credential dpd_...] [--kind approval|task]
                             stop this machine's hook first: sharing a daemon
                             credential with a live hook livelocks the wait
                             supersede until rate-limited
  devpilot-relay version
`)
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.FromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	logger := newLogger(cfg.LogLevel)
	now := time.Now

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		logger.Error("failed to create data directory", "err", err)
		return 1
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "relay.db"))
	if err != nil {
		logger.Error("failed to open database", "err", err)
		return 1
	}
	defer st.Close()

	// 一次性清档(RESET_TIERS_ON_BOOT=1):部署收据验签前把存量「客户端自报」
	// 档位全部清回 free(白嫖配对一并清)。正版用户 App 升级后经权益同步
	// 自动回 pro。清完务必移除该 env 重启,否则每次启动都清。
	if cfg.ResetTiersOnBoot {
		reset, err := st.ResetAllDaemonTiers()
		if err != nil {
			logger.Error("failed to reset daemon tiers", "err", err)
			return 1
		}
		logger.Warn("RESET_TIERS_ON_BOOT: all daemon tiers reset to free", "count", reset)
	}

	// Pro 档位收据验签器(官方部署 ENFORCE_PRO_TIER=1;自建不开,客户端自报直通)。
	var proVerifier *proentitlement.Verifier
	if cfg.EnforceProTier {
		proVerifier, err = proentitlement.NewVerifier(proentitlement.Config{
			BundleID:     cfg.APNSBundleID,
			ProductIDs:   cfg.ProProductIDs,
			Environments: cfg.JWSAllowedEnvironments,
		})
		if err != nil {
			logger.Error("failed to build pro entitlement verifier", "err", err)
			return 1
		}
		logger.Info("pro tier enforcement enabled",
			"products", cfg.ProProductIDs, "environments", cfg.JWSAllowedEnvironments)
	}

	m := metrics.New()

	// 托管多租户配额：事件速率 + 日推送上限,内存态(阈值见 config 注释)。
	eng := quota.New(quota.Config{
		RateEventFree:   cfg.RateEventFree,
		RateEventPro:    cfg.RateEventPro,
		RateEventWindow: cfg.RateEventWindow,
		QuotaDailyFree:  cfg.QuotaDailyFree,
		QuotaDailyPro:   cfg.QuotaDailyPro,
		ExemptApprovals: cfg.QuotaExemptApprovals,
		Now:             now,
	})
	logger.Info("quota settings", "rate_free", cfg.RateEventFree, "rate_pro", cfg.RateEventPro,
		"window", cfg.RateEventWindow.String(), "daily_free", cfg.QuotaDailyFree,
		"daily_pro", cfg.QuotaDailyPro, "exempt_approvals", cfg.QuotaExemptApprovals,
		"exempt_approval_pushes", cfg.QuotaExemptApprovalPushes,
		"quota_exhausted_notice", cfg.QuotaExhaustedNotice)

	// P4：APNs 投递。未配置凭据时降级为仅 WSS（App 在线仍可用）。
	var (
		notifier approval.Notifier
		apnsOK   func() error
	)
	if cfg.APNSEnabled() {
		client, err := apns.New(apns.Config{
			KeyPath:           cfg.APNSKeyPath,
			KeyID:             cfg.APNSKeyID,
			TeamID:            cfg.APNSTeamID,
			BundleID:          cfg.APNSBundleID,
			LiveActivityTopic: cfg.APNSLiveActivityTopic,
			Environment:       cfg.APNSEnvironment,
			Mock:              cfg.APNSMock,
		})
		if err != nil {
			logger.Error("failed to initialize APNs client", "err", err)
			return 1
		}
		notifier = deliver.New(deliver.Config{
			Store: st, Pusher: client, Metrics: m, Logger: logger, Quota: eng, Now: now,
			APNSCategory: cfg.APNSCategory, APNSQuestionCategory: cfg.APNSQuestionCategory,
			APNSResolvedCategory:      cfg.APNSResolvedCategory,
			QuotaExemptApprovalPushes: cfg.QuotaExemptApprovalPushes,
			QuotaExhaustedNotice:      cfg.QuotaExhaustedNotice,
			APNSQuotaCategory:         cfg.APNSQuotaCategory,
		})
		apnsOK = client.Healthy
		logger.Info("APNs enabled", "mock", cfg.APNSMock, "environment", cfg.APNSEnvironment)
	} else {
		logger.Warn("APNs not configured; approvals delivered over WSS only (app may miss notifications while in background)")
	}

	// P2P 直连能力位：relay 支持信令转发即广播 "direct"；自建 STUN responder
	// 启用时追加其公网地址（客户端按 "stun=" 前缀解析）。
	directFeatures := []string{"direct"}
	if cfg.STUNPublicAddr != "" {
		directFeatures = append(directFeatures, "stun="+cfg.STUNPublicAddr)
	}

	// HTTP 直连会合：App 的 offer 走 REST 进来挂起，answer 经 POST /v1/signal
	// 回流时在同一响应里返回。Rendezvous 与 Links/Approval 必须共用同一实例。
	rdv := rendezvous.New()
	links := daemonlink.New(daemonlink.Config{Logger: logger, Now: now})
	// 防滥用:fail2ban 式封禁(BAN_ENABLED=false 或阈值为 0 关闭)+ 配对限流。
	var bans *ratelimit.BanManager
	if cfg.BanEnabled {
		bans = ratelimit.NewBanManager(ratelimit.BanConfig{
			Threshold: cfg.BanThreshold,
			Window:    time.Duration(cfg.BanWindowSeconds) * time.Second,
			TTL:       time.Duration(cfg.BanTTLSeconds) * time.Second,
			Now:       now,
		})
	}
	m.BansActive = bans.Active

	// 审批状态机（Ingest/决策/合成 close/APNs 扇出）。
	engine := approval.New(approval.Config{
		Store:    st,
		Logger:   logger,
		Metrics:  m,
		Notifier: notifier,
		Quota:    eng,
		Links:    links,
		Now:      now,
	})

	ready := func() error {
		if apnsOK == nil {
			return nil
		}
		return apnsOK()
	}
	srv, err := server.New(server.Config{
		Store: st, Approval: engine, Links: links, Metrics: m, Logger: logger,
		PublicBaseURL: cfg.PublicBaseURL, Now: now, Ready: ready,
		Features:          directFeatures,
		Quota:             eng,
		PairLimiter:       ratelimit.New(cfg.PairSessionLimit, time.Minute, now),
		AttemptLimiter:    ratelimit.New(cfg.PairAttemptLimit, time.Minute, now),
		Bans:              bans,
		TrustedProxyCount: cfg.TrustedProxyCount,
		MetricsToken:      cfg.MetricsToken,
		ProVerifier:       proVerifier,
		Rendezvous:        rdv,
	})
	if err != nil {
		logger.Error("failed to initialize server", "err", err)
		return 1
	}

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	// 关停排空:daemon 长轮询挂起窗 25s,不排空会吃掉 Shutdown 的 10s 预算
	httpSrv.RegisterOnShutdown(links.DrainWaits)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 周期清理过期审批/收件箱/配对码;新过期的审批由 relay 合成 approval_closed
	// 广播手机(旧 daemon 不发自发 close,过期收敛在此兜底)。
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				expired, err := st.Cleanup(now().Unix())
				if err != nil {
					logger.Warn("failed to clean up expired data", "err", err)
				}
				for _, p := range expired {
					engine.SynthesizeClose(p, wire.CloseReasonExpired, "")
				}
			}
		}
	}()

	// 身份 TTL 清理(小时级):超期未连接的 daemon 级联注销,0 天=禁用。
	daemonTTL := time.Duration(cfg.DaemonTTLDays) * 24 * time.Hour
	deviceTTL := time.Duration(cfg.DeviceTTLDays) * 24 * time.Hour
	if daemonTTL > 0 || deviceTTL > 0 {
		go func() {
			ticker := time.NewTicker(time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					removedD, removedDev, err := st.CleanupIdentities(now().Unix(), daemonTTL, deviceTTL)
					if err != nil {
						logger.Warn("identity TTL cleanup failed", "err", err)
						continue
					}
					if removedD > 0 || removedDev > 0 {
						logger.Info("identity TTL cleanup complete", "daemons", removedD, "devices", removedDev)
					}
				}
			}
		}()
	}

	// 自建 STUN responder（P2P 直连配套）：直连双方从各自 QUIC 共用 socket
	// 探测公网映射。缺省关闭；STUN_PUBLIC_ADDR 设置时隐式启用（config 层）。
	if cfg.STUNListen != "" {
		responder, err := stun.Listen(cfg.STUNListen, logger)
		if err != nil {
			logger.Warn("STUN responder failed to start (direct candidates degrade)", "listen", cfg.STUNListen, "err", err)
		} else {
			logger.Info("STUN responder started", "listen", cfg.STUNListen, "public", cfg.STUNPublicAddr)
			go func() {
				if err := responder.Run(ctx); err != nil {
					logger.Warn("STUN responder stopped", "err", err)
				}
			}()
			defer func() { _ = responder.Close() }()
		}
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("relay started", "listen", cfg.ListenAddr, "data_dir", cfg.DataDir,
			"apns_enabled", cfg.APNSEnabled())
		errCh <- httpSrv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			logger.Error("relay exited unexpectedly", "err", err)
			return 1
		}
	case <-ctx.Done():
		logger.Info("shutdown signal received, starting graceful shutdown")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			logger.Warn("graceful shutdown timed out", "err", err)
		}
	}
	return 0
}

func runHealthcheck() int {
	cfg, err := config.FromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	url := healthURL(cfg.ListenAddr)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck returned HTTP %d\n", resp.StatusCode)
		return 1
	}
	return 0
}

func runSnapshot(args []string) int {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	out := fs.String("out", "", "snapshot output path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.FromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if *out == "" {
		*out = filepath.Join(cfg.DataDir, "snapshots",
			fmt.Sprintf("relay-%s.db", time.Now().Format("20060102-150405")))
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "relay.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		// 常见误用:relay 正在跑,bbolt flock 独占导致这里 open 超时。
		// 指到在线快照端点,别让操作者在旧路上继续撞墙。
		if strings.Contains(err.Error(), "timeout") {
			fmt.Fprintln(os.Stderr, "hint: the running relay holds the database lock; use POST /admin/snapshot for online backups")
		}
		return 1
	}
	defer st.Close()
	if err := st.Snapshot(*out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(*out)
	return 0
}

// healthURL 把监听地址转换为容器内可访问的 URL。
func healthURL(listen string) string {
	if strings.HasPrefix(listen, ":") {
		return "http://127.0.0.1" + listen + "/healthz"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://" + listen + "/healthz"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz"
}

func newLogger(level string) *slog.Logger {
	var lv slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lv = slog.LevelDebug
	case "warn", "warning":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lv}))
}
