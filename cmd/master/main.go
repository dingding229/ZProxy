// zproxy-master：ZProxy 主控。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"zproxy/internal/buildinfo"
	"zproxy/internal/logx"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/certs"
	"zproxy/internal/master/cfips"
	"zproxy/internal/master/config"
	"zproxy/internal/master/extsub"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/mod/ops"
	"zproxy/internal/master/plans"
	"zproxy/internal/master/releasesync"
	"zproxy/internal/master/routing"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/master/updatecheck"
	"zproxy/internal/pprofutil"
	"zproxy/internal/runtimeutil"
	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

const defaultConfigPath = "/etc/zproxy/config.yaml"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		if err := runAdminSubcommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-master admin:", err)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "reset-admin" {
		if err := runResetAdminSubcommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-master reset-admin:", err)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "reset-admin-path" {
		if err := runResetAdminPathSubcommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-master reset-admin-path:", err)
			os.Exit(1)
		}
		return
	}

	cfgPath := flag.String("c", resolveDefaultConfigPath(), "配置文件路径")
	showVersion := flag.Bool("version", false, "打印版本")
	flag.Parse()

	if *showVersion {
		fmt.Println(buildinfo.String())
		return
	}
	if err := run(*cfgPath); err != nil {
		fmt.Fprintln(os.Stderr, "zproxy-master:", err)
		os.Exit(1)
	}
}

const fallbackRunConfigPath = "/run/zproxy/config.yaml"

// resolveDefaultConfigPath 优先使用 ZPROXY_CONFIG，其次 /etc/zproxy/config.yaml；
// 在只读根文件系统单镜像容器中若前者不存在，自动回退到 entrypoint 生成的 /run/zproxy/config.yaml。
func resolveDefaultConfigPath() string {
	return resolveDefaultConfigPathWith(os.Getenv("ZPROXY_CONFIG"), defaultConfigPath, fallbackRunConfigPath)
}

func resolveDefaultConfigPathWith(envPath, primaryPath, fallbackPath string) string {
	if p := strings.TrimSpace(envPath); p != "" {
		return p
	}
	if _, err := os.Stat(primaryPath); err == nil {
		return primaryPath
	}
	if _, err := os.Stat(fallbackPath); err == nil {
		return fallbackPath
	}
	return primaryPath
}

func runResetAdminSubcommand(args []string) error {
	fs := flag.NewFlagSet("reset-admin", flag.ContinueOnError)
	cfgPath := fs.String("c", resolveDefaultConfigPath(), "配置文件路径")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return runResetAdmin(*cfgPath)
}

func runResetAdminPathSubcommand(args []string) error {
	fs := flag.NewFlagSet("reset-admin-path", flag.ContinueOnError)
	cfgPath := fs.String("c", resolveDefaultConfigPath(), "配置文件路径")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return runResetAdminPath(*cfgPath)
}

func runAdminSubcommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing subcommand (supported: reset-totp, unlock, clear)")
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stderr, "Usage: zproxy-master admin <reset-totp|unlock|clear> [-c config.yaml] [--username <name>]")
		return nil
	case "reset-totp":
		fs := flag.NewFlagSet("admin reset-totp", flag.ContinueOnError)
		cfgPath := fs.String("c", resolveDefaultConfigPath(), "配置文件路径")
		username := fs.String("username", "", "管理员用户名")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		if *username == "" {
			return fmt.Errorf("--username is required")
		}
		return runResetAdminTOTP(*cfgPath, *username)
	case "unlock":
		fs := flag.NewFlagSet("admin unlock", flag.ContinueOnError)
		cfgPath := fs.String("c", resolveDefaultConfigPath(), "配置文件路径")
		username := fs.String("username", "", "管理员用户名")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		if *username == "" {
			return fmt.Errorf("--username is required")
		}
		return runUnlockAdmin(*cfgPath, *username)
	case "clear":
		fs := flag.NewFlagSet("admin clear", flag.ContinueOnError)
		cfgPath := fs.String("c", resolveDefaultConfigPath(), "配置文件路径")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		return runClearAdmins(*cfgPath)
	default:
		return fmt.Errorf("unknown subcommand %q (supported: reset-totp, unlock, clear)", args[0])
	}
}

func openStore(ctx context.Context, cfgPath string) (*store.Store, *backup.RestoreLock, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	if err := checkDataDirOwner(cfg.DataDir, cfg.DBPath()); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return nil, nil, err
	}
	// N08：CLI 从打开库前到关闭库后全程持有共享操作锁，与启动恢复无缝交接，互斥在线恢复换库。
	opLock, err := backup.RecoverPendingRestoreAndHoldShared(ctx, cfg.DataDir, cfg.DBPath(), slog.Default())
	if err != nil {
		return nil, nil, fmt.Errorf("recover pending restore: %w", err)
	}
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		opLock.Release()
		return nil, nil, err
	}
	return st, opLock, nil
}

func runUnlockAdmin(cfgPath, username string) error {
	ctx := context.Background()
	st, opLock, err := openStore(ctx, cfgPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = st.Close()
		opLock.Release()
	}()

	if err := auth.UnlockAdmin(ctx, st, username); err != nil {
		return err
	}
	fmt.Printf("admin %q has been unlocked\n", username)
	return nil
}

func runResetAdminTOTP(cfgPath, username string) error {
	ctx := context.Background()
	st, opLock, err := openStore(ctx, cfgPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = st.Close()
		opLock.Release()
	}()

	if err := auth.ResetAdminTOTP(ctx, st, username); err != nil {
		return err
	}
	fmt.Printf("TOTP has been disabled for admin %q\n", username)
	return nil
}

func runClearAdmins(cfgPath string) error {
	ctx := context.Background()
	st, opLock, err := openStore(ctx, cfgPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = st.Close()
		opLock.Release()
	}()

	n, err := st.DeleteAllAdmins(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("cleared %d admin account(s); restart zproxy-master to generate a new setup key\n", n)
	return nil
}

func runResetAdmin(cfgPath string) error {
	ctx := context.Background()
	st, opLock, err := openStore(ctx, cfgPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = st.Close()
		opLock.Release()
	}()

	pass, err := auth.ResetAdminPassword(ctx, st)
	if err != nil {
		return err
	}
	fmt.Printf("admin password has been reset to: %s\n", pass)
	return nil
}

func runResetAdminPath(cfgPath string) error {
	ctx := context.Background()
	st, opLock, err := openStore(ctx, cfgPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = st.Close()
		opLock.Release()
	}()

	if err := st.SetSetting(ctx, server.SettingAdminPathKey, "/"); err != nil {
		return fmt.Errorf("reset admin_path: %w", err)
	}
	if curPP, err := st.GetSetting(ctx, store.SettingPortalPath); err == nil && server.IsPortalPathConflictingWithRootAdmin(curPP) {
		if err := st.SetSetting(ctx, store.SettingPortalPath, "/"); err != nil {
			return fmt.Errorf("reset conflicting portal_path: %w", err)
		}
		fmt.Printf("portal_path %q conflicted with root admin routes and has also been reset to /\n", curPP)
	}
	if curSP, err := st.GetSetting(ctx, store.SettingStatusPageEnabled); err == nil && strings.EqualFold(strings.TrimSpace(curSP), "true") {
		if err := st.SetSetting(ctx, store.SettingStatusPageEnabled, "false"); err != nil {
			return fmt.Errorf("disable status_page_enabled: %w", err)
		}
		fmt.Println("status_page_enabled has been disabled because admin_path was reset to /")
	}
	if err := st.BumpAuthEpoch(ctx); err != nil {
		return fmt.Errorf("bump auth_epoch: %w", err)
	}
	fmt.Println("admin_path has been reset to / (restart zproxy-master if running)")
	return nil
}

func run(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	log, logLevel, logFanout, closer := logx.NewMaster(cfg.Log, cfg.DataDir)
	defer closer.Close()
	log.Info("starting zproxy-master", "version", buildinfo.String(), "config", cfgPath)
	runtimeutil.ConfigureMemoryLimit(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pprofutil.Start(ctx, log)

	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	// N08：启动恢复与后续 store.Open 之间通过共享锁无缝交接，打开库后再释放启动锁。
	startLock, err := backup.RecoverPendingRestoreAndHoldShared(ctx, cfg.DataDir, cfg.DBPath(), log)
	if err != nil {
		return fmt.Errorf("recover pending restore: %w", err)
	}
	st, err := store.Open(ctx, cfg.DBPath())
	startLock.Release()
	if err != nil {
		return err
	}
	defer st.Close()

	if recRes, rerr := st.ReconcileAllRangeInboundUserPorts(ctx); rerr != nil {
		log.Warn("reconcile range inbound user_ports on startup failed", "err", rerr)
	} else if recRes.Reclaimed > 0 || recRes.Allocated > 0 {
		log.Info("reconciled range inbound user_ports on startup",
			"reclaimed", recRes.Reclaimed,
			"allocated", recRes.Allocated,
			"bumped_nodes", len(recRes.AffectedNodes),
		)
	}
	if updatedFwds, affectedNodes, rerr := st.ReconcileChainedForwardTargets(ctx); rerr != nil {
		log.Warn("reconcile chained forward targets on startup failed", "err", rerr)
	} else if updatedFwds > 0 {
		log.Info("reconciled chained forward targets on startup",
			"updated_forwards", updatedFwds,
			"bumped_nodes", len(affectedNodes),
		)
	}

	opsRepo := st.OpsRepository()
	errCol := ops.NewCollector(opsRepo)
	errCol.Start(ctx)
	defer errCol.Close()
	logFanout.Add(errCol.Handler())

	var wdOpts []watchdog.Option
	if rawMs := os.Getenv("ZPROXY_WATCHDOG_CHECK_MS"); rawMs != "" {
		if ms, err := strconv.Atoi(rawMs); err == nil && ms > 0 {
			wdOpts = append(wdOpts, watchdog.WithCheckInterval(time.Duration(ms)*time.Millisecond))
		}
	}
	wd := watchdog.New(filepath.Join(cfg.DataDir, "logs"), log, wdOpts...)
	wd.Register("plan_evaluate", "套餐判定", 1*time.Minute, 3*time.Minute)
	wd.Register("plan_evaluate_users", "套餐流量判定", 0, 2*time.Minute)
	wd.Register("node_quota", "额度巡检", 1*time.Minute, 3*time.Minute)
	wd.Register("alert_check", "告警检查", 15*time.Second, 2*time.Minute)
	wd.Register("cert_renew", "证书续期", 12*time.Hour, 30*time.Minute)
	wd.Register("auto_backup", "自动备份", 1*time.Minute, 15*time.Minute)
	wd.Register("daily_cleanup", "每日清理", 24*time.Hour, 15*time.Minute)
	wd.Register("update_check", "更新检查", 6*time.Hour, 5*time.Minute)
	wd.Register("ipgeo_update", "IP 库更新", 6*time.Hour, 10*time.Minute)
	wd.Register("ip_list_refresh", "IP 名单刷新", 1*time.Minute, 5*time.Minute)
	wd.Register("config_reconcile", "配置自愈", 30*time.Second, 2*time.Minute)
	wd.Register(cfips.WatchdogJobName, "Cloudflare 回源 IP 更新", 1*time.Hour, 5*time.Minute)
	wd.Register(extsub.WatchdogJobName, "外部订阅刷新", 1*time.Minute, 5*time.Minute)
	watchdog.SetDefault(wd)
	defer watchdog.SetDefault(nil)
	wd.Start(ctx)
	defer wd.Stop()

	if rawStall := os.Getenv("ZPROXY_WATCHDOG_INJECT_STALL_MS"); rawStall != "" {
		if ms, err := strconv.Atoi(rawStall); err == nil && ms > 0 {
			wd.Register("watchdog_self_test", "看门狗卡死注入测试", 0, 500*time.Millisecond)
			go func() {
				done := wd.Begin("watchdog_self_test")
				select {
				case <-ctx.Done():
				case <-time.After(time.Duration(ms) * time.Millisecond):
				}
				done(nil)
			}()
		}
	}

	if invalidPlans, err := st.CheckInvalidUserPlans(ctx); err != nil {
		log.Warn("startup user_plans validation failed", "err", err)
	} else if len(invalidPlans) > 0 {
		for _, issue := range invalidPlans {
			log.Error("invalid user_plan detected on startup",
				"user_plan_id", issue.ID,
				"user_id", issue.UserID,
				"plan_id", issue.PlanID,
				"reason", issue.Reason,
			)
		}
	}
	if n, err := st.MarkStaleInProgressBatchRequestsUnknown(ctx, store.Now(), 600); err != nil {
		log.Warn("mark stale user_batch_requests unknown failed", "err", err)
	} else if n > 0 {
		log.Warn("marked stale in-progress user_batch_requests as unknown on startup", "count", n)
	}

	var certOpts []certs.Option
	if os.Getenv("ZPROXY_ACME_ALLOW_CHALLTESTSRV") == "true" {
		certOpts = append(certOpts, certs.WithAllowChallTestSrv(true))
	}
	if caPath := os.Getenv("ZPROXY_ACME_CA_CERT"); caPath != "" {
		acmeHTTP, err := certs.BuildACMEHTTPClientFromCAFile(caPath)
		if err != nil {
			return fmt.Errorf("load ZPROXY_ACME_CA_CERT: %w", err)
		}
		certOpts = append(certOpts, certs.WithACMEHTTPClient(acmeHTTP))
	}
	certSvc := certs.NewService(st, cfg.DataDir, log, certOpts...)
	routingCrypto := routing.NewCryptoManager(st, cfg.DataDir, log)
	alertSvc := ops.NewService(opsRepo, st, ops.SecretCodec{
		LoadOrCreateSecretKey: auth.LoadOrCreateSecretKey,
		DeriveSubKey:          auth.DeriveSubKey,
		EncryptSecret:         auth.EncryptSecret,
		DecryptSecret:         auth.DecryptSecret,
	}, cfg.DataDir, log)
	ops.SetDefault(alertSvc)
	defer ops.SetDefault(nil)

	authSvc := auth.NewService(st, &cfg, log)
	authSvc.RegisterKeyMismatchHook(certSvc.HandleKeyMismatch)
	authSvc.RegisterKeyMismatchHook(routingCrypto.HandleKeyMismatch)
	authSvc.RegisterKeyMismatchHook(alertSvc.HandleKeyMismatch)
	if _, err := authSvc.CheckSecretKey(ctx); err != nil {
		return err
	}
	setupAdminPath := cfg.BasePath
	if savedAdminPath, err := st.GetSetting(ctx, server.SettingAdminPathKey); err == nil && savedAdminPath != "" && savedAdminPath != "/" {
		setupAdminPath = strings.TrimRight(cfg.BasePath, "/") + savedAdminPath
	}
	if setupAdminPath == "" {
		setupAdminPath = "/"
	}
	if _, _, err := authSvc.InitSetupKey(ctx, os.Stdout, cfg.Log.Format, setupAdminPath); err != nil {
		return err
	}
	authSvc.StartSessionCleanup(ctx)

	var bgWg sync.WaitGroup

	// 启动后延迟 1 分钟执行一次初始清理，随后每 24 小时定时清理过期时序数据、日志、事件与临时封禁
	bgWg.Add(1)
	go func() {
		defer bgWg.Done()
		initTimer := time.NewTimer(1 * time.Minute)
		select {
		case <-ctx.Done():
			initTimer.Stop()
			return
		case <-initTimer.C:
			safego.Run(log, "master.daily_cleanup", func() {
				runDailyCleanup(ctx, st, log)
			})
		}
		issuesTicker := time.NewTicker(15 * time.Minute)
		defer issuesTicker.Stop()
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-issuesTicker.C:
				resolveVersionIssues(ctx, st, log)
			case <-ticker.C:
				safego.Run(log, "master.daily_cleanup", func() {
					runDailyCleanup(ctx, st, log)
				})
			}
		}
	}()

	// 从数据库 settings 加载已保存的 Cloudflare 回源 IP 列表（无记录或非法时回退内置列表）
	cfipsSvc := cfips.New(&cfg, st, log)
	if err := cfipsSvc.LoadAndApply(ctx); err != nil {
		log.Warn("load saved cloudflare ips failed; using builtin list", "err", err)
	}

	// 从数据库 settings 加载 trusted_proxies 与 trusted_proxies_auto（默认 true）并热生效
	{
		var saved []string
		if rawTP, err := st.GetSetting(ctx, "trusted_proxies"); err == nil && rawTP != "" {
			if err := json.Unmarshal([]byte(rawTP), &saved); err != nil {
				log.Warn("parse saved trusted_proxies failed", "err", err)
			}
		}
		autoEnabled := cfg.TrustedProxiesAuto
		if rawAuto, err := st.GetSetting(ctx, "trusted_proxies_auto"); err == nil && rawAuto != "" {
			autoEnabled = !strings.EqualFold(strings.TrimSpace(rawAuto), "false")
		}
		cfEnabled := cfg.TrustedProxiesCloudflare
		if rawCF, err := st.GetSetting(ctx, "trusted_proxies_cloudflare"); err == nil && rawCF != "" {
			cfEnabled = strings.EqualFold(strings.TrimSpace(rawCF), "true")
		}
		if err := cfg.UpdateTrustedProxiesConfig(saved, autoEnabled, cfEnabled); err != nil {
			log.Warn("apply saved trusted_proxies failed", "err", err)
		}
	}

	var hubOpts []hub.Option
	if rawSec := os.Getenv("ZPROXY_ONLINE_USER_TIMEOUT_SEC"); rawSec != "" {
		if sec, err := strconv.Atoi(rawSec); err == nil && sec > 0 {
			hubOpts = append(hubOpts, hub.WithOnlineUserTimeout(time.Duration(sec)*time.Second))
		}
	}
	if rawSec := os.Getenv("ZPROXY_TRAFFIC_INTERVAL_SEC"); rawSec != "" {
		if sec, err := strconv.Atoi(rawSec); err == nil && sec > 0 {
			hubOpts = append(hubOpts, hub.WithTrafficIntervalSec(sec))
		}
	}

	planSvc := plans.NewService(st, log)
	hubOpts = append(hubOpts,
		hub.WithCertResolver(certSvc),
		hub.WithOutboundDecryptor(routingCrypto),
		hub.WithOnTrafficApplied(func(tctx context.Context, _ int64, items []wire.TrafficItem) {
			uids := make([]int64, 0, len(items))
			for _, it := range items {
				if it.Up > 0 || it.Down > 0 {
					uids = append(uids, it.UserID)
				}
			}
			if len(uids) > 0 {
				func() {
					done := wd.Begin("plan_evaluate_users")
					defer done(nil)
					planSvc.EvaluateUsers(tctx, uids)
				}()
			}
		}),
	)
	h := hub.New(st, log, hubOpts...)
	defer h.Close()

	alertSvc.SetIsNodeOnline(h.Online)
	alertSvc.Start(ctx)
	defer alertSvc.Stop()

	planSvc.SetCallbacks(
		func(nid int64) { h.NotifyConfigChanged(nid) },
		func(nid, uid int64) { _ = h.Send(nid, wire.TypeConnKill, wire.ConnKill{UserID: uid}) },
	)
	planSvc.Start(ctx)

	// 每分钟巡检服务器流量额度（跨周期自动归档、清零校准值并恢复被暂停入站）
	bgWg.Add(1)
	go func() {
		defer bgWg.Done()
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				safego.Run(log, "master.node_quotas", func() {
					done := wd.Begin("node_quota")
					var retErr error
					defer func() { done(retErr) }()
					loc := st.LoadTimezone(ctx)
					changed, err := st.EvaluateAllNodeQuotas(ctx, time.Now(), loc)
					retErr = err
					if err != nil && ctx.Err() == nil {
						log.Warn("periodic evaluate node quotas failed", "err", err)
						return
					}
					for _, nid := range changed {
						h.NotifyConfigChanged(nid)
					}
				})
			}
		}
	}()

	geoSvc := routing.NewGeoService(st, cfg.DataDir, log, func(gctx context.Context) {
		if nids, err := st.ListNodeIDsWithRouting(gctx); err == nil {
			for _, nid := range nids {
				if _, err := st.BumpNodeRevision(gctx, nid); err == nil {
					h.NotifyConfigChanged(nid)
				}
			}
		}
	})
	geoSvc.StartAutoUpdate(ctx)

	certSvc.SetOnNodesChanged(func(nodeIDs []int64) {
		for _, nid := range nodeIDs {
			h.NotifyConfigChanged(nid)
		}
	})
	certSvc.Start(ctx)

	backupSvc := backup.NewService(st, cfg.DataDir, log,
		backup.WithRestorePause(errCol.Pause, errCol.Resume),
		backup.WithOnRestored(func() {
			st.InvalidateTimezoneCache()
			h.ResetLastActiveTouch()
			h.KickAll()
			authSvc.OnDatabaseRestored(ctx)
			certSvc.ReloadKeyCache()
			alertSvc.ReloadKeyCache()
			routingCrypto.ReloadKeyCache()
			if err := cfipsSvc.LoadAndApply(ctx); err != nil {
				log.Warn("reload cloudflare ips after restore failed", "err", err)
			}
		}),
	)
	backupSvc.Start(ctx)

	releaseSyncSvc := releasesync.New(st, cfg.DataDir, log)
	releaseSyncSvc.Start(ctx)

	updateCheckSvc := updatecheck.New(st, log)
	updateCheckSvc.Start(ctx)

	cfipsSvc.Start(ctx)

	ipgeoDir := os.Getenv("ZPROXY_IPGEO_DIR")
	if ipgeoDir == "" {
		ipgeoDir = ipgeo.DefaultBundledDir
	}
	ipgeoSvc := ipgeo.Open(ipgeoDir, cfg.DataDir, log)
	defer ipgeoSvc.Close()
	defer bgWg.Wait()
	// 启动后在后台预热 IP 归属地库，避免首个创建/列表请求在请求路径同步解压大文件。
	bgWg.Add(1)
	go func() {
		defer bgWg.Done()
		safego.Run(log, "master.ipgeo_warmup", func() {
			ipgeoSvc.Warmup()
		})
	}()
	bgWg.Add(1)
	go func() {
		defer bgWg.Done()
		// 开启 ipgeo.auto_update 后每周检查一次在线更新
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				safego.Run(log, "master.ipgeo_auto_update", func() {
					if v, err := st.GetSetting(ctx, "ipgeo.auto_update"); err != nil || v != "true" {
						return
					}
					var lastAt int64
					if raw, err := st.GetSetting(ctx, "ipgeo.last_auto_update"); err == nil && raw != "" {
						lastAt, _ = strconv.ParseInt(raw, 10, 64)
					}
					now := store.Now()
					if now-lastAt < 7*86400 {
						return
					}
					done := wd.Begin("ipgeo_update")
					var retErr error
					defer func() { done(retErr) }()
					updCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
					defer cancel()
					info, err := ipgeoSvc.Update(updCtx)
					retErr = err
					if err != nil {
						log.Warn("scheduled ipgeo auto update failed", "err", err)
						return
					}
					_ = st.SetSetting(ctx, "ipgeo.last_auto_update", strconv.FormatInt(now, 10))
					log.Info("scheduled ipgeo auto update completed", "version", info.Version)
				})
			}
		}
	}()

	srv := server.New(&cfg, st, authSvc, h, log,
		server.WithBackup(backupSvc),
		server.WithIPGeo(ipgeoSvc),
		server.WithCerts(certSvc),
		server.WithPlans(planSvc),
		server.WithAlerts(alertSvc),
		server.WithRoutingCrypto(routingCrypto),
		server.WithGeoService(geoSvc),
		server.WithReleaseSync(releaseSyncSvc),
		server.WithUpdateCheck(updateCheckSvc),
		server.WithCFIPs(cfipsSvc),
		server.WithErrorCollector(errCol),
		server.WithWatchdog(wd),
		server.WithLogLevelVar(logLevel),
	)
	err = srv.Run(ctx)
	stop()
	return err
}

func resolveVersionIssues(ctx context.Context, st *store.Store, log *slog.Logger) {
	if n, err := st.OpsRepository().AutoResolveOldVersionErrors(ctx, strings.TrimSpace(buildinfo.Version)); err != nil {
		log.Warn("resolve old version issues failed", "err", err)
	} else if n > 0 {
		log.Info("resolved old version issues", "count", n)
	}
}

func runDailyCleanup(ctx context.Context, st *store.Store, log *slog.Logger) {
	done := watchdog.Begin("daily_cleanup")
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	defer func() { done(firstErr) }()
	now := store.Now()
	loc := st.LoadTimezone(ctx)
	retCfg := st.LoadTrafficRetention(ctx)
	hourlyCutoff := now - int64(retCfg.HourlyKeepDays)*86400
	dailyCutoff := now - int64(retCfg.DailyKeepDays)*86400
	ipDailyCutoff := now - int64(retCfg.UserIPDailyKeepDays)*86400
	dailyDayStrCutoff := time.Unix(dailyCutoff, 0).In(loc).Format("2006-01-02")
	if cres, err := st.CleanupTrafficDimensions(ctx, hourlyCutoff, dailyCutoff, ipDailyCutoff, dailyDayStrCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old traffic dimensions failed", "err", err)
	} else if cres.TrafficHourly+cres.ForwardTrafficHourly+cres.TrafficPeakHourly+cres.NodePeakHourly+cres.TrafficDaily+cres.NodeTrafficDaily+cres.OutboundTrafficDaily+cres.UserIPDaily > 0 {
		log.Info("cleaned old traffic rows",
			"traffic_hourly", cres.TrafficHourly,
			"forward_traffic_hourly", cres.ForwardTrafficHourly,
			"traffic_peak_hourly", cres.TrafficPeakHourly,
			"node_peak_hourly", cres.NodePeakHourly,
			"traffic_daily", cres.TrafficDaily,
			"node_traffic_daily", cres.NodeTrafficDaily,
			"outbound_traffic_daily", cres.OutboundTrafficDaily,
			"user_ip_daily", cres.UserIPDaily,
		)
	}
	keepDays := 7
	if rawDays, err := st.GetSetting(ctx, "access_log_keep_days"); err == nil && rawDays != "" {
		if d, err := strconv.Atoi(rawDays); err == nil && d > 0 {
			keepDays = d
		}
	}
	connLogCutoff := now - int64(keepDays)*86400
	if n, err := st.CleanupOldForwardConnLogs(ctx, connLogCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old forward_conn_logs failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old forward_conn_logs rows", "count", n)
	}
	probeCutoff := now - 30*86400
	if n, err := st.CleanupOldProbeResults(ctx, probeCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old probe_results failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old probe_results rows", "count", n)
	}
	eventsKeepDays := 90
	if rawDays, err := st.GetSetting(ctx, "events_retention_days"); err == nil && rawDays != "" {
		if d, err := strconv.Atoi(rawDays); err == nil && d > 0 {
			eventsKeepDays = d
		}
	}
	eventsCutoff := now - int64(eventsKeepDays)*86400
	if n, err := st.OpsRepository().CleanupOldEvents(ctx, eventsCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old events failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old events rows", "count", n)
	}
	if n, err := st.PruneExpiredSubIPBans(ctx, now); err != nil {
		recordErr(err)
		log.Warn("prune expired sub_ip_bans failed", "err", err)
	} else if n > 0 {
		log.Info("pruned expired sub_ip_bans rows", "count", n)
	}
	subFetchIPCutoff := now - int64(store.SubFetchIPRetentionDays)*86400
	if n, err := st.CleanupOldSubFetchIPs(ctx, subFetchIPCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old sub_fetch_ips failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old sub_fetch_ips rows", "count", n)
	}
	alertCutoff := now - 45*86400
	if n, err := st.OpsRepository().CleanupOldAlertDeliveries(ctx, alertCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old alert_deliveries failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old alert_deliveries rows", "count", n)
	}
	histRet := st.LoadHistoryRetention(ctx)
	histCutoff := now - int64(histRet.MaxDays)*86400
	if n, err := st.CleanupConfigHistory(ctx, histCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old config_history failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old config_history rows", "count", n)
	}
	auditKeepDays := 180
	if rawDays, err := st.GetSetting(ctx, "audit_log_keep_days"); err == nil && rawDays != "" {
		if d, err := strconv.Atoi(rawDays); err == nil && d > 0 {
			auditKeepDays = d
		}
	}
	if n, err := st.OpsRepository().CleanupOldAuditLogs(ctx, now-int64(auditKeepDays)*86400); err != nil {
		recordErr(err)
		log.Warn("cleanup old audit_logs failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old audit_logs rows", "count", n)
	}
	if n, err := st.CleanupExpiredUserBatchRequests(ctx, now); err != nil {
		recordErr(err)
		log.Warn("cleanup expired user_batch_requests failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned expired user_batch_requests rows", "count", n)
	}
	if n, err := st.CleanupOldAgentUpgrades(ctx, now-180*86400); err != nil {
		recordErr(err)
		log.Warn("cleanup old agent_upgrades failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old agent_upgrades rows", "count", n)
	}
	if n, err := st.CleanupOldNodeQuotaPeriods(ctx, now-730*86400); err != nil {
		recordErr(err)
		log.Warn("cleanup old node_quota_periods failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old node_quota_periods rows", "count", n)
	}
	if n, err := st.CleanupOldUserPlanUsage(ctx, now-730*86400); err != nil {
		recordErr(err)
		log.Warn("cleanup old user_plan_usage failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old user_plan_usage rows", "count", n)
	}
	bucketCutoff := now - int64(store.BillingBucketRetentionDays)*86400
	if n, err := st.CleanupOldUserPlanUsageBuckets(ctx, bucketCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old user_plan_usage_buckets failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old user_plan_usage_buckets rows", "count", n)
	}
	if n, err := st.CleanupOldPlanTermsHistory(ctx, bucketCutoff); err != nil {
		log.Warn("cleanup old plan terms history failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old plan terms history rows", "count", n)
	}
	if err := st.DeleteExpiredUserSessions(ctx, now); err != nil {
		recordErr(err)
		log.Warn("cleanup expired user_sessions failed", "err", err)
	}
	autoIPBlockCutoff := now - int64(store.IPBlockAutoRetentionDays)*86400
	if n, err := st.CleanupExpiredAutoIPBlocks(ctx, autoIPBlockCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup expired auto ip_blocks failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned expired auto ip_blocks rows", "count", n)
	}
	knownIPCutoff := now - int64(store.KnownClientIPRetentionDays)*86400
	if n, err := st.CleanupOldKnownClientIPs(ctx, knownIPCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old known_client_ips failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old known_client_ips rows", "count", n)
	}
	candidateCutoff := now - int64(store.IPBlockCandidateRetentionDays)*86400
	if n, err := st.CleanupOldIPBlockCandidates(ctx, candidateCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old ip_block_candidates failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old ip_block_candidates rows", "count", n)
	}
	resolveVersionIssues(ctx, st, log)
	if autoResolveDays := st.LoadErrorLogAutoResolveDays(ctx); autoResolveDays > 0 {
		resolveCutoff := now - int64(autoResolveDays)*86400
		if n, err := st.OpsRepository().AutoResolveStaleErrorLogs(ctx, resolveCutoff); err != nil {
			recordErr(err)
			log.Warn("auto resolve stale error_logs failed", "days", autoResolveDays, "err", err)
		} else if n > 0 {
			log.Info("auto resolved stale error_logs rows", "days", autoResolveDays, "count", n)
		}
	}
	errLogCutoff := now - int64(store.ErrorLogRetentionDays)*86400
	if n, err := st.OpsRepository().CleanupErrorLogs(ctx, errLogCutoff, store.ErrorLogMaxRows); err != nil {
		recordErr(err)
		log.Warn("cleanup old error_logs failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old error_logs rows", "count", n)
	}
	scopeCutoff := now - int64(store.NodeScopeRetentionDays)*86400
	if n, err := st.CleanupOldNodeIssuedScopes(ctx, scopeCutoff); err != nil {
		recordErr(err)
		log.Warn("cleanup old node_issued_scopes failed", "err", err)
	} else if n > 0 {
		log.Info("cleaned old node_issued_scopes rows", "count", n)
	}
	st.ShrinkMemory(ctx)
}
