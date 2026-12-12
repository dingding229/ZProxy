// zproxy-agent：ZProxy 被控端，运行自研代理内核并与主控保持长连接。
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"zproxy/internal/agent/accesslog"
	"zproxy/internal/agent/client"
	"zproxy/internal/agent/config"
	"zproxy/internal/agent/logreport"
	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/nft"
	"zproxy/internal/agent/snell"
	"zproxy/internal/agent/snell/bundled"
	"zproxy/internal/agent/traffic"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/buildinfo"
	"zproxy/internal/core"
	_ "zproxy/internal/core/proto/all"
	"zproxy/internal/logx"
	"zproxy/internal/pprofutil"
	"zproxy/internal/runtimeutil"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

func main() {
	cfgPath := flag.String("c", "/etc/zproxy-agent/config.yaml", "配置文件路径")
	cfgPathLong := flag.String("config", "", "配置文件路径（-c 的别名）")
	showVersion := flag.Bool("version", false, "打印版本")
	checkRollback := flag.Bool("check-rollback", false, "启动前检查未确认升级并在崩溃时回滚到 .prev")
	portGuardOff := flag.Bool("portguard-off", false, "本机急救：立即关闭端口防护、删除 nftables 表并标记 off_local")
	flag.Parse()

	resolvedCfg := *cfgPath
	if *cfgPathLong != "" {
		resolvedCfg = *cfgPathLong
	}

	if *showVersion {
		fmt.Println(buildinfo.String())
		return
	}
	if *portGuardOff {
		if err := runPortGuardOff(resolvedCfg); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-agent portguard-off:", err)
			os.Exit(1)
		}
		return
	}
	if *checkRollback {
		if err := runCheckRollback(resolvedCfg); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-agent check-rollback:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(resolvedCfg); err != nil {
		fmt.Fprintln(os.Stderr, "zproxy-agent:", err)
		os.Exit(1)
	}
}

func runPortGuardOff(cfgPath string) error {
	// 1. 先直接删除内核 inet zproxy_portguard 表，立即恢复全部端口放行（不依赖主控或配置完整）
	delCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	delErr := nft.DeletePortGuardTable(delCtx)
	cancel()
	if delErr != nil && !errors.Is(delErr, nft.ErrUnavailable) {
		fmt.Fprintf(os.Stderr, "zproxy-agent: warning: delete portguard nft table: %v\n", delErr)
	}

	// 2. 原子落盘 off_local（运行中的 Agent 会在 ≤2 秒内轮询到并同步状态）
	dataDir := "/var/lib/zproxy-agent"
	if cfg, err := config.Load(cfgPath); err == nil && cfg.DataDir != "" {
		dataDir = cfg.DataDir
	}
	if err := manager.WritePortGuardOffLocal(dataDir); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "zproxy-agent: portguard disabled locally (off_local written to %s)\n", dataDir)
	return nil
}

func confirmWindow() time.Duration {
	if raw := os.Getenv("ZPROXY_UPGRADE_CONFIRM_SEC"); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			return time.Duration(sec) * time.Second
		}
	}
	return upgrade.DefaultConfirmWindow
}

func cleanupRollbackNFTTables() {
	// 崩溃回滚到 .prev 时，旧版本可能不认识这些表；优先删 portguard 且各自使用独立 3s 超时避免大表拖超时。
	for _, item := range []struct {
		name string
		fn   func(context.Context) error
	}{
		{"portguard", nft.DeletePortGuardTable},
		{"ipblock", nft.DeleteIPBlockTable},
		{"iplist", nft.DeleteIPListTable},
	} {
		delCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		delErr := item.fn(delCtx)
		cancel()
		if delErr != nil && !errors.Is(delErr, nft.ErrUnavailable) && !errors.Is(delErr, nft.ErrNoPermission) {
			fmt.Fprintf(os.Stderr, "zproxy-agent: cleanup %s nft table on rollback: %v\n", item.name, delErr)
		}
	}
}

func runCheckRollback(cfgPath string) error {
	// OpenRC 下 supervise-daemon 崩溃拉起不执行 start_pre()，而手动 rc-service restart 会执行 start_pre()；
	// 因此 ZPROXY_OPENRC=1 时回滚逻辑改为在进程启动早期自检（见 run()），-check-rollback 直接跳过防止手动重启误回滚。
	if os.Getenv("ZPROXY_OPENRC") == "1" {
		return nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	exe, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	rolled, st, err := upgrade.CheckRollback(cfg.DataDir, exe, time.Now(), confirmWindow())
	if err != nil {
		return err
	}
	if rolled {
		cleanupRollbackNFTTables()
		fmt.Fprintf(os.Stderr, "zproxy-agent: rolled back from %s to %s (%s)\n", st.TargetVersion, st.PrevVersion, st.Message)
	}
	return nil
}

func run(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if os.Getenv("ZPROXY_OPENRC") == "1" {
		exe, _ := os.Executable()
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		rolled, st, rbErr := upgrade.CheckOpenRCStartupRollback(cfg.DataDir, exe, time.Now(), confirmWindow(), upgrade.DefaultOpenRCCrashThreshold)
		if rbErr != nil {
			fmt.Fprintf(os.Stderr, "zproxy-agent: openrc startup rollback check: %v\n", rbErr)
		}
		if rolled {
			cleanupRollbackNFTTables()
			return fmt.Errorf("rolled back from %s to %s (%s); exiting for supervise-daemon respawn", st.TargetVersion, st.PrevVersion, st.Message)
		}
	}
	log, _, logFanout, closer := logx.NewControlled(cfg.Log)
	defer closer.Close()
	logRep := logreport.New(logreport.DefaultMaxEntries)
	logFanout.Add(logRep.Handler())
	log.Info("starting zproxy-agent",
		"version", buildinfo.String(),
		"protocol_version", wire.ProtocolVersion,
		"protocols", core.Protocols(),
		"master", cfg.MasterURL,
		"upgrade_child", upgrade.IsUpgradeChild())
	runtimeutil.ConfigureMemoryLimit(log)

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancelRun := context.WithCancel(sigCtx)
	defer cancelRun()
	pprofutil.Start(ctx, log)

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}

	wd := watchdog.New(filepath.Join(cfg.DataDir, "logs"), log)
	wd.Register("agent_heartbeat", "节点心跳", 15*time.Second, 2*time.Minute)
	wd.Register("agent_traffic", "流量上报", 30*time.Second, 2*time.Minute)
	wd.Register("agent_config_apply", "配置应用", 0, 2*time.Minute)
	wd.Register("agent_policy_apply", "策略应用", 0, 2*time.Minute)
	watchdog.SetDefault(wd)
	defer watchdog.SetDefault(nil)
	wd.Start(ctx)
	defer wd.Stop()

	if testErr := os.Getenv("ZPROXY_AGENT_TEST_ERROR"); testErr != "" {
		log.Error(testErr, "component", "agent.selftest")
	}

	fdStore, err := upgrade.LoadInheritedFDs()
	if err != nil {
		log.Warn("load inherited fds failed", "err", err)
	}

	mgr := manager.New(cfg.DataDir, log)
	mgr.Stats().StartPeakSampler(ctx)
	al := accesslog.New(cfg.AccessLogDir)
	al.StartCleanup(ctx)
	defer al.Close()
	mgr.SetAccessLogger(al)
	mgr.SetConnLimits(cfg.MaxGlobalConns, cfg.MaxPerUserConns)
	mgr.SetFDStore(fdStore)
	v5Bin, v6Bin, snellReady := resolveSnellBins(&cfg, log)
	mgr.SetSnellBins(v5Bin, v6Bin)
	mgr.SetSnellAuditBinDir(snell.DeriveAuditBinDir(cfg.SnellExtractDir))

	var exitedViaUpgrade atomic.Bool
	defer func() {
		if exitedViaUpgrade.Load() {
			mgr.CloseAfterUpgrade()
		} else {
			mgr.Close()
		}
	}()

	var ipListHTTP *http.Client
	if cfg.InsecureSkipVerify {
		ipListHTTP = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
			},
		}
	}
	mgr.SetIPListDownloadConfig(cfg.MasterURL, cfg.Token, ipListHTTP)

	if err := mgr.LoadIPBlocks(); err != nil {
		log.Warn("load persisted ip blocks failed", "err", err)
	}
	if err := mgr.LoadIPLists(); err != nil {
		log.Warn("load persisted ip lists failed", "err", err)
	}
	if err := mgr.LoadPortGuard(); err != nil {
		log.Warn("load persisted portguard state failed", "err", err)
	}
	if err := mgr.LoadApplied(ctx); err != nil {
		log.Warn("load applied config failed", "err", err)
	}
	// 启动时无论 applied.json 是否存在或名单是否为空，均执行一次 nft 同步，幂等清理可能残留的旧表。
	mgr.SyncIPBlockNFT(ctx)
	mgr.SyncIPListNFT(ctx)
	mgr.SyncPortGuardNFT(ctx)

	if !upgrade.IsUpgradeChild() {
		if err := upgrade.Notify("READY=1"); err != nil {
			log.Warn("sd_notify READY=1 failed", "err", err)
		}
	}

	rep, err := traffic.NewReporter(cfg.PendingTrafficPath())
	if err != nil {
		corruptPath := fmt.Sprintf("%s.corrupt.%d", cfg.PendingTrafficPath(), time.Now().Unix())
		if rerr := os.Rename(cfg.PendingTrafficPath(), corruptPath); rerr != nil {
			log.Warn("load pending traffic failed and backup rename failed", "err", err, "rename_err", rerr)
			rep, _ = traffic.NewReporter("")
		} else {
			log.Warn("load pending traffic failed; moved corrupt file aside and reinitialized", "err", err, "backup", corruptPath)
			rep, err = traffic.NewReporter(cfg.PendingTrafficPath())
			if err != nil {
				log.Warn("reinitialize pending traffic reporter failed", "err", err)
				rep, _ = traffic.NewReporter("")
			}
		}
	}

	var upHTTP *http.Client
	if cfg.InsecureSkipVerify {
		upHTTP = &http.Client{
			Timeout: 5 * time.Minute,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
			},
		}
	}
	drainTimeout := time.Duration(cfg.DrainTimeoutSec) * time.Second
	if drainTimeout <= 0 {
		drainTimeout = 10 * time.Minute
	}

	upgrader := upgrade.NewUpgrader(upgrade.Config{
		MasterURL:      cfg.MasterURL,
		Token:          cfg.Token,
		DataDir:        cfg.DataDir,
		CurrentVersion: buildinfo.Version,
		DrainTimeout:   drainTimeout,
		HTTPClient:     upHTTP,
		Log:            log,
		Hooks: upgrade.Hooks{
			PrepareSwitchover: mgr.PrepareSwitchover,
			RecoverSwitchover: mgr.RecoverSwitchover,
			ExportListeners:   mgr.ExportListeners,
			StopAccepting:     mgr.StopAccepting,
			OnDowngrade:       mgr.CleanupIPBlockNFTForDowngrade,
			ActiveConns:       func() int { return mgr.Tracker().Count() },
			FlushTraffic: func() {
				flushCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				mgr.CollectSnellTraffic(flushCtx)
				cancel()
				snap := mgr.Stats().Snapshot()
				var fwdSnap []wire.ForwardTraffic
				var connEvs []wire.ConnEvent
				var dropped uint64
				if fm := mgr.Forwards(); fm != nil {
					fwdSnap = fm.SnapshotTraffic()
					connEvs, dropped = fm.DrainConnEvents()
				}
				var outSnap []wire.OutboundTraffic
				var hitSnap []wire.RuleHit
				if rt := mgr.Router(); rt != nil {
					outSnap, hitSnap = rt.SnapshotRoutingStats()
				}
				_ = rep.FlushToDiskAll(snap, fwdSnap, connEvs, dropped, outSnap, hitSnap)
			},
		},
	})

	caps := []string{wire.CapRouting, wire.CapAccessAudit, wire.CapShadowTLS, wire.CapDiag, wire.CapAccessStats, wire.CapDecoyV2, wire.CapIPBlock, wire.CapIPList, wire.CapPortGuard, wire.CapLogReport}
	if snellReady {
		caps = append(caps, wire.CapSnell)
	}

	c := client.New(&cfg, log,
		client.WithManager(mgr),
		client.WithCapabilities(caps),
		client.WithTrafficReporter(rep),
		client.WithUpgrader(upgrader),
		client.WithLogReporter(logRep),
		client.WithOnUpgradeExit(func() {
			exitedViaUpgrade.Store(true)
			cancelRun()
		}),
		client.WithLogPathResolver(func(source string) string {
			switch source {
			case "agent":
				return cfg.Log.File
			case "access":
				return al.LatestFile()
			default:
				return ""
			}
		}),
	)

	// 启动后稳定运行满观察期（默认 5 分钟）后，确认最近一次升级成功并上报 confirmed（M19），后续崩溃不再回滚。
	go func() {
		timer := time.NewTimer(confirmWindow())
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if st, confirmed, err := upgrade.ConfirmWithState(cfg.DataDir); err != nil {
				log.Warn("confirm upgrade state failed", "err", err)
			} else {
				log.Debug("upgrade confirmation window elapsed", "confirmed", confirmed, "upgrade_id", st.UpgradeID)
				if confirmed {
					c.ReportUpgradeConfirmed(st.UpgradeID)
				}
				_, _ = upgrade.SelfHealBinary(ctx, upgrade.SelfHealOptions{
					DataDir:        cfg.DataDir,
					CurrentVersion: buildinfo.Version,
					Log:            log,
					Upgrader:       upgrader,
				})
			}
		}
	}()

	if err := c.Run(ctx); err != nil {
		return err
	}
	log.Info("zproxy-agent stopped")
	return nil
}

func isExecutableFile(path string) bool {
	if path == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}

// resolveSnellBins 解析 Snell v5/v6 可执行文件路径：
// 1. 优先使用配置里显式填写且存在可执行的路径（兼容旧 --with-snell 安装与 e2e mock）。
// 2. 缺失任一版本且内置包可用时，原子释放到 snell_extract_dir（默认 /usr/local/lib/zproxy-agent/snell）。
// 3. 释放失败只记录警告日志，不影响其他协议正常启动。
func resolveSnellBins(cfg *config.Config, log *slog.Logger) (v5, v6 string, ready bool) {
	v5 = cfg.SnellServerV5Path
	if v5 == "" {
		v5 = cfg.SnellBin
	}
	v6 = cfg.SnellServerV6Path

	v5OK := isExecutableFile(v5)
	v6OK := isExecutableFile(v6)

	if (!v5OK || !v6OK) && bundled.Available() {
		extractDir := cfg.SnellExtractDir
		if extractDir == "" {
			extractDir = "/usr/local/lib/zproxy-agent/snell"
		}
		ev5, ev6, err := bundled.Extract(extractDir)
		if err != nil {
			log.Warn("extract bundled snell-server failed", "dir", extractDir, "err", err)
		} else {
			if !v5OK {
				v5 = ev5
				v5OK = isExecutableFile(v5)
			}
			if !v6OK {
				v6 = ev6
				v6OK = isExecutableFile(v6)
			}
			log.Info("using bundled snell-server", "v5", v5, "v6", v6)
		}
	}

	return v5, v6, v5OK || v6OK
}
