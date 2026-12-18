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
	"runtime"
	"strconv"
	"sync"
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
	"zproxy/internal/agent/sysinfo"
	"zproxy/internal/agent/traffic"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/buildinfo"
	"zproxy/internal/core"
	_ "zproxy/internal/core/proto/all"
	"zproxy/internal/core/stats"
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
	clearMaintenance := flag.Bool("clear-maintenance", false, "校验正式二进制可运行后退出升级维护模式")
	forceFlag := flag.Bool("force", false, "与 -clear-maintenance 联用：存在未完成 journal 时先归档再清除维护标记")
	preserveUpgradeOutbox := flag.Bool("preserve-upgrade-outbox", false, "重装清理 state.json 前将未 ACK 的升级终态待报转存至 outbox.json")
	dataDirFlag := flag.String("data-dir", "", "与离线维护子命令联用时显式指定 data_dir（默认读取配置文件）")
	portGuardOff := flag.Bool("portguard-off", false, "本机急救：立即关闭端口防护、删除 nftables 表并标记 off_local")
	cleanupSnellRoutes := flag.Bool("cleanup-snell-routes", false, "按持久化所有权标记精确清理 Snell UDP TPROXY 策略路由（供卸载脚本调用）")
	inspectSpool := flag.Bool("inspect-spool", false, "离线检查当前 traffic-spool 队列状态（未确认批次数、溢出分段与水位）")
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
	if *clearMaintenance {
		if err := runClearMaintenance(resolvedCfg, *forceFlag); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-agent clear-maintenance:", err)
			os.Exit(1)
		}
		return
	}
	if *preserveUpgradeOutbox {
		if err := runPreserveUpgradeOutbox(resolvedCfg, *dataDirFlag); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-agent preserve-upgrade-outbox:", err)
			os.Exit(1)
		}
		return
	}
	if *cleanupSnellRoutes {
		if err := runCleanupSnellRoutes(resolvedCfg, *dataDirFlag); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-agent cleanup-snell-routes:", err)
			os.Exit(1)
		}
		return
	}
	if *inspectSpool {
		if err := runInspectSpool(resolvedCfg); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-agent inspect-spool:", err)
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

// resolvePendingTrafficPath 严格加载配置文件解析流量待报路径；配置错误直接返回（R4-M03，不静默回退默认目录）。
func resolvePendingTrafficPath(cfgPath string) (string, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return "", fmt.Errorf("load config %s: %w", cfgPath, err)
	}
	if cfg.DataDir == "" {
		return "", fmt.Errorf("config %s has empty data_dir", cfgPath)
	}
	return cfg.PendingTrafficPath(), nil
}

// runInspectSpool 纯只读离线检查当前 traffic-spool 队列状态（N15 / R4-M03：绝不写盘、不改名、不删除任何文件）。
func runInspectSpool(cfgPath string) error {
	pendingPath, err := resolvePendingTrafficPath(cfgPath)
	if err != nil {
		return err
	}
	info, err := traffic.InspectSpoolReadOnly(pendingPath)
	if err != nil {
		return err
	}
	if info.LiveLockHolder != "" {
		return fmt.Errorf("zproxy-agent is still running (active lock held: %s); stop the service before inspecting offline", info.LiveLockHolder)
	}
	fmt.Printf("spool_dir=%s\nactive_files=%d\nhandoff_files=%d\nspill_segments=%d\nin_memory_batches=%d\nspill_batches=%d\ntotal_batches=%d\nlast_seq=%d\nhas_pending=%v\n",
		info.SpoolDir, info.ActiveFiles, info.HandoffFiles, info.SpillSegments,
		info.InMemoryBatches, info.SpillBatches, info.TotalBatches,
		info.LastSeq, info.TotalBatches > 0)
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

func runPreserveUpgradeOutbox(cfgPath, explicitDataDir string) error {
	dataDir := explicitDataDir
	if dataDir == "" {
		dataDir = "/var/lib/zproxy-agent"
		if cfg, err := config.Load(cfgPath); err == nil && cfg.DataDir != "" {
			dataDir = cfg.DataDir
		}
	}
	preserved, err := upgrade.PreservePendingDeliveryToOutbox(dataDir)
	if err != nil {
		return err
	}
	if preserved {
		fmt.Printf("zproxy-agent: preserved pending upgrade delivery to outbox in %s\n", dataDir)
	}
	return nil
}

func runCleanupSnellRoutes(cfgPath, explicitDataDir string) error {
	dataDir := explicitDataDir
	if dataDir == "" {
		dataDir = "/var/lib/zproxy-agent"
		if cfg, err := config.Load(cfgPath); err == nil && cfg.DataDir != "" {
			dataDir = cfg.DataDir
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return snell.CleanupOwnedTProxyRoutesFromMarker(ctx, dataDir, slog.Default())
}

func runClearMaintenance(cfgPath string, force bool) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	exe, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	res, err := upgrade.ClearMaintenanceState(context.Background(), cfg.DataDir, exe, force)
	if err != nil {
		return err
	}
	if !res.Existed {
		fmt.Println("zproxy-agent: not in maintenance mode")
		return nil
	}
	fmt.Printf("zproxy-agent: maintenance mode cleared (bin=%s version=%s sha256=%s",
		res.VerifiedBinPath, res.VerifiedVersion, res.VerifiedBinarySHA)
	if res.ArchivedJournal != "" {
		fmt.Printf(" archived_journal=%s", res.ArchivedJournal)
	}
	fmt.Println(")")
	return nil
}

func isRestartSupervisedEnv() bool {
	return os.Getenv("ZPROXY_OPENRC") == "1" || os.Getenv("ZPROXY_PROCD") == "1"
}

func runCheckRollback(cfgPath string) error {
	// OpenRC supervise-daemon 与 OpenWrt procd 崩溃拉起不执行 init 脚本预检查，而手动 restart 会执行；
	// 因此 ZPROXY_OPENRC=1 / ZPROXY_PROCD=1 时回滚逻辑改为在进程启动早期自检（见 run()），-check-rollback 直接跳过防止手动重启误回滚。
	if isRestartSupervisedEnv() {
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
		// N10：无法确定安装/回滚状态时写入维护模式标记（保留现场 journal 与 state 供人工诊断），
		// 使 systemd 随后拉起主进程进入只诊断、不代理、不升级的维护模式，避免节点永久起不来。
		ms := upgrade.MaintenanceState{
			Reason:      "check_rollback_failed",
			Detail:      err.Error(),
			BinPath:     exe,
			PrevBinPath: exe + ".prev",
		}
		if saveErr := upgrade.SaveMaintenanceState(cfg.DataDir, ms); saveErr != nil {
			return fmt.Errorf("check-rollback failed (%w) and save maintenance state failed (%v)", err, saveErr)
		}
		fmt.Fprintf(os.Stderr, "zproxy-agent: check-rollback entered maintenance mode: %v\n", err)
		return nil
	}
	if rolled {
		cleanupRollbackNFTTables()
		fmt.Fprintf(os.Stderr, "zproxy-agent: rolled back from %s to %s (%s)\n", st.TargetVersion, st.PrevVersion, st.Message)
	}
	return nil
}

func run(cfgPath string) error {
	processStartAt := time.Now()
	selfBinarySHA, _ := upgrade.RunningBinarySHA256()

	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if ms, inMaint, merr := upgrade.LoadMaintenanceState(cfg.DataDir); merr != nil {
		return runMaintenanceMode(cfg, upgrade.MaintenanceState{
			Reason: "load_maintenance_state_failed",
			Detail: merr.Error(),
		})
	} else if inMaint {
		return runMaintenanceMode(cfg, ms)
	}

	if isRestartSupervisedEnv() {
		exe, _ := os.Executable()
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		rolled, st, rbErr := upgrade.CheckOpenRCStartupRollback(cfg.DataDir, exe, time.Now(), confirmWindow(), upgrade.DefaultOpenRCCrashThreshold)
		if rbErr != nil {
			reason := "openrc_startup_rollback_failed"
			if os.Getenv("ZPROXY_PROCD") == "1" {
				reason = "procd_startup_rollback_failed"
			}
			ms := upgrade.MaintenanceState{
				Reason:      reason,
				Detail:      rbErr.Error(),
				BinPath:     exe,
				PrevBinPath: exe + ".prev",
			}
			_ = upgrade.SaveMaintenanceState(cfg.DataDir, ms)
			return runMaintenanceMode(cfg, ms)
		}
		if rolled {
			cleanupRollbackNFTTables()
			return fmt.Errorf("rolled back from %s to %s (%s); exiting for service manager respawn", st.TargetVersion, st.PrevVersion, st.Message)
		}
	} else {
		if rec, jerr := upgrade.RecoverInstallJournal(cfg.DataDir); jerr != nil {
			ms := upgrade.MaintenanceState{
				Reason: "recover_install_journal_failed",
				Detail: jerr.Error(),
			}
			_ = upgrade.SaveMaintenanceState(cfg.DataDir, ms)
			return runMaintenanceMode(cfg, ms)
		} else if rec.Found {
			fmt.Fprintf(os.Stderr, "zproxy-agent: recovered install journal (action=%s)\n", rec.Action)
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
	al.SetLogger(log)
	al.StartCleanup(ctx)
	defer al.Close()
	mgr.SetAccessLogger(al)
	mgr.SetConnLimits(cfg.MaxGlobalConns, cfg.MaxPerUserConns)
	mgr.SetFDStore(fdStore)
	snellBins, snellReady := resolveSnellBins(&cfg, log)
	mgr.SetSnellBinPaths(snellBins)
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

	rep := openTrafficReporter(cfg.PendingTrafficPath(), log)
	defer func() {
		if err := rep.Close(); err != nil {
			log.Warn("close traffic reporter failed", "err", err)
		}
	}()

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

	var preHandoffMu sync.Mutex
	var preHandoffPath string
	netSampler := sysinfo.NewSampler()
	snapshotAll := func() ([]stats.Item, []wire.ForwardTraffic, []wire.ConnEvent, uint64, []wire.OutboundTraffic, []wire.RuleHit, []wire.NetCounterSnapshot) {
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
		var netSnaps []wire.NetCounterSnapshot
		if rx, tx, ok := netSampler.ReadNetTotals(); ok && (rx > 0 || tx > 0) {
			netSnaps = []wire.NetCounterSnapshot{{Time: time.Now().Unix(), RxTotal: rx, TxTotal: tx}}
		}
		return snap, fwdSnap, connEvs, dropped, outSnap, hitSnap, netSnaps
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
			PrepareTrafficSwitchover: func() error {
				// R5-13：先封账既有未确认队列（<1ms）；预封账失败必须阻断切换，避免未持久在途流量丢失或重复。
				hp, err := rep.SealPreSwitchover()
				if err != nil {
					log.Error("seal pre-switchover traffic handoff failed; aborting switchover", "err", err)
					return err
				}
				preHandoffMu.Lock()
				preHandoffPath = hp
				preHandoffMu.Unlock()
				return nil
			},
			PrepareSwitchover: mgr.PrepareSwitchover,
			RecoverSwitchover: func(rctx context.Context) {
				mgr.RecoverSwitchover(rctx)
				preHandoffMu.Lock()
				hp := preHandoffPath
				preHandoffPath = ""
				preHandoffMu.Unlock()
				if hp != "" {
					if err := rep.RecoverPreSwitchover(hp); err != nil {
						log.Warn("recover pre-switchover traffic handoff failed", "path", hp, "err", err)
					}
				}
			},
			ExportListeners: mgr.ExportListeners,
			StopAccepting: func() {
				// FA-A-H03：进入不可逆交接点立即标记 exitedViaUpgrade，避免排空期收到 SIGTERM 或 FlushTraffic 失败时误调 mgr.Close() 删掉新进程的 inet zproxy 表。
				exitedViaUpgrade.Store(true)
				mgr.StopAccepting()
			},
			ActiveConns:  func() int { return mgr.Tracker().Count() },
			DrainTracker: mgr.Tracker(),
			FlushTraffic: func() error {
				snap, fwdSnap, connEvs, dropped, outSnap, hitSnap, netSnaps := snapshotAll()
				if _, err := rep.SealDrainHandoff(snap, fwdSnap, connEvs, dropped, outSnap, hitSnap, netSnaps); err != nil {
					log.Error("seal drain traffic handoff failed", "err", err)
					return err
				}
				return nil
			},
		},
	})

	caps := []string{wire.CapOutboundSendThroughDual, wire.CapAccessRuleDomainRegex, wire.CapForwardSendThrough, wire.CapRelayPathProbe, wire.CapPortCheck, wire.CapTCPDialProbe}
	if snellReady {
		caps = append(caps, wire.CapSnell)
		if runtime.GOOS == "linux" {
			caps = append(caps, wire.CapSnellLiveTargets)
		}
		if tcpOK, udpOK := snell.ProbeSnellSniffCapabilities(log); tcpOK {
			caps = append(caps, wire.CapSnellSniff)
			if udpOK {
				caps = append(caps, wire.CapSnellSniffUDP)
			}
		}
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

	// R2-08：仅允许匹配当前升级任务（upgrade_id + 运行二进制摘要/版本 + 新进程代次）的新进程，
	// 在从本次安装/就绪时间起算满观察期后确认升级并上报 confirmed；旧进程绝不得确认。
	go runUpgradeConfirmLoop(
		ctx,
		cfg.DataDir,
		upgrade.ConfirmIdentity{
			IsUpgradeChild: upgrade.IsUpgradeChild(),
			UpgradeID:      upgrade.UpgradeChildID(),
			Generation:     upgrade.UpgradeChildGeneration(),
			Version:        buildinfo.Version,
			BinarySHA256:   selfBinarySHA,
			ProcessStartAt: processStartAt,
		},
		confirmWindow(),
		func(st upgrade.State) {
			c.FlushUpgradeOutbox()
		},
		log,
	)

	if err := c.Run(ctx); err != nil {
		return err
	}
	log.Info("zproxy-agent stopped")
	return nil
}

// runMaintenanceMode 在安装或回滚状态不确定时运行受限诊断模式（N10）：
// 不启动任何代理入站/转发/nftables、不执行确认循环、不接收任何升级指令，
// 仅保留日志与只读诊断连接供管理员排障，同时通知 systemd READY=1 防止服务无限崩溃重启。
func runMaintenanceMode(cfg config.Config, ms upgrade.MaintenanceState) error {
	log, _, logFanout, closer := logx.NewControlled(cfg.Log)
	defer closer.Close()
	logRep := logreport.New(logreport.DefaultMaxEntries)
	logFanout.Add(logRep.Handler())
	log.Error("zproxy-agent entered upgrade maintenance mode: proxy services and upgrades disabled until operator resolves disk state",
		"reason", ms.Reason,
		"detail", ms.Detail,
		"bin_path", ms.BinPath,
		"prev_bin_path", ms.PrevBinPath,
		"journal_path", ms.JournalPath)

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := upgrade.Notify("READY=1"); err != nil {
		log.Warn("sd_notify READY=1 failed in maintenance mode", "err", err)
	}

	c := client.New(&cfg, log,
		client.WithLogReporter(logRep),
		client.WithLogPathResolver(func(source string) string {
			if source == "agent" {
				return cfg.Log.File
			}
			return ""
		}),
	)
	if err := c.Run(sigCtx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// runUpgradeConfirmLoop 严格按进程身份与安装就绪时间执行升级观察期确认（R2-08）。
func runUpgradeConfirmLoop(
	ctx context.Context,
	dataDir string,
	baseID upgrade.ConfirmIdentity,
	window time.Duration,
	onConfirmed func(upgrade.State),
	log *slog.Logger,
) {
	if window <= 0 {
		window = upgrade.DefaultConfirmWindow
	}
	if log == nil {
		log = slog.Default()
	}
	// 平滑切换子进程在 READY 后，父进程需短暂写盘 state.json；轮询等待最多 60s。
	waitStateDeadline := time.Now().Add(60 * time.Second)
	for {
		st, ok, err := upgrade.LoadState(dataDir)
		if err != nil {
			log.Warn("load upgrade state for confirmation failed", "err", err)
			return
		}
		if !ok || st.Phase != upgrade.PhaseUnconfirmed {
			if baseID.IsUpgradeChild && time.Now().Before(waitStateDeadline) {
				timer := time.NewTimer(200 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
					continue
				}
			}
			return
		}

		id := baseID
		id.Now = time.Now()
		id.Window = window
		eligible, remaining := upgrade.EvaluateConfirm(st, id)
		if !eligible {
			if baseID.IsUpgradeChild && time.Now().Before(waitStateDeadline) {
				timer := time.NewTimer(200 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
					continue
				}
			}
			log.Debug("skipping upgrade confirmation: process identity does not match unconfirmed state",
				"state_upgrade_id", st.UpgradeID, "state_target", st.TargetVersion, "self_version", baseID.Version)
			return
		}
		if remaining > 0 {
			timer := time.NewTimer(remaining)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				continue
			}
		}

		confirmedSt, confirmed, err := upgrade.ConfirmWithIdentity(dataDir, id)
		if err != nil {
			log.Error("confirm upgrade state failed; will retry",
				"upgrade_id", st.UpgradeID, "task_uid", st.TaskUID, "target_version", st.TargetVersion, "err", err)
			retryWait := 2 * time.Second
			timer := time.NewTimer(retryWait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				continue
			}
		}
		log.Debug("upgrade confirmation window elapsed", "confirmed", confirmed, "upgrade_id", confirmedSt.UpgradeID)
		if confirmed && onConfirmed != nil {
			onConfirmed(confirmedSt)
		}
		return
	}
}

// openTrafficReporter 初始化流量 Reporter，严格区分文件损坏（隔离坏文件并重开）与临时 I/O 错误（保留路径降级自愈，M30）。
func openTrafficReporter(pendingPath string, log *slog.Logger) *traffic.Reporter {
	for attempt := 0; attempt < 8; attempt++ {
		rep, err := traffic.NewReporter(pendingPath, traffic.WithLogger(log))
		if err == nil {
			return rep
		}
		var ce *traffic.CorruptSpoolError
		if errors.As(err, &ce) && ce.Path != "" {
			corruptPath := fmt.Sprintf("%s.corrupt.%d", ce.Path, time.Now().UnixNano())
			if rerr := os.Rename(ce.Path, corruptPath); rerr != nil {
				log.Error("traffic spool corrupt and quarantine rename failed; entering recoverable degraded mode",
					"path", ce.Path, "err", err, "rename_err", rerr)
				return traffic.NewDegradedReporter(pendingPath, err, traffic.WithLogger(log))
			}
			log.Error("traffic spool corrupt; quarantined file and retrying initialization",
				"path", ce.Path, "backup", corruptPath, "err", err)
			continue
		}
		// 非损坏错误（如 EACCES / ENOSPC / EIO）：不改名原文件，不退化为无路径内存模式，保留路径自动恢复。
		log.Error("load traffic spool failed with transient I/O error; entering recoverable degraded mode",
			"path", pendingPath, "err", err)
		return traffic.NewDegradedReporter(pendingPath, err, traffic.WithLogger(log))
	}
	err := errors.New("too many corrupt traffic spool files")
	log.Error("initialize traffic reporter exhausted retries; entering recoverable degraded mode", "err", err)
	return traffic.NewDegradedReporter(pendingPath, err, traffic.WithLogger(log))
}

func isExecutableFile(path string) bool {
	if path == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}

var (
	openwrtReleasePath = "/etc/openwrt_release"
	snellAvailableFn   = bundled.Available
	extractSnellFn     = bundled.Extract
	extractGlibcFn     = bundled.ExtractGlibc
	glibcAvailableFn   = bundled.GlibcAvailable
)

func isOpenWrtHost() bool {
	if os.Getenv("ZPROXY_PROCD") == "1" {
		return true
	}
	if openwrtReleasePath != "" {
		if _, err := os.Stat(openwrtReleasePath); err == nil {
			return true
		}
	}
	return false
}

func deriveGlibcBaseDir(extractDir string) string {
	if extractDir == "" {
		return "/usr/local/lib/zproxy-agent/glibc"
	}
	clean := filepath.Clean(extractDir)
	parent := filepath.Dir(clean)
	if parent == "" || parent == "." || parent == "/" {
		return "/usr/local/lib/zproxy-agent/glibc"
	}
	return filepath.Join(parent, "glibc")
}

// resolveSnellBins 解析 Snell v5/v6 可执行文件路径及 OpenWrt 最小 glibc 运行时：
//  1. 优先使用配置里显式填写且存在可执行的路径（兼容旧 --with-snell 安装与 e2e mock）。
//  2. 缺失任一版本且内置包可用时，原子释放到 snell_extract_dir（默认 /usr/local/lib/zproxy-agent/snell）。
//  3. 在 OpenWrt（musl libc）上额外释放最小 glibc 运行时（<parent>/glibc/<hash>/），通过 ld-linux --library-path 启动 Snell；
//     若运行时不可用或释放失败（如无内置包/磁盘错误），记录告警并禁用 Snell（不上报 snell.v1）。
//  4. 释放失败只记录警告日志，不影响其他协议正常启动。
func resolveSnellBins(cfg *config.Config, log *slog.Logger) (bins snell.BinPaths, ready bool) {
	v5 := cfg.SnellServerV5Path
	if v5 == "" {
		v5 = cfg.SnellBin
	}
	v6 := cfg.SnellServerV6Path

	v5OK := isExecutableFile(v5)
	v6OK := isExecutableFile(v6)
	usedExplicit := v5OK || v6OK

	extractDir := cfg.SnellExtractDir
	if extractDir == "" {
		extractDir = "/usr/local/lib/zproxy-agent/snell"
	}

	if (!v5OK || !v6OK) && snellAvailableFn() {
		ev5, ev6, err := extractSnellFn(extractDir)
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

	if !v5OK && !v6OK {
		return snell.BinPaths{}, false
	}

	bins = snell.BinPaths{V5: v5, V6: v6}
	if isOpenWrtHost() && !usedExplicit {
		if !glibcAvailableFn() {
			log.Warn("snell disabled on OpenWrt: bundled glibc runtime not available in this build")
			return snell.BinPaths{}, false
		}
		glibcDir := deriveGlibcBaseDir(extractDir)
		loader, libDir, err := extractGlibcFn(glibcDir)
		if err != nil {
			log.Warn("snell disabled on OpenWrt: extract bundled glibc runtime failed", "dir", glibcDir, "err", err)
			return snell.BinPaths{}, false
		}
		if isExecutableFile(loader) && !snell.CanAuditUIDExec(loader) && snell.DeriveAuditBinDir(extractDir) == snell.DeriveAuditBinDir("") {
			alt, e := snell.AuditRuntimeRoot(cfg.DataDir)
			if e == nil {
				var altLoader, altLib string
				altLoader, altLib, e = extractGlibcFn(alt)
				if e == nil && snell.CanAuditUIDExec(altLoader) {
					loader, libDir = altLoader, altLib
				}
			}
			if e != nil {
				log.Warn("Snell audit loader fallback unavailable", "err", e)
			}
		}
		bins.GlibcLoader = loader
		bins.GlibcLibDir = libDir
		log.Info("using bundled glibc runtime for snell-server on OpenWrt", "loader", loader, "lib_dir", libDir)
	}

	return bins, true
}
