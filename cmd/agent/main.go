// zproxy-agent：ZProxy 被控端，运行自研代理内核并与主控保持长连接。
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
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
	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/traffic"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/buildinfo"
	"zproxy/internal/core"
	_ "zproxy/internal/core/proto/all"
	"zproxy/internal/logx"
	"zproxy/internal/wire"
)

func main() {
	cfgPath := flag.String("c", "/etc/zproxy-agent/config.yaml", "配置文件路径")
	showVersion := flag.Bool("version", false, "打印版本")
	checkRollback := flag.Bool("check-rollback", false, "启动前检查未确认升级并在崩溃时回滚到 .prev")
	flag.Parse()

	if *showVersion {
		fmt.Println(buildinfo.String())
		return
	}
	if *checkRollback {
		if err := runCheckRollback(*cfgPath); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-agent check-rollback:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(*cfgPath); err != nil {
		fmt.Fprintln(os.Stderr, "zproxy-agent:", err)
		os.Exit(1)
	}
}

func confirmWindow() time.Duration {
	if raw := os.Getenv("ZPROXY_UPGRADE_CONFIRM_SEC"); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			return time.Duration(sec) * time.Second
		}
	}
	return upgrade.DefaultConfirmWindow
}

func runCheckRollback(cfgPath string) error {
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
		fmt.Fprintf(os.Stderr, "zproxy-agent: rolled back from %s to %s (%s)\n", st.TargetVersion, st.PrevVersion, st.Message)
	}
	return nil
}

func run(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	log, closer := logx.New(cfg.Log)
	defer closer.Close()
	log.Info("starting zproxy-agent",
		"version", buildinfo.String(),
		"protocol_version", wire.ProtocolVersion,
		"protocols", core.Protocols(),
		"master", cfg.MasterURL,
		"upgrade_child", upgrade.IsUpgradeChild())

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancelRun := context.WithCancel(sigCtx)
	defer cancelRun()

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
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
	v5Bin := cfg.SnellServerV5Path
	if v5Bin == "" {
		v5Bin = cfg.SnellBin
	}
	mgr.SetSnellBins(v5Bin, cfg.SnellServerV6Path)

	var exitedViaUpgrade atomic.Bool
	defer func() {
		if exitedViaUpgrade.Load() {
			mgr.CloseAfterUpgrade()
		} else {
			mgr.Close()
		}
	}()

	if err := mgr.LoadApplied(ctx); err != nil {
		log.Warn("load applied config failed", "err", err)
	}

	if !upgrade.IsUpgradeChild() {
		if err := upgrade.Notify("READY=1"); err != nil {
			log.Warn("sd_notify READY=1 failed", "err", err)
		}
	}

	// 启动后稳定运行满观察期（默认 5 分钟）后，确认最近一次升级成功，后续崩溃不再回滚。
	go func() {
		timer := time.NewTimer(confirmWindow())
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := upgrade.Confirm(cfg.DataDir); err != nil {
				log.Warn("confirm upgrade state failed", "err", err)
			} else {
				log.Debug("upgrade confirmation window elapsed")
			}
		}
	}()

	rep, err := traffic.NewReporter(cfg.PendingTrafficPath())
	if err != nil {
		log.Warn("load pending traffic failed", "err", err)
		rep, _ = traffic.NewReporter("")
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

	c := client.New(&cfg, log,
		client.WithManager(mgr),
		client.WithTrafficReporter(rep),
		client.WithUpgrader(upgrader),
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
	if err := c.Run(ctx); err != nil {
		return err
	}
	log.Info("zproxy-agent stopped")
	return nil
}
