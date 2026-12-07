// zproxy-master：ZProxy 主控。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"zproxy/internal/buildinfo"
	"zproxy/internal/logx"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/certs"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/routing"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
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
		fs := flag.NewFlagSet("reset-admin", flag.ExitOnError)
		cfgPath := fs.String("c", defaultConfigPath, "配置文件路径")
		_ = fs.Parse(os.Args[2:])
		if err := runResetAdmin(*cfgPath); err != nil {
			fmt.Fprintln(os.Stderr, "zproxy-master reset-admin:", err)
			os.Exit(1)
		}
		return
	}

	cfgPath := flag.String("c", defaultConfigPath, "配置文件路径")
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

func runAdminSubcommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing subcommand (supported: reset-totp, unlock)")
	}
	switch args[0] {
	case "reset-totp":
		fs := flag.NewFlagSet("admin reset-totp", flag.ContinueOnError)
		cfgPath := fs.String("c", defaultConfigPath, "配置文件路径")
		username := fs.String("username", "", "管理员用户名")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *username == "" {
			return fmt.Errorf("--username is required")
		}
		return runResetAdminTOTP(*cfgPath, *username)
	case "unlock":
		fs := flag.NewFlagSet("admin unlock", flag.ContinueOnError)
		cfgPath := fs.String("c", defaultConfigPath, "配置文件路径")
		username := fs.String("username", "", "管理员用户名")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *username == "" {
			return fmt.Errorf("--username is required")
		}
		return runUnlockAdmin(*cfgPath, *username)
	default:
		return fmt.Errorf("unknown subcommand %q (supported: reset-totp, unlock)", args[0])
	}
}

func runUnlockAdmin(cfgPath, username string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()

	if err := auth.UnlockAdmin(ctx, st, username); err != nil {
		return err
	}
	fmt.Printf("admin %q has been unlocked\n", username)
	return nil
}

func runResetAdminTOTP(cfgPath, username string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()

	if err := auth.ResetAdminTOTP(ctx, st, username); err != nil {
		return err
	}
	fmt.Printf("TOTP has been disabled for admin %q\n", username)
	return nil
}

func runResetAdmin(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()

	pass, err := auth.ResetAdminPassword(ctx, st)
	if err != nil {
		return err
	}
	fmt.Printf("admin password has been reset to: %s\n", pass)
	return nil
}

func run(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	log, closer := logx.New(cfg.Log)
	defer closer.Close()
	log.Info("starting zproxy-master", "version", buildinfo.String(), "config", cfgPath)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()

	if err := auth.EnsureInitAdmin(ctx, st, log); err != nil {
		return err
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

	authSvc := auth.NewService(st, &cfg, log)
	authSvc.RegisterKeyMismatchHook(certSvc.HandleKeyMismatch)
	authSvc.RegisterKeyMismatchHook(routingCrypto.HandleKeyMismatch)
	if _, err := authSvc.CheckSecretKey(ctx); err != nil {
		return err
	}
	authSvc.StartSessionCleanup(ctx)

	// 每天清理 30 天前的 traffic_hourly
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cutoff := store.Now() - 30*86400
				if n, err := st.CleanupOldHourlyTraffic(ctx, cutoff); err != nil {
					log.Warn("cleanup old traffic_hourly failed", "err", err)
				} else if n > 0 {
					log.Info("cleaned old traffic_hourly rows", "count", n)
				}
				fwdTrafficCutoff := store.Now() - 90*86400
				if n, err := st.CleanupOldForwardHourlyTraffic(ctx, fwdTrafficCutoff); err != nil {
					log.Warn("cleanup old forward_traffic_hourly failed", "err", err)
				} else if n > 0 {
					log.Info("cleaned old forward_traffic_hourly rows", "count", n)
				}
				keepDays := 7
				if rawDays, err := st.GetSetting(ctx, "access_log_keep_days"); err == nil && rawDays != "" {
					if d, err := strconv.Atoi(rawDays); err == nil && d > 0 {
						keepDays = d
					}
				}
				connLogCutoff := store.Now() - int64(keepDays)*86400
				if n, err := st.CleanupOldForwardConnLogs(ctx, connLogCutoff); err != nil {
					log.Warn("cleanup old forward_conn_logs failed", "err", err)
				} else if n > 0 {
					log.Info("cleaned old forward_conn_logs rows", "count", n)
				}
				probeCutoff := store.Now() - 30*86400
				if n, err := st.CleanupOldProbeResults(ctx, probeCutoff); err != nil {
					log.Warn("cleanup old probe_results failed", "err", err)
				} else if n > 0 {
					log.Info("cleaned old probe_results rows", "count", n)
				}
			}
		}
	}()

	// 若数据库 settings 中保存了 trusted_proxies，与启动配置合并生效
	if rawTP, err := st.GetSetting(ctx, "trusted_proxies"); err == nil && rawTP != "" {
		var saved []string
		if err := json.Unmarshal([]byte(rawTP), &saved); err == nil && len(saved) > 0 {
			if err := cfg.AddTrustedProxies(saved); err != nil {
				log.Warn("load saved trusted_proxies failed", "err", err)
			}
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

	hubOpts = append(hubOpts, hub.WithCertResolver(certSvc), hub.WithOutboundDecryptor(routingCrypto))
	h := hub.New(st, log, hubOpts...)
	defer h.Close()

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

	backupSvc := backup.NewService(st, cfg.DataDir, log, backup.WithOnRestored(func() {
		h.KickAll()
		authSvc.OnDatabaseRestored(ctx)
	}))
	backupSvc.Start(ctx)

	ipgeoDir := os.Getenv("ZPROXY_IPGEO_DIR")
	if ipgeoDir == "" {
		ipgeoDir = ipgeo.DefaultBundledDir
	}
	ipgeoSvc := ipgeo.Open(ipgeoDir, cfg.DataDir, log)
	defer ipgeoSvc.Close()
	go func() {
		// 开启 ipgeo.auto_update 后每周检查一次在线更新
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if v, err := st.GetSetting(ctx, "ipgeo.auto_update"); err != nil || v != "true" {
					continue
				}
				var lastAt int64
				if raw, err := st.GetSetting(ctx, "ipgeo.last_auto_update"); err == nil && raw != "" {
					lastAt, _ = strconv.ParseInt(raw, 10, 64)
				}
				now := store.Now()
				if now-lastAt < 7*86400 {
					continue
				}
				updCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
				info, err := ipgeoSvc.Update(updCtx)
				cancel()
				if err != nil {
					log.Warn("scheduled ipgeo auto update failed", "err", err)
					continue
				}
				_ = st.SetSetting(ctx, "ipgeo.last_auto_update", strconv.FormatInt(now, 10))
				log.Info("scheduled ipgeo auto update completed", "version", info.Version)
			}
		}
	}()

	return server.New(&cfg, st, authSvc, h, log,
		server.WithBackup(backupSvc),
		server.WithIPGeo(ipgeoSvc),
		server.WithCerts(certSvc),
		server.WithRoutingCrypto(routingCrypto),
		server.WithGeoService(geoSvc),
	).Run(ctx)
}
