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
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

const defaultConfigPath = "/etc/zproxy/config.yaml"

func main() {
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

	authSvc := auth.NewService(st, &cfg, log)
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

	h := hub.New(st, log, hubOpts...)
	defer h.Close()

	return server.New(&cfg, st, authSvc, h, log).Run(ctx)
}
