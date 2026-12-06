// zproxy-agent：ZProxy 被控端，运行自研代理内核并与主控保持长连接。
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"zproxy/internal/agent/client"
	"zproxy/internal/agent/config"
	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/traffic"
	"zproxy/internal/buildinfo"
	"zproxy/internal/core"
	_ "zproxy/internal/core/proto/all"
	"zproxy/internal/logx"
	"zproxy/internal/wire"
)

func main() {
	cfgPath := flag.String("c", "/etc/zproxy-agent/config.yaml", "配置文件路径")
	showVersion := flag.Bool("version", false, "打印版本")
	flag.Parse()

	if *showVersion {
		fmt.Println(buildinfo.String())
		return
	}
	if err := run(*cfgPath); err != nil {
		fmt.Fprintln(os.Stderr, "zproxy-agent:", err)
		os.Exit(1)
	}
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
		"master", cfg.MasterURL)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}

	mgr := manager.New(cfg.DataDir, log)
	defer mgr.Close()
	if err := mgr.LoadApplied(ctx); err != nil {
		log.Warn("load applied config failed", "err", err)
	}

	rep, err := traffic.NewReporter(cfg.PendingTrafficPath())
	if err != nil {
		log.Warn("load pending traffic failed", "err", err)
		rep, _ = traffic.NewReporter("")
	}

	c := client.New(&cfg, log, client.WithManager(mgr), client.WithTrafficReporter(rep))
	if err := c.Run(ctx); err != nil {
		return err
	}
	log.Info("zproxy-agent stopped")
	return nil
}
