// zproxy-master：ZProxy 主控。
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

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

	h := hub.New(st, log)
	defer h.Close()

	return server.New(&cfg, st, authSvc, h, log).Run(ctx)
}
