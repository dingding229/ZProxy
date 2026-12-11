package server

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

func TestM5ServerShutdownBoundedBgWait(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+t.TempDir()+"\n"), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load cfg: %v", err)
	}

	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	defer h.Close()

	srv := New(&cfg, st, authSvc, h, log)
	srv.bgShutdownTimeout = 150 * time.Millisecond

	// 模拟一个卡死的后台协程（忽略 ctx 取消）
	unblock := make(chan struct{})
	defer close(unblock)
	srv.bgWg.Add(1)
	go func() {
		defer srv.bgWg.Done()
		<-unblock
	}()

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- srv.Run(runCtx)
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned unexpected error: %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("Server.Run hung waiting on stuck bgWg goroutine instead of timing out")
	}

	if !strings.Contains(logBuf.String(), "level=ERROR") {
		t.Fatalf("expected ERROR log on bgWg shutdown timeout, got logs:\n%s", logBuf.String())
	}
}
