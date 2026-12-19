package certs_test

import (
	"context"
	"log/slog"
	"testing"
	"time"
	. "zproxy/internal/master/certs"

	"zproxy/internal/master/store"
	"zproxy/internal/watchdog"
)

func TestCertRenewInitialCheckRecordedInWatchdog(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/certs_wd.db")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	wd := watchdog.New("master", slog.Default())
	watchdog.SetDefault(wd)
	wd.Register("cert_renew", "证书续期", 12*time.Hour, 30*time.Minute)

	svc := NewService(st, t.TempDir(), slog.Default())
	// 复现 Start() 启动 2 分钟后首次检查的包装逻辑，确认 watchdog 记入运行次数
	done := watchdog.Begin("cert_renew")
	svc.CheckRenewals(ctx)
	done(nil)

	var found bool
	for _, ts := range wd.Snapshot() {
		if ts.Name == "cert_renew" {
			found = true
			if ts.RunCount < 1 || ts.LastSuccessAt == 0 {
				t.Fatalf("expected cert_renew watchdog RunCount>=1 and LastSuccessAt>0, got %+v", ts)
			}
		}
	}
	if !found {
		t.Fatalf("cert_renew task not found in watchdog snapshot")
	}
}
