package backup

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
)

type captureBackupAlertEmitter struct {
	mu     sync.Mutex
	events []alerts.Event
	ctxErr []error
}

func (e *captureBackupAlertEmitter) Emit(ctx context.Context, ev alerts.Event) {
	e.mu.Lock()
	e.events = append(e.events, ev)
	e.ctxErr = append(e.ctxErr, ctx.Err())
	e.mu.Unlock()
}

func TestBM10_FinishUploadResultExpiredCtxStillEmitsAlert(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dataDir, "backup-bm10.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	svc := NewService(st, dataDir, slog.New(slog.NewTextHandler(io.Discard, nil)))

	spy := &captureBackupAlertEmitter{}
	alerts.SetDefault(spy)
	defer alerts.SetDefault(nil)

	expiredCtx, cancel := context.WithCancel(ctx)
	cancel()

	_, _ = svc.finishUploadResult(expiredCtx, RemoteUploadResult{File: "zproxy-20261212.zpb"}, context.DeadlineExceeded, "webdav")

	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.events) != 1 || spy.events[0].Type != alerts.EventBackupUploadFailed {
		t.Fatalf("expected 1 backup_upload_failed alert, got %+v", spy.events)
	}
	if spy.ctxErr[0] != nil {
		t.Fatalf("expected live ctx for alerts.Emit, got ctx.Err()=%v", spy.ctxErr[0])
	}
}

func TestBL02_RestoreFromRemotePassphraseOverride(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dataDir, "backup-bl02.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	hitRemote := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitRemote = true
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	svc := NewService(st, dataDir, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 先保存合法配置，再将库中已保存的加密口令置空（模拟 secret.key 变更导致旧口令无法解密）
	if err := svc.SaveRemoteSettings(ctx, RemoteSettings{
		Enabled:        true,
		Type:           RemoteTypeWebDAV,
		Endpoint:       srv.URL,
		AccessKey:      "u",
		SecretKey:      "p",
		Passphrase:     "initial-passphrase-1234",
		Keep:           3,
		AllowPrivateIP: true,
	}); err != nil {
		t.Fatalf("SaveRemoteSettings: %v", err)
	}
	if err := st.SetSetting(ctx, SettingRemotePassphraseEnc, ""); err != nil {
		t.Fatalf("clear passphrase enc: %v", err)
	}

	_, err = svc.RestoreFromRemote(ctx, "zproxy-20261212-000000.db.gz.zenc", "manual-override-passphrase-2026")
	if err == nil {
		t.Fatal("expected 404 error from mock remote")
	}
	if !hitRemote {
		t.Fatalf("expected RestoreFromRemote with passphraseOverride to pass Validate(true) and reach remote store, got early error: %v", err)
	}
	if strings.Contains(err.Error(), "口令") {
		t.Fatalf("unexpected passphrase validation error: %v", err)
	}
}
