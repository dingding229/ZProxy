package server

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/logx"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/errlog"
	"zproxy/internal/master/store"
)

func TestDiagnosticsZipRedactsAllSecrets(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 预置密码、令牌、私钥、UUID 到 settings、nodes、users、master.log、error_logs
	secretPass := "SuperSecretPassw0rd999!"
	secretToken := "zproxy-node-plaintext-token-888"
	secretPrivKey := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----"
	secretUUID := "9f8c7b6a-5d4e-4c3b-8a2b-1c2d3e4f5a6b"

	_ = st.SetSetting(ctx, "smtp_password", secretPass)
	_ = st.SetSetting(ctx, "api_token", secretToken)
	_ = st.SetSetting(ctx, "custom_private_key", secretPrivKey)
	_ = st.SetSetting(ctx, "admin_path", "/secret-admin-gate-99")
	_ = st.SetSetting(ctx, "portal_path", "/secret-portal-gate-88")
	_ = st.SetSetting(ctx, "agent_release_proxy", "http://reluser:relpass@10.0.0.9:8080")
	_ = st.SetSetting(ctx, "alert_webhook_url", "https://hooks.example.com/services/T00/B00/XXXX")
	_ = st.SetSetting(ctx, "public_url", "https://panel.example.com/sub/"+secretToken+"?uuid="+secretUUID)

	logDir := filepath.Join(dir, "logs")
	_ = os.MkdirAll(logDir, 0o700)
	_ = os.WriteFile(filepath.Join(logDir, "master.log"), []byte(
		`{"time":"2026-12-12T00:00:00Z","level":"ERROR","msg":"leaked Bearer `+secretToken+` uuid=`+secretUUID+`"}`+"\n",
	), 0o600)

	cfg := config.Default()
	cfg.DataDir = dir
	log := logx.NewWithWriter(logx.Config{Level: "info"}, &bytes.Buffer{})
	col := errlog.New(st)
	col.Record(errlog.Entry{
		Source:  "master",
		Level:   "error",
		Message: "test error with " + secretUUID,
		Detail:  "password=" + secretPass + " " + secretPrivKey,
	})
	_ = col.FlushNow(ctx)

	authSvc := auth.NewService(st, &cfg, log)
	s := New(&cfg, st, authSvc, nil, log, WithErrorCollector(col))

	// 创建管理员与会话 Cookie
	hash, err := auth.HashPassword("test-pass-1234")
	if err != nil {
		t.Fatalf("hash admin password: %v", err)
	}
	admin, err := st.CreateAdmin(ctx, "admin", hash)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/system/diagnostics.zip", nil)
	req = req.WithContext(auth.WithSession(req.Context(), admin, "tokhash"))
	rr := httptest.NewRecorder()

	s.handleDiagnosticsZip(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}

	zr, err := zip.NewReader(bytes.NewReader(rr.Body.Bytes()), int64(rr.Body.Len()))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	seenFiles := make(map[string]bool)
	for _, f := range zr.File {
		seenFiles[f.Name] = true
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		content := string(b)
		for _, secret := range []string{
			secretPass, secretToken, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw", secretUUID,
			"secret-admin-gate-99", "secret-portal-gate-88", "reluser", "relpass", "hooks.example.com/services/T00",
		} {
			if strings.Contains(content, secret) {
				t.Errorf("diagnostics.zip entry %s leaked secret %q", f.Name, secret)
			}
		}
	}
	for _, want := range []string{"runtime.json", "goroutines.txt", "tasks.json", "error_logs.json", "nodes.json", "sqlite.json", "settings.json", "master.log"} {
		if !seenFiles[want] {
			t.Errorf("diagnostics.zip missing expected file %s", want)
		}
	}
}
