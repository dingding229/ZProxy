package logx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type secretStringer struct{ val string }

func (s secretStringer) String() string { return s.val }

func TestReplaceAttrAndRedactString(t *testing.T) {
	var buf bytes.Buffer
	log := NewWithWriter(Config{Level: "debug", Format: FormatJSON}, &buf)

	u, _ := url.Parse("http://proxyuser:proxypass@10.0.0.1:8080/path?X-Amz-Signature=amzsig123&sig=mysig456&key=mykey789&signature=fullsig")

	log.Error("request failed",
		"token", "tok-super-secret",
		"password", "hunter2",
		"passwd", "p@ss",
		"secret", "s3cr3t",
		"psk", "snell-psk-123",
		"private_key", "priv-key-abc",
		"authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
		"cookie", "zproxy_session=abcdef",
		"uuid", "123e4567-e89b-12d3-a456-426614174000",
		"url", "https://panel.example.com/sub/my-sub-token-999?token=qtok&foo=bar",
		"proxy_url", u,
		"proxy_val", *u,
		"tg_err", errors.New(`Post "https://api.telegram.org/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage": timeout`),
		"str_slice", []string{"ok", "http://u1:p1@host:8080", "Bearer slice-bearer-val"},
		"str_map", map[string]string{"password": "map-pass", "url": "https://x/sub/map-sub-tok"},
		"any_map", map[string]any{"secret": "anymap-sec", "note": "uuid=123e4567-e89b-12d3-a456-426614174000"},
		"raw_bytes", []byte("Authorization: Bearer raw-bytes-tok"),
		"stringer", secretStringer{val: "https://api.telegram.org/bot987654321:XYZ_secret_bot_token/getMe"},
		"err", errors.New("dial failed: Authorization: Bearer raw-bearer-token /sub/err-sub-tok uuid=123e4567-e89b-12d3-a456-426614174000"),
	)

	out := buf.String()
	forbidden := []string{
		"tok-super-secret",
		"hunter2",
		"p@ss",
		"s3cr3t",
		"snell-psk-123",
		"priv-key-abc",
		"eyJhbGciOiJIUzI1NiJ9",
		"zproxy_session=abcdef",
		"123e4567-e89b-12d3-a456-426614174000",
		"my-sub-token-999",
		"qtok",
		"raw-bearer-token",
		"err-sub-tok",
		"proxyuser",
		"proxypass",
		"amzsig123",
		"mysig456",
		"mykey789",
		"fullsig",
		"AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",
		"slice-bearer-val",
		"map-pass",
		"map-sub-tok",
		"anymap-sec",
		"raw-bytes-tok",
		"XYZ_secret_bot_token",
	}
	for _, s := range forbidden {
		if strings.Contains(out, s) {
			t.Errorf("log output leaked sensitive value %q: %s", s, out)
		}
	}

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("unmarshal log json: %v", err)
	}
	for _, k := range []string{"token", "password", "passwd", "secret", "psk", "private_key", "authorization", "cookie", "uuid"} {
		if rec[k] != "***" {
			t.Errorf("key %q = %v, want ***", k, rec[k])
		}
	}
	if !strings.Contains(rec["url"].(string), "/sub/***") || !strings.Contains(rec["url"].(string), "token=***") || !strings.Contains(rec["url"].(string), "foo=bar") {
		t.Errorf("unexpected redacted url: %v", rec["url"])
	}
	if !strings.Contains(rec["tg_err"].(string), "/bot***/sendMessage") {
		t.Errorf("telegram bot token not properly redacted: %v", rec["tg_err"])
	}
}

func TestRedactPEMPrivateKey(t *testing.T) {
	in := "bad key: -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n-----END PRIVATE KEY----- end"
	got := RedactString(in)
	if strings.Contains(got, "MIIEvQIBADANBgkqhkiG") || strings.Contains(got, "BEGIN PRIVATE KEY") {
		t.Fatalf("PEM private key not redacted: %s", got)
	}
}

func TestDynamicFanoutOrderAndCaching(t *testing.T) {
	var buf bytes.Buffer
	df := NewDynamicFanout(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	// 先 WithAttrs("a", 1)，再 WithGroup("g")，再 WithAttrs("b", 2)
	// 按 slog 语义："a" 应在顶层，"b" 应在 "g" 组内！
	child := slog.New(df).With("a", 1).WithGroup("g").With("b", 2)
	child.Info("hello", "c", 3)

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rec["a"] != float64(1) {
		t.Fatalf("expected top-level a=1, got %v (full=%s)", rec["a"], buf.String())
	}
	g, ok := rec["g"].(map[string]any)
	if !ok || g["b"] != float64(2) || g["c"] != float64(3) {
		t.Fatalf("expected group g={b:2, c:3}, got %v (full=%s)", rec["g"], buf.String())
	}

	// 动态新增第二个 handler 后缓存应自动失效并生效
	var buf2 bytes.Buffer
	df.Add(slog.NewJSONHandler(&buf2, &slog.HandlerOptions{Level: slog.LevelInfo}))
	child.Info("second")
	if !strings.Contains(buf2.String(), `"second"`) || !strings.Contains(buf2.String(), `"a":1`) {
		t.Fatalf("added handler missed cached child record: %s", buf2.String())
	}
}

func TestNewMasterCreatesFileAndPermissions(t *testing.T) {
	dir := t.TempDir()
	logger, lv, df, closer := NewMaster(Config{Level: "info"}, dir)
	defer closer.Close()

	var captured []string
	var mu sync.Mutex
	df.Add(&captureHandler{
		fn: func(r slog.Record) {
			mu.Lock()
			captured = append(captured, r.Message)
			mu.Unlock()
		},
	})

	logger.Info("hello master", "token", "secret-val")
	logger.Debug("hidden debug")
	lv.Set(slog.LevelDebug)
	logger.Debug("visible debug")

	logDir := filepath.Join(dir, "logs")
	logFile := filepath.Join(logDir, "master.log")

	di, err := os.Stat(logDir)
	if err != nil {
		t.Fatalf("stat log dir: %v", err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("log dir perm = %o, want 0700", di.Mode().Perm())
	}

	fi, err := os.Stat(logFile)
	if err != nil {
		t.Fatalf("stat log file: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("log file perm = %o, want 0600", fi.Mode().Perm())
	}

	b, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read master.log: %v", err)
	}
	content := string(b)
	if !strings.Contains(content, "hello master") || !strings.Contains(content, "visible debug") {
		t.Errorf("expected messages not found in master.log: %s", content)
	}
	if strings.Contains(content, "hidden debug") {
		t.Errorf("debug message should not have been logged at info level: %s", content)
	}
	if strings.Contains(content, "secret-val") {
		t.Errorf("token leaked in master.log: %s", content)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 3 {
		t.Errorf("dynamic fanout captured %d records, want 3 (captureHandler accepts all levels)", len(captured))
	}
}

func TestNewMasterUnwritablePathFallback(t *testing.T) {
	f := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	logger, _, _, closer := NewMaster(Config{Level: "info"}, f)
	defer closer.Close()
	logger.Info("still works")
}

func BenchmarkRedactStringNormal(b *testing.B) {
	msg := "http request completed successfully in 12.4ms for node jp-tokyo-01"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = RedactString(msg)
	}
}

func BenchmarkRedactStringWithAddr(b *testing.B) {
	msg := "dial tcp 10.0.0.1:443 -> 192.168.1.2:8443 ok"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = RedactString(msg)
	}
}

func BenchmarkDynamicFanoutChildDisabled(b *testing.B) {
	df := NewDynamicFanout(slog.NewJSONHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo}))
	h := df.WithAttrs([]slog.Attr{slog.String("component", "agent")}).WithGroup("g")
	ctx := context.Background()
	rec := slog.NewRecord(time.Now(), slog.LevelDebug, "debug msg", 0)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if h.Enabled(ctx, slog.LevelDebug) {
			_ = h.Handle(ctx, rec)
		}
	}
}

type captureHandler struct {
	fn func(slog.Record)
}

func (c *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (c *captureHandler) Handle(_ context.Context, r slog.Record) error {
	c.fn(r)
	return nil
}
func (c *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *captureHandler) WithGroup(string) slog.Handler      { return c }
