package ops_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/master/alerts"
	. "zproxy/internal/master/mod/ops"
	"zproxy/internal/master/store"
)

func TestAlertSSRFBlockedAndSanitizeError(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Default client (no WithHTTPClient override) must block loopback/127.0.0.1.
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	svc := alerts.NewService(st, dir, nil, WithSyncDispatch(true), WithRetryBaseDelay(0))
	enabled := true
	ch, err := svc.CreateChannel(ctx, ChannelInput{
		Name:    "loopback-wh",
		Type:    store.AlertChannelWebhook,
		Enabled: &enabled,
		Config:  json.RawMessage(`{"url":"` + srv.URL + `"}`),
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}
	res, err := svc.TestChannel(ctx, ch.ID)
	if err != nil {
		t.Fatalf("test channel: %v", err)
	}
	if res.OK {
		t.Fatalf("expected loopback webhook to be blocked by SSRF protection")
	}

	sanitized := SanitizeErrorForTest(errors.New("Post https://user:secretpass@hooks.example.com/notify?token=abc123: dial failed"), "tok1")
	if strings.Contains(sanitized, "secretpass") || strings.Contains(sanitized, "abc123") {
		t.Fatalf("sanitizeError leaked credentials/query: %q", sanitized)
	}
}

func TestAlertRetryCancelledImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			cancel()
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	svc, st, _ := newTestService(t, WithRetryBaseDelay(10*time.Second))
	enabled := true
	chView, err := svc.CreateChannel(context.Background(), ChannelInput{
		Name:    "retry-wh",
		Type:    store.AlertChannelWebhook,
		Enabled: &enabled,
		Config:  json.RawMessage(`{"url":"` + srv.URL + `"}`),
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}
	ch, err := st.OpsRepository().GetAlertChannel(context.Background(), chView.ID)
	if err != nil {
		t.Fatalf("get channel: %v", err)
	}

	start := time.Now()
	status, attempts, _ := DeliverForTest(svc, ctx, ch, Event{Type: EventNodeOffline}, "k", time.Now().Unix(), 3)
	elapsed := time.Since(start)
	if status != store.AlertDeliveryFailed || attempts != 1 {
		t.Fatalf("expected failed after 1 attempt on cancel, got status=%s attempts=%d", status, attempts)
	}
	t.Logf("deliverWithRetry cancel elapsed=%v", elapsed)
	if elapsed > 5*time.Second {
		t.Fatalf("deliverWithRetry did not abort promptly on ctx cancel: elapsed=%v", elapsed)
	}
}

func TestAlertReloadKeyCache(t *testing.T) {
	ctx := context.Background()
	svc, _, dir := newTestService(t)
	enc1, err := EncryptForTest(svc, "hello")
	if err != nil {
		t.Fatalf("encrypt1: %v", err)
	}
	// Replace secret.key on disk and call ReloadKeyCache; decryption with old ciphertext must now fail.
	keyPath := filepath.Join(dir, "secret.key")
	newKey := strings.Repeat("b", 64)
	if err := os.WriteFile(keyPath, []byte(newKey), 0o600); err != nil {
		t.Fatalf("overwrite secret.key: %v", err)
	}
	svc.ReloadKeyCache()
	if _, err := DecryptForTest(svc, enc1); err == nil {
		t.Fatalf("expected decrypt to fail after secret.key changed and ReloadKeyCache called")
	}
	_ = ctx
}

func TestAlertTelegramPartialRetryNoDuplicate(t *testing.T) {
	ctx := context.Background()
	var (
		mu       sync.Mutex
		attempts = map[string]int{}
	)
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID string `json:"chat_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		attempts[body.ChatID]++
		cnt := attempts[body.ChatID]
		mu.Unlock()
		if body.ChatID == "2002" && cnt == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	svc, st, _ := newTestService(t, WithRetryBaseDelay(1*time.Millisecond))
	enabled := true
	chView, err := svc.CreateChannel(ctx, ChannelInput{
		Name:    "tg-partial",
		Type:    store.AlertChannelTelegram,
		Enabled: &enabled,
		Config:  json.RawMessage(`{"chat_id":"1001,2002","api_base_url":"` + tgSrv.URL + `"}`),
		Secret:  "tok123",
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}
	ch, _ := st.OpsRepository().GetAlertChannel(ctx, chView.ID)
	status, att, _ := DeliverForTest(svc, ctx, ch, Event{Type: EventNodeOffline}, "k", time.Now().Unix(), 2)
	if status != store.AlertDeliverySent || att != 2 {
		t.Fatalf("expected sent on attempt 2, got status=%s attempts=%d", status, att)
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts["1001"] != 1 || attempts["2002"] != 2 {
		t.Fatalf("expected chat 1001 sent once and 2002 sent twice, got %v", attempts)
	}
}
