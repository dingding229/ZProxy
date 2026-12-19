package ops_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/master/alerts"
	. "zproxy/internal/master/mod/ops"
	"zproxy/internal/master/store"
)

// TestM4OncePerKeyAlertDedupSurvivesRestart 验证一次性告警（用户流量/节点额度/证书到期/套餐到期）
// 以 alert_deliveries(status='sent') 为准去重，重启后不重复发送；发送失败则允许冷却期后重试。
func TestM4OncePerKeyAlertDedupSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "m4.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var failMode atomic.Bool
	var delivered atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		delivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	now := time.Now().UTC().Truncate(time.Second)
	newSvc := func() *Service {
		return alerts.NewService(st, dir, nil,
			WithNow(func() time.Time { return now }),
			WithHTTPClient(ts.Client()),
			WithRetryBaseDelay(0),
			WithSyncDispatch(true),
		)
	}

	svc := newSvc()
	enabled := true
	if _, err := svc.CreateChannel(ctx, ChannelInput{
		Name:    "wh",
		Type:    store.AlertChannelWebhook,
		Enabled: &enabled,
		Config:  json.RawMessage(`{"url":"` + ts.URL + `"}`),
	}); err != nil {
		t.Fatal(err)
	}

	ev := Event{
		Type:     EventUserTraffic,
		Severity: SeverityWarning,
		Subject:  Subject{Kind: "user", ID: "1", Name: "alice"},
		Message:  "80% reached",
		DedupKey: "user_traffic:user:1:up:1:p:100:t:80",
	}

	// 1. 首次发送失败 -> 不算发过；冷却期后允许重试并成功
	failMode.Store(true)
	svc.Emit(ctx, ev)
	if delivered.Load() != 0 {
		t.Fatalf("expected 0 delivered while failing, got %d", delivered.Load())
	}

	failMode.Store(false)
	now = now.Add(31 * time.Minute)
	svc.Emit(ctx, ev)
	if delivered.Load() != 1 {
		t.Fatalf("expected 1 delivered after retry, got %d", delivered.Load())
	}

	// 2. 冷却期过后再触发，以及模拟主控重启新建 Service -> 均不得重复发送
	now = now.Add(2 * time.Hour)
	svc.Emit(ctx, ev)
	svc2 := newSvc()
	svc2.Emit(ctx, ev)
	if delivered.Load() != 1 {
		t.Fatalf("expected still 1 delivered across cooldown & restart, got %d", delivered.Load())
	}

	// 3. 验证证书到期分档（14/7/3/1/0）
	if got := CertExpiringTierForTest(13*86400, 14); got != 14 {
		t.Fatalf("13d -> want tier 14, got %d", got)
	}
	if got := CertExpiringTierForTest(6*86400, 14); got != 7 {
		t.Fatalf("6d -> want tier 7, got %d", got)
	}
	if got := CertExpiringTierForTest(2*86400, 14); got != 3 {
		t.Fatalf("2d -> want tier 3, got %d", got)
	}
	if got := CertExpiringTierForTest(12*3600, 14); got != 1 {
		t.Fatalf("12h -> want tier 1, got %d", got)
	}
	if got := CertExpiringTierForTest(-10, 14); got != 0 {
		t.Fatalf("-10s -> want tier 0, got %d", got)
	}
}
