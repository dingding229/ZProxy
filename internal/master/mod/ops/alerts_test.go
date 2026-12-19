package ops_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/master/alerts"
	. "zproxy/internal/master/mod/ops"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func newTestService(t *testing.T, opts ...Option) (*Service, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	baseOpts := []Option{
		WithSyncDispatch(true),
		WithRetryBaseDelay(1 * time.Millisecond),
		WithHTTPClient(&http.Client{Timeout: DefaultHTTPTimeoutForTest}),
	}
	baseOpts = append(baseOpts, opts...)
	svc := alerts.NewService(st, dir, nil, baseOpts...)
	return svc, st, dir
}

func TestWebhookSignatureAndTelegramMock(t *testing.T) {
	ctx := context.Background()

	var (
		mu          sync.Mutex
		webhookBody []byte
		webhookSig  string
		tgPaths     []string
		tgChatIDs   []string
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		webhookBody = b
		webhookSig = r.Header.Get(SignatureHeader)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		tgPaths = append(tgPaths, r.URL.Path)
		tgChatIDs = append(tgChatIDs, body.ChatID)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	svc, st, _ := newTestService(t)
	enabled := true
	whCh, err := svc.CreateChannel(ctx, ChannelInput{
		Name:    "wh-1",
		Type:    store.AlertChannelWebhook,
		Enabled: &enabled,
		Config:  json.RawMessage(`{"url":"` + whSrv.URL + `"}`),
		Secret:  "my-webhook-secret",
	})
	if err != nil {
		t.Fatalf("create webhook channel: %v", err)
	}
	if !whCh.HasSecret || whCh.SecretMasked != "***" {
		t.Fatalf("expected masked secret, got has=%v masked=%q", whCh.HasSecret, whCh.SecretMasked)
	}

	tgCh, err := svc.CreateChannel(ctx, ChannelInput{
		Name:    "tg-1",
		Type:    store.AlertChannelTelegram,
		Enabled: &enabled,
		Config:  json.RawMessage(`{"chat_id":"1001,1002","api_base_url":"` + tgSrv.URL + `"}`),
		Secret:  "123456:ABC-SECRET",
	})
	if err != nil {
		t.Fatalf("create telegram channel: %v", err)
	}
	if !tgCh.HasSecret || tgCh.SecretMasked != "***" {
		t.Fatalf("expected masked telegram secret")
	}

	svc.Emit(ctx, Event{
		Type:     EventConfigApplyFailed,
		Severity: SeverityCritical,
		Subject:  Subject{Kind: "node", ID: "1", Name: "hk-1"},
		Message:  "apply failed",
		Fields:   map[string]string{"revision": "5"},
	})

	mu.Lock()
	defer mu.Unlock()
	if len(webhookBody) == 0 {
		t.Fatalf("expected webhook delivery")
	}
	wantSig := SignWebhookPayload("my-webhook-secret", webhookBody)
	if webhookSig != wantSig {
		t.Fatalf("signature mismatch: got %q want %q", webhookSig, wantSig)
	}
	var payload WebhookPayload
	if err := json.Unmarshal(webhookBody, &payload); err != nil {
		t.Fatalf("unmarshal webhook payload: %v", err)
	}
	if payload.Event != EventConfigApplyFailed || payload.Subject.Name != "hk-1" {
		t.Fatalf("unexpected webhook payload: %+v", payload)
	}
	if len(tgChatIDs) != 2 || tgChatIDs[0] != "1001" || tgChatIDs[1] != "1002" {
		t.Fatalf("unexpected telegram chat_ids: %v", tgChatIDs)
	}
	if !strings.Contains(tgPaths[0], "/bot123456:ABC-SECRET/sendMessage") {
		t.Fatalf("unexpected telegram path: %s", tgPaths[0])
	}

	deliveries, total, err := st.OpsRepository().ListAlertDeliveries(ctx, store.AlertDeliveryFilter{})
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	if total != 2 || len(deliveries) != 2 {
		t.Fatalf("expected 2 deliveries, got total=%d len=%d", total, len(deliveries))
	}
}

func TestDeduplicationRecoveryAndRetries(t *testing.T) {
	ctx := context.Background()
	cur := time.Unix(1700000000, 0)
	nowFn := func() time.Time { return cur }

	var attempts atomic.Int32
	var failUntil atomic.Int32
	failUntil.Store(2) // 前 2 次失败，第 3 次成功

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n <= failUntil.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("boom"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	svc, st, _ := newTestService(t, WithNow(nowFn))
	enabled := true
	_, err := svc.CreateChannel(ctx, ChannelInput{
		Name:    "wh-retry",
		Type:    store.AlertChannelWebhook,
		Enabled: &enabled,
		Config:  json.RawMessage(`{"url":"` + srv.URL + `"}`),
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}

	// 1. 首次触发：前 2 次 500，第 3 次 200
	svc.Emit(ctx, Event{
		Type:     EventNodeOffline,
		Severity: SeverityCritical,
		Subject:  Subject{Kind: "node", ID: "7", Name: "jp-1"},
		Message:  "offline",
	})
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 attempts (2 retries), got %d", got)
	}

	// 2. 冷却期内（10 分钟后）同一对象同一事件应被抑制
	cur = cur.Add(10 * time.Minute)
	svc.Emit(ctx, Event{
		Type:     EventNodeOffline,
		Severity: SeverityCritical,
		Subject:  Subject{Kind: "node", ID: "7", Name: "jp-1"},
		Message:  "offline again",
	})
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected suppressed during cooldown, got attempts=%d", got)
	}

	// 3. 恢复类消息总是发送，并清除离线冷却键
	svc.Emit(ctx, Event{
		Type:       EventNodeRecovered,
		Severity:   SeverityInfo,
		IsRecovery: true,
		Subject:    Subject{Kind: "node", ID: "7", Name: "jp-1"},
		Message:    "recovered",
	})
	if got := attempts.Load(); got != 4 {
		t.Fatalf("expected recovery message always sent, got attempts=%d", got)
	}

	// 4. 恢复后再次离线应立刻发送（不再受上次冷却抑制）
	svc.Emit(ctx, Event{
		Type:     EventNodeOffline,
		Severity: SeverityCritical,
		Subject:  Subject{Kind: "node", ID: "7", Name: "jp-1"},
		Message:  "offline third time",
	})
	if got := attempts.Load(); got != 5 {
		t.Fatalf("expected offline after recovery to send, got attempts=%d", got)
	}

	// 5. 连续失败 4 次（1 初次 + 3 重试）记录 failed 历史
	failUntil.Store(100)
	cur = cur.Add(40 * time.Minute)
	svc.Emit(ctx, Event{
		Type:     EventNodeOffline,
		Severity: SeverityCritical,
		Subject:  Subject{Kind: "node", ID: "8", Name: "us-1"},
		Message:  "offline fail",
	})
	if got := attempts.Load(); got != 9 { // 5 + 4
		t.Fatalf("expected 4 attempts on permanent failure, got total=%d", got)
	}
	failedList, _, err := st.OpsRepository().ListAlertDeliveries(ctx, store.AlertDeliveryFilter{Status: store.AlertDeliveryFailed})
	if err != nil {
		t.Fatalf("list failed deliveries: %v", err)
	}
	if len(failedList) != 1 || failedList[0].Attempts != 4 {
		t.Fatalf("expected 1 failed delivery with 4 attempts, got %+v", failedList)
	}
}

func TestNodeOfflineMonitorAndV9BV9CDefaults(t *testing.T) {
	ctx := context.Background()
	cur := time.Unix(1700000000, 0)
	nowFn := func() time.Time { return cur }

	var (
		mu     sync.Mutex
		events []WebhookPayload
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p WebhookPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		events = append(events, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	online := true
	svc, st, _ := newTestService(t, WithNow(nowFn), WithIsNodeOnline(func(nodeID int64) bool { return online }))
	SetDefault(svc)
	defer SetDefault(nil)

	enabled := true
	_, err := svc.CreateChannel(ctx, ChannelInput{
		Name:    "wh-mon",
		Type:    store.AlertChannelWebhook,
		Enabled: &enabled,
		Config:  json.RawMessage(`{"url":"` + srv.URL + `"}`),
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-a", Address: "1.2.3.4", TokenHash: "hash-a"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	// 在线一次，标记为 seenOnline
	svc.CheckNodesOffline(ctx)

	// 节点掉线，2 分钟时不应告警（默认阈值 3 分钟）
	online = false
	svc.CheckNodesOffline(ctx)
	cur = cur.Add(2 * time.Minute)
	svc.CheckNodesOffline(ctx)

	mu.Lock()
	if len(events) != 0 {
		t.Fatalf("expected no offline alert before 3 minutes, got %d", len(events))
	}
	mu.Unlock()

	// 达到 3 分钟，触发 node_offline
	cur = cur.Add(1 * time.Minute)
	svc.CheckNodesOffline(ctx)

	// 恢复在线，触发 node_recovered
	online = true
	cur = cur.Add(30 * time.Second)
	svc.CheckNodesOffline(ctx)

	// V9B / V9C 默认关闭，Emit 不应发送
	Emit(ctx, Event{
		Type:     EventOnlineIPExceeded,
		Severity: SeverityWarning,
		Subject:  Subject{Kind: "user", ID: "1", Name: "alice"},
		Message:  "ip exceeded",
	})
	Emit(ctx, Event{
		Type:     EventAccessRuleHit,
		Severity: SeverityInfo,
		Subject:  Subject{Kind: "user", ID: "1", Name: "alice"},
		Message:  "rule hit",
	})

	mu.Lock()
	if len(events) != 2 || events[0].Event != EventNodeOffline || events[1].Event != EventNodeRecovered {
		t.Fatalf("unexpected events: %+v", events)
	}
	mu.Unlock()

	// 开启 V9B 后再 Emit 应发送
	on := true
	if _, err := svc.UpdateRule(ctx, EventOnlineIPExceeded, RuleUpdateInput{Enabled: &on}); err != nil {
		t.Fatalf("enable v9b rule: %v", err)
	}
	Emit(ctx, Event{
		Type:     EventOnlineIPExceeded,
		Severity: SeverityWarning,
		Subject:  Subject{Kind: "user", ID: "1", Name: "alice"},
		Message:  "ip exceeded",
	})

	mu.Lock()
	if len(events) != 3 || events[2].Event != EventOnlineIPExceeded {
		t.Fatalf("expected v9b event after enabling, got %+v", events)
	}
	mu.Unlock()

	// 验证探测连续失败（默认 3 次）
	svc.RecordProbeResults(ctx, node.ID, node.Name, []wire.ProbeResult{{TargetID: 1, Sent: 3, Lost: 3, Error: "timeout"}})
	svc.RecordProbeResults(ctx, node.ID, node.Name, []wire.ProbeResult{{TargetID: 1, Sent: 3, Lost: 3, Error: "timeout"}})
	svc.RecordProbeResults(ctx, node.ID, node.Name, []wire.ProbeResult{{TargetID: 1, Sent: 3, Lost: 0}}) // 成功重置计数
	svc.RecordProbeResults(ctx, node.ID, node.Name, []wire.ProbeResult{{TargetID: 1, Sent: 3, Lost: 3, Error: "timeout"}})
	svc.RecordProbeResults(ctx, node.ID, node.Name, []wire.ProbeResult{{TargetID: 1, Sent: 3, Lost: 3, Error: "timeout"}})
	svc.RecordProbeResults(ctx, node.ID, node.Name, []wire.ProbeResult{{TargetID: 1, Sent: 3, Lost: 3, Error: "timeout"}})

	mu.Lock()
	if len(events) != 4 || events[3].Event != EventProbeFailed {
		t.Fatalf("expected probe_failed event on 3rd consecutive failure, got %+v", events)
	}
	mu.Unlock()
}

func TestConcurrentEmitRace(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	svc, _, _ := newTestService(t, WithSyncDispatch(false))
	enabled := true
	_, err := svc.CreateChannel(ctx, ChannelInput{
		Name:    "wh-race",
		Type:    store.AlertChannelWebhook,
		Enabled: &enabled,
		Config:  json.RawMessage(`{"url":"` + srv.URL + `"}`),
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			svc.Emit(ctx, Event{
				Type:     EventConfigApplyFailed,
				Severity: SeverityCritical,
				Subject:  Subject{Kind: "node", ID: "1", Name: "n1"},
				Message:  "race test",
			})
			svc.RecordAdminLoginFailure(ctx, "admin", "1.2.3.4", "invalid_credentials")
		}(i)
	}
	wg.Wait()
	svc.Wait()
}
