package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
)

func TestV9AAlertsAPI(t *testing.T) {
	var (
		mu      sync.Mutex
		gotSig  string
		gotBody []byte
		gotTG   bool
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotSig = r.Header.Get(alerts.SignatureHeader)
		gotBody = b
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotTG = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	srv, _, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. 创建 Webhook 渠道
	rec := doJSON(http.MethodPost, "/api/alerts/channels", map[string]any{
		"name":    "ops-webhook",
		"type":    "webhook",
		"enabled": true,
		"config":  map[string]any{"url": whSrv.URL},
		"secret":  "top-secret-key",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create webhook channel: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var whCh alerts.ChannelView
	if err := json.Unmarshal(rec.Body.Bytes(), &whCh); err != nil {
		t.Fatalf("decode webhook channel: %v", err)
	}
	if !whCh.HasSecret || whCh.SecretMasked != "***" || bytes.Contains(rec.Body.Bytes(), []byte("top-secret-key")) {
		t.Fatalf("secret leaked or not masked: %s", rec.Body.String())
	}

	// 2. 创建 Telegram 渠道
	rec = doJSON(http.MethodPost, "/api/alerts/channels", map[string]any{
		"name":    "ops-telegram",
		"type":    "telegram",
		"enabled": true,
		"config":  map[string]any{"chat_id": "99999", "api_base_url": tgSrv.URL},
		"secret":  "999:tg-token-xyz",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create telegram channel: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var tgCh alerts.ChannelView
	if err := json.Unmarshal(rec.Body.Bytes(), &tgCh); err != nil {
		t.Fatalf("decode telegram channel: %v", err)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("tg-token-xyz")) {
		t.Fatalf("telegram token leaked in response: %s", rec.Body.String())
	}

	// 3. 发送测试消息（Webhook 与 Telegram）
	rec = doJSON(http.MethodPost, "/api/alerts/channels/"+strconv.FormatInt(whCh.ID, 10)+"/test", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("test webhook: status=%d body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if gotSig != alerts.SignWebhookPayload("top-secret-key", gotBody) {
		t.Fatalf("test webhook signature mismatch: got %q", gotSig)
	}
	mu.Unlock()

	rec = doJSON(http.MethodPost, "/api/alerts/channels/"+strconv.FormatInt(tgCh.ID, 10)+"/test", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("test telegram: status=%d body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if !gotTG {
		t.Fatalf("expected telegram mock to be called")
	}
	mu.Unlock()

	// 4. 更新渠道不传 secret 时应保留旧密钥
	rec = doJSON(http.MethodPut, "/api/alerts/channels/"+strconv.FormatInt(whCh.ID, 10), map[string]any{
		"name":    "ops-webhook-renamed",
		"enabled": true,
		"config":  map[string]any{"url": whSrv.URL},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update webhook: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updatedWh alerts.ChannelView
	_ = json.Unmarshal(rec.Body.Bytes(), &updatedWh)
	if !updatedWh.HasSecret || updatedWh.Name != "ops-webhook-renamed" {
		t.Fatalf("expected secret preserved and name updated: %+v", updatedWh)
	}

	// 5. 获取规则列表并更新单条规则
	rec = doJSON(http.MethodGet, "/api/alerts/rules", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list rules: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var rulesResp struct {
		Rules []alerts.RuleView `json:"rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rulesResp); err != nil {
		t.Fatalf("decode rules: %v", err)
	}
	if len(rulesResp.Rules) < 15 {
		t.Fatalf("expected at least 15 alert rules, got %d", len(rulesResp.Rules))
	}

	rec = doJSON(http.MethodPut, "/api/alerts/rules/"+alerts.EventNodeOffline, map[string]any{
		"enabled":          true,
		"channel_ids":      []int64{whCh.ID},
		"threshold":        map[string]any{"minutes": 5},
		"cooldown_minutes": 15,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update rule: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updatedRule alerts.RuleView
	_ = json.Unmarshal(rec.Body.Bytes(), &updatedRule)
	if updatedRule.CooldownMinutes != 15 || len(updatedRule.ChannelIDs) != 1 || updatedRule.ChannelIDs[0] != whCh.ID {
		t.Fatalf("unexpected updated rule: %+v", updatedRule)
	}

	// 6. 发送历史列表
	rec = doJSON(http.MethodGet, "/api/alerts/deliveries?limit=10", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list deliveries: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var delivResp struct {
		Deliveries []store.AlertDelivery `json:"deliveries"`
		Total      int                   `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &delivResp); err != nil {
		t.Fatalf("decode deliveries: %v", err)
	}
	if delivResp.Total != 2 || len(delivResp.Deliveries) != 2 {
		t.Fatalf("expected 2 test deliveries, got total=%d len=%d", delivResp.Total, len(delivResp.Deliveries))
	}

	// 7. 删除渠道
	rec = doJSON(http.MethodDelete, "/api/alerts/channels/"+strconv.FormatInt(tgCh.ID, 10), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete channel: status=%d body=%s", rec.Code, rec.Body.String())
	}
}
