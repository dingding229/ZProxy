package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func loginV9BCAdmin(t *testing.T, srv *server.Server) []*http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"username":"admin","password":"adminpass"}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rr.Code, rr.Body.String())
	}
	return rr.Result().Cookies()
}

func doV9BCJSONReq(t *testing.T, srv *server.Server, cookies []*http.Cookie, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	return rr
}

func TestV9BOnlineIPLimitAndKickAndAlert(t *testing.T) {
	srv, st, h := newTestServer(t, nil)
	cookies := loginV9BCAdmin(t, srv)
	ctx := context.Background()

	// 拦截告警事件
	var (
		alertMu sync.Mutex
		events  []alerts.Event
	)
	alerts.SetEmitter(func(_ context.Context, ev alerts.Event) {
		alertMu.Lock()
		events = append(events, ev)
		alertMu.Unlock()
	})
	t.Cleanup(func() { alerts.SetEmitter(nil) })

	// 1. 创建套餐（max_online_ips=2, reject）和用户
	rr := doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/plans", map[string]any{
		"name":             "v9b-plan",
		"quota_bytes":      0,
		"period_kind":      "none",
		"count_mode":       "both",
		"multiplier":       1,
		"max_online_ips":   2,
		"online_ip_action": "reject",
		"inbound_ids":      []int64{},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create plan: %d %s", rr.Code, rr.Body.String())
	}
	var planResp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &planResp)

	u, err := st.CreateUser(ctx, store.User{Name: "v9b-user", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/users/1/plans", map[string]any{
		"plan_id": planResp.ID,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("assign plan: %d %s", rr.Code, rr.Body.String())
	}

	// 2. 验证从套餐继承的生效上限 = 2, reject
	eff, err := st.LoadEffectiveOnlineIPLimits(ctx)
	if err != nil {
		t.Fatalf("LoadEffectiveOnlineIPLimits: %v", err)
	}
	if lim := eff[u.ID]; lim.MaxOnlineIPs != 2 || lim.Action != "reject" {
		t.Fatalf("expected inherited limit (2, reject), got %+v", lim)
	}

	// 3. 用户级覆写 max_online_ips=1, action=alert
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodPut, "/api/users/1", map[string]any{
		"max_online_ips":   1,
		"online_ip_action": "alert",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update user online ip limit: %d %s", rr.Code, rr.Body.String())
	}

	// 4. 模拟节点上报 2 个来源 IP -> 触发 online_ip_exceeded 告警
	now := time.Now().Unix()
	h.RecordOnlineIPReport(ctx, 1, wire.OnlineIPReport{
		Time: now,
		Users: []wire.OnlineIPUserReport{
			{UserID: u.ID, IPs: []string{"198.51.100.1", "198.51.100.2"}},
		},
	})

	alertMu.Lock()
	gotAlert := false
	for _, ev := range events {
		if ev.Type == alerts.EventOnlineIPExceeded {
			gotAlert = true
		}
	}
	alertMu.Unlock()
	if !gotAlert {
		t.Fatalf("expected online_ip_exceeded alert, got %+v", events)
	}

	// 5. GET /api/users/1/online-ips 应返回 2 个活跃 IP 与生效上限 1
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodGet, "/api/users/1/online-ips", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get online ips: %d %s", rr.Code, rr.Body.String())
	}
	var ipResp struct {
		EffectiveMax int `json:"effective_max_online_ips"`
		IPs          []struct {
			IP string `json:"ip"`
		} `json:"ips"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &ipResp)
	if ipResp.EffectiveMax != 1 || len(ipResp.IPs) != 2 {
		t.Fatalf("unexpected online-ips response: %+v", ipResp)
	}

	// 6. POST /api/users/1/online-ips/kick 踢出其中一个 IP
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/users/1/online-ips/kick", map[string]any{
		"ip": "198.51.100.2",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("kick ip: %d %s", rr.Code, rr.Body.String())
	}

	// 7. 设置项 online_ip_window_sec 读写校验
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodPut, "/api/settings", map[string]any{
		"online_ip_window_sec": 180,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("put settings online_ip_window_sec: %d %s", rr.Code, rr.Body.String())
	}
	if win := st.LoadOnlineIPWindowSec(ctx); win != 180 {
		t.Fatalf("expected window 180, got %d", win)
	}
}

func TestV9CAccessRulesCRUDTestAndHitsAlert(t *testing.T) {
	srv, st, h := newTestServer(t, nil)
	cookies := loginV9BCAdmin(t, srv)
	ctx := context.Background()

	var (
		alertMu sync.Mutex
		events  []alerts.Event
	)
	alerts.SetEmitter(func(_ context.Context, ev alerts.Event) {
		alertMu.Lock()
		events = append(events, ev)
		alertMu.Unlock()
	})
	t.Cleanup(func() { alerts.SetEmitter(nil) })

	u, err := st.CreateUser(ctx, store.User{Name: "v9c-user", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 1. 创建全局 block 规则 + 用户级 log 规则
	rr := doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/access-rules", map[string]any{
		"name":       "block-ads",
		"match_type": "domain_suffix",
		"pattern":    "ads.example",
		"action":     "block",
		"scope_type": "global",
		"priority":   10,
		"enabled":    true,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create rule 1: %d %s", rr.Code, rr.Body.String())
	}
	var r1 struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &r1)

	rr = doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/access-rules", map[string]any{
		"name":       "log-port25",
		"match_type": "port",
		"pattern":    "25",
		"action":     "log",
		"scope_type": "user",
		"scope_id":   u.ID,
		"priority":   20,
		"enabled":    true,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create rule 2: %d %s", rr.Code, rr.Body.String())
	}
	var r2 struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &r2)

	// 2. Reorder
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/access-rules/reorder", map[string]any{
		"ids": []int64{r2.ID, r1.ID},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("reorder: %d %s", rr.Code, rr.Body.String())
	}

	// 3. 测试匹配 POST /api/access-rules/test
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/access-rules/test", map[string]any{
		"user_id": u.ID,
		"host":    "track.ads.example",
		"port":    443,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("test match: %d %s", rr.Code, rr.Body.String())
	}
	var testResp struct {
		Matched bool `json:"matched"`
		Rule    *struct {
			ID int64 `json:"id"`
		} `json:"rule"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &testResp)
	if !testResp.Matched || testResp.Rule == nil || testResp.Rule.ID != r1.ID {
		t.Fatalf("expected match rule %d, got %+v", r1.ID, testResp)
	}

	// 4. GET /api/users/{id}/access-rules 返回两条生效规则
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodGet, "/api/users/1/access-rules", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("user effective rules: %d %s", rr.Code, rr.Body.String())
	}
	var effResp struct {
		Rules []store.AccessRule `json:"rules"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &effResp)
	if len(effResp.Rules) != 2 {
		t.Fatalf("expected 2 effective rules, got %d", len(effResp.Rules))
	}

	// 5. 模拟 Agent 上报命中 -> 触发 access_rule_hit 告警
	h.HandleAccessRuleHits(ctx, 1, "test-node", wire.AccessRuleHits{
		Hits: []wire.AccessRuleHit{
			{RuleID: r1.ID, RuleName: "block-ads", Action: "block", UserID: u.ID, Destination: "track.ads.example:443", Time: time.Now().Unix()},
		},
	})
	alertMu.Lock()
	gotHitAlert := false
	for _, ev := range events {
		if ev.Type == alerts.EventAccessRuleHit {
			gotHitAlert = true
		}
	}
	alertMu.Unlock()
	if !gotHitAlert {
		t.Fatalf("expected access_rule_hit alert, got %+v", events)
	}

	// 6. 删除规则
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodDelete, "/api/access-rules/1", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete rule: %d %s", rr.Code, rr.Body.String())
	}
	_ = hub.New // ensure hub import used
}
