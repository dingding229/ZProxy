package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

type testAlertCollector struct {
	mu     sync.Mutex
	events []alerts.Event
}

func (c *testAlertCollector) Emit(_ context.Context, ev alerts.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *testAlertCollector) snapshot() []alerts.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]alerts.Event, len(c.events))
	copy(out, c.events)
	return out
}

func TestV9BOnlineIPLimitAndKickAndAlert(t *testing.T) {
	srv, st, h := newTestServer(t, nil)
	cookies := loginV9BCAdmin(t, srv)
	ctx := context.Background()

	// 拦截告警事件（通过 w2 正式接口 alerts.SetDefault）
	col := &testAlertCollector{}
	alerts.SetDefault(col)
	t.Cleanup(func() { alerts.SetDefault(nil) })

	// 1. 创建节点、入站、套餐（max_online_ips=2, reject）和用户
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "v9b-node", Address: "1.2.3.4", TokenHash: "tok-v9b"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s5-v9b", Name: "s5-v9b", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	snsV9b, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	rr := doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/plans", map[string]any{
		"name":             "v9b-plan",
		"quota_bytes":      0,
		"period_kind":      "none",
		"count_mode":       "both",
		"multiplier":       1,
		"max_online_ips":   2,
		"online_ip_action": "reject",
		"sub_node_ids":     []int64{snsV9b[0].ID},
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
	h.RecordOnlineIPReport(ctx, node.ID, wire.OnlineIPReport{
		Time: now,
		Users: []wire.OnlineIPUserReport{
			{UserID: u.ID, IPs: []string{"198.51.100.1", "198.51.100.2"}},
		},
	})

	gotAlert := false
	for _, ev := range col.snapshot() {
		if ev.Type == alerts.EventOnlineIPExceeded && ev.Subject.Kind == "user" && ev.DedupKey != "" {
			gotAlert = true
		}
	}
	if !gotAlert {
		t.Fatalf("expected online_ip_exceeded alert with Subject.Kind=user & DedupKey, got %+v", col.snapshot())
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

	col := &testAlertCollector{}
	alerts.SetDefault(col)
	t.Cleanup(func() { alerts.SetDefault(nil) })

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

	// 4. GET /api/users/{id}/access-rules 返回两条新建规则 + 6 条内置默认审计规则
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodGet, "/api/users/1/access-rules", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("user effective rules: %d %s", rr.Code, rr.Body.String())
	}
	var effResp struct {
		Rules []store.AccessRule `json:"rules"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &effResp)
	if len(effResp.Rules) != 8 {
		t.Fatalf("expected 8 effective rules (2 created + 6 built-in defaults), got %d", len(effResp.Rules))
	}
	if effResp.Rules[0].ID != r2.ID || effResp.Rules[1].ID != r1.ID {
		t.Fatalf("expected reordered created rules (%d, %d) to take precedence over default rules, got (%d, %d)", r2.ID, r1.ID, effResp.Rules[0].ID, effResp.Rules[1].ID)
	}

	// 5. 模拟 Agent 上报命中 -> 触发 access_rule_hit 告警
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "test-node", Address: "1.2.3.4", TokenHash: "tok-v9c"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inbV9c, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s5-v9c", Name: "s5-v9c", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	snsV9c, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inbV9c.ID})
	pV9c, err := st.CreatePlan(ctx, store.Plan{Name: "p-v9c", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{snsV9c[0].ID}})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: pV9c.ID}, nil); err != nil {
		t.Fatalf("bind plan: %v", err)
	}
	h.HandleAccessRuleHits(ctx, node.ID, "test-node", wire.AccessRuleHits{
		Hits: []wire.AccessRuleHit{
			{RuleID: r1.ID, RuleName: "block-ads", Action: "block", UserID: u.ID, Destination: "track.ads.example:443", Time: time.Now().Unix()},
		},
	})
	gotHitAlert := false
	for _, ev := range col.snapshot() {
		if ev.Type == alerts.EventAccessRuleHit && ev.Subject.Kind == "user" && ev.DedupKey != "" {
			gotHitAlert = true
		}
	}
	if !gotHitAlert {
		t.Fatalf("expected access_rule_hit alert with Subject.Kind=user & DedupKey, got %+v", col.snapshot())
	}

	// 6. 删除规则并验证 config_history 记录与回滚重建
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodDelete, "/api/access-rules/1", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete rule: %d %s", rr.Code, rr.Body.String())
	}

	rr = doV9BCJSONReq(t, srv, cookies, http.MethodGet, "/api/config-history?object_type=access_rule&object_id=1", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list access_rule history: %d %s", rr.Code, rr.Body.String())
	}
	var histResp struct {
		Items []struct {
			ID     int64  `json:"id"`
			Action string `json:"action"`
		} `json:"items"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &histResp)
	var delHistID int64
	for _, it := range histResp.Items {
		if it.Action == "delete" {
			delHistID = it.ID
			break
		}
	}
	if delHistID == 0 {
		t.Fatalf("expected delete history entry for access_rule 1, got %+v", histResp.Items)
	}

	// 回滚删除记录 -> 重建规则
	rr = doV9BCJSONReq(t, srv, cookies, http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", delHistID), map[string]any{
		"target": "before",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback deleted access_rule: %d %s", rr.Code, rr.Body.String())
	}
	rulesAfterRB, err := st.ListAccessRules(ctx)
	if err != nil || len(rulesAfterRB) != 8 {
		t.Fatalf("expected 8 access rules (2 created + 6 built-in defaults) after rollback recreate, got %d (err=%v)", len(rulesAfterRB), err)
	}
	_ = hub.New // ensure hub import used
}
