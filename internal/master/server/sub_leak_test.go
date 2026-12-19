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

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
)

type captureAlertEmitter struct {
	mu     sync.Mutex
	events []alerts.Event
}

func (c *captureAlertEmitter) Emit(_ context.Context, ev alerts.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *captureAlertEmitter) countByType(t string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, ev := range c.events {
		if ev.Type == t {
			n++
		}
	}
	return n
}

func TestSUBL1SubscriptionLeakDetection(t *testing.T) {
	emitter := &captureAlertEmitter{}
	alerts.SetDefault(emitter)
	t.Cleanup(func() { alerts.SetDefault(nil) })

	srv, st, _ := newTestServer(t, []string{"127.0.0.1/32"})
	srv.SetSubLeakLookup(func(_ context.Context, host string) ([]string, error) {
		if host == "node-domain.example.com" {
			return []string{"198.51.100.77"}, nil
		}
		return nil, fmt.Errorf("not found")
	})
	ctx := context.Background()
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doAdmin := func(method, path string, body any) *httptest.ResponseRecorder {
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

	// 配置 trusted_proxies 以便通过 X-Forwarded-For 模拟不同来源 IP
	rr := doAdmin(http.MethodPut, "/api/settings", map[string]any{
		"trusted_proxies": []string{"127.0.0.1/32"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("set trusted_proxies: %d %s", rr.Code, rr.Body.String())
	}

	// 创建节点：包含直连 IP、域名解析 IP、reported_ipv4、relay_address
	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-direct", Address: "node-domain.example.com", TokenHash: "h-subl-1"})
	if err != nil {
		t.Fatalf("CreateNode n1: %v", err)
	}
	_ = st.UpdateNodeReportedIP(ctx, n1.ID, "198.51.100.88", "", store.Now())
	_, _, _, _ = st.UpdateNodeConfigTxWithRegion(ctx, n1.ID, n1.Name, n1.Address, "198.51.100.99", n1.EgressIPs, n1.CountryCode, true, 0, n1.RouteSetID, store.NodeQuotaConfig{}, nil)

	// 创建用户
	rr = doAdmin(http.MethodPost, "/api/users", map[string]any{"name": "subl-user"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", rr.Code, rr.Body.String())
	}
	var createdUser struct {
		ID       int64  `json:"id"`
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &createdUser)

	fetchSubFromIP := func(ip, ua string) {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+createdUser.SubToken+"?target=uri", nil)
		req.RemoteAddr = "127.0.0.1:45678"
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("User-Agent", ua)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /sub from %s: %d %s", ip, rr.Code, rr.Body.String())
		}
	}

	// 1. 节点出口 IP（域名解析、reported_ipv4、relay_address）均标记 via_node=true，不触发风险
	fetchSubFromIP("198.51.100.77", "ClashMeta/1.0")
	fetchSubFromIP("198.51.100.88", "ClashMeta/1.0")
	fetchSubFromIP("198.51.100.99", "ClashMeta/1.0")

	rr = doAdmin(http.MethodGet, fmt.Sprintf("/api/users/%d/sub-ips?window=24h", createdUser.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET sub-ips: %d %s", rr.Code, rr.Body.String())
	}
	var subIPsResp struct {
		Window string                   `json:"window"`
		Items  []store.SubFetchIP       `json:"items"`
		Risk   store.SubLeakRiskSummary `json:"risk"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &subIPsResp)
	if len(subIPsResp.Items) != 3 || subIPsResp.Risk.Risk != store.SubRiskNone || subIPsResp.Risk.ViaNodeCount != 3 || subIPsResp.Risk.DistinctIPs != 0 {
		t.Fatalf("expected 3 via_node items and none risk, got %+v", subIPsResp)
	}

	// 2. 并发从 5 个普通来源 IP 拉取（达到默认 IP 阈值 5）-> 触发 warn 且仅发 1 次告警
	var wg sync.WaitGroup
	for i := 1; i <= 6; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			fetchSubFromIP(addr, "Shadowrocket/2.2")
		}(ip)
	}
	wg.Wait()

	if got := emitter.countByType(alerts.EventSubscriptionLeak); got != 1 {
		t.Fatalf("expected exactly 1 subscription_leak alert in 24h, got %d", got)
	}

	// 3. 验证 GET /api/users 返回 sub_risk = warn
	rr = doAdmin(http.MethodGet, "/api/users", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/users: %d %s", rr.Code, rr.Body.String())
	}
	var usersResp struct {
		Users []struct {
			ID      int64  `json:"id"`
			SubRisk string `json:"sub_risk"`
		} `json:"users"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &usersResp)
	foundWarn := false
	for _, u := range usersResp.Users {
		if u.ID == createdUser.ID && u.SubRisk == store.SubRiskWarn {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected user %d to have sub_risk=warn in /api/users, got %+v", createdUser.ID, usersResp.Users)
	}

	// 4. 调高阈值到 10 后风险降为 none
	rr = doAdmin(http.MethodPut, "/api/settings", map[string]any{
		"sub_leak_window_hours":      48,
		"sub_leak_ip_threshold":      10,
		"sub_leak_country_threshold": 5,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT settings sub_leak: %d %s", rr.Code, rr.Body.String())
	}
	rr = doAdmin(http.MethodGet, fmt.Sprintf("/api/users/%d/sub-ips?window=7d", createdUser.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET sub-ips 7d: %d %s", rr.Code, rr.Body.String())
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &subIPsResp)
	if subIPsResp.Risk.Risk != store.SubRiskNone || subIPsResp.Risk.IPThreshold != 10 || subIPsResp.Risk.WindowHours != 48 {
		t.Fatalf("expected updated thresholds and none risk, got %+v", subIPsResp.Risk)
	}

	// 5. POST /api/users/{id}/subscription/reset 可正常重置订阅链接、清空 sub_fetch_ips 并清除告警冷却
	rr = doAdmin(http.MethodPut, "/api/settings", map[string]any{
		"sub_leak_window_hours":      24,
		"sub_leak_ip_threshold":      5,
		"sub_leak_country_threshold": 3,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("restore default sub_leak settings: %d %s", rr.Code, rr.Body.String())
	}

	rr = doAdmin(http.MethodPost, fmt.Sprintf("/api/users/%d/subscription/reset", createdUser.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST subscription/reset: %d %s", rr.Code, rr.Body.String())
	}
	var resetResp struct {
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &resetResp)
	if resetResp.SubToken == "" || resetResp.SubToken == createdUser.SubToken {
		t.Fatalf("expected new sub_token, got %q", resetResp.SubToken)
	}
	createdUser.SubToken = resetResp.SubToken

	// 重置后 sub_fetch_ips 应清空且 sub_risk 立刻回到 none
	rr = doAdmin(http.MethodGet, fmt.Sprintf("/api/users/%d/sub-ips?window=24h", createdUser.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET sub-ips after admin reset: %d %s", rr.Code, rr.Body.String())
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &subIPsResp)
	if len(subIPsResp.Items) != 0 || subIPsResp.Risk.Risk != store.SubRiskNone || subIPsResp.Risk.DistinctIPs != 0 {
		t.Fatalf("expected empty sub_fetch_ips and none risk after admin reset, got %+v", subIPsResp)
	}

	// 新链接再次从 5 个不同 IP 拉取 -> 冷却已清除，应再次发送告警（总计 2 次）
	for i := 11; i <= 15; i++ {
		fetchSubFromIP(fmt.Sprintf("203.0.113.%d", i), "Shadowrocket/2.2")
	}
	if got := emitter.countByType(alerts.EventSubscriptionLeak); got != 2 {
		t.Fatalf("expected 2nd alert after admin reset cleared cooldown, got %d", got)
	}

	// 6. 用户门户自助重置 POST /api/portal/subscription/reset 同样清空 sub_fetch_ips 并清除冷却
	rr = doAdmin(http.MethodPut, fmt.Sprintf("/api/users/%d/portal", createdUser.ID), map[string]any{
		"login_enabled": true,
		"password":      "PortalPass123!",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("enable user portal: %d %s", rr.Code, rr.Body.String())
	}
	loginBody, _ := json.Marshal(map[string]any{"username": "subl-user", "password": "PortalPass123!"})
	loginReq := httptest.NewRequest(http.MethodPost, "/api/portal/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("portal login: %d %s", loginRR.Code, loginRR.Body.String())
	}
	var portalCookie *http.Cookie
	for _, c := range loginRR.Result().Cookies() {
		if c.Value != "" {
			portalCookie = c
			break
		}
	}
	if portalCookie == nil {
		t.Fatalf("missing portal session cookie")
	}

	portalResetBody, _ := json.Marshal(map[string]any{"password": "PortalPass123!"})
	portalResetReq := httptest.NewRequest(http.MethodPost, "/api/portal/subscription/reset", bytes.NewReader(portalResetBody))
	portalResetReq.Header.Set("Content-Type", "application/json")
	portalResetReq.AddCookie(portalCookie)
	portalResetRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(portalResetRR, portalResetReq)
	if portalResetRR.Code != http.StatusOK {
		t.Fatalf("portal subscription reset: %d %s", portalResetRR.Code, portalResetRR.Body.String())
	}
	var portalResetResp struct {
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(portalResetRR.Body.Bytes(), &portalResetResp)
	createdUser.SubToken = portalResetResp.SubToken

	rr = doAdmin(http.MethodGet, fmt.Sprintf("/api/users/%d/sub-ips?window=24h", createdUser.ID), nil)
	_ = json.Unmarshal(rr.Body.Bytes(), &subIPsResp)
	if len(subIPsResp.Items) != 0 || subIPsResp.Risk.Risk != store.SubRiskNone {
		t.Fatalf("expected empty sub_fetch_ips and none risk after portal reset, got %+v", subIPsResp)
	}
	for i := 21; i <= 25; i++ {
		fetchSubFromIP(fmt.Sprintf("203.0.113.%d", i), "Shadowrocket/2.2")
	}
	if got := emitter.countByType(alerts.EventSubscriptionLeak); got != 3 {
		t.Fatalf("expected 3rd alert after portal reset cleared cooldown, got %d", got)
	}
}
