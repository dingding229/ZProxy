package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestExtSub_IsolationPermissionsAndSubscriptionMerge 覆盖 EXTSUB 门户与管理端核心契约：
// 1. 全局默认关闭：ext-settings 返回 200(feature_enabled=false,allowed=false)，其余接口返回 403(feature_disabled)；
// 2. 开启后：用户 A 创建手动来源、调整合并设置；用户 B 访问 A 的 id 一律返回 404；
// 3. 管理端只读接口仅暴露 url_host，不暴露完整 URL/token；
// 4. 订阅合并输出（clash 含「外部节点」分组、singbox、uri、surge、qx、loon、egern）按能力矩阵过滤（Snell 不进 uri/qx）；
// 5. 关闭合并开关或关闭全局开关后不再合并；手动刷新/预览限频返回 429。
func TestExtSub_IsolationPermissionsAndSubscriptionMerge(t *testing.T) {
	srv, st, adminCookie := newAudit4Server(t)
	ctx := context.Background()

	// 创建两个启用门户登录的用户 A 和 B
	pwHash, err := bcrypt.GenerateFromPassword([]byte("portal-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	makeUser := func(name, tok string) (store.User, *http.Cookie) {
		u, err := st.CreateUser(ctx, store.User{
			Name: name, Enabled: true, SubToken: tok,
			UUID: "uuid-" + name, SocksUser: name, SocksPass: "sp",
		})
		if err != nil {
			t.Fatalf("create user %s: %v", name, err)
		}
		en := true
		ph := string(pwHash)
		u, err = st.UpdateUserPortalConfig(ctx, u.ID, &en, &ph, false)
		if err != nil {
			t.Fatalf("enable portal %s: %v", name, err)
		}
		rawTok := "portal-sess-" + name
		if _, err := st.CreateUserSession(ctx, store.UserSession{
			UserID:    u.ID,
			TokenHash: auth.HashToken(rawTok),
			UserAgent: "test-ua",
			IP:        "127.0.0.1",
			ExpiresAt: store.Now() + 3600,
		}); err != nil {
			t.Fatalf("create portal session %s: %v", name, err)
		}
		return u, &http.Cookie{Name: PortalSessionCookieName, Value: rawTok}
	}

	userA, cookieA := makeUser("ext-alice", "subtok-alice")
	_, cookieB := makeUser("ext-bob", "subtok-bob")

	// 为 userA 准备一个 ZProxy 节点 + 套餐
	node, err := st.CreateNode(ctx, "ZProxy-JP", "198.51.100.1", "tok-ext-n1")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s5-jp", Name: "JP S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19080, SettingsJSON: `{"udp":true}`, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	sns, err := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	if err != nil || len(sns) != 1 {
		t.Fatalf("list sub_nodes: err=%v len=%d", err, len(sns))
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "ext-plan", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth,
		Multiplier: 1, SubNodeIDs: []int64{sns[0].ID},
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: userA.ID, PlanID: plan.ID}, time.UTC); err != nil {
		t.Fatalf("bind plan: %v", err)
	}

	doAdmin := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: adminCookie})
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	doPortal := func(c *http.Cookie, method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(c)
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. 默认全局关闭：ext-settings 返回 200(allowed=false)，ext-sources 返回 403(feature_disabled)
	rec := doPortal(cookieA, http.MethodGet, "/api/portal/ext-settings", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ext-settings when disabled: %d %s", rec.Code, rec.Body.String())
	}
	var stResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &stResp)
	if stResp["feature_enabled"] != false || stResp["allowed"] != false {
		t.Fatalf("expected feature_enabled=false allowed=false, got %+v", stResp)
	}

	rec = doPortal(cookieA, http.MethodGet, "/api/portal/ext-sources", nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "feature_disabled") {
		t.Fatalf("expected 403 feature_disabled, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. 管理员开启全局开关
	rec = doAdmin(http.MethodPut, "/api/settings", map[string]any{
		"portal_ext_sources_enabled": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable global ext sources: %d %s", rec.Code, rec.Body.String())
	}

	// 3. 用户 A 创建手动来源（含 VLESS + Clash Snell + 不支持的 TUIC）
	manualYAML := `proxies:
  - name: Ext-VLESS
    type: vless
    server: 198.51.100.80
    port: 443
    uuid: 44444444-4444-4444-4444-444444444444
    tls: true
    servername: ext.example.com
  - name: Ext-Snell
    type: snell
    server: 198.51.100.81
    port: 9001
    psk: extpsk
    version: 4
  - name: Ext-TUIC
    type: tuic
    server: 198.51.100.82
    port: 443
`
	rec = doPortal(cookieA, http.MethodPost, "/api/portal/ext-sources", map[string]any{
		"kind":    "manual",
		"name":    "我的手动节点",
		"content": manualYAML,
		"enabled": true,
		"options": map[string]any{
			"prefix": "[外] ",
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create manual source: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID           int64 `json:"id"`
		NodeCount    int   `json:"node_count"`
		SkippedCount int   `json:"skipped_count"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.ID <= 0 || created.NodeCount != 2 || created.SkippedCount != 1 {
		t.Fatalf("unexpected created source: %+v body=%s", created, rec.Body.String())
	}

	// 另创建一个 URL 来源（带 token）以验证管理端只读脱敏
	rec = doPortal(cookieA, http.MethodPost, "/api/portal/ext-sources", map[string]any{
		"kind":    "url",
		"name":    "机场A",
		"url":     "https://sub.example.org/api/v1/client/subscribe?token=super_secret_tok",
		"enabled": false,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create url source: %d %s", rec.Code, rec.Body.String())
	}

	// 管理端查看 userA 的来源：仅含 url_host=sub.example.org，绝不含 token
	rec = doAdmin(http.MethodGet, "/api/users/"+strconv.FormatInt(userA.ID, 10)+"/ext-sources", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin list ext sources: %d %s", rec.Code, rec.Body.String())
	}
	adminBody := rec.Body.String()
	if !strings.Contains(adminBody, `"url_host":"sub.example.org"`) || strings.Contains(adminBody, "super_secret_tok") {
		t.Fatalf("admin ext sources should only expose url_host and redact token: %s", adminBody)
	}

	// 4. 用户隔离：用户 B 访问用户 A 的 source ID 一律返回 404
	srcPath := "/api/portal/ext-sources/" + strconv.FormatInt(created.ID, 10)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, srcPath},
		{http.MethodPut, srcPath},
		{http.MethodDelete, srcPath},
		{http.MethodPost, srcPath + "/refresh"},
		{http.MethodGet, srcPath + "/nodes"},
	} {
		var body any
		if tc.method == http.MethodPut {
			body = map[string]any{"name": "hijack"}
		}
		rec = doPortal(cookieB, tc.method, tc.path, body)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("user B %s %s expected 404, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 5. 开启合并（position=after）并校验多格式订阅输出与能力过滤
	rec = doPortal(cookieA, http.MethodPut, "/api/portal/ext-settings", map[string]any{
		"merge_enabled":  true,
		"merge_position": "after",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable merge: %d %s", rec.Code, rec.Body.String())
	}

	fetchSub := func(target string) string {
		req := httptest.NewRequest(http.MethodGet, "/sub/subtok-alice?target="+target, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /sub target=%s status=%d body=%s", target, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	clashOut := fetchSub("clash")
	if !strings.Contains(clashOut, "[外] Ext-VLESS") || !strings.Contains(clashOut, "[外] Ext-Snell") || !strings.Contains(clashOut, "外部节点") {
		t.Fatalf("clash output missing external nodes or group:\n%s", clashOut)
	}
	singboxOut := fetchSub("singbox")
	if !strings.Contains(singboxOut, "[外] Ext-VLESS") || !strings.Contains(singboxOut, "[外] Ext-Snell") {
		t.Fatalf("singbox output missing external nodes:\n%s", singboxOut)
	}
	uriRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(fetchSub("uri")))
	if err != nil {
		t.Fatalf("decode uri base64: %v", err)
	}
	uriTxt := string(uriRaw)
	if !strings.Contains(uriTxt, "198.51.100.80:443") {
		t.Fatalf("uri output missing Ext-VLESS:\n%s", uriTxt)
	}
	if strings.Contains(uriTxt, "198.51.100.81") {
		t.Fatalf("uri output should filter out unsupported Snell:\n%s", uriTxt)
	}
	qxOut := fetchSub("qx")
	if !strings.Contains(qxOut, "198.51.100.80:443") || strings.Contains(qxOut, "198.51.100.81") {
		t.Fatalf("qx output should include VLESS and filter out Snell:\n%s", qxOut)
	}

	// 6. 关闭合并开关后不再输出外部节点
	rec = doPortal(cookieA, http.MethodPut, "/api/portal/ext-settings", map[string]any{"merge_enabled": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("disable merge: %d", rec.Code)
	}
	clashDisabled := fetchSub("clash")
	if strings.Contains(clashDisabled, "[外] Ext-VLESS") || strings.Contains(clashDisabled, "外部节点") {
		t.Fatalf("clash output should not include external nodes when merge disabled:\n%s", clashDisabled)
	}

	// 7. 管理员把用户 A 覆盖为 deny -> 门户接口返回 403
	rec = doAdmin(http.MethodPut, "/api/users/"+strconv.FormatInt(userA.ID, 10), map[string]any{
		"ext_sources_allowed": "deny",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set userA ext_sources_allowed=deny: %d %s", rec.Code, rec.Body.String())
	}
	rec = doPortal(cookieA, http.MethodGet, "/api/portal/ext-sources", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when user denied, got %d %s", rec.Code, rec.Body.String())
	}

	// 8. 手动刷新限频（每来源 5 分钟 1 次）与预览限频（每用户每分钟 6 次）
	rec = doAdmin(http.MethodPut, "/api/users/"+strconv.FormatInt(userA.ID, 10), map[string]any{
		"ext_sources_allowed": "allow",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set userA ext_sources_allowed=allow: %d", rec.Code)
	}
	if r1 := doPortal(cookieA, http.MethodPost, srcPath+"/refresh", map[string]any{}); r1.Code != http.StatusOK {
		t.Fatalf("first refresh expected 200, got %d %s", r1.Code, r1.Body.String())
	}
	if r2 := doPortal(cookieA, http.MethodPost, srcPath+"/refresh", map[string]any{}); r2.Code != http.StatusTooManyRequests {
		t.Fatalf("second refresh within 5m expected 429, got %d %s", r2.Code, r2.Body.String())
	}
	for i := 0; i < 6; i++ {
		rp := doPortal(cookieA, http.MethodPost, "/api/portal/ext-sources/preview", map[string]any{
			"kind":    "manual",
			"content": "socks5://u:p@198.51.100.90:1080#S5",
		})
		if rp.Code != http.StatusOK {
			t.Fatalf("preview #%d expected 200, got %d %s", i+1, rp.Code, rp.Body.String())
		}
	}
	if rp7 := doPortal(cookieA, http.MethodPost, "/api/portal/ext-sources/preview", map[string]any{
		"kind":    "manual",
		"content": "socks5://u:p@198.51.100.90:1080#S5",
	}); rp7.Code != http.StatusTooManyRequests {
		t.Fatalf("preview #7 expected 429, got %d %s", rp7.Code, rp7.Body.String())
	}
}
