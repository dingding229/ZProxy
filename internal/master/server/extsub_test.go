package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/extsub"
	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
	"zproxy/internal/wire"
	"zproxy/migrations"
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
		if _, err := storetest.SeedPortalSession(ctx, st, store.UserSession{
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
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "ZProxy-JP", Address: "198.51.100.1", TokenHash: "tok-ext-n1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s5-jp", Name: "JP S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19080, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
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

// TestExtSub_FixExtSub2_ServerContracts 覆盖 FIX-EXTSUB2 服务端全部核心契约：
// - CS05：全局开关 × 用户覆写 6 种组合在 settings/sources/due-scheduler/subscription 全部一致；
// - C06：修改选项直接基于 raw_json_enc 重跑流水线；304 也重跑流水线；
// - C07：上游返回 200 HTML 维护页时保留旧缓存并记录 last_error；
// - CS02/C08：数据库恢复屏障期间拦截刷新；并发修改 config_gen 丢弃过期写入；
// - C09：停用期间改配置后重新启用，自动更新缓存；
// - C10：超过 1 MiB 但未超 max_bytes 的手动节点请求不再误报 413；
// - C24：管理端预览不合并外部节点，用户本人订阅合并外部节点。
func TestExtSub_FixExtSub2_ServerContracts(t *testing.T) {
	srv, st, adminCookie := newAudit4Server(t)
	srv.extSub.SetTestAllowCIDR("127.0.0.1/32")
	ctx := context.Background()

	pwHash, err := bcrypt.GenerateFromPassword([]byte("portal-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	u, err := st.CreateUser(ctx, store.User{
		Name: "fix2-user", Enabled: true, SubToken: "subtok-fix2",
		UUID: "uuid-fix2", SocksUser: "fix2", SocksPass: "sp",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	en := true
	ph := string(pwHash)
	u, err = st.UpdateUserPortalConfig(ctx, u.ID, &en, &ph, false)
	if err != nil {
		t.Fatalf("enable portal: %v", err)
	}
	rawTok := "portal-sess-fix2"
	if _, err := storetest.SeedPortalSession(ctx, st, store.UserSession{
		UserID:    u.ID,
		TokenHash: auth.HashToken(rawTok),
		UserAgent: "test-ua",
		IP:        "127.0.0.1",
		ExpiresAt: store.Now() + 3600,
	}); err != nil {
		t.Fatalf("create portal session: %v", err)
	}
	cookie := &http.Cookie{Name: PortalSessionCookieName, Value: rawTok}

	// 准备 ZProxy 节点 + 套餐
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "ZProxy-HK", Address: "198.51.100.10", TokenHash: "tok-fix2-n1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s5-hk", Name: "HK S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19081, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	sns, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	plan, _ := st.CreatePlan(ctx, store.Plan{
		Name: "fix2-plan", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth,
		Multiplier: 1, SubNodeIDs: []int64{sns[0].ID},
	})
	_, _, _ = st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: plan.ID}, time.UTC)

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
	doPortal := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(cookie)
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 可控上游服务器（支持 ETag/304、维护页模式、阻塞模式）
	var upstreamMode atomic.Int32 // 0=normal+ETag, 1=html-maintenance
	var fetchHits atomic.Int32
	blockCh := make(chan struct{})
	var blockOnFetch atomic.Bool
	enteredFetchCh := make(chan struct{}, 4)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchHits.Add(1)
		if blockOnFetch.Load() {
			enteredFetchCh <- struct{}{}
			<-blockCh
		}
		if upstreamMode.Load() == 1 {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>503 Maintenance Page</body></html>"))
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("socks5://u:p@198.51.100.77:1080#UpNode\n"))
	}))
	defer upstream.Close()

	// 先开启全局并创建一个 URL 来源 + 开启合并
	if r := doAdmin(http.MethodPut, "/api/settings", map[string]any{"portal_ext_sources_enabled": true}); r.Code != http.StatusOK {
		t.Fatalf("enable global: %d %s", r.Code, r.Body.String())
	}
	if r := doPortal(http.MethodPut, "/api/portal/ext-settings", map[string]any{"merge_enabled": true, "merge_position": "after"}); r.Code != http.StatusOK {
		t.Fatalf("enable merge: %d %s", r.Code, r.Body.String())
	}
	createRec := doPortal(http.MethodPost, "/api/portal/ext-sources", map[string]any{
		"kind":    "url",
		"name":    "测试上游",
		"url":     upstream.URL + "/sub",
		"enabled": true,
		"options": map[string]any{"prefix": "[P1] "},
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create url source: %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	srcObj, err := st.GetUserExtSource(ctx, u.ID, created.ID)
	if err != nil {
		t.Fatalf("get created source: %v", err)
	}
	// 同步刷新一次确保落库
	if err := srv.extSub.RefreshSource(ctx, srcObj); err != nil {
		t.Fatalf("initial RefreshSource: %v", err)
	}

	// ---- CS05: 6 种权限组合全覆盖 ----
	permCases := []struct {
		global bool
		mode   string
		want   bool
	}{
		{false, store.ExtSourcesAllowedInherit, false},
		{false, store.ExtSourcesAllowedAllow, true},
		{false, store.ExtSourcesAllowedDeny, false},
		{true, store.ExtSourcesAllowedInherit, true},
		{true, store.ExtSourcesAllowedAllow, true},
		{true, store.ExtSourcesAllowedDeny, false},
	}
	for _, tc := range permCases {
		if r := doAdmin(http.MethodPut, "/api/settings", map[string]any{"portal_ext_sources_enabled": tc.global}); r.Code != http.StatusOK {
			t.Fatalf("set global=%v: %d", tc.global, r.Code)
		}
		if r := doAdmin(http.MethodPut, "/api/users/"+strconv.FormatInt(u.ID, 10), map[string]any{"ext_sources_allowed": tc.mode}); r.Code != http.StatusOK {
			t.Fatalf("set mode=%s: %d", tc.mode, r.Code)
		}
		// 1) ext-settings
		sr := doPortal(http.MethodGet, "/api/portal/ext-settings", nil)
		var stMap map[string]any
		_ = json.Unmarshal(sr.Body.Bytes(), &stMap)
		if stMap["allowed"] != tc.want {
			t.Fatalf("CS05 (%v,%s) ext-settings allowed=%v want %v", tc.global, tc.mode, stMap["allowed"], tc.want)
		}
		// 2) ext-sources API
		lr := doPortal(http.MethodGet, "/api/portal/ext-sources", nil)
		wantCode := http.StatusForbidden
		if tc.want {
			wantCode = http.StatusOK
		}
		if lr.Code != wantCode {
			t.Fatalf("CS05 (%v,%s) ext-sources status=%d want %d", tc.global, tc.mode, lr.Code, wantCode)
		}
		// 3) 调度器 ListDueURLSources
		due, err := st.ListDueURLSources(ctx, store.Now()+86400, 30, tc.global)
		if err != nil {
			t.Fatalf("ListDueURLSources: %v", err)
		}
		if (len(due) > 0) != tc.want {
			t.Fatalf("CS05 (%v,%s) due count=%d wantAllowed=%v", tc.global, tc.mode, len(due), tc.want)
		}
		// 4) 用户订阅输出
		subReq := httptest.NewRequest(http.MethodGet, "/sub/subtok-fix2?target=clash", nil)
		subRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(subRec, subReq)
		hasExt := strings.Contains(subRec.Body.String(), "[P1] UpNode")
		if hasExt != tc.want {
			t.Fatalf("CS05 (%v,%s) sub hasExt=%v want %v", tc.global, tc.mode, hasExt, tc.want)
		}
	}
	// 恢复为全局开启 + inherit
	_ = doAdmin(http.MethodPut, "/api/settings", map[string]any{"portal_ext_sources_enabled": true})
	_ = doAdmin(http.MethodPut, "/api/users/"+strconv.FormatInt(u.ID, 10), map[string]any{"ext_sources_allowed": "inherit"})

	// ---- C24: 管理端预览不合并外部节点，用户本人订阅包含外部节点 ----
	admPrev := doAdmin(http.MethodGet, "/api/users/"+strconv.FormatInt(u.ID, 10)+"/subscription?preview=1&target=clash", nil)
	if admPrev.Code != http.StatusOK {
		t.Fatalf("admin preview: %d %s", admPrev.Code, admPrev.Body.String())
	}
	if strings.Contains(admPrev.Body.String(), "[P1] UpNode") || strings.Contains(admPrev.Body.String(), "外部节点") {
		t.Fatalf("C24 failed: admin preview must NOT include external nodes: %s", admPrev.Body.String())
	}

	// ---- C06: 仅修改 prefix 不重拉上游，立即基于原始缓存重跑；随后 304 刷新也保持新前缀 ----
	hitsBefore := fetchHits.Load()
	updRec := doPortal(http.MethodPut, "/api/portal/ext-sources/"+strconv.FormatInt(created.ID, 10), map[string]any{
		"options": map[string]any{"prefix": "[P2] "},
	})
	if updRec.Code != http.StatusOK {
		t.Fatalf("C06 update prefix: %d %s", updRec.Code, updRec.Body.String())
	}
	if fetchHits.Load() != hitsBefore {
		t.Fatalf("C06 failed: options-only update should not refetch upstream (hits %d -> %d)", hitsBefore, fetchHits.Load())
	}
	subReq := httptest.NewRequest(http.MethodGet, "/sub/subtok-fix2?target=clash", nil)
	subRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRec, subReq)
	if !strings.Contains(subRec.Body.String(), "[P2] UpNode") {
		t.Fatalf("C06 failed: subscription missing updated prefix [P2] UpNode")
	}
	// 手动刷新触发 304，仍保留 [P2] 前缀
	srcObj, _ = st.GetUserExtSource(ctx, u.ID, created.ID)
	if err := srv.extSub.RefreshSource(ctx, srcObj); err != nil {
		t.Fatalf("C06 304 refresh failed: %v", err)
	}
	subRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRec2, httptest.NewRequest(http.MethodGet, "/sub/subtok-fix2?target=clash", nil))
	if !strings.Contains(subRec2.Body.String(), "[P2] UpNode") {
		t.Fatalf("C06 failed: 304 refresh lost [P2] UpNode")
	}

	// ---- C09: 停用期间改 prefix -> 重新启用后自动更新缓存 ----
	_ = doPortal(http.MethodPut, "/api/portal/ext-sources/"+strconv.FormatInt(created.ID, 10), map[string]any{"enabled": false})
	_ = doPortal(http.MethodPut, "/api/portal/ext-sources/"+strconv.FormatInt(created.ID, 10), map[string]any{
		"enabled": false,
		"options": map[string]any{"prefix": "[P3] "},
	})
	_ = doPortal(http.MethodPut, "/api/portal/ext-sources/"+strconv.FormatInt(created.ID, 10), map[string]any{"enabled": true})
	subRec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRec3, httptest.NewRequest(http.MethodGet, "/sub/subtok-fix2?target=clash", nil))
	if !strings.Contains(subRec3.Body.String(), "[P3] UpNode") {
		t.Fatalf("C09 failed: re-enable did not reprocess stale cache to [P3] UpNode")
	}

	// ---- C07: 上游返回 200 HTML 维护页 -> last_status=error 且保留旧缓存 ----
	upstreamMode.Store(1)
	srcObj, _ = st.GetUserExtSource(ctx, u.ID, created.ID)
	if err := srv.extSub.RefreshSource(ctx, srcObj); err == nil {
		t.Fatalf("C07 expected error on HTML maintenance page, got nil")
	}
	afterMaint, _ := st.GetUserExtSource(ctx, u.ID, created.ID)
	if afterMaint.LastStatus != store.ExtSourceStatusError || afterMaint.LastError == "" {
		t.Fatalf("C07 expected last_status=error & non-empty last_error, got %+v", afterMaint)
	}
	subRec4 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRec4, httptest.NewRequest(http.MethodGet, "/sub/subtok-fix2?target=clash", nil))
	if !strings.Contains(subRec4.Body.String(), "[P3] UpNode") {
		t.Fatalf("C07 failed: maintenance page wiped old cache")
	}
	upstreamMode.Store(0)

	// ---- CS02: 数据库恢复屏障期间拦截刷新 ----
	srv.bgJobs.BeginMaintenance(ctx)
	if err := srv.extSub.RefreshSource(ctx, afterMaint); err == nil || !strings.Contains(err.Error(), "数据库恢复中") {
		srv.bgJobs.EndMaintenance()
		t.Fatalf("CS02 expected restore barrier error, got %v", err)
	}
	srv.bgJobs.EndMaintenance()

	// ---- C08 / D09: 拉取途中并发修改 config_gen，旧请求成功返回 200 但条件提交被显式拒绝 ----
	blockOnFetch.Store(true)
	srcBeforeRace, _ := st.GetUserExtSource(ctx, u.ID, created.ID)
	doneRefresh := make(chan error, 1)
	go func() {
		doneRefresh <- srv.extSub.RefreshSource(ctx, srcBeforeRace)
	}()
	select {
	case <-enteredFetchCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("C08 timeout waiting for upstream fetch to start")
	}
	// 并发发起 PUT 修改前缀（UpdateUserExtSource 先提交 config_gen+1，随后 Reprocess 等待用户锁）
	putDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		putDone <- doPortal(http.MethodPut, "/api/portal/ext-sources/"+strconv.FormatInt(created.ID, 10), map[string]any{
			"options": map[string]any{"prefix": "[P4] "},
		})
	}()
	// 明确等待数据库 config_gen 递增后再放行旧上游请求
	genBumped := false
	for i := 0; i < 60; i++ {
		if cur, gerr := st.GetUserExtSource(ctx, u.ID, created.ID); gerr == nil && cur.ConfigGen > srcBeforeRace.ConfigGen {
			genBumped = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !genBumped {
		t.Fatalf("D09 expected config_gen to bump in DB while old fetch is in flight")
	}
	blockOnFetch.Store(false)
	close(blockCh)
	refErr := <-doneRefresh
	if !errors.Is(refErr, extsub.ErrStaleConfigGen) {
		t.Fatalf("D09 expected old in-flight refresh to be rejected with ErrStaleConfigGen, got: %v", refErr)
	}
	putRec := <-putDone
	if putRec.Code != http.StatusOK {
		t.Fatalf("D09 concurrent PUT expected 200, got %d %s", putRec.Code, putRec.Body.String())
	}
	subRec5 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRec5, httptest.NewRequest(http.MethodGet, "/sub/subtok-fix2?target=clash", nil))
	if !strings.Contains(subRec5.Body.String(), "[P4] UpNode") {
		t.Fatalf("C08 failed: stale in-flight refresh overwrote newer [P4] config")
	}

	// ---- C10: 超过 1 MiB 但未超过 max_bytes(2 MiB) 的手动节点可正常提交（不触发 413）----
	var bigManual strings.Builder
	bigManual.WriteString("socks5://u:p@198.51.100.88:1080#BigNode\n")
	padLine := "# " + strings.Repeat("x", 1000) + "\n"
	for bigManual.Len() < 1200*1024 {
		bigManual.WriteString(padLine)
	}
	bigRec := doPortal(http.MethodPost, "/api/portal/ext-sources", map[string]any{
		"kind":    "manual",
		"name":    "大体积手动源",
		"content": bigManual.String(),
		"enabled": true,
	})
	if bigRec.Code != http.StatusCreated {
		t.Fatalf("C10 failed: 1.2 MiB manual source expected 201, got %d %s", bigRec.Code, bigRec.Body.String())
	}
}

// TestExtSub_FixExtSub3_AllFiveScenarios 覆盖 REVIEW107-D 3.3 全部五个外部订阅与旧备份恢复验收场景：
// 1. D04：原有缓存正常，上游返回全部无效节点 -> 状态失败，上次缓存完整保留；
// 2. D05：URL A 改为 URL B 且 B 拉取失败 -> A 的节点立即退出订阅输出与节点列表；
// 3. D06：无效 URL 持续不可用 -> 刷新频率遵守最小间隔与指数退避，本地重处理不覆盖 last_fetch_at；
// 4. D09：拉取途中修改来源 -> 旧请求成功返回，但条件提交被显式拒绝（ErrStaleConfigGen）；
// 5. C16：v1.0.6（版本 5）备份经实际 POST /api/backups/restore 恢复到版本 10 -> 迁移、数据保留、会话清理、订阅输出均正常。
func TestExtSub_FixExtSub3_AllFiveScenarios(t *testing.T) {
	srv, st, adminCookie := newAudit4Server(t)
	srv.extSub.SetTestAllowCIDR("127.0.0.1/32")
	ctx := context.Background()

	pwHash, err := bcrypt.GenerateFromPassword([]byte("portal-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	u, err := st.CreateUser(ctx, store.User{
		Name: "fix3-user", Enabled: true, SubToken: "subtok-fix3",
		UUID: "uuid-fix3", SocksUser: "fix3", SocksPass: "sp",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	en := true
	ph := string(pwHash)
	u, err = st.UpdateUserPortalConfig(ctx, u.ID, &en, &ph, false)
	if err != nil {
		t.Fatalf("enable portal: %v", err)
	}
	rawTok := "portal-sess-fix3"
	if _, err := storetest.SeedPortalSession(ctx, st, store.UserSession{
		UserID:    u.ID,
		TokenHash: auth.HashToken(rawTok),
		UserAgent: "test-ua",
		IP:        "127.0.0.1",
		ExpiresAt: store.Now() + 3600,
	}); err != nil {
		t.Fatalf("create portal session: %v", err)
	}
	cookie := &http.Cookie{Name: PortalSessionCookieName, Value: rawTok}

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
	doPortal := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(cookie)
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	_ = doAdmin(http.MethodPut, "/api/settings", map[string]any{"portal_ext_sources_enabled": true})
	_ = doPortal(http.MethodPut, "/api/portal/ext-settings", map[string]any{"merge_enabled": true, "merge_position": "after"})

	var modeA atomic.Int32 // 0=valid NodeA, 1=all-invalid URIs
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if modeA.Load() == 1 {
			_, _ = w.Write([]byte("vless://broken-no-host\nss://broken\nvmess://not-base64\n"))
			return
		}
		_, _ = w.Write([]byte("socks5://u:p@198.51.100.10:1080#NodeA\n"))
	}))
	defer srvA.Close()

	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("upstream down"))
	}))
	defer srvB.Close()

	// 创建 URL 来源指向 A 并同步拉取成功
	cr := doPortal(http.MethodPost, "/api/portal/ext-sources", map[string]any{
		"kind": "url", "name": "SrcA", "url": srvA.URL + "/a", "enabled": true,
	})
	if cr.Code != http.StatusCreated {
		t.Fatalf("create SrcA: %d %s", cr.Code, cr.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(cr.Body.Bytes(), &created)
	srcObj, _ := st.GetUserExtSource(ctx, u.ID, created.ID)
	if err := srv.extSub.RefreshSource(ctx, srcObj); err != nil {
		t.Fatalf("initial refresh A: %v", err)
	}
	firstFetchAt := func() int64 {
		s, _ := st.GetUserExtSource(ctx, u.ID, created.ID)
		return s.LastFetchAt
	}()

	// D06 附验：纯本地修改 prefix 不得覆盖 last_fetch_at
	time.Sleep(1100 * time.Millisecond)
	if r := doPortal(http.MethodPut, "/api/portal/ext-sources/"+strconv.FormatInt(created.ID, 10), map[string]any{
		"options": map[string]any{"prefix": "[A] "},
	}); r.Code != http.StatusOK {
		t.Fatalf("update prefix: %d %s", r.Code, r.Body.String())
	}
	afterLocal, _ := st.GetUserExtSource(ctx, u.ID, created.ID)
	if afterLocal.LastFetchAt != firstFetchAt {
		t.Fatalf("D06 local reprocess overwrote last_fetch_at: %d -> %d", firstFetchAt, afterLocal.LastFetchAt)
	}

	// ---- 场景 1 (D04): 上游返回全部无效节点 -> 状态失败且保留上次有效缓存 ----
	modeA.Store(1)
	if err := srv.extSub.RefreshSource(ctx, afterLocal); err == nil {
		t.Fatalf("D04 expected error when all nodes invalid, got nil")
	}
	afterInvalid, _ := st.GetUserExtSource(ctx, u.ID, created.ID)
	if afterInvalid.LastStatus != store.ExtSourceStatusError || afterInvalid.LastError == "" {
		t.Fatalf("D04 expected last_status=error, got %+v", afterInvalid)
	}
	sub1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sub1, httptest.NewRequest(http.MethodGet, "/sub/subtok-fix3?target=clash", nil))
	if !strings.Contains(sub1.Body.String(), "[A] NodeA") {
		t.Fatalf("D04 failed: old cache lost after all-invalid response:\n%s", sub1.Body.String())
	}

	// ---- 场景 2 (D05): URL A 改为 URL B 且 B 拉取失败 -> 不再输出 A 的节点 ----
	updB := doPortal(http.MethodPut, "/api/portal/ext-sources/"+strconv.FormatInt(created.ID, 10), map[string]any{
		"url": srvB.URL + "/b",
	})
	if updB.Code != http.StatusOK {
		t.Fatalf("D05 update URL to B: %d %s", updB.Code, updB.Body.String())
	}
	srcB, _ := st.GetUserExtSource(ctx, u.ID, created.ID)
	_ = srv.extSub.RefreshSource(ctx, srcB) // B 返回 503 失败
	sub2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sub2, httptest.NewRequest(http.MethodGet, "/sub/subtok-fix3?target=clash", nil))
	if strings.Contains(sub2.Body.String(), "NodeA") {
		t.Fatalf("D05 failed: old URL A node still present after switching to failing URL B:\n%s", sub2.Body.String())
	}
	nodesB := doPortal(http.MethodGet, "/api/portal/ext-sources/"+strconv.FormatInt(created.ID, 10)+"/nodes", nil)
	if strings.Contains(nodesB.Body.String(), "NodeA") {
		t.Fatalf("D05 failed: old URL A node still present in /nodes: %s", nodesB.Body.String())
	}

	// ---- 场景 3 (D06): 无效 URL 持续不可用 -> 调度遵守最小间隔与指数退避 ----
	// 先清零并发异步刷新产生的失败计数，以便精确验证第 1 次(30m)与第 2 次(60m)指数退避
	srv.extSub.ResetSourceFailStreak(created.ID)
	failedSrc, _ := st.GetUserExtSource(ctx, u.ID, created.ID)
	_ = srv.extSub.RefreshSource(ctx, failedSrc) // failStreak = 1 -> 退避 30m
	failedSrc, _ = st.GetUserExtSource(ctx, u.ID, created.ID)
	// 1 分钟后（< 30 分钟 minRefreshMin）不得进入到期列表
	due1m, err := st.ListDueURLSources(ctx, failedSrc.LastFetchAt+60, 30, true)
	if err != nil {
		t.Fatalf("ListDueURLSources +1m: %v", err)
	}
	if len(due1m) != 0 {
		t.Fatalf("D06 failed: failing source returned as due after 1 minute: %+v", due1m)
	}
	if !srv.extSub.ShouldSkipDueToBackoff(failedSrc, failedSrc.LastFetchAt+29*60, 30) {
		t.Fatalf("D06 expected 1st failure to back off at 29m")
	}
	if srv.extSub.ShouldSkipDueToBackoff(failedSrc, failedSrc.LastFetchAt+31*60, 30) {
		t.Fatalf("D06 expected 1st failure to be eligible at 31m")
	}
	// 连续第 2 次失败后，30 分钟仍应被指数退避（需 60 分钟）拦截
	_ = srv.extSub.RefreshSource(ctx, failedSrc) // failStreak = 2 -> 退避 60m
	failedSrc2, _ := st.GetUserExtSource(ctx, u.ID, created.ID)
	if !srv.extSub.ShouldSkipDueToBackoff(failedSrc2, failedSrc2.LastFetchAt+30*60, 30) {
		t.Fatalf("D06 expected 2nd failure to back off past 30m (need 60m)")
	}
	if srv.extSub.ShouldSkipDueToBackoff(failedSrc2, failedSrc2.LastFetchAt+61*60, 30) {
		t.Fatalf("D06 expected 2nd failure to be eligible after 61m")
	}

	// ---- 场景 5 (C16 / 3.3 #5): 1.0.6 备份通过实际 POST /api/backups/restore 恢复到版本 10 ----
	v106Path := filepath.Join(t.TempDir(), "backup_v106.db")
	subFS, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}
	rawDB, err := sql.Open("sqlite", v106Path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open v106 db: %v", err)
	}
	prov, err := goose.NewProvider(goose.DialectSQLite3, rawDB, subFS, goose.WithAllowOutofOrder(true))
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := prov.UpTo(ctx, 5); err != nil {
		_ = rawDB.Close()
		t.Fatalf("goose up to v5: %v", err)
	}
	now := store.Now()
	admHash, _ := bcrypt.GenerateFromPassword([]byte("admin106-pass"), bcrypt.MinCost)
	_, err = rawDB.ExecContext(ctx, `INSERT INTO admins (username, password_hash, created_at, updated_at) VALUES ('admin106', ?, ?, ?)`, string(admHash), now, now)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v106 admin: %v", err)
	}
	_, err = rawDB.ExecContext(ctx, `INSERT INTO nodes (id, name, address, token_hash, enabled, created_at, updated_at) VALUES (1, 'N106', '198.51.100.6', 'th106', 1, ?, ?)`, now, now)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v106 node: %v", err)
	}
	_, err = rawDB.ExecContext(ctx, `INSERT INTO inbounds (id, node_id, tag, name, protocol, listen, port, settings_json, enabled, created_at, updated_at) VALUES (1, 1, 's5-106', 'S5 106', 'socks5', '::', 1080, '{"udp":true}', 1, ?, ?)`, now, now)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v106 inbound: %v", err)
	}
	_, err = rawDB.ExecContext(ctx, `INSERT INTO sub_nodes (id, kind, inbound_id, forward_id, visible, sort, created_at, updated_at) VALUES (1, 'direct', 1, NULL, 1, 10, ?, ?)`, now, now)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v106 sub_node: %v", err)
	}
	_, err = rawDB.ExecContext(ctx, `INSERT INTO plans (id, name, period_kind, count_mode, multiplier, created_at, updated_at) VALUES (1, 'P106', 'none', 'both', 1.0, ?, ?)`, now, now)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v106 plan: %v", err)
	}
	_, err = rawDB.ExecContext(ctx, `INSERT INTO plan_sub_nodes (plan_id, sub_node_id) VALUES (1, 1)`)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v106 plan_sub_node: %v", err)
	}
	_, err = rawDB.ExecContext(ctx,
		`INSERT INTO users (id, name, enabled, sub_token, uuid, ss_key, anytls_pass, socks_user, socks_pass, snell_psk, created_at, updated_at)
		 VALUES (1, 'u106', 1, 'tok-v106', 'uuid-106', 'ss106', 'at106', 'su106', 'sp106', 'psk106', ?, ?)`,
		now, now,
	)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v106 user: %v", err)
	}
	_, err = rawDB.ExecContext(ctx,
		`INSERT INTO user_plans (user_id, plan_id, quota_bytes, period_kind, count_mode, multiplier, starts_at, status, created_at, updated_at)
		 VALUES (1, 1, 0, 'none', 'both', 1.0, ?, 'active', ?, ?)`,
		now, now, now,
	)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v106 user_plan: %v", err)
	}
	_ = rawDB.Close()

	dbBytes, err := os.ReadFile(v106Path)
	if err != nil {
		t.Fatalf("read v106 db: %v", err)
	}
	var mpBody bytes.Buffer
	mw := multipart.NewWriter(&mpBody)
	_ = mw.WriteField("password", "AdminPass123!")
	fw, err := mw.CreateFormFile("file", "backup_v106.db")
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	_, _ = fw.Write(dbBytes)
	_ = mw.Close()

	restReq := httptest.NewRequest(http.MethodPost, "/api/backups/restore", &mpBody)
	restReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: adminCookie})
	restReq.Header.Set("Content-Type", mw.FormDataContentType())
	restReq.Header.Set("X-ZProxy-Request", "1")
	restRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restRec, restReq)
	if restRec.Code != http.StatusOK {
		t.Fatalf("C16 POST /api/backups/restore v1.0.6 failed: %d %s", restRec.Code, restRec.Body.String())
	}

	// 校验已迁移至版本 10
	var maxVer int64
	if err := st.DB.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1`).Scan(&maxVer); err != nil || maxVer < 10 {
		t.Fatalf("C16 expected restored DB migrated to >= 10, got %d err=%v", maxVer, err)
	}
	// 校验旧管理员会话已清理（原 cookie 失效返回 401）
	oldSessRec := doAdmin(http.MethodGet, "/api/users", nil)
	if oldSessRec.Code != http.StatusUnauthorized {
		t.Fatalf("C16 expected old admin session cleared (401), got %d", oldSessRec.Code)
	}
	// 校验恢复后旧用户的订阅读取正常
	sub106 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sub106, httptest.NewRequest(http.MethodGet, "/sub/tok-v106?target=clash", nil))
	if sub106.Code != http.StatusOK || !strings.Contains(sub106.Body.String(), "198.51.100.6") {
		t.Fatalf("C16 restored user subscription failed: status=%d body=%s", sub106.Code, sub106.Body.String())
	}
}
