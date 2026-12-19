package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func newStatusPageTestServer(t *testing.T, webDir string, opts ...server.Option) (*server.Server, *store.Store, *hub.Hub) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	var buf bytes.Buffer
	buf.WriteString("listen: 127.0.0.1:0\ndata_dir: " + t.TempDir() + "\n")
	if webDir != "" {
		buf.WriteString("web_dir: " + webDir + "\n")
	}
	if err := os.WriteFile(cfgPath, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })

	defaultOpts := []server.Option{
		server.WithAlerts(alerts.NewService(st, cfg.DataDir, log, alerts.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))),
	}
	defaultOpts = append(defaultOpts, opts...)
	srv := server.New(&cfg, st, authSvc, h, log, defaultOpts...)
	return srv, st, h
}

func loginAdminAtPath(t *testing.T, srv *server.Server, prefix string) *http.Cookie {
	t.Helper()
	body := bytes.NewBufferString(`{"username":"admin","password":"adminpass"}`)
	req := httptest.NewRequest(http.MethodPost, prefix+"/api/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.50:12345"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login at %s failed: %d %s", prefix, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			return c
		}
	}
	t.Fatalf("session cookie not found")
	return nil
}

func putSettingsJSON(t *testing.T, srv *server.Server, prefix string, cookie *http.Cookie, payload map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPut, prefix+"/api/settings", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	req.RemoteAddr = "203.0.113.50:12345"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func assertFake404(t *testing.T, rec *httptest.ResponseRecorder, label string) {
	t.Helper()
	if rec.Code != http.StatusNotFound {
		t.Errorf("%s: want 404, got %d (body=%q)", label, rec.Code, rec.Body.String())
		return
	}
	ct := rec.Header().Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "text/html") {
		t.Errorf("%s: want text/html Content-Type, got %q", label, ct)
	}
	for k := range rec.Header() {
		if strings.HasPrefix(strings.ToLower(k), "x-zproxy") {
			t.Errorf("%s: leaked header %s", label, k)
		}
	}
	body := rec.Body.String()
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		t.Errorf("%s: fake 404 must not return JSON, got %q", label, body)
	}
	if !strings.Contains(body, "404") || !strings.Contains(body, "页面不存在") {
		t.Errorf("%s: fake 404 body missing expected Chinese 404 content: %q", label, body)
	}
	if strings.Contains(strings.ToLower(body), "zproxy") {
		t.Errorf("%s: fake 404 body leaked zproxy keyword", label)
	}
}

func TestStatusPageSettingsValidation(t *testing.T) {
	srv, st, _ := newStatusPageTestServer(t, "")
	cookie := loginAdminAtPath(t, srv, "")

	// 1. 仅开启状态页但未设置 admin_path 和 portal_path -> 400
	rec := putSettingsJSON(t, srv, "", cookie, map[string]any{
		"status_page_enabled": true,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("enable without custom paths: want 400, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. 设置了 admin_path 但未设置 portal_path -> 400
	rec = putSettingsJSON(t, srv, "", cookie, map[string]any{
		"admin_path":          "/adm-secret",
		"status_page_enabled": true,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("enable without portal_path: want 400, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. admin_path 与 portal_path 冲突 -> 400
	rec = putSettingsJSON(t, srv, "", cookie, map[string]any{
		"admin_path":          "/same-path",
		"portal_path":         "/same-path",
		"status_page_enabled": true,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("conflicting admin_path and portal_path: want 400, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. 保留路径被拒绝 -> 400
	for _, bad := range []string{"/api", "/status.json", "/portal", "/login", "/ws", "/sub", "/ab", "/bad!path"} {
		rec = putSettingsJSON(t, srv, "", cookie, map[string]any{
			"portal_path": bad,
		})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("portal_path=%q: want 400, got %d (%s)", bad, rec.Code, rec.Body.String())
		}
	}

	// 5. 合法配置启用成功，并记录 settings.status_page 审计日志
	rec = putSettingsJSON(t, srv, "", cookie, map[string]any{
		"admin_path":           "/adm-secret",
		"portal_path":          "/usr-secret",
		"status_page_enabled":  true,
		"status_page_title":    "生产节点监控",
		"status_page_subtitle": "全球可用性",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("valid status page enable: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// SEC-02: 启用状态页或自定义门户路径后，根路径 /api/portal/config 必须隐藏返回 404
	rootReq := httptest.NewRequest(http.MethodGet, "/api/portal/config", nil)
	rootReq.RemoteAddr = "203.0.113.50:12345"
	rootRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rootRec, rootReq)
	if rootRec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/portal/config under custom portal_path: want 404, got %d", rootRec.Code)
	}

	// 验证自定义门户前缀下的 /usr-secret/api/portal/config 返回新字段
	req := httptest.NewRequest(http.MethodGet, "/usr-secret/api/portal/config", nil)
	req.RemoteAddr = "203.0.113.50:12345"
	cfgRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cfgRec, req)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("GET /usr-secret/api/portal/config: want 200, got %d", cfgRec.Code)
	}
	var portalCfg map[string]any
	if err := json.Unmarshal(cfgRec.Body.Bytes(), &portalCfg); err != nil {
		t.Fatalf("unmarshal portal config: %v", err)
	}
	if portalCfg["portal_path"] != "/usr-secret" || portalCfg["portal_base"] != "/usr-secret" || portalCfg["status_page_enabled"] != true {
		t.Fatalf("unexpected portal config: %#v", portalCfg)
	}

	// 验证审计日志
	logs, err := st.ListAuditLogs(context.Background(), 20, 0)
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	foundAudit := false
	for _, l := range logs {
		if l.Action == "settings.status_page" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected settings.status_page audit log, got %+v", logs)
	}
}

func TestStatusJSONFilteringCacheAndRateLimit(t *testing.T) {
	var nowSec atomic.Int64
	nowSec.Store(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).Unix())
	nowFn := func() time.Time { return time.Unix(nowSec.Load(), 0) }

	srv, st, _ := newStatusPageTestServer(t, "", server.WithStatusPageNow(nowFn))
	ctx := context.Background()

	// 未启用时 /status.json 返回 404
	req := httptest.NewRequest(http.MethodGet, "/status.json", nil)
	req.RemoteAddr = "203.0.113.60:1234"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled /status.json: want 404, got %d", rec.Code)
	}

	// 创建两个节点：仅节点 1 纳入展示且配置别名；节点 2 不应出现
	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "RealSecretName-HK", Address: "198.51.100.77", CountryCode: "JP", TokenHash: auth.HashToken("tok-1")})
	if err != nil {
		t.Fatalf("create node 1: %v", err)
	}
	_, err = st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "HiddenNode-US", Address: "203.0.113.88", CountryCode: "US", TokenHash: auth.HashToken("tok-2")})
	if err != nil {
		t.Fatalf("create node 2: %v", err)
	}

	cookie := loginAdminAtPath(t, srv, "")
	rec = putSettingsJSON(t, srv, "", cookie, map[string]any{
		"admin_path":           "/adm-x9",
		"portal_path":          "/usr-x9",
		"status_page_enabled":  true,
		"status_page_title":    "服务器状态",
		"status_page_subtitle": "实时探针",
		"status_page_nodes": []map[string]any{
			{"node_id": n1.ID, "alias": "东京 · 01"},
		},
		"status_page_fields": map[string]bool{
			"online":    true,
			"cpu":       true,
			"mem":       true,
			"disk":      true,
			"net_speed": false,
			"traffic":   false,
			"uptime":    true,
			"load":      false,
			"region":    true,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable status page: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 第 1 次请求 /status.json
	req = httptest.NewRequest(http.MethodGet, "/status.json", nil)
	req.RemoteAddr = "198.51.100.10:1234"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /status.json: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	for _, forbidden := range []string{"RealSecretName-HK", "HiddenNode-US", "198.51.100.77", "203.0.113.88", "node_id", "agent_version", "zproxy"} {
		if strings.Contains(strings.ToLower(raw), strings.ToLower(forbidden)) {
			t.Errorf("/status.json leaked forbidden substring %q: %s", forbidden, raw)
		}
	}

	var doc struct {
		Title     string           `json:"title"`
		Subtitle  string           `json:"subtitle"`
		UpdatedAt int64            `json:"updated_at"`
		Servers   []map[string]any `json:"servers"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshal /status.json: %v", err)
	}
	if doc.Title != "服务器状态" || doc.Subtitle != "实时探针" {
		t.Errorf("unexpected title/subtitle: %q / %q", doc.Title, doc.Subtitle)
	}
	if len(doc.Servers) != 1 {
		t.Fatalf("want 1 server, got %d", len(doc.Servers))
	}
	srvItem := doc.Servers[0]
	if srvItem["alias"] != "东京 · 01" || srvItem["region"] != "JP" {
		t.Errorf("unexpected server item: %#v", srvItem)
	}
	for _, omitted := range []string{"net_in", "net_out", "traffic_in", "traffic_out", "load"} {
		if _, exists := srvItem[omitted]; exists {
			t.Errorf("disabled field %q should be omitted, got %#v", omitted, srvItem)
		}
	}

	// 5 秒缓存测试：2 秒后请求应返回完全相同的 updated_at
	nowSec.Add(2)
	req2 := httptest.NewRequest(http.MethodGet, "/status.json", nil)
	req2.RemoteAddr = "198.51.100.11:1234"
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	var doc2 struct {
		UpdatedAt int64 `json:"updated_at"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &doc2)
	if doc2.UpdatedAt != doc.UpdatedAt {
		t.Errorf("expected cached updated_at=%d within 5s, got %d", doc.UpdatedAt, doc2.UpdatedAt)
	}

	// 超过 5 秒后应刷新缓存
	nowSec.Add(4)
	req3 := httptest.NewRequest(http.MethodGet, "/status.json", nil)
	req3.RemoteAddr = "198.51.100.12:1234"
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, req3)
	var doc3 struct {
		UpdatedAt int64 `json:"updated_at"`
	}
	_ = json.Unmarshal(rec3.Body.Bytes(), &doc3)
	if doc3.UpdatedAt <= doc.UpdatedAt {
		t.Errorf("expected refreshed updated_at > %d after 6s, got %d", doc.UpdatedAt, doc3.UpdatedAt)
	}

	// 单 IP 30 次/分钟限频测试
	limitIP := "198.51.100.99:5555"
	for i := 0; i < 30; i++ {
		r := httptest.NewRequest(http.MethodGet, "/status.json", nil)
		r.RemoteAddr = limitIP
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("request %d/%d should succeed, got %d", i+1, 30, w.Code)
		}
	}
	r31 := httptest.NewRequest(http.MethodGet, "/status.json", nil)
	r31.RemoteAddr = limitIP
	w31 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w31, r31)
	if w31.Code != http.StatusTooManyRequests {
		t.Fatalf("31st request: want 429, got %d", w31.Code)
	}
	if strings.HasPrefix(strings.TrimSpace(w31.Body.String()), "{") {
		t.Errorf("429 response should be plain text, not JSON: %q", w31.Body.String())
	}
}

func TestStatusPageRouteHidingAndRestore(t *testing.T) {
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<!doctype html><html><body>PANEL:%ZP_BASE%</body></html>"), 0o644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "status.html"), []byte("<!doctype html><html><body>STATUS:%ZP_BASE%</body></html>"), 0o644); err != nil {
		t.Fatalf("write status.html: %v", err)
	}

	srv, _, _ := newStatusPageTestServer(t, webDir)
	cookie := loginAdminAtPath(t, srv, "")

	// 启用状态页
	rec := putSettingsJSON(t, srv, "", cookie, map[string]any{
		"admin_path":          "/adm-panel",
		"portal_path":         "/usr-portal",
		"status_page_enabled": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable status page: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 首页返回 status.html
	for _, p := range []string{"/", "/index.html"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.RemoteAddr = "203.0.113.10:1234"
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "STATUS:/") {
			t.Errorf("GET %s: want 200 STATUS:/, got %d %q", p, w.Code, w.Body.String())
		}
	}

	// 后台与门户路径返回主面板 index.html
	for _, p := range []string{"/adm-panel", "/adm-panel/login", "/usr-portal", "/usr-portal/login"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.RemoteAddr = "203.0.113.10:1234"
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "PANEL:/") {
			t.Errorf("GET %s: want 200 PANEL:/, got %d %q", p, w.Code, w.Body.String())
		}
	}

	// 所有隐藏路径返回伪装 404 HTML
	hiddenPaths := []string{
		"/api/nodes",
		"/api/auth/me",
		"/sub/wrong-token-123456",
		"/ws",
		"/api/agent/ws",
		"/healthz",
		"/random/path/not-here",
		"/api/portal/../users",
		"/usr-portal/api/nodes",
		"/assets/missing.js",
	}
	for _, p := range hiddenPaths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.RemoteAddr = "203.0.113.10:1234"
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		assertFake404(t, w, "GET "+p)
	}

	// 本机回环访问 /healthz 仍返回 200 纯文本供容器健康检查使用
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "ok" {
		t.Errorf("loopback GET /healthz: want 200 ok, got %d %q", w.Code, w.Body.String())
	}

	// 门户配置接口在 <portal_path>/api/portal/config 下可访问
	req = httptest.NewRequest(http.MethodGet, "/usr-portal/api/portal/config", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("GET /usr-portal/api/portal/config: want 200, got %d %q", w.Code, w.Body.String())
	}

	// 在新后台路径重新登录并关闭状态页 -> 恢复原样
	newCookie := loginAdminAtPath(t, srv, "/adm-panel")
	rec = putSettingsJSON(t, srv, "/adm-panel", newCookie, map[string]any{
		"status_page_enabled": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("disable status page: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "PANEL:/") {
		t.Errorf("after disable GET /: want 200 PANEL:/, got %d %q", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Errorf("after disable GET /healthz: want 200 ok json, got %d %q", w.Code, w.Body.String())
	}
}
