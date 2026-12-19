package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func newIPListTestEnv(t *testing.T, webDir string) (*Server, *store.Store, *hub.Hub, *http.Cookie) {
	t.Helper()
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dataDir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	// 构建小型测试 ASN CSV，供 ASN 搜索/批量查询/名单生成与 lookup 测试使用
	ipgeoDir := t.TempDir()
	asnCSV := "1.1.1.0,1.1.1.255,13335,Cloudflare Inc\n" +
		"1.0.0.0,1.0.0.255,13335,Cloudflare Inc\n" +
		"8.8.8.0,8.8.8.255,15169,Google LLC\n" +
		"2606:4700:4700::,2606:4700:4700::ffff,13335,Cloudflare Inc\n"
	if err := os.WriteFile(filepath.Join(ipgeoDir, "dbip-asn-lite.csv"), []byte(asnCSV), 0o600); err != nil {
		t.Fatalf("write asn csv: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	geoSvc := ipgeo.Open(ipgeoDir, dataDir, log)
	t.Cleanup(func() { geoSvc.Close() })

	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	var buf bytes.Buffer
	buf.WriteString("listen: 127.0.0.1:0\ndata_dir: " + dataDir + "\n")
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

	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })

	srv := New(&cfg, st, authSvc, h, log,
		WithIPGeo(geoSvc),
		WithAlerts(alerts.NewService(st, cfg.DataDir, log, alerts.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))),
	)
	srv.ipList.fetcher.AllowPrivateIPs = true

	// 登录管理员
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.10:12345"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookie = c
			break
		}
	}
	if cookie == nil {
		t.Fatalf("missing session cookie")
	}
	return srv, st, h, cookie
}

func doAdminJSON(t *testing.T, srv *Server, cookie *http.Cookie, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	req.AddCookie(cookie)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.10:12345"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// TestSection11PortalPathMetaAndConflict 验证 §1.1：HTML meta 注入、Cache-Control/ETag 与路由重名校验。
func TestSection11PortalPathMetaAndConflict(t *testing.T) {
	webDir := t.TempDir()
	indexHTML := `<!doctype html><html><head><meta charset="utf-8"><title>ZProxy</title></head><body><div id="root"></div></body></html>`
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte(indexHTML), 0o644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "status.html"), []byte("<html><body>status</body></html>"), 0o644); err != nil {
		t.Fatalf("write status.html: %v", err)
	}

	srv, _, _, cookie := newIPListTestEnv(t, webDir)

	// 1. admin_path 为 "/" 时，portal_path=/users 必须被拒绝（400）
	rec := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/settings", map[string]any{
		"portal_path": "/users",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for portal_path=/users with root admin_path, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. 自定义 admin_path=/my-admin1 + portal_path=/users + status_page_enabled=true 允许保存
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/api/settings", map[string]any{
		"admin_path":          "/my-admin1",
		"portal_path":         "/users",
		"status_page_enabled": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for custom admin_path + portal_path=/users, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. 访问 /users 与 /users/login 必须注入 portal meta，Cache-Control: no-cache，带 ETag
	reqPortal := httptest.NewRequest(http.MethodGet, "/users/login", nil)
	recPortal := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recPortal, reqPortal)
	if recPortal.Code != http.StatusOK {
		t.Fatalf("GET /users/login got %d", recPortal.Code)
	}
	wantPortalMeta := `<meta name="zproxy-app" content="portal" data-prefix="/users">`
	if !strings.Contains(recPortal.Body.String(), wantPortalMeta) {
		t.Fatalf("portal html missing meta %s: %s", wantPortalMeta, recPortal.Body.String())
	}
	if cc := recPortal.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("expected Cache-Control: no-cache, got %q", cc)
	}
	etagPortal := recPortal.Header().Get("ETag")
	if etagPortal == "" {
		t.Fatalf("expected ETag header")
	}

	// 4. 访问 /my-admin1 必须注入 admin meta，且 ETag 与 portal 不同
	reqAdmin := httptest.NewRequest(http.MethodGet, "/my-admin1/nodes", nil)
	recAdmin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK {
		t.Fatalf("GET /my-admin1/nodes got %d", recAdmin.Code)
	}
	wantAdminMeta := `<meta name="zproxy-app" content="admin" data-prefix="/my-admin1">`
	if !strings.Contains(recAdmin.Body.String(), wantAdminMeta) {
		t.Fatalf("admin html missing meta %s: %s", wantAdminMeta, recAdmin.Body.String())
	}
	if recAdmin.Header().Get("ETag") == etagPortal {
		t.Fatalf("expected different ETag for admin vs portal HTML")
	}

	// 5. 把 admin_path 改回 "/" 时因 portal_path=/users 冲突必须被拒绝
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/my-admin1/api/settings", map[string]any{
		"admin_path":          "/",
		"status_page_enabled": false,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when resetting admin_path to / with portal_path=/users, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. admin_path=/nodes 也允许
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/my-admin1/api/settings", map[string]any{
		"admin_path": "/nodes",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin_path=/nodes, got %d: %s", rec.Code, rec.Body.String())
	}
	reqNodesAdmin := httptest.NewRequest(http.MethodGet, "/nodes", nil)
	recNodesAdmin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recNodesAdmin, reqNodesAdmin)
	wantNodesMeta := `<meta name="zproxy-app" content="admin" data-prefix="/nodes">`
	if !strings.Contains(recNodesAdmin.Body.String(), wantNodesMeta) {
		t.Fatalf("admin /nodes html missing meta %s: %s", wantNodesMeta, recNodesAdmin.Body.String())
	}
}

// TestIPListsCRUDPreviewDownloadAndLookup 验证 IPLIST1 全链路（含 §8 ASN 补充与合并管理）。
func TestIPListsCRUDPreviewDownloadAndLookup(t *testing.T) {
	srv, st, h, cookie := newIPListTestEnv(t, "")
	ctx := context.Background()

	// 创建 2 个节点与 1 个用户
	tok1 := "node-token-1-secret"
	tok2 := "node-token-2-secret"
	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-1", Address: "198.18.0.10", TokenHash: auth.HashToken(tok1)})
	if err != nil {
		t.Fatalf("create node1: %v", err)
	}
	if _, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-2", Address: "198.18.0.20", TokenHash: auth.HashToken(tok2)}); err != nil {
		t.Fatalf("create node2: %v", err)
	}
	u1, err := st.CreateUser(ctx, store.User{Name: "alice", UUID: "11111111-1111-1111-1111-111111111111", Enabled: true, SubToken: "subtok1"})
	if err != nil {
		t.Fatalf("create user1: %v", err)
	}
	// 写入已知客户端 IP 记录（1.1.1.42）
	if err := st.UpsertKnownClientIPsBatch(ctx, []store.KnownClientIPRecord{
		{UserID: u1.ID, IP: "1.1.1.42", LastSeen: store.Now()},
	}); err != nil {
		t.Fatalf("record known ip: %v", err)
	}

	// 1. Countries & ASNs (search + batch lookup §8)
	rec := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/ip-lists/countries", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"HK"`) {
		t.Fatalf("countries failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAdminJSON(t, srv, cookie, http.MethodGet, "/api/ip-lists/asns?q=Cloudflare", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `13335`) {
		t.Fatalf("asns search failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAdminJSON(t, srv, cookie, http.MethodGet, "/api/ip-lists/asns?asns=AS13335,999999", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("asns batch failed: %d %s", rec.Code, rec.Body.String())
	}
	var asnBatch struct {
		Items []ipgeo.ASNItem `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &asnBatch)
	if len(asnBatch.Items) != 1 || asnBatch.Items[0].ASN != 13335 || asnBatch.Items[0].PrefixCount != 3 {
		t.Fatalf("unexpected asn batch items: %+v", asnBatch.Items)
	}

	// 2. Preview ASN 13335：应命中已知用户 alice
	rec = doAdminJSON(t, srv, cookie, http.MethodPost, "/api/ip-lists/preview", map[string]any{
		"kind": "asn",
		"asns": []uint32{13335},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview failed: %d %s", rec.Code, rec.Body.String())
	}
	var prev struct {
		PrefixCountV4 int                 `json:"prefix_count_v4"`
		PrefixCountV6 int                 `json:"prefix_count_v6"`
		Users         []ipListPreviewUser `json:"users"`
		UserTotal     int                 `json:"user_total"`
		Samples       []string            `json:"samples"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &prev)
	if prev.PrefixCountV4 != 2 || prev.PrefixCountV6 != 1 || prev.UserTotal != 1 || len(prev.Users) != 1 || prev.Users[0].Name != "alice" {
		t.Fatalf("unexpected preview: %+v", prev)
	}

	// 3. 创建 ASN 名单（仅作用于 node-1）
	rec = doAdminJSON(t, srv, cookie, http.MethodPost, "/api/ip-lists", map[string]any{
		"name":     "Cloudflare ASN",
		"kind":     "asn",
		"asns":     []uint32{13335},
		"action":   "block",
		"enabled":  true,
		"node_ids": []int64{n1.ID},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create asn list failed: %d %s", rec.Code, rec.Body.String())
	}
	var created store.IPList
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.ID <= 0 || created.PrefixCountV4 != 2 || created.PrefixCountV6 != 1 {
		t.Fatalf("unexpected created list: %+v", created)
	}
	if len(created.ASNs) != 1 || created.ASNs[0].Name != "Cloudflare Inc" {
		t.Fatalf("expected enriched ASN name, got %+v", created.ASNs)
	}

	// 从库读取 sha256
	dbList, err := st.GetIPList(ctx, created.ID)
	if err != nil || dbList.SHA256 == "" {
		t.Fatalf("db list missing sha256: %+v, err=%v", dbList, err)
	}

	// 4. Agent 下载正文校验
	// 4a. 无令牌 -> 401
	reqDL := httptest.NewRequest(http.MethodGet, "/api/agent/ip-lists/"+dbList.SHA256, nil)
	recDL := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDL, reqDL)
	if recDL.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recDL.Code)
	}

	// 4b. node-2 未分配该名单 -> 404
	reqDL2 := httptest.NewRequest(http.MethodGet, "/api/agent/ip-lists/"+dbList.SHA256, nil)
	reqDL2.Header.Set("Authorization", "Bearer "+tok2)
	recDL2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDL2, reqDL2)
	if recDL2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unassigned node-2, got %d", recDL2.Code)
	}

	// 4c. node-1 下载（带 gzip）-> 200 且正文规范化
	reqDL1 := httptest.NewRequest(http.MethodGet, "/api/agent/ip-lists/"+dbList.SHA256, nil)
	reqDL1.Header.Set("Authorization", "Bearer "+tok1)
	reqDL1.Header.Set("Accept-Encoding", "gzip")
	recDL1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDL1, reqDL1)
	if recDL1.Code != http.StatusOK || recDL1.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected 200 gzip for node-1, got %d ce=%q", recDL1.Code, recDL1.Header().Get("Content-Encoding"))
	}
	gzr, err := gzip.NewReader(recDL1.Body)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	plain, _ := io.ReadAll(gzr)
	_ = gzr.Close()
	if string(plain) != "1.0.0.0/24\n1.1.1.0/24\n2606:4700:4700::/112\n" {
		t.Fatalf("unexpected downloaded list body: %q", string(plain))
	}

	// 5. HandleReport 上报状态与命中（不产生配置变更历史）
	histBefore, _ := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{ObjectType: "ip_list", Limit: 50})
	srv.ipList.HandleReport(ctx, n1.ID, n1.Name, wire.IPListReport{
		Time:     store.Now(),
		Revision: 100,
		State:    "userspace_only",
		Hits: []wire.IPListHit{
			{ListID: created.ID, Count: 7, Packets: 12, LastSeen: store.Now()},
		},
	})
	histAfter, _ := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{ObjectType: "ip_list", Limit: 50})
	if len(histAfter) != len(histBefore) {
		t.Fatalf("hit report must not generate config history: before=%d after=%d", len(histBefore), len(histAfter))
	}
	dbAfterHit, _ := st.GetIPList(ctx, created.ID)
	if dbAfterHit.HitCount != 7 || dbAfterHit.HitPackets != 12 {
		t.Fatalf("expected hit_count=7 hit_packets=12, got %d/%d", dbAfterHit.HitCount, dbAfterHit.HitPackets)
	}

	// GET /api/ip-lists/nodes 应包含 node-1 的 userspace_only 状态
	recNodes := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/ip-lists/nodes", nil)
	if recNodes.Code != http.StatusOK || !strings.Contains(recNodes.Body.String(), `"userspace_only"`) {
		t.Fatalf("nodes status failed: %d %s", recNodes.Code, recNodes.Body.String())
	}

	// 6. URL 名单 + >90% 骤降保护（使用不相邻的 /24 避免被 CIDR 合并）
	var urlBody string
	for i := 1; i <= 20; i++ {
		urlBody += "45.33." + strconv.Itoa(i*2) + ".0/24\n"
	}
	urlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(urlBody))
	}))
	defer urlSrv.Close()

	recURL := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/ip-lists", map[string]any{
		"name":          "Test URL List",
		"kind":          "url",
		"url":           urlSrv.URL + "/drop.txt?key=secret",
		"refresh_hours": 12,
		"action":        "observe",
	})
	if recURL.Code != http.StatusCreated {
		t.Fatalf("create url list failed: %d %s", recURL.Code, recURL.Body.String())
	}
	var urlList store.IPList
	_ = json.Unmarshal(recURL.Body.Bytes(), &urlList)

	// 首次刷新拉取 20 条
	recRef := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/ip-lists/"+strconv.FormatInt(urlList.ID, 10)+"/refresh", nil)
	if recRef.Code != http.StatusOK {
		t.Fatalf("refresh url list failed: %d %s", recRef.Code, recRef.Body.String())
	}
	_ = json.Unmarshal(recRef.Body.Bytes(), &urlList)
	if urlList.PrefixCountV4 != 20 || urlList.LastError != "" {
		t.Fatalf("expected 20 prefixes after first fetch, got %+v", urlList)
	}

	// 模拟上游骤降为 1 条（降幅 95% > 90%）：
	// a) 定时刷新（manual=false）应保留旧 20 条并记 last_error
	urlBody = "45.33.2.0/24\n"
	urlList, _ = srv.ipList.RefreshListSync(ctx, urlList.ID, false)
	if urlList.PrefixCountV4 != 20 || urlList.LastError == "" {
		t.Fatalf("expected scheduled drop protection to keep 20 prefixes and set last_error, got %+v", urlList)
	}
	// b) 管理员手动点「刷新」（manual=true）跳过骤降拦截，应更新为 1 条
	recRef2 := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/ip-lists/"+strconv.FormatInt(urlList.ID, 10)+"/refresh", nil)
	if recRef2.Code != http.StatusOK {
		t.Fatalf("manual refresh2 failed: %d %s", recRef2.Code, recRef2.Body.String())
	}
	_ = json.Unmarshal(recRef2.Body.Bytes(), &urlList)
	if urlList.PrefixCountV4 != 1 || urlList.LastError != "" {
		t.Fatalf("expected manual refresh to update to 1 prefix, got %+v", urlList)
	}

	// 7. 踢出 IP 管理与查 IP（§3.4 & §8）
	h.KickUserIP(ctx, u1.ID, "1.1.1.42", 600)
	if _, err := st.UpsertSubIPBan(ctx, store.SubIPBan{IP: "1.1.1.42", Reason: "test", Source: "manual"}); err != nil {
		t.Fatalf("upsert sub ban: %v", err)
	}

	recKicks := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/kicked-ips", nil)
	if recKicks.Code != http.StatusOK || !strings.Contains(recKicks.Body.String(), `"alice"`) {
		t.Fatalf("list kicked-ips failed: %d %s", recKicks.Code, recKicks.Body.String())
	}

	recLookup := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/ip-blocks/lookup?ip=1.1.1.42", nil)
	if recLookup.Code != http.StatusOK {
		t.Fatalf("lookup failed: %d %s", recLookup.Code, recLookup.Body.String())
	}
	var lookup struct {
		IP         string             `json:"ip"`
		ASN        *store.IPListASN   `json:"asn"`
		Lists      []lookupListHit    `json:"lists"`
		SubBans    []store.SubIPBan   `json:"sub_bans"`
		Kicks      []KickedIPResponse `json:"kicks"`
		KnownUsers []lookupKnownUser  `json:"known_users"`
	}
	_ = json.Unmarshal(recLookup.Body.Bytes(), &lookup)
	if lookup.IP != "1.1.1.42" || lookup.ASN == nil || lookup.ASN.ASN != 13335 ||
		len(lookup.Lists) != 1 || len(lookup.SubBans) != 1 || len(lookup.Kicks) != 1 || len(lookup.KnownUsers) != 1 {
		t.Fatalf("unexpected lookup result: %+v", lookup)
	}

	// 解除踢出
	recDelKick := doAdminJSON(t, srv, cookie, http.MethodDelete, "/api/kicked-ips?user_id="+strconv.FormatInt(u1.ID, 10)+"&ip=1.1.1.42", nil)
	if recDelKick.Code != http.StatusNoContent {
		t.Fatalf("delete kicked-ip failed: %d %s", recDelKick.Code, recDelKick.Body.String())
	}
	if left := h.ListKickedIPs(ctx); len(left) != 0 {
		t.Fatalf("expected 0 kicked ips after delete, got %+v", left)
	}

	// 8. 数据库恢复后缺文件自动重建
	_ = os.Remove(filepath.Join(srv.ipList.files.Dir(), dbList.SHA256+".txt"))
	if srv.ipList.files.Exists(dbList.SHA256) {
		t.Fatalf("file should be deleted")
	}
	srv.ipList.Start(ctx, nil)
	t.Cleanup(srv.ipList.Stop)
	srv.OnDatabaseRestored(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.ipList.files.Exists(dbList.SHA256) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !srv.ipList.files.Exists(dbList.SHA256) {
		t.Fatalf("expected OnDatabaseRestored to rebuild missing list file")
	}

	// 9. 删除名单 + 文件 GC
	recDel := doAdminJSON(t, srv, cookie, http.MethodDelete, "/api/ip-lists/"+strconv.FormatInt(created.ID, 10), nil)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("delete ip list failed: %d %s", recDel.Code, recDel.Body.String())
	}
	if srv.ipList.files.Exists(dbList.SHA256) {
		t.Fatalf("expected deleted list file to be GC'd")
	}
}

// TestIPListReviewFixes 覆盖审核指出的 1–6 号边界场景（节点删空停用、重建下发、GC 互斥、URL 换源免骤降、损坏返回 503、lookup 候选不截断）。
func TestIPListReviewFixes(t *testing.T) {
	srv, st, _, cookie := newIPListTestEnv(t, "")
	ctx := context.Background()

	tok1 := "review-tok-1"
	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "rev-node-1", Address: "198.18.0.31", TokenHash: auth.HashToken(tok1)})
	if err != nil {
		t.Fatalf("create node1: %v", err)
	}
	n2, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "rev-node-2", Address: "198.18.0.32", TokenHash: auth.HashToken("review-tok-2")})
	if err != nil {
		t.Fatalf("create node2: %v", err)
	}

	// 1. 节点删除导致限定范围的名单与 ip_block 变空：自动停用且不扩大为全部节点
	rec := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/ip-lists", map[string]any{
		"name":     "Only Node1",
		"kind":     "asn",
		"asns":     []uint32{13335},
		"action":   "block",
		"enabled":  true,
		"node_ids": []int64{n1.ID},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create list: %d %s", rec.Code, rec.Body.String())
	}
	var list1 store.IPList
	_ = json.Unmarshal(rec.Body.Bytes(), &list1)

	blk, _, _, err := st.UpsertIPBlock(ctx, store.IPBlock{
		Prefix:   "45.33.10.10/32",
		Source:   store.IPBlockSourceManual,
		AllNodes: false,
		NodeIDs:  []int64{n1.ID},
		Enabled:  true,
	}, false)
	if err != nil {
		t.Fatalf("create ip_block: %v", err)
	}

	// 5. 文件损坏时 Agent 下载应返回 503 并触发重建
	dbList1, _ := st.GetIPList(ctx, list1.ID)
	corruptPath := filepath.Join(srv.ipList.files.Dir(), dbList1.SHA256+".txt")
	if err := os.WriteFile(corruptPath, []byte("corrupted-content"), 0o644); err != nil {
		t.Fatalf("corrupt file: %v", err)
	}
	reqCorrupt := httptest.NewRequest(http.MethodGet, "/api/agent/ip-lists/"+dbList1.SHA256, nil)
	reqCorrupt.Header.Set("Authorization", "Bearer "+tok1)
	recCorrupt := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCorrupt, reqCorrupt)
	if recCorrupt.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for corrupted list file, got %d: %s", recCorrupt.Code, recCorrupt.Body.String())
	}

	// 2. 重建同 sha 文件后应再次触发推送调度
	srv.ipList.pushMu.Lock()
	srv.ipList.pushAll = false
	clear(srv.ipList.pushNodes)
	srv.ipList.pushMu.Unlock()
	if _, err := srv.ipList.RefreshListSync(ctx, list1.ID, false); err != nil {
		t.Fatalf("rebuild list1: %v", err)
	}
	srv.ipList.pushMu.Lock()
	_, pushedN1 := srv.ipList.pushNodes[n1.ID]
	srv.ipList.pushMu.Unlock()
	if !pushedN1 {
		t.Fatalf("expected rebuild of missing/corrupted file with same sha to schedule push for node1")
	}

	// 删除 node-1 后验证 list1 和 blk 均被自动停用且不再匹配 node-2
	if _, err := st.DeleteNodeWithAffected(ctx, n1.ID); err != nil {
		t.Fatalf("delete node1: %v", err)
	}
	afterList1, _ := st.GetIPList(ctx, list1.ID)
	if afterList1.Enabled || afterList1.AllNodes || afterList1.LastError != store.IPListScopeEmptyErrMsg {
		t.Fatalf("expected list1 disabled with scope empty error, got %+v", afterList1)
	}
	if listAppliesToNode(afterList1, n2.ID) {
		t.Fatalf("listAppliesToNode must NOT treat all_nodes=false & empty node_ids as all nodes")
	}
	afterBlk, _ := st.GetIPBlock(ctx, blk.ID)
	if afterBlk.Enabled || afterBlk.AllNodes {
		t.Fatalf("expected ip_block disabled with all_nodes=false, got %+v", afterBlk)
	}

	// 未重选 node_ids 编辑应返回 400
	recPatchNoScope := doAdminJSON(t, srv, cookie, http.MethodPatch, "/api/ip-lists/"+strconv.FormatInt(list1.ID, 10), map[string]any{
		"enabled": true,
	})
	if recPatchNoScope.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when editing orphaned ip_list without node_ids, got %d: %s", recPatchNoScope.Code, recPatchNoScope.Body.String())
	}
	recBlkPatchNoScope := doAdminJSON(t, srv, cookie, http.MethodPatch, "/api/ip-blocks/"+strconv.FormatInt(blk.ID, 10), map[string]any{
		"enabled": true,
	})
	if recBlkPatchNoScope.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when editing orphaned ip_block without node_ids, got %d: %s", recBlkPatchNoScope.Code, recBlkPatchNoScope.Body.String())
	}

	// 4. URL 变更后首次拉取跳过骤降判断
	var bigBody string
	for i := 1; i <= 20; i++ {
		bigBody += "45.34." + strconv.Itoa(i*2) + ".0/24\n"
	}
	uSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/small" {
			_, _ = w.Write([]byte("45.35.2.0/24\n"))
			return
		}
		_, _ = w.Write([]byte(bigBody))
	}))
	defer uSrv.Close()

	recUL := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/ip-lists", map[string]any{
		"name":   "URL Switch",
		"kind":   "url",
		"url":    uSrv.URL + "/big",
		"action": "observe",
	})
	var ul store.IPList
	_ = json.Unmarshal(recUL.Body.Bytes(), &ul)
	ul, _ = srv.ipList.RefreshListSync(ctx, ul.ID, false)
	if ul.PrefixCountV4 != 20 {
		t.Fatalf("expected 20 prefixes from /big, got %d", ul.PrefixCountV4)
	}
	// 切换 URL 到 /small（只有 1 条），应跳过骤降拦截
	srv.ipList.Start(ctx, nil)
	t.Cleanup(srv.ipList.Stop)
	recSw := doAdminJSON(t, srv, cookie, http.MethodPatch, "/api/ip-lists/"+strconv.FormatInt(ul.ID, 10), map[string]any{
		"url": uSrv.URL + "/small",
	})
	if recSw.Code != http.StatusOK {
		t.Fatalf("patch url failed: %d %s", recSw.Code, recSw.Body.String())
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := st.GetIPList(ctx, ul.ID)
		if cur.PrefixCountV4 == 1 && cur.LastError == "" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	curUL, _ := st.GetIPList(ctx, ul.ID)
	if curUL.PrefixCountV4 != 1 || curUL.LastError != "" {
		t.Fatalf("expected URL change first fetch to bypass drop check, got %+v", curUL)
	}

	// 6. lookup 候选不受 200 条分页截断
	now := store.Now()
	if err := st.UpsertIPBlockCandidate(ctx, store.IPBlockCandidate{
		Prefix:    "93.184.216.34/32",
		NodeID:    n2.ID,
		NodeName:  n2.Name,
		Verdict:   store.CandidateVerdictWouldBlock,
		FailCount: 10,
		FirstSeen: now - 5000,
		LastSeen:  now - 5000, // 排在 205 条更新候选之后
	}); err != nil {
		t.Fatalf("insert target candidate: %v", err)
	}
	for i := 1; i <= 205; i++ {
		_ = st.UpsertIPBlockCandidate(ctx, store.IPBlockCandidate{
			Prefix:    "45.36." + strconv.Itoa(i) + ".1/32",
			NodeID:    n2.ID,
			NodeName:  n2.Name,
			Verdict:   store.CandidateVerdictWouldBlock,
			FailCount: 5,
			FirstSeen: now,
			LastSeen:  now,
		})
	}
	recLU := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/ip-blocks/lookup?ip=93.184.216.34", nil)
	if recLU.Code != http.StatusOK || !strings.Contains(recLU.Body.String(), `"93.184.216.34/32"`) {
		t.Fatalf("lookup missed candidate beyond 200 rows: %d %s", recLU.Code, recLU.Body.String())
	}
}
