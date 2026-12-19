package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func newM7TestServer(t *testing.T, nowFn func() time.Time) (*server.Server, *store.Store, *bytes.Buffer) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	cfg.PublicURL = "https://panel.example.com"

	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })

	srv := server.New(&cfg, st, authSvc, h, log, server.WithSubRateLimitNow(nowFn))
	return srv, st, &logBuf
}

func TestSubscriptionPublicAPIAndRateLimit(t *testing.T) {
	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	srv, st, logBuf := newM7TestServer(t, now)
	ctx := context.Background()

	// 登录管理员
	loginRR := doJSONReq(srv, http.MethodPost, "/api/auth/login", `{"username":"admin","password":"adminpass"}`, nil, "TestUA")
	if loginRR.Code != http.StatusOK {
		t.Fatalf("login: %d %s", loginRR.Code, loginRR.Body.String())
	}
	cookies := loginRR.Result().Cookies()

	// 创建节点、入站与用户
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "JP-Node", Address: "jp.example.com", TokenHash: "node-hash-1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "socks-main",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         1080,
		SettingsJSON: `{"udp":true}`,
		Enabled:      true,
	}, nil); err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	createUserRR := doJSONReq(srv, http.MethodPost, "/api/users", `{"name":"alice"}`, cookies, "TestUA")
	if createUserRR.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", createUserRR.Code, createUserRR.Body.String())
	}
	var userResp struct {
		ID         int64  `json:"id"`
		SubToken   string `json:"sub_token"`
		SubEntries string `json:"sub_entries"`
	}
	_ = json.Unmarshal(createUserRR.Body.Bytes(), &userResp)
	if userResp.SubToken == "" || userResp.SubEntries != "both" {
		t.Fatalf("unexpected user resp: %+v", userResp)
	}

	// 1. 拉取订阅：验证响应头与内容
	mustBindAllSubNodesPlan(t, st, "p-m7", userResp.ID)
	req := httptest.NewRequest(http.MethodGet, "/sub/"+userResp.SubToken+"?target=clash", nil)
	req.RemoteAddr = "203.0.113.10:5000"
	req.Header.Set("User-Agent", "mihomo/1.19.34")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /sub clash: %d %s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("subscription-userinfo"); !strings.HasPrefix(got, "upload=0; download=0") {
		t.Fatalf("unexpected subscription-userinfo: %q", got)
	}
	if got := rr.Header().Get("profile-update-interval"); got != "24" {
		t.Fatalf("unexpected profile-update-interval: %q", got)
	}
	if got := rr.Header().Get("cache-control"); got != "no-store" {
		t.Fatalf("unexpected cache-control: %q", got)
	}
	if !strings.Contains(rr.Header().Get("content-disposition"), "filename*=UTF-8''ZProxy") {
		t.Fatalf("unexpected content-disposition: %q", rr.Header().Get("content-disposition"))
	}
	if !strings.Contains(rr.Body.String(), "JP-Node | Socks5") {
		t.Fatalf("expected node in clash output: %s", rr.Body.String())
	}

	// 2. target=qx / loon / egern 返回原生格式，不带 X-ZProxy-Fallback
	reqQX := httptest.NewRequest(http.MethodGet, "/sub/"+userResp.SubToken+"?target=qx", nil)
	reqQX.RemoteAddr = "203.0.113.10:5001"
	rrQX := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrQX, reqQX)
	if rrQX.Code != http.StatusOK || rrQX.Header().Get("X-ZProxy-Fallback") != "" || !strings.Contains(rrQX.Body.String(), "socks5=") {
		t.Fatalf("expected native qx output without fallback, got status=%d fallback=%q body=%q", rrQX.Code, rrQX.Header().Get("X-ZProxy-Fallback"), rrQX.Body.String())
	}

	// 2b. 已下线的旧链接 target=meowx / target=hiddify 回退到通用 URI，不报错
	for _, legacy := range []string{"meowx", "hiddify"} {
		reqLegacy := httptest.NewRequest(http.MethodGet, "/sub/"+userResp.SubToken+"?target="+legacy, nil)
		reqLegacy.RemoteAddr = "203.0.113.10:5002"
		rrLegacy := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rrLegacy, reqLegacy)
		if rrLegacy.Code != http.StatusOK {
			t.Fatalf("legacy target=%s expected 200, got %d", legacy, rrLegacy.Code)
		}
		if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rrLegacy.Body.String())); err != nil || !strings.Contains(string(decoded), "socks5://") {
			t.Fatalf("legacy target=%s expected base64 uri fallback, got err=%v body=%q", legacy, err, rrLegacy.Body.String())
		}
	}

	// 3. 令牌不存在与用户停用返回完全一致的 404
	rrMissing := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrMissing, httptest.NewRequest(http.MethodGet, "/sub/nonexistent-token", nil))
	if rrMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for nonexistent token, got %d", rrMissing.Code)
	}

	updDisable := doJSONReq(srv, http.MethodPut, "/api/users/1", `{"enabled":false,"sub_entries":"direct"}`, cookies, "TestUA")
	if updDisable.Code != http.StatusOK {
		t.Fatalf("disable user: %d %s", updDisable.Code, updDisable.Body.String())
	}
	rrDisabled := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrDisabled, httptest.NewRequest(http.MethodGet, "/sub/"+userResp.SubToken, nil))
	if rrDisabled.Code != http.StatusNotFound || rrDisabled.Body.String() != rrMissing.Body.String() {
		t.Fatalf("disabled user 404 body should match nonexistent token: got %d %q vs %q", rrDisabled.Code, rrDisabled.Body.String(), rrMissing.Body.String())
	}

	// 重新启用用户
	doJSONReq(srv, http.MethodPut, "/api/users/1", `{"enabled":true}`, cookies, "TestUA")

	// 4. 管理接口：GET /api/users/{id}/subscription?target=clash&preview=1 & GET /api/subscription/targets
	subInfoRR := doJSONReq(srv, http.MethodGet, "/api/users/1/subscription?target=clash&preview=1", "", cookies, "TestUA")
	if subInfoRR.Code != http.StatusOK {
		t.Fatalf("get user sub: %d %s", subInfoRR.Code, subInfoRR.Body.String())
	}
	var subInfo struct {
		URL        string `json:"url"`
		SubEntries string `json:"sub_entries"`
		Nodes      []struct {
			Name     string `json:"name"`
			Included bool   `json:"included"`
		} `json:"nodes"`
		Content string           `json:"content"`
		Fetches []store.SubFetch `json:"fetches"`
	}
	_ = json.Unmarshal(subInfoRR.Body.Bytes(), &subInfo)
	if subInfo.URL != "https://panel.example.com/sub/"+userResp.SubToken || subInfo.SubEntries != "direct" {
		t.Fatalf("unexpected subInfo: %+v", subInfo)
	}
	if len(subInfo.Nodes) != 1 || !subInfo.Nodes[0].Included || !strings.Contains(subInfo.Content, "JP-Node | Socks5") {
		t.Fatalf("unexpected preview: %+v", subInfo)
	}
	if len(subInfo.Fetches) != 4 {
		t.Fatalf("expected 4 fetch records, got %d", len(subInfo.Fetches))
	}

	targetsRR := doJSONReq(srv, http.MethodGet, "/api/subscription/targets", "", cookies, "TestUA")
	targetsBody := targetsRR.Body.String()
	if targetsRR.Code != http.StatusOK ||
		!strings.Contains(targetsBody, `"qx"`) ||
		!strings.Contains(targetsBody, `"loon"`) ||
		!strings.Contains(targetsBody, `"egern"`) ||
		strings.Contains(targetsBody, `"meowx"`) ||
		strings.Contains(targetsBody, `"hiddify"`) {
		t.Fatalf("unexpected targets resp: %d %s", targetsRR.Code, targetsBody)
	}

	// 5. reset-sub-token 后旧令牌立即失效
	resetRR := doJSONReq(srv, http.MethodPost, "/api/users/1/reset-sub-token", `{}`, cookies, "TestUA")
	if resetRR.Code != http.StatusOK {
		t.Fatalf("reset sub token: %d %s", resetRR.Code, resetRR.Body.String())
	}
	var resetResp struct {
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(resetRR.Body.Bytes(), &resetResp)
	if resetResp.SubToken == "" || resetResp.SubToken == userResp.SubToken {
		t.Fatalf("expected new sub_token")
	}
	rrOld := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrOld, httptest.NewRequest(http.MethodGet, "/sub/"+userResp.SubToken, nil))
	if rrOld.Code != http.StatusNotFound {
		t.Fatalf("expected old token 404 after reset, got %d", rrOld.Code)
	}

	// 6. 限流：新令牌 1 分钟内第 31 次返回 429，前进 61 秒后恢复，且 sub_fetches 只保留 20 条
	for i := 0; i < 30; i++ {
		rrOK := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rrOK, httptest.NewRequest(http.MethodGet, "/sub/"+resetResp.SubToken, nil))
		if rrOK.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i+1, rrOK.Code)
		}
	}
	rr429 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr429, httptest.NewRequest(http.MethodGet, "/sub/"+resetResp.SubToken, nil))
	if rr429.Code != http.StatusTooManyRequests {
		t.Fatalf("request 31 expected 429, got %d", rr429.Code)
	}

	fetches, err := st.ListSubFetches(ctx, 1, 50)
	if err != nil || len(fetches) != 20 {
		t.Fatalf("expected 20 retained sub_fetches, got %d (err=%v)", len(fetches), err)
	}

	mu.Lock()
	cur = cur.Add(61 * time.Second)
	mu.Unlock()
	rrAfterWindow := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrAfterWindow, httptest.NewRequest(http.MethodGet, "/sub/"+resetResp.SubToken, nil))
	if rrAfterWindow.Code != http.StatusOK {
		t.Fatalf("expected 200 after rate limit window, got %d", rrAfterWindow.Code)
	}

	// 7. 令牌不得出现在日志中
	if strings.Contains(logBuf.String(), userResp.SubToken) || strings.Contains(logBuf.String(), resetResp.SubToken) {
		t.Fatalf("subscription token leaked into logs: %s", logBuf.String())
	}
}

func TestSubscriptionIPRateLimitCapacityAndUserFieldLimits(t *testing.T) {
	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	srv, _, _ := newM7TestServer(t, now)

	// 1. L-4: 按客户端 IP 限流（60 次/分，在查库前执行）：换不同不存在令牌发 60 次均返回 404，第 61 次返回 429
	for i := 0; i < 60; i++ {
		req := httptest.NewRequest(http.MethodGet, "/sub/random-tok-"+string(rune('a'+i%26))+strings.Repeat("x", i%10+1)+string(rune('0'+i/10)), nil)
		req.RemoteAddr = "198.51.100.88:4000"
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("IP request %d expected 404, got %d", i+1, rr.Code)
		}
	}
	req61 := httptest.NewRequest(http.MethodGet, "/sub/another-token", nil)
	req61.RemoteAddr = "198.51.100.88:4001"
	rr61 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr61, req61)
	if rr61.Code != http.StatusTooManyRequests {
		t.Fatalf("IP request 61 expected 429, got %d", rr61.Code)
	}

	// 2. L-4: 容量上限满载拒绝（返回 429）
	ctx := context.Background()
	dir := t.TempDir()
	stCap, err := store.Open(ctx, filepath.Join(dir, "cap.db"))
	if err != nil {
		t.Fatalf("open cap store: %v", err)
	}
	t.Cleanup(func() { _ = stCap.Close() })
	cfgCap := config.Default()
	cfgCap.Listen = "127.0.0.1:0"
	cfgCap.DataDir = dir
	logCap := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	authCap := auth.NewService(stCap, &cfgCap, logCap, auth.WithBcryptCost(bcrypt.MinCost))
	hCap := hub.New(stCap, logCap)
	t.Cleanup(func() { hCap.Close() })
	srvCap := server.New(&cfgCap, stCap, authCap, hCap, logCap, server.WithSubRateLimitNow(now), server.WithSubRateLimitCap(3))

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/sub/tok-"+string(rune('1'+i)), nil)
		req.RemoteAddr = "203.0.113." + string(rune('1'+i)) + ":5000"
		rr := httptest.NewRecorder()
		srvCap.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("cap request %d expected 404, got %d", i+1, rr.Code)
		}
	}
	// 第 4 个新 IP/令牌超出容量上限 3，直接 429
	reqFull := httptest.NewRequest(http.MethodGet, "/sub/tok-overflow", nil)
	reqFull.RemoteAddr = "203.0.113.99:5000"
	rrFull := httptest.NewRecorder()
	srvCap.Handler().ServeHTTP(rrFull, reqFull)
	if rrFull.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when limiter capacity is full, got %d", rrFull.Code)
	}

	// 3. M-4: users.go 中 name 最长 128 字符、note 最长 1024 字符（按字符数计）
	loginRR := doJSONReq(srv, http.MethodPost, "/api/auth/login", `{"username":"admin","password":"adminpass"}`, nil, "TestUA")
	cookies := loginRR.Result().Cookies()

	// 刚好 128 个中文字符 + 1024 个中文字符允许创建
	okName := strings.Repeat("测", 128)
	okNote := strings.Repeat("备", 1024)
	bodyOK, _ := json.Marshal(map[string]any{"name": okName, "note": okNote})
	rrCreateOK := doJSONReq(srv, http.MethodPost, "/api/users", string(bodyOK), cookies, "TestUA")
	if rrCreateOK.Code != http.StatusCreated {
		t.Fatalf("expected 201 for 128-rune name and 1024-rune note, got %d %s", rrCreateOK.Code, rrCreateOK.Body.String())
	}

	// 129 字符 name 拒绝
	badName, _ := json.Marshal(map[string]any{"name": strings.Repeat("测", 129)})
	rrBadName := doJSONReq(srv, http.MethodPost, "/api/users", string(badName), cookies, "TestUA")
	if rrBadName.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 129-rune name, got %d", rrBadName.Code)
	}

	// 1025 字符 note 拒绝（创建 & 更新）
	badNote, _ := json.Marshal(map[string]any{"name": "ok-user", "note": strings.Repeat("备", 1025)})
	rrBadNote := doJSONReq(srv, http.MethodPost, "/api/users", string(badNote), cookies, "TestUA")
	if rrBadNote.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 1025-rune note on create, got %d", rrBadNote.Code)
	}

	badUpdName, _ := json.Marshal(map[string]any{"name": strings.Repeat("a", 129)})
	rrBadUpdName := doJSONReq(srv, http.MethodPut, "/api/users/1", string(badUpdName), cookies, "TestUA")
	if rrBadUpdName.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 129-rune name on update, got %d", rrBadUpdName.Code)
	}

	badUpdNote, _ := json.Marshal(map[string]any{"note": strings.Repeat("b", 1025)})
	rrBadUpdNote := doJSONReq(srv, http.MethodPut, "/api/users/1", string(badUpdNote), cookies, "TestUA")
	if rrBadUpdNote.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 1025-rune note on update, got %d", rrBadUpdNote.Code)
	}
}
