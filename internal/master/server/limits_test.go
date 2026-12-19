package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zproxy/internal/logx"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

func newLimitsTestServer(t *testing.T) (*Server, *store.Store, store.Admin) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Default()
	cfg.DataDir = dir
	log := logx.NewWithWriter(logx.Config{Level: "error"}, &bytes.Buffer{})
	authSvc := auth.NewService(st, &cfg, log)
	hash, err := auth.HashPassword("test-pass-1234")
	if err != nil {
		t.Fatalf("hash admin password: %v", err)
	}
	admin, err := st.CreateAdmin(ctx, "admin", hash)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	s := New(&cfg, st, authSvc, nil, log)
	return s, st, admin
}

func authedReq(method, target string, body string, admin store.Admin) *http.Request {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	return r.WithContext(auth.WithSession(r.Context(), admin, "tokhash"))
}

func TestBodyLimitReturns413AndClosesConnection(t *testing.T) {
	s, _, _ := newLimitsTestServer(t)
	h := s.withBodyLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var dst map[string]any
		if err := decodeJSON(r, &dst); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))

	// 超过 1 MiB 的 JSON 请求体
	oversized := `{"pad":"` + strings.Repeat("a", int(defaultMaxBodyBytes)+1024) + `"}`

	t.Run("known_content_length", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/test", strings.NewReader(oversized))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413; body = %s", rr.Code, rr.Body.String())
		}
		if got := rr.Header().Get("Connection"); got != "close" {
			t.Errorf("Connection header = %q, want close", got)
		}
		if !strings.Contains(rr.Body.String(), "request_too_large") {
			t.Errorf("expected request_too_large code, got %s", rr.Body.String())
		}
	})

	t.Run("chunked_unknown_length", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/test", strings.NewReader(oversized))
		req.ContentLength = -1
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413; body = %s", rr.Code, rr.Body.String())
		}
		if got := rr.Header().Get("Connection"); got != "close" {
			t.Errorf("Connection header = %q, want close", got)
		}
	})
}

func TestTimeRangeAndKeywordLimits(t *testing.T) {
	s, _, admin := newLimitsTestServer(t)

	// from > to on access_stats
	rr := httptest.NewRecorder()
	s.handleAccessStats(rr, authedReq(http.MethodGet, "/api/access-stats?from=2000&to=1000", "", admin))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("access_stats from>to: status = %d, want 400", rr.Code)
	}

	// span > 90 days on access_stats
	now := time.Now().Unix()
	fromTooOld := now - maxAccessQuerySpanSec - 3600
	rr = httptest.NewRecorder()
	s.handleAccessStats(rr, authedReq(http.MethodGet, fmt.Sprintf("/api/access-stats?from=%d&to=%d", fromTooOld, now), "", admin))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("access_stats span>90d: status = %d, want 400", rr.Code)
	}

	// user_access from > to and keyword > 128 bytes
	req := httptest.NewRequest(http.MethodGet, "/api/users/1/access?from=5000&to=1000", nil)
	if _, msg := parseUserAccessParams(req, "domain"); msg == "" {
		t.Fatal("user_access from>to: expected validation error")
	}
	longKw := strings.Repeat("x", maxKeywordLen+1)
	reqKw := httptest.NewRequest(http.MethodGet, "/api/users/1/access?keyword="+longKw, nil)
	if _, msg := parseUserAccessParams(reqKw, "domain"); msg == "" {
		t.Fatal("user_access keyword>128: expected validation error")
	}
	reqSpan := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/users/1/access?from=%d&to=%d", fromTooOld, now), nil)
	if _, msg := parseUserAccessParams(reqSpan, "domain"); msg == "" {
		t.Fatal("user_access span>90d: expected validation error")
	}

	// config_history from > to
	rr = httptest.NewRecorder()
	s.handleListConfigHistory(rr, authedReq(http.MethodGet, "/api/config-history?from=5000&to=1000", "", admin))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("config_history from>to: status = %d, want 400", rr.Code)
	}
}

func TestConfigHistoryLimitClampedForAccurateHasMore(t *testing.T) {
	s, st, admin := newLimitsTestServer(t)
	ctx := context.Background()

	// 提高单对象保留上限，写入 205 条配置历史，确保超过 200 返回上限
	if err := st.SetSetting(ctx, store.SettingHistoryMaxPerObject, "300"); err != nil {
		t.Fatalf("set max per object: %v", err)
	}
	hctx := store.WithHistoryMeta(ctx, store.HistoryMeta{Actor: "admin", IP: "127.0.0.1"})
	for i := 0; i < 205; i++ {
		if err := st.SetSettingsBatch(hctx, map[string]string{"test_key": fmt.Sprintf("v%d", i)}); err != nil {
			t.Fatalf("SetSettingsBatch %d: %v", i, err)
		}
	}

	rr := httptest.NewRecorder()
	s.handleListConfigHistory(rr, authedReq(http.MethodGet, "/api/config-history?limit=500", "", admin))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Items   []json.RawMessage `json:"items"`
		HasMore bool              `json:"has_more"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Items) != 200 {
		t.Fatalf("len(items) = %d, want 200", len(resp.Items))
	}
	if !resp.HasMore {
		t.Fatalf("has_more = false, want true when >200 rows exist")
	}
}

func TestDeepPaginationCaps(t *testing.T) {
	s, _, admin := newLimitsTestServer(t)

	// alerts deliveries offset > maxQueryOffset
	rr := httptest.NewRecorder()
	s.opsHTTP.HandleListAlertDeliveries(rr, authedReq(http.MethodGet, fmt.Sprintf("/api/alerts/deliveries?offset=%d", maxQueryOffset+1), "", admin))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("alerts deliveries offset cap: status = %d, want 400", rr.Code)
	}

	// events offset > maxQueryOffset
	rr = httptest.NewRecorder()
	s.opsHTTP.HandleListEvents(rr, authedReq(http.MethodGet, fmt.Sprintf("/api/events?offset=%d", maxQueryOffset+1), "", admin))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("events offset cap: status = %d, want 400", rr.Code)
	}

	// traffic ips offset > maxQueryOffset
	rr = httptest.NewRecorder()
	s.handleTrafficIPs(rr, authedReq(http.MethodGet, fmt.Sprintf("/api/traffic/ips?offset=%d", maxQueryOffset+1), "", admin))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("traffic ips offset cap: status = %d, want 400", rr.Code)
	}

	// ip_blocks page > maxQueryPage
	rr = httptest.NewRecorder()
	s.handleListIPBlocks(rr, authedReq(http.MethodGet, fmt.Sprintf("/api/ip-blocks?page=%d", maxQueryPage+1), "", admin))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("ip_blocks page cap: status = %d, want 400", rr.Code)
	}

	// error_logs offset > maxQueryOffset
	rr = httptest.NewRecorder()
	s.opsHTTP.HandleListErrorLogs(rr, authedReq(http.MethodGet, fmt.Sprintf("/api/system/error-logs?offset=%d", maxQueryOffset+1), "", admin))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("error_logs offset cap: status = %d, want 400", rr.Code)
	}
}

func TestDiagnosticsConcurrencyLimit(t *testing.T) {
	s, _, admin := newLimitsTestServer(t)

	// 占满并发槽位（容量为 1）
	release, ok := acquireSem(s.diagSem)
	if !ok {
		t.Fatal("expected initial acquireSem(diagSem) to succeed")
	}
	defer release()

	rr := httptest.NewRecorder()
	s.handleDiagnosticsZip(rr, authedReq(http.MethodGet, "/api/system/diagnostics.zip", "", admin))
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("concurrent diagnostics status = %d, want 429; body = %s", rr.Code, rr.Body.String())
	}
}

func TestExportConcurrencyLimit(t *testing.T) {
	s, st, admin := newLimitsTestServer(t)
	ctx := context.Background()

	u, err := st.CreateUser(ctx, store.User{
		Name:     "expuser",
		Enabled:  true,
		SubToken: "sub-expuser",
		UUID:     "22222222-2222-2222-2222-222222222222",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// 占满 exportSem（容量为 3）
	var releases []func()
	for i := 0; i < exportMaxConcurrent; i++ {
		rel, ok := acquireSem(s.exportSem)
		if !ok {
			t.Fatalf("acquireSem %d failed", i)
		}
		releases = append(releases, rel)
	}
	defer func() {
		for _, rel := range releases {
			rel()
		}
	}()

	rr := httptest.NewRecorder()
	req := authedReq(http.MethodGet, fmt.Sprintf("/api/users/%d/access/export", u.ID), "", admin)
	req.SetPathValue("id", fmt.Sprintf("%d", u.ID))
	s.handleUserAccessExportCSV(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("concurrent export status = %d, want 429; body = %s", rr.Code, rr.Body.String())
	}

	// 创建 master.log 使 download=1 进入导出分支
	logDir := filepath.Join(s.cfg.DataDir, "logs")
	_ = os.MkdirAll(logDir, 0o700)
	_ = os.WriteFile(filepath.Join(logDir, "master.log"), []byte(`{"level":"INFO","msg":"hi"}`+"\n"), 0o600)

	rr2 := httptest.NewRecorder()
	s.handleGetMasterLogs(rr2, authedReq(http.MethodGet, "/api/system/logs?download=1", "", admin))
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("concurrent system log download status = %d, want 429; body = %s", rr2.Code, rr2.Body.String())
	}
}

func TestSSEConnLimiterAndLogBrokerCap(t *testing.T) {
	lim := newSSEConnLimiter(4, 2)
	rel1, ok := lim.Acquire("10.0.0.1")
	if !ok {
		t.Fatal("first acquire for 10.0.0.1 failed")
	}
	rel2, ok := lim.Acquire("10.0.0.1")
	if !ok {
		t.Fatal("second acquire for 10.0.0.1 failed")
	}
	// 同 IP 第 3 个应被拒绝
	if _, ok := lim.Acquire("10.0.0.1"); ok {
		t.Fatal("expected per-IP cap to reject 3rd connection")
	}
	// 不同 IP 可占满全局上限 4
	rel3, ok := lim.Acquire("10.0.0.2")
	if !ok {
		t.Fatal("first acquire for 10.0.0.2 failed")
	}
	rel4, ok := lim.Acquire("10.0.0.2")
	if !ok {
		t.Fatal("second acquire for 10.0.0.2 failed")
	}
	if _, ok := lim.Acquire("10.0.0.3"); ok {
		t.Fatal("expected total cap to reject 5th connection")
	}
	// 释放后可再次获取
	rel1()
	rel2()
	rel3()
	rel4()
	if rel, ok := lim.Acquire("10.0.0.1"); !ok {
		t.Fatal("expected acquire after release to succeed")
	} else {
		rel()
	}

	// hub.LogBroker 单流上限（16）
	broker := hub.NewLogBroker(nil)
	var unsubs []func()
	for i := 0; i < 16; i++ {
		_, unsub, err := broker.SubscribeEvents(1, "agent", 50)
		if err != nil {
			t.Fatalf("SubscribeEvents %d failed: %v", i, err)
		}
		unsubs = append(unsubs, unsub)
	}
	if _, _, err := broker.SubscribeEvents(1, "agent", 50); !errors.Is(err, hub.ErrTooManyLogSubscribers) {
		t.Fatalf("expected ErrTooManyLogSubscribers, got %v", err)
	}
	for _, u := range unsubs {
		u()
	}
}

func TestNumericUpperBoundsAndOverflow(t *testing.T) {
	s, st, admin := newLimitsTestServer(t)
	ctx := context.Background()

	// 1. 套餐 quota_bytes > 1 EiB 被拒绝
	rr := httptest.NewRecorder()
	body := fmt.Sprintf(`{"name":"huge","quota_bytes":%d,"period_kind":"monthly"}`, maxTrafficBytes+1)
	s.handleCreatePlan(rr, authedReq(http.MethodPost, "/api/plans", body, admin))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("plan quota > 1EiB: status = %d, want 400; body = %s", rr.Code, rr.Body.String())
	}

	// 2. 创建用户、套餐模板与用户套餐，测试加流量溢出与续期超过 2100 年
	u, err := st.CreateUser(ctx, store.User{
		Name:     "limituser",
		Enabled:  true,
		SubToken: "sub-limituser",
		UUID:     "11111111-1111-1111-1111-111111111111",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	rrPlan := httptest.NewRecorder()
	s.handleCreatePlan(rrPlan, authedReq(http.MethodPost, "/api/plans", `{"name":"p1","quota_bytes":1024,"period_kind":"monthly"}`, admin))
	if rrPlan.Code != http.StatusCreated && rrPlan.Code != http.StatusOK {
		t.Fatalf("CreatePlan status = %d, body = %s", rrPlan.Code, rrPlan.Body.String())
	}
	var createdPlan struct {
		Plan struct {
			ID int64 `json:"id"`
		} `json:"plan"`
	}
	_ = json.Unmarshal(rrPlan.Body.Bytes(), &createdPlan)
	planID := createdPlan.Plan.ID
	if planID == 0 {
		var flat struct {
			ID int64 `json:"id"`
		}
		_ = json.Unmarshal(rrPlan.Body.Bytes(), &flat)
		planID = flat.ID
	}

	exp2099 := time.Date(2099, 6, 1, 0, 0, 0, 0, time.UTC).Unix()
	rrUP := httptest.NewRecorder()
	reqUP := authedReq(http.MethodPost, fmt.Sprintf("/api/users/%d/plans", u.ID), fmt.Sprintf(`{"plan_id":%d,"expires_at":%d}`, planID, exp2099), admin)
	reqUP.SetPathValue("id", fmt.Sprintf("%d", u.ID))
	s.handleCreateUserPlan(rrUP, reqUP)
	if rrUP.Code != http.StatusCreated && rrUP.Code != http.StatusOK {
		t.Fatalf("CreateUserPlan status = %d, body = %s", rrUP.Code, rrUP.Body.String())
	}
	var createdUP struct {
		UserPlan struct {
			ID int64 `json:"id"`
		} `json:"user_plan"`
	}
	_ = json.Unmarshal(rrUP.Body.Bytes(), &createdUP)
	upID := createdUP.UserPlan.ID
	if upID == 0 {
		var flat struct {
			ID int64 `json:"id"`
		}
		_ = json.Unmarshal(rrUP.Body.Bytes(), &flat)
		upID = flat.ID
	}

	// 加流量单次 > 1 EiB -> 400
	rr = httptest.NewRecorder()
	req := authedReq(http.MethodPost, fmt.Sprintf("/api/user-plans/%d/add-traffic", upID), fmt.Sprintf(`{"bytes":%d}`, maxTrafficBytes+1), admin)
	req.SetPathValue("id", fmt.Sprintf("%d", upID))
	s.handleAddUserPlanTraffic(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("add-traffic > 1EiB: status = %d, want 400; body = %s", rr.Code, rr.Body.String())
	}

	// 两次合法加流量累加超过 1 EiB -> store 返回 ErrLimitExceeded -> 400
	halfPlus := (maxTrafficBytes / 2) + 1024
	rrHalf := httptest.NewRecorder()
	reqHalf := authedReq(http.MethodPost, fmt.Sprintf("/api/user-plans/%d/add-traffic", upID), fmt.Sprintf(`{"bytes":%d}`, halfPlus), admin)
	reqHalf.SetPathValue("id", fmt.Sprintf("%d", upID))
	s.handleAddUserPlanTraffic(rrHalf, reqHalf)
	if rrHalf.Code != http.StatusOK {
		t.Fatalf("first add-traffic: status = %d, body = %s", rrHalf.Code, rrHalf.Body.String())
	}
	rr = httptest.NewRecorder()
	req = authedReq(http.MethodPost, fmt.Sprintf("/api/user-plans/%d/add-traffic", upID), fmt.Sprintf(`{"bytes":%d}`, halfPlus), admin)
	req.SetPathValue("id", fmt.Sprintf("%d", upID))
	s.handleAddUserPlanTraffic(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("add-traffic cumulative overflow: status = %d, want 400; body = %s", rr.Code, rr.Body.String())
	}

	// 续期超过 2100-12-31 -> 400
	rr = httptest.NewRecorder()
	req = authedReq(http.MethodPost, fmt.Sprintf("/api/user-plans/%d/renew", upID), `{"days":1000}`, admin)
	req.SetPathValue("id", fmt.Sprintf("%d", upID))
	s.handleRenewUserPlan(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("renew past 2100: status = %d, want 400; body = %s", rr.Code, rr.Body.String())
	}

	// 3. 节点配额与校准值越界
	over := maxTrafficBytes + 1
	if _, msg := applyNodeQuotaPatch(store.NodeQuotaConfig{}, nodeQuotaPatch{QuotaBytes: &over}); msg == "" {
		t.Fatal("expected node quota_bytes > 1EiB to fail validation")
	}
	underCalib := -maxTrafficBytes - 1
	if _, msg := applyNodeQuotaPatch(store.NodeQuotaConfig{}, nodeQuotaPatch{QuotaCalibBytes: &underCalib}); msg == "" {
		t.Fatal("expected node quota_calib_bytes < -1EiB to fail validation")
	}
}
