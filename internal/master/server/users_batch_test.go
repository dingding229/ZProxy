package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/plans"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type batchTestEnv struct {
	st      *store.Store
	srv     *Server
	cookie  *http.Cookie
	node    store.Node
	inbound store.Inbound
}

func newBatchTestEnv(t *testing.T) *batchTestEnv {
	t.Helper()
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dataDir, "ub1.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+dataDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	planSvc := plans.NewService(st, log)
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })
	srv := New(&cfg, st, authSvc, h, log, WithPlans(planSvc))

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"username":"admin","password":"adminpass"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "10.0.0.1", TokenHash: "tok1"})
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "inb-1", Protocol: wire.ProtoSocks5, Listen: "::", Port: 18200,
		SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	return &batchTestEnv{
		st:      st,
		srv:     srv,
		cookie:  loginRec.Result().Cookies()[0],
		node:    node,
		inbound: inb,
	}
}

func (e *batchTestEnv) doJSON(t *testing.T, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZProxy-Request", "1")
	req.AddCookie(e.cookie)
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func (e *batchTestEnv) createUser(t *testing.T, name string) int64 {
	t.Helper()
	rec := e.doJSON(t, http.MethodPost, "/api/users", map[string]any{"name": name})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user %s failed: %d %s", name, rec.Code, rec.Body.String())
	}
	var out struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.ID
}

func (e *batchTestEnv) createPlan(t *testing.T, name string, quotaBytes int64, durationDays int) int64 {
	t.Helper()
	sns, _ := e.st.ListSubNodes(context.Background(), store.SubNodeFilter{InboundID: e.inbound.ID})
	var snIDs []int64
	if len(sns) > 0 {
		snIDs = []int64{sns[0].ID}
	}
	p, err := e.st.CreatePlan(context.Background(), store.Plan{
		Name:         name,
		QuotaBytes:   quotaBytes,
		PeriodKind:   store.PeriodMonthly,
		ResetDay:     1,
		CountMode:    store.CountModeBoth,
		Multiplier:   1,
		DurationDays: durationDays,
		SubNodeIDs:   snIDs,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p.ID
}

func TestUserBatchValidationAndLimits(t *testing.T) {
	env := newBatchTestEnv(t)
	u1 := env.createUser(t, "val-u1")

	// 1. 未知字段 -> 400
	rec := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-unknown-field",
		"user_ids":   []int64{u1},
		"action":     "disable",
		"extra_bad":  123,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown top-level field, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. 未知 action -> 400
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-unknown-action",
		"user_ids":   []int64{u1},
		"action":     "explode",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown action, got %d", rec.Code)
	}

	// 3. params 未知字段 -> 400
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-unknown-param",
		"user_ids":   []int64{u1},
		"action":     "renew",
		"params":     map[string]any{"days": 30, "bogus": true},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown param field, got %d", rec.Code)
	}

	// 4. 超过 500 个去重用户 -> 400
	ids501 := make([]int64, 501)
	for i := range ids501 {
		ids501[i] = int64(i + 1)
	}
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-501",
		"user_ids":   ids501,
		"action":     "disable",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 501 users, got %d", rec.Code)
	}

	// 5. delete confirm_count 不一致 -> 400（且不删库）
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-del-bad-count",
		"user_ids":   []int64{u1, u1}, // 去重后为 1
		"action":     "delete",
		"params":     map[string]any{"confirm_count": 2},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for confirm_count mismatch, got %d", rec.Code)
	}
	if _, err := env.st.GetUser(context.Background(), u1); err != nil {
		t.Fatalf("user should still exist after 400: %v", err)
	}
}

func TestUserBatchEnableDisableAndSingleApplyChange(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()
	u1 := env.createUser(t, "ed-u1")
	u2 := env.createUser(t, "ed-u2")
	u3 := env.createUser(t, "ed-u3")
	pID := env.createPlan(t, "ed-plan", 10<<30, 30)
	for _, uid := range []int64{u1, u2, u3} {
		if _, _, err := env.st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: uid, PlanID: pID}, nil); err != nil {
			t.Fatal(err)
		}
	}

	// 记录操作前的节点 revision 与审计条数
	nBefore, _ := env.st.GetNode(ctx, env.node.ID)
	audBefore, _ := env.st.ListAuditLogs(ctx, 200, 0)

	// 1. dry_run=true 零写入、零 revision 变更、零审计、不占 request_id
	rec := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-disable-1",
		"dry_run":    true,
		"user_ids":   []int64{u1, u2, u3, 99999},
		"action":     "disable",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("dry_run failed: %d %s", rec.Code, rec.Body.String())
	}
	var dryResp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &dryResp)
	if dryResp.Summary.OK != 3 || dryResp.Summary.Failed != 1 {
		t.Fatalf("unexpected dry_run summary: %+v", dryResp.Summary)
	}
	nAfterDry, _ := env.st.GetNode(ctx, env.node.ID)
	if nAfterDry.Revision != nBefore.Revision {
		t.Fatalf("dry_run bumped revision: %d -> %d", nBefore.Revision, nAfterDry.Revision)
	}
	audAfterDry, _ := env.st.ListAuditLogs(ctx, 200, 0)
	if len(audAfterDry) != len(audBefore) {
		t.Fatalf("dry_run wrote audit logs: %d -> %d", len(audBefore), len(audAfterDry))
	}

	// 2. 正式执行（使用同一个 request_id，验证 dry_run 未占用）
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-disable-1",
		"dry_run":    false,
		"user_ids":   []int64{u1, u2, u3, 99999},
		"action":     "disable",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("batch disable failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Summary.OK != 3 || resp.Summary.Failed != 1 {
		t.Fatalf("unexpected summary: %+v", resp.Summary)
	}

	// 断言 applyChange 合并后只 bump 了 1 次（而不是 3 次）
	nAfterExec, _ := env.st.GetNode(ctx, env.node.ID)
	if nAfterExec.Revision != nBefore.Revision+1 {
		t.Fatalf("expected node revision to bump exactly once (%d -> %d), got %d", nBefore.Revision, nBefore.Revision+1, nAfterExec.Revision)
	}

	// 断言审计含 1 条 user.batch + 3 条 user.update
	audAfterExec, _ := env.st.ListAuditLogs(ctx, 200, 0)
	var batchAudits, updateAudits int
	for _, a := range audAfterExec {
		if a.Action == "user.batch" {
			batchAudits++
		}
		if a.Action == "user.update" && strings.Contains(a.DetailJSON, resp.BatchID) {
			updateAudits++
		}
	}
	if batchAudits != 1 || updateAudits != 3 {
		t.Fatalf("expected 1 user.batch and 3 user.update audits, got %d / %d", batchAudits, updateAudits)
	}

	// 3. 再次停用 u1（已是停用）与启用 u2
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-disable-again",
		"user_ids":   []int64{u1},
		"action":     "disable",
	})
	var skipResp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &skipResp)
	if skipResp.Summary.Skipped != 1 {
		t.Fatalf("expected already-disabled user to be skipped, got %+v", skipResp.Summary)
	}

	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-enable-u1",
		"user_ids":   []int64{u1, u2},
		"action":     "enable",
	})
	var enResp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &enResp)
	if enResp.Summary.OK != 2 {
		t.Fatalf("expected 2 enabled, got %+v", enResp.Summary)
	}
}

func TestUserBatchPlanActionsIdempotencyAndOverflow(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()
	loc := env.st.LoadTimezone(ctx)

	u1 := env.createUser(t, "pl-u1")
	u2 := env.createUser(t, "pl-u2")
	u3 := env.createUser(t, "pl-u3")

	planLimited := env.createPlan(t, "Limited-10G", 10<<30, 30)
	planUnlimited := env.createPlan(t, "Unlimited", 0, 0)
	planPro := env.createPlan(t, "Pro-100G", 100<<30, 60)

	// 1. assign_plan: 给 u1, u2 开通 Limited-10G (30天)
	rec := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-assign-1",
		"user_ids":   []int64{u1, u2},
		"action":     "assign_plan",
		"params": map[string]any{
			"plan_id":  planLimited,
			"expires":  "days",
			"days":     30,
			"priority": 10,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("assign_plan failed: %d %s", rec.Code, rec.Body.String())
	}
	var assignResp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &assignResp)
	if assignResp.Summary.OK != 2 {
		t.Fatalf("expected 2 ok, got %+v", assignResp.Summary)
	}

	// 同模板重复开通默认 skipped
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-assign-dup",
		"user_ids":   []int64{u1, u3},
		"action":     "assign_plan",
		"params": map[string]any{
			"plan_id": planLimited,
			"expires": "template",
		},
	})
	var dupResp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &dupResp)
	if dupResp.Summary.OK != 1 || dupResp.Summary.Skipped != 1 {
		t.Fatalf("expected 1 ok (u3) + 1 skipped (u1), got %+v", dupResp.Summary)
	}

	// 给 u3 再开通一份永久不限量套餐
	_, _, err := env.st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u3, PlanID: planUnlimited, Priority: 20,
	}, loc)
	if err != nil {
		t.Fatal(err)
	}

	// 2. renew + 幂等重发：先给 u1 续期 15 天，记录到期时间，重发同一 request_id 不得再加 15 天
	u1Before, _ := env.st.ListUserPlans(ctx, u1, store.Now(), loc)
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-renew-idem",
		"user_ids":   []int64{u1},
		"action":     "renew",
		"params":     map[string]any{"plan_id": planLimited, "days": 15},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("renew failed: %d %s", rec.Code, rec.Body.String())
	}
	u1After1, _ := env.st.ListUserPlans(ctx, u1, store.Now(), loc)
	if u1After1[0].ExpiresAt != u1Before[0].ExpiresAt+15*86400 {
		t.Fatalf("expected +15d, got %d -> %d", u1Before[0].ExpiresAt, u1After1[0].ExpiresAt)
	}

	// 重发同一 request_id + 相同请求体 -> 返回缓存，不重复续期
	rec2 := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-renew-idem",
		"user_ids":   []int64{u1},
		"action":     "renew",
		"params":     map[string]any{"plan_id": planLimited, "days": 15},
	})
	if rec2.Code != http.StatusOK {
		t.Fatalf("idempotent replay failed: %d %s", rec2.Code, rec2.Body.String())
	}
	u1After2, _ := env.st.ListUserPlans(ctx, u1, store.Now(), loc)
	if u1After2[0].ExpiresAt != u1After1[0].ExpiresAt {
		t.Fatalf("idempotent replay double-renewed! %d -> %d", u1After1[0].ExpiresAt, u1After2[0].ExpiresAt)
	}

	// 同一 request_id + 不同请求体 -> 409
	rec3 := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-renew-idem",
		"user_ids":   []int64{u1},
		"action":     "renew",
		"params":     map[string]any{"plan_id": planLimited, "days": 30},
	})
	if rec3.Code != http.StatusConflict {
		t.Fatalf("expected 409 for idempotency conflict, got %d", rec3.Code)
	}

	// 永久套餐续期 -> skipped
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-renew-perm",
		"user_ids":   []int64{u3},
		"action":     "renew",
		"params":     map[string]any{"plan_id": planUnlimited, "days": 10},
	})
	var permResp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &permResp)
	if permResp.Summary.Skipped != 1 {
		t.Fatalf("expected permanent plan skipped, got %+v", permResp.Summary)
	}

	// 3. add_traffic：限量成功、不限量 skipped、溢出 failed
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-traffic-1",
		"user_ids":   []int64{u1, u3},
		"action":     "add_traffic",
		"params":     map[string]any{"plan_id": planUnlimited, "bytes": int64(1 << 30)},
	})
	var trSkip batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &trSkip)
	if trSkip.Summary.Skipped != 2 {
		t.Fatalf("expected u1(no plan) + u3(unlimited) both skipped, got %+v", trSkip.Summary)
	}

	// 制造溢出：先把 u1 的 extra_bytes 置为 MaxInt64 - 100
	ps, pe := store.CalcPeriodWindow(u1After1[0], store.Now(), loc)
	_, err = env.st.DB.ExecContext(ctx, `
		INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
		VALUES (?, ?, ?, 1024, ?, ?)
		ON CONFLICT(user_plan_id, period_start) DO UPDATE SET extra_bytes = excluded.extra_bytes, used_bytes = excluded.used_bytes`,
		u1After1[0].ID, ps, pe, int64(math.MaxInt64-100), store.Now(),
	)
	if err != nil {
		t.Fatal(err)
	}
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-traffic-overflow",
		"user_ids":   []int64{u1, u2},
		"action":     "add_traffic",
		"params":     map[string]any{"plan_id": planLimited, "bytes": int64(1 << 30)},
	})
	var ovResp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &ovResp)
	if ovResp.Summary.Failed != 1 || ovResp.Summary.OK != 1 {
		t.Fatalf("expected u1 overflow failed + u2 ok, got %+v", ovResp.Summary)
	}
	if ovResp.Results[0].Code != "traffic_overflow" {
		t.Fatalf("expected traffic_overflow code, got %q", ovResp.Results[0].Code)
	}

	// 4. reset_usage
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-reset-usage",
		"user_ids":   []int64{u1},
		"action":     "reset_usage",
		"params":     map[string]any{"plan_id": planLimited},
	})
	var rstResp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &rstResp)
	if rstResp.Summary.OK != 1 {
		t.Fatalf("expected reset_usage ok, got %+v", rstResp.Summary)
	}
	u1AfterReset, _ := env.st.ListUserPlans(ctx, u1, store.Now(), loc)
	if u1AfterReset[0].UsedBytes != 0 {
		t.Fatalf("expected used_bytes=0 after reset_usage, got %d", u1AfterReset[0].UsedBytes)
	}

	// 5. change_plan：dry_run 写明用量从 0 开始，执行后替换且保留有效期
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"dry_run":  true,
		"user_ids": []int64{u2},
		"action":   "change_plan",
		"params":   map[string]any{"from_plan_id": planLimited, "to_plan_id": planPro, "keep_expiry": true},
	})
	var cpDry batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &cpDry)
	if cpDry.Summary.OK != 1 || cpDry.Results[0].After == nil || !strings.Contains(cpDry.Results[0].After.Note, "0") {
		t.Fatalf("expected change_plan preview to note usage reset to 0, got %+v", cpDry.Results[0])
	}

	u2BeforeCP, _ := env.st.ListUserPlans(ctx, u2, store.Now(), loc)
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-change-plan",
		"user_ids":   []int64{u2},
		"action":     "change_plan",
		"params":     map[string]any{"from_plan_id": planLimited, "to_plan_id": planPro, "keep_expiry": true},
	})
	var cpResp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &cpResp)
	if cpResp.Summary.OK != 1 {
		t.Fatalf("change_plan failed: %+v", cpResp)
	}
	u2AfterCP, _ := env.st.ListUserPlans(ctx, u2, store.Now(), loc)
	if len(u2AfterCP) != 1 || u2AfterCP[0].PlanID != planPro || u2AfterCP[0].ExpiresAt != u2BeforeCP[0].ExpiresAt {
		t.Fatalf("unexpected plans after change_plan: %+v", u2AfterCP)
	}

	// 6. delete
	rec = env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-del-u3",
		"user_ids":   []int64{u3},
		"action":     "delete",
		"params":     map[string]any{"confirm_count": 1},
	})
	var delResp batchUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &delResp)
	if delResp.Summary.OK != 1 {
		t.Fatalf("delete failed: %+v", delResp)
	}
	if _, err := env.st.GetUser(ctx, u3); err == nil {
		t.Fatalf("expected u3 to be deleted")
	}
}

func TestUserBatchConcurrencyLockAndChangePlanRollback(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()
	u1 := env.createUser(t, "conc-u1")

	// 1. 模拟另一批正在执行（持有 execMu） -> 返回 409 batch_busy；同 request_id 正在执行 -> 返回 409 batch_in_progress
	env.srv.userBatch.LockExecution()
	rec := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-concurrent-2",
		"user_ids":   []int64{u1},
		"action":     "disable",
	})
	env.srv.userBatch.UnlockExecution()
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"batch_busy"`) {
		t.Fatalf("expected 409 batch_busy when another batch is running, got %d: %s", rec.Code, rec.Body.String())
	}

	if _, claimed, err := env.st.ClaimUserBatchRequest(ctx, "req-same-inprog", "fp", time.Now().Unix(), 600, 1000); err != nil || !claimed {
		t.Fatalf("claim req-same-inprog failed: claimed=%v err=%v", claimed, err)
	}
	recInProg := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-same-inprog",
		"user_ids":   []int64{u1},
		"action":     "disable",
	})
	if recInProg.Code != http.StatusConflict || !strings.Contains(recInProg.Body.String(), `"batch_in_progress"`) {
		t.Fatalf("expected 409 batch_in_progress for same in-flight request_id, got %d: %s", recInProg.Code, recInProg.Body.String())
	}

	// 2. ChangeUserPlans 事务回滚：传入不存在的 targetPlanID（触发外键失败），原套餐必须保持完整
	p1 := env.createPlan(t, "RollPlan", 10<<30, 30)
	created, _, err := env.st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u1, PlanID: p1,
	}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	fakeTarget := store.Plan{ID: 999999, Name: "Ghost", PeriodKind: store.PeriodMonthly, CountMode: store.CountModeBoth, Multiplier: 1}
	_, _, err = env.st.ChangeUserPlans(ctx, u1, []store.UserPlan{created}, fakeTarget, true, store.Now(), time.UTC)
	if err == nil {
		t.Fatalf("expected foreign key error for non-existent target plan")
	}
	after, err := env.st.ListUserPlans(ctx, u1, store.Now(), time.UTC)
	if err != nil || len(after) != 1 || after[0].ID != created.ID {
		t.Fatalf("expected original plan intact after tx rollback, got err=%v list=%+v", err, after)
	}
	_ = fmt.Sprintf("verified rollback for user %d", u1)
}

func TestUserBatchPanicMarksResultUnknownAndExpires(t *testing.T) {
	env := newBatchTestEnv(t)
	u1 := env.createUser(t, "panic-u1")

	now := time.Now()
	calls := 0
	env.srv.userBatch.SetClock(func() time.Time {
		calls++
		// 第 2 次调用是在写最终缓存前（第 1 次是幂等检查，第 2 次触发 panic，第 3 次是 defer 兜底）
		if calls == 2 {
			panic("injected batch panic")
		}
		return now
	})

	// LOG1 的 withRecover 中间件会捕获注入的 panic 并返回 500，同时 userBatch 的 defer 仍正常释放锁并标记 resultUnknown
	recPanic := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-panic-1",
		"user_ids":   []int64{u1},
		"action":     "disable",
	})
	if recPanic.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 from recovered injected panic, got %d: %s", recPanic.Code, recPanic.Body.String())
	}

	// 1. 确认 execMu 已释放，且同 request_id 返回 409 batch_result_unknown（不再卡在 inProgress）
	rec := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-panic-1",
		"user_ids":   []int64{u1},
		"action":     "disable",
	})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"batch_result_unknown"`) {
		t.Fatalf("expected 409 batch_result_unknown after panic, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. 超过 TTL 后自动清理，不再永久占用幂等表
	now = now.Add(batchIdempotencyTTL + time.Second)
	rec2 := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "req-panic-1",
		"user_ids":   []int64{u1},
		"action":     "enable",
	})
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 after resultUnknown entry expired, got %d: %s", rec2.Code, rec2.Body.String())
	}
}

func TestUserBatchStoreReReadsInTx(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()
	loc := env.st.LoadTimezone(ctx)
	u1 := env.createUser(t, "reread-u1")
	p1 := env.createPlan(t, "RereadPlan", 10<<30, 30)

	created, _, err := env.st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u1, PlanID: p1,
	}, loc)
	if err != nil {
		t.Fatal(err)
	}
	staleSnapshot := created

	// 1. 模拟单人并发续期 +10 天，再把旧快照传给 BatchRenewUserPlans(+5天)，结果应为 +15 天而非 +5 天
	nowUnix := store.Now()
	if _, _, err := env.st.RenewUserPlanWithExpiry(ctx, created.ID, 10, nil, nowUnix, loc); err != nil {
		t.Fatal(err)
	}
	updated, _, err := env.st.BatchRenewUserPlans(ctx, []store.UserPlan{staleSnapshot}, 5, nowUnix, loc)
	if err != nil {
		t.Fatal(err)
	}
	wantExpires := staleSnapshot.ExpiresAt + 15*86400
	if updated[0].ExpiresAt != wantExpires {
		t.Fatalf("BatchRenewUserPlans overwrote concurrent renew: got %d, want %d", updated[0].ExpiresAt, wantExpires)
	}

	// 2. 模拟单人并发加流量至接近上限，再把旧快照（ExtraBytes=0）传给 BatchAddUserPlanTraffic，必须在事务内重读并检出溢出
	ps, pe := store.CalcPeriodWindow(updated[0], nowUnix, loc)
	if _, err := env.st.DB.ExecContext(ctx, `
		INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
		VALUES (?, ?, ?, 0, ?, ?)
		ON CONFLICT(user_plan_id, period_start) DO UPDATE SET extra_bytes = excluded.extra_bytes`,
		created.ID, ps, pe, int64(math.MaxInt64-100), nowUnix,
	); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.st.BatchAddUserPlanTraffic(ctx, []store.UserPlan{staleSnapshot}, 1<<20, nowUnix, loc); !errors.Is(err, store.ErrTrafficOverflow) {
		t.Fatalf("expected ErrTrafficOverflow from tx re-read, got %v", err)
	}
}

func TestUserBatchAffectedNodeLookupErrorPropagates(t *testing.T) {
	env := newBatchTestEnv(t)
	u1 := env.createUser(t, "lookup-err-u1")

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	// deleteUserCore 查询受影响节点失败时不得删除用户
	u, err := env.st.GetUser(context.Background(), u1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.srv.usersHTTP().DeleteUserCore(canceledCtx, u, "admin", "127.0.0.1", nil); err == nil {
		t.Fatalf("expected deleteUserCore error on canceled ctx")
	}
	if _, err := env.st.GetUser(context.Background(), u1); err != nil {
		t.Fatalf("user must remain intact when affected node lookup fails: %v", err)
	}
}
