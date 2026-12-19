package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/store"
)

// H01 HTTP 级回归：模板每月 1 日重置、实例改为每月 15 日重置，预览、单人、批量与 user_plan_usage 行完全一致。
func TestH01ServerPreviewSingleAndBatchUseInstancePeriod(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()

	origNow := store.Now
	fixedNow := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC).Unix()
	store.Now = func() int64 { return fixedNow }
	t.Cleanup(func() { store.Now = origNow })

	if err := env.st.SetSetting(ctx, "timezone", "UTC"); err != nil {
		t.Fatal(err)
	}
	u := env.createUser(t, "h01-http-u")
	p := env.createPlan(t, "Tpl-Day1", 100<<20, 30)
	up, _, err := env.st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u, PlanID: p,
	}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	// 将实例覆写为每月 15 日重置
	recUpd := env.doJSON(t, http.MethodPut, fmt.Sprintf("/api/user-plans/%d", up.ID), map[string]any{
		"reset_day": 15,
	})
	if recUpd.Code != http.StatusOK {
		t.Fatalf("update user_plan reset_day=15 failed: %d %s", recUpd.Code, recUpd.Body.String())
	}

	// 1. 预览批量加流量
	recDry := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"dry_run":  true,
		"user_ids": []int64{u},
		"action":   "add_traffic",
		"params":   map[string]any{"plan_id": p, "bytes": int64(5 << 20)},
	})
	if recDry.Code != http.StatusOK {
		t.Fatalf("dry_run add_traffic failed: %d %s", recDry.Code, recDry.Body.String())
	}

	// 2. 正式批量加流量
	recBatch := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "h01-batch-add-1",
		"user_ids":   []int64{u},
		"action":     "add_traffic",
		"params":     map[string]any{"plan_id": p, "bytes": int64(5 << 20)},
	})
	if recBatch.Code != http.StatusOK {
		t.Fatalf("batch add_traffic failed: %d %s", recBatch.Code, recBatch.Body.String())
	}

	// 3. 单人再加流量
	recSingle := env.doJSON(t, http.MethodPost, fmt.Sprintf("/api/user-plans/%d/add-traffic", up.ID), map[string]any{
		"bytes": int64(3 << 20),
	})
	if recSingle.Code != http.StatusOK {
		t.Fatalf("single add_traffic failed: %d %s", recSingle.Code, recSingle.Body.String())
	}

	// 验证总附加流量为 8 MiB，且全部落在 Apr 15 周期
	wantStart := time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC).Unix()
	got, err := env.st.GetUserPlan(ctx, up.ID, fixedNow, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if got.PeriodStart != wantStart || got.ExtraBytes != int64(8<<20) {
		t.Fatalf("expected period_start=%d extra=%d, got period_start=%d extra=%d",
			wantStart, int64(8<<20), got.PeriodStart, got.ExtraBytes)
	}
}

// H12 + M13 HTTP 级回归：实例级编辑按合并后结果校验 + 拒绝未来 starts_at。
func TestH12AndM13UserPlanValidationAndFutureStartsAt(t *testing.T) {
	env := newBatchTestEnv(t)
	u := env.createUser(t, "h12-m13-u")
	p := env.createPlan(t, "StdPlan", 10<<30, 30)

	// M13: 未来 starts_at 必须返回 400
	future := store.Now() + 3600
	recFuture := env.doJSON(t, http.MethodPost, fmt.Sprintf("/api/users/%d/plans", u), map[string]any{
		"plan_id":   p,
		"starts_at": future,
	})
	if recFuture.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for future starts_at, got %d: %s", recFuture.Code, recFuture.Body.String())
	}

	// M13: 历史 starts_at（作为计费周期锚点）允许开通
	past := store.Now() - 3600
	recPast := env.doJSON(t, http.MethodPost, fmt.Sprintf("/api/users/%d/plans", u), map[string]any{
		"plan_id":   p,
		"starts_at": past,
	})
	if recPast.Code != http.StatusCreated {
		t.Fatalf("expected 201 for historical starts_at, got %d: %s", recPast.Code, recPast.Body.String())
	}
	var created store.UserPlan
	if err := json.Unmarshal(recPast.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// H12: 仅把 period_kind 改为 days（实例 period_days 为 0）必须返回 400
	recBadDays := env.doJSON(t, http.MethodPut, fmt.Sprintf("/api/user-plans/%d", created.ID), map[string]any{
		"period_kind": "days",
	})
	if recBadDays.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when switching to period_kind=days without valid period_days, got %d: %s", recBadDays.Code, recBadDays.Body.String())
	}

	// H12: 非法 count_mode 必须返回 400
	recBadMode := env.doJSON(t, http.MethodPut, fmt.Sprintf("/api/user-plans/%d", created.ID), map[string]any{
		"count_mode": "invalid_mode",
	})
	if recBadMode.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid count_mode, got %d: %s", recBadMode.Code, recBadMode.Body.String())
	}
}

// M10: subLeakDetector 节点 IP 缓存回填前复核代次，并发新增节点并失效缓存时旧快照不得覆盖。
func TestM10SubLeakNodeCacheGenerationPreventsStaleBackfill(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()

	if _, err := env.st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "subleak-n1", Address: "10.0.0.1", TokenHash: "tok-n1"}); err != nil {
		t.Fatal(err)
	}
	d := env.srv.subLeak
	d.invalidateNodeCache()

	entered := make(chan struct{})
	release := make(chan struct{})
	d.mu.Lock()
	d.loadHook = func() {
		close(entered)
		<-release
	}
	d.mu.Unlock()

	done := make(chan bool, 1)
	go func() {
		done <- d.isNodeIP(ctx, env.st, "10.0.0.2")
	}()

	<-entered
	// 并发新增节点 10.0.0.2 并触发缓存失效
	if _, err := env.st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "subleak-n2", Address: "10.0.0.2", TokenHash: "tok-n2"}); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.loadHook = nil
	d.mu.Unlock()
	d.invalidateNodeCache()
	close(release)
	<-done

	// 再次查询必须命中新节点 10.0.0.2（未被旧快照覆盖）
	if !d.isNodeIP(ctx, env.st, "10.0.0.2") {
		t.Fatalf("expected 10.0.0.2 to be recognized as node IP after concurrent invalidation (stale backfill!)")
	}
}

// M11: 批量幂等持久化（跨实例重启、模板删除后仍命中、满容先查已有键且拒收新任务、启动修复遗留 in_progress）。
func TestM11BatchIdempotencyPersistenceCapacityAndRecovery(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()

	u := env.createUser(t, "m11-u")
	p := env.createPlan(t, "M11Plan", 10<<30, 30)
	env.srv.userBatch.SetCapacity(2)

	// 1. 执行 req-1（分配套餐），并验证满容前写入 req-2
	rec1 := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "m11-req-1",
		"user_ids":   []int64{u},
		"action":     "assign_plan",
		"params":     map[string]any{"plan_id": p, "expires": "template"},
	})
	if rec1.Code != http.StatusOK {
		t.Fatalf("req-1 failed: %d %s", rec1.Code, rec1.Body.String())
	}
	var resp1 batchUsersResponse
	if err := json.Unmarshal(rec1.Body.Bytes(), &resp1); err != nil {
		t.Fatal(err)
	}

	rec2 := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "m11-req-2",
		"user_ids":   []int64{u},
		"action":     "disable",
	})
	if rec2.Code != http.StatusOK {
		t.Fatalf("req-2 failed: %d %s", rec2.Code, rec2.Body.String())
	}

	// 2. 满容（2/2）时：新请求 req-3 必须返回 503 idempotency_capacity_exceeded，绝不淘汰 req-1/req-2
	rec3 := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "m11-req-3",
		"user_ids":   []int64{u},
		"action":     "enable",
	})
	if rec3.Code != http.StatusServiceUnavailable || !strings.Contains(rec3.Body.String(), `"idempotency_capacity_exceeded"`) {
		t.Fatalf("expected 503 idempotency_capacity_exceeded when full, got %d: %s", rec3.Code, rec3.Body.String())
	}

	// 3. 删除用户的套餐实例与套餐模板 + 模拟进程重启（重置内存 userBatchManager），重试 req-1 仍必须命中持久化结果返回相同 batch_id
	ups, err := env.st.ListUserPlans(ctx, u, store.Now(), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	for _, up := range ups {
		if _, _, err := env.st.DeleteUserPlan(ctx, up.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := env.st.DeletePlan(ctx, p, 0); err != nil {
		t.Fatal(err)
	}
	env.srv.userBatch = newUserBatchManager()
	env.srv.userBatch.SetCapacity(2)

	rec1Retry := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "m11-req-1",
		"user_ids":   []int64{u},
		"action":     "assign_plan",
		"params":     map[string]any{"plan_id": p, "expires": "template"},
	})
	if rec1Retry.Code != http.StatusOK {
		t.Fatalf("expected persisted retry hit for req-1 after restart & plan deletion, got %d: %s", rec1Retry.Code, rec1Retry.Body.String())
	}
	var resp1Retry batchUsersResponse
	if err := json.Unmarshal(rec1Retry.Body.Bytes(), &resp1Retry); err != nil {
		t.Fatal(err)
	}
	if resp1Retry.BatchID != resp1.BatchID {
		t.Fatalf("expected identical batch_id %q, got %q", resp1.BatchID, resp1Retry.BatchID)
	}

	// 4. 启动恢复：遗留的 in_progress 记录转为 unknown，重试返回 409 batch_result_unknown
	env.srv.userBatch.SetCapacity(10)
	if _, claimed, err := env.st.ClaimUserBatchRequest(ctx, "m11-stale-inprog", "fp", store.Now(), 600, 10); err != nil || !claimed {
		t.Fatalf("claim stale inprog failed: claimed=%v err=%v", claimed, err)
	}
	if n, err := env.st.MarkStaleInProgressBatchRequestsUnknown(ctx, store.Now(), 600); err != nil || n != 1 {
		t.Fatalf("MarkStaleInProgressBatchRequestsUnknown: n=%d err=%v", n, err)
	}
	recStale := env.doJSON(t, http.MethodPost, "/api/users/batch", map[string]any{
		"request_id": "m11-stale-inprog",
		"user_ids":   []int64{u},
		"action":     "enable",
	})
	if recStale.Code != http.StatusConflict || !strings.Contains(recStale.Body.String(), `"batch_result_unknown"`) {
		t.Fatalf("expected 409 batch_result_unknown for recovered stale in_progress, got %d: %s", recStale.Code, recStale.Body.String())
	}
}
