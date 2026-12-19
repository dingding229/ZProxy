package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
)

func TestProbeTargetsBatchSuccessRollbackDuplicateLimitAndSelfSkip(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	ctx := context.Background()

	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-a", Address: "198.51.100.10", TokenHash: auth.HashToken("tok-a")})
	if err != nil {
		t.Fatalf("CreateNode a: %v", err)
	}
	if err := st.UpdateNodeReportedIP(ctx, n1.ID, "203.0.113.11", "2001:db8::11", store.Now()); err != nil {
		t.Fatalf("UpdateNodeReportedIP: %v", err)
	}
	n2, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-b", Address: "198.51.100.20", TokenHash: auth.HashToken("tok-b")})
	if err != nil {
		t.Fatalf("CreateNode b: %v", err)
	}

	doJSON := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body string
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = string(b)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	n1Before, err := st.GetNode(ctx, n1.ID)
	if err != nil {
		t.Fatalf("GetNode n1 before: %v", err)
	}
	n2Before, err := st.GetNode(ctx, n2.ID)
	if err != nil {
		t.Fatalf("GetNode n2 before: %v", err)
	}

	// 1. 批量成功：3 条自定义目标（含空名称回退、域名大小写规范化、IPv6 规范化）
	rr := doJSON(http.MethodPost, "/api/probe-targets/batch", map[string]any{
		"enabled": true,
		"targets": []map[string]any{
			{"name": "", "addr": "Example.COM:443"},
			{"name": "Self Addr", "addr": "198.51.100.10:443"},
			{"name": "Self V6", "addr": "[2001:0DB8::0011]:8443"},
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("batch create expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	var batchResp struct {
		Targets []struct {
			ID          int64   `json:"id"`
			Name        string  `json:"name"`
			Kind        string  `json:"kind"`
			Addr        string  `json:"addr"`
			Port        int     `json:"port"`
			Enabled     bool    `json:"enabled"`
			SelfNodeIDs []int64 `json:"self_node_ids"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &batchResp); err != nil {
		t.Fatalf("unmarshal batchResp: %v", err)
	}
	if len(batchResp.Targets) != 3 {
		t.Fatalf("expected 3 created targets, got %d", len(batchResp.Targets))
	}
	if batchResp.Targets[0].Name != "example.com" || batchResp.Targets[0].Addr != "example.com:443" {
		t.Fatalf("unexpected target[0]: %+v", batchResp.Targets[0])
	}
	if batchResp.Targets[2].Addr != "[2001:db8::11]:8443" || batchResp.Targets[2].Port != 8443 {
		t.Fatalf("expected canonical IPv6 addr, got %+v", batchResp.Targets[2])
	}

	// 2. 只触发一次配置下发（revision 仅 +1）且只写一条批量审计日志
	n1After, _ := st.GetNode(ctx, n1.ID)
	n2After, _ := st.GetNode(ctx, n2.ID)
	if n1After.Revision != n1Before.Revision+1 || n2After.Revision != n2Before.Revision+1 {
		t.Fatalf("expected single applyChangeAll (+1 revision), got n1:%d->%d n2:%d->%d",
			n1Before.Revision, n1After.Revision, n2Before.Revision, n2After.Revision)
	}
	logs, err := st.ListAuditLogs(ctx, 20, 0)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	batchAuditCount := 0
	for _, l := range logs {
		if l.Action == "probe_target.batch_create" {
			batchAuditCount++
		}
	}
	if batchAuditCount != 1 {
		t.Fatalf("expected 1 probe_target.batch_create audit log, got %d", batchAuditCount)
	}

	// 3. 整体回滚：第 2 行非法地址 -> 400 且数据库无新增
	rr = doJSON(http.MethodPost, "/api/probe-targets/batch", map[string]any{
		"enabled": true,
		"targets": []map[string]any{
			{"name": "Good", "addr": "198.51.100.30:443"},
			{"name": "Bad", "addr": "198.51.100.31:70000"},
		},
	})
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "第 2 行") {
		t.Fatalf("expected 400 mentioning 第 2 行, got %d: %s", rr.Code, rr.Body.String())
	}
	if all, _ := st.ListProbeTargets(ctx); len(all) != 3 {
		t.Fatalf("expected rollback leaving 3 targets, got %d", len(all))
	}

	// 4. 整体回滚：请求内重复（IPv6 规范化等价） -> 400 且数据库无新增
	rr = doJSON(http.MethodPost, "/api/probe-targets/batch", map[string]any{
		"enabled": true,
		"targets": []map[string]any{
			{"name": "V6-A", "addr": "[2001:db8::99]:443"},
			{"name": "V6-B", "addr": "[2001:0db8:0000::0099]:443"},
		},
	})
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "第 2 行") {
		t.Fatalf("expected 400 for in-request duplicate, got %d: %s", rr.Code, rr.Body.String())
	}
	if all, _ := st.ListProbeTargets(ctx); len(all) != 3 {
		t.Fatalf("expected rollback leaving 3 targets, got %d", len(all))
	}

	// 5. 整体回滚：与已有目标重复（域名不区分大小写） -> 409 且数据库无新增
	rr = doJSON(http.MethodPost, "/api/probe-targets/batch", map[string]any{
		"enabled": true,
		"targets": []map[string]any{
			{"name": "Fresh", "addr": "198.51.100.40:443"},
			{"name": "DupExisting", "addr": "EXAMPLE.com:443"},
		},
	})
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "第 2 行") {
		t.Fatalf("expected 409 for existing duplicate, got %d: %s", rr.Code, rr.Body.String())
	}
	if all, _ := st.ListProbeTargets(ctx); len(all) != 3 {
		t.Fatalf("expected rollback leaving 3 targets, got %d", len(all))
	}

	// 6. 自身跳过验证：补一条匹配 node-a 上报 IPv4 的目标，核对 configbuild 与 probe-matrix 口径一致
	rr = doJSON(http.MethodPost, "/api/probe-targets/batch", map[string]any{
		"enabled": true,
		"targets": []map[string]any{
			{"name": "Self V4 Reported", "addr": "203.0.113.11:9000"},
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create self v4 target: %d %s", rr.Code, rr.Body.String())
	}

	cfg1, err := configbuild.BuildForNode(ctx, st, n1.ID)
	if err != nil {
		t.Fatalf("BuildForNode n1: %v", err)
	}
	// node-a 应跳过 198.51.100.10:443、[2001:db8::11]:8443、203.0.113.11:9000，仅保留 example.com:443
	if cfg1.Probes == nil || len(cfg1.Probes.Targets) != 1 || cfg1.Probes.Targets[0].Addr != "example.com:443" {
		t.Fatalf("node-a should skip all 3 self-IP targets and keep domain target, got %+v", cfg1.Probes)
	}

	cfg2, err := configbuild.BuildForNode(ctx, st, n2.ID)
	if err != nil {
		t.Fatalf("BuildForNode n2: %v", err)
	}
	if cfg2.Probes == nil || len(cfg2.Probes.Targets) != 4 {
		t.Fatalf("node-b should probe all 4 targets, got %+v", cfg2.Probes)
	}

	// 检查 /api/probe-matrix 返回的 self_node_ids 与 configbuild 完全一致
	rr = doJSON(http.MethodGet, "/api/probe-matrix", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET probe-matrix: %d %s", rr.Code, rr.Body.String())
	}
	var matrixResp struct {
		Targets []struct {
			Addr        string  `json:"addr"`
			SelfNodeIDs []int64 `json:"self_node_ids"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &matrixResp); err != nil {
		t.Fatalf("unmarshal matrixResp: %v", err)
	}
	selfByAddr := make(map[string][]int64, len(matrixResp.Targets))
	for _, mt := range matrixResp.Targets {
		selfByAddr[mt.Addr] = mt.SelfNodeIDs
	}
	for _, selfAddr := range []string{"198.51.100.10:443", "[2001:db8::11]:8443", "203.0.113.11:9000"} {
		ids := selfByAddr[selfAddr]
		if len(ids) != 1 || ids[0] != n1.ID {
			t.Fatalf("expected self_node_ids=[%d] for %s, got %v", n1.ID, selfAddr, ids)
		}
	}
	if len(selfByAddr["example.com:443"]) != 0 {
		t.Fatalf("domain target should not be marked self, got %v", selfByAddr["example.com:443"])
	}
}

func TestProbeTargetsBatchConcurrencyLimit(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	ctx := context.Background()

	// 预先插入 60 条已启用目标，剩余名额仅 4 条
	seed := make([]store.ProbeBatchItem, 0, 60)
	for i := 1; i <= 60; i++ {
		seed = append(seed, store.ProbeBatchItem{
			Name: fmt.Sprintf("seed-%d", i),
			Addr: fmt.Sprintf("198.51.100.%d:443", i),
		})
	}
	if _, err := st.CreateProbeTargetsBatch(ctx, seed, true); err != nil {
		t.Fatalf("seed 60 targets: %v", err)
	}

	// 8 个并发请求各尝试批量添加 3 条启用目标，最多只能有 1 个成功（60+3=63 <= 64，第 2 个会 63+3=66 > 64）
	const workers = 8
	var wg sync.WaitGroup
	var okCount atomic.Int32
	var limitCount atomic.Int32
	var otherErr atomic.Int32

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			targets := make([]map[string]any, 0, 3)
			for j := 1; j <= 3; j++ {
				targets = append(targets, map[string]any{
					"name": fmt.Sprintf("c-%d-%d", idx, j),
					"addr": fmt.Sprintf("203.0.113.%d:%d", idx*10+j, 443),
				})
			}
			b, _ := json.Marshal(map[string]any{
				"enabled": true,
				"targets": targets,
			})
			req := httptest.NewRequest(http.MethodPost, "/api/probe-targets/batch", strings.NewReader(string(b)))
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(cookie)
			rr := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rr, req)
			switch {
			case rr.Code == http.StatusCreated:
				okCount.Add(1)
			case rr.Code == http.StatusBadRequest && strings.Contains(rr.Body.String(), "limit_exceeded"):
				limitCount.Add(1)
			default:
				otherErr.Add(1)
				t.Errorf("worker %d unexpected status %d: %s", idx, rr.Code, rr.Body.String())
			}
		}(w)
	}
	wg.Wait()

	if otherErr.Load() != 0 {
		t.Fatalf("unexpected non-limit errors: %d", otherErr.Load())
	}
	if okCount.Load() != 1 || limitCount.Load() != workers-1 {
		t.Fatalf("expected exactly 1 success and %d limit_exceeded, got ok=%d limit=%d",
			workers-1, okCount.Load(), limitCount.Load())
	}
	enabled, err := st.ListEnabledProbeTargets(ctx)
	if err != nil {
		t.Fatalf("ListEnabledProbeTargets: %v", err)
	}
	if len(enabled) != 63 {
		t.Fatalf("expected 63 enabled targets after concurrent batch, got %d", len(enabled))
	}
}

func TestProbeTargetNameRuneLimit(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookies := loginV9BCAdmin(t, srv)
	request := func(method, path string, payload any, want int) *httptest.ResponseRecorder {
		t.Helper()
		rr := doV9BCJSONReq(t, srv, cookies, method, path, payload)
		if rr.Code != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, rr.Code, want, rr.Body.String())
		}
		return rr
	}

	const path = "/api/probe-targets"
	name := strings.Repeat("测", 128)
	create := func(name string, want int) *httptest.ResponseRecorder {
		return request(http.MethodPost, path, map[string]any{
			"name": name, "kind": "custom", "addr": "example.com:443",
		}, want)
	}
	create(name+"试", http.StatusBadRequest)
	rr := create(name, http.StatusCreated)
	var created store.ProbeTarget
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil || created.ID == 0 || created.Name != name {
		t.Fatalf("create: expected intact 128-character name, got %s", rr.Body.String())
	}

	batch := func(name string, want int) *httptest.ResponseRecorder {
		return request(http.MethodPost, path+"/batch", map[string]any{
			"targets": []map[string]string{{"name": name, "addr": "198.51.100.10:443"}},
		}, want)
	}
	batch(name+"试", http.StatusBadRequest)
	rr = batch(name, http.StatusCreated)
	var result struct {
		Targets []store.ProbeTarget `json:"targets"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &result); err != nil || len(result.Targets) != 1 || result.Targets[0].Name != name {
		t.Fatalf("batch: expected intact 128-character name, got %s", rr.Body.String())
	}

	editPath := fmt.Sprintf("%s/%d", path, created.ID)
	updated := strings.Repeat("试", 128)
	request(http.MethodPut, editPath, map[string]string{"name": updated}, http.StatusOK)
	request(http.MethodPut, editPath, map[string]string{"name": updated + "测"}, http.StatusBadRequest)
	got, err := st.GetProbeTarget(context.Background(), created.ID)
	if err != nil || got.Name != updated {
		t.Fatalf("update: expected last valid name to persist, got %q, err=%v", got.Name, err)
	}
}
