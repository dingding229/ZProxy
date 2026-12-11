package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"zproxy/internal/master/store"
)

func TestResolveErrorLogsChunkedAndAudit(t *testing.T) {
	srv, st, _, cookie := newIPListTestEnv(t, "")
	ctx := context.Background()

	now := store.Now()
	if _, err := st.UpsertErrorLogs(ctx, []store.ErrorLogUpsert{
		{
			Source: store.ErrorSourceMaster, Level: "error", Component: "http",
			Message: "master err 1", Fingerprint: "fp-m1", Count: 1, FirstAt: now, LastAt: now,
		},
		{
			Source: store.ErrorSourceAgent, NodeID: 1, Level: "error", Component: "snell",
			Message: "agent err 1", Fingerprint: "fp-a1", Count: 1, FirstAt: now, LastAt: now,
		},
	}); err != nil {
		t.Fatalf("seed error_logs: %v", err)
	}

	items, _, err := st.ListErrorLogs(ctx, store.ErrorLogFilter{Limit: 10})
	if err != nil || len(items) != 2 {
		t.Fatalf("list seeded error_logs: len=%d err=%v", len(items), err)
	}
	var masterID, agentID int64
	for _, it := range items {
		if it.Source == store.ErrorSourceMaster {
			masterID = it.ID
		} else {
			agentID = it.ID
		}
	}

	// 1. 先标记 masterID 已解决，再以 chunked（ContentLength = -1）传 {"resolved": false} 重新打开
	if err := st.ResolveErrorLog(ctx, masterID, true); err != nil {
		t.Fatalf("resolve masterID: %v", err)
	}
	chunkedReq := func(path string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, io.NopCloser(bytes.NewReader(body)))
		req.ContentLength = -1 // 模拟 Transfer-Encoding: chunked / HTTP2 无 Content-Length
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	rec1 := chunkedReq("/api/system/error-logs/"+strconv.FormatInt(masterID, 10)+"/resolve", []byte(`{"resolved":false}`))
	if rec1.Code != http.StatusOK {
		t.Fatalf("chunked reopen: %d %s", rec1.Code, rec1.Body.String())
	}
	gotMaster, err := st.GetErrorLog(ctx, masterID)
	if err != nil {
		t.Fatalf("get master error log: %v", err)
	}
	if gotMaster.ResolvedAt != 0 {
		t.Fatalf("expected master error log reopened (resolved_at=0) via chunked body, got %d", gotMaster.ResolvedAt)
	}

	// 2. 以 chunked（ContentLength = -1）传 {"source":"agent"} 批量解决：只应解决 agent，不得波及 master
	rec2 := chunkedReq("/api/system/error-logs/resolve-all", []byte(`{"source":"agent"}`))
	if rec2.Code != http.StatusOK {
		t.Fatalf("chunked resolve-all agent: %d %s", rec2.Code, rec2.Body.String())
	}
	gotAgent, err := st.GetErrorLog(ctx, agentID)
	if err != nil {
		t.Fatalf("get agent error log: %v", err)
	}
	if gotAgent.ResolvedAt == 0 {
		t.Fatalf("expected agent error log resolved")
	}
	gotMaster2, err := st.GetErrorLog(ctx, masterID)
	if err != nil {
		t.Fatalf("get master error log 2: %v", err)
	}
	if gotMaster2.ResolvedAt != 0 {
		t.Fatalf("chunked resolve-all with source=agent unexpectedly resolved master error log (resolved_at=%d)", gotMaster2.ResolvedAt)
	}

	// 3. 校验两条操作均写入了审计日志
	logs, err := st.ListAuditLogs(ctx, 50, 0)
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	var sawSingle, sawAll bool
	for _, l := range logs {
		if l.Action == "system.error_log_resolve" {
			var d map[string]any
			_ = json.Unmarshal([]byte(l.DetailJSON), &d)
			if d["resolved"] == false {
				sawSingle = true
			}
		}
		if l.Action == "system.error_log_resolve_all" {
			var d map[string]any
			_ = json.Unmarshal([]byte(l.DetailJSON), &d)
			if d["source"] == "agent" {
				sawAll = true
			}
		}
	}
	if !sawSingle || !sawAll {
		t.Fatalf("expected both audit logs written: single=%v all=%v", sawSingle, sawAll)
	}
}

func TestResolveAllErrorLogsHTTPFilter(t *testing.T) {
	srv, st, _, cookie := newIPListTestEnv(t, "")
	ctx := context.Background()

	now := store.Now()
	if _, err := st.UpsertErrorLogs(ctx, []store.ErrorLogUpsert{
		{
			Source: store.ErrorSourceMaster, Level: "warn", Component: "hub",
			Message: "dial timeout to peer", Fingerprint: "fp-f1", Count: 1, FirstAt: now, LastAt: now,
		},
		{
			Source: store.ErrorSourceMaster, Level: "error", Component: "hub",
			Message: "dial timeout fatal", Fingerprint: "fp-f2", Count: 1, FirstAt: now, LastAt: now,
		},
		{
			Source: store.ErrorSourceMaster, Level: "warn", Component: "http",
			Message: "slow request", Fingerprint: "fp-f3", Count: 1, FirstAt: now, LastAt: now,
			Detail: "upstream timeout detail",
		},
		{
			Source: store.ErrorSourceAgent, Level: "warn", Component: "snell",
			Message: "dial timeout on agent", Fingerprint: "fp-f4", Count: 1, FirstAt: now, LastAt: now,
		},
	}); err != nil {
		t.Fatalf("seed error_logs: %v", err)
	}

	// 组合筛选 source=master + level=warn + q=timeout：应仅命中 fp-f1（message 含 timeout）与 fp-f3（detail 含 timeout）
	body := []byte(`{"source":"master","level":"warn","q":"timeout"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/system/error-logs/resolve-all", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve-all filtered: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK            bool  `json:"ok"`
		ResolvedCount int64 `json:"resolved_count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode resp: %v", err)
	}
	if resp.ResolvedCount != 2 {
		t.Fatalf("expected resolved_count=2, got %d", resp.ResolvedCount)
	}

	// 校验剩余未解决恰好是 fp-f2（level=error）与 fp-f4（source=agent）
	rem, total, err := st.ListErrorLogs(ctx, store.ErrorLogFilter{Resolved: "unresolved", Limit: 20})
	if err != nil {
		t.Fatalf("list remaining: %v", err)
	}
	if total != 2 || len(rem) != 2 {
		t.Fatalf("expected 2 remaining unresolved, got total=%d len=%d", total, len(rem))
	}
	for _, it := range rem {
		if it.Fingerprint != "fp-f2" && it.Fingerprint != "fp-f4" {
			t.Fatalf("unexpected remaining unresolved fingerprint %q", it.Fingerprint)
		}
	}
}
