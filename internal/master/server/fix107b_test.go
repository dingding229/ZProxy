package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestFix107B_S01_AdminPathChangeRequestAndPanicLogsRedacted 验证 S01：
// 1. 修改后台路径的那个请求本身，在 Handler 内发布新前缀后，withRequestLog 写入的日志仍使用进入前快照脱敏，不泄露旧前缀；
// 2. panic 恢复日志使用与请求日志一致的脱敏路径，不泄露自定义后台路径；
// 3. 历史非 API SPA 页面路径在诊断包导出（redacted / full）时同样被脱敏。
func TestFix107B_S01_AdminPathChangeRequestAndPanicLogsRedacted(t *testing.T) {
	var logBuf bytes.Buffer
	srv := &Server{
		log: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	srv.adminPath.Store("/old-secret-panel")

	// 1. 模拟 PUT /old-secret-panel/api/settings 在 Handler 内将 adminPath 改为 /new-secret-panel
	changeHandler := srv.withRequestLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.adminPath.Store("/new-secret-panel")
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPut, "/old-secret-panel/api/settings", nil)
	changeHandler.ServeHTTP(httptest.NewRecorder(), req)

	out := logBuf.String()
	if strings.Contains(out, "/old-secret-panel") || strings.Contains(out, "/new-secret-panel") {
		t.Fatalf("admin_path change request log leaked raw prefix: %s", out)
	}
	if !strings.Contains(out, "/<admin>/api/settings") {
		t.Fatalf("expected /<admin>/api/settings in request log, got: %s", out)
	}

	// 2. 模拟 panic 路径：withRequestLog -> withRecover -> panic
	logBuf.Reset()
	panicHandler := srv.withRequestLog(srv.withRecover(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	})))
	panicReq := httptest.NewRequest(http.MethodGet, "/new-secret-panel/api/nodes?token=abc", nil)
	panicHandler.ServeHTTP(httptest.NewRecorder(), panicReq)

	panicOut := logBuf.String()
	if strings.Contains(panicOut, "/new-secret-panel") || strings.Contains(panicOut, "token=abc") {
		t.Fatalf("panic log leaked admin_path or token: %s", panicOut)
	}
	if !strings.Contains(panicOut, "/<admin>/api/nodes?token=***") {
		t.Fatalf("expected redacted path in panic log, got: %s", panicOut)
	}

	// 3. 历史非 API SPA 页面路径脱敏
	spaText := "GET /legacy-panel/nodes/12 200; referer=https://example.com/legacy-panel/settings?tab=basic; visit /legacy-portal/login"
	redactedSPA := redactDiagnosticsPaths(spaText, "/new-secret-panel", "/cur-portal")
	if strings.Contains(redactedSPA, "/legacy-panel") || strings.Contains(redactedSPA, "/legacy-portal") {
		t.Fatalf("historical SPA page paths were not redacted: %s", redactedSPA)
	}
	if !strings.Contains(redactedSPA, "/<admin>/nodes/12") || !strings.Contains(redactedSPA, "/<admin>/settings") {
		t.Fatalf("expected /<admin> placeholders for SPA pages, got: %s", redactedSPA)
	}
}

// TestFix107B_S02_RealNetworkErrorIPRedactionTable 使用真实网络错误文本表驱动测试 S02，
// 并验证通过诊断包导出后 ZIP 内全部条目均不含原始 IPv4/IPv6 地址。
func TestFix107B_S02_RealNetworkErrorIPRedactionTable(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		forbidden []string
	}{
		{
			name:      "ipv4_dial_timeout_trailing_colon",
			raw:       `dial tcp 1.2.3.4:443: i/o timeout`,
			forbidden: []string{"1.2.3.4"},
		},
		{
			name:      "ipv6_bracket_port_trailing_colon",
			raw:       `dial tcp [2001:db8::1]:443: connect: connection refused`,
			forbidden: []string{"2001:db8::1"},
		},
		{
			name:      "ipv4_operror_arrow",
			raw:       `read tcp 10.20.30.40:54321->203.0.113.42:443: connection reset by peer`,
			forbidden: []string{"10.20.30.40", "203.0.113.42"},
		},
		{
			name:      "ipv6_operror_arrow",
			raw:       `read tcp [2001:db8:1::2]:54321->[2001:db8:2::3]:443: i/o timeout`,
			forbidden: []string{"2001:db8:1::2", "2001:db8:2::3"},
		},
		{
			name:      "kv_equals_comma",
			raw:       `peer addr=2001:db8:9::1, remote=198.51.100.88, ok=false`,
			forbidden: []string{"2001:db8:9::1", "198.51.100.88"},
		},
		{
			name:      "parenthesized_and_zone",
			raw:       `handshake failed (198.51.100.7) via fe80::abcd:1234%eth0: EOF`,
			forbidden: []string{"198.51.100.7", "fe80::abcd:1234"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactIPsInText(tc.raw)
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Fatalf("redactIPsInText(%q) = %q, still contains %q", tc.raw, got, bad)
				}
			}
		})
	}

	// 端到端写入 error_logs 并导出默认诊断包，检查 ZIP 内所有条目无任何原始地址
	ctx := context.Background()
	srv, st, _ := newR2BarrierTestServer(t)
	cookie := r2LoginCookie(t, srv, "adminpass")
	var allRaw []string
	var allForbidden []string
	for _, tc := range cases {
		allRaw = append(allRaw, tc.raw)
		allForbidden = append(allForbidden, tc.forbidden...)
	}
	_, err := st.UpsertErrorLogs(ctx, []store.ErrorLogUpsert{{
		Source:      store.ErrorSourceMaster,
		Level:       "warn",
		Component:   "hub",
		Message:     cases[0].raw,
		Fingerprint: "fp-s02-neterr-zip",
		Count:       1,
		FirstAt:     store.Now(),
		LastAt:      store.Now(),
		Detail:      strings.Join(allRaw, "\n"),
	}})
	if err != nil {
		t.Fatalf("UpsertErrorLogs: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/system/diagnostics.zip", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("diagnostics.zip status=%d body=%s", rr.Code, rr.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(rr.Body.Bytes()), int64(rr.Body.Len()))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		text := string(b)
		for _, bad := range allForbidden {
			if strings.Contains(text, bad) {
				t.Fatalf("ZIP entry %s leaked raw IP %q", f.Name, bad)
			}
		}
	}
}

// TestFix107B_B14_NodeLocalAddrsStaleFlag 验证 B14：
// 节点存在历史本机地址但离线（或旧端未上报最新地址）时，nodeDTO.local_addrs_stale 必须为 true。
func TestFix107B_B14_NodeLocalAddrsStaleFlag(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newR2BarrierTestServer(t)
	cookie := r2LoginCookie(t, srv, "adminpass")

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "b14-node", Address: "198.51.100.14", TokenHash: "hash-b14"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	rawAddrs, _ := json.Marshal([]wire.LocalAddr{{Iface: "eth0", IP: "198.51.100.14", Family: "ipv4", Scope: "public"}})
	if err := st.UpdateNodeLocalAddrs(ctx, node.ID, string(rawAddrs)); err != nil {
		t.Fatalf("UpdateNodeLocalAddrs: %v", err)
	}

	// 离线状态下返回历史快照，local_addrs_stale=true
	req := httptest.NewRequest(http.MethodGet, "/api/nodes/1", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/nodes/1: %d %s", rr.Code, rr.Body.String())
	}
	var got struct {
		LocalAddrs      []wire.LocalAddr `json:"local_addrs"`
		LocalAddrsStale bool             `json:"local_addrs_stale"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode node: %v", err)
	}
	if len(got.LocalAddrs) != 1 || !got.LocalAddrsStale {
		t.Fatalf("offline node with cached local_addrs: len=%d stale=%v, want 1/true (time=%v)", len(got.LocalAddrs), got.LocalAddrsStale, time.Now())
	}
}

// TestFix107B_N12_FilteredUnresolvedAcrossPages 验证 N12：
// 当前分页内没有未解决记录、但筛选条件下后续页存在未解决记录时，后端仍准确返回 filtered_unresolved > 0 且 count_error 为 false。
func TestFix107B_N12_FilteredUnresolvedAcrossPages(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newR2BarrierTestServer(t)
	cookie := r2LoginCookie(t, srv, "adminpass")

	now := store.Now()
	_, err := st.UpsertErrorLogs(ctx, []store.ErrorLogUpsert{
		{
			Source:      store.ErrorSourceMaster,
			Level:       "warn",
			Component:   "hub",
			Message:     "n12 older unresolved issue",
			Fingerprint: "fp-n12-unresolved",
			Count:       1,
			FirstAt:     now - 100,
			LastAt:      now - 100,
		},
		{
			Source:      store.ErrorSourceMaster,
			Level:       "warn",
			Component:   "hub",
			Message:     "n12 newer resolved issue",
			Fingerprint: "fp-n12-resolved",
			Count:       1,
			FirstAt:     now,
			LastAt:      now,
		},
	})
	if err != nil {
		t.Fatalf("UpsertErrorLogs: %v", err)
	}
	items, _, err := st.ListErrorLogs(ctx, store.ErrorLogFilter{Source: store.ErrorSourceMaster, Limit: 10})
	if err != nil {
		t.Fatalf("ListErrorLogs: %v", err)
	}
	for _, it := range items {
		if it.Fingerprint == "fp-n12-resolved" {
			if err := st.ResolveErrorLog(ctx, it.ID, true); err != nil {
				t.Fatalf("ResolveErrorLog: %v", err)
			}
		}
	}

	// 只取第 1 页 limit=1（包含已解决的最新一条），验证 filtered_unresolved 仍为 1
	req := httptest.NewRequest(http.MethodGet, "/api/system/error-logs?source=master&limit=1&offset=0", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/system/error-logs: %d %s", rr.Code, rr.Body.String())
	}
	var got struct {
		Items              []store.ErrorLog `json:"items"`
		FilteredUnresolved int64            `json:"filtered_unresolved"`
		CountError         bool             `json:"count_error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode error-logs: %v", err)
	}
	if len(got.Items) != 1 || got.Items[0].ResolvedAt == 0 {
		t.Fatalf("expected page 1 to contain only the resolved item, got %+v", got.Items)
	}
	if got.FilteredUnresolved != 1 || got.CountError {
		t.Fatalf("filtered_unresolved=%d count_error=%v, want 1 / false", got.FilteredUnresolved, got.CountError)
	}
}
