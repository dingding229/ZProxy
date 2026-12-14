package server

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSlowRequestThresholdsByRoute(t *testing.T) {
	var logBuf bytes.Buffer
	now := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)

	srv := &Server{
		log: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		reqLogNow: func() time.Time {
			return now
		},
	}
	srv.adminPath.Store("/custom-admin")

	run := func(method, target string, elapsed time.Duration) string {
		logBuf.Reset()
		h := srv.withRequestLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			now = now.Add(elapsed)
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(method, target, nil)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return logBuf.String()
	}

	// 1. /api/conns（带自定义 admin_path）耗时 4s -> 不应产生 Warn
	out := run(http.MethodGet, "/custom-admin/api/conns?user_id=1", 4*time.Second)
	if strings.Contains(out, "level=WARN") || strings.Contains(out, "http slow request") {
		t.Fatalf("/api/conns at 4s should not warn, got: %s", out)
	}

	// 2. 其他节点 RPC 扇出接口（带或不带 admin_path）耗时 4s -> 不应产生 Warn
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/conns?user_id=1"},
		{http.MethodGet, "/custom-admin/api/nodes/2/conns"},
		{http.MethodPost, "/custom-admin/api/nodes/2/diag"},
		{http.MethodPost, "/custom-admin/api/nodes/2/port-guard/scan"},
		{http.MethodPost, "/custom-admin/api/nodes/2/probe/reality"},
		{http.MethodGet, "/custom-admin/api/access-stats"},
		{http.MethodGet, "/custom-admin/api/users/1/access"},
		{http.MethodPost, "/custom-admin/api/outbounds/3/test"},
	} {
		o := run(tc.method, tc.path, 4*time.Second)
		if strings.Contains(o, "level=WARN") {
			t.Fatalf("%s %s at 4s should not warn, got: %s", tc.method, tc.path, o)
		}
	}

	// 3. 节点 RPC 接口超过 12s 阈值（13s）-> 仍产生 Warn
	out = run(http.MethodGet, "/custom-admin/api/conns?user_id=1", 13*time.Second)
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "http slow request") {
		t.Fatalf("/api/conns at 13s should warn, got: %s", out)
	}

	// 4. 流式/下载接口（含自定义 admin_path 下的 /api/nodes/{id}/logs 与 diagnostics.zip）即使 30s 也不 Warn
	for _, p := range []string{
		"/custom-admin/api/nodes/2/logs?source=agent",
		"/custom-admin/api/system/diagnostics.zip",
	} {
		o := run(http.MethodGet, p, 30*time.Second)
		if strings.Contains(o, "level=WARN") {
			t.Fatalf("streaming/download %s at 30s should not warn, got: %s", p, o)
		}
	}

	// 5. 普通接口耗时 4s（> 3s）-> 维持原有 Warn
	out = run(http.MethodGet, "/custom-admin/api/users", 4*time.Second)
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "http slow request") {
		t.Fatalf("normal route /api/users at 4s should warn, got: %s", out)
	}
	// FIX107-S01：请求日志写入时已将自定义管理路径和门户路径替换为固定占位符 /<admin>、/<portal>
	if strings.Contains(out, "/custom-admin") || !strings.Contains(out, "/<admin>/api/users") {
		t.Fatalf("request log must redact admin_path to /<admin>, got: %s", out)
	}
	srv.statusPage = &statusPageManager{}
	srv.statusPage.portalPath.Store("/custom-portal")
	portalOut := run(http.MethodGet, "/custom-portal/api/portal/me", 10*time.Millisecond)
	if strings.Contains(portalOut, "/custom-portal") || !strings.Contains(portalOut, "/<portal>/api/portal/me") {
		t.Fatalf("request log must redact portal_path to /<portal>, got: %s", portalOut)
	}
}
