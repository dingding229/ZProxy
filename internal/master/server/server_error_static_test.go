package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/logx"
	"zproxy/internal/master/errlog"
	"zproxy/internal/master/store"
)

// TestNoUnlogged500InServer 静态检查：server 包内除 reqid.go 统一出口外，
// 不得直接调用 writeError(w, http.StatusInternalServerError, ...) 而不写日志。
func TestNoUnlogged500InServer(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	fset := token.NewFileSet()
	var violations []string
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "reqid.go" {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			ident, ok := call.Fun.(*ast.Ident)
			if !ok || ident.Name != "writeError" || len(call.Args) < 2 {
				return true
			}
			if sel, ok := call.Args[1].(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "StatusInternalServerError" {
					pos := fset.Position(call.Pos())
					violations = append(violations, pos.String())
				}
			}
			if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Value == "500" {
				pos := fset.Position(call.Pos())
				violations = append(violations, pos.String())
			}
			return true
		})
	}
	if len(violations) > 0 {
		t.Fatalf("found direct writeError(..., 500) without serverError:\n%s", strings.Join(violations, "\n"))
	}
}

func TestRequestIDAndRecoverMiddleware(t *testing.T) {
	var logBuf bytes.Buffer
	log := logx.NewWithWriter(logx.Config{Level: "debug", Format: logx.FormatJSON}, &logBuf)
	s := &Server{log: log}

	// 1. serverError 返回 X-Request-Id 与 JSON error.request_id，并写 Error 日志
	h := s.withRequestLog(s.withRecover(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serverError(w, r, "test.op", errors.New("boom token=abc123"))
	})))

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/test-boom", nil)
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rr.Code)
	}
	reqID := rr.Header().Get("X-Request-Id")
	if len(reqID) != 12 {
		t.Fatalf("X-Request-Id = %q, want 12 chars", reqID)
	}
	var body struct {
		Error struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			RequestID string `json:"request_id"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if body.Error.RequestID != reqID {
		t.Fatalf("body request_id = %q, header = %q", body.Error.RequestID, reqID)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, reqID) || !strings.Contains(logs, "test.op") {
		t.Fatalf("logs missing request_id or op: %s", logs)
	}
	if strings.Contains(logs, "abc123") {
		t.Fatalf("logs leaked token: %s", logs)
	}

	// 2. panic 捕获并返回 500 + request_id，记录堆栈
	logBuf.Reset()
	hPanic := s.withRequestLog(s.withRecover(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("unexpected nil deref")
	})))
	rr2 := httptest.NewRecorder()
	hPanic.ServeHTTP(rr2, httptest.NewRequest(http.MethodGet, "/api/panic", nil))
	if rr2.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", rr2.Code)
	}
	if !strings.Contains(logBuf.String(), "http.panic") || !strings.Contains(logBuf.String(), "goroutine") {
		t.Fatalf("panic log missing stack: %s", logBuf.String())
	}

	// 3. http.ErrAbortHandler 原样抛出
	hAbort := s.withRequestLog(s.withRecover(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	})))
	var caught any
	func() {
		defer func() { caught = recover() }()
		hAbort.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/abort", nil))
	}()
	if caught != http.ErrAbortHandler {
		t.Fatalf("expected http.ErrAbortHandler to be re-panicked, got %v", caught)
	}
}

func TestClientDisconnect499AndSingleErrorLogPer500(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	col := errlog.New(st)
	var logBuf bytes.Buffer
	df := logx.NewDynamicFanout(
		slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug, ReplaceAttr: logx.ReplaceAttr}),
		col.Handler(),
	)
	s := &Server{log: slog.New(df)}

	// 1. 客户端中途断开（r.Context() 已取消 + context.Canceled / SQLite interrupt）→ 499 + Debug，不进问题库
	hCancel := s.withRequestLog(s.withRecover(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serverError(w, r, "handleListNodes", errors.New("SQLITE_INTERRUPT: query interrupted"))
	})))
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	rrCancel := httptest.NewRecorder()
	hCancel.ServeHTTP(rrCancel, httptest.NewRequest(http.MethodGet, "/api/nodes", nil).WithContext(cctx))

	_ = col.FlushNow(ctx)
	items, total, _ := st.ListErrorLogs(ctx, store.ErrorLogFilter{})
	if total != 0 || len(items) != 0 {
		t.Fatalf("client disconnect should not create error_logs, got total=%d items=%+v", total, items)
	}
	if !strings.Contains(logBuf.String(), `"status":499`) || strings.Contains(logBuf.String(), `"level":"ERROR"`) {
		t.Fatalf("expected status 499 at DEBUG level, got: %s", logBuf.String())
	}

	// 2. 真实 500 仅在问题库留下 1 条（标题为 op: err），不会因 http request 再写第二条
	logBuf.Reset()
	h500 := s.withRequestLog(s.withRecover(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serverError(w, r, "handleCreateNode", errors.New("disk full"))
	})))
	rr500 := httptest.NewRecorder()
	h500.ServeHTTP(rr500, httptest.NewRequest(http.MethodPost, "/api/nodes", nil))
	_ = col.FlushNow(ctx)
	items, total, _ = st.ListErrorLogs(ctx, store.ErrorLogFilter{})
	if total != 1 || len(items) != 1 {
		t.Fatalf("expected exactly 1 error_log per 500, got total=%d items=%+v", total, items)
	}
	if items[0].Message != "handleCreateNode: disk full" {
		t.Fatalf("unexpected error_log title: %q", items[0].Message)
	}
	// master.log 里仍应有 http request 的 ERROR 行
	if !strings.Contains(logBuf.String(), `"msg":"http request"`) {
		t.Fatalf("expected http request log in master.log: %s", logBuf.String())
	}

	// 3. Flush 后 panic 不应再写 500 头
	hFlushPanic := s.withRequestLog(s.withRecover(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		panic("stream boom")
	})))
	rrFlush := httptest.NewRecorder()
	hFlushPanic.ServeHTTP(rrFlush, httptest.NewRequest(http.MethodGet, "/api/stream", nil))
	if rrFlush.Code != http.StatusOK {
		t.Fatalf("after Flush(), panic should not overwrite status 200, got %d", rrFlush.Code)
	}

	// 4. 成功 GET（非 /sub/）为 Debug，/sub/ 为 Info
	logBuf.Reset()
	hOK := s.withRequestLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	hOK.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/users", nil))
	if !strings.Contains(logBuf.String(), `"level":"DEBUG"`) {
		t.Fatalf("GET /api/users should log at DEBUG, got: %s", logBuf.String())
	}
	logBuf.Reset()
	hOK.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/sub/secret-token", nil))
	if !strings.Contains(logBuf.String(), `"level":"INFO"`) || strings.Contains(logBuf.String(), "secret-token") {
		t.Fatalf("GET /sub/ should log at INFO with redaction, got: %s", logBuf.String())
	}
}
