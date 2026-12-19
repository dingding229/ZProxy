package server

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zproxy/internal/master/errlog"
	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
)

// R4-L02: 用合成占位值同时验证任务持久化记录、API 错误响应与诊断包均去除 URL 认证/查询信息并限长。
func TestR4_L02_PlaceholderRedactedInTaskAPIAndDiagnostics(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()

	const (
		phPass  = "PLACEHOLDER_PASS_999"
		phQuery = "PLACEHOLDER_QUERY_888"
		phTok   = "PLACEHOLDER_TOK_777"
	)
	rawErr := `Get "https://user:` + phPass + `@dl.example.test/agent?custom_param=` + phQuery + `&token=` + phTok + `": connection reset`

	// 1. 升级任务持久化记录（store.CreateAgentUpgrade / UpdateAgentUpgradeState）
	node, err := env.st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "l02-node", Address: "10.0.12.1", TokenHash: "tok-l02"})
	if err != nil {
		t.Fatal(err)
	}
	upRec, err := env.st.CreateAgentUpgradeWithBindingForInstance(ctx, "", node.ID, "v1.0.1", store.UpgradeStateFailed, rawErr, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.st.UpdateAgentUpgradeStateForInstance(ctx, "", upRec.ID, store.UpgradeStateFailed, rawErr, true); err != nil {
		t.Fatal(err)
	}
	gotRec := storetest.Upgrade(t, env.st, upRec.ID)
	for _, s := range []string{phPass, phQuery, phTok} {
		if strings.Contains(gotRec.Message, s) {
			t.Fatalf("L02: agent_upgrades.message leaked %q: %s", s, gotRec.Message)
		}
	}

	// 2. API 错误响应（serverErrorWithCode）
	rrAPI := httptest.NewRecorder()
	reqAPI := httptest.NewRequest(http.MethodPost, "/api/test-l02", nil)
	env.srv.serverErrorWithCode(rrAPI, reqAPI, http.StatusBadGateway, "upstream_error", rawErr, "test.l02", errors.New(rawErr))
	for _, s := range []string{phPass, phQuery, phTok} {
		if strings.Contains(rrAPI.Body.String(), s) {
			t.Fatalf("L02: API error response leaked %q: %s", s, rrAPI.Body.String())
		}
	}

	// 3. 诊断包（handleDiagnosticsZip 中的 error_logs.json）
	col := errlog.New(env.st)
	col.Record(errlog.Entry{
		Source:    store.ErrorSourceAgent,
		NodeID:    node.ID,
		Level:     "error",
		Component: "upgrade",
		Message:   rawErr,
		Detail:    rawErr,
	})
	if err := col.FlushNow(ctx); err != nil {
		t.Fatal(err)
	}
	env.srv.errCollector = col

	rrZip := env.doJSON(t, http.MethodGet, "/api/system/diagnostics.zip", nil)
	if rrZip.Code != http.StatusOK {
		t.Fatalf("diagnostics.zip failed: %d %s", rrZip.Code, rrZip.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(rrZip.Body.Bytes()), int64(rrZip.Body.Len()))
	if err != nil {
		t.Fatalf("open diagnostics zip: %v", err)
	}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		content := string(data)
		for _, s := range []string{phPass, phQuery, phTok} {
			if strings.Contains(content, s) {
				t.Fatalf("L02: diagnostics zip file %s leaked %q", f.Name, s)
			}
		}
	}
}
