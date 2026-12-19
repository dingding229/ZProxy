package hub

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zproxy/internal/logx"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// R5-18: report_scope 必须保留构建/查库底层失败原因，
// 并在 session_dispatch 中按 node/原因码限频输出结构化 reason_code 与 err。
func TestR5_18_ReportScopeDistinguishesDBFailure(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "r5_18_scope.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "r5-18-node", Address: "10.0.18.1", TokenHash: "tok-r5-18"})
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := logx.NewWithWriter(logx.Config{Level: "info", Format: logx.FormatJSON}, &logBuf)
	baseNow := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	h := New(st, logger)
	defer h.Close()
	h.now = func() time.Time { return baseNow }

	// 真实数据库读失败注入（删除 node_scope_user_intervals 表触发 ListNodeIssuedScopes 报错）
	if _, err := st.DB.ExecContext(ctx, `DROP TABLE node_scope_user_intervals`); err != nil {
		t.Fatal(err)
	}

	repDBFail := wire.TrafficReport{
		Seq:  102,
		Time: baseNow.Unix(),
		Items: []wire.TrafficItem{
			{InboundTag: "in-1", UserID: 42, Up: 100, Down: 200},
		},
	}
	ok, rc, detail := h.filterTrafficReportForNodeDetailed(ctx, node.ID, &repDBFail)
	if ok || rc != scopeReasonDBReadFailed || detail == "" {
		t.Fatalf("R5-18 db read failure: got ok=%v reason=%q detail=%q, want ok=false reason=%q with non-empty detail",
			ok, rc, detail, scopeReasonDBReadFailed)
	}

	// 退避窗口内再次调用，应返回 scopeReasonBackoff 并保留底层错误摘要
	ok2, rc2, detail2 := h.filterTrafficReportForNodeDetailed(ctx, node.ID, &repDBFail)
	if ok2 || rc2 != scopeReasonBackoff || detail2 == "" {
		t.Fatalf("R5-18 backoff: got ok=%v reason=%q detail=%q, want ok=false reason=%q with detail",
			ok2, rc2, detail2, scopeReasonBackoff)
	}

	// 3. 通过 session.handleTrafficReport 验证限频结构化日志（node_id / seq / reason_code / err）
	sess := &session{
		hub:    h,
		nodeID: node.ID,
		ctx:    ctx,
	}
	env1, _ := wire.Encode(wire.TypeTrafficReport, "1", repDBFail)
	env1Dec, _ := wire.Decode(env1)
	sess.handleTrafficReport(env1Dec)
	sess.handleTrafficReport(env1Dec) // 同 node+reason 窗口内第 2 次应被限频抑制

	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("R5-18: expected 1 rate-limited warn line, got %d:\n%s", len(lines), logBuf.String())
	}
	line := lines[0]
	for _, want := range []string{`"reason_code":"scope_fail_backoff"`, `"seq":102`, `"node_id":`, `"err":`} {
		if !strings.Contains(line, want) {
			t.Fatalf("R5-18: expected %s in log line, got: %s", want, line)
		}
	}
}
