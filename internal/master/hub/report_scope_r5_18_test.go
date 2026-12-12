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

// R5-18: report_scope 必须保留构建/查库底层失败原因，明确区分「历史起点未知」与「暂时读失败/退避」，
// 并在 session_dispatch 中按 node/原因码限频输出结构化 reason_code 与 err。
func TestR5_18_ReportScopeDistinguishesDBFailureAndHistoryUnknown(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "r5_18_scope.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "r5-18-node", "10.0.18.1", "tok-r5-18")
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := logx.NewWithWriter(logx.Config{Level: "info", Format: logx.FormatJSON}, &logBuf)
	baseNow := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	h := New(st, logger)
	defer h.Close()
	h.now = func() time.Time { return baseNow }

	// 1. 历史起点未知（00052 迁移遗留负值 granted_at，采样时刻早于已知下发时刻）
	knownIssued := baseNow.Unix() - 3600
	h.reportScopes.mu.Lock()
	ent := h.reportScopes.getOrCreateLocked(node.ID)
	ent.hasLatest = true
	ent.latest = &nodeIssuedScope{revision: 1, inbounds: map[string]map[int64]struct{}{}, users: map[int64]struct{}{}, ruleIDs: map[int64]struct{}{}}
	ent.persistedLoaded = true
	ent.lastRefreshAt = baseNow
	ent.persistedUsers["in-legacy"] = map[int64][]scopeInterval{
		42: {{grantedAt: -knownIssued, revokedAt: 0}},
	}
	h.reportScopes.mu.Unlock()

	repLegacy := wire.TrafficReport{
		Seq:  101,
		Time: knownIssued - 7200, // 早于 knownIssued，起点未知
		Items: []wire.TrafficItem{
			{InboundTag: "in-legacy", UserID: 42, Up: 100, Down: 200},
		},
	}
	// R5-04 + R5-18：历史起点未知不再阻塞整帧，拆出至待对账后允许队列推进（ok=true），
	// 同时返回 reasonCode=history_unknown、detail=""，且原报文 Items 中的不确定条目已被隔离移除。
	ok, rc, detail := h.filterTrafficReportForNodeDetailed(ctx, node.ID, &repLegacy)
	if !ok || rc != scopeReasonHistoryUnknown || detail != "" || len(repLegacy.Items) != 0 {
		t.Fatalf("R5-18+R5-04 legacy unknown: got ok=%v reason=%q detail=%q remainingItems=%d, want ok=true reason=%q remainingItems=0",
			ok, rc, detail, len(repLegacy.Items), scopeReasonHistoryUnknown)
	}

	// 2. 真实数据库读失败注入（删除 node_scope_user_intervals 表触发 ListNodeIssuedScopes 报错）
	if _, err := st.DB.ExecContext(ctx, `DROP TABLE node_scope_user_intervals`); err != nil {
		t.Fatal(err)
	}
	h.reportScopes.mu.Lock()
	delete(h.reportScopes.byNode, node.ID)
	h.reportScopes.mu.Unlock()

	repDBFail := wire.TrafficReport{
		Seq:  102,
		Time: baseNow.Unix(),
		Items: []wire.TrafficItem{
			{InboundTag: "in-1", UserID: 42, Up: 100, Down: 200},
		},
	}
	ok, rc, detail = h.filterTrafficReportForNodeDetailed(ctx, node.ID, &repDBFail)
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
