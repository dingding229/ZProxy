package ops_test

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/alerts"
	. "zproxy/internal/master/mod/ops"
	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestCollectorAggregationResolveAndAlert(t *testing.T) {
	st := openTestStore(t)
	var alertMu sync.Mutex
	var emitted []alerts.Event

	now := time.Unix(1700000000, 0)
	col := NewCollector(st.OpsRepository(),
		WithCollectorNow(func() time.Time { return now }),
		WithAlertEmitter(func(_ context.Context, ev alerts.Event) {
			alertMu.Lock()
			emitted = append(emitted, ev)
			alertMu.Unlock()
		}),
	)

	logger := slog.New(col.Handler())
	// Info 不应入库
	logger.Info("normal info")
	// 两条仅 IP/数字不同的 Error 应合并为同一 fingerprint
	logger.Error("dial tcp 10.0.0.1:443 failed after 3 retries", "op", "proxy.dial", "request_id", "req111111111", "token", "secret-tok")
	logger.Error("dial tcp 10.0.0.2:8443 failed after 5 retries", "op", "proxy.dial", "request_id", "req222222222")

	if err := col.FlushNow(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}

	list, total, err := st.ListErrorLogs(context.Background(), store.ErrorLogFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if total != 1 || len(list) != 1 {
		t.Fatalf("want 1 aggregated error, got total=%d len=%d", total, len(list))
	}
	got := list[0]
	if got.Count != 2 {
		t.Errorf("count = %d, want 2", got.Count)
	}
	if got.LastRequestID != "req222222222" {
		t.Errorf("last_request_id = %q, want req222222222", got.LastRequestID)
	}
	if strings.Contains(got.Detail, "secret-tok") {
		t.Errorf("token leaked in detail: %s", got.Detail)
	}

	// 首次出现 Error 触发 1 条告警
	alertMu.Lock()
	if len(emitted) != 1 || emitted[0].Type != alerts.EventSystemError {
		t.Fatalf("want 1 system_error alert, got %+v", emitted)
	}
	alertMu.Unlock()

	// 标记已解决后再出现，自动变回未解决
	if err := st.ResolveErrorLog(context.Background(), got.ID, true); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	unresolved, _ := st.OpsRepository().CountUnresolvedErrors(context.Background())
	if unresolved != 0 {
		t.Fatalf("unresolved = %d, want 0", unresolved)
	}

	logger.Error("dial tcp 10.0.0.3:443 failed after 9 retries", "op", "proxy.dial")
	if err := col.FlushNow(context.Background()); err != nil {
		t.Fatalf("flush 2: %v", err)
	}
	reopened := storetest.Issue(t, st, got.ID)
	if reopened.ResolvedAt != 0 || reopened.Count != 3 {
		t.Fatalf("expected reopened unresolved count=3, got resolved_at=%d count=%d", reopened.ResolvedAt, reopened.Count)
	}

	// 同一天同一问题不再重复发告警
	alertMu.Lock()
	if len(emitted) != 1 {
		t.Fatalf("same-day duplicate alert emitted: %d", len(emitted))
	}
	alertMu.Unlock()
}

func TestCollectorBufferOverflowAndSkipContext(t *testing.T) {
	st := openTestStore(t)
	col := NewCollector(st.OpsRepository(), WithMaxBuffer(2))
	col.Record(Entry{Source: "master", Level: "error", Message: "err alpha"})
	col.Record(Entry{Source: "master", Level: "error", Message: "err beta"})
	col.Record(Entry{Source: "master", Level: "error", Message: "err gamma"})

	stats := col.Stats()
	if stats.Dropped != 1 || stats.Buffered != 2 {
		t.Fatalf("stats = %+v, want dropped=1 buffered=2", stats)
	}

	// WithSkipCollector 跳过入库（防递归）
	logger := slog.New(col.Handler())
	logger.ErrorContext(WithSkipCollector(context.Background()), "should be skipped")
	if col.Stats().Dropped != 1 {
		t.Fatalf("skipped log should not touch buffer")
	}
}

func TestCollectorRequeueOnFlushFailureAndErrorTitles(t *testing.T) {
	st := openTestStore(t)
	col := NewCollector(st.OpsRepository())
	logger := slog.New(col.Handler())

	// 1. serverError 的标题应为 "op: err" 而非 "http server error"
	logger.Error("http server error", "op", "handleListNodes", "err", "sqlite busy")
	// 2. 普通 Warn/Error 带 err 属性时标题应包含 err 摘要
	logger.Warn("sync failed", "err", "connection refused")

	if err := col.FlushNow(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	list, _, err := st.ListErrorLogs(context.Background(), store.ErrorLogFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var gotServerTitle, gotSyncTitle bool
	for _, it := range list {
		if it.Message == "handleListNodes: sqlite busy" {
			gotServerTitle = true
		}
		if it.Message == "sync failed: connection refused" {
			gotSyncTitle = true
		}
	}
	if !gotServerTitle || !gotSyncTitle {
		t.Fatalf("unexpected titles: %+v", list)
	}

	// 3. 写库失败（关闭 DB）时应把 drained 放回缓冲，不丢数据
	_ = st.Close()
	col.Record(Entry{Source: "master", Level: "error", Message: "must survive failed flush"})
	if err := col.FlushNow(context.Background()); err == nil {
		t.Fatalf("expected flush error on closed db")
	}
	if stStats := col.Stats(); stStats.Buffered != 1 {
		t.Fatalf("expected item requeued on flush failure, got buffered=%d", stStats.Buffered)
	}
}

func TestBM07_AlertMapsHardCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	col := NewCollector(nil,
		WithCollectorNow(func() time.Time { return now }),
		WithAlertEmitter(func(_ context.Context, _ alerts.Event) {}),
	)

	// 同一分钟内灌入 6000 个不同指纹错误，recentHits 与 lastAlertDay 必须受硬上限约束
	for i := 0; i < 6000; i++ {
		fp := fmt.Sprintf("fp-%d", i)
		MaybeEmitAlertForTest(col, context.Background(), &Entry{
			Source:      store.ErrorSourceAgent,
			NodeID:      1,
			Level:       "error",
			Component:   "agent",
			Message:     "boom",
			Fingerprint: fp,
			Count:       1,
		}, store.ErrorLogUpsertResult{IsNew: true})
	}

	recentLen, dayLen := col.AlertMapSizesForTest()

	if recentLen > AlertMapHardCapForTest {
		t.Fatalf("recentHits exceeded hard cap: got %d, cap %d", recentLen, AlertMapHardCapForTest)
	}
	if dayLen > AlertMapHardCapForTest {
		t.Fatalf("lastAlertDay exceeded hard cap: got %d, cap %d", dayLen, AlertMapHardCapForTest)
	}
}

func TestProdFixServerFingerprint(t *testing.T) {
	st := openTestStore(t)
	c := NewCollector(st.OpsRepository())
	log := slog.New(c.Handler())
	for _, id := range []int{1, 2} {
		for _, req := range []string{"a", "b"} {
			log.Warn("conn.list rpc failed", "node_id", id, "request_id", req, "component", req, "user_id", req, "err", context.DeadlineExceeded)
		}
	}
	if err := c.FlushNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	items, total, err := st.ListErrorLogs(t.Context(), store.ErrorLogFilter{})
	if err != nil || total != 2 || items[0].Count != 2 || items[1].Count != 2 || items[0].NodeID == items[1].NodeID {
		t.Fatalf("wrong server grouping: %d %v", total, err)
	}
}
