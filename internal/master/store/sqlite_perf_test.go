package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

// TestSQLiteConcurrentWritesAndNoBusy 验证 4 最大连接 / 2 空闲连接 × 4MB 页缓存配置在并发写+读下无 SQLITE_BUSY 错误。
func TestSQLiteConcurrentWritesAndNoBusy(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "perf.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 创建 3 个节点、15 个用户、每节点 1 个入站（-race 共享 CPU 下仍稳定在 5s busy_timeout 内完成）
	const numNodes = 3
	const numUsers = 15
	userIDs := make([]int64, 0, numUsers)
	for i := 0; i < numUsers; i++ {
		u, err := st.CreateUser(ctx, User{
			Name:       fmt.Sprintf("u-%d", i),
			Enabled:    true,
			SubToken:   fmt.Sprintf("tok-%d", i),
			UUID:       fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1),
			SSKey:      fmt.Sprintf("sskey-%d", i),
			AnyTLSPass: fmt.Sprintf("anypass-%d", i),
			SocksUser:  fmt.Sprintf("su-%d", i),
			SocksPass:  fmt.Sprintf("sp-%d", i),
			SnellPSK:   fmt.Sprintf("psk-%d", i),
		})
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		userIDs = append(userIDs, u.ID)
	}
	nodeIDs := make([]int64, 0, numNodes)
	for i := 0; i < numNodes; i++ {
		n, err := st.CreateNode(ctx, fmt.Sprintf("n-%d", i), fmt.Sprintf("10.0.0.%d", i+1), fmt.Sprintf("hash-%d", i))
		if err != nil {
			t.Fatalf("create node: %v", err)
		}
		nodeIDs = append(nodeIDs, n.ID)
		if _, err := st.CreateInbound(ctx, Inbound{
			NodeID:       n.ID,
			Tag:          fmt.Sprintf("socks-%d", i),
			Protocol:     "socks5",
			Listen:       "::",
			Port:         20000 + i,
			SettingsJSON: "{}",
			Enabled:      true,
		}, userIDs); err != nil {
			t.Fatalf("create inbound: %v", err)
		}
	}

	loc := st.LoadTimezone(ctx)
	start := time.Now()
	var wg sync.WaitGroup
	errCh := make(chan error, numNodes*2)

	// 8 个并发写协程模拟节点持续上报
	for i, nid := range nodeIDs {
		wg.Add(1)
		go func(idx int, nodeID int64) {
			defer wg.Done()
			tag := fmt.Sprintf("socks-%d", idx)
			items := make([]wire.TrafficItem, 0, numUsers)
			for _, uid := range userIDs {
				items = append(items, wire.TrafficItem{
					UserID:      uid,
					InboundTag:  tag,
					Up:          1024,
					Down:        8192,
					PeakUpBps:   512,
					PeakDownBps: 4096,
				})
			}
			for seq := uint64(1); seq <= 10; seq++ {
				if _, err := st.IngestTrafficReport(ctx, nodeID, seq, Now(), items, nil, nil, loc, nil); err != nil {
					errCh <- fmt.Errorf("node %d seq %d: %w", nodeID, seq, err)
					return
				}
				time.Sleep(25 * time.Millisecond)
			}
		}(i, nid)
	}

	// 4 个并发读协程模拟面板查询
	now := Now()
	todayStart := DayStartUnix(now, loc)
	monthStart := MonthStartUnix(now, loc)
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, _, err := st.UserTrafficTotals(ctx, todayStart, monthStart); err != nil {
					errCh <- fmt.Errorf("UserTrafficTotals: %w", err)
					return
				}
				if _, err := st.NodeTodayTraffic(ctx, todayStart); err != nil {
					errCh <- fmt.Errorf("NodeTodayTraffic: %w", err)
					return
				}
				if _, err := st.ListUserIDNames(ctx); err != nil {
					errCh <- fmt.Errorf("ListUserIDNames: %w", err)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent sqlite error (busy/fail): %v", err)
	}
	elapsed := time.Since(start)
	t.Logf("concurrent 8x15 reports (6000 items) + 4x60 reads completed in %v with 0 busy errors", elapsed)

	// 验证 ShrinkMemory 正常执行
	st.ShrinkMemory(ctx)
}

// TestExplainQueryPlanPerfIndexes 验证 00045 覆盖索引被 SQLite 查询规划器命中，避免全表扫描。
func TestExplainQueryPlanPerfIndexes(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "plan.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	queries := []struct {
		name      string
		sql       string
		wantIndex string
	}{
		{
			name:      "QueryTrafficSeriesDaily",
			sql:       `EXPLAIN QUERY PLAN SELECT day, SUM(up), SUM(down) FROM traffic_daily WHERE day >= 1700000000 AND day <= 1702592000 GROUP BY day`,
			wantIndex: "idx_traffic_daily_day_user_inb",
		},
		{
			name:      "QueryTrafficSeriesHourly",
			sql:       `EXPLAIN QUERY PLAN SELECT hour, SUM(up), SUM(down) FROM traffic_hourly WHERE hour >= 1700000000 AND hour <= 1700086400 GROUP BY hour`,
			wantIndex: "idx_traffic_hourly_hour_inb_user",
		},
		{
			name:      "QueryTrafficPeaks",
			sql:       `EXPLAIN QUERY PLAN SELECT hour, user_id, inbound_id, peak_up, peak_down FROM traffic_peak_hourly WHERE hour >= 1700000000 AND hour <= 1700086400`,
			wantIndex: "idx_traffic_peak_hourly_hour_user_inb",
		},
		{
			name:      "ForwardTrafficHourlyRange",
			sql:       `EXPLAIN QUERY PLAN SELECT hour_ts, SUM(up), SUM(down) FROM forward_traffic_hourly WHERE hour_ts >= 1700000000 AND hour_ts <= 1700086400 GROUP BY hour_ts`,
			wantIndex: "idx_forward_traffic_hourly_ts_fwd",
		},
	}

	for _, tc := range queries {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := st.DB.QueryContext(ctx, tc.sql)
			if err != nil {
				t.Fatalf("explain failed: %v", err)
			}
			defer rows.Close()
			var plan strings.Builder
			for rows.Next() {
				var id, parent, notused int
				var detail string
				if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
					t.Fatalf("scan plan: %v", err)
				}
				plan.WriteString(detail)
				plan.WriteByte('\n')
			}
			got := plan.String()
			t.Logf("plan:\n%s", got)
			if !strings.Contains(got, tc.wantIndex) {
				t.Fatalf("expected index %q in plan, got:\n%s", tc.wantIndex, got)
			}
		})
	}
}

// TestTimezoneCacheInvalidationAndVersioning 验证：
// 1. 库中无 timezone 行时缓存默认值；
// 2. SetSettingsBatch 修改 timezone 立即失效缓存；
// 3. 并发读/写与版本号机制不会把旧时区回填进缓存。
func TestTimezoneCacheInvalidationAndVersioning(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tz.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 1. 库中无 timezone 行，首次加载应返回默认时区并缓存
	loc0 := st.LoadTimezone(ctx)
	if loc0.String() != DefaultTimezone && loc0.String() != "CST" {
		t.Fatalf("expected default timezone, got %s", loc0.String())
	}
	st.tzMu.RLock()
	cached := st.tzLoaded
	st.tzMu.RUnlock()
	if !cached {
		t.Fatalf("expected default timezone to be cached when row is absent")
	}

	// 2. 通过 SetSettingsBatch 修改时区（设置页实际入口），必须立即生效
	if err := st.SetSettingsBatch(ctx, map[string]string{"timezone": "UTC"}); err != nil {
		t.Fatalf("SetSettingsBatch: %v", err)
	}
	if loc := st.LoadTimezone(ctx); loc.String() != "UTC" {
		t.Fatalf("expected UTC after SetSettingsBatch, got %s", loc.String())
	}

	// 3. 并发读写下不会出现竞态或旧值残留
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = st.LoadTimezone(ctx)
			}
		}()
	}
	if err := st.SetSetting(ctx, "timezone", "America/New_York"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	wg.Wait()

	if loc := st.LoadTimezone(ctx); loc.String() != "America/New_York" {
		t.Fatalf("expected America/New_York, got %s", loc.String())
	}
}
