package accesslog

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestQueryGroupByDayAndAllUsers(t *testing.T) {
	dir := t.TempDir()
	day1 := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	cur := day1
	l := New(dir, WithNow(func() time.Time { return cur }))
	l.SetConfig(map[string]bool{"inb-1": true}, 7)
	defer l.Close()

	l.LogRecord(Record{Time: day1.Format(time.RFC3339), Inbound: "inb-1", UserID: 1, Destination: "www.google.com:443", Up: 100, Down: 200})
	l.LogRecord(Record{Time: day1.Add(time.Minute).Format(time.RFC3339), Inbound: "inb-1", UserID: 1, Destination: "mail.google.com:443", Up: 50, Down: 150})
	l.LogRecord(Record{Time: day1.Add(2 * time.Minute).Format(time.RFC3339), Inbound: "inb-1", UserID: 2, Destination: "api.github.com:443", Up: 300, Down: 400})

	cur = day2
	l.LogRecord(Record{Time: day2.Format(time.RFC3339), Inbound: "inb-1", UserID: 1, Destination: "example.org:443", Up: 500, Down: 1000})

	ctx := context.Background()

	// 1. user_id=0 + group_by=day -> 全部用户按天聚合
	resp := l.Query(ctx, wire.AccessLogQuery{UserID: 0, GroupBy: "day"})
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	if len(resp.Days) != 2 {
		t.Fatalf("expected 2 days, got %+v", resp.Days)
	}
	if resp.Days[0].Day != "2026-12-08" || resp.Days[0].Count != 3 || resp.Days[0].Up != 450 || resp.Days[0].Down != 750 || resp.Days[0].Domains != 2 {
		t.Fatalf("unexpected day1 agg: %+v", resp.Days[0])
	}
	if resp.Days[1].Day != "2026-12-09" || resp.Days[1].Count != 1 || resp.Days[1].Up != 500 || resp.Days[1].Down != 1000 || resp.Days[1].Domains != 1 {
		t.Fatalf("unexpected day2 agg: %+v", resp.Days[1])
	}

	// 2. user_id=1 + group_by=day -> 仅用户 1
	respU1 := l.Query(ctx, wire.AccessLogQuery{UserID: 1, GroupBy: "day"})
	if len(respU1.Days) != 2 || respU1.Days[0].Count != 2 || respU1.Days[0].Domains != 1 {
		t.Fatalf("unexpected user1 day agg: %+v", respU1.Days)
	}

	// 3. user_id=0 + group_by=domain -> 全部用户按域名聚合
	respDom := l.Query(ctx, wire.AccessLogQuery{UserID: 0, GroupBy: "domain"})
	if respDom.Error != "" || len(respDom.Domains) != 3 {
		t.Fatalf("expected 3 domains for all users, got err=%q domains=%+v", respDom.Error, respDom.Domains)
	}

	// 4. user_id=0 + group_by=none -> 必须拒绝
	respNone := l.Query(ctx, wire.AccessLogQuery{UserID: 0, GroupBy: "none"})
	if respNone.Error == "" {
		t.Fatalf("expected error when user_id=0 and group_by=none")
	}
}

func TestQueryGroupByDayTZOffset(t *testing.T) {
	dir := t.TempDir()
	// 2026-12-08T18:00:00Z：UTC 下属于 2026-12-08，UTC+8（28800s）下属于 2026-12-09 02:00:00
	recTime := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	l := New(dir, WithNow(func() time.Time { return recTime }))
	l.SetConfig(map[string]bool{"inb-1": true}, 7)
	defer l.Close()

	l.LogRecord(Record{
		Time:        recTime.Format(time.RFC3339),
		Inbound:     "inb-1",
		UserID:      1,
		Destination: "tz.example.com:443",
		Up:          100,
		Down:        200,
	})

	ctx := context.Background()
	respUTC := l.Query(ctx, wire.AccessLogQuery{UserID: 0, GroupBy: "day", TZOffset: 0})
	if len(respUTC.Days) != 1 || respUTC.Days[0].Day != "2026-12-08" {
		t.Fatalf("expected day 2026-12-08 for tz_offset=0, got %+v", respUTC.Days)
	}

	respCST := l.Query(ctx, wire.AccessLogQuery{UserID: 0, GroupBy: "day", TZOffset: 28800})
	if len(respCST.Days) != 1 || respCST.Days[0].Day != "2026-12-09" {
		t.Fatalf("expected day 2026-12-09 for tz_offset=28800, got %+v", respCST.Days)
	}
}

func TestDiskStatsCacheAndConcurrent(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.Local)
	var mu sync.Mutex
	cur := now

	l := New(dir,
		WithNow(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return cur
		}),
		WithStatsInterval(10*time.Minute),
	)
	defer l.Close()

	// 写入两天日志文件
	p1 := filepath.Join(dir, "access-20261208.log")
	p2 := filepath.Join(dir, "access-20261209.log")
	if err := os.WriteFile(p1, []byte("{\"a\":1}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p2, []byte("{\"b\":22}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	// 非访问日志文件应被忽略
	if err := os.WriteFile(filepath.Join(dir, "other.txt"), []byte("ignore-me"), 0o640); err != nil {
		t.Fatal(err)
	}

	b1, d1 := l.DiskStats()
	if b1 != 17 || d1 != 2 {
		t.Fatalf("expected 17 bytes & 2 days, got bytes=%d days=%d", b1, d1)
	}

	// 在 10 分钟缓存期内追加数据，不应重扫目录
	if err := os.WriteFile(p2, []byte("{\"b\":2222222222}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	cur = cur.Add(5 * time.Minute)
	mu.Unlock()

	b2, d2 := l.DiskStats()
	if b2 != 17 || d2 != 2 {
		t.Fatalf("expected cached stats within 10m, got bytes=%d days=%d", b2, d2)
	}

	// 超过 10 分钟后应重扫目录
	mu.Lock()
	cur = cur.Add(6 * time.Minute)
	mu.Unlock()

	b3, d3 := l.DiskStats()
	if b3 != 25 || d3 != 2 {
		t.Fatalf("expected refreshed stats after 10m, got bytes=%d days=%d", b3, d3)
	}

	// 并发调用通过 -race
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = l.DiskStats()
		}()
	}
	wg.Wait()
}
