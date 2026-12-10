package accesslog

import (
	"context"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestExtractRegDomain(t *testing.T) {
	cases := []struct {
		dest   string
		destIP string
		want   string
	}{
		{"www.google.com:443", "142.250.1.1", "google.com"},
		{"sub.a.bbc.co.uk:443", "", "bbc.co.uk"},
		{"1.1.1.1:53", "1.1.1.1", "1.1.1.1"},
		{"[2606:4700:4700::1111]:443", "", "2606:4700:4700::1111"},
		{"nf3.test:18080", "172.29.0.2", "nf3.test"},
	}
	for _, tc := range cases {
		if got := ExtractRegDomain(tc.dest, tc.destIP); got != tc.want {
			t.Errorf("ExtractRegDomain(%q, %q) = %q, want %q", tc.dest, tc.destIP, got, tc.want)
		}
	}
}

func TestQueryDomainAggPaginationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	l := New(dir, WithNow(func() time.Time { return base }))
	l.SetConfig(map[string]bool{"in-1": true}, 7)

	records := []Record{
		{Time: base.Format(time.RFC3339), Inbound: "in-1", UserID: 1, Source: "1.2.3.4:1000", Destination: "www.google.com:443", DestIP: "142.250.1.1", Network: "tcp", Up: 100, Down: 200, DurationMs: 50},
		{Time: base.Add(10 * time.Second).Format(time.RFC3339), Inbound: "in-1", UserID: 1, Source: "1.2.3.4:1001", Destination: "mail.google.com:443", DestIP: "142.250.1.2", Network: "tcp", Up: 300, Down: 400, DurationMs: 80},
		{Time: base.Add(20 * time.Second).Format(time.RFC3339), Inbound: "in-1", UserID: 1, Source: "1.2.3.4:1002", Destination: "api.github.com:443", DestIP: "140.82.1.1", Network: "tcp", Up: 50, Down: 150, DurationMs: 30},
		{Time: base.Add(30 * time.Second).Format(time.RFC3339), Inbound: "in-1", UserID: 2, Source: "5.6.7.8:2000", Destination: "other.org:443", DestIP: "9.9.9.9", Network: "tcp", Up: 999, Down: 999, DurationMs: 10},
	}
	for _, r := range records {
		l.LogRecord(r)
	}
	_ = l.Close()

	// 1. group_by=domain for user 1 -> google.com (count=2, up=400, down=600), github.com (count=1, last=base+20s)
	resp := l.Query(context.Background(), wire.AccessLogQuery{
		UserID:  1,
		GroupBy: "domain",
	})
	if len(resp.Domains) != 2 {
		t.Fatalf("expected 2 domains, got %+v", resp.Domains)
	}
	if resp.Domains[0].Domain != "github.com" || resp.Domains[0].Count != 1 {
		t.Fatalf("expected github.com first (newest), got %+v", resp.Domains[0])
	}
	if resp.Domains[1].Domain != "google.com" || resp.Domains[1].Count != 2 || resp.Domains[1].Up != 400 || resp.Domains[1].Down != 600 {
		t.Fatalf("unexpected google.com agg: %+v", resp.Domains[1])
	}

	// 2. group_by=none with limit=2 + cursor pagination
	p1 := l.Query(context.Background(), wire.AccessLogQuery{UserID: 1, GroupBy: "none", Limit: 2})
	if len(p1.Entries) != 2 || p1.NextCursor == "" {
		t.Fatalf("expected 2 entries + next_cursor, got %+v", p1)
	}
	p2 := l.Query(context.Background(), wire.AccessLogQuery{UserID: 1, GroupBy: "none", Limit: 2, Cursor: p1.NextCursor})
	if len(p2.Entries) != 1 || p2.NextCursor != "" || p2.Entries[0].Destination != "www.google.com:443" {
		t.Fatalf("unexpected page 2: %+v", p2)
	}

	// 3. Scan byte truncation
	trunc := QueryDir(context.Background(), dir, wire.AccessLogQuery{UserID: 1, GroupBy: "none"}, 50, 5*time.Second)
	if !trunc.Truncated {
		t.Fatalf("expected Truncated=true when maxBytes=50")
	}
}

func TestQueryEntriesOutOfOrderAndSameSecondPagination(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	l := New(dir, WithNow(func() time.Time { return base }))
	l.SetConfig(map[string]bool{"snell-1": true}, 7)

	// 模拟 Snell 按连接结束时写入但 Time 为开始时间：文件内乱序，且包含同秒多条记录（t+20s 有 3 条）。
	records := []Record{
		{Time: base.Add(50 * time.Second).Format(time.RFC3339), Inbound: "snell-1", UserID: 1, Source: "1.1.1.1:1001", Destination: "t50.example.com:443", Network: "tcp"},
		{Time: base.Add(20 * time.Second).Format(time.RFC3339), Inbound: "snell-1", UserID: 1, Source: "1.1.1.1:1002", Destination: "t20-line2.example.com:443", Network: "tcp"},
		{Time: base.Add(40 * time.Second).Format(time.RFC3339), Inbound: "snell-1", UserID: 1, Source: "1.1.1.1:1003", Destination: "t40.example.com:443", Network: "tcp"},
		{Time: base.Add(20 * time.Second).Format(time.RFC3339), Inbound: "snell-1", UserID: 1, Source: "1.1.1.1:1004", Destination: "t20-line4.example.com:443", Network: "tcp"},
		{Time: base.Add(10 * time.Second).Format(time.RFC3339), Inbound: "snell-1", UserID: 1, Source: "1.1.1.1:1005", Destination: "t10.example.com:443", Network: "tcp"},
		{Time: base.Add(30 * time.Second).Format(time.RFC3339), Inbound: "snell-1", UserID: 1, Source: "1.1.1.1:1006", Destination: "t30.example.com:443", Network: "tcp"},
		{Time: base.Add(20 * time.Second).Format(time.RFC3339), Inbound: "snell-1", UserID: 1, Source: "1.1.1.1:1007", Destination: "t20-line7.example.com:443", Network: "tcp"},
		{Time: base.Add(0 * time.Second).Format(time.RFC3339), Inbound: "snell-1", UserID: 1, Source: "1.1.1.1:1008", Destination: "t0.example.com:443", Network: "tcp"},
	}
	for _, r := range records {
		l.LogRecord(r)
	}
	_ = l.Close()

	// 1. 一次性查询：严格按 Time 倒序，同秒按文件行号倒序（line7 -> line4 -> line2）
	all := l.Query(context.Background(), wire.AccessLogQuery{UserID: 1, GroupBy: "none", Limit: 100})
	if len(all.Entries) != len(records) {
		t.Fatalf("expected %d entries, got %d", len(records), len(all.Entries))
	}
	wantDests := []string{
		"t50.example.com:443",
		"t40.example.com:443",
		"t30.example.com:443",
		"t20-line7.example.com:443",
		"t20-line4.example.com:443",
		"t20-line2.example.com:443",
		"t10.example.com:443",
		"t0.example.com:443",
	}
	for i, e := range all.Entries {
		if i > 0 && all.Entries[i-1].Time < e.Time {
			t.Fatalf("entries not sorted desc at idx %d: %d < %d", i, all.Entries[i-1].Time, e.Time)
		}
		if e.Destination != wantDests[i] {
			t.Fatalf("entry[%d] dest = %q, want %q", i, e.Destination, wantDests[i])
		}
	}

	// 2. 分页两页拼接（Limit=4 恰好落在同秒 3 条中间），结果应与一次性查询完全一致
	p1 := l.Query(context.Background(), wire.AccessLogQuery{UserID: 1, GroupBy: "none", Limit: 4})
	if len(p1.Entries) != 4 || p1.NextCursor == "" {
		t.Fatalf("page 1 expected 4 entries + cursor, got len=%d cursor=%q", len(p1.Entries), p1.NextCursor)
	}
	p2 := l.Query(context.Background(), wire.AccessLogQuery{UserID: 1, GroupBy: "none", Limit: 4, Cursor: p1.NextCursor})
	if len(p2.Entries) != 4 || p2.NextCursor != "" {
		t.Fatalf("page 2 expected 4 entries + empty cursor, got len=%d cursor=%q", len(p2.Entries), p2.NextCursor)
	}
	combined := append(append([]wire.AccessLogEntry{}, p1.Entries...), p2.Entries...)
	for i := range all.Entries {
		if combined[i] != all.Entries[i] {
			t.Fatalf("two-page concat mismatch at %d: got %+v, want %+v", i, combined[i], all.Entries[i])
		}
	}

	// 3. 更小页宽（Limit=1）逐页遍历，验证同秒连续多次叠加 skip 不重复不遗漏
	var stepByStep []wire.AccessLogEntry
	cursor := ""
	for page := 0; page < len(records)+2; page++ {
		resp := l.Query(context.Background(), wire.AccessLogQuery{UserID: 1, GroupBy: "none", Limit: 1, Cursor: cursor})
		stepByStep = append(stepByStep, resp.Entries...)
		if resp.NextCursor == "" {
			break
		}
		cursor = resp.NextCursor
	}
	if len(stepByStep) != len(all.Entries) {
		t.Fatalf("limit=1 pagination got %d entries, want %d", len(stepByStep), len(all.Entries))
	}
	for i := range all.Entries {
		if stepByStep[i] != all.Entries[i] {
			t.Fatalf("limit=1 pagination mismatch at %d: got %+v, want %+v", i, stepByStep[i], all.Entries[i])
		}
	}
}
