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
