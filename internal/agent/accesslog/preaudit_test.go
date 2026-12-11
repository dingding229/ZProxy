package accesslog

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestQueryCursorPrunesLaterDayFiles(t *testing.T) {
	dir := t.TempDir()

	// 写昨天的一条记录
	day1 := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 5, 12, 12, 0, 0, 0, time.UTC)

	rec1, _ := json.Marshal(Record{
		Time:        day1.Format(time.RFC3339),
		Inbound:     "in-1",
		UserID:      1,
		Destination: "old.example.com:443",
		Network:     "tcp",
	})
	if err := os.WriteFile(filepath.Join(dir, "access-20260510.log"), append(rec1, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// 写今天的大文件（超过测试 maxBytes=1024）
	rec2, _ := json.Marshal(Record{
		Time:        day2.Format(time.RFC3339),
		Inbound:     "in-1",
		UserID:      1,
		Destination: "today.example.com:443",
		Network:     "tcp",
	})
	f2, err := os.Create(filepath.Join(dir, "access-20260512.log"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		_, _ = f2.Write(append(rec2, '\n'))
	}
	_ = f2.Close()

	// cursor 落在 2026-05-10 末尾；若未按 cursorTs 裁剪 2026-05-11 文件，1024 字节配额会被今天文件耗尽导致查不到昨天记录
	cursor := fmt.Sprintf("%d", day1.Add(time.Hour).Unix())
	resp := QueryDir(context.Background(), dir, wire.AccessLogQuery{
		UserID:  1,
		GroupBy: "none",
		Limit:   10,
		Cursor:  cursor,
	}, 1024, 5*time.Second)

	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	if len(resp.Entries) != 1 || resp.Entries[0].Destination != "old.example.com:443" {
		t.Fatalf("expected yesterday's entry reachable via cursor pruning, got %+v (truncated=%v)", resp.Entries, resp.Truncated)
	}
}
