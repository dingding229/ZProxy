package accesslog

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestLogRecordHistoricalDoesNotThrashCurDateAndDropsExpired(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 10, 0, 5, 0, 0, time.UTC)
	l := New(dir, WithNow(func() time.Time { return now }))
	defer l.Close()
	l.SetConfig(map[string]bool{"snell-1": true}, 3)

	// 先写今天记录，建立 l.curDate = 20261210
	l.LogRecord(Record{
		Time:        now.Format(time.RFC3339),
		Inbound:     "snell-1",
		UserID:      1,
		Destination: "today.example:443",
	})

	// 再写昨天（保留期内）记录：应写入昨天文件但不切换 l.curDate
	yesterday := now.AddDate(0, 0, -1)
	l.LogRecord(Record{
		Time:        yesterday.Format(time.RFC3339),
		Inbound:     "snell-1",
		UserID:      1,
		Destination: "yesterday.example:443",
	})

	// 再写超过保留期的记录（10 天前）：应落入当天文件，不创建过期历史文件
	ancient := now.AddDate(0, 0, -10)
	l.LogRecord(Record{
		Time:        ancient.Format(time.RFC3339),
		Inbound:     "snell-1",
		UserID:      1,
		Destination: "ancient.example:443",
	})

	l.mu.Lock()
	curDate := l.curDate
	l.mu.Unlock()
	if curDate != "20261210" {
		t.Fatalf("expected curDate to remain 20261210, got %q", curDate)
	}
	if _, err := os.Stat(filepath.Join(dir, "access-20261209.log")); err != nil {
		t.Fatalf("expected yesterday log file to exist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "access-20261130.log")); !os.IsNotExist(err) {
		t.Fatalf("expected expired historical log file not to be created, err=%v", err)
	}
}

func TestQueryDirTopKOutOfOrderAndPagination(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	l := New(dir, WithNow(func() time.Time { return base }))
	l.SetConfig(map[string]bool{"in-1": true}, 7)

	// 写入乱序 + 同秒多条记录
	offsets := []int{5, 2, 8, 5, 1, 5, 9, 3, 5, 7}
	for i, off := range offsets {
		l.LogRecord(Record{
			Time:        base.Add(time.Duration(off) * time.Second).Format(time.RFC3339),
			Inbound:     "in-1",
			UserID:      42,
			Destination: "host.example:443",
			Up:          uint64(i + 1),
		})
	}
	_ = l.Close()

	full := QueryDir(context.Background(), dir, wire.AccessLogQuery{
		UserID:  42,
		GroupBy: "none",
		Limit:   20,
	}, MaxScanBytes, MaxScanDuration)
	if len(full.Entries) != len(offsets) {
		t.Fatalf("expected %d entries, got %d", len(offsets), len(full.Entries))
	}
	for i := 1; i < len(full.Entries); i++ {
		if full.Entries[i].Time > full.Entries[i-1].Time {
			t.Fatalf("entries not descending at %d: %d > %d", i, full.Entries[i].Time, full.Entries[i-1].Time)
		}
	}

	// 按每页 4 条分页拼接（跨同秒 t+5），应与一次性查询完全一致
	var paged []wire.AccessLogEntry
	cursor := ""
	for {
		resp := QueryDir(context.Background(), dir, wire.AccessLogQuery{
			UserID:  42,
			GroupBy: "none",
			Limit:   4,
			Cursor:  cursor,
		}, MaxScanBytes, MaxScanDuration)
		paged = append(paged, resp.Entries...)
		if resp.NextCursor == "" {
			break
		}
		cursor = resp.NextCursor
	}
	if len(paged) != len(full.Entries) {
		t.Fatalf("paged len=%d != full len=%d", len(paged), len(full.Entries))
	}
	for i := range full.Entries {
		if paged[i].Time != full.Entries[i].Time || paged[i].Up != full.Entries[i].Up {
			t.Fatalf("mismatch at %d: paged=%+v full=%+v", i, paged[i], full.Entries[i])
		}
	}
}
