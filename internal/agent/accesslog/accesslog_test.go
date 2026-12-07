package accesslog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/core/tracker"
)

func TestAccessLogRotationAndCleanup(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	cur := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	setNow := func(tm time.Time) {
		mu.Lock()
		cur = tm
		mu.Unlock()
	}

	lg := New(dir, WithNow(getNow))
	defer lg.Close()

	lg.SetConfig(map[string]bool{"inb-on": true}, 2)

	// 未开启 access_log 的入站不应写入
	lg.Log(tracker.Info{
		InboundTag:  "inb-off",
		UserID:      1,
		Source:      "1.1.1.1:1000",
		Destination: "example.com:443",
		Network:     "tcp",
		Start:       cur.Add(-time.Second).Unix(),
		Up:          100,
		Down:        200,
	})
	if _, err := os.Stat(filepath.Join(dir, "access-20261201.log")); !os.IsNotExist(err) {
		t.Fatalf("disabled inbound should not create access log")
	}

	// 连续 4 天写入，验证按天轮转
	for day := 1; day <= 4; day++ {
		tm := time.Date(2026, 12, day, 12, 0, 0, 0, time.UTC)
		setNow(tm)
		lg.Log(tracker.Info{
			InboundTag:  "inb-on",
			UserID:      int64(day),
			Source:      "203.0.113.1:5000",
			Destination: "example.com:443",
			Network:     "tcp",
			Start:       tm.Add(-2 * time.Second).Unix(),
			Up:          uint64(day * 10),
			Down:        uint64(day * 20),
		})
	}

	// 校验 12 月 4 日文件内容和字段
	raw, err := os.ReadFile(filepath.Join(dir, "access-20261204.log"))
	if err != nil {
		t.Fatalf("read access-20261204.log: %v", err)
	}
	var rec Record
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &rec); err != nil {
		t.Fatalf("unmarshal record: %v", err)
	}
	if rec.Inbound != "inb-on" || rec.UserID != 4 || rec.Up != 40 || rec.Down != 80 || rec.DurationMs < 1500 {
		t.Fatalf("unexpected record: %+v", rec)
	}

	// 当前时间 12 月 4 日，keepDays=2 -> cutoff=12月2日，12月1日应被清理，2/3/4 保留
	removed := lg.Cleanup()
	if removed != 1 {
		t.Fatalf("expected 1 removed file, got %d", removed)
	}
	if _, err := os.Stat(filepath.Join(dir, "access-20261201.log")); !os.IsNotExist(err) {
		t.Fatalf("access-20261201.log should have been cleaned up")
	}
	for _, keep := range []string{"access-20261202.log", "access-20261203.log", "access-20261204.log"} {
		if _, err := os.Stat(filepath.Join(dir, keep)); err != nil {
			t.Fatalf("expected %s to be kept: %v", keep, err)
		}
	}
}
