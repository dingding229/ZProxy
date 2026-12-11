package watchdog

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/logx"
)

func TestWatchdogStallDetectionAndFileLimit(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	log := logx.NewWithWriter(logx.Config{Level: "info", Format: logx.FormatJSON}, &buf)

	now := time.Unix(1700000000, 0)
	var stallCalls atomic.Int32
	var lastFile string
	reg := New(dir, log,
		WithNow(func() time.Time { return now }),
		WithOnStall(func(st TaskStatus, stack, file string) {
			stallCalls.Add(1)
			lastFile = file
		}),
	)

	reg.Register("plan_evaluate", "套餐判定", 10*time.Second, 30*time.Second)

	// 正常执行一次
	done := reg.Begin("plan_evaluate")
	now = now.Add(5 * time.Second)
	done(nil)
	snap := reg.Snapshot()
	if len(snap) != 1 || snap[0].RunCount != 1 || snap[0].LastSuccessAt == 0 || snap[0].Stalled {
		t.Fatalf("unexpected snap after normal run: %+v", snap)
	}

	// 模拟卡死超过阈值
	doneStuck := reg.Begin("plan_evaluate")
	now = now.Add(35 * time.Second)
	reg.CheckOnce()
	// 再次检查不应重复报警
	now = now.Add(10 * time.Second)
	reg.CheckOnce()

	if stallCalls.Load() != 1 {
		t.Fatalf("stallCalls = %d, want 1", stallCalls.Load())
	}
	if lastFile == "" {
		t.Fatalf("expected stall file to be written")
	}
	b, err := os.ReadFile(lastFile)
	if err != nil || !strings.Contains(string(b), "goroutine") {
		t.Fatalf("stall file invalid: err=%v", err)
	}
	if !strings.Contains(buf.String(), "background task stalled") {
		t.Fatalf("expected error log, got: %s", buf.String())
	}

	// 结束卡死任务，记录错误
	doneStuck(errors.New("timeout"))
	snap = reg.Snapshot()
	if snap[0].Running || snap[0].Stalled || snap[0].ErrorCount != 1 || snap[0].StallCount != 1 {
		t.Fatalf("unexpected snap after finish: %+v", snap[0])
	}

	// 连续生成 7 份堆栈文件，最多保留 5 份
	for i := 0; i < 7; i++ {
		now = now.Add(time.Second)
		reg.writeStallFile(now, "test", "goroutine 1")
	}
	entries, _ := os.ReadDir(dir)
	var stallCount int
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "stall-") {
			stallCount++
		}
	}
	if stallCount != MaxStallFiles {
		t.Fatalf("stall file count = %d, want %d", stallCount, MaxStallFiles)
	}
	_ = filepath.Join(dir, "x")
}
