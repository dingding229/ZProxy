package logtail

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestTailReplayAndBatch(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "agent.log")

	var sb strings.Builder
	for i := 1; i <= 150; i++ {
		fmt.Fprintf(&sb, "line-%03d\n", i)
	}
	if err := os.WriteFile(logPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("write initial log: %v", err)
	}

	var mu sync.Mutex
	var chunks []wire.LogsChunk
	tailer := New(
		func(source string) string { return logPath },
		func(c wire.LogsChunk) error {
			mu.Lock()
			chunks = append(chunks, c)
			mu.Unlock()
			return nil
		},
		WithFlushInterval(50*time.Millisecond),
		WithPollInterval(20*time.Millisecond),
		WithBatchSize(64),
	)
	defer tailer.StopAll()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tailer.Handle(ctx, wire.LogsTail{Source: "agent", Lines: 100, Follow: true})

	// 等待回放完成（100 行拆成 64 + 36 两个 chunk）
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		total := 0
		for _, c := range chunks {
			total += len(c.Lines)
		}
		mu.Unlock()
		if total >= 100 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	var replayed []string
	for _, c := range chunks {
		if len(c.Lines) > 64 {
			t.Fatalf("chunk exceeded batch size 64: %d", len(c.Lines))
		}
		replayed = append(replayed, c.Lines...)
	}
	mu.Unlock()

	if len(replayed) != 100 || replayed[0] != "line-051" || replayed[99] != "line-150" {
		t.Fatalf("unexpected replay: len=%d first=%q last=%q", len(replayed), replayed[0], replayed[len(replayed)-1])
	}

	// 追加 5 行新日志，验证合并推送
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	for i := 151; i <= 155; i++ {
		fmt.Fprintf(f, "line-%03d\n", i)
	}
	f.Close()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		total := 0
		for _, c := range chunks {
			total += len(c.Lines)
		}
		mu.Unlock()
		if total >= 105 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	total := 0
	for _, c := range chunks {
		total += len(c.Lines)
	}
	mu.Unlock()
	if total != 105 {
		t.Fatalf("expected 105 total lines, got %d", total)
	}

	// 发送 Follow=false 停止推送
	tailer.Handle(ctx, wire.LogsTail{Source: "agent", Follow: false})
	time.Sleep(80 * time.Millisecond)
	f, _ = os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("line-after-stop\n")
	f.Close()
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	for _, c := range chunks {
		for _, l := range c.Lines {
			if l == "line-after-stop" {
				mu.Unlock()
				t.Fatalf("received line after Follow=false")
			}
		}
	}
	mu.Unlock()
}

func TestTailRateLimitDrop(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "agent.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatalf("write empty log: %v", err)
	}

	var mu sync.Mutex
	var allLines []string
	tailer := New(
		func(source string) string { return logPath },
		func(c wire.LogsChunk) error {
			mu.Lock()
			allLines = append(allLines, c.Lines...)
			mu.Unlock()
			return nil
		},
		WithFlushInterval(50*time.Millisecond),
		WithPollInterval(20*time.Millisecond),
		WithBatchSize(64),
		WithMaxLinesPerSec(500),
	)
	defer tailer.StopAll()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tailer.Handle(ctx, wire.LogsTail{Source: "agent", Lines: 10, Follow: true})
	time.Sleep(50 * time.Millisecond)

	// 瞬间写入 1200 行，超过每秒 500 行上限
	var sb strings.Builder
	for i := 1; i <= 1200; i++ {
		fmt.Fprintf(&sb, "burst-%04d\n", i)
	}
	if err := os.WriteFile(logPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("write burst: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	foundDrop := false
	for time.Now().Before(deadline) {
		mu.Lock()
		for _, l := range allLines {
			if strings.HasPrefix(l, "[dropped ") && strings.HasSuffix(l, " lines]") {
				foundDrop = true
				break
			}
		}
		mu.Unlock()
		if foundDrop {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !foundDrop {
		t.Fatalf("expected [dropped N lines] marker under 1200-line burst, got %d lines", len(allLines))
	}
}
