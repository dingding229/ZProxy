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

// TestTailHistoryDoneBoundary64LineChunks 验证 FIX-LOGHIST：
// 1. 1000 行历史按 64 行分块回放（15×64 + 1×40），每块 History=true，仅最后一块 HistoryDone=true；
// 2. 后续实时新增行 History=false、HistoryDone=false；
// 3. 空文件时立即发送 History=true、HistoryDone=true 的完成边界标记。
func TestTailHistoryDoneBoundary64LineChunks(t *testing.T) {
	t.Run("1000_lines_chunked_64", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "agent.log")
		var sb strings.Builder
		for i := 1; i <= 1000; i++ {
			fmt.Fprintf(&sb, "hist-%04d\n", i)
		}
		if err := os.WriteFile(logPath, []byte(sb.String()), 0o600); err != nil {
			t.Fatalf("write log: %v", err)
		}

		var mu sync.Mutex
		var chunks []wire.LogsChunk
		tailer := New(
			func(string) string { return logPath },
			func(c wire.LogsChunk) error {
				mu.Lock()
				chunks = append(chunks, c)
				mu.Unlock()
				return nil
			},
			WithFlushInterval(30*time.Millisecond),
			WithPollInterval(15*time.Millisecond),
			WithBatchSize(64),
		)
		defer tailer.StopAll()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		tailer.Handle(ctx, wire.LogsTail{Source: "agent", Lines: 1000, Follow: true})

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			done := len(chunks) > 0 && chunks[len(chunks)-1].HistoryDone
			mu.Unlock()
			if done {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		mu.Lock()
		histChunks := append([]wire.LogsChunk(nil), chunks...)
		mu.Unlock()

		if len(histChunks) != 16 {
			t.Fatalf("expected 16 history chunks (15x64 + 1x40), got %d", len(histChunks))
		}
		total := 0
		for i, c := range histChunks {
			total += len(c.Lines)
			if !c.History {
				t.Fatalf("chunk %d missing History=true", i)
			}
			wantDone := i == len(histChunks)-1
			if c.HistoryDone != wantDone {
				t.Fatalf("chunk %d HistoryDone=%v, want %v", i, c.HistoryDone, wantDone)
			}
		}
		if total != 1000 {
			t.Fatalf("total history lines=%d, want 1000", total)
		}

		// 追加实时行，必须不带 History / HistoryDone
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatalf("open append: %v", err)
		}
		_, _ = f.WriteString("live-after-history\n")
		_ = f.Close()

		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			gotMore := len(chunks) > 16
			mu.Unlock()
			if gotMore {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		mu.Lock()
		if len(chunks) <= 16 {
			mu.Unlock()
			t.Fatal("timed out waiting for live chunk")
		}
		liveChunk := chunks[16]
		mu.Unlock()
		if liveChunk.History || liveChunk.HistoryDone || len(liveChunk.Lines) != 1 || liveChunk.Lines[0] != "live-after-history" {
			t.Fatalf("unexpected live chunk: %+v", liveChunk)
		}
	})

	t.Run("empty_file_sends_history_done", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "empty.log")
		if err := os.WriteFile(logPath, nil, 0o600); err != nil {
			t.Fatalf("write empty log: %v", err)
		}
		gotCh := make(chan wire.LogsChunk, 4)
		tailer := New(
			func(string) string { return logPath },
			func(c wire.LogsChunk) error {
				gotCh <- c
				return nil
			},
			WithFlushInterval(30*time.Millisecond),
			WithPollInterval(15*time.Millisecond),
		)
		defer tailer.StopAll()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		tailer.Handle(ctx, wire.LogsTail{Source: "agent", Lines: 200, Follow: true})

		select {
		case c := <-gotCh:
			if !c.History || !c.HistoryDone || len(c.Lines) != 0 {
				t.Fatalf("expected empty history_done marker, got %+v", c)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for empty history_done marker")
		}
	})
}
