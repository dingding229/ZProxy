// Package logtail 实现 Agent 侧日志实时拉取（logs.tail -> logs.chunk）：
// 支持回放最近 N 行（最多 1000）、按 200ms 或 64 行合并推送、每秒 500 行限速丢弃提示、
// 以及文件轮转检测与断线/Follow=false 自动停止。
package logtail

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"zproxy/internal/wire"
)

const (
	DefaultReplayLines    = 200
	MaxReplayLines        = 1000
	DefaultBatchSize      = 64
	DefaultFlushInterval  = 200 * time.Millisecond
	DefaultPollInterval   = 100 * time.Millisecond
	DefaultMaxLinesPerSec = 500
	maxLineBytes          = 64 * 1024
)

// Option 配置 Tailer（主要用于测试调整参数）。
type Option func(*Tailer)

func WithFlushInterval(d time.Duration) Option {
	return func(t *Tailer) {
		if d > 0 {
			t.flushInterval = d
		}
	}
}

func WithPollInterval(d time.Duration) Option {
	return func(t *Tailer) {
		if d > 0 {
			t.pollInterval = d
		}
	}
}

func WithBatchSize(n int) Option {
	return func(t *Tailer) {
		if n > 0 {
			t.batchSize = n
		}
	}
}

func WithMaxLinesPerSec(n int) Option {
	return func(t *Tailer) {
		if n > 0 {
			t.maxLinesPerSec = n
		}
	}
}

// Tailer 管理单个 Agent 会话内各日志源的实时推送协程。
type activeTail struct {
	cancel context.CancelFunc
}

type Tailer struct {
	pathFor func(source string) string
	send    func(wire.LogsChunk) error

	flushInterval  time.Duration
	pollInterval   time.Duration
	batchSize      int
	maxLinesPerSec int

	mu     sync.Mutex
	active map[string]*activeTail
	wg     sync.WaitGroup
}

// New 创建 Tailer。pathFor 返回指定 source（"agent" | "access"）当前活跃的日志文件路径。
func New(pathFor func(source string) string, send func(wire.LogsChunk) error, opts ...Option) *Tailer {
	t := &Tailer{
		pathFor:        pathFor,
		send:           send,
		flushInterval:  DefaultFlushInterval,
		pollInterval:   DefaultPollInterval,
		batchSize:      DefaultBatchSize,
		maxLinesPerSec: DefaultMaxLinesPerSec,
		active:         make(map[string]*activeTail),
	}
	for _, opt := range opts {
		opt(t)
	}
	return t
}

// Handle 处理主控下发的 LogsTail 请求。
func (t *Tailer) Handle(sessionCtx context.Context, req wire.LogsTail) {
	source := strings.TrimSpace(req.Source)
	if source != "agent" && source != "access" {
		return
	}

	t.mu.Lock()
	if prev, ok := t.active[source]; ok {
		prev.cancel()
		delete(t.active, source)
	}
	if !req.Follow {
		t.mu.Unlock()
		return
	}
	tailCtx, cancel := context.WithCancel(sessionCtx)
	entry := &activeTail{cancel: cancel}
	t.active[source] = entry
	t.wg.Add(1)
	t.mu.Unlock()

	lines := req.Lines
	if lines <= 0 {
		lines = DefaultReplayLines
	}
	if lines > MaxReplayLines {
		lines = MaxReplayLines
	}

	go func() {
		defer t.wg.Done()
		defer func() {
			t.mu.Lock()
			if t.active[source] == entry {
				delete(t.active, source)
			}
			t.mu.Unlock()
		}()
		t.runTail(tailCtx, source, lines)
	}()
}

// StopAll 停止所有正在运行的推送协程并等待其退出。
func (t *Tailer) StopAll() {
	t.mu.Lock()
	for k, entry := range t.active {
		entry.cancel()
		delete(t.active, k)
	}
	t.mu.Unlock()
	t.wg.Wait()
}

func (t *Tailer) runTail(ctx context.Context, source string, replayLines int) {
	curPath := t.pathFor(source)
	var offset int64

	// 1. 回放最近 N 行（按 batchSize 分块，标注 History / HistoryDone 完成边界，FIX-LOGHIST）
	sentHistoryDone := false
	if curPath != "" {
		lines, endOff, err := readLastLines(curPath, replayLines)
		if err == nil {
			offset = endOff
			for i := 0; i < len(lines); i += t.batchSize {
				end := i + t.batchSize
				if end > len(lines) {
					end = len(lines)
				}
				isLast := end >= len(lines)
				if err := t.send(wire.LogsChunk{
					Source:      source,
					Lines:       lines[i:end],
					History:     true,
					HistoryDone: isLast,
				}); err != nil {
					return
				}
				if isLast {
					sentHistoryDone = true
				}
			}
		}
	}
	if !sentHistoryDone {
		if err := t.send(wire.LogsChunk{
			Source:      source,
			History:     true,
			HistoryDone: true,
		}); err != nil {
			return
		}
	}

	// 2. 持续追踪新增行，按 200ms 或 64 行合并发送，限速 500 行/秒。
	// flushTimer 仅在有待发送缓冲时才启动，空闲时不产生多余唤醒。
	pollTicker := time.NewTicker(t.pollInterval)
	defer pollTicker.Stop()
	var flushTimer *time.Timer
	var flushCh <-chan time.Time
	stopFlushTimer := func() {
		if flushTimer != nil {
			if !flushTimer.Stop() {
				select {
				case <-flushTimer.C:
				default:
				}
			}
		}
		flushCh = nil
	}
	armFlushTimer := func() {
		if flushCh != nil {
			return
		}
		if flushTimer == nil {
			flushTimer = time.NewTimer(t.flushInterval)
		} else {
			flushTimer.Reset(t.flushInterval)
		}
		flushCh = flushTimer.C
	}
	defer stopFlushTimer()

	var (
		buf         []string
		dropped     int
		partial     string
		winStart    = time.Now()
		winAccepted = 0
	)

	flush := func() bool {
		stopFlushTimer()
		if len(buf) == 0 && dropped == 0 {
			return true
		}
		if dropped > 0 {
			buf = append(buf, fmt.Sprintf("[dropped %d lines]", dropped))
			dropped = 0
		}
		chunk := buf
		buf = nil
		return t.send(wire.LogsChunk{Source: source, Lines: chunk}) == nil
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-flushCh:
			if !flush() {
				return
			}
		case <-pollTicker.C:
			nextPath := t.pathFor(source)
			if nextPath == "" {
				continue
			}
			if nextPath != curPath {
				curPath = nextPath
				offset = 0
				partial = ""
			}
			newLines, newOff, newPartial, err := readNewLines(curPath, offset, partial)
			if err != nil {
				continue
			}
			offset = newOff
			partial = newPartial

			now := time.Now()
			if now.Sub(winStart) >= time.Second {
				winStart = now
				winAccepted = 0
			}
			for _, line := range newLines {
				if winAccepted >= t.maxLinesPerSec {
					dropped++
					continue
				}
				winAccepted++
				buf = append(buf, line)
				if len(buf) >= t.batchSize {
					if !flush() {
						return
					}
				}
			}
			if len(buf) > 0 || dropped > 0 {
				armFlushTimer()
			}
		}
	}
}

func readLastLines(path string, n int) ([]string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := st.Size()
	if size == 0 {
		return nil, 0, nil
	}

	// 最多从文件末尾读取 2 MiB（与单次读取上限一致，防止 Seek 偏移大于读取量导致错位丢末尾）
	const maxTailRead = 2 << 20
	start := int64(0)
	if size > maxTailRead {
		start = size - maxTailRead
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return nil, 0, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTailRead))
	if err != nil {
		return nil, 0, err
	}
	endOff := start + int64(len(data))
	if start > 0 {
		// 丢弃可能截断的首行
		if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
			data = data[idx+1:]
		}
	}

	var lines []string
	br := bufio.NewReader(bytes.NewReader(data))
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			line = bytes.TrimRight(line, "\r\n")
			if len(line) > maxLineBytes {
				line = line[:maxLineBytes]
			}
			lines = append(lines, string(line))
		}
		if err != nil {
			break
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, endOff, nil
}

func readNewLines(path string, offset int64, partial string) ([]string, int64, string, error) {
	// 快速路径：先 stat，文件大小未变则无需 open/close
	if st, err := os.Stat(path); err == nil && st.Size() == offset {
		return nil, offset, partial, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, offset, partial, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, offset, partial, err
	}
	size := st.Size()
	if size < offset {
		// 文件发生轮转或截断，从头读取
		offset = 0
		partial = ""
	}
	if size == offset {
		return nil, offset, partial, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, partial, err
	}
	const maxReadNewBytes = 2 << 20 // 单次最多读 2 MiB，防突发大日志导致堆暴涨；余下部分下一轮继续读取
	data, err := io.ReadAll(io.LimitReader(f, maxReadNewBytes))
	if err != nil {
		return nil, offset, partial, err
	}
	newOff := offset + int64(len(data))
	if len(data) == 0 {
		return nil, newOff, partial, nil
	}

	combined := partial + string(data)
	parts := strings.Split(combined, "\n")
	// 最后一个元素若非空，说明尚未遇到换行符，留待下次拼接（限制长度防内存无界增长）
	rem := parts[len(parts)-1]
	if len(rem) > maxLineBytes {
		rem = rem[:maxLineBytes]
	}
	complete := parts[:len(parts)-1]
	out := make([]string, 0, len(complete))
	for _, line := range complete {
		line = strings.TrimSuffix(line, "\r")
		if len(line) > maxLineBytes {
			line = line[:maxLineBytes]
		}
		out = append(out, line)
	}
	return out, newOff, rem, nil
}
