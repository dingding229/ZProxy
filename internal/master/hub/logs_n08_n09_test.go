package hub

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func publishChunked64(b *LogBroker, nodeID int64, source string, lines []string, withFlags bool) {
	const batchSize = 64
	for i := 0; i < len(lines); i += batchSize {
		end := i + batchSize
		if end > len(lines) {
			end = len(lines)
		}
		chunk := wire.LogsChunk{
			Source: source,
			Lines:  lines[i:end],
		}
		if withFlags {
			chunk.History = true
			chunk.HistoryDone = end >= len(lines)
		}
		b.Publish(nodeID, chunk)
	}
}

// TestFix107B_N08_PerSubscriberHistoryWindow 验证 N08 / B18 / C17：
// 按真实 Agent 64 行分块回放 1000 行历史时，首位订阅 200 行、后加入 600 行与 1000 行均只收到各自选择的行数；
// 同时覆盖新 Agent（history/history_done）、回放中途加入、空历史标记、以及旧 Agent（无标志按超时兜底）。
func TestFix107B_N08_PerSubscriberHistoryWindow(t *testing.T) {
	t.Run("new_agent_64line_chunks_history_done", func(t *testing.T) {
		var sent []wire.LogsTail
		b := NewLogBroker(func(_ int64, req wire.LogsTail) error {
			sent = append(sent, req)
			return nil
		})
		defer b.CloseAll()

		ch200, unsub200, err := b.SubscribeEvents(1, "agent", 200)
		if err != nil {
			t.Fatalf("SubscribeEvents(200): %v", err)
		}
		defer unsub200()
		if len(sent) != 1 || sent[0].Lines != logRingMaxLines || !sent[0].Follow {
			t.Fatalf("expected prefetch %d lines, got %+v", logRingMaxLines, sent)
		}

		// 模拟真实 Agent：1000 行拆成 15×64 + 1×40 分块回放
		hist := make([]string, 1000)
		for i := range hist {
			hist[i] = fmt.Sprintf("line-%04d", i+1)
		}
		publishChunked64(b, 1, "agent", hist, true)

		ev200 := <-ch200
		if len(ev200.Chunk.Lines) != 200 {
			t.Fatalf("first subscriber(200) got %d lines, want 200", len(ev200.Chunk.Lines))
		}
		if ev200.Chunk.Lines[0] != "line-0801" || ev200.Chunk.Lines[199] != "line-1000" {
			t.Fatalf("first subscriber(200) range = [%s..%s], want [line-0801..line-1000]", ev200.Chunk.Lines[0], ev200.Chunk.Lines[199])
		}
		select {
		case extra := <-ch200:
			t.Fatalf("first subscriber(200) received unexpected extra history event: %d lines", len(extra.Chunk.Lines))
		default:
		}

		// 后加入订阅者请求 600 行
		ch600, unsub600, err := b.SubscribeEvents(1, "agent", 600)
		if err != nil {
			t.Fatalf("SubscribeEvents(600): %v", err)
		}
		defer unsub600()
		ev600 := <-ch600
		if len(ev600.Chunk.Lines) != 600 || ev600.Chunk.Lines[0] != "line-0401" || ev600.Chunk.Lines[599] != "line-1000" {
			t.Fatalf("second subscriber(600) got len=%d range=[%s..%s]", len(ev600.Chunk.Lines), ev600.Chunk.Lines[0], ev600.Chunk.Lines[len(ev600.Chunk.Lines)-1])
		}

		// 后加入订阅者请求 1000 行
		ch1000, unsub1000, err := b.SubscribeEvents(1, "agent", 1000)
		if err != nil {
			t.Fatalf("SubscribeEvents(1000): %v", err)
		}
		defer unsub1000()
		ev1000 := <-ch1000
		if len(ev1000.Chunk.Lines) != 1000 || ev1000.Chunk.Lines[0] != "line-0001" || ev1000.Chunk.Lines[999] != "line-1000" {
			t.Fatalf("third subscriber(1000) got len=%d range=[%s..%s]", len(ev1000.Chunk.Lines), ev1000.Chunk.Lines[0], ev1000.Chunk.Lines[len(ev1000.Chunk.Lines)-1])
		}

		// 后续实时增量所有订阅者都完整收到
		live := []string{"live-1", "live-2", "live-3"}
		b.Publish(1, wire.LogsChunk{Source: "agent", Lines: live})
		for name, ch := range map[string]<-chan LogEvent{"sub200": ch200, "sub600": ch600, "sub1000": ch1000} {
			ev := <-ch
			if len(ev.Chunk.Lines) != 3 || ev.Chunk.Lines[0] != "live-1" || ev.Chunk.Lines[2] != "live-3" {
				t.Fatalf("%s live chunk = %v, want %v", name, ev.Chunk.Lines, live)
			}
		}
	})

	t.Run("mid_replay_joiner_receives_exact_window", func(t *testing.T) {
		b := NewLogBroker(func(_ int64, _ wire.LogsTail) error { return nil })
		defer b.CloseAll()

		ch200, unsub200, err := b.SubscribeEvents(2, "agent", 200)
		if err != nil {
			t.Fatalf("SubscribeEvents(200): %v", err)
		}
		defer unsub200()

		hist := make([]string, 1000)
		for i := range hist {
			hist[i] = fmt.Sprintf("m-%04d", i+1)
		}
		// 先到达前半段（8×64 = 512 行，history_done=false）
		for i := 0; i < 512; i += 64 {
			b.Publish(2, wire.LogsChunk{Source: "agent", Lines: hist[i : i+64], History: true})
		}
		// 中途加入 600 行订阅者
		ch600, unsub600, err := b.SubscribeEvents(2, "agent", 600)
		if err != nil {
			t.Fatalf("SubscribeEvents(600): %v", err)
		}
		defer unsub600()
		// 尚未 history_done 时双方都不应收到半成品回放
		select {
		case ev := <-ch200:
			t.Fatalf("ch200 received premature replay: %d lines", len(ev.Chunk.Lines))
		case ev := <-ch600:
			t.Fatalf("ch600 received premature replay: %d lines", len(ev.Chunk.Lines))
		default:
		}
		// 到达剩余分块，最后一块 history_done=true
		for i := 512; i < 1000; i += 64 {
			end := i + 64
			if end > 1000 {
				end = 1000
			}
			b.Publish(2, wire.LogsChunk{Source: "agent", Lines: hist[i:end], History: true, HistoryDone: end >= 1000})
		}
		ev200 := <-ch200
		ev600 := <-ch600
		if len(ev200.Chunk.Lines) != 200 || ev200.Chunk.Lines[0] != "m-0801" || ev200.Chunk.Lines[199] != "m-1000" {
			t.Fatalf("mid-join ch200 got len=%d", len(ev200.Chunk.Lines))
		}
		if len(ev600.Chunk.Lines) != 600 || ev600.Chunk.Lines[0] != "m-0401" || ev600.Chunk.Lines[599] != "m-1000" {
			t.Fatalf("mid-join ch600 got len=%d", len(ev600.Chunk.Lines))
		}
	})

	t.Run("legacy_agent_64line_chunks_timeout_fallback", func(t *testing.T) {
		b := NewLogBroker(func(_ int64, _ wire.LogsTail) error { return nil })
		b.legacyHistoryWindow = 40 * time.Millisecond
		defer b.CloseAll()

		ch200, unsub200, err := b.SubscribeEvents(3, "agent", 200)
		if err != nil {
			t.Fatalf("SubscribeEvents(200): %v", err)
		}
		defer unsub200()

		// 旧 Agent 无 history/history_done 字段，回放 500 行（7×64 + 1×52）
		hist := make([]string, 500)
		for i := range hist {
			hist[i] = fmt.Sprintf("old-%04d", i+1)
		}
		publishChunked64(b, 3, "agent", hist, false)

		select {
		case ev := <-ch200:
			if len(ev.Chunk.Lines) != 200 || ev.Chunk.Lines[0] != "old-0301" || ev.Chunk.Lines[199] != "old-0500" {
				t.Fatalf("legacy ch200 got len=%d range=[%s..%s]", len(ev.Chunk.Lines), ev.Chunk.Lines[0], ev.Chunk.Lines[len(ev.Chunk.Lines)-1])
			}
		case <-time.After(2 * time.Second):
			t.Fatal("legacy ch200 timed out waiting for fallback flush")
		}

		// 后加入 600 行订阅者收到全部 500 行历史
		ch600, unsub600, err := b.SubscribeEvents(3, "agent", 600)
		if err != nil {
			t.Fatalf("SubscribeEvents(600): %v", err)
		}
		defer unsub600()
		ev600 := <-ch600
		if len(ev600.Chunk.Lines) != 500 || ev600.Chunk.Lines[0] != "old-0001" || ev600.Chunk.Lines[499] != "old-0500" {
			t.Fatalf("legacy ch600 got len=%d", len(ev600.Chunk.Lines))
		}
	})

	t.Run("empty_history_done_enters_live_immediately", func(t *testing.T) {
		b := NewLogBroker(func(_ int64, _ wire.LogsTail) error { return nil })
		defer b.CloseAll()

		ch, unsub, err := b.SubscribeEvents(4, "agent", 200)
		if err != nil {
			t.Fatalf("SubscribeEvents: %v", err)
		}
		defer unsub()

		b.Publish(4, wire.LogsChunk{Source: "agent", History: true, HistoryDone: true})
		b.Publish(4, wire.LogsChunk{Source: "agent", Lines: []string{"first-live"}})

		select {
		case ev := <-ch:
			if len(ev.Chunk.Lines) != 1 || ev.Chunk.Lines[0] != "first-live" {
				t.Fatalf("expected immediate live line, got %v", ev.Chunk.Lines)
			}
		case <-time.After(100 * time.Millisecond):
			t.Fatal("live line delayed after empty history_done")
		}
	})
}

// TestFix107B_N09_ResubscribeFailureClosesStreamAndSuccessDedupsOverlap 验证 N09：
// 1. 会话接管后重派发 logs.tail 失败时，关闭对应订阅通道以通知前端重连；
// 2. 重派发成功时，新会话回放的尾部重叠日志自动去重，不向存量订阅者重复发送已看过的日志。
func TestFix107B_N09_ResubscribeFailureClosesStreamAndSuccessDedupsOverlap(t *testing.T) {
	failNext := false
	b := NewLogBroker(func(_ int64, _ wire.LogsTail) error {
		if failNext {
			return errors.New("send queue full")
		}
		return nil
	})

	// 1. 正常订阅并收到初始日志
	ch, unsub, err := b.SubscribeEvents(7, "agent", 50)
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer unsub()
	b.Publish(7, wire.LogsChunk{Source: "agent", Lines: []string{"L1", "L2", "L3", "L4"}})
	ev := <-ch
	if len(ev.Chunk.Lines) != 4 {
		t.Fatalf("init lines = %v", ev.Chunk.Lines)
	}

	// 2. 会话接管重派发成功 -> 新会话回放重叠的 ["L3", "L4", "L5", "L6"]，订阅者只应收到新增的 ["L5", "L6"]
	b.ResubscribeNode(7)
	b.Publish(7, wire.LogsChunk{Source: "agent", Lines: []string{"L3", "L4", "L5", "L6"}})
	evAfter := <-ch
	if len(evAfter.Chunk.Lines) != 2 || evAfter.Chunk.Lines[0] != "L5" || evAfter.Chunk.Lines[1] != "L6" {
		t.Fatalf("resubscribe overlap not deduplicated: got %v, want [L5 L6]", evAfter.Chunk.Lines)
	}

	// 3. 会话接管重派发失败 -> 必须关闭订阅通道通知 SSE 退出并触发前端重连
	failNext = true
	b.ResubscribeNode(7)
	if _, ok := <-ch; ok {
		t.Fatalf("expected subscriber channel to be closed when ResubscribeNode sendTail fails")
	}
}
