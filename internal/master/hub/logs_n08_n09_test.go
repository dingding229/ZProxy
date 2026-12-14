package hub

import (
	"errors"
	"fmt"
	"testing"

	"zproxy/internal/wire"
)

// TestFix107B_N08_PerSubscriberHistoryWindow 验证 N08：
// 首位订阅 200 行、后加入订阅 600 行和 1000 行时，主控向 Agent 预取 1000 行缓存在 ring 中，
// 但首位订阅者只收到自己请求的 200 行，后加入者分别收到 600 行和 1000 行，后续实时增量所有人正常接收。
func TestFix107B_N08_PerSubscriberHistoryWindow(t *testing.T) {
	var sent []wire.LogsTail
	b := NewLogBroker(func(_ int64, req wire.LogsTail) error {
		sent = append(sent, req)
		return nil
	})

	// 1. 首位订阅者请求 200 行
	ch200, unsub200, err := b.SubscribeEvents(1, "agent", 200)
	if err != nil {
		t.Fatalf("SubscribeEvents(200): %v", err)
	}
	defer unsub200()
	if len(sent) != 1 || sent[0].Lines != logRingMaxLines || !sent[0].Follow {
		t.Fatalf("expected prefetch %d lines, got %+v", logRingMaxLines, sent)
	}

	// Agent 回放 1000 行历史日志
	hist := make([]string, 1000)
	for i := range hist {
		hist[i] = fmt.Sprintf("line-%04d", i+1)
	}
	b.Publish(1, wire.LogsChunk{Source: "agent", Lines: hist})

	// 首位订阅者必须只收到最后 200 行（line-0801..line-1000）
	ev200 := <-ch200
	if len(ev200.Chunk.Lines) != 200 {
		t.Fatalf("first subscriber(200) got %d lines, want 200", len(ev200.Chunk.Lines))
	}
	if ev200.Chunk.Lines[0] != "line-0801" || ev200.Chunk.Lines[199] != "line-1000" {
		t.Fatalf("first subscriber(200) range = [%s..%s], want [line-0801..line-1000]", ev200.Chunk.Lines[0], ev200.Chunk.Lines[199])
	}

	// 2. 后加入订阅者请求 600 行
	ch600, unsub600, err := b.SubscribeEvents(1, "agent", 600)
	if err != nil {
		t.Fatalf("SubscribeEvents(600): %v", err)
	}
	defer unsub600()
	ev600 := <-ch600
	if len(ev600.Chunk.Lines) != 600 {
		t.Fatalf("second subscriber(600) got %d lines, want 600", len(ev600.Chunk.Lines))
	}
	if ev600.Chunk.Lines[0] != "line-0401" || ev600.Chunk.Lines[599] != "line-1000" {
		t.Fatalf("second subscriber(600) range = [%s..%s], want [line-0401..line-1000]", ev600.Chunk.Lines[0], ev600.Chunk.Lines[599])
	}

	// 3. 后加入订阅者请求 1000 行
	ch1000, unsub1000, err := b.SubscribeEvents(1, "agent", 1000)
	if err != nil {
		t.Fatalf("SubscribeEvents(1000): %v", err)
	}
	defer unsub1000()
	ev1000 := <-ch1000
	if len(ev1000.Chunk.Lines) != 1000 {
		t.Fatalf("third subscriber(1000) got %d lines, want 1000", len(ev1000.Chunk.Lines))
	}
	if ev1000.Chunk.Lines[0] != "line-0001" || ev1000.Chunk.Lines[999] != "line-1000" {
		t.Fatalf("third subscriber(1000) range = [%s..%s], want [line-0001..line-1000]", ev1000.Chunk.Lines[0], ev1000.Chunk.Lines[999])
	}

	// 4. 后续实时增量所有订阅者都完整收到
	live := []string{"live-1", "live-2", "live-3"}
	b.Publish(1, wire.LogsChunk{Source: "agent", Lines: live})
	for name, ch := range map[string]<-chan LogEvent{"sub200": ch200, "sub600": ch600, "sub1000": ch1000} {
		ev := <-ch
		if len(ev.Chunk.Lines) != 3 || ev.Chunk.Lines[0] != "live-1" || ev.Chunk.Lines[2] != "live-3" {
			t.Fatalf("%s live chunk = %v, want %v", name, ev.Chunk.Lines, live)
		}
	}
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
