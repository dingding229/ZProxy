package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestLogBrokerMultiplexAndStopOnLastDisconnect(t *testing.T) {
	var mu sync.Mutex
	var sent []wire.LogsTail

	broker := NewLogBroker(func(nodeID int64, req wire.LogsTail) error {
		mu.Lock()
		sent = append(sent, req)
		mu.Unlock()
		return nil
	})

	// 1. 第一个订阅者触发 Follow=true（B18：统一预取最大窗口 logRingMaxLines）
	ch1, unsub1, err := broker.SubscribeEvents(1, "agent", 100)
	if err != nil {
		t.Fatalf("SubscribeEvents 1: %v", err)
	}
	mu.Lock()
	if len(sent) != 1 || !sent[0].Follow || sent[0].Source != "agent" || sent[0].Lines != logRingMaxLines {
		mu.Unlock()
		t.Fatalf("expected 1 Follow=true tail with Lines=%d, got %+v", logRingMaxLines, sent)
	}
	mu.Unlock()

	// 推送第一批日志
	broker.Publish(1, wire.LogsChunk{Source: "agent", Lines: []string{"line-1", "line-2"}})

	select {
	case ev := <-ch1:
		c := ev.Chunk
		if len(c.Lines) != 2 || c.Lines[0] != "line-1" || len(ev.JSON) == 0 {
			t.Fatalf("sub1 unexpected chunk: %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sub1 timed out")
	}

	// 2. 第二个订阅者复用同一路推送，不重复发 Follow=true，且能收到缓冲回放
	ch2, unsub2, err := broker.SubscribeEvents(1, "agent", 50)
	if err != nil {
		t.Fatalf("SubscribeEvents 2: %v", err)
	}
	mu.Lock()
	if len(sent) != 1 {
		mu.Unlock()
		t.Fatalf("second subscriber should reuse existing tail, got %+v", sent)
	}
	mu.Unlock()

	select {
	case ev := <-ch2:
		c := ev.Chunk
		if len(c.Lines) != 2 || c.Lines[1] != "line-2" || len(ev.JSON) == 0 {
			t.Fatalf("sub2 unexpected replay: %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sub2 replay timed out")
	}

	// 推送新行，两个订阅者都收到
	broker.Publish(1, wire.LogsChunk{Source: "agent", Lines: []string{"line-3"}})
	for i, ch := range []<-chan LogEvent{ch1, ch2} {
		select {
		case ev := <-ch:
			c := ev.Chunk
			if len(c.Lines) != 1 || c.Lines[0] != "line-3" || len(ev.JSON) == 0 {
				t.Fatalf("sub%d unexpected live chunk: %+v", i+1, ev)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("sub%d live chunk timed out", i+1)
		}
	}

	// 3. 第一个订阅者断开：不应发 Follow=false
	unsub1()
	mu.Lock()
	if len(sent) != 1 {
		mu.Unlock()
		t.Fatalf("first unsub should not send Follow=false while sub2 active, got %+v", sent)
	}
	mu.Unlock()

	// 4. 最后一个订阅者断开：必须发 Follow=false
	unsub2()
	mu.Lock()
	if len(sent) != 2 || sent[1].Follow || sent[1].Source != "agent" {
		mu.Unlock()
		t.Fatalf("expected Follow=false on last unsub, got %+v", sent)
	}
	mu.Unlock()
}

// B18：先加入的订阅者请求 200 行，后加入的订阅者请求 600 行，后加入者应拿到完整的 600 行历史，
// 再加入的 100 行订阅者按自身要求拿到最近 100 行。
func TestB18_LogBrokerPrefetchMaxWindowForLaterSubscribers(t *testing.T) {
	var mu sync.Mutex
	var sent []wire.LogsTail

	broker := NewLogBroker(func(nodeID int64, req wire.LogsTail) error {
		mu.Lock()
		sent = append(sent, req)
		mu.Unlock()
		return nil
	})

	ch1, unsub1, err := broker.SubscribeEvents(1, "agent", 200)
	if err != nil {
		t.Fatalf("sub1: %v", err)
	}
	defer unsub1()

	mu.Lock()
	if len(sent) != 1 || sent[0].Lines != logRingMaxLines {
		mu.Unlock()
		t.Fatalf("expected initial prefetch of %d lines, got %+v", logRingMaxLines, sent)
	}
	mu.Unlock()

	// 模拟 Agent 回放 750 行历史日志
	batch := make([]string, 750)
	for i := range batch {
		batch[i] = fmt.Sprintf("line-%04d", i+1)
	}
	broker.Publish(1, wire.LogsChunk{Source: "agent", Lines: batch})

	select {
	case <-ch1:
	case <-time.After(2 * time.Second):
		t.Fatal("sub1 timed out")
	}

	// 后加入订阅者请求 600 行，应拿到 line-0151 .. line-0750
	ch2, unsub2, err := broker.SubscribeEvents(1, "agent", 600)
	if err != nil {
		t.Fatalf("sub2: %v", err)
	}
	defer unsub2()

	select {
	case ev := <-ch2:
		if len(ev.Chunk.Lines) != 600 {
			t.Fatalf("sub2 expected 600 lines, got %d", len(ev.Chunk.Lines))
		}
		if ev.Chunk.Lines[0] != "line-0151" || ev.Chunk.Lines[599] != "line-0750" {
			t.Fatalf("sub2 unexpected range: first=%q last=%q", ev.Chunk.Lines[0], ev.Chunk.Lines[599])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sub2 timed out")
	}

	// 第三个订阅者请求 100 行，应截取最近 100 行
	ch3, unsub3, err := broker.SubscribeEvents(1, "agent", 100)
	if err != nil {
		t.Fatalf("sub3: %v", err)
	}
	defer unsub3()

	select {
	case ev := <-ch3:
		if len(ev.Chunk.Lines) != 100 {
			t.Fatalf("sub3 expected 100 lines, got %d", len(ev.Chunk.Lines))
		}
		if ev.Chunk.Lines[0] != "line-0651" || ev.Chunk.Lines[99] != "line-0750" {
			t.Fatalf("sub3 unexpected range: first=%q last=%q", ev.Chunk.Lines[0], ev.Chunk.Lines[99])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sub3 timed out")
	}

	mu.Lock()
	if len(sent) != 1 {
		mu.Unlock()
		t.Fatalf("expected no duplicate logs.tail on subsequent subscribers, got %+v", sent)
	}
	mu.Unlock()
}

// B07：Agent 平滑升级新会话替换旧会话时，Hub 必须把活跃日志订阅重新派发给新会话，
// 旧会话注销不得关闭浏览器 SSE，且新会话推送的日志能持续送达原订阅者。
func TestB07_SessionReplacementResubscribesActiveLogStreams(t *testing.T) {
	h := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))

	newTestSess := func(nodeID int64) *session {
		ctx, cancel := context.WithCancel(context.Background())
		return &session{
			hub:       h,
			nodeID:    nodeID,
			nodeName:  "upgrade-node",
			ctx:       ctx,
			cancel:    cancel,
			sendCh:    make(chan []byte, 16),
			authEpoch: h.authEpoch,
			authGen:   h.nodeAuthGen[nodeID],
		}
	}

	readTails := func(ch <-chan []byte) map[string]wire.LogsTail {
		out := make(map[string]wire.LogsTail)
		for {
			select {
			case raw := <-ch:
				var env wire.Envelope
				if err := json.Unmarshal(raw, &env); err != nil {
					t.Fatalf("unmarshal envelope: %v", err)
				}
				if env.Type != wire.TypeLogsTail {
					continue
				}
				req, err := wire.DecodeData[wire.LogsTail](env)
				if err != nil {
					t.Fatalf("decode LogsTail: %v", err)
				}
				out[req.Source] = req
			default:
				return out
			}
		}
	}

	sess1 := newTestSess(42)
	if !h.registerSession(sess1) {
		t.Fatal("register sess1 failed")
	}

	chAgent, unsubAgent, err := h.SubscribeLogEvents(42, "agent", 200)
	if err != nil {
		t.Fatalf("subscribe agent: %v", err)
	}
	defer unsubAgent()

	chAccess, unsubAccess, err := h.SubscribeLogEvents(42, "access", 200)
	if err != nil {
		t.Fatalf("subscribe access: %v", err)
	}
	defer unsubAccess()

	tails1 := readTails(sess1.sendCh)
	if !tails1["agent"].Follow || !tails1["access"].Follow {
		t.Fatalf("sess1 expected Follow=true for agent & access, got %+v", tails1)
	}

	// 新会话替换旧会话（平滑升级）
	sess2 := newTestSess(42)
	if !h.registerSession(sess2) {
		t.Fatal("register sess2 failed")
	}
	// 旧会话退出并调用 unregisterSession，不应关闭现有 SSE 订阅
	h.unregisterSession(sess1)

	tails2 := readTails(sess2.sendCh)
	if !tails2["agent"].Follow || !tails2["access"].Follow {
		t.Fatalf("B07: sess2 did not receive resubscribed logs.tail, got %+v", tails2)
	}

	// 模拟新 Agent 推送日志，原订阅者应继续收到
	h.logBroker.Publish(42, wire.LogsChunk{Source: "agent", Lines: []string{"after-upgrade-agent"}})
	h.logBroker.Publish(42, wire.LogsChunk{Source: "access", Lines: []string{"after-upgrade-access"}})

	select {
	case ev, ok := <-chAgent:
		if !ok || len(ev.Chunk.Lines) != 1 || ev.Chunk.Lines[0] != "after-upgrade-agent" {
			t.Fatalf("chAgent expected live log after replacement, ok=%v ev=%+v", ok, ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("chAgent timed out waiting for log after replacement")
	}

	select {
	case ev, ok := <-chAccess:
		if !ok || len(ev.Chunk.Lines) != 1 || ev.Chunk.Lines[0] != "after-upgrade-access" {
			t.Fatalf("chAccess expected live log after replacement, ok=%v ev=%+v", ok, ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("chAccess timed out waiting for log after replacement")
	}

	// 新会话真正断开时，订阅应被关闭
	h.unregisterSession(sess2)
	select {
	case _, ok := <-chAgent:
		if ok {
			t.Fatal("expected chAgent closed after sess2 disconnect")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("chAgent did not close after sess2 disconnect")
	}
}
