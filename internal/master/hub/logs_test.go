package hub

import (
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

	// 1. 第一个订阅者触发 Follow=true
	ch1, unsub1, err := broker.SubscribeEvents(1, "agent", 100)
	if err != nil {
		t.Fatalf("SubscribeEvents 1: %v", err)
	}
	mu.Lock()
	if len(sent) != 1 || !sent[0].Follow || sent[0].Source != "agent" || sent[0].Lines != 100 {
		mu.Unlock()
		t.Fatalf("expected 1 Follow=true tail, got %+v", sent)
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
