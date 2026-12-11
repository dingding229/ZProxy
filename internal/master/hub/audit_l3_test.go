package hub

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"zproxy/internal/wire"
)

func TestLogBrokerSubscribeRaceWithNodeDisconnected(t *testing.T) {
	// 1. 并发竞态压测：Subscribe（含 ring 回放路径）与 Publish / NodeDisconnected 并发执行，
	//    确保无 data race、无 send on closed channel panic，且不会因事件先后顺序产生死锁。
	t.Run("concurrent_race", func(t *testing.T) {
		b := NewLogBroker(func(nodeID int64, req wire.LogsTail) error { return nil })

		ch0, unsub0, err := b.SubscribeEvents(1, "agent", 50)
		if err != nil {
			t.Fatalf("initial subscribe: %v", err)
		}
		defer unsub0()
		_ = ch0
		b.Publish(1, wire.LogsChunk{Source: "agent", Lines: []string{"line1", "line2"}})

		done := make(chan struct{})
		var writers sync.WaitGroup
		var readers sync.WaitGroup
		for i := 0; i < 32; i++ {
			readers.Add(1)
			go func() {
				defer readers.Done()
				ch, unsub, err := b.SubscribeEvents(1, "agent", 50)
				if err == nil && unsub != nil {
					select {
					case <-ch:
					case <-done:
					}
					unsub()
				}
			}()
			writers.Add(1)
			go func() {
				defer writers.Done()
				b.Publish(1, wire.LogsChunk{Source: "agent", Lines: []string{"line-next"}})
				b.NodeDisconnected(1)
			}()
		}
		writers.Wait()
		close(done)
		readers.Wait()
		b.CloseAll()
	})

	// 2. 确定性顺序验证：
	//    - Subscribe 先于 NodeDisconnected：已有订阅者的 channel 立即关闭。
	//    - NodeDisconnected 先于 Subscribe（节点已离线）：sendTail 返回 ErrNodeOffline，Subscribe 立即返回错误且不泄露流。
	t.Run("deterministic_orderings", func(t *testing.T) {
		var online atomic.Bool
		online.Store(true)
		b := NewLogBroker(func(nodeID int64, req wire.LogsTail) error {
			if !online.Load() {
				return ErrNodeOffline
			}
			return nil
		})

		ch, unsub, err := b.SubscribeEvents(1, "agent", 50)
		if err != nil {
			t.Fatalf("subscribe while online: %v", err)
		}
		online.Store(false)
		b.NodeDisconnected(1)
		if _, ok := <-ch; ok {
			t.Fatalf("expected subscriber channel closed after NodeDisconnected")
		}
		unsub()

		if _, _, err := b.SubscribeEvents(1, "agent", 50); !errors.Is(err, ErrNodeOffline) {
			t.Fatalf("expected ErrNodeOffline when subscribing after disconnect, got %v", err)
		}
		b.CloseAll()
	})
}
