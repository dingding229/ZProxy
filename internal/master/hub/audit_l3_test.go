package hub

import (
	"sync"
	"testing"

	"zproxy/internal/wire"
)

func TestLogBrokerSubscribeRaceWithNodeDisconnected(t *testing.T) {
	b := NewLogBroker(func(nodeID int64, req wire.LogsTail) error { return nil })

	// Pre-seed stream with ring data so Subscribe hits the replay path.
	ch0, unsub0, err := b.Subscribe(1, "agent", 50)
	if err != nil {
		t.Fatalf("initial subscribe: %v", err)
	}
	defer unsub0()
	_ = ch0
	b.Publish(1, wire.LogsChunk{Source: "agent", Lines: []string{"line1", "line2"}})

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			ch, unsub, err := b.Subscribe(1, "agent", 50)
			if err == nil && unsub != nil {
				for range ch {
					break
				}
				unsub()
			}
		}()
		go func() {
			defer wg.Done()
			b.Publish(1, wire.LogsChunk{Source: "agent", Lines: []string{"line-next"}})
			b.NodeDisconnected(1)
		}()
	}
	wg.Wait()
	b.CloseAll()
}
