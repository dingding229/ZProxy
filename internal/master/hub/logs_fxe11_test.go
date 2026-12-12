package hub

import (
	"errors"
	"testing"
	"time"

	"zproxy/internal/wire"
)

// E-11: 并发首次订阅同一日志流时，若首个订阅者的 sendTail 失败，同流上已加入的并发订阅者必须立即被关闭唤醒，不得永久挂起。
func TestFXE_E11_ConcurrentSubscribeSendTailFailureUnblocksPeers(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	b := NewLogBroker(func(nodeID int64, req wire.LogsTail) error {
		close(entered)
		<-release
		return errors.New("send tail failed")
	})

	sub1Done := make(chan error, 1)
	go func() {
		_, _, err := b.SubscribeEvents(1, "agent", 50)
		sub1Done <- err
	}()

	<-entered

	ch2, unsub2, err := b.SubscribeEvents(1, "agent", 50)
	if err != nil {
		t.Fatalf("peer subscribe failed: %v", err)
	}
	defer unsub2()

	close(release)
	if err := <-sub1Done; err == nil {
		t.Fatal("expected sub1 sendTail error")
	}

	select {
	case _, ok := <-ch2:
		if ok {
			t.Fatal("expected ch2 to be closed after first sendTail failure")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("E-11: peer subscriber hung forever after first sendTail failed")
	}
}
