package hub

import (
	"errors"
	"sync"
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

// R5-16: 同一日志流的最后退订（Follow=false）与新首订阅（Follow=true）并发交叉时，
// 必须按世代串行化发送，绝不允许旧 Follow=false 在新 Follow=true 之后到达导致 Agent 静默停推。
func TestR5_16_LogBrokerSerializesFollowStopAndStart(t *testing.T) {
	var mu sync.Mutex
	var seq []bool
	stopEntered := make(chan struct{})
	releaseStop := make(chan struct{})
	stopBlockedOnce := false

	b := NewLogBroker(func(nodeID int64, req wire.LogsTail) error {
		if !req.Follow {
			mu.Lock()
			shouldBlock := !stopBlockedOnce
			if shouldBlock {
				stopBlockedOnce = true
			}
			mu.Unlock()
			if shouldBlock {
				close(stopEntered)
				<-releaseStop
			}
		}
		mu.Lock()
		seq = append(seq, req.Follow)
		mu.Unlock()
		return nil
	})

	_, unsub1, err := b.SubscribeEvents(1, "agent", 50)
	if err != nil {
		t.Fatalf("sub1 failed: %v", err)
	}

	unsubDone := make(chan struct{})
	go func() {
		defer close(unsubDone)
		unsub1()
	}()

	<-stopEntered

	// 在 unsub1 持有 Follow=false 发送期间发起新首订阅 sub2
	sub2Done := make(chan error, 1)
	var unsub2 func()
	go func() {
		_, u2, err := b.SubscribeEvents(1, "agent", 50)
		unsub2 = u2
		sub2Done <- err
	}()

	// 给 sub2 足够时间尝试抢跑：在修复前 sub2 会直接并发发出 Follow=true，导致 seq 变成 [true, true, false]
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	premature := len(seq)
	mu.Unlock()
	if premature != 1 {
		close(releaseStop)
		t.Fatalf("R5-16: new Follow=true bypassed in-flight Follow=false; seq=%v", seq)
	}

	close(releaseStop)
	<-unsubDone
	if err := <-sub2Done; err != nil {
		t.Fatalf("sub2 failed: %v", err)
	}
	defer unsub2()

	mu.Lock()
	got := append([]bool(nil), seq...)
	mu.Unlock()
	if len(got) != 3 || !got[0] || got[1] || !got[2] {
		t.Fatalf("R5-16: expected serialized sequence [true false true], got %v", got)
	}
}
