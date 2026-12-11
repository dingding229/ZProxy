// Package ondemand 提供无竞态的按需后台定时循环辅助类型。
package ondemand

import (
	"context"
	"sync"
	"time"
)

// Loop 管理按需启停的后台定时循环：
//   - Start 在持锁状态下检查是否已在运行，若未运行则启动新协程；
//   - 每次 tick 结束后在同一把锁内调用 keepRunning 判定是否需要继续；若无需继续，
//     在同一把锁内清空运行态再退出，消除「退出判定与新 Start 之间」的竞态窗口；
//   - Stop 取消当前循环并等待其退出。
//
// 锁顺序约定：调用方不得在持有 keepRunning 内部需要获取的业务锁时调用 Start，
// 否则可能与循环退出时的 l.mu → 业务锁 形成 ABBA 死锁。
type Loop struct {
	mu   sync.Mutex
	stop context.CancelFunc
	done chan struct{}
}

// Running 返回循环当前是否处于运行态。
func (l *Loop) Running() bool {
	l.mu.Lock()
	r := l.stop != nil
	l.mu.Unlock()
	return r
}

// Start 确保循环处于运行态；若已在运行或 parent 已取消则无操作。
func (l *Loop) Start(parent context.Context, interval time.Duration, tick func(), keepRunning func() bool) {
	if parent == nil {
		parent = context.Background()
	}
	if interval <= 0 {
		interval = time.Second
	}
	l.mu.Lock()
	if l.stop != nil || parent.Err() != nil {
		l.mu.Unlock()
		return
	}
	loopCtx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	l.stop = cancel
	l.done = done
	l.mu.Unlock()

	go func() {
		defer func() {
			l.mu.Lock()
			if l.done == done {
				l.stop = nil
				l.done = nil
			}
			l.mu.Unlock()
			cancel()
			close(done)
		}()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-ticker.C:
				if tick != nil {
					tick()
				}
				if keepRunning != nil {
					l.mu.Lock()
					if l.done != done || !keepRunning() {
						if l.done == done {
							l.stop = nil
							l.done = nil
						}
						l.mu.Unlock()
						return
					}
					l.mu.Unlock()
				}
			}
		}
	}()
}

// Stop 取消当前运行的循环并等待其退出。
func (l *Loop) Stop() {
	l.mu.Lock()
	stop := l.stop
	done := l.done
	l.stop = nil
	l.done = nil
	l.mu.Unlock()

	if stop != nil {
		stop()
	}
	if done != nil {
		<-done
	}
}
