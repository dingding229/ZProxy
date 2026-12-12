//go:build unix

package router

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"time"
)

const hasUnixSyscallWait = true

// copyFromTCPConn 针对真实 *net.TCPConn 采用「空载零缓冲 + 活跃直读」双态策略：
//   - 空载态（bp == nil）：通过 SyscallConn().Read 在 netpoller 休眠且不持有 32KB 缓冲，
//     有数据时在同一次系统调用内借缓冲读出；若为短小包（<1KB）立即归还缓冲回到空载态；
//   - 活跃态（bp != nil）：直接调用 src.Read(*bp) 复用缓冲，消除热循环每包 RawRead 锁与回调开销，
//     仅当单次读阻塞超过 100ms（连接转入静默）或连续短小包时归还缓冲退回空载零缓冲态。
func (r *Router) copyFromTCPConn(ctx context.Context, dst net.Conn, src *net.TCPConn, b *Bucket, onBytes func(uint64), touch func()) error {
	raw, err := src.SyscallConn()
	if err != nil {
		return r.copyAdaptive(ctx, dst, src, b, onBytes, touch)
	}

	const (
		activeSmallThreshold = 1024
		activeIdleThreshold  = 100 * time.Millisecond
	)

	var bp *[]byte
	defer func() {
		if bp != nil {
			bufPool.Put(bp)
		}
	}()

	var nr int
	var sysErr error
	readFn := func(fd uintptr) bool {
		if bp == nil {
			bp = bufPool.Get().(*[]byte)
		}
		buf := *bp
		for {
			n, rerr := syscall.Read(int(fd), buf)
			if rerr == syscall.EINTR {
				continue
			}
			if rerr == syscall.EAGAIN || rerr == syscall.EWOULDBLOCK {
				bufPool.Put(bp)
				bp = nil
				return false
			}
			nr = n
			sysErr = rerr
			return true
		}
	}

	var onWrite func(int)
	if touch != nil {
		onWrite = func(int) { touch() }
	}

	smallStreak := 0
	for {
		var rerr error
		var readWait time.Duration
		if bp == nil {
			// 空载态：零缓冲等待可读
			nr = 0
			sysErr = nil
			if err := raw.Read(readFn); err != nil {
				return err
			}
			if sysErr != nil {
				return sysErr
			}
			if nr == 0 {
				return nil
			}
		} else {
			// 活跃态：直接走标准 src.Read 复用缓冲，零 RawRead 回调与池抖动
			t0 := monoNowNano()
			nr, rerr = src.Read(*bp)
			readWait = time.Duration(monoNowNano() - t0)
		}

		if nr > 0 {
			if touch != nil {
				touch()
			}
			if b != nil && b.Rate() > 0 {
				if err := b.WaitN(ctx, nr); err != nil {
					return err
				}
			}
			nw, werr := writeFull(dst, (*bp)[:nr], onWrite)
			if nw > 0 {
				onBytes(uint64(nw))
			}
			if werr != nil {
				return werr
			}

			// 判定是否退回空载零缓冲态：短小包（如心跳/首包探测）或读等待超过 100ms
			if nr < activeSmallThreshold {
				smallStreak++
				if smallStreak >= 1 && (readWait == 0 || smallStreak >= 2) {
					bufPool.Put(bp)
					bp = nil
					smallStreak = 0
				}
			} else if readWait >= activeIdleThreshold {
				bufPool.Put(bp)
				bp = nil
				smallStreak = 0
			} else {
				smallStreak = 0
			}
		}

		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}

// waitReadablePacket 在不持有 64KB UDP 缓冲的情况下等待 PacketConn 底层 socket 可读。
// 使用 MSG_PEEK 不会从内核队列移除或截断真实数据包，后续 ReadFrom 仍读取完整报文。
func waitReadablePacket(raw syscall.RawConn) error {
	var peek [1]byte
	var sysErr error
	err := raw.Read(func(fd uintptr) bool {
		for {
			_, _, rerr := syscall.Recvfrom(int(fd), peek[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
			if rerr == syscall.EINTR {
				continue
			}
			if rerr == syscall.EAGAIN || rerr == syscall.EWOULDBLOCK {
				return false
			}
			if rerr != nil {
				sysErr = rerr
				return true
			}
			return true
		}
	})
	if err != nil {
		return err
	}
	return sysErr
}
