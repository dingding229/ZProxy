//go:build unix

package router

import (
	"context"
	"net"
	"syscall"
)

const hasUnixSyscallWait = true

// onTCPBufChange 仅供单元测试（R2-25）注入缓冲借出/归还计数钩子；生产环境恒为 nil，零跨核原子竞争。
var onTCPBufChange func(delta int64)

// copyFromTCPConn 针对真实 *net.TCPConn 采用「活跃直复用 + 静默即刻零缓冲」策略（R2-25）：
//   - 通过 SyscallConn().Read 回调在内核缓冲有数据时直接复用同一 32KB 缓冲（零池抖动、零 MSG_PEEK）；
//   - 一旦读到 EAGAIN/EWOULDBLOCK（即将进入可能长期阻塞的 netpoller 等待），在 park 之前立即归还 32KB 缓冲，
//     确保无论是刚建立的静默连接还是大块发送后转静默的连接，静默期均持有 0 字节读缓冲。
func (r *Router) copyFromTCPConn(ctx context.Context, dst net.Conn, src *net.TCPConn, b *Bucket, onBytes func(uint64), touch func()) error {
	raw, err := src.SyscallConn()
	if err != nil {
		return r.copyAdaptive(ctx, dst, src, b, onBytes, touch)
	}

	hook := onTCPBufChange
	var bp *[]byte
	defer func() {
		if bp != nil {
			bufPool.Put(bp)
			if hook != nil {
				hook(-1)
			}
		}
	}()

	var nr int
	var sysErr error
	readFn := func(fd uintptr) bool {
		if bp == nil {
			bp = bufPool.Get().(*[]byte)
			if hook != nil {
				hook(1)
			}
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
				if hook != nil {
					hook(-1)
				}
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

	for {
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
