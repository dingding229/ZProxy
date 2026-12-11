//go:build unix

package router

import (
	"context"
	"net"
	"syscall"
)

const hasUnixSyscallWait = true

// copyFromTCPConn 针对真实 *net.TCPConn：通过 SyscallConn().Read 回调在单次系统调用内完成
// 读与空载归还——读到 EAGAIN 时先将 32KB 缓冲归还池中再返回 false 进入 netpoller 休眠（空载零缓冲）；
// 连续流式传输期间复用同一缓冲且零 MSG_PEEK、零每包池操作，保持与标准 net.TCPConn.Read 同等吞吐。
func (r *Router) copyFromTCPConn(ctx context.Context, dst net.Conn, src *net.TCPConn, b *Bucket, onBytes func(uint64), touch func()) error {
	raw, err := src.SyscallConn()
	if err != nil {
		return r.copyAdaptive(ctx, dst, src, b, onBytes, touch)
	}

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
