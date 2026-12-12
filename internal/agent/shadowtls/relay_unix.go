//go:build unix

package shadowtls

import (
	"io"
	"net"
	"syscall"
)

// copyFromTCPConn 针对真实 *net.TCPConn（ShadowTLS 后端回环连接）采用「活跃直复用 + 静默即刻归还」策略（FA-C-06）：
// 在内核可读时复用 32 KiB 缓冲，遇到 EAGAIN 即将进入 netpoller 等待前归还缓冲，确保静默期 0 字节读缓冲。
func copyFromTCPConn(dst io.Writer, src *net.TCPConn, onChunk func(uint64)) error {
	raw, err := src.SyscallConn()
	if err != nil {
		return copyAdaptive(dst, src, onChunk)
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
		nw, werr := dst.Write((*bp)[:nr])
		if nw > 0 && onChunk != nil {
			onChunk(uint64(nw))
		}
		if werr != nil {
			return werr
		}
		if nw != nr {
			return io.ErrShortWrite
		}
	}
}
