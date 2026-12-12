//go:build unix

package forward

import "syscall"

const hasUnixUDPWait = true

// readUDPOneWithZeroIdle 针对已连接的 *net.UDPConn（DialUDP）在内核可读时直接复用池缓冲读取，
// 遇到 EAGAIN 即将进入 netpoller 等待前归还缓冲，消除每包 MSG_PEEK 双系统调用并保持静默零常驻缓冲（FA-C-07）。
func readUDPOneWithZeroIdle(raw syscall.RawConn, bp **[]byte) (int, error) {
	var nr int
	var sysErr error
	err := raw.Read(func(fd uintptr) bool {
		if *bp == nil {
			*bp = udpFwdBufPool.Get().(*[]byte)
		}
		buf := **bp
		for {
			n, rerr := syscall.Read(int(fd), buf)
			if rerr == syscall.EINTR {
				continue
			}
			if rerr == syscall.EAGAIN || rerr == syscall.EWOULDBLOCK {
				udpFwdBufPool.Put(*bp)
				*bp = nil
				return false
			}
			nr = n
			sysErr = rerr
			return true
		}
	})
	if err != nil {
		return 0, err
	}
	return nr, sysErr
}
