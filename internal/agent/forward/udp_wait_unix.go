//go:build unix

package forward

import "syscall"

const hasUnixUDPWait = true

func waitReadableUDP(raw syscall.RawConn) error {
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
