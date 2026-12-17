package forward

import (
	"net"

	"golang.org/x/sys/unix"
)

// 主动连接的 ACK 含 SYN 序号。旧内核返回短结构时，未填充的计数保持零。
func tcpLiveBytes(c *net.TCPConn) (up, down uint64) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0
	}
	if err = raw.Control(func(fd uintptr) {
		info, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if e != nil {
			return
		}
		if info.Bytes_acked > 0 {
			up = info.Bytes_acked - 1
		}
		down = info.Bytes_received
	}); err != nil {
		return 0, 0
	}
	return up, down
}
