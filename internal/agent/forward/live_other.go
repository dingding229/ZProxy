//go:build !linux

package forward

import "net"

func tcpLiveBytes(*net.TCPConn) (uint64, uint64) { return 0, 0 }
