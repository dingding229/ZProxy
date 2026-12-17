package forward

import (
	"net"
	"sync"

	"zproxy/internal/core/tracker"
)

// Only called by Tracker.List. Keep a display-only high-water mark in case
// the socket closes between the tracker snapshot and the TCP_INFO read.
func liveSnapshot(c net.Conn) func(*tracker.Info) {
	var mu sync.Mutex
	var up, down uint64
	return func(row *tracker.Info) {
		row.UpstreamLocal = c.LocalAddr().String()
		if tcp, ok := c.(*net.TCPConn); ok {
			mu.Lock()
			sent, received := tcpLiveBytes(tcp)
			up, down = max(up, sent, row.Up), max(down, received, row.Down)
			row.Up, row.Down = up, down
			mu.Unlock()
		}
	}
}
