//go:build linux

package xray

import (
	"syscall"

	"github.com/xtls/xray-core/transport/internet"
)

// linuxSOReusePort 在 Linux amd64/arm64 上恒为 15 (0xf)。
const linuxSOReusePort = 15

func init() {
	_ = internet.RegisterListenerController(func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, linuxSOReusePort, 1)
		}); err != nil {
			return err
		}
		return sockErr
	})
}

func drainReusePortBeforeClose(port int) {}
func releaseTrackedListenFDs(port int)   {}
