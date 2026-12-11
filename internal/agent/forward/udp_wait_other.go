//go:build !unix

package forward

import "syscall"

const hasUnixUDPWait = false

func waitReadableUDP(syscall.RawConn) error {
	return nil
}
