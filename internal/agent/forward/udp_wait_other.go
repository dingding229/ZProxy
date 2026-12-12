//go:build !unix

package forward

import "syscall"

const hasUnixUDPWait = false

func readUDPOneWithZeroIdle(syscall.RawConn, **[]byte) (int, error) {
	return 0, nil
}
