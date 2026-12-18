package upgrade

import (
	"net"
	"os"
	"syscall"
)

func drainPair() (net.Conn, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	parent := os.NewFile(uintptr(fds[0]), "drain-parent")
	child := os.NewFile(uintptr(fds[1]), "drain-child")
	defer parent.Close()
	conn, err := net.FileConn(parent)
	if err != nil {
		_ = child.Close()
		return nil, nil, err
	}
	return conn, child, nil
}
